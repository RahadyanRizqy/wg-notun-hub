package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func b64ToHex(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode b64: %v", err)
	}
	return hex.EncodeToString(b)
}

func startTestClient(t *testing.T, clientIP string, clientPrivB64 string, serverPubB64 string, serverPort int, subnet string) (*device.Device, *netstack.Net) {
	t.Helper()
	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr(clientIP)},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1420,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN(%s): %v", clientIP, err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "("+clientIP+") "))
	ipc := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s\npersistent_keepalive_interval=5\n",
		b64ToHex(t, clientPrivB64), b64ToHex(t, serverPubB64), serverPort, subnet)
	if err := dev.IpcSet(ipc); err != nil {
		t.Fatalf("client IpcSet: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("client Up: %v", err)
	}
	t.Cleanup(func() { dev.Close() })
	return dev, tnet
}

func sendPing(t *testing.T, tnet *netstack.Net, target string, id uint16) {
	t.Helper()
	c, err := tnet.Dial("ping4", target)
	if err != nil {
		t.Fatalf("Dial ping4 %s: %v", target, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	msg := make([]byte, 16)
	msg[0] = 8
	msg[1] = 0
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], 1)
	copy(msg[8:], "wg-hub!!")
	binary.BigEndian.PutUint16(msg[2:4], ipChecksum(msg))

	if _, err := c.Write(msg); err != nil {
		t.Fatalf("ping write to %s: %v", target, err)
	}
	reply := make([]byte, 128)
	n, err := c.Read(reply)
	if err != nil {
		t.Fatalf("ping read reply from %s: %v", target, err)
	}
	if n < 8 || reply[0] != 0 {
		t.Fatalf("unexpected ICMP reply from %s: len=%d type=%d", target, n, reply[0])
	}
}

func TestFullWorkflowWebUIIPAMClientPingAndPortForward(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "state.json")
	configPath := filepath.Join(tmpDir, "config.json")

	// Pick a free UDP port for the WireGuard test hub.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wgPort := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	// Use /29 subnet (6 total usable hosts: .1 server + 5 client IPs: .2..6) to test IPAM exhaustion too!
	store, err := loadOrInitState(InitOptions{
		StatePath:             statePath,
		ConfigPath:            configPath,
		Subnet:                "172.31.255.0/29",
		ListenPort:            wgPort,
		PublicIP:              "172.241.7.165",
		AvailableForwardPorts: []int{26279, 26280},
	})
	if err != nil {
		t.Fatalf("loadOrInitState: %v", err)
	}
	cfg, err := store.ParsedConfig()
	if err != nil {
		t.Fatal(err)
	}
	tunDev, err := newHairpinTUN(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	hubDev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "(hub) "))
	if err := hubDev.IpcSet(cfg.buildIPC(true)); err != nil {
		t.Fatal(err)
	}
	if err := hubDev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hubDev.Close() })

	fwdMgr := newForwardManager(tunDev)
	t.Cleanup(func() { fwdMgr.CloseAll() })

	app := &HubApp{
		store:         store,
		dev:           hubDev,
		tunDev:        tunDev,
		fwdMgr:        fwdMgr,
		reservedPorts: map[int]string{wgPort: "wg"},
	}

	ts := httptest.NewServer(app.webHandler("admin", "secret123"))
	t.Cleanup(ts.Close)

	doReq := func(method, path string, body any, auth bool) *http.Response {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, ts.URL+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth {
			req.SetBasicAuth("admin", "secret123")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1) Basic Auth protection check
	resp := doReq("GET", "/api/overview", nil, false)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", resp.StatusCode)
	}

	// 2) Overview confirms /29 has 5 usable client IPs (.2..6)
	resp = doReq("GET", "/api/overview", nil, true)
	var ov OverviewResponse
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ov.Subnet.TotalUsable != 5 || ov.Subnet.AvailableCount != 5 {
		t.Fatalf("expected /29 capacity 5/5, got %+v", ov.Subnet)
	}

	// 3) Create 2 clients via WebUI API (laptop=.2, mikrotik=.3) -> hot-applied to live wireguard-go!
	resp = doReq("POST", "/api/clients", map[string]any{"name": "laptop", "count": 1}, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create laptop status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = doReq("POST", "/api/clients", map[string]any{"name": "mikrotik", "ip": "172.31.255.3", "count": 1}, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create mikrotik status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4) Batch-create 3 more clients (fills remaining .4, .5, .6) and confirm 6th is rejected!
	resp = doReq("POST", "/api/clients", map[string]any{"name": "node", "count": 3}, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("batch create status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = doReq("POST", "/api/clients", map[string]any{"name": "overflow", "count": 1}, true)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when subnet full, got %d", resp.StatusCode)
	}

	// Verify rendered .conf for laptop contains split-tunnel AllowedIPs = 172.31.255.0/29
	snap := store.Snapshot()
	laptop := snap.Clients[0]
	mikrotik := snap.Clients[1]

	resp = doReq("GET", "/api/clients/"+laptop.ID+"/config", nil, true)
	confBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	confText := string(confBytes)
	if !strings.Contains(confText, "Address = 172.31.255.2/29") ||
		!strings.Contains(confText, "AllowedIPs = 172.31.255.0/29") ||
		!strings.Contains(confText, fmt.Sprintf("Endpoint = 172.241.7.165:%d", wgPort)) {
		t.Fatalf("unexpected generated client conf:\n%s", confText)
	}

	// Verify QR code endpoint requires auth and returns valid PNG image
	resp = doReq("GET", "/api/clients/"+laptop.ID+"/qr", nil, false)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on QR without auth, got %d", resp.StatusCode)
	}
	resp = doReq("GET", "/api/clients/"+laptop.ID+"/qr", nil, true)
	qrBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("unexpected QR response: status=%d content-type=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	if len(qrBytes) < 100 || !bytes.HasPrefix(qrBytes, pngMagic) {
		t.Fatalf("invalid PNG QR payload: len=%d", len(qrBytes))
	}

	// 5) Bring up 2 real WireGuard clients (laptop=.2, mikrotik=.3) and test L3 peer-to-peer PING + TCP!
	_, c1Net := startTestClient(t, laptop.IP, laptop.PrivateKey, snap.Server.PublicKey, wgPort, snap.Server.Subnet)
	_, c2Net := startTestClient(t, mikrotik.IP, mikrotik.PrivateKey, snap.Server.PublicKey, wgPort, snap.Server.Subnet)

	// Ping server
	sendPing(t, c1Net, "172.31.255.1", 0x1001)
	sendPing(t, c2Net, "172.31.255.1", 0x1002)

	// Bidirectional peer-to-peer ping!
	sendPing(t, c1Net, "172.31.255.3", 0x2001)
	sendPing(t, c2Net, "172.31.255.2", 0x2002)

	// 6) Per-client custom TCP port forward via WebUI API (simulating MikroTik 172.31.255.3:8291)
	wbLn, err := c2Net.ListenTCP(&net.TCPAddr{IP: net.ParseIP("172.31.255.3"), Port: 8291})
	if err != nil {
		t.Fatalf("mikrotik ListenTCP 8291: %v", err)
	}
	defer wbLn.Close()
	go func() {
		for {
			c, err := wbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "mikrotik-winbox-ok")
			}(c)
		}
	}()

	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	customPubPort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()

	resp = doReq("POST", "/api/forwards", map[string]any{
		"client_id":   mikrotik.ID,
		"listen_port": customPubPort,
		"target_port": 8291,
		"label":       "MikroTik Winbox",
		"enabled":     true,
	}, true)
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("add forward status=%d body=%s", resp.StatusCode, string(b))
	}
	var fwdResp struct {
		Forward ForwardRule `json:"forward"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&fwdResp)
	resp.Body.Close()

	// Connect without VPN to customPubPort -> reaches 172.31.255.3:8291!
	fc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", customPubPort), 5*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded port %d: %v", customPubPort, err)
	}
	_ = fc.SetDeadline(time.Now().Add(5 * time.Second))
	fBody, _ := io.ReadAll(fc)
	_ = fc.Close()
	if string(fBody) != "mikrotik-winbox-ok" {
		t.Fatalf("unexpected forwarded payload: %q", string(fBody))
	}

	// Toggle forward OFF via WebUI API -> port closes immediately!
	resp = doReq("POST", "/api/forwards/"+fwdResp.Forward.ID+"/toggle", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("toggle forward off status=%d", resp.StatusCode)
	}
	resp.Body.Close()
	if fc2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", customPubPort), 1*time.Second); err == nil {
		_ = fc2.Close()
		t.Fatalf("expected port %d closed after disable", customPubPort)
	}

	// 7) Delete a client -> frees IP back into subnet pool!
	resp = doReq("DELETE", "/api/clients/"+snap.Clients[4].ID, nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete client status=%d", resp.StatusCode)
	}
	resp.Body.Close()
	if store.SubnetStats().AvailableCount != 1 {
		t.Fatalf("expected 1 available IP after deleting 1 client, got %d", store.SubnetStats().AvailableCount)
	}

	// 8) Verify local server 172.31.255.1:<port> -> 127.0.0.1:<port> forwarding
	localSrv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localSrv.Close()
	localPort := localSrv.Addr().(*net.TCPAddr).Port
	go func() {
		c, err := localSrv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "server-local-ok")
	}()
	sc, err := c1Net.Dial("tcp", fmt.Sprintf("172.31.255.1:%d", localPort))
	if err != nil {
		t.Fatalf("dial 172.31.255.1:%d: %v", localPort, err)
	}
	_ = sc.SetDeadline(time.Now().Add(5 * time.Second))
	sBody, _ := io.ReadAll(sc)
	_ = sc.Close()
	if string(sBody) != "server-local-ok" {
		t.Fatalf("unexpected 172.31.255.1 response: %q", string(sBody))
	}

	// 9) Verify peer-to-peer TCP preserves real source IP (NO SNAT)
	p2pLn, err := c2Net.ListenTCP(&net.TCPAddr{IP: net.ParseIP("172.31.255.3"), Port: 9100})
	if err != nil {
		t.Fatal(err)
	}
	defer p2pLn.Close()
	seenCh := make(chan string, 1)
	go func() {
		c, err := p2pLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		seenCh <- host
		_, _ = io.WriteString(c, "p2p-ok")
	}()
	p2pConn, err := c1Net.Dial("tcp", "172.31.255.3:9100")
	if err != nil {
		t.Fatalf("p2p TCP dial: %v", err)
	}
	_ = p2pConn.SetDeadline(time.Now().Add(5 * time.Second))
	p2pBody, _ := io.ReadAll(p2pConn)
	_ = p2pConn.Close()
	if string(p2pBody) != "p2p-ok" {
		t.Fatalf("unexpected p2p body: %q", string(p2pBody))
	}
	if got := <-seenCh; got != "172.31.255.2" {
		t.Fatalf("expected peer-to-peer real src IP 172.31.255.2 (no SNAT), got %s", got)
	}

	// 10) Verify opt-in Egress (0.0.0.0/0): blocked by default, works for TCP & UDP/DNS when enabled!
	if !isBlockedEgressDestination(netip.MustParseAddr("127.0.0.1")) ||
		!isBlockedEgressDestination(netip.MustParseAddr("169.254.169.254")) ||
		!isBlockedEgressDestination(netip.MustParseAddr("224.0.0.1")) {
		t.Fatal("expected loopback/link-local/multicast to be blocked by egress guardrail")
	}

	// Find a non-loopback local IPv4 address on this host so gVisor does not drop packets as loopback martians.
	var nonLoopbackIP string
	if c, err := net.Dial("udp4", "8.8.8.8:80"); err == nil {
		nonLoopbackIP = c.LocalAddr().(*net.UDPAddr).IP.String()
		_ = c.Close()
	}
	if nonLoopbackIP == "" || strings.HasPrefix(nonLoopbackIP, "127.") {
		t.Skip("no non-loopback IPv4 interface available for egress mock servers")
	}

	// Create a full-tunnel client (.6 is now free) and check its generated .conf
	resp = doReq("POST", "/api/clients", map[string]any{
		"name":        "egress-client",
		"count":       1,
		"full_tunnel": true,
	}, true)
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("create egress-client status=%d body=%s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	snap2 := store.Snapshot()
	egCli := snap2.Clients[len(snap2.Clients)-1]
	resp = doReq("GET", "/api/clients/"+egCli.ID+"/config", nil, true)
	egConfBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	egConf := string(egConfBytes)
	if !strings.Contains(egConf, "AllowedIPs = 0.0.0.0/0") || !strings.Contains(egConf, "DNS = 1.1.1.1, 8.8.8.8") {
		t.Fatalf("expected full-tunnel AllowedIPs=0.0.0.0/0 and DNS in config:\n%s", egConf)
	}

	// Spin up TCP + UDP echo servers on nonLoopbackIP to simulate external internet TCP & UDP/DNS targets
	extTCP, err := net.Listen("tcp", net.JoinHostPort(nonLoopbackIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer extTCP.Close()
	extTCPAddr := extTCP.Addr().String()
	go func() {
		for {
			c, err := extTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "egress-tcp-ok")
			}(c)
		}
	}()

	extUDP, err := net.ListenPacket("udp4", net.JoinHostPort(nonLoopbackIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer extUDP.Close()
	extUDPAddr := extUDP.LocalAddr().String()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := extUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = extUDP.WriteTo(append([]byte("dns-reply:"), buf[:n]...), addr)
		}
	}()

	// Bring up full-tunnel WireGuard client (AllowedIPs = 0.0.0.0/0)
	_, egNet := startTestClient(t, egCli.IP, egCli.PrivateKey, snap2.Server.PublicKey, wgPort, "0.0.0.0/0")
	sendPing(t, egNet, "172.31.255.1", 0x3001)

	// 10a) With egress disabled (default), TCP dial to external target must FAIL (blocked/timeout)!
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	cFail, err := egNet.DialContext(dialCtx, "tcp", extTCPAddr)
	dialCancel()
	if err == nil {
		_ = cFail.Close()
		t.Fatalf("expected egress TCP dial to fail when egress.enabled=false")
	}

	// 10b) Enable egress live via WebUI Settings API
	resp = doReq("POST", "/api/settings", map[string]any{
		"egress_enabled": true,
		"egress_bind_ip": "142.0.198.228", // verifies safe fallback when non-local NAT IP is configured
	}, true)
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("enable egress status=%d body=%s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	// 10c) TCP egress now succeeds!
	egTCPConn, err := egNet.Dial("tcp", extTCPAddr)
	if err != nil {
		t.Fatalf("egress TCP dial failed: %v", err)
	}
	_ = egTCPConn.SetDeadline(time.Now().Add(5 * time.Second))
	egTCPBody, err := io.ReadAll(egTCPConn)
	_ = egTCPConn.Close()
	if err != nil || string(egTCPBody) != "egress-tcp-ok" {
		t.Fatalf("unexpected egress TCP response: body=%q err=%v", string(egTCPBody), err)
	}

	// 10d) UDP (DNS-style) egress now succeeds!
	egUDPConn, err := egNet.Dial("udp", extUDPAddr)
	if err != nil {
		t.Fatalf("egress UDP dial failed: %v", err)
	}
	_ = egUDPConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := egUDPConn.Write([]byte("query-example")); err != nil {
		t.Fatalf("egress UDP write: %v", err)
	}
	uBuf := make([]byte, 128)
	uN, err := egUDPConn.Read(uBuf)
	_ = egUDPConn.Close()
	if err != nil || string(uBuf[:uN]) != "dns-reply:query-example" {
		t.Fatalf("unexpected egress UDP response: body=%q err=%v", string(uBuf[:uN]), err)
	}

	// 10e) Hairpin ping still works with egress enabled!
	sendPing(t, egNet, "172.31.255.2", 0x3002)
	sendPing(t, c1Net, egCli.IP, 0x3003)
}
