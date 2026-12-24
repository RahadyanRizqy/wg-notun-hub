package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultMTU = 1420
	nicID      = tcpip.NICID(1)
)

type ParsedConfig struct {
	Tag        string
	ServerIPv4 netip.Addr
	LANv4      netip.Prefix
	ServerIPv6 netip.Addr
	LANv6      netip.Prefix
	PrivateHex string
	ListenPort int
	MTU        int
	Peers      []ParsedPeer
	Egress     EgressConfig
}

type ParsedPeer struct {
	PublicKeyB64 string
	PublicHex    string
	PSKHex       string
	Endpoint     string
	AllowedIPs   []netip.Prefix
	Keepalive    int
}

func (c *ParsedConfig) buildIPC(replacePeers bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.PrivateHex)
	fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	if replacePeers {
		b.WriteString("replace_peers=true\n")
	}
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicHex)
		if p.PSKHex != "" {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PSKHex)
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		for _, aip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", aip.String())
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
	}
	return b.String()
}

// hairpinTUN implements wireguard-go's tun.Device completely in userspace:
// - Packets destined for another client in the WireGuard LAN subnet are routed
//   directly back into wireguard-go at Layer 3 (preserving original src/dst IPs,
//   decrementing TTL, supporting ICMP ping/TCP/UDP/all IP protocols).
// - Packets destined for the server's own WireGuard IP (e.g. 172.31.255.1) are
//   delivered to an embedded gVisor netstack (answering ICMP ping natively and
//   forwarding TCP/UDP to 127.0.0.1:<port>).
type hairpinTUN struct {
	name      string
	mtu       int
	serverV4  netip.Addr
	lanV4     netip.Prefix
	bcastV4   netip.Addr
	serverV6  netip.Addr
	lanV6     netip.Prefix
	stack     *stack.Stack
	linkEP    *channel.Endpoint
	outbound  chan []byte
	events    chan tun.Event
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	verbose   bool

	// Opt-in userspace egress (0.0.0.0/0 -> host outbound IPv4)
	egressEnabled     atomic.Bool
	egressMu          sync.RWMutex
	egressBindIP      net.IP
	egressIdleTimeout time.Duration
	egressSem         chan struct{}
	egressActive      atomic.Int64
}

func resolveLocalBindIP(bindIPStr string) net.IP {
	bindIPStr = strings.TrimSpace(bindIPStr)
	if bindIPStr == "" {
		return nil
	}
	ip := net.ParseIP(bindIPStr)
	if ip == nil {
		log.Printf("[egress] invalid bind_ip %q; using automatic default route", bindIPStr)
		return nil
	}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.Equal(ip) {
				log.Printf("[egress] binding outbound sockets explicitly to local interface IP %s", ip)
				return ip
			}
		}
	}
	log.Printf("[egress] bind_ip %s is not assigned to a local container interface (NAT host); using automatic default route", ip)
	return nil
}

func isBlockedEgressDestination(dst netip.Addr) bool {
	if !dst.IsValid() || !dst.Is4() {
		return true
	}
	if dst.IsUnspecified() || dst.IsLoopback() || dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	if dst.IsLinkLocalUnicast() || dst.IsLinkLocalMulticast() {
		return true
	}
	return false
}

func (h *hairpinTUN) ConfigureEgress(cfg EgressConfig) {
	h.egressEnabled.Store(cfg.Enabled)
	h.egressMu.Lock()
	h.egressBindIP = resolveLocalBindIP(cfg.BindIP)
	idle := cfg.IdleTimeoutSec
	if idle <= 0 {
		idle = 60
	}
	h.egressIdleTimeout = time.Duration(idle) * time.Second
	h.egressMu.Unlock()
	log.Printf("[egress] configured: enabled=%v bind_ip=%q max_conns=%d idle=%ds",
		cfg.Enabled, cfg.BindIP, cap(h.egressSem), idle)
}

func (h *hairpinTUN) getEgressDialConfig() (net.IP, time.Duration) {
	h.egressMu.RLock()
	defer h.egressMu.RUnlock()
	return h.egressBindIP, h.egressIdleTimeout
}

func (h *hairpinTUN) EgressActiveConns() int64 {
	return h.egressActive.Load()
}

func broadcastIPv4(pfx netip.Prefix) netip.Addr {
	if !pfx.IsValid() || !pfx.Addr().Is4() {
		return netip.Addr{}
	}
	a := pfx.Masked().Addr().As4()
	hostBits := 32 - pfx.Bits()
	if hostBits <= 0 {
		return netip.AddrFrom4(a)
	}
	v := binary.BigEndian.Uint32(a[:])
	mask := uint32((uint64(1) << uint(hostBits)) - 1)
	v |= mask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], v)
	return netip.AddrFrom4(out)
}

func newHairpinTUN(cfg *ParsedConfig, verbose bool) (*hairpinTUN, error) {
	ctx, cancel := context.WithCancel(context.Background())

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	linkEP := channel.New(512, uint32(cfg.MTU), "")
	if gErr := s.CreateNIC(nicID, linkEP); gErr != nil {
		cancel()
		return nil, fmt.Errorf("create gvisor NIC: %s", gErr)
	}

	var routes []tcpip.Route
	if cfg.ServerIPv4.IsValid() {
		a4 := cfg.ServerIPv4.As4()
		protoAddr := tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom4(a4),
				PrefixLen: cfg.LANv4.Bits(),
			},
		}
		if gErr := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); gErr != nil {
			cancel()
			return nil, fmt.Errorf("add IPv4 address: %s", gErr)
		}
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	}
	if cfg.ServerIPv6.IsValid() {
		a6 := cfg.ServerIPv6.As16()
		protoAddr := tcpip.ProtocolAddress{
			Protocol: ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom16(a6),
				PrefixLen: cfg.LANv6.Bits(),
			},
		}
		if gErr := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); gErr != nil {
			cancel()
			return nil, fmt.Errorf("add IPv6 address: %s", gErr)
		}
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	s.SetRouteTable(routes)
	if gErr := s.SetPromiscuousMode(nicID, true); gErr != nil {
		cancel()
		return nil, fmt.Errorf("enable promiscuous mode: %s", gErr)
	}
	if gErr := s.SetSpoofing(nicID, true); gErr != nil {
		cancel()
		return nil, fmt.Errorf("enable spoofing: %s", gErr)
	}

	maxConns := cfg.Egress.MaxConns
	if maxConns <= 0 {
		maxConns = 512
	}
	idleSec := cfg.Egress.IdleTimeoutSec
	if idleSec <= 0 {
		idleSec = 60
	}

	h := &hairpinTUN{
		name:              cfg.Tag,
		mtu:               cfg.MTU,
		serverV4:          cfg.ServerIPv4,
		lanV4:             cfg.LANv4,
		bcastV4:           broadcastIPv4(cfg.LANv4),
		serverV6:          cfg.ServerIPv6,
		lanV6:             cfg.LANv6,
		stack:             s,
		linkEP:            linkEP,
		outbound:          make(chan []byte, 4096),
		events:            make(chan tun.Event, 4),
		ctx:               ctx,
		cancel:            cancel,
		verbose:           verbose,
		egressIdleTimeout: time.Duration(idleSec) * time.Second,
		egressSem:         make(chan struct{}, maxConns),
	}
	h.ConfigureEgress(cfg.Egress)

	// Forward TCP connections:
	// - dst == serverIP (e.g. 172.31.255.1) -> local 127.0.0.1:<port>
	// - dst outside LAN (when egress enabled) -> host outbound TCP to dst:<port>
	tcpFwd := tcp.NewForwarder(s, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			r.Complete(true)
			return
		}
		isServerLocal := (h.serverV4.IsValid() && dstIP == h.serverV4) || (h.serverV6.IsValid() && dstIP == h.serverV6)
		if !isServerLocal {
			if !h.egressEnabled.Load() || isBlockedEgressDestination(dstIP) {
				r.Complete(true)
				return
			}
			select {
			case h.egressSem <- struct{}{}:
			default:
				r.Complete(true)
				return
			}
		}
		var wq waiter.Queue
		ep, gErr := r.CreateEndpoint(&wq)
		if gErr != nil {
			if !isServerLocal {
				<-h.egressSem
			}
			r.Complete(true)
			return
		}
		r.Complete(false)
		clientConn := gonet.NewTCPConn(&wq, ep)
		if isServerLocal {
			go proxyLocalTCP(clientConn, id.LocalPort)
		} else {
			target := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(id.LocalPort)))
			go h.proxyEgressTCP(clientConn, target)
		}
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// Forward UDP datagrams:
	// - dst == serverIP -> local 127.0.0.1:<port>
	// - dst outside LAN (when egress enabled, incl. DNS :53) -> host outbound UDP to dst:<port>
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		id := r.ID()
		dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
		if !ok {
			return
		}
		isServerLocal := (h.serverV4.IsValid() && dstIP == h.serverV4) || (h.serverV6.IsValid() && dstIP == h.serverV6)
		if !isServerLocal {
			if !h.egressEnabled.Load() || isBlockedEgressDestination(dstIP) {
				return
			}
			select {
			case h.egressSem <- struct{}{}:
			default:
				return
			}
		}
		var wq waiter.Queue
		ep, gErr := r.CreateEndpoint(&wq)
		if gErr != nil {
			if !isServerLocal {
				<-h.egressSem
			}
			return
		}
		clientConn := gonet.NewUDPConn(&wq, ep)
		if isServerLocal {
			go proxyLocalUDP(clientConn, id.LocalPort)
		} else {
			target := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(id.LocalPort)))
			go h.proxyEgressUDP(clientConn, target, id.LocalPort == 53)
		}
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	go h.pumpStackOutbound()
	h.events <- tun.EventUp
	return h, nil
}

func (h *hairpinTUN) proxyEgressTCP(src net.Conn, target string) {
	h.egressActive.Add(1)
	defer func() {
		h.egressActive.Add(-1)
		<-h.egressSem
		_ = src.Close()
	}()

	bindIP, idleTimeout := h.getEgressDialConfig()
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if bindIP != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: bindIP}
	}
	dst, err := dialer.DialContext(h.ctx, "tcp", target)
	if err != nil {
		if h.verbose {
			log.Printf("[egress] TCP dial %s failed: %v", target, err)
		}
		return
	}
	defer dst.Close()

	if idleTimeout <= 0 {
		idleTimeout = 60 * time.Second
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			_ = dst.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := dst.Read(buf)
			if n > 0 {
				_ = src.SetWriteDeadline(time.Now().Add(idleTimeout))
				if _, wErr := src.Write(buf[:n]); wErr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := src.(*gonet.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (h *hairpinTUN) proxyEgressUDP(src net.Conn, target string, isDNS bool) {
	h.egressActive.Add(1)
	defer func() {
		h.egressActive.Add(-1)
		<-h.egressSem
		_ = src.Close()
	}()

	bindIP, idleTimeout := h.getEgressDialConfig()
	if isDNS {
		idleTimeout = 15 * time.Second
	} else if idleTimeout <= 0 {
		idleTimeout = 60 * time.Second
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	if bindIP != nil {
		dialer.LocalAddr = &net.UDPAddr{IP: bindIP}
	}
	dst, err := dialer.DialContext(h.ctx, "udp", target)
	if err != nil {
		if h.verbose {
			log.Printf("[egress] UDP dial %s failed: %v", target, err)
		}
		return
	}
	defer dst.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = dst.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := dst.Read(buf)
			if err != nil {
				return
			}
			if _, err := src.Write(buf[:n]); err != nil {
				return
			}
			if isDNS {
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := src.Read(buf)
		if err != nil {
			break
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			break
		}
		if isDNS {
			break
		}
	}
	<-done
}

func proxyLocalTCP(src net.Conn, port uint16) {
	defer src.Close()
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	dst, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer dst.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(src, dst)
		if tc, ok := src.(*gonet.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func proxyLocalUDP(src net.Conn, port uint16) {
	defer src.Close()
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	dst, err := net.DialTimeout("udp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer dst.Close()

	const idleTimeout = 60 * time.Second
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = dst.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := dst.Read(buf)
			if err != nil {
				return
			}
			if _, err := src.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := src.Read(buf)
		if err != nil {
			break
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			break
		}
	}
	_ = dst.Close()
	<-done
}

func (h *hairpinTUN) pumpStackOutbound() {
	for {
		pkt := h.linkEP.ReadContext(h.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := make([]byte, view.Size())
		_, _ = view.Read(data)
		view.Release()
		pkt.DecRef()
		h.enqueueOutbound(data)
	}
}

func (h *hairpinTUN) enqueueOutbound(pkt []byte) {
	select {
	case h.outbound <- pkt:
	default:
	}
}

func (h *hairpinTUN) File() *os.File          { return nil }
func (h *hairpinTUN) Name() (string, error)   { return h.name, nil }
func (h *hairpinTUN) MTU() (int, error)       { return h.mtu, nil }
func (h *hairpinTUN) Events() <-chan tun.Event { return h.events }
func (h *hairpinTUN) BatchSize() int          { return 64 }

// DialTCP dials a TCP target inside the WireGuard LAN (e.g. 172.31.255.3:8291)
// using the embedded gVisor netstack originating from the server's WireGuard IP.
func (h *hairpinTUN) DialTCP(ctx context.Context, target string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", target, err)
	}
	var proto tcpip.NetworkProtocolNumber
	var addr tcpip.Address
	if ap.Addr().Is4() {
		proto = ipv4.ProtocolNumber
		a4 := ap.Addr().As4()
		addr = tcpip.AddrFrom4(a4)
	} else {
		proto = ipv6.ProtocolNumber
		a16 := ap.Addr().As16()
		addr = tcpip.AddrFrom16(a16)
	}
	return gonet.DialContextTCP(ctx, h.stack, tcpip.FullAddress{
		NIC:  nicID,
		Addr: addr,
		Port: ap.Port(),
	}, proto)
}

func (h *hairpinTUN) Close() error {
	h.closeOnce.Do(func() {
		h.cancel()
		h.linkEP.Close()
		h.stack.Close()
		close(h.events)
	})
	return nil
}

func (h *hairpinTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-h.ctx.Done():
		return 0, os.ErrClosed
	case pkt := <-h.outbound:
		n := 0
		if len(pkt) <= len(bufs[0])-offset {
			copy(bufs[0][offset:], pkt)
			sizes[0] = len(pkt)
			n = 1
		}
		for n < len(bufs) {
			select {
			case next := <-h.outbound:
				if len(next) <= len(bufs[n])-offset {
					copy(bufs[n][offset:], next)
					sizes[n] = len(next)
					n++
				}
			default:
				return n, nil
			}
		}
		return n, nil
	}
}

func (h *hairpinTUN) Write(bufs [][]byte, offset int) (int, error) {
	written := 0
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		pkt := b[offset:]
		if len(pkt) == 0 {
			continue
		}
		switch pkt[0] >> 4 {
		case 4:
			h.handleIPv4(pkt)
			written++
		case 6:
			h.handleIPv6(pkt)
			written++
		}
	}
	return written, nil
}

func (h *hairpinTUN) handleIPv4(pkt []byte) {
	if len(pkt) < header.IPv4MinimumSize {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < header.IPv4MinimumSize || ihl > len(pkt) {
		return
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return
	}
	pkt = pkt[:totalLen]

	src := netip.AddrFrom4([4]byte(pkt[12:16]))
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))

	// 1) Traffic destined for the server's own WireGuard IP -> embedded gVisor netstack.
	if h.serverV4.IsValid() && dst == h.serverV4 {
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pkt),
		})
		h.linkEP.InjectInbound(ipv4.ProtocolNumber, pb)
		pb.DecRef()
		return
	}

	// 2) Peer-to-peer traffic inside the WireGuard LAN subnet -> direct L3 hairpin forwarding.
	if h.lanV4.IsValid() && h.lanV4.Contains(dst) && dst != h.lanV4.Addr() && dst != h.bcastV4 {
		ttl := pkt[8]
		if ttl <= 1 {
			if h.serverV4.IsValid() {
				if reply := buildICMPv4TimeExceeded(h.serverV4, src, pkt, ihl); reply != nil {
					h.enqueueOutbound(reply)
				}
			}
			return
		}
		fwd := make([]byte, len(pkt))
		copy(fwd, pkt)
		fwd[8] = ttl - 1
		fwd[10] = 0
		fwd[11] = 0
		binary.BigEndian.PutUint16(fwd[10:12], ipChecksum(fwd[:ihl]))

		if h.verbose {
			log.Printf("[hairpin] IPv4 proto=%d %s -> %s len=%d ttl=%d", fwd[9], src, dst, len(fwd), fwd[8])
		}
		h.enqueueOutbound(fwd)
		return
	}

	// 3) Opt-in userspace egress (0.0.0.0/0): only TCP (6) and UDP (17) to non-blocked destinations.
	if h.egressEnabled.Load() && !isBlockedEgressDestination(dst) {
		proto := pkt[9]
		if proto == 6 || proto == 17 {
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(pkt),
			})
			h.linkEP.InjectInbound(ipv4.ProtocolNumber, pb)
			pb.DecRef()
		}
	}
}

func (h *hairpinTUN) handleIPv6(pkt []byte) {
	if len(pkt) < header.IPv6MinimumSize {
		return
	}
	dst := netip.AddrFrom16([16]byte(pkt[24:40]))
	if h.serverV6.IsValid() && dst == h.serverV6 {
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pkt),
		})
		h.linkEP.InjectInbound(ipv6.ProtocolNumber, pb)
		pb.DecRef()
		return
	}
	if h.lanV6.IsValid() && h.lanV6.Contains(dst) {
		hopLimit := pkt[7]
		if hopLimit <= 1 {
			return
		}
		fwd := make([]byte, len(pkt))
		copy(fwd, pkt)
		fwd[7] = hopLimit - 1
		h.enqueueOutbound(fwd)
	}
}

func ipChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildICMPv4TimeExceeded(serverIP, origSrc netip.Addr, origPkt []byte, origIHL int) []byte {
	quoteLen := origIHL + 8
	if quoteLen > len(origPkt) {
		quoteLen = len(origPkt)
	}
	icmpLen := 8 + quoteLen
	totalLen := 20 + icmpLen
	out := make([]byte, totalLen)

	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	out[8] = 64
	out[9] = 1
	s4 := serverIP.As4()
	d4 := origSrc.As4()
	copy(out[12:16], s4[:])
	copy(out[16:20], d4[:])
	binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))

	out[20] = 11
	out[21] = 0
	copy(out[28:], origPkt[:quoteLen])
	binary.BigEndian.PutUint16(out[22:24], ipChecksum(out[20:]))
	return out
}

// -----------------------------------------------------------------------------
// Dynamic TCP Port Forward Manager (Host Port -> WireGuard Peer:Port)
// -----------------------------------------------------------------------------
type forwardEntry struct {
	listenAddr string
	targetAddr string
	ln         net.Listener
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	closed     bool
}

func (fe *forwardEntry) addConn(c net.Conn) bool {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.closed {
		return false
	}
	fe.conns[c] = struct{}{}
	return true
}

func (fe *forwardEntry) delConn(c net.Conn) {
	fe.mu.Lock()
	delete(fe.conns, c)
	fe.mu.Unlock()
}

func (fe *forwardEntry) closeAll() {
	fe.mu.Lock()
	fe.closed = true
	conns := make([]net.Conn, 0, len(fe.conns))
	for c := range fe.conns {
		conns = append(conns, c)
	}
	fe.conns = make(map[net.Conn]struct{})
	fe.mu.Unlock()

	_ = fe.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

type forwardManager struct {
	tun      *hairpinTUN
	mu       sync.Mutex
	forwards map[string]*forwardEntry
}

func newForwardManager(t *hairpinTUN) *forwardManager {
	return &forwardManager{
		tun:      t,
		forwards: make(map[string]*forwardEntry),
	}
}

func (fm *forwardManager) Enable(listenAddr, targetAddr string) (string, error) {
	if _, err := netip.ParseAddrPort(targetAddr); err != nil {
		return "", fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if existing, ok := fm.forwards[listenAddr]; ok {
		if existing.targetAddr == targetAddr {
			return fmt.Sprintf("already enabled: %s -> %s", listenAddr, targetAddr), nil
		}
		existing.closeAll()
		delete(fm.forwards, listenAddr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	fe := &forwardEntry{
		listenAddr: listenAddr,
		targetAddr: targetAddr,
		ln:         ln,
		conns:      make(map[net.Conn]struct{}),
	}
	fm.forwards[listenAddr] = fe
	go fm.acceptLoop(fe)
	log.Printf("[forward] enabled TCP %s -> %s", listenAddr, targetAddr)
	return fmt.Sprintf("enabled: %s -> %s", listenAddr, targetAddr), nil
}

func (fm *forwardManager) Disable(listenAddr string) (string, error) {
	fm.mu.Lock()
	fe, ok := fm.forwards[listenAddr]
	if ok {
		delete(fm.forwards, listenAddr)
	}
	fm.mu.Unlock()
	if !ok {
		return fmt.Sprintf("already disabled: %s", listenAddr), nil
	}
	fe.closeAll()
	log.Printf("[forward] disabled TCP %s -> %s", fe.listenAddr, fe.targetAddr)
	return fmt.Sprintf("disabled: %s -> %s", fe.listenAddr, fe.targetAddr), nil
}

func (fm *forwardManager) IsActive(listenAddr string) bool {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	_, ok := fm.forwards[listenAddr]
	return ok
}

func (fm *forwardManager) List() []string {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	out := make([]string, 0, len(fm.forwards))
	for _, fe := range fm.forwards {
		out = append(out, fmt.Sprintf("%s -> %s", fe.listenAddr, fe.targetAddr))
	}
	return out
}

func (fm *forwardManager) CloseAll() {
	fm.mu.Lock()
	entries := make([]*forwardEntry, 0, len(fm.forwards))
	for k, fe := range fm.forwards {
		entries = append(entries, fe)
		delete(fm.forwards, k)
	}
	fm.mu.Unlock()
	for _, fe := range entries {
		fe.closeAll()
	}
}

func (fm *forwardManager) acceptLoop(fe *forwardEntry) {
	for {
		clientConn, err := fe.ln.Accept()
		if err != nil {
			return
		}
		if !fe.addConn(clientConn) {
			_ = clientConn.Close()
			return
		}
		go func(src net.Conn) {
			defer func() {
				fe.delConn(src)
				_ = src.Close()
			}()
			ctx, cancel := context.WithTimeout(fm.tun.ctx, 10*time.Second)
			dst, err := fm.tun.DialTCP(ctx, fe.targetAddr)
			cancel()
			if err != nil {
				log.Printf("[forward] dial %s failed: %v", fe.targetAddr, err)
				return
			}
			defer dst.Close()

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(dst, src)
				if tc, ok := dst.(*gonet.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(src, dst)
				if tc, ok := src.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			wg.Wait()
		}(clientConn)
	}
}

// -----------------------------------------------------------------------------
// HubApp: coordinates StateStore, wireguard-go Device, and forwardManager
// -----------------------------------------------------------------------------
type LivePeerStats struct {
	PublicKey        string `json:"public_key"`
	Endpoint         string `json:"endpoint"`
	LastHandshakeSec int64  `json:"last_handshake_sec"`
	HandshakeAgo     string `json:"handshake_ago"`
	Online           bool   `json:"online"`
	RxBytes          int64  `json:"rx_bytes"`
	TxBytes          int64  `json:"tx_bytes"`
}

type HubApp struct {
	store         *StateStore
	dev           *device.Device
	tunDev        *hairpinTUN
	fwdMgr        *forwardManager
	reservedPorts map[int]string
	applyMu       sync.Mutex
}

// ApplyPeers incrementally syncs peers to wireguard-go without resetting
// existing active peer handshakes (only removes peers no longer enabled).
func (a *HubApp) ApplyPeers() error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	cfg, err := a.store.ParsedConfig()
	if err != nil {
		return err
	}
	desired := make(map[string]ParsedPeer, len(cfg.Peers))
	for _, p := range cfg.Peers {
		desired[p.PublicHex] = p
	}
	existing := make(map[string]bool)
	if ipcText, err := a.dev.IpcGet(); err == nil {
		for _, line := range strings.Split(ipcText, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok && k == "public_key" {
				existing[v] = true
			}
		}
	}
	var b strings.Builder
	for pubHex := range existing {
		if _, keep := desired[pubHex]; !keep {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", pubHex)
		}
	}
	for _, p := range cfg.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicHex)
		if p.PSKHex != "" {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PSKHex)
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, aip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", aip.String())
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
	}
	if b.Len() == 0 {
		return nil
	}
	return a.dev.IpcSet(b.String())
}

func (a *HubApp) SyncForwardsFromState() {
	st := a.store.Snapshot()
	for _, f := range st.Forwards {
		if !f.Enabled {
			continue
		}
		listen := fmt.Sprintf("0.0.0.0:%d", f.ListenPort)
		target := fmt.Sprintf("%s:%d", f.ClientIP, f.TargetPort)
		if _, err := a.fwdMgr.Enable(listen, target); err != nil {
			log.Printf("[forward] auto-enable %s -> %s failed: %v", listen, target, err)
		}
	}
}

func (a *HubApp) GetLivePeers() map[string]LivePeerStats {
	out := make(map[string]LivePeerStats)
	if a.dev == nil {
		return out
	}
	ipcText, err := a.dev.IpcGet()
	if err != nil {
		return out
	}
	var cur *LivePeerStats
	now := time.Now()
	for _, line := range strings.Split(ipcText, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			if cur != nil {
				out[cur.PublicKey] = *cur
			}
			pubB64 := v
			if raw, err := hex.DecodeString(v); err == nil {
				pubB64 = base64.StdEncoding.EncodeToString(raw)
			}
			cur = &LivePeerStats{PublicKey: pubB64, HandshakeAgo: "never"}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "last_handshake_time_sec":
			if cur != nil {
				sec, _ := strconv.ParseInt(v, 10, 64)
				cur.LastHandshakeSec = sec
				if sec > 0 {
					ago := now.Sub(time.Unix(sec, 0)).Truncate(time.Second)
					if ago < 0 {
						ago = 0
					}
					cur.HandshakeAgo = ago.String() + " ago"
					cur.Online = ago <= 3*time.Minute
				}
			}
		}
	}
	if cur != nil {
		out[cur.PublicKey] = *cur
	}
	return out
}

// -----------------------------------------------------------------------------
// Unix Control Sockets (UAPI + Legacy Forward CLI Socket)
// -----------------------------------------------------------------------------
func startUAPIListener(sockPath string, dev *device.Device) (net.Listener, error) {
	if sockPath == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(c)
		}
	}()
	return ln, nil
}

func startForwardControl(sockPath string, fm *forwardManager) (net.Listener, error) {
	if sockPath == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleForwardControlConn(c, fm)
		}
	}()
	return ln, nil
}

func handleForwardControlConn(c net.Conn, fm *forwardManager) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	sc := bufio.NewScanner(c)
	if !sc.Scan() {
		return
	}
	fields := strings.Fields(sc.Text())
	if len(fields) == 0 {
		_, _ = io.WriteString(c, "ERR empty command\n")
		return
	}
	switch fields[0] {
	case "enable":
		if len(fields) != 3 {
			_, _ = io.WriteString(c, "ERR usage: enable <listen_addr> <target_addr>\n")
			return
		}
		msg, err := fm.Enable(fields[1], fields[2])
		if err != nil {
			_, _ = fmt.Fprintf(c, "ERR %v\n", err)
			return
		}
		_, _ = fmt.Fprintf(c, "OK %s\n", msg)
	case "disable":
		if len(fields) != 2 {
			_, _ = io.WriteString(c, "ERR usage: disable <listen_addr>\n")
			return
		}
		msg, err := fm.Disable(fields[1])
		if err != nil {
			_, _ = fmt.Fprintf(c, "ERR %v\n", err)
			return
		}
		_, _ = fmt.Fprintf(c, "OK %s\n", msg)
	case "list":
		items := fm.List()
		if len(items) == 0 {
			_, _ = io.WriteString(c, "OK (none)\n")
			return
		}
		_, _ = fmt.Fprintf(c, "OK %s\n", strings.Join(items, ", "))
	default:
		_, _ = fmt.Fprintf(c, "ERR unknown command %q\n", fields[0])
	}
}

func sendForwardControl(sockPath, cmd string) error {
	c, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return fmt.Errorf("connect to forward socket %s: %w", sockPath, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, cmd+"\n"); err != nil {
		return err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	resp = strings.TrimSpace(resp)
	if strings.HasPrefix(resp, "OK ") {
		fmt.Println(strings.TrimPrefix(resp, "OK "))
		return nil
	}
	if resp == "OK" {
		return nil
	}
	return errors.New(strings.TrimPrefix(resp, "ERR "))
}

func printStatus(sockPath string) error {
	c, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return fmt.Errorf("connect to UAPI socket %s: %w", sockPath, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, "get=1\n\n"); err != nil {
		return err
	}
	type peerInfo struct {
		pubHex    string
		endpoint  string
		allowed   []string
		rxBytes   int64
		txBytes   int64
		handshake int64
	}
	var listenPort string
	var peers []peerInfo
	var cur *peerInfo
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "listen_port":
			listenPort = v
		case "public_key":
			peers = append(peers, peerInfo{pubHex: v})
			cur = &peers[len(peers)-1]
		case "endpoint":
			if cur != nil {
				cur.endpoint = v
			}
		case "allowed_ip":
			if cur != nil {
				cur.allowed = append(cur.allowed, v)
			}
		case "rx_bytes":
			if cur != nil {
				cur.rxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.txBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "last_handshake_time_sec":
			if cur != nil {
				cur.handshake, _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}
	fmt.Printf("interface: wg-lan (listen_port=%s, peers=%d)\n", listenPort, len(peers))
	for _, p := range peers {
		pubB64 := p.pubHex
		if raw, err := hex.DecodeString(p.pubHex); err == nil {
			pubB64 = base64.StdEncoding.EncodeToString(raw)
		}
		hs := "never"
		if p.handshake > 0 {
			ago := time.Since(time.Unix(p.handshake, 0)).Truncate(time.Second)
			hs = fmt.Sprintf("%s ago", ago)
		}
		ep := p.endpoint
		if ep == "" {
			ep = "(waiting)"
		}
		fmt.Printf("\npeer: %s\n", pubB64)
		fmt.Printf("  endpoint:         %s\n", ep)
		fmt.Printf("  allowed ips:      %s\n", strings.Join(p.allowed, ", "))
		fmt.Printf("  latest handshake: %s\n", hs)
		fmt.Printf("  transfer:         %d B received, %d B sent\n", p.rxBytes, p.txBytes)
	}
	return nil
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	statePath := flag.String("state", "/opt/vpn/state.json", "Path to wg-hub persistent state JSON")
	configPath := flag.String("c", "/opt/vpn/config.json", "Path to synced WireGuard JSON config")
	uapiPath := flag.String("uapi", "/opt/vpn/wg-lan.sock", "Path to WireGuard UAPI Unix socket")
	fwdSockPath := flag.String("fwd-sock", "/opt/vpn/wg-fwd.sock", "Path to TCP forward control Unix socket")

	webAddr := flag.String("web", envOrDefault("WG_HUB_WEB_ADDR", "0.0.0.0:8080"), "WebUI HTTP listen address (empty to disable)")
	webUser := flag.String("web-user", envOrDefault("WG_HUB_WEB_USER", "admin"), "WebUI Basic Auth username")
	webPass := flag.String("web-pass", os.Getenv("WG_HUB_WEB_PASS"), "WebUI Basic Auth password")

	initOnly := flag.Bool("init", false, "Initialize state/config and exit")
	initSubnet := flag.String("subnet", envOrDefault("VPN_SUBNET", "172.31.255.0/24"), "Initial WireGuard IPv4 CIDR subnet")
	initServerIP := flag.String("server-ip", envOrDefault("SERVER_WG_IP", ""), "Initial server IP inside subnet (default: first host)")
	initPort := flag.Int("port", 26276, "Initial WireGuard UDP listen port")
	initPublicIP := flag.String("public-ip", envOrDefault("PUBLIC_IP", ""), "Server public IP for generated client configs")
	initFwdPorts := flag.String("fwd-ports", envOrDefault("FORWARD_PORTS", ""), "Comma-separated provider ports available for forwarding (e.g. 26279,26280)")
	egressFlag := flag.Bool("egress", false, "Enable opt-in userspace egress (0.0.0.0/0 full-tunnel TCP/UDP/DNS)")
	egressBindIP := flag.String("egress-bind-ip", envOrDefault("EGRESS_BIND_IP", ""), "Optional outbound IPv4 bind address for egress (auto-fallback in NAT containers)")
	egressMaxConns := flag.Int("egress-max-conns", 512, "Max concurrent egress TCP/UDP sessions")
	egressDNS := flag.String("egress-dns", envOrDefault("EGRESS_DNS", ""), "DNS servers written to full-tunnel client configs (default: 1.1.1.1, 8.8.8.8)")

	fwdEnable := flag.String("fwd-enable", "", "Enable TCP forward: <listen_addr>=<target_addr>")
	fwdDisable := flag.String("fwd-disable", "", "Disable TCP forward: <listen_addr>")
	fwdList := flag.Bool("fwd-list", false, "List active TCP forwards and exit")
	checkOnly := flag.Bool("check", false, "Validate state/config and exit")
	statusOnly := flag.Bool("status", false, "Query live peer status via UAPI socket and exit")
	verbose := flag.Bool("v", false, "Enable verbose WireGuard and hairpin routing logs")
	flag.Parse()

	egressFlagSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "egress" {
			egressFlagSet = true
		}
	})
	if !egressFlagSet {
		if ev := strings.ToLower(strings.TrimSpace(os.Getenv("EGRESS_ENABLED"))); ev == "1" || ev == "true" {
			*egressFlag = true
			egressFlagSet = true
		} else if ev == "0" || ev == "false" {
			*egressFlag = false
			egressFlagSet = true
		}
	}

	if *fwdEnable != "" {
		listenAddr, targetAddr, ok := strings.Cut(*fwdEnable, "=")
		if !ok || listenAddr == "" || targetAddr == "" {
			log.Fatalf("invalid -fwd-enable format (expected listen=target): %s", *fwdEnable)
		}
		if err := sendForwardControl(*fwdSockPath, fmt.Sprintf("enable %s %s", listenAddr, targetAddr)); err != nil {
			log.Fatalf("forward enable error: %v", err)
		}
		return
	}
	if *fwdDisable != "" {
		if err := sendForwardControl(*fwdSockPath, fmt.Sprintf("disable %s", *fwdDisable)); err != nil {
			log.Fatalf("forward disable error: %v", err)
		}
		return
	}
	if *fwdList {
		if err := sendForwardControl(*fwdSockPath, "list"); err != nil {
			log.Fatalf("forward list error: %v", err)
		}
		return
	}
	if *statusOnly {
		if err := printStatus(*uapiPath); err != nil {
			log.Fatalf("status error: %v", err)
		}
		return
	}

	store, err := loadOrInitState(InitOptions{
		StatePath:             *statePath,
		ConfigPath:            *configPath,
		Subnet:                *initSubnet,
		ServerIP:              *initServerIP,
		ListenPort:            *initPort,
		PublicIP:              *initPublicIP,
		AvailableForwardPorts: parsePortList(*initFwdPorts),
		EgressSet:             egressFlagSet,
		EgressEnabled:         *egressFlag,
		EgressBindIP:          *egressBindIP,
		EgressMaxConns:        *egressMaxConns,
		EgressDNS:             *egressDNS,
		ForceSync:             *initOnly,
	})
	if err != nil {
		log.Fatalf("state/config error: %v", err)
	}
	cfg, err := store.ParsedConfig()
	if err != nil {
		log.Fatalf("parse config error: %v", err)
	}
	if *initOnly || *checkOnly {
		stats := store.SubnetStats()
		fmt.Printf("OK: tag=%s server=%s subnet=%s port=%d mtu=%d clients=%d/%d egress=%v\n",
			cfg.Tag, cfg.ServerIPv4, stats.Subnet, cfg.ListenPort, cfg.MTU, stats.UsedCount, stats.TotalUsable, cfg.Egress.Enabled)
		return
	}

	tunDev, err := newHairpinTUN(cfg, *verbose)
	if err != nil {
		log.Fatalf("create userspace tun: %v", err)
	}

	logLevel := device.LogLevelError
	if *verbose {
		logLevel = device.LogLevelVerbose
	}
	wgLogger := device.NewLogger(logLevel, fmt.Sprintf("(%s) ", cfg.Tag))
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	if err := dev.IpcSet(cfg.buildIPC(true)); err != nil {
		dev.Close()
		log.Fatalf("apply WireGuard config: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		log.Fatalf("bring WireGuard up: %v", err)
	}

	uapiLn, err := startUAPIListener(*uapiPath, dev)
	if err != nil {
		log.Printf("WARNING: failed to start UAPI socket %s: %v", *uapiPath, err)
	}

	fwdMgr := newForwardManager(tunDev)
	fwdLn, err := startForwardControl(*fwdSockPath, fwdMgr)
	if err != nil {
		log.Printf("WARNING: failed to start forward control socket %s: %v", *fwdSockPath, err)
	}

	reservedPorts := map[int]string{
		cfg.ListenPort: "WireGuard UDP port",
	}
	if *webAddr != "" {
		if _, pStr, err := net.SplitHostPort(*webAddr); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil {
				reservedPorts[p] = "WebUI HTTP port"
			}
		}
	}
	if sshPortStr := os.Getenv("SERVER_PORT"); sshPortStr != "" {
		if p, err := strconv.Atoi(sshPortStr); err == nil && p > 0 {
			reservedPorts[p] = "SSH port"
		}
	}

	app := &HubApp{
		store:         store,
		dev:           dev,
		tunDev:        tunDev,
		fwdMgr:        fwdMgr,
		reservedPorts: reservedPorts,
	}
	app.SyncForwardsFromState()

	var webSrv *http.Server
	if *webAddr != "" {
		if *webPass == "" {
			log.Printf("WARNING: WebUI password is empty (-web-pass / WG_HUB_WEB_PASS); WebUI running WITHOUT authentication!")
		}
		webSrv = &http.Server{
			Addr:              *webAddr,
			Handler:           app.webHandler(*webUser, *webPass),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("WebUI listening on http://%s (auth=%v)", *webAddr, *webPass != "")
			if err := webSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("WebUI server error: %v", err)
			}
		}()
	}

	log.Printf("wg-hub started: tag=%s server=%s lan=%s listen_udp=:%d mtu=%d peers=%d uapi=%s fwd=%s",
		cfg.Tag, cfg.ServerIPv4, cfg.LANv4, cfg.ListenPort, cfg.MTU, len(cfg.Peers), *uapiPath, *fwdSockPath)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			log.Printf("received SIGHUP, reloading state...")
			reloaded, err := loadOrInitState(InitOptions{StatePath: *statePath, ConfigPath: *configPath})
			if err != nil {
				log.Printf("reload failed: %v", err)
				continue
			}
			app.store = reloaded
			app.tunDev.ConfigureEgress(reloaded.Snapshot().Server.Egress)
			if err := app.ApplyPeers(); err != nil {
				log.Printf("reload ApplyPeers failed: %v", err)
				continue
			}
			log.Printf("reloaded peers successfully")
			continue
		}
		log.Printf("received %s, shutting down...", sig)
		break
	}

	if webSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = webSrv.Shutdown(ctx)
		cancel()
	}
	fwdMgr.CloseAll()
	if fwdLn != nil {
		_ = fwdLn.Close()
		_ = os.Remove(*fwdSockPath)
	}
	if uapiLn != nil {
		_ = uapiLn.Close()
		_ = os.Remove(*uapiPath)
	}
	dev.Close()
}
