package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

type HubState struct {
	Server   ServerState   `json:"server"`
	Clients  []ClientState `json:"clients"`
	Forwards []ForwardRule `json:"forwards"`
}

type EgressConfig struct {
	Enabled        bool   `json:"enabled"`
	BindIP         string `json:"bind_ip,omitempty"`
	MaxConns       int    `json:"max_conns,omitempty"`
	IdleTimeoutSec int    `json:"idle_timeout_sec,omitempty"`
	DNS            string `json:"dns,omitempty"`
}

type ServerState struct {
	Tag                   string       `json:"tag"`
	Subnet                string       `json:"subnet"`
	ServerIP              string       `json:"server_ip"`
	ListenPort            int          `json:"listen_port"`
	MTU                   int          `json:"mtu"`
	PublicEndpoint        string       `json:"public_endpoint"`
	PrivateKey            string       `json:"private_key"`
	PublicKey             string       `json:"public_key"`
	AvailableForwardPorts []int        `json:"available_forward_ports,omitempty"`
	Egress                EgressConfig `json:"egress"`
}

type ClientState struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	IP           string `json:"ip"`
	PrivateKey   string `json:"private_key,omitempty"`
	PublicKey    string `json:"public_key"`
	PreSharedKey string `json:"pre_shared_key,omitempty"`
	Enabled      bool   `json:"enabled"`
	FullTunnel   bool   `json:"full_tunnel,omitempty"`
	Keepalive    int    `json:"keepalive"`
	CreatedAt    string `json:"created_at"`
}

type ForwardRule struct {
	ID         string `json:"id"`
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	ClientIP   string `json:"client_ip"`
	ListenPort int    `json:"listen_port"`
	TargetPort int    `json:"target_port"`
	Protocol   string `json:"protocol"`
	Label      string `json:"label"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  string `json:"created_at"`
}

type SubnetStats struct {
	Subnet             string   `json:"subnet"`
	ServerIP           string   `json:"server_ip"`
	PrefixBits         int      `json:"prefix_bits"`
	TotalUsable        uint64   `json:"total_usable"`
	UsedCount          uint64   `json:"used_count"`
	AvailableCount     uint64   `json:"available_count"`
	AvailableIPsSample []string `json:"available_ips_sample"`
}

// Legacy sing-box compatible config.json structures for import/sync.
type RootConfig struct {
	Endpoints []EndpointConfig `json:"endpoints"`
	Egress    *EgressConfig    `json:"egress,omitempty"`
}

type EndpointConfig struct {
	Type       string       `json:"type"`
	Tag        string       `json:"tag"`
	System     bool         `json:"system"`
	Address    []string     `json:"address"`
	PrivateKey string       `json:"private_key"`
	ListenPort int          `json:"listen_port"`
	MTU        int          `json:"mtu,omitempty"`
	Peers      []PeerConfig `json:"peers"`
}

type PeerConfig struct {
	Address                     string   `json:"address,omitempty"`
	Port                        int      `json:"port,omitempty"`
	PublicKey                   string   `json:"public_key"`
	PreSharedKey                string   `json:"pre_shared_key,omitempty"`
	AllowedIPs                  []string `json:"allowed_ips"`
	PersistentKeepaliveInterval int      `json:"persistent_keepalive_interval,omitempty"`
}

type StateStore struct {
	mu         sync.Mutex
	statePath  string
	configPath string
	state      HubState
}

type InitOptions struct {
	StatePath             string
	ConfigPath            string
	Tag                   string
	Subnet                string
	ServerIP              string
	ListenPort            int
	MTU                   int
	PublicIP              string
	AvailableForwardPorts []int
	EgressSet             bool
	EgressEnabled         bool
	EgressBindIP          string
	EgressMaxConns        int
	EgressDNS             string
	ForceSync             bool
}

func generateWGKeypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

func publicKeyFromPrivate(privB64 string) (string, error) {
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil || len(privBytes) != 32 {
		return "", errors.New("invalid 32-byte base64 WireGuard private key")
	}
	pub, err := curve25519.X25519(privBytes, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

func randomID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func ipv4ToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func subnetHostRange(pfx netip.Prefix) (firstHost, lastHost uint32, err error) {
	if !pfx.IsValid() || !pfx.Addr().Is4() {
		return 0, 0, fmt.Errorf("subnet %q must be a valid IPv4 CIDR", pfx)
	}
	bits := pfx.Bits()
	if bits < 16 || bits > 30 {
		return 0, 0, fmt.Errorf("subnet prefix /%d out of supported range (/16 to /30)", bits)
	}
	netAddr := ipv4ToUint32(pfx.Masked().Addr())
	hostCount := uint64(1) << uint(32-bits)
	bcast := netAddr + uint32(hostCount-1)
	return netAddr + 1, bcast - 1, nil
}

func parsePortList(raw string) []int {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[int]bool)
	var out []int
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	}) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(a))
			end, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 == nil && err2 == nil && start >= 1 && end <= 65535 && start <= end && end-start <= 256 {
				for p := start; p <= end; p++ {
					if !seen[p] {
						seen[p] = true
						out = append(out, p)
					}
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err == nil && p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func resolveServerIP(pfx netip.Prefix, raw string) (netip.Addr, error) {
	firstHost, lastHost, err := subnetHostRange(pfx)
	if err != nil {
		return netip.Addr{}, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return uint32ToIPv4(firstHost), nil
	}
	var parsed netip.Addr
	if strings.HasPrefix(raw, ".") {
		offset, err := strconv.ParseUint(strings.TrimPrefix(raw, "."), 10, 32)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("invalid server_ip suffix %q", raw)
		}
		netAddr := ipv4ToUint32(pfx.Masked().Addr())
		parsed = uint32ToIPv4(netAddr + uint32(offset))
	} else {
		parsed, err = netip.ParseAddr(raw)
		if err != nil || !parsed.Is4() {
			return netip.Addr{}, fmt.Errorf("invalid server_ip %q for subnet %s", raw, pfx)
		}
	}
	if !pfx.Contains(parsed) {
		return netip.Addr{}, fmt.Errorf("server_ip %q is outside subnet %s", parsed, pfx)
	}
	v := ipv4ToUint32(parsed)
	if v < firstHost || v > lastHost {
		return netip.Addr{}, fmt.Errorf("server_ip %q cannot be network or broadcast address", parsed)
	}
	return parsed, nil
}

func loadOrInitState(opts InitOptions) (*StateStore, error) {
	store := &StateStore{
		statePath:  opts.StatePath,
		configPath: opts.ConfigPath,
	}

	if opts.StatePath != "" {
		if raw, err := os.ReadFile(opts.StatePath); err == nil {
			if err := json.Unmarshal(raw, &store.state); err != nil {
				return nil, fmt.Errorf("parse state %s: %w", opts.StatePath, err)
			}
			if err := store.normalizeAndValidate(); err != nil {
				return nil, err
			}
			// Allow updating server settings when re-running setup.sh (-init / ForceSync) or filling unset fields.
			changed := false
			if opts.ForceSync && opts.ListenPort > 0 && store.state.Server.ListenPort != opts.ListenPort {
				store.state.Server.ListenPort = opts.ListenPort
				changed = true
			}
			if opts.ForceSync && len(store.state.Clients) == 0 && opts.Subnet != "" {
				if pfx, err := netip.ParsePrefix(opts.Subnet); err == nil {
					if srvIP, err := resolveServerIP(pfx, opts.ServerIP); err == nil {
						masked := pfx.Masked().String()
						if store.state.Server.Subnet != masked || store.state.Server.ServerIP != srvIP.String() {
							store.state.Server.Subnet = masked
							store.state.Server.ServerIP = srvIP.String()
							changed = true
						}
					}
				}
			}
			if opts.PublicIP != "" {
				newEP := fmt.Sprintf("%s:%d", opts.PublicIP, store.state.Server.ListenPort)
				if (opts.ForceSync || store.state.Server.PublicEndpoint == "") && store.state.Server.PublicEndpoint != newEP {
					store.state.Server.PublicEndpoint = newEP
					changed = true
				}
			}
			if len(opts.AvailableForwardPorts) > 0 && (opts.ForceSync || len(store.state.Server.AvailableForwardPorts) == 0) {
				store.state.Server.AvailableForwardPorts = opts.AvailableForwardPorts
				changed = true
			}
			if opts.EgressSet && store.state.Server.Egress.Enabled != opts.EgressEnabled {
				store.state.Server.Egress.Enabled = opts.EgressEnabled
				changed = true
			}
			if opts.EgressBindIP != "" && store.state.Server.Egress.BindIP != opts.EgressBindIP {
				store.state.Server.Egress.BindIP = opts.EgressBindIP
				changed = true
			}
			if opts.EgressMaxConns > 0 && store.state.Server.Egress.MaxConns != opts.EgressMaxConns {
				store.state.Server.Egress.MaxConns = opts.EgressMaxConns
				changed = true
			}
			if opts.EgressDNS != "" && store.state.Server.Egress.DNS != opts.EgressDNS {
				store.state.Server.Egress.DNS = opts.EgressDNS
				changed = true
			}
			if changed {
				if err := store.saveLocked(); err != nil {
					return nil, err
				}
			}
			return store, nil
		}
	}

	// Bootstrap from existing legacy /opt/vpn/config.json if present.
	if opts.ConfigPath != "" {
		if raw, err := os.ReadFile(opts.ConfigPath); err == nil {
			if err := store.importLegacyConfig(raw, opts); err != nil {
				return nil, err
			}
			if err := store.normalizeAndValidate(); err != nil {
				return nil, err
			}
			if err := store.saveLocked(); err != nil {
				return nil, err
			}
			return store, nil
		}
	}

	// Brand-new initialization.
	subnetStr := opts.Subnet
	if subnetStr == "" {
		subnetStr = "172.31.255.0/24"
	}
	pfx, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet %q: %w", subnetStr, err)
	}
	serverIP, err := resolveServerIP(pfx, opts.ServerIP)
	if err != nil {
		return nil, err
	}
	listenPort := opts.ListenPort
	if listenPort <= 0 {
		listenPort = 26276
	}
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}
	tag := opts.Tag
	if tag == "" {
		tag = "wg-lan"
	}
	priv, pub, err := generateWGKeypair()
	if err != nil {
		return nil, fmt.Errorf("generate server keypair: %w", err)
	}
	publicEndpoint := ""
	if opts.PublicIP != "" {
		publicEndpoint = fmt.Sprintf("%s:%d", opts.PublicIP, listenPort)
	}

	egressCfg := EgressConfig{
		Enabled:        opts.EgressEnabled,
		BindIP:         strings.TrimSpace(opts.EgressBindIP),
		MaxConns:       opts.EgressMaxConns,
		IdleTimeoutSec: 60,
		DNS:            strings.TrimSpace(opts.EgressDNS),
	}
	if egressCfg.MaxConns <= 0 {
		egressCfg.MaxConns = 512
	}
	if egressCfg.DNS == "" {
		egressCfg.DNS = "1.1.1.1, 8.8.8.8"
	}

	store.state = HubState{
		Server: ServerState{
			Tag:                   tag,
			Subnet:                pfx.Masked().String(),
			ServerIP:              serverIP.String(),
			ListenPort:            listenPort,
			MTU:                   mtu,
			PublicEndpoint:        publicEndpoint,
			PrivateKey:            priv,
			PublicKey:             pub,
			AvailableForwardPorts: opts.AvailableForwardPorts,
			Egress:                egressCfg,
		},
		Clients:  []ClientState{},
		Forwards: []ForwardRule{},
	}
	if err := store.normalizeAndValidate(); err != nil {
		return nil, err
	}
	if err := store.saveLocked(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *StateStore) importLegacyConfig(raw []byte, opts InitOptions) error {
	var root RootConfig
	if err := json.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("parse legacy config.json: %w", err)
	}
	var ep *EndpointConfig
	for i := range root.Endpoints {
		if root.Endpoints[i].Type == "wireguard" {
			ep = &root.Endpoints[i]
			break
		}
	}
	if ep == nil {
		return errors.New("legacy config.json has no wireguard endpoint")
	}
	pubKey, err := publicKeyFromPrivate(ep.PrivateKey)
	if err != nil {
		return fmt.Errorf("legacy private_key: %w", err)
	}
	var serverPfx netip.Prefix
	for _, a := range ep.Address {
		if p, err := netip.ParsePrefix(strings.TrimSpace(a)); err == nil && p.Addr().Is4() {
			serverPfx = p
			break
		}
	}
	if !serverPfx.IsValid() {
		return errors.New("legacy config.json missing IPv4 address")
	}

	// Scan sibling client-*.conf files (if any) to recover client private keys and public endpoint.
	confDir := filepath.Dir(opts.ConfigPath)
	recoveredPrivByPub := make(map[string]string)
	recoveredNameByPub := make(map[string]string)
	recoveredEndpoint := ""
	if matches, err := filepath.Glob(filepath.Join(confDir, "*.conf")); err == nil {
		for _, path := range matches {
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var privLine, epLine string
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				k = strings.ToLower(strings.TrimSpace(k))
				v = strings.TrimSpace(v)
				switch k {
				case "privatekey":
					privLine = v
				case "endpoint":
					epLine = v
				}
			}
			if epLine != "" && recoveredEndpoint == "" {
				recoveredEndpoint = epLine
			}
			if privLine != "" {
				if cPub, err := publicKeyFromPrivate(privLine); err == nil {
					recoveredPrivByPub[cPub] = privLine
					recoveredNameByPub[cPub] = strings.TrimSuffix(filepath.Base(path), ".conf")
				}
			}
		}
	}

	publicEndpoint := recoveredEndpoint
	if opts.PublicIP != "" {
		publicEndpoint = fmt.Sprintf("%s:%d", opts.PublicIP, ep.ListenPort)
	}
	mtu := ep.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}
	tag := ep.Tag
	if tag == "" {
		tag = "wg-lan"
	}

	var clients []ClientState
	now := time.Now().UTC().Format(time.RFC3339)
	for i, p := range ep.Peers {
		var ipStr string
		for _, aip := range p.AllowedIPs {
			if px, err := netip.ParsePrefix(strings.TrimSpace(aip)); err == nil && px.Addr().Is4() {
				ipStr = px.Addr().String()
				break
			}
		}
		if ipStr == "" {
			continue
		}
		pub := strings.TrimSpace(p.PublicKey)
		name := recoveredNameByPub[pub]
		if name == "" {
			name = fmt.Sprintf("client-%d", i+1)
		}
		keepalive := p.PersistentKeepaliveInterval
		if keepalive <= 0 {
			keepalive = 25
		}
		clients = append(clients, ClientState{
			ID:           randomID("cli"),
			Name:         name,
			IP:           ipStr,
			PrivateKey:   recoveredPrivByPub[pub],
			PublicKey:    pub,
			PreSharedKey: strings.TrimSpace(p.PreSharedKey),
			Enabled:      true,
			Keepalive:    keepalive,
			CreatedAt:    now,
		})
	}

	egressCfg := EgressConfig{
		Enabled:        opts.EgressEnabled,
		BindIP:         strings.TrimSpace(opts.EgressBindIP),
		MaxConns:       opts.EgressMaxConns,
		IdleTimeoutSec: 60,
		DNS:            strings.TrimSpace(opts.EgressDNS),
	}
	if root.Egress != nil {
		if !opts.EgressSet {
			egressCfg.Enabled = root.Egress.Enabled
		}
		if egressCfg.BindIP == "" {
			egressCfg.BindIP = strings.TrimSpace(root.Egress.BindIP)
		}
		if egressCfg.MaxConns <= 0 && root.Egress.MaxConns > 0 {
			egressCfg.MaxConns = root.Egress.MaxConns
		}
		if root.Egress.IdleTimeoutSec > 0 {
			egressCfg.IdleTimeoutSec = root.Egress.IdleTimeoutSec
		}
		if egressCfg.DNS == "" {
			egressCfg.DNS = strings.TrimSpace(root.Egress.DNS)
		}
	}

	s.state = HubState{
		Server: ServerState{
			Tag:                   tag,
			Subnet:                serverPfx.Masked().String(),
			ServerIP:              serverPfx.Addr().String(),
			ListenPort:            ep.ListenPort,
			MTU:                   mtu,
			PublicEndpoint:        publicEndpoint,
			PrivateKey:            strings.TrimSpace(ep.PrivateKey),
			PublicKey:             pubKey,
			AvailableForwardPorts: opts.AvailableForwardPorts,
			Egress:                egressCfg,
		},
		Clients:  clients,
		Forwards: []ForwardRule{},
	}
	return nil
}

func (s *StateStore) normalizeAndValidate() error {
	srv := &s.state.Server
	if srv.Tag == "" {
		srv.Tag = "wg-lan"
	}
	if srv.MTU <= 0 {
		srv.MTU = defaultMTU
	}
	if srv.ListenPort <= 0 || srv.ListenPort > 65535 {
		return fmt.Errorf("invalid listen_port: %d", srv.ListenPort)
	}
	pfx, err := netip.ParsePrefix(srv.Subnet)
	if err != nil {
		return fmt.Errorf("invalid server subnet %q: %w", srv.Subnet, err)
	}
	if _, _, err := subnetHostRange(pfx); err != nil {
		return err
	}
	srv.Subnet = pfx.Masked().String()
	serverIP, err := netip.ParseAddr(srv.ServerIP)
	if err != nil || !pfx.Contains(serverIP) {
		return fmt.Errorf("invalid server_ip %q for subnet %s", srv.ServerIP, srv.Subnet)
	}
	pub, err := publicKeyFromPrivate(srv.PrivateKey)
	if err != nil {
		return fmt.Errorf("invalid server private_key: %w", err)
	}
	srv.PublicKey = pub
	if srv.Egress.MaxConns <= 0 {
		srv.Egress.MaxConns = 512
	}
	if srv.Egress.IdleTimeoutSec <= 0 {
		srv.Egress.IdleTimeoutSec = 60
	}
	if strings.TrimSpace(srv.Egress.DNS) == "" {
		srv.Egress.DNS = "1.1.1.1, 8.8.8.8"
	}
	if s.state.Clients == nil {
		s.state.Clients = []ClientState{}
	}
	if s.state.Forwards == nil {
		s.state.Forwards = []ForwardRule{}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func (s *StateStore) saveLocked() error {
	if s.statePath != "" {
		raw, err := json.MarshalIndent(s.state, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := writeFileAtomic(s.statePath, raw, 0600); err != nil {
			return err
		}
	}
	if s.configPath != "" {
		pfx := netip.MustParsePrefix(s.state.Server.Subnet)
		peers := make([]PeerConfig, 0, len(s.state.Clients))
		for _, c := range s.state.Clients {
			if !c.Enabled {
				continue
			}
			peers = append(peers, PeerConfig{
				PublicKey:    c.PublicKey,
				PreSharedKey: c.PreSharedKey,
				AllowedIPs:   []string{c.IP + "/32"},
			})
		}
		egCopy := s.state.Server.Egress
		rc := RootConfig{
			Endpoints: []EndpointConfig{
				{
					Type:       "wireguard",
					Tag:        s.state.Server.Tag,
					System:     false,
					Address:    []string{fmt.Sprintf("%s/%d", s.state.Server.ServerIP, pfx.Bits())},
					PrivateKey: s.state.Server.PrivateKey,
					ListenPort: s.state.Server.ListenPort,
					MTU:        s.state.Server.MTU,
					Peers:      peers,
				},
			},
			Egress: &egCopy,
		}
		raw, err := json.MarshalIndent(rc, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := writeFileAtomic(s.configPath, raw, 0600); err != nil {
			return err
		}
	}
	return nil
}

func (s *StateStore) Snapshot() HubState {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.state
	cp.Server.AvailableForwardPorts = append([]int(nil), s.state.Server.AvailableForwardPorts...)
	cp.Clients = append([]ClientState(nil), s.state.Clients...)
	cp.Forwards = append([]ForwardRule(nil), s.state.Forwards...)
	return cp
}

func (s *StateStore) ParsedConfig() (*ParsedConfig, error) {
	st := s.Snapshot()
	return parsedConfigFromState(&st)
}

func parsedConfigFromState(st *HubState) (*ParsedConfig, error) {
	pfx, err := netip.ParsePrefix(st.Server.Subnet)
	if err != nil {
		return nil, err
	}
	srvIP, err := netip.ParseAddr(st.Server.ServerIP)
	if err != nil {
		return nil, err
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(st.Server.PrivateKey))
	if err != nil || len(privBytes) != 32 {
		return nil, errors.New("invalid server private_key")
	}
	pc := &ParsedConfig{
		Tag:        st.Server.Tag,
		ServerIPv4: srvIP,
		LANv4:      pfx.Masked(),
		PrivateHex: hex.EncodeToString(privBytes),
		ListenPort: st.Server.ListenPort,
		MTU:        st.Server.MTU,
		Egress:     st.Server.Egress,
	}
	for _, c := range st.Clients {
		if !c.Enabled {
			continue
		}
		pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.PublicKey))
		if err != nil || len(pubBytes) != 32 {
			continue
		}
		pp := ParsedPeer{
			PublicKeyB64: c.PublicKey,
			PublicHex:    hex.EncodeToString(pubBytes),
			AllowedIPs:   []netip.Prefix{netip.MustParsePrefix(c.IP + "/32")},
		}
		if c.PreSharedKey != "" {
			if pskBytes, err := base64.StdEncoding.DecodeString(c.PreSharedKey); err == nil && len(pskBytes) == 32 {
				pp.PSKHex = hex.EncodeToString(pskBytes)
			}
		}
		pc.Peers = append(pc.Peers, pp)
	}
	return pc, nil
}

func (s *StateStore) SubnetStatsLocked() SubnetStats {
	pfx := netip.MustParsePrefix(s.state.Server.Subnet)
	firstHost, lastHost, _ := subnetHostRange(pfx)
	serverIP := netip.MustParseAddr(s.state.Server.ServerIP)
	serverU32 := ipv4ToUint32(serverIP)

	used := make(map[uint32]bool, len(s.state.Clients)+1)
	used[serverU32] = true
	for _, c := range s.state.Clients {
		if a, err := netip.ParseAddr(c.IP); err == nil && a.Is4() {
			used[ipv4ToUint32(a)] = true
		}
	}

	totalHosts := uint64(lastHost-firstHost) + 1
	totalUsableForClients := uint64(0)
	if totalHosts > 1 {
		totalUsableForClients = totalHosts - 1 // exclude server IP
	}
	usedClients := uint64(len(s.state.Clients))
	availCount := uint64(0)
	if totalUsableForClients > usedClients {
		availCount = totalUsableForClients - usedClients
	}

	const maxSample = 256
	sample := make([]string, 0, min(int(availCount), maxSample))
	for v := firstHost; v <= lastHost && len(sample) < maxSample; v++ {
		if !used[v] {
			sample = append(sample, uint32ToIPv4(v).String())
		}
		if v == ^uint32(0) {
			break
		}
	}

	return SubnetStats{
		Subnet:             s.state.Server.Subnet,
		ServerIP:           s.state.Server.ServerIP,
		PrefixBits:         pfx.Bits(),
		TotalUsable:        totalUsableForClients,
		UsedCount:          usedClients,
		AvailableCount:     availCount,
		AvailableIPsSample: sample,
	}
}

func (s *StateStore) SubnetStats() SubnetStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SubnetStatsLocked()
}

var safeNameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeClientName(name string) string {
	name = strings.TrimSpace(name)
	name = safeNameRe.ReplaceAllString(name, "-")
	name = strings.Trim(name, "-.")
	if len(name) > 48 {
		name = name[:48]
	}
	return name
}

func (s *StateStore) CreateClients(name string, requestedIP string, count int, keepalive int, fullTunnel bool) ([]ClientState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if count <= 0 {
		count = 1
	}
	if keepalive <= 0 {
		keepalive = 25
	}
	if count > 1 && strings.TrimSpace(requestedIP) != "" {
		return nil, errors.New("specific IP can only be set when creating a single client (count=1)")
	}

	pfx := netip.MustParsePrefix(s.state.Server.Subnet)
	firstHost, lastHost, err := subnetHostRange(pfx)
	if err != nil {
		return nil, err
	}
	serverU32 := ipv4ToUint32(netip.MustParseAddr(s.state.Server.ServerIP))

	usedIPs := make(map[uint32]bool, len(s.state.Clients)+1)
	usedIPs[serverU32] = true
	usedNames := make(map[string]bool, len(s.state.Clients))
	for _, c := range s.state.Clients {
		if a, err := netip.ParseAddr(c.IP); err == nil && a.Is4() {
			usedIPs[ipv4ToUint32(a)] = true
		}
		usedNames[strings.ToLower(c.Name)] = true
	}

	stats := s.SubnetStatsLocked()
	if uint64(count) > stats.AvailableCount {
		return nil, fmt.Errorf("requested %d IP(s), but only %d IP(s) available in subnet %s",
			count, stats.AvailableCount, s.state.Server.Subnet)
	}

	var chosenIPs []netip.Addr
	if strings.TrimSpace(requestedIP) != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(requestedIP))
		if err != nil || !a.Is4() || !pfx.Contains(a) {
			return nil, fmt.Errorf("IP %q is outside subnet %s", requestedIP, s.state.Server.Subnet)
		}
		v := ipv4ToUint32(a)
		if v < firstHost || v > lastHost {
			return nil, fmt.Errorf("IP %q is network or broadcast address", requestedIP)
		}
		if v == serverU32 {
			return nil, fmt.Errorf("IP %q is reserved for the server", requestedIP)
		}
		if usedIPs[v] {
			return nil, fmt.Errorf("IP %q is already assigned to another client", requestedIP)
		}
		chosenIPs = append(chosenIPs, a)
	} else {
		for v := firstHost; v <= lastHost && len(chosenIPs) < count; v++ {
			if !usedIPs[v] {
				chosenIPs = append(chosenIPs, uint32ToIPv4(v))
				usedIPs[v] = true
			}
			if v == ^uint32(0) {
				break
			}
		}
	}

	baseName := sanitizeClientName(name)
	if baseName == "" {
		baseName = "client"
	}

	now := time.Now().UTC().Format(time.RFC3339)
	created := make([]ClientState, 0, len(chosenIPs))
	for i, ip := range chosenIPs {
		priv, pub, err := generateWGKeypair()
		if err != nil {
			return nil, fmt.Errorf("generate keypair: %w", err)
		}
		cName := baseName
		if count > 1 || usedNames[strings.ToLower(cName)] {
			idx := i + 1
			for {
				candidate := fmt.Sprintf("%s-%d", baseName, idx)
				if !usedNames[strings.ToLower(candidate)] {
					cName = candidate
					break
				}
				idx++
			}
		}
		usedNames[strings.ToLower(cName)] = true
		cli := ClientState{
			ID:         randomID("cli"),
			Name:       cName,
			IP:         ip.String(),
			PrivateKey: priv,
			PublicKey:  pub,
			Enabled:    true,
			FullTunnel: fullTunnel,
			Keepalive:  keepalive,
			CreatedAt:  now,
		}
		s.state.Clients = append(s.state.Clients, cli)
		created = append(created, cli)
	}

	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return created, nil
}

func (s *StateStore) ToggleClient(id string) (*ClientState, []ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Clients {
		if s.state.Clients[i].ID == id {
			s.state.Clients[i].Enabled = !s.state.Clients[i].Enabled
			cli := s.state.Clients[i]
			var disabledFwds []ForwardRule
			if !cli.Enabled {
				for j := range s.state.Forwards {
					if s.state.Forwards[j].ClientID == id && s.state.Forwards[j].Enabled {
						s.state.Forwards[j].Enabled = false
						disabledFwds = append(disabledFwds, s.state.Forwards[j])
					}
				}
			}
			if err := s.saveLocked(); err != nil {
				return nil, nil, err
			}
			return &cli, disabledFwds, nil
		}
	}
	return nil, nil, fmt.Errorf("client %q not found", id)
}

func (s *StateStore) DeleteClient(id string) (*ClientState, []ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.state.Clients {
		if s.state.Clients[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil, nil, fmt.Errorf("client %q not found", id)
	}
	removed := s.state.Clients[idx]
	s.state.Clients = append(s.state.Clients[:idx], s.state.Clients[idx+1:]...)

	var removedFwds []ForwardRule
	keptFwds := make([]ForwardRule, 0, len(s.state.Forwards))
	for _, f := range s.state.Forwards {
		if f.ClientID == id {
			removedFwds = append(removedFwds, f)
		} else {
			keptFwds = append(keptFwds, f)
		}
	}
	s.state.Forwards = keptFwds

	if err := s.saveLocked(); err != nil {
		return nil, nil, err
	}
	return &removed, removedFwds, nil
}

func (s *StateStore) GetClient(id string) (*ClientState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Clients {
		if s.state.Clients[i].ID == id {
			c := s.state.Clients[i]
			return &c, nil
		}
	}
	return nil, fmt.Errorf("client %q not found", id)
}

func (s *StateStore) ToggleClientMode(id string) (*ClientState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Clients {
		if s.state.Clients[i].ID == id {
			s.state.Clients[i].FullTunnel = !s.state.Clients[i].FullTunnel
			cli := s.state.Clients[i]
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return &cli, nil
		}
	}
	return nil, fmt.Errorf("client %q not found", id)
}

func (s *StateStore) RenderClientConf(id string) (filename, content string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var cli *ClientState
	for i := range s.state.Clients {
		if s.state.Clients[i].ID == id {
			c := s.state.Clients[i]
			cli = &c
			break
		}
	}
	if cli == nil {
		return "", "", fmt.Errorf("client %q not found", id)
	}
	pfx := netip.MustParsePrefix(s.state.Server.Subnet)
	priv := cli.PrivateKey
	if priv == "" {
		priv = "<CLIENT_PRIVATE_KEY_NOT_STORED_ON_SERVER>"
	}
	ep := s.state.Server.PublicEndpoint
	if ep == "" {
		ep = fmt.Sprintf("<SERVER_PUBLIC_IP>:%d", s.state.Server.ListenPort)
	}
	keepalive := cli.Keepalive
	if keepalive <= 0 {
		keepalive = 25
	}
	allowedIPs := s.state.Server.Subnet
	if cli.FullTunnel {
		allowedIPs = "0.0.0.0/0"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", priv)
	fmt.Fprintf(&b, "Address = %s/%d\n", cli.IP, pfx.Bits())
	if cli.FullTunnel && strings.TrimSpace(s.state.Server.Egress.DNS) != "" {
		fmt.Fprintf(&b, "DNS = %s\n", strings.TrimSpace(s.state.Server.Egress.DNS))
	}
	if s.state.Server.MTU > 0 && s.state.Server.MTU != defaultMTU {
		fmt.Fprintf(&b, "MTU = %d\n", s.state.Server.MTU)
	}
	fmt.Fprintf(&b, "\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", s.state.Server.PublicKey)
	if cli.PreSharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", cli.PreSharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", ep)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowedIPs)
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepalive)

	fn := sanitizeClientName(cli.Name)
	if fn == "" {
		fn = cli.IP
	}
	return fn + ".conf", b.String(), nil
}

func (s *StateStore) UpdateSettings(publicEndpoint string, fwdPortsRaw string, egressEnabled *bool, egressBindIP *string, egressDNS *string) (ServerState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(publicEndpoint) != "" {
		ep := strings.TrimSpace(publicEndpoint)
		if !strings.Contains(ep, ":") {
			ep = fmt.Sprintf("%s:%d", ep, s.state.Server.ListenPort)
		}
		s.state.Server.PublicEndpoint = ep
	}
	if fwdPortsRaw != "" || fwdPortsRaw == "CLEAR" {
		if fwdPortsRaw == "CLEAR" {
			s.state.Server.AvailableForwardPorts = nil
		} else {
			s.state.Server.AvailableForwardPorts = parsePortList(fwdPortsRaw)
		}
	}
	if egressEnabled != nil {
		s.state.Server.Egress.Enabled = *egressEnabled
	}
	if egressBindIP != nil {
		bIP := strings.TrimSpace(*egressBindIP)
		if bIP != "" {
			if _, err := netip.ParseAddr(bIP); err != nil {
				return ServerState{}, fmt.Errorf("invalid egress bind_ip %q: %w", bIP, err)
			}
		}
		s.state.Server.Egress.BindIP = bIP
	}
	if egressDNS != nil {
		dns := strings.TrimSpace(*egressDNS)
		if dns == "" {
			dns = "1.1.1.1, 8.8.8.8"
		}
		s.state.Server.Egress.DNS = dns
	}
	if err := s.saveLocked(); err != nil {
		return ServerState{}, err
	}
	return s.state.Server, nil
}

func (s *StateStore) AddForward(clientID string, listenPort, targetPort int, label string, enabled bool, reservedPorts map[int]string) (*ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if listenPort < 1 || listenPort > 65535 {
		return nil, fmt.Errorf("invalid public listen port %d (must be 1..65535)", listenPort)
	}
	if targetPort < 1 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid target port %d (must be 1..65535)", targetPort)
	}
	if reason, conflict := reservedPorts[listenPort]; conflict {
		return nil, fmt.Errorf("port %d is reserved (%s)", listenPort, reason)
	}
	for _, existing := range s.state.Forwards {
		if existing.ListenPort == listenPort {
			return nil, fmt.Errorf("listen port %d is already used by %s (%s:%d)",
				listenPort, existing.ClientName, existing.ClientIP, existing.TargetPort)
		}
	}

	var cli *ClientState
	for i := range s.state.Clients {
		if s.state.Clients[i].ID == clientID {
			c := s.state.Clients[i]
			cli = &c
			break
		}
	}
	if cli == nil {
		return nil, fmt.Errorf("client %q not found", clientID)
	}

	rule := ForwardRule{
		ID:         randomID("fwd"),
		ClientID:   cli.ID,
		ClientName: cli.Name,
		ClientIP:   cli.IP,
		ListenPort: listenPort,
		TargetPort: targetPort,
		Protocol:   "tcp",
		Label:      strings.TrimSpace(label),
		Enabled:    enabled,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	s.state.Forwards = append(s.state.Forwards, rule)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return &rule, nil
}

func (s *StateStore) SetForwardEnabled(id string, enabled bool) (*ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Forwards {
		if s.state.Forwards[i].ID == id {
			s.state.Forwards[i].Enabled = enabled
			r := s.state.Forwards[i]
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return &r, nil
		}
	}
	return nil, fmt.Errorf("forward rule %q not found", id)
}

func (s *StateStore) GetForward(id string) (*ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Forwards {
		if s.state.Forwards[i].ID == id {
			r := s.state.Forwards[i]
			return &r, nil
		}
	}
	return nil, fmt.Errorf("forward rule %q not found", id)
}

func (s *StateStore) DeleteForward(id string) (*ForwardRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Forwards {
		if s.state.Forwards[i].ID == id {
			r := s.state.Forwards[i]
			s.state.Forwards = append(s.state.Forwards[:i], s.state.Forwards[i+1:]...)
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return &r, nil
		}
	}
	return nil, fmt.Errorf("forward rule %q not found", id)
}
