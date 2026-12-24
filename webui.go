package main

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

//go:embed web/index.html
var webIndexHTML []byte

type ClientView struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	IP             string `json:"ip"`
	PublicKey      string `json:"public_key"`
	HasPrivateKey  bool   `json:"has_private_key"`
	Enabled        bool   `json:"enabled"`
	FullTunnel     bool   `json:"full_tunnel"`
	Keepalive      int    `json:"keepalive"`
	CreatedAt      string `json:"created_at"`
	Endpoint       string `json:"endpoint"`
	HandshakeAgo   string `json:"handshake_ago"`
	Online         bool   `json:"online"`
	RxBytes        int64  `json:"rx_bytes"`
	TxBytes        int64  `json:"tx_bytes"`
	ForwardCount   int    `json:"forward_count"`
}

type ForwardView struct {
	ForwardRule
	Active        bool   `json:"active"`
	PublicAddress string `json:"public_address"`
}

type ServerPublicView struct {
	Tag                   string       `json:"tag"`
	Subnet                string       `json:"subnet"`
	ServerIP              string       `json:"server_ip"`
	ListenPort            int          `json:"listen_port"`
	MTU                   int          `json:"mtu"`
	PublicEndpoint        string       `json:"public_endpoint"`
	PublicHost            string       `json:"public_host"`
	PublicKey             string       `json:"public_key"`
	AvailableForwardPorts []int        `json:"available_forward_ports"`
	Egress                EgressConfig `json:"egress"`
	EgressActiveConns     int64        `json:"egress_active_conns"`
}

type OverviewResponse struct {
	Server   ServerPublicView `json:"server"`
	Subnet   SubnetStats      `json:"subnet"`
	Clients  []ClientView     `json:"clients"`
	Forwards []ForwardView    `json:"forwards"`
}

func extractPublicHost(publicEndpoint string) string {
	ep := strings.TrimSpace(publicEndpoint)
	if ep == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(ep); err == nil {
		return h
	}
	return ep
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func basicAuthMiddleware(user, pass string, next http.Handler) http.Handler {
	if pass == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		uOK := subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1
		pOK := subtle.ConstantTimeCompare([]byte(p), []byte(pass)) == 1
		if !ok || !uOK || !pOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="wg-hub"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *HubApp) webHandler(user, pass string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(webIndexHTML)
	})

	mux.HandleFunc("/api/overview", a.handleOverview)
	mux.HandleFunc("/api/settings", a.handleSettings)
	mux.HandleFunc("/api/clients", a.handleClientsCollection)
	mux.HandleFunc("/api/clients/", a.handleClientItem)
	mux.HandleFunc("/api/forwards", a.handleForwardsCollection)
	mux.HandleFunc("/api/forwards/", a.handleForwardItem)

	return basicAuthMiddleware(user, pass, mux)
}

func (a *HubApp) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st := a.store.Snapshot()
	stats := a.store.SubnetStats()
	live := a.GetLivePeers()
	pubHost := extractPublicHost(st.Server.PublicEndpoint)

	fwdCountByClient := make(map[string]int)
	forwards := make([]ForwardView, 0, len(st.Forwards))
	for _, f := range st.Forwards {
		fwdCountByClient[f.ClientID]++
		listen := fmt.Sprintf("0.0.0.0:%d", f.ListenPort)
		pubAddr := fmt.Sprintf(":%d", f.ListenPort)
		if pubHost != "" {
			pubAddr = fmt.Sprintf("%s:%d", pubHost, f.ListenPort)
		}
		forwards = append(forwards, ForwardView{
			ForwardRule:   f,
			Active:        a.fwdMgr.IsActive(listen),
			PublicAddress: pubAddr,
		})
	}

	clients := make([]ClientView, 0, len(st.Clients))
	for _, c := range st.Clients {
		ls := live[c.PublicKey]
		hs := ls.HandshakeAgo
		if hs == "" {
			hs = "never"
		}
		clients = append(clients, ClientView{
			ID:            c.ID,
			Name:          c.Name,
			IP:            c.IP,
			PublicKey:     c.PublicKey,
			HasPrivateKey: c.PrivateKey != "",
			Enabled:       c.Enabled,
			FullTunnel:    c.FullTunnel,
			Keepalive:     c.Keepalive,
			CreatedAt:     c.CreatedAt,
			Endpoint:      ls.Endpoint,
			HandshakeAgo:  hs,
			Online:        ls.Online,
			RxBytes:       ls.RxBytes,
			TxBytes:       ls.TxBytes,
			ForwardCount:  fwdCountByClient[c.ID],
		})
	}

	availPorts := st.Server.AvailableForwardPorts
	if availPorts == nil {
		availPorts = []int{}
	}

	var activeEgress int64
	if a.tunDev != nil {
		activeEgress = a.tunDev.EgressActiveConns()
	}

	writeJSON(w, http.StatusOK, OverviewResponse{
		Server: ServerPublicView{
			Tag:                   st.Server.Tag,
			Subnet:                st.Server.Subnet,
			ServerIP:              st.Server.ServerIP,
			ListenPort:            st.Server.ListenPort,
			MTU:                   st.Server.MTU,
			PublicEndpoint:        st.Server.PublicEndpoint,
			PublicHost:            pubHost,
			PublicKey:             st.Server.PublicKey,
			AvailableForwardPorts: availPorts,
			Egress:                st.Server.Egress,
			EgressActiveConns:     activeEgress,
		},
		Subnet:   stats,
		Clients:  clients,
		Forwards: forwards,
	})
}

func (a *HubApp) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		PublicEndpoint        string  `json:"public_endpoint"`
		AvailableForwardPorts *string `json:"available_forward_ports"`
		EgressEnabled         *bool   `json:"egress_enabled"`
		EgressBindIP          *string `json:"egress_bind_ip"`
		EgressDNS             *string `json:"egress_dns"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	portsArg := ""
	if req.AvailableForwardPorts != nil {
		portsArg = strings.TrimSpace(*req.AvailableForwardPorts)
		if portsArg == "" {
			portsArg = "CLEAR"
		}
	}
	srv, err := a.store.UpdateSettings(req.PublicEndpoint, portsArg, req.EgressEnabled, req.EgressBindIP, req.EgressDNS)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if a.tunDev != nil {
		a.tunDev.ConfigureEgress(srv.Egress)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_endpoint":         srv.PublicEndpoint,
		"available_forward_ports": srv.AvailableForwardPorts,
		"egress":                  srv.Egress,
	})
}

func (a *HubApp) handleClientsCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Name       string `json:"name"`
		IP         string `json:"ip"`
		Count      int    `json:"count"`
		Keepalive  int    `json:"keepalive"`
		FullTunnel bool   `json:"full_tunnel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	created, err := a.store.CreateClients(req.Name, req.IP, req.Count, req.Keepalive, req.FullTunnel)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.ApplyPeers(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "failed to apply WireGuard peers: "+err.Error())
		return
	}
	// Strip private keys from list response; caller fetches .conf explicitly from /api/clients/{id}/config.
	views := make([]ClientView, 0, len(created))
	for _, c := range created {
		views = append(views, ClientView{
			ID:            c.ID,
			Name:          c.Name,
			IP:            c.IP,
			PublicKey:     c.PublicKey,
			HasPrivateKey: c.PrivateKey != "",
			Enabled:       c.Enabled,
			FullTunnel:    c.FullTunnel,
			Keepalive:     c.Keepalive,
			CreatedAt:     c.CreatedAt,
			HandshakeAgo:  "never",
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{"created": views})
}

func (a *HubApp) handleClientItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/clients/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeAPIError(w, http.StatusBadRequest, "missing client id")
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "config" {
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		filename, conf, err := a.store.RenderClientConf(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		}
		_, _ = w.Write([]byte(conf))
		return
	}

	if len(parts) == 2 && parts[1] == "qr" {
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		filename, conf, err := a.store.RenderClientConf(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		pngBytes, err := qrcode.Encode(conf, qrcode.Medium, 300)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to generate QR code: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Query().Get("download") == "1" {
			pngName := strings.TrimSuffix(filename, ".conf") + "-qr.png"
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, pngName))
		}
		_, _ = w.Write(pngBytes)
		return
	}

	if len(parts) == 2 && parts[1] == "toggle" {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		cli, disabledFwds, err := a.store.ToggleClient(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		for _, f := range disabledFwds {
			_, _ = a.fwdMgr.Disable(fmt.Sprintf("0.0.0.0:%d", f.ListenPort))
		}
		if err := a.ApplyPeers(); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to apply peers: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": cli.ID, "enabled": cli.Enabled})
		return
	}

	if len(parts) == 2 && parts[1] == "mode" {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		cli, err := a.store.ToggleClientMode(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": cli.ID, "full_tunnel": cli.FullTunnel})
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		cli, removedFwds, err := a.store.DeleteClient(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		for _, f := range removedFwds {
			_, _ = a.fwdMgr.Disable(fmt.Sprintf("0.0.0.0:%d", f.ListenPort))
		}
		if err := a.ApplyPeers(); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "failed to apply peers: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": cli.ID, "freed_ip": cli.IP})
		return
	}

	writeAPIError(w, http.StatusNotFound, "not found")
}

func (a *HubApp) handleForwardsCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		ClientID   string `json:"client_id"`
		ListenPort int    `json:"listen_port"`
		TargetPort int    `json:"target_port"`
		Label      string `json:"label"`
		Enabled    *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	enableNow := true
	if req.Enabled != nil {
		enableNow = *req.Enabled
	}

	rule, err := a.store.AddForward(req.ClientID, req.ListenPort, req.TargetPort, req.Label, enableNow, a.reservedPorts)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if enableNow {
		listen := fmt.Sprintf("0.0.0.0:%d", rule.ListenPort)
		target := fmt.Sprintf("%s:%d", rule.ClientIP, rule.TargetPort)
		if _, err := a.fwdMgr.Enable(listen, target); err != nil {
			_, _ = a.store.DeleteForward(rule.ID)
			writeAPIError(w, http.StatusBadRequest, "failed to bind port: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"forward": rule})
}

func (a *HubApp) handleForwardItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/forwards/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeAPIError(w, http.StatusBadRequest, "missing forward id")
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "toggle" {
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rule, err := a.store.GetForward(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		nextEnabled := !rule.Enabled
		listen := fmt.Sprintf("0.0.0.0:%d", rule.ListenPort)
		target := fmt.Sprintf("%s:%d", rule.ClientIP, rule.TargetPort)
		if nextEnabled {
			if _, err := a.fwdMgr.Enable(listen, target); err != nil {
				writeAPIError(w, http.StatusBadRequest, "failed to enable forward: "+err.Error())
				return
			}
		} else {
			_, _ = a.fwdMgr.Disable(listen)
		}
		updated, err := a.store.SetForwardEnabled(id, nextEnabled)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": updated.ID, "enabled": updated.Enabled})
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		removed, err := a.store.DeleteForward(id)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		_, _ = a.fwdMgr.Disable(fmt.Sprintf("0.0.0.0:%d", removed.ListenPort))
		writeJSON(w, http.StatusOK, map[string]any{"deleted": removed.ID})
		return
	}

	writeAPIError(w, http.StatusNotFound, "not found")
}
