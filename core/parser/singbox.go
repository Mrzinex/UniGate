package parser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type sbTLS struct {
	Enabled    bool     `json:"enabled"`
	ServerName string   `json:"server_name"`
	ALPN       []string `json:"alpn"`
	Insecure   bool     `json:"insecure"`
	UTLS       *struct {
		Enabled     bool   `json:"enabled"`
		Fingerprint string `json:"fingerprint"`
	} `json:"utls"`
	Reality *struct {
		Enabled   bool   `json:"enabled"`
		PublicKey string `json:"public_key"`
		ShortID   string `json:"short_id"`
	} `json:"reality"`
}

type sbTransport struct {
	Type        string            `json:"type"`
	Path        string            `json:"path"`
	Host        json.RawMessage   `json:"host"`
	ServiceName string            `json:"service_name"`
	Headers     map[string]string `json:"headers"`
}

// flexVersion accepts a JSON string (socks "5") or number (shadowtls 3).
type flexVersion string

func (f *flexVersion) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = flexVersion(s)
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*f = flexVersion(strconv.Itoa(n))
	return nil
}

// sbObfs accepts hysteria2's {type,password} object or hysteria v1's
// plain obfs string.
type sbObfs struct {
	Type     string
	Password string
}

func (o *sbObfs) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		o.Type = s
		return nil
	}
	var obj struct {
		Type     string `json:"type"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	o.Type, o.Password = obj.Type, obj.Password
	return nil
}

type sbOutbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`

	UUID     string      `json:"uuid"`
	Username string      `json:"username"`
	Password string      `json:"password"`
	Method   string      `json:"method"`
	Flow     string      `json:"flow"`
	Network  string      `json:"network"`
	Version  flexVersion `json:"version"`
	Detour   string      `json:"detour"`
	User     string      `json:"user"` // ssh
	AuthStr  string      `json:"auth_str"`
	Quic     bool        `json:"quic"` // naive

	PacketEncoding    string  `json:"packet_encoding"`
	AlterID           int     `json:"alter_id"`
	Security          string  `json:"security"`
	Plugin            string  `json:"plugin"`
	PluginOpts        string  `json:"plugin_opts"`
	Obfs              *sbObfs `json:"obfs"`
	UpMbps            int     `json:"up_mbps"`
	DownMbps          int     `json:"down_mbps"`
	CongestionControl string  `json:"congestion_control"`
	UDPRelayMode      string  `json:"udp_relay_mode"`
	UDPOverStream     bool    `json:"udp_over_stream"`
	ZeroRTT           bool    `json:"zero_rtt_handshake"`
	Heartbeat         string  `json:"heartbeat"`

	TLS       *sbTLS       `json:"tls"`
	Transport *sbTransport `json:"transport"`

	PrivateKeyPassphrase string   `json:"private_key_passphrase"`
	HostKey              []string `json:"host_key"`

	// Legacy wireguard outbound fields.
	PrivateKey string   `json:"private_key"`
	PeerPublic string   `json:"peer_public_key"`
	PreShared  string   `json:"pre_shared_key"`
	LocalAddr  []string `json:"local_address"`
	Reserved   []int    `json:"reserved"`
	MTU        int      `json:"mtu"`
}

type sbEndpoint struct {
	Type       string   `json:"type"`
	Tag        string   `json:"tag"`
	MTU        int      `json:"mtu"`
	Address    []string `json:"address"`
	PrivateKey string   `json:"private_key"`
	Peers      []struct {
		Address             string   `json:"address"`
		Port                int      `json:"port"`
		PublicKey           string   `json:"public_key"`
		PreSharedKey        string   `json:"pre_shared_key"`
		AllowedIPs          []string `json:"allowed_ips"`
		PersistentKeepalive int      `json:"persistent_keepalive_interval"`
		Reserved            []int    `json:"reserved"`
	} `json:"peers"`
}

type sbConfig struct {
	Outbounds []sbOutbound `json:"outbounds"`
	Endpoints []sbEndpoint `json:"endpoints"`
}

// ParseSingBoxJSON parses outbounds (and wireguard endpoints) of a sing-box
// config into Nodes. Group/direct/block/dns outbounds are skipped.
func ParseSingBoxJSON(text string) (Result, error) {
	var cfg sbConfig
	if err := json.Unmarshal([]byte(text), &cfg); err != nil {
		return Result{}, errf("invalid_singbox_json", "cannot parse JSON: %v", err)
	}
	if len(cfg.Outbounds) == 0 && len(cfg.Endpoints) == 0 {
		return Result{}, errf("invalid_singbox_json", "no outbounds or endpoints found")
	}
	res := Result{Kind: KindSingBoxJSON}
	// ShadowTLS outbounds are dial targets for an inner outbound
	// (inner.detour = shadowtls tag); recombine them into one Node.
	shadowByTag := map[string]sbOutbound{}
	for _, ob := range cfg.Outbounds {
		if ob.Type == "shadowtls" {
			shadowByTag[ob.Tag] = ob
		}
	}
	consumed := map[string]bool{}
	for _, ob := range cfg.Outbounds {
		if ob.Type == "shadowtls" {
			continue // emitted via its inner outbound below
		}
		node, skip, err := sbOutboundToNode(ob)
		if err == nil && !skip && ob.Detour != "" {
			if shadow, ok := shadowByTag[ob.Detour]; ok {
				consumed[ob.Detour] = true
				node, err = sbShadowTLSNode(shadow, node)
			}
		}
		if skip {
			continue
		}
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped outbound %q: %v", ob.Tag, err))
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	for tag, shadow := range shadowByTag {
		if !consumed[tag] {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("skipped shadowtls outbound %q without inner outbound", shadow.Tag))
		}
	}
	for _, ep := range cfg.Endpoints {
		if ep.Type != "wireguard" {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped endpoint %q of type %q", ep.Tag, ep.Type))
			continue
		}
		node, err := sbEndpointToNode(ep)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped endpoint %q: %v", ep.Tag, err))
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	if len(res.Nodes) == 0 {
		return Result{}, errf("invalid_singbox_json", "no supported proxy outbounds in JSON")
	}
	return res, nil
}

func sbTLSConvert(t *sbTLS) *TLS {
	if t == nil || !t.Enabled {
		return nil
	}
	out := &TLS{Enabled: true, ServerName: t.ServerName, ALPN: t.ALPN, Insecure: t.Insecure}
	if t.UTLS != nil && t.UTLS.Enabled {
		out.Fingerprint = t.UTLS.Fingerprint
	}
	if t.Reality != nil && t.Reality.Enabled {
		out.Reality = &Reality{Enabled: true, PublicKey: t.Reality.PublicKey, ShortID: t.Reality.ShortID}
	}
	return out
}

func sbTransportConvert(t *sbTransport) *Transport {
	if t == nil || t.Type == "" {
		return &Transport{Type: "tcp"}
	}
	out := &Transport{Type: t.Type, Path: t.Path, ServiceName: t.ServiceName, Headers: t.Headers}
	if len(t.Host) > 0 {
		var single string
		if err := json.Unmarshal(t.Host, &single); err == nil {
			out.Host = single
		} else {
			var list []string
			if err := json.Unmarshal(t.Host, &list); err == nil && len(list) > 0 {
				out.Host = list[0]
			}
		}
	}
	if out.Host == "" && t.Headers != nil {
		out.Host = t.Headers["Host"]
	}
	return out
}

func sbOutboundToNode(ob sbOutbound) (Node, bool, error) {
	switch ob.Type {
	case "direct", "block", "dns", "selector", "urltest", "tor", "snell", "bridge":
		return Node{}, true, nil
	}
	if err := validateHostPort(ob.Server, ob.ServerPort); err != nil {
		return Node{}, false, err
	}
	n := Node{
		Name: firstNonEmpty(ob.Tag, ob.Server), Server: ob.Server, Port: ob.ServerPort,
		UUID: ob.UUID, Username: ob.Username, Password: ob.Password,
		Flow: ob.Flow, Network: ob.Network,
		TLS: sbTLSConvert(ob.TLS), Transport: sbTransportConvert(ob.Transport),
	}
	switch ob.Type {
	case "vless":
		n.Protocol = ProtoVLESS
		if err := validateUUID(ob.UUID); err != nil {
			return Node{}, false, err
		}
		n.SetExtra("packet_encoding", ob.PacketEncoding)
	case "vmess":
		n.Protocol = ProtoVMess
		n.Method = firstNonEmpty(ob.Security, "auto")
		if err := validateUUID(ob.UUID); err != nil {
			return Node{}, false, err
		}
		if ob.AlterID != 0 {
			n.SetExtra("alter_id", strconv.Itoa(ob.AlterID))
		}
		n.SetExtra("packet_encoding", ob.PacketEncoding)
	case "trojan":
		n.Protocol = ProtoTrojan
	case "shadowsocks":
		n.Protocol = ProtoShadowsocks
		n.Method = strings.ToLower(ob.Method)
		n.SetExtra("plugin", ob.Plugin)
		n.SetExtra("plugin_opts", ob.PluginOpts)
	case "hysteria2":
		n.Protocol = ProtoHysteria2
		if ob.Obfs != nil {
			n.SetExtra("obfs", ob.Obfs.Type)
			n.SetExtra("obfs_password", ob.Obfs.Password)
		}
		if ob.UpMbps != 0 {
			n.SetExtra("up_mbps", strconv.Itoa(ob.UpMbps))
		}
		if ob.DownMbps != 0 {
			n.SetExtra("down_mbps", strconv.Itoa(ob.DownMbps))
		}
	case "tuic":
		n.Protocol = ProtoTUIC
		if err := validateUUID(ob.UUID); err != nil {
			return Node{}, false, err
		}
		n.SetExtra("congestion_control", ob.CongestionControl)
		n.SetExtra("udp_relay_mode", ob.UDPRelayMode)
		if ob.UDPOverStream {
			n.SetExtra("udp_over_stream", "true")
		}
		if ob.ZeroRTT {
			n.SetExtra("zero_rtt", "true")
		}
		n.SetExtra("heartbeat", ob.Heartbeat)
	case "anytls":
		n.Protocol = ProtoAnyTLS
		if ob.Password == "" {
			return Node{}, false, errf("missing_password", "anytls outbound without password")
		}
	case "hysteria":
		n.Protocol = ProtoHysteria
		n.Password = ob.AuthStr
		n.SetExtra("auth_str", ob.AuthStr)
		if ob.Obfs != nil {
			n.SetExtra("obfs", ob.Obfs.Type)
		}
		n.SetExtra("up_mbps", strconv.Itoa(firstPositive(ob.UpMbps, 100)))
		n.SetExtra("down_mbps", strconv.Itoa(firstPositive(ob.DownMbps, 100)))
	case "ssh":
		n.Protocol = ProtoSSH
		n.Username = firstNonEmpty(ob.User, ob.Username)
		n.SetExtra("private_key", ob.PrivateKey)
		n.SetExtra("private_key_passphrase", ob.PrivateKeyPassphrase)
		if len(ob.HostKey) > 0 {
			n.SetExtra("host_key", ob.HostKey[0])
		}
	case "naive":
		n.Protocol = ProtoNaive
		if ob.Quic {
			n.SetExtra("quic", "true")
		}
	case "socks":
		n.Protocol = ProtoSOCKS
		n.SetExtra("version", firstNonEmpty(string(ob.Version), "5"))
	case "http":
		n.Protocol = ProtoHTTP
	case "wireguard": // legacy outbound form
		n.Protocol = ProtoWireGuard
		if err := validateWGKey(ob.PrivateKey); err != nil {
			return Node{}, false, errf("invalid_wg_key", "wireguard outbound private_key invalid")
		}
		if err := validateWGKey(ob.PeerPublic); err != nil {
			return Node{}, false, errf("invalid_wg_key", "wireguard outbound peer_public_key invalid")
		}
		n.WireGuard = &WGConfig{
			PrivateKey: ob.PrivateKey, Address: ob.LocalAddr, MTU: ob.MTU,
			Peers: []WGPeer{{
				PublicKey: ob.PeerPublic, PresharedKey: ob.PreShared,
				Endpoint:   fmt.Sprintf("%s:%d", ob.Server, ob.ServerPort),
				AllowedIPs: []string{"0.0.0.0/0", "::/0"},
				Reserved:   ob.Reserved,
			}},
		}
	default:
		return Node{}, false, errf("unsupported_singbox_type", "outbound type %q is not supported", ob.Type)
	}
	return n, false, nil
}

func sbEndpointToNode(ep sbEndpoint) (Node, error) {
	if err := validateWGKey(ep.PrivateKey); err != nil {
		return Node{}, errf("invalid_wg_key", "wireguard endpoint private_key invalid")
	}
	if len(ep.Peers) == 0 {
		return Node{}, errf("invalid_singbox_json", "wireguard endpoint without peers")
	}
	wg := &WGConfig{PrivateKey: ep.PrivateKey, Address: ep.Address, MTU: ep.MTU}
	for _, p := range ep.Peers {
		if err := validateWGKey(p.PublicKey); err != nil {
			return Node{}, errf("invalid_wg_key", "wireguard endpoint peer public_key invalid")
		}
		allowed := p.AllowedIPs
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
		wg.Peers = append(wg.Peers, WGPeer{
			PublicKey: p.PublicKey, PresharedKey: p.PreSharedKey,
			Endpoint:            fmt.Sprintf("%s:%d", p.Address, p.Port),
			AllowedIPs:          allowed,
			PersistentKeepalive: p.PersistentKeepalive,
			Reserved:            p.Reserved,
		})
	}
	first := ep.Peers[0]
	return Node{
		Name: firstNonEmpty(ep.Tag, first.Address), Protocol: ProtoWireGuard,
		Server: first.Address, Port: first.Port, WireGuard: wg,
	}, nil
}

func firstPositive(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}

// sbShadowTLSNode recombines a shadowtls outbound with its inner node.
func sbShadowTLSNode(shadow sbOutbound, inner Node) (Node, error) {
	if err := validateHostPort(shadow.Server, shadow.ServerPort); err != nil {
		return Node{}, err
	}
	innerURI, err := nodeToShareURI(inner)
	if err != nil {
		return Node{}, err
	}
	n := Node{
		Name: inner.Name, Protocol: ProtoShadowTLS,
		Server: shadow.Server, Port: shadow.ServerPort,
		Password: shadow.Password, TLS: sbTLSConvert(shadow.TLS),
	}
	if n.TLS == nil {
		n.TLS = &TLS{Enabled: true, ServerName: shadow.Server}
	}
	n.SetExtra("version", firstNonEmpty(string(shadow.Version), "3"))
	n.SetExtra("inner_uri", innerURI)
	return n, nil
}

// nodeToShareURI synthesizes a share URI for the common inner protocols of
// a ShadowTLS pair (shadowsocks above all).
func nodeToShareURI(n Node) (string, error) {
	esc := url.PathEscape
	switch n.Protocol {
	case ProtoShadowsocks:
		userinfo := base64.RawURLEncoding.EncodeToString(
			[]byte(n.Method + ":" + n.Password))
		uri := fmt.Sprintf("ss://%s@%s#%s", userinfo, n.Addr(), esc(n.Name))
		if plugin := n.Extra["plugin"]; plugin != "" {
			opts := plugin
			if o := n.Extra["plugin_opts"]; o != "" {
				opts += ";" + o
			}
			uri = fmt.Sprintf("ss://%s@%s/?plugin=%s#%s",
				userinfo, n.Addr(), url.QueryEscape(opts), esc(n.Name))
		}
		return uri, nil
	case ProtoTrojan:
		sni := n.Server
		if n.TLS != nil && n.TLS.ServerName != "" {
			sni = n.TLS.ServerName
		}
		return fmt.Sprintf("trojan://%s@%s?sni=%s#%s",
			esc(n.Password), n.Addr(), url.QueryEscape(sni), esc(n.Name)), nil
	case ProtoSOCKS:
		if n.Username != "" {
			return fmt.Sprintf("socks5://%s:%s@%s#%s",
				esc(n.Username), esc(n.Password), n.Addr(), esc(n.Name)), nil
		}
		return fmt.Sprintf("socks5://%s#%s", n.Addr(), esc(n.Name)), nil
	default:
		return "", errf("unsupported_shadowtls_inner",
			"shadowtls inner protocol %q cannot be recombined", n.Protocol)
	}
}
