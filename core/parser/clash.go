package parser

import (
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// flexInt accepts YAML ints and numeric strings (Clash ports are often quoted).
type flexInt int

func (f *flexInt) UnmarshalYAML(value *yaml.Node) error {
	var i int
	if err := value.Decode(&i); err == nil {
		*f = flexInt(i)
		return nil
	}
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return err
	}
	*f = flexInt(n)
	return nil
}

// flexStrings accepts a YAML string or list of strings.
type flexStrings []string

func (f *flexStrings) UnmarshalYAML(value *yaml.Node) error {
	var list []string
	if err := value.Decode(&list); err == nil {
		*f = list
		return nil
	}
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	*f = splitCSV(s)
	return nil
}

type clashProxy struct {
	Name     string  `yaml:"name"`
	Type     string  `yaml:"type"`
	Server   string  `yaml:"server"`
	Port     flexInt `yaml:"port"`
	UUID     string  `yaml:"uuid"`
	Username string  `yaml:"username"`
	Password string  `yaml:"password"`
	Cipher   string  `yaml:"cipher"`
	Flow     string  `yaml:"flow"`
	Network  string  `yaml:"network"`
	UDP      *bool   `yaml:"udp"`

	TLS               bool        `yaml:"tls"`
	ServerName        string      `yaml:"servername"`
	SNI               string      `yaml:"sni"`
	ALPN              flexStrings `yaml:"alpn"`
	Fingerprint       string      `yaml:"client-fingerprint"`
	SkipCertVerify    bool        `yaml:"skip-cert-verify"`
	PacketEncoding    string      `yaml:"packet-encoding"`
	AlterID           flexInt     `yaml:"alterId"`
	Plugin            string      `yaml:"plugin"`
	PluginOpts        any         `yaml:"plugin-opts"`
	Obfs              string      `yaml:"obfs"`
	ObfsPassword      string      `yaml:"obfs-password"`
	UpMbps            flexInt     `yaml:"up"`
	DownMbps          flexInt     `yaml:"down"`
	CongestionControl string      `yaml:"congestion-controller"`
	UDPRelayMode      string      `yaml:"udp-relay-mode"`
	DisableSNI        bool        `yaml:"disable-sni"`
	ReduceRTT         bool        `yaml:"reduce-rtt"`
	HeartbeatInterval flexInt     `yaml:"heartbeat-interval"`
	AuthStr           string      `yaml:"auth-str"`
	Auth              string      `yaml:"auth"`
	Quic              bool        `yaml:"quic"`
	PrivateKeyPass    string      `yaml:"private-key-passphrase"`
	IdleCheck         string      `yaml:"idle-session-check-interval"`
	IdleTimeout       string      `yaml:"idle-session-timeout"`
	MinIdle           flexInt     `yaml:"min-idle-session"`

	RealityOpts *struct {
		PublicKey string `yaml:"public-key"`
		ShortID   string `yaml:"short-id"`
	} `yaml:"reality-opts"`
	WSOpts *struct {
		Path    string            `yaml:"path"`
		Headers map[string]string `yaml:"headers"`
	} `yaml:"ws-opts"`
	GRPCOpts *struct {
		ServiceName string `yaml:"grpc-service-name"`
	} `yaml:"grpc-opts"`
	H2Opts *struct {
		Path string      `yaml:"path"`
		Host flexStrings `yaml:"host"`
	} `yaml:"h2-opts"`
	HTTPOpts *struct {
		Path    flexStrings         `yaml:"path"`
		Headers map[string][]string `yaml:"headers"`
	} `yaml:"http-opts"`

	// WireGuard (Clash/mihomo style)
	PrivateKey   string      `yaml:"private-key"`
	PublicKey    string      `yaml:"public-key"`
	PresharedKey string      `yaml:"pre-shared-key"`
	IP           string      `yaml:"ip"`
	IPv6         string      `yaml:"ipv6"`
	MTU          flexInt     `yaml:"mtu"`
	DNS          flexStrings `yaml:"dns"`
	Reserved     []int       `yaml:"reserved"`
	AllowedIPs   flexStrings `yaml:"allowed-ips"`
	Keepalive    flexInt     `yaml:"persistent-keepalive"`
	Peers        []struct {
		Server       string      `yaml:"server"`
		Port         flexInt     `yaml:"port"`
		PublicKey    string      `yaml:"public-key"`
		PresharedKey string      `yaml:"pre-shared-key"`
		AllowedIPs   flexStrings `yaml:"allowed-ips"`
		Reserved     []int       `yaml:"reserved"`
		Keepalive    flexInt     `yaml:"persistent-keepalive"`
	} `yaml:"peers"`
}

type clashConfig struct {
	Proxies []clashProxy `yaml:"proxies"`
}

// ParseClashYAML parses the proxies: list of a Clash/mihomo config.
func ParseClashYAML(text string) (Result, error) {
	var cfg clashConfig
	if err := yaml.Unmarshal([]byte(text), &cfg); err != nil {
		return Result{}, errf("invalid_clash_yaml", "cannot parse YAML: %v", err)
	}
	if len(cfg.Proxies) == 0 {
		return Result{}, errf("invalid_clash_yaml", "no proxies: entries found")
	}
	res := Result{Kind: KindClashYAML}
	for _, p := range cfg.Proxies {
		node, err := clashToNode(p)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped proxy %q: %v", p.Name, err))
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	if len(res.Nodes) == 0 {
		return Result{}, errf("invalid_clash_yaml", "no supported proxies in YAML")
	}
	return res, nil
}

func clashToNode(p clashProxy) (Node, error) {
	if err := validateHostPort(p.Server, int(p.Port)); err != nil {
		return Node{}, err
	}
	n := Node{
		Name: firstNonEmpty(p.Name, p.Server), Server: p.Server, Port: int(p.Port),
		UUID: p.UUID, Username: p.Username, Password: p.Password, Flow: p.Flow,
	}
	typ := strings.ToLower(p.Type)
	switch typ {
	case "vless":
		n.Protocol = ProtoVLESS
		if err := validateUUID(p.UUID); err != nil {
			return Node{}, err
		}
	case "vmess":
		n.Protocol = ProtoVMess
		n.Method = firstNonEmpty(p.Cipher, "auto")
		if err := validateUUID(p.UUID); err != nil {
			return Node{}, err
		}
		if p.AlterID != 0 {
			n.SetExtra("alter_id", strconv.Itoa(int(p.AlterID)))
		}
	case "trojan":
		n.Protocol = ProtoTrojan
		if p.Password == "" {
			return Node{}, errf("missing_password", "trojan proxy without password")
		}
	case "ss", "shadowsocks":
		n.Protocol = ProtoShadowsocks
		n.Method = strings.ToLower(p.Cipher)
		if !ssMethods[n.Method] {
			return Node{}, errf("unsupported_ss_method", "method %q", p.Cipher)
		}
		n.SetExtra("plugin", p.Plugin)
		if strings.EqualFold(p.Plugin, "shadow-tls") {
			return clashShadowTLS(p, n)
		}
	case "hysteria2", "hy2":
		n.Protocol = ProtoHysteria2
		if p.Password == "" {
			return Node{}, errf("missing_password", "hysteria2 proxy without password")
		}
		n.SetExtra("obfs", p.Obfs)
		n.SetExtra("obfs_password", p.ObfsPassword)
		if p.UpMbps != 0 {
			n.SetExtra("up_mbps", strconv.Itoa(int(p.UpMbps)))
		}
		if p.DownMbps != 0 {
			n.SetExtra("down_mbps", strconv.Itoa(int(p.DownMbps)))
		}
	case "tuic":
		n.Protocol = ProtoTUIC
		if err := validateUUID(p.UUID); err != nil {
			return Node{}, err
		}
		n.SetExtra("congestion_control", p.CongestionControl)
		n.SetExtra("udp_relay_mode", p.UDPRelayMode)
		if p.ReduceRTT {
			n.SetExtra("zero_rtt", "true")
		}
	case "anytls":
		n.Protocol = ProtoAnyTLS
		if p.Password == "" {
			return Node{}, errf("missing_password", "anytls proxy without password")
		}
		n.SetExtra("idle_session_check_interval", p.IdleCheck)
		n.SetExtra("idle_session_timeout", p.IdleTimeout)
		if p.MinIdle != 0 {
			n.SetExtra("min_idle_session", strconv.Itoa(int(p.MinIdle)))
		}
	case "hysteria":
		n.Protocol = ProtoHysteria
		n.Password = firstNonEmpty(p.AuthStr, p.Auth, p.Password)
		n.SetExtra("auth_str", n.Password)
		n.SetExtra("obfs", p.Obfs)
		n.SetExtra("up_mbps", strconv.Itoa(firstPositive(int(p.UpMbps), 100)))
		n.SetExtra("down_mbps", strconv.Itoa(firstPositive(int(p.DownMbps), 100)))
	case "ssh":
		n.Protocol = ProtoSSH
		n.SetExtra("private_key", p.PrivateKey)
		n.SetExtra("private_key_passphrase", p.PrivateKeyPass)
		if p.Username == "" {
			return Node{}, errf("missing_username", "ssh proxy without username")
		}
	case "naive":
		n.Protocol = ProtoNaive
		if p.Quic {
			n.SetExtra("quic", "true")
		}
	case "socks5", "socks":
		n.Protocol = ProtoSOCKS
		n.SetExtra("version", "5")
	case "http":
		n.Protocol = ProtoHTTP
	case "wireguard", "wg":
		n.Protocol = ProtoWireGuard
		wg, err := clashWireGuard(p)
		if err != nil {
			return Node{}, err
		}
		n.WireGuard = wg
		return n, nil
	default:
		return Node{}, errf("unsupported_clash_type", "clash proxy type %q is not supported", p.Type)
	}

	// Transport
	net := strings.ToLower(firstNonEmpty(p.Network, "tcp"))
	if net == "h2" {
		net = "http"
	}
	if net == "splithttp" {
		net = "xhttp"
	}
	tr := &Transport{Type: net, Path: "/"}
	switch net {
	case "ws":
		if p.WSOpts != nil {
			tr.Path = firstNonEmpty(p.WSOpts.Path, "/")
			tr.Headers = p.WSOpts.Headers
			tr.Host = p.WSOpts.Headers["Host"]
		}
	case "grpc":
		tr.Path = ""
		if p.GRPCOpts != nil {
			tr.ServiceName = p.GRPCOpts.ServiceName
		}
	case "http":
		if p.H2Opts != nil {
			tr.Path = firstNonEmpty(p.H2Opts.Path, "/")
			if len(p.H2Opts.Host) > 0 {
				tr.Host = p.H2Opts.Host[0]
			}
		}
		if p.HTTPOpts != nil && len(p.HTTPOpts.Path) > 0 {
			tr.Path = p.HTTPOpts.Path[0]
		}
	case "tcp":
		tr.Path = ""
	}
	n.Transport = tr

	// TLS: trojan/hy2/tuic always; others when tls: true or reality-opts set.
	needsTLS := p.TLS || p.RealityOpts != nil ||
		n.Protocol == ProtoTrojan || n.Protocol == ProtoHysteria2 || n.Protocol == ProtoTUIC ||
		n.Protocol == ProtoAnyTLS || n.Protocol == ProtoHysteria || n.Protocol == ProtoNaive
	if needsTLS {
		tls := &TLS{
			Enabled:     true,
			ServerName:  firstNonEmpty(p.ServerName, p.SNI, tr.Host),
			ALPN:        []string(p.ALPN),
			Fingerprint: p.Fingerprint,
			Insecure:    p.SkipCertVerify,
		}
		if p.RealityOpts != nil {
			tls.Reality = &Reality{
				Enabled:   true,
				PublicKey: p.RealityOpts.PublicKey,
				ShortID:   p.RealityOpts.ShortID,
			}
			if tls.Fingerprint == "" {
				tls.Fingerprint = "chrome"
			}
		}
		n.TLS = tls
	}
	n.SetExtra("packet_encoding", p.PacketEncoding)
	if p.UDP != nil && !*p.UDP {
		n.SetExtra("udp", "false")
	}
	return n, nil
}

func clashWireGuard(p clashProxy) (*WGConfig, error) {
	if err := validateWGKey(p.PrivateKey); err != nil {
		return nil, errf("invalid_wg_key", "clash wireguard private-key invalid")
	}
	wg := &WGConfig{PrivateKey: p.PrivateKey, MTU: int(p.MTU), DNS: []string(p.DNS)}
	if p.IP != "" {
		addr := p.IP
		if !strings.Contains(addr, "/") {
			addr += "/32"
		}
		wg.Address = append(wg.Address, addr)
	}
	if p.IPv6 != "" {
		addr := p.IPv6
		if !strings.Contains(addr, "/") {
			addr += "/128"
		}
		wg.Address = append(wg.Address, addr)
	}
	if len(p.Peers) > 0 {
		for _, peer := range p.Peers {
			if err := validateWGKey(peer.PublicKey); err != nil {
				return nil, errf("invalid_wg_key", "clash wireguard peer public-key invalid")
			}
			allowed := []string(peer.AllowedIPs)
			if len(allowed) == 0 {
				allowed = []string{"0.0.0.0/0", "::/0"}
			}
			wg.Peers = append(wg.Peers, WGPeer{
				PublicKey:           peer.PublicKey,
				PresharedKey:        peer.PresharedKey,
				Endpoint:            fmt.Sprintf("%s:%d", peer.Server, int(peer.Port)),
				AllowedIPs:          allowed,
				PersistentKeepalive: int(peer.Keepalive),
				Reserved:            peer.Reserved,
			})
		}
		return wg, nil
	}
	if err := validateWGKey(p.PublicKey); err != nil {
		return nil, errf("invalid_wg_key", "clash wireguard public-key invalid")
	}
	allowed := []string(p.AllowedIPs)
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	wg.Peers = []WGPeer{{
		PublicKey:           p.PublicKey,
		PresharedKey:        p.PresharedKey,
		Endpoint:            fmt.Sprintf("%s:%d", p.Server, int(p.Port)),
		AllowedIPs:          allowed,
		PersistentKeepalive: int(p.Keepalive),
		Reserved:            p.Reserved,
	}}
	return wg, nil
}

// clashShadowTLS converts a Clash ss proxy with plugin: shadow-tls into a
// shadowtls Node whose inner_uri is the plain ss config. plugin-opts carry
// host (SNI), password and version; the outer server/port are the ss ones.
func clashShadowTLS(p clashProxy, ss Node) (Node, error) {
	opts, _ := p.PluginOpts.(map[string]any)
	get := func(key string) string {
		if v, ok := opts[key].(string); ok {
			return v
		}
		return ""
	}
	inner := ss
	inner.Extra = nil
	innerURI, err := nodeToShareURI(inner)
	if err != nil {
		return Node{}, err
	}
	version := "3"
	if v, ok := opts["version"].(int); ok && v != 0 {
		version = strconv.Itoa(v)
	} else if v := get("version"); v != "" {
		version = v
	}
	n := Node{
		Name: ss.Name, Protocol: ProtoShadowTLS, Server: p.Server, Port: int(p.Port),
		Password: get("password"),
		TLS: &TLS{
			Enabled:    true,
			ServerName: firstNonEmpty(get("host"), p.ServerName, p.SNI, p.Server),
			Insecure:   p.SkipCertVerify,
		},
	}
	n.SetExtra("version", version)
	n.SetExtra("inner_uri", innerURI)
	return n, nil
}
