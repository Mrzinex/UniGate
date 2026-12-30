// Package parser implements UniGate's universal config importer: subscription
// URLs, single proxy URIs, URI lists, base64 blobs, WireGuard .conf/.zip,
// Clash YAML and sing-box JSON, all normalised into a common Node model.
//
// Secrets in Node fields must never be logged by callers.
package parser

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Protocol identifies a proxy protocol.
type Protocol string

const (
	ProtoVLESS       Protocol = "vless"
	ProtoVMess       Protocol = "vmess"
	ProtoTrojan      Protocol = "trojan"
	ProtoShadowsocks Protocol = "shadowsocks"
	ProtoHysteria2   Protocol = "hysteria2"
	ProtoTUIC        Protocol = "tuic"
	ProtoSOCKS       Protocol = "socks"
	ProtoHTTP        Protocol = "http"
	ProtoWireGuard   Protocol = "wireguard"
	ProtoMTProto     Protocol = "mtproto"
	ProtoAnyTLS      Protocol = "anytls"
	ProtoHysteria    Protocol = "hysteria" // Hysteria v1
	ProtoSSH         Protocol = "ssh"
	ProtoNaive       Protocol = "naive"
	ProtoShadowTLS   Protocol = "shadowtls"
	ProtoOpenVPN     Protocol = "openvpn"
)

// Import kinds reported in Result.Kind.
const (
	KindSubscriptionURL = "subscription_url"
	KindURI             = "uri"
	KindURIList         = "uri_list"
	KindBase64          = "base64"
	KindWireGuardConf   = "wireguard_conf"
	KindWireGuardZip    = "wireguard_zip"
	KindClashYAML       = "clash_yaml"
	KindSingBoxJSON     = "singbox_json"
	KindMTProto         = "mtproto"
	KindXrayJSON        = "xray_json"
	KindSIP008          = "sip008"
	KindINIProfile      = "ini_profile"
	KindOpenVPN         = "openvpn"
	KindSSYAML          = "ss_yaml"
)

// Transport describes a stream transport (ws/grpc/httpupgrade/xhttp/...).
type Transport struct {
	Type        string            `json:"type,omitempty"` // tcp|ws|grpc|http|httpupgrade|xhttp|splithttp|quic
	Path        string            `json:"path,omitempty"`
	Host        string            `json:"host,omitempty"`
	ServiceName string            `json:"service_name,omitempty"`
	Mode        string            `json:"mode,omitempty"` // xhttp mode, grpc mode
	Headers     map[string]string `json:"headers,omitempty"`
}

// Reality holds REALITY parameters (client side).
type Reality struct {
	Enabled   bool   `json:"enabled,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
	SpiderX   string `json:"spider_x,omitempty"`
}

// TLS holds TLS / uTLS / REALITY client parameters.
type TLS struct {
	Enabled     bool     `json:"enabled,omitempty"`
	ServerName  string   `json:"server_name,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"` // uTLS fingerprint, e.g. chrome
	Insecure    bool     `json:"insecure,omitempty"`
	Reality     *Reality `json:"reality,omitempty"`
}

// WGPeer is one WireGuard peer.
type WGPeer struct {
	PublicKey           string   `json:"public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	Endpoint            string   `json:"endpoint,omitempty"` // host:port
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"` // seconds
	Reserved            []int    `json:"reserved,omitempty"`             // 3 bytes, WARP style
}

// WGConfig is a WireGuard interface configuration.
type WGConfig struct {
	PrivateKey string   `json:"private_key"`
	Address    []string `json:"address,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	ListenPort int      `json:"listen_port,omitempty"`
	Peers      []WGPeer `json:"peers,omitempty"`
}

// Node is the common model for every importable proxy node.
type Node struct {
	Name     string   `json:"name"`
	Protocol Protocol `json:"protocol"`
	Server   string   `json:"server"`
	Port     int      `json:"port"`

	UUID     string `json:"uuid,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Method   string `json:"method,omitempty"` // shadowsocks cipher / vmess security
	Flow     string `json:"flow,omitempty"`   // e.g. xtls-rprx-vision
	Network  string `json:"network,omitempty"`

	Transport *Transport `json:"transport,omitempty"`
	TLS       *TLS       `json:"tls,omitempty"`
	WireGuard *WGConfig  `json:"wireguard,omitempty"`

	// Extra carries protocol-specific options that do not merit a field:
	// packet_encoding, alter_id, plugin, plugin_opts, obfs, obfs_password,
	// congestion_control, udp_relay_mode, udp_over_stream, zero_rtt,
	// heartbeat, up_mbps, down_mbps, version (socks/shadowtls), udp
	// (true/false), auth_str (hysteria), private_key (ssh), quic (naive),
	// inner_uri (shadowtls), outline_prefix (ss), and for openvpn: proto,
	// remotes, ca, cert, key, tls_auth, tls_crypt, key_direction, cipher,
	// auth.
	Extra map[string]string `json:"extra,omitempty"`

	Raw string `json:"raw,omitempty"` // original URI / source text, if any
}

// Addr returns host:port for dialing.
func (n Node) Addr() string {
	return net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
}

// HasCredentials reports whether the node carries the secret material its
// protocol needs to actually connect (as opposed to a bare
// name/protocol/server/port stub).
func (n Node) HasCredentials() bool {
	return n.UUID != "" || n.Password != "" || n.Username != "" ||
		n.WireGuard != nil || n.Extra["private_key"] != "" ||
		n.Extra["inner_uri"] != "" || n.Extra["ca"] != ""
}

// Hydrated returns a copy of the node with missing connection fields
// restored from its Raw URI. Callers that persist only a node stub plus
// the original URI (the app's probe payload does exactly this) would
// otherwise build credential-less outbounds — empty UUID, no TLS, no
// transport — that every real server rejects, which surfaces as a
// blanket probe "timeout". Fields already set on the stub (name,
// server, port, protocol) win over the parsed URI so renames and
// endpoint overrides survive. A node that already has credentials, has
// no URI raw form, or whose raw form does not parse is returned
// unchanged; parse errors are deliberately swallowed here because they
// can echo the raw secret-bearing URI.
func (n Node) Hydrated() Node {
	if n.HasCredentials() || !strings.Contains(n.Raw, "://") {
		return n
	}
	parsed, err := ParseURI(n.Raw)
	if err != nil {
		return n
	}
	if n.Name != "" {
		parsed.Name = n.Name
	}
	if n.Server != "" {
		parsed.Server = n.Server
	}
	if n.Port != 0 {
		parsed.Port = n.Port
	}
	if n.Protocol != "" {
		parsed.Protocol = n.Protocol
	}
	return parsed
}

// SetExtra sets an Extra key, allocating the map lazily. Empty values are skipped.
func (n *Node) SetExtra(key, value string) {
	if value == "" {
		return
	}
	if n.Extra == nil {
		n.Extra = map[string]string{}
	}
	n.Extra[key] = value
}

// MTProtoProxy is a Telegram MTProto proxy; kept separate from Node because it
// cannot carry general traffic and is handed to Telegram clients directly.
type MTProtoProxy struct {
	Name   string `json:"name,omitempty"`
	Server string `json:"server"`
	Port   int    `json:"port"`
	Secret string `json:"secret"`
	Raw    string `json:"raw,omitempty"`
}

// SubscriptionMeta is metadata from subscription response headers.
type SubscriptionMeta struct {
	URL            string `json:"url,omitempty"`
	Title          string `json:"title,omitempty"`
	Upload         int64  `json:"upload,omitempty"`   // bytes used
	Download       int64  `json:"download,omitempty"` // bytes used
	Total          int64  `json:"total,omitempty"`    // bytes quota, 0 = unlimited/unknown
	Expire         int64  `json:"expire,omitempty"`   // unix seconds, 0 = never/unknown
	UpdateInterval int64  `json:"update_interval_hours,omitempty"`
	SupportURL     string `json:"support_url,omitempty"`
	WebPageURL     string `json:"web_page_url,omitempty"`
}

// Result is the outcome of an import.
type Result struct {
	Kind         string            `json:"kind"`
	Nodes        []Node            `json:"nodes"`
	MTProto      []MTProtoProxy    `json:"mtproto,omitempty"`
	Subscription *SubscriptionMeta `json:"subscription,omitempty"`
	Warnings     []string          `json:"warnings,omitempty"`
}

// Error is a structured parse error. Code is machine-readable.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func validateHostPort(server string, port int) error {
	if strings.TrimSpace(server) == "" {
		return errf("missing_server", "server is empty")
	}
	if strings.ContainsAny(server, " \t\r\n/") {
		return errf("invalid_server", "server %q contains illegal characters", server)
	}
	if port < 1 || port > 65535 {
		return errf("invalid_port", "port %d out of range", port)
	}
	return nil
}

func validateUUID(s string) error {
	if len(s) != 36 {
		return errf("invalid_uuid", "uuid must be canonical 36-char form")
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return errf("invalid_uuid", "uuid must be canonical 36-char form")
			}
		default:
			if !isHex(byte(c)) {
				return errf("invalid_uuid", "uuid contains non-hex character")
			}
		}
	}
	return nil
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}
