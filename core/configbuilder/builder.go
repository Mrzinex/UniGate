// Package configbuilder compiles UniGate settings (selected nodes, routing,
// WARP chain, gaming mode, split tunnel) into a sing-box JSON config.
//
// WireGuard note: modern sing-box (>=1.11, required since 1.13 removed the
// legacy form) represents WireGuard as an *endpoint*, not an outbound.
// Endpoints support the same detour dial field, so WARP-over-proxy chaining
// is expressed as endpoints[].detour = <active proxy tag>, and endpoint tags
// are valid route/selector targets.
package configbuilder

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/Mrzinex/UniGate/core/parser"
	"github.com/Mrzinex/UniGate/core/warp"
)

// Modes.
const (
	ModeManual    = "manual"
	ModeAutopilot = "autopilot"
)

// Warp modes.
const (
	WarpAll   = "all"
	WarpSmart = "smart"
)

// DefaultDNSBootstrapServer is the direct bootstrap resolver used on
// Android (see Settings.DNSBootstrapServer).
const DefaultDNSBootstrapServer = "1.1.1.1"

// Warning codes.
const (
	WarnWarpUDPUnsupported   = "warp_udp_unsupported"
	WarnTransportUnsupported = "transport_unsupported"
	WarnGamingJitterLock     = "gaming_jitter_lock"
	WarnOutlinePrefix        = "outline_prefix_unsupported"
)

// DefaultWarpSmartDomains are routed through WARP in smart mode: services
// known to reject datacenter/proxy IPs or geo-restrict by exit country.
var DefaultWarpSmartDomains = []string{
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"google.com", "gemini.google.com", "generativelanguage.googleapis.com",
	"aistudio.google.com", "cloudflare.com", "anthropic.com", "claude.ai",
	"netflix.com", "spotify.com", "paypal.com", "disneyplus.com",
	"hulu.com", "max.com", "primevideo.com",
}

// RoutingSettings controls rule-sets and custom rules.
type RoutingSettings struct {
	BypassIran    bool `json:"bypass_iran,omitempty"`
	BypassPrivate bool `json:"bypass_private,omitempty"`
	AdBlock       bool `json:"adblock,omitempty"`

	DirectDomains []string `json:"direct_domains,omitempty"`
	ProxyDomains  []string `json:"proxy_domains,omitempty"`
	BlockDomains  []string `json:"block_domains,omitempty"`
	DirectIPs     []string `json:"direct_ips,omitempty"`
	ProxyIPs      []string `json:"proxy_ips,omitempty"`
	BlockIPs      []string `json:"block_ips,omitempty"`

	// Final overrides the route final outbound tag (must exist).
	Final string `json:"final,omitempty"`
}

// WarpSettings describes the WARP endpoint chained over the active proxy.
type WarpSettings struct {
	Enabled       bool     `json:"enabled,omitempty"`
	Mode          string   `json:"mode,omitempty"` // all|smart
	PrivateKey    string   `json:"private_key,omitempty"`
	Addresses     []string `json:"addresses,omitempty"`
	PeerPublicKey string   `json:"peer_public_key,omitempty"`
	Endpoint      string   `json:"endpoint,omitempty"` // host:port
	Reserved      []int    `json:"reserved,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	CustomDomains []string `json:"custom_domains,omitempty"` // extra smart-mode suffixes
}

// WarpSettingsFromAccount converts a registered warp.Account. The account
// token/license are intentionally not copied into config settings.
func WarpSettingsFromAccount(account *warp.Account, mode string) WarpSettings {
	if account == nil {
		return WarpSettings{}
	}
	return WarpSettings{
		Enabled:       true,
		Mode:          mode,
		PrivateKey:    account.PrivateKey,
		Addresses:     account.Addresses,
		PeerPublicKey: account.PeerPublic,
		Endpoint:      account.Endpoint,
		Reserved:      account.Reserved,
		MTU:           1280,
	}
}

// SplitTunnelSettings: packages apply to the TUN inbound (Android),
// processes become route rules (desktop, requires find_process).
type SplitTunnelSettings struct {
	IncludePackages  []string `json:"include_packages,omitempty"`
	ExcludePackages  []string `json:"exclude_packages,omitempty"`
	IncludeProcesses []string `json:"include_processes,omitempty"`
	ExcludeProcesses []string `json:"exclude_processes,omitempty"`
}

// TUNSettings controls the TUN inbound. Pointer bools distinguish
// "unset" (use default) from explicit false.
type TUNSettings struct {
	Enabled       *bool    `json:"enabled,omitempty"`
	InterfaceName string   `json:"interface_name,omitempty"`
	Address       []string `json:"address,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	Stack         string   `json:"stack,omitempty"` // system|gvisor|mixed
	AutoRoute     *bool    `json:"auto_route,omitempty"`
	StrictRoute   *bool    `json:"strict_route,omitempty"`
}

// Settings is the full compiler input.
type Settings struct {
	Mode     string        `json:"mode,omitempty"` // manual|autopilot
	Nodes    []parser.Node `json:"nodes"`
	Selected string        `json:"selected,omitempty"` // node name or tag (manual)
	Platform string        `json:"platform,omitempty"` // android|ios|windows|linux|darwin
	Gaming   bool          `json:"gaming,omitempty"`

	// KillSwitch removes every direct-egress rule (bypass presets,
	// custom direct domains/IPs, split-tunnel excludes) and forces
	// strict_route, so traffic can only leave through the tunnel or
	// not at all.
	KillSwitch bool `json:"kill_switch,omitempty"`

	Routing     RoutingSettings     `json:"routing,omitempty"`
	Warp        WarpSettings        `json:"warp,omitempty"`
	SplitTunnel SplitTunnelSettings `json:"split_tunnel,omitempty"`
	TUN         TUNSettings         `json:"tun,omitempty"`

	MixedPort    int    `json:"mixed_port,omitempty"` // default 2080
	DisableMixed bool   `json:"disable_mixed,omitempty"`
	LogLevel     string `json:"log_level,omitempty"`
	// CacheFilePath is sing-box's cache_file location (rule-set cache,
	// selector persistence). Empty disables cache_file entirely: the
	// sing-box default (cache.db in the process cwd) is unwritable for
	// an Android app process (cwd is "/"), and a cache_file open
	// failure is fatal at instance start, so defaulting to it made
	// every Android start fail behind an established TUN. Apps that
	// want the rule-set cache must pass an absolute path inside their
	// private storage.
	CacheFilePath string `json:"cache_file_path,omitempty"`

	// DNSBootstrapServer is the plain DNS server (IP literal) used for
	// the direct "dns-local" resolver on Android, where sing-box's
	// type=local transport cannot work: it reads /etc/resolv.conf,
	// which does not exist on Android, and falls back to 127.0.0.1:53
	// where nothing listens. That resolver is also the route
	// default_domain_resolver, so every outbound dial to a node
	// hostname failed to resolve. Empty = DefaultDNSBootstrapServer.
	DNSBootstrapServer string `json:"dns_bootstrap_server,omitempty"`

	URLTestURL       string `json:"urltest_url,omitempty"`
	URLTestInterval  string `json:"urltest_interval,omitempty"`
	URLTestTolerance int    `json:"urltest_tolerance,omitempty"` // ms
}

// Warning is a structured, non-fatal build warning.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Result is the compiler output.
type Result struct {
	Config    json.RawMessage `json:"config"`
	Warnings  []Warning       `json:"warnings,omitempty"`
	ActiveTag string          `json:"active_tag"` // selector/urltest tag traffic uses
	FinalTag  string          `json:"final_tag"`  // route.final
	NodeTags  []string        `json:"node_tags"`  // parallel to Settings.Nodes
}

// Error is a structured build error.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

var reservedTags = map[string]bool{
	"direct": true, "block": true, "proxy": true, "auto": true,
	"gaming": true, "warp": true, "tun-in": true, "mixed-in": true,
	"dns-remote": true, "dns-local": true, "dns": true,
}

// NodeTagsFor assigns unique, stable tags to nodes.
func NodeTagsFor(nodes []parser.Node) []string {
	used := map[string]bool{}
	for tag := range reservedTags {
		used[tag] = true
	}
	tags := make([]string, len(nodes))
	for i, n := range nodes {
		base := sanitizeTag(n.Name)
		if base == "" {
			base = fmt.Sprintf("%s-%d", n.Protocol, i+1)
		}
		tag := base
		for suffix := 2; used[tag]; suffix++ {
			tag = fmt.Sprintf("%s-%d", base, suffix)
		}
		used[tag] = true
		tags[i] = tag
	}
	return tags
}

func sanitizeTag(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-.")
}

// SupportsUDP reports whether a node can carry UDP traffic, which the WARP
// WireGuard chain requires from the underlying proxy.
//
// Heuristic: QUIC protocols (hysteria2/tuic), WireGuard, trojan (UDP over
// TCP) and shadowsocks carry UDP. SOCKS5 supports UDP associate (SOCKS4
// does not). VLESS/VMess need packet encoding (xudp/packetaddr); the
// xtls-rprx-vision flow implies xudp and the builder enables it. HTTP
// proxies never carry UDP. An explicit Extra["udp"]="false" (e.g. Clash
// udp: false) overrides everything.
func SupportsUDP(n parser.Node) bool {
	if n.Extra["udp"] == "false" {
		return false
	}
	switch n.Protocol {
	case parser.ProtoHysteria2, parser.ProtoHysteria, parser.ProtoTUIC,
		parser.ProtoWireGuard, parser.ProtoTrojan, parser.ProtoShadowsocks,
		parser.ProtoShadowTLS:
		return n.Network != "tcp"
	case parser.ProtoNaive:
		return n.Extra["quic"] == "true"
	case parser.ProtoOpenVPN:
		return n.Extra["proto"] != "tcp"
	case parser.ProtoSOCKS:
		return n.Extra["version"] != "4"
	case parser.ProtoVLESS, parser.ProtoVMess:
		if n.Flow == "xtls-rprx-vision" {
			return true
		}
		enc := n.Extra["packet_encoding"]
		return enc == "xudp" || enc == "packetaddr"
	default: // http, mtproto, unknown
		return false
	}
}

// Build compiles settings into a validated sing-box JSON config.
func Build(s Settings) (Result, error) {
	if len(s.Nodes) == 0 {
		return Result{}, errf("no_nodes", "at least one node is required")
	}
	mode := s.Mode
	if mode == "" {
		mode = ModeManual
	}
	if mode != ModeManual && mode != ModeAutopilot {
		return Result{}, errf("invalid_mode", "mode must be manual or autopilot")
	}
	// Restore credentials/transport/TLS from Raw URIs for stub nodes
	// (name/protocol/server/port only); see parser.Node.Hydrated.
	for i := range s.Nodes {
		s.Nodes[i] = s.Nodes[i].Hydrated()
	}
	tags := NodeTagsFor(s.Nodes)
	var warnings []Warning

	// Node outbounds / endpoints.
	var outbounds []any
	var endpoints []any
	for i, node := range s.Nodes {
		obj, extras, isEndpoint, nodeWarnings, err := NodeOutbounds(node, tags[i], s.Gaming)
		if err != nil {
			return Result{}, err
		}
		warnings = append(warnings, nodeWarnings...)
		if isEndpoint {
			endpoints = append(endpoints, obj)
		} else {
			outbounds = append(outbounds, obj)
			for _, extra := range extras {
				outbounds = append(outbounds, extra)
			}
		}
	}

	// Active group: selector (manual), urltest (autopilot), or gaming
	// urltest with a large tolerance ("Jitter-Lock": once a node wins, it
	// is only replaced by a dramatically better one, avoiding mid-game
	// switches; hysteria2 nodes are ordered first for lowest jitter).
	orderedTags := orderTagsForMode(s, tags)
	activeTag := "proxy"
	switch {
	case s.Gaming:
		activeTag = "gaming"
		tolerance := s.URLTestTolerance
		if tolerance <= 0 {
			tolerance = 1500
		}
		interval := s.URLTestInterval
		if interval == "" {
			interval = "3m"
		}
		outbounds = append(outbounds, map[string]any{
			"type": "urltest", "tag": activeTag, "outbounds": orderedTags,
			"url": urlTestURL(s), "interval": interval, "tolerance": tolerance,
		})
		warnings = append(warnings, Warning{
			Code:    WarnGamingJitterLock,
			Message: "gaming mode locks onto the best node via urltest with large tolerance; manual selection is overridden",
		})
	case mode == ModeAutopilot:
		activeTag = "auto"
		interval := s.URLTestInterval
		if interval == "" {
			interval = "3m"
		}
		tolerance := s.URLTestTolerance
		if tolerance <= 0 {
			tolerance = 50
		}
		outbounds = append(outbounds, map[string]any{
			"type": "urltest", "tag": activeTag, "outbounds": orderedTags,
			"url": urlTestURL(s), "interval": interval, "tolerance": tolerance,
		})
	default:
		selected := selectTag(s, tags)
		outbounds = append(outbounds, map[string]any{
			"type": "selector", "tag": activeTag, "outbounds": tags,
			"default": selected,
		})
	}
	outbounds = append(outbounds,
		map[string]any{"type": "direct", "tag": "direct"},
		map[string]any{"type": "block", "tag": "block"},
	)

	// WARP endpoint chained over the active proxy.
	finalTag := activeTag
	warpMode := s.Warp.Mode
	if warpMode == "" {
		warpMode = WarpAll
	}
	if s.Warp.Enabled {
		if warpMode != WarpAll && warpMode != WarpSmart {
			return Result{}, errf("invalid_warp_mode", "warp mode must be all or smart")
		}
		endpoint, err := warpEndpoint(s.Warp, activeTag, s.Gaming)
		if err != nil {
			return Result{}, err
		}
		endpoints = append(endpoints, endpoint)
		if warpMode == WarpAll {
			finalTag = "warp"
		}
		if !warpUnderlyingSupportsUDP(s, mode) {
			warnings = append(warnings, Warning{
				Code: WarnWarpUDPUnsupported,
				Message: "underlying proxy cannot carry UDP; WARP WireGuard handshake " +
					"will likely fail. Pick a UDP-capable node (hysteria2/tuic/trojan/" +
					"shadowsocks/socks5/vless+vision) or disable WARP.",
			})
		}
	}
	if s.Routing.Final != "" {
		finalTag = s.Routing.Final
	}

	config := map[string]any{
		"log":       map[string]any{"level": logLevel(s), "timestamp": false},
		"dns":       buildDNS(s, activeTag, finalTag),
		"inbounds":  buildInbounds(s),
		"outbounds": outbounds,
		"route":     buildRoute(s, activeTag, finalTag, warpMode),
	}
	if s.CacheFilePath != "" {
		config["experimental"] = map[string]any{
			"cache_file": cacheFileObject(s),
		}
	}
	if len(endpoints) > 0 {
		config["endpoints"] = endpoints
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return Result{}, errf("build_failed", "encoding config: %v", err)
	}
	if err := Validate(raw); err != nil {
		return Result{}, err
	}
	return Result{
		Config: raw, Warnings: warnings,
		ActiveTag: activeTag, FinalTag: finalTag, NodeTags: tags,
	}, nil
}

func urlTestURL(s Settings) string {
	if s.URLTestURL != "" {
		return s.URLTestURL
	}
	return "https://www.gstatic.com/generate_204"
}

func logLevel(s Settings) string {
	if s.LogLevel != "" {
		return s.LogLevel
	}
	return "warn"
}

func selectTag(s Settings, tags []string) string {
	for i, node := range s.Nodes {
		if s.Selected != "" && (s.Selected == tags[i] || s.Selected == node.Name) {
			return tags[i]
		}
	}
	return tags[0]
}

// orderTagsForMode orders group members; gaming prefers hysteria2, then
// tuic/wireguard (UDP-native, low jitter), then the rest, stable within tiers.
func orderTagsForMode(s Settings, tags []string) []string {
	idx := make([]int, len(tags))
	for i := range idx {
		idx[i] = i
	}
	if s.Gaming {
		tier := func(p parser.Protocol) int {
			switch p {
			case parser.ProtoHysteria2:
				return 0
			case parser.ProtoTUIC, parser.ProtoWireGuard:
				return 1
			default:
				return 2
			}
		}
		sort.SliceStable(idx, func(a, b int) bool {
			return tier(s.Nodes[idx[a]].Protocol) < tier(s.Nodes[idx[b]].Protocol)
		})
	}
	out := make([]string, len(tags))
	for i, j := range idx {
		out[i] = tags[j]
	}
	return out
}

func warpUnderlyingSupportsUDP(s Settings, mode string) bool {
	if s.Gaming || mode == ModeAutopilot {
		// The group may land on any member; warn if any member lacks UDP,
		// because urltest could select it and break the WARP chain.
		for _, n := range s.Nodes {
			if !SupportsUDP(n) {
				return false
			}
		}
		return true
	}
	tags := NodeTagsFor(s.Nodes)
	selected := selectTag(s, tags)
	for i, tag := range tags {
		if tag == selected {
			return SupportsUDP(s.Nodes[i])
		}
	}
	return false
}

func warpEndpoint(w WarpSettings, detour string, gaming bool) (map[string]any, error) {
	if w.PrivateKey == "" || w.PeerPublicKey == "" || len(w.Addresses) == 0 {
		return nil, errf("warp_not_configured",
			"WARP is enabled but no account is registered (private key / peer / addresses missing)")
	}
	host, portStr, err := net.SplitHostPort(w.Endpoint)
	if err != nil || host == "" {
		return nil, errf("warp_not_configured", "WARP endpoint %q is not host:port", w.Endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errf("warp_not_configured", "WARP endpoint port invalid")
	}
	mtu := w.MTU
	if gaming || mtu == 0 {
		mtu = 1280
	}
	peer := map[string]any{
		"address": host, "port": port, "public_key": w.PeerPublicKey,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if len(w.Reserved) == 3 {
		peer["reserved"] = w.Reserved
	}
	if gaming {
		peer["persistent_keepalive_interval"] = 10
	}
	return map[string]any{
		"type": "wireguard", "tag": "warp", "mtu": mtu,
		"address": w.Addresses, "private_key": w.PrivateKey,
		"peers": []any{peer}, "detour": detour,
	}, nil
}

func boolOr(p *bool, fallback bool) bool {
	if p == nil {
		return fallback
	}
	return *p
}

func buildInbounds(s Settings) []any {
	var inbounds []any
	if boolOr(s.TUN.Enabled, true) {
		mtu := s.TUN.MTU
		if s.Gaming {
			mtu = 1280
		} else if mtu == 0 {
			// Android VpnService.Builder and iOS NetworkExtension TUNs
			// are real interfaces with a 1500 MTU; the desktop 9000
			// default makes the stack emit packets the platform TUN
			// drops. The Android service also caps its Builder MTU at
			// 1500, so config and interface must agree here.
			if s.Platform == "android" || s.Platform == "ios" {
				mtu = 1500
			} else {
				mtu = 9000
			}
		}
		stack := s.TUN.Stack
		if stack == "" {
			if s.Platform == "android" || s.Platform == "ios" {
				stack = "gvisor"
			} else {
				stack = "system"
			}
		}
		address := s.TUN.Address
		if len(address) == 0 {
			address = []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
		}
		tun := map[string]any{
			"type": "tun", "tag": "tun-in", "address": address, "mtu": mtu,
			"auto_route":   boolOr(s.TUN.AutoRoute, true),
			"strict_route": s.KillSwitch || boolOr(s.TUN.StrictRoute, true),
			"stack":        stack,
			// Explicit hijack mode: sing-box only derives the TUN DNS
			// hijack addresses (next address after each TUN address,
			// e.g. 172.19.0.2) when dns_mode is hijack or auto_route
			// is on. On Android routes belong to VpnService.Builder,
			// so auto_route may be turned off there; DNS hijack must
			// not silently turn off with it. The Android service
			// advertises exactly those hijack addresses as the VPN
			// DNS servers.
			"dns_mode": "hijack",
		}
		if s.TUN.InterfaceName != "" {
			tun["interface_name"] = s.TUN.InterfaceName
		}
		if len(s.SplitTunnel.IncludePackages) > 0 {
			tun["include_package"] = s.SplitTunnel.IncludePackages
		}
		if len(s.SplitTunnel.ExcludePackages) > 0 && !s.KillSwitch {
			tun["exclude_package"] = s.SplitTunnel.ExcludePackages
		}
		inbounds = append(inbounds, tun)
	}
	// The mixed (socks/http) inbound is a desktop convenience. On
	// Android/iOS it only adds a localhost proxy other apps can use
	// and a listen-port bind that can fail instance start, so mobile
	// platforms get it only when a port is explicitly requested.
	mobile := s.Platform == "android" || s.Platform == "ios"
	if !s.DisableMixed && (!mobile || s.MixedPort != 0) {
		port := s.MixedPort
		if port == 0 {
			port = 2080
		}
		inbounds = append(inbounds, map[string]any{
			"type": "mixed", "tag": "mixed-in",
			"listen": "127.0.0.1", "listen_port": port,
		})
	}
	return inbounds
}

func buildDNS(s Settings, activeTag, finalTag string) map[string]any {
	remoteDetour := activeTag
	if finalTag == "warp" {
		remoteDetour = "warp"
	}
	servers := []any{
		map[string]any{
			"type": "https", "tag": "dns-remote", "server": "1.1.1.1",
			"path": "/dns-query", "detour": remoteDetour,
		},
		localDNSServer(s),
	}
	var rules []any
	if s.Routing.BypassIran && !s.KillSwitch {
		rules = append(rules, map[string]any{
			"rule_set": []string{"geosite-ir"}, "server": "dns-local",
		})
	}
	if domains := normalizeDomains(s.Routing.DirectDomains); len(domains) > 0 && !s.KillSwitch {
		rules = append(rules, map[string]any{
			"domain_suffix": domains, "server": "dns-local",
		})
	}
	dns := map[string]any{
		"servers": servers, "final": "dns-remote", "strategy": "prefer_ipv4",
	}
	if len(rules) > 0 {
		dns["rules"] = rules
	}
	return dns
}

// localDNSServer is the direct (non-proxied) resolver: it resolves
// node hostnames for outbound dials (route.default_domain_resolver)
// and direct-routed domains. On Android it must be an explicit UDP
// server — sing-box's type=local reads /etc/resolv.conf, which Android
// does not have, and falls back to a dead 127.0.0.1:53. With no
// detour the transport uses the direct system dialer, and the socket
// is protected/excluded from the TUN, so this never loops into the
// tunnel it bootstraps. Other platforms keep
// type=local so the OS resolver (and its search domains) is honoured.
func localDNSServer(s Settings) map[string]any {
	if s.Platform == "android" {
		server := s.DNSBootstrapServer
		if net.ParseIP(server) == nil {
			server = DefaultDNSBootstrapServer
		}
		// No detour field: a DNS server without detour uses sing-box's
		// default (direct system) dialer, which is what we want.
		// detour: "direct" is actively rejected by sing-box 1.14
		// ("detour to an empty direct outbound makes no sense") when
		// the transport initializes — for UDP at instance start, for
		// local lazily on first exchange.
		return map[string]any{
			"type": "udp", "tag": "dns-local", "server": server,
		}
	}
	return map[string]any{"type": "local", "tag": "dns-local"}
}

const (
	ruleSetGeositeIR   = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs"
	ruleSetGeoIPIR     = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs"
	ruleSetGeoIPPriv   = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-private.srs"
	ruleSetAdsAll      = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"
	ruleSetUpdateEvery = "24h"
)

func buildRoute(s Settings, activeTag, finalTag, warpMode string) map[string]any {
	var rules []any
	var ruleSets []any
	addRuleSet := func(tag, url string) {
		ruleSets = append(ruleSets, map[string]any{
			"type": "remote", "tag": tag, "format": "binary", "url": url,
			"download_detour": activeTag, "update_interval": ruleSetUpdateEvery,
		})
	}

	rules = append(rules,
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	)

	if s.Routing.BypassPrivate && !s.KillSwitch {
		addRuleSet("geoip-private", ruleSetGeoIPPriv)
		rules = append(rules, map[string]any{"ip_is_private": true, "outbound": "direct"})
		rules = append(rules, map[string]any{"rule_set": []string{"geoip-private"}, "outbound": "direct"})
	}
	if s.Routing.AdBlock {
		addRuleSet("geosite-category-ads-all", ruleSetAdsAll)
		rules = append(rules, map[string]any{
			"rule_set": []string{"geosite-category-ads-all"}, "outbound": "block",
		})
	}
	if s.Routing.BypassIran && !s.KillSwitch {
		addRuleSet("geosite-ir", ruleSetGeositeIR)
		addRuleSet("geoip-ir", ruleSetGeoIPIR)
		rules = append(rules, map[string]any{
			"rule_set": []string{"geosite-ir", "geoip-ir"}, "outbound": "direct",
		})
	}

	// Split tunnel processes (desktop).
	if len(s.SplitTunnel.ExcludeProcesses) > 0 && !s.KillSwitch {
		rules = append(rules, map[string]any{
			"process_name": s.SplitTunnel.ExcludeProcesses, "outbound": "direct",
		})
	}
	if len(s.SplitTunnel.IncludeProcesses) > 0 {
		rules = append(rules, map[string]any{
			"process_name": s.SplitTunnel.IncludeProcesses, "outbound": activeTag,
		})
	}

	// Custom rules: block wins over direct wins over proxy.
	if domains := normalizeDomains(s.Routing.BlockDomains); len(domains) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": domains, "outbound": "block"})
	}
	if ips := normalizeIPs(s.Routing.BlockIPs); len(ips) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": ips, "outbound": "block"})
	}
	if domains := normalizeDomains(s.Routing.DirectDomains); len(domains) > 0 && !s.KillSwitch {
		rules = append(rules, map[string]any{"domain_suffix": domains, "outbound": "direct"})
	}
	if ips := normalizeIPs(s.Routing.DirectIPs); len(ips) > 0 && !s.KillSwitch {
		rules = append(rules, map[string]any{"ip_cidr": ips, "outbound": "direct"})
	}
	if domains := normalizeDomains(s.Routing.ProxyDomains); len(domains) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": domains, "outbound": activeTag})
	}
	if ips := normalizeIPs(s.Routing.ProxyIPs); len(ips) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": ips, "outbound": activeTag})
	}

	// WARP smart mode: only sensitive suffixes exit via WARP.
	if s.Warp.Enabled && warpMode == WarpSmart {
		domains := append([]string{}, DefaultWarpSmartDomains...)
		domains = append(domains, normalizeDomains(s.Warp.CustomDomains)...)
		rules = append(rules, map[string]any{
			"domain_suffix": dedupe(domains), "outbound": "warp",
		})
	}

	route := map[string]any{
		"rules": rules, "final": finalTag,
		"default_domain_resolver": "dns-local",
	}
	if s.Platform != "android" && s.Platform != "ios" {
		route["auto_detect_interface"] = true
	}
	if len(s.SplitTunnel.IncludeProcesses) > 0 || len(s.SplitTunnel.ExcludeProcesses) > 0 {
		route["find_process"] = true
	}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	return route
}

func normalizeDomains(domains []string) []string {
	var out []string
	for _, d := range domains {
		d = strings.TrimSpace(strings.ToLower(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" {
			out = append(out, d)
		}
	}
	return dedupe(out)
}

func normalizeIPs(ips []string) []string {
	var out []string
	for _, s := range ips {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		out = append(out, s)
	}
	return dedupe(out)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func cacheFileObject(s Settings) map[string]any {
	obj := map[string]any{"enabled": true}
	if s.CacheFilePath != "" {
		obj["path"] = s.CacheFilePath
	}
	return obj
}
