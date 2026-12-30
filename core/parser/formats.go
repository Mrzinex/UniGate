package parser

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// This file covers import formats beyond single URIs: Xray JSON, SIP008,
// Surge/Loon/Quantumult X INI profiles, OpenVPN .ovpn, app deep links, and
// graceful rejection of locked/proprietary formats (MASQUE, SlipNet,
// NetMod, NapsternetV). Error messages never echo credential-bearing input.

func masqueError() error {
	return errf("masque_unsupported",
		"MASQUE (CONNECT-IP / WARP-over-MASQUE) configs cannot run yet: the "+
			"sing-box 1.14 core has no MASQUE outbound. It is on the roadmap; "+
			"meanwhile export a WireGuard/WARP or standard proxy config instead")
}

func lockedConfigError(app string) error {
	return errf("locked_config",
		"this %s config is locked/encrypted and cannot be imported directly; "+
			"export a standard share link or subscription URL from the app instead", app)
}

// parseSpecialLine handles single-line imports that are not plain node URIs:
// app deep links, ssconf/ssd, and locked-format schemes. handled=false means
// the line is not one of these.
func parseSpecialLine(line string) (Result, bool, error) {
	scheme := schemeOf(line)
	switch {
	case scheme == "hiddify" || scheme == "nekobox" || scheme == "sn":
		res, err := parseDeepLink(line)
		return res, true, err
	case scheme == "ssconf":
		// ssconf://host/path is an Outline dynamic access key: the body at
		// https://host/path is an ss JSON/YAML config.
		rest := strings.TrimPrefix(line, "ssconf://")
		if rest == "" || strings.ContainsAny(rest, " \t") {
			return Result{}, true, errf("invalid_ssconf", "ssconf link without host")
		}
		return Result{
			Kind:         KindSubscriptionURL,
			Subscription: &SubscriptionMeta{URL: "https://" + rest},
		}, true, nil
	case scheme == "ssd":
		payload := strings.TrimSpace(strings.TrimPrefix(line, "ssd://"))
		if i := strings.Index(payload, "#"); i >= 0 {
			payload = payload[:i]
		}
		decoded, err := decodeBase64Loose(payload)
		if err != nil {
			return Result{}, true, errf("invalid_sip008", "ssd payload is not valid base64")
		}
		res, err := parseSIP008JSON(string(decoded))
		return res, true, err
	case scheme == "masque":
		return Result{}, true, masqueError()
	case scheme == "slipnet-enc" || scheme == "slipnet-bundle-enc":
		return Result{}, true, lockedConfigError("SlipNet encrypted")
	case scheme == "slipnet":
		res, err := parseSlipNet(line)
		return res, true, err
	case strings.HasPrefix(scheme, "nm-") || scheme == "netmod":
		res, err := parseNetMod(line)
		return res, true, err
	}
	return Result{}, false, nil
}

// parseDeepLink unwraps hiddify://install-config/?url=, nekobox://install-sub
// ?url=&name= and sn://subscription?url= into a subscription result.
func parseDeepLink(line string) (Result, error) {
	u, err := url.Parse(line)
	if err != nil {
		return Result{}, errf("invalid_deep_link", "cannot parse deep link")
	}
	q := u.Query()
	target := firstNonEmpty(q.Get("url"), q.Get("link"))
	if target == "" {
		return Result{}, errf("invalid_deep_link", "deep link without url parameter")
	}
	tu, err := url.Parse(target)
	if err != nil || (tu.Scheme != "http" && tu.Scheme != "https") || tu.Host == "" {
		return Result{}, errf("invalid_deep_link", "deep link target is not an http(s) subscription URL")
	}
	return Result{
		Kind:         KindSubscriptionURL,
		Subscription: &SubscriptionMeta{URL: target, Title: q.Get("name")},
	}, nil
}

var shareLinkSchemes = []string{
	"vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://",
	"hysteria://", "tuic://", "anytls://", "ssh://", "naive+https://",
	"naive+quic://", "shadowtls://", "socks5://", "socks://",
}

// extractShareLinks finds recognizable proxy share links inside free text
// (decoded SlipNet/NetMod payloads). Trailing punctuation is trimmed.
func extractShareLinks(text string) []string {
	var out []string
	seen := map[string]bool{}
	lower := strings.ToLower(text)
	for _, scheme := range shareLinkSchemes {
		for start := 0; ; {
			i := strings.Index(lower[start:], scheme)
			if i < 0 {
				break
			}
			i += start
			end := i
			for end < len(text) && !strings.ContainsRune(" \t\r\n\"'<>`", rune(text[end])) {
				end++
			}
			link := strings.TrimRight(text[i:end], ".,;)]}")
			if !seen[link] {
				seen[link] = true
				out = append(out, link)
			}
			start = end
		}
	}
	return out
}

func nodesFromLinks(links []string) (Result, error) {
	res := Result{Kind: KindURIList}
	for _, link := range links {
		node, err := ParseURI(link)
		if err != nil {
			res.Warnings = append(res.Warnings, "skipped embedded link: "+err.Error())
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	if len(res.Nodes) == 0 {
		return Result{}, errf("no_valid_nodes", "no valid embedded config links found")
	}
	if len(res.Nodes) == 1 {
		res.Kind = KindURI
	}
	return res, nil
}

// parseSlipNet handles plain slipnet:// base64 payloads. DNS-tunnel configs
// cannot run on sing-box, but payloads embedding standard share links
// (vless/ssh/naive) are extracted.
func parseSlipNet(line string) (Result, error) {
	payload := strings.TrimSpace(line[len("slipnet://"):])
	if i := strings.IndexAny(payload, "#?"); i >= 0 {
		payload = payload[:i]
	}
	if unesc, err := url.PathUnescape(payload); err == nil {
		payload = unesc
	}
	decoded, err := decodeBase64Loose(payload)
	if err == nil {
		if links := extractShareLinks(string(decoded)); len(links) > 0 {
			return nodesFromLinks(links)
		}
	}
	return Result{}, errf("slipnet_unsupported",
		"this SlipNet config uses DNS-tunnel transports that the sing-box core "+
			"cannot run; export a standard share link (vless/ssh/naive) from SlipNet instead")
}

// parseNetMod handles nm-*:// links. Plain payloads (base64 JSON with
// vmess/vless fields, or an embedded share link) are parsed; encrypted
// payloads are rejected with guidance. No proprietary decryption is done.
func parseNetMod(line string) (Result, error) {
	i := strings.Index(line, "://")
	payload := strings.TrimSpace(line[i+3:])
	if j := strings.Index(payload, "#"); j >= 0 {
		payload = payload[:j]
	}
	if unesc, err := url.PathUnescape(payload); err == nil {
		payload = unesc
	}
	candidates := []string{payload}
	if decoded, err := decodeBase64Loose(payload); err == nil {
		candidates = append(candidates, string(decoded))
	}
	for _, text := range candidates {
		if links := extractShareLinks(text); len(links) > 0 {
			return nodesFromLinks(links)
		}
		if node, ok := nodeFromLooseJSON(text); ok {
			return Result{Kind: KindURI, Nodes: []Node{node}}, nil
		}
	}
	return Result{}, errf("locked_config",
		"this NetMod config is locked/encrypted and cannot be imported directly; "+
			"export a plain JSON config or standard share link from NetMod instead")
}

// nodeFromLooseJSON builds a vmess/vless node from a flat JSON object with
// vmess-JSON-style (add/id/ps) or generic (server/uuid/name) fields, as
// found in plain NetMod exports. Nested objects are searched one level.
func nodeFromLooseJSON(text string) (Node, bool) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "{") {
		return Node{}, false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		return Node{}, false
	}
	// Embedded share links anywhere in string values.
	var walk func(v any) []string
	walk = func(v any) []string {
		switch t := v.(type) {
		case string:
			return extractShareLinks(t)
		case map[string]any:
			for _, sub := range t {
				if links := walk(sub); len(links) > 0 {
					return links
				}
			}
		case []any:
			for _, sub := range t {
				if links := walk(sub); len(links) > 0 {
					return links
				}
			}
		}
		return nil
	}
	if links := walk(obj); len(links) > 0 {
		if node, err := ParseURI(links[0]); err == nil {
			return node, true
		}
	}
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := obj[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	server := get("add", "server", "address", "host")
	uuid := get("id", "uuid")
	port := anyToInt(obj["port"])
	if server == "" || uuid == "" || port == 0 {
		return Node{}, false
	}
	if err := validateHostPort(server, port); err != nil {
		return Node{}, false
	}
	if err := validateUUID(uuid); err != nil {
		return Node{}, false
	}
	proto := ProtoVMess
	if strings.Contains(strings.ToLower(get("protocol", "type", "proto")), "vless") {
		proto = ProtoVLESS
	}
	q := url.Values{}
	q.Set("type", firstNonEmpty(get("net", "network"), "tcp"))
	q.Set("host", get("host"))
	q.Set("path", get("path"))
	q.Set("sni", get("sni"))
	security := "none"
	if tls := strings.ToLower(get("tls", "security")); tls == "tls" || tls == "reality" {
		security = tls
	}
	q.Set("security", security)
	q.Set("pbk", get("pbk", "publicKey", "public_key"))
	q.Set("sid", get("sid", "shortId", "short_id"))
	tr, tls := transportFromQuery(q, "none")
	n := Node{
		Name: firstNonEmpty(get("ps", "name", "remarks"), server), Protocol: proto,
		Server: server, Port: port, UUID: uuid, Flow: get("flow"),
		Method:    firstNonEmpty(get("scy", "cipher", "method"), "auto"),
		Transport: tr, TLS: tls,
	}
	return n, true
}

// isNapsternetMagic reports whether text (or its base64 decoding) starts
// with a NapsternetV NPVT1/NPVS magic header.
func isNapsternetMagic(text string) bool {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "NPVT1") || strings.HasPrefix(trimmed, "NPVS") {
		return true
	}
	compact := strings.Join(strings.Fields(trimmed), "")
	if len(compact) >= 8 {
		if decoded, err := decodeBase64Loose(compact); err == nil {
			s := string(decoded)
			return strings.HasPrefix(s, "NPVT1") || strings.HasPrefix(s, "NPVS")
		}
	}
	return false
}

func napsternetError() error {
	return errf("locked_config",
		"this NapsternetV config is locked/encrypted and cannot be imported "+
			"directly; export a standard share link or subscription URL from "+
			"NapsternetV instead")
}

// looksLikeLockedBase64 reports whether a single base64 token decodes to
// non-printable binary (e.g. a NetMod .nm file body) rather than text.
func looksLikeLockedBase64(token string) bool {
	compact := strings.Join(strings.Fields(token), "")
	if len(compact) < 16 {
		return false
	}
	decoded, err := decodeBase64Loose(compact)
	if err != nil || len(decoded) == 0 {
		return false
	}
	return !isPrintableText(decoded)
}

func isPrintableText(b []byte) bool {
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// parseJSONImport dispatches a JSON object/array to sing-box, Xray, SIP008
// or single-server Shadowsocks parsing based on its shape.
func parseJSONImport(text string) (Result, error) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "[") {
		// Array of Xray configs (v2rayNG style).
		return parseXrayJSON(trimmed)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &probe); err != nil {
		return Result{}, errf("invalid_json", "cannot parse JSON: %v", err)
	}
	if _, ok := probe["servers"]; ok {
		return parseSIP008JSON(trimmed)
	}
	if raw, ok := probe["outbounds"]; ok {
		var obs []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obs); err == nil {
			for _, ob := range obs {
				if _, hasProtocol := ob["protocol"]; hasProtocol {
					return parseXrayJSON(trimmed)
				}
			}
		}
		return ParseSingBoxJSON(trimmed)
	}
	if _, ok := probe["server"]; ok {
		if _, ok := probe["server_port"]; ok {
			return parseSingleSSJSON(trimmed)
		}
	}
	if _, ok := probe["endpoints"]; ok {
		return ParseSingBoxJSON(trimmed)
	}
	return ParseSingBoxJSON(trimmed)
}

type sip008Server struct {
	Remarks    string `json:"remarks"`
	Name       string `json:"name"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Password   string `json:"password"`
	Method     string `json:"method"`
	Plugin     string `json:"plugin"`
	PluginOpts string `json:"plugin_opts"`
}

func (s sip008Server) toNode() (Node, error) {
	if err := validateHostPort(s.Server, s.ServerPort); err != nil {
		return Node{}, err
	}
	method := strings.ToLower(strings.TrimSpace(s.Method))
	if !ssMethods[method] {
		return Node{}, errf("unsupported_ss_method", "shadowsocks method %q is not supported", method)
	}
	n := Node{
		Name:     firstNonEmpty(s.Remarks, s.Name, s.Server),
		Protocol: ProtoShadowsocks, Server: s.Server, Port: s.ServerPort,
		Method: method, Password: s.Password,
	}
	n.SetExtra("plugin", s.Plugin)
	n.SetExtra("plugin_opts", s.PluginOpts)
	return n, nil
}

// parseSIP008JSON parses {version, servers:[...]} (also ssd:// payloads).
func parseSIP008JSON(text string) (Result, error) {
	var cfg struct {
		Servers []sip008Server `json:"servers"`
	}
	if err := json.Unmarshal([]byte(text), &cfg); err != nil {
		return Result{}, errf("invalid_sip008", "cannot parse SIP008 JSON: %v", err)
	}
	if len(cfg.Servers) == 0 {
		return Result{}, errf("invalid_sip008", "no servers in SIP008 config")
	}
	res := Result{Kind: KindSIP008}
	for _, s := range cfg.Servers {
		node, err := s.toNode()
		if err != nil {
			res.Warnings = append(res.Warnings, "skipped SIP008 server: "+err.Error())
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	if len(res.Nodes) == 0 {
		return Result{}, errf("invalid_sip008", "no valid servers in SIP008 config")
	}
	return res, nil
}

// parseSingleSSJSON parses the Outline dynamic-key body shape:
// {server, server_port, password, method, plugin?, plugin_opts?}.
func parseSingleSSJSON(text string) (Result, error) {
	var s sip008Server
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		return Result{}, errf("invalid_ss_json", "cannot parse shadowsocks JSON: %v", err)
	}
	node, err := s.toNode()
	if err != nil {
		return Result{}, err
	}
	return Result{Kind: KindSIP008, Nodes: []Node{node}}, nil
}

// looksLikeSSYAML detects the shadowsocks-rust / Outline YAML body:
// top-level server/server_port/method/password keys, no proxies: list.
func looksLikeSSYAML(text string) bool {
	hasPort, hasMethod := false, false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "server_port:") {
			hasPort = true
		}
		if strings.HasPrefix(trimmed, "method:") {
			hasMethod = true
		}
		if trimmed == "proxies:" {
			return false
		}
	}
	return hasPort && hasMethod
}

func parseSSYAML(text string) (Result, error) {
	var cfg struct {
		Server     string  `yaml:"server"`
		ServerPort flexInt `yaml:"server_port"`
		Password   string  `yaml:"password"`
		Method     string  `yaml:"method"`
		Plugin     string  `yaml:"plugin"`
		PluginOpts string  `yaml:"plugin_opts"`
		Name       string  `yaml:"name"`
		Remarks    string  `yaml:"remarks"`
	}
	if err := yaml.Unmarshal([]byte(text), &cfg); err != nil {
		return Result{}, errf("invalid_ss_yaml", "cannot parse shadowsocks YAML: %v", err)
	}
	node, err := sip008Server{
		Remarks: cfg.Remarks, Name: cfg.Name, Server: cfg.Server,
		ServerPort: int(cfg.ServerPort), Password: cfg.Password,
		Method: cfg.Method, Plugin: cfg.Plugin, PluginOpts: cfg.PluginOpts,
	}.toNode()
	if err != nil {
		return Result{}, err
	}
	return Result{Kind: KindSSYAML, Nodes: []Node{node}}, nil
}

// --- Xray JSON ---

type xrayStream struct {
	Network    string `json:"network"`
	Security   string `json:"security"`
	WSSettings *struct {
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
	GRPCSettings *struct {
		ServiceName string `json:"serviceName"`
	} `json:"grpcSettings"`
	HTTPSettings *struct {
		Path string   `json:"path"`
		Host []string `json:"host"`
	} `json:"httpSettings"`
	HTTPUpgradeSettings *struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"httpupgradeSettings"`
	XHTTPSettings *struct {
		Path string `json:"path"`
		Host string `json:"host"`
		Mode string `json:"mode"`
	} `json:"xhttpSettings"`
	SplitHTTPSettings *struct {
		Path string `json:"path"`
		Host string `json:"host"`
		Mode string `json:"mode"`
	} `json:"splithttpSettings"`
	TLSSettings *struct {
		ServerName    string   `json:"serverName"`
		ALPN          []string `json:"alpn"`
		AllowInsecure bool     `json:"allowInsecure"`
		Fingerprint   string   `json:"fingerprint"`
	} `json:"tlsSettings"`
	RealitySettings *struct {
		ServerName  string `json:"serverName"`
		PublicKey   string `json:"publicKey"`
		ShortID     string `json:"shortId"`
		SpiderX     string `json:"spiderX"`
		Fingerprint string `json:"fingerprint"`
	} `json:"realitySettings"`
}

func (s *xrayStream) transportTLS(host string) (*Transport, *TLS) {
	if s == nil {
		return &Transport{Type: "tcp"}, nil
	}
	typ := strings.ToLower(firstNonEmpty(s.Network, "tcp"))
	switch typ {
	case "h2":
		typ = "http"
	case "splithttp":
		typ = "xhttp"
	case "raw":
		typ = "tcp"
	}
	tr := &Transport{Type: typ}
	switch typ {
	case "ws":
		tr.Path = "/"
		if s.WSSettings != nil {
			tr.Path = firstNonEmpty(s.WSSettings.Path, "/")
			tr.Headers = s.WSSettings.Headers
			tr.Host = s.WSSettings.Headers["Host"]
		}
	case "grpc":
		if s.GRPCSettings != nil {
			tr.ServiceName = s.GRPCSettings.ServiceName
		}
	case "http":
		tr.Path = "/"
		if s.HTTPSettings != nil {
			tr.Path = firstNonEmpty(s.HTTPSettings.Path, "/")
			if len(s.HTTPSettings.Host) > 0 {
				tr.Host = s.HTTPSettings.Host[0]
			}
		}
	case "httpupgrade":
		tr.Path = "/"
		if s.HTTPUpgradeSettings != nil {
			tr.Path = firstNonEmpty(s.HTTPUpgradeSettings.Path, "/")
			tr.Host = s.HTTPUpgradeSettings.Host
		}
	case "xhttp":
		tr.Path = "/"
		xh := s.XHTTPSettings
		if xh == nil && s.SplitHTTPSettings != nil {
			xh = s.SplitHTTPSettings
		}
		if xh != nil {
			tr.Path = firstNonEmpty(xh.Path, "/")
			tr.Host = xh.Host
			tr.Mode = xh.Mode
		}
	}
	var tls *TLS
	switch strings.ToLower(s.Security) {
	case "tls", "xtls":
		tls = &TLS{Enabled: true, ServerName: host}
		if s.TLSSettings != nil {
			tls.ServerName = firstNonEmpty(s.TLSSettings.ServerName, tr.Host, host)
			tls.ALPN = s.TLSSettings.ALPN
			tls.Insecure = s.TLSSettings.AllowInsecure
			tls.Fingerprint = s.TLSSettings.Fingerprint
		}
	case "reality":
		tls = &TLS{Enabled: true, ServerName: host, Fingerprint: "chrome"}
		if s.RealitySettings != nil {
			tls.ServerName = firstNonEmpty(s.RealitySettings.ServerName, host)
			tls.Fingerprint = firstNonEmpty(s.RealitySettings.Fingerprint, "chrome")
			tls.Reality = &Reality{
				Enabled: true, PublicKey: s.RealitySettings.PublicKey,
				ShortID: s.RealitySettings.ShortID, SpiderX: s.RealitySettings.SpiderX,
			}
		}
	}
	return tr, tls
}

type xrayOutbound struct {
	Tag            string          `json:"tag"`
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings"`
	StreamSettings *xrayStream     `json:"streamSettings"`
}

type xrayConfig struct {
	Remarks   string         `json:"remarks"`
	Outbounds []xrayOutbound `json:"outbounds"`
}

// parseXrayJSON parses one Xray config object or an array of them
// (v2rayNG/Hiddify full-config exports). freedom/blackhole/dns are skipped.
func parseXrayJSON(text string) (Result, error) {
	trimmed := strings.TrimSpace(text)
	var configs []xrayConfig
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &configs); err != nil {
			return Result{}, errf("invalid_xray_json", "cannot parse Xray JSON: %v", err)
		}
	} else {
		var cfg xrayConfig
		if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
			return Result{}, errf("invalid_xray_json", "cannot parse Xray JSON: %v", err)
		}
		configs = []xrayConfig{cfg}
	}
	res := Result{Kind: KindXrayJSON}
	for _, cfg := range configs {
		for _, ob := range cfg.Outbounds {
			node, skip, err := xrayOutboundToNode(cfg.Remarks, ob)
			if skip {
				continue
			}
			if err != nil {
				res.Warnings = append(res.Warnings,
					fmt.Sprintf("skipped xray outbound %q: %v", ob.Tag, err))
				continue
			}
			res.Nodes = append(res.Nodes, node)
		}
	}
	if len(res.Nodes) == 0 {
		return Result{}, errf("invalid_xray_json", "no supported proxy outbounds in Xray JSON")
	}
	return res, nil
}

func xrayOutboundToNode(remarks string, ob xrayOutbound) (Node, bool, error) {
	proto := strings.ToLower(ob.Protocol)
	switch proto {
	case "freedom", "blackhole", "dns", "loopback":
		return Node{}, true, nil
	}
	var settings map[string]json.RawMessage
	if len(ob.Settings) > 0 {
		_ = json.Unmarshal(ob.Settings, &settings)
	}
	getStr := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	// Flatten vnext[0].users[0] / servers[0] / flat settings into one map.
	flat := map[string]any{}
	for k, raw := range settings {
		var v any
		if err := json.Unmarshal(raw, &v); err == nil {
			flat[k] = v
		}
	}
	mergeFirst := func(key string) {
		list, _ := flat[key].([]any)
		if len(list) == 0 {
			return
		}
		if first, ok := list[0].(map[string]any); ok {
			for k, v := range first {
				if _, exists := flat[k]; !exists {
					flat[k] = v
				}
			}
			if users, ok := first["users"].([]any); ok && len(users) > 0 {
				if user, ok := users[0].(map[string]any); ok {
					for k, v := range user {
						flat[k] = v
					}
				}
			}
		}
	}
	mergeFirst("vnext")
	mergeFirst("servers")

	server := getStr(flat, "address", "server")
	port := anyToInt(flat["port"])
	name := firstNonEmpty(remarks, ob.Tag, server)
	n := Node{Name: name, Server: server, Port: port}

	switch proto {
	case "vless", "vmess":
		if proto == "vless" {
			n.Protocol = ProtoVLESS
		} else {
			n.Protocol = ProtoVMess
			n.Method = firstNonEmpty(getStr(flat, "security", "scy"), "auto")
			if aid := anyToInt(flat["alterId"]); aid != 0 {
				n.SetExtra("alter_id", strconv.Itoa(aid))
			}
		}
		n.UUID = getStr(flat, "id", "uuid")
		n.Flow = getStr(flat, "flow")
		if err := validateUUID(n.UUID); err != nil {
			return Node{}, false, err
		}
	case "trojan":
		n.Protocol = ProtoTrojan
		n.Password = getStr(flat, "password")
		if n.Password == "" {
			return Node{}, false, errf("missing_password", "trojan outbound without password")
		}
	case "shadowsocks":
		n.Protocol = ProtoShadowsocks
		n.Method = strings.ToLower(getStr(flat, "method"))
		n.Password = getStr(flat, "password")
		if !ssMethods[n.Method] {
			return Node{}, false, errf("unsupported_ss_method", "method %q", n.Method)
		}
	case "socks":
		n.Protocol = ProtoSOCKS
		n.SetExtra("version", "5")
		n.Username = getStr(flat, "user", "username")
		n.Password = getStr(flat, "pass", "password")
	case "http":
		n.Protocol = ProtoHTTP
		n.Username = getStr(flat, "user", "username")
		n.Password = getStr(flat, "pass", "password")
	case "wireguard":
		n.Protocol = ProtoWireGuard
		wg, err := xrayWireGuard(flat)
		if err != nil {
			return Node{}, false, err
		}
		n.WireGuard = wg
		if len(wg.Peers) > 0 {
			host, p, err := splitHostPort(wg.Peers[0].Endpoint, 51820)
			if err == nil {
				n.Server, n.Port = host, p
			}
		}
		if n.Name == "" {
			n.Name = n.Server
		}
		return n, false, nil
	default:
		return Node{}, false, errf("unsupported_xray_protocol",
			"xray protocol %q is not supported", ob.Protocol)
	}
	if err := validateHostPort(n.Server, n.Port); err != nil {
		return Node{}, false, err
	}
	n.Transport, n.TLS = ob.StreamSettings.transportTLS(n.Server)
	if n.Protocol == ProtoTrojan && n.TLS == nil {
		n.TLS = &TLS{Enabled: true, ServerName: n.Server}
	}
	return n, false, nil
}

func xrayWireGuard(flat map[string]any) (*WGConfig, error) {
	secret, _ := flat["secretKey"].(string)
	if err := validateWGKey(secret); err != nil {
		return nil, errf("invalid_wg_key", "xray wireguard secretKey invalid")
	}
	wg := &WGConfig{PrivateKey: secret, MTU: anyToInt(flat["mtu"])}
	if addrs, ok := flat["address"].([]any); ok {
		for _, a := range addrs {
			if s, ok := a.(string); ok {
				wg.Address = append(wg.Address, s)
			}
		}
	}
	peers, _ := flat["peers"].([]any)
	if len(peers) == 0 {
		return nil, errf("invalid_xray_json", "wireguard outbound without peers")
	}
	for _, raw := range peers {
		peer, _ := raw.(map[string]any)
		pub, _ := peer["publicKey"].(string)
		if err := validateWGKey(pub); err != nil {
			return nil, errf("invalid_wg_key", "xray wireguard peer publicKey invalid")
		}
		endpoint, _ := peer["endpoint"].(string)
		psk, _ := peer["preSharedKey"].(string)
		var allowed []string
		if list, ok := peer["allowedIPs"].([]any); ok {
			for _, a := range list {
				if s, ok := a.(string); ok {
					allowed = append(allowed, s)
				}
			}
		}
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
		wg.Peers = append(wg.Peers, WGPeer{
			PublicKey: pub, PresharedKey: psk, Endpoint: endpoint, AllowedIPs: allowed,
		})
	}
	return wg, nil
}

// --- Surge / Loon / Quantumult X INI profiles ---

func looksLikeINIProfile(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "[proxy]", "[server_local]":
			return true
		}
	}
	return false
}

// splitINIFields splits on commas outside double quotes; quotes are stripped.
func splitINIFields(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case c == ',' && !inQuote:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, strings.TrimSpace(cur.String()))
	return out
}

// parseINIProfile parses [Proxy] (Surge/Loon) and [server_local] (QX)
// sections. Unsupported node types become warnings.
func parseINIProfile(text string) (Result, error) {
	res := Result{Kind: KindINIProfile}
	section := ""
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") ||
			strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(line)
			continue
		}
		if section != "[proxy]" && section != "[server_local]" {
			continue
		}
		node, err := parseININodeLine(line)
		if err != nil {
			res.Warnings = append(res.Warnings, "skipped profile line: "+err.Error())
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	if len(res.Nodes) == 0 {
		return Result{}, errf("invalid_ini_profile", "no supported nodes in profile")
	}
	return res, nil
}

func parseININodeLine(line string) (Node, error) {
	// QX style: proto=host:port, key=value, ..., tag=name
	// Surge/Loon style: Name = type, host, port, [positional...], key=value...
	name := ""
	rest := line
	if eq := strings.Index(line, "="); eq > 0 {
		left := strings.TrimSpace(line[:eq])
		if isQXProto(left) {
			fields := splitINIFields(line)
			kv := iniKV(fields[1:])
			addr := strings.TrimSpace(line[eq+1:])
			if comma := strings.Index(addr, ","); comma >= 0 {
				addr = strings.TrimSpace(addr[:comma])
			}
			host, port, err := splitHostPort(addr, 0)
			if err != nil {
				return Node{}, err
			}
			return buildININode(left, kv["tag"], host, port, nil, kv)
		}
		name = left
		rest = strings.TrimSpace(line[eq+1:])
	}
	fields := splitINIFields(rest)
	if len(fields) < 3 {
		return Node{}, errf("invalid_ini_node", "profile node line too short")
	}
	typ := strings.ToLower(fields[0])
	host := fields[1]
	port, err := strconv.Atoi(fields[2])
	if err != nil {
		return Node{}, errf("invalid_port", "profile node port is not a number")
	}
	var positional []string
	kv := map[string]string{}
	for _, f := range fields[3:] {
		if k, v, ok := strings.Cut(f, "="); ok && !strings.Contains(k, " ") {
			kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		} else if f != "" {
			positional = append(positional, f)
		}
	}
	return buildININode(typ, name, host, port, positional, kv)
}

func isQXProto(s string) bool {
	switch strings.ToLower(s) {
	case "shadowsocks", "vmess", "vless", "trojan", "http", "https",
		"socks5", "anytls", "ssh", "hysteria2", "tuic":
		return true
	}
	return false
}

func iniKV(fields []string) map[string]string {
	kv := map[string]string{}
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, "="); ok {
			kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return kv
}

func buildININode(typ, name, host string, port int, positional []string, kv map[string]string) (Node, error) {
	typ = strings.ToLower(typ)
	if err := validateHostPort(host, port); err != nil {
		return Node{}, err
	}
	n := Node{Name: firstNonEmpty(name, host), Server: host, Port: port}
	pos := func(i int) string {
		if i < len(positional) {
			return positional[i]
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := kv[k]; v != "" {
				return v
			}
		}
		return ""
	}
	tlsWanted := truthy(get("tls", "over-tls")) || typ == "https" ||
		strings.EqualFold(get("obfs"), "wss")
	applyTLS := func() {
		n.TLS = &TLS{
			Enabled:    true,
			ServerName: firstNonEmpty(get("sni", "tls-host", "servername", "obfs-host"), host),
			Insecure:   truthy(get("skip-cert-verify")) || strings.EqualFold(get("tls-verification"), "false"),
		}
		if alpn := get("alpn"); alpn != "" {
			n.TLS.ALPN = splitCSV(alpn)
		}
	}
	applyTransport := func() {
		net := strings.ToLower(firstNonEmpty(get("transport", "network"), "tcp"))
		if truthy(get("ws")) || strings.EqualFold(get("obfs"), "ws") ||
			strings.EqualFold(get("obfs"), "wss") {
			net = "ws"
		}
		if net == "h2" {
			net = "http"
		}
		tr := &Transport{Type: net}
		if net == "ws" {
			tr.Path = firstNonEmpty(get("ws-path", "obfs-uri", "path"), "/")
			tr.Host = firstNonEmpty(get("obfs-host", "host"), "")
			if headers := get("ws-headers"); headers != "" {
				tr.Headers = map[string]string{}
				for _, h := range strings.Split(headers, "|") {
					if k, v, ok := strings.Cut(h, ":"); ok {
						tr.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
					}
				}
				if tr.Host == "" {
					tr.Host = tr.Headers["Host"]
				}
			}
		}
		if net == "grpc" {
			tr.ServiceName = get("grpc-service-name", "service-name")
		}
		n.Transport = tr
	}

	switch typ {
	case "ss", "shadowsocks":
		n.Protocol = ProtoShadowsocks
		n.Method = strings.ToLower(firstNonEmpty(get("encrypt-method", "method", "cipher"), pos(0)))
		n.Password = firstNonEmpty(get("password"), pos(1))
		if !ssMethods[n.Method] {
			return Node{}, errf("unsupported_ss_method", "method %q", n.Method)
		}
		if plugin := get("plugin"); plugin != "" {
			n.SetExtra("plugin", plugin)
			n.SetExtra("plugin_opts", get("plugin-opts", "plugin_opts"))
		} else if obfs := strings.ToLower(get("obfs")); obfs == "http" || obfs == "tls" {
			// Surge/QX simple-obfs style.
			n.SetExtra("plugin", "obfs-local")
			opts := "obfs=" + obfs
			if h := get("obfs-host"); h != "" {
				opts += ";obfs-host=" + h
			}
			n.SetExtra("plugin_opts", opts)
		}
	case "vmess":
		n.Protocol = ProtoVMess
		n.Method = firstNonEmpty(get("cipher", "method", "encrypt-method"), pos(0), "auto")
		if n.Method == "none" {
			n.Method = "auto"
		}
		n.UUID = firstNonEmpty(get("uuid", "username", "password"), pos(1))
		if err := validateUUID(n.UUID); err != nil {
			return Node{}, err
		}
		applyTransport()
		if tlsWanted {
			applyTLS()
		}
	case "vless":
		n.Protocol = ProtoVLESS
		n.UUID = firstNonEmpty(get("uuid", "username", "password"), pos(0))
		if err := validateUUID(n.UUID); err != nil {
			return Node{}, err
		}
		n.Flow = get("flow")
		applyTransport()
		if tlsWanted || get("reality-public-key", "pbk") != "" {
			applyTLS()
			if pbk := get("reality-public-key", "pbk"); pbk != "" {
				n.TLS.Reality = &Reality{Enabled: true, PublicKey: pbk,
					ShortID: get("reality-short-id", "sid")}
				n.TLS.Fingerprint = "chrome"
			}
		}
	case "trojan":
		n.Protocol = ProtoTrojan
		n.Password = firstNonEmpty(get("password"), pos(0))
		if n.Password == "" {
			return Node{}, errf("missing_password", "trojan profile node without password")
		}
		applyTransport()
		applyTLS()
	case "hysteria2", "hy2":
		n.Protocol = ProtoHysteria2
		n.Password = firstNonEmpty(get("password", "auth"), pos(0))
		if n.Password == "" {
			return Node{}, errf("missing_password", "hysteria2 profile node without password")
		}
		applyTLS()
		n.SetExtra("obfs", get("obfs"))
		n.SetExtra("obfs_password", get("obfs-password"))
		n.SetExtra("up_mbps", get("up", "upmbps"))
		n.SetExtra("down_mbps", get("down", "downmbps"))
	case "tuic":
		n.Protocol = ProtoTUIC
		n.UUID = firstNonEmpty(get("uuid", "username"), pos(0))
		n.Password = firstNonEmpty(get("password"), pos(1))
		if err := validateUUID(n.UUID); err != nil {
			return Node{}, err
		}
		applyTLS()
		if len(n.TLS.ALPN) == 0 {
			n.TLS.ALPN = []string{"h3"}
		}
		n.SetExtra("congestion_control", get("congestion-controller", "congestion_control"))
	case "socks5", "socks":
		n.Protocol = ProtoSOCKS
		n.SetExtra("version", "5")
		n.Username = firstNonEmpty(get("username", "user"), pos(0))
		n.Password = firstNonEmpty(get("password"), pos(1))
	case "http", "https":
		n.Protocol = ProtoHTTP
		n.Username = firstNonEmpty(get("username", "user"), pos(0))
		n.Password = firstNonEmpty(get("password"), pos(1))
		if tlsWanted {
			applyTLS()
		}
	case "anytls":
		n.Protocol = ProtoAnyTLS
		n.Password = firstNonEmpty(get("password"), pos(0))
		if n.Password == "" {
			return Node{}, errf("missing_password", "anytls profile node without password")
		}
		applyTLS()
	case "ssh":
		n.Protocol = ProtoSSH
		n.Username = firstNonEmpty(get("username", "user"), pos(0))
		n.Password = firstNonEmpty(get("password"), pos(1))
		n.SetExtra("private_key", get("private-key", "private_key"))
		if n.Username == "" {
			return Node{}, errf("missing_username", "ssh profile node without username")
		}
	case "snell":
		return Node{}, errf("snell_unsupported",
			"Snell nodes cannot run on the sing-box core and were skipped")
	default:
		return Node{}, errf("unsupported_ini_type", "profile node type %q is not supported", typ)
	}
	return n, nil
}

// --- OpenVPN .ovpn ---

func looksLikeOpenVPN(text string) bool {
	hasClient, hasRemote := false, false
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "client":
			hasClient = true
		case "remote":
			hasRemote = true
		}
	}
	return hasClient && hasRemote
}

// parseOpenVPN parses a client .ovpn profile into an openvpn Node. Inline
// <ca>/<cert>/<key>/<tls-auth>/<tls-crypt>/<auth-user-pass> blocks are kept
// in Extra. dev tap profiles are rejected (sing-box is tun-only).
func parseOpenVPN(text string) (Result, error) {
	n := Node{Protocol: ProtoOpenVPN}
	var remotes []string
	proto := "udp"
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") &&
			!strings.HasPrefix(line, "</") {
			tag := strings.Trim(line, "<>")
			var body []string
			for i++; i < len(lines); i++ {
				if strings.TrimSpace(lines[i]) == "</"+tag+">" {
					break
				}
				body = append(body, lines[i])
			}
			content := strings.TrimSpace(strings.Join(body, "\n"))
			switch tag {
			case "ca":
				n.SetExtra("ca", content)
			case "cert":
				n.SetExtra("cert", content)
			case "key":
				n.SetExtra("key", content)
			case "tls-auth":
				n.SetExtra("tls_auth", content)
			case "tls-crypt":
				n.SetExtra("tls_crypt", content)
			case "auth-user-pass":
				cred := nonEmptyLines(content)
				if len(cred) > 0 {
					n.Username = cred[0]
				}
				if len(cred) > 1 {
					n.Password = cred[1]
				}
			}
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "dev":
			if len(fields) > 1 && strings.HasPrefix(fields[1], "tap") {
				return Result{}, errf("openvpn_tap_unsupported",
					"OpenVPN dev tap profiles cannot run on sing-box (tun only); "+
						"ask the provider for a tun profile")
			}
		case "proto":
			if len(fields) > 1 {
				proto = normalizeOVPNProto(fields[1])
			}
		case "remote":
			if len(fields) >= 2 {
				port := 1194
				rproto := ""
				if len(fields) >= 3 {
					if p, err := strconv.Atoi(fields[2]); err == nil {
						port = p
					}
				}
				if len(fields) >= 4 {
					rproto = normalizeOVPNProto(fields[3])
				}
				remotes = append(remotes, fmt.Sprintf("%s|%d|%s", fields[1], port, rproto))
			}
		case "cipher", "data-ciphers":
			if len(fields) > 1 {
				n.SetExtra("cipher", strings.Split(fields[1], ":")[0])
			}
		case "auth":
			if len(fields) > 1 {
				n.SetExtra("auth", fields[1])
			}
		case "key-direction":
			if len(fields) > 1 {
				n.SetExtra("key_direction", fields[1])
			}
		case "tls-auth", "tls-crypt":
			// File reference form: key material is not inline, so it cannot
			// be imported from pasted text alone.
			if len(fields) > 2 {
				n.SetExtra("key_direction", fields[2])
			}
			n.SetExtra("tls_key_file", fields[0])
		case "auth-user-pass":
			// File reference or interactive; credentials must be supplied
			// by the user in the app.
			n.SetExtra("auth_user_pass", "true")
		}
	}
	if len(remotes) == 0 {
		return Result{}, errf("invalid_openvpn", "OpenVPN profile without remote")
	}
	first := strings.Split(remotes[0], "|")
	n.Server = first[0]
	n.Port, _ = strconv.Atoi(first[1])
	if err := validateHostPort(n.Server, n.Port); err != nil {
		return Result{}, err
	}
	n.Name = n.Server
	n.SetExtra("proto", proto)
	n.SetExtra("remotes", strings.Join(remotes, ";"))
	return Result{Kind: KindOpenVPN, Nodes: []Node{n}}, nil
}

func normalizeOVPNProto(p string) string {
	p = strings.ToLower(p)
	if strings.HasPrefix(p, "tcp") {
		return "tcp"
	}
	return "udp"
}
