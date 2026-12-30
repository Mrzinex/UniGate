package parser

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// uriSchemes are schemes ParseURI understands.
var uriSchemes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "ss": true,
	"hysteria2": true, "hy2": true, "tuic": true,
	"socks": true, "socks5": true, "socks4": true,
	"http": true, "https": true,
	"wg": true, "wireguard": true, "tg": true,
	"anytls": true, "hysteria": true, "hy": true, "ssh": true,
	"naive+https": true, "naive+quic": true, "naive": true,
	"shadowtls": true,
}

// schemeOf returns the lower-case scheme of a URI-ish string, or "".
func schemeOf(s string) string {
	i := strings.Index(s, "://")
	if i <= 0 {
		return ""
	}
	scheme := strings.ToLower(s[:i])
	for _, c := range scheme {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return ""
		}
	}
	return scheme
}

// ParseURI parses a single config URI into a Node. MTProto (tg://) URIs are
// rejected here with code "mtproto_separate"; use Parse which routes them to
// Result.MTProto, or ParseMTProto.
func ParseURI(raw string) (Node, error) {
	raw = strings.TrimSpace(raw)
	switch schemeOf(raw) {
	case "vless":
		return parseVLESS(raw)
	case "vmess":
		return parseVMess(raw)
	case "trojan":
		return parseTrojan(raw)
	case "ss":
		return parseShadowsocks(raw)
	case "hysteria2", "hy2":
		return parseHysteria2(raw)
	case "tuic":
		return parseTUIC(raw)
	case "socks", "socks5", "socks4":
		return parseSOCKS(raw)
	case "http", "https":
		return parseHTTPProxy(raw)
	case "wg", "wireguard":
		return parseWGURI(raw)
	case "anytls":
		return parseAnyTLS(raw)
	case "hysteria", "hy":
		return parseHysteria(raw)
	case "ssh":
		return parseSSH(raw)
	case "naive+https", "naive+quic", "naive":
		return parseNaive(raw)
	case "shadowtls":
		return parseShadowTLS(raw)
	case "masque":
		return Node{}, masqueError()
	case "slipnet-enc", "slipnet-bundle-enc":
		return Node{}, lockedConfigError("SlipNet encrypted")
	case "tg":
		return Node{}, errf("mtproto_separate", "tg:// proxy is not a traffic node; use ParseMTProto")
	default:
		return Node{}, errf("unsupported_scheme", "unsupported URI scheme in %q", truncate(raw, 32))
	}
}

// ParseMTProto parses tg://proxy?server=..&port=..&secret=.. and the
// https://t.me/proxy?... equivalent.
func ParseMTProto(raw string) (MTProtoProxy, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return MTProtoProxy{}, errf("invalid_uri", "cannot parse MTProto URI")
	}
	q := u.Query()
	server := q.Get("server")
	port, _ := strconv.Atoi(q.Get("port"))
	secret := q.Get("secret")
	if err := validateHostPort(server, port); err != nil {
		return MTProtoProxy{}, err
	}
	if len(secret) < 16 || !isHexString(strings.TrimPrefix(secret, "ee")) && !isBase64ish(secret) {
		return MTProtoProxy{}, errf("invalid_secret", "MTProto secret looks invalid")
	}
	name := u.Fragment
	if name == "" {
		name = server
	}
	return MTProtoProxy{Name: name, Server: server, Port: port, Secret: secret, Raw: raw}, nil
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

func isBase64ish(s string) bool {
	_, err := decodeBase64Loose(s)
	return err == nil && len(s) >= 16
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// decodeBase64Loose accepts std/url alphabets, with or without padding.
func decodeBase64Loose(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(s)
}

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errf("invalid_uri", "cannot parse URI: %v", err)
	}
	return u, nil
}

func hostPort(u *url.URL, defaultPort int) (string, int, error) {
	host := u.Hostname()
	port := defaultPort
	if p := u.Port(); p != "" {
		v, err := strconv.Atoi(p)
		if err != nil {
			return "", 0, errf("invalid_port", "port %q is not a number", p)
		}
		port = v
	}
	if err := validateHostPort(host, port); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

func nameOr(u *url.URL, fallback string) string {
	if u.Fragment != "" {
		return u.Fragment
	}
	return fallback
}

// transportFromQuery builds Transport+TLS from the common Xray-style query
// parameters shared by vless/vmess/trojan URIs.
func transportFromQuery(q url.Values, defaultSecurity string) (*Transport, *TLS) {
	typ := strings.ToLower(firstNonEmpty(q.Get("type"), q.Get("net"), "tcp"))
	if typ == "h2" {
		typ = "http"
	}
	if typ == "splithttp" {
		typ = "xhttp"
	}
	tr := &Transport{Type: typ}
	tr.Path = firstNonEmpty(q.Get("path"), "/")
	if typ == "tcp" || typ == "grpc" {
		if q.Get("path") == "" {
			tr.Path = ""
		}
	}
	tr.Host = q.Get("host")
	tr.ServiceName = firstNonEmpty(q.Get("serviceName"), q.Get("service_name"))
	tr.Mode = q.Get("mode")
	if typ == "ws" && tr.Host != "" {
		tr.Headers = map[string]string{"Host": tr.Host}
	}

	security := strings.ToLower(firstNonEmpty(q.Get("security"), defaultSecurity))
	var tls *TLS
	if security == "tls" || security == "reality" || security == "xtls" {
		tls = &TLS{Enabled: true}
		tls.ServerName = firstNonEmpty(q.Get("sni"), q.Get("peer"), tr.Host)
		if alpn := q.Get("alpn"); alpn != "" {
			tls.ALPN = splitCSV(alpn)
		}
		tls.Fingerprint = q.Get("fp")
		tls.Insecure = truthy(firstNonEmpty(q.Get("allowInsecure"), q.Get("insecure"), q.Get("skip-cert-verify")))
		if security == "reality" {
			tls.Reality = &Reality{
				Enabled:   true,
				PublicKey: q.Get("pbk"),
				ShortID:   q.Get("sid"),
				SpiderX:   q.Get("spx"),
			}
			if tls.Fingerprint == "" {
				tls.Fingerprint = "chrome"
			}
		}
	}
	return tr, tls
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func parseVLESS(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if err := validateUUID(uuid); err != nil {
		return Node{}, err
	}
	q := u.Query()
	tr, tls := transportFromQuery(q, "none")
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoVLESS, Server: host, Port: port,
		UUID: uuid, Flow: q.Get("flow"), Transport: tr, TLS: tls, Raw: raw,
	}
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		return Node{}, errf("unsupported_encryption", "vless encryption %q is not supported", enc)
	}
	n.SetExtra("packet_encoding", firstNonEmpty(q.Get("packetEncoding"), q.Get("packet_encoding")))
	if tls != nil && tls.Reality != nil && tls.Reality.PublicKey == "" {
		return Node{}, errf("missing_reality_key", "reality vless URI without pbk")
	}
	return n, nil
}

type vmessJSON struct {
	V    any    `json:"v"`
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	AID  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni"`
	ALPN string `json:"alpn"`
	FP   string `json:"fp"`
}

func anyToInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(t)
		return n
	case json.Number:
		n, _ := t.Int64()
		return int(n)
	}
	return 0
}

func parseVMess(raw string) (Node, error) {
	body := strings.TrimSpace(strings.TrimPrefix(raw, "vmess://"))
	// AEAD URI form: vmess://uuid@host:port?params#name
	if strings.Contains(body, "@") {
		u, err := parseURL(raw)
		if err != nil {
			return Node{}, err
		}
		host, port, err := hostPort(u, 443)
		if err != nil {
			return Node{}, err
		}
		uuid := ""
		if u.User != nil {
			uuid = u.User.Username()
		}
		if err := validateUUID(uuid); err != nil {
			return Node{}, err
		}
		q := u.Query()
		tr, tls := transportFromQuery(q, "none")
		n := Node{
			Name: nameOr(u, host), Protocol: ProtoVMess, Server: host, Port: port,
			UUID: uuid, Method: firstNonEmpty(q.Get("encryption"), "auto"),
			Transport: tr, TLS: tls, Raw: raw,
		}
		n.SetExtra("packet_encoding", q.Get("packetEncoding"))
		return n, nil
	}
	// Legacy form: vmess://base64(json)
	if i := strings.Index(body, "#"); i >= 0 {
		body = body[:i]
	}
	decoded, err := decodeBase64Loose(body)
	if err != nil {
		return Node{}, errf("invalid_vmess", "vmess payload is not valid base64")
	}
	var vj vmessJSON
	if err := json.Unmarshal(decoded, &vj); err != nil {
		return Node{}, errf("invalid_vmess", "vmess payload is not valid JSON")
	}
	port := anyToInt(vj.Port)
	if err := validateHostPort(vj.Add, port); err != nil {
		return Node{}, err
	}
	if err := validateUUID(vj.ID); err != nil {
		return Node{}, err
	}
	q := url.Values{}
	q.Set("type", firstNonEmpty(vj.Net, "tcp"))
	q.Set("host", vj.Host)
	q.Set("path", vj.Path)
	q.Set("sni", vj.SNI)
	q.Set("alpn", vj.ALPN)
	q.Set("fp", vj.FP)
	if vj.Net == "grpc" {
		q.Set("serviceName", vj.Path)
	}
	security := "none"
	if strings.EqualFold(vj.TLS, "tls") {
		security = "tls"
	}
	q.Set("security", security)
	tr, tls := transportFromQuery(q, "none")
	n := Node{
		Name: firstNonEmpty(vj.PS, vj.Add), Protocol: ProtoVMess,
		Server: vj.Add, Port: port, UUID: vj.ID,
		Method: firstNonEmpty(vj.Scy, "auto"), Transport: tr, TLS: tls, Raw: raw,
	}
	if aid := anyToInt(vj.AID); aid != 0 {
		n.SetExtra("alter_id", strconv.Itoa(aid))
	}
	return n, nil
}

func parseTrojan(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			password += ":" + pw
		}
	}
	if password == "" {
		return Node{}, errf("missing_password", "trojan URI without password")
	}
	q := u.Query()
	tr, tls := transportFromQuery(q, "tls")
	if tls == nil {
		tls = &TLS{Enabled: true, ServerName: host}
	}
	if tls.ServerName == "" {
		tls.ServerName = host
	}
	return Node{
		Name: nameOr(u, host), Protocol: ProtoTrojan, Server: host, Port: port,
		Password: password, Transport: tr, TLS: tls, Raw: raw,
	}, nil
}

var ssMethods = map[string]bool{
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	"2022-blake3-chacha20-poly1305": true,
	"aes-128-cfb":                   true, "aes-192-cfb": true, "aes-256-cfb": true,
	"aes-128-ctr": true, "aes-192-ctr": true, "aes-256-ctr": true,
	"camellia-128-cfb": true, "camellia-192-cfb": true, "camellia-256-cfb": true,
	"chacha20": true, "chacha20-ietf": true, "salsa20": true,
	"rc4-md5": true, "none": true, "plain": true,
}

func parseShadowsocks(raw string) (Node, error) {
	rest := strings.TrimSpace(raw[len("ss://"):])
	name := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		if frag, err := url.PathUnescape(rest[i+1:]); err == nil {
			name = frag
		} else {
			name = rest[i+1:]
		}
		rest = rest[:i]
	}
	query := url.Values{}
	if i := strings.Index(rest, "?"); i >= 0 {
		query, _ = url.ParseQuery(rest[i+1:])
		rest = rest[:i]
	}

	var method, password, host string
	var port int
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		// SIP002: ss://userinfo@host:port, userinfo is base64(method:password)
		// or plain method:password (2022 methods use plain, url-escaped).
		userinfo, hostport := rest[:at], rest[at+1:]
		if unesc, err := url.PathUnescape(userinfo); err == nil {
			userinfo = unesc
		}
		if strings.Contains(userinfo, ":") {
			method, password, _ = strings.Cut(userinfo, ":")
		} else {
			decoded, err := decodeBase64Loose(userinfo)
			if err != nil {
				return Node{}, errf("invalid_ss", "ss userinfo is neither method:password nor base64")
			}
			method, password, _ = strings.Cut(string(decoded), ":")
		}
		h, p, err := splitHostPort(hostport, 8388)
		if err != nil {
			return Node{}, err
		}
		host, port = h, p
	} else {
		// Legacy: ss://base64(method:password@host:port)
		decoded, err := decodeBase64Loose(rest)
		if err != nil {
			return Node{}, errf("invalid_ss", "legacy ss payload is not valid base64")
		}
		s := string(decoded)
		at := strings.LastIndex(s, "@")
		if at < 0 {
			return Node{}, errf("invalid_ss", "legacy ss payload missing @")
		}
		method, password, _ = strings.Cut(s[:at], ":")
		h, p, err := splitHostPort(s[at+1:], 8388)
		if err != nil {
			return Node{}, err
		}
		host, port = h, p
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if !ssMethods[method] {
		return Node{}, errf("unsupported_ss_method", "shadowsocks method %q is not supported", method)
	}
	if password == "" && method != "none" && method != "plain" {
		return Node{}, errf("missing_password", "ss URI without password")
	}
	if err := validateHostPort(host, port); err != nil {
		return Node{}, err
	}
	n := Node{
		Name: firstNonEmpty(name, host), Protocol: ProtoShadowsocks,
		Server: host, Port: port, Method: method, Password: password, Raw: raw,
	}
	n.SetExtra("plugin", query.Get("plugin"))
	// Outline access keys may carry outline=1 and a prefix= byte-prefix
	// obfuscation parameter. sing-box has no equivalent; keep it in Extra
	// so the builder can warn instead of silently dropping it.
	n.SetExtra("outline_prefix", query.Get("prefix"))
	if plugin := query.Get("plugin"); plugin != "" {
		// SIP002 plugin value: "name;opts"
		if pname, opts, ok := strings.Cut(plugin, ";"); ok {
			n.Extra["plugin"] = pname
			n.SetExtra("plugin_opts", opts)
		}
	}
	return n, nil
}

func splitHostPort(s string, defaultPort int) (string, int, error) {
	s = strings.TrimSuffix(strings.TrimSpace(s), "/")
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, err := strconv.Atoi(p)
		if err != nil {
			return "", 0, errf("invalid_port", "port %q is not a number", p)
		}
		return h, port, nil
	}
	// No port (or bare IPv6 without brackets): treat whole as host.
	return strings.Trim(s, "[]"), defaultPort, nil
}

func parseHysteria2(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			password += ":" + pw
		}
	}
	q := u.Query()
	if password == "" {
		password = firstNonEmpty(q.Get("auth"), q.Get("password"))
	}
	if password == "" {
		return Node{}, errf("missing_password", "hysteria2 URI without password")
	}
	tls := &TLS{
		Enabled:    true,
		ServerName: firstNonEmpty(q.Get("sni"), q.Get("peer"), host),
		Insecure:   truthy(firstNonEmpty(q.Get("insecure"), q.Get("allowInsecure"))),
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tls.ALPN = splitCSV(alpn)
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoHysteria2, Server: host, Port: port,
		Password: password, TLS: tls, Raw: raw,
	}
	n.SetExtra("obfs", q.Get("obfs"))
	n.SetExtra("obfs_password", firstNonEmpty(q.Get("obfs-password"), q.Get("obfs_password")))
	n.SetExtra("up_mbps", q.Get("upmbps"))
	n.SetExtra("down_mbps", q.Get("downmbps"))
	// Port hopping range, e.g. host:20000-30000 arrives via mport param.
	n.SetExtra("server_ports", firstNonEmpty(q.Get("mport"), q.Get("ports")))
	return n, nil
}

func parseTUIC(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	uuid, password := "", ""
	if u.User != nil {
		uuid = u.User.Username()
		password, _ = u.User.Password()
	}
	if err := validateUUID(uuid); err != nil {
		return Node{}, err
	}
	q := u.Query()
	if password == "" {
		password = q.Get("password")
	}
	tls := &TLS{
		Enabled:    true,
		ServerName: firstNonEmpty(q.Get("sni"), host),
		Insecure:   truthy(firstNonEmpty(q.Get("allow_insecure"), q.Get("insecure"), q.Get("allowInsecure"))),
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tls.ALPN = splitCSV(alpn)
	} else {
		tls.ALPN = []string{"h3"}
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoTUIC, Server: host, Port: port,
		UUID: uuid, Password: password, TLS: tls, Raw: raw,
	}
	n.SetExtra("congestion_control", firstNonEmpty(q.Get("congestion_control"), q.Get("congestion-controller")))
	n.SetExtra("udp_relay_mode", firstNonEmpty(q.Get("udp_relay_mode"), q.Get("udp-relay-mode")))
	if truthy(q.Get("udp_over_stream")) {
		n.SetExtra("udp_over_stream", "true")
	}
	if truthy(firstNonEmpty(q.Get("zero_rtt_handshake"), q.Get("reduce_rtt"))) {
		n.SetExtra("zero_rtt", "true")
	}
	n.SetExtra("heartbeat", q.Get("heartbeat"))
	return n, nil
}

func parseSOCKS(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 1080)
	if err != nil {
		return Node{}, err
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoSOCKS, Server: host, Port: port, Raw: raw,
	}
	version := "5"
	if schemeOf(raw) == "socks4" {
		version = "4"
	}
	n.SetExtra("version", version)
	if u.User != nil {
		n.Username = u.User.Username()
		n.Password, _ = u.User.Password()
	}
	return n, nil
}

func parseHTTPProxy(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	defaultPort := 80
	if schemeOf(raw) == "https" {
		defaultPort = 443
	}
	host, port, err := hostPort(u, defaultPort)
	if err != nil {
		return Node{}, err
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoHTTP, Server: host, Port: port, Raw: raw,
	}
	if u.User != nil {
		n.Username = u.User.Username()
		n.Password, _ = u.User.Password()
	}
	if schemeOf(raw) == "https" {
		n.TLS = &TLS{Enabled: true, ServerName: host}
	}
	return n, nil
}

// parseWGURI handles wg://privatekey@host:port?publickey=..&address=.. style
// URIs emitted by several panels. Parameter names are case-insensitive.
func parseWGURI(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 51820)
	if err != nil {
		return Node{}, err
	}
	privateKey := ""
	if u.User != nil {
		privateKey = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			privateKey += ":" + pw
		}
	}
	q := lowerQuery(u.Query())
	if privateKey == "" {
		privateKey = firstNonEmpty(q.Get("privatekey"), q.Get("private_key"))
	}
	publicKey := firstNonEmpty(q.Get("publickey"), q.Get("public_key"), q.Get("peerpublickey"))
	if err := validateWGKey(privateKey); err != nil {
		return Node{}, errf("invalid_wg_key", "wireguard private key invalid")
	}
	if err := validateWGKey(publicKey); err != nil {
		return Node{}, errf("invalid_wg_key", "wireguard public key missing or invalid")
	}
	addresses := splitCSV(firstNonEmpty(q.Get("address"), q.Get("ip"), "172.16.0.2/32"))
	allowed := splitCSV(firstNonEmpty(q.Get("allowedips"), q.Get("allowed_ips"), "0.0.0.0/0,::/0"))
	mtu, _ := strconv.Atoi(q.Get("mtu"))
	keepalive, _ := strconv.Atoi(firstNonEmpty(q.Get("persistentkeepalive"), q.Get("keepalive")))
	var reserved []int
	if r := q.Get("reserved"); r != "" {
		reserved = parseReserved(r)
	}
	wg := &WGConfig{
		PrivateKey: privateKey,
		Address:    addresses,
		DNS:        splitCSV(q.Get("dns")),
		MTU:        mtu,
		Peers: []WGPeer{{
			PublicKey:           publicKey,
			PresharedKey:        firstNonEmpty(q.Get("presharedkey"), q.Get("pre_shared_key")),
			Endpoint:            net.JoinHostPort(host, strconv.Itoa(port)),
			AllowedIPs:          allowed,
			PersistentKeepalive: keepalive,
			Reserved:            reserved,
		}},
	}
	return Node{
		Name: nameOr(u, host), Protocol: ProtoWireGuard, Server: host, Port: port,
		WireGuard: wg, Raw: raw,
	}, nil
}

func lowerQuery(q url.Values) url.Values {
	out := url.Values{}
	for k, vs := range q {
		out[strings.ToLower(k)] = vs
	}
	return out
}

// parseReserved parses "1,2,3" or a base64 3-byte value.
func parseReserved(s string) []int {
	if parts := splitCSV(s); len(parts) == 3 {
		out := make([]int, 3)
		for i, p := range parts {
			v, err := strconv.Atoi(p)
			if err != nil || v < 0 || v > 255 {
				return nil
			}
			out[i] = v
		}
		return out
	}
	if decoded, err := decodeBase64Loose(s); err == nil && len(decoded) == 3 {
		return []int{int(decoded[0]), int(decoded[1]), int(decoded[2])}
	}
	return nil
}

func validateWGKey(key string) error {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(decoded) != 32 {
		return errf("invalid_wg_key", "wireguard key must be base64-encoded 32 bytes")
	}
	return nil
}

// userPassword extracts username and password (password may itself contain
// colons when it was not percent-encoded).
func userPassword(u *url.URL) (string, string) {
	if u.User == nil {
		return "", ""
	}
	pw, _ := u.User.Password()
	return u.User.Username(), pw
}

// passwordOnly extracts a password-only userinfo (anytls/trojan style),
// tolerating unencoded colons inside the password.
func passwordOnly(u *url.URL) string {
	user, pw := userPassword(u)
	if pw != "" {
		return user + ":" + pw
	}
	return user
}

func tlsFromQuery(q url.Values, host string) *TLS {
	tls := &TLS{
		Enabled:    true,
		ServerName: firstNonEmpty(q.Get("sni"), q.Get("peer"), q.Get("servername"), host),
		Insecure: truthy(firstNonEmpty(q.Get("insecure"), q.Get("allowInsecure"),
			q.Get("allow_insecure"), q.Get("skip-cert-verify"))),
		Fingerprint: q.Get("fp"),
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tls.ALPN = splitCSV(alpn)
	}
	return tls
}

// parseAnyTLS: anytls://password@host:port?sni=&insecure=&alpn=#name
func parseAnyTLS(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	password := passwordOnly(u)
	q := u.Query()
	if password == "" {
		password = q.Get("password")
	}
	if password == "" {
		return Node{}, errf("missing_password", "anytls URI without password")
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoAnyTLS, Server: host, Port: port,
		Password: password, TLS: tlsFromQuery(q, host), Raw: raw,
	}
	n.SetExtra("idle_session_check_interval", q.Get("idle_session_check_interval"))
	n.SetExtra("idle_session_timeout", q.Get("idle_session_timeout"))
	n.SetExtra("min_idle_session", q.Get("min_idle_session"))
	return n, nil
}

// parseHysteria: hysteria://host:port?auth=&upmbps=&downmbps=&obfs=&sni=
// &insecure=#name (Hysteria v1; auth_str accepted as alias for auth).
func parseHysteria(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	q := u.Query()
	auth := firstNonEmpty(q.Get("auth"), q.Get("auth_str"), passwordOnly(u))
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoHysteria, Server: host, Port: port,
		Password: auth, TLS: tlsFromQuery(q, host), Raw: raw,
	}
	n.SetExtra("auth_str", auth)
	n.SetExtra("obfs", q.Get("obfs"))
	// sing-box requires explicit bandwidth for hysteria v1; default 100/100.
	n.SetExtra("up_mbps", firstNonEmpty(q.Get("upmbps"), q.Get("up_mbps"), q.Get("up"), "100"))
	n.SetExtra("down_mbps", firstNonEmpty(q.Get("downmbps"), q.Get("down_mbps"), q.Get("down"), "100"))
	n.SetExtra("server_ports", firstNonEmpty(q.Get("mport"), q.Get("ports")))
	return n, nil
}

// parseSSH: ssh://user:pass@host:22#name, optional ?private_key= carrying a
// base64-encoded or URL-encoded PEM private key.
func parseSSH(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 22)
	if err != nil {
		return Node{}, err
	}
	user, password := userPassword(u)
	q := u.Query()
	if user == "" {
		user = q.Get("user")
	}
	if user == "" {
		return Node{}, errf("missing_username", "ssh URI without username")
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoSSH, Server: host, Port: port,
		Username: user, Password: password, Raw: raw,
	}
	n.SetExtra("private_key", firstNonEmpty(q.Get("private_key"), q.Get("private-key")))
	n.SetExtra("private_key_passphrase", q.Get("private_key_passphrase"))
	n.SetExtra("host_key", q.Get("host_key"))
	if n.Password == "" && n.Extra["private_key"] == "" {
		return Node{}, errf("missing_password", "ssh URI without password or private_key")
	}
	return n, nil
}

// parseNaive: naive+https://user:pass@host:443#name and naive+quic://...
func parseNaive(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	user, password := userPassword(u)
	q := u.Query()
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoNaive, Server: host, Port: port,
		Username: user, Password: password, TLS: tlsFromQuery(q, host), Raw: raw,
	}
	if schemeOf(raw) == "naive+quic" || truthy(q.Get("quic")) {
		n.SetExtra("quic", "true")
	}
	return n, nil
}

// parseShadowTLS: shadowtls://password@host:port?sni=&version=3
// &inner=<url-encoded inner URI, usually ss://>#name
func parseShadowTLS(raw string) (Node, error) {
	u, err := parseURL(raw)
	if err != nil {
		return Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return Node{}, err
	}
	q := u.Query()
	password := firstNonEmpty(passwordOnly(u), q.Get("password"))
	inner := q.Get("inner")
	if inner == "" {
		return Node{}, errf("missing_inner", "shadowtls URI without inner= config URI")
	}
	if _, err := ParseURI(inner); err != nil {
		return Node{}, errf("invalid_inner", "shadowtls inner config is not a supported URI")
	}
	version := firstNonEmpty(q.Get("version"), "3")
	if version != "1" && version != "2" && version != "3" {
		return Node{}, errf("invalid_version", "shadowtls version must be 1, 2 or 3")
	}
	n := Node{
		Name: nameOr(u, host), Protocol: ProtoShadowTLS, Server: host, Port: port,
		Password: password, TLS: tlsFromQuery(q, host), Raw: raw,
	}
	n.SetExtra("version", version)
	n.SetExtra("inner_uri", inner)
	return n, nil
}
