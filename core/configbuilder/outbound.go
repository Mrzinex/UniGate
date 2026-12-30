package configbuilder

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Mrzinex/UniGate/core/parser"
)

// NodeOutbound converts one Node into a sing-box outbound object, or an
// endpoint object for WireGuard/OpenVPN (isEndpoint=true). Exported for the
// sing-box engine adapter's ephemeral URLTest probing. Nodes needing a
// second outbound (ShadowTLS) only return the primary here; use
// NodeOutbounds to get the full set.
func NodeOutbound(n parser.Node, tag string, gaming bool) (obj map[string]any, isEndpoint bool, warnings []Warning, err error) {
	obj, _, isEndpoint, warnings, err = NodeOutbounds(n, tag, gaming)
	return obj, isEndpoint, warnings, err
}

// NodeOutbounds is NodeOutbound plus any extra outbounds the node needs
// (currently the ShadowTLS dial target the inner outbound detours through).
func NodeOutbounds(n parser.Node, tag string, gaming bool) (obj map[string]any, extras []map[string]any, isEndpoint bool, warnings []Warning, err error) {
	if n.Protocol == parser.ProtoWireGuard {
		ep, err := wireGuardEndpoint(n, tag, gaming)
		return ep, nil, true, nil, err
	}
	if n.Protocol == parser.ProtoOpenVPN {
		ep, err := openVPNEndpoint(n, tag)
		return ep, nil, true, nil, err
	}
	if n.Protocol == parser.ProtoShadowTLS {
		return shadowTLSOutbounds(n, tag, gaming)
	}
	obj = map[string]any{
		"tag": tag, "server": n.Server, "server_port": n.Port,
	}
	switch n.Protocol {
	case parser.ProtoVLESS:
		obj["type"] = "vless"
		obj["uuid"] = n.UUID
		if n.Flow != "" {
			obj["flow"] = n.Flow
		}
		enc := n.Extra["packet_encoding"]
		if enc == "" && n.Flow == "xtls-rprx-vision" {
			enc = "xudp" // vision flow carries UDP via XUDP packet encoding
		}
		if enc != "" && enc != "none" {
			obj["packet_encoding"] = enc
		}
	case parser.ProtoVMess:
		obj["type"] = "vmess"
		obj["uuid"] = n.UUID
		obj["security"] = firstNonEmpty(n.Method, "auto")
		if aid, convErr := strconv.Atoi(n.Extra["alter_id"]); convErr == nil && aid != 0 {
			obj["alter_id"] = aid
		}
		if enc := n.Extra["packet_encoding"]; enc != "" && enc != "none" {
			obj["packet_encoding"] = enc
		}
	case parser.ProtoTrojan:
		obj["type"] = "trojan"
		obj["password"] = n.Password
	case parser.ProtoShadowsocks:
		obj["type"] = "shadowsocks"
		obj["method"] = n.Method
		obj["password"] = n.Password
		if plugin := n.Extra["plugin"]; plugin != "" {
			if plugin == "obfs" {
				plugin = "obfs-local"
			}
			obj["plugin"] = plugin
			if opts := n.Extra["plugin_opts"]; opts != "" {
				obj["plugin_opts"] = opts
			}
		}
		if n.Network != "" {
			obj["network"] = n.Network
		}
	case parser.ProtoHysteria2:
		obj["type"] = "hysteria2"
		obj["password"] = n.Password
		if obfs := n.Extra["obfs"]; obfs != "" {
			obj["obfs"] = map[string]any{
				"type": obfs, "password": n.Extra["obfs_password"],
			}
		}
		if up, convErr := strconv.Atoi(n.Extra["up_mbps"]); convErr == nil && up > 0 {
			obj["up_mbps"] = up
		}
		if down, convErr := strconv.Atoi(n.Extra["down_mbps"]); convErr == nil && down > 0 {
			obj["down_mbps"] = down
		}
		if ports := n.Extra["server_ports"]; ports != "" {
			obj["server_ports"] = []string{strings.ReplaceAll(ports, "-", ":")}
		}
	case parser.ProtoTUIC:
		obj["type"] = "tuic"
		obj["uuid"] = n.UUID
		obj["password"] = n.Password
		if cc := n.Extra["congestion_control"]; cc != "" {
			obj["congestion_control"] = cc
		}
		if mode := n.Extra["udp_relay_mode"]; mode != "" {
			obj["udp_relay_mode"] = mode
		}
		if n.Extra["udp_over_stream"] == "true" {
			obj["udp_over_stream"] = true
		}
		if n.Extra["zero_rtt"] == "true" {
			obj["zero_rtt_handshake"] = true
		}
		if hb := n.Extra["heartbeat"]; hb != "" {
			obj["heartbeat"] = hb
		}
	case parser.ProtoSOCKS:
		obj["type"] = "socks"
		obj["version"] = firstNonEmpty(n.Extra["version"], "5")
		if n.Username != "" {
			obj["username"] = n.Username
			obj["password"] = n.Password
		}
		if n.Extra["udp"] == "false" {
			obj["network"] = "tcp"
		}
	case parser.ProtoHTTP:
		obj["type"] = "http"
		if n.Username != "" {
			obj["username"] = n.Username
			obj["password"] = n.Password
		}
	case parser.ProtoAnyTLS:
		obj["type"] = "anytls"
		obj["password"] = n.Password
		if v := n.Extra["idle_session_check_interval"]; v != "" {
			obj["idle_session_check_interval"] = v
		}
		if v := n.Extra["idle_session_timeout"]; v != "" {
			obj["idle_session_timeout"] = v
		}
		if v, convErr := strconv.Atoi(n.Extra["min_idle_session"]); convErr == nil && v > 0 {
			obj["min_idle_session"] = v
		}
	case parser.ProtoHysteria:
		obj["type"] = "hysteria"
		obj["up_mbps"] = atoiOr(n.Extra["up_mbps"], 100)
		obj["down_mbps"] = atoiOr(n.Extra["down_mbps"], 100)
		if obfs := n.Extra["obfs"]; obfs != "" {
			obj["obfs"] = obfs // hysteria v1 obfs is a plain string
		}
		if auth := firstNonEmpty(n.Extra["auth_str"], n.Password); auth != "" {
			obj["auth_str"] = auth
		}
		if ports := n.Extra["server_ports"]; ports != "" {
			obj["server_ports"] = []string{strings.ReplaceAll(ports, "-", ":")}
		}
	case parser.ProtoSSH:
		obj["type"] = "ssh"
		obj["user"] = n.Username
		if n.Password != "" {
			obj["password"] = n.Password
		}
		if key := n.Extra["private_key"]; key != "" {
			obj["private_key"] = normalizePrivateKey(key)
		}
		if pass := n.Extra["private_key_passphrase"]; pass != "" {
			obj["private_key_passphrase"] = pass
		}
		if hostKey := n.Extra["host_key"]; hostKey != "" {
			obj["host_key"] = []string{hostKey}
		}
	case parser.ProtoNaive:
		obj["type"] = "naive"
		obj["username"] = n.Username
		obj["password"] = n.Password
		if n.Extra["quic"] == "true" {
			obj["quic"] = true
		}
	default:
		return nil, nil, false, nil, errf("unsupported_protocol",
			"protocol %q cannot be built into a sing-box outbound", n.Protocol)
	}

	if tls := tlsObject(n); tls != nil {
		obj["tls"] = tls
	}
	if transport, warn := transportObject(n); transport != nil {
		obj["transport"] = transport
	} else if warn != nil {
		warnings = append(warnings, *warn)
	}
	if n.Extra["outline_prefix"] != "" {
		warnings = append(warnings, Warning{
			Code: WarnOutlinePrefix,
			Message: fmt.Sprintf("node %q uses Outline prefix obfuscation, which "+
				"sing-box does not support; generated without it and may be blocked", n.Name),
		})
	}
	return obj, nil, false, warnings, nil
}

func atoiOr(s string, fallback int) int {
	if v, err := strconv.Atoi(s); err == nil && v > 0 {
		return v
	}
	return fallback
}

// normalizePrivateKey accepts a PEM block or its base64 encoding.
func normalizePrivateKey(key string) string {
	key = strings.TrimSpace(key)
	if strings.Contains(key, "PRIVATE KEY") {
		return key
	}
	if decoded, err := base64.StdEncoding.DecodeString(key); err == nil &&
		strings.Contains(string(decoded), "PRIVATE KEY") {
		return string(decoded)
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(key); err == nil &&
		strings.Contains(string(decoded), "PRIVATE KEY") {
		return string(decoded)
	}
	return key
}

// shadowTLSOutbounds builds the inner outbound (tag) detouring through a
// shadowtls outbound (tag+"-shadowtls").
func shadowTLSOutbounds(n parser.Node, tag string, gaming bool) (map[string]any, []map[string]any, bool, []Warning, error) {
	innerURI := n.Extra["inner_uri"]
	if innerURI == "" {
		return nil, nil, false, nil, errf("invalid_shadowtls_node",
			"node %q has no inner config", n.Name)
	}
	inner, err := parser.ParseURI(innerURI)
	if err != nil {
		return nil, nil, false, nil, errf("invalid_shadowtls_node",
			"node %q inner config is not a supported URI", n.Name)
	}
	innerObj, extras, isEndpoint, warnings, err := NodeOutbounds(inner, tag, gaming)
	if err != nil {
		return nil, nil, false, nil, err
	}
	if isEndpoint {
		return nil, nil, false, nil, errf("invalid_shadowtls_node",
			"node %q inner config cannot be an endpoint protocol", n.Name)
	}
	shadowTag := tag + "-shadowtls"
	innerObj["detour"] = shadowTag
	shadow := map[string]any{
		"type": "shadowtls", "tag": shadowTag,
		"server": n.Server, "server_port": n.Port,
		"version": atoiOr(n.Extra["version"], 3),
	}
	if n.Password != "" {
		shadow["password"] = n.Password
	}
	if tls := tlsObject(n); tls != nil {
		shadow["tls"] = tls
	}
	extras = append(extras, shadow)
	return innerObj, extras, false, warnings, nil
}

// openVPNEndpoint builds a sing-box openvpn-client endpoint from an
// openvpn Node (see parser.parseOpenVPN for the Extra layout).
func openVPNEndpoint(n parser.Node, tag string) (map[string]any, error) {
	proto := firstNonEmpty(n.Extra["proto"], "udp")
	var servers []any
	if remotes := n.Extra["remotes"]; remotes != "" {
		for _, remote := range strings.Split(remotes, ";") {
			parts := strings.Split(remote, "|")
			if len(parts) != 3 {
				continue
			}
			port, _ := strconv.Atoi(parts[1])
			servers = append(servers, map[string]any{
				"address": parts[0], "server_port": port,
				"protocol": firstNonEmpty(parts[2], proto),
			})
		}
	}
	if len(servers) == 0 {
		if n.Server == "" || n.Port == 0 {
			return nil, errf("invalid_openvpn_node", "node %q has no remote", n.Name)
		}
		servers = []any{map[string]any{
			"address": n.Server, "server_port": n.Port, "protocol": proto,
		}}
	}
	ep := map[string]any{
		"type": "openvpn-client", "tag": tag, "servers": servers,
	}
	if n.Username != "" {
		ep["username"] = n.Username
	}
	if n.Password != "" {
		ep["password"] = n.Password
	}
	if cipher := n.Extra["cipher"]; cipher != "" {
		ep["cipher"] = cipher
	}
	if auth := n.Extra["auth"]; auth != "" {
		ep["auth"] = auth
	}
	tls := map[string]any{}
	if ca := n.Extra["ca"]; ca != "" {
		tls["ca"] = ca
	}
	if cert := n.Extra["cert"]; cert != "" {
		tls["certificate"] = cert
	}
	if key := n.Extra["key"]; key != "" {
		tls["key"] = key
	}
	control := map[string]any{}
	if v := n.Extra["tls_auth"]; v != "" {
		control["type"] = "tls-auth"
		control["key"] = v
	} else if v := n.Extra["tls_crypt"]; v != "" {
		control["type"] = "tls-crypt"
		control["key"] = v
	}
	if len(control) > 0 {
		if dir, err := strconv.Atoi(n.Extra["key_direction"]); err == nil {
			control["key_direction"] = dir
		}
		tls["control_channel"] = control
	}
	if len(tls) > 0 {
		ep["tls"] = tls
	}
	return ep, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func tlsObject(n parser.Node) map[string]any {
	needsTLS := n.Protocol == parser.ProtoTrojan ||
		n.Protocol == parser.ProtoHysteria2 || n.Protocol == parser.ProtoTUIC ||
		n.Protocol == parser.ProtoAnyTLS || n.Protocol == parser.ProtoHysteria ||
		n.Protocol == parser.ProtoNaive || n.Protocol == parser.ProtoShadowTLS
	if n.TLS == nil && !needsTLS {
		return nil
	}
	tls := map[string]any{"enabled": true}
	serverName := n.Server
	var alpn []string
	insecure := false
	fingerprint := ""
	var reality *parser.Reality
	if n.TLS != nil {
		if n.TLS.ServerName != "" {
			serverName = n.TLS.ServerName
		}
		alpn = n.TLS.ALPN
		insecure = n.TLS.Insecure
		fingerprint = n.TLS.Fingerprint
		reality = n.TLS.Reality
	}
	if n.Protocol == parser.ProtoTUIC && len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls["server_name"] = serverName
	if len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if insecure {
		tls["insecure"] = true
	}
	if fingerprint != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
	}
	if reality != nil && reality.Enabled {
		r := map[string]any{"enabled": true, "public_key": reality.PublicKey}
		if reality.ShortID != "" {
			r["short_id"] = reality.ShortID
		}
		tls["reality"] = r
		if fingerprint == "" {
			// REALITY requires uTLS in sing-box.
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
	}
	return tls
}

func transportObject(n parser.Node) (map[string]any, *Warning) {
	if n.Transport == nil {
		return nil, nil
	}
	switch n.Transport.Type {
	case "", "tcp":
		return nil, nil
	case "ws":
		obj := map[string]any{"type": "ws", "path": firstNonEmpty(n.Transport.Path, "/")}
		headers := map[string]any{}
		for k, v := range n.Transport.Headers {
			headers[k] = v
		}
		if n.Transport.Host != "" {
			headers["Host"] = n.Transport.Host
		}
		if len(headers) > 0 {
			obj["headers"] = headers
		}
		return obj, nil
	case "grpc":
		return map[string]any{
			"type": "grpc", "service_name": n.Transport.ServiceName,
		}, nil
	case "http":
		obj := map[string]any{"type": "http", "path": firstNonEmpty(n.Transport.Path, "/")}
		if n.Transport.Host != "" {
			obj["host"] = []string{n.Transport.Host}
		}
		return obj, nil
	case "httpupgrade":
		obj := map[string]any{"type": "httpupgrade", "path": firstNonEmpty(n.Transport.Path, "/")}
		if n.Transport.Host != "" {
			obj["host"] = n.Transport.Host
		}
		return obj, nil
	case "quic":
		return map[string]any{"type": "quic"}, nil
	case "xhttp":
		// sing-box has no XHTTP transport (Xray-only). Generate the config
		// without it but flag loudly: the node will likely not connect.
		return nil, &Warning{
			Code: WarnTransportUnsupported,
			Message: fmt.Sprintf("node %q uses xhttp transport, which sing-box does not support; "+
				"config generated without transport and will likely fail to connect", n.Name),
		}
	default:
		return nil, &Warning{
			Code:    WarnTransportUnsupported,
			Message: fmt.Sprintf("node %q uses unknown transport %q; generated without transport", n.Name, n.Transport.Type),
		}
	}
}

func wireGuardEndpoint(n parser.Node, tag string, gaming bool) (map[string]any, error) {
	if n.WireGuard == nil || n.WireGuard.PrivateKey == "" || len(n.WireGuard.Peers) == 0 {
		return nil, errf("invalid_wireguard_node", "node %q has no WireGuard config", n.Name)
	}
	wg := n.WireGuard
	mtu := wg.MTU
	if gaming {
		mtu = 1280
	} else if mtu == 0 {
		mtu = 1408
	}
	var peers []any
	for _, p := range wg.Peers {
		host, portStr, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			return nil, errf("invalid_wireguard_node", "peer endpoint %q is not host:port", p.Endpoint)
		}
		port, _ := strconv.Atoi(portStr)
		peer := map[string]any{
			"address": host, "port": port, "public_key": p.PublicKey,
			"allowed_ips": firstNonEmptySlice(p.AllowedIPs, []string{"0.0.0.0/0", "::/0"}),
		}
		if p.PresharedKey != "" {
			peer["pre_shared_key"] = p.PresharedKey
		}
		keepalive := p.PersistentKeepalive
		if gaming {
			keepalive = 10
		}
		if keepalive > 0 {
			peer["persistent_keepalive_interval"] = keepalive
		}
		if len(p.Reserved) == 3 {
			peer["reserved"] = p.Reserved
		}
		peers = append(peers, peer)
	}
	return map[string]any{
		"type": "wireguard", "tag": tag, "mtu": mtu,
		"address": wg.Address, "private_key": wg.PrivateKey, "peers": peers,
	}, nil
}

func firstNonEmptySlice(v, fallback []string) []string {
	if len(v) > 0 {
		return v
	}
	return fallback
}

// Validate structurally validates a sing-box JSON config: required sections,
// unique tags across outbounds+endpoints, and that every detour / group
// member / route target / rule-set reference resolves. It does not replace
// sing-box's own option parsing (see engine/singbox ValidateConfig).
func Validate(configJSON []byte) error {
	var cfg map[string]any
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return errf("invalid_config_json", "config is not valid JSON: %v", err)
	}
	outbounds, _ := cfg["outbounds"].([]any)
	if len(outbounds) == 0 {
		return errf("invalid_config", "config has no outbounds")
	}
	tags := map[string]bool{}
	collect := func(list []any, section string) error {
		for _, item := range list {
			obj, ok := item.(map[string]any)
			if !ok {
				return errf("invalid_config", "%s entry is not an object", section)
			}
			typ, _ := obj["type"].(string)
			tag, _ := obj["tag"].(string)
			if typ == "" || tag == "" {
				return errf("invalid_config", "%s entry missing type/tag", section)
			}
			if tags[tag] {
				return errf("invalid_config", "duplicate tag %q", tag)
			}
			tags[tag] = true
		}
		return nil
	}
	endpoints, _ := cfg["endpoints"].([]any)
	if err := collect(outbounds, "outbounds"); err != nil {
		return err
	}
	if err := collect(endpoints, "endpoints"); err != nil {
		return err
	}

	checkRef := func(ref, what string) error {
		if ref != "" && !tags[ref] {
			return errf("invalid_config", "%s references unknown tag %q", what, ref)
		}
		return nil
	}
	for _, list := range [][]any{outbounds, endpoints} {
		for _, item := range list {
			obj := item.(map[string]any)
			tag, _ := obj["tag"].(string)
			if detour, _ := obj["detour"].(string); detour != "" {
				if err := checkRef(detour, "detour of "+tag); err != nil {
					return err
				}
			}
			if members, ok := obj["outbounds"].([]any); ok {
				if len(members) == 0 {
					return errf("invalid_config", "group %q has no members", tag)
				}
				for _, m := range members {
					if err := checkRef(fmt.Sprint(m), "group "+tag); err != nil {
						return err
					}
				}
			}
			if def, _ := obj["default"].(string); def != "" {
				if err := checkRef(def, "default of "+tag); err != nil {
					return err
				}
			}
		}
	}

	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		return errf("invalid_config", "config has no route section")
	}
	if final, _ := route["final"].(string); final != "" {
		if err := checkRef(final, "route.final"); err != nil {
			return err
		}
	}
	ruleSetTags := map[string]bool{}
	if sets, ok := route["rule_set"].([]any); ok {
		for _, item := range sets {
			if obj, ok := item.(map[string]any); ok {
				if tag, _ := obj["tag"].(string); tag != "" {
					ruleSetTags[tag] = true
				}
			}
		}
	}
	checkRules := func(rules []any, what string) error {
		for _, item := range rules {
			rule, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if outbound, _ := rule["outbound"].(string); outbound != "" {
				if err := checkRef(outbound, what+" rule"); err != nil {
					return err
				}
			}
			if sets, ok := rule["rule_set"].([]any); ok {
				for _, s := range sets {
					if !ruleSetTags[fmt.Sprint(s)] {
						return errf("invalid_config", "%s rule references unknown rule_set %q", what, s)
					}
				}
			}
		}
		return nil
	}
	if rules, ok := route["rules"].([]any); ok {
		if err := checkRules(rules, "route"); err != nil {
			return err
		}
	}
	if dns, ok := cfg["dns"].(map[string]any); ok {
		servers, _ := dns["servers"].([]any)
		if len(servers) == 0 {
			return errf("invalid_config", "dns section has no servers")
		}
		dnsTags := map[string]bool{}
		for _, item := range servers {
			if obj, ok := item.(map[string]any); ok {
				if tag, _ := obj["tag"].(string); tag != "" {
					dnsTags[tag] = true
				}
				if detour, _ := obj["detour"].(string); detour != "" {
					if err := checkRef(detour, "dns server detour"); err != nil {
						return err
					}
				}
			}
		}
		if final, _ := dns["final"].(string); final != "" && !dnsTags[final] {
			return errf("invalid_config", "dns.final references unknown server %q", final)
		}
		if rules, ok := dns["rules"].([]any); ok {
			for _, item := range rules {
				if rule, ok := item.(map[string]any); ok {
					if sets, ok := rule["rule_set"].([]any); ok {
						for _, s := range sets {
							if !ruleSetTags[fmt.Sprint(s)] {
								return errf("invalid_config", "dns rule references unknown rule_set %q", s)
							}
						}
					}
				}
			}
		}
	}
	return nil
}
