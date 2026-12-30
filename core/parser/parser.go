package parser

import (
	"bytes"
	"net/url"
	"strings"
)

// MaxImportSize caps any single import payload (text form).
const MaxImportSize = 10 << 20

// Parse auto-detects the import format:
//
//   - http(s) URL without userinfo      -> KindSubscriptionURL (fetch separately)
//   - tg://proxy / t.me/proxy link      -> KindMTProto
//   - single known config URI           -> KindURI
//   - multi-line URI list               -> KindURIList
//   - base64 blob (URI list or conf)    -> KindBase64
//   - WireGuard .conf INI text          -> KindWireGuardConf
//   - Clash YAML (has proxies:)         -> KindClashYAML
//   - sing-box JSON (has outbounds)     -> KindSingBoxJSON
//
// An http(s) URI *with* userinfo is treated as an HTTP proxy node, since
// subscription URLs do not carry userinfo in practice.
func Parse(raw string) (Result, error) {
	if len(raw) > MaxImportSize {
		return Result{}, errf("import_too_large", "input exceeds %d bytes", MaxImportSize)
	}
	text := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if text == "" {
		return Result{}, errf("empty_import", "input is empty")
	}
	return parseText(text, 0)
}

// ParseBytes is Parse for binary input; it additionally detects zip bundles.
func ParseBytes(data []byte) (Result, error) {
	if len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 3, 4}) {
		return ParseWireGuardZip(data)
	}
	return Parse(string(data))
}

func parseText(text string, depth int) (Result, error) {
	if depth > 3 {
		return Result{}, errf("import_nesting", "input nested too deeply (base64 inside base64?)")
	}
	// NapsternetV locked config (magic header, raw or base64).
	if isNapsternetMagic(text) {
		return Result{}, napsternetError()
	}
	// JSON object/array: sing-box, Xray, SIP008 or single-server ss.
	if strings.HasPrefix(text, "{") || looksLikeJSONArray(text) {
		return parseJSONImport(text)
	}
	// OpenVPN client profile.
	if looksLikeOpenVPN(text) {
		return parseOpenVPN(text)
	}
	// Surge/Loon/Quantumult X INI profile.
	if looksLikeINIProfile(text) {
		return parseINIProfile(text)
	}
	// WireGuard INI.
	if looksLikeWGConf(text) {
		node, err := ParseWireGuardConf(text, "")
		if err != nil {
			return Result{}, err
		}
		return Result{Kind: KindWireGuardConf, Nodes: []Node{node}}, nil
	}
	// Clash YAML.
	if looksLikeClashYAML(text) {
		return ParseClashYAML(text)
	}
	// Single-server Shadowsocks YAML (Outline dynamic-key body).
	if looksLikeSSYAML(text) {
		return parseSSYAML(text)
	}

	lines := nonEmptyLines(text)
	if len(lines) == 1 {
		line := lines[0]
		if isMTProtoLink(line) {
			proxy, err := ParseMTProto(line)
			if err != nil {
				return Result{}, err
			}
			return Result{Kind: KindMTProto, MTProto: []MTProtoProxy{proxy}}, nil
		}
		if res, handled, err := parseSpecialLine(line); handled {
			return res, err
		}
		scheme := schemeOf(line)
		if scheme == "http" || scheme == "https" {
			if u, err := url.Parse(line); err == nil && u.User == nil && u.Host != "" {
				return Result{
					Kind:         KindSubscriptionURL,
					Subscription: &SubscriptionMeta{URL: line},
				}, nil
			}
		}
		if uriSchemes[scheme] {
			node, err := ParseURI(line)
			if err != nil {
				return Result{}, err
			}
			return Result{Kind: KindURI, Nodes: []Node{node}}, nil
		}
		// Single token with no scheme: try base64 blob.
		if decoded, ok := tryDecodeBase64Blob(line); ok {
			inner, err := parseText(decoded, depth+1)
			if err != nil {
				return Result{}, err
			}
			inner.Kind = KindBase64
			return inner, nil
		}
		if looksLikeLockedBase64(line) {
			return Result{}, errf("locked_config",
				"this looks like a locked/encrypted config file (e.g. NetMod .nm); "+
					"export a plain JSON config or standard share link from the app instead")
		}
		return Result{}, errf("unrecognized_import", "cannot detect import format")
	}

	// Multi-line: URI list (possibly with comments), or wrapped base64.
	if decoded, ok := tryDecodeBase64Blob(strings.Join(lines, "")); ok && !anyURILine(lines) {
		inner, err := parseText(decoded, depth+1)
		if err != nil {
			return Result{}, err
		}
		inner.Kind = KindBase64
		return inner, nil
	}
	return parseURIList(lines)
}

// parseURIList parses one URI per line; bad lines become warnings, but at
// least one node (or MTProto proxy) must parse.
func parseURIList(lines []string) (Result, error) {
	res := Result{Kind: KindURIList}
	for _, line := range lines {
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if isMTProtoLink(line) {
			proxy, err := ParseMTProto(line)
			if err != nil {
				res.Warnings = append(res.Warnings, "skipped MTProto line: "+err.Error())
				continue
			}
			res.MTProto = append(res.MTProto, proxy)
			continue
		}
		if special, handled, err := parseSpecialLine(line); handled {
			if err != nil {
				res.Warnings = append(res.Warnings, "skipped line: "+err.Error())
				continue
			}
			res.Nodes = append(res.Nodes, special.Nodes...)
			res.Warnings = append(res.Warnings, special.Warnings...)
			continue
		}
		node, err := ParseURI(line)
		if err != nil {
			res.Warnings = append(res.Warnings, "skipped line: "+err.Error())
			continue
		}
		res.Nodes = append(res.Nodes, node)
	}
	if len(res.Nodes) == 0 && len(res.MTProto) == 0 {
		return Result{}, errf("no_valid_nodes", "no valid config URIs found")
	}
	return res, nil
}

func nonEmptyLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func anyURILine(lines []string) bool {
	for _, line := range lines {
		if uriSchemes[schemeOf(line)] {
			return true
		}
	}
	return false
}

func isMTProtoLink(line string) bool {
	if strings.HasPrefix(strings.ToLower(line), "tg://proxy") {
		return true
	}
	lower := strings.ToLower(line)
	return strings.HasPrefix(lower, "https://t.me/proxy") ||
		strings.HasPrefix(lower, "http://t.me/proxy")
}

func looksLikeWGConf(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "privatekey")
}

func looksLikeClashYAML(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "proxies:" || strings.HasPrefix(trimmed, "proxies: [") {
			return true
		}
	}
	return false
}

// tryDecodeBase64Blob decodes s if it is plausibly a base64 blob whose
// contents look like configs (URIs, INI, YAML or JSON).
func tryDecodeBase64Blob(s string) (string, bool) {
	compact := strings.Join(strings.Fields(s), "")
	if len(compact) < 16 {
		return "", false
	}
	for i := 0; i < len(compact); i++ {
		c := compact[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '+' || c == '/' || c == '-' || c == '_' || c == '='
		if !ok {
			return "", false
		}
	}
	decoded, err := decodeBase64Loose(compact)
	if err != nil {
		return "", false
	}
	text := strings.TrimSpace(string(decoded))
	if text == "" {
		return "", false
	}
	if strings.HasPrefix(text, "{") || looksLikeJSONArray(text) ||
		looksLikeWGConf(text) || looksLikeClashYAML(text) ||
		looksLikeOpenVPN(text) || looksLikeINIProfile(text) ||
		looksLikeSSYAML(text) || isNapsternetMagic(text) {
		return text, true
	}
	for _, line := range nonEmptyLines(text) {
		if uriSchemes[schemeOf(line)] || isMTProtoLink(line) {
			return text, true
		}
		if _, handled, _ := parseSpecialLine(line); handled {
			return text, true
		}
	}
	return "", false
}

// looksLikeJSONArray distinguishes a JSON array of configs from INI
// section headers like [Interface] / [Proxy].
func looksLikeJSONArray(text string) bool {
	if !strings.HasPrefix(text, "[") {
		return false
	}
	rest := strings.TrimSpace(text[1:])
	return strings.HasPrefix(rest, "{")
}
