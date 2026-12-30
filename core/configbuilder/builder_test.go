package configbuilder

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Mrzinex/UniGate/core/parser"
)

func wgKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func mustParse(t *testing.T, uri string) parser.Node {
	t.Helper()
	n, err := parser.ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

const uuid = "11111111-2222-3333-4444-555555555555"

func testNodes(t *testing.T) []parser.Node {
	t.Helper()
	return []parser.Node{
		mustParse(t, "vless://"+uuid+"@v.example:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123abcd&type=tcp#VLESS"),
		mustParse(t, "hy2://pw@hy.example:443?sni=hy.example#HY2"),
		mustParse(t, "http://user:pass@proxy.example:8080#HTTP"),
	}
}

func warpSettings(mode string) WarpSettings {
	return WarpSettings{
		Enabled: true, Mode: mode, PrivateKey: wgKey(1),
		Addresses:     []string{"172.16.0.2/32", "2606:4700:110::2/128"},
		PeerPublicKey: wgKey(2), Endpoint: "engage.cloudflareclient.com:2408",
		Reserved: []int{1, 2, 3},
	}
}

func decode(t *testing.T, res Result) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(res.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func findByTag(list []any, tag string) map[string]any {
	for _, item := range list {
		obj, _ := item.(map[string]any)
		if obj["tag"] == tag {
			return obj
		}
	}
	return nil
}

func hasWarning(res Result, code string) bool {
	for _, w := range res.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func TestBuildManual(t *testing.T) {
	res, err := Build(Settings{Mode: ModeManual, Nodes: testNodes(t), Selected: "HY2"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	outbounds := cfg["outbounds"].([]any)
	selector := findByTag(outbounds, "proxy")
	if selector == nil || selector["type"] != "selector" || selector["default"] != "HY2" {
		t.Fatalf("selector: %+v", selector)
	}
	if res.ActiveTag != "proxy" || res.FinalTag != "proxy" {
		t.Fatalf("tags: %+v", res)
	}
	vless := findByTag(outbounds, "VLESS")
	tls := vless["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if reality["short_id"] != "0123abcd" || vless["packet_encoding"] != "xudp" {
		t.Fatalf("vless outbound: %+v", vless)
	}
	inbounds := cfg["inbounds"].([]any)
	if findByTag(inbounds, "tun-in") == nil || findByTag(inbounds, "mixed-in") == nil {
		t.Fatalf("inbounds: %+v", inbounds)
	}
	if err := Validate(res.Config); err != nil {
		t.Fatal(err)
	}
}

func TestBuildAutopilot(t *testing.T) {
	res, err := Build(Settings{Mode: ModeAutopilot, Nodes: testNodes(t)})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	auto := findByTag(cfg["outbounds"].([]any), "auto")
	if auto == nil || auto["type"] != "urltest" {
		t.Fatalf("auto: %+v", auto)
	}
	members := auto["outbounds"].([]any)
	if len(members) != 3 {
		t.Fatalf("urltest members: %v", members)
	}
	if res.FinalTag != "auto" {
		t.Fatalf("final = %s", res.FinalTag)
	}
}

func TestBuildWarpAllTraffic(t *testing.T) {
	res, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t), Selected: "VLESS",
		Warp: warpSettings(WarpAll),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	endpoints := cfg["endpoints"].([]any)
	warpEP := findByTag(endpoints, "warp")
	if warpEP == nil || warpEP["type"] != "wireguard" || warpEP["detour"] != "proxy" {
		t.Fatalf("warp endpoint: %+v", warpEP)
	}
	peer := warpEP["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "engage.cloudflareclient.com" || peer["port"].(float64) != 2408 {
		t.Fatalf("warp peer: %+v", peer)
	}
	if res.FinalTag != "warp" {
		t.Fatalf("final = %s, want warp", res.FinalTag)
	}
	if hasWarning(res, WarnWarpUDPUnsupported) {
		t.Fatal("vless+vision supports UDP; should not warn")
	}
}

func TestBuildWarpSmart(t *testing.T) {
	res, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t), Selected: "HY2",
		Warp: warpSettings(WarpSmart),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Custom domain included via a second build to keep settings readable.
	res2, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t), Selected: "HY2",
		Warp: func() WarpSettings {
			w := warpSettings(WarpSmart)
			w.CustomDomains = []string{"*.example.org"}
			return w
		}(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = res
	cfg := decode(t, res2)
	if res2.FinalTag != "proxy" {
		t.Fatalf("smart final = %s, want proxy", res2.FinalTag)
	}
	route := cfg["route"].(map[string]any)
	found := false
	for _, item := range route["rules"].([]any) {
		rule := item.(map[string]any)
		if rule["outbound"] == "warp" {
			domains := rule["domain_suffix"].([]any)
			joined := ""
			for _, d := range domains {
				joined += d.(string) + " "
			}
			if strings.Contains(joined, "openai.com") && strings.Contains(joined, "chatgpt.com") &&
				strings.Contains(joined, "example.org") {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("warp smart rule with sensitive + custom domains not found")
	}
}

func TestWarpUDPUnsupportedWarning(t *testing.T) {
	// HTTP proxy cannot carry UDP.
	res, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t), Selected: "HTTP",
		Warp: warpSettings(WarpAll),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarning(res, WarnWarpUDPUnsupported) {
		t.Fatalf("expected warp_udp_unsupported, got %+v", res.Warnings)
	}
	// Config is still generated.
	if len(res.Config) == 0 {
		t.Fatal("config should still be generated")
	}
	// VLESS tcp without vision/packet-encoding also lacks UDP.
	plain := mustParse(t, "vless://"+uuid+"@v.example:443?security=tls&sni=v.example&type=tcp#Plain")
	if SupportsUDP(plain) {
		t.Fatal("plain vless tcp should not support UDP")
	}
	vision := testNodes(t)[0]
	if !SupportsUDP(vision) {
		t.Fatal("vless vision should support UDP")
	}
}

func TestGamingParams(t *testing.T) {
	res, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t), Gaming: true,
		Warp: warpSettings(WarpAll),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	tun := findByTag(cfg["inbounds"].([]any), "tun-in")
	if tun["mtu"].(float64) != 1280 || tun["strict_route"] != true {
		t.Fatalf("gaming tun: %+v", tun)
	}
	gaming := findByTag(cfg["outbounds"].([]any), "gaming")
	if gaming == nil || gaming["type"] != "urltest" || gaming["tolerance"].(float64) < 1000 {
		t.Fatalf("gaming urltest: %+v", gaming)
	}
	members := gaming["outbounds"].([]any)
	if members[0] != "HY2" {
		t.Fatalf("gaming should order hysteria2 first, got %v", members)
	}
	warpEP := findByTag(cfg["endpoints"].([]any), "warp")
	if warpEP["mtu"].(float64) != 1280 {
		t.Fatalf("gaming warp mtu: %+v", warpEP)
	}
	peer := warpEP["peers"].([]any)[0].(map[string]any)
	if peer["persistent_keepalive_interval"].(float64) != 10 {
		t.Fatalf("gaming keepalive: %+v", peer)
	}
	if !hasWarning(res, WarnGamingJitterLock) {
		t.Fatal("expected gaming_jitter_lock warning")
	}
}

func TestRoutingRules(t *testing.T) {
	res, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t),
		Routing: RoutingSettings{
			BypassIran: true, BypassPrivate: true, AdBlock: true,
			DirectDomains: []string{"*.direct.example"},
			ProxyDomains:  []string{"proxy.example"},
			BlockDomains:  []string{"ads.example"},
			DirectIPs:     []string{"203.0.113.7"},
		},
		SplitTunnel: SplitTunnelSettings{
			ExcludePackages:  []string{"ir.bank.app"},
			ExcludeProcesses: []string{"bank.exe"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	route := cfg["route"].(map[string]any)
	ruleSets := route["rule_set"].([]any)
	if len(ruleSets) != 4 {
		t.Fatalf("rule sets: %v", ruleSets)
	}
	for _, item := range ruleSets {
		rs := item.(map[string]any)
		if !strings.HasSuffix(rs["url"].(string), ".srs") || rs["format"] != "binary" {
			t.Fatalf("rule set: %+v", rs)
		}
	}
	rulesJSON, _ := json.Marshal(route["rules"])
	for _, want := range []string{"geosite-ir", "geoip-ir", "geoip-private",
		"geosite-category-ads-all", "direct.example", "proxy.example",
		"ads.example", "203.0.113.7/32", "bank.exe", "ip_is_private", "hijack-dns"} {
		if !strings.Contains(string(rulesJSON), want) {
			t.Fatalf("route rules missing %q: %s", want, rulesJSON)
		}
	}
	tun := findByTag(cfg["inbounds"].([]any), "tun-in")
	exclude := tun["exclude_package"].([]any)
	if exclude[0] != "ir.bank.app" {
		t.Fatalf("split tunnel packages: %+v", tun)
	}
	if route["find_process"] != true {
		t.Fatal("find_process should be enabled with process rules")
	}
}

func TestWireGuardNodeEndpoint(t *testing.T) {
	node := parser.Node{
		Name: "WG Node", Protocol: parser.ProtoWireGuard, Server: "wg.example", Port: 51820,
		WireGuard: &parser.WGConfig{
			PrivateKey: wgKey(1), Address: []string{"10.0.0.2/32"}, MTU: 1280,
			Peers: []parser.WGPeer{{
				PublicKey: wgKey(2), Endpoint: "wg.example:51820",
				AllowedIPs: []string{"0.0.0.0/0"}, PersistentKeepalive: 25,
			}},
		},
	}
	res, err := Build(Settings{Nodes: []parser.Node{node}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	ep := findByTag(cfg["endpoints"].([]any), "WG-Node")
	if ep == nil || ep["type"] != "wireguard" {
		t.Fatalf("wg endpoint: %+v", cfg["endpoints"])
	}
}

func TestBuildErrorsAndValidate(t *testing.T) {
	if _, err := Build(Settings{}); err == nil {
		t.Fatal("empty nodes should fail")
	}
	if _, err := Build(Settings{Nodes: testNodes(t), Warp: WarpSettings{Enabled: true}}); err == nil {
		t.Fatal("warp without account should fail")
	}
	bad := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"final":"missing"}}`)
	if err := Validate(bad); err == nil {
		t.Fatal("validate should catch dangling final")
	}
	dup := []byte(`{"outbounds":[{"type":"direct","tag":"x"},{"type":"block","tag":"x"}],
		"route":{"final":"x"}}`)
	if err := Validate(dup); err == nil {
		t.Fatal("validate should catch duplicate tags")
	}
}

// TestBuildAndroidTunDNSRoute pins the Android config shape that the
// VpnService + StartTun path depends on. Each assertion is a former
// connected-but-no-traffic root cause: dead type=local DNS on Android,
// 9000 MTU against a 1500 platform TUN, cache_file defaulting into an
// unwritable cwd, and a localhost mixed inbound that can fail start.
func TestBuildAndroidTunDNSRoute(t *testing.T) {
	node := mustParse(t, "vless://"+uuid+"@vip.example:443?type=ws&security=tls&sni=vip.example&path=%2Fws&host=vip.example#WS")
	res, err := Build(Settings{
		Mode: ModeManual, Platform: "android", Nodes: []parser.Node{node},
		Selected: "WS",
		Routing:  RoutingSettings{BypassIran: true, BypassPrivate: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	if _, hasExperimental := cfg["experimental"]; hasExperimental {
		t.Fatalf("cache_file must be omitted without an absolute path: %v", cfg["experimental"])
	}
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("android should have only the tun inbound, got %v", inbounds)
	}
	tun := findByTag(inbounds, "tun-in")
	if tun["mtu"].(float64) != 1500 || tun["stack"] != "gvisor" ||
		tun["dns_mode"] != "hijack" || tun["auto_route"] != true {
		t.Fatalf("android tun: %+v", tun)
	}
	addresses := tun["address"].([]any)
	if addresses[0] != "172.19.0.1/30" || addresses[1] != "fdfe:dcba:9876::1/126" {
		t.Fatalf("tun addresses: %v", addresses)
	}
	dns := cfg["dns"].(map[string]any)
	servers := dns["servers"].([]any)
	local := findByTag(servers, "dns-local")
	if local["type"] != "udp" || local["server"] != DefaultDNSBootstrapServer {
		t.Fatalf("android dns-local must be explicit UDP bootstrap: %+v", local)
	}
	if _, hasDetour := local["detour"]; hasDetour {
		t.Fatalf("android dns-local must be explicit UDP bootstrap: %+v", local)
	}
	remote := findByTag(servers, "dns-remote")
	if remote["type"] != "https" || remote["detour"] != "proxy" {
		t.Fatalf("dns-remote: %+v", remote)
	}
	if dns["final"] != "dns-remote" {
		t.Fatalf("dns final: %v", dns)
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != "proxy" || route["default_domain_resolver"] != "dns-local" {
		t.Fatalf("route: %+v", route)
	}
	if _, hasAutoDetect := route["auto_detect_interface"]; hasAutoDetect {
		t.Fatal("builder must not set auto_detect_interface on android; StartTun forces it with the protector")
	}
	selector := findByTag(cfg["outbounds"].([]any), "proxy")
	if selector["default"] != "WS" {
		t.Fatalf("selector default: %+v", selector)
	}
}

// TestBuildDesktopKeepsLocalDNSAndCachePath: non-Android platforms keep
// the OS resolver, and an explicit cache path re-enables cache_file.
func TestBuildDesktopKeepsLocalDNSAndCachePath(t *testing.T) {
	res, err := Build(Settings{
		Mode: ModeManual, Platform: "linux", Nodes: testNodes(t),
		CacheFilePath: "/tmp/unigate-cache.db",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	local := findByTag(cfg["dns"].(map[string]any)["servers"].([]any), "dns-local")
	if local["type"] != "local" {
		t.Fatalf("desktop dns-local: %+v", local)
	}
	experimental := cfg["experimental"].(map[string]any)
	cacheFile := experimental["cache_file"].(map[string]any)
	if cacheFile["enabled"] != true || cacheFile["path"] != "/tmp/unigate-cache.db" {
		t.Fatalf("cache_file: %+v", cacheFile)
	}
	if findByTag(cfg["inbounds"].([]any), "mixed-in") == nil {
		t.Fatal("desktop should keep the mixed inbound")
	}
}

// TestBuildHydratesStubNodeFromRaw: a stub node (no credentials) plus
// its raw URI must build a full outbound, not an empty-UUID one.
func TestBuildHydratesStubNodeFromRaw(t *testing.T) {
	raw := "vless://" + uuid + "@vip.example:443?type=ws&security=tls&sni=vip.example&path=%2Fws&host=cdn.example#Original"
	stub := parser.Node{
		Name: "Renamed", Protocol: parser.ProtoVLESS,
		Server: "vip.example", Port: 443, Raw: raw,
	}
	res, err := Build(Settings{Mode: ModeManual, Platform: "android", Nodes: []parser.Node{stub}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	outbound := findByTag(cfg["outbounds"].([]any), "Renamed")
	if outbound == nil {
		t.Fatalf("outbounds: %v", cfg["outbounds"])
	}
	if outbound["uuid"] != uuid {
		t.Fatalf("hydrated uuid missing: %+v", outbound)
	}
	if outbound["tls"] == nil || outbound["transport"] == nil {
		t.Fatalf("hydrated tls/transport missing: %+v", outbound)
	}
}

func TestKillSwitchRemovesDirectEgress(t *testing.T) {
	res, err := Build(Settings{
		Mode: ModeManual, Nodes: testNodes(t), KillSwitch: true,
		Routing: RoutingSettings{
			BypassIran: true, BypassPrivate: true, AdBlock: true,
			DirectDomains: []string{"direct.example"},
			DirectIPs:     []string{"203.0.113.7"},
		},
		SplitTunnel: SplitTunnelSettings{
			ExcludePackages:  []string{"ir.bank.app"},
			ExcludeProcesses: []string{"bank.exe"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	route := cfg["route"].(map[string]any)
	rulesJSON, _ := json.Marshal(route["rules"])
	for _, banned := range []string{"geosite-ir", "geoip-private",
		"direct.example", "203.0.113.7", "bank.exe", "ip_is_private",
		`"outbound":"direct"`} {
		if strings.Contains(string(rulesJSON), banned) {
			t.Fatalf("kill switch leaked direct rule %q: %s", banned, rulesJSON)
		}
	}
	// AdBlock (block outbound) still applies.
	if !strings.Contains(string(rulesJSON), "geosite-category-ads-all") {
		t.Fatalf("adblock rule missing: %s", rulesJSON)
	}
	tun := findByTag(cfg["inbounds"].([]any), "tun-in")
	if _, ok := tun["exclude_package"]; ok {
		t.Fatalf("kill switch kept exclude_package: %+v", tun)
	}
	if tun["strict_route"] != true {
		t.Fatal("kill switch must force strict_route")
	}
}
