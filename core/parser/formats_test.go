package parser

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func mustNode(t *testing.T, raw string) Node {
	t.Helper()
	res, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse(%q): %v", raw[:min(40, len(raw))], err)
	}
	if len(res.Nodes) != 1 {
		t.Fatalf("Parse: %d nodes, want 1 (%+v)", len(res.Nodes), res)
	}
	return res.Nodes[0]
}

func errCode(t *testing.T, raw string) string {
	t.Helper()
	_, err := Parse(raw)
	if err == nil {
		t.Fatalf("Parse(%q) succeeded, want error", raw[:min(40, len(raw))])
	}
	if pe, ok := err.(*Error); ok {
		return pe.Code
	}
	t.Fatalf("error %v is not *Error", err)
	return ""
}

func TestParseNewProtocolURIs(t *testing.T) {
	n := mustNode(t, "anytls://secret@a.example:443?sni=cdn.example&insecure=1&alpn=h2#Any")
	if n.Protocol != ProtoAnyTLS || n.Password != "secret" || n.TLS == nil ||
		n.TLS.ServerName != "cdn.example" || !n.TLS.Insecure || len(n.TLS.ALPN) != 1 {
		t.Fatalf("anytls: %+v tls %+v", n, n.TLS)
	}

	n = mustNode(t, "hysteria://h.example:443?auth=tok&upmbps=50&obfs=obfspw&sni=h.example#H1")
	if n.Protocol != ProtoHysteria || n.Extra["auth_str"] != "tok" ||
		n.Extra["up_mbps"] != "50" || n.Extra["down_mbps"] != "100" ||
		n.Extra["obfs"] != "obfspw" {
		t.Fatalf("hysteria: %+v", n)
	}
	n = mustNode(t, "hysteria://h.example?auth_str=tok2#H1b")
	if n.Extra["up_mbps"] != "100" || n.Extra["auth_str"] != "tok2" {
		t.Fatalf("hysteria defaults: %+v", n.Extra)
	}

	key := base64.StdEncoding.EncodeToString(
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"))
	n = mustNode(t, "ssh://root@ssh.example:2222?private_key="+url.QueryEscape(key)+"#SSH")
	if n.Protocol != ProtoSSH || n.Username != "root" || n.Port != 2222 ||
		n.Extra["private_key"] != key {
		t.Fatalf("ssh: %+v", n)
	}
	n = mustNode(t, "ssh://user:pass@ssh.example#SSH2")
	if n.Port != 22 || n.Password != "pass" {
		t.Fatalf("ssh pass: %+v", n)
	}

	n = mustNode(t, "naive+https://u:p@nv.example:443#Naive")
	if n.Protocol != ProtoNaive || n.TLS == nil || n.TLS.ServerName != "nv.example" ||
		n.Extra["quic"] != "" {
		t.Fatalf("naive: %+v", n)
	}
	n = mustNode(t, "naive+quic://u:p@nv.example#NaiveQ")
	if n.Extra["quic"] != "true" {
		t.Fatalf("naive quic: %+v", n.Extra)
	}

	inner := "ss://" + base64.RawURLEncoding.EncodeToString(
		[]byte("aes-256-gcm:pw")) + "@ss.example:8388#inner"
	n = mustNode(t, "shadowtls://stpw@st.example:443?sni=www.microsoft.com&version=3&inner="+
		url.QueryEscape(inner)+"#ST")
	if n.Protocol != ProtoShadowTLS || n.Password != "stpw" ||
		n.Extra["version"] != "3" || n.Extra["inner_uri"] != inner ||
		n.TLS.ServerName != "www.microsoft.com" {
		t.Fatalf("shadowtls: %+v", n)
	}
}

func TestParseOutlinePrefix(t *testing.T) {
	n := mustNode(t, "ss://"+base64.RawURLEncoding.EncodeToString(
		[]byte("aes-256-gcm:pw"))+"@ss.example:8388/?outline=1&prefix=%16%03%01#Outline")
	if n.Extra["outline_prefix"] == "" {
		t.Fatalf("outline prefix lost: %+v", n.Extra)
	}
}

func TestSingBoxNewTypes(t *testing.T) {
	cfg := `{"outbounds":[
		{"type":"anytls","tag":"a","server":"a.example","server_port":443,"password":"pw",
		 "tls":{"enabled":true,"server_name":"a.example"}},
		{"type":"hysteria","tag":"h","server":"h.example","server_port":443,
		 "up_mbps":50,"down_mbps":80,"obfs":"obfspw","auth_str":"tok",
		 "tls":{"enabled":true,"server_name":"h.example"}},
		{"type":"ssh","tag":"s","server":"s.example","server_port":22,"user":"root","password":"pw"},
		{"type":"naive","tag":"nv","server":"nv.example","server_port":443,
		 "username":"u","password":"p","quic":true,
		 "tls":{"enabled":true,"server_name":"nv.example"}},
		{"type":"shadowsocks","tag":"inner","server":"ss.example","server_port":8388,
		 "method":"aes-256-gcm","password":"pw","detour":"st"},
		{"type":"shadowtls","tag":"st","server":"st.example","server_port":443,
		 "version":3,"password":"stpw","tls":{"enabled":true,"server_name":"www.microsoft.com"}}
	]}`
	res, err := Parse(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 5 {
		t.Fatalf("%d nodes: %+v warnings %v", len(res.Nodes), res.Nodes, res.Warnings)
	}
	byProto := map[Protocol]Node{}
	for _, n := range res.Nodes {
		byProto[n.Protocol] = n
	}
	if byProto[ProtoHysteria].Extra["obfs"] != "obfspw" ||
		byProto[ProtoHysteria].Extra["up_mbps"] != "50" {
		t.Fatalf("hysteria sb: %+v", byProto[ProtoHysteria])
	}
	if byProto[ProtoSSH].Username != "root" || byProto[ProtoNaive].Extra["quic"] != "true" {
		t.Fatalf("ssh/naive sb: %+v %+v", byProto[ProtoSSH], byProto[ProtoNaive])
	}
	st := byProto[ProtoShadowTLS]
	if st.Server != "st.example" || st.Extra["version"] != "3" ||
		!strings.HasPrefix(st.Extra["inner_uri"], "ss://") {
		t.Fatalf("shadowtls sb: %+v", st)
	}
}

func TestClashNewTypes(t *testing.T) {
	yamlText := `
proxies:
  - name: Any
    type: anytls
    server: a.example
    port: 443
    password: pw
    sni: a.example
  - name: H1
    type: hysteria
    server: h.example
    port: 443
    auth-str: tok
    up: 50
    down: 80
    obfs: obfspw
    sni: h.example
  - name: SSH
    type: ssh
    server: s.example
    port: 22
    username: root
    password: pw
  - name: Naive
    type: naive
    server: nv.example
    port: 443
    username: u
    password: p
    quic: true
  - name: ST
    type: ss
    server: st.example
    port: 443
    cipher: aes-256-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: www.microsoft.com
      password: stpw
      version: 3
`
	res, err := Parse(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 5 {
		t.Fatalf("%d nodes, warnings %v", len(res.Nodes), res.Warnings)
	}
	byProto := map[Protocol]Node{}
	for _, n := range res.Nodes {
		byProto[n.Protocol] = n
	}
	if byProto[ProtoHysteria].Extra["auth_str"] != "tok" ||
		byProto[ProtoNaive].Extra["quic"] != "true" ||
		byProto[ProtoAnyTLS].TLS == nil {
		t.Fatalf("clash new: %+v", byProto)
	}
	st := byProto[ProtoShadowTLS]
	if st.Password != "stpw" || st.TLS.ServerName != "www.microsoft.com" ||
		!strings.HasPrefix(st.Extra["inner_uri"], "ss://") {
		t.Fatalf("clash shadowtls: %+v", st)
	}
}

func TestXrayJSON(t *testing.T) {
	single := `{"remarks":"Xray VLESS","outbounds":[
		{"tag":"proxy","protocol":"vless",
		 "settings":{"vnext":[{"address":"v.example","port":443,
		   "users":[{"id":"` + testUUID + `","flow":"xtls-rprx-vision","encryption":"none"}]}]},
		 "streamSettings":{"network":"tcp","security":"reality",
		   "realitySettings":{"serverName":"www.microsoft.com","publicKey":"PK","shortId":"ab","fingerprint":"chrome"}}},
		{"tag":"direct","protocol":"freedom","settings":{}},
		{"tag":"block","protocol":"blackhole","settings":{}}
	]}`
	res, err := Parse(single)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != KindXrayJSON || len(res.Nodes) != 1 {
		t.Fatalf("kind=%s nodes=%d", res.Kind, len(res.Nodes))
	}
	n := res.Nodes[0]
	if n.Name != "Xray VLESS" || n.Flow != "xtls-rprx-vision" ||
		n.TLS == nil || n.TLS.Reality == nil || n.TLS.Reality.PublicKey != "PK" {
		t.Fatalf("xray vless: %+v", n)
	}

	array := `[
		{"remarks":"Trojan WS","outbounds":[{"tag":"proxy","protocol":"trojan",
		  "settings":{"servers":[{"address":"t.example","port":443,"password":"pw"}]},
		  "streamSettings":{"network":"ws","security":"tls",
		    "wsSettings":{"path":"/ws","headers":{"Host":"cdn.example"}},
		    "tlsSettings":{"serverName":"t.example"}}}]},
		{"remarks":"SS","outbounds":[{"tag":"proxy","protocol":"shadowsocks",
		  "settings":{"servers":[{"address":"ss.example","port":8388,
		    "method":"aes-256-gcm","password":"pw"}]}}]},
		{"remarks":"Socks","outbounds":[{"tag":"proxy","protocol":"socks",
		  "settings":{"servers":[{"address":"s.example","port":1080,
		    "users":[{"user":"u","pass":"p"}]}]}}]}
	]`
	res, err = Parse(array)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 3 || res.Nodes[0].Transport.Type != "ws" ||
		res.Nodes[0].Transport.Host != "cdn.example" ||
		res.Nodes[2].Username != "u" {
		t.Fatalf("xray array: %+v warnings %v", res.Nodes, res.Warnings)
	}
}

func TestSIP008AndSSBodies(t *testing.T) {
	sip := `{"version":1,"servers":[
		{"remarks":"SS1","server":"ss.example","server_port":8388,
		 "password":"pw","method":"aes-256-gcm","plugin":"obfs-local",
		 "plugin_opts":"obfs=http;obfs-host=cdn.example"}]}`
	res, err := Parse(sip)
	if err != nil || res.Kind != KindSIP008 || len(res.Nodes) != 1 ||
		res.Nodes[0].Extra["plugin"] != "obfs-local" {
		t.Fatalf("sip008: %+v err %v", res, err)
	}

	ssd := "ssd://" + base64.StdEncoding.EncodeToString([]byte(sip))
	res, err = Parse(ssd)
	if err != nil || len(res.Nodes) != 1 {
		t.Fatalf("ssd: %+v err %v", res, err)
	}

	single := `{"server":"ss.example","server_port":8388,"password":"pw","method":"chacha20-ietf-poly1305"}`
	n := mustNode(t, single)
	if n.Protocol != ProtoShadowsocks || n.Method != "chacha20-ietf-poly1305" {
		t.Fatalf("single ss json: %+v", n)
	}

	yamlBody := "server: ss.example\nserver_port: 8388\npassword: pw\nmethod: aes-256-gcm\n"
	res, err = Parse(yamlBody)
	if err != nil || res.Kind != KindSSYAML || len(res.Nodes) != 1 {
		t.Fatalf("ss yaml: %+v err %v", res, err)
	}
}

func TestINIProfiles(t *testing.T) {
	surge := `[General]
loglevel = notify

[Proxy]
SS Node = ss, ss.example, 8388, encrypt-method=aes-256-gcm, password=pw, obfs=http, obfs-host=cdn.example
Trojan Node = trojan, t.example, 443, password=pw, sni=t.example
Any Node = anytls, a.example, 443, password=pw, sni=a.example
SSH Node = ssh, s.example, 22, username=root, password=pw
Snell Node = snell, sn.example, 443, psk=pw, version=4

[Proxy Group]
Auto = url-test, SS Node
`
	res, err := Parse(surge)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != KindINIProfile || len(res.Nodes) != 4 {
		t.Fatalf("surge: %d nodes warnings %v", len(res.Nodes), res.Warnings)
	}
	if res.Nodes[0].Extra["plugin"] != "obfs-local" ||
		!strings.Contains(res.Nodes[0].Extra["plugin_opts"], "obfs-host=cdn.example") {
		t.Fatalf("surge ss obfs: %+v", res.Nodes[0].Extra)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "snell_unsupported") {
		t.Fatalf("surge warnings: %v", res.Warnings)
	}

	loon := `[Proxy]
Loon SS = Shadowsocks,ss.example,8388,aes-256-gcm,"pw"
Loon VMess = VMess,vm.example,443,auto,"` + testUUID + `",transport=ws,path=/ws,host=cdn.example,tls=true
Loon HY2 = Hysteria2,hy.example,443,"pw",sni=hy.example
Loon TUIC = TUIC,tu.example,443,` + testUUID + `,pw
`
	res, err = Parse(loon)
	if err != nil || len(res.Nodes) != 4 {
		t.Fatalf("loon: %+v err %v", res, err)
	}
	if res.Nodes[1].Transport.Type != "ws" || res.Nodes[1].TLS == nil ||
		res.Nodes[3].Protocol != ProtoTUIC || res.Nodes[3].Password != "pw" {
		t.Fatalf("loon nodes: %+v", res.Nodes)
	}

	qx := `[server_local]
shadowsocks=ss.example:8388, method=aes-256-gcm, password=pw, obfs=http, obfs-host=cdn.example, tag=QX SS
vmess=vm.example:443, method=auto, password=` + testUUID + `, obfs=wss, obfs-host=cdn.example, obfs-uri=/ws, tag=QX VMess
trojan=t.example:443, password=pw, over-tls=true, tls-host=t.example, tag=QX Trojan
http=h.example:8080, username=u, password=p, tag=QX HTTP
`
	res, err = Parse(qx)
	if err != nil || len(res.Nodes) != 4 {
		t.Fatalf("qx: %+v err %v", res, err)
	}
	if res.Nodes[0].Name != "QX SS" || res.Nodes[1].Transport.Type != "ws" ||
		res.Nodes[1].TLS == nil || res.Nodes[3].Username != "u" {
		t.Fatalf("qx nodes: %+v", res.Nodes)
	}
}

const testOVPN = `client
dev tun
proto udp
remote vpn.example.com 1194 udp
remote vpn2.example.com 443 tcp
auth-user-pass
cipher AES-256-GCM
auth SHA256
key-direction 1
<ca>
-----BEGIN CERTIFICATE-----
CA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
CERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
KEY
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
TA
-----END OpenVPN Static key V1-----
</tls-auth>
<auth-user-pass>
alice
wonderland
</auth-user-pass>
`

func TestOpenVPN(t *testing.T) {
	res, err := Parse(testOVPN)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != KindOpenVPN || len(res.Nodes) != 1 {
		t.Fatalf("ovpn kind=%s nodes=%d", res.Kind, len(res.Nodes))
	}
	n := res.Nodes[0]
	if n.Protocol != ProtoOpenVPN || n.Server != "vpn.example.com" || n.Port != 1194 ||
		n.Username != "alice" || n.Password != "wonderland" ||
		!strings.Contains(n.Extra["ca"], "BEGIN CERTIFICATE") ||
		!strings.Contains(n.Extra["tls_auth"], "Static key") ||
		n.Extra["key_direction"] != "1" ||
		!strings.Contains(n.Extra["remotes"], "vpn2.example.com|443|tcp") {
		t.Fatalf("ovpn node: %+v", n)
	}

	tap := strings.Replace(testOVPN, "dev tun", "dev tap", 1)
	if code := errCode(t, tap); code != "openvpn_tap_unsupported" {
		t.Fatalf("tap code=%s", code)
	}
}

func TestDeepLinksAndSSConf(t *testing.T) {
	sub := "https://sub.example.com/link?token=abc"
	for _, raw := range []string{
		"hiddify://install-config/?url=" + url.QueryEscape(sub),
		"nekobox://install-sub?url=" + url.QueryEscape(sub) + "&name=MySub",
		"sn://subscription?url=" + url.QueryEscape(sub),
	} {
		res, err := Parse(raw)
		if err != nil || res.Kind != KindSubscriptionURL ||
			res.Subscription == nil || res.Subscription.URL != sub {
			t.Fatalf("deep link %s: %+v err %v", raw, res, err)
		}
	}
	res, err := Parse("ssconf://keys.example.com/abc123")
	if err != nil || res.Subscription == nil ||
		res.Subscription.URL != "https://keys.example.com/abc123" {
		t.Fatalf("ssconf: %+v err %v", res, err)
	}
}

func TestLockedAndUnsupportedFormats(t *testing.T) {
	if code := errCode(t, "masque://warp.example.com:443#WARP"); code != "masque_unsupported" {
		t.Fatalf("masque code=%s", code)
	}
	if code := errCode(t, "slipnet-enc://aGVsbG8="); code != "locked_config" {
		t.Fatalf("slipnet-enc code=%s", code)
	}
	if code := errCode(t, "slipnet-bundle-enc://aGVsbG8="); code != "locked_config" {
		t.Fatalf("slipnet-bundle code=%s", code)
	}

	// Plain slipnet payload embedding a vless link is extracted.
	payload := base64.StdEncoding.EncodeToString([]byte(
		"dns tunnel config\nvless://" + testUUID + "@v.example:443?security=tls#V\n"))
	n := mustNode(t, "slipnet://"+payload)
	if n.Protocol != ProtoVLESS {
		t.Fatalf("slipnet extract: %+v", n)
	}
	// DNS-tunnel-only payload is rejected helpfully.
	payload = base64.StdEncoding.EncodeToString([]byte("dnstt pubkey abc server ns.example"))
	if code := errCode(t, "slipnet://"+payload); code != "slipnet_unsupported" {
		t.Fatalf("slipnet dns code=%s", code)
	}

	// NetMod plain base64 JSON with vmess fields.
	nmJSON := `{"ps":"NM","add":"vm.example","port":443,"id":"` + testUUID +
		`","net":"ws","host":"cdn.example","path":"/ws","tls":"tls"}`
	n = mustNode(t, "nm-vmess://"+base64.StdEncoding.EncodeToString([]byte(nmJSON)))
	if n.Protocol != ProtoVMess || n.Name != "NM" || n.Transport.Type != "ws" {
		t.Fatalf("netmod json: %+v", n)
	}
	// NetMod embedded share link.
	n = mustNode(t, "nm-vless://"+base64.StdEncoding.EncodeToString(
		[]byte("vless://"+testUUID+"@v.example:443?security=tls#V")))
	if n.Protocol != ProtoVLESS {
		t.Fatalf("netmod link: %+v", n)
	}
	// NetMod encrypted payload.
	enc := base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03, 0xff, 0xfe, 0x00, 0x42})
	if code := errCode(t, "nm-vless://"+enc); code != "locked_config" {
		t.Fatalf("netmod locked code=%s", code)
	}
	// Bare .nm file body: base64 of binary.
	bin := base64.StdEncoding.EncodeToString(
		[]byte{0x9f, 0x00, 0x13, 0x37, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	if code := errCode(t, bin); code != "locked_config" {
		t.Fatalf(".nm code=%s", code)
	}

	// NapsternetV magic, raw and base64.
	if code := errCode(t, "NPVT1"+strings.Repeat("x", 40)); code != "locked_config" {
		t.Fatalf("npv raw code=%s", code)
	}
	npv := base64.StdEncoding.EncodeToString([]byte("NPVS" + strings.Repeat("y", 40)))
	if code := errCode(t, npv); code != "locked_config" {
		t.Fatalf("npv b64 code=%s", code)
	}
}
