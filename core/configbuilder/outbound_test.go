package configbuilder

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Mrzinex/UniGate/core/parser"
)

func outboundOf(t *testing.T, uri string) map[string]any {
	t.Helper()
	obj, isEndpoint, _, err := NodeOutbound(mustParse(t, uri), "node", false)
	if err != nil {
		t.Fatal(err)
	}
	if isEndpoint {
		t.Fatalf("%s built endpoint, want outbound", uri)
	}
	return obj
}

func TestNewProtocolOutbounds(t *testing.T) {
	obj := outboundOf(t, "anytls://pw@a.example:443?sni=a.example#Any")
	if obj["type"] != "anytls" || obj["password"] != "pw" {
		t.Fatalf("anytls outbound: %v", obj)
	}
	if tls, _ := obj["tls"].(map[string]any); tls["server_name"] != "a.example" {
		t.Fatalf("anytls tls: %v", obj["tls"])
	}

	obj = outboundOf(t, "hysteria://h.example:443?auth=tok&upmbps=50&obfs=obfspw#H1")
	if obj["type"] != "hysteria" || obj["up_mbps"] != 50 || obj["down_mbps"] != 100 ||
		obj["auth_str"] != "tok" || obj["obfs"] != "obfspw" {
		t.Fatalf("hysteria outbound: %v", obj)
	}

	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
	key := base64.StdEncoding.EncodeToString([]byte(pem))
	obj = outboundOf(t, "ssh://root@s.example:22?private_key="+url.QueryEscape(key)+"#SSH")
	if obj["type"] != "ssh" || obj["user"] != "root" || obj["private_key"] != pem {
		t.Fatalf("ssh outbound: %v", obj)
	}

	obj = outboundOf(t, "naive+quic://u:p@nv.example:443#Naive")
	if obj["type"] != "naive" || obj["quic"] != true || obj["username"] != "u" {
		t.Fatalf("naive outbound: %v", obj)
	}
	obj = outboundOf(t, "naive+https://u:p@nv.example:443#Naive")
	if _, hasQuic := obj["quic"]; hasQuic {
		t.Fatalf("naive https must not set quic: %v", obj)
	}
}

func TestShadowTLSOutboundsAndBuild(t *testing.T) {
	inner := "ss://" + base64.RawURLEncoding.EncodeToString(
		[]byte("aes-256-gcm:pw")) + "@ss.example:8388#inner"
	uri := "shadowtls://stpw@st.example:443?sni=www.microsoft.com&version=3&inner=" +
		url.QueryEscape(inner) + "#ST Node"
	node := mustParse(t, uri)

	obj, extras, isEndpoint, _, err := NodeOutbounds(node, "st", false)
	if err != nil || isEndpoint {
		t.Fatalf("NodeOutbounds: endpoint=%v err=%v", isEndpoint, err)
	}
	if obj["type"] != "shadowsocks" || obj["detour"] != "st-shadowtls" {
		t.Fatalf("inner outbound: %v", obj)
	}
	if len(extras) != 1 || extras[0]["type"] != "shadowtls" ||
		extras[0]["tag"] != "st-shadowtls" || extras[0]["version"] != 3 ||
		extras[0]["password"] != "stpw" {
		t.Fatalf("shadowtls extra: %v", extras)
	}

	// Full build: both outbounds present, config validates.
	res, err := Build(Settings{Nodes: []parser.Node{node}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, res)
	outbounds, _ := cfg["outbounds"].([]any)
	if findByTag(outbounds, "ST-Node") == nil ||
		findByTag(outbounds, "ST-Node-shadowtls") == nil {
		t.Fatalf("build outbounds: %v", outbounds)
	}
}

func TestOpenVPNEndpointBuild(t *testing.T) {
	profile := "client\ndev tun\nproto udp\n" +
		"remote vpn.example.com 1194 udp\nremote vpn2.example.com 443 tcp\n" +
		"cipher AES-256-GCM\nauth SHA256\nkey-direction 1\n" +
		"<ca>\nCA-PEM\n</ca>\n<cert>\nCERT-PEM\n</cert>\n<key>\nKEY-PEM\n</key>\n" +
		"<tls-auth>\nTA-PEM\n</tls-auth>\n<auth-user-pass>\nalice\nwonderland\n</auth-user-pass>\n"
	res, err := parser.Parse(profile)
	if err != nil {
		t.Fatal(err)
	}
	node := res.Nodes[0]

	obj, isEndpoint, _, err := NodeOutbound(node, "ovpn", false)
	if err != nil || !isEndpoint {
		t.Fatalf("openvpn endpoint=%v err=%v", isEndpoint, err)
	}
	if obj["type"] != "openvpn-client" || obj["username"] != "alice" {
		t.Fatalf("openvpn endpoint: %v", obj)
	}
	servers, _ := obj["servers"].([]any)
	if len(servers) != 2 {
		t.Fatalf("openvpn servers: %v", obj["servers"])
	}
	second, _ := servers[1].(map[string]any)
	if second["address"] != "vpn2.example.com" || second["protocol"] != "tcp" {
		t.Fatalf("openvpn second server: %v", second)
	}
	tls, _ := obj["tls"].(map[string]any)
	if tls["ca"] != "CA-PEM" || tls["certificate"] != "CERT-PEM" || tls["key"] != "KEY-PEM" {
		t.Fatalf("openvpn tls: %v", tls)
	}
	control, _ := tls["control_channel"].(map[string]any)
	if control["type"] != "tls-auth" || control["key_direction"] != 1 {
		t.Fatalf("openvpn control channel: %v", control)
	}

	built, err := Build(Settings{Nodes: []parser.Node{node}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := decode(t, built)
	endpoints, _ := cfg["endpoints"].([]any)
	if len(endpoints) != 1 {
		t.Fatalf("build endpoints: %v", cfg["endpoints"])
	}
	if !strings.Contains(string(built.Config), "openvpn-client") {
		t.Fatal("built config missing openvpn-client endpoint")
	}
	var raw map[string]any
	if err := json.Unmarshal(built.Config, &raw); err != nil {
		t.Fatal(err)
	}
}

func TestOutlinePrefixWarning(t *testing.T) {
	uri := "ss://" + base64.RawURLEncoding.EncodeToString(
		[]byte("aes-256-gcm:pw")) + "@ss.example:8388/?outline=1&prefix=%16%03%01#Outline"
	_, _, warnings, err := NodeOutbound(mustParse(t, uri), "node", false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range warnings {
		if w.Code == WarnOutlinePrefix {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings %v, want outline prefix warning", warnings)
	}
}
