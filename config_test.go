package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const vless = "vless://11111111-2222-4333-8444-555555555555@example.org:443?encryption=none&"

func TestRealityVision(t *testing.T) {
	p, e := parseProfile(vless + "type=tcp&security=reality&sni=example.com&fp=chrome&pbk=examplekey&sid=0123&flow=xtls-rprx-vision#Vision")
	if e != nil {
		t.Fatal(e)
	}
	s := p.Outbound["streamSettings"].(obj)
	r := s["realitySettings"].(obj)
	if r["password"] != "examplekey" || r["serverName"] != "example.com" || s["network"] != "tcp" || p.Name != "Vision" {
		t.Fatal(s)
	}
	if p.Outbound["settings"].(obj)["vnext"].([]obj)[0]["users"].([]obj)[0]["flow"] != "xtls-rprx-vision" {
		t.Fatal("flow")
	}
}
func TestXHTTPReality(t *testing.T) {
	p, e := parseProfile(vless + "type=xhttp&security=reality&pbk=abc&sni=example.com&path=%2Fa&host=example.com&mode=packet-up&extra=%7B%22noGRPCHeader%22%3Atrue%7D#XHTTP")
	if e != nil {
		t.Fatal(e)
	}
	s := p.Outbound["streamSettings"].(obj)
	x := s["xhttpSettings"].(obj)
	if x["path"] != "/a" || x["mode"] != "packet-up" || x["extra"].(obj)["noGRPCHeader"] != true {
		t.Fatal(x)
	}
}
func TestXHTTPTLS(t *testing.T) {
	p, e := parseProfile(vless + "type=xhttp&security=tls&sni=example.com&alpn=h2%2Chttp%2F1.1&path=%2Ftest")
	if e != nil {
		t.Fatal(e)
	}
	s := p.Outbound["streamSettings"].(obj)
	if s["tlsSettings"].(obj)["allowInsecure"] != false {
		t.Fatal(s)
	}
}
func TestXHTTPRealityPanelLink(t *testing.T) {
	const link = vless + "type=xhttp&security=reality&pbk=abc&sni=example.com&mode=auto&support-x25519mlkem768=true&x_padding_bytes=100-1000"
	for _, extra := range []string{
		"",
		"&extra=%7B%22mode%22%3A%22auto%22%7D",
		"&extra=%7B%22xPaddingBytes%22%3A%22200-900%22%7D",
	} {
		p, err := parseProfile(link + extra)
		if err != nil {
			t.Fatal(err)
		}
		x := p.Outbound["streamSettings"].(obj)["xhttpSettings"].(obj)
		if strings.Contains(extra, "xPaddingBytes") {
			if x["extra"].(obj)["xPaddingBytes"] != "200-900" || x["xPaddingBytes"] != nil {
				t.Fatal(x)
			}
		} else if extra == "" {
			if x["xPaddingBytes"] != "100-1000" {
				t.Fatal(x)
			}
		} else if x["extra"].(obj)["xPaddingBytes"] != "100-1000" {
			t.Fatal(x)
		}
	}
}
func TestSocksCredentials(t *testing.T) {
	p, e := parseProfile("socks5://user:p%40ss@example.org:1080#SOCKS")
	if e != nil {
		t.Fatal(e)
	}
	server := p.Outbound["settings"].(obj)["servers"].([]obj)[0]
	if server["users"].([]obj)[0]["pass"] != "p@ss" || p.Port != 1080 {
		t.Fatal(server)
	}
}
func TestTrojanAndHTTPS(t *testing.T) {
	for _, s := range []string{"trojan://mypassword@example.org:443?security=tls&type=ws&path=%2Ftest", "https://name:password@example.org:443"} {
		p, e := parseProfile(s)
		if e != nil || p.Outbound["streamSettings"] == nil {
			t.Fatal(p, e)
		}
	}
}
func TestInvalidLinks(t *testing.T) {
	for _, s := range []string{"https://example.org", vless + "security=reality&type=tcp", vless + "type=xhttp&security=tls&allowInsecure=1", vless + "security=tls&type=xhttp&extra=invalid", vless + "security=tls&unexpected=abc", vless + "type=tcp&security=tls&flow=xtls-rprx-vision&security=tls", vless + "type=xhttp&security=tls&flow=xtls-rprx-vision", "socks5://example.org:70000", "socks5://example.org:1080?unsupported=yes"} {
		if _, e := parseProfile(s); e == nil {
			t.Errorf("expected rejection: %s", s)
		}
	}
}
func TestSelectiveMultipleProfiles(t *testing.T) {
	a, _ := parseProfile("socks5://example.org:1080#A")
	b, _ := parseProfile(vless + "type=xhttp&security=tls#B")
	c, _ := parseProfile("socks5://example.org:1081#C")
	s := State{Profiles: []Profile{a, b, c}, Rules: []Rule{{`C:\Games\game.exe`, a.ID}, {`D:\Apps\app.exe`, b.ID}}}
	x, f, e := configs(s, map[string]int{a.ID: 10801, b.ID: 10802}, `C:\XProxy.exe`)
	if e != nil {
		t.Fatal(e)
	}
	ins := x["inbounds"].([]obj)
	if len(ins) != 2 || ins[0]["listen"] != "127.0.0.1" || ins[0]["protocol"] != "socks" || ins[1]["port"] != 10802 {
		t.Fatal(ins)
	}
	if x["outbounds"].([]obj)[0]["protocol"] != "blackhole" {
		t.Fatal("default must block")
	}
	r := x["routing"].(obj)["rules"].([]obj)
	if len(r) != 2 || r[1]["outboundTag"] != "out-"+b.ID {
		t.Fatal(r)
	}
	pr := f["proxies"].([]obj)
	if len(pr) != 2 || pr[0]["socks5ProxyEndpoint"] != "127.0.0.1:10801" || pr[1]["appNames"].([]string)[0] != `D:\Apps\app.exe` || pr[0]["includeChildren"] != false {
		t.Fatal(pr)
	}
	if f["dns"].(obj)["mode"] != "Direct" {
		t.Fatal("global DNS must stay direct")
	}
	j, _ := json.Marshal(x)
	if strings.Contains(string(j), `"tun"`) || strings.Contains(string(j), `"freedom"`) {
		t.Fatal("unwanted outbound")
	}
}
func TestRejectUnsafeRules(t *testing.T) {
	p, _ := parseProfile("socks5://example.org:1080")
	for _, path := range []string{"", `*`, `chrome.exe`, `C:\Windows\System32\svchost.exe`, `C:\Apps\xray.exe`, `C:\Apps\XProxy.exe`, `C:\Apps\*.exe`, `C:\Apps\..\foo.exe`} {
		_, _, e := configs(State{Profiles: []Profile{p}, Rules: []Rule{{path, p.ID}}}, map[string]int{p.ID: 10801}, "")
		if e == nil {
			t.Errorf("allowed %q", path)
		}
	}
}
func TestDuplicateAndUnknownRules(t *testing.T) {
	p, _ := parseProfile("socks5://example.org:1080")
	s := State{Profiles: []Profile{p}, Rules: []Rule{{`C:\Apps\foo.exe`, p.ID}, {`c:\apps\FOO.exe`, p.ID}}}
	if _, _, e := configs(s, map[string]int{p.ID: 10801}, ""); e == nil {
		t.Fatal("duplicate accepted")
	}
	s.Rules = []Rule{{`C:\Apps\foo.exe`, "missing"}}
	if _, _, e := configs(s, map[string]int{p.ID: 10801}, ""); e == nil {
		t.Fatal("unknown accepted")
	}
}

func TestGlobalServerAndSelectedExecutablesOnly(t *testing.T) {
	first, _ := parseProfile("socks5://example.org:1080#First")
	second, _ := parseProfile("socks5://example.org:1081#Second")
	apps := []Rule{{`C:\Apps\Discord\Discord.exe`, first.ID}, {`D:\Apps\Browser.exe`, second.ID}}
	state := State{Profiles: []Profile{first, second}, Rules: apps}
	if globalServer(state) != first.ID {
		t.Fatal("legacy setup did not retain its first assigned profile")
	}
	state = withGlobalServer(state, second.ID)
	_, data, err := configs(state, map[string]int{second.ID: 10808}, "")
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range data["proxies"].([]obj) {
		paths := raw["appNames"].([]string)
		if len(paths) != 1 || paths[0] != apps[i].Path || raw["includeChildren"] != false || raw["socks5ProxyEndpoint"] != "127.0.0.1:10808" {
			t.Fatalf("unexpected forwarding rule: %v", raw)
		}
	}
	if data["bypassLan"] != true || data["dns"].(obj)["mode"] != "Direct" {
		t.Fatal("local and DNS traffic did not stay direct")
	}
	if !strings.Contains(strings.Join(data["excludes"].([]string), "|"), "assistant") {
		t.Fatal("missing assistant exclusion")
	}
	state.Rules = append(state.Rules, Rule{`C:\Remote\assistant.exe`, second.ID})
	if _, _, err := configs(state, map[string]int{second.ID: 10808}, ""); err == nil {
		t.Fatal("assistant was allowed as a proxy target")
	}
}

func TestRejectFilterExclusionCollisions(t *testing.T) {
	profile, _ := parseProfile("socks5://example.org:1080")
	ports := map[string]int{profile.ID: 10801}
	s := State{Profiles: []Profile{profile}}
	names := []string{"xray", "proxifyre", "proxifyreui", "xproxy", "svchost", "assistant"}
	for _, token := range names {
		t.Run(token, func(t *testing.T) {
			name := "Example-" + strings.ToUpper(token) + "-Client.exe"
			s.Rules = []Rule{{`C:\Apps\` + name, profile.ID}}
			x, f, err := configs(s, ports, "")
			if err == nil || x != nil || f != nil || !strings.Contains(err.Error(), name) ||
				!strings.Contains(err.Error(), "служебным исключением") {
				t.Fatalf("expected a descriptive error and no configuration, got %v", err)
			}
		})
	}
	s.Rules = []Rule{{`C:\Apps\Assistant Toolkit\Editor.exe`, profile.ID}}
	_, f, err := configs(s, ports, "")
	if err != nil {
		t.Fatalf("a directory name should not count as a process name: %v", err)
	}
	exclusions := f["excludes"].([]string)
	if len(exclusions) != len(names)+1 {
		t.Fatal("filter exclusions unexpectedly changed")
	}
	for i, name := range names {
		if exclusions[i] != name {
			t.Fatalf("lost service/control-plane exclusion %q", name)
		}
	}
	if exclusions[len(names)] != s.Rules[0].Path+"?*" {
		t.Fatal("path matching guard unexpectedly changed")
	}
}

func TestServerForNewProgramRuleKeepsGlobalSelection(t *testing.T) {
	profiles := []Profile{{ID: "saved"}, {ID: "highlighted"}}
	cases := []struct {
		name        string
		state       State
		highlighted int
		want        string
	}{
		{"existing global overrides highlight", State{Profiles: profiles, SelectedProfileID: "saved"}, 1, "saved"},
		{"existing global needs no highlight", State{Profiles: profiles, SelectedProfileID: "saved"}, -1, "saved"},
		{"legacy rule determines global server", State{Profiles: profiles, Rules: []Rule{{ProfileID: "saved"}}}, 1, "saved"},
		{"first rule can use highlight", State{Profiles: profiles}, 1, "highlighted"},
		{"no usable profile", State{Profiles: profiles}, 2, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := serverForNewProgramRule(tc.state, tc.highlighted)
			if ok != (tc.want != "") || p.ID != tc.want {
				t.Fatalf("got %q, %t; want %q", p.ID, ok, tc.want)
			}
		})
	}
}

func TestSiteDNSUsesSeparateOptInAndOrdinarySelectedResolverRoute(t *testing.T) {
	for _, raw := range []string{
		"socks5://proxy-fixture.invalid:1080",
		vless + "type=tcp&security=tls&sni=proxy-fixture.invalid",
		"https://proxy-fixture.invalid:8443",
		"trojan://synthetic@proxy-fixture.invalid:443",
	} {
		p, err := parseProfile(raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(p.Kind, func(t *testing.T) {
			prefix := "out-" + p.ID
			appPath := `C:\Fixture\Application.exe`
			site := SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"page.fixture.invalid"}, Categories: []string{"youtube"}, IPGroups: []string{"private"}}
			for _, m := range []struct {
				name                     string
				appRule, appDNS, siteDNS bool
			}{
				{"legacy sites-only", false, false, false},
				{"sites opt-in only", false, false, true},
				{"legacy app opt-in with sites", true, true, false},
				{"both opt-ins", true, true, true},
				{"site opt-in must not enable app DNS", true, false, true},
				{"app opt-in inert without EXE rules", false, true, false},
			} {
				t.Run(m.name, func(t *testing.T) {
					s := State{Profiles: []Profile{p}, SelectedProfileID: p.ID, Sites: site, DNS: DNSSettings{Enabled: m.appDNS, SitesEnabled: m.siteDNS, DoHURL: "https://192.0.2.15/dns-query"}}
					var activity map[string]activityRoute
					if m.appRule {
						s.Rules = []Rule{{Path: appPath, ProfileID: p.ID}}
						activity = map[string]activityRoute{activityKey(appPath): {port: 1086, tag: "xproxy-app-1"}}
					}
					ports := map[string]int{p.ID: 1085}
					x, filter, err := configsWithActivity(s, ports, activity, "")
					if err != nil {
						t.Fatal(err)
					}
					disabled := s
					disabled.DNS = DNSSettings{}
					_, untouchedFilter, err := configsWithActivity(disabled, ports, activity, "")
					if err != nil || !reflect.DeepEqual(filter, untouchedFilter) {
						t.Fatalf("DNS opt-in modified Windows filter config: %v", err)
					}
					routing := x["routing"].(obj)
					if routing["domainStrategy"] != "AsIs" {
						t.Fatal("DNS opt-in changed global route matching")
					}
					rules := map[string]obj{}
					dnsCount := 0
					for _, rule := range routing["rules"].([]obj) {
						if tag, _ := rule["ruleTag"].(string); tag != "" {
							rules[tag] = rule
						}
						if reflect.DeepEqual(rule["inboundTag"], []string{dnsQueryTag}) {
							dnsCount++
							if rule["outboundTag"] != prefix {
								t.Fatal("DoH connection must reach the ordinary selected proxy, not be re-resolved by the clone")
							}
						}
					}
					appActive := m.appDNS && m.appRule
					if appActive || m.siteDNS {
						dns, ok := x["dns"].(obj)
						if !ok || dnsCount != 1 || dns["tag"] != dnsQueryTag || !reflect.DeepEqual(dns["servers"], []string{s.DNS.DoHURL}) {
							t.Fatal("expected exactly one tagged HTTPS resolver, with no system fallback server")
						}
					} else if x["dns"] != nil || dnsCount != 0 {
						t.Fatal("added an implicit resolver without matching scope")
					}
					domainOut := prefix
					if m.siteDNS {
						domainOut = siteDNSOutbound
					}
					if rules[siteDomainProxyRuleTag]["outboundTag"] != domainOut ||
						!reflect.DeepEqual(rules[siteDomainProxyRuleTag]["domain"], []string{"geosite:youtube", "domain:page.fixture.invalid"}) ||
						rules[siteIPProxyRuleTag]["outboundTag"] != prefix || rules[siteDirectTag]["outboundTag"] != siteDirectTag ||
						rules[siteLoopbackRuleTag]["outboundTag"] != "blocked" || rules[siteAutoCheckTag]["outboundTag"] != siteAutoCheckTag {
						t.Fatal("literal GeoIP, independent direct path, domain match, or local checks changed")
					}
					if m.appRule {
						target := prefix
						if appActive {
							target = appDNSOutbound
						}
						if rules["xproxy-app-1"]["outboundTag"] != target {
							t.Fatal("site opt-in altered the existing EXE route")
						}
					}
					out := map[string]obj{}
					for _, o := range x["outbounds"].([]obj) {
						out[o["tag"].(string)] = o
					}
					if out[prefix]["targetStrategy"] != nil || out[siteDirectTag]["targetStrategy"] != nil {
						t.Fatal("ordinary or direct connection was forced to use DNS")
					}
					if m.siteDNS {
						clone := out[siteDNSOutbound]
						if clone["targetStrategy"] != "ForceIP" || !reflect.DeepEqual(clone["settings"], p.Outbound["settings"]) ||
							!reflect.DeepEqual(clone["streamSettings"], p.Outbound["streamSettings"]) || clone["protocol"] != p.Outbound["protocol"] {
							t.Fatal("the site DNS clone changed underlying selected server or failed to resolve before dialing")
						}
					} else if out[siteDNSOutbound] != nil {
						t.Fatal("created site DNS clone with opt-in off")
					}
					if (out[appDNSOutbound] != nil) != appActive {
						t.Fatal("EXE DNS did not honor its own opt-in")
					}
				})
			}
		})
	}
}

func TestSiteDNSFlagIsInertWithoutActiveDomainRules(t *testing.T) {
	p, err := parseProfile("socks5://proxy-fixture.invalid:1080")
	if err != nil {
		t.Fatal(err)
	}
	for _, sites := range []SiteRules{
		{Enabled: false, AutoBrowser: true, Domains: []string{"page.fixture.invalid"}},
		{Enabled: true, AutoBrowser: true, IPGroups: []string{"private"}},
	} {
		for _, apps := range []bool{false, true} {
			s := State{Profiles: []Profile{p}, SelectedProfileID: p.ID, Sites: sites, DNS: DNSSettings{Enabled: apps}}
			if apps {
				s.Rules = []Rule{{Path: `C:\Fixture\Application.exe`, ProfileID: p.ID}}
			}
			ports := map[string]int{p.ID: 1085}
			base, baseFilter, e := configs(s, ports, "")
			if e != nil {
				t.Fatal(e)
			}
			s.DNS.SitesEnabled = true
			got, filter, e := configs(s, ports, "")
			if e != nil || !reflect.DeepEqual(got, base) || !reflect.DeepEqual(filter, baseFilter) {
				t.Fatalf("inactive/GeoIP-only site changed config or prior program DNS: %v", e)
			}
		}
	}
}
