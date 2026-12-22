package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type obj = map[string]any
type Profile struct {
	ID, Name, Kind, Host string
	Port                 int
	Outbound             obj
	SubscriptionID       string `json:",omitempty"`
	SubscriptionStale    bool   `json:",omitempty"`
}
type Rule struct{ Path, ProfileID string }

// Machine-local metadata, derived from Windows package registration rather
// than imported settings. The map key is the saved rule's exact path.
type programPackageIdentity struct {
	Family      string
	RelativeExe string
}

type State struct {
	Profiles          []Profile
	Rules             []Rule
	ProgramPackages   map[string]programPackageIdentity `json:",omitempty"`
	SelectedProfileID string
	DNS               DNSSettings
	Subscriptions     []Subscription `json:",omitempty"`
	Sites             SiteRules
}

func globalServer(s State) string {
	for _, id := range append([]string{s.SelectedProfileID}, ruleProfileIDs(s.Rules)...) {
		for _, p := range s.Profiles {
			if p.ID == id {
				return id
			}
		}
	}
	return ""
}

// Adding a program must use the already selected global server, not a row
// that happened to be highlighted while browsing the server list.
func serverForNewProgramRule(s State, highlighted int) (Profile, bool) {
	if selected := globalServer(s); selected != "" {
		for _, p := range s.Profiles {
			if p.ID == selected {
				return p, true
			}
		}
	}
	if highlighted >= 0 && highlighted < len(s.Profiles) && s.Profiles[highlighted].ID != "" {
		return s.Profiles[highlighted], true
	}
	return Profile{}, false
}

func ruleProfileIDs(rules []Rule) []string {
	ids := make([]string, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ProfileID)
	}
	return ids
}

func withGlobalServer(s State, id string) State {
	s.SelectedProfileID = id
	s.Rules = append([]Rule(nil), s.Rules...)
	for i := range s.Rules {
		s.Rules[i].ProfileID = id
	}
	return s
}

func id() string {
	var b [12]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}
func set(m obj, k, v string) {
	if v != "" {
		m[k] = v
	}
}
func parseProfile(s string) (Profile, error) {
	var p Profile
	s = strings.TrimSpace(s)
	u, e := url.Parse(s)
	if e != nil {
		return p, fmt.Errorf("Некорректная ссылка")
	}
	if u.User == nil && u.Scheme == "vless" {
		return p, fmt.Errorf("В ссылке нет UUID")
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 || u.Hostname() == "" {
		return p, fmt.Errorf("Нужны адрес и порт сервера")
	}
	p = Profile{ID: id(), Name: u.Fragment, Host: u.Hostname(), Port: port}
	if p.Name == "" {
		p.Name = net.JoinHostPort(p.Host, u.Port())
	}
	if strings.ContainsAny(p.Name, "\r\n\x00") {
		return Profile{}, fmt.Errorf("Недопустимое имя")
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return Profile{}, fmt.Errorf("Некорректные параметры ссылки")
	}
	for _, v := range q {
		if len(v) != 1 {
			return Profile{}, fmt.Errorf("Повторяющийся параметр ссылки")
		}
	}
	server := obj{"address": p.Host, "port": port}
	switch strings.ToLower(u.Scheme) {
	case "socks", "socks5", "socks5h", "http", "https":
		if len(q) > 0 || (u.Path != "" && u.Path != "/") {
			return Profile{}, fmt.Errorf("Для прокси поддерживается только обычная URL-ссылка без дополнительных параметров")
		}
		proto := "socks"
		p.Kind = "SOCKS5"
		if u.Scheme == "http" || u.Scheme == "https" {
			proto = "http"
			p.Kind = strings.ToUpper(u.Scheme)
		}
		if u.User != nil {
			pass, _ := u.User.Password()
			server["users"] = []obj{{"user": u.User.Username(), "pass": pass}}
		}
		p.Outbound = obj{"protocol": proto, "settings": obj{"servers": []obj{server}}}
		if u.Scheme == "https" {
			p.Outbound["streamSettings"] = obj{"network": "tcp", "security": "tls", "tlsSettings": obj{"serverName": p.Host}}
		}
		return p, nil
	case "vless", "trojan":
	default:
		return Profile{}, fmt.Errorf("Поддерживаются vless://, trojan://, socks5://, http://, https://")
	}
	if u.User == nil || u.User.Username() == "" {
		return Profile{}, fmt.Errorf("Нет идентификатора/пароля")
	}
	if _, ok := u.User.Password(); ok {
		return Profile{}, fmt.Errorf("Неожиданный формат идентификатора")
	}
	allowed := map[string]bool{}
	for _, k := range strings.Fields("type security encryption flow sni fp pbk sid spx pqv alpn path host mode extra x_padding_bytes support-x25519mlkem768 serviceName authority headerType seed packetEncoding allowInsecure insecure") {
		allowed[k] = true
	}
	for k := range q {
		if !allowed[k] {
			return Profile{}, fmt.Errorf("Неподдерживаемый параметр ссылки: %s", k)
		}
	}
	if q.Get("allowInsecure") != "" && q.Get("allowInsecure") != "0" && q.Get("allowInsecure") != "false" || q.Get("insecure") != "" && q.Get("insecure") != "0" && q.Get("insecure") != "false" {
		return Profile{}, fmt.Errorf("Отключение проверки TLS не поддерживается")
	}
	if q.Get("seed") != "" {
		return Profile{}, fmt.Errorf("seed пока не поддерживается")
	}
	network := q.Get("type")
	if network == "" || network == "tcp" || network == "raw" {
		network = "tcp"
	}
	if network == "splithttp" {
		network = "xhttp"
	}
	sec := q.Get("security")
	if sec == "" {
		if u.Scheme == "trojan" {
			sec = "tls"
		} else {
			sec = "none"
		}
	}
	stream := obj{"network": network, "security": sec}
	flow := q.Get("flow")
	if flow != "" && (u.Scheme != "vless" || network != "tcp" || (sec != "tls" && sec != "reality")) {
		return Profile{}, fmt.Errorf("flow поддерживается для VLESS TCP + TLS/REALITY")
	}
	if u.Scheme == "vless" {
		enc := q.Get("encryption")
		if enc == "" {
			enc = "none"
		}
		user := obj{"id": u.User.Username(), "encryption": enc}
		set(user, "flow", flow)
		server["users"] = []obj{user}
		p.Outbound = obj{"protocol": "vless", "settings": obj{"vnext": []obj{server}}}
	} else {
		server["password"] = u.User.Username()
		p.Outbound = obj{"protocol": "trojan", "settings": obj{"servers": []obj{server}}}
	}
	// Reject transport-specific fields rather than silently dropping them.
	for _, k := range []string{"path", "host", "mode", "extra", "x_padding_bytes", "serviceName", "authority", "headerType"} {
		if q.Get(k) == "" {
			continue
		}
		ok := false
		switch network {
		case "tcp":
			ok = k == "headerType" && q.Get(k) == "none"
		case "xhttp":
			ok = k == "path" || k == "host" || k == "mode" || k == "extra" || k == "x_padding_bytes"
		case "ws", "httpupgrade":
			ok = k == "path" || k == "host"
		case "grpc":
			ok = k == "serviceName" || k == "authority" || k == "mode"
		}
		if !ok {
			return Profile{}, fmt.Errorf("Параметр %s не поддерживается для %s", k, network)
		}
	}
	switch network {
	case "tcp":
	case "xhttp":
		x := obj{}
		set(x, "path", q.Get("path"))
		set(x, "host", q.Get("host"))
		set(x, "mode", q.Get("mode"))
		if v := q.Get("extra"); v != "" {
			var ex obj
			if json.Unmarshal([]byte(v), &ex) != nil || ex == nil {
				return Profile{}, fmt.Errorf("XHTTP extra должен быть JSON-объектом")
			}
			x["extra"] = ex
		}
		if v := q.Get("x_padding_bytes"); v != "" {
			// Xray clients use the JSON extra object. The flat field is a fallback
			// for exports that only carry the sing-box representation.
			if ex, ok := x["extra"].(obj); ok {
				if ex["xPaddingBytes"] == nil {
					ex["xPaddingBytes"] = v
				}
			} else {
				x["xPaddingBytes"] = v
			}
		}
		stream["xhttpSettings"] = x
	case "ws", "httpupgrade":
		x := obj{}
		set(x, "path", q.Get("path"))
		set(x, "host", q.Get("host"))
		key := "wsSettings"
		if network == "httpupgrade" {
			key = "httpupgradeSettings"
		}
		stream[key] = x
	case "grpc":
		x := obj{}
		set(x, "serviceName", q.Get("serviceName"))
		set(x, "authority", q.Get("authority"))
		if m := q.Get("mode"); m != "" {
			if m != "multi" && m != "gun" {
				return Profile{}, fmt.Errorf("Неизвестный gRPC mode")
			}
			x["multiMode"] = m == "multi"
		}
		stream["grpcSettings"] = x
	default:
		return Profile{}, fmt.Errorf("Транспорт %s пока не поддерживается", network)
	}
	if sec != "reality" {
		for _, k := range []string{"pbk", "sid", "spx", "pqv", "support-x25519mlkem768"} {
			if q.Get(k) != "" {
				return Profile{}, fmt.Errorf("Параметр %s требует REALITY", k)
			}
		}
	}
	if sec != "tls" && q.Get("alpn") != "" {
		return Profile{}, fmt.Errorf("ALPN поддерживается с TLS")
	}
	switch sec {
	case "none":
		if q.Get("sni") != "" || q.Get("fp") != "" {
			return Profile{}, fmt.Errorf("SNI/fp требуют TLS или REALITY")
		}
	case "tls":
		t := obj{"serverName": p.Host, "allowInsecure": false}
		set(t, "serverName", q.Get("sni"))
		set(t, "fingerprint", q.Get("fp"))
		if v := q.Get("alpn"); v != "" {
			t["alpn"] = strings.Split(v, ",")
		}
		stream["tlsSettings"] = t
	case "reality":
		// 3x-ui advertises hybrid key-share compatibility in the URL.
		// Xray negotiates the key share with the selected TLS fingerprint.
		switch q.Get("support-x25519mlkem768") {
		case "", "true", "false", "1", "0":
		default:
			return Profile{}, fmt.Errorf("Некорректное значение support-x25519mlkem768")
		}
		if q.Get("pbk") == "" || q.Get("sni") == "" {
			return Profile{}, fmt.Errorf("REALITY требует pbk и sni")
		}
		if network != "tcp" && network != "xhttp" && network != "grpc" {
			return Profile{}, fmt.Errorf("REALITY не поддерживается с этим транспортом")
		}
		r := obj{"serverName": q.Get("sni"), "password": q.Get("pbk"), "fingerprint": "chrome"}
		set(r, "shortId", q.Get("sid"))
		set(r, "spiderX", q.Get("spx"))
		set(r, "fingerprint", q.Get("fp"))
		set(r, "mldsa65Verify", q.Get("pqv"))
		stream["realitySettings"] = r
	default:
		return Profile{}, fmt.Errorf("Неизвестный тип защиты")
	}
	if q.Get("packetEncoding") != "" {
		return Profile{}, fmt.Errorf("Явный packetEncoding пока не поддерживается")
	}
	p.Outbound["streamSettings"] = stream
	p.Kind = strings.ToUpper(u.Scheme) + " / " + strings.ToUpper(network) + " / " + strings.ToUpper(sec)
	return p, nil
}

var absExe = regexp.MustCompile(`(?i)^[a-z]:\\[^*?\r\n\x00]+\.exe$`)

func validExe(s string) bool {
	if !absExe.MatchString(s) {
		return false
	}
	parts := strings.Split(s, `\`)
	for _, v := range parts[1:] {
		if v == "" || v == "." || v == ".." || strings.ContainsAny(v, `<>:"|`) {
			return false
		}
	}
	base := strings.ToLower(parts[len(parts)-1])
	switch base {
	case "xray.exe", "proxifyre.exe", "proxifyreui.exe", "xproxy.exe", "svchost.exe", "system.exe", "services.exe", "lsass.exe", "wininit.exe", "csrss.exe", "smss.exe", "winlogon.exe":
		return false
	}
	return true
}

// Keep these service and control-plane exclusions in sync with rule validation.
// In ProxiFyre 2.10.1 a bare exclusion is a case-insensitive substring of
// the executable's name (not its directory), and it takes priority over routes.
var filterProcessExclusions = [...]string{"xray", "proxifyre", "proxifyreui", "xproxy", "svchost", "assistant"}

func validateProgramRuleExecutable(path, ownExe string) error {
	if absExe.MatchString(path) {
		name := path[strings.LastIndex(path, `\`)+1:]
		upper := strings.ToUpper(name)
		for _, exclusion := range filterProcessExclusions {
			if strings.Contains(upper, strings.ToUpper(exclusion)) {
				return fmt.Errorf("Для %q не получится включить прокси: имя совпадает со служебным исключением фильтра. Выберите другой EXE или удалите это правило", name)
			}
		}
	}
	if !validExe(path) || strings.EqualFold(path, ownExe) {
		return fmt.Errorf("Недопустимый путь к EXE. Выберите обычный локальный EXE-файл")
	}
	return nil
}

func configs(s State, ports map[string]int, ownExe string) (obj, obj, error) {
	return configsWithActivity(s, ports, nil, ownExe)
}

type activityRoute struct {
	port       int
	tag, label string
}

func activityKey(path string) string {
	return strings.ToLower(path)
}

func socksInbound(tag string, port int) obj {
	return obj{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": obj{"auth": "noauth", "udp": true, "ip": "127.0.0.1"}}
}

func configsWithActivity(s State, ports map[string]int, activity map[string]activityRoute, ownExe string) (obj, obj, error) {
	in, out, route, pr := []obj{}, []obj{{"tag": "blocked", "protocol": "blackhole"}}, []obj{}, []obj{}
	dnsProfile := globalServer(s)
	if err := s.DNS.validate(); err != nil {
		return nil, nil, err
	}
	dnsForPrograms := s.DNS.Enabled && len(s.Rules) != 0
	dnsForSites := s.proxyDNSForSites()
	dnsEnabled := dnsForPrograms || dnsForSites
	seen := map[string]bool{}
	excludes := append([]string(nil), filterProcessExclusions[:]...)
	pm := map[string]Profile{}
	for _, p := range s.Profiles {
		if p.ID == "" || pm[p.ID].ID != "" {
			return nil, nil, fmt.Errorf("Повтор профиля")
		}
		pm[p.ID] = p
	}
	for _, r := range s.Rules {
		if err := validateProgramRuleExecutable(r.Path, ownExe); err != nil {
			return nil, nil, err
		}
		k := strings.ToLower(r.Path)
		if seen[k] {
			return nil, nil, fmt.Errorf("Повтор приложения")
		}
		seen[k] = true
		if _, ok := pm[r.ProfileID]; !ok {
			return nil, nil, fmt.Errorf("Правило без профиля")
		}
		if ports[r.ProfileID] == 0 {
			return nil, nil, fmt.Errorf("Нет локального порта")
		}
		for _, other := range s.Rules {
			if other.Path != r.Path && strings.HasPrefix(strings.ToLower(other.Path), k) {
				return nil, nil, fmt.Errorf("Пути к программам неоднозначны")
			}
		}
		// Literal absolute paths in ProxiFyre are substrings. Exclude every
		// longer suffix via an anchored path pattern before matching the rule.
		excludes = append(excludes, r.Path+"?*")
		port := ports[r.ProfileID]
		if a, ok := activity[activityKey(r.Path)]; ok {
			port = a.port
			inbound, outbound := socksInbound(a.tag, port), "out-"+r.ProfileID
			if dnsForPrograms && r.ProfileID == dnsProfile {
				inbound, outbound = dnsAppInbound(a.tag, port), appDNSOutbound
			}
			in = append(in, inbound)
			route = append(route, obj{"type": "field", "ruleTag": a.tag, "inboundTag": []string{a.tag}, "outboundTag": outbound})
		}
		pr = append(pr, obj{"appNames": []string{r.Path}, "socks5ProxyEndpoint": net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "supportedProtocols": []string{"TCP", "UDP"}, "supportedAddressFamilies": []string{"IPv4", "IPv6"}, "socks5Transport": "TCP", "includeChildren": false})
	}
	used := map[int]bool{}
	for _, p := range s.Profiles {
		port, ok := ports[p.ID]
		if !ok {
			continue
		}
		if port < 1 || port > 65535 || used[port] {
			return nil, nil, fmt.Errorf("Недопустимый или повторный порт")
		}
		used[port] = true
		it, ot := "in-"+p.ID, "out-"+p.ID
		inbound, target := socksInbound(it, port), ot
		if dnsForPrograms && p.ID == dnsProfile && len(activity) == 0 {
			inbound, target = dnsAppInbound(it, port), appDNSOutbound
		}
		in = append(in, inbound)
		out = append(out, outboundFor(p, ot))
		route = append(route, obj{"type": "field", "inboundTag": []string{it}, "outboundTag": target})
	}
	if len(in) == 0 {
		return nil, nil, fmt.Errorf("Нет активных профилей")
	}
	if dnsEnabled {
		if ports[dnsProfile] == 0 {
			return nil, nil, fmt.Errorf("Нет активного сервера для DNS")
		}
		if dnsForPrograms {
			o := outboundFor(pm[dnsProfile], appDNSOutbound)
			o["targetStrategy"] = "ForceIP"
			out = append(out, o)
		}
		if dnsForSites {
			// This clone receives only destinations that already matched a
			// site domain rule. Never send the resolver's own HTTPS to it.
			o := outboundFor(pm[dnsProfile], siteDNSOutbound)
			o["targetStrategy"] = "ForceIP"
			out = append(out, o)
		}
		route = append(route, obj{"type": "field", "inboundTag": []string{dnsQueryTag}, "outboundTag": "out-" + dnsProfile})
	}
	level := "warning"
	if len(activity) != 0 || s.Sites.Enabled {
		level = "info"
	}
	x := obj{"log": obj{"loglevel": level, "access": "none"}, "inbounds": in, "outbounds": out, "routing": obj{"domainStrategy": "AsIs", "rules": route}}
	if dnsEnabled {
		x["dns"] = obj{"tag": dnsQueryTag, "servers": []string{s.DNS.endpoint()}}
	}
	f := obj{"logLevel": "Info", "bypassLan": true, "dns": obj{"mode": "Direct"}, "proxies": pr, "excludes": excludes}
	if err := attachSiteRouting(s, x); err != nil {
		return nil, nil, err
	}
	return x, f, nil
}
