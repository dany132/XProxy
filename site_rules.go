package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

const siteInboundTag = "xproxy-sites-http"
const siteDNSOutbound = "xproxy-site-dns"
const siteDirectTag = "xproxy-sites-direct"
const siteAutoCheckTag = "xproxy-site-readiness"
const siteLoopbackRuleTag = "xproxy-site-loopback-block"
const siteLocalhostRuleTag = "xproxy-site-localhost-block"
const siteDomainProxyRuleTag = "xproxy-site-proxy-domain"
const siteIPProxyRuleTag = "xproxy-site-proxy-ip"
const siteAutoCheckHost = "xproxy-readiness.invalid"
const siteUser = "xproxy"
const defaultSitePort = 18088

// Sites is independent from the list of captured EXEs; it is only effective
// for a client configured to use this session's local, authenticated proxy.
type SiteRules struct {
	Enabled     bool
	AutoBrowser bool `json:",omitempty"`
	Categories  []string
	Domains     []string
	IPGroups    []string `json:",omitempty"`
	Port        int
	Password    string
}

var siteCategory = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}(@[a-z0-9][a-z0-9_-]{0,31})?$`)
var siteLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func siteInputSeparator(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' }

func splitSiteInput(value string) []string { return strings.FieldsFunc(value, siteInputSeparator) }

// Map the offending input field back to the edit control's UTF-16 indices.
// Never echo a pasted URL; its path/query can contain private information.
type siteInputIssue struct {
	first, last int
	message     string
}

func checkSiteDomainInput(value string) *siteInputIssue {
	start, startByte, offset, index := -1, 0, 0, 0
	check := func(end int) *siteInputIssue {
		if start < 0 {
			return nil
		}
		index++
		if index > 128 {
			return &siteInputIssue{start, offset, "В списке может быть не больше 128 доменов."}
		}
		_, err := normalizeSiteList([]string{value[startByte:end]}, false)
		if err != nil {
			return &siteInputIssue{start, offset, fmt.Sprintf("Домен №%d: %s", index, err)}
		}
		return nil
	}
	for i, r := range value {
		if siteInputSeparator(r) {
			if failure := check(i); failure != nil {
				return failure
			}
			start = -1
		} else if start < 0 {
			start, startByte = offset, i
		}
		offset += utf16.RuneLen(r)
	}
	return check(len(value))
}

func normalizeSiteList(values []string, categories bool) ([]string, error) {
	if len(values) > 128 {
		return nil, fmt.Errorf("Не более 128 элементов в каждом списке")
	}
	seen := map[string]bool{}
	var list []string
	for _, raw := range values {
		v := strings.ToLower(strings.TrimSpace(raw))
		if categories {
			v = strings.TrimPrefix(v, "geosite:")
			if !siteCategory.MatchString(v) {
				return nil, fmt.Errorf("Некорректный тег GeoSite")
			}
		} else {
			v = strings.TrimSuffix(v, ".")
			if len(v) > 253 || net.ParseIP(v) != nil || strings.Count(v, ".") < 1 {
				return nil, fmt.Errorf("Укажите домен без схемы, порта, пути или маски (IDN в формате Punycode)")
			}
			for _, val := range strings.Split(v, ".") {
				if !siteLabel.MatchString(val) {
					return nil, fmt.Errorf("Некорректное имя домена (например, example.com)")
				}
			}
		}
		if !seen[v] {
			seen[v] = true
			list = append(list, v)
		}
	}
	return list, nil
}

func (s SiteRules) normalized() (SiteRules, error) {
	var err error
	s.Categories, err = normalizeSiteList(s.Categories, true)
	if err != nil {
		return SiteRules{}, err
	}
	s.Domains, err = normalizeSiteList(s.Domains, false)
	if err != nil {
		return SiteRules{}, err
	}
	s.IPGroups, err = normalizeGeoIPGroups(s.IPGroups)
	if err != nil {
		return SiteRules{}, err
	}
	if s.Port == 0 {
		s.Port = defaultSitePort
	}
	if s.Port < 1024 || s.Port > 65535 {
		return SiteRules{}, fmt.Errorf("Порт должен быть числом от 1024 до 65535")
	}
	if s.Password != "" {
		b, err := base64.RawURLEncoding.DecodeString(s.Password)
		if err != nil || len(b) != 24 || base64.RawURLEncoding.EncodeToString(b) != s.Password {
			return SiteRules{}, fmt.Errorf("Некорректный локальный пароль")
		}
	}
	if s.Enabled {
		if len(s.Categories)+len(s.Domains)+len(s.IPGroups) == 0 {
			return SiteRules{}, fmt.Errorf("Добавьте хотя бы один набор GeoSite, GeoIP или свой домен")
		}
		if s.Password == "" && !s.AutoBrowser {
			return SiteRules{}, fmt.Errorf("Сначала создайте пароль локального HTTP-прокси")
		}
	}
	return s, nil
}

func sitePassword() (string, error) {
	var raw [24]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", fmt.Errorf("Не удалось создать пароль локального HTTP-прокси")
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (s SiteRules) address() string {
	p := s.Port
	if p == 0 {
		p = defaultSitePort
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
}
func (s State) hasRoutes() bool { return len(s.Rules) > 0 || s.Sites.Enabled }

func (s State) proxyDNSForSites() bool {
	return s.DNS.SitesEnabled && s.Sites.Enabled && len(s.Sites.Domains)+len(s.Sites.Categories) != 0
}

func attachSiteRouting(s State, x obj) error {
	if !s.Sites.Enabled {
		return nil
	}
	sites, e := s.Sites.normalized()
	if e != nil {
		return e
	}
	id := globalServer(s)
	if id == "" {
		return fmt.Errorf("Сначала выберите сервер для правил сайтов")
	}
	outTag := "out-" + id
	out := x["outbounds"].([]obj)
	have := false
	for _, o := range out {
		if o["tag"] == outTag {
			have = true
		}
	}
	if !have {
		return fmt.Errorf("Нет активного сервера для правил сайтов")
	}
	in := x["inbounds"].([]obj)
	for _, i := range in {
		if i["port"] == sites.Port {
			return fmt.Errorf("Локальный порт HTTP-прокси совпадает с другим входом")
		}
	}
	var names []string
	for _, v := range sites.Categories {
		names = append(names, "geosite:"+v)
	}
	for _, v := range sites.Domains {
		names = append(names, "domain:"+v)
	}
	settings := obj{"allowTransparent": false}
	if !sites.AutoBrowser {
		settings["users"] = []obj{{"user": siteUser, "pass": sites.Password}}
	}
	x["inbounds"] = append(in, obj{"tag": siteInboundTag, "listen": "127.0.0.1", "port": sites.Port,
		"protocol": "http", "settings": settings})
	out = append(out, obj{"tag": siteDirectTag, "protocol": "freedom"})
	routing := x["routing"].(obj)
	rules := routing["rules"].([]obj)
	if sites.AutoBrowser {
		out = append(out, obj{"tag": siteAutoCheckTag, "protocol": "blackhole", "settings": obj{"response": obj{"type": "http"}}})
		rules = append(rules, obj{"type": "field", "inboundTag": []string{siteInboundTag}, "ruleTag": siteAutoCheckTag, "domain": []string{"full:" + siteAutoCheckHost}, "outboundTag": siteAutoCheckTag})
	}
	x["outbounds"] = out
	// App SOCKS inbounds keep independent existing routing: their entire
	// traffic goes via the selected profile, while HTTP clients get split routing.
	rules = append(rules,
		obj{"type": "field", "inboundTag": []string{siteInboundTag}, "ruleTag": siteLoopbackRuleTag, "ip": []string{"127.0.0.0/8", "::1/128"}, "port": strconv.Itoa(sites.Port), "outboundTag": "blocked"},
		obj{"type": "field", "inboundTag": []string{siteInboundTag}, "ruleTag": siteLocalhostRuleTag, "domain": []string{"full:localhost"}, "port": strconv.Itoa(sites.Port), "outboundTag": "blocked"})
	if len(names) != 0 {
		domainOutTag := outTag
		if s.proxyDNSForSites() {
			domainOutTag = siteDNSOutbound
		}
		rules = append(rules, obj{"type": "field", "inboundTag": []string{siteInboundTag}, "ruleTag": siteDomainProxyRuleTag, "domain": names, "outboundTag": domainOutTag})
	}
	// Routing uses AsIs: GeoIP sees a destination already supplied as an IP.
	// Do not introduce DNS queries or alter the independent app inbounds.
	if len(sites.IPGroups) != 0 {
		ips := make([]string, 0, len(sites.IPGroups))
		for _, tag := range sites.IPGroups {
			ips = append(ips, "geoip:"+tag)
		}
		rules = append(rules, obj{"type": "field", "inboundTag": []string{siteInboundTag}, "ruleTag": siteIPProxyRuleTag, "ip": ips, "outboundTag": outTag})
	}
	routing["rules"] = append(rules, obj{"type": "field", "inboundTag": []string{siteInboundTag}, "ruleTag": siteDirectTag, "outboundTag": siteDirectTag})
	return nil
}
