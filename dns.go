package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const defaultDoH = "https://1.1.1.1/dns-query"

type DNSSettings struct {
	Enabled      bool // DNS for the existing program rules.
	DoHURL       string
	SitesEnabled bool `json:",omitempty"` // Independent opt-in for matched website rules.
}

func (d DNSSettings) anyEnabled() bool {
	return d.Enabled || d.SitesEnabled
}

func dnsSettingsFromEditor(programs, sites bool, raw string) (DNSSettings, error) {
	d := DNSSettings{Enabled: programs, SitesEnabled: sites, DoHURL: strings.TrimSpace(raw)}
	// A blank edit means the default service, and recording it distinguishes
	// an explicitly saved off switch from a never configured zero value.
	d.DoHURL = d.endpoint()
	return d, d.validate()
}

func (d DNSSettings) endpoint() string {
	if d.DoHURL == "" {
		return defaultDoH
	}
	return d.DoHURL
}

func (d DNSSettings) validate() error {
	u, err := url.Parse(d.endpoint())
	if err != nil || len(d.endpoint()) > 2048 || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.Path == "" || strings.ContainsAny(d.endpoint(), "#\r\n\t ") {
		return fmt.Errorf("Введите HTTPS-адрес DNS-сервера, например " + defaultDoH)
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("Укажите порт DNS-сервера от 1 до 65535")
		}
	}
	return nil
}

const appDNSOutbound = "xproxy-app-dns"
const dnsQueryTag = "xproxy-dns-query"

func dnsAppInbound(tag string, port int) obj {
	in := socksInbound(tag, port)
	in["sniffing"] = obj{"enabled": true, "destOverride": []string{"http", "tls", "quic"}}
	return in
}

func outboundFor(p Profile, tag string) obj {
	o := obj{}
	for k, v := range p.Outbound {
		o[k] = v
	}
	o["tag"] = tag
	return o
}
