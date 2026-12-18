package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const backupHeader = "XPROXY-BACKUP-2\n"
const legacyBackupHeader = "XPROXY-BACKUP-1\n"
const backupLimit = 8 << 20
const backupMaxEntries = 4096

// Old files cannot be decrypted without the original password. Recognize them
// without asking for a password or claiming that the file is corrupt.
var errLegacyBackup = errors.New("Это старый зашифрованный файл .xproxy. Импортируйте его с исходным паролем в предыдущей версии XProxy, затем экспортируйте настройки в новой версии.")

var errInvalidBackup = errors.New("Не удалось прочитать файл настроек XProxy: формат не поддерживается или файл повреждён")

// Portable files deliberately contain the saved connection credentials and
// subscription URLs, but never workstation settings or a local site-proxy
// password. Neither Windows DPAPI nor a user password protects the file itself.
type portableSiteRules struct {
	Categories []string
	Domains    []string
	IPGroups   []string
}

type portableBackup struct {
	Profiles          []Profile
	Rules             []Rule
	SelectedProfileID string
	DNS               DNSSettings
	Subscriptions     []Subscription
	Sites             portableSiteRules
}

func encodeBackup(s State) ([]byte, error) {
	if len(s.Profiles) > backupMaxEntries || len(s.Rules) > backupMaxEntries {
		return nil, fmt.Errorf("Слишком много подключений или правил для одного файла")
	}
	out := portableBackup{
		Profiles: s.Profiles, Rules: s.Rules, SelectedProfileID: s.SelectedProfileID,
		DNS: s.DNS, Subscriptions: s.Subscriptions,
		Sites: portableSiteRules{Categories: s.Sites.Categories, Domains: s.Sites.Domains, IPGroups: s.Sites.IPGroups},
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if len(b) > backupLimit-len(backupHeader) {
		return nil, fmt.Errorf("Настройки слишком велики для одного файла")
	}
	return append([]byte(backupHeader), b...), nil
}

func openBackup(b []byte) (State, error) {
	if len(b) > backupLimit {
		return State{}, fmt.Errorf("Файл настроек слишком велик")
	}
	if bytes.HasPrefix(b, []byte(legacyBackupHeader)) {
		return State{}, errLegacyBackup
	}
	if !bytes.HasPrefix(b, []byte(backupHeader)) {
		return State{}, errInvalidBackup
	}
	dec := json.NewDecoder(bytes.NewReader(b[len(backupHeader):]))
	dec.DisallowUnknownFields()
	var in *portableBackup
	if err := dec.Decode(&in); err != nil || in == nil || dec.Decode(new(any)) != io.EOF {
		return State{}, errInvalidBackup
	}
	s := State{
		Profiles: in.Profiles, Rules: in.Rules, SelectedProfileID: in.SelectedProfileID,
		DNS: in.DNS, Subscriptions: in.Subscriptions,
		Sites: SiteRules{Categories: in.Sites.Categories, Domains: in.Sites.Domains, IPGroups: in.Sites.IPGroups},
	}
	if err := validateBackup(s); err != nil {
		return State{}, err
	}
	return s, nil
}

func validateBackup(s State) error {
	if len(s.Profiles) > backupMaxEntries || len(s.Rules) > backupMaxEntries {
		return fmt.Errorf("Слишком много подключений или правил в файле")
	}
	if _, err := s.Sites.normalized(); err != nil {
		return err
	}
	if err := s.DNS.validate(); err != nil {
		return err
	}
	subscriptions := map[string]bool{}
	if len(s.Subscriptions) > subscriptionMaxSources {
		return fmt.Errorf("Слишком много подписок в файле")
	}
	for _, sub := range s.Subscriptions {
		if sub.ID == "" || subscriptions[sub.ID] {
			return fmt.Errorf("В файле есть некорректная подписка")
		}
		if _, err := newSubscription(sub.Name, sub.URL); err != nil {
			return fmt.Errorf("В файле есть некорректная подписка")
		}
		subscriptions[sub.ID] = true
	}
	profiles := map[string]bool{}
	for _, p := range s.Profiles {
		if p.ID == "" || profiles[p.ID] || p.Host == "" || p.Port < 1 || p.Port > 65535 ||
			strings.ContainsAny(p.Name, "\r\n\x00") {
			return fmt.Errorf("В файле есть некорректное подключение")
		}
		protocol, _ := p.Outbound["protocol"].(string)
		switch protocol {
		case "vless", "trojan", "socks", "http":
		default:
			return fmt.Errorf("В файле есть неподдерживаемый тип подключения")
		}
		if !validBackupOutbound(p, protocol) {
			return fmt.Errorf("В файле есть некорректный адрес сервера или неподдерживаемая настройка подключения")
		}
		if (p.SubscriptionID != "" && (!subscriptions[p.SubscriptionID] || protocol != "vless")) || (p.SubscriptionStale && p.SubscriptionID == "") {
			return fmt.Errorf("В файле есть некорректная ссылка на подписку")
		}
		profiles[p.ID] = true
	}
	if s.SelectedProfileID != "" && !profiles[s.SelectedProfileID] {
		return fmt.Errorf("В файле не найден выбранный сервер")
	}
	for _, r := range s.Rules {
		if r.ProfileID != "" && !profiles[r.ProfileID] {
			return fmt.Errorf("В файле есть программа без подключения")
		}
	}
	return nil
}

// Infer the actual dial target from the same shape parseProfile produces.
// Imported arbitrary Xray fields may otherwise bypass both the displayed
// host/port and the validation applied to links pasted into the application.
func validBackupOutbound(p Profile, protocol string) bool {
	if !backupKeys(p.Outbound, "protocol", "settings", "streamSettings") {
		return false
	}
	serverKey := "servers"
	var options string
	switch protocol {
	case "vless":
		serverKey, options = "vnext", "users"
	case "trojan":
		options = "password"
	case "socks", "http":
		options = "users"
	default:
		return false
	}
	settings, ok := p.Outbound["settings"].(obj)
	if !ok || !backupKeys(settings, serverKey) {
		return false
	}
	servers, ok := settings[serverKey].([]any)
	if !ok || len(servers) != 1 {
		return false
	}
	server, ok := servers[0].(obj)
	if !ok || !backupKeys(server, "address", "port", options) ||
		server["address"] != p.Host || server["port"] != float64(p.Port) {
		return false
	}
	if protocol == "vless" || (options == "users" && server["users"] != nil) {
		users, ok := server["users"].([]any)
		if !ok || len(users) != 1 {
			return false
		}
		u, ok := users[0].(obj)
		if !ok || (protocol == "vless" && !backupKeys(u, "id", "encryption", "flow")) ||
			(protocol != "vless" && !backupKeys(u, "user", "pass")) {
			return false
		}
	}
	raw, set := p.Outbound["streamSettings"]
	if !set {
		return protocol == "socks" || protocol == "http"
	}
	stream, ok := raw.(obj)
	if !ok {
		return false
	}
	network, _ := stream["network"].(string)
	security, _ := stream["security"].(string)
	var securityFields, networkFields string
	switch security {
	case "none":
	case "tls":
		securityFields = "tlsSettings"
		tls, ok := stream[securityFields].(obj)
		if !ok || !backupKeys(tls, "serverName", "fingerprint", "alpn", "allowInsecure") {
			return false
		}
		if v, present := tls["allowInsecure"]; present && v != false {
			return false
		}
	case "reality":
		securityFields = "realitySettings"
		reality, ok := stream[securityFields].(obj)
		if !ok || !backupKeys(reality, "serverName", "password", "fingerprint", "shortId", "spiderX", "mldsa65Verify") {
			return false
		}
	default:
		return false
	}
	if protocol == "socks" || (protocol == "http" && (network != "tcp" || security != "tls")) {
		return false
	}
	switch network {
	case "tcp":
	case "xhttp":
		networkFields = "xhttpSettings"
		xhttp, ok := stream[networkFields].(obj)
		if !ok || !backupKeys(xhttp, "path", "host", "mode", "extra", "xPaddingBytes") {
			return false
		}
	case "ws", "httpupgrade":
		networkFields = network + "Settings"
		h, ok := stream[networkFields].(obj)
		if !ok || !backupKeys(h, "path", "host") {
			return false
		}
	case "grpc":
		networkFields = "grpcSettings"
		grpc, ok := stream[networkFields].(obj)
		if !ok || !backupKeys(grpc, "serviceName", "authority", "multiMode") {
			return false
		}
	default:
		return false
	}
	if security == "reality" && network != "tcp" && network != "xhttp" && network != "grpc" {
		return false
	}
	return backupKeys(stream, "network", "security", securityFields, networkFields)
}

func backupKeys(m obj, allowed ...string) bool {
	for k := range m {
		found := false
		for _, key := range allowed {
			if key != "" && key == k {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
