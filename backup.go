package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const siteDNSBackupHeader = "XPROXY-BACKUP-4\n"
const fullBackupHeader = "XPROXY-BACKUP-3\n"
const backupHeader = "XPROXY-BACKUP-2\n"
const legacyBackupHeader = "XPROXY-BACKUP-1\n"
const backupLimit = 8 << 20
const backupMaxEntries = 4096

// Old files cannot be decrypted without the original password. Recognize them
// without asking for a password or claiming that the file is corrupt.
var errLegacyBackup = errors.New("Это старый зашифрованный файл .xproxy. Откройте его с исходным паролем в версии XProxy, которая поддерживает этот формат.")

var errInvalidBackup = errors.New("Не удалось прочитать файл настроек XProxy: формат не поддерживается или файл повреждён")

// Portable files deliberately contain the saved connection credentials and
// subscription URLs, but never workstation settings or a local site-proxy
// password. Neither Windows DPAPI nor a user password protects the file itself.
type portableSiteRules struct {
	Categories []string
	Domains    []string
	IPGroups   []string
}

// The strict portable v2/v3 DNS layout cannot silently grow new fields.
type portableDNSSettings struct {
	Enabled bool
	DoHURL  string
}

type portableBackup struct {
	Profiles          []Profile
	Rules             []Rule
	SelectedProfileID string
	DNS               portableDNSSettings
	Subscriptions     []Subscription
	Sites             portableSiteRules
}

type portableFullBackup struct {
	portableBackup
	SiteEnabled     bool
	SiteAutoBrowser bool
}

type portableSiteDNSBackup struct {
	portableFullBackup
	SiteDNSEnabled bool
}

func isFullSettingsBackup(b []byte) bool {
	return bytes.HasPrefix(b, []byte(fullBackupHeader)) || bytes.HasPrefix(b, []byte(siteDNSBackupHeader))
}

func encodeBackup(s State) ([]byte, error) {
	return encodePortableBackup(s, false)
}

func encodeFullBackup(s State) ([]byte, error) {
	return encodePortableBackup(s, true)
}

func encodePortableBackup(s State, full bool) ([]byte, error) {
	if s.DNS.SitesEnabled && !full {
		return nil, errors.New("Для переноса DNS сайтов используйте полный экспорт настроек XProxy")
	}
	if len(s.Profiles) > backupMaxEntries || len(s.Rules) > backupMaxEntries {
		return nil, fmt.Errorf("Слишком много подключений или правил для одного файла")
	}
	out := portableBackup{
		Profiles: s.Profiles, Rules: s.Rules, SelectedProfileID: s.SelectedProfileID,
		DNS: portableDNSSettings{Enabled: s.DNS.Enabled, DoHURL: s.DNS.DoHURL}, Subscriptions: s.Subscriptions,
		Sites: portableSiteRules{Categories: s.Sites.Categories, Domains: s.Sites.Domains, IPGroups: s.Sites.IPGroups},
	}
	var payload any = out
	header := backupHeader
	if full {
		header = fullBackupHeader
		v3 := portableFullBackup{portableBackup: out, SiteEnabled: s.Sites.Enabled, SiteAutoBrowser: s.Sites.AutoBrowser}
		payload = v3
		// Existing users keep writing v3. Only explicitly opted-in website
		// DNS needs v4, because earlier readers reject unknown fields.
		if s.DNS.SitesEnabled {
			header = siteDNSBackupHeader
			payload = portableSiteDNSBackup{portableFullBackup: v3, SiteDNSEnabled: true}
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if len(b) > backupLimit-len(header) {
		return nil, fmt.Errorf("Настройки слишком велики для одного файла")
	}
	encoded := append([]byte(header), b...)
	if full {
		// Check the new file with the same strict decoder used on the other PC.
		if _, err := openBackup(encoded); err != nil {
			clear(encoded)
			return nil, err
		}
	}
	return encoded, nil
}

func openBackup(b []byte) (State, error) {
	if len(b) > backupLimit {
		return State{}, fmt.Errorf("Файл настроек слишком велик")
	}
	if bytes.HasPrefix(b, []byte(legacyBackupHeader)) {
		return State{}, errLegacyBackup
	}
	var header string
	switch {
	case bytes.HasPrefix(b, []byte(siteDNSBackupHeader)):
		header = siteDNSBackupHeader
	case bytes.HasPrefix(b, []byte(fullBackupHeader)):
		header = fullBackupHeader
	case bytes.HasPrefix(b, []byte(backupHeader)):
		header = backupHeader
	default:
		return State{}, errInvalidBackup
	}
	dec := json.NewDecoder(bytes.NewReader(b[len(header):]))
	dec.DisallowUnknownFields()
	var in *portableBackup
	var enabled, autoBrowser, siteDNS bool
	switch header {
	case siteDNSBackupHeader:
		var v4 *portableSiteDNSBackup
		if err := dec.Decode(&v4); err != nil || v4 == nil || !v4.SiteDNSEnabled {
			return State{}, errInvalidBackup
		}
		in, enabled, autoBrowser, siteDNS = &v4.portableBackup, v4.SiteEnabled, v4.SiteAutoBrowser, true
	case fullBackupHeader:
		var v3 *portableFullBackup
		if err := dec.Decode(&v3); err != nil || v3 == nil {
			return State{}, errInvalidBackup
		}
		in, enabled, autoBrowser = &v3.portableBackup, v3.SiteEnabled, v3.SiteAutoBrowser
	default:
		if err := dec.Decode(&in); err != nil || in == nil {
			return State{}, errInvalidBackup
		}
	}
	if dec.Decode(new(any)) != io.EOF {
		return State{}, errInvalidBackup
	}
	s := State{
		Profiles: in.Profiles, Rules: in.Rules, SelectedProfileID: in.SelectedProfileID,
		DNS: DNSSettings{Enabled: in.DNS.Enabled, DoHURL: in.DNS.DoHURL, SitesEnabled: siteDNS}, Subscriptions: in.Subscriptions,
		Sites: SiteRules{Categories: in.Sites.Categories, Domains: in.Sites.Domains, IPGroups: in.Sites.IPGroups},
	}
	if err := validateBackup(s); err != nil {
		return State{}, err
	}
	if enabled && len(s.Sites.Categories)+len(s.Sites.Domains)+len(s.Sites.IPGroups) == 0 {
		return State{}, fmt.Errorf("Для включённых правил сайтов нужен хотя бы один домен, GeoSite или GeoIP")
	}
	s.Sites.Enabled, s.Sites.AutoBrowser = enabled, autoBrowser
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
		if (p.SubscriptionID != "" && !subscriptions[p.SubscriptionID]) || (p.SubscriptionStale && p.SubscriptionID == "") {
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

// This inventory is not a full backup. Its explicit projection
// prevents source profiles, imported settings, and future State fields from
// silently becoming part of the readable export.
type settingsInventory struct {
	Format         string                 `json:"format"`
	Version        int                    `json:"version"`
	GlobalServerID string                 `json:"globalServerId"`
	Servers        []inventoryServer      `json:"servers"`
	ProgramRules   []inventoryProgramRule `json:"programRules"`
	SiteRules      inventorySiteRules     `json:"siteRules"`
	RedactedFields int                    `json:"redactedFields,omitempty"`
}

type inventoryServer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Address string `json:"address"`
	Port    *int   `json:"port"`
}

type inventoryProgramRule struct {
	Path     string `json:"path"`
	ServerID string `json:"serverId"`
}

type inventorySiteRules struct {
	Enabled bool     `json:"enabled"`
	GeoSite []string `json:"geosite"`
	Domains []string `json:"domains"`
	GeoIP   []string `json:"geoip"`
}

// decodeSettingsInventory recognizes the exact format exported by XProxy 0.7.14.
func decodeSettingsInventory(b []byte) (settingsInventory, error) {
	if len(b) > backupLimit {
		return settingsInventory{}, fmt.Errorf("Файл настроек слишком велик")
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var in *settingsInventory
	if err := dec.Decode(&in); err != nil || in == nil || dec.Decode(new(any)) != io.EOF ||
		in.Format != "xproxy-inventory" || in.Version != 1 || in.RedactedFields < 0 ||
		len(in.Servers) > backupMaxEntries || len(in.ProgramRules) > backupMaxEntries {
		return settingsInventory{}, errInvalidBackup
	}
	ids := make(map[string]bool, len(in.Servers))
	for _, server := range in.Servers {
		if server.ID == "" || ids[server.ID] {
			return settingsInventory{}, errInvalidBackup
		}
		ids[server.ID] = true
	}
	if in.GlobalServerID != "" && !ids[in.GlobalServerID] {
		return settingsInventory{}, errInvalidBackup
	}
	for _, rule := range in.ProgramRules {
		if rule.ServerID != "" && !ids[rule.ServerID] {
			return settingsInventory{}, errInvalidBackup
		}
	}
	return *in, nil
}

// An inventory contains endpoints, not connection configurations. Never
// synthesize an unauthenticated or plaintext profile from the public endpoint.
func findInventoryProfile(server inventoryServer, profiles []Profile) string {
	if server.Port == nil || *server.Port < 1 || *server.Port > 65535 ||
		!inventoryAddress(server.Address) || server.Type == "Неизвестный" {
		return ""
	}
	var only Profile
	var named Profile
	matches, namedMatches := 0, 0
	for _, p := range profiles {
		sameAddress := strings.EqualFold(p.Host, server.Address)
		if a, b := net.ParseIP(p.Host), net.ParseIP(server.Address); a != nil && b != nil {
			sameAddress = a.Equal(b)
		}
		if !sameAddress || p.Port != *server.Port || inventoryServerType(p) != server.Type {
			continue
		}
		only, matches = p, matches+1
		if p.Name == server.Name {
			named, namedMatches = p, namedMatches+1
		}
	}
	if namedMatches == 1 {
		return named.ID
	}
	if matches == 1 {
		return only.ID
	}
	return ""
}

const inventoryHidden = "[скрыто]"

var inventoryCredentialText = regexp.MustCompile(
	`(?i)([a-z][a-z0-9+.-]*://|\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b(login|user(name)?|pass(word)?|token|key|auth(orization)?|secret|uuid|pbk|sid)\s*[:=]\s*[^\s]+|-----BEGIN [^-]+PRIVATE KEY-----|\bBearer\s+\S+|[^\s:@]+:[^\s@]+@[a-z0-9.-]+:[0-9]+)`,
)
var inventoryKeyName = strings.NewReplacer("-", "", "_", "")

type inventoryPrivacy struct {
	secrets  map[string]bool
	redacted int
}

func (r *inventoryPrivacy) remember(s string) {
	s = strings.TrimSpace(s)
	if s != "" {
		r.secrets[s] = true
	}
}

// A subscription token can appear in the query, URL userinfo or a path
// segment. Looking for known values also catches them when copied as labels
// without the full subscription URL. Literal routing segments aren't tokens.
func (r *inventoryPrivacy) rememberURL(s string) {
	r.remember(s)
	u, err := url.Parse(s)
	if err != nil {
		return
	}
	if u.User != nil {
		r.remember(u.User.Username())
		if p, ok := u.User.Password(); ok {
			r.remember(p)
		}
	}
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(c rune) bool { return c == '&' || c == ';' }) {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		key, _ = url.QueryUnescape(key)
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		}
		switch strings.ToLower(key) {
		case "format", "client", "type":
			switch strings.ToLower(value) {
			case "base64", "text", "plain", "clash", "yaml", "json", "xray", "v2ray", "sing-box", "vless":
				continue
			}
		}
		r.remember(value)
	}
	for _, part := range strings.Split(u.Path, "/") {
		switch strings.ToLower(part) {
		case "", "api", "feed", "sub", "subscribe", "subscription", "subscriptions", "export", "config", "download":
		default:
			r.remember(part)
		}
	}
	r.remember(u.Fragment)
}

func (r *inventoryPrivacy) rememberOutbound(value any, sensitive bool, depth int) {
	if depth > 64 {
		return
	}
	switch v := value.(type) {
	case obj:
		for key, child := range v {
			key = strings.ToLower(inventoryKeyName.Replace(key))
			secret := sensitive
			switch key {
			case "user", "username", "login", "pass", "password", "auth", "authorization", "proxyauthorization", "cookie", "setcookie",
				"id", "uuid", "token", "accesstoken", "refreshtoken", "secret", "publickey", "privatekey", "apikey", "shortid", "mldsa65verify", "pbk", "sid":
				secret = true
			case "encryption":
				if v, ok := child.(string); ok && v != "none" {
					r.remember(v)
				}
			}
			r.rememberOutbound(child, secret, depth+1)
		}
	case []obj:
		for _, child := range v {
			r.rememberOutbound(child, sensitive, depth+1)
		}
	case []any:
		for _, child := range v {
			r.rememberOutbound(child, sensitive, depth+1)
		}
	case []string:
		for _, child := range v {
			r.rememberOutbound(child, sensitive, depth+1)
		}
	case string:
		if sensitive {
			r.remember(v)
			head, tail, found := strings.Cut(v, " ")
			if found && (strings.EqualFold(head, "Bearer") || strings.EqualFold(head, "Basic")) {
				r.remember(tail)
			}
		}
	}
}

func (r *inventoryPrivacy) hasCredential(s string) bool {
	if inventoryCredentialText.MatchString(s) {
		return true
	}
	for secret := range r.secrets {
		if containsInventorySecret(s, secret) {
			return true
		}
	}
	return false
}

// A short credential such as "a" should not erase an ordinary label "Paris".
// Match short credentials as separate tokens; match longer ones even if pasted
// inline. Every redaction is counted and marked in the result.
func containsInventorySecret(s, secret string) bool {
	if utf8.RuneCountInString(secret) >= 8 {
		return strings.Contains(s, secret)
	}
	alphanumeric := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
	offset := 0
	for offset < len(s) {
		i := strings.Index(s[offset:], secret)
		if i < 0 {
			return false
		}
		i += offset
		j := i + len(secret)
		previous, _ := utf8.DecodeLastRuneInString(s[:i])
		next, _ := utf8.DecodeRuneInString(s[j:])
		if !alphanumeric(previous) && !alphanumeric(next) {
			return true
		}
		offset = i + 1
	}
	return false
}

func (r *inventoryPrivacy) hide() string {
	r.redacted++
	return inventoryHidden
}

func (r *inventoryPrivacy) text(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }) || r.hasCredential(s) {
		return r.hide()
	}
	candidate := s
	for range 2 {
		decoded, err := url.PathUnescape(candidate)
		if err != nil || decoded == candidate {
			break
		}
		if r.hasCredential(decoded) {
			return r.hide()
		}
		candidate = decoded
	}
	// QueryEscape may have turned spaces into plus signs.
	if decoded, err := url.QueryUnescape(s); err == nil && decoded != s && r.hasCredential(decoded) {
		return r.hide()
	}
	return s
}

func (r *inventoryPrivacy) list(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, r.text(v))
	}
	return out
}

func inventoryAddress(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && !unicode.IsLetter(c) && !unicode.IsDigit(c) {
				return false
			}
		}
	}
	return true
}

func inventoryServerType(p Profile) string {
	switch p.Outbound["protocol"] {
	case "vless":
		return "VLESS"
	case "trojan":
		return "Trojan"
	case "socks":
		return "SOCKS5"
	case "http":
		stream, _ := p.Outbound["streamSettings"].(obj)
		if stream["security"] == "tls" {
			return "HTTPS"
		}
		return "HTTP"
	default:
		return "Неизвестный"
	}
}

func encodeSettingsInventory(s State) ([]byte, int, error) {
	if len(s.Profiles) > backupMaxEntries || len(s.Rules) > backupMaxEntries {
		return nil, 0, fmt.Errorf("Слишком много серверов или правил для одного файла")
	}
	r := inventoryPrivacy{secrets: map[string]bool{}}
	r.remember(s.Sites.Password)
	for _, sub := range s.Subscriptions {
		r.remember(sub.ID)
		r.rememberURL(sub.URL)
	}
	for _, p := range s.Profiles {
		r.remember(p.ID)
		r.rememberOutbound(p.Outbound, false, 0)
	}

	out := settingsInventory{
		Format: "xproxy-inventory", Version: 1,
		Servers: make([]inventoryServer, 0, len(s.Profiles)), ProgramRules: make([]inventoryProgramRule, 0, len(s.Rules)),
		SiteRules: inventorySiteRules{
			Enabled: s.Sites.Enabled,
			GeoSite: r.list(s.Sites.Categories),
			Domains: r.list(s.Sites.Domains),
			GeoIP:   r.list(s.Sites.IPGroups),
		},
	}
	serverIDs := make(map[string]string, len(s.Profiles))
	for i, p := range s.Profiles {
		id := "server-" + strconv.Itoa(i+1)
		if p.ID != "" && serverIDs[p.ID] == "" {
			serverIDs[p.ID] = id
		}
		host := p.Host
		if inventoryAddress(host) {
			host = r.text(host)
		} else {
			host = r.hide()
		}
		var port *int
		if p.Port >= 1 && p.Port <= 65535 {
			port = &p.Port
		} else {
			r.redacted++
		}
		out.Servers = append(out.Servers, inventoryServer{ID: id, Name: r.text(p.Name), Type: inventoryServerType(p), Address: host, Port: port})
	}
	out.GlobalServerID = serverIDs[globalServer(s)]
	for _, rule := range s.Rules {
		out.ProgramRules = append(out.ProgramRules, inventoryProgramRule{Path: r.text(rule.Path), ServerID: out.GlobalServerID})
	}
	out.RedactedFields = r.redacted

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, 0, err
	}
	if len(b) >= backupLimit {
		return nil, 0, fmt.Errorf("Список серверов и правил слишком велик для одного файла")
	}
	return append(b, '\n'), r.redacted, nil
}
