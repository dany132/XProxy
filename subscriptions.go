package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const subscriptionMaxResponse = 1 << 20
const subscriptionMaxProfiles = 128
const subscriptionMaxSources = 32
const subscriptionTimeout = 12 * time.Second

type Subscription struct {
	ID        string
	Name      string
	URL       string
	UpdatedAt time.Time
}

func subscriptionURL(input string) (*url.URL, error) {
	input = strings.TrimSpace(input)
	u, err := url.Parse(input)
	if err != nil || len(input) > 4096 || u == nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.HasSuffix(input, "#") {
		return nil, fmt.Errorf("Укажите HTTPS-ссылку на подписку без имени пользователя, пароля и фрагмента")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("Некорректный порт в адресе подписки")
		}
	}
	return u, nil
}

func normalizeSubscriptionName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 80 || strings.ContainsFunc(name, unicode.IsControl) {
		return "", fmt.Errorf("Введите название подписки, до 80 символов")
	}
	return name, nil
}

func newSubscription(name, input string) (Subscription, error) {
	name, err := normalizeSubscriptionName(name)
	if err != nil {
		return Subscription{}, err
	}
	u, err := subscriptionURL(input)
	if err != nil {
		return Subscription{}, err
	}
	return Subscription{ID: id(), Name: name, URL: u.String()}, nil
}

// An empty replacement leaves the stored URL untouched. The caller must not
// prefill the URL control, and must validate a changed URL before saving it.
func editSubscriptionSource(s State, original Subscription, name, replacement string) (Subscription, error) {
	name, err := normalizeSubscriptionName(name)
	if err != nil {
		return Subscription{}, err
	}
	updated := original
	updated.Name = name
	if strings.TrimSpace(replacement) != "" {
		u, err := subscriptionURL(replacement)
		if err != nil {
			return Subscription{}, err
		}
		updated.URL = u.String()
	}
	present := false
	for _, stored := range s.Subscriptions {
		if stored.ID == original.ID {
			present = stored == original
		} else if stored.URL == updated.URL {
			return Subscription{}, fmt.Errorf("Такая ссылка на подписку уже сохранена")
		}
	}
	if !present || original.ID == "" {
		return Subscription{}, fmt.Errorf("Подписка изменилась. Выберите её ещё раз")
	}
	return updated, nil
}

func saveSubscriptionName(s State, original, updated Subscription) (State, error) {
	if original.ID == updated.ID && original.ID != "" && original.URL == updated.URL {
		for i, stored := range s.Subscriptions {
			if stored == original {
				name, err := normalizeSubscriptionName(updated.Name)
				if err != nil {
					return s, err
				}
				next := s
				next.Subscriptions = append([]Subscription(nil), s.Subscriptions...)
				next.Subscriptions[i].Name = name
				return next, nil
			}
		}
	}
	return s, fmt.Errorf("Подписка изменилась. Выберите её ещё раз")
}

func subscriptionHTTPSPort(u *url.URL) string {
	if s := u.Port(); s != "" {
		return s
	}
	return "443"
}

func subscriptionTransport(port int) *http.Transport {
	t := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  8 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	if port > 0 {
		p := &url.URL{Scheme: "socks5h", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		t.Proxy = http.ProxyURL(p)
	}
	return t
}

type subscriptionFeed struct {
	profiles    []Profile
	unsupported int
	duplicates  int
}

func fetchSubscription(ctx context.Context, rawURL string, port int) (subscriptionFeed, error) {
	t := subscriptionTransport(port)
	defer t.CloseIdleConnections()
	return fetchSubscriptionFeedWith(ctx, rawURL, t)
}

func fetchSubscriptionWith(ctx context.Context, rawURL string, t *http.Transport) ([]Profile, error) {
	feed, err := fetchSubscriptionFeedWith(ctx, rawURL, t)
	return feed.profiles, err
}

func fetchSubscriptionFeedWith(ctx context.Context, rawURL string, t *http.Transport) (subscriptionFeed, error) {
	u, err := subscriptionURL(rawURL)
	if err != nil {
		return subscriptionFeed{}, err
	}
	c := &http.Client{Transport: t, Timeout: subscriptionTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		req.Header.Del("Referer")
		if len(via) >= 4 || req.URL.Scheme != "https" || req.URL.User != nil || !strings.EqualFold(req.URL.Hostname(), u.Hostname()) || subscriptionHTTPSPort(req.URL) != subscriptionHTTPSPort(u) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return subscriptionFeed{}, fmt.Errorf("Некорректный адрес подписки")
	}
	req.Header.Set("Accept", "text/plain, application/octet-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "XProxy")
	res, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return subscriptionFeed{}, fmt.Errorf("Загрузка подписки отменена или истекло время ожидания")
		}
		return subscriptionFeed{}, fmt.Errorf("Не удалось загрузить подписку по HTTPS")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return subscriptionFeed{}, fmt.Errorf("Подписка перенаправляет на другой адрес: укажите её конечную HTTPS-ссылку")
	}
	if res.StatusCode != http.StatusOK {
		return subscriptionFeed{}, fmt.Errorf("Сервер подписки ответил HTTP %d", res.StatusCode)
	}
	if res.ContentLength > subscriptionMaxResponse {
		return subscriptionFeed{}, fmt.Errorf("Ответ подписки превышает 1 МБ")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, subscriptionMaxResponse+1))
	if err != nil {
		return subscriptionFeed{}, fmt.Errorf("Не удалось полностью прочитать ответ подписки")
	}
	return parseSubscriptionFeed(b)
}

func subscriptionHasText(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "://") {
			return true
		}
	}
	return false
}

func parseSubscription(b []byte) ([]Profile, error) {
	feed, err := parseSubscriptionFeed(b)
	return feed.profiles, err
}

func parseSubscriptionFeed(b []byte) (subscriptionFeed, error) {
	if len(b) > subscriptionMaxResponse {
		return subscriptionFeed{}, fmt.Errorf("Ответ подписки превышает 1 МБ")
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if !subscriptionHasText(s) {
		encoded := strings.Map(func(c rune) rune {
			if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
				return -1
			}
			return c
		}, s)
		var decoded []byte
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if p, err := e.Strict().DecodeString(encoded); err == nil {
				decoded = p
				break
			}
		}
		s = strings.TrimSpace(strings.TrimPrefix(string(decoded), "\ufeff"))
	}
	if !utf8.ValidString(s) {
		return subscriptionFeed{}, fmt.Errorf("Ожидается список ссылок в UTF-8")
	}
	feed := subscriptionFeed{profiles: make([]Profile, 0)}
	seen := map[[32]byte]bool{}
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		scheme, _, ok := strings.Cut(line, "://")
		if !ok || scheme == "" || len(line) > 16384 || strings.ContainsFunc(line, unicode.IsControl) {
			return subscriptionFeed{}, fmt.Errorf("Недопустимый формат строки %d в подписке", i+1)
		}
		originalScheme := scheme
		scheme = strings.ToLower(scheme)
		switch scheme {
		case "vless", "trojan", "socks", "socks5", "socks5h", "http", "https":
		default:
			feed.unsupported++
			continue
		}
		p, err := parseProfile(scheme + line[len(originalScheme):])
		if err != nil || len([]rune(p.Name)) > 200 || strings.ContainsFunc(p.Name, unicode.IsControl) {
			return subscriptionFeed{}, fmt.Errorf("В строке %d некорректная или неподдерживаемая ссылка %s", i+1, strings.ToUpper(scheme))
		}
		fingerprint := subscriptionFingerprint(p)
		if seen[fingerprint] {
			feed.duplicates++
			continue
		}
		seen[fingerprint] = true
		feed.profiles = append(feed.profiles, p)
		if len(feed.profiles) > subscriptionMaxProfiles {
			return subscriptionFeed{}, fmt.Errorf("В подписке больше 128 уникальных серверов")
		}
	}
	if len(feed.profiles) == 0 {
		return subscriptionFeed{}, fmt.Errorf("В подписке не найдено ни одного поддерживаемого сервера")
	}
	return feed, nil
}

func subscriptionFingerprint(p Profile) [32]byte {
	b, _ := json.Marshal(p.Outbound)
	return sha256.Sum256(b)
}

func selectedSubscriptionPortChange(before, after State, sourceID string) (int, int, bool) {
	id := globalServer(before)
	if id == "" || globalServer(after) != id {
		return 0, 0, false
	}
	oldPort := 0
	for _, p := range before.Profiles {
		if p.ID == id && p.SubscriptionID == sourceID {
			oldPort = p.Port
			break
		}
	}
	for _, p := range after.Profiles {
		if p.ID == id && p.SubscriptionID == sourceID && oldPort != 0 && p.Port != oldPort {
			return oldPort, p.Port, true
		}
	}
	return 0, 0, false
}

func subscriptionForProfile(s State, profileID string) string {
	if profileID == "" {
		return ""
	}
	for _, p := range s.Profiles {
		if p.ID == profileID && p.SubscriptionID != "" {
			for _, source := range s.Subscriptions {
				if source.ID == p.SubscriptionID {
					return source.ID
				}
			}
			break
		}
	}
	return ""
}

func subscriptionPinned(s State) map[string]bool {
	pinned := map[string]bool{}
	if chosen := globalServer(s); chosen != "" {
		pinned[chosen] = true
	}
	for _, r := range s.Rules {
		pinned[r.ProfileID] = true
	}
	return pinned
}

type subscriptionPortKey struct {
	name     string
	outbound [32]byte
}

// A unique match may carry the selected profile ID across a port change only.
// Decode a separate snapshot so this never changes either profile.
func subscriptionKeyWithoutPort(p Profile) (subscriptionPortKey, bool) {
	data, err := json.Marshal(p.Outbound)
	if err != nil {
		return subscriptionPortKey{}, false
	}
	var outbound obj
	if err := json.Unmarshal(data, &outbound); err != nil {
		return subscriptionPortKey{}, false
	}
	key := "servers"
	switch outbound["protocol"] {
	case "vless":
		key = "vnext"
	case "trojan", "socks", "http":
	default:
		return subscriptionPortKey{}, false
	}
	settings, _ := outbound["settings"].(map[string]any)
	servers, _ := settings[key].([]any)
	if len(servers) != 1 {
		return subscriptionPortKey{}, false
	}
	server, _ := servers[0].(map[string]any)
	if server == nil || server["port"] != float64(p.Port) || server["address"] != p.Host {
		return subscriptionPortKey{}, false
	}
	delete(server, "port")
	normalized, err := json.Marshal(outbound)
	if err != nil {
		return subscriptionPortKey{}, false
	}
	name := strings.ToLower(p.Name)
	if host, portText, err := net.SplitHostPort(p.Name); err == nil && strings.EqualFold(host, p.Host) {
		if port, err := strconv.Atoi(portText); err == nil && port == p.Port {
			// The importer uses host:port as the label for URLs with no fragment.
			name = ""
		}
	}
	return subscriptionPortKey{name, sha256.Sum256(normalized)}, true
}

func applySubscription(s State, source Subscription, incoming []Profile, at time.Time) (State, int, error) {
	return applySubscriptionFeed(s, source, subscriptionFeed{profiles: incoming}, at)
}

func applySubscriptionFeed(s State, source Subscription, feed subscriptionFeed, at time.Time) (State, int, error) {
	incoming := feed.profiles
	if len(incoming) == 0 || len(incoming) > subscriptionMaxProfiles {
		return s, 0, fmt.Errorf("Не удалось получить список серверов подписки")
	}
	if _, err := subscriptionURL(source.URL); err != nil {
		return s, 0, err
	}
	srcIndex := -1
	for i, prev := range s.Subscriptions {
		if prev.ID == source.ID {
			srcIndex = i
		} else if prev.URL == source.URL {
			return s, 0, fmt.Errorf("Такая ссылка на подписку уже сохранена")
		}
	}
	if srcIndex < 0 && len(s.Subscriptions) >= subscriptionMaxSources {
		return s, 0, fmt.Errorf("Можно сохранить не больше 32 подписок")
	}
	if source.ID == "" {
		return s, 0, fmt.Errorf("Не удалось определить подписку")
	}
	next := s
	next.Profiles = make([]Profile, 0, len(s.Profiles)+len(incoming))
	next.Subscriptions = append([]Subscription(nil), s.Subscriptions...)
	pinned := subscriptionPinned(s)
	previous := make([]Profile, 0)
	for _, p := range s.Profiles {
		if p.SubscriptionID == source.ID {
			previous = append(previous, p)
		} else {
			next.Profiles = append(next.Profiles, p)
		}
	}
	// Keep the selected profile ID stable when connection parameters or display names change.
	// Exact matches win; a unique otherwise-identical server may keep its ID when only the port changed.
	incoming = append([]Profile(nil), incoming...)
	used := make([]bool, len(previous))
	exact := make(map[[32]byte]int, len(previous))
	prevPorts := map[subscriptionPortKey]int{}
	prevPortCounts := map[subscriptionPortKey]int{}
	newPortCounts := map[subscriptionPortKey]int{}
	for i, p := range previous {
		k := subscriptionFingerprint(p)
		if j, ok := exact[k]; !ok || (!pinned[previous[j].ID] && pinned[p.ID]) {
			exact[k] = i
		}
		if n, ok := subscriptionKeyWithoutPort(p); ok {
			prevPorts[n] = i
			prevPortCounts[n]++
		}
	}
	found := make([]bool, len(incoming))
	for i, p := range incoming {
		if n, ok := subscriptionKeyWithoutPort(p); ok {
			newPortCounts[n]++
		}
		if j, ok := exact[subscriptionFingerprint(p)]; ok && !used[j] {
			incoming[i].ID = previous[j].ID
			used[j], found[i] = true, true
		}
	}
	for i := range incoming {
		p := &incoming[i]
		if n, ok := subscriptionKeyWithoutPort(*p); ok && !found[i] {
			if j, exists := prevPorts[n]; exists && prevPortCounts[n] == 1 && newPortCounts[n] == 1 && !used[j] {
				p.ID = previous[j].ID
				used[j] = true
			}
		}
		p.SubscriptionID = source.ID
		p.SubscriptionStale = false
	}
	next.Profiles = append(next.Profiles, incoming...)
	retained := 0
	for i, p := range previous {
		if !used[i] && (pinned[p.ID] || feed.unsupported > 0) {
			// Keep pinned profiles, and do not silently drop prior entries on a partially supported feed.
			p.SubscriptionStale = true
			next.Profiles = append(next.Profiles, p)
			retained++
		}
	}
	if feed.unsupported > 0 && len(incoming)+retained > subscriptionMaxProfiles {
		return s, 0, fmt.Errorf("Часть подписки не распознана, а сохранение прежних записей превысит лимит")
	}
	source.UpdatedAt = at
	if srcIndex >= 0 {
		next.Subscriptions[srcIndex] = source
	} else {
		next.Subscriptions = append(next.Subscriptions, source)
	}
	return next, retained, nil
}

type subscriptionChanges struct {
	added, updated, disappeared, unchanged, unsupported, duplicates, retained int
}

func (c *subscriptionChanges) add(next subscriptionChanges) {
	c.added += next.added
	c.updated += next.updated
	c.disappeared += next.disappeared
	c.unchanged += next.unchanged
	c.unsupported += next.unsupported
	c.duplicates += next.duplicates
	c.retained += next.retained
}

func (c subscriptionChanges) summary() string {
	return fmt.Sprintf("Добавлено: %d; обновлено: %d; без изменений: %d. Исчезло из подписки: %d. Пропущено: %d (тип: %d, дубли: %d).",
		c.added, c.updated, c.unchanged, c.disappeared, c.unsupported+c.duplicates, c.unsupported, c.duplicates)
}

// Count actual ID-based differences, not every fetched profile as "updated".
// Stale records kept locally do not hide a disappearance from the source.
func compareSubscription(before, after State, sourceID string, feed subscriptionFeed, retained int) subscriptionChanges {
	c := subscriptionChanges{unsupported: feed.unsupported, duplicates: feed.duplicates, retained: retained}
	prior := make(map[string]Profile)
	current := make(map[string]bool)
	for _, p := range before.Profiles {
		if p.SubscriptionID == sourceID {
			prior[p.ID] = p
		}
	}
	for _, p := range after.Profiles {
		if p.SubscriptionID != sourceID || p.SubscriptionStale {
			continue
		}
		current[p.ID] = true
		old, ok := prior[p.ID]
		switch {
		case !ok:
			c.added++
		case old.SubscriptionStale || old.Name != p.Name || old.Host != p.Host || old.Port != p.Port ||
			old.Kind != p.Kind || subscriptionFingerprint(old) != subscriptionFingerprint(p):
			c.updated++
		default:
			c.unchanged++
		}
	}
	for id, p := range prior {
		if !p.SubscriptionStale && !current[id] {
			c.disappeared++
		}
	}
	return c
}

func subscriptionDisplayPrivacy(sources []Subscription, profiles []Profile) inventoryPrivacy {
	safe := inventoryPrivacy{secrets: map[string]bool{}}
	for _, sub := range sources {
		safe.rememberURL(sub.URL)
	}
	for _, p := range profiles {
		safe.rememberOutbound(p.Outbound, false, 0)
	}
	return safe
}

// Feed-supplied labels may themselves contain credentials. Show only a fixed
// projection, with the same conservative masking as the inventory export.
func subscriptionPreviewRows(s State, source Subscription, feed subscriptionFeed) []string {
	safe := subscriptionDisplayPrivacy(s.Subscriptions, s.Profiles)
	safe.rememberURL(source.URL)
	for _, p := range feed.profiles {
		safe.rememberOutbound(p.Outbound, false, 0)
	}
	rows := make([]string, 0, len(feed.profiles))
	for _, p := range feed.profiles {
		endpoint := inventoryHidden
		if host := safe.text(p.Host); inventoryAddress(host) {
			endpoint = net.JoinHostPort(host, strconv.Itoa(p.Port))
		}
		rows = append(rows, fmt.Sprintf("%s · %s · %s", safe.text(p.Name), inventoryServerType(p), endpoint))
	}
	return rows
}

func removeSubscription(s State, sourceID string) State {
	next := s
	next.Profiles = make([]Profile, 0, len(s.Profiles))
	next.Subscriptions = make([]Subscription, 0, len(s.Subscriptions))
	pinned := subscriptionPinned(s)
	for _, p := range s.Profiles {
		if p.SubscriptionID == sourceID {
			if !pinned[p.ID] {
				continue
			}
			p.SubscriptionID = ""
			p.SubscriptionStale = false
		}
		next.Profiles = append(next.Profiles, p)
	}
	for _, src := range s.Subscriptions {
		if src.ID != sourceID {
			next.Subscriptions = append(next.Subscriptions, src)
		}
	}
	return next
}
