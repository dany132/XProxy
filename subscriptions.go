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

func newSubscription(name, input string) (Subscription, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 80 || strings.ContainsFunc(name, unicode.IsControl) {
		return Subscription{}, fmt.Errorf("Введите название подписки, до 80 символов")
	}
	u, err := subscriptionURL(input)
	if err != nil {
		return Subscription{}, err
	}
	return Subscription{ID: id(), Name: name, URL: u.String()}, nil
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

func fetchSubscription(ctx context.Context, rawURL string, port int) ([]Profile, error) {
	t := subscriptionTransport(port)
	defer t.CloseIdleConnections()
	return fetchSubscriptionWith(ctx, rawURL, t)
}

func fetchSubscriptionWith(ctx context.Context, rawURL string, t *http.Transport) ([]Profile, error) {
	u, err := subscriptionURL(rawURL)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("Некорректный адрес подписки")
	}
	req.Header.Set("Accept", "text/plain, application/octet-stream")
	req.Header.Set("User-Agent", "XProxy")
	res, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("Загрузка подписки отменена или истекло время ожидания")
		}
		return nil, fmt.Errorf("Не удалось загрузить подписку по HTTPS")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, fmt.Errorf("Подписка перенаправляет на другой адрес: укажите её конечную HTTPS-ссылку")
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Сервер подписки ответил HTTP %d", res.StatusCode)
	}
	if res.ContentLength > subscriptionMaxResponse {
		return nil, fmt.Errorf("Ответ подписки превышает 1 МБ")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, subscriptionMaxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("Не удалось полностью прочитать ответ подписки")
	}
	return parseSubscription(b)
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
	if len(b) > subscriptionMaxResponse {
		return nil, fmt.Errorf("Ответ подписки превышает 1 МБ")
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
		return nil, fmt.Errorf("Ожидается список ссылок в UTF-8")
	}
	out := make([]Profile, 0)
	seen := map[[32]byte]bool{}
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		scheme, _, ok := strings.Cut(line, "://")
		if !ok || scheme == "" || len(line) > 16384 || strings.ContainsFunc(line, unicode.IsControl) {
			return nil, fmt.Errorf("Недопустимый формат строки %d в подписке", i+1)
		}
		if !strings.EqualFold(scheme, "vless") {
			continue
		}
		p, err := parseProfile("vless" + line[len(scheme):])
		if err != nil || len([]rune(p.Name)) > 200 || strings.ContainsFunc(p.Name, unicode.IsControl) {
			return nil, fmt.Errorf("В строке %d некорректная или неподдерживаемая ссылка VLESS", i+1)
		}
		fingerprint := subscriptionFingerprint(p)
		if seen[fingerprint] {
			continue
		}
		seen[fingerprint] = true
		out = append(out, p)
		if len(out) > subscriptionMaxProfiles {
			return nil, fmt.Errorf("В подписке больше 128 уникальных серверов VLESS")
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("В подписке не найдено ни одного сервера VLESS")
	}
	return out, nil
}

func subscriptionFingerprint(p Profile) [32]byte {
	b, _ := json.Marshal(p.Outbound)
	return sha256.Sum256(b)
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

func applySubscription(s State, source Subscription, incoming []Profile, at time.Time) (State, int, error) {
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
	// Exact configuration matches win; a unique name within this source is the fallback.
	incoming = append([]Profile(nil), incoming...)
	used := make([]bool, len(previous))
	exact := make(map[[32]byte]int, len(previous))
	prevNames := map[string]int{}
	prevNameCounts := map[string]int{}
	newNameCounts := map[string]int{}
	for i, p := range previous {
		k := subscriptionFingerprint(p)
		if j, ok := exact[k]; !ok || (!pinned[previous[j].ID] && pinned[p.ID]) {
			exact[k] = i
		}
		n := strings.ToLower(p.Name)
		prevNames[n] = i
		prevNameCounts[n]++
	}
	found := make([]bool, len(incoming))
	for i, p := range incoming {
		newNameCounts[strings.ToLower(p.Name)]++
		if j, ok := exact[subscriptionFingerprint(p)]; ok && !used[j] {
			incoming[i].ID = previous[j].ID
			used[j], found[i] = true, true
		}
	}
	for i := range incoming {
		p := &incoming[i]
		n := strings.ToLower(p.Name)
		if j, ok := prevNames[n]; !found[i] && ok && prevNameCounts[n] == 1 && newNameCounts[n] == 1 && !used[j] {
			p.ID = previous[j].ID
			used[j] = true
		}
		p.SubscriptionID = source.ID
		p.SubscriptionStale = false
	}
	next.Profiles = append(next.Profiles, incoming...)
	retained := 0
	for i, p := range previous {
		if !used[i] && pinned[p.ID] {
			// One vanished pinned profile stays usable until the user chooses a replacement.
			p.SubscriptionStale = true
			next.Profiles = append(next.Profiles, p)
			retained++
		}
	}
	source.UpdatedAt = at
	if srcIndex >= 0 {
		next.Subscriptions[srcIndex] = source
	} else {
		next.Subscriptions = append(next.Subscriptions, source)
	}
	return next, retained, nil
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
