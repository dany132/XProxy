package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func manualSOCKS5(name, host, port string, auth bool, user, pass string) (Profile, error) {
	return manualSOCKS5WithLegacyHost(name, host, port, auth, user, pass, "")
}

func manualSOCKS5WithLegacyHost(name, host, port string, auth bool, user, pass, legacy string) (Profile, error) {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return Profile{}, fmt.Errorf("В квадратных скобках допустим только адрес IPv6")
		}
	}
	if net.ParseIP(host) == nil && (legacy == "" || host != legacy) {
		return Profile{}, fmt.Errorf("Укажи IP-адрес IPv4 или IPv6 без протокола и порта")
	}
	port = strings.TrimSpace(port)
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strings.Trim(port, "0123456789") != "" {
		return Profile{}, fmt.Errorf("Порт должен быть числом от 1 до 65535")
	}
	name = strings.TrimSpace(name)
	if strings.ContainsFunc(name, unicode.IsControl) {
		return Profile{}, fmt.Errorf("Недопустимое название")
	}
	u := url.URL{Scheme: "socks5", Host: net.JoinHostPort(host, strconv.Itoa(n)), Fragment: name}
	if auth {
		if len(user) < 1 || len(user) > 255 || len(pass) < 1 || len(pass) > 255 ||
			strings.ContainsFunc(user, unicode.IsControl) || strings.ContainsFunc(pass, unicode.IsControl) {
			return Profile{}, fmt.Errorf("Для SOCKS5 с авторизацией нужны логин и пароль длиной от 1 до 255 байт")
		}
		u.User = url.UserPassword(user, pass)
	}
	return parseProfile(u.String())
}

type socksFormCredential struct{ User, Pass string }

func socksFormValues(p Profile) (*socksFormCredential, error) {
	errUnsupported := fmt.Errorf("Для ручного редактирования выберите отдельный профиль SOCKS5, не из подписки")
	if p.ID == "" || p.Kind != "SOCKS5" || p.SubscriptionID != "" || p.Outbound["protocol"] != "socks" {
		return nil, errUnsupported
	}
	var s struct {
		Servers []struct {
			Address string
			Port    int
			Users   []socksFormCredential
		}
	}
	raw, err := json.Marshal(p.Outbound["settings"])
	if err != nil || json.Unmarshal(raw, &s) != nil || len(s.Servers) != 1 {
		return nil, errUnsupported
	}
	server := s.Servers[0]
	if server.Address != p.Host || server.Port != p.Port || len(server.Users) > 1 {
		return nil, errUnsupported
	}
	if len(server.Users) == 1 {
		return &server.Users[0], nil
	}
	return nil, nil
}

func updateSavedSOCKS5(s *State, original, replacement Profile) error {
	for i, p := range s.Profiles {
		if p.ID != original.ID {
			continue
		}
		if _, err := socksFormValues(p); err != nil {
			return err
		}
		replacement.ID = p.ID
		s.Profiles[i] = replacement
		return nil
	}
	return fmt.Errorf("Профиль больше не найден")
}
