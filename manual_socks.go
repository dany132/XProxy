package main

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func manualSOCKS5(name, host, port string, auth bool, user, pass string) (Profile, error) {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return Profile{}, fmt.Errorf("В квадратных скобках допустим только адрес IPv6")
		}
	}
	if net.ParseIP(host) == nil {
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
