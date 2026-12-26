package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

var errVLESSLayout = errors.New("Не удалось преобразовать VLESS для нового Xray. Ожидается один сервер и один пользователь на профиль")

// Keep persistent profiles, subscriptions and exports in their original format.
// Only convert the disposable runtime JSON for cores without vnext support.
func coreConfigBytes(raw []byte, version string) ([]byte, error) {
	v, ok := parseReleaseVersion(version)
	if !ok {
		return nil, errors.New("Не определена версия Xray")
	}
	if (releaseVersion{26, 12, 22}).newerThan(v) {
		return raw, nil
	}
	var cfg obj
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	out, ok := cfg["outbounds"].([]any)
	if !ok {
		return nil, errors.New("Нет исходящих подключений Xray")
	}
	for _, item := range out {
		o, _ := item.(obj)
		protocol, _ := o["protocol"].(string)
		if !strings.EqualFold(protocol, "vless") {
			continue
		}
		settings, ok := o["settings"].(obj)
		if !ok {
			return nil, errVLESSLayout
		}
		if _, old := settings["vnext"]; !old {
			continue
		}
		servers, _ := settings["vnext"].([]any)
		if len(servers) != 1 {
			return nil, errVLESSLayout
		}
		server, _ := servers[0].(obj)
		users, _ := server["users"].([]any)
		if len(users) != 1 {
			return nil, errVLESSLayout
		}
		user, _ := users[0].(obj)
		if server["address"] == nil || server["port"] == nil || user["id"] == nil {
			return nil, errVLESSLayout
		}
		delete(settings, "vnext")
		delete(server, "users")
		for _, fields := range []obj{server, user} {
			for k, val := range fields {
				if _, exists := settings[k]; exists {
					return nil, errVLESSLayout
				}
				settings[k] = val
			}
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}
