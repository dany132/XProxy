package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

const backupHeader = "XPROXY-BACKUP-1\n"
const backupLimit = 8 << 20

func backupCipher(password string, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, password, salt, 600_000, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealBackup(s State, password string) ([]byte, error) {
	// Never export the device-local HTTP password or its opt-in.
	s.Sites.Password = ""
	s.Sites.Enabled = false
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if len(b) > backupLimit-64 {
		return nil, fmt.Errorf("Настройки слишком велики для одного файла")
	}
	header := make([]byte, len(backupHeader)+16)
	copy(header, backupHeader)
	if _, err := rand.Read(header[len(backupHeader):]); err != nil {
		return nil, err
	}
	c, err := backupCipher(password, header[len(backupHeader):])
	if err != nil {
		return nil, err
	}
	return c.Seal(header, nil, b, header), nil
}

func openBackup(b []byte, password string) (State, error) {
	var s State
	n := len(backupHeader)
	if len(b) < n+16+28 || len(b) > backupLimit || !bytes.HasPrefix(b, []byte(backupHeader)) {
		return s, fmt.Errorf("Неизвестный формат файла настроек XProxy")
	}
	header, ciphertext := b[:n+16], b[n+16:]
	c, err := backupCipher(password, header[n:])
	if err != nil {
		return s, err
	}
	plain, err := c.Open(nil, nil, ciphertext, header)
	if err != nil {
		return s, fmt.Errorf("Неверный пароль или файл повреждён")
	}
	defer clear(plain)
	if err := json.Unmarshal(plain, &s); err != nil {
		return State{}, fmt.Errorf("Не удалось прочитать настройки")
	}
	if err := validateBackup(s); err != nil {
		return State{}, err
	}
	return s, nil
}

func validateBackup(s State) error {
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
		switch p.Outbound["protocol"] {
		case "vless", "trojan", "socks", "http":
		default:
			return fmt.Errorf("В файле есть неподдерживаемый тип подключения")
		}
		for k := range p.Outbound {
			if k != "protocol" && k != "settings" && k != "streamSettings" {
				return fmt.Errorf("В файле есть неподдерживаемая настройка подключения")
			}
		}
		if (p.SubscriptionID != "" && (!subscriptions[p.SubscriptionID] || p.Outbound["protocol"] != "vless")) || (p.SubscriptionStale && p.SubscriptionID == "") {
			return fmt.Errorf("В файле есть некорректная ссылка на подписку")
		}
		profiles[p.ID] = true
	}
	for _, r := range s.Rules {
		if r.ProfileID != "" && !profiles[r.ProfileID] {
			return fmt.Errorf("В файле есть программа без подключения")
		}
	}
	return nil
}
