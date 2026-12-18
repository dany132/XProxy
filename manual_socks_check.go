package main

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// This verifies only the SOCKS5 handshake and configured authentication, not Internet reachability.
func checkManualSOCKS(p Profile, auth bool, user, pass string) error {
	if auth && (len(user) < 1 || len(user) > 255 || len(pass) < 1 || len(pass) > 255) {
		return fmt.Errorf("Недопустимая длина логина или пароля")
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(p.Host, strconv.Itoa(p.Port)), 5*time.Second)
	if err != nil {
		return fmt.Errorf("Не удалось открыть TCP-соединение с сервером")
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return fmt.Errorf("Не удалось задать таймаут проверки")
	}
	var method byte
	if auth {
		method = 2
	}
	if _, err = c.Write([]byte{5, 1, method}); err != nil {
		return fmt.Errorf("Не удалось отправить приветствие SOCKS5")
	}
	var reply [2]byte
	if _, err = io.ReadFull(c, reply[:]); err != nil {
		return fmt.Errorf("Нет ответа на приветствие SOCKS5")
	}
	if reply[0] != 5 {
		return fmt.Errorf("Сервер ответил не по протоколу SOCKS5")
	}
	if reply[1] != method {
		return fmt.Errorf("Сервер не принимает выбранный режим авторизации")
	}
	if !auth {
		return nil
	}
	msg := append([]byte{1, byte(len(user))}, user...)
	msg = append(append(msg, byte(len(pass))), pass...)
	if _, err = c.Write(msg); err != nil {
		return fmt.Errorf("Не удалось отправить данные для авторизации")
	}
	if _, err = io.ReadFull(c, reply[:]); err != nil {
		return fmt.Errorf("Сервер не ответил на запрос авторизации")
	}
	if reply != [2]byte{1, 0} {
		return fmt.Errorf("Сервер отклонил логин или пароль")
	}
	return nil
}
