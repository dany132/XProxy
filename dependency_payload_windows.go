//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type pinnedDependency struct {
	name, file, origin, sha256 string
	maxBytes                   int64
}

var dependencies = struct{ core, filter pinnedDependency }{
	core:   pinnedDependency{"Xray-core", "Xray-windows-64.zip", "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip", "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d", 24 << 20},
	filter: pinnedDependency{"ProxiFyre", "ProxiFyre-v2.10.1-x64.zip", "https://github.com/wiresock/proxifyre/releases/download/v2.10.1/ProxiFyre-v2.10.1-x64.zip", "ef05a840c66b696d32ea43d225f094e99285ccf92201bd3819dc6f70e3db77b0", 8 << 20},
}

type dependencyDownload func(context.Context, pinnedDependency) ([]byte, error)

func dependencyPayload(ctx context.Context, d pinnedDependency, embedded []byte) ([]byte, error) {
	return verifiedDependencyPayload(ctx, d, embedded, ownExe, downloadPinnedDependency)
}

func verifiedDependencyPayload(ctx context.Context, d pinnedDependency, embedded []byte, executable string, download dependencyDownload) ([]byte, error) {
	verify := func(data []byte) ([]byte, error) {
		if len(data) == 0 || int64(len(data)) > d.maxBytes || hash(data) != d.sha256 {
			return nil, fmt.Errorf("Не совпала контрольная сумма SHA-256 для %s. Нужен ZIP строго указанной версии с GitHub.", d.name)
		}
		return data, nil
	}
	if len(embedded) != 0 {
		return verify(embedded)
	}
	if filepath.IsAbs(executable) {
		p := filepath.Join(filepath.Dir(executable), "dependencies", d.file)
		b, exists, err := readManualDependency(p, d.maxBytes)
		if exists {
			if err != nil {
				return nil, fmt.Errorf("Не удалось прочитать dependencies\\%s: %w", d.file, err)
			}
			return verify(b)
		}
	}
	b, err := download(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("Не удалось скачать %s: %v. Скачайте официальный ZIP %s и положите его в папку dependencies рядом с XProxy.exe.", d.name, err, d.origin)
	}
	return verify(b)
}

func readManualDependency(path string, max int64) (data []byte, exists bool, err error) {
	if info, e := os.Lstat(path); os.IsNotExist(e) {
		return nil, false, nil
	} else if e != nil {
		return nil, true, e
	} else if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("ожидался обычный файл ZIP")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, true, e
	}
	defer f.Close()
	data, e = io.ReadAll(io.LimitReader(f, max+1))
	return data, true, e
}

func allowedDependencyURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Fragment != "" {
		return false
	}
	switch u.Host {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	return false
}

func downloadPinnedDependency(ctx context.Context, d pinnedDependency) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.origin, nil)
	if err != nil || !allowedDependencyURL(req.URL) || req.URL.Host != "github.com" {
		return nil, fmt.Errorf("некорректный адрес официального пакета")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 75 * time.Second, Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || !allowedDependencyURL(req.URL) {
			return fmt.Errorf("недопустимое перенаправление пакета")
		}
		return nil
	}}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub недоступен")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > d.maxBytes {
		return nil, fmt.Errorf("неожиданный ответ GitHub: HTTP %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, d.maxBytes+1))
}
