//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type pinnedDependency struct {
	name, file, origin, sha256 string
	maxBytes                   int64
}

var dependencies = struct{ core, filter pinnedDependency }{
	core:   pinnedDependency{"Xray-core", "Xray-windows-64.zip", "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip", "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d", 24 << 20},
	filter: pinnedDependency{"ProxiFyre", "ProxiFyre-v2.11.0-x64.zip", "https://github.com/wiresock/proxifyre/releases/download/v2.11.0/ProxiFyre-v2.11.0-x64.zip", "bfa21ffb13a5bf6af9c304d276988b5df0e31ec6f829c87512c4eb88330c7150", 8 << 20},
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
	var manualErr error
	if filepath.IsAbs(executable) {
		p := filepath.Join(filepath.Dir(executable), "dependencies", d.file)
		b, exists, err := readManualDependency(p, d.maxBytes)
		if exists {
			if err == nil {
				b, err = verify(b)
				if err == nil {
					return b, nil
				}
			}
			// Don't echo the user's absolute Desktop or OneDrive path.
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			manualErr = fmt.Errorf("Соседний ZIP dependencies\\%s не использован: %w", d.file, err)
		}
	}
	// A damaged or unavailable manual copy must not block a verified
	// official download. Neither source can bypass the same pinned checks.
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(manualErr, err)
	}
	b, downloadErr := download(ctx, d)
	if downloadErr == nil {
		b, downloadErr = verify(b)
		if downloadErr == nil {
			return b, nil
		}
	}
	if err := ctx.Err(); err != nil {
		downloadErr = err
	}
	onlineErr := fmt.Errorf("Не удалось получить проверенный %s с GitHub (%s): %w", d.name, d.origin, downloadErr)
	if manualErr != nil {
		return nil, fmt.Errorf("%w; %w", manualErr, onlineErr)
	}
	return nil, fmt.Errorf("%w. Для установки без загрузки положите официальный ZIP %s в папку dependencies рядом с XProxy.exe.", onlineErr, d.file)
}

func manualDependencyOfflineAttributes(a uint32) bool {
	const offline = 0x00001000            // FILE_ATTRIBUTE_OFFLINE
	const recallOnDataAccess = 0x00400000 // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
	return a&(offline|recallOnDataAccess) != 0
}

func readManualDependency(path string, max int64) (data []byte, exists bool, err error) {
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil, false, nil
	}
	if e != nil {
		return nil, true, e
	}
	if native, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && manualDependencyOfflineAttributes(native.FileAttributes) {
		return nil, true, fmt.Errorf("содержимое файла не полностью доступно на этом компьютере")
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("ожидался обычный файл ZIP")
	}
	if info.Size() <= 0 || info.Size() > max {
		return nil, true, fmt.Errorf("размер файла не соответствует допустимому архиву")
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
	if d == dependencies.core || d == dependencies.filter {
		return downloadPinnedOnce(ctx, d)
	}
	return retryPackage(ctx, func() ([]byte, error) { return downloadPinnedOnce(ctx, d) })
}
func retryPackage(ctx context.Context, get func() ([]byte, error)) ([]byte, error) {
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := get()
		if err == nil || i == 2 {
			return data, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second << i):
		}
	}
}
func downloadPinnedOnce(ctx context.Context, d pinnedDependency) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.origin, nil)
	if err != nil || !allowedDependencyURL(req.URL) || req.URL.Host != "github.com" {
		return nil, fmt.Errorf("некорректный адрес официального пакета")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 45 * time.Second
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Minute, Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || !allowedDependencyURL(req.URL) {
			return fmt.Errorf("недопустимое перенаправление пакета")
		}
		return nil
	}}
	if d == dependencies.core || d == dependencies.filter {
		size := int64(16697596)
		if d == dependencies.filter {
			size = 1906765
		}
		return transferComponent(packageContext(ctx, "sha256:"+d.sha256), client, d.origin, size)
	}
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
