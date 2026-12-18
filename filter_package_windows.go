//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const idPrepareFilterPackage = 262

// Store an intact archive, separate from runtime components. Nothing in the
// installer, service or network path consumes this directory.
func cacheVerifiedFilterPackage(root string, u componentUpdate, b []byte) (string, error) {
	if !validFilterZipMetadata(u) {
		return "", fmt.Errorf("не подтверждён источник пакета ProxiFyre")
	}
	sum, _ := u.Package.sha256()
	if int64(len(b)) != u.Package.Size || sha256.Sum256(b) != sum {
		return "", fmt.Errorf("контрольная сумма пакета изменилась")
	}
	dir := filepath.Join(root, "filter-packages")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return "", fmt.Errorf("не удалось создать папку проверенных пакетов")
	}
	if !nonReparse(dir, true) {
		return "", fmt.Errorf("папка пакетов имеет недопустимый тип")
	}
	name := "ProxiFyre-v" + u.Latest + "-x64-" + hex.EncodeToString(sum[:]) + ".zip"
	dst := filepath.Join(dir, name)
	if _, e := os.Lstat(dst); e == nil {
		if !nonReparse(dst, false) {
			return "", fmt.Errorf("путь проверенного пакета имеет недопустимый тип")
		}
		f, e := os.Open(dst)
		if e != nil {
			return "", fmt.Errorf("не удалось прочитать предыдущую загрузку ProxiFyre")
		}
		old, e := io.ReadAll(io.LimitReader(f, u.Package.Size+1))
		_ = f.Close()
		if e != nil || int64(len(old)) != u.Package.Size || sha256.Sum256(old) != sum {
			return "", fmt.Errorf("пакет в папке не прошёл повторную проверку; файл оставлен без изменений")
		}
		return dst, nil
	} else if !os.IsNotExist(e) {
		return "", fmt.Errorf("не удалось проверить путь пакета ProxiFyre")
	}
	if e := atomicWrite(dst, b); e != nil {
		return "", fmt.Errorf("не удалось сохранить проверенный архив ProxiFyre")
	}
	return dst, nil
}

func prepareProxiFyrePackage() {
	if locked || busy {
		return
	}
	if message("Скачать официальный архив ProxiFyre Windows x64 и проверить его SHA-256?\n\nЭто только подготовка: приложение не запускает установку и не прерывает подключение.", 0x124) != 6 {
		return
	}
	if locked || busy {
		return
	}
	task(func() taskResult {
		root, e := trustedComponentRoot()
		if e != nil {
			return taskResult{err: e}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		u, e := officialFilterZip(ctx, githubComponentClient(false), filterVersionForUpdate())
		if e != nil {
			return taskResult{err: fmt.Errorf("Пакет ProxiFyre не подготовлен: %w", e)}
		}
		if !u.Found {
			return taskResult{msg: "У ProxiFyre нет более нового стабильного пакета."}
		}
		b, e := fetchVerifiedFilterZip(ctx, githubComponentClient(true), u)
		if e != nil {
			return taskResult{err: fmt.Errorf("Пакет ProxiFyre не подготовлен: %w", e)}
		}
		if _, e = cacheVerifiedFilterPackage(root, u, b); e != nil {
			return taskResult{err: e}
		}
		return taskResult{msg: "Архив ProxiFyre " + u.Latest + " для Windows x64 проверен и сохранён в папке пакетов XProxy. Служба и подключение не изменены."}
	})
}
