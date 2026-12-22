package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func portableNeedsUpdate(version string) bool {
	old, ok := parseReleaseVersion(version)
	want, valid := parseReleaseVersion(embeddedFilterVersion)
	return ok && valid && want.newerThan(old)
}

// Rebuild only the pinned base package. Do not touch the user's selected update.
func portableCore(ctx context.Context) error {
	dir := filepath.Dir(coreExe())
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return ensureXrayContext(ctx)
	}
	if !nonReparse(dir, true) {
		return fmt.Errorf("Не подтверждён каталог Xray")
	}
	for _, leaf := range coreComponentFiles {
		path := filepath.Join(dir, leaf)
		pin := appFullUninstallCorePins[leaf]
		st, err := os.Lstat(path)
		if err == nil {
			if !nonReparse(path, false) {
				return fmt.Errorf("Не подтверждён файл %s", leaf)
			}
			if uint64(st.Size()) == pin.size {
				b, e := os.ReadFile(path)
				if e != nil {
					return e
				}
				if hash(b) == pin.sha {
					continue
				}
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		archive, err := dependencyPayload(ctx, dependencies.core, xrayArchive)
		if err != nil {
			return err
		}
		previous := dir + "-previous-" + id()
		if err := os.Rename(dir, previous); err != nil {
			return fmt.Errorf("Не удалось сохранить прежний Xray: %w", err)
		}
		if err := prepareBaseCore(ctx, archive); err != nil {
			if restore := os.Rename(previous, dir); restore != nil {
				return fmt.Errorf("%v. Прежняя папка сохранена: %v", err, restore)
			}
			return err
		}
		return nil
	}
	return nil
}

func portableSetup() error {
	if err := requireRuntimeWorkspace(); err != nil {
		return err
	}
	if hasJournal() || hasBrowserProxyJournal() || anyFilterComponentUpdatePending() {
		return fmt.Errorf("Сначала завершите восстановление XProxy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	if err := portableCore(ctx); err != nil {
		return fmt.Errorf("Xray: %w", err)
	}
	c, err := readFilterCheck()
	if err != nil {
		return err
	}
	root, err := managedFilterRoot()
	if err != nil {
		return err
	}
	if c.filterPresent && !ownsBootstrapFilter(root, c.filter) {
		return fmt.Errorf("Обнаружена отдельная служба ProxiFyre. Она сохранена без изменений. Проверьте раздел компонентов")
	}
	if len(c.disabledNames()) != 0 {
		return fmt.Errorf("Системный компонент отключён. Нажмите «Подключить» для подтверждения включения")
	}
	if !c.filterPresent {
		if err := installFilter(); err != nil {
			return err
		}
	} else {
		if c.filter.State != "Stopped" || c.filter.StartMode != "Manual" {
			return fmt.Errorf("Служба ProxiFyre занята или имеет другой режим запуска. Файлы сохранены")
		}
		repair, err := filterConnectRepairPlan(c)
		if err != nil {
			return err
		}
		if err := ensureFilterRequirements(); err != nil {
			return err
		}
		v, _ := managedFilterVersionForUpdate(c.filter)
		if repair || portableNeedsUpdate(v) {
			if err := repairManagedFilterBootstrap(ctx, c.filter); err != nil {
				return err
			}
		}
	}
	c, err = readFilterCheck()
	if err != nil {
		return err
	}
	if !c.filterPresent || !c.driverPresent || c.filterImageProblem != nil || !ownsBootstrapFilter(root, c.filter) {
		return fmt.Errorf("Не подтверждена готовность службы ProxiFyre и драйвера")
	}
	v, _ := managedFilterVersionForUpdate(c.filter)
	if v == "" || portableNeedsUpdate(v) {
		return fmt.Errorf("Не удалось подтвердить версию штатного ProxiFyre. Неизвестные файлы сохранены")
	}
	return nil
}
