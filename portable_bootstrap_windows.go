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
	if err := requireRuntimeWorkspace(); err != nil {
		return err
	}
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

// Preserve an existing selection even if the pinned fallback needed repair.
func firstCoreUpgrade(sites SiteRules) string {
	if appLocalManualRelease {
		return ""
	}
	root, err := trustedComponentRoot()
	if err != nil {
		return ""
	}
	snap, err := readComponentCoreSelection(root)
	if err != nil || snap.present {
		return ""
	}
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Minute)
	defer stop()
	offer := getComponentUpdate(ctx, githubComponentClient(false), xrayRepo, embeddedXrayVersion)
	const fallback = " Используется базовый Xray. Повторите проверку обновлений компонентов позже."
	if offer.Issue != "" {
		return fallback
	}
	if !offer.Found {
		return ""
	}
	if !verifiedComponentCoreOffer(offer) {
		return fallback
	}
	candidate, err := prepareComponentCore(ctx, offer, sites)
	if err != nil || candidate == nil {
		return fallback
	}
	defer candidate.Discard()
	if candidate.previous.present || candidate.Activate() != nil || candidate.Commit() != nil {
		return fallback
	}
	return " Установлен Xray " + offer.Latest + "."
}

// The caller has completed all session and filter journal recovery. Merely
// opening the local GUI must not install a driver, fetch a ZIP or discover
// another release. Previously enabled autoconnect is an actual connection:
// only application rules require the managed network filter.
func localPortableLaunchAfterRecovery(auto, needProgramFilter bool, prepareFilter func() error, connect func() taskResult) taskResult {
	if !auto {
		return taskResult{msg: "Настройки готовы. Недостающие проверенные компоненты будут подготовлены при подключении."}
	}
	if needProgramFilter {
		if err := prepareFilter(); err != nil {
			return taskResult{err: fmt.Errorf("Подготовка компонентов: %w", err)}
		}
	}
	return connect()
}

func portableSetup(notice *string) error {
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
	firstFilter := !c.filterPresent
	if firstFilter {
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
	if !appLocalManualRelease && firstFilter && v == embeddedFilterVersion {
		offer, check := officialFilterZip(ctx, githubComponentClient(false), v)
		if check != nil || offer.Found {
			*notice = " Используется базовый ProxiFyre. Повторите проверку компонентов позже."
		}
		if check == nil && validFilterZipMetadata(offer) {
			tx, stageErr := stageFilterComponentUpdateContext(ctx, offer)
			if stageErr == nil && tx != nil {
				defer tx.discard()
				applyErr := tx.activate()
				if applyErr == nil {
					applyErr = tx.commit()
				}
				if applyErr == nil {
					*notice = " Установлен ProxiFyre " + offer.Latest + "."
				}
				if applyErr != nil {
					if recovery := tx.rollback(); recovery != nil {
						return fmt.Errorf("ProxiFyre: %v, восстановление: %w", applyErr, recovery)
					}
				}
			}
		}
	}
	if v == "" || portableNeedsUpdate(v) {
		return fmt.Errorf("Не удалось подтвердить версию штатного ProxiFyre. Неизвестные файлы сохранены")
	}
	return nil
}
