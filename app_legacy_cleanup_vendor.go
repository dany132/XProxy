package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const appLegacyProxiLabel = "Официальный ProxiFyre"
const appLegacyNDISLabel = "Windows Packet Filter (NDISRD)"

type legacyProxiMode uint8

const (
	legacyProxiBundleMode legacyProxiMode = iota + 1
	legacyProxiMSIMode
)

// Both the vendor bundle and the standalone x64 MSI are documented installation
// paths. The official Burn sets Visible=no on its child MSI; some Windows
// versions expose only the Burn listing. This classifies an exact ARP row,
// not ownership. The caller must independently verify the pinned product
// ID, package, machine context, cache and live engine before uninstalling.
func legacyProxiRegistration(p externalFilterPackage, entries []externalFilterRegistration, basename func(string) string) legacyProxiMode {
	if p.registrationMatches(entries, basename) {
		return legacyProxiBundleMode
	}
	if len(entries) != 1 {
		return 0
	}
	r := entries[0]
	if r.View != "native" || r.Name != "ProxiFyre" || r.Manufacturer != "NT KERNEL" ||
		!externalFilterVersionMatches(r.Version, p.version) {
		return 0
	}
	if strings.EqualFold(r.Key, p.bundle) && r.MSI == 0 &&
		externalFilterVersionMatches(r.BundleVersion, p.version) && len(r.UpgradeCodes) == 1 &&
		strings.EqualFold(r.UpgradeCodes[0], externalFilterBundleUpgradeCode) &&
		strings.EqualFold(r.Provider, p.bundle) && basename(r.CachePath) == p.filename() {
		return legacyProxiBundleMode
	}
	if strings.EqualFold(r.Key, p.product) &&
		r.MSI == 1 && r.BundleVersion == "" && len(r.UpgradeCodes) == 0 && r.Provider == "" && r.CachePath == "" {
		return legacyProxiMSIMode
	}
	return 0
}

// Versions 2.10.1/2.11 specifically preserve these choices across repair
// and upgrade. Startup type does not identify a foreign installer.
func legacyProxiStartMatches(start, delayed uint32) bool {
	return start == 2 && delayed <= 1 || (start == 3 || start == 4) && delayed == 0
}

// Let the pinned vendor uninstall stop its own service. Never terminate
// another console process by name, or proceed from a transitioning SCM state.
func legacyProxiProcessesMatch(servicePID uint32, enginePIDs []uint32) bool {
	if servicePID == 0 {
		return len(enginePIDs) == 0
	}
	return len(enginePIDs) == 1 && enginePIDs[0] == servicePID
}

var errLegacyCleanupComponentsRemaining = errors.New("Очистка подтверждённых компонентов не завершена")

type appLegacyVendorObservation struct {
	key, reason      string
	proof            any
	absent, eligible bool
}

type appLegacyVendorOperations struct {
	guard         func() error
	proxi, driver func() (appLegacyVendorObservation, error)
	sameProxi     func(appLegacyVendorObservation, appLegacyVendorObservation) bool
	sameDriver    func(appLegacyVendorObservation, appLegacyVendorObservation) bool
	removeProxi   func(context.Context, string) (bool, []string, error)
	removeDriver  func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error)
}

type appLegacyCleanupVendorPlanState struct {
	Remove, Retain []string
	proxi, driver  appLegacyVendorObservation
}

type appLegacyCleanupVendorOutcome struct {
	Removed, Retained []string
	Reboot, Partial   bool
}

func appLegacyObserve(label string, probe func() (appLegacyVendorObservation, error)) appLegacyVendorObservation {
	v, err := probe()
	if err != nil {
		return appLegacyVendorObservation{reason: label + ": Windows не подтвердила состояние; оставлено."}
	}
	if !v.absent && !v.eligible && v.reason == "" {
		v.reason = label + ": происхождение пакета или его безопасность не подтверждены; оставлено."
	}
	if v.eligible && (v.key == "" || v.absent) {
		return appLegacyVendorObservation{reason: label + ": получены противоречивые сведения об установке; оставлено."}
	}
	return v
}

func appLegacyVendorPlanWith(ops appLegacyVendorOperations) (appLegacyCleanupVendorPlanState, error) {
	p := appLegacyCleanupVendorPlanState{Retain: []string{"Microsoft Visual C++, .NET, системные библиотеки и сертификаты не удаляются."}}
	if ops.proxi == nil || ops.driver == nil {
		return p, errors.New("Проверки удаления компонентов недоступны")
	}
	p.proxi = appLegacyObserve(appLegacyProxiLabel, ops.proxi)
	p.driver = appLegacyObserve(appLegacyNDISLabel, ops.driver)
	if p.proxi.eligible {
		p.Remove = append(p.Remove, appLegacyProxiLabel)
	} else if !p.proxi.absent {
		p.Retain = append(p.Retain, p.proxi.reason)
	}
	switch {
	case p.driver.absent:
	case p.driver.key != "" && (p.proxi.eligible || p.proxi.absent):
		p.Remove = append(p.Remove, appLegacyNDISLabel+" — если повторная проверка не найдёт зависимостей")
	default:
		if p.driver.reason != "" {
			p.Retain = append(p.Retain, p.driver.reason)
		}
		if !p.proxi.absent && !p.proxi.eligible {
			p.Retain = append(p.Retain, appLegacyNDISLabel+": присутствие чужого ProxiFyre не исключено.")
		}
	}
	return p, nil
}

func appLegacyVendorExecuteWith(ctx context.Context, p appLegacyCleanupVendorPlanState, ops appLegacyVendorOperations) (appLegacyCleanupVendorOutcome, error) {
	var out appLegacyCleanupVendorOutcome
	// A key describes a known vendor package even when the approved
	// cleanup cannot remove it right now. An unknown/foreign package
	// still belongs in the report, not in the failure status.
	if ops.guard == nil || ops.proxi == nil || ops.driver == nil || ops.removeProxi == nil || ops.removeDriver == nil || ops.sameDriver == nil {
		return out, errors.New("Не подтверждён запуск проверок удаления")
	}
	if err := ops.guard(); err != nil {
		return out, err
	}
	proxi := appLegacyObserve(appLegacyProxiLabel, ops.proxi)
	if !p.proxi.absent && !p.proxi.eligible && proxi.absent {
		out.Retained = append(out.Retained, appLegacyNDISLabel+": при построении плана принадлежность ProxiFyre была неизвестна; повторите проверку.")
		out.Partial = p.driver.key != ""
		return out, nil
	}
	switch {
	case p.proxi.eligible && proxi.eligible && proxi.key == p.proxi.key && (ops.sameProxi == nil || ops.sameProxi(p.proxi, proxi)):
		reboot, notes, err := ops.removeProxi(ctx, proxi.key)
		out.Retained = append(out.Retained, notes...)
		out.Reboot = reboot
		if err != nil || reboot {
			out.Partial = true
			out.Retained = append(out.Retained, appLegacyNDISLabel+": ProxiFyre ещё не подтверждён как удалённый.")
			return out, err
		}
		if current := appLegacyObserve(appLegacyProxiLabel, ops.proxi); !current.absent {
			out.Partial = true
			out.Retained = append(out.Retained, appLegacyNDISLabel+": ProxiFyre ещё зарегистрирован или его остатки неоднозначны.")
			return out, errors.New("Официальный установщик завершился, но удаление ProxiFyre не подтверждено")
		}
		out.Removed = append(out.Removed, appLegacyProxiLabel)
	case proxi.absent:
	default:
		if proxi.reason == "" {
			proxi.reason = appLegacyProxiLabel + ": состав установки изменился после проверки; оставлено."
		}
		out.Retained = append(out.Retained, proxi.reason, appLegacyNDISLabel+": не подтверждено отсутствие другого ProxiFyre.")
		out.Partial = p.proxi.key != "" || proxi.key != "" || p.driver.key != ""
		return out, nil
	}
	if err := ops.guard(); err != nil {
		return out, err
	}
	driver := appLegacyObserve(appLegacyNDISLabel, ops.driver)
	if driver.absent {
		return out, nil
	}
	if !driver.eligible || driver.key == "" || !ops.sameDriver(p.driver, driver) {
		if driver.reason == "" {
			driver.reason = appLegacyNDISLabel + ": пакет изменился после проверки или ещё используется; оставлено."
		}
		out.Retained = append(out.Retained, driver.reason)
		out.Partial = p.driver.key != "" || driver.key != ""
		return out, nil
	}
	removed, reboot, notes, err := ops.removeDriver(ctx, driver)
	out.Retained = append(out.Retained, notes...)
	out.Reboot = reboot
	if err != nil || reboot || !removed {
		out.Partial = true
		return out, err
	}
	if current := appLegacyObserve(appLegacyNDISLabel, ops.driver); !current.absent {
		out.Partial = true
		return out, fmt.Errorf("%s: удаление не подтверждено, остатки сохранены", appLegacyNDISLabel)
	}
	out.Removed = append(out.Removed, appLegacyNDISLabel)
	return out, nil
}

type appLegacyVendorPrepareOperations struct {
	proxi  func(context.Context, string) (func(context.Context, string) (bool, []string, error), func(), error)
	driver func(context.Context, appLegacyVendorObservation) (func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error), func(), error)
}

// Prepare only on the explicit apply path, under the cleanup's authenticated
// stage and idle/SID guard. No vendor mutation runs here. Once this returns,
// it is too late to use the network: owned cleanup may disable connectivity.
func appLegacyVendorPrepareWith(ctx context.Context, p appLegacyCleanupVendorPlanState, ops appLegacyVendorOperations,
	stage appLegacyVendorPrepareOperations,
) (run func() (appLegacyCleanupVendorOutcome, error), finish func(), _ error) {
	if ops.guard == nil {
		return nil, nil, errors.New("Не подтверждена безопасная подготовка удаления")
	}
	if err := ops.guard(); err != nil {
		return nil, nil, err
	}
	var cleanups []func()
	closed, used, ready := false, false, false
	closeStages := func() {
		if closed {
			return
		}
		closed = true
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	defer func() {
		if !ready {
			closeStages()
		}
	}()
	// Deliberately never carry a late-download fallback into execution.
	ops.removeProxi = func(context.Context, string) (bool, []string, error) {
		return false, nil, errors.New("Пакет ProxiFyre не был подготовлен до очистки")
	}
	ops.removeDriver = func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error) {
		return false, false, nil, errors.New("Пакет NDISRD не был подготовлен до очистки")
	}
	if p.proxi.eligible {
		if stage.proxi == nil {
			return nil, nil, errors.New("Нет безопасной подготовки пакета ProxiFyre; очистка не началась")
		}
		apply, close, err := stage.proxi(ctx, p.proxi.key)
		if close != nil {
			cleanups = append(cleanups, close)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("Пакет ProxiFyre не подготовлен. Очистка не началась: %w", err)
		}
		if apply == nil {
			return nil, nil, errors.New("Нет подготовленного удаления ProxiFyre; очистка не началась")
		}
		ops.removeProxi = apply
	}
	if p.driver.key != "" && (p.proxi.eligible || p.proxi.absent) {
		if stage.driver == nil {
			return nil, nil, errors.New("Нет безопасной подготовки NDISRD; очистка не началась")
		}
		apply, close, err := stage.driver(ctx, p.driver)
		if close != nil {
			cleanups = append(cleanups, close)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("Пакет Windows Packet Filter не подготовлен. Очистка не началась: %w", err)
		}
		if apply == nil {
			return nil, nil, errors.New("Нет подготовленного удаления NDISRD; очистка не началась")
		}
		ops.removeDriver = apply
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("Подготовка не завершена. Очистка не началась: %w", err)
	}
	if err := ops.guard(); err != nil {
		return nil, nil, err
	}
	ready = true
	return func() (appLegacyCleanupVendorOutcome, error) {
		if closed || used {
			return appLegacyCleanupVendorOutcome{}, errors.New("Подготовленный запуск очистки закрыт или уже использован")
		}
		used = true
		// The preparation deadline is only for staging. The following
		// strictly local operations must not redownload any package.
		return appLegacyVendorExecuteWith(context.Background(), p, ops)
	}, closeStages, nil
}
