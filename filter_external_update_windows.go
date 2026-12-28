//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const externalFilterControlName = "external-proxifyre-update"
const externalFilterJournalName = "transaction.json"

var externalFilterConfigNames = [...]string{"app-config.json", "app-config.json.bak"}

type externalFilterFacts struct {
	Entries                                          []externalFilterRegistration
	Account, DisplayName, DriverImage, DriverVersion string
	Dependencies                                     []string
	VC                                               []string
	Net, Start, Kind, Delayed                        uint32
	UCRT, ProxiFyreGUI, Installer, EngineProcess     bool
}

type externalFilterStatus struct {
	facts           externalFilterFacts
	service, driver service
	hasService      bool
}

type externalFilterBaseline struct {
	Driver        service
	DriverImage   string
	DriverVersion string
	VC            []string
	Net           uint32
}

func (s externalFilterStatus) baseline() externalFilterBaseline {
	return externalFilterBaseline{Driver: s.driver, DriverImage: s.facts.DriverImage, DriverVersion: s.facts.DriverVersion, VC: s.facts.VC, Net: s.facts.Net}
}

type externalFilterSavedConfig struct {
	Present bool   `json:"present"`
	Digest  string `json:"sha256,omitempty"`
}

type externalFilterRecord struct {
	Token    string                       `json:"token"`
	Phase    externalFilterPhase          `json:"phase"`
	Baseline externalFilterBaseline       `json:"baseline"`
	Config   [2]externalFilterSavedConfig `json:"config"`
}

type externalFilterComponentUpdate struct {
	desktopShortcut                    vendorDesktopShortcut
	root, dir, sys, token              string
	baseline                           externalFilterBaseline
	mutated, rebootRequired, finalized bool
}

func externalFilterJournal(root string) string {
	return filepath.Join(root, externalFilterControlName, externalFilterJournalName)
}

func externalFilterSystemDir() (string, error) {
	out := make([]uint16, 260)
	n, _, e := kernel.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)))
	if n == 0 || n >= uintptr(len(out)) {
		return "", fmt.Errorf("не найден системный каталог Windows: %w", e)
	}
	s := syscall.UTF16ToString(out)
	if !filepath.IsAbs(s) || !nonReparse(s, true) {
		return "", fmt.Errorf("не подтверждён системный каталог Windows")
	}
	return s, nil
}

func newExternalFilterUpdate() (*externalFilterComponentUpdate, error) {
	root, err := managedFilterRoot()
	if err != nil {
		return nil, err
	}
	sys, err := externalFilterSystemDir()
	if err != nil {
		return nil, err
	}
	return &externalFilterComponentUpdate{root: root, dir: filepath.Join(filepath.Dir(root), "ProxiFyre"), sys: sys}, nil
}

// Fixed read-only inventory. Never execute a registry-provided command or use
// a registry path to open a package. Do not query Win32_Product (which repairs).
const externalFilterInventory = `
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$h = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$arf = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$entries = @()
foreach ($v in 'native','x86') {
  $key = $arf
  if ($v -eq 'x86') { $key = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' }
  $arp = $h.OpenSubKey($key)
  if (!$arp) { continue }
  foreach ($id in $arp.GetSubKeyNames()) {
    $z = $arp.OpenSubKey($id)
    if (!$z) { continue }
    try {
      $n = [string]$z.GetValue('DisplayName')
      if ($n -ine 'ProxiFyre' -and $id -notin @('{664A1363-A48B-4184-8E66-C0819EA5EDD1}','{7FFC2115-1AE3-5C04-AB19-9562FADFE28F}','{4D8D46EE-71F4-4DD9-BB91-9CDAA5E397BB}','{286F3844-BB37-5EC8-BABE-3F2E4E0AD8A4}')) { continue }
      $codes = $z.GetValue('BundleUpgradeCode')
      $entries += @{ Key=$id; View=$v; Name=$n; Manufacturer=[string]$z.GetValue('Publisher'); Version=[string]$z.GetValue('DisplayVersion')
        BundleVersion=[string]$z.GetValue('BundleVersion'); CachePath=[string]$z.GetValue('BundleCachePath'); Provider=[string]$z.GetValue('BundleProviderKey')
        MSI=[int]$z.GetValue('WindowsInstaller'); UpgradeCodes=@($codes | Where-Object { $_ -is [string] }) }
    } finally { $z.Dispose() }
  }
  $arp.Dispose()
}
$svc = $h.OpenSubKey('SYSTEM\CurrentControlSet\Services\ProxiFyreService')
$nd = $h.OpenSubKey('SYSTEM\CurrentControlSet\Services\NDISRD')
$dotnet = $h.OpenSubKey('SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full')
$sys=[Environment]::SystemDirectory
function filev([string]$p) {
   $f = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
   if (!$f -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return '' }
   $i=$f.VersionInfo
   return ('{0}.{1}.{2}.{3}' -f $i.FileMajorPart,$i.FileMinorPart,$i.FileBuildPart,$i.FilePrivatePart)
}
$driversPath = Join-Path $sys 'drivers\ndisrd.sys'
$r = @{ Entries=$entries; Account=''; DisplayName=''; Dependencies=@(); Start=0; Kind=0; Delayed=0; DriverImage=''; Net=0
  DriverVersion=(filev $driversPath); VC=@()
  UCRT=[bool](filev (Join-Path $sys 'ucrtbase.dll'))
  ProxiFyreGUI=[bool](Get-Process -Name 'ProxiFyreUI' -ErrorAction SilentlyContinue)
  EngineProcess=[bool](Get-Process -Name 'ProxiFyre' -ErrorAction SilentlyContinue)
  Installer=[bool](Get-Process -Name 'ProxiFyre-2.10.1-win-x64-setup','ProxiFyre-2.11.0-win-x64-setup' -ErrorAction SilentlyContinue) }
if ($svc) {
  $r.Account=[string]$svc.GetValue('ObjectName')
  $r.DisplayName=[string]$svc.GetValue('DisplayName')
  $r.Dependencies=@($svc.GetValue('DependOnService') | Where-Object { $_ -is [string] })
  $r.Start=[uint32]$svc.GetValue('Start')
  $r.Kind=[uint32]$svc.GetValue('Type')
  $r.Delayed=[uint32]$svc.GetValue('DelayedAutostart')
}
if ($nd) { $r.DriverImage=[string]$nd.GetValue('ImagePath','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
if ($dotnet) { $r.Net=[uint32]$dotnet.GetValue('Release') }
foreach ($f in 'msvcp140.dll','msvcp140_atomic_wait.dll','vcruntime140.dll','vcruntime140_1.dll') { $r.VC+= @(filev (Join-Path $sys $f)) }
ConvertTo-Json -InputObject $r -Depth 6 -Compress
`

func (u *externalFilterComponentUpdate) inventory() (externalFilterStatus, error) {
	var s externalFilterStatus
	sysPowerShell := filepath.Join(u.sys, "WindowsPowerShell", "v1.0", "powershell.exe")
	if !nonReparse(sysPowerShell, false) {
		return s, fmt.Errorf("не подтверждён системный PowerShell")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	b, err := hidden(ctx, sysPowerShell, "-NoProfile", "-NonInteractive", "-Command", externalFilterInventory).Output()
	if err != nil || len(b) > 65536 || json.Unmarshal(b, &s.facts) != nil {
		return s, fmt.Errorf("не удалось подтвердить штатную установку ProxiFyre")
	}
	s.service, s.hasService, err = inspectService(svcName)
	return s, err
}

func (u *externalFilterComponentUpdate) status() (externalFilterStatus, error) {
	s, err := u.inventory()
	if err != nil {
		return s, err
	}
	return readExternalFilterDriverStatus(s)
}

func readExternalFilterDriverStatus(s externalFilterStatus) (externalFilterStatus, error) {
	var driverPresent bool
	var err error
	s.driver, driverPresent, err = inspectService(driverName)
	if err != nil || !driverPresent || s.driver.State != "Running" || s.driver.StartMode == "Disabled" || len(s.facts.DriverImage) == 0 {
		return s, fmt.Errorf("Windows Packet Filter не готов; XProxy не будет менять драйвер")
	}
	return s, nil
}

func extFilterWinVersion(value string) ([4]uint32, bool) {
	var parts [4]uint32
	n, err := fmt.Sscanf(value, "%d.%d.%d.%d", &parts[0], &parts[1], &parts[2], &parts[3])
	return parts, n == 4 && err == nil && value == fmt.Sprintf("%d.%d.%d.%d", parts[0], parts[1], parts[2], parts[3])
}

func externalFilterPrerequisiteIssue(f externalFilterFacts) string {
	issue, _ := externalFilterPrerequisiteResult(f)
	return issue
}

func externalFilterPrerequisiteResult(f externalFilterFacts) (string, diagUpdateResult) {
	driverVersion, ok := extFilterWinVersion(f.DriverVersion)
	if !ok {
		driverVersion = [4]uint32{}
	}
	if issue := filter211DriverIssue(driverVersion); issue != "" {
		return issue, diagUpdateDriverBlocked
	}
	if f.Net < 533320 {
		return "для автоматического обновления отдельной установки нужна .NET Framework 4.8.1", diagUpdateRuntimeBlocked
	}
	const vcIssue = "не найден полный комплект Microsoft Visual C++ x64 14.44.35211 или новее"
	if !f.UCRT || len(f.VC) != 4 {
		return vcIssue, diagUpdateRuntimeBlocked
	}
	for _, dll := range f.VC {
		v, ok := extFilterWinVersion(dll)
		if !ok || !filterVersionAtLeast(v, [4]uint32{14, 44, 35211, 0}) {
			return vcIssue, diagUpdateRuntimeBlocked
		}
	}
	return "", diagUpdateVerified
}

func (u *externalFilterComponentUpdate) msiProductState(id string) int32 {
	path := filepath.Join(u.sys, "msi.dll")
	if !nonReparse(path, false) {
		return -2 // Do not mistake an unavailable API for "not installed".
	}
	proc := syscall.NewLazyDLL(path).NewProc("MsiQueryProductStateW")
	if proc.Find() != nil {
		return -2
	}
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(utf(id))))
	return int32(uint32(r))
}

func (u *externalFilterComponentUpdate) classify(s externalFilterStatus) (externalFilterPackage, error) {
	if s.facts.ProxiFyreGUI || s.facts.Installer {
		return externalFilterPackage{}, fmt.Errorf("закройте окно ProxiFyre и его установщик")
	}
	if issue, reason := externalFilterPrerequisiteResult(s.facts); issue != "" {
		return externalFilterPackage{}, componentLifecycleProblem{message: issue, reason: reason}
	}
	if len(s.facts.Entries) == 0 && !s.hasService && !s.facts.EngineProcess &&
		u.msiProductState(externalFilterFrom.product) == -1 && u.msiProductState(externalFilterTo.product) == -1 {
		return externalFilterPackage{}, nil
	}
	exe := filepath.Join(u.dir, "ProxiFyre.exe")
	cfg, cfgErr := serviceConfig(s.service)
	if !s.hasService || s.service.StartMode != "Manual" ||
		!strings.EqualFold(s.service.PathName, "\""+exe+"\"") ||
		cfgErr != nil || !strings.EqualFold(cfg, filepath.Join(u.dir, "app-config.json")) ||
		s.facts.Start != 3 || s.facts.Delayed != 0 || s.facts.Kind != 16 ||
		s.facts.DisplayName != "ProxiFyre Service" || !strings.EqualFold(s.facts.Account, "LocalSystem") ||
		len(s.facts.Dependencies) != 1 || !strings.EqualFold(s.facts.Dependencies[0], driverName) ||
		!nonReparse(u.dir, true) || !nonReparse(exe, false) {
		return externalFilterPackage{}, fmt.Errorf("внешняя служба ProxiFyre не совпала со штатной установкой x64 Manual/LocalSystem")
	}
	version := readComponentFileVersion(exe)
	p, err := u.registeredInstallation(s)
	if err != nil {
		return p, err
	}
	// The separate read-only package identity must never loosen the
	// activation/rollback gate, which still checks the exact file version.
	if version != p.version {
		return externalFilterPackage{}, fmt.Errorf("не совпали версии либо регистрации MSI и установщика ProxiFyre")
	}
	return p, nil
}

// An opened vendor GUI, an inactive driver, or an unfinished installation
// transaction need not hide the identity already present on disk. They still
// block an automatic update through classify/observation.
func (u *externalFilterComponentUpdate) registeredInstallation(s externalFilterStatus) (externalFilterPackage, error) {
	exe := filepath.Join(u.dir, "ProxiFyre.exe")
	if !s.hasService || !strings.EqualFold(s.service.PathName, `"`+exe+`"`) ||
		!nonReparse(u.dir, true) || !nonReparse(exe, false) {
		return externalFilterPackage{}, fmt.Errorf("не подтверждён путь службы ProxiFyre")
	}
	b, err := appUpdateReadLocal(exe, maxFilterMemberBytes)
	if err != nil {
		return externalFilterPackage{}, fmt.Errorf("не удалось подтвердить исполняемый файл ProxiFyre")
	}
	if p, ok := matchExternalFilterInstallation(filterFingerprintBytes(b), s.facts.Entries, filepath.Base, u.msiProductState); ok {
		return p, nil
	}

	// WiX marks its child MSI hidden. Some supported Windows systems
	// enumerate only the Burn row in ARP, even though Windows Installer
	// maintains the exact native machine product. Do not equate that row
	// with proof; use native component, package, service and file checks.
	if p, ok := matchExternalFilterHiddenChild(filterFingerprintBytes(b), s.facts.Entries, filepath.Base, func(p externalFilterPackage) bool {
		return u.proveHiddenMSIChild(s, p, exe)
	}); ok {
		return p, nil
	}

	return externalFilterPackage{}, fmt.Errorf("не совпали версии либо регистрации MSI и установщика ProxiFyre")
}

func (u *externalFilterComponentUpdate) proveHiddenMSIChild(s externalFilterStatus, p externalFilterPackage, exe string) bool {
	f, err := fullFilterInspectSCM()
	if err != nil || f == nil || f.Kind != 0x10 || f.Dependents ||
		f.Display != "ProxiFyre Service" || f.Description != "Routes selected Windows applications through configured SOCKS5 proxies." ||
		!strings.EqualFold(f.Account, "LocalSystem") || !strings.EqualFold(f.Dependency, driverName) ||
		!strings.EqualFold(f.Image, s.service.PathName) ||
		!strings.EqualFold(f.Image, "\""+exe+"\"") {
		return false
	}
	msi, err := appSpecialNDISMsiDLL(u.sys)
	if err != nil {
		return false
	}
	for _, possible := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		machine, perUser, err := legacyProxiMSIScope(msi, possible.product)
		if err != nil || perUser || machine != (possible == p) {
			return false
		}
	}
	alternate, err := legacyProxiAlternateMSI(msi, p.product)
	if err != nil || alternate {
		return false
	}
	proof, err := legacyProxiMSIProof(msi, u.sys, legacyProxiPackageFile{p: p, mode: legacyProxiBundleMode})
	return err == nil && strings.EqualFold(proof.resultExe, exe) &&
		legacyProxiInstalledExe(exe, p.engineDigest) == nil
}

// The version shown in the overview and permission to update are distinct.
// For an exact registered bundle use its pinned version, not a guessed value
// from a resource string. An offer still requires the same strict installer
// conditions that are rechecked again immediately before activation.
func readExternalFilterOverview(svc service) (version string, blocker error) {
	u, err := newExternalFilterUpdate()
	if err != nil {
		return "", err
	}
	s, err := u.inventory()
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(s.service.PathName, svc.PathName) {
		return "", fmt.Errorf("путь службы ProxiFyre изменился во время проверки")
	}
	p, err := u.registeredInstallation(s)
	if err != nil {
		return "", err
	}
	if p != externalFilterFrom || externalFilterComponentUpdatePending() || filterComponentUpdatePending() {
		return p.version, nil
	}
	s, err = readExternalFilterDriverStatus(s)
	if err != nil {
		return p.version, componentLifecycleProblem{message: err.Error(), reason: diagUpdateDriverBlocked}
	}
	checked, err := u.classify(s)
	if err == nil && checked != externalFilterFrom {
		err = fmt.Errorf("не удалось подтвердить исходную версию ProxiFyre")
	}
	return p.version, err
}

func (u *externalFilterComponentUpdate) observation(stopped bool) (externalFilterPackage, externalFilterStatus, error) {
	s, err := u.status()
	if err != nil {
		return externalFilterPackage{}, s, err
	}
	if u.baseline.DriverImage != "" && !reflect.DeepEqual(s.baseline(), u.baseline) {
		return externalFilterPackage{}, s, fmt.Errorf("драйвер или общие зависимости изменились; автоматическое продолжение отменено")
	}
	p, err := u.classify(s)
	if err != nil {
		return p, s, err
	}
	if stopped && (s.facts.EngineProcess || s.hasService && s.service.State != "Stopped") {
		return p, s, fmt.Errorf("ProxiFyre не остановлен полностью")
	}
	return p, s, nil
}

func externalFilterBundleEligible() bool {
	if externalFilterComponentUpdatePending() || filterComponentUpdatePending() {
		return false
	}
	u, err := newExternalFilterUpdate()
	if err != nil {
		return false
	}
	p, _, err := u.observation(false)
	return err == nil && p == externalFilterFrom
}

func externalFilterComponentUpdatePending() bool {
	_, err := os.Lstat(externalFilterJournal(protectedDir()))
	return !os.IsNotExist(err)
}

func (u *externalFilterComponentUpdate) control() string {
	return filepath.Join(u.root, externalFilterControlName)
}
func (u *externalFilterComponentUpdate) stage() string {
	return filepath.Join(u.control(), "stage-"+u.token)
}

func (u *externalFilterComponentUpdate) secure(create bool) error {
	if !filterComponentToken.MatchString(u.token) {
		return fmt.Errorf("некорректный идентификатор обновления ProxiFyre")
	}
	if r, err := managedFilterRoot(); err != nil || !strings.EqualFold(r, u.root) {
		return fmt.Errorf("не подтверждён защищённый каталог обновления ProxiFyre")
	}
	if _, err := os.Lstat(u.control()); !os.IsNotExist(err) || !create {
		if err := filterUpdatePrivateDir(u.control(), false); err != nil {
			return err
		}
	} else if err := filterUpdatePrivateDir(u.control(), true); err != nil {
		return err
	}
	return filterUpdatePrivateDir(u.stage(), create)
}

func (u *externalFilterComponentUpdate) verifyBundle(p externalFilterPackage) (string, error) {
	path := filepath.Join(u.stage(), p.filename())
	b, err := appUpdateReadLocal(path, p.size)
	if err != nil || int64(len(b)) != p.size || filterFingerprintBytes(b) != p.digest {
		return "", fmt.Errorf("контрольная сумма подготовленного установщика ProxiFyre не совпала")
	}
	return path, nil
}

func stageExternalFilterComponentUpdate(ctx context.Context, offer componentUpdate) (_ *externalFilterComponentUpdate, preparationErr error) {
	observe := componentLifecycle(ctx)
	if !externalFilterOffer(offer) || externalFilterComponentUpdatePending() || filterComponentUpdatePending() {
		return nil, fmt.Errorf("нет одобренной пары пакетов ProxiFyre или предыдущее обновление не завершено")
	}
	u, err := newExternalFilterUpdate()
	if err != nil {
		return nil, err
	}
	p, s, err := u.observation(false)
	if err != nil {
		reason := componentLifecycleFailure(err)
		if reason == diagUpdateFailed {
			reason = diagUpdateBlocked
		}
		observe.emit(diagUpdateExternalFilter, diagUpdateCompatibility, reason)
		return nil, err
	}
	if p != externalFilterFrom {
		observe.emit(diagUpdateExternalFilter, diagUpdateCompatibility, diagUpdatePackageUnproven)
		return nil, fmt.Errorf("не подтверждён исходный ProxiFyre 2.10.1 x64")
	}
	observe.emit(diagUpdateExternalFilter, diagUpdateCompatibility, diagUpdateVerified)
	u.baseline = s.baseline()
	u.token = id()

	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	c := routedComponentClient(ctx, true)
	var packages [2][]byte
	for i, p := range [...]externalFilterPackage{externalFilterFrom, externalFilterTo} {
		observe.emit(diagUpdateExternalFilter, diagUpdateDownload, diagUpdateStarted)
		b, err := transferComponent(packageContext(ctx, "sha256:"+p.digest), c, p.url(), p.size)
		observe.finish(diagUpdateExternalFilter, diagUpdateDownload, diagUpdateSucceeded, err)
		if err != nil {
			return nil, fmt.Errorf("не удалось подготовить официальный ProxiFyre %s: %w", p.version, err)
		}
		if int64(len(b)) != p.size || filterFingerprintBytes(b) != p.digest {
			observe.emit(diagUpdateExternalFilter, diagUpdatePackageVerify, diagUpdatePackageUnproven)
			return nil, fmt.Errorf("ProxiFyre %s не прошёл проверку размера и SHA-256", p.version)
		}
		packages[i] = b
	}
	observe.emit(diagUpdateExternalFilter, diagUpdatePackageVerify, diagUpdateStarted)
	defer func() {
		observe.finish(diagUpdateExternalFilter, diagUpdatePackageVerify, diagUpdateVerified, preparationErr)
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := u.secure(true); err != nil {
		return nil, err
	}
	for i, p := range [...]externalFilterPackage{externalFilterFrom, externalFilterTo} {
		if err := atomicWrite(filepath.Join(u.stage(), p.filename()), packages[i]); err != nil {
			u.discard()
			return nil, fmt.Errorf("не удалось сохранить проверенный установщик ProxiFyre: %w", err)
		}
	}
	return u, nil
}
func (u *externalFilterComponentUpdate) readRecord() (externalFilterRecord, error) {
	var r externalFilterRecord
	b, err := appUpdateReadLocal(externalFilterJournal(u.root), 8192)
	if err != nil {
		return r, err
	}
	if json.Unmarshal(b, &r) != nil || r.Token != u.token || !reflect.DeepEqual(r.Baseline, u.baseline) {
		return r, fmt.Errorf("журнал внешнего ProxiFyre не совпадает с текущей операцией")
	}
	switch r.Phase {
	case externalInstalling, externalActivated, externalDeinstalling, externalRestoring, externalRebootRequired:
	default:
		return r, fmt.Errorf("фаза обновления внешнего ProxiFyre неизвестна")
	}
	for i, item := range r.Config {
		if item.Present {
			raw, err := appUpdateReadLocal(filepath.Join(u.stage(), fmt.Sprintf("previous-config-%d.bin", i)), 16<<20)
			if err != nil || !filterComponentHash.MatchString(item.Digest) || filterFingerprintBytes(raw) != item.Digest {
				return r, fmt.Errorf("резервная копия конфигурации ProxiFyre не прошла проверку")
			}
			clear(raw)
		} else if item.Digest != "" {
			return r, fmt.Errorf("неверная запись о конфигурации ProxiFyre")
		}
	}
	return r, nil
}

func (u *externalFilterComponentUpdate) writeRecord(r externalFilterRecord) error {
	if err := u.secure(false); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := atomicWrite(externalFilterJournal(u.root), data); err != nil {
		return fmt.Errorf("не удалось сохранить защищённый журнал ProxiFyre: %w", err)
	}
	return nil
}

func (u *externalFilterComponentUpdate) backupConfigs(r *externalFilterRecord) error {
	for i, n := range externalFilterConfigNames {
		f := filepath.Join(u.dir, n)
		raw, err := appUpdateReadLocal(f, 16<<20)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("не удалось подтвердить исходную конфигурацию ProxiFyre")
		}
		p := filepath.Join(u.stage(), fmt.Sprintf("previous-config-%d.bin", i))
		e := atomicWrite(p, raw)
		r.Config[i] = externalFilterSavedConfig{Present: true, Digest: filterFingerprintBytes(raw)}
		clear(raw)
		if e != nil {
			return fmt.Errorf("не удалось сохранить защищённую копию конфигурации ProxiFyre: %w", e)
		}
	}
	return nil
}

// These are vendor-refined runtime files outside the product MSI. Both upgrade
// and downgrade compensation must preserve presence and bytes. If another
// process touched them, keep the backup; never overwrite foreign changes.
func (u *externalFilterComponentUpdate) compareConfigs(r externalFilterRecord) error {
	if !nonReparse(u.dir, true) {
		return fmt.Errorf("не подтверждён каталог конфигурации ProxiFyre")
	}
	for i, n := range externalFilterConfigNames {
		f := filepath.Join(u.dir, n)
		raw, err := appUpdateReadLocal(f, 16<<20)
		if !r.Config[i].Present && os.IsNotExist(err) {
			continue
		}
		if err != nil || !r.Config[i].Present || filterFingerprintBytes(raw) != r.Config[i].Digest {
			clear(raw)
			return fmt.Errorf("конфигурация ProxiFyre изменилась вне XProxy; резервная копия сохранена")
		}
		clear(raw)
	}
	return nil
}

func (u *externalFilterComponentUpdate) noPriorLease() error {
	if _, err := os.Lstat(journalPath()); !os.IsNotExist(err) || hasBrowserProxyJournal() {
		return fmt.Errorf("сначала завершите обычное восстановление соединения XProxy")
	}
	return nil
}

// Call only after explicit user consent, after XProxy restored its own lease,
// and after a protected record is durable. Don't kill a live elevated Burn
// process on timeout/cancellation: MSI might still own its global transaction.
func (u *externalFilterComponentUpdate) runBundle(p externalFilterPackage, action, logName string, r externalFilterRecord) error {
	if err := u.secure(false); err != nil {
		return err
	}
	if action != "/package" && action != "/uninstall" {
		return fmt.Errorf("недопустимая операция установщика ProxiFyre")
	}
	if action == "/uninstall" && p != externalFilterTo {
		return fmt.Errorf("внешний откат не удаляет исходную установку ProxiFyre")
	}
	path, err := u.verifyBundle(p)
	if err != nil {
		return err
	}
	c := hidden(context.Background(), path, action, "/quiet", "/norestart", "/log", filepath.Join(u.stage(), logName))
	c.Dir = u.stage()
	err = c.Run()
	return u.finishBundleRun(action, err, c.ProcessState != nil, r, func() { u.desktopShortcut.removeNew(u.dir) })
}

func (u *externalFilterComponentUpdate) finishBundleRun(action string, err error, exited bool, r externalFilterRecord, removeNewShortcut func()) error {
	// Vendor Burn exposes no desktop-feature switch. If it has finished
	// installing, remove only its newly created, exactly matching shortcut
	// at once, even if later verification/reconnection fails.
	if action == "/package" && exited {
		removeNewShortcut()
	}
	if err == nil {
		return nil
	}
	var processErr *exec.ExitError
	if !errors.As(err, &processErr) {
		return fmt.Errorf("не удалось запустить проверенный официальный установщик ProxiFyre")
	}
	result := externalFilterExit(uint32(processErr.ExitCode()))
	if errors.Is(result, errExternalFilterReboot) {
		u.rebootRequired = true
		r.Phase = externalRebootRequired
		if e := u.writeRecord(r); e != nil {
			return errors.Join(result, e)
		}
	}
	if result == nil {
		return fmt.Errorf("не подтверждено завершение официального установщика ProxiFyre")
	}
	return result
}

func (u *externalFilterComponentUpdate) activate() error {
	if externalFilterComponentUpdatePending() || filterComponentUpdatePending() {
		return fmt.Errorf("сначала завершите предыдущее обновление ProxiFyre")
	}
	if err := u.secure(false); err != nil {
		return err
	}
	if err := u.noPriorLease(); err != nil {
		return err
	}
	p, _, err := u.observation(true)
	if err != nil {
		return err
	}
	if p != externalFilterFrom {
		return fmt.Errorf("исходная установка ProxiFyre изменилась; обновление отменено")
	}
	for _, x := range [...]externalFilterPackage{externalFilterFrom, externalFilterTo} {
		if _, err := u.verifyBundle(x); err != nil {
			return err
		}
	}
	r := externalFilterRecord{Token: u.token, Phase: externalInstalling, Baseline: u.baseline}
	if err := u.backupConfigs(&r); err != nil {
		return err
	}
	if err := u.writeRecord(r); err != nil {
		return err
	}
	// This snapshot is taken exactly once, before the first vendor setup.
	u.desktopShortcut = captureVendorDesktopShortcut()
	u.mutated = true
	if err := u.runBundle(externalFilterTo, "/package", "install-new.log", r); err != nil {
		return err
	}
	p, _, err = u.observation(true)
	if err != nil {
		return err
	}
	if p != externalFilterTo {
		return fmt.Errorf("официальная новая установка ProxiFyre не подтверждена")
	}
	if err := u.compareConfigs(r); err != nil {
		return err
	}
	r.Phase = externalActivated
	return u.writeRecord(r)
}

func (u *externalFilterComponentUpdate) commit() error {
	if err := u.secure(false); err != nil {
		return err
	}
	r, err := u.readRecord()
	if err != nil {
		return err
	}
	if r.Phase != externalActivated {
		return fmt.Errorf("новый ProxiFyre ещё не подтверждён")
	}
	p, _, err := u.observation(false)
	if err != nil {
		return err
	}
	if p != externalFilterTo {
		return fmt.Errorf("подтверждённая регистрация ProxiFyre изменилась")
	}
	// The orchestrator rechecks the running lease before commit. Its temporary
	// app-config is not the pre-session file saved in this external operation.
	return u.finalize()
}

func (u *externalFilterComponentUpdate) rollback() error {
	if u.rebootRequired {
		return errExternalFilterReboot
	}
	if !u.mutated {
		return nil
	}
	if err := u.secure(false); err != nil {
		return err
	}
	r, err := u.readRecord()
	if os.IsNotExist(err) && u.finalized {
		return nil
	}
	if err != nil {
		return fmt.Errorf("журнал внешнего ProxiFyre недоступен; автоматический откат отменён: %w", err)
	}
	if r.Phase == externalRebootRequired {
		return errExternalFilterReboot
	}
	if r.Phase != externalInstalling && r.Phase != externalActivated {
		return fmt.Errorf("прежний откат внешнего ProxiFyre не завершён; повторная установка автоматически не запускается")
	}
	if err := u.noPriorLease(); err != nil {
		return err
	}
	p, _, err := u.observation(true)
	if err != nil {
		return err
	}
	if err := u.compareConfigs(r); err != nil {
		return err
	}
	switch p {
	case externalFilterFrom:
		// Burn/MSI can roll back itself on a failed major upgrade.
		return u.finalize()
	case externalFilterTo:
	default:
		return fmt.Errorf("не определено зарегистрированное состояние ProxiFyre; автоматическое удаление запрещено")
	}
	// Remaining old bundle is checked *before* removing the verified new one.
	for _, x := range [...]externalFilterPackage{externalFilterFrom, externalFilterTo} {
		if _, err := u.verifyBundle(x); err != nil {
			return err
		}
	}
	r.Phase = externalDeinstalling
	if err := u.writeRecord(r); err != nil {
		return err
	}
	if err := u.runBundle(externalFilterTo, "/uninstall", "uninstall-new.log", r); err != nil {
		return err
	}
	p, _, err = u.observation(true)
	if err != nil {
		return err
	}
	if p != (externalFilterPackage{}) {
		return fmt.Errorf("официальное удаление новой версии ProxiFyre не подтверждено")
	}
	r.Phase = externalRestoring
	if err := u.writeRecord(r); err != nil {
		return err
	}
	if err := u.runBundle(externalFilterFrom, "/package", "restore-old.log", r); err != nil {
		return err
	}
	p, _, err = u.observation(true)
	if err != nil {
		return err
	}
	if p != externalFilterFrom {
		return fmt.Errorf("прежний ProxiFyre не подтверждён после возврата")
	}
	if err := u.compareConfigs(r); err != nil {
		return err
	}
	return u.finalize()
}

func (u *externalFilterComponentUpdate) finalize() error {
	if err := u.secure(false); err != nil {
		return err
	}
	// Retire the durable journal before allowing any cleanup. No move with
	// replacement, and the same protected, same-volume staging tree is used.
	from := externalFilterJournal(u.root)
	if !nonReparse(from, false) {
		return fmt.Errorf("не подтверждён журнал завершённого обновления ProxiFyre")
	}
	if err := filterComponentMove(from, filepath.Join(u.stage(), "completed-transaction.json")); err != nil {
		return fmt.Errorf("не удалось завершить журнал ProxiFyre: %w", err)
	}
	u.finalized = true
	return nil
}

func (u *externalFilterComponentUpdate) discard() {
	// No backup or logs are deleted on an interrupted operation. Clean only
	// explicitly known stage artifacts after a proved commit or rollback.
	if u == nil || u.mutated && !u.finalized || externalFilterComponentUpdatePending() || u.secure(false) != nil {
		return
	}
	work := u.stage()
	remove := func(name string) {
		path := filepath.Join(work, name)
		if nonReparse(path, false) {
			_ = os.Remove(path)
		}
	}
	for _, name := range []string{
		externalFilterFrom.filename(), externalFilterTo.filename(),
		"previous-config-0.bin", "previous-config-1.bin", "completed-transaction.json",
	} {
		remove(name)
	}
	entries, _ := os.ReadDir(work)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".log") {
			continue
		}
		for _, prefix := range []string{"install-new", "uninstall-new", "restore-old"} {
			if name == prefix+".log" || strings.HasPrefix(name, prefix+"_") {
				remove(name)
				break
			}
		}
	}
	_ = os.Remove(work)
}

func recoverExternalFilterComponentUpdate() error {
	if !externalFilterComponentUpdatePending() {
		return nil
	}
	// An elevated Burn companion/MSI worker may outlive this process, and
	// a reboot can hold deferred work. Never start another installer on an
	// unverified state or reconnect over the half-completed operation.
	return fmt.Errorf("предыдущее обновление внешнего ProxiFyre не завершено. XProxy не запускает сеть или установщик повторно; сначала проверьте состояние официальной установки. Журнал и резервная копия сохранены")
}
