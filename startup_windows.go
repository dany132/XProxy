//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unsafe"
)

var (
	errStartupIdentityMismatch = errors.New("XProxy открыт от имени другой учётной записи администратора. Автозапуск не изменён. Откройте XProxy в сеансе той же учётной записи, под которой подтверждаете запрос Windows. При входе под обычной учётной записью запускайте XProxy вручную")
	errStartupIdentityUnknown  = errors.New("Не удалось определить учётную запись текущего сеанса Windows. Автозапуск не изменён. Откройте XProxy с рабочего стола после завершения входа")
	errStartupTaskUnconfirmed  = errors.New("Автозапуск не подтверждён")
	startupSIDPattern          = regexp.MustCompile(`^S-1-[0-9]+(?:-[0-9]+)+$`)
	startupErrorPattern        = regexp.MustCompile(`^XPROXY_STARTUP_ERROR\|(identity|query|validate|register|remove|verify)\|([A-Za-z]+)\|([0-9A-F]{8})(?:\|([a-z-]+))?$`)
)

func startupTokenSID(process syscall.Handle) (string, error) {
	var token syscall.Token
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	info, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return info.User.Sid.String()
}

func startupInteractiveSIDs() (current, interactive string, err error) {
	// The shell is on this session's desktop, including RDP; a machine-wide
	// active console or inherited username may name a different account.
	h := call("GetShellWindow")
	var pid uint32
	if h == 0 || call("GetWindowThreadProcessId", h, uintptr(unsafe.Pointer(&pid))) == 0 || pid == 0 {
		return "", "", errStartupIdentityUnknown
	}
	const processQueryLimited = 0x1000
	shellProcess, err := syscall.OpenProcess(processQueryLimited, false, pid)
	if err != nil {
		return "", "", err
	}
	defer syscall.CloseHandle(shellProcess)
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", "", err
	}
	current, err = startupTokenSID(self)
	if err != nil {
		return "", "", err
	}
	interactive, err = startupTokenSID(shellProcess)
	return
}

func checkedStartupSID(read func() (current, interactive string, err error)) (string, error) {
	current, interactive, err := read()
	if err != nil || len(current) > 184 || len(interactive) > 184 ||
		!startupSIDPattern.MatchString(current) || !startupSIDPattern.MatchString(interactive) {
		return "", errStartupIdentityUnknown
	}
	if current != interactive {
		return "", errStartupIdentityMismatch
	}
	return current, nil
}

func startupUser() (string, error) { return checkedStartupSID(startupInteractiveSIDs) }

func startupPowerShellEnvelope(body string) string {
	// stderr may contain code excerpts, usernames and paths. Emit an
	// allowlisted diagnostic record and never echo raw PowerShell output.
	return `
$ErrorActionPreference = 'Stop'
$stage = 'identity'
$script:startupReason = 'unknown'
function FailureCode($record) {
    if ($record.FullyQualifiedErrorId -match '^HRESULT 0x([0-9A-Fa-f]{8}),') {
        return $Matches[1].ToUpperInvariant()
    }
    $e = $record.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return '{0:X8}' -f $e.HResult
}
try {
` + body + `
} catch {
    [Console]::Error.WriteLine(('XPROXY_STARTUP_ERROR|{0}|{1}|{2}|{3}' -f $stage, $_.CategoryInfo.Category, (FailureCode $_), $script:startupReason))
    exit 1
}
`
}

const startupPSPrelude = `
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.User.Value -cne $expectedSid) { throw 'Identity check failed.' }
$taskName = 'XProxy Logon ' + $expectedSid
$stage = 'query'
$exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxy\startup\XProxy.exe'
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$root = $scheduler.GetFolder('\')
function ReadExactTask {
    try { return $root.GetTask($taskName) } catch {
        # Only ERROR_FILE_NOT_FOUND from GetTask means absent. Access errors,
        # missing services and failed providers must not become "off".
        if ((FailureCode $_) -cne '80070002') { throw }
    }
}
` + startupPSConfirmTask + `
$task = ReadExactTask
$stage = 'validate'
ConfirmTask $task
`

// Keep the exact task checks and report only the name of the first failed check.
const startupPSConfirmTask = `
function ConfirmTaskAccount([string] $account) {
    if (!$account) { return $false }
    if ($account -match '^S-1-') {
        return (([Security.Principal.SecurityIdentifier]::new($account)).Value -ceq $expectedSid)
    }
    # The prelude has already bound WindowsIdentity.GetCurrent().User to this
    # SID. Reusing the exact name from that token avoids a reverse lookup on
    # offline domain / Microsoft account machines. Never guess a short name.
    $tokenName = ''
    try { $tokenName = [string] $identity.Name } catch {}
    if ($tokenName -and [string]::Equals($account, $tokenName, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return (([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value -ceq $expectedSid)
}
function TaskElement($parent, [string] $name, [bool] $optional = $false) {
    $items = $parent.SelectNodes("t:$name", $taskNS)
    if ($items.Count -eq 1) { return ,$items.Item(0) }
    if ($optional -and $items.Count -eq 0) { return }
    throw 'Unexpected scheduled task XML shape.'
}
function TaskText($parent, [string] $name, [bool] $optional = $false) {
    $node = TaskElement $parent $name $optional
    if (!$node) { return }
    if ($node.SelectSingleNode('*')) { throw 'Unexpected structured task property.' }
    return $node.InnerText
}
function ConfirmTask($candidate) {
    $script:startupReason = 'unknown'
    if (!$candidate) { return }

    $script:startupReason = 'definition'
    if (![string]::Equals([string] $candidate.Name, $taskName, [StringComparison]::OrdinalIgnoreCase) -or
        ![string]::Equals([string] $candidate.Path, ('\' + $taskName), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unexpected scheduled task name or location.'
    }
    # COM's nested, parameterized Actions/Triggers.Item properties are not
    # adapted consistently by Windows PowerShell. Use the scheduler's XML.
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 262144
    $source = [System.IO.StringReader]::new([string] $candidate.Xml)
    try {
        $reader = [System.Xml.XmlReader]::Create($source, $settings)
        try {
            $doc = [System.Xml.XmlDocument]::new()
            $doc.XmlResolver = $null
            $doc.PreserveWhitespace = $true
            $doc.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $source.Dispose() }

    $rootNode = $doc.DocumentElement
    $schema = 'http://schemas.microsoft.com/windows/2004/02/mit/task'
    if ($rootNode.LocalName -cne 'Task' -or $rootNode.NamespaceURI -cne $schema) { throw 'Unexpected scheduled task XML.' }
    foreach ($node in $doc.SelectNodes('//*')) {
        if ($node.NamespaceURI -cne $schema) { throw 'Unexpected task XML namespace.' }
    }
    $taskNS = [System.Xml.XmlNamespaceManager]::new($doc.NameTable)
    $taskNS.AddNamespace('t', $schema)

    $script:startupReason = 'action'
    $actions = TaskElement $rootNode 'Actions'
    $action = TaskElement $actions 'Exec'
    if ($actions.SelectNodes('*').Count -ne 1 -or
        $action.SelectSingleNode('*[not(self::t:Command or self::t:Arguments or self::t:WorkingDirectory)]', $taskNS) -or
        (TaskText $action 'WorkingDirectory' $true)) {
        throw 'Unexpected scheduled task action.'
    }
    $script:startupReason = 'action-path'
    if (![string]::Equals((TaskText $action 'Command'), $exe, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unexpected executable.'
    }
    $script:startupReason = 'arguments'
    if ((TaskText $action 'Arguments') -cne '--startup') { throw 'Unexpected arguments.' }

    $script:startupReason = 'principal'
    $principals = TaskElement $rootNode 'Principals'
    $principal = TaskElement $principals 'Principal'
    $context = $actions.GetAttribute('Context')
    if ($principals.SelectNodes('*').Count -ne 1 -or
        ($context -and $context -cne $principal.GetAttribute('id')) -or
        $principal.SelectSingleNode('*[not(self::t:UserId or self::t:LogonType or self::t:RunLevel or self::t:DisplayName)]', $taskNS)) {
        throw 'Unexpected scheduled task principal.'
    }
    $logon = TaskElement $principal 'LogonType' $true
    if (($logon -and (TaskText $principal 'LogonType') -cne 'InteractiveToken') -or
        (!$logon -and $candidate.Definition.Principal.LogonType -ne 3) -or
        (TaskText $principal 'RunLevel') -cne 'HighestAvailable') {
        throw 'Unexpected principal mode.'
    }
    $script:startupReason = 'principal-user'
    if (!(ConfirmTaskAccount (TaskText $principal 'UserId'))) { throw 'Unexpected principal account.' }

    $script:startupReason = 'trigger'
    $triggers = TaskElement $rootNode 'Triggers'
    $trigger = TaskElement $triggers 'LogonTrigger'
    if ($triggers.SelectNodes('*').Count -ne 1 -or
        $trigger.SelectSingleNode('*[not(self::t:UserId or self::t:Enabled)]', $taskNS) -or
        ((TaskElement $trigger 'Enabled' $true) -and (TaskText $trigger 'Enabled') -cnotin @('true','1'))) {
        throw 'Unexpected logon trigger.'
    }
    $script:startupReason = 'trigger-user'
    if (!(ConfirmTaskAccount (TaskText $trigger 'UserId'))) { throw 'Unexpected trigger account.' }
    $script:startupReason = 'unknown'
}
`

type startupOperation uint8

const (
	startupRead startupOperation = iota
	startupEnable
	startupDisable
)

// The prelude has just read and validated the exact task. Disable it in place;
// unregistering by name would reopen that name and could delete a replacement.
const startupPSDisable = `
$stage = 'remove'
if ($task) { $task.Enabled = $false }
$stage = 'verify'
$task = ReadExactTask
ConfirmTask $task
if ($task -and $task.Enabled) { throw 'Task is still enabled.' }
`

func runStartupTask(sid string, op startupOperation) (bool, error) {
	if len(sid) > 184 || !startupSIDPattern.MatchString(sid) {
		return false, errStartupIdentityUnknown
	}
	var mutation string
	switch op {
	case startupRead:
	case startupEnable:
		mutation = `
$stage = 'register'
if ($task) {
    # Already validated above. Do not re-register it or replace its definition.
    $task.Enabled = $true
} else {
    $action = New-ScheduledTaskAction -Execute $exe -Argument '--startup'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    # No -Force: if one appeared since ReadExactTask, do not overwrite it.
    Register-ScheduledTask -TaskPath '\' -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Starts XProxy at Windows sign-in.' | Out-Null
}
$stage = 'verify'
$task = ReadExactTask
ConfirmTask $task
if (!$task -or !$task.Enabled) { throw 'Task did not become enabled.' }
`
	case startupDisable:
		mutation = startupPSDisable
	default:
		return false, errors.New("Неизвестная операция автозапуска")
	}
	b, err := ps(startupPowerShellEnvelope("$expectedSid = '" + sid + "'\n" + startupPSPrelude + mutation + `
if ($task -and $task.Enabled) { 'on' } else { 'off' }
`))
	if err != nil {
		return false, startupPowerShellError(err)
	}
	switch strings.TrimSpace(string(b)) {
	case "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, errors.New("Планировщик заданий вернул неожиданный ответ. Состояние автозапуска не подтверждено")
	}
}

func startupPowerShellError(err error) error {
	var status *exec.ExitError
	if !errors.As(err, &status) {
		// PathError/exec error strings can include a private executable path.
		return errors.New("Не удалось запустить Windows PowerShell для настройки автозапуска")
	}
	for _, line := range strings.Split(string(status.Stderr), "\n") {
		m := startupErrorPattern.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		var cause string
		switch m[1] {
		case "identity":
			return errStartupIdentityMismatch
		case "validate":
			cause = startupTaskValidationReason(m[4])
		case "register":
			cause = "не удалось создать или включить задание"
		case "remove":
			cause = "не удалось отключить задание"
		case "verify":
			cause = "результат изменения не удалось подтвердить"
		default:
			cause = "не удалось прочитать состояние задания"
		}
		if m[2] == "PermissionDenied" || m[2] == "SecurityError" || m[3] == "80070005" || m[3] == "80070522" {
			cause += "; Windows отказала в доступе"
		} else if m[2] == "ObjectNotFound" || m[3] == "80070424" {
			cause += "; компонент Планировщика не найден"
		}
		if m[1] == "validate" {
			return fmt.Errorf("%w: %s (код Windows 0x%s). Существующее задание оставлено без изменений", errStartupTaskUnconfirmed, cause, m[3])
		}
		return fmt.Errorf("Планировщик заданий: %s (код Windows 0x%s)", cause, m[3])
	}
	if status.ExitCode() == -1 {
		return errors.New("Windows PowerShell не завершил проверку Планировщика заданий вовремя")
	}
	return fmt.Errorf("Не удалось выполнить команду Планировщика заданий в Windows PowerShell (код завершения %d). Состояние автозапуска не подтверждено", status.ExitCode())
}

func startupTaskValidationReason(reason string) string {
	switch reason {
	case "action":
		return "не совпадает тип или число действий задания"
	case "action-path":
		return "не совпадает путь запуска XProxy"
	case "arguments":
		return "не совпадают параметры запуска"
	case "principal":
		return "не совпадает режим входа или уровень прав"
	case "principal-user":
		return "не подтверждена учётная запись запуска"
	case "trigger":
		return "не совпадает условие запуска задания"
	case "trigger-user":
		return "не подтверждена учётная запись входа"
	default:
		return "не удалось проверить определение задания XProxy"
	}
}

func startupEnabled() (bool, error) {
	sid, err := startupUser()
	if err != nil {
		return false, err
	}
	return runStartupTask(sid, startupRead)
}

func changeStartup(enable bool, user func() (string, error), run func(string, startupOperation) (bool, error), copyExe func() error) error {
	sid, err := user()
	if err != nil {
		return err
	}
	op := startupDisable
	if enable {
		if _, err := run(sid, startupRead); err != nil {
			return err
		}
		if err := copyExe(); err != nil {
			return err
		}
		op = startupEnable
	}
	on, err := run(sid, op)
	if err != nil {
		return err
	}
	if on != enable {
		return errors.New("Планировщик заданий не подтвердил изменение состояния автозапуска")
	}
	return nil
}

func setStartup(enable bool) error {
	return changeStartup(enable, startupUser, runStartupTask, copyStartupExecutable)
}

func startupPaths() (base, target string, err error) {
	base, err = appUpdateBasePath()
	if err != nil {
		return "", "", errors.New("Не удалось проверить системный каталог Program Files для автозапуска")
	}
	target = appUpdateScheduledCopy(base)
	if !strings.EqualFold(filepath.Clean(protectedDir()), filepath.Dir(filepath.Dir(target))) {
		return "", "", errors.New("Путь к защищённому каталогу XProxy не совпадает с системным каталогом Program Files")
	}
	return
}

func readStartupExecutable(path string, installed bool) ([]byte, error) {
	reopen := "Откройте XProxy заново из папки, где сейчас находится XProxy.exe"
	if installed {
		reopen = "Восстановите установленную копию XProxy; переносная версия её не заменит"
	}
	if path == "" || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("Не найден исходный файл XProxy.exe. %s", reopen)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("Исходный XProxy.exe перемещён или удалён. %s", reopen)
		}
		return nil, fmt.Errorf("Не удалось прочитать исходный XProxy.exe. %s и проверьте, что Windows разрешает чтение файла", reopen)
	}
	return b, nil
}

func copyStartupExecutable() error {
	base, target, err := startupPaths()
	if err != nil {
		return err
	}
	sid, err := startupUser()
	if err != nil {
		return err
	}
	if strings.EqualFold(ownExe, target) {
		// The currently running scheduled binary cannot be replaced in
		// place. A rejected portable receipt must be repaired from a
		// manually launched, signed EXE, not by guessing a legacy target.
		if startupPortableOriginConflict {
			return errStartupPortableConflict
		}
		_, err := readStartupExecutable(target, false)
		return err
	}
	installed := filepath.Join(base, appUpdateInstalledName)
	if !strings.EqualFold(ownExe, installed) {
		trust, err := configuredAppUpdate()
		if err != nil {
			return errStartupPortableConflict
		}
		// A portable launch must never pick the installed EXE just because
		// it still exists. Write only the verified current portable version.
		return startupWritePortableCopy(base, target, sid, trust)
	}

	// Keep the legacy installed mode for its own executable only. If a
	// portable-origin receipt exists, do not overwrite that startup scope
	// or silently return to installed mode.
	receipt := filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf)
	if _, err := os.Lstat(receipt); !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	if !startupSameAccountScope(sid) || appUpdateProtectedDir(base, false) != nil ||
		appSetupCheckExecutable(installed) != nil || startupEnsurePrivateDirectory(target) != nil {
		return errStartupPortableConflict
	}
	_, before, closeCopy, err := appLegacyCleanupOpenStartupCopy(target, false)
	existed := err == nil
	if existed {
		closeCopy()
	} else if !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return errStartupPortableConflict
	}
	proof, proofErr := appSetupReadBinaryProof()
	m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
	if proofErr != nil || err != nil || m.Version != appVersion {
		proof, err = startupCurrentPortableProof(base, installed, trust, portableStartupReceipt{})
		if err != nil {
			return errStartupPortableConflict
		}
		m, err = verifyAppRelease(trust, proof.manifest, proof.signature)
		if err != nil || m.Version != appVersion {
			return errStartupPortableConflict
		}
	}
	b, err := startupReadVerifiedBinary(installed, m)
	if err != nil {
		return errStartupPortableConflict
	}
	next, err := startupStageProtectedFile(filepath.Dir(target), b)
	if err != nil {
		return err
	}
	defer os.Remove(next)
	if !startupPortableCopyMatches(next, m) {
		return errStartupPortableConflict
	}
	if !startupSameAccountScope(sid) || !startupIdentityUnchanged(target, before, existed) {
		return errStartupPortableConflict
	}
	if _, err := os.Lstat(receipt); !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	if err := appUpdateMove(next, target, existed); err != nil {
		return errStartupPortableConflict
	}
	if !startupPortableCopyMatches(target, m) {
		return errStartupPortablePostcondition
	}
	return nil
}

type startupCopyResult struct {
	enabled, known bool
	err            error
}

func refreshConfirmedStartupCopy(read func() (bool, error), copyExe func() error) startupCopyResult {
	on, err := read()
	result := startupCopyResult{enabled: on, known: err == nil, err: err}
	if err == nil && on {
		// Only a confirmed, enabled task authorizes a copy. A deleted copy
		// can be recreated by the same protected, atomic write as a refresh.
		result.err = copyExe()
	}
	return result
}

// Owned by the UI thread; a worker only writes to its private, buffered result
// channel. Keep pending until the UI consumes the result, including after a
// failed notification, so Exit and autostart mutations cannot race the copy.
type updateStartupCopyTask struct {
	result <-chan startupCopyResult
}

func (s *updateStartupCopyTask) pending() bool { return s.result != nil }

func (s *updateStartupCopyTask) start(run func() startupCopyResult, notify func()) bool {
	if s.pending() {
		return false
	}
	ch := make(chan startupCopyResult, 1)
	s.result = ch
	go func() {
		ch <- run()
		notify()
	}()
	return true
}

func (s *updateStartupCopyTask) take() (startupCopyResult, bool) {
	select {
	case r := <-s.result:
		s.result = nil
		return r, true
	default:
		return startupCopyResult{}, false
	}
}
