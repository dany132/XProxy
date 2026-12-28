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
$portableExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxyStartup\startup\XProxy.exe'
$localExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxy\startup-local\XProxy.exe'
$installedExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxyApp\XProxy.exe'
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
    $script:startupActionKind = 'none'
    $script:startupTaskScope = ''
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
    $command = TaskText $action 'Command'
    if ($localExe -and [string]::Equals($command, $localExe, [StringComparison]::OrdinalIgnoreCase)) {
        $script:startupActionKind = 'local'
    } elseif ($command -iin @((Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxy\Portable\startup\XProxy.exe'), (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxy\App\XProxy.exe'))) {
        $script:startupActionKind = 'legacy'
    } elseif ([string]::Equals($command, $exe, [StringComparison]::OrdinalIgnoreCase)) {
        $script:startupActionKind = 'legacy'
    } elseif ($portableExe -and [string]::Equals($command, $portableExe, [StringComparison]::OrdinalIgnoreCase)) {
        $script:startupActionKind = 'portable'
    } elseif ($installedExe -and [string]::Equals($command, $installedExe, [StringComparison]::OrdinalIgnoreCase)) {
        $script:startupActionKind = 'installed'
    } else {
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
    $script:startupTaskScope = @($principals.OuterXml,$triggers.OuterXml,$context) -join [char]10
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

// The only known non-administrator Scheduler-root grants are Microsoft's
// exact stock create-task grants. They cannot delete or replace a protected
// task. Share this predicate with the signed cleanup, never for a task leaf.
const startupPSTaskNamespace = `
# Windows allows standard accounts to create their own tasks in the stock
# root. That is not permission to update or delete an existing protected task.
# Accept only those exact stock grants and an inherit-only CREATOR OWNER grant.
function ProtectedStartupTaskNamespace([string] $sddl) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $trusted = @('S-1-5-18','S-1-5-32-544')
    $stock = @('S-1-5-11','S-1-5-19','S-1-5-20')
    if (!$sd.Owner -or $sd.Owner.Value -cnotin $trusted -or !$sd.DiscretionaryAcl) { return $false }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce]) { return $false }
        if ($ace.AceQualifier -ne 'AccessAllowed' -or ($ace.AccessMask -band 0x520D0156) -eq 0) { continue }
        $sid = $ace.SecurityIdentifier.Value
        if ($sid -cin $trusted) { continue }
        if ($sid -cin $stock -and $ace.AccessMask -eq 0x00120116 -and [int]$ace.AceFlags -eq 2) { continue }
        if ($sid -ceq 'S-1-3-0' -and $ace.AccessMask -eq 0x001F01FF -and [int]$ace.AceFlags -eq 11) { continue }
        return $false
    }
    return $true
}
`

// Modify only the validated disabled own task. Go has independently held
// the intended target with protected permissions and verified its official
// release bytes.
const startupPSEnable = appLegacyCleanupStartupProofPS + `
$stage = 'register'
if ($requestedStartupAction -cnotin @('local','portable','installed')) {
    $script:startupReason = 'legacy-target'
    throw 'Only protected startup targets can be enabled.'
}
$requestedExe = switch -CaseSensitive ($requestedStartupAction) {
    'local' { $localExe }
    'portable' { $portableExe }
    'installed' { $installedExe }
    default { throw 'Unknown verified startup kind.' }
}
if (!$requestedExe) { throw 'No verified startup action path.' }
function SwitchLegacyStartupTask {
    $script:startupReason = 'legacy-enabled'
    if ($task.Enabled -or $task.GetInstances(0).Count -ne 0) { throw 'Legacy task is enabled or running.' }
    $script:startupReason = 'task-security'
    $rootSD = [string] $root.GetSecurityDescriptor(5)
    if (!(ProtectedLegacyTaskObject $task) -or !(ProtectedStartupTaskNamespace $rootSD)) {
        throw 'Task or scheduler folder security is not verified.'
    }
    $oldXml = [string] $task.Xml
    $oldSD = [string] $task.GetSecurityDescriptor(7)
    $oldKind = $script:startupActionKind
    $oldScope = $script:startupTaskScope

    $definition = $task.Definition
    $definition.Settings.Enabled = $false
    $definition.Actions.Clear()
    $replacement = $definition.Actions.Create(0)
    $replacement.Path = $requestedExe
    $replacement.Arguments = '--startup'

    $fresh = ReadExactTask
    ConfirmTask $fresh
    $script:startupReason = 'task-changed'
    if (!$fresh -or $fresh.Enabled -or $fresh.GetInstances(0).Count -ne 0 -or
        $script:startupActionKind -cne $oldKind -or $script:startupTaskScope -cne $oldScope -or
        [string]$fresh.Xml -cne $oldXml -or [string]$fresh.GetSecurityDescriptor(7) -cne $oldSD -or
        [string]$root.GetSecurityDescriptor(5) -cne $rootSD) {
        throw 'Task changed during preparation.'
    }
    # TASK_UPDATE | TASK_DISABLE | TASK_DONT_ADD_PRINCIPAL_ACE | TASK_IGNORE_REGISTRATION_TRIGGERS:
    # never create/force-replace a task in this path. Preserve owner and DACL.
    $null = $root.RegisterTaskDefinition($taskName, $definition, 60, $expectedSid, $null, 3, $null)
    $switched = ReadExactTask
    ConfirmTask $switched
    $script:startupReason = 'task-changed'
    if (!$switched -or $switched.Enabled -or $script:startupActionKind -cne $requestedStartupAction -or
        $script:startupTaskScope -cne $oldScope -or [string]$switched.GetSecurityDescriptor(7) -cne $oldSD -or !(ProtectedLegacyTaskObject $switched)) {
        throw 'The updated disabled task was not verified.'
    }
    $switched.Enabled = $true
}
function ExactProtectedStartupDACL($candidate) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new([string] $candidate.GetSecurityDescriptor(5))
    if (!$sd.Owner -or $sd.Owner.Value -cne 'S-1-5-32-544' -or
        ($sd.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
        !$sd.DiscretionaryAcl -or $sd.DiscretionaryAcl.Count -ne 2) { return $false }
    $seen = @{}
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.AceQualifier -ne 'AccessAllowed' -or
            $ace.AccessMask -ne 0x001F01FF -or [int]$ace.AceFlags -ne 0) { return $false }
        $sid = $ace.SecurityIdentifier.Value
        if ($sid -cnotin @('S-1-5-18','S-1-5-32-544') -or $seen.ContainsKey($sid)) { return $false }
        $seen[$sid] = $true
    }
    return $true
}
function RegisterDisabledProtectedStartupTask {
    $script:startupReason = 'task-security'
    $rootSD = [string] $root.GetSecurityDescriptor(5)
    if (!(ProtectedStartupTaskNamespace $rootSD)) { throw 'Task Scheduler namespace is not protected.' }
    $escaped = [Security.SecurityElement]::Escape($requestedExe)
    $definition = @"
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts XProxy at Windows sign-in.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>$expectedSid</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>$expectedSid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>$escaped</Command><Arguments>--startup</Arguments></Exec></Actions>
</Task>
"@
    $script:startupReason = 'task-changed'
    if ((ReadExactTask) -or [string]$root.GetSecurityDescriptor(5) -cne $rootSD) {
        throw 'Task Scheduler namespace changed before create.'
    }
    # TASK_CREATE | TASK_DISABLE | TASK_DONT_ADD_PRINCIPAL_ACE | TASK_IGNORE_REGISTRATION_TRIGGERS.
    # SYSTEM is granted full access. No ordinary principal receives a task ACE.
    $null = $root.RegisterTask($taskName, $definition, 58, $expectedSid, $null, 3,
        'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $new = ReadExactTask
    ConfirmTask $new
    $script:startupReason = 'task-security'
    if (!$new -or $new.Enabled -or $new.GetInstances(0).Count -ne 0 -or
        $script:startupActionKind -cne $requestedStartupAction -or !(ExactProtectedStartupDACL $new) -or
        [string]$root.GetSecurityDescriptor(5) -cne $rootSD) {
        throw 'The newly registered disabled task or its DACL was not verified.'
    }
    $new.Enabled = $true
}

$stage = 'register'
if ($task) {
    if ($script:startupActionKind -ceq $requestedStartupAction) {
        if (!(ProtectedLegacyTaskObject $task) -or !(ProtectedStartupTaskNamespace ([string] $root.GetSecurityDescriptor(5)))) {
            $script:startupReason = 'task-security'
            throw 'The existing task is not protected.'
        }
        $task.Enabled = $true
    } elseif (($script:startupActionKind -cin @('legacy','installed','portable') -and $requestedStartupAction -ceq 'local') -or
              ($script:startupActionKind -cin @('legacy','installed') -and $requestedStartupAction -ceq 'portable') -or
              ($script:startupActionKind -cin @('legacy','portable') -and $requestedStartupAction -ceq 'installed')) {
        SwitchLegacyStartupTask
    } else {
        $script:startupReason = 'action-path'
        throw 'A different verified startup mode is already configured.'
    }
} else {
    RegisterDisabledProtectedStartupTask
}
$stage = 'verify'
$task = ReadExactTask
ConfirmTask $task
if (!$task -or !$task.Enabled -or $script:startupActionKind -cne $requestedStartupAction) {
    throw 'Task did not become enabled at the verified startup executable.'
}
`

func runStartupTask(sid string, op startupOperation) (bool, error) {
	if len(sid) > 184 || !startupSIDPattern.MatchString(sid) {
		return false, errStartupIdentityUnknown
	}
	var mutation string
	switch op {
	case startupRead:
	case startupEnable:
		base, _, err := startupPaths()
		if err != nil {
			return false, err
		}
		requested := startupRequestedAction(base)
		if appLocalManualRelease {
			if requested != "local" {
				return false, errStartupLocalLegacy
			}
			_, unlock, err := holdConfirmedStartupLocal(base, sid, appVersion)
			if err != nil {
				return false, err
			}
			defer unlock()
		} else if requested == "legacy" {
			return false, errStartupLocalLegacy
		} else if requested == "portable" {
			unlock, err := holdProtectedStartupParents(base)
			if err != nil {
				return false, err
			}
			defer unlock()
			// Hold the actual helper and confirm its protected receipt and bytes
			// through Scheduler registration, not just its Program Files parent.
			unlockCopy, err := holdConfirmedPortableStartupExecutable(base, sid)
			if err != nil {
				return false, err
			}
			defer unlockCopy()
		} else if requested == "installed" {
			unlock, err := holdConfirmedInstalledStartupExecutable(base, ownExe)
			if err != nil {
				return false, err
			}
			defer unlock()
		}
		mutation = "$requestedStartupAction = '" + requested + "'\n" + startupPSEnable
	case startupDisable:
		mutation = startupPSDisable
	default:
		return false, errors.New("Неизвестная операция автозапуска")
	}
	b, err := appFullUninstallCoreStartupPS(sid, mutation+`
if ($task -and $task.Enabled) { 'on' } else { 'off' }
`)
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
			switch m[4] {
			case "legacy-target":
				return errStartupLocalLegacy
			case "legacy-enabled":
				return errors.New("Прежняя задача XProxy сейчас включена или выполняется. Отключите «Запуск вместе с ПК», затем включите снова")
			case "task-security":
				return errors.New("Права старой задачи XProxy не подтверждены. Задача оставлена без изменений")
			case "task-changed":
				cause = "определение задачи изменилось или переход на новый путь не подтверждён"
			case "action-path":
				cause = "режим запуска уже настроен для другой штатной копии XProxy"
			default:
				cause = "не удалось создать или включить задание"
			}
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

// This entry is called only after the actual displayed settings choice
// has been revalidated. Unlike background copy checks, a manual enable
// carries affirmative consent for the exact verified local image.
func setStartupFromMenu(enable bool) error {
	copyExe := copyStartupExecutable
	if appLocalManualRelease {
		copyExe = func() error {
			base, _, err := startupPaths()
			if err != nil {
				return err
			}
			if startupRequestedAction(base) != "local" {
				return errStartupLocalLegacy
			}
			return copyStartupLocal(base, startupLocalExplicitMenuEnable)
		}
	}
	return changeStartup(enable, startupUser, runStartupTask, copyExe)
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

func startupRequestedAction(base string) string {
	if appLocalManualRelease {
		source := strings.TrimPrefix(ownExe, `\\?\`)
		if strings.EqualFold(source, localStartupCopy(base)) || startupLocalSourceAllowed(base, source) {
			return "local"
		}
		return "legacy"
	}
	kind := startupRequestedActionFor(base, ownExe)
	if kind == "installed" && appReleaseIsGitHubPortable(appVersion) {
		return "portable"
	}
	return kind
}

func startupRequestedActionFor(base, source string) string {
	if strings.EqualFold(source, filepath.Join(base, appUpdateInstalledName)) {
		return "installed"
	}
	if strings.EqualFold(source, appUpdateScheduledCopy(base)) {
		return "legacy"
	}
	return "portable"
}

func holdConfirmedInstalledStartupExecutable(base, source string) (func(), error) {
	want, err := appUpdateBasePath()
	unsupported := errors.New("Подпись и стандартная установка XProxy не подтверждены. Восстановите программу официальным установщиком")
	if err != nil || !strings.EqualFold(base, want) ||
		!strings.EqualFold(source, filepath.Join(want, appUpdateInstalledName)) {
		return nil, unsupported
	}
	parent, err := holdProtectedStartupParents(base)
	if err != nil {
		return nil, unsupported
	}
	h, info, leaf, err := appUpdateOpenProtectedLegacyTarget(source, false)
	if err != nil {
		parent()
		return nil, unsupported
	}
	closeAll := func() { leaf(); parent() }
	reg, err := appLegacyCleanupReadRegistration(base, true)
	if err != nil || reg.version != appVersion {
		closeAll()
		return nil, unsupported
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		closeAll()
		return nil, unsupported
	}
	manifest, err := verifyAppRelease(trust, reg.proof.manifest, reg.proof.signature)
	if err != nil || manifest.Version != reg.version || !appLegacyCleanupStartupFileMatches(h, info, manifest) {
		closeAll()
		return nil, unsupported
	}
	return closeAll, nil
}

func copyStartupExecutable() error {
	base, _, err := startupPaths()
	if err != nil {
		return err
	}
	return copyStartupExecutableFor(base, startupRequestedAction(base))
}

var errStartupPreviousTarget = errors.New("Автозапуск пока использует прежнюю копию XProxy. Отключите старый автозапуск и затем включите автозапуск текущего XProxy")

type startupDisplayState struct {
	enabled, previousTarget bool
}

func readStartupDisplayState() (startupDisplayState, error) {
	var state startupDisplayState
	sid, err := startupUser()
	if err != nil {
		return state, err
	}
	out, err := appFullUninstallCoreStartupPS(sid, `
if ($task -and $task.Enabled) { 'on ' + $script:startupActionKind }
else { 'off' }
`)
	if err != nil {
		return state, err
	}
	requested := ""
	base, baseErr := appUpdateBasePath()
	if baseErr == nil {
		requested = startupRequestedAction(base)
	}
	state, err = startupDisplayStateForTask(strings.TrimSpace(string(out)), requested)
	if err == nil && appLocalManualRelease && state.enabled && !state.previousTarget {
		// An unconfirmed pair also must not appear as a current helper.
		// This is read-only and lets the user explicitly disable it.
		state.previousTarget = startupLocalCurrentTaskBuild(base, sid) != nil
	}
	return state, err
}

// A portable launch must not report a leftover installed (or different
// legacy) task as its current autostart. No action may be redirected silently.
func startupDisplayStateForTask(result, requested string) (startupDisplayState, error) {
	switch result {
	case "off":
		return startupDisplayState{}, nil
	case "on installed", "on legacy", "on portable", "on local":
		if requested != "installed" && requested != "legacy" && requested != "portable" && requested != "local" {
			return startupDisplayState{}, errStartupTaskUnconfirmed
		}
		return startupDisplayState{enabled: true, previousTarget: requested == "legacy" && appLocalManualRelease || result != "on "+requested}, nil
	default:
		return startupDisplayState{}, errStartupTaskUnconfirmed
	}
}

// Background refresh must not redirect an enabled task. Its registered
// canonical path, not the location this process was launched from, determines
// which already-protected copy can be refreshed.
func refreshStartupExecutable() error {
	base, _, err := startupPaths()
	if err != nil {
		return err
	}
	sid, err := startupUser()
	if err != nil {
		return err
	}
	kind, err := appFullUninstallCoreStartupPS(sid, "$script:startupActionKind")
	if err != nil {
		return errors.New("Не удалось подтвердить текущий путь автозапуска XProxy; копия не обновлена")
	}
	if appLocalManualRelease {
		if strings.TrimSpace(string(kind)) != "local" || startupRequestedAction(base) != "local" {
			return errStartupPreviousTarget
		}
		return startupLocalCurrentTaskBuild(base, sid)
	}
	return refreshStartupExecutableFor(strings.TrimSpace(string(kind)), startupRequestedAction(base),
		func(kind string) error { return copyStartupExecutableFor(base, kind) })
}

func refreshStartupExecutableFor(kind, requested string, copyExe func(string) error) error {
	switch kind {
	case "installed", "legacy", "portable":
		if kind != requested {
			return errStartupPreviousTarget
		}
	default:
		return errors.New("Не найдено подтверждённое задание автозапуска XProxy; копия не обновлена")
	}
	if kind == "legacy" {
		return errStartupLocalLegacy
	}
	if kind == "installed" {
		// The historical installation already points to its canonical EXE.
		return nil
	}
	return copyExe(kind)
}

func copyStartupExecutableFor(base, kind string) error {
	if appLocalManualRelease {
		// This generic copy entry is also used by background refresh in
		// historical builds. It never grants local enrollment authority.
		return errStartupLocalConsent
	}
	if kind == "legacy" {
		return errStartupLocalLegacy
	}
	if kind == "installed" {
		unlock, err := holdConfirmedInstalledStartupExecutable(base, ownExe)
		if err != nil {
			return err
		}
		unlock()
		return nil // the only startup target is the already installed EXE
	}
	target := appUpdateScheduledCopy(base)
	if kind == "portable" {
		target = protectedStartupCopy(base)
	} else if kind != "legacy" {
		return errStartupTaskUnconfirmed
	}
	sid, err := startupUser()
	if err != nil {
		return err
	}
	if isStartupScheduledCopy(base, ownExe) {
		if !strings.EqualFold(ownExe, target) {
			return errors.New("Для смены пути автозапуска откройте текущий переносной EXE XProxy вручную")
		}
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
	if kind == "portable" || !strings.EqualFold(ownExe, installed) {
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
