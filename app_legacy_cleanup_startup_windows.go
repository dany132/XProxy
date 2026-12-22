//go:build windows

package main

import (
	"errors"
	"strings"
)

// Name-based DeleteTask requires an immutable task leaf and a verified
// namespace that does not let other principals replace it. The exact stock
// Scheduler-root create-only grants are not accepted on the task leaf.
const appLegacyCleanupStartupProofPS = startupPSTaskNamespace + `
function ProtectedLegacyTaskObject($thing) {
    return (ProtectedLegacyTaskDescriptor ([string] $thing.GetSecurityDescriptor(5)))
}
function ProtectedLegacyTaskDescriptor([string] $sddl) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $trusted = @('S-1-5-18','S-1-5-32-544')
    if (!$sd.Owner -or $sd.Owner.Value -cnotin $trusted -or !$sd.DiscretionaryAcl) { return $false }
    # Write/add/rename/delete plus ability to modify owner or DACL.
    $mutate = 0x520D0156
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce]) { return $false }
        if ($ace.AceQualifier -eq 'AccessAllowed' -and ($ace.AccessMask -band $mutate) -ne 0 -and
            $ace.SecurityIdentifier.Value -cnotin $trusted) { return $false }
    }
    return $true
}
function LegacyStartupFingerprint($candidate) {
    ConfirmTask $candidate
    if (!$candidate) { return 'absent' }
    $leafSD = [string] $candidate.GetSecurityDescriptor(5)
    $rootSD = [string] $root.GetSecurityDescriptor(5)
    if (!(ProtectedLegacyTaskDescriptor $leafSD) -or !(ProtectedStartupTaskNamespace $rootSD)) { return 'retained' }
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 262144
    $source = [System.IO.StringReader]::new([string]$candidate.Xml)
    try {
        $reader = [System.Xml.XmlReader]::Create($source, $settings)
        try {
            $xml = [System.Xml.XmlDocument]::new()
            $xml.XmlResolver = $null
            $xml.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $source.Dispose() }
    $ns = [System.Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $enabled = $xml.SelectNodes('/t:Task/t:Settings/t:Enabled', $ns)
    if ($enabled.Count -gt 1) { throw 'Unexpected task enable state' }
    if ($enabled.Count -eq 1) { [void]$enabled[0].ParentNode.RemoveChild($enabled[0]) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $sep = [string][char]10
        $raw = [Text.Encoding]::UTF8.GetBytes($xml.OuterXml + $sep + $leafSD + $sep + $rootSD)
        return [BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}
`

func appLegacyCleanupStartupProof(sid string) (string, bool) {
	out, err := appFullUninstallCoreStartupPS(sid, appLegacyCleanupStartupProofPS+"\nLegacyStartupFingerprint $task\n")
	if err != nil {
		return "", true // don't delete an unconfirmed task
	}
	state := strings.TrimSpace(string(out))
	if state == "absent" {
		return "", false
	}
	if !appUpdateDigestPattern.MatchString(state) {
		return "", true
	}
	return state, false
}

func appLegacyCleanupRemoveStartup(sid, proof string) error {
	if !appUpdateDigestPattern.MatchString(proof) {
		return errors.New("Не подтверждена задача автозапуска XProxy")
	}
	out, err := appFullUninstallCoreStartupPS(sid, appLegacyCleanupStartupProofPS+"\n$approved = '"+proof+"'\n"+appLegacyCleanupStartupRemovePS)
	if err != nil || strings.TrimSpace(string(out)) != "absent" {
		return errors.New("Автозапуск изменился или Планировщик не подтвердил удаление задачи XProxy")
	}
	return nil
}

const appLegacyCleanupStartupRemovePS = `
$stage = 'validate'
if (!$task -or $task.Enabled -or (LegacyStartupFingerprint $task) -cne $approved) {
    throw 'Task changed or was not disabled'
}
$stage = 'remove'
$fresh = ReadExactTask
if (!$fresh -or $fresh.Enabled -or (LegacyStartupFingerprint $fresh) -cne $approved -or
    $fresh.GetInstances(0).Count -ne 0) { throw 'Task changed or is running' }
$root.DeleteTask($taskName, 0)
$stage = 'verify'
if (ReadExactTask) { throw 'Task was not removed' }
'absent'
`

// An ordinary uninstall only removes this Windows account's exact new,
// direct installed task. Leave independent portable/legacy tasks unchanged.
func appSetupRemoveOwnDirectStartup() error {
	sid, err := startupUser()
	if err != nil {
		return err
	}
	out, err := appFullUninstallCoreStartupPS(sid, appLegacyCleanupStartupProofPS+appSetupDirectStartupPreRemovePS+appLegacyCleanupStartupRemovePS)
	if err != nil || (strings.TrimSpace(string(out)) != "absent" && strings.TrimSpace(string(out)) != "not-installed") {
		return errors.New("Не удалось безопасно удалить задачу автозапуска установленного XProxy. Программа не удалена")
	}
	return nil
}

const appSetupDirectStartupPreRemovePS = `
$stage = 'validate'
foreach ($candidate in $root.GetTasks(1)) {
    if (($candidate.Name -like 'XProxy Logon*') -and ($candidate.Name -ine $taskName)) {
        throw 'An independent XProxy startup task is present.'
    }
}
if (!$task -or $script:startupActionKind -cne 'installed') { 'not-installed'; exit 0 }
$approved = LegacyStartupFingerprint $task
if ($approved -cnotmatch '^[a-f0-9]{64}$' -or $task.GetInstances(0).Count -ne 0) {
    throw 'The installed task is not immutable or is in use.'
}
if ($task.Enabled) { $task.Enabled = $false }
$task = ReadExactTask
`
