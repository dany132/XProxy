//go:build windows

package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The production XML validator must recognize both exact XProxy locations
// during migration, without treating a same-name binary elsewhere, a changed
// action or another account's task as ours. This never accesses Task Scheduler.
const startupMigrationTaskFixturePS = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$expectedSid = 'S-1-5-21-111-222-333-1001'
$otherSid = 'S-1-5-21-111-222-333-1002'
$taskName = 'XProxy Logon ' + $expectedSid
$exe = 'C:\Program Files\XProxy\startup\XProxy.exe'
$portableExe = 'C:\Program Files\XProxyStartup\startup\XProxy.exe'
$localExe = 'C:\Program Files\XProxy\startup-local\XProxy.exe'
$installedExe = 'C:\Program Files\XProxyApp\XProxy.exe'
function NewFixtureTask([string]$command, [string]$arguments, [string]$principal, [string]$trigger) {
    $xml = @"
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><UserId>$trigger</UserId><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>$principal</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Actions Context="Author"><Exec><Command>$command</Command><Arguments>$arguments</Arguments></Exec></Actions>
</Task>
"@
    return [pscustomobject] @{ Name = $taskName; Path = '\' + $taskName; Xml = $xml; Enabled = $false }
}
`

func TestStartupMigrationUsesThreeExactOwnedTaskActions(t *testing.T) {
	// Check the explicit action classification as well as fail-closed stage
	// identifiers. The SID is fabricated and used only in in-memory task XML.
	for _, tc := range []struct {
		name, input, want string
	}{
		{"missing-task", "$task = $null", "none"},
		{"stock-legacy-action", "$task = NewFixtureTask $exe '--startup' $expectedSid $expectedSid", "legacy"},
		{"stock-portable-action", "$task = NewFixtureTask $portableExe '--startup' $expectedSid $expectedSid", "portable"},
		{"stock-installed-action", "$task = NewFixtureTask $installedExe '--startup' $expectedSid $expectedSid", "installed"},
		{"similarly-named-directory", `$task = NewFixtureTask 'C:\Program Files\XProxyStartup Old\startup\XProxy.exe' '--startup' $expectedSid $expectedSid`, "refused:action-path"},
		{"portable-copy-outside-protected-root", `$task = NewFixtureTask 'C:\Users\fixture\Desktop\XProxy.exe' '--startup' $expectedSid $expectedSid`, "refused:action-path"},
		{"wrong-arguments", "$task = NewFixtureTask $portableExe '--not-startup' $expectedSid $expectedSid", "refused:arguments"},
		{"different-task-identity", "$task = NewFixtureTask $portableExe '--startup' $expectedSid $expectedSid; $task.Path += ' copy'", "refused:definition"},
		{"different-principal", "$task = NewFixtureTask $portableExe '--startup' $otherSid $expectedSid", "refused:principal-user"},
		{"different-trigger-account", "$task = NewFixtureTask $portableExe '--startup' $expectedSid $otherSid", "refused:trigger-user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := startupMigrationTaskFixturePS + startupPSConfirmTask + "\n" + tc.input + "\n" + `
try {
    ConfirmTask $task
    $script:startupActionKind
} catch {
    'refused:' + $script:startupReason
}
`
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			out, err := hidden(ctx, systemExe(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
			if got := strings.TrimSpace(string(out)); err != nil || got != tc.want {
				t.Fatalf("task validation: got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

// The first script validates an existing task XML. These stubs exercise the
// actual second script's update/create guards against a synthetic scheduler.
// Deliberately never run the production prelude (which would connect to COM).
const startupMigrationTaskMutationFixturePS = `
$script:fixtureMode = 'normal'
$script:fixtureReads = 0
$script:fixtureUpdates = 0
$script:fixtureCreates = 0
$taskSDDL = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)'
$stockSDDL = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;CI;0x00120116;;;AU)(A;CI;0x00120116;;;LS)(A;CI;0x00120116;;;NS)(A;OICIIO;FA;;;CO)'
$identity = [pscustomobject] @{ Name = 'fixture' }
$requestedStartupAction = 'portable'
function ExpectedFixtureTarget {
    if ($requestedStartupAction -ceq 'local') { return $localExe }
    if ($requestedStartupAction -ceq 'installed') { return $installedExe }
    return $portableExe
}
$root = [pscustomobject] @{ SDDL = $stockSDDL }
$root | Add-Member ScriptMethod GetSecurityDescriptor {
    param([int]$flags)
    return $this.SDDL
}
$root | Add-Member ScriptMethod RegisterTaskDefinition {
    param($name, $definition, $flags, $uid, $password, $type, $sddl)
    if ($name -cne $taskName -or $flags -ne 60 -or $uid -cne $expectedSid -or $null -ne $password -or $type -ne 3 -or $null -ne $sddl -or
        $definition.Settings.Enabled -or $definition.Actions.Next.Path -cne (ExpectedFixtureTarget) -or $definition.Actions.Next.Arguments -cne '--startup') {
        throw 'Fixture requires a disabled, update-only portable action without ACL rewrite.'
    }
    $script:fixtureUpdates++
    $script:fixtureCurrent = NewMigratingFixtureTask (ExpectedFixtureTarget)
    if ($script:fixtureMode -eq 'changed-after') { $script:fixtureCurrent.SDDL += '(A;;FW;;;AU)' }
}
$root | Add-Member ScriptMethod RegisterTask {
    param($name, $definition, $flags, $uid, $password, $type, $sddl)
    if ($name -cne $taskName -or $flags -ne 58 -or $uid -cne $expectedSid -or $null -ne $password -or $type -ne 3 -or
        $script:fixtureCurrent -or $sddl -cne 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)') {
        throw 'Creation must be disabled and create-only, with exact SYSTEM/admin ACL.'
    }
    $doc = [xml] $definition
    if ($doc.Task.Settings.Enabled -cne 'false' -or $doc.Task.Actions.Exec.Command -cne (ExpectedFixtureTarget) -or
        $doc.Task.Principals.Principal.UserId -cne $expectedSid -or $doc.Task.Triggers.LogonTrigger.UserId -cne $expectedSid) {
        throw 'Wrong disabled configuration or protected startup target.'
    }
    $script:fixtureCreates++
    $script:fixtureCurrent = NewMigratingFixtureTask (ExpectedFixtureTarget)
    $script:fixtureCurrent.SDDL = $sddl
    if ($script:fixtureMode -ceq 'new-dacl-modified') { $script:fixtureCurrent.SDDL += '(A;;FW;;;AU)' }
}

function NewMigratingFixtureTask([string]$command) {
    $fixture = NewFixtureTask $command '--startup' $expectedSid $expectedSid
    $actions = [pscustomobject] @{ Next = $null }
    $actions | Add-Member ScriptMethod Clear { $this.Next = $null }
    $actions | Add-Member ScriptMethod Create {
        param([int]$kind)
        if ($kind -ne 0) { throw 'Fixture accepts only an exec action.' }
        $this.Next = [pscustomobject] @{ Path = ''; Arguments = '' }
        return $this.Next
    }
    $fixture | Add-Member NoteProperty Definition ([pscustomobject] @{
        Settings = [pscustomobject] @{ Enabled = $false }; Actions = $actions
    })
    $fixture | Add-Member NoteProperty SDDL $taskSDDL
    $fixture | Add-Member NoteProperty Instances 0
    $fixture | Add-Member ScriptMethod GetSecurityDescriptor { param([int]$flags) return $this.SDDL }
    $fixture | Add-Member ScriptMethod GetInstances { param([int]$flags) return [pscustomobject] @{ Count = $this.Instances } }
    return $fixture
}
function ReadExactTask {
    $script:fixtureReads++
    if ($script:fixtureMode -eq 'changed-before' -and $script:fixtureReads -eq 1) {
        $script:fixtureCurrent.Xml = $script:fixtureCurrent.Xml + ' '
    }
    if ($script:fixtureMode -eq 'changed-root-before' -and $script:fixtureReads -eq 1) {
        $root.SDDL += '(A;CI;0x00000040;;;AU)'
    }
    return $script:fixtureCurrent
}
function New-ScheduledTaskAction {
    param($Execute, $Argument)
    return [pscustomobject] @{ Path = $Execute; Args = $Argument }
}
function New-ScheduledTaskTrigger { param([switch]$AtLogOn, $User) return $User }
function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) return $UserId }
function New-ScheduledTaskSettingsSet { param($ExecutionTimeLimit, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries) return 'synthetic settings' }
function Register-ScheduledTask {
    param($TaskPath, $TaskName, $Action, $Trigger, $Principal, $Settings, $Description, [switch]$Force)
    if ($Force -or $TaskPath -cne '\' -or $TaskName -cne ('XProxy Logon ' + $expectedSid) -or $script:fixtureCurrent -or
        $Action.Path -cne $portableExe -or $Action.Args -cne '--startup') {
        throw 'Fixture requires create-only portable action.'
    }
    $script:fixtureCreates++
    $script:fixtureCurrent = NewMigratingFixtureTask $portableExe
    $script:fixtureCurrent.Enabled = $true
}
$script:fixtureCurrent = NewMigratingFixtureTask $exe
`

func TestStartupMigrationSchedulerMutationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"fresh-create-only", "$script:fixtureCurrent = $null", "portable:true:0:1"},
		{"local-fresh-create-protected", "$requestedStartupAction='local'; $script:fixtureCurrent=$null", "local:true:0:1"},
		{"local-existing-enable-protected", "$requestedStartupAction='local'; $script:fixtureCurrent=NewMigratingFixtureTask $localExe", "local:true:0:0"},
		{"local-disabled-previous-portable", "$requestedStartupAction='local'; $script:fixtureCurrent=NewMigratingFixtureTask $portableExe", "local:true:1:0"},
		{"local-previous-enabled-untouched", "$requestedStartupAction='local'; $script:fixtureCurrent=NewMigratingFixtureTask $portableExe; $script:fixtureCurrent.Enabled=$true", "refused:legacy-enabled:true:0:0"},
		{"local-previous-foreign-acl-refused", "$requestedStartupAction='local'; $script:fixtureCurrent.SDDL+='(A;;FW;;;AU)'", "refused:task-security:false:0:0"},
		{"legacy-mode-refused", "$requestedStartupAction='legacy'", "refused:legacy-target:false:0:0"},
		{"disabled-legacy-update-only", "", "portable:true:1:0"},
		{"existing-portable-enable-only", "$script:fixtureCurrent = NewMigratingFixtureTask $portableExe", "portable:true:0:0"},
		{"new-portable-dacl-modified-stays-disabled", "$script:fixtureCurrent = $null; $script:fixtureMode = 'new-dacl-modified'", "refused:task-security:false:0:1"},
		{"existing-portable-untrusted", "$script:fixtureCurrent = NewMigratingFixtureTask $portableExe; $script:fixtureCurrent.SDDL += '(A;;FW;;;AU)'", "refused:task-security:false:0:0"},
		{"disabled-installed-to-portable", "$script:fixtureCurrent = NewMigratingFixtureTask $installedExe", "portable:true:1:0"},
		{"enabled-installed-to-portable-refused", "$script:fixtureCurrent = NewMigratingFixtureTask $installedExe; $script:fixtureCurrent.Enabled = $true", "refused:legacy-enabled:true:0:0"},
		{"running-installed-to-portable-refused", "$script:fixtureCurrent = NewMigratingFixtureTask $installedExe; $script:fixtureCurrent.Instances = 1", "refused:legacy-enabled:false:0:0"},
		{"untrusted-installed-to-portable-refused", "$script:fixtureCurrent = NewMigratingFixtureTask $installedExe; $script:fixtureCurrent.SDDL += '(A;;FW;;;AU)'", "refused:task-security:false:0:0"},
		{"new-installed-create-disabled-first", "$requestedStartupAction = 'installed'; $script:fixtureCurrent = $null", "installed:true:0:1"},
		{"new-installed-dacl-modified-stays-disabled", "$requestedStartupAction = 'installed'; $script:fixtureCurrent = $null; $script:fixtureMode = 'new-dacl-modified'", "refused:task-security:false:0:1"},
		{"disabled-legacy-to-installed", "$requestedStartupAction = 'installed'", "installed:true:1:0"},
		{"disabled-portable-to-installed", "$requestedStartupAction = 'installed'; $script:fixtureCurrent = NewMigratingFixtureTask $portableExe", "installed:true:1:0"},
		{"enabled-legacy-not-migrated-implicitly", "$requestedStartupAction = 'installed'; $script:fixtureCurrent.Enabled = $true", "refused:legacy-enabled:true:0:0"},
		{"legacy-still-enabled", "$script:fixtureCurrent.Enabled = $true", "refused:legacy-enabled:true:0:0"},
		{"legacy-still-running", "$script:fixtureCurrent.Instances = 1", "refused:legacy-enabled:false:0:0"},
		{"legacy-leaf-untrusted", "$script:fixtureCurrent.SDDL += '(A;;FW;;;AU)'", "refused:task-security:false:0:0"},
		{"root-delete-child-grant", "$root.SDDL += '(A;CI;0x00000040;;;AU)'", "refused:task-security:false:0:0"},
		{"root-write-dacl-grant", "$root.SDDL += '(A;CI;WD;;;AU)'", "refused:task-security:false:0:0"},
		{"unknown-root-modify-mask", "$root.SDDL = $root.SDDL.Replace('0x00120116;;;AU', '0x00120114;;;AU')", "refused:task-security:false:0:0"},
		{"root-changed-before-update", "$script:fixtureMode = 'changed-root-before'", "refused:task-changed:false:0:0"},
		{"definition-changed-before-update", "$script:fixtureMode = 'changed-before'", "refused:task-changed:false:0:0"},
		{"descriptor-changed-after-update", "$script:fixtureMode = 'changed-after'", "refused:task-changed:false:1:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := startupMigrationTaskFixturePS + startupPSConfirmTask + startupMigrationTaskMutationFixturePS + "\n" + tc.input + "\n" + `
$task = $script:fixtureCurrent
ConfirmTask $task
try {
` + startupPSEnable + `

    $enabled = ([bool]$script:fixtureCurrent.Enabled).ToString().ToLowerInvariant()
    $counts = [string]$script:fixtureUpdates + ':' + [string]$script:fixtureCreates

    $script:startupActionKind + ':' + $enabled + ':' + $counts
} catch {

    $enabled = ([bool]$script:fixtureCurrent.Enabled).ToString().ToLowerInvariant()
    $counts = [string]$script:fixtureUpdates + ':' + [string]$script:fixtureCreates

    'refused:' + $script:startupReason + ':' + $enabled + ':' + $counts
}
`
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			out, err := hidden(ctx, systemExe(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
			if got := strings.TrimSpace(string(out)); err != nil || got != tc.want {
				t.Fatalf("task migration: got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

// Exercise the BAT's real scheduler mutation script, without calling the
// native scheduler. Both exact XProxy locations must still require the same
// approved XML/ACL fingerprint, a disabled idle task, and a fresh read.
const startupCleanupTaskMutationFixturePS = `
$script:fixtureDeletes = 0
$root | Add-Member ScriptMethod DeleteTask {
    param([string]$name, [int]$flags)
    if ($name -cne $taskName -or $flags -ne 0) { throw 'Fixture requires an exact single task deletion.' }
    $script:fixtureDeletes++
    if ($script:fixtureMode -ne 'failed-delete') {
        $script:fixtureCurrent = $null
    }
}
function ReadExactTask {
    $script:fixtureReads++
    if ($script:fixtureMode -eq 'changed-before' -and $script:fixtureReads -eq 1) {
        $script:fixtureCurrent = NewMigratingFixtureTask $portableExe
    }
    return $script:fixtureCurrent
}
`

func TestLegacyCleanupSchedulerMutationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name, prepare, mutate, want string
	}{
		{"disabled-legacy", "", "", "absent:1"},
		{"disabled-portable", "$script:fixtureCurrent = NewMigratingFixtureTask $portableExe", "", "absent:1"},
		{"already-missing", "", "$task = $null; $script:fixtureCurrent = $null", "refused:validate:0"},
		{"enabled", "", "$script:fixtureCurrent.Enabled = $true", "refused:validate:0"},
		{"running", "", "$script:fixtureCurrent.Instances = 1", "refused:remove:0"},
		{"changed-root-access", "", "$root.SDDL += '(A;CI;0x00000040;;;AU)'", "refused:validate:0"},
		{"changed-task-access", "", "$script:fixtureCurrent.SDDL += '(A;;FW;;;AU)'", "refused:validate:0"},
		{"changed-approved-fingerprint", "", "$approved = 'a' * 64", "refused:validate:0"},
		{"changed-action-at-repeat-read", "", "$script:fixtureMode = 'changed-before'", "refused:remove:0"},
		{"unconfirmed-absence-after-delete", "", "$script:fixtureMode = 'failed-delete'", "refused:verify:1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := startupMigrationTaskFixturePS + startupPSConfirmTask + startupMigrationTaskMutationFixturePS +
				startupCleanupTaskMutationFixturePS + appLegacyCleanupStartupProofPS + "\n" + tc.prepare + "\n" + `
$task = $script:fixtureCurrent
$approved = LegacyStartupFingerprint $task
` + "\n" + tc.mutate + "\n" + `
try {
    $result = . {
` + appLegacyCleanupStartupRemovePS + `
    }
    $result + ':' + $script:fixtureDeletes
} catch {
    'refused:' + $stage + ':' + $script:fixtureDeletes
}
`
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			out, err := hidden(ctx, systemExe(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
			if got := strings.TrimSpace(string(out)); err != nil || got != tc.want {
				t.Fatalf("cleanup task mutation: got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}
