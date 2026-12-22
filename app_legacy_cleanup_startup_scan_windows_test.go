//go:build windows

package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Exercise the exact PowerShell test for startup-copy presence. The entire
// scheduler and task objects below are synthetic; no system task or file is
// created, queried, disabled or deleted. Use the genuine fingerprint routine
// over actual Windows security descriptors supplied only by the fake objects.
const legacyStartupScanFixture = `
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$taskName = 'XProxy Logon S-1-5-21-99'
$fixtureTask = [pscustomobject] @{
    Name = $taskName
    Trusted = $true
    Xml = '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>false</Enabled></Settings></Task>'
}
$fixtureTask | Add-Member ScriptMethod GetSecurityDescriptor { param([int]$flags) return 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)' }
$root = [pscustomobject] @{ Names = @(); Trusted = $true; FailQuery = $false }
$root | Add-Member ScriptMethod GetSecurityDescriptor {
    param([int]$flags)
    $stock = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;CI;0x00120116;;;AU)(A;CI;0x00120116;;;LS)(A;CI;0x00120116;;;NS)(A;OICIIO;FA;;;CO)'
    if (!$this.Trusted) { return $stock + '(A;CI;0x00000040;;;AU)' }
    return $stock
}
$root | Add-Member ScriptMethod GetTasks {
    param([int]$flags)
    if ($flags -ne 1 -or $this.FailQuery) { throw 'Synthetic enumeration failure' }
    foreach ($name in $this.Names) { [pscustomobject] @{ Name = $name } }
}
$fixtureFresh = $null
$fixtureReadFails = $false
function ReadExactTask {
    if ($fixtureReadFails) { throw 'Synthetic exact query failure' }
    return $fixtureFresh
}
function ConfirmTask($candidate) {
    if ($candidate -and $candidate.Name -cne $taskName) { throw 'Synthetic task identity mismatch' }
}
$approved = ''
`

func TestAppLegacyCleanupStartupCopySchedulerObservation(t *testing.T) {
	for _, tc := range []struct {
		name, state, want string
		wantErr           bool
	}{
		{"stock-root-and-no-xproxy-task", `$root.Names = @('Unrelated backup')`, "absent", false},
		{"untrusted-root-and-no-xproxy-task", `$root.Trusted = $false; $root.Names = @('Unrelated backup')`, "absent", false},
		{"foreign-hidden-task", `$root.Trusted = $false; $root.Names = @('xproxy logon S-1-5-21-98')`, "retained", false},
		{"root-query-error", `$root.FailQuery = $true`, "", true},
		{"exact-query-error", `$fixtureReadFails = $true`, "", true},
		{"enumerated-own-missing-from-exact-query", `$root.Names = @($taskName)`, "retained", false},
		{"exact-own-missing-from-enumeration", `$fixtureFresh = $fixtureTask; $approved = LegacyStartupFingerprint $fixtureTask`, "retained", false},
		{"own-task-without-proof", `$root.Names = @($taskName); $fixtureFresh = $fixtureTask`, "retained", false},
		{"own-task-with-valid-proof", `$root.Names = @($taskName); $fixtureFresh = $fixtureTask; $approved = LegacyStartupFingerprint $fixtureTask`, "known-own", false},
		{"own-task-with-changed-proof", `$root.Names = @($taskName); $fixtureFresh = $fixtureTask; $approved = 'a' * 64`, "retained", false},
		{"own-task-with-proof-but-untrusted-root", `$root.Names = @($taskName); $fixtureFresh = $fixtureTask; $approved = LegacyStartupFingerprint $fixtureTask; $root.Trusted = $false`, "retained", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := appLegacyCleanupStartupProofPS + legacyStartupScanFixture + "\n" + tc.state + "\n" + appLegacyCleanupStartupCopyTaskCheckPS
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			engine := systemExe(`WindowsPowerShell\v1.0\powershell.exe`)
			out, err := hidden(ctx, engine, "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
			if tc.wantErr {
				if err == nil || !strings.Contains(string(out), "Synthetic ") || appLegacyCleanupStartupTaskResult(out, err, "") {
					t.Fatalf("query failure was not retained: %q, %v", out, err)
				}
				return
			}
			if got := strings.TrimSpace(string(out)); err != nil || got != tc.want {
				t.Fatalf("scheduler observation: got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}
