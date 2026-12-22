//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const fakeStartupUserSID = "S-1-5-21-120-340-560-1001"

func TestStartupIdentityNeverUsesAlternateElevation(t *testing.T) {
	for _, tt := range []struct {
		got, interactive string
		lookup           error
		want             error
	}{
		{fakeStartupUserSID, fakeStartupUserSID, nil, nil},
		{fakeStartupUserSID, "S-1-5-21-120-340-560-1002", nil, errStartupIdentityMismatch},
		{fakeStartupUserSID, "", nil, errStartupIdentityUnknown},
		{fakeStartupUserSID, fakeStartupUserSID, errors.New("private account"), errStartupIdentityUnknown},
		{"S-1-5-32-544'; Write-Output 'unexpected", fakeStartupUserSID, nil, errStartupIdentityUnknown},
	} {
		user := func() (string, error) {
			return checkedStartupSID(func() (string, string, error) { return tt.got, tt.interactive, tt.lookup })
		}
		sid, err := user()
		if !errors.Is(err, tt.want) || (err == nil && sid != fakeStartupUserSID) {
			t.Fatalf("unexpected identity result: sid=%q error=%v want=%v", sid, err, tt.want)
		}
		if err == nil {
			continue
		}
		for _, on := range []bool{false, true} {
			change := changeStartup(on, user, func(string, startupOperation) (bool, error) {
				t.Fatal("scheduler queried before identity validation")
				return false, nil
			}, func() error {
				t.Fatal("copy attempted before identity validation")
				return nil
			})
			if !errors.Is(change, tt.want) {
				t.Fatalf("change returned %v, want %v", change, tt.want)
			}
		}
	}
}

func TestStartupMutationRequiresConfirmedTaskAndCopy(t *testing.T) {
	user := func() (string, error) { return fakeStartupUserSID, nil }
	wantErr := errors.New("cannot inspect task")
	for _, sample := range []struct {
		name      string
		on        bool
		queryErr  error
		copyErr   error
		endState  bool
		wantCalls []string
		wantErr   bool
	}{
		{"read failed", true, wantErr, nil, false, []string{"read"}, true},
		{"copy failed", true, nil, wantErr, false, []string{"read", "copy"}, true},
		{"enable unconfirmed", true, nil, nil, false, []string{"read", "copy", "enable"}, true},
		{"enable confirmed", true, nil, nil, true, []string{"read", "copy", "enable"}, false},
		{"disable unconfirmed", false, nil, nil, true, []string{"disable"}, true},
		{"disable confirmed", false, nil, nil, false, []string{"disable"}, false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			var calls []string
			err := changeStartup(sample.on, user, func(sid string, op startupOperation) (bool, error) {
				if sid != fakeStartupUserSID {
					t.Fatalf("wrong task SID: %q", sid)
				}
				calls = append(calls, [...]string{"read", "enable", "disable"}[op])
				if op == startupRead {
					return false, sample.queryErr
				}
				return sample.endState, nil
			}, func() error { calls = append(calls, "copy"); return sample.copyErr })
			if !reflect.DeepEqual(calls, sample.wantCalls) || (err != nil) != sample.wantErr {
				t.Fatalf("calls=%v err=%v, expected calls %v error=%v", calls, err, sample.wantCalls, sample.wantErr)
			}
		})
	}
}

func TestStartupDiagnosticsUseOnlySafePowerShellStderrFields(t *testing.T) {
	err := startupPowerShellError(&exec.ExitError{Stderr: []byte("private credential marker\r\n" +
		"XPROXY_STARTUP_ERROR|register|PermissionDenied|80070005\r\nC:\\Users\\OtherAccount\\profiles.dpapi\r\n")})
	msg := err.Error()
	for _, word := range []string{"создать", "отказала в доступе", "0x80070005"} {
		if !strings.Contains(msg, word) {
			t.Fatalf("stderr reason lost in %q", msg)
		}
	}
	for _, word := range []string{"OtherAccount", "credential", "profiles.dpapi", "PermissionDenied"} {
		if strings.Contains(msg, word) {
			t.Fatalf("unexpected raw stderr %q in %q", word, msg)
		}
	}
	err = startupPowerShellError(&exec.ExitError{Stderr: []byte("XPROXY_STARTUP_ERROR|evil|Access|A0000000\nsecret")})
	if strings.Contains(err.Error(), "A0000000") || strings.Contains(err.Error(), "secret") {
		t.Fatal("unrecognized error marker leaked")
	}
}

func TestStartupPowerShellActuallyEmitsSafeReason(t *testing.T) {
	_, err := ps(startupPowerShellEnvelope(`
$stage = 'query'
throw [System.UnauthorizedAccessException]::new('private username and path marker')
`))
	var status *exec.ExitError
	if !errors.As(err, &status) || len(status.Stderr) == 0 {
		t.Fatalf("native PowerShell did not return a stderr record: %T", err)
	}
	safe := startupPowerShellError(err).Error()
	if strings.Contains(string(status.Stderr), "private username") || !strings.Contains(safe, "0x80070005") {
		t.Fatalf("PowerShell reason unavailable or not sanitized: %v", safe)
	}
	// The production prelude validates PowerShell's native identity before
	// contacting Task Scheduler. Execute only that prefix against a fake SID.
	head, _, ok := strings.Cut(startupPSPrelude, "$taskName =")
	if !ok {
		t.Fatal("task identity guard missing")
	}
	_, err = ps(startupPowerShellEnvelope(fmt.Sprintf("$expectedSid = '%s'\n", fakeStartupUserSID) + head))
	if err == nil || !errors.Is(startupPowerShellError(err), errStartupIdentityMismatch) {
		t.Fatalf("native alternate SID guard did not reject: %v", err)
	}
}

func TestStartupMovedAndUnreadableEXEHint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "XProxy.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := readStartupExecutable(path, false); err != nil || string(b) != "fixture" {
		t.Fatalf("read fixture failed: %v", err)
	}
	if err := os.Rename(path, filepath.Join(dir, "new.exe")); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		path string
		hint string
		inst bool
	}{
		{path, "перемещён или удалён", false},
		{dir, "Не удалось прочитать", false},
		{path, "переносная версия её не заменит", true},
	} {
		b, err := readStartupExecutable(tt.path, tt.inst)
		if len(b) != 0 || err == nil || !strings.Contains(err.Error(), tt.hint) || strings.Contains(err.Error(), dir) {
			t.Fatalf("unexpected read diagnosis: %v", err)
		}
	}
}

func TestRefreshConfirmedStartupCopyUsesOneFreshStatus(t *testing.T) {
	failure := errors.New("test error")
	for _, tc := range []struct {
		name      string
		on        bool
		readErr   error
		copyErr   error
		wantKnown bool
		wantCopy  int
		wantErr   error
	}{
		{name: "disabled", wantKnown: true},
		{name: "enabled", on: true, wantKnown: true, wantCopy: 1},
		{name: "failed scheduler read", on: true, readErr: failure, wantErr: failure},
		{name: "failed copy", on: true, copyErr: failure, wantKnown: true, wantCopy: 1, wantErr: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readCalls, copyCalls := 0, 0
			r := refreshConfirmedStartupCopy(
				func() (bool, error) { readCalls++; return tc.on, tc.readErr },
				func() error { copyCalls++; return tc.copyErr },
			)
			if readCalls != 1 || copyCalls != tc.wantCopy || r.known != tc.wantKnown ||
				(r.known && r.enabled != tc.on) || !errors.Is(r.err, tc.wantErr) {
				t.Fatalf("read count=%d, copy count=%d, status=%+v", readCalls, copyCalls, r)
			}
		})
	}
}

func TestUpdateStartupCopyTaskIsNonblockingAndSerialized(t *testing.T) {
	var update updateStartupCopyTask
	release := make(chan struct{})
	notified := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	if !update.start(
		func() startupCopyResult {
			<-release
			return startupCopyResult{enabled: true, known: true}
		},
		func() { close(notified) },
	) || !update.pending() {
		t.Fatal("startup copy not registered before asynchronous work")
	}
	if _, ok := update.take(); ok {
		t.Fatal("operation should not complete while the worker is blocked")
	}
	if update.start(func() startupCopyResult { return startupCopyResult{} }, func() {}) {
		t.Fatal("another operation was allowed to race the copy")
	}
	close(release)
	released = true
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not notify after completing")
	}
	// The operation remains pending until the UI processes the result.
	if !update.pending() {
		t.Fatal("pending ended before the UI handled the result")
	}
	r, ok := update.take()
	if !ok || !r.enabled || !r.known || r.err != nil || update.pending() {
		t.Fatal("operation did not release its serialization gate after delivery")
	}
	if _, ok := update.take(); ok {
		t.Fatal("same result was delivered twice")
	}
}

func TestStartupValidationReportsOnlyAllowlistedReason(t *testing.T) {
	for _, tt := range []struct {
		reason string
		want   string
	}{
		{"action", "тип или число действий"},
		{"action-path", "путь запуска XProxy"},
		{"arguments", "параметры запуска"},
		{"principal", "режим входа или уровень прав"},
		{"principal-user", "учётная запись запуска"},
		{"trigger", "условие запуска"},
		{"trigger-user", "учётная запись входа"},
		{"future-reason", "определение задания XProxy"},
		{"", "определение задания XProxy"},
	} {
		t.Run(tt.reason, func(t *testing.T) {
			line := "XPROXY_STARTUP_ERROR|validate|InvalidOperation|80131501"
			if tt.reason != "" {
				line += "|" + tt.reason
			}
			err := startupPowerShellError(&exec.ExitError{Stderr: []byte(line + "\r\nprivate account SID and path\r\n")})
			for _, want := range []string{tt.want, "оставлено без изменений", "0x80131501"} {
				if !errors.Is(err, errStartupTaskUnconfirmed) || !strings.Contains(err.Error(), want) {
					t.Fatalf("expected protected diagnostic %q; got %v", want, err)
				}
			}
			if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "future-reason") {
				t.Fatalf("untrusted diagnostic escaped allowlist: %v", err)
			}
		})
	}
}

func TestStartupConfirmTaskChecksSyntheticDefinition(t *testing.T) {
	// No COM, administrator privileges, task changes or Windows configuration
	// are needed to run the real PowerShell validator against this object.
	const fixture = `
$stage = 'validate'
$expectedSid = 'S-1-5-21-120-340-560-1001'
$exe = 'C:\fixture\XProxy.exe'
function TaskItems($entry) {
    $items = [pscustomobject] @{ Count = 1; Value = $entry }
    $items | Add-Member -MemberType ScriptMethod -Name Item -Value { param($index) $this.Value }
    return $items
}
$a = [pscustomobject] @{ Type = 0; Path = $exe; Arguments = '--startup' }
$t = [pscustomobject] @{ Type = 9; UserId = $expectedSid }
$p = [pscustomobject] @{ LogonType = 3; RunLevel = 1; UserId = $expectedSid }
$d = [pscustomobject] @{ Actions = (TaskItems $a); Principal = $p; Triggers = (TaskItems $t) }
$task = [pscustomobject] @{ Definition = $d }
`
	for _, tt := range []struct {
		name, mutation, reason string
	}{
		{"matching", "", ""},
		{"missing", "$task = $null", ""},
		{"second action", "$d.Actions.Count = 2", "action"},
		{"wrong path", "$a.Path = 'private-path'", "action-path"},
		{"wrong arguments", "$a.Arguments = '--STARTUP'", "arguments"},
		{"wrong logon mode", "$p.LogonType = 2", "principal"},
		{"invalid principal SID", "$p.UserId = 'S-1-invalid-private'", "principal-user"},
		{"wrong trigger type", "$t.Type = 1", "trigger"},
		{"wrong trigger SID", "$t.UserId = 'S-1-5-21-120-340-560-1002'", "trigger-user"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := ps(startupPowerShellEnvelope(startupPSConfirmTask + fixture + tt.mutation + "\nConfirmTask $task\n'OK'\n"))
			if tt.reason == "" {
				if err != nil || strings.TrimSpace(string(b)) != "OK" {
					t.Fatalf("valid synthetic definition rejected: %q, %v", b, err)
				}
				return
			}
			safe := startupPowerShellError(err)
			var status *exec.ExitError
			if !errors.As(err, &status) || !strings.HasSuffix(strings.TrimSpace(string(status.Stderr)), "|"+tt.reason) ||
				!errors.Is(safe, errStartupTaskUnconfirmed) || strings.Contains(strings.ToLower(safe.Error()), "private") {
				t.Fatalf("expected allowlisted %s rejection: %v", tt.reason, safe)
			}
		})
	}
}

func TestStartupRecoveryCreatesMissingCopyOnlyForConfirmedTask(t *testing.T) {
	for _, tt := range []struct {
		name    string
		enabled bool
		err     error
	}{
		{"confirmed enabled", true, nil},
		{"absent", false, nil},
		{"disabled", false, nil},
		{"foreign", false, errStartupTaskUnconfirmed},
		{"identity unknown", false, errStartupIdentityUnknown},
		{"query failed", false, errors.New("unavailable")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "startup", "XProxy.exe")
			const fixture = "source executable fixture"
			known := tt.err == nil
			wantCopy := tt.enabled && known
			result := refreshConfirmedStartupCopy(func() (bool, error) {
				return tt.enabled, tt.err
			}, func() error { return atomicWrite(target, []byte(fixture)) })
			b, err := os.ReadFile(target)
			if result.known != known || !errors.Is(result.err, tt.err) {
				t.Fatalf("unexpected status: %#v", result)
			}
			if wantCopy && (err != nil || string(b) != fixture) {
				t.Fatalf("missing copy was not recovered: %v", err)
			}
			if !wantCopy && !os.IsNotExist(err) {
				t.Fatalf("unconfirmed copy should remain absent: %v", err)
			}
		})
	}
}
