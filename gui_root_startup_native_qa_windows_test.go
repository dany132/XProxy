//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestProtectedWorkspaceSoftFailureKeepsNativeDashboardAndData(t *testing.T) {
	// Neither configuration nor OS paths on the test host are examined.
	// The package-visible workspace binding is already the final synthetic
	// work area, and the synthetic inherited environment is deliberately wrong.
	originalWorkspace, originalWin, originalControls, originalInteractive := guiRuntimeWorkspace, win, controls, interactive
	originalState, originalLocked, originalBusy, originalActive := state, locked, busy, active
	originalBrowserIdentity := confirmedProfileIdentity
	t.Cleanup(func() {
		guiRuntimeWorkspace, win, controls, interactive = originalWorkspace, originalWin, originalControls, originalInteractive
		state, locked, busy, active = originalState, originalLocked, originalBusy, originalActive
		confirmedProfileIdentity = originalBrowserIdentity
	})
	confirmedProfileIdentity = profileIdentitySession{}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	class := utf("XProxyQAWorkingRootSoftFailure")
	instance := moduleHandle()
	proc := syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		if m == 2 {
			return 0
		} // test never flushes the real app's settings/tray
		return wnd(h, m, w, l)
	})
	wc := wndClass{WndProc: proc, Instance: instance, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("cannot register fixture HWND class")
	}
	defer call("UnregisterClassW", uintptr(unsafe.Pointer(class)), instance)

	// A folder vanishing, a stale/untrusted folder, and a regular file at the
	// canonical folder name are all safe to encounter during a normal boot.
	// Windows temp parents need not themselves pass the real system ACL check.
	for _, mode := range []string{"absent", "legacy", "wrong-type", "redirected"} {
		run := func() {
			root := finalBootstrapFixturePath(t, t.TempDir())
			local := filepath.Join(root, "local")
			if err := os.MkdirAll(filepath.Join(local, "XProxy"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("LOCALAPPDATA", local)
			t.Setenv("ProgramFiles", filepath.Join(root, "not-the-bound-folder"))
			workspace := filepath.Join(root, "XProxy")
			unrelated := filepath.Join(root, "unrelated")
			if err := os.MkdirAll(unrelated, 0700); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(unrelated, "sentinel.txt")
			oldBytes := []byte("unchanged isolated fixture")
			if err := os.WriteFile(sentinel, oldBytes, 0600); err != nil {
				t.Fatal(err)
			}
			settings := filepath.Join(local, "XProxy", "preferences.json")
			if err := os.WriteFile(settings, []byte("{\"StartInTray\":false}"), 0600); err != nil {
				t.Fatal(err)
			}
			originalSettings, err := os.ReadFile(settings)
			if err != nil {
				t.Fatal(err)
			}
			var workspaceFile string
			switch mode {
			case "legacy":
				workspaceFile = filepath.Join(workspace, "runtime", "foreign.txt")
				if err := os.MkdirAll(filepath.Dir(workspaceFile), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(workspaceFile, oldBytes, 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-type":
				workspaceFile = workspace
				if err := os.WriteFile(workspaceFile, oldBytes, 0600); err != nil {
					t.Fatal(err)
				}
			case "redirected":
				if err := makeProfileTestJunction(workspace, unrelated); err != nil {
					t.Log("junction fixture not supported")
					return
				}
				defer os.Remove(workspace)
			}
			guiRuntimeWorkspace = &runtimeWorkspace{base: filepath.Join(root, "XProxyApp"), root: workspace}
			if !strings.EqualFold(protectedDir(), workspace) {
				t.Fatal("protected paths unexpectedly fell back to inherited environment")
			}
			ready, checkErr := checkRuntimeWorkspace(false)
			if ready || checkErr != nil && !errors.Is(checkErr, errRuntimeWorkspaceUnsafe) {
				t.Fatalf("%s: unexpected initial workspace decision", mode)
			}
			if mode != "absent" && !errors.Is(checkErr, errRuntimeWorkspaceUnsafe) {
				t.Fatalf("%s: unsafe directory accepted", mode)
			}
			if mode == "absent" {
				if _, err := os.Lstat(workspace); !os.IsNotExist(err) {
					t.Fatal("ordinary read-only boot created the runtime folder")
				}
			} else {
				// Explicit connection attempt can return a typed error but
				// must not proceed to services, Xray, or network activity.
				if result := startConnectionsCoreMode(State{}, false, false, nil); !errors.Is(result.err, errRuntimeWorkspaceUnsafe) {
					t.Fatalf("%s: machine operation did not refuse unsafe workspace", mode)
				}
				cleanupRuntime()
			}
			win = call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf(mainWindowTitle()))),
				mainWindowStyle, uintptr(0), uintptr(0), 1000, 700, 0, 0, instance, 0)
			if win == 0 {
				t.Fatal("native dashboard fixture HWND was not created")
			}
			defer func() { call("DestroyWindow", win); win = 0 }()
			controls, interactive = map[int]uintptr{}, nil
			busy, locked, active = false, false, nil
			makeUI()
			p := Profile{ID: "qa-server", Name: "Synthetic server"}
			state = withGlobalServer(State{Profiles: []Profile{p}, Rules: []Rule{{Path: filepath.Join(unrelated, "fixture.exe"), ProfileID: p.ID}}}, p.ID)
			refresh()
			if got := textOf(win); got != mainWindowTitle() || call("IsWindowEnabled", controls[idSettings]) == 0 ||
				call("IsWindowEnabled", controls[idAdd]) == 0 || call("IsWindowEnabled", controls[idProgramTab]) == 0 || locked {
				t.Fatalf("%s: local dashboard became inaccessible", mode)
			}
			for _, item := range settingsMenuItems() {
				if (item.id == idImport || item.id == idExport) && item.flags&3 != 0 {
					t.Fatalf("%s: workspace issue disabled local import/export", mode)
				}
			}
			for _, x := range []struct {
				path string
				want []byte
			}{{sentinel, oldBytes}, {workspaceFile, oldBytes}, {settings, originalSettings}} {
				if x.path == "" {
					continue
				}
				got, err := os.ReadFile(x.path)
				if err != nil || !bytes.Equal(got, x.want) {
					t.Fatalf("%s: one of the isolated files was unexpectedly changed", mode)
				}
			}
		}
		run()
	}
}
