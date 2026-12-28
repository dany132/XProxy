package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPortablePreparation(t *testing.T) {
	if !portableNeedsUpdate("2.10.1") || portableNeedsUpdate("2.11.0") || portableNeedsUpdate("2.12.0") || portableNeedsUpdate("") {
		t.Fatal("version")
	}
	if len(filterArchive) != 0 {
		if hash(filterArchive) != dependencies.filter.sha256 || hash(xrayArchive) != dependencies.core.sha256 || embeddedFilterVersion != "2.11.0" {
			t.Fatal("embedded")
		}
		f, e := readManagedFilterZIP(filterArchive)
		if e != nil || !identifyFilterPackage(embeddedFilterVersion, filterArchive, f).valid() {
			t.Fatal("filter", e)
		}
		if hash(embeddedPrerequisite(true)) != "9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c" || hash(embeddedPrerequisite(false)) != "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b" {
			t.Fatal("prerequisites")
		}
	}
	if !appReleaseIsGitHubPortable(appVersion) || !appIsNewer(appVersion, "0.7.34") {
		t.Fatal("stable release")
	}
	if p := os.Getenv("XPROXY_CHECK_LOCAL_BACKUP"); p != "" {
		b, e := os.ReadFile(filepath.Clean(p))
		if e != nil {
			t.Fatal("file")
		}
		defer clear(b)
		s, e := openBackup(b)
		if e != nil {
			t.Fatal("decode")
		}
		if _, _, e = mergeFullSettings(State{}, s); e != nil {
			t.Fatal("merge")
		}
		t.Log("import verified in memory")
	}
}
func TestLocalReadOnlyCompatibility(t *testing.T) {
	if os.Getenv("XPROXY_CHECK_LOCAL_BACKUP") == "" {
		t.Skip()
	}
	if err := checkManagedFilterCompatibility(embeddedFilterVersion); err != nil {
		t.Fatal(err)
	}
}

func TestLocalPortableLaunchDefersNetworkUntilExplicitConnection(t *testing.T) {
	// No live driver/service, no actual Internet and no production profile.
	// Use the production phase decision and verified-dependency path with a
	// tiny pinned synthetic package. Missing cached files exercise acquisition.
	ctx := context.Background()
	payload := []byte("synthetic verified archive")
	d := pinnedDependency{name: "fixture", file: "fixture.zip", origin: "https://github.com/example/fixture", sha256: hash(payload), maxBytes: 1024}
	for _, tc := range []struct {
		name                   string
		auto, program, damaged bool
		wantFilter, wantCore   int
		wantError              bool
	}{
		{"ordinary fresh launch", false, false, false, 0, 0, false},
		{"ordinary launch with saved program rules", false, true, false, 0, 0, false},
		{"enabled auto-connect browser only", true, false, false, 0, 1, false},
		{"enabled auto-connect program rules", true, true, false, 1, 1, false},
		{"invalid pinned filter prevents connection", true, true, true, 1, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filterCalls, coreCalls := 0, 0
			exe := filepath.Join(t.TempDir(), "local.exe")
			acquire := func(counter *int, invalid bool) error {
				b, e := verifiedDependencyPayload(ctx, d, nil, exe, func(_ context.Context, requested pinnedDependency) ([]byte, error) {
					*counter++
					if requested != d {
						t.Fatal("package identity changed during acquisition")
					}
					if invalid {
						return []byte("wrong archive"), nil
					}
					return payload, nil
				})
				if e == nil && string(b) != string(payload) {
					return errors.New("wrong dependency passed to connection")
				}
				return e
			}
			result := localPortableLaunchAfterRecovery(tc.auto, tc.program,
				func() error { return acquire(&filterCalls, tc.damaged) },
				func() taskResult { return taskResult{err: acquire(&coreCalls, false)} })
			if filterCalls != tc.wantFilter || coreCalls != tc.wantCore || (result.err != nil) != tc.wantError {
				t.Fatalf("unexpected preparation/connection: filter=%d, core=%d, error=%v", filterCalls, coreCalls, result.err)
			}
		})
	}
}
