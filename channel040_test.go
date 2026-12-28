package main

import (
	"context"
	"testing"
)

func TestAppUpdateGitHubStableOnly040(t *testing.T) {
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	b := appUpdateSetupFixturePE(t, 84)
	versions := []appGitHubRelease{appTestGitHubPortableRelease(trust, "0.7.40", b), appTestGitHubPortableRelease(trust, "0.7.41-preview.1", b)}
	var requests []string
	client := appTestGitHubPortableHTTP(t, map[string][]byte{"https://api.github.com/repos/dany132/XProxy/releases?per_page=30": appTestGitHubPortableJSON(t, versions)}, &requests)
	for stable, want := range map[bool]string{true: "0.7.40", false: "0.7.41-preview.1"} {
		r, e := checkPortableChannel(context.Background(), client, trust, "0.7.40-preview.1", stable)
		if e != nil || r == nil || r.Version != want {
			t.Fatalf("channel %v: %v %v", stable, r, e)
		}
	}
}
