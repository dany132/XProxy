//go:build windows

package main

import (
	_ "embed"
	"strings"
)

// The sole portable release EXE includes the full license and notice texts
// that were formerly separate release assets. The help summary references both
// embedded strings so the bytes remain in the executable.
//
//go:embed LICENSE
var releaseMITNotice string

//go:embed THIRD_PARTY.md
var releaseThirdPartyNotice string

func releaseNoticeSummary() string {
	// Keep the help dialog concise while including the copyright statement.
	lines := strings.SplitN(releaseMITNotice, "\n", 4)
	third, _, _ := strings.Cut(releaseThirdPartyNotice, "\n")
	if len(lines) < 3 {
		return "\n\nЛицензии: github.com/dany132/XProxy"
	}
	return "\n\n" + strings.TrimSpace(lines[0]) + " — " + strings.TrimSpace(lines[2]) +
		"\n" + strings.TrimSpace(strings.TrimPrefix(third, "#")) +
		": полные тексты в EXE и репозитории github.com/dany132/XProxy."
}
