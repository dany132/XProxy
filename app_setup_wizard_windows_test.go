//go:build windows

package main

import (
	"errors"
	"strings"
	"testing"
)

func TestAppSetupWizardSingleExplicitCommit(t *testing.T) {
	n := appSetupWizardNavigation{}
	for _, id := range []int{appSetupWizardCommit, appSetupWizardBack, appSetupWizardFolder, appSetupWizardFinish} {
		if got := n.command(id); got != appSetupWizardNone {
			t.Fatalf("command %d escaped welcome page: %v", id, got)
		}
	}
	for i := 0; i < 2; i++ {
		if got := n.command(appSetupWizardNext); got != appSetupWizardRender {
			t.Fatalf("Next did not advance: %v", got)
		}
	}
	if n.page != appSetupWizardReview || n.command(appSetupWizardNext) != appSetupWizardNone {
		t.Fatal("duplicate Next authorized installation")
	}
	if n.command(appSetupWizardBack) != appSetupWizardRender || n.page != appSetupWizardLocation {
		t.Fatal("Back did not return to selected options")
	}
	if n.command(appSetupWizardCommit) != appSetupWizardNone || n.command(appSetupWizardNext) != appSetupWizardRender {
		t.Fatal("commit escaped the Review boundary")
	}
	if n.command(appSetupWizardCommit) != appSetupWizardRun || n.page != appSetupWizardInstalling {
		t.Fatal("explicit Review commit did not start")
	}
	for _, id := range []int{appSetupWizardCommit, appSetupWizardNext, appSetupWizardBack, appSetupWizardCancel, appSetupWizardFolder, appSetupWizardFinish} {
		if got := n.command(id); got != appSetupWizardNone {
			t.Fatalf("command %d escaped the transaction gate: %v", id, got)
		}
	}
	n.complete(nil)
	if n.page != appSetupWizardDone || n.command(appSetupWizardCommit) != appSetupWizardNone ||
		n.command(appSetupWizardFolder) != appSetupWizardShowFolder || n.command(appSetupWizardFinish) != appSetupWizardClose {
		t.Fatal("inconsistent successful finish state")
	}
}

func TestAppSetupWizardCancellationAndErrorHaveNoCommit(t *testing.T) {
	for _, p := range []appSetupWizardPage{appSetupWizardWelcome, appSetupWizardLocation, appSetupWizardReview} {
		n := appSetupWizardNavigation{page: p}
		if n.command(appSetupWizardCancel) != appSetupWizardClose || n.page != p {
			t.Fatalf("cannot cancel page %v without changing state", p)
		}
		n.complete(errors.New("late callback"))
		if n.page != p {
			t.Fatalf("unexpected completion escaped a non-active page: %v", p)
		}
	}
	n := appSetupWizardNavigation{page: appSetupWizardInstalling}
	n.complete(errors.New("fixture backend error"))
	if n.page != appSetupWizardFailed || n.command(appSetupWizardFolder) != appSetupWizardNone ||
		n.command(appSetupWizardCommit) != appSetupWizardNone || n.command(appSetupWizardFinish) != appSetupWizardClose {
		t.Fatal("error page allows retry, uninstall, or folder side effects")
	}
}

func TestAppSetupWizardScaleAlwaysFitsWorkArea(t *testing.T) {
	for _, f := range []struct{ width, height, dpi, want int }{
		{804, 492, 96, 1000},
		{1280, 768, 144, 1500},
		{1640, 1000, 192, 2000},
		{1024, 768, 192, 1273},
		{720, 459, 192, 895},
		{560, 390, 144, 696},
	} {
		got := appSetupWizardFit(f.width, f.height, f.dpi)
		if got != f.want || appSetupWizardClientW*got/1000 > f.width || appSetupWizardClientH*got/1000 > f.height {
			t.Errorf("%d×%d at DPI %d: fit=%d, want %d", f.width, f.height, f.dpi, got, f.want)
		}
	}
}

func TestAppSetupWizardShowsActualStagesNotPercent(t *testing.T) {
	stages := []appSetupWizardStage{appSetupStageVerify, appSetupStagePrepare, appSetupStageFiles, appSetupStageRegister, appSetupStageLauncher}
	names := map[string]bool{}
	for _, step := range stages {
		name := appSetupWizardStageTitle(step)
		if name == "" || strings.Contains(name, "%") || names[name] {
			t.Errorf("not a distinct truthful label: %q", name)
		}
		names[name] = true
	}
	if appSetupWizardStageTitle(appSetupStageFiles) != "Копирование файлов XProxy…" {
		t.Fatal("expected stable Files label")
	}
}
