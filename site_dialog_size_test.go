package main

import "testing"

func TestInitialSiteEditorSize(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		dpi, minW, minH, workW, workH int
		saved                         siteEditorSize
		wantW, wantH                  int
	}{
		{"fresh desktop", 96, 776, 671, 1920, 1040, siteEditorSize{}, 1016, 818},
		{"fresh at 150 percent", 144, 1164, 1007, 1920, 1340, siteEditorSize{}, 1524, 1228},
		{"small work area", 144, 776, 671, 960, 730, siteEditorSize{}, 960, 730},
		{"one axis has no room", 96, 776, 671, 1280, 671, siteEditorSize{}, 1016, 671},
		{"saved size wins even if smaller", 96, 776, 671, 1920, 1040, siteEditorSize{800, 700, 96}, 800, 700},
		{"saved size scales then clamps", 192, 1000, 808, 1500, 960, siteEditorSize{880, 710, 96}, 1500, 960},
		{"bad saved size uses new default", 96, 776, 671, 1920, 1040, siteEditorSize{40000, 700, 96}, 1016, 818},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, h := initialSiteEditorSize(tc.saved, tc.dpi, tc.minW, tc.minH, tc.workW, tc.workH)
			if w != tc.wantW || h != tc.wantH {
				t.Fatalf("initial size %d×%d, want %d×%d", w, h, tc.wantW, tc.wantH)
			}
		})
	}
}
