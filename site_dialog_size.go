package main

const (
	siteEditorMinWidth      = 760
	siteEditorMinHeight     = 633
	siteEditorDefaultWidth  = 1000
	siteEditorDefaultHeight = 780
)

type siteEditorSize struct {
	Width, Height, DPI int
}

func (s siteEditorSize) valid() bool {
	return s.Width >= 100 && s.Width <= 32768 && s.Height >= 100 && s.Height <= 32768 && s.DPI >= 48 && s.DPI <= 768
}

func fitSiteEditorSize(s siteEditorSize, dpi, minW, minH, maxW, maxH int) (w, h int) {
	w, h = minW, minH
	if s.valid() {
		w = (s.Width*dpi + s.DPI/2) / s.DPI
		h = (s.Height*dpi + s.DPI/2) / s.DPI
	}
	return min(max(w, minW), max(minW, maxW)), min(max(h, minH), max(minH, maxH))
}

// The compact layout remains the tracking minimum. A fresh editor opens
// larger by default, while a size deliberately saved by the user wins.
func initialSiteEditorSize(saved siteEditorSize, dpi, minW, minH, workW, workH int) (w, h int) {
	if saved.valid() {
		return fitSiteEditorSize(saved, dpi, minW, minH, workW, workH)
	}
	w = minW + ((siteEditorDefaultWidth-siteEditorMinWidth)*dpi+48)/96
	h = minH + ((siteEditorDefaultHeight-siteEditorMinHeight)*dpi+48)/96
	return min(w, max(minW, workW)), min(h, max(minH, workH))
}
