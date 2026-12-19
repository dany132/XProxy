//go:build windows

package main

// Distribute any unavoidable spare pixels in the default proportions. The
// fixed window has no panel grip, per-user ratio, or pointer capture.
func dashboardPanelDeltas(width, height int) (left, right, pane, journal int) {
	dx := max(0, width-scaleMain(mainClientWidth))
	dy := max(0, height-scaleMain(mainClientHeight))
	left, pane = dx*56/100, dy*3/5
	return left, dx - left, pane, dy - pane
}
