package main

import (
	"fmt"
	"strings"
)

// This describes configured rules, not whether a browser is currently connected.
func siteOverviewText(s SiteRules) string {
	labels := make([]string, 0, min(4, len(s.Categories)+len(s.Domains)))
	for _, tag := range s.Categories {
		if len(labels) == 4 {
			break
		}
		labels = append(labels, siteCategoryTitle(tag))
	}
	for _, domain := range s.Domains {
		if len(labels) == 4 {
			break
		}
		labels = append(labels, domain)
	}
	n := len(s.Categories) + len(s.Domains)
	if n == 0 && len(s.IPGroups) == 0 {
		return "Правила сайтов не добавлены"
	}
	status := "Выключены"
	if s.Enabled {
		status = "Сохраните заново"
		if s.AutoBrowser {
			status = "Авто при подключении"
		}
	}
	detail := strings.Join(labels, ", ")
	if n > len(labels) {
		detail += fmt.Sprintf(" и ещё %d", n-len(labels))
	}
	if len(s.IPGroups) > 0 {
		if detail != "" {
			detail += " · "
		}
		detail += fmt.Sprintf("GeoIP: %d", len(s.IPGroups))
	}
	return status + " · " + detail
}
