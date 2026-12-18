package main

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

type geoIPCatalog map[string]bool

const maxGeoIPCatalogBytes = 64 << 20

var geoIPTag = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

var geoIPTitles = map[string]string{
	"private": "Частные сети", "cn": "Китай", "ru": "Россия", "ir": "Иран",
	"us": "США", "gb": "Великобритания", "de": "Германия", "fr": "Франция",
	"jp": "Япония", "nl": "Нидерланды", "sg": "Сингапур", "ua": "Украина",
	"by": "Беларусь", "kz": "Казахстан", "tor": "Выходы Tor",
}

func geoIPLabel(tag string) string {
	if title := geoIPTitles[tag]; title != "" {
		return title + "  ·  " + tag
	}
	return tag
}

func normalizeGeoIPGroups(groups []string) ([]string, error) {
	if len(groups) > 128 {
		return nil, fmt.Errorf("Можно выбрать до 128 наборов GeoIP")
	}
	seen := map[string]bool{}
	var out []string
	for _, group := range groups {
		tag := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(group)), "geoip:")
		if !geoIPTag.MatchString(tag) {
			return nil, fmt.Errorf("Некорректный тег GeoIP")
		}
		if !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	return out, nil
}

// XTLS GeoIPList.entry and GeoIP.code are field 1; CIDR is field 2.
// The GeoIP wire format is independent of the catalog for domain rules.
func readGeoIPCatalog(r io.Reader) (geoIPCatalog, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxGeoIPCatalogBytes+1))
	if err != nil || len(b) == 0 || len(b) > maxGeoIPCatalogBytes {
		return nil, fmt.Errorf("База GeoIP пуста, недоступна или слишком велика")
	}
	catalog := geoIPCatalog{}
	if err := visitSiteFields(b, func(field uint64, entry []byte) error {
		if field != 1 {
			return nil
		}
		var tag string
		hasCIDR := false
		if err := visitSiteFields(entry, func(field uint64, b []byte) error {
			if field == 1 && len(b) <= 63 {
				tag = strings.ToLower(string(b))
			}
			if field == 2 && len(b) > 0 {
				hasCIDR = true
			}
			return nil
		}); err != nil {
			return err
		}
		if hasCIDR && geoIPTag.MatchString(tag) {
			catalog[tag] = true
		}
		if len(catalog) > 16384 {
			return fmt.Errorf("Слишком много тегов в базе GeoIP")
		}
		return nil
	}); err != nil || len(catalog) == 0 {
		return nil, fmt.Errorf("Не удалось прочитать наборы из базы GeoIP")
	}
	return catalog, nil
}

func (c geoIPCatalog) search(query string) []string {
	query = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(query)), "geoip:")
	matches := make([]string, 0)
	for tag := range c {
		if strings.Contains(strings.ToLower(geoIPLabel(tag)), query) {
			matches = append(matches, tag)
		}
	}
	sort.Strings(matches)
	return matches
}

func (c geoIPCatalog) validate(rules SiteRules) error {
	if !rules.Enabled || len(rules.IPGroups) == 0 {
		return nil
	}
	if c == nil {
		return fmt.Errorf("Не удалось открыть базу GeoIP. Снимите выбор наборов GeoIP или выключите правила.")
	}
	for _, group := range rules.IPGroups {
		if !c[group] {
			return fmt.Errorf("Набора GeoIP «%s» нет в текущей базе. Удалите его из выбранных или выключите правила.", group)
		}
	}
	return nil
}
