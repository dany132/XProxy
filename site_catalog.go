package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

const maxSiteCatalogBytes = 64 << 20

type siteCatalog map[string]bool

var siteTitles = map[string]string{
	"youtube": "YouTube", "google": "Google", "google-play": "Google Play", "github": "GitHub",
	"discord": "Discord", "telegram": "Telegram", "instagram": "Instagram", "facebook": "Facebook",
	"tiktok": "TikTok", "netflix": "Netflix", "spotify": "Spotify", "twitch": "Twitch", "steam": "Steam",
	"reddit": "Reddit", "wikipedia": "Wikipedia", "microsoft": "Microsoft", "apple": "Apple",
	"amazon": "Amazon", "openai": "OpenAI / ChatGPT", "vk": "ВКонтакте", "yandex": "Яндекс",
}
var siteAliases = map[string]string{
	"youtube": "ютуб ютюб", "telegram": "телеграм телега", "discord": "дискорд", "github": "гитхаб", "google": "гугл", "openai": "чатгпт чат гпт", "instagram": "инстаграм", "tiktok": "тикток", "netflix": "нетфликс", "spotify": "спотифай", "steam": "стим", "twitch": "твич",
}
var sitePopular = []string{"youtube", "telegram", "discord", "github", "google", "openai", "instagram", "tiktok", "netflix", "spotify", "steam", "twitch"}

func siteCategoryTitle(tag string) string {
	if title, ok := siteTitles[tag]; ok {
		return title
	}
	return tag
}

func siteCatalogLabel(tag string) string {
	name := siteCategoryTitle(tag)
	if name != tag {
		return name + "  ·  " + tag
	}
	return tag
}

// visitSiteFields reads the wire representation without importing the Xray
// runtime. GeoSiteList.entry and GeoSite.code are both field 1 in
// XTLS/Xray-core/common/geodata/geodat.proto; unknown fields are skipped.
func visitSiteFields(b []byte, visit func(field uint64, bytes []byte) error) error {
	malformed := fmt.Errorf("Не удалось прочитать формат базы готовых наборов")
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 || key < 8 || key>>3 >= 1<<29 {
			return malformed
		}
		b = b[n:]
		switch key & 7 {
		case 0:
			_, n = binary.Uvarint(b)
		case 1:
			n = 8
		case 2:
			l, k := binary.Uvarint(b)
			if k <= 0 || l > uint64(len(b)-k) {
				return malformed
			}
			end := k + int(l)
			if err := visit(key>>3, b[k:end]); err != nil {
				return err
			}
			n = end
		case 5:
			n = 4
		default:
			return malformed
		}
		if n <= 0 || n > len(b) {
			return malformed
		}
		b = b[n:]
	}
	return nil
}

func readSiteCatalog(raw []byte) (siteCatalog, error) {
	if len(raw) == 0 || len(raw) > maxSiteCatalogBytes {
		return nil, fmt.Errorf("База готовых наборов пуста или слишком велика")
	}
	cat := siteCatalog{}
	err := visitSiteFields(raw, func(field uint64, entry []byte) error {
		if field != 1 {
			return nil
		}
		var tag string
		hasDomains := false
		if e := visitSiteFields(entry, func(field uint64, b []byte) error {
			if field == 1 && len(b) > 0 && len(b) <= 63 {
				tag = strings.ToLower(string(b))
			}
			if field == 2 && len(b) > 0 {
				hasDomains = true
			}
			return nil
		}); e != nil {
			return e
		}
		if hasDomains && siteCategory.MatchString(tag) && !strings.ContainsRune(tag, '@') {
			cat[tag] = true
		}
		if len(cat) > 16384 {
			return fmt.Errorf("Слишком много готовых наборов в базе")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(cat) == 0 {
		return nil, fmt.Errorf("В базе нет доступных наборов сайтов")
	}
	return cat, nil
}

func (c siteCatalog) has(tag string) bool {
	// Older configs may contain attribute selectors such as amazon@ads. Keep
	// these values unchanged when their base exists and let Xray validate them.
	tag, _, _ = strings.Cut(tag, "@")
	return c[tag]
}

func (c siteCatalog) search(query string) []string {
	query = strings.ToLower(strings.TrimSpace(query))
	query = strings.TrimPrefix(query, "geosite:")
	matches := func(tag string) bool {
		return strings.Contains(strings.ToLower(siteCatalogLabel(tag)+" "+siteAliases[tag]), query)
	}
	results := make([]string, 0, len(c))
	popular := map[string]bool{}
	for _, tag := range sitePopular {
		if c[tag] && matches(tag) {
			results = append(results, tag)
			popular[tag] = true
		}
	}
	other := make([]string, 0, len(c))
	for tag := range c {
		if !popular[tag] && matches(tag) {
			other = append(other, tag)
		}
	}
	sort.Strings(other)
	return append(results, other...)
}

func (c siteCatalog) validate(rules SiteRules) error {
	if !rules.Enabled {
		return nil
	}
	for _, tag := range rules.Categories {
		if !c.has(tag) {
			return fmt.Errorf("Набор «%s» недоступен в текущей базе. Удалите его из выбранных или выключите правила.", tag)
		}
	}
	return nil
}

func addSiteSelections(before, current []string) ([]string, error) {
	if len(before) > 128 {
		return nil, fmt.Errorf("Можно сохранить до 128 наборов")
	}
	seen := map[string]bool{}
	next := append([]string(nil), before...)
	for _, tag := range next {
		seen[tag] = true
	}
	for _, tag := range current {
		if !seen[tag] {
			seen[tag] = true
			next = append(next, tag)
		}
		if len(next) > 128 {
			return nil, fmt.Errorf("Можно сохранить до 128 наборов")
		}
	}
	return next, nil
}
