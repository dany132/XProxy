package main

import "strings"

// Never return raw Xray output. It can contain keys, destinations or private paths.
type coreDiagnosticBuffer struct {
	data [8192]byte
	n    int
}

func (b *coreDiagnosticBuffer) Write(p []byte) (int, error) {
	b.n += copy(b.data[b.n:], p)
	return len(p), nil
}
func (b *coreDiagnosticBuffer) reason() string {
	s := strings.ToLower(string(b.data[:b.n]))
	for _, v := range [][2]string{
		{"geosite", "Проверьте категории сайтов и базу GeoSite."}, {"geoip", "Проверьте группы IP и базу GeoIP."},
		{"unknown field", "Версия ядра не поддерживает один из параметров профиля."},
		{"invalid uuid", "Проверьте идентификатор пользователя в профиле."},
		{"invalid public key", "Проверьте открытый ключ сервера в профиле."},
		{"address already in use", "Локальный порт занят другой программой."},
		{"permission denied", "Ядру не хватает прав для чтения файлов."},
	} {
		if strings.Contains(s, v[0]) {
			return v[1]
		}
	}
	return ""
}
