# Сторонние компоненты

Лицензия MIT в этом репозитории относится только к оригинальному коду XProxy.
Публичная сборка `public_release` не включает ZIP или бинарные файлы Xray,
ProxiFyre, Wintun, драйвера NDISRD и установщика Microsoft VC++. Отсутствующие
компоненты Windows программа получает непосредственно от издателей.

- [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) —
  [MPL-2.0](https://github.com/XTLS/Xray-core/blob/v26.11.9/LICENSE).
  Архив издателя для Windows содержит отдельный Wintun, который XProxy не
  распаковывает и не использует. У Wintun
  [отдельные условия](https://www.wintun.net/).
- [ProxiFyre v2.10.1](https://github.com/wiresock/proxifyre/releases/tag/v2.10.1) —
  [GNU AGPL-3.0](https://github.com/wiresock/proxifyre/blob/v2.10.1/LICENSE).
  В поставке издателя есть зависимости с самостоятельными лицензиями,
  в частности Newtonsoft.Json, NLog, Topshelf и внешние NDISAPI-компоненты.
- [Windows Packet Filter / NDISAPI](https://github.com/wiresock/ndisapi/releases/tag/v3.6.2) —
  системный драйвер из пакета издателя. Распространение драйвера не
  разрешается автоматически лицензией исходников его API.
- [Microsoft Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170) —
  распространяется на условиях Microsoft.

В публичный репозиторий и релизы не добавляйте `payload/`, архивы издателей,
личные настройки, экспорт профилей, отчёты диагностики, токены или закрытые ключи.
Начиная с 0.7.34 полные тексты лицензии MIT и этого уведомления включаются
в единственный переносной EXE и доступны в исходниках соответствующего тега.
