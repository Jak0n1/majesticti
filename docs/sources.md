# Источники MajesticTI

Ключи задаются в `.env` (см. `.env.example`). Каждый пользователь использует **свои** ключи (BYO-keys);
MajesticTI не перераспределяет данные источников.

| Источник | Модуль | Типы IOC | Ключ (`.env`) | Доверие | Статус проверки |
|---|---|---|---|---|---|
| URLhaus (abuse.ch) | `urlhaus` | URL, домен, IPv4, MD5, SHA-256 | `MTI_ABUSECH_KEY` | высокое | ✅ проверен на живых ответах |
| MalwareBazaar (abuse.ch) | `malwarebazaar` | MD5, SHA-1, SHA-256 | `MTI_ABUSECH_KEY` | высокое | ✅ проверен на живых ответах |
| ThreatFox (abuse.ch) | `threatfox` | IPv4, домен, URL, MD5, SHA-256 | `MTI_ABUSECH_KEY` | высокое | ✅ проверен на живых ответах |
| Kaspersky OpenTIP | `opentip` | хэши, IPv4, домен, URL | `MTI_OPENTIP_KEY`, `MTI_OPENTIP_DAILY_LIMIT` | высокое | ✅ проверен на живых ответах (Оранжевая и Жёлтая зоны пока не встречались) |
| AlienVault OTX | `otx` | все | `MTI_OTX_KEY` | среднее | ✅ проверен на живых ответах |
| crt.sh | `crtsh` | домен | не нужен | информационный | ✅ проверен на живых ответах |
| RDAP / WHOIS | `rdap` | домен, IPv4, IPv6 | не нужен | информационный | ✅ проверен на живых ответах |

Доступность из РФ всех источников, кроме VirusTotal, подтверждена 2026-10-16; ответы с ключами записаны 2026-10-18.

## Как получить ключи

- **abuse.ch** — https://auth.abuse.ch/ → вход → Optional → Auth-Key. Один ключ на URLhaus, MalwareBazaar, ThreatFox.
- **Kaspersky OpenTIP** — https://opentip.kaspersky.com/ → раздел API → токен. Дневной лимит укажите в `MTI_OPENTIP_DAILY_LIMIT`:
  MajesticTI перестанет обращаться к API при его исчерпании и покажет `quota_exceeded`.
- **AlienVault OTX** — https://otx.alienvault.com/ → профиль → Settings → OTX Key.

## Как источник превращается в вердикт

| Источник | `malicious` | `suspicious` | `benign` | `unrated` | `not_found` |
|---|---|---|---|---|---|
| URLhaus | URL/payload в базе; хост с активными URL | хост только с неактивными URL | — | — | `no_results` |
| MalwareBazaar | образец в базе | — | — | — | `hash_not_found` |
| ThreatFox | совпадение с уверенностью ≥ 75%; для хэша — он сам в базе или к нему привязаны C2 | уверенность < 75% | — | — | нет точного совпадения |
| OpenTIP | Красная зона | Оранжевая, Жёлтая | Зелёная* | Серая, неизвестная зона | HTTP 404 |
| OTX | — | ≥ 1 pulse (среднее доверие) | в белом списке OTX, 0 pulses | — | 0 pulses / HTTP 404 |
| crt.sh | — | — | — | сертификаты есть | сертификатов нет |
| RDAP/WHOIS | — | — | — | запись есть | нет в реестре |

\* Зелёная зона в документации OpenTIP не описана, но API её возвращает — в том числе для свежих вредоносных
доменов (2026-10-18: домен ClearFake из ThreatFox был в Зелёной зоне). Поэтому `benign` от источника не делает
сводный вердикт «чистым», а только включает флаг конфликта.

Сводный вердикт считается по правилам из `majesticti/core/verdict.py` (подробное описание — в `docs/verdict.md`, фаза 7):
`malicious` даёт только источник с высоким доверием; `benign` — только ваш allowlist.

## Особенности

- **crt.sh**: официального API нет, используется JSON-вывод сайта. Бывает медленным (10+ с) и иногда отдаёт пустой ответ — таймаут 30 с.
- **URLhaus**: honeypot-сенсоры регистрируют «загрузки» с проверочных адресов вроде `http://example.com/test_drop_check`,
  поэтому даже `example.com` числится хостом с неактивными URL (`suspicious`). Такие хосты добавляйте в свой allowlist.
- **ThreatFox**: хэш ищется двумя запросами — `search_ioc` (хэш сам является IOC, например payload) и `search_hash`
  (сетевые IOC, привязанные к образцу). Записи `ip:port` считаются совпадением для IP.
- **OpenTIP**: неизвестный объект — HTTP 404; тело ответа — JSON с `Content-Type: text/plain`. Бесплатный токен
  не возвращает связанные объекты (DNS-резолвы, URL). Для хэшей в сводку попадают имена детектов.
- **OTX**: свежие IOC (суточной давности) обычно ещё не попали ни в один pulse. Семейства в pulse-ах — свободный
  текст авторов, поэтому в теги идут только 5 самых частых.
- **RDAP**: серверы берутся из bootstrap-файлов IANA (обновляются раз в сутки). Для зон без RDAP —
  `.ru`, `.su`, `.рф` (а также, например, `.io`, `.by`, `.kz`) — используется WHOIS по TCP/43
  (`whois.tcinet.ru` для российских зон, для прочих сервер узнаётся у `whois.iana.org`).
  WHOIS-запросы не идут через `MTI_PROXY`.
- **Связанные объекты** (IP домена у OpenTIP, URL хоста у URLhaus, C2 образца у ThreatFox)
  показываются отдельно и не влияют на вердикт проверяемого IOC.

## Запись ответов источников

Все коннекторы протестированы на записанных ответах (`tests/fixtures/<источник>/`). Если источник поменял
формат ответа, запишите новый ответ и поправьте `parse()`:

    uv run python scripts/record_fixture.py opentip domain <домен> domain_red
    uv run python scripts/record_fixture.py urlhaus url <url-из-urlhaus> url_online

Свежие вредоносные IOC удобно брать из фидов abuse.ch (ThreatFox `get_iocs`, URLhaus `urls/recent`).
Скрипт удаляет ключи из сохранённого файла и сразу показывает вердикт `parse()`.
