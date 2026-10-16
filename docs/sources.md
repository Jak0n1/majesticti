# Источники MajesticTI

Ключи задаются в `.env` (см. `.env.example`). Каждый пользователь использует **свои** ключи (BYO-keys);
MajesticTI не перераспределяет данные источников.

| Источник | Модуль | Типы IOC | Ключ (`.env`) | Доверие | Статус проверки |
|---|---|---|---|---|---|
| URLhaus (abuse.ch) | `urlhaus` | URL, домен, IPv4, MD5, SHA-256 | `MTI_ABUSECH_KEY` | высокое | ⏳ по документации |
| MalwareBazaar (abuse.ch) | `malwarebazaar` | MD5, SHA-1, SHA-256 | `MTI_ABUSECH_KEY` | высокое | ⏳ по документации |
| ThreatFox (abuse.ch) | `threatfox` | IPv4, домен, URL, MD5, SHA-256 | `MTI_ABUSECH_KEY` | высокое | ⏳ по документации |
| Kaspersky OpenTIP | `opentip` | хэши, IPv4, домен, URL | `MTI_OPENTIP_KEY`, `MTI_OPENTIP_DAILY_LIMIT` | высокое | ⏳ по документации |
| AlienVault OTX | `otx` | все | `MTI_OTX_KEY` | среднее | ⏳ по документации |
| crt.sh | `crtsh` | домен | не нужен | информационный | ✅ проверен на живых ответах |
| RDAP / WHOIS | `rdap` | домен, IPv4, IPv6 | не нужен | информационный | ✅ проверен на живых ответах |

Доступность из РФ всех источников, кроме VirusTotal, подтверждена 2026-10-16.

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
| ThreatFox | совпадение с уверенностью ≥ 75% | уверенность < 75% | — | — | нет точного совпадения |
| OpenTIP | Красная зона | Оранжевая, Жёлтая | Зелёная* | Серая, неизвестная зона | HTTP 404 |
| OTX | — | ≥ 1 pulse (среднее доверие) | в белом списке OTX, 0 pulses | — | 0 pulses / HTTP 404 |
| crt.sh | — | — | — | сертификаты есть | сертификатов нет |
| RDAP/WHOIS | — | — | — | запись есть | нет в реестре |

\* Зелёная зона в изученной документации OpenTIP не описана и обрабатывается на случай, если API её вернёт.

Сводный вердикт считается по правилам из `majesticti/core/verdict.py` (подробное описание — в `docs/verdict.md`, фаза 7):
`malicious` даёт только источник с высоким доверием; `benign` — только ваш allowlist.

## Особенности

- **crt.sh**: официального API нет, используется JSON-вывод сайта. Бывает медленным (10+ с) и иногда отдаёт пустой ответ — таймаут 30 с.
- **RDAP**: серверы берутся из bootstrap-файлов IANA (обновляются раз в сутки). Для зон без RDAP —
  `.ru`, `.su`, `.рф` (а также, например, `.io`, `.by`, `.kz`) — используется WHOIS по TCP/43
  (`whois.tcinet.ru` для российских зон, для прочих сервер узнаётся у `whois.iana.org`).
  WHOIS-запросы не идут через `MTI_PROXY`.
- **Связанные объекты** (IP домена у OpenTIP, URL хоста у URLhaus, C2 образца у ThreatFox)
  показываются отдельно и не влияют на вердикт проверяемого IOC.

## Проверка коннекторов с ключами

Коннекторы с пометкой ⏳ написаны по публичной документации и протестированы на фикстурах `tests/fixtures/*/doc_*.json`.
После получения ключей запишите настоящие ответы:

    uv run python scripts/record_fixture.py opentip domain <известный-вредоносный-домен> domain_red
    uv run python scripts/record_fixture.py urlhaus url <url-из-urlhaus> url_ok
    uv run python scripts/record_fixture.py otx ipv4 8.8.8.8 ip_clean

Скрипт удаляет ключи из сохранённого файла и сразу показывает вердикт `parse()`. Если формат ответа
отличается от документации — поправьте `parse()` и тест, затем удалите соответствующий `doc_`-файл.
