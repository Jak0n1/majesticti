# REST API

Интерфейс портала работает через этот же API, так что всё, что можно сделать в браузере, можно сделать
скриптом. Интерактивная документация (OpenAPI) — `/docs`, схема — `/openapi.json`; по умолчанию выключены
(Swagger UI грузит скрипты с CDN), включаются `MTI_API_DOCS=true`.

## Авторизация

Все эндпоинты, кроме `/api/v1/health`, требуют входа (если не задано `MTI_AUTH_ENABLED=false`):

- браузер — cookie сессии после входа на странице `/login`;
- скрипты — личный API-токен (только для API: страницы «Профиля» принимают лишь сессию браузера): «Профиль» → «Создать токен», затем заголовок
  `Authorization: Bearer mti_…`. Токен действует от имени владельца до конца срока (30 дней, 90 — по
  умолчанию — или год; не больше `MTI_API_TOKEN_DAYS` от создания), пока его не отзовут или не отключат
  учётку. Дата окончания видна в «Профиле»; истёкший токен — тот же `401`, создайте новый.

Без входа API отвечает `401`. Запросы, меняющие состояние, с чужого `Origin` отклоняются (защита от CSRF),
запросы с `Host`, не указанным в `MTI_ALLOWED_HOSTS`, — с кодом 400. Скрипты и `curl` заголовок `Origin`
не отправляют.

Сохранённые проверки видит вся команда; приватную проверку — только её автор (для остальных — `404`).
В ответах есть поле `username` — кто запускал проверку.

```bash
export MTI_TOKEN=mti_…        # из «Профиля»
curl -s -H "Authorization: Bearer $MTI_TOKEN" https://ti.corp.local/api/v1/sources
```

## Эндпоинты

| Метод и путь | Что делает |
|---|---|
| `POST /api/v1/extract` | извлечь индикаторы из текста, ничего не проверяя |
| `POST /api/v1/check` | запустить проверку, ответ `201` с `check_id` |
| `GET /api/v1/check/{id}` | текущее состояние: ответы по индикаторам и сводные вердикты |
| `GET /api/v1/check/{id}/stream` | SSE: ответы источников по мере готовности |
| `GET /api/v1/check/{id}/export?format=csv\|json\|md` | выгрузка |
| `GET /api/v1/check/{id}/navigator?ioc=` | слой для MITRE ATT&CK Navigator: техники индикатора (`ioc`) или всей проверки |
| `GET /api/v1/checks?limit=20` | последние сохранённые проверки |
| `GET /api/v1/cases/{tag}` | проверки по метке дела |
| `GET /api/v1/ioc/{value}` | в каких проверках встречался индикатор + ответы из кэша (без запросов к источникам) |
| `POST /api/v1/reports` | добавить отчёт в свою базу: `{title, text, verdict?, source?, url?, published?, notes?}` |
| `GET /api/v1/reports?q=` | отчёты, новые первыми; `q` — название, источник или индикатор |
| `GET` / `DELETE /api/v1/reports/{id}` | отчёт с индикаторами / удаление (автор или администратор) |
| `GET /api/v1/reference` | справочники: версии CISA KEV, FIRST EPSS и MITRE ATT&CK, откуда и когда загружены |
| `GET /api/v1/sources` | источники: ключ задан или нет, доверие, расход квоты (значения ключей не отдаются) |
| `GET /api/v1/health` | `200`, если сервис и база в порядке, иначе `503` |

## Проверка

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/check \
  -H "Authorization: Bearer $MTI_TOKEN" -H 'content-type: application/json' \
  -d '{"input": "C2 hxxp://evil[.]ru/gate, 8.8.8.8, 10.0.0.5", "case_tag": "INC-1"}'
```

Тело запроса:

| Поле | Тип | По умолчанию | Смысл |
|---|---|---|---|
| `input` | строка | — | индикатор, список или свободный текст до 1 МБ (больше — `413`) |

| `case_tag` | строка ≤ 100 | `null` | метка дела; может содержать `/` |
| `sources` | список | все настроенные | опросить только эти источники (`422` для неизвестных и без ключа) |
| `private` | bool | `false` | не сохранять ни в истории, ни в кэше; доступна в памяти один час |
| `no_cache` | bool | `false` | не брать ответы из кэша |
| `url_hosts` | bool | `MTI_CHECK_URL_HOSTS` | проверить и хост каждого URL; такие хосты перечислены в `from_url` состояния проверки |

Ответ:

```json
{
  "check_id": "7c0e…",
  "status_url": "/api/v1/check/7c0e…",
  "stream_url": "/api/v1/check/7c0e…/stream",
  "expected": 9,
  "iocs": [{"value": "http://evil.ru/gate", "type": "url"}, {"value": "8.8.8.8", "type": "ipv4"}],
  "skipped": [{"value": "10.0.0.5", "type": "ipv4", "reason": "non_public_ip"}]
}
```

Ограничения размера (ошибки всегда в JSON `{"detail": "…"}`):

- без входа тело запроса не читается вовсе — сразу `401` (кроме формы `/login`, до 16 КБ);
- после входа — до 7 МБ: этого хватает для 1 МБ текста даже при экранировании JSON (`\uXXXX` в Python
  `requests`). Если `Content-Length` больше лимита — `413` без чтения тела; тело без `Content-Length`
  (chunked) обрывается на лимите тоже с `413`; неверный `Content-Length` — `400`.

`expected` — сколько ответов источников будет всего. Проверка идёт в фоне, даже если никто не читает поток.

## Поток результатов (SSE)

```bash
curl -N -H "Authorization: Bearer $MTI_TOKEN" http://127.0.0.1:8000/api/v1/check/<id>/stream
```

```
event: result
id: 0
data: {"check_id": "…", "result": {"source": "threatfox", "ioc": {…}, "verdict": "malicious", "summary": "…", …},
       "aggregate": {"verdict": "malicious", "conflict": false, "malicious_sources": ["threatfox"], …}}

event: done
data: {"check_id": "…", "status": "done"}
```

- `result` — один ответ одного источника; `aggregate` — сводный вердикт этого индикатора с учётом всех
  ответов, пришедших к этому моменту.
- `id` — порядковый номер события. После обрыва `EventSource` переподключается с заголовком
  `Last-Event-ID` и получает только недостающие события.
- Подключиться можно в любой момент: сначала придут все уже готовые ответы, затем новые.
- `status` в `done`: `done` или `failed` (внутренняя ошибка, например с базой — подробности в логе).

## Состояние и выгрузка

`GET /api/v1/check/{id}` возвращает `status` (`running` / `done` / `failed`), `received` из `expected`
и список `iocs`: для каждого — `ioc`, `defanged`, `aggregate` и `results` по источникам.

В ответе источника, кроме `summary`, `tags`, `related` и `details`, бывают:

- `sandboxes` — вердикты песочниц по файлу (MalwareBazaar): `{service, verdict, label, family, url}`;
- `techniques` — техники MITRE ATT&CK (OTX): `{id, name}`;
- `cves` — CVE хоста (Shodan);
- `families` — семейства вредоносов так, как их называет источник (`AgentTesla`, `win.agent_tesla`).

На вердикт они не влияют. Для всех CVE из ответов в состоянии проверки есть `cve_info` — данные текущих
справочников, а не на момент проверки:

```json
"cve_info": {"CVE-2024-3400": {"cve": "CVE-2024-3400", "kev": true, "kev_added": "2024-04-12",
  "kev_ransomware": true, "kev_name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
  "epss": 0.99999, "epss_percentile": 1.0}}
```

CVE, которых нет ни в KEV, ни в EPSS, в `cve_info` не попадают.

Если в ответах есть семейства или техники, в состоянии есть `attack` — данные MITRE ATT&CK из текущего
справочника: `version`, `tactics` (порядок матрицы), `families` (название, как его написал источник →
`{id, name, aliases, techniques}`) и `techniques` (`id` → `{id, name, tactics}`). Техники семейства — его
профиль в ATT&CK, а не то, что сделал конкретный образец. Семейства, которых нет в ATT&CK, в `families`
не попадают; пока справочник не загружен, `attack` — `null`.

`navigator?ioc=<значение>` — JSON-слой (формат 4.5) для [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/):
тёмно-оранжевые — техники, которые источники связывают с индикатором, светлые — из профиля семейства;
в комментарии к технике — откуда она. Без `ioc` — слой всей проверки. Слой собирается по запросу и нигде
не хранится. `404`, если техник нет.

`export?format=csv` — по строке на индикатор и по столбцу на источник, разделитель `;` и BOM, чтобы файл
сразу открывался в Excel. Ячейки, начинающиеся с `=`, `+`, `-`, `@`, экранируются апострофом (защита от
формул в тексте, пришедшем от источников). `format=json` — то же, что `GET /api/v1/check/{id}`. `format=md` — итог, таблица и детали в Markdown для
вставки в отчёт об инциденте; текст источников экранирован.

Сохранённые проверки доступны и после перезапуска (из истории), приватные — только в течение часа и до
перезапуска.

## Пример: проверить список из файла

```bash
A=(-H "Authorization: Bearer $MTI_TOKEN")
id=$(jq -Rs '{input: ., case_tag: "INC-7"}' iocs.txt \
  | curl -s "${A[@]}" -X POST https://ti.corp.local/api/v1/check -H 'content-type: application/json' -d @- \
  | jq -r .check_id)
curl -sN "${A[@]}" "https://ti.corp.local/api/v1/check/$id/stream" | grep -q '^event: done'
curl -s "${A[@]}" "https://ti.corp.local/api/v1/check/$id/export?format=csv" -o "INC-7.csv"
```
