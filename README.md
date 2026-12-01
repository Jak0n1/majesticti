<div align="center">

# MajesticTI

**Портал «одного окна» для проверки индикаторов компрометации**

Вставьте IP, домен, URL, хэш или целый фрагмент лога, письма, отчёта — MajesticTI извлечёт индикаторы,
параллельно проверит их по источникам threat intelligence и покажет сводный вердикт и ответ каждого
источника в одном окне, без десятка вкладок.

![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)
![Ubuntu 24.04](https://img.shields.io/badge/Ubuntu_24.04-%D0%BE%D1%84%D0%BB%D0%B0%D0%B9%D0%BD--%D0%B0%D1%80%D1%85%D0%B8%D0%B2-E95420?logo=ubuntu&logoColor=white)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

[Возможности](#возможности) · [Источники](#источники) · [Быстрый старт](#быстрый-старт-docker) ·
[Сервер для команды](#сервер-для-команды) · [Документация](#документация) · [English](#english)

</div>

---

Self-hosted, open-source, свои ключи. Источники подобраны так, чтобы работать **из РФ** без оплаты.

## Как это работает

```mermaid
flowchart LR
    A["Текст, лог,<br/>письмо или<br/>список IOC"] --> B["Извлечение:<br/>IP · домены<br/>URL · хэши<br/>в т.ч. hxxp, [.]"]
    B --> C{"Параллельный<br/>опрос<br/>источников"}
    C --> D1["abuse.ch"]
    C --> D2["Kaspersky<br/>OpenTIP"]
    C --> D3["AlienVault<br/>OTX"]
    C --> D4["crt.sh<br/>RDAP"]
    C --> D5["Shodan<br/>InternetDB"]
    C --> D6["Свои отчёты"]
    D1 & D2 & D3 & D4 & D5 & D6 --> E["Вердикт:<br/>вредоносный<br/>неизвестно<br/>чистый"]
    E --> F["Интерфейс<br/>REST API<br/>CSV · JSON<br/>Markdown"]
```

## Возможности

- 🔎 **Одно поле ввода.** Индикатор, список или свободный текст до 1 МБ. Понимает обезвреженные записи
  (`hxxp://evil[.]ru`, `1.2.3[.]4`, `evil(.)com`), IDN-домены, отсеивает частные адреса и служебные домены.
- ⚡ **Параллельный опрос** с таймаутами, кэшем и учётом дневных квот; результаты появляются по мере
  готовности. Сбоящий источник пропускается на 5 минут, чтобы не тормозить проверку.
- ⚖️ **Честный вердикт:** вредоносный / неизвестно / чистый. «Не найден» — это «неизвестно», а не «чисто»;
  чистым объект делает только ваш allowlist. Подсветка подозрительных сигналов и противоречий источников —
  подробно в [`docs/verdict.md`](docs/verdict.md).
- 🧪 **Песочницы, MITRE ATT&CK и CVE:** вердикты песочниц, анализировавших файл (по данным MalwareBazaar: Triage,
  ANY.RUN, CAPE, Intezer и др.), техники ATT&CK из pulse-ов OTX и CVE хоста из Shodan — со ссылками на отчёты.
  Для семейства, которое назвали источники (Agent Tesla, Emotet, Formbook…), — его техники по MITRE ATT&CK
  в виде мини-матрицы по тактикам и слой для ATT&CK Navigator. У CVE — эксплуатируется ли она в атаках
  (CISA KEV) и вероятность эксплуатации (FIRST EPSS); справочники работают и без интернета.
- 🗂️ **Для расследований:** метки дел, история, «встречался ранее», экспорт в CSV (сразу открывается в Excel),
  JSON и Markdown (для вставки в отчёт), копирование в defang-виде. Хост каждого URL проверяется отдельно:
  URL может быть неизвестен, а его домен — известный C2.
- 📄 **Свои отчёты:** загрузите индикаторы из закрытых отчётов и прошлых инцидентов — совпадения при проверке
  дают вредоносный вердикт или подозрительный сигнал по оценке в отчёте. В результате есть ссылка на отчёт.
- 🕶️ **Приватные проверки** не попадают ни в историю, ни в кэш: результат живёт в памяти один час.
- 🔌 **REST API** для всего, что умеет интерфейс, с потоком результатов (SSE) — [`docs/api.md`](docs/api.md).
- 🛡️ **Работает в изолированной сети:** интерфейс ничего не загружает из интернета; наружу уходят только
  запросы к источникам.

## Как читать результаты

В проверке нескольких IOC сводка над таблицей показывает распределение по вердиктам. Пока приходят ответы
источников, значения предварительные и обновляются. Группа «С сигналами» объединяет IOC с вердиктом
«Неизвестно», по которым источники сообщили о подозрительной активности.

Нажмите на счётчик группы, чтобы отфильтровать таблицу, и нажмите ещё раз, чтобы снять фильтр. Поиск и
фильтр по типу можно использовать одновременно. Под фильтрами видно, сколько IOC подходит под выбранные
условия. Полоса и счётчики показывают всю проверку, в том числе при активных фильтрах. Нажмите на строку, чтобы увидеть основания для вердикта и ответы источников. Для одного IOC
эти детали открываются сразу.

В разделе «Отчёты» можно открыть сохранённый отчёт и просмотреть извлечённые индикаторы по типам.
Все группы в карточке раскрыты при открытии.

## Источники

| Источник | Что проверяет | Ключ | Доверие |
|---|---|:---:|:---:|
| URLhaus (abuse.ch) | URL, домены, IPv4, хэши | `MTI_ABUSECH_KEY` | высокое |
| MalwareBazaar (abuse.ch) | хэши MD5/SHA1/SHA256 | `MTI_ABUSECH_KEY` | высокое |
| ThreatFox (abuse.ch) | URL, домены, IPv4, хэши | `MTI_ABUSECH_KEY` | высокое |
| Kaspersky OpenTIP | URL, домены, IPv4, хэши | `MTI_OPENTIP_KEY` | высокое |
| AlienVault OTX | URL, домены, IPv4/IPv6, хэши | `MTI_OTX_KEY` | среднее |
| crt.sh | домены (сертификаты, поддомены) | — | низкое |
| RDAP | домены (кроме .ru, .su, .рф — у них нет RDAP; регистрацию для них показывает OpenTIP), IP | — | низкое |
| Shodan InternetDB | IPv4: порты, ПО, CVE | — | низкое |
| Свои отчёты | всё, что загружено из ваших отчётов | — | ваше |

Только пассивные запросы: портал не заходит на проверяемые адреса и ничего не скачивает. Как доверие
источника влияет на вердикт — [`docs/verdict.md`](docs/verdict.md); особенности каждого источника —
[`docs/sources.md`](docs/sources.md).

## Быстрый старт (Docker)

Для одного аналитика на своей машине. Нужны Docker с Compose v2 (Docker Desktop, OrbStack, Colima или
Docker Engine).

```bash
git clone https://github.com/Jak0n1/majesticti.git && cd majesticti
cp .env.example .env        # впишите свои ключи (см. ниже); без ключей работают crt.sh, RDAP и Shodan InternetDB
docker compose up -d        # первая сборка — несколько минут
```

Создайте первого пользователя и откройте **http://127.0.0.1:8000**:

```bash
docker compose exec majesticti mti user add <имя> --admin
```

Вставьте индикаторы и нажмите <kbd>Ctrl</kbd>+<kbd>Enter</kbd>.

- Данные (история, кэш, учётки) — в томе `majesticti-data`, переживают перезапуск и обновление.
- Обновление: `git pull && docker compose up -d --build`.
- После изменения `.env`: `docker compose up -d` (контейнер пересоздастся с новыми ключами).
- Логи: `docker compose logs -f`.

<details>
<summary><b>Docker Hub недоступен?</b></summary>

Возьмите базовый образ из зеркала — раскомментируйте `PYTHON_IMAGE` в `docker-compose.yml` или соберите так:

```bash
docker compose build --build-arg PYTHON_IMAGE=mirror.gcr.io/library/python:3.12-slim-bookworm
docker compose up -d
```

</details>

## Сервер для команды

Портал на сервере с **Ubuntu 24.04** в сети компании, вход по HTTPS с личными учётками. Ставится из
офлайн-архива. Для установки из архива серверу не нужны Docker Hub, PyPI и GitHub.
[Релиз MajesticTI 1.0.0](https://github.com/Jak0n1/majesticti/releases/tag/v1.0.0)

```bash
tar -xzf majesticti-<версия>-ubuntu24.04-amd64.tar.gz && cd majesticti-<версия>-ubuntu24.04-amd64
sudo ./install.sh
```

Установщик спросит имя портала, ключи источников и сертификат корпоративного CA, поставит Docker из
репозитория Ubuntu (если его нет), запустит приложение за Caddy (HTTPS на 443, прямой порт 8000 закрыт),
создаст первого администратора и включит ежедневные копии базы. Дальше — команда `majesticti`:

```bash
sudo majesticti user add petrova --generate   # учётки: add, list, passwd, disable, enable
sudo majesticti status                        # контейнеры, HTTPS, резервные копии
sudo majesticti update majesticti-<новая версия>-ubuntu24.04-amd64.tar.gz
```

Сменить свой пароль и выпустить API-токен для скриптов каждый может сам на странице «Профиль». В истории и в
делах видно, кто запускал проверку; сохранённые проверки видит вся команда. После 5 неверных паролей вход в
учётку блокируется на 15 минут.

Подробно — сертификаты, сетевой доступ и прокси, обновление, копии, неполадки и запуск на других
дистрибутивах — в [`docs/deploy.md`](docs/deploy.md).

## Без Docker

Нужен [uv](https://docs.astral.sh/uv/) — он сам поставит Python 3.12.

```bash
uv sync --no-dev
cp .env.example .env
uv run mti user add <имя> --admin   # вход нужен по умолчанию (или MTI_AUTH_ENABLED=false — только для себя)
uv run mti serve                    # http://127.0.0.1:8000
```

База SQLite создаётся в `./data/`, миграции применяются при старте. `mti serve` запускайте из каталога с
`.env` — настройки читаются из текущего каталога.

## Ключи источников

Ключи свои: они хранятся только в `.env` и нигде не показываются (в логах маскируются).

| Переменная | Источник | Где взять |
|---|---|---|
| `MTI_ABUSECH_KEY` | URLhaus, MalwareBazaar, ThreatFox | https://auth.abuse.ch/ → Auth-Key (один ключ на три сервиса) |
| `MTI_OPENTIP_KEY` | Kaspersky OpenTIP | https://opentip.kaspersky.com/ → API → токен |
| `MTI_OTX_KEY` | AlienVault OTX | https://otx.alienvault.com/ → Settings → OTX Key |

crt.sh, RDAP и Shodan InternetDB работают без ключей. Источник без ключа просто не опрашивается.
Какие ключи подхватились — страница **«Источники»** в интерфейсе.

## Настройки

Все параметры — переменные окружения с префиксом `MTI_` (или строки в `.env`). Полный шаблон — `.env.example`.

<details>
<summary><b>Все настройки</b></summary>

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `MTI_HOST` / `MTI_PORT` | `127.0.0.1` / `8000` | адрес сервера (в Docker порт публикуется на 127.0.0.1) |
| `MTI_ALLOWED_HOSTS` | `127.0.0.1,localhost` | имена хостов, на которые отвечает сервер (защита от DNS rebinding) |
| `MTI_TRUSTED_PROXIES` | `127.0.0.1` | чьим заголовкам `X-Forwarded-*` верить (адрес клиента, https); серверный compose ставит `*` — туда может обратиться только Caddy |
| `MTI_DATABASE_URL` | `sqlite+aiosqlite:///./data/majesticti.db` | база данных |
| `MTI_MAX_IOCS_PER_CHECK` | `100` | индикаторов за одну проверку |
| `MTI_SOURCE_TIMEOUT` | `10` | таймаут источника, секунды |
| `MTI_HISTORY_ENABLED` | `true` | сохранять ли историю проверок |
| `MTI_HISTORY_DAYS` | `90` | через сколько дней проверки удаляются из истории (`0` — хранить всегда); отчёты не удаляются |
| `MTI_CHECK_URL_HOSTS` | `true` | проверять отдельно и хост каждого URL (+1 запрос на URL к каждому источнику) |
| `MTI_ALLOWLIST_PATH` | — | YAML с вашими доменами, сетями, хэшами ([формат](docs/verdict.md#6-ваш-allowlist)) |
| `MTI_DISABLED_SOURCES` | — | выключить источники, например `crtsh,rdap` |
| `MTI_OPENTIP_DAILY_LIMIT` | — | дневной лимит OpenTIP; по исчерпании источник показывает «лимит исчерпан» |
| `MTI_PROXY` | — | HTTP-прокси для запросов к источникам, `http://[user:pass@]host:port` (SOCKS, NTLM и прокси с расшифровкой TLS не поддерживаются) |
| `MTI_REFERENCE_DIR` | `./data/reference` | папка справочников (CISA KEV, FIRST EPSS, MITRE ATT&CK): файлы загружаются, если они новее имеющихся — так справочники попадают на сервер без интернета |
| `MTI_REFERENCE_UPDATE` | `true` | скачивать справочники CVE раз в сутки (cisa.gov, epss.empiricalsecurity.com); `false` — только из папки. ATT&CK не скачивается никогда: снимок есть в архиве, новую версию кладут в папку вручную |
| `MTI_LOG_LEVEL` | `INFO` | уровень логов (ключи и индикаторы в логах скрыты; при `DEBUG` запросы к источникам — целиком) |
| `MTI_AUTH_ENABLED` | `true` | вход по учёткам; `false` — только для одного аналитика на localhost |
| `MTI_SESSION_HOURS` | `12` | выход после стольких часов бездействия |
| `MTI_API_TOKEN_DAYS` | `365` | наибольший срок API-токена в днях от создания, в том числе для уже выданных; `0` — без ограничения |
| `MTI_API_DOCS` | `false` | интерактивная документация API на `/docs` (грузит скрипты с CDN) |
| `MTI_DOMAIN` / `MTI_TLS` | — | имя и сертификат портала за Caddy (`docker-compose.server.yml`); на сервере из архива их задаёт установщик |

</details>

## Безопасность и приватность

- **Что уходит наружу.** Только сами индикаторы — владельцам источников, к которым идёт запрос.
  Источники видят, что вы ищете: для чувствительных внутренних индикаторов используйте приватную
  проверку и выключайте лишние источники. Текст, который вы вставили, не сохраняется — только найденные индикаторы.
- **Логи без индикаторов.** Ни запросы к источникам, ни адреса API портала (`/api/v1/ioc/…`, `?ioc=`, `?q=`)
  не пишут индикатор в лог — приватная проверка не оставляет следов и там. Исключение — `MTI_LOG_LEVEL=DEBUG`
  для разбора проблем: тогда запросы к источникам видны в логе целиком.
- **Только пассивные проверки.** Портал не заходит на проверяемые адреса, ничего не скачивает и не
  отправляет файлы в песочницы.
- **Сеть и доступ.** По умолчанию сервер доступен только с этой машины. Для команды — сервер из
  офлайн-архива: HTTPS через Caddy, личные учётки, пароли хранятся в виде хэша scrypt, сессии и API-токены —
  в виде SHA-256.
- **На сервере** установщик сам закрывает `.env` с ключами источников (`600`, `root`) и публикует только
  Caddy. Доступ к Docker — только у администратора (`docker inspect` показывает переменные окружения); лучше
  сертификат корпоративного CA, чем встроенный CA Caddy (см. [`docs/deploy.md`](docs/deploy.md)).
- **Интерфейс** защищён строгим CSP без внешних доменов, проверкой `Origin` для изменяющих запросов,
  выводом данных источников только как текста. Контейнер работает от непривилегированного пользователя
  с read-only файловой системой.

## Документация

| Документ | Что внутри |
|---|---|
| 🚀 [`docs/deploy.md`](docs/deploy.md) | **развёртывание на сервере для команды** (Ubuntu 24.04, офлайн-архив): установка, сертификат, прокси, учётки, обновление, резервные копии, неполадки |
| 🧭 [`docs/sources.md`](docs/sources.md) | источники, ключи, как ответы превращаются в вердикты, особенности |
| ⚖️ [`docs/verdict.md`](docs/verdict.md) | логика вердикта, сигналы, противоречия, allowlist, примеры |
| 🔌 [`docs/api.md`](docs/api.md) | REST API и поток результатов; интерактивно — `/docs` при `MTI_API_DOCS=true` |
| 💬 [`docs/integrations.md`](docs/integrations.md) | n8n и Mattermost: готовый workflow для команды `/ioc` в чате |
| 🛠️ [`CONTRIBUTING.md`](CONTRIBUTING.md) | разработка, шаблон нового источника, сборка архива, чек-лист PR |
| ✅ [`docs/acceptance.md`](docs/acceptance.md) | приёмка MVP: критерии ТЗ, ретро-тест на 50 IOC |
| 📝 [`CHANGELOG.md`](CHANGELOG.md) | изменения по версиям |
| 📋 [`TZ.md`](TZ.md) | техническое задание |

## Участие

Новые источники, исправления коннекторов, отчёты об ошибках — очень кстати. Начните с
[`CONTRIBUTING.md`](CONTRIBUTING.md): там шаблон коннектора и порядок записи ответов источников для тестов.

## English

**MajesticTI** is a self-hosted, single-pane IOC lookup portal for incident responders. Paste an indicator
or a chunk of a log, email or report: it extracts IPs, domains, URLs and hashes (including defanged ones),
queries threat-intelligence sources in parallel and shows an aggregate verdict next to every source's own answer.

- **Sources:** URLhaus, MalwareBazaar, ThreatFox (abuse.ch), Kaspersky OpenTIP, AlienVault OTX, crt.sh,
  RDAP, Shodan InternetDB and your own reports — chosen to work from Russia without payment. Bring your
  own API keys.
- **Three-state verdict:** *malicious* (a high-trust source says so) / *unknown* (default — "not found" is never
  "clean") / *benign* (only via your own allowlist). No averaged score.
- Case tags, history, private checks, CSV/JSON/Markdown export, REST API with SSE streaming, offline-friendly UI.

```bash
cp .env.example .env && docker compose up -d   # → http://127.0.0.1:8000
docker compose exec majesticti mti user add <name> --admin
```

**Team server** with HTTPS: an offline bundle for Ubuntu 24.04 with a one-command installer
(`sudo ./install.sh`) — [`docs/deploy.md`](docs/deploy.md).

The UI and docs are in Russian; the code and API are in English.

## Лицензия

[Apache-2.0](LICENSE)

MITRE ATT&CK® — товарный знак The MITRE Corporation. Справочник ATT&CK в офлайн-архиве воспроизводится
по [условиям использования ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/):
© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE
Corporation.

Шрифты интерфейса — [Golos Text](https://github.com/googlefonts/golos-text) и
[IBM Plex Mono](https://github.com/IBM/plex) — распространяются по SIL Open Font License 1.1; тексты
лицензий лежат рядом со шрифтами в `majesticti/web/static/fonts/`.
