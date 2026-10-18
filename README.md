# MajesticTI

**Портал «одного окна» для проверки индикаторов компрометации.** Вставьте IP, домен, URL, хэш или целый
фрагмент лога, письма, отчёта — MajesticTI извлечёт индикаторы, параллельно проверит их по источникам
threat intelligence и покажет сводный вердикт и ответ каждого источника в одном окне, без десятка вкладок.

Self-hosted, open-source, свои ключи. Источники подобраны так, чтобы работать **из РФ** без оплаты.

> 🚧 Версия 0.2: обкатывается командой, ранняя разработка. Спецификация — [`TZ.md`](TZ.md).

*English summary is [below](#english).*

## Возможности

- **Одно поле ввода.** Индикатор, список или свободный текст до 1 МБ. Понимает обезвреженные записи
  (`hxxp://evil[.]ru`, `1.2.3[.]4`, `evil(.)com`), IDN-домены, отсеивает частные адреса и служебные домены.
- **Источники:** URLhaus, MalwareBazaar, ThreatFox (abuse.ch), Kaspersky OpenTIP, AlienVault OTX,
  crt.sh, RDAP/WHOIS (в том числе .ru, .su, .рф), Shodan InternetDB (порты, ПО, CVE). Опрашиваются параллельно, результаты появляются по мере готовности.
- **Честный вердикт:** вредоносный / неизвестно / чистый. «Не найден» — это «неизвестно», а не «чисто»;
  чистым объект делает только ваш allowlist. Подсветка подозрительных сигналов и противоречий источников.
  Подробно — [`docs/verdict.md`](docs/verdict.md).
- **Для расследований:** метки дел, история, «встречался ранее», экспорт в CSV (сразу открывается в Excel),
  JSON и Markdown (для вставки в отчёт), копирование в defang-виде. Хост каждого URL проверяется отдельно:
  URL может быть неизвестен, а его домен — известный C2.
- **Свои отчёты:** загрузите индикаторы из закрытых отчётов и прошлых инцидентов — совпадения при проверке
  помечаются как вредоносные со ссылкой на отчёт, даже если открытые источники молчат.
- **Приватные проверки:** не сохраняются ни в истории, ни в кэше.
- **REST API** для всего, что умеет интерфейс, с потоком результатов (SSE) — [`docs/api.md`](docs/api.md).
- **Работает в изолированной сети:** интерфейс ничего не загружает из интернета; наружу уходят только запросы к источникам.

## Быстрый старт (Docker)

Нужны Docker с Compose v2 (Docker Desktop, OrbStack, Colima или Docker Engine).

```bash
git clone https://github.com/Jak0n1/majesticti.git && cd majesticti
cp .env.example .env        # впишите свои ключи (см. ниже); без ключей работают crt.sh и RDAP/WHOIS
docker compose up -d        # первая сборка — несколько минут
```

Создайте первого пользователя и откройте **http://127.0.0.1:8000**:

```bash
docker compose exec majesticti mti user add <имя> --admin
```

Вставьте индикаторы и нажмите <kbd>Ctrl</kbd>+<kbd>Enter</kbd>.

- Данные (история, кэш) — в томе `majesticti-data`, переживают перезапуск и обновление.
- Обновление: `git pull && docker compose up -d --build`.
- После изменения `.env`: `docker compose up -d` (контейнер пересоздастся с новыми ключами).
- Логи: `docker compose logs -f`.

**Docker Hub недоступен?** Возьмите базовый образ из зеркала — раскомментируйте `PYTHON_IMAGE` в
`docker-compose.yml` или соберите так:

```bash
docker compose build --build-arg PYTHON_IMAGE=mirror.gcr.io/library/python:3.12-slim-bookworm
docker compose up -d
```

## Сервер для команды

Портал на Linux-машине в сети компании, вход по HTTPS с личными учётками. Подробная пошаговая инструкция —
[`docs/deploy.md`](docs/deploy.md); коротко:

1. В `.env` укажите имя портала и (желательно) сертификат корпоративного CA:

   ```bash
   MTI_DOMAIN=ti.corp.local
   MTI_TLS=/certs/cert.pem /certs/key.pem    # файлы — в deploy/certs/ (см. там README)
   ```

   Без `MTI_TLS` сертификат выпустит встроенный CA Caddy — браузеры будут предупреждать, пока его корень
   не добавлен в доверенные.

2. Запуск — приложение за Caddy (HTTPS на 443, редирект с 80; прямой порт 8000 закрыт):

   ```bash
   export COMPOSE_FILE=docker-compose.yml:docker-compose.server.yml
   docker compose up -d
   ```

3. Учётки — на сервере:

   ```bash
   docker compose exec majesticti mti user add ivanov --admin     # спросит пароль
   docker compose exec majesticti mti user add petrova --generate # сгенерирует пароль
   docker compose exec majesticti mti user list
   docker compose exec majesticti mti user disable petrova        # ушёл из команды
   docker compose exec majesticti mti user passwd ivanov          # сброс пароля
   ```

   Сменить свой пароль и выпустить API-токен для скриптов каждый может сам на странице «Профиль».

В истории и в делах видно, кто запускал проверку. Сохранённые проверки видит вся команда, приватные — только
автор. После 5 неверных паролей вход в учётку блокируется на 15 минут.

## Без Docker

Нужен [uv](https://docs.astral.sh/uv/) — он сам поставит Python 3.12.

```bash
uv sync --no-dev
cp .env.example .env
uv run mti user add <имя> --admin   # вход нужен по умолчанию (или MTI_AUTH_ENABLED=false — только для себя)
uv run mti serve                    # http://127.0.0.1:8000
```

База SQLite создаётся в `./data/`, миграции применяются при старте.

## Ключи источников

Каждый пользователь использует **свои** ключи; они хранятся только в `.env` и нигде не показываются.

| Переменная | Источник | Где взять |
|---|---|---|
| `MTI_ABUSECH_KEY` | URLhaus, MalwareBazaar, ThreatFox | https://auth.abuse.ch/ → Auth-Key (один ключ на три сервиса) |
| `MTI_OPENTIP_KEY` | Kaspersky OpenTIP | https://opentip.kaspersky.com/ → API → токен |
| `MTI_OTX_KEY` | AlienVault OTX | https://otx.alienvault.com/ → Settings → OTX Key |

crt.sh и RDAP/WHOIS работают без ключей. Источник без ключа просто не опрашивается. Какие ключи
подхватились — страница **«Источники»** в интерфейсе. Подробности и особенности источников —
[`docs/sources.md`](docs/sources.md).

## Настройки

Все параметры — переменные окружения с префиксом `MTI_` (или строки в `.env`). Полный шаблон — `.env.example`.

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
| `MTI_PROXY` | — | HTTP(S)-прокси для запросов к источникам (WHOIS идёт напрямую) |
| `MTI_LOG_LEVEL` | `INFO` | уровень логов (ключи в логах маскируются) |
| `MTI_AUTH_ENABLED` | `true` | вход по учёткам; `false` — только для одного аналитика на localhost |
| `MTI_SESSION_HOURS` | `12` | выход после стольких часов бездействия |
| `MTI_API_DOCS` | `false` | интерактивная документация API на `/docs` (грузит скрипты с CDN) |
| `MTI_DOMAIN` / `MTI_TLS` | — | имя и сертификат портала для `docker-compose.server.yml` |

## Безопасность и приватность

- **Что уходит наружу.** Только сами индикаторы — владельцам источников, к которым идёт запрос.
  Источники видят, что вы ищете: для чувствительных внутренних индикаторов используйте приватную
  проверку и выключайте лишние источники. Текст, который вы вставили, не сохраняется — только найденные индикаторы.
- **Только пассивные проверки.** Портал не заходит на проверяемые адреса, ничего не скачивает и не
  отправляет файлы в песочницы.
- **Сеть и доступ.** По умолчанию сервер доступен только с этой машины. Для команды — `docker-compose.server.yml`:
  HTTPS через Caddy, личные учётки, пароли хранятся в виде хэша scrypt, сессии и API-токены — в виде SHA-256.
- **На сервере:** `chmod 600 .env` (там ключи источников); доступ к Docker — только у администратора
  (`docker inspect` показывает переменные окружения); лучше сертификат корпоративного CA, чем встроенный CA Caddy
  (см. `deploy/certs/README.md`). Приложение должно быть доступно только через Caddy — так настроено в
  `docker-compose.server.yml`.
- Интерфейс защищён строгим CSP без внешних доменов, проверкой `Origin` для изменяющих запросов,
  выводом данных источников только как текста. Контейнер работает от непривилегированного пользователя
  с read-only файловой системой.

## Документация

| | |
|---|---|
| [`docs/deploy.md`](docs/deploy.md) | **развёртывание на Linux-сервере для команды**: Docker, сертификат, учётки, обновление, резервные копии, неполадки |
| [`docs/sources.md`](docs/sources.md) | источники, ключи, как ответы превращаются в вердикты, особенности |
| [`docs/verdict.md`](docs/verdict.md) | логика вердикта, сигналы, противоречия, allowlist, примеры |
| [`docs/api.md`](docs/api.md) | REST API и поток результатов; интерактивно — `/docs` при `MTI_API_DOCS=true` |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | разработка, шаблон нового источника, чек-лист PR |
| [`docs/acceptance.md`](docs/acceptance.md) | приёмка MVP: критерии ТЗ, ретро-тест на 50 IOC |
| [`CHANGELOG.md`](CHANGELOG.md) | изменения по версиям |
| [`TZ.md`](TZ.md) | техническое задание |

## Участие

Новые источники, исправления коннекторов, отчёты об ошибках — очень кстати. Начните с
[`CONTRIBUTING.md`](CONTRIBUTING.md): там шаблон коннектора и порядок записи ответов источников для тестов.

## English

**MajesticTI** is a self-hosted, single-pane IOC lookup portal for incident responders. Paste an indicator
or a chunk of a log, email or report: it extracts IPs, domains, URLs and hashes (including defanged ones),
queries threat-intelligence sources in parallel and shows an aggregate verdict next to every source's own answer.

- Sources: URLhaus, MalwareBazaar, ThreatFox (abuse.ch), Kaspersky OpenTIP, AlienVault OTX, crt.sh,
  RDAP/WHOIS, Shodan InternetDB — chosen to work from Russia without payment. Bring your own API keys.
- Three-state verdict: *malicious* (a high-trust source says so) / *unknown* (default — "not found" is never
  "clean") / *benign* (only via your own allowlist). No averaged score.
- Case tags, history, private checks, CSV/JSON export, REST API with SSE streaming, offline-friendly UI.

```bash
cp .env.example .env && docker compose up -d   # → http://127.0.0.1:8000
docker compose exec majesticti mti user add <name> --admin
```

Team server with HTTPS: [`docs/deploy.md`](docs/deploy.md).

The UI and docs are in Russian; the code and API are in English.

## Лицензия

[Apache-2.0](LICENSE)
