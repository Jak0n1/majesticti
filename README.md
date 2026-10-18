# MajesticTI

**Портал «одного окна» для проверки индикаторов компрометации.** Вставьте IP, домен, URL, хэш или целый
фрагмент лога, письма, отчёта — MajesticTI извлечёт индикаторы, параллельно проверит их по источникам
threat intelligence и покажет сводный вердикт и ответ каждого источника в одном окне, без десятка вкладок.

Self-hosted, open-source, свои ключи. Источники подобраны так, чтобы работать **из РФ** без оплаты.

> 🚧 Версия 0.1 (MVP), ранняя разработка. Спецификация — [`TZ.md`](TZ.md).

*English summary is [below](#english).*

## Возможности

- **Одно поле ввода.** Индикатор, список или свободный текст до 1 МБ. Понимает обезвреженные записи
  (`hxxp://evil[.]ru`, `1.2.3[.]4`, `evil(.)com`), IDN-домены, отсеивает частные адреса и служебные домены.
- **Источники:** URLhaus, MalwareBazaar, ThreatFox (abuse.ch), Kaspersky OpenTIP, AlienVault OTX,
  crt.sh, RDAP/WHOIS (в том числе .ru, .su, .рф). Опрашиваются параллельно, результаты появляются по мере готовности.
- **Честный вердикт:** вредоносный / неизвестно / чистый. «Не найден» — это «неизвестно», а не «чисто»;
  чистым объект делает только ваш allowlist. Подсветка подозрительных сигналов и противоречий источников.
  Подробно — [`docs/verdict.md`](docs/verdict.md).
- **Для расследований:** метки дел, история, «встречался ранее», экспорт в CSV (сразу открывается в Excel)
  и JSON, копирование в defang-виде.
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

Откройте **http://127.0.0.1:8000**, вставьте индикаторы и нажмите <kbd>Ctrl</kbd>+<kbd>Enter</kbd>.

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

## Без Docker

Нужен [uv](https://docs.astral.sh/uv/) — он сам поставит Python 3.12.

```bash
uv sync --no-dev
cp .env.example .env
uv run mti serve            # http://127.0.0.1:8000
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
| `MTI_DATABASE_URL` | `sqlite+aiosqlite:///./data/majesticti.db` | база данных |
| `MTI_MAX_IOCS_PER_CHECK` | `100` | индикаторов за одну проверку |
| `MTI_SOURCE_TIMEOUT` | `10` | таймаут источника, секунды |
| `MTI_HISTORY_ENABLED` | `true` | сохранять ли историю проверок |
| `MTI_ALLOWLIST_PATH` | — | YAML с вашими доменами, сетями, хэшами ([формат](docs/verdict.md#6-ваш-allowlist)) |
| `MTI_DISABLED_SOURCES` | — | выключить источники, например `crtsh,rdap` |
| `MTI_OPENTIP_DAILY_LIMIT` | — | дневной лимит OpenTIP; по исчерпании источник показывает «лимит исчерпан» |
| `MTI_PROXY` | — | HTTP(S)-прокси для запросов к источникам (WHOIS идёт напрямую) |
| `MTI_LOG_LEVEL` | `INFO` | уровень логов (ключи в логах маскируются) |

## Безопасность и приватность

- **Что уходит наружу.** Только сами индикаторы — владельцам источников, к которым идёт запрос.
  Источники видят, что вы ищете: для чувствительных внутренних индикаторов используйте приватную
  проверку и выключайте лишние источники. Текст, который вы вставили, не сохраняется — только найденные индикаторы.
- **Только пассивные проверки.** Портал не заходит на проверяемые адреса, ничего не скачивает и не
  отправляет файлы в песочницы.
- **Сеть.** По умолчанию сервер доступен только с этой машины. Аутентификации в 0.1 нет — если нужен доступ
  коллегам, публикуйте портал **только** за обратным прокси с TLS и аутентификацией и добавьте его имя
  в `MTI_ALLOWED_HOSTS`.
- Интерфейс защищён строгим CSP без внешних доменов, проверкой `Origin` для изменяющих запросов,
  выводом данных источников только как текста. Контейнер работает от непривилегированного пользователя
  с read-only файловой системой.

## Документация

| | |
|---|---|
| [`docs/sources.md`](docs/sources.md) | источники, ключи, как ответы превращаются в вердикты, особенности |
| [`docs/verdict.md`](docs/verdict.md) | логика вердикта, сигналы, противоречия, allowlist, примеры |
| [`docs/api.md`](docs/api.md) | REST API и поток результатов; интерактивно — `/docs` на запущенном сервере |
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
  RDAP/WHOIS — chosen to work from Russia without payment. Bring your own API keys.
- Three-state verdict: *malicious* (a high-trust source says so) / *unknown* (default — "not found" is never
  "clean") / *benign* (only via your own allowlist). No averaged score.
- Case tags, history, private checks, CSV/JSON export, REST API with SSE streaming, offline-friendly UI.

```bash
cp .env.example .env && docker compose up -d   # → http://127.0.0.1:8000
```

The UI and docs are in Russian; the code and API are in English.

## Лицензия

[Apache-2.0](LICENSE)
