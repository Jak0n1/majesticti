# MajesticTI

**Портал «одного окна» для проверки индикаторов компрометации.** Вставьте IP, домен, URL, хэш или целый фрагмент лога/письма — MajesticTI извлечёт IOC, параллельно проверит их по источникам threat intelligence и покажет сводный вердикт и ответы каждого источника в одном окне.

> 🚧 Проект в ранней разработке (pre-alpha). Спецификация — [`TZ.md`](TZ.md).

*Single-pane, self-hosted IOC lookup for incident responders. Early development — see [`TZ.md`](TZ.md) (in Russian).*

## Принципы

- **Self-hosted.** Данные расследований не покидают ваш периметр — кроме самих запросов к источникам.
- **Свои ключи (BYO-keys).** Каждый пользователь использует собственные API-ключи источников.
- **Честный вердикт.** «Не найден в источниках» — это «неизвестно», а не «чисто».
- **Пассивно по умолчанию.** Никаких отправок файлов и публичных сканов без явного действия.
- **Источники, доступные из РФ:** abuse.ch (URLhaus, MalwareBazaar, ThreatFox), Kaspersky OpenTIP, AlienVault OTX, crt.sh, RDAP/WHOIS.

## Запуск

```bash
uv sync
cp .env.example .env    # вписать свои ключи: MTI_ABUSECH_KEY, MTI_OPENTIP_KEY, MTI_OTX_KEY
uv run mti serve        # http://127.0.0.1:8000, документация API — /docs
```

Откройте http://127.0.0.1:8000, вставьте индикаторы или фрагмент лога и нажмите <kbd>Ctrl</kbd>+<kbd>Enter</kbd>.
Ответы источников появляются по мере готовности. Один индикатор показывается крупным вердиктом с карточками
источников, несколько — таблицей с фильтрами; строка раскрывается в карточки. Страница «Источники» показывает,
какие ключи заданы и сколько запросов потрачено сегодня. Интерфейс не загружает ничего из интернета и работает
в изолированной сети.

Проверка через API:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/check \
  -H 'content-type: application/json' \
  -d '{"input": "C2 hxxp://evil[.]ru/gate и 8.8.8.8", "case_tag": "INC-1"}'
# → {"check_id": "...", "stream_url": "/api/v1/check/<id>/stream", ...}
curl -N http://127.0.0.1:8000/api/v1/check/<id>/stream            # ответы по мере готовности (SSE)
curl -OJ "http://127.0.0.1:8000/api/v1/check/<id>/export?format=csv"
```

`"private": true` — проверка не сохраняется ни в истории, ни в кэше. Источники, ключи и квоты — в [`docs/sources.md`](docs/sources.md).

## Разработка

Требуется [uv](https://docs.astral.sh/uv/).

```bash
uv sync                 # установить зависимости (Python 3.12+ поставится автоматически)
cp .env.example .env    # заполнить свои ключи
uv run pytest           # тесты
uv run ruff check .     # линтер
uv run mypy             # проверка типов
```

## Лицензия

[Apache-2.0](LICENSE)
