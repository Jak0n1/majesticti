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
