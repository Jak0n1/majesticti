# Как помочь проекту

Спасибо, что хотите улучшить MajesticTI! Самый ценный вклад — **новые источники**, доступные из РФ, и
исправления коннекторов, когда источник меняет формат ответа.

## Окружение

Нужен [uv](https://docs.astral.sh/uv/) (Python 3.12 он поставит сам).

```bash
git clone <repo> && cd majesticti
uv sync                         # зависимости, включая dev
cp .env.example .env            # свои ключи — только для ручной проверки, в тестах они не нужны
uv run mti user add dev --admin # вход нужен по умолчанию; или MTI_AUTH_ENABLED=false в .env
uv run mti serve                # http://127.0.0.1:8000
```

Перед каждым PR:

```bash
uv run ruff format . && uv run ruff check .
uv run mypy                     # strict
uv run pytest                   # покрытие ≥ 80%, CI проверяет то же самое
uv run pytest -m perf --no-cov  # бюджеты производительности
```

## Как устроен проект

```
majesticti/
├── core/          извлечение IOC, модели, агрегация вердикта, оркестратор, HTTP, кэш, квоты
├── connectors/    по одному модулю на источник — подхватываются автоматически
├── db/            модели SQLAlchemy, миграции Alembic, репозитории
├── api/           REST API (FastAPI) и фоновые проверки
├── web/           шаблоны, статика, заголовки безопасности и лимиты запросов (security.py)
├── auth.py        учётки, пароли (scrypt), сессии, API-токены, ограничитель попыток входа
├── reports.py     своя база IOC из отчётов и источник «Свои отчёты»
├── maintenance.py фоновая очистка истории и кэша
├── service.py     сценарий проверки: извлечь → опросить → свести → сохранить
├── cli.py         `mti serve`, `mti user …`
└── config.py      настройки из окружения и .env (префикс MTI_)
tests/
├── fixtures/      записанные ответы источников
└── corpus/        размеченный корпус для извлечения IOC
packaging/         офлайн-архив для Ubuntu 24.04: build.sh собирает, majesticti — установщик и
                   команда управления на сервере (install.sh его вызывает); проверяется в bundle.yml
```

Архив собирается на любой машине с Docker и buildx: `packaging/build.sh amd64` → `dist/`. Скрипты проходят
`shellcheck`; полная установка, обновление, копии и сертификаты проверяются в CI на чистом Ubuntu 24.04 без
доступа к Docker Hub и PyPI.

## Новый источник

Источник = один модуль в `majesticti/connectors/` + записанные ответы + тест. Ядро трогать не нужно:
коннектор находится автоматически. Если источнику нужен ключ — добавьте поле в `config.py`
(`<name>_key: SecretStr | None = None`) и строку в `.env.example`.

### Требования к источнику

- **Только пассивные запросы.** Источник не должен ничего сканировать, скачивать или отправлять в
  песочницу. Если это неизбежно — `passive = False`, и такой источник по умолчанию не опрашивается.
- Доступен из РФ без оплаты (или явно опционален и выключен по умолчанию).
- Условия использования источника разрешают такие запросы.

### Шаблон

```python
"""Example Feed — one line about what the source knows.

API: GET https://api.example.org/v1/lookup?q=…, header X-Key. Not found = HTTP 404.
"""

from typing import Any

import httpx

from majesticti.connectors.base import ApiConnector
from majesticti.core.models import Ioc, IocType, SourceResult, SourceVerdict, Trust

API = "https://api.example.org/v1/lookup"


class ExampleConnector(ApiConnector):
    name = "example"  # = имя модуля, стабильный id
    title = "Example Feed"  # в интерфейсе
    supported_types = frozenset({IocType.IPV4, IocType.DOMAIN})
    key_setting = "example_key"  # None, если ключ не нужен
    trust = Trust.MEDIUM  # HIGH только для курируемых баз
    # timeout, cache_ttl, max_concurrency, min_interval, daily_limit_setting — по необходимости

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        """Только сеть: вернуть разобранный ответ источника или None, если «не найден»."""
        try:
            response = await self._request(
                client, "GET", API, params={"q": ioc.value}, headers={"X-Key": self._api_key or ""}
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        return response.json()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        """Только разбор, без сети: так его можно тестировать на записанных ответах."""
        if not data:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет в Example Feed")
        score = int(data.get("score") or 0)
        verdict = SourceVerdict.MALICIOUS if score >= 80 else SourceVerdict.SUSPICIOUS
        return self.result(
            ioc,
            verdict,
            summary=f"Оценка {score}",  # одна строка по-русски для карточки
            details={"score": score},  # то, что раскрывается в «Подробнее»
            tags=list(data.get("tags") or []),
            evidence_url=f"https://example.org/ioc/{ioc.value}",
        )
```

Ошибки ловить не нужно: `lookup()` превращает таймауты, сетевые ошибки, HTTP 401/403/429 и исключения
разбора в понятный статус карточки. Повторы при 5xx и ограничение частоты делает `_request()`.

Ещё несколько правил ядра, о которых стоит знать:

- **Редиректы выключены** у HTTP-клиента: httpx пересылает на новый хост всё, кроме `Authorization`, —
  в том числе ключ в собственном заголовке. Источник без ключа, которому нужны редиректы (как RDAP),
  передаёт `follow_redirects=True` в `_request()`.
- `evidence_url` проходит фильтр: только `http(s)://` или свои страницы (`/reports/…`).
- `cacheable = False` — для локальных источников, ответ которых нельзя кэшировать (как «Свои отчёты»).
- Источник, который сбоит 3 раза подряд, оркестратор пропускает 5 минут — специально это обрабатывать не нужно.

Как сопоставлять ответы с вердиктами — см. [`docs/verdict.md`](docs/verdict.md). Коротко:
`malicious` — только когда источник прямо называет объект вредоносным; сомнения — `suspicious`;
«известен, но без оценки» — `unrated`; `benign` — только явный белый список источника.

### Ответы и тесты

1. Запишите настоящие ответы — скрипт сам вырежет ваши ключи из файла:

   ```bash
   uv run python scripts/record_fixture.py example ipv4 203.0.113.7 ip_malicious
   uv run python scripts/record_fixture.py example domain example.org not_found
   ```

   Нужны как минимум: «найден и вредоносный», «не найден», по одному на каждый тип IOC, если формат
   ответов разный. Перед коммитом просмотрите файл: ключей, личных данных и лишних мегабайт там быть
   не должно (большие ответы можно урезать — опишите это в `tests/fixtures/README.md`).

2. Тесты в `tests/test_connectors.py`: `parse()` на записанных ответах и запросы через `respx`
   (правильный URL, заголовок с ключом, параметры).

3. Добавьте источник в таблицу и маппинг вердиктов в `docs/sources.md`.

## Чек-лист PR

- [ ] `ruff format`, `ruff check`, `mypy`, `pytest` проходят локально
- [ ] Новое поведение покрыто тестами; ответы источников — **записанные**, а не придуманные
- [ ] В фикстурах нет ключей и личных данных
- [ ] Источник делает только пассивные запросы (или `passive = False`)
- [ ] Обновлены `docs/sources.md` / `docs/verdict.md` / `CHANGELOG.md`, если меняется поведение
- [ ] Тексты интерфейса — на русском, данные от источников выводятся только как текст

## Безопасность

Нашли уязвимость — не открывайте публичный issue, напишите мейнтейнерам приватно
(GitHub → Security → Report a vulnerability).

## Лицензия

Отправляя изменения, вы соглашаетесь распространять их под лицензией [Apache-2.0](LICENSE).
