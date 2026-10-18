# Развёртывание на Linux-сервере

Пошаговая инструкция для администратора: портал MajesticTI для команды на отдельной Linux-машине или ВМ во
внутренней сети, вход по HTTPS с личными учётками. Время — около 30 минут, если сертификат и DNS-имя готовы.

Схема: браузеры аналитиков → **Caddy** (HTTPS, порт 443) → **приложение** (контейнер без открытых портов) →
внешние TI-источники. Всё запускается через Docker Compose.

## 1. Что нужно заранее

| | |
|---|---|
| Машина | Linux x86_64 или arm64; 2 vCPU, 2 ГБ RAM, 10 ГБ диска (приложению хватает 1 ГБ RAM) |
| Docker | Docker Engine 24+ и плагин **Compose v2.24+** (`docker compose version`) |
| Имя | DNS-имя во внутренней зоне, например `ti.corp.local`, указывающее на сервер |
| Сертификат | желательно — сертификат на это имя от корпоративного CA (см. шаг 5) |
| Ключи | API-ключи источников: abuse.ch, Kaspersky OpenTIP, AlienVault OTX (как получить — [`sources.md`](sources.md)) |
| Код | доступ к репозиторию на GitHub или архив с тегом `v0.2.4` |

**Сетевой доступ с сервера (исходящий):**

| Куда | Зачем |
|---|---|
| `urlhaus-api.abuse.ch`, `mb-api.abuse.ch`, `threatfox-api.abuse.ch` :443 | abuse.ch |
| `opentip.kaspersky.com` :443 | Kaspersky OpenTIP |
| `otx.alienvault.com` :443 | AlienVault OTX |
| `crt.sh` :443 | сертификаты доменов |
| `internetdb.shodan.io` :443 | Shodan InternetDB |
| `data.iana.org` и RDAP-серверы регистратур (`rdap.*`, разные хосты) :443 | RDAP |
| `whois.iana.org`, `whois.tcinet.ru` и другие WHOIS-серверы **TCP :43** | WHOIS для .ru/.su/.рф и зон без RDAP |
| Docker Hub (`registry-1.docker.io`), PyPI (`pypi.org`, `files.pythonhosted.org`), GitHub | только при установке и обновлении |

Если наружу можно только через HTTP-прокси — укажите его в `MTI_PROXY` (шаг 4). WHOIS (TCP 43) через прокси
не ходит: без прямого доступа к порту 43 регистрационные данные для .ru/.su/.рф будут недоступны, остальное
работает.

**Входящий доступ к серверу:** TCP 443 (и 80 — для перенаправления на HTTPS) из сети, где работают аналитики.
Порт приложения (8000) наружу не публикуется.

## 2. Установка Docker

Debian / Ubuntu — по официальной инструкции Docker (пакеты из репозитория дистрибутива часто слишком старые
для Compose 2.24):

```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/$(. /etc/os-release; echo "$ID")/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
  https://download.docker.com/linux/$(. /etc/os-release; echo "$ID") $(. /etc/os-release; echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo systemctl enable --now docker
docker compose version     # должно быть v2.24 или новее
```

Для других дистрибутивов (RHEL/Rocky, Astra Linux, РЕД ОС и т. п.) — инструкция Docker или пакеты
дистрибутива, главное — Compose v2.24+.

**Кто может управлять Docker — тот видит ключи источников** (`docker inspect` показывает переменные окружения
контейнера). Не добавляйте в группу `docker` никого, кроме администраторов портала; команды ниже выполняйте
через `sudo` или от администратора.

**Docker Hub недоступен?** Настройте зеркало в `/etc/docker/daemon.json` (например,
`{"registry-mirrors": ["https://mirror.gcr.io"]}`, затем `sudo systemctl restart docker`) или используйте
корпоративный registry.

## 3. Получить код

Портал ставится в отдельный каталог, например `/opt/majesticti`, по тегу версии — не по ветке `main`:

```bash
sudo mkdir -p /opt/majesticti && sudo chown "$USER" /opt/majesticti
git clone https://github.com/Jak0n1/majesticti.git /opt/majesticti
cd /opt/majesticti
git checkout v0.2.4
```

Пока репозиторий приватный, для `git clone` нужен доступ: войти через `gh auth login`, добавить на GitHub
deploy key (только чтение) для этого сервера или скопировать архив релиза (`Source code (tar.gz)` на странице
релиза) через `scp`.

## 4. Настройки (`.env`)

```bash
cp .env.example .env
chmod 600 .env          # в файле ключи источников
nano .env
```

Минимум, который нужно заполнить:

```bash
# ключи источников
MTI_ABUSECH_KEY=...
MTI_OPENTIP_KEY=...
MTI_OTX_KEY=...

# имя портала (то, что откроют аналитики) и сертификат (шаг 5)
MTI_DOMAIN=ti.corp.local
MTI_TLS=/certs/cert.pem /certs/key.pem
```

Остальное можно оставить по умолчанию. Полезное:

| Переменная | Зачем |
|---|---|
| `MTI_PROXY=http://proxy.corp.local:3128` | если наружу — только через прокси |
| `MTI_HISTORY_DAYS=90` | сколько дней хранить проверки (`0` — всегда) |
| `MTI_OPENTIP_DAILY_LIMIT=...` | если знаете дневной лимит своего токена OpenTIP |
| `MTI_ALLOWLIST_PATH` | ваш allowlist — см. комментарии в `docker-compose.yml` и [`verdict.md`](verdict.md) |

`MTI_HOST`, `MTI_DATABASE_URL`, `MTI_ALLOWED_HOSTS` и `MTI_TRUSTED_PROXIES` задаёт сам compose — в `.env`
их менять не нужно.

## 5. Сертификат

**Рекомендуется — сертификат корпоративного CA** на имя из `MTI_DOMAIN`. Положите его в `deploy/certs/`:

```bash
cp /путь/к/ti.corp.local.crt deploy/certs/cert.pem   # сертификат + промежуточные CA
cp /путь/к/ti.corp.local.key deploy/certs/key.pem
sudo chown root:root deploy/certs/key.pem && sudo chmod 600 deploy/certs/key.pem
```

Владелец ключа — именно `root`: Caddy в контейнере работает от root, но без привилегий (`cap_drop: ALL`) и
не может читать чужие файлы с правами `600`.

Браузеры аналитиков уже доверяют корпоративному CA — предупреждений не будет.

**Без корпоративного CA** уберите строку `MTI_TLS` из `.env`: Caddy выпустит сертификат своим встроенным CA.
Браузеры будут предупреждать, пока его корень не добавлен в доверенные на машинах команды (команда экспорта —
после запуска, в [`deploy/certs/README.md`](../deploy/certs/README.md)). ⚠ Этот корень ничем не ограничен:
кто получит его ключ с сервера, сможет подделать любой сайт для этих машин. Поэтому корпоративный CA лучше.

## 6. Запуск

```bash
cd /opt/majesticti
echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.server.yml' >> .env   # серверная схема — всегда
docker compose up -d --build
docker compose ps        # majesticti — healthy, caddy — running
```

Первая сборка — несколько минут. `COMPOSE_FILE` в `.env` нужен, чтобы любые следующие команды
`docker compose …` в этом каталоге работали с серверной схемой (Caddy + HTTPS) без лишних флагов.

Если порт 80/443 занят другим веб-сервером — освободите его или поставьте MajesticTI за существующий
обратный прокси вместо Caddy (тогда добавьте имя прокси в `MTI_ALLOWED_HOSTS` и ограничьте доступ к порту
приложения только этим прокси).

## 7. Учётки

Первый администратор и аналитики создаются на сервере:

```bash
docker compose exec majesticti mti user add ivanov --admin       # спросит пароль (от 10 символов)
docker compose exec majesticti mti user add petrova --generate   # сгенерирует и покажет пароль
docker compose exec majesticti mti user list
docker compose exec majesticti mti user disable petrova   # отключить: сеансы и токены удаляются сразу
docker compose exec majesticti mti user enable petrova    # вернуть отключённую учётку
docker compose exec majesticti mti user passwd ivanov     # сброс пароля (сеансы и токены — тоже)
```

Пароль передайте человеку лично; сменить его он может сам в «Профиле». Там же каждый выпускает себе API-токен
для скриптов.

## 8. Проверка

1. `https://ti.corp.local` открывается без предупреждения о сертификате и показывает страницу входа.
2. Вход под созданной учёткой; на странице **«Источники»** все ключи — «задан», источники — «включён».
3. Проверка `8.8.8.8` — ответы источников приходят за несколько секунд, у RDAP — «Google LLC».
4. С другой машины команды портал тоже открывается.

Если что-то не так — раздел 11; за работой портала дальше — раздел 12.

## 9. Обновление

Перед обновлением прочитайте раздел «Важно при обновлении» в `CHANGELOG.md` новой версии.

```bash
cd /opt/majesticti
# резервная копия — раздел 10
git fetch --tags
git checkout v0.2.5          # нужная версия
docker compose pull caddy
docker compose up -d --build
docker compose ps
```

Миграции базы применяются автоматически при старте. Откат — `git checkout <предыдущий тег>` и
`docker compose up -d --build` (если новая версия меняла схему базы — восстановить копию из раздела 10).

## 10. Резервные копии

История, отчёты, учётки и кэш — в одной базе SQLite в томе Docker. Копия на ходу, без остановки:

```bash
cd /opt/majesticti
docker compose exec majesticti python -c "import sqlite3; s = sqlite3.connect('/app/data/majesticti.db'); d = sqlite3.connect('/app/data/backup.db'); s.backup(d); d.close()"
docker compose cp majesticti:/app/data/backup.db ./majesticti-$(date +%F).db
docker compose exec majesticti rm /app/data/backup.db
chmod 600 majesticti-*.db
```

Храните копии там же, где другие чувствительные данные: в базе хэши паролей, индикаторы расследований и отчёты.
Удобно повесить эти команды на `cron` раз в сутки.

Восстановление:

```bash
docker compose stop majesticti
docker compose run --rm --no-deps -T majesticti sh -c \
  'cat > /app/data/majesticti.db && rm -f /app/data/majesticti.db-wal /app/data/majesticti.db-shm' \
  < majesticti-2026-10-19.db
docker compose start majesticti
```

Файл передаётся через stdin и записывается от пользователя приложения — права на базу остаются правильными.

## 11. Если что-то не работает

| Симптом | Что сделать |
|---|---|
| `Host не разрешён. Добавьте его в MTI_ALLOWED_HOSTS` | портал открыт не по `MTI_DOMAIN` (например, по IP). Откройте по имени или поправьте `MTI_DOMAIN` и `docker compose up -d` |
| Браузер ругается на сертификат | сертификат не на это имя, нет цепочки CA в `cert.pem` или используется встроенный CA Caddy (шаг 5) |
| `caddy` перезапускается | `docker compose logs caddy`: обычно неверный путь в `MTI_TLS` или файлы сертификата не читаются |
| `majesticti` не становится healthy | `docker compose logs majesticti` |
| `set MTI_DOMAIN in .env` при запуске | не задан `MTI_DOMAIN` в `.env` |
| `ports: !reset` — ошибка разбора | Docker Compose старше 2.24 — обновите (шаг 2) |
| Не скачиваются образы | Docker Hub недоступен — зеркало (шаг 2) |
| В карточках источников «Сетевая ошибка» / «Таймаут» | нет доступа наружу — `MTI_PROXY` или правила файрвола (шаг 1) |
| RDAP для .ru — «Сетевая ошибка» | закрыт TCP 43 до `whois.tcinet.ru` |
| Источник «временно недоступен» | после трёх сбоев подряд источник пропускается на 5 минут — само пройдёт |
| «Ключ API отклонён» | ключ в `.env` неверный или отозван; после правки `.env` — `docker compose up -d` |
| Скрипт получает 401 | нужен заголовок `Authorization: Bearer mti_…` (токен из «Профиля») |
| Администратор забыл пароль | `docker compose exec majesticti mti user passwd <имя> --generate` |
| Учётка «заблокирована» | 5 неверных паролей → 15 минут ожидания; либо `mti user passwd` |
| Человек ушёл из команды | `docker compose exec majesticti mti user disable <имя>` — сеансы и токены удаляются сразу |

Логи: `docker compose logs -f majesticti` (ключи в логах маскируются).

## 12. Мониторинг

| Что смотреть | Как |
|---|---|
| Жив ли портал | `GET https://ti.corp.local/api/v1/health` без входа: `200 {"status":"ok"}`, при проблеме с базой — `503`. Docker сам проверяет его каждые 30 с (`docker compose ps` → `healthy`) |
| Перезапуски | `docker compose ps` (столбец STATUS), `docker inspect -f '{{.RestartCount}}' $(docker compose ps -q majesticti)` |
| Источники | страница «Источники»: ключ задан, квота OpenTIP; в карточках проверок — «Ключ API отклонён», «Лимит исчерпан», «временно недоступен» |
| Логи | `docker compose logs majesticti` — JSON по строке; предупреждения `source … is failing` (источник пропущен на 5 минут), `housekeeping: removed …` (очистка истории) |
| Место на диске | `docker system df -v` — том `…_majesticti-data` |

Если в компании есть мониторинг (Zabbix, Prometheus blackbox и т. п.) — достаточно проверки `/api/v1/health` по
HTTPS и сигнала, если ответ не `200` несколько минут подряд.

## 13. Чек-лист безопасности

- [ ] Портал по `v0.2.4` или новее, не по ветке `main`
- [ ] `chmod 600 .env`; `deploy/certs/key.pem` — владелец `root`, права `600`
- [ ] В группе `docker` и с доступом к серверу — только администраторы
- [ ] Сертификат корпоративного CA (не встроенный CA Caddy)
- [ ] Наружу открыт только 443 (и 80 для редиректа); порт 8000 не опубликован (`docker compose ps`)
- [ ] `MTI_AUTH_ENABLED` не выключен; у каждого — своя учётка
- [ ] Резервная копия базы настроена (раздел 10)
- [ ] `MTI_API_DOCS` не включён без необходимости
