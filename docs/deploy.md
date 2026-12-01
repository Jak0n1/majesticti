# Развёртывание на Linux-сервере

Пошаговая инструкция для администратора: портал MajesticTI для команды на отдельной машине или ВМ с
**Ubuntu 24.04** во внутренней сети, вход по HTTPS с личными учётками. Ставится из офлайн-архива одной
командой — около 10 минут, если сертификат и DNS-имя готовы.

Схема: браузеры аналитиков → **Caddy** (HTTPS, порт 443) → **приложение** (контейнер без открытых портов) →
внешние TI-источники. Всё работает в Docker; установщик сам настраивает права, HTTPS, первого администратора
и ежедневные резервные копии.

## 1. Что нужно заранее

| | |
|---|---|
| Машина | **Ubuntu 24.04 LTS**, x86_64 (amd64); 2 vCPU, 2 ГБ RAM, 10 ГБ диска (приложению хватает 1 ГБ RAM) |
| Права | `sudo` на сервере |
| Имя | DNS-имя во внутренней зоне, например `ti.corp.local`, указывающее на сервер |
| Сертификат | желательно — сертификат на это имя от корпоративного CA (см. шаг 4) |
| Ключи | API-ключи источников: abuse.ch, Kaspersky OpenTIP, AlienVault OTX (как получить — [`sources.md`](sources.md)) |
| Архив | `majesticti-<версия>-ubuntu24.04-amd64.tar.gz` со страницы релиза на GitHub |

Docker ставить заранее не обязательно: если его нет, установщик поставит `docker.io` и `docker-compose-v2` из
репозитория Ubuntu. Уже установленный Docker (в том числе Docker CE с download.docker.com) тоже подходит —
нужен Compose 2.24 или новее.

**Сетевой доступ с сервера (исходящий):**

| Куда | Зачем |
|---|---|
| `urlhaus-api.abuse.ch`, `mb-api.abuse.ch`, `threatfox-api.abuse.ch` :443 | abuse.ch |
| `opentip.kaspersky.com` :443 | Kaspersky OpenTIP |
| `otx.alienvault.com` :443 | AlienVault OTX |
| `crt.sh` :443 | сертификаты доменов |
| `internetdb.shodan.io` :443 | Shodan InternetDB |
| `data.iana.org` и RDAP-серверы регистратур :443 — список ниже | RDAP |
| `www.cisa.gov`, `epss.empiricalsecurity.com` :443 | справочники CVE (CISA KEV, FIRST EPSS) раз в сутки; без доступа портал берёт их из `/opt/majesticti/reference` (раздел 7) |
| репозиторий Ubuntu (`archive.ubuntu.com` или ваше зеркало) | только если Docker ещё не установлен |

**RDAP-серверы.** Портал раз в сутки берёт у `data.iana.org` списки серверов (RFC 9224) и спрашивает
тот сервер, который IANA указала для зоны домена или диапазона адреса. Все хосты — HTTPS, порт 443.

- **IP-адреса — все пять региональных регистратур:** `rdap.arin.net`, `rdap.db.ripe.net`,
  `rdap.apnic.net`, `rdap.lacnic.net`, `rdap.afrinic.net`. Нужны все: регистратуры перенаправляют запрос
  туда, где адрес числится сейчас (например, ARIN отвечает на запрос про 77.88.8.8 переадресацией на RIPE).
- **Домены — сервер зависит от зоны.** Всего у IANA 379 серверов на 1203 зоны (список от 2026-09-30).
  Серверы самых частых в индикаторах зон:

| Зоны | Сервер |
|---|---|
| com, net | `rdap.verisign.com` |
| org | `rdap.publicinterestregistry.org` |
| info, pro, live и ещё около 450 зон | `rdap.identitydigital.services` |
| xyz, icu, bond, cfd, sbs, lol и ещё около 90 зон | `rdap.centralnic.com` |
| top | `rdap.zdnsgtld.com` |
| online, site, store, fun | `rdap.radix.host` |
| shop | `rdap.gmoregistry.net` |
| app, dev | `pubapi.registry.google` |
| uk | `rdap.nominet.uk` |
| ua | `rdap.hostmaster.ua` |
| biz | `rdap.nic.biz` |
| cc | `tld-rdap.verisign.com` |
| tv | `rdap.nic.tv` |
| club, vip, win | `rdap.nic.club`, `rdap.nic.vip`, `rdap.nic.win` |
| cloud, click, link | `rdap.registry.cloud`, `rdap.registry.click`, `rdap.uniregistry.net` |

У зон .ru, .su, .рф, а также .io, .co, .me, .de, .eu, .cn, .kz, .by и .ws RDAP нет — для них портал никуда
не ходит, правила не нужны (регистрация .ru — в карточке OpenTIP).

Если сервер зоны не разрешён, карточка RDAP окажется в «Не ответили», на вердикт это не влияет. Узнать сервер
нужной зоны или выгрузить весь список для сетевой команды можно с любой машины с интернетом:

```bash
# сервер одной зоны (здесь .top)
curl -s https://data.iana.org/rdap/dns.json | python3 -c 'import json,sys,urllib.parse as u; z=sys.argv[1]; print(next((u.urlsplit(s[1][0]).hostname for s in json.load(sys.stdin)["services"] if z in s[0]), "нет RDAP"))' top
# все серверы доменов, по одному в строке
curl -s https://data.iana.org/rdap/dns.json | python3 -c 'import json,sys,urllib.parse as u; print(*sorted({u.urlsplit(s[1][0]).hostname for s in json.load(sys.stdin)["services"]}), sep="\n")'
```

Список у IANA меняется редко, но меняется: если сетевая команда разрешает по именам, проще всего выгрузить
его целиком и обновлять раз в несколько месяцев.

Docker Hub, PyPI и GitHub серверу не нужны: образы приложения и Caddy — внутри архива.

Если наружу можно только через HTTP-прокси — установщик спросит его (`MTI_PROXY`).

Что нужно от прокси:

- обычный HTTP-прокси (`http://адрес:порт`); SOCKS не поддерживается;
- авторизация — только логином и паролем в адресе (`http://user:pass@proxy.corp.local:3128`); доменная
  (NTLM/Kerberos) не поддерживается — попросите пускать IP сервера без неё;
- без расшифровки TLS: портал доверяет только публичным CA, и прокси, подменяющий сертификаты своим
  корпоративным CA, сломает все источники — для сервера портала нужно исключение. Ключи и индикаторы
  обычному прокси не видны: TLS идёт напрямую от портала до источника, прокси видит только имя хоста.

Проверить доступ можно ещё до установки — с самого сервера:

```bash
curl -4 -sS -m 10 -o /dev/null -w '%{http_code}\n' https://otx.alienvault.com          # напрямую
curl -4 -sS -m 10 -o /dev/null -w '%{http_code}\n' -x http://proxy.corp.local:3128 https://otx.alienvault.com
```

Код ответа (`200`, `301`, …) — доступ есть; `000` — нет (подробнее — раздел 11).

**Входящий доступ к серверу:** TCP 443 (и 80 — для перенаправления на HTTPS) из сети, где работают аналитики.
Порт приложения (8000) наружу не публикуется. Порты 80 и 443 на сервере должны быть свободны — установщик
это проверит.

## 2. Скопировать архив на сервер

Скачайте архив и файл контрольной суммы на свою машину с вкладки `Assets` или командой
`gh release download v1.0.0 -p '*-amd64.tar.gz*'`. [Релиз MajesticTI 1.0.0](https://github.com/Jak0n1/majesticti/releases/tag/v1.0.0)

Скопируйте оба файла на сервер:

```bash
scp majesticti-1.0.0-ubuntu24.04-amd64.tar.gz* admin@ti.corp.local:
```

На сервере:

```bash
sha256sum -c majesticti-1.0.0-ubuntu24.04-amd64.tar.gz.sha256    # должно быть OK
tar -xzf majesticti-1.0.0-ubuntu24.04-amd64.tar.gz
cd majesticti-1.0.0-ubuntu24.04-amd64
```

Сертификат и ключ корпоративного CA (шаг 4) положите на сервер туда же, например в домашний каталог.

## 3. Установка

```bash
sudo ./install.sh
```

Установщик:

1. Проверяет систему (Ubuntu 24.04, архитектура, целостность архива, место на диске) и Docker; если Docker
   нет — предлагает поставить его из репозитория Ubuntu.
2. Спрашивает имя портала, ключи источников (ввод не отображается), прокси, файлы сертификата и имя первого
   администратора. Необязательное можно пропустить клавишей Enter. Сертификат сразу проверяется: что он на
   это имя, подходит к ключу и не просрочен.
3. Проверяет, что порты 80 и 443 свободны, загружает образы из архива и раскладывает файлы в `/opt/majesticti`.
4. Пишет настройки в `/opt/majesticti/.env` (права `600`, владелец `root`), кладёт ключ сертификата с
   правами `600`, всегда включает серверную схему (Caddy + HTTPS).
5. Запускает портал и ждёт, пока он станет здоров.
6. Создаёт первого администратора и **показывает его пароль — один раз**. Сменить его можно в «Профиле».
7. Ставит команду `majesticti` и systemd-таймер ежедневной резервной копии базы.
8. Проверяет, что портал отвечает по HTTPS, и напоминает о незаданных ключах.

Если что-то пошло не так, установщик остановится с понятной ошибкой. Исправьте причину и запустите
`sudo ./install.sh` снова: уже введённые настройки сохраняются в `/opt/majesticti/.env`, повторно их не
спрашивают.

**Без вопросов** (для автоматизации) — настройки файлом:

```bash
sudo ./install.sh --config majesticti.conf
```

```bash
# majesticti.conf — права 600, удалите после установки: в нём ключи
MTI_DOMAIN=ti.corp.local
MTI_ABUSECH_KEY=...
MTI_OPENTIP_KEY=...
MTI_OTX_KEY=...
MTI_PROXY=http://proxy.corp.local:3128    # необязательно
CERT_FILE=/root/ti.corp.local.crt         # сертификат + промежуточные CA; не указан — встроенный CA Caddy
KEY_FILE=/root/ti.corp.local.key
ADMIN_USER=ivanov                         # по умолчанию admin
MTI_HISTORY_DAYS=90                       # и любые другие MTI_* из .env.example
```

**Кто может управлять Docker — тот видит ключи источников** (`docker inspect` показывает переменные окружения
контейнера). Не добавляйте в группу `docker` никого, кроме администраторов портала.

## 4. Сертификат

**Рекомендуется — сертификат корпоративного CA** на имя портала: браузеры аналитиков уже доверяют
корпоративному CA, предупреждений не будет. Файлы (PEM; сертификат — вместе с промежуточными CA, ключ — без
пароля) укажите установщику или поставьте позже — той же командой сертификат и продлевается:

```bash
sudo majesticti cert ti.corp.local.crt ti.corp.local.key
```

Команда проверит пару (имя, ключ, срок), положит её в `/opt/majesticti/deploy/certs/` с нужными правами и
перезапустит Caddy.

**Без корпоративного CA** (файлы не указаны) Caddy выпустит сертификат своим встроенным CA. Браузеры будут
предупреждать, пока его корень не добавлен в доверенные на машинах команды:

```bash
sudo majesticti ca-cert caddy-root.crt     # корень — раздайте на машины команды
```

⚠ Этот корень ничем не ограничен: кто получит его ключ с сервера, сможет подделать любой сайт для этих машин.
Поэтому корпоративный CA лучше.

## 5. Учётки

Первого администратора создал установщик. Остальные — на сервере:

```bash
sudo majesticti user add ivanov --admin       # спросит пароль (от 10 символов)
sudo majesticti user add petrova --generate   # сгенерирует и покажет пароль
sudo majesticti user list
sudo majesticti user disable petrova          # отключить: сеансы и токены удаляются сразу
sudo majesticti user enable petrova           # вернуть отключённую учётку
sudo majesticti user passwd ivanov            # сброс пароля (сеансы и токены — тоже)
```

Пароль передайте человеку лично; сменить его он может сам в «Профиле». Там же каждый выпускает себе API-токен
для скриптов.

## 6. Проверка

1. `https://ti.corp.local` открывается без предупреждения о сертификате и показывает страницу входа.
2. Вход под администратором; на странице **«Источники»** все ключи — «задан», источники — «включён».
3. Проверка `8.8.8.8` — ответы источников приходят за несколько секунд, у RDAP — «Google LLC».
4. С другой машины команды портал тоже открывается.

`sudo majesticti status` показывает контейнеры, отвечает ли HTTPS и когда была последняя резервная копия.
Если что-то не так — раздел 11.

## 7. Настройки

Все настройки — в `/opt/majesticti/.env`. После правки примените их:

```bash
sudo nano /opt/majesticti/.env
sudo majesticti restart
```

| Переменная | Зачем |
|---|---|
| `MTI_ABUSECH_KEY`, `MTI_OPENTIP_KEY`, `MTI_OTX_KEY` | ключи источников |
| `MTI_PROXY=http://proxy.corp.local:3128` | если наружу — только через прокси |
| `MTI_HISTORY_DAYS=90` | сколько дней хранить проверки (`0` — всегда) |
| `MTI_OPENTIP_DAILY_LIMIT=...` | если знаете дневной лимит своего токена OpenTIP |
| `MTI_BACKUP_KEEP=14` | сколько ежедневных копий базы хранить (`0` — все) |
| `MTI_REFERENCE_UPDATE=false` | не скачивать справочники CVE (сервер без интернета) — только файлы из `/opt/majesticti/reference` |

Установщик записывает значения в одинарных кавычках (`MTI_OTX_KEY='…'`) — так `$` и `#` в ключах не
искажаются; вписывая вручную, делайте так же.

`MTI_DOMAIN` — имя портала; при смене имени нужен и новый сертификат (`majesticti cert`). `MTI_HOST`,
`MTI_DATABASE_URL`, `MTI_ALLOWED_HOSTS`, `MTI_TRUSTED_PROXIES`, `MTI_TLS`, `MTI_REFERENCE_DIR`, `COMPOSE_FILE` и
`COMPOSE_PROJECT_NAME` задают compose и установщик — их не меняйте.

**Справочники.** У CVE хоста (от Shodan) портал показывает, эксплуатируется ли уязвимость в атаках
(CISA KEV) и насколько вероятна эксплуатация в ближайшие 30 дней (FIRST EPSS), а у семейств вредоносов —
их техники MITRE ATT&CK. Справочники лежат в базе портала; KEV и EPSS обновляются сами:

- снимок на дату сборки приходит в архиве и кладётся в `/opt/majesticti/reference` — метрики есть сразу
  после установки или обновления, даже без интернета;
- с доступом наружу портал скачивает свежие справочники раз в сутки;
- на сервер без интернета свежие справочники можно положить вручную — скачайте их на рабочей машине и
  скопируйте в `/opt/majesticti/reference` под этими именами, портал подхватит их в течение 6 часов (или
  сразу после `sudo majesticti restart`):
  - `known_exploited_vulnerabilities.json` — https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  - `epss_scores-current.csv.gz` — https://epss.empiricalsecurity.com/epss_scores-current.csv.gz

**MITRE ATT&CK** портал не скачивает (выходит примерно два раза в год, доступ к GitHub серверу не нужен):
снимок приходит в архиве, новую версию кладут вручную. Скачайте на рабочей машине
`enterprise-attack.json` из https://github.com/mitre-attack/attack-stix-data (папка `enterprise-attack`; файл
с номером версии, например `enterprise-attack-20.0.json`, переименуйте) и скопируйте в
`/opt/majesticti/reference/enterprise-attack.json`. Разбор новой версии (около 55 МБ) занимает пару секунд и
один раз требует около 400 МБ памяти.

Файл заменяет загруженный справочник, только если он новее. Что загружено и откуда — страница «Источники»,
блок «Справочники», или `GET /api/v1/reference`. На сервере без интернета поставьте
`MTI_REFERENCE_UPDATE=false`, чтобы в журнале не было предупреждений о неудачной загрузке.

## 8. Обновление

Перед обновлением прочитайте раздел «Важно при обновлении» в `CHANGELOG.md` новой версии. Скопируйте новый
архив на сервер (шаг 2) и:

```bash
sudo majesticti update majesticti-1.0.0-ubuntu24.04-amd64.tar.gz
```

При работающем контейнере установщик сначала делает копию базы. Если контейнер уже остановлен,
автоматической копии перед обновлением не будет. Настройки, сертификат и том данных сохраняются,
миграции базы применяются при старте. Из распакованного нового архива ту же операцию выполняет
`sudo ./install.sh`.

Если после обновления портал недоступен, проверьте `sudo majesticti status`. При неработающем Docker
проверьте `sudo systemctl status docker --no-pager`. Если сама ВМ не загружается или недоступна по SSH,
проверьте её через консоль гипервизора.

**Откат** — тот же `majesticti update` со старым архивом: установщик предупредит и спросит подтверждение. Если
новая версия меняла схему базы, после отката восстановите копию, сделанную перед обновлением (раздел 9).

## 9. Резервные копии

История, отчёты, учётки и кэш — в одной базе SQLite. Копия делается **каждую ночь** (около 03:30, без остановки
портала) в `/opt/majesticti/backups/majesticti-ГГГГ-ММ-ДД-ЧЧММСС.db`; хранятся последние 14 (`MTI_BACKUP_KEEP`).
Если сервер был выключен ночью — копия будет сделана при включении.

```bash
sudo majesticti backup                                    # копия сейчас
sudo majesticti restore /opt/majesticti/backups/majesticti-2026-10-19-033012.db
```

Перед восстановлением текущая база тоже сохраняется в `backups/`. Копии проверяются (`PRAGMA quick_check`) и
доступны только `root`.

Копии на том же диске не спасут от потери сервера — забирайте каталог `/opt/majesticti/backups` на отдельное
хранилище (например, `rsync` по `cron` с бэкап-сервера). Храните копии там же, где другие чувствительные
данные: в базе хэши паролей, индикаторы расследований и отчёты.

## 10. Что где лежит

| Путь | Что |
|---|---|
| `/opt/majesticti/.env` | настройки и ключи источников (`600`, `root`) |
| `/opt/majesticti/deploy/certs/` | сертификат и ключ корпоративного CA |
| `/opt/majesticti/backups/` | резервные копии базы (`700`, `root`) |
| `/opt/majesticti/reference/` | справочники (CISA KEV, FIRST EPSS, MITRE ATT&CK): снимок из архива или файлы, положенные вручную |
| `/opt/majesticti/docker-compose*.yml`, `deploy/Caddyfile` | схема запуска — заменяется при обновлении, не правьте |
| `/usr/local/bin/majesticti` | команда управления (`majesticti help`) |
| `/etc/systemd/system/majesticti-backup.{service,timer}` | ежедневная копия базы |
| тома Docker `majesticti_majesticti-data`, `majesticti_caddy-data` | база портала; сертификаты и встроенный CA Caddy |

Команды `majesticti` (все — через `sudo`; список — `majesticti help`):

| Команда | Что делает |
|---|---|
| `majesticti status` | контейнеры, отвечает ли HTTPS, последняя и следующая копия базы |
| `majesticti logs [-f] [majesticti\|caddy]` | журналы |
| `majesticti user …` | учётки (раздел 5) |
| `majesticti restart` | применить изменения в `.env` (пересоздаёт контейнеры) |
| `majesticti start` / `majesticti stop` | запустить / остановить портал (данные сохраняются) |
| `majesticti backup` / `majesticti restore [--yes] ФАЙЛ` | копия базы / восстановление (раздел 9) |
| `majesticti update АРХИВ` | обновление (раздел 8) |
| `majesticti cert СЕРТ КЛЮЧ` / `majesticti ca-cert [ФАЙЛ]` | сертификат (раздел 4) |
| `majesticti compose …` | любая команда Docker Compose в `/opt/majesticti` |
| `majesticti version` | установленная версия |

## 11. Если что-то не работает

| Симптом | Что сделать |
|---|---|
| `архив собран для Ubuntu 24.04` | другой дистрибутив — см. «Без архива» в конце |
| `архив повреждён` | архив скопирован не полностью — скопируйте заново, проверьте `sha256sum -c` |
| `apt не установил Docker` | нет доступа к репозиторию Ubuntu — настройте зеркало или поставьте `docker.io` и `docker-compose-v2` сами |
| `порты 80/443 уже заняты` | на сервере другой веб-сервер (в сообщении — какой процесс): остановите его |
| `Host не разрешён. Добавьте его в MTI_ALLOWED_HOSTS` | портал открыт не по `MTI_DOMAIN` (например, по IP). Откройте по имени или поправьте `MTI_DOMAIN` и `sudo majesticti restart` |
| Браузер ругается на сертификат | встроенный CA Caddy (шаг 4) или в сертификате нет цепочки промежуточных CA |
| `majesticti status`: HTTPS не отвечает | `sudo majesticti logs caddy` и `sudo majesticti logs majesticti` |
| «Сетевая ошибка: ConnectError» у всех источников | портал не может соединиться с источниками. Проверьте с самого сервера `curl -4 -v https://otx.alienvault.com` (шаг 1): `Connection reset by peer` сразу после `Client hello` или `Empty reply from server` — соединения режет сеть (файрвол, фильтр по списку разрешённых адресов): нужен прокси (`MTI_PROXY`) или открытый исходящий 443. Если с сервера проходит, а из портала нет — прокси, который есть у сервера (`env \| grep -i proxy`), не указан в `MTI_PROXY` |
| В карточках источников «Сетевая ошибка» / «Таймаут» у части источников | эти хосты недоступны из вашей сети — откройте их (шаг 1) или выключите источник: `MTI_DISABLED_SOURCES='otx,crtsh'` |
| RDAP для .ru — «Для этой зоны нет RDAP» | так и должно быть: у .ru/.su/.рф нет RDAP, а WHOIS (TCP 43) портал не использует. Дата регистрации и регистратор — в карточке Kaspersky OpenTIP (нужен `MTI_OPENTIP_KEY`) |
| В журнале `reference … download failed` | нет доступа к `www.cisa.gov` / `epss.empiricalsecurity.com`: метрики CVE берутся из снимка в архиве. Поставьте `MTI_REFERENCE_UPDATE=false` или откройте доступ (раздел 7) |
| У CVE нет меток KEV и EPSS | справочники ещё не загружены — страница «Источники», блок «Справочники» (раздел 7) |
| Нет блока «MITRE ATT&CK» у вредоноса | справочник ATT&CK не загружен (страница «Источники», раздел 7) или источники не назвали семейство, которое есть в ATT&CK (например, XWorm и StealC там пока нет) |
| Источник «временно недоступен» | после трёх сбоев подряд источник пропускается на 5 минут — само пройдёт |
| «Ключ API отклонён» | ключ в `.env` неверный или отозван; после правки — `sudo majesticti restart` |
| Скрипт получает 401 | нужен заголовок `Authorization: Bearer mti_…` (токен из «Профиля») |
| Администратор забыл пароль | `sudo majesticti user passwd <имя> --generate` |
| Учётка «заблокирована» | 5 неверных паролей → 15 минут ожидания; либо `majesticti user passwd` |
| Человек ушёл из команды | `sudo majesticti user disable <имя>` — сеансы и токены удаляются сразу |

Журналы: `sudo majesticti logs -f` (ключи в журналах маскируются). Для любой другой команды Docker Compose —
`sudo majesticti compose …` (выполняется в `/opt/majesticti`).

## 12. Мониторинг

| Что смотреть | Как |
|---|---|
| Жив ли портал | `GET https://ti.corp.local/api/v1/health` без входа: `200 {"status":"ok"}`, при проблеме с базой — `503`. Docker сам проверяет его каждые 30 с |
| Состояние | `sudo majesticti status`: контейнеры, HTTPS, последняя копия базы, следующая по расписанию |
| Резервные копии | `systemctl status majesticti-backup.service` — результат последней ночной копии |
| Источники | страница «Источники»: ключ задан, квота OpenTIP; в карточках проверок — «Ключ API отклонён», «Лимит исчерпан», «временно недоступен» |
| Логи | `sudo majesticti logs majesticti` — JSON по строке; предупреждения `source … is failing` (источник пропущен на 5 минут), `housekeeping: removed …` (очистка истории) |
| Место на диске | `df -h /var/lib/docker /opt/majesticti` |

Если в компании есть мониторинг (Zabbix, Prometheus blackbox и т. п.) — достаточно проверки `/api/v1/health` по
HTTPS и сигнала, если ответ не `200` несколько минут подряд.

## 13. Чек-лист безопасности

Установщик сам делает: права `600`/`root` на `.env` и ключ сертификата, серверную схему (порт 8000 не
опубликован, только Caddy), вход по учёткам, `/docs` выключен, ежедневные копии базы. Остаётся:

- [ ] Сертификат корпоративного CA (не встроенный CA Caddy)
- [ ] В группе `docker` и с доступом к серверу — только администраторы
- [ ] Наружу открыт только 443 (и 80 для редиректа)
- [ ] У каждого — своя учётка; ушедшие — `majesticti user disable`
- [ ] Копии базы уходят с сервера на отдельное хранилище (раздел 9)
- [ ] `MTI_AUTH_ENABLED` и `MTI_API_DOCS` в `.env` не менялись без необходимости

## Переход с ручной установки

Если портал уже стоит в `/opt/majesticti` по прежней инструкции (`git clone` + `docker compose up --build`) —
распакуйте архив и запустите `sudo ./install.sh`. Установщик сделает копию базы, оставит ваш `.env`, сертификат
и данные (тома Docker те же), переключит запуск на образы из архива и поставит команду `majesticti` и
ежедневные копии. Файлы исходников в `/opt/majesticti` больше не нужны; старый образ можно удалить:
`sudo docker image rm majesticti:local`.

## Без архива (другие дистрибутивы)

Архив — только для Ubuntu 24.04. На другом Linux с Docker Engine 24+ и Compose 2.24+ портал запускается из
исходников по тегу версии; права, первого администратора и резервные копии тогда настраиваете сами:

```bash
git clone https://github.com/Jak0n1/majesticti.git /opt/majesticti && cd /opt/majesticti
git checkout v1.0.0
cp .env.example .env && chmod 600 .env && nano .env      # ключи, MTI_DOMAIN, MTI_TLS (см. шаг 4)
echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.server.yml' >> .env
docker compose up -d --build
docker compose exec majesticti mti user add ivanov --admin
```

Сертификат — в `deploy/certs/` (`cert.pem`, `key.pem` с владельцем `root` и правами `600`, подробности — в
[`deploy/certs/README.md`](../deploy/certs/README.md)). Резервная копия на ходу:

```bash
docker compose exec majesticti python -c "import sqlite3; s = sqlite3.connect('/app/data/majesticti.db'); d = sqlite3.connect('/app/data/backup.db'); s.backup(d); d.close()"
docker compose cp majesticti:/app/data/backup.db ./majesticti-$(date +%F).db
docker compose exec majesticti rm /app/data/backup.db
```

Восстановление:

```bash
docker compose stop majesticti
docker compose run --rm --no-deps -T majesticti sh -c \
  'cat > /app/data/majesticti.db && rm -f /app/data/majesticti.db-wal /app/data/majesticti.db-shm' \
  < majesticti-2026-10-19.db
docker compose start majesticti
```

Обновление — `git fetch --tags && git checkout <тег> && docker compose up -d --build`.
