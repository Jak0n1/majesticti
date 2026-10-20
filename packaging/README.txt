MajesticTI @VERSION@ — офлайн-архив для Ubuntu 24.04 (@ARCH@)
==============================================================

В архиве всё, что нужно серверу: образы приложения и Caddy (HTTPS), установщик и команда
majesticti для обслуживания. Из интернета при установке ничего не скачивается; нужен только
Docker — если его нет, установщик поставит docker.io и docker-compose-v2 из репозитория Ubuntu
(для этого нужен доступ к репозиторию Ubuntu или его зеркалу).

Подробная инструкция (требования, сетевой доступ, сертификаты, решение проблем) — docs/deploy.md
в репозитории.


Установка
---------

    tar -xzf majesticti-@VERSION@-ubuntu24.04-@ARCH@.tar.gz
    cd majesticti-@VERSION@-ubuntu24.04-@ARCH@
    sudo ./install.sh

Установщик проверит систему, спросит имя портала, ключи источников, прокси и сертификат,
запустит портал в /opt/majesticti, создаст первого администратора (покажет пароль), включит
ежедневные резервные копии и проверит, что портал отвечает по HTTPS.

Без вопросов — настройки файлом:

    sudo ./install.sh --config majesticti.conf

    # majesticti.conf (держите с правами 600 и удалите после установки — в нём ключи)
    MTI_DOMAIN=ti.corp.local
    MTI_ABUSECH_KEY=...
    MTI_OPENTIP_KEY=...
    MTI_OTX_KEY=...
    # необязательно:
    MTI_PROXY=http://proxy.corp.local:3128
    CERT_FILE=/root/ti.corp.local.crt    # сертификат корпоративного CA (с цепочкой)
    KEY_FILE=/root/ti.corp.local.key     # пусто — встроенный CA Caddy
    ADMIN_USER=admin
    # и любые другие MTI_* из .env.example, например MTI_HISTORY_DAYS=90


Обновление
----------

    sudo majesticti update majesticti-<новая версия>-ubuntu24.04-@ARCH@.tar.gz

Перед обновлением делается копия базы; настройки (/opt/majesticti/.env) и данные сохраняются.
То же самое делает повторный запуск install.sh из нового архива.


Обслуживание
------------

    sudo majesticti status                  # контейнеры, HTTPS, последняя копия базы
    sudo majesticti user add petrova --generate
    sudo majesticti backup                  # копии и так делаются каждую ночь
    sudo majesticti help                    # остальные команды

Настройки — /opt/majesticti/.env; после правки: sudo majesticti restart

Справочники (CISA KEV, FIRST EPSS, MITRE ATT&CK) — снимок на дату сборки уже в архиве и кладётся в
/opt/majesticti/reference. Сервер с интернетом обновляет KEV и EPSS сам раз в сутки; на сервер без
интернета свежие файлы можно положить туда вручную (docs/deploy.md, раздел 7) и поставить
MTI_REFERENCE_UPDATE=false. ATT&CK не скачивается никогда — новую версию кладут вручную.
MITRE ATT&CK: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission
of The MITRE Corporation.
