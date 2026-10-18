# Сертификаты для HTTPS

Положите сюда сертификат и ключ, выпущенные вашим корпоративным CA для имени портала
(например, `ti.corp.local`):

```
deploy/certs/cert.pem   # сертификат (с цепочкой промежуточных CA)
deploy/certs/key.pem    # закрытый ключ
```

и укажите в `.env`:

```
MTI_TLS=/certs/cert.pem /certs/key.pem
```

Всё, кроме этого README, в каталоге исключено из git — ключ не попадёт в репозиторий.

Без своих сертификатов (`MTI_TLS` не задан) Caddy выпустит сертификат собственным CA. Браузеры будут
предупреждать, пока корневой сертификат Caddy не добавлен в доверенные на машинах команды:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
```
