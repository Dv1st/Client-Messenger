# 🐙 Размещение мессенджера на инфраструктуре GitHub (без сторонних сервисов)

Проект полностью переведён на self-hosted схему: **никаких внешних CDN и API**
(ui-avatars.com, mixkit.co, api.qrserver.com и т.п. удалены из кода).

## Архитектура

| Компонент | Где размещается | Что хранится |
|---|---|---|
| Фронтенд (index.html, app.js, style.css, config.js, source/) | **GitHub Pages** (Settings → Pages) или статика того же Node-сервера | только код/ассеты |
| WebSocket + HTTP сервер (`server/server.js`) | Ваш собственный хост: VPS, Docker, домашний сервер, GitHub Codespaces | ничего постоянного |
| PostgreSQL (`server/db.js`) | Ваш собственный PostgreSQL (можно в том же контейнере) | пользователи, сообщения (E2EE — только шифртекст), ключи |

Данные аутентификации, сессии и переписка хранятся **только в вашей базе**,
секретные ключи E2EE — только в браузере пользователя (никогда не покидают устройство).

## Шаг 1. GitHub Pages (фронтенд)

1. Запушьте репозиторий в GitHub.
2. Settings → Pages → Source: **Deploy from a branch** → `main` / корень.
3. Сайт будет доступен как `https://<username>.github.io/<repo>/`.

Адрес сервера задаётся в **`config.js`** (без правки остального кода):

```js
// тот же хост (если сервер раздаёт и статику, и WS):
window.MESSENGER_WS_URL = null;

// или отдельный адрес вашего сервера:
window.MESSENGER_WS_URL = 'wss://messenger.example.com';
```

## Шаг 2. Запуск сервера в своей инфраструктуре

### Вариант А — всё одним процессом (рекомендуется)
`server/server.js` теперь умеет раздавать и фронтенд (статика корня репозитория),
и WebSocket — один Node-процесс закрывает весь бэкенд:

```bash
cd server
npm install
DATABASE_URL="postgres://user:pass@localhost:5432/messenger?sslmode=require" PORT=8080 node server.js
```

Затем поставьте reverse-proxy с TLS (Caddy/Nginx/Traefik — opensource, без SaaS)
перед портом 8080, и укажите в `config.js`:
`window.MESSENGER_WS_URL = 'wss://ваш-домен'` (или оставьте `null`, если Pages не используется).

### Вариант Б — Docker Compose (сервер + PostgreSQL)
```yaml
services:
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: messenger
      POSTGRES_PASSWORD: <сильный_пароль>
    volumes: [pgdata:/var/lib/postgresql/data]
  app:
    build: ./server
    environment:
      DATABASE_URL: postgres://postgres:<пароль>@db:5432/messenger
    ports: ["8080:8080"]
volumes: { pgdata: }
```

### Инициализация БД
Таблицы создаются автоматически при старте (`initializeDatabase()`),
миграция бейджей: `server/migration_20260309_add_user_id_and_badges.sql`.

## Шаг 3. CORS

Сервер разрешает origin'ы:
- любой `https://<любой>.github.io` (Pages, безопасная проверка поддоменов);
- `http://localhost:*` для разработки;
- допишите свой домен в `ALLOWED_ORIGINS` в `server/server.js`.

## Безопасность (что сделано)

- Строгий TLS к PostgreSQL (`rejectUnauthorized: true`; обход только через `DB_SSL_STRICT=false`).
- PBKDF2-SHA512 асинхронно (event loop не блокируется при логинах).
- Timing-safe сравнения: пароли, TOTP-коды, резервные коды 2FA.
- Отдельный rate-limit на авторизацию (login/register/2FA) + очистка карт от утечек памяти.
- QR для 2FA больше не уходит на внешний сервис — секрет показывается локально для ручного ввода.
- CSP-мета в index.html, `maxPayload` 2 MiB на WebSocket, защита static-serving от path traversal.
- Все аватары по умолчанию генерируются локально (SVG data URL), звук уведомления — из `source/`.

## Ограничение платформы GitHub

Сами серверы GitHub Pages отдают **только статику** — постоянный WebSocket/БД-процесс
там физически не запустить (GitHub Actions/Runners — CI, не хостинг). Поэтому схема:
**код и данные — в вашем репозитории GitHub и на вашем сервере PostgreSQL**; фронтенд —
с GitHub Pages; сервер — self-hosted из папки `/server`. Внешние SaaS не требуются.
