# CLEANIES — RBA Auth Guard

Система выявления подозрительных входов на основе риск-ориентированной аутентификации (RBA), версия ядра **3.1.0**.

Стек: Python 3.10+, SQLite, одностраничный фронтенд в `index.html` (HTML/CSS/JS без сборщиков).

## Структура проекта

- `backend/analyzer.py` — ядро RBA: парсинг времени (совместим с Python 3.10+), подсети IPv4 (`/24`) и IPv6 (`/64`), личные и групповые профили (обучение 21 день), правила риска, `AttackDetector` и группировка инцидентов.
- `backend/database.py` — SQLite (`data/vahter.db` или `DB_PATH`): режим `WAL`, `busy_timeout = 15000`, таблицы `users`, `auth_logs`, `incidents` (флаг `is_active`), `incident_logs`, `feedback`.
- `backend/app.py` — `ThreadingHTTPServer` (`timeout = 15`, `daemon_threads = True`), заголовки безопасности, строгая валидация запросов и API.
- `backend/evaluate.py` — оценка качества на `data/scenarios.json`, `control_test()` и юнит-тесты профилей, скоринга и паттернов атак.
- `index.html` — весь интерфейс в одном файле: инциденты, карточка с графиком времени, Обзор, Точность, Настройки/симуляция, модалки «Учебная атака» и «Журнал / CSV».

## Запуск и деплой

Локально (`http://127.0.0.1:8000`): `python3 -m backend.app`

Проверка синтаксиса и тестов: `python3 -m py_compile backend/app.py backend/database.py backend/analyzer.py backend/evaluate.py && python3 -m backend.evaluate`

Переменные окружения: `HOST`, `PORT` (по умолчанию `8000`), `DB_PATH` (по умолчанию `data/vahter.db`). Деплой на Render: ветка `main`, команда `python -m backend.app`.

## HTTP API

- `GET /`, `GET /index.html` — веб-интерфейс.
- `GET /api/results` — основной датасет, метрики, настройки и `feedback`.
- `POST /api/feedback` — сохраняет/снимает отметку дежурного в SQLite и возвращает обновлённый `feedback` (`incident_id` строго `int`).
- `POST /api/simulate`, `/api/demo`, `/api/journal` — изолированный preview-режим в памяти (без записи в SQLite, отрицательные ID).

Ошибки `ValueError` возвращают `400`, внутренние сбои — `500` без утечки трейсов. При пустой базе `learn_end` отдаётся как `null`.
