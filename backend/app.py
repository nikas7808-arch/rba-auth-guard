import csv
import io
import json
import os
import sys
import traceback
from collections import Counter
from contextlib import closing
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from importlib.util import spec_from_file_location, module_from_spec
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from backend import database as db
from backend import analyzer as engine

VERSION = engine.ALGORITHM_VERSION
SIMULATION_LOCK = BoundedSemaphore(1)
PARAMETERS = {
    "window_minutes": ("WINDOW_MINUTES", 1, 60),
    "idle_days": ("IDLE_DAYS", 1, 30),
    "spray_min_users": ("SPRAY_MIN_USERS", 2, 100),
    "spray_window_minutes": ("SPRAY_WINDOW_MINUTES", 1, 120),
    "slow_min_failures": ("SLOW_MIN_FAILURES", 2, 100),
    "slow_min_duration_hours": ("SLOW_MIN_DURATION_HOURS", 1, 24),
}


def settings(model):
    return {
        **{key: getattr(model, name) for key, (name, _, _) in PARAMETERS.items()},
        "brute_tiers": dict(model.BRUTE_TIERS),
    }


def results(model, logs, *, preview=False):
    feedback = [] if preview else db.get_feedback_records(VERSION)
    incidents = model.group_incidents(model.analyze(logs, feedback), logs)
    if preview:
        for i, event in enumerate(incidents, 1):
            event["id"] = -i
    else:
        db.save_incidents(incidents)
        with closing(db.get_connection()) as conn:
            ids = {row["incident_key"]: row["id"] for row in conn.execute(
                "SELECT id, incident_key FROM incidents WHERE algorithm_version = ?",
                (VERSION,)
            )}
        for event in incidents:
            event["incident_key"] = db.get_incident_key(event)
            event["id"] = ids[event["incident_key"]]
    counts = Counter(e["risk_level"] for e in incidents)
    _, learn_end = model.build_profiles(logs)
    return {
        "version": VERSION,
        "learn_end": learn_end.isoformat() if learn_end else None,
        "statistics": {"logs": len(logs), "incidents": len(incidents),
                       **{k: counts[k] for k in ("high", "medium", "low")}},
        "incidents": incidents,
        "rules": {k: asdict(v) for k, v in model.RULES.items()},
        "thresholds": {"medium": model.MEDIUM_THRESHOLD, "high": model.HIGH_THRESHOLD},
        "settings": settings(model),
    }


def prepare_data():
    logs = db.get_auth_logs()
    return {
        **results(engine, logs),
        "users": db.get_users(),
        "logs": logs,
        "scenarios": json.loads((db.ROOT / "data/scenarios.json").read_text(encoding="utf-8")),
    }


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"Требуется целое число от {low} до {high}")
    return value


def simulate(payload, logs):
    weights = payload["weights"]
    if not isinstance(weights, dict) or set(weights) != set(engine.RULES):
        raise ValueError("Неверный список признаков")
    weights = {k: integer(v, 1, 100) for k, v in weights.items()}
    medium = integer(payload["thresholds"]["medium"], 1, 99)
    high = integer(payload["thresholds"]["high"], 2, 100)
    if medium >= high:
        raise ValueError("Высокий порог должен быть больше среднего")
    params = {name: integer(payload["parameters"][k], lo, hi)
              for k, (name, lo, hi) in PARAMETERS.items()}
    tiers = {5: weights["brute_force"], **{n: integer(payload["brute_tiers"][str(n)], 1, 100)
                                          for n in (10, 20, 50)}}
    if list(tiers.values()) != sorted(tiers.values()):
        raise ValueError("Баллы перебора не должны уменьшаться")
    # Separate instance of the same trusted local analyzer module.
    # No settings or incident writes to the original module/database.
    name = "backend._preview_analyzer"
    spec = spec_from_file_location(name, engine.__file__)
    model = module_from_spec(spec)
    sys.modules[name] = model
    try:
        spec.loader.exec_module(model)
        model.RULES = {k: replace(v, points=weights[k]) for k, v in model.RULES.items()}
        model.BRUTE_TIERS = sorted(tiers.items(), reverse=True)
        model.MEDIUM_THRESHOLD = medium
        model.HIGH_THRESHOLD = high
        for key, value in params.items():
            setattr(model, key, value)
        return results(model, logs, preview=True)
    finally:
        sys.modules.pop(name, None)



# Test data are held only for the lifetime of a request; never written to SQLite.
CSV_LIMIT = 3 * 1024 * 1024
MAX_LOGS = 15000
ATTACK_NAMES = {
    "brute": "Подбор пароля с успешным входом",
    "night": "Ночной вход из новой сети",
    "spray": "Массовый перебор аккаунтов",
    "disabled": "Вход после отключения доступа",
}


def preview_dataset(logs, users, kind, added_ids=(), label="", missing=()):
    # CSV does not contain real departments/roles, so do not treat all unknown
    # employees as colleagues. Use an isolated copy of the analyzer.
    if kind == "csv":
        name = "backend._preview_csv_analyzer"
        spec = spec_from_file_location(name, engine.__file__)
        model = module_from_spec(spec)
        sys.modules[name] = model
        try:
            spec.loader.exec_module(model)
            model.MIN_ROLE_MEMBERS = MAX_LOGS + 1
            result = results(model, logs, preview=True)
        finally:
            sys.modules.pop(name, None)
    else:
        result = results(engine, logs, preview=True)
    result.update(users=users, logs=logs, feedback=[],
                  scenarios={"scenarios": [], "labels": []},
                  demo={"kind": kind, "label": label, "added_ids": list(added_ids), "missing": list(missing)})
    if kind == "attack":
        ids = set(added_ids)
        hits = [e for e in result["incidents"] if ids.intersection(e["log_ids"])]
        best = max(hits, key=lambda e: e["risk_score"], default=None)
        result["demo"].update(incident_id=best["id"] if best else None,
                              score=best["risk_score"] if best else 0,
                              risk=best["risk_level"] if best else "none",
                              matching_incidents=len(hits))
    return result


def generate_demo(payload, base):
    kind = payload.get("attack")
    if kind not in ATTACK_NAMES:
        raise ValueError("Выберите учебный сценарий")
    logs = [dict(row) for row in base["logs"]]
    users = [dict(row) for row in base["users"]]
    user = next((u for u in users if u["username"] == payload.get("username")), None)
    if user is None:
        raise ValueError("Учётная запись не найдена")
    if not logs:
        raise ValueError("Нет базового журнала для генерации сценария")
    end = max(engine.parse_time(r["timestamp"]) for r in logs)
    start = (end + timedelta(days=1)).replace(hour=2 if kind == "night" else 10,
                                                minute=47 if kind == "night" else 0,
                                                second=0, microsecond=0)
    disabled = engine.parse_disabled_at(user.get("disabled_at"))
    if kind == "disabled":
        if disabled is None:
            raise ValueError("Выберите учётную запись с отключённым доступом")
        start = max(start, disabled + timedelta(minutes=1))
    elif disabled is not None and disabled <= start:
        raise ValueError("Для этого сценария выберите действующую учётную запись")
    # A reserved benchmarking address, used as text only. No network traffic.
    used = {engine.get_subnet(r["ip_address"]) for r in logs}
    ip = next((f"198.18.{n}.77" for n in range(255, -1, -1)
               if f"198.18.{n}.0/24" not in used), None)
    if ip is None:
        raise ValueError("Нет свободной учебной подсети")
    next_id = max(r["id"] for r in logs) + 1
    added = []

    def append(u, time, status):
        ident = next_id + len(added)
        added.append(ident)
        logs.append({"id": ident, "user_id": u["id"], "username": u["username"],
                     "department": u.get("department"), "role": u.get("role"),
                     "access_level": u.get("access_level"),
                     "access_level_source": u.get("access_level_source", "unknown"),
                     "disabled_at": u.get("disabled_at"), "timestamp": time.isoformat(),
                     "result": status, "ip_address": ip, "device_type": "Учебное устройство"})

    if kind == "brute":
        for i in range(20):
            append(user, start + timedelta(seconds=12*i), "fail")
        append(user, start + timedelta(minutes=4), "success")
    elif kind == "spray":
        active = [u for u in users if u["id"] != user["id"] and
                  not engine.is_account_disabled(u, start)]
        targets = [user] + active[:29]
        if len(targets) < 8:
            raise ValueError("Недостаточно активных учётных записей")
        for i, u in enumerate(targets):
            append(u, start + timedelta(seconds=10*i), "fail")
    else:
        append(user, start, "success")
    return preview_dataset(logs, users, "attack", added, ATTACK_NAMES[kind])


def read_csv_journal(text):
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > CSV_LIMIT:
        raise ValueError("Выберите непустой CSV-файл до 3 МБ")
    text = text.lstrip("\ufeff").lstrip("\r\n")
    first = text.splitlines()[0]
    delim = max((",", ";", "\t"), key=first.count)
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delim, strict=True)
    aliases = {"timestamp": ("timestamp", "time", "время"),
               "username": ("username", "user", "пользователь", "учётная запись"),
               "result": ("result", "результат"), "ip_address": ("ip_address", "ip", "ip-адрес"),
               "device_type": ("device_type", "device", "устройство")}
    fields = {f.strip().lower(): f for f in (reader.fieldnames or []) if f is not None}
    mapping = {k: next((fields[x] for x in options if x in fields), None)
               for k, options in aliases.items()}
    required = ("timestamp", "username", "ip_address")
    if not all(mapping[k] for k in required):
        raise ValueError("Нужны как минимум столбцы time, user, ip (result и device необязательны)")
    users, logs = {}, []
    for number, row in enumerate(reader, 2):
        if len(logs) >= MAX_LOGS:
            raise ValueError("В журнале допускается до 15 000 строк")
        if None in row or any(row.get(mapping[k]) is None for k in required):
            raise ValueError(f"Строка {number}: неверное число столбцов")
        values = {
            k: (row.get(f) or "").strip()
            for k, f in mapping.items()
            if f is not None
        }
        values.setdefault("result", "")
        values.setdefault("device_type", "")
        if not values["result"]:
            values["result"] = "success"
        if not values["device_type"]:
            values["device_type"] = "Не указано"
        if any(not values[k] or len(values[k]) > 160 or any(ord(c) < 32 for c in values[k]) for k in values):
            raise ValueError(f"Строка {number}: пустое или недопустимое поле")
        try:
            raw_time = values["timestamp"]
            if len(raw_time) < 16 or raw_time[10] not in "T ":
                raise ValueError("timestamp")
            time = engine.parse_time(raw_time)
            if not 2000 <= time.year <= 2099:
                raise ValueError("timestamp")
            ip = str(ip_address(values["ip_address"]))
            engine.get_subnet(ip)
        except (ValueError, OverflowError):
            raise ValueError(f"Строка {number}: нужны дата/время ISO 8601 и корректный IP-адрес") from None
        result = {"success": "success", "ok": "success", "успех": "success", "вход": "success",
                  "fail": "fail", "failure": "fail", "ошибка": "fail", "отказ": "fail"}.get(values["result"].lower())
        if result is None:
            raise ValueError(f"Строка {number}: результат должен быть success или fail")
        username = values["username"]
        if username not in users:
            users[username] = {"id": len(users)+1, "username": username,
                               "department": "Не указано", "role": "Не указано",
                               "disabled_at": None, "access_level": None,
                               "access_level_source": "unknown"}
        u = users[username]
        logs.append({**u, "user_id": u["id"], "id": len(logs)+1,
                     "timestamp": time.isoformat(), "result": result,
                     "ip_address": ip, "device_type": values["device_type"]})
    logs.sort(key=lambda r: (r["timestamp"], r["id"]))
    if not logs:
        raise ValueError("В журнале нет записей")
    _, learn_end = engine.build_profiles(logs)
    if engine.parse_time(logs[-1]["timestamp"]) < learn_end:
        raise ValueError("Нужны записи после первых 21 дней обучения — иначе оценивать нечего")
    if not any(r["result"] == "success" and engine.parse_time(r["timestamp"]) < learn_end for r in logs):
        raise ValueError("В первых 21 днях нужны успешные входы для обучения")
    if engine.parse_time(logs[-1]["timestamp"]) - engine.parse_time(logs[0]["timestamp"]) > timedelta(days=366):
        raise ValueError("Для учебного просмотра ограничьте журнал одним годом")
    missing = [k for k in ("result", "device_type") if not mapping.get(k)]
    return logs, list(users.values()), missing


class Handler(BaseHTTPRequestHandler):
    timeout = 15

    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def respond(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/results":
            self.respond({**self.server.data, "feedback": db.get_feedback_records(VERSION)})
        elif path in ("/", "/index.html"):
            body = (db.ROOT / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self._security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        else:
            self.send_error(404)

    do_HEAD = do_GET

    def do_POST(self):
        path = urlsplit(self.path).path
        if path not in ("/api/feedback", "/api/simulate", "/api/demo", "/api/journal"):
            self.send_error(404)
            return
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlsplit(origin)
            if parsed.scheme not in ("http", "https") or parsed.netloc != self.headers.get("Host", ""):
                self.respond({"error": "Недопустимый источник запроса"}, 403)
                return
        if self.headers.get_content_type() != "application/json":
            self.respond({"error": "Ожидается JSON"}, 415)
            return
        try:
            size = int(self.headers.get("Content-Length", 0))
            limit = CSV_LIMIT * 3 + 1024 if path == "/api/journal" else 8192
            if not 0 < size <= limit:
                raise ValueError("Недопустимый размер запроса")
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise ValueError("Ожидается объект JSON")
            if path in ("/api/simulate", "/api/demo", "/api/journal"):
                if not SIMULATION_LOCK.acquire(blocking=False):
                    self.respond({"error": "Уже выполняется другой тестовый расчёт. Повторите запрос."}, 429)
                    return
                try:
                    if path == "/api/simulate":
                        result = simulate(payload, self.server.data["logs"])
                    elif path == "/api/demo":
                        result = generate_demo(payload, self.server.data)
                    else:
                        logs, users, missing = read_csv_journal(payload["csv"])
                        result = preview_dataset(logs, users, "csv", label="Загруженный учебный журнал", missing=missing)
                finally:
                    SIMULATION_LOCK.release()
                self.respond(result)
                return
            incident_id = payload.get("incident_id")
            if type(incident_id) is not int or incident_id not in self.server.incident_ids:
                raise ValueError("Инцидент не найден")
            status = payload["status"]
            if status is None:
                db.clear_feedback(incident_id)
            else:
                reason, comment = payload.get("reason"), payload.get("comment")
                if any(v is not None and (not isinstance(v, str) or len(v) > 1000)
                       for v in (reason, comment)):
                    raise ValueError("Недопустимый текст отметки")
                db.save_feedback(incident_id, status, reason=reason, comment=comment)
            self.respond({"ok": True, "feedback": db.get_feedback_records(VERSION)})
        except ValueError as error:
            self.respond({"error": str(error)}, 400)
        except (KeyError, TypeError, csv.Error, OverflowError):
            self.respond({"error": "Некорректный формат запроса"}, 400)
        except Exception:
            traceback.print_exc()
            self.respond({"error": "Внутренняя ошибка сервера"}, 500)


if __name__ == "__main__":
    db.import_data()
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")
    with ThreadingHTTPServer((host, port), Handler) as server:
        server.daemon_threads = True
        server.data = prepare_data()
        server.incident_ids = {e["id"] for e in server.data["incidents"]}
        print(f"CLEANIES {VERSION} listening on {host}:{port}", flush=True)
        server.serve_forever()
