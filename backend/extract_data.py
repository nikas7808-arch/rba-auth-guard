
import json
import csv
import re
from pathlib import Path
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent

HTML_PATH = ROOT / "index.html"
DATA_DIR = ROOT / "data"

DATA_DIR.mkdir(exist_ok=True)

# Читаем исходный HTML
html = HTML_PATH.read_text(encoding="utf-8")

# Находим встроенный объект DATA
match = re.search(r"const\s+DATA\s*=\s*", html)

if not match:
    raise ValueError("Объект DATA не найден в index.html")

data, _ = json.JSONDecoder().raw_decode(
    html[match.end():]
)

# Извлекаем справочник пользователей
users = []

for username in data["U"]:
    info = data["acc"].get(username, {})

    users.append({
        "username": username,
        "department": info.get("dept"),
        "role": info.get("role"),
        "disabled_at": info.get("disabledAt")
    })

# Сохраняем пользователей
with open(
    DATA_DIR / "users.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(
        users, file,
        ensure_ascii=False,
        indent=4
    )

# Распаковываем журнал аутентификации
logs = []
labels = []
timestamp = data["t0"]

for log_id, record in enumerate(
    data["pack"].split(";"), start=1
):
    delta, user, result, ip, device, scenario = map(
        int, record.split(",")
    )

    timestamp += delta * 1000

    logs.append({
        "id": log_id,
        "timestamp": datetime.fromtimestamp(
            timestamp / 1000,
            tz=timezone.utc
        ).isoformat(),
        "username": data["U"][user],
        "result": "success" if result else "fail",
        "ip_address": data["I"][ip],
        "device_type": data["V"][device]
    })

    if scenario:
        labels.append({
            "log_id": log_id,
            "scenario_id": f"S{scenario:02d}"
        })

# Сохраняем журнал в CSV
with open(
    DATA_DIR / "auth_logs.csv",
    "w",
    encoding="utf-8",
    newline=""
) as file:
    writer = csv.DictWriter(
        file,
        fieldnames=[
            "id",
            "timestamp",
            "username",
            "result",
            "ip_address",
            "device_type"
        ]
    )

    writer.writeheader()
    writer.writerows(logs)

# Сохраняем разметку отдельно
with open(
    DATA_DIR / "scenarios.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump({
        "scenarios": data["scen"],
        "labels": labels
    }, file, ensure_ascii=False, indent=4)

print("Извлечение данных завершено!")
print(f"Пользователей: {len(users)}")
print(f"Записей журнала: {len(logs)}")
print(f"Сценариев: {len(data['scen'])}")
print(f"Размеченных записей: {len(labels)}")
print(f"Данные сохранены в: {DATA_DIR}")
