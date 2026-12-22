
import json
from collections import Counter, defaultdict
from contextlib import closing

from backend.database import ROOT, get_connection
from backend.analyzer import ALGORITHM_VERSION


def export_data():
    with closing(get_connection()) as conn:
        conn.execute("BEGIN")

        users = [
            dict(row) for row in conn.execute(
                "SELECT * FROM users ORDER BY id"
            )
        ]

        logs = [
            dict(row) for row in conn.execute(
                "SELECT * FROM auth_logs ORDER BY timestamp, id"
            )
        ]

        incidents = [
            dict(row) for row in conn.execute("""
                SELECT * FROM incidents
                WHERE algorithm_version = ?
                ORDER BY risk_score DESC, detected_at DESC
            """, (ALGORITHM_VERSION,))
        ]

        links = defaultdict(list)

        for row in conn.execute("""
            SELECT il.incident_id, il.log_id
            FROM incident_logs AS il
            JOIN incidents AS i ON i.id = il.incident_id
            WHERE i.algorithm_version = ?
            ORDER BY il.log_id
        """, (ALGORITHM_VERSION,)):
            links[row["incident_id"]].append(row["log_id"])

    for event in incidents:
        event["reasons"] = json.loads(event.pop("reasons_json"))
        event["all_reasons"] = json.loads(
            event.pop("all_reasons_json") or "[]"
        )
        event["log_ids"] = links[event["id"]]

    counts = Counter(e["risk_level"] for e in incidents)

    data = {
        "algorithm_version": ALGORITHM_VERSION,
        "statistics": {
            "users": len(users),
            "logs": len(logs),
            "incidents": len(incidents),
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"]
        },
        "users": users,
        "logs": logs,
        "incidents": incidents
    }

    path = ROOT / "data" / "results.json"

    path.write_text(
        json.dumps(data, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8"
    )

    print("Экспорт завершён!")
    print("Версия:", ALGORITHM_VERSION)

    for name, count in data["statistics"].items():
        print(f"{name}: {count}")

    print("Файл:", path)
    print("Размер:", round(path.stat().st_size / 1024), "КБ")


if __name__ == "__main__":
    export_data()
