
import json
from hashlib import sha256
from collections import Counter
from contextlib import closing

from backend.database import get_connection
from backend.repository import get_auth_logs
from backend.analyzer import analyze, ALGORITHM_VERSION
from backend.grouping import group_incidents


def get_incident_key(event):
    if event["incident_type"] == "single_event":
        return f"login:{event['trigger_log_id']}"

    ids = ",".join(map(str, sorted(event["log_ids"])))
    digest = sha256(ids.encode()).hexdigest()

    return f"{event['incident_type']}:{digest}"


def save_incidents(incidents):
    prepared = [
        (get_incident_key(event), event)
        for event in incidents
    ]

    keys = {key for key, _ in prepared}

    if len(keys) != len(prepared):
        raise ValueError("Обнаружены повторяющиеся ключи инцидентов")

    with closing(get_connection()) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            existing = conn.execute("""
                SELECT id, incident_key,
                       EXISTS(
                           SELECT 1 FROM feedback
                           WHERE incident_id = incidents.id
                       ) AS reviewed
                FROM incidents
                WHERE algorithm_version = ?
            """, (ALGORITHM_VERSION,)).fetchall()

            # Удаляем устаревшие результаты текущей версии,
            # только если они не содержат отметок дежурного.
            for row in existing:
                if row["incident_key"] not in keys:
                    if row["reviewed"]:
                        raise RuntimeError(
                            "Устаревший инцидент содержит отметку дежурного"
                        )

                    conn.execute(
                        "DELETE FROM incidents WHERE id = ?",
                        (row["id"],)
                    )

            for key, event in prepared:
                mitre = sorted({
                    r["mitre"]
                    for r in event["all_reasons"]
                    if r.get("mitre")
                })

                values = {
                    "user_id": event["user_id"],
                    "ip_address": event["ip_address"],
                    "risk_score": event["risk_score"],
                    "risk_level": event["risk_level"],
                    "reasons_json": json.dumps(
                        event["reasons"], ensure_ascii=False
                    ),
                    "all_reasons_json": json.dumps(
                        event["all_reasons"], ensure_ascii=False
                    ),
                    "mitre_technique": ",".join(mitre) or None,
                    "started_at": event["started_at"],
                    "detected_at": event["detected_at"],
                    "last_seen_at": event["last_seen_at"],
                    "algorithm_version": ALGORITHM_VERSION,
                    "incident_key": key,
                    "incident_type": event["incident_type"],
                    "event_count": event["event_count"],
                    "impact_level": event.get("impact_level"),
                    "priority_level": event["priority_level"]
                }

                columns = ", ".join(values)
                placeholders = ", ".join("?" for _ in values)

                updates = ", ".join(
                    f"{column} = excluded.{column}"
                    for column in values
                    if column not in ("algorithm_version", "incident_key")
                )

                conn.execute(f"""
                    INSERT INTO incidents ({columns})
                    VALUES ({placeholders})
                    ON CONFLICT(algorithm_version, incident_key)
                    DO UPDATE SET {updates}
                """, tuple(values.values()))

                incident_id = conn.execute("""
                    SELECT id FROM incidents
                    WHERE algorithm_version = ?
                    AND incident_key = ?
                """, (ALGORITHM_VERSION, key)).fetchone()["id"]

                conn.execute("""
                    DELETE FROM incident_logs
                    WHERE incident_id = ?
                """, (incident_id,))

                conn.executemany("""
                    INSERT INTO incident_logs (incident_id, log_id)
                    VALUES (?, ?)
                """, [
                    (incident_id, log_id)
                    for log_id in event["log_ids"]
                ])

    return len(incidents)


def show_statistics():
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT algorithm_version, risk_level, COUNT(*) AS count
            FROM incidents
            GROUP BY algorithm_version, risk_level
            ORDER BY algorithm_version
        """).fetchall()

        versions = sorted({
            row["algorithm_version"] for row in rows
        })

        for version in versions:
            counts = Counter({
                row["risk_level"]: row["count"]
                for row in rows
                if row["algorithm_version"] == version
            })

            print(f"\nВерсия: {version}")
            print("Всего инцидентов:", sum(counts.values()))

            for level in ("high", "medium", "low"):
                print(f"{level}: {counts[level]}")

        links = conn.execute("""
            SELECT COUNT(*)
            FROM incident_logs AS il
            JOIN incidents AS i ON i.id = il.incident_id
            WHERE i.algorithm_version = ?
        """, (ALGORITHM_VERSION,)).fetchone()[0]

        print("\nСвязей с журналом текущей версии:", links)

        errors = conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        assert not errors

        print("[OK] Связи базы данных корректны")


if __name__ == "__main__":
    logs = get_auth_logs()
    events = analyze(logs)
    incidents = group_incidents(events, logs)

    count = save_incidents(incidents)

    print("Сохранение завершено!")
    print("Версия:", ALGORITHM_VERSION)
    print("Записей журнала:", len(logs))
    print("Подозрительных событий:", len(events))
    print("Обработано инцидентов:", count)

    show_statistics()
