
import json

from backend.database import get_connection
from backend.repository import get_auth_logs
from backend.analyzer import analyze


def save_incidents(incidents):
    conn = get_connection()
    saved = 0

    try:
        conn.execute("BEGIN IMMEDIATE")

        for event in incidents:

            # Проверяем, существует ли событие
            existing = conn.execute("""
                SELECT id
                FROM incidents
                WHERE user_id = ?
                  AND ip_address = ?
                  AND detected_at = ?
                  AND algorithm_version = ?
            """, (
                event["user_id"],
                event["ip_address"],
                event["detected_at"],
                event["algorithm_version"]
            )).fetchall()

            incident_id = None

            for candidate in existing:
                linked_ids = {
                    row["log_id"]
                    for row in conn.execute("""
                        SELECT log_id
                        FROM incident_logs
                        WHERE incident_id = ?
                    """, (candidate["id"],))
                }

                if linked_ids == set(event["log_ids"]):
                    incident_id = candidate["id"]
                    break

            if incident_id is not None:
                continue

            # Получаем классификацию MITRE
            techniques = sorted({
                reason["mitre"]
                for reason in event["reasons"]
                if reason.get("mitre")
            })

            cursor = conn.execute("""
                INSERT INTO incidents (
                    user_id,
                    ip_address,
                    risk_score,
                    risk_level,
                    reasons_json,
                    mitre_technique,
                    started_at,
                    detected_at,
                    algorithm_version
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event["user_id"],
                event["ip_address"],
                event["risk_score"],
                event["risk_level"],
                json.dumps(
                    event["reasons"],
                    ensure_ascii=False
                ),
                ", ".join(techniques) or None,
                event["started_at"],
                event["detected_at"],
                event["algorithm_version"]
            ))

            incident_id = cursor.lastrowid

            # Связываем инцидент с исходными входами
            conn.executemany("""
                INSERT INTO incident_logs (
                    incident_id,
                    log_id
                )
                VALUES (?, ?)
            """, [
                (incident_id, log_id)
                for log_id in event["log_ids"]
            ])

            saved += 1

        conn.commit()

        return saved

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def show_statistics():
    conn = get_connection()

    try:
        total = conn.execute("""
            SELECT COUNT(*) FROM incidents
        """).fetchone()[0]

        print(f"Всего инцидентов в базе: {total}")

        for level in ["high", "medium", "low"]:
            count = conn.execute("""
                SELECT COUNT(*)
                FROM incidents
                WHERE risk_level = ?
            """, (level,)).fetchone()[0]

            print(f"{level}: {count}")

    finally:
        conn.close()


if __name__ == "__main__":
    logs = get_auth_logs()

    print("Выполняется анализ журнала...")

    incidents = analyze(logs)
    saved = save_incidents(incidents)

    print("Анализ завершён!")
    print(f"Обнаружено событий: {len(incidents)}")
    print(f"Новых событий сохранено: {saved}")

    show_statistics()
