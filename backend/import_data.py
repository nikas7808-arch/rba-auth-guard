
import json
import csv

from backend.database import get_connection, ROOT, init_db


DATA_DIR = ROOT / "data"


def import_data():
    init_db()

    with open(DATA_DIR / "users.json", encoding="utf-8") as file:
        users = json.load(file)

    with open(DATA_DIR / "auth_logs.csv", encoding="utf-8", newline="") as file:
        logs = list(csv.DictReader(file))

    conn = get_connection()

    try:
        # Добавляем пользователей
        conn.executemany("""
            INSERT INTO users (
                username,
                department,
                role,
                disabled_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                department = excluded.department,
                role = excluded.role,
                disabled_at = excluded.disabled_at
        """, [
            (
                user["username"],
                user.get("department"),
                user.get("role"),
                user.get("disabled_at")
            )
            for user in users
        ])

        # Получаем идентификаторы пользователей
        user_ids = {
            row["username"]: row["id"]
            for row in conn.execute(
                "SELECT id, username FROM users"
            )
        }

        # Добавляем журнал аутентификации
        conn.executemany("""
            INSERT INTO auth_logs (
                id,
                user_id,
                timestamp,
                result,
                ip_address,
                device_type
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO NOTHING
        """, [
            (
                int(log["id"]),
                user_ids[log["username"]],
                log["timestamp"],
                log["result"],
                log["ip_address"],
                log["device_type"]
            )
            for log in logs
        ])

        conn.commit()

        users_count = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        logs_count = conn.execute(
            "SELECT COUNT(*) FROM auth_logs"
        ).fetchone()[0]

        print("\nИмпорт успешно завершён!")
        print(f"Пользователей в базе: {users_count}")
        print(f"Записей журнала в базе: {logs_count}")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


if __name__ == "__main__":
    import_data()
