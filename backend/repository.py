
from backend.database import get_connection


def get_users():
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT *
            FROM users
            ORDER BY username
        """).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


def get_auth_logs():
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT
                auth_logs.id,
                auth_logs.timestamp,
                auth_logs.user_id,
                users.username,
                users.department,
                users.role,
                users.access_level,
                users.disabled_at,
                auth_logs.result,
                auth_logs.ip_address,
                auth_logs.device_type

            FROM auth_logs

            JOIN users
                ON auth_logs.user_id = users.id

            ORDER BY auth_logs.timestamp, auth_logs.id
        """).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


if __name__ == "__main__":
    users = get_users()
    logs = get_auth_logs()

    print(f"Получено пользователей: {len(users)}")
    print(f"Получено записей: {len(logs)}")

    print("\nПример пользователя:")
    print(users[0])

    print("\nПервые 3 записи журнала:")

    for log in logs[:3]:
        print(log)
