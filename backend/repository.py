
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from backend import database
from backend.database import get_connection


# ==========================================
# СОТРУДНИКИ
# ==========================================

def get_users():
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT *
            FROM users
            ORDER BY username
        """).fetchall()

        return [dict(row) for row in rows]


def get_user(username):
    with closing(get_connection()) as conn:
        row = conn.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        return dict(row) if row else None


def set_access_level(username, access_level, source):
    if access_level not in (1, 2, 3, 4):
        raise ValueError(
            "Уровень доступа должен быть от 1 до 4"
        )

    if source not in ("synthetic", "verified"):
        raise ValueError(
            "Необходимо указать источник полномочий"
        )

    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.execute("""
                UPDATE users
                SET access_level = ?,
                    access_level_source = ?
                WHERE username = ?
            """, (
                access_level,
                source,
                username
            ))

            if cursor.rowcount == 0:
                raise ValueError(
                    f"Сотрудник {username} не найден"
                )


# ==========================================
# ЖУРНАЛ АУТЕНТИФИКАЦИИ
# ==========================================

def get_auth_logs():
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT
                l.id,
                l.timestamp,
                l.user_id,
                u.username,
                u.department,
                u.role,
                u.access_level,
                u.access_level_source,
                u.disabled_at,
                l.result,
                l.ip_address,
                l.device_type

            FROM auth_logs AS l

            JOIN users AS u
                ON l.user_id = u.id

            ORDER BY l.timestamp, l.id
        """).fetchall()

        return [dict(row) for row in rows]


# ==========================================
# ОБРАТНАЯ СВЯЗЬ ДЕЖУРНОГО
# ==========================================

def save_feedback(
    incident_id,
    status,
    reason=None,
    comment=None
):
    if status not in (
        "confirmed",
        "false_positive"
    ):
        raise ValueError(
            "Недопустимый статус проверки"
        )

    reviewed_at = datetime.now(
        timezone.utc
    ).isoformat()

    with closing(get_connection()) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            incident = conn.execute("""
                SELECT id
                FROM incidents
                WHERE id = ?
            """, (incident_id,)).fetchone()

            if incident is None:
                raise ValueError(
                    "Инцидент не найден"
                )

            existing = conn.execute("""
                SELECT id
                FROM feedback
                WHERE incident_id = ?
                ORDER BY id DESC
                LIMIT 1
            """, (incident_id,)).fetchone()

            if existing:
                conn.execute("""
                    UPDATE feedback
                    SET status = ?,
                        reason = ?,
                        comment = ?,
                        reviewed_at = ?
                    WHERE id = ?
                """, (
                    status,
                    reason,
                    comment,
                    reviewed_at,
                    existing["id"]
                ))

                return existing["id"]

            cursor = conn.execute("""
                INSERT INTO feedback (
                    incident_id,
                    status,
                    reason,
                    comment,
                    reviewed_at
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                incident_id,
                status,
                reason,
                comment,
                reviewed_at
            ))

            return cursor.lastrowid


def get_feedback(incident_id):
    with closing(get_connection()) as conn:
        row = conn.execute("""
            SELECT *
            FROM feedback
            WHERE incident_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (incident_id,)).fetchone()

        return dict(row) if row else None


def get_feedback_records(algorithm_version=None):
    query = """
        SELECT
            f.id,
            f.incident_id,
            f.status,
            f.reason,
            f.comment,
            f.reviewed_at,
            i.incident_key,
            i.incident_type,
            i.user_id,
            i.ip_address,
            i.detected_at,
            i.algorithm_version

        FROM feedback AS f

        JOIN incidents AS i
            ON f.incident_id = i.id

        WHERE f.id = (
            SELECT MAX(f2.id)
            FROM feedback AS f2
            WHERE f2.incident_id = f.incident_id
        )
    """

    params = []

    if algorithm_version is not None:
        query += " AND i.algorithm_version = ?"
        params.append(algorithm_version)

    query += " ORDER BY f.reviewed_at DESC"

    with closing(get_connection()) as conn:
        rows = conn.execute(
            query,
            params
        ).fetchall()

        return [dict(row) for row in rows]


def clear_feedback(incident_id):
    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.execute("""
                DELETE FROM feedback
                WHERE incident_id = ?
            """, (incident_id,))

            return cursor.rowcount > 0


# ==========================================
# ПРОВЕРКА РЕПОЗИТОРИЯ
# ==========================================

def test_repository():
    original_path = database.DB_PATH

    # Все изменения при тестировании
    # выполняются на временной копии базы.

    with TemporaryDirectory() as folder:
        test_path = Path(folder) / "test.db"

        with closing(get_connection()) as source:
            with closing(
                sqlite3.connect(test_path)
            ) as target:
                source.backup(target)

        database.DB_PATH = test_path

        try:
            users = get_users()
            logs = get_auth_logs()

            assert users
            assert logs

            print("[OK] Получение сотрудников")
            print("[OK] Получение журнала")

            # Проверка полномочий.

            username = logs[0]["username"]

            set_access_level(
                username,
                3,
                "synthetic"
            )

            user = get_user(username)

            assert user["access_level"] == 3

            assert (
                user["access_level_source"]
                == "synthetic"
            )

            print("[OK] Сохранение полномочий")

            updated_logs = get_auth_logs()

            assert all(
                log["access_level"] == 3
                and log["access_level_source"]
                == "synthetic"

                for log in updated_logs
                if log["username"] == username
            )

            print("[OK] Полномочия доступны анализатору")

            # Получаем тестовый инцидент.

            with closing(get_connection()) as conn:
                incident = conn.execute("""
                    SELECT id
                    FROM incidents
                    ORDER BY id
                    LIMIT 1
                """).fetchone()

            assert incident is not None

            incident_id = incident["id"]

            clear_feedback(incident_id)

            # Проверка ложного срабатывания.

            feedback_id = save_feedback(
                incident_id,
                "false_positive",
                reason="Дополнительная смена",
                comment="Вход подтверждён сотрудником"
            )

            feedback = get_feedback(incident_id)

            assert feedback["status"] == "false_positive"

            assert (
                feedback["reason"]
                == "Дополнительная смена"
            )

            print("[OK] Ложное срабатывание сохранено")

            # Проверка изменения решения.

            updated_id = save_feedback(
                incident_id,
                "confirmed",
                reason="Несанкционированный вход",
                comment="Угроза подтверждена"
            )

            assert feedback_id == updated_id

            feedback = get_feedback(incident_id)

            assert feedback["status"] == "confirmed"

            print("[OK] Решение дежурного обновлено")

            # Проверка отсутствия дубликатов.

            with closing(get_connection()) as conn:
                count = conn.execute("""
                    SELECT COUNT(*)
                    FROM feedback
                    WHERE incident_id = ?
                """, (incident_id,)).fetchone()[0]

            assert count == 1

            print("[OK] Дубликатов отметок нет")

            # Проверка получения обратной связи.

            records = get_feedback_records()

            assert any(
                record["incident_id"] == incident_id
                for record in records
            )

            print("[OK] Обратная связь доступна")

            # Проверка снятия отметки.

            clear_feedback(incident_id)

            assert get_feedback(incident_id) is None

            print("[OK] Отметка успешно снята")

        finally:
            database.DB_PATH = original_path

    print("\nВсе тесты пройдены!")
    print("Основная база данных не изменена.")


if __name__ == "__main__":
    users = get_users()
    logs = get_auth_logs()

    print("Сотрудников:", len(users))
    print("Записей журнала:", len(logs))

    print("\nИсточники сведений о полномочиях:")

    for source in (
        "unknown",
        "synthetic",
        "verified"
    ):
        count = sum(
            user["access_level_source"] == source
            for user in users
        )

        print(f"{source}: {count}")

    print("\nСохранённых отметок:",
          len(get_feedback_records()))

    print("\nТестирование репозитория:\n")

    test_repository()
