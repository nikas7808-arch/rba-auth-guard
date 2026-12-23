from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import csv
import json
import os
import sqlite3


ROOT = Path(__file__).resolve().parent.parent

DB_PATH = Path(
    os.environ.get(
        "DB_PATH",
        str(ROOT / "data" / "vahter.db")
    )
)


def get_connection():
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 15000")
    conn.execute("PRAGMA foreign_keys = ON")

    return conn

def add_column(conn, table, column, definition):
    # Добавляем поле только в том случае,
    # если его ещё нет в существующей базе.

    columns = {
        row["name"]
        for row in conn.execute(
            f"PRAGMA table_info({table})"
        )
    }

    if column not in columns:
        conn.execute(
            f"ALTER TABLE {table} "
            f"ADD COLUMN {column} {definition}"
        )

        print(f"Добавлено поле: {table}.{column}")

def init_db():
    conn = get_connection()

    try:
        conn.executescript("""
            BEGIN IMMEDIATE;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                department TEXT,
                role TEXT,
                disabled_at TEXT,

                access_level INTEGER DEFAULT 1
                    CHECK(access_level BETWEEN 1 AND 4)
            );

            CREATE TABLE IF NOT EXISTS auth_logs (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,

                result TEXT NOT NULL
                    CHECK(result IN ('success', 'fail')),

                ip_address TEXT NOT NULL,
                device_type TEXT NOT NULL,

                FOREIGN KEY(user_id)
                    REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                ip_address TEXT,

                risk_score INTEGER NOT NULL
                    CHECK(risk_score BETWEEN 0 AND 100),

                risk_level TEXT NOT NULL
                    CHECK(risk_level IN (
                        'low', 'medium', 'high'
                    )),

                reasons_json TEXT NOT NULL,
                mitre_technique TEXT,
                started_at TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                algorithm_version TEXT NOT NULL,

                FOREIGN KEY(user_id)
                    REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS incident_logs (
                incident_id INTEGER NOT NULL,
                log_id INTEGER NOT NULL,

                PRIMARY KEY(incident_id, log_id),

                FOREIGN KEY(incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE,

                FOREIGN KEY(log_id)
                    REFERENCES auth_logs(id)
            );

            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,

                status TEXT NOT NULL
                    CHECK(status IN (
                        'confirmed',
                        'false_positive'
                    )),

                comment TEXT,
                reviewed_at TEXT NOT NULL,

                FOREIGN KEY(incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_logs_user
                ON auth_logs(user_id, timestamp);

            CREATE INDEX IF NOT EXISTS idx_logs_time
                ON auth_logs(timestamp);

            CREATE INDEX IF NOT EXISTS idx_logs_ip
                ON auth_logs(ip_address, timestamp);

            CREATE INDEX IF NOT EXISTS idx_incidents_risk
                ON incidents(risk_level, detected_at);
        """)

        # 1. Источник сведений о полномочиях.
        # unknown — полномочия неизвестны.
        # synthetic — демонстрационная модель.
        # verified — подтверждённые полномочия.

        add_column(
            conn,
            "users",
            "access_level_source",
            """TEXT NOT NULL DEFAULT 'unknown'
               CHECK(access_level_source IN (
                   'unknown', 'synthetic', 'verified'
               ))"""
        )

        # 2. Идентификатор инцидента.
        # В дальнейшем будет использоваться
        # для повторного анализа и обратной связи.

        add_column(
            conn,
            "incidents",
            "incident_key",
            "TEXT"
        )

        # 3. Тип инцидента.

        add_column(
            conn,
            "incidents",
            "incident_type",
            "TEXT NOT NULL DEFAULT 'single_event'"
        )

        # 4. Время последнего связанного события.

        add_column(
            conn,
            "incidents",
            "last_seen_at",
            "TEXT"
        )

        # 5. Количество объединённых предупреждений.

        add_column(
            conn,
            "incidents",
            "event_count",
            """INTEGER NOT NULL DEFAULT 1
               CHECK(event_count >= 1)"""
        )

        # 6. Все причины объединённого инцидента.
        # reasons_json хранит причины основной оценки.
        # all_reasons_json — дополнительные причины.

        add_column(
            conn,
            "incidents",
            "all_reasons_json",
            "TEXT"
        )

        # 7. Потенциальный ущерб.
        # NULL означает, что критичность неизвестна.

        add_column(
            conn,
            "incidents",
            "impact_level",
            """INTEGER
               CHECK(impact_level BETWEEN 1 AND 4)"""
        )

        # 8. Приоритет расследования.
        # Хранится отдельно от оценки подозрительности.

        add_column(
            conn,
            "incidents",
            "priority_level",
            """TEXT
               CHECK(priority_level IN (
                   'low', 'medium', 'high'
               ))"""
        )

        # 9. Причина решения дежурного.

        add_column(
            conn,
            "feedback",
            "reason",
            "TEXT"
        )

        add_column(
            conn,
            "incidents",
            "is_active",
            "INTEGER NOT NULL DEFAULT 1"
        )

        # Защита от одинаковых идентификаторов
        # в рамках одной версии алгоритма.

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_incidents_version_key
            ON incidents(
                algorithm_version,
                incident_key
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
                idx_feedback_incident
            ON feedback(
                incident_id,
                reviewed_at
            )
        """)

        conn.commit()

        print("\nСтруктура базы данных готова!")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

def verify_database():
    conn = get_connection()

    try:
        print("\nСодержимое базы данных:")

        tables = [
            "users",
            "auth_logs",
            "incidents",
            "incident_logs",
            "feedback"
        ]

        for table in tables:
            count = conn.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]

            print(f"{table}: {count}")

        # Проверяем физическую целостность SQLite.

        integrity = [
            row[0]
            for row in conn.execute(
                "PRAGMA quick_check"
            )
        ]

        # Проверяем связи между таблицами.

        foreign_key_errors = conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        print("\nПроверка базы данных:")

        print(
            "Целостность:",
            "OK" if integrity == ["ok"] else integrity
        )

        print(
            "Ошибок связей:",
            len(foreign_key_errors)
        )

        if integrity != ["ok"] or foreign_key_errors:
            raise RuntimeError(
                "Обнаружены проблемы в базе данных"
            )

        print("\nВсе проверки пройдены!")

    finally:
        conn.close()

def get_users():
    from backend import database
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT *
            FROM users
            ORDER BY username
        """).fetchall()

        return [dict(row) for row in rows]

def get_user(username):
    from backend import database
    with closing(get_connection()) as conn:
        row = conn.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        return dict(row) if row else None

def set_access_level(username, access_level, source):
    from backend import database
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

def get_auth_logs():
    from backend import database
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

def save_feedback(
    incident_id,
    status,
    reason=None,
    comment=None
):
    from backend import database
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
    from backend import database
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
    from backend import database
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
    from backend import database
    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.execute("""
                DELETE FROM feedback
                WHERE incident_id = ?
            """, (incident_id,))

            return cursor.rowcount > 0

def test_repository():
    from backend import database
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

def get_incident_key(event):
    from backend.analyzer import analyze, ALGORITHM_VERSION
    from backend.analyzer import group_incidents
    if event["incident_type"] == "single_event":
        return f"login:{event['trigger_log_id']}"

    ids = ",".join(map(str, sorted(event["log_ids"])))
    digest = sha256(ids.encode()).hexdigest()

    return f"{event['incident_type']}:{digest}"

def save_incidents(incidents):
    from backend.analyzer import analyze, ALGORITHM_VERSION
    from backend.analyzer import group_incidents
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
                        conn.execute(
                            "UPDATE incidents SET is_active = 0 WHERE id = ?",
                            (row["id"],)
                        )
                        continue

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
                    "priority_level": event["priority_level"],
                    "is_active": 1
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
    from backend.analyzer import analyze, ALGORITHM_VERSION
    from backend.analyzer import group_incidents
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

def _run_database():
    init_db()
    verify_database()

def _run_import_data():
    import_data()

def _run_save_incidents():
    from backend.analyzer import analyze, ALGORITHM_VERSION
    from backend.analyzer import group_incidents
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

if __name__ == "__main__":
    import sys
    from backend import database as db

    commands = {
        "check": db._run_database,
        "import": db._run_import_data,
        "save": db._run_save_incidents,
        "test": db.test_repository
    }

    command = sys.argv[1] if len(sys.argv) > 1 else "check"
    commands[command]()
