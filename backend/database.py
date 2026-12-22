
import sqlite3
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "vahter.db"


def get_connection():
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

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


if __name__ == "__main__":
    init_db()
    verify_database()
