
import sqlite3
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "vahter.db"


def get_connection():
    DB_PATH.parent.mkdir(exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def init_db():
    conn = get_connection()

    try:
        conn.executescript("""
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
                    CHECK(risk_level IN ('low', 'medium', 'high')),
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

        conn.commit()

    finally:
        conn.close()

    print("База данных успешно создана!")
    print(f"Путь: {DB_PATH}")


if __name__ == "__main__":
    init_db()
