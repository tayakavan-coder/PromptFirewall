
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

from backend.database import get_connection, initialize_database

BASE_DIR = Path(__file__).resolve().parent
SQLITE_PATH = BASE_DIR / "logs" / "promptfirewall.db"


def convert_datetime(value):
    if not value:
        return datetime.now(timezone.utc)

    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result


def migrate():
    if not SQLITE_PATH.exists():
        raise FileNotFoundError(
            f"SQLite database not found: {SQLITE_PATH}"
        )

    initialize_database()

    sqlite_conn = sqlite3.connect(SQLITE_PATH)
    sqlite_conn.row_factory = sqlite3.Row

    try:
        with get_connection() as pg_conn:
            with pg_conn.cursor() as cur:

                # 1. Migrate users
                users = sqlite_conn.execute(
                    "SELECT * FROM users"
                ).fetchall()

                for user in users:
                    cur.execute("""
                        INSERT INTO users
                        (id, name, email, password_hash, role,
                         is_active, created_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO NOTHING;
                    """, (
                        user["id"],
                        user["name"],
                        user["email"],
                        user["password_hash"],
                        user["role"],
                        bool(user["is_active"]),
                        convert_datetime(user["created_at"])
                    ))

                # 2. Migrate scan history
                scans = sqlite_conn.execute(
                    "SELECT * FROM scan_history"
                ).fetchall()

                for scan in scans:
                    cur.execute("""
                        INSERT INTO scan_history
                        (id, masked_prompt, risk_score, decision,
                         threat_types, created_at, user_id)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO NOTHING;
                    """, (
                        scan["id"],
                        scan["masked_prompt"],
                        scan["risk_score"],
                        scan["decision"],
                        scan["threat_types"],
                        convert_datetime(scan["created_at"]),
                        scan["user_id"]
                    ))

                # 3. Migrate audit logs
                audit_logs = sqlite_conn.execute(
                    "SELECT * FROM audit_logs"
                ).fetchall()

                for log in audit_logs:
                    cur.execute("""
                        INSERT INTO audit_logs
                        (id, admin_user_id, action, details, created_at)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO NOTHING;
                    """, (
                        log["id"],
                        log["admin_user_id"],
                        log["action"],
                        log["details"],
                        convert_datetime(log["created_at"])
                    ))

                # 4. Reset PostgreSQL ID sequences
                for table in ("users", "scan_history", "audit_logs"):
                    cur.execute(f"""
                        SELECT setval(
                            pg_get_serial_sequence('{table}', 'id'),
                            COALESCE((SELECT MAX(id) FROM {table}), 1),
                            EXISTS (SELECT 1 FROM {table})
                        );
                    """)

            pg_conn.commit()

        # 5. Verify counts in both databases
        print("\n========== MIGRATION REPORT ==========")

        with get_connection() as pg_conn:
            with pg_conn.cursor() as cur:
                for table in ("users", "scan_history", "audit_logs"):
                    sqlite_count = sqlite_conn.execute(
                        f"SELECT COUNT(*) FROM {table}"
                    ).fetchone()[0]

                    cur.execute(f"SELECT COUNT(*) AS total FROM {table}")
                    pg_count = cur.fetchone()["total"]

                    print(
                        f"{table}: SQLite={sqlite_count} | "
                        f"PostgreSQL={pg_count}"
                    )

        print("\nMIGRATION COMPLETED.")
        print("Original SQLite database has NOT been deleted.")

    finally:
        sqlite_conn.close()


if __name__ == "__main__":
    migrate()
