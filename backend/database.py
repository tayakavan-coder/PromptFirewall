
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL missing. Check your project .env file.")


def get_connection():
    return psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row
    )


def now_utc():
    return datetime.now(timezone.utc)


def mask_sensitive_data(text):
    if not text:
        return ""

    text = re.sub(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "[EMAIL MASKED]",
        text
    )

    text = re.sub(
        r"\b\d{10}\b",
        "[PHONE MASKED]",
        text
    )

    text = re.sub(
        r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S+",
        r"\1=[MASKED]",
        text
    )

    return text


def initialize_database():
    with get_connection() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user'
                        CHECK (role IN ('user', 'admin')),
                    is_active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMPTZ NOT NULL
                );
            """)

            cur.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_idx
                ON users (LOWER(email));
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id BIGSERIAL PRIMARY KEY,
                    masked_prompt TEXT NOT NULL,
                    risk_score DOUBLE PRECISION NOT NULL,
                    decision TEXT NOT NULL,
                    threat_types TEXT,
                    created_at TIMESTAMPTZ NOT NULL,
                    user_id BIGINT REFERENCES users(id)
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id BIGSERIAL PRIMARY KEY,
                    admin_user_id BIGINT,
                    action TEXT NOT NULL,
                    details TEXT,
                    created_at TIMESTAMPTZ NOT NULL
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS login_attempts (
                    email TEXT PRIMARY KEY,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    locked_until TIMESTAMPTZ
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash TEXT NOT NULL UNIQUE,
                    expires_at TIMESTAMPTZ NOT NULL,
                    used_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
            """)

            cur.execute("""
                CREATE INDEX IF NOT EXISTS password_reset_user_idx
                ON password_reset_tokens(user_id);
            """)

            cur.execute("""
                CREATE INDEX IF NOT EXISTS scan_history_user_idx
                ON scan_history(user_id);
            """)

        conn.commit()


def get_login_lock_seconds(email):
    normalized_email = email.strip().lower()

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT GREATEST(
                    0,
                    CEIL(EXTRACT(EPOCH FROM (locked_until - NOW())))
                ) AS seconds
                FROM login_attempts
                WHERE email = %s
                  AND locked_until > NOW();
            """, (normalized_email,))

            result = cur.fetchone()
            return int(result["seconds"]) if result and result["seconds"] else 0


def record_failed_login(email):
    normalized_email = email.strip().lower()

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO login_attempts (
                    email,
                    failed_attempts,
                    window_started_at,
                    locked_until
                )
                VALUES (%s, 1, NOW(), NULL)
                ON CONFLICT (email)
                DO UPDATE SET
                    failed_attempts = CASE
                        WHEN login_attempts.window_started_at
                             <= NOW() - INTERVAL '15 minutes'
                        THEN 1
                        ELSE login_attempts.failed_attempts + 1
                    END,
                    window_started_at = CASE
                        WHEN login_attempts.window_started_at
                             <= NOW() - INTERVAL '15 minutes'
                        THEN NOW()
                        ELSE login_attempts.window_started_at
                    END,
                    locked_until = CASE
                        WHEN login_attempts.window_started_at
                             <= NOW() - INTERVAL '15 minutes'
                        THEN NULL
                        WHEN login_attempts.failed_attempts + 1 >= 5
                        THEN NOW() + INTERVAL '15 minutes'
                        ELSE login_attempts.locked_until
                    END;
            """, (normalized_email,))


def reset_login_attempts(email):
    normalized_email = email.strip().lower()

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM login_attempts WHERE email = %s",
                (normalized_email,)
            )


def create_user(name, email, password_hash, role="user"):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO users
                (name, email, password_hash, role, is_active, created_at)
                VALUES (%s, %s, %s, %s, TRUE, %s)
                RETURNING id;
            """, (
                name,
                email.strip().lower(),
                password_hash,
                role,
                now_utc()
            ))

            result = cur.fetchone()
            return result["id"]


def get_user_by_email(user_id=None, email=None):
    with get_connection() as conn:
        with conn.cursor() as cur:

            if user_id is not None:
                cur.execute(
                    "SELECT * FROM users WHERE id = %s",
                    (user_id,)
                )
            elif email is not None:
                cur.execute(
                    "SELECT * FROM users WHERE LOWER(email) = LOWER(%s)",
                    (email.strip(),)
                )
            else:
                return None

            return cur.fetchone()


def get_all_users():
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, email, role, is_active, created_at
                FROM users
                ORDER BY id DESC;
            """)
            return cur.fetchall()


def set_user_active(user_id, active):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE users
                SET is_active = %s
                WHERE id = %s
                  AND (%s = TRUE OR role != 'admin');
            """, (bool(active), user_id, bool(active)))

            return cur.rowcount > 0


def save_scan(
    masked_prompt,
    risk_score,
    decision,
    threat_types,
    user_id=None
):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO scan_history
                (
                    masked_prompt,
                    risk_score,
                    decision,
                    threat_types,
                    created_at,
                    user_id
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id;
            """, (
                mask_sensitive_data(masked_prompt),
                float(risk_score),
                decision,
                threat_types,
                now_utc(),
                user_id
            ))

            return cur.fetchone()["id"]


def get_scan_history(limit=50, user_id=None):
    with get_connection() as conn:
        with conn.cursor() as cur:

            if user_id is not None:
                cur.execute("""
                    SELECT *
                    FROM scan_history
                    WHERE user_id = %s
                    ORDER BY created_at DESC
                    LIMIT %s;
                """, (user_id, limit))
            else:
                cur.execute("""
                    SELECT *
                    FROM scan_history
                    ORDER BY created_at DESC
                    LIMIT %s;
                """, (limit,))

            return cur.fetchall()


def get_dashboard_stats(user_id=None):
    with get_connection() as conn:
        with conn.cursor() as cur:

            if user_id is not None:
                cur.execute("""
                    SELECT
                        COUNT(*) AS total,
                        COUNT(*) FILTER (
                            WHERE UPPER(decision) IN ('ALLOW', 'ALLOWED')
                        ) AS allowed,
                        COUNT(*) FILTER (
                            WHERE UPPER(decision) IN ('REVIEW', 'REVIEWED')
                        ) AS reviewed,
                        COUNT(*) FILTER (
                            WHERE UPPER(decision) IN ('BLOCK', 'BLOCKED')
                        ) AS blocked
                    FROM scan_history
                    WHERE user_id = %s;
                """, (user_id,))
            else:
                cur.execute("""
                    SELECT
                        COUNT(*) AS total,
                        COUNT(*) FILTER (
                            WHERE UPPER(decision) IN ('ALLOW', 'ALLOWED')
                        ) AS allowed,
                        COUNT(*) FILTER (
                            WHERE UPPER(decision) IN ('REVIEW', 'REVIEWED')
                        ) AS reviewed,
                        COUNT(*) FILTER (
                            WHERE UPPER(decision) IN ('BLOCK', 'BLOCKED')
                        ) AS blocked
                    FROM scan_history;
                """)

            return cur.fetchone()


def save_audit_log(admin_user_id, action, details=""):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO audit_logs
                (admin_user_id, action, details, created_at)
                VALUES (%s, %s, %s, %s);
            """, (
                admin_user_id,
                action,
                details,
                now_utc()
            ))


def get_audit_logs(limit=100):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT *
                FROM audit_logs
                ORDER BY created_at DESC
                LIMIT %s;
            """, (limit,))

            return cur.fetchall()

def create_password_reset_token(user_id, token_hash, expires_at):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                DELETE FROM password_reset_tokens
                WHERE user_id = %s AND used_at IS NULL;
            """, (user_id,))

            cur.execute("""
                INSERT INTO password_reset_tokens
                    (user_id, token_hash, expires_at)
                VALUES (%s, %s, %s);
            """, (user_id, token_hash, expires_at))


def consume_password_reset_token(token_hash, new_password_hash):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, user_id
                FROM password_reset_tokens
                WHERE token_hash = %s
                  AND used_at IS NULL
                  AND expires_at > NOW()
                FOR UPDATE;
            """, (token_hash,))

            reset_record = cur.fetchone()
            if not reset_record:
                return False

            cur.execute("""
                UPDATE users
                SET password_hash = %s
                WHERE id = %s AND is_active = TRUE;
            """, (new_password_hash, reset_record["user_id"]))

            if cur.rowcount != 1:
                return False

            cur.execute("""
                UPDATE password_reset_tokens
                SET used_at = NOW()
                WHERE id = %s AND used_at IS NULL;
            """, (reset_record["id"],))

            return cur.rowcount == 1
