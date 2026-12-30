"""
One-command initializer for CipherGuard PostgreSQL 18 database.
Creates the target database (if missing), executes db/01_schema.sql and
db/02_seed.sql, and seeds realistic demo users (real scrypt hashes),
encrypted vault entries (AES-256-GCM), password analyses, and comparisons.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

# Ensure PostgreSQL's libpq.dll is discoverable on Windows before importing psycopg
if os.name == "nt":
    for _pg_bin in (
        r"C:\Program Files\PostgreSQL\19\bin",
        r"C:\Program Files\PostgreSQL\18\bin",
        r"C:\Program Files\PostgreSQL\17\bin",
        r"C:\Program Files\PostgreSQL\16\bin",
    ):
        if os.path.isdir(_pg_bin):
            os.environ["PATH"] = _pg_bin + os.pathsep + os.environ.get("PATH", "")
            if hasattr(os, "add_dll_directory"):
                os.add_dll_directory(_pg_bin)
            break

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from werkzeug.security import generate_password_hash

from app import BASE_DIR, encrypt_secret, fingerprint_secret, load_dotenv_file
from password_engine import analyze_password

load_dotenv_file(BASE_DIR / ".env")

HOST = os.environ.get("PGHOST", "localhost")
PORT = os.environ.get("PGPORT", "5432")
USER = os.environ.get("PGUSER", "postgres")
PASSWORD = os.environ.get("PGPASSWORD", "postgres")
DBNAME = os.environ.get("PGDATABASE", "cipherguard_db")


def ensure_database() -> None:
    admin_dsn = f"host={HOST} port={PORT} dbname=postgres user={USER} password={PASSWORD}"
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (DBNAME,))
            if not cur.fetchone():
                print(f"[+] Creating database '{DBNAME}' ...")
                cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(DBNAME)))
            else:
                print(f"[=] Database '{DBNAME}' already exists.")


def run_sql_file(conn: psycopg.Connection, path: Path) -> None:
    print(f"[+] Running {path.relative_to(BASE_DIR)} ...")
    script = path.read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute(script)
    conn.commit()


def seed_demo_data(conn: psycopg.Connection) -> None:
    print("[+] Seeding demo users, encrypted vault entries, and analysis history ...")
    demo_users = [
        ("Raza Ahmed", "raza", "raza@cipherguard.edu", "DemoPass@2026!", "admin", "Computer Science"),
        ("Ayesha Khan", "ayesha", "ayesha@cipherguard.edu", "Ayesha#Lab99", "analyst", "Cybersecurity"),
        ("Hamza Tariq", "hamza", "hamza@cipherguard.edu", "Hamza!SQL2026", "member", "Software Eng."),
    ]

    with conn.cursor() as cur:
        cur.execute("SELECT category_id, slug FROM password_categories")
        cat_map = {r["slug"]: r["category_id"] for r in cur.fetchall()}

        cur.execute("SELECT attack_model_id FROM attack_models WHERE is_default = TRUE LIMIT 1")
        default_am = cur.fetchone()
        default_am_id = default_am["attack_model_id"] if default_am else None

        for full_name, username, email, plain_pw, role, dept in demo_users:
            cur.execute("SELECT user_id, user_code FROM users WHERE email = %s", (email,))
            existing = cur.fetchone()
            if existing:
                user_id = existing["user_id"]
                print(f"    - User {existing['user_code']} ({email}) already exists, skipping insert.")
            else:
                cur.execute(
                    """
                    INSERT INTO users (full_name, username, email, password_hash, role, department)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING user_id, user_code
                    """,
                    (full_name, username, email, generate_password_hash(plain_pw, method="scrypt"), role, dept),
                )
                row = cur.fetchone()
                user_id = row["user_id"]
                cur.execute(
                    """
                    INSERT INTO login_events (user_id, identifier_used, event_type, success, failure_reason)
                    VALUES (%s, %s, 'sign_up', TRUE, NULL)
                    """,
                    (user_id, email),
                )
                print(f"    - Created demo user: {row['user_code']} | {full_name} | {email} | pw: {plain_pw}")

            # Only seed sample vault items if user has none yet
            cur.execute("SELECT COUNT(*) AS cnt FROM stored_passwords WHERE user_id = %s", (user_id,))
            if cur.fetchone()["cnt"] == 0 and username == "raza":
                entries = [
                    ("University LMS", "university", "https://lms.university.edu", "raza.ahmed", "Campus2026!", ["university", "portal"], False, "Coursework and PostgreSQL lab submissions."),
                    ("GitHub Developer", "development", "https://github.com", "raza-dev", "k9#Vp2!mXe9$Lr4wZ", ["work", "critical", "git"], True, "Primary code repository access."),
                    ("Personal Gmail", "email", "https://mail.google.com", "raza@cipherguard.edu", "orbit-lantern-73!Kq", ["critical", "email"], True, "2FA enabled recovery account."),
                    ("Online Banking", "banking", "https://bank.example.com", "raza.bank", "W7@mQ9$xR2!pL5#nK8", ["banking", "critical"], True, "Main checking account."),
                    ("Old Forum Login", "social", "https://forum.example.com", "raza99", "Campus2026!", ["legacy"], False, "Intentionally reused password to demonstrate window-function reuse detection."),
                    ("Test Demo Account", "other", "https://sandbox.example.com", "demo", "password123", ["test", "weak"], False, "Weak password sample for course demo."),
                ]
                for label, cat_slug, url, acct, pw, tags, fav, notes in entries:
                    m = analyze_password(pw)
                    ct, nonce = encrypt_secret(pw)
                    fp = fingerprint_secret(pw)
                    cur.execute(
                        """
                        INSERT INTO stored_passwords (
                            user_id, category_id, entry_label, service_url, account_identifier,
                            password_ciphertext, password_nonce, password_fingerprint, masked_preview,
                            password_length, char_pool_size, raw_entropy_bits, effective_entropy_bits,
                            strength_score, strength_rating, has_upper, has_lower, has_digit, has_symbol,
                            pattern_free, notes, tags, is_favorite
                        )
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (
                            user_id, cat_map.get(cat_slug, 1), label, url, acct,
                            ct, nonce, fp, m["masked_preview"], m["length"], m["pool_size"],
                            m["raw_entropy"], m["effective_entropy"], m["score"], m["rating"],
                            m["checks"]["upper"], m["checks"]["lower"], m["checks"]["num"],
                            m["checks"]["sym"], m["checks"]["pattern"], notes, tags, fav,
                        ),
                    )

            # Seed sample analysis history if user has none yet
            cur.execute("SELECT COUNT(*) AS cnt FROM password_analyses WHERE user_id = %s", (user_id,))
            if cur.fetchone()["cnt"] == 0 and username in {"raza", "ayesha"}:
                samples = [
                    ("analyzer", "Weak baseline test", "summer2026"),
                    ("analyzer", "Leet substitution test", "P@ssw0rd!"),
                    ("generator", "Generated 16-char CSPRNG", "v8#Lm2!qXe9$Kr4t"),
                    ("entropy", "Passphrase audit", "pear-orbit-lantern-quiet"),
                ]
                for src, lbl, pw in samples:
                    m = analyze_password(pw)
                    cur.execute(
                        """
                        INSERT INTO password_analyses (
                            user_id, attack_model_id, source_module, label, masked_preview,
                            password_fingerprint, password_length, char_pool_size,
                            raw_entropy_bits, effective_entropy_bits, strength_score, strength_rating,
                            has_upper, has_lower, has_digit, has_symbol, pattern_free,
                            avg_crack_seconds, max_crack_seconds, weaknesses, suggestions
                        )
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::JSONB,%s::JSONB)
                        """,
                        (
                            user_id, default_am_id, src, lbl, m["masked_preview"],
                            fingerprint_secret(pw), m["length"], m["pool_size"],
                            m["raw_entropy"], m["effective_entropy"], m["score"], m["rating"],
                            m["checks"]["upper"], m["checks"]["lower"], m["checks"]["num"],
                            m["checks"]["sym"], m["checks"]["pattern"],
                            m["avg_crack_seconds"], m["max_crack_seconds"],
                            json.dumps(m["weaknesses"]), json.dumps(m["suggestions"]),
                        ),
                    )

        # Refresh materialized view after seeding
        cur.execute("REFRESH MATERIALIZED VIEW mv_global_strength_distribution")
    conn.commit()
    print("[+] Demo data ready & materialized view refreshed!")


def main() -> int:
    print(f"=== CipherGuard PostgreSQL Setup ({USER}@{HOST}:{PORT}/{DBNAME}) ===")
    try:
        ensure_database()
        target_dsn = f"host={HOST} port={PORT} dbname={DBNAME} user={USER} password={PASSWORD}"
        with psycopg.connect(target_dsn, row_factory=dict_row) as conn:
            run_sql_file(conn, BASE_DIR / "db" / "01_schema.sql")
            run_sql_file(conn, BASE_DIR / "db" / "02_seed.sql")
            seed_demo_data(conn)
        print("\n[OK] Database initialization complete!")
        print("     Demo sign-in account: CG-1001  (or raza@cipherguard.edu) / DemoPass@2026!")
        print("     Now run:  app.py  (or double-click run_server.bat)")
        return 0
    except Exception as exc:
        print(f"\n[ERROR] Setup failed: {exc}", file=sys.stderr)
        print("        Check PostgreSQL is running and your .env credentials are correct.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
