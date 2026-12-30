"""
CipherGuard Password Suite — Flask + PostgreSQL 18 (psycopg3) Backend API.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

# Ensure PostgreSQL's libpq.dll is discoverable on Windows (e.g. when using pgAdmin's Python)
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
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, g, jsonify, make_response, request, send_from_directory
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash

from password_engine import analyze_password, mask_password

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
KEY_FILE = BASE_DIR / ".cipherguard_keys.json"

SESSION_COOKIE = "cg_session"
SESSION_TTL_HOURS = 24
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,40}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def load_dotenv_file(path: Path) -> None:
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


load_dotenv_file(ENV_FILE)


def load_or_create_keys() -> tuple[bytes, bytes]:
    """Load AES-256-GCM vault key and HMAC-SHA256 fingerprint key."""
    env_vault = os.environ.get("VAULT_KEY_HEX", "").strip()
    env_hmac = os.environ.get("HMAC_KEY_HEX", "").strip()
    if len(env_vault) == 64 and len(env_hmac) == 64:
        return bytes.fromhex(env_vault), bytes.fromhex(env_hmac)

    if KEY_FILE.exists():
        data = json.loads(KEY_FILE.read_text(encoding="utf-8"))
        return bytes.fromhex(data["vault_key_hex"]), bytes.fromhex(data["hmac_key_hex"])

    vault_key = secrets.token_bytes(32)
    hmac_key = secrets.token_bytes(32)
    KEY_FILE.write_text(
        json.dumps(
            {
                "vault_key_hex": vault_key.hex(),
                "hmac_key_hex": hmac_key.hex(),
                "note": "Auto-generated local encryption keys for CipherGuard vault. Keep secret and do not commit.",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return vault_key, hmac_key


VAULT_KEY, HMAC_KEY = load_or_create_keys()
AES_CIPHER = AESGCM(VAULT_KEY)


def get_db_dsn() -> str:
    url = os.environ.get("DATABASE_URL", "").strip()
    if url:
        return url
    host = os.environ.get("PGHOST", "localhost")
    port = os.environ.get("PGPORT", "5432")
    dbname = os.environ.get("PGDATABASE", "cipherguard_db")
    user = os.environ.get("PGUSER", "postgres")
    password = os.environ.get("PGPASSWORD", "postgres")
    return f"host={host} port={port} dbname={dbname} user={user} password={password}"


def get_conn() -> psycopg.Connection[Any]:
    return psycopg.connect(get_db_dsn(), row_factory=dict_row)


def encrypt_secret(plaintext: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    ciphertext = AES_CIPHER.encrypt(nonce, plaintext.encode("utf-8"), None)
    return ciphertext, nonce


def decrypt_secret(ciphertext: bytes, nonce: bytes) -> str:
    return AES_CIPHER.decrypt(bytes(nonce), bytes(ciphertext), None).decode("utf-8")


def fingerprint_secret(plaintext: str) -> str:
    return hmac.new(HMAC_KEY, plaintext.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def client_ip() -> str | None:
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    ip = fwd or request.remote_addr
    if not ip:
        return None
    return ip


def serialize_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out: dict[str, Any] = {}
    for k, v in row.items():
        if isinstance(v, datetime):
            out[k] = v.isoformat()
        elif isinstance(v, (bytes, bytearray, memoryview)):
            continue  # never serialize raw binary fields accidentally
        elif hasattr(v, "hex") and k.endswith("_id") and not isinstance(v, int):
            out[k] = str(v)
        else:
            out[k] = v
    return out


def json_safe(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [json_safe(v) for v in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    if hasattr(obj, "as_tuple"):  # Decimal
        return float(obj)
    return obj


def extract_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    cookie_token = request.cookies.get(SESSION_COOKIE)
    return cookie_token.strip() if cookie_token else None


def log_login_event(
    cur: psycopg.Cursor[Any],
    user_id: str | None,
    identifier: str,
    event_type: str,
    success: bool,
    reason: str | None = None,
) -> None:
    cur.execute(
        """
        INSERT INTO login_events (user_id, identifier_used, event_type, success, ip_address, user_agent, failure_reason)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            user_id,
            identifier[:160],
            event_type,
            success,
            client_ip(),
            (request.headers.get("User-Agent") or "")[:400],
            reason[:160] if reason else None,
        ),
    )


def create_session(cur: psycopg.Cursor[Any], user_id: str) -> tuple[str, datetime]:
    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
    cur.execute(
        """
        INSERT INTO user_sessions (user_id, token_hash, ip_address, user_agent, expires_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (
            user_id,
            hash_token(token),
            client_ip(),
            (request.headers.get("User-Agent") or "")[:400],
            expires_at,
        ),
    )
    return token, expires_at


def attach_session_cookie(response: Any, token: str, expires_at: datetime) -> Any:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        expires=expires_at,
        httponly=True,
        samesite="Lax",
        secure=False,
        path="/",
    )
    return response


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = extract_token()
        if not token:
            return jsonify({"error": "Authentication required. Please sign in."}), 401
        token_digest = hash_token(token)
        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT
                            s.session_id, s.expires_at,
                            u.user_id, u.user_code, u.full_name, u.username::TEXT AS username,
                            u.email::TEXT AS email, u.role, u.department, u.is_active,
                            u.last_login_at, u.created_at
                        FROM user_sessions s
                        JOIN users u ON u.user_id = s.user_id
                        WHERE s.token_hash = %s
                          AND s.revoked_at IS NULL
                          AND s.expires_at > NOW()
                          AND u.is_active = TRUE
                        """,
                        (token_digest,),
                    )
                    row = cur.fetchone()
                    if not row:
                        return jsonify({"error": "Session expired or invalid. Please sign in again."}), 401
                    cur.execute(
                        "UPDATE user_sessions SET last_seen_at = NOW() WHERE session_id = %s",
                        (row["session_id"],),
                    )
                    conn.commit()
                    g.current_user = row
                    g.session_id = row["session_id"]
                    g.token_hash = token_digest
        except psycopg.Error as exc:
            return jsonify({"error": f"Database error: {exc.diag.message_primary or exc}"}), 503
        return fn(*args, **kwargs)

    return wrapper


def create_app() -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))

    # ------------------------------------------------------------------
    # STATIC PAGES
    # ------------------------------------------------------------------
    @app.get("/")
    def root():
        return send_from_directory(BASE_DIR, "index.html")

    @app.get("/<path:filename>")
    def serve_static(filename: str):
        allowed_exts = {".html", ".css", ".js", ".svg", ".png", ".jpg", ".ico", ".json", ".md"}
        target = (BASE_DIR / filename).resolve()
        if (
            not str(target).startswith(str(BASE_DIR))
            or target.name.startswith(".")
            or target.suffix.lower() not in allowed_exts
            or not target.is_file()
        ):
            return jsonify({"error": "Not found"}), 404
        return send_from_directory(BASE_DIR, filename)

    # ------------------------------------------------------------------
    # HEALTH & DATABASE STATUS
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def api_health():
        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT
                            current_database() AS database,
                            version() AS version,
                            NOW() AS server_time,
                            (SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE') AS table_count,
                            (SELECT COUNT(*) FROM users) AS users_count
                        """
                    )
                    info = cur.fetchone()
            return jsonify({"status": "connected", "postgres": json_safe(dict(info))})
        except Exception as exc:
            return jsonify({"status": "disconnected", "error": str(exc)}), 503

    # ------------------------------------------------------------------
    # AUTHENTICATION: SIGN UP, SIGN IN, SIGN OUT, PROFILE
    # ------------------------------------------------------------------
    @app.post("/api/auth/signup")
    def api_signup():
        data = request.get_json(silent=True) or {}
        full_name = (data.get("full_name") or "").strip()
        username = (data.get("username") or "").strip()
        email = (data.get("email") or "").strip().lower()
        department = (data.get("department") or "").strip() or None
        password = data.get("password") or ""
        confirm = data.get("confirm_password") or password

        if len(full_name) < 2:
            return jsonify({"error": "Full name must be at least 2 characters."}), 400
        if not USERNAME_RE.match(username):
            return jsonify({"error": "Username must be 3-40 chars (letters, numbers, _, ., -)."}), 400
        if not EMAIL_RE.match(email):
            return jsonify({"error": "Please enter a valid email address."}), 400
        if len(password) < 8:
            return jsonify({"error": "Password must be at least 8 characters long."}), 400
        if password != confirm:
            return jsonify({"error": "Password and confirm password do not match."}), 400

        pw_hash = generate_password_hash(password, method="scrypt")

        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO users (full_name, username, email, password_hash, department, last_login_at)
                        VALUES (%s, %s, %s, %s, %s, NOW())
                        RETURNING user_id, user_code, full_name, username::TEXT AS username,
                                  email::TEXT AS email, role, department, is_active, last_login_at, created_at
                        """,
                        (full_name, username, email, pw_hash, department),
                    )
                    user = cur.fetchone()
                    log_login_event(cur, str(user["user_id"]), email, "sign_up", True)
                    token, expires_at = create_session(cur, str(user["user_id"]))
                    conn.commit()
        except psycopg.errors.UniqueViolation as exc:
            detail = (exc.diag.constraint_name or "").lower()
            if "email" in detail:
                return jsonify({"error": "An account with this email already exists."}), 409
            if "username" in detail:
                return jsonify({"error": "This username is already taken. Try another."}), 409
            return jsonify({"error": "Account already exists."}), 409
        except psycopg.Error as exc:
            return jsonify({"error": f"Database error: {exc.diag.message_primary or exc}"}), 500

        resp = make_response(
            jsonify(
                {
                    "message": "Account created successfully.",
                    "token": token,
                    "expires_at": expires_at.isoformat(),
                    "user": json_safe(serialize_row(user)),
                }
            ),
            201,
        )
        return attach_session_cookie(resp, token, expires_at)

    @app.post("/api/auth/signin")
    def api_signin():
        data = request.get_json(silent=True) or {}
        identifier = (data.get("identifier") or "").strip()
        password = data.get("password") or ""

        if not identifier or not password:
            return jsonify({"error": "Please enter your Name / ID / Username / Email and password."}), 400

        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    # Allow signing in by Email, Username, User ID (CG-1001), or unique Full Name
                    cur.execute(
                        """
                        SELECT user_id, user_code, full_name, username::TEXT AS username,
                               email::TEXT AS email, password_hash, role, department,
                               is_active, failed_login_attempts, locked_until, last_login_at, created_at
                        FROM users
                        WHERE LOWER(email::TEXT) = LOWER(%s)
                           OR LOWER(username::TEXT) = LOWER(%s)
                           OR UPPER(user_code) = UPPER(%s)
                           OR LOWER(full_name) = LOWER(%s)
                        ORDER BY created_at ASC
                        LIMIT 2
                        """,
                        (identifier, identifier, identifier, identifier),
                    )
                    matches = cur.fetchall()

                    if len(matches) > 1:
                        return jsonify(
                            {
                                "error": "Multiple users share that full name. Please sign in using your User ID (e.g., CG-1001), username, or email."
                            }
                        ), 409

                    if not matches:
                        log_login_event(cur, None, identifier, "sign_in_failed", False, "User not found")
                        conn.commit()
                        return jsonify({"error": "Invalid credentials. Account not found."}), 401

                    user = matches[0]
                    user_id = str(user["user_id"])

                    if not user["is_active"]:
                        log_login_event(cur, user_id, identifier, "sign_in_failed", False, "Account inactive")
                        conn.commit()
                        return jsonify({"error": "This account is deactivated."}), 403

                    if user["locked_until"] and user["locked_until"] > datetime.now(timezone.utc):
                        mins = int((user["locked_until"] - datetime.now(timezone.utc)).total_seconds() // 60) + 1
                        log_login_event(cur, user_id, identifier, "sign_in_failed", False, "Account locked")
                        conn.commit()
                        return jsonify({"error": f"Account temporarily locked. Try again in {mins} minute(s)."}), 423

                    if not check_password_hash(user["password_hash"], password):
                        attempts = int(user["failed_login_attempts"] or 0) + 1
                        if attempts >= MAX_FAILED_LOGINS:
                            lock_until = datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)
                            cur.execute(
                                "UPDATE users SET failed_login_attempts = %s, locked_until = %s WHERE user_id = %s",
                                (attempts, lock_until, user_id),
                            )
                            log_login_event(cur, user_id, identifier, "account_locked", False, "Too many failed attempts")
                            conn.commit()
                            return jsonify(
                                {"error": f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes."}
                            ), 423
                        cur.execute(
                            "UPDATE users SET failed_login_attempts = %s WHERE user_id = %s",
                            (attempts, user_id),
                        )
                        log_login_event(cur, user_id, identifier, "sign_in_failed", False, "Wrong password")
                        conn.commit()
                        remaining = MAX_FAILED_LOGINS - attempts
                        return jsonify({"error": f"Incorrect password. {remaining} attempt(s) remaining."}), 401

                    # Successful login
                    cur.execute(
                        """
                        UPDATE users
                        SET failed_login_attempts = 0, locked_until = NULL, last_login_at = NOW()
                        WHERE user_id = %s
                        """,
                        (user_id,),
                    )
                    log_login_event(cur, user_id, identifier, "sign_in_success", True)
                    token, expires_at = create_session(cur, user_id)
                    conn.commit()

                    safe_user = {
                        k: v
                        for k, v in user.items()
                        if k not in {"password_hash", "failed_login_attempts", "locked_until"}
                    }
                    safe_user["last_login_at"] = datetime.now(timezone.utc)
        except psycopg.Error as exc:
            return jsonify({"error": f"Database error: {exc.diag.message_primary or exc}"}), 500

        resp = make_response(
            jsonify(
                {
                    "message": f"Welcome back, {safe_user['full_name']}!",
                    "token": token,
                    "expires_at": expires_at.isoformat(),
                    "user": json_safe(serialize_row(safe_user)),
                }
            )
        )
        return attach_session_cookie(resp, token, expires_at)

    @app.post("/api/auth/signout")
    def api_signout():
        token = extract_token()
        if token:
            digest = hash_token(token)
            try:
                with get_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            UPDATE user_sessions
                            SET revoked_at = NOW()
                            WHERE token_hash = %s AND revoked_at IS NULL
                            RETURNING user_id
                            """,
                            (digest,),
                        )
                        row = cur.fetchone()
                        if row:
                            log_login_event(cur, str(row["user_id"]), "session_logout", "sign_out", True)
                        conn.commit()
            except psycopg.Error:
                pass
        resp = make_response(jsonify({"message": "Signed out successfully."}))
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.get("/api/auth/me")
    @require_auth
    def api_me():
        user_id = str(g.current_user["user_id"])
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM v_user_security_summary WHERE user_id = %s", (user_id,))
                summary = cur.fetchone()
        return jsonify({"user": json_safe(serialize_row(summary))})

    @app.put("/api/auth/profile")
    @require_auth
    def api_update_profile():
        data = request.get_json(silent=True) or {}
        full_name = (data.get("full_name") or "").strip()
        department = (data.get("department") or "").strip() or None
        if len(full_name) < 2:
            return jsonify({"error": "Full name must be at least 2 characters."}), 400
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE users
                    SET full_name = %s, department = %s
                    WHERE user_id = %s
                    RETURNING user_id, user_code, full_name, username::TEXT AS username,
                              email::TEXT AS email, role, department, last_login_at, created_at
                    """,
                    (full_name, department, str(g.current_user["user_id"])),
                )
                updated = cur.fetchone()
                conn.commit()
        return jsonify({"message": "Profile updated.", "user": json_safe(serialize_row(updated))})

    # ------------------------------------------------------------------
    # LOOKUPS
    # ------------------------------------------------------------------
    @app.get("/api/categories")
    @require_auth
    def api_categories():
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT category_id, slug, name, description, color_hex FROM password_categories ORDER BY name"
                )
                rows = cur.fetchall()
        return jsonify({"categories": json_safe(rows)})

    @app.get("/api/attack-models")
    @require_auth
    def api_attack_models():
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT attack_model_id, code, label, guesses_per_second, description, is_default FROM attack_models ORDER BY guesses_per_second"
                )
                rows = cur.fetchall()
        return jsonify({"attack_models": json_safe(rows)})

    # ------------------------------------------------------------------
    # PASSWORD VAULT (STORING & SEARCHING STORED PASSWORDS)
    # ------------------------------------------------------------------
    @app.get("/api/vault")
    @require_auth
    def api_list_vault():
        q = (request.args.get("q") or "").strip() or None
        cat_raw = request.args.get("category_id")
        category_id = int(cat_raw) if cat_raw and cat_raw.isdigit() else None
        rating = (request.args.get("rating") or "").strip() or None
        if rating not in {"weak", "medium", "strong", "very_strong"}:
            rating = None
        only_reused = request.args.get("only_reused") in {"1", "true", "yes"}
        only_fav = request.args.get("only_fav") in {"1", "true", "yes"}

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM fn_search_vault(%s, %s, %s, %s::strength_rating, %s, %s)",
                    (str(g.current_user["user_id"]), q, category_id, rating, only_reused, only_fav),
                )
                rows = cur.fetchall()
        return jsonify({"entries": json_safe(rows), "count": len(rows)})

    @app.post("/api/vault")
    @require_auth
    def api_create_vault_entry():
        data = request.get_json(silent=True) or {}
        entry_label = (data.get("entry_label") or "").strip()
        category_id = data.get("category_id")
        service_url = (data.get("service_url") or "").strip() or None
        account_identifier = (data.get("account_identifier") or "").strip() or None
        raw_password = data.get("password") or ""
        notes = (data.get("notes") or "").strip() or None
        is_favorite = bool(data.get("is_favorite", False))
        raw_tags = data.get("tags") or []
        if isinstance(raw_tags, str):
            tags = [t.strip().lower() for t in raw_tags.split(",") if t.strip()]
        else:
            tags = [str(t).strip().lower() for t in raw_tags if str(t).strip()]

        if not entry_label:
            return jsonify({"error": "Entry label / service name is required."}), 400
        if not raw_password:
            return jsonify({"error": "Password value is required."}), 400
        if service_url and not re.match(r"^https?://", service_url, re.I):
            service_url = "https://" + service_url

        metrics = analyze_password(raw_password)
        ciphertext, nonce = encrypt_secret(raw_password)
        fp = fingerprint_secret(raw_password)

        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    if not category_id:
                        cur.execute("SELECT category_id FROM password_categories WHERE slug = 'other'")
                        cat_row = cur.fetchone()
                        category_id = cat_row["category_id"] if cat_row else 1

                    cur.execute(
                        """
                        INSERT INTO stored_passwords (
                            user_id, category_id, entry_label, service_url, account_identifier,
                            password_ciphertext, password_nonce, password_fingerprint, masked_preview,
                            password_length, char_pool_size, raw_entropy_bits, effective_entropy_bits,
                            strength_score, strength_rating, has_upper, has_lower, has_digit, has_symbol,
                            pattern_free, notes, tags, is_favorite
                        )
                        VALUES (
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s
                        )
                        RETURNING vault_id
                        """,
                        (
                            str(g.current_user["user_id"]),
                            int(category_id),
                            entry_label,
                            service_url,
                            account_identifier,
                            ciphertext,
                            nonce,
                            fp,
                            metrics["masked_preview"],
                            metrics["length"],
                            metrics["pool_size"],
                            metrics["raw_entropy"],
                            metrics["effective_entropy"],
                            metrics["score"],
                            metrics["rating"],
                            metrics["checks"]["upper"],
                            metrics["checks"]["lower"],
                            metrics["checks"]["num"],
                            metrics["checks"]["sym"],
                            metrics["checks"]["pattern"],
                            notes,
                            tags,
                            is_favorite,
                        ),
                    )
                    new_id = cur.fetchone()["vault_id"]
                    cur.execute("SELECT * FROM v_vault_entries_detailed WHERE vault_id = %s", (new_id,))
                    entry = cur.fetchone()
                    conn.commit()
        except psycopg.Error as exc:
            return jsonify({"error": f"Database error: {exc.diag.message_primary or exc}"}), 400

        return jsonify({"message": "Password encrypted and saved to PostgreSQL vault.", "entry": json_safe(serialize_row(entry))}), 201

    @app.put("/api/vault/<int:vault_id>")
    @require_auth
    def api_update_vault_entry(vault_id: int):
        data = request.get_json(silent=True) or {}
        entry_label = (data.get("entry_label") or "").strip()
        category_id = data.get("category_id")
        service_url = (data.get("service_url") or "").strip() or None
        account_identifier = (data.get("account_identifier") or "").strip() or None
        raw_password = data.get("password") or ""
        notes = (data.get("notes") or "").strip() or None
        is_favorite = bool(data.get("is_favorite", False))
        raw_tags = data.get("tags")
        tags = None
        if raw_tags is not None:
            if isinstance(raw_tags, str):
                tags = [t.strip().lower() for t in raw_tags.split(",") if t.strip()]
            else:
                tags = [str(t).strip().lower() for t in raw_tags if str(t).strip()]

        if not entry_label:
            return jsonify({"error": "Entry label is required."}), 400
        if service_url and not re.match(r"^https?://", service_url, re.I):
            service_url = "https://" + service_url

        user_id = str(g.current_user["user_id"])
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT vault_id, tags FROM stored_passwords WHERE vault_id = %s AND user_id = %s AND is_archived = FALSE",
                    (vault_id, user_id),
                )
                existing = cur.fetchone()
                if not existing:
                    return jsonify({"error": "Vault entry not found."}), 404

                final_tags = tags if tags is not None else existing["tags"]
                if raw_password:
                    metrics = analyze_password(raw_password)
                    ciphertext, nonce = encrypt_secret(raw_password)
                    fp = fingerprint_secret(raw_password)
                    cur.execute(
                        """
                        UPDATE stored_passwords
                        SET category_id = %s, entry_label = %s, service_url = %s,
                            account_identifier = %s, password_ciphertext = %s, password_nonce = %s,
                            password_fingerprint = %s, masked_preview = %s, password_length = %s,
                            char_pool_size = %s, raw_entropy_bits = %s, effective_entropy_bits = %s,
                            strength_score = %s, strength_rating = %s, has_upper = %s,
                            has_lower = %s, has_digit = %s, has_symbol = %s, pattern_free = %s,
                            notes = %s, tags = %s, is_favorite = %s
                        WHERE vault_id = %s AND user_id = %s
                        """,
                        (
                            int(category_id), entry_label, service_url, account_identifier,
                            ciphertext, nonce, fp, metrics["masked_preview"], metrics["length"],
                            metrics["pool_size"], metrics["raw_entropy"], metrics["effective_entropy"],
                            metrics["score"], metrics["rating"], metrics["checks"]["upper"],
                            metrics["checks"]["lower"], metrics["checks"]["num"], metrics["checks"]["sym"],
                            metrics["checks"]["pattern"], notes, final_tags, is_favorite,
                            vault_id, user_id,
                        ),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE stored_passwords
                        SET category_id = %s, entry_label = %s, service_url = %s,
                            account_identifier = %s, notes = %s, tags = %s, is_favorite = %s
                        WHERE vault_id = %s AND user_id = %s
                        """,
                        (
                            int(category_id), entry_label, service_url, account_identifier,
                            notes, final_tags, is_favorite, vault_id, user_id,
                        ),
                    )
                cur.execute("SELECT * FROM v_vault_entries_detailed WHERE vault_id = %s", (vault_id,))
                updated = cur.fetchone()
                conn.commit()
        return jsonify({"message": "Vault entry updated.", "entry": json_safe(serialize_row(updated))})

    @app.post("/api/vault/<int:vault_id>/reveal")
    @require_auth
    def api_reveal_vault_entry(vault_id: int):
        user_id = str(g.current_user["user_id"])
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT vault_id, entry_label, password_ciphertext, password_nonce
                    FROM stored_passwords
                    WHERE vault_id = %s AND user_id = %s AND is_archived = FALSE
                    """,
                    (vault_id, user_id),
                )
                row = cur.fetchone()
                if not row:
                    return jsonify({"error": "Vault entry not found."}), 404
                plaintext = decrypt_secret(row["password_ciphertext"], row["password_nonce"])
                cur.execute(
                    "UPDATE stored_passwords SET last_viewed_at = NOW() WHERE vault_id = %s",
                    (vault_id,),
                )
                cur.execute(
                    """
                    INSERT INTO audit_log (table_name, record_id, action, actor_user_id, new_data)
                    VALUES ('stored_passwords', %s, 'VIEW_SECRET', %s, %s::JSONB)
                    """,
                    (str(vault_id), user_id, json.dumps({"entry_label": row["entry_label"]})),
                )
                conn.commit()
        return jsonify({"vault_id": vault_id, "password": plaintext})

    @app.patch("/api/vault/<int:vault_id>/favorite")
    @require_auth
    def api_toggle_favorite(vault_id: int):
        user_id = str(g.current_user["user_id"])
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE stored_passwords
                    SET is_favorite = NOT is_favorite
                    WHERE vault_id = %s AND user_id = %s AND is_archived = FALSE
                    RETURNING vault_id, is_favorite
                    """,
                    (vault_id, user_id),
                )
                row = cur.fetchone()
                if not row:
                    return jsonify({"error": "Vault entry not found."}), 404
                conn.commit()
        return jsonify({"entry": json_safe(row)})

    @app.delete("/api/vault/<int:vault_id>")
    @require_auth
    def api_delete_vault_entry(vault_id: int):
        user_id = str(g.current_user["user_id"])
        hard = request.args.get("hard") == "1"
        with get_conn() as conn:
            with conn.cursor() as cur:
                if hard:
                    cur.execute(
                        "DELETE FROM stored_passwords WHERE vault_id = %s AND user_id = %s RETURNING vault_id",
                        (vault_id, user_id),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE stored_passwords
                        SET is_archived = TRUE
                        WHERE vault_id = %s AND user_id = %s AND is_archived = FALSE
                        RETURNING vault_id
                        """,
                        (vault_id, user_id),
                    )
                if not cur.fetchone():
                    return jsonify({"error": "Vault entry not found."}), 404
                conn.commit()
        return jsonify({"message": "Vault entry removed."})

    # ------------------------------------------------------------------
    # PASSWORD ANALYSES (SEARCH HISTORY LOG)
    # ------------------------------------------------------------------
    @app.get("/api/analyses")
    @require_auth
    def api_list_analyses():
        q = (request.args.get("q") or "").strip() or None
        source = (request.args.get("source") or "").strip() or None
        rating = (request.args.get("rating") or "").strip() or None
        if rating not in {"weak", "medium", "strong", "very_strong"}:
            rating = None
        limit = min(int(request.args.get("limit", 50)), 200)

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        pa.analysis_id, pa.source_module, pa.label, pa.masked_preview,
                        pa.password_length, pa.char_pool_size, pa.raw_entropy_bits,
                        pa.effective_entropy_bits, pa.strength_score, pa.strength_rating,
                        pa.has_upper, pa.has_lower, pa.has_digit, pa.has_symbol,
                        pa.pattern_free, pa.avg_crack_seconds, pa.max_crack_seconds,
                        pa.weaknesses, pa.suggestions, pa.analyzed_at,
                        am.label AS attack_model_label
                    FROM password_analyses pa
                    LEFT JOIN attack_models am ON am.attack_model_id = pa.attack_model_id
                    WHERE pa.user_id = %s
                      AND (%s::TEXT IS NULL OR pa.source_module::TEXT = %s)
                      AND (%s::strength_rating IS NULL OR pa.strength_rating = %s::strength_rating)
                      AND (
                          %s::TEXT IS NULL
                          OR COALESCE(pa.label, '') ILIKE '%%' || %s || '%%'
                          OR pa.masked_preview ILIKE '%%' || %s || '%%'
                          OR pa.analysis_id::TEXT = %s
                          OR pa.search_tsv @@ plainto_tsquery('english', %s)
                      )
                    ORDER BY pa.analyzed_at DESC
                    LIMIT %s
                    """,
                    (
                        str(g.current_user["user_id"]),
                        source, source,
                        rating, rating,
                        q, q, q, q, q,
                        limit,
                    ),
                )
                rows = cur.fetchall()
        return jsonify({"analyses": json_safe(rows), "count": len(rows)})

    @app.post("/api/analyses")
    @require_auth
    def api_create_analysis():
        data = request.get_json(silent=True) or {}
        raw_password = data.get("password") or ""
        label = (data.get("label") or "").strip() or None
        source = (data.get("source_module") or "analyzer").strip()
        if source not in {"quick_check", "analyzer", "generator", "crack_time", "mutation_lab", "entropy", "vault_save"}:
            source = "analyzer"
        attack_rate = float(data.get("guesses_per_second") or 1e9)

        if not raw_password:
            return jsonify({"error": "Enter a password to analyze and log."}), 400

        metrics = analyze_password(raw_password, attack_rate)
        fp = fingerprint_secret(raw_password)

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT attack_model_id FROM attack_models WHERE guesses_per_second = %s LIMIT 1",
                    (int(attack_rate),),
                )
                am = cur.fetchone()
                attack_model_id = am["attack_model_id"] if am else None

                cur.execute(
                    """
                    INSERT INTO password_analyses (
                        user_id, attack_model_id, source_module, label, masked_preview,
                        password_fingerprint, password_length, char_pool_size,
                        raw_entropy_bits, effective_entropy_bits, strength_score, strength_rating,
                        has_upper, has_lower, has_digit, has_symbol, pattern_free,
                        avg_crack_seconds, max_crack_seconds, weaknesses, suggestions
                    )
                    VALUES (
                        %s, %s, %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s::JSONB, %s::JSONB
                    )
                    RETURNING analysis_id, source_module, label, masked_preview, password_length,
                              effective_entropy_bits, strength_score, strength_rating, analyzed_at
                    """,
                    (
                        str(g.current_user["user_id"]),
                        attack_model_id,
                        source,
                        label,
                        metrics["masked_preview"],
                        fp,
                        metrics["length"],
                        metrics["pool_size"],
                        metrics["raw_entropy"],
                        metrics["effective_entropy"],
                        metrics["score"],
                        metrics["rating"],
                        metrics["checks"]["upper"],
                        metrics["checks"]["lower"],
                        metrics["checks"]["num"],
                        metrics["checks"]["sym"],
                        metrics["checks"]["pattern"],
                        metrics["avg_crack_seconds"],
                        metrics["max_crack_seconds"],
                        json.dumps(metrics["weaknesses"]),
                        json.dumps(metrics["suggestions"]),
                    ),
                )
                saved = cur.fetchone()
                conn.commit()
        return jsonify({"message": "Analysis logged to PostgreSQL (password masked, never stored raw).", "analysis": json_safe(saved)}), 201

    @app.delete("/api/analyses/<int:analysis_id>")
    @require_auth
    def api_delete_analysis(analysis_id: int):
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM password_analyses WHERE analysis_id = %s AND user_id = %s RETURNING analysis_id",
                    (analysis_id, str(g.current_user["user_id"])),
                )
                if not cur.fetchone():
                    return jsonify({"error": "Analysis entry not found."}), 404
                conn.commit()
        return jsonify({"message": "Analysis removed."})

    # ------------------------------------------------------------------
    # MUTATION LAB RUNS (PARENT-CHILD TRANSACTION)
    # ------------------------------------------------------------------
    @app.post("/api/mutations")
    @require_auth
    def api_save_mutation_run():
        data = request.get_json(silent=True) or {}
        base_pw = data.get("base_password") or ""
        base_label = (data.get("base_label") or "").strip() or None
        mutations = data.get("mutations") or []
        if not base_pw or not isinstance(mutations, list) or not mutations:
            return jsonify({"error": "Base password and mutation rows are required."}), 400

        base_metrics = analyze_password(base_pw)
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO mutation_lab_runs (user_id, base_label, base_masked, base_length, base_entropy, base_rating)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING run_id, created_at
                    """,
                    (
                        str(g.current_user["user_id"]),
                        base_label,
                        base_metrics["masked_preview"],
                        base_metrics["length"],
                        base_metrics["effective_entropy"],
                        base_metrics["rating"],
                    ),
                )
                run_row = cur.fetchone()
                run_id = run_row["run_id"]

                for item in mutations[:15]:
                    m_val = str(item.get("value") or "")
                    if not m_val:
                        continue
                    m_metrics = analyze_password(m_val)
                    cur.execute(
                        """
                        INSERT INTO mutation_results (
                            run_id, strategy_name, mutated_masked, mutated_length,
                            effective_entropy, strength_score, strength_rating, security_note
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (run_id, strategy_name) DO NOTHING
                        """,
                        (
                            run_id,
                            str(item.get("name") or "Mutation")[:120],
                            mask_password(m_val),
                            m_metrics["length"],
                            m_metrics["effective_entropy"],
                            m_metrics["score"],
                            m_metrics["rating"],
                            str(item.get("note") or ""),
                        ),
                    )
                conn.commit()
        return jsonify({"message": "Mutation lab run saved to PostgreSQL.", "run_id": run_id}), 201

    @app.get("/api/mutations")
    @require_auth
    def api_list_mutations():
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT r.run_id, r.base_label, r.base_masked, r.base_length,
                           r.base_entropy, r.base_rating, r.created_at,
                           COUNT(m.result_id) AS strategy_count,
                           MAX(m.effective_entropy) AS best_entropy
                    FROM mutation_lab_runs r
                    LEFT JOIN mutation_results m ON m.run_id = r.run_id
                    WHERE r.user_id = %s
                    GROUP BY r.run_id
                    ORDER BY r.created_at DESC
                    LIMIT 20
                    """,
                    (str(g.current_user["user_id"]),),
                )
                rows = cur.fetchall()
        return jsonify({"runs": json_safe(rows)})

    # ------------------------------------------------------------------
    # ENTROPY COMPARISONS
    # ------------------------------------------------------------------
    @app.post("/api/comparisons")
    @require_auth
    def api_save_comparison():
        data = request.get_json(silent=True) or {}
        pw_a = data.get("password_a") or ""
        pw_b = data.get("password_b") or ""
        label_a = (data.get("label_a") or "Password A").strip()[:80]
        label_b = (data.get("label_b") or "Password B").strip()[:80]
        if not pw_a or not pw_b:
            return jsonify({"error": "Both Password A and Password B are required."}), 400

        ma = analyze_password(pw_a)
        mb = analyze_password(pw_b)
        winner = "A" if ma["effective_entropy"] > mb["effective_entropy"] else ("B" if mb["effective_entropy"] > ma["effective_entropy"] else "tie")

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO entropy_comparisons (
                        user_id, label_a, masked_a, length_a, pool_a, raw_entropy_a, effective_entropy_a,
                        label_b, masked_b, length_b, pool_b, raw_entropy_b, effective_entropy_b, winner
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING comparison_id, winner, entropy_diff_bits, compared_at
                    """,
                    (
                        str(g.current_user["user_id"]),
                        label_a, ma["masked_preview"], ma["length"], ma["pool_size"], ma["raw_entropy"], ma["effective_entropy"],
                        label_b, mb["masked_preview"], mb["length"], mb["pool_size"], mb["raw_entropy"], mb["effective_entropy"],
                        winner,
                    ),
                )
                saved = cur.fetchone()
                conn.commit()
        return jsonify({"message": "Comparison saved to PostgreSQL.", "comparison": json_safe(saved)}), 201

    @app.get("/api/comparisons")
    @require_auth
    def api_list_comparisons():
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT comparison_id, label_a, masked_a, effective_entropy_a,
                           label_b, masked_b, effective_entropy_b, winner,
                           entropy_diff_bits, compared_at
                    FROM entropy_comparisons
                    WHERE user_id = %s
                    ORDER BY compared_at DESC
                    LIMIT 25
                    """,
                    (str(g.current_user["user_id"]),),
                )
                rows = cur.fetchall()
        return jsonify({"comparisons": json_safe(rows)})

    # ------------------------------------------------------------------
    # USERS DIRECTORY (SEARCH BY NAME OR ID CG-xxxx)
    # ------------------------------------------------------------------
    @app.get("/api/users")
    @require_auth
    def api_search_users():
        q = (request.args.get("q") or "").strip() or None
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM fn_search_users(%s)", (q,))
                rows = cur.fetchall()
        return jsonify({"users": json_safe([serialize_row(r) for r in rows]), "count": len(rows)})

    # ------------------------------------------------------------------
    # DASHBOARD, ACTIVITY & AUDIT LOG
    # ------------------------------------------------------------------
    @app.get("/api/dashboard")
    @require_auth
    def api_dashboard():
        user_id = str(g.current_user["user_id"])
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT fn_get_user_dashboard(%s) AS data", (user_id,))
                dashboard = cur.fetchone()["data"]

                cur.execute(
                    """
                    SELECT activity_type, title, detail, status, event_time
                    FROM v_recent_activity
                    WHERE user_id = %s
                    ORDER BY event_time DESC
                    LIMIT 20
                    """,
                    (user_id,),
                )
                recent_activity = cur.fetchall()

                cur.execute(
                    """
                    SELECT current_database() AS database,
                           current_user AS db_user,
                           inet_server_addr()::TEXT AS host,
                           inet_server_port() AS port,
                           version() AS version,
                           pg_size_pretty(pg_database_size(current_database())) AS db_size
                    """
                )
                pg_info = cur.fetchone()

                cur.execute(
                    """
                    SELECT table_name,
                           (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text::int AS row_count
                    FROM information_schema.tables
                    WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
                    ORDER BY table_name
                    """
                )
                table_counts = cur.fetchall()

        return jsonify(
            {
                "dashboard": json_safe(dashboard),
                "recent_activity": json_safe(recent_activity),
                "pg_info": json_safe(pg_info),
                "table_counts": json_safe(table_counts),
            }
        )

    @app.get("/api/audit")
    @require_auth
    def api_audit_log():
        user_id = str(g.current_user["user_id"])
        is_admin = g.current_user["role"] == "admin"
        with get_conn() as conn:
            with conn.cursor() as cur:
                if is_admin:
                    cur.execute(
                        """
                        SELECT al.audit_id, al.table_name, al.record_id, al.action,
                               u.user_code, u.full_name, al.old_data, al.new_data, al.changed_at
                        FROM audit_log al
                        LEFT JOIN users u ON u.user_id = al.actor_user_id
                        ORDER BY al.changed_at DESC
                        LIMIT 40
                        """
                    )
                else:
                    cur.execute(
                        """
                        SELECT al.audit_id, al.table_name, al.record_id, al.action,
                               u.user_code, u.full_name, al.old_data, al.new_data, al.changed_at
                        FROM audit_log al
                        LEFT JOIN users u ON u.user_id = al.actor_user_id
                        WHERE al.actor_user_id = %s
                        ORDER BY al.changed_at DESC
                        LIMIT 40
                        """,
                        (user_id,),
                    )
                rows = cur.fetchall()
        return jsonify({"audit_log": json_safe(rows)})

    @app.post("/api/dashboard/refresh-mv")
    @require_auth
    def api_refresh_mv():
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("REFRESH MATERIALIZED VIEW CONCURRENTLY mv_global_strength_distribution")
                cur.execute("SELECT * FROM mv_global_strength_distribution ORDER BY source_type, strength_rating")
                rows = cur.fetchall()
                conn.commit()
        return jsonify({"message": "Materialized view refreshed.", "rows": json_safe(rows)})

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "127.0.0.1")
    print("=" * 64)
    print("  CipherGuard Password Suite — PostgreSQL 18 Web Server")
    print(f"  Sign In : http://{host}:{port}/signin.html")
    print(f"  Sign Up : http://{host}:{port}/signup.html")
    print(f"  App     : http://{host}:{port}/index.html")
    print("=" * 64)
    app.run(host=host, port=port, debug=True)
