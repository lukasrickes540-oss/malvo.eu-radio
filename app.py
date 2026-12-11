import os
import secrets
from contextlib import contextmanager
from datetime import timedelta
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit, unquote

import pymysql
import requests

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


# =========================================================
# MALVO.EU RADIO - CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.environ.get("SECRET_KEY", "00b83b33956e12e7870b28eae380bc08a76e86e879e516b41a8baf8fdb58ab70").strip()
DATABASE_URL = os.environ.get("DATABASE_URL", "mysql://ethiodeploy:ff67e773c19353c2b822522eadea2a41763b22eb6e5b8f85@cmxi3reru1v9z01o1bys9npgb-addon-mysql:3306/ethiodeploy").strip()

ADMIN_USERNAME = os.environ.get(
    "MALVO_ADMIN_USERNAME", "dj lukas"
).strip()

ADMIN_PASSWORD = os.environ.get(
    "MALVO_ADMIN_PASSWORD", "lukas2008!!!!!"
)

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY fehlt in den Env Vars.")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL fehlt. MySQL-Addon verbinden.")

if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError("Admin-Zugangsdaten fehlen in den Env Vars.")

if len(ADMIN_PASSWORD) < 14:
    raise RuntimeError(
        "MALVO_ADMIN_PASSWORD muss mindestens 14 Zeichen haben."
    )


app = Flask(__name__, static_folder=None)

app.config.update(
    SECRET_KEY=SECRET_KEY,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_NAME="malvo_radio_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get(
        "SESSION_COOKIE_SECURE", "true"
    ).lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16 * 1024,
)

password_hasher = PasswordHasher()

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
)


# =========================================================
# MYSQL DATABASE
# =========================================================

def mysql_settings():
    url = DATABASE_URL.replace(
        "mysql+pymysql://", "mysql://", 1
    )

    parsed = urlsplit(url)

    if parsed.scheme not in ("mysql", "mariadb"):
        raise RuntimeError(
            "DATABASE_URL muss eine MySQL-Verbindung sein."
        )

    if not parsed.hostname or not parsed.username:
        raise RuntimeError(
            "DATABASE_URL enthält keine gültigen Verbindungsdaten."
        )

    return {
        "host": parsed.hostname,
        "port": parsed.port or 3306,
        "user": unquote(parsed.username),
        "password": unquote(parsed.password or ""),
        "database": unquote(parsed.path.lstrip("/")),
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "connect_timeout": 10,
        "read_timeout": 15,
        "write_timeout": 15,
        "autocommit": False,
    }


@contextmanager
def db():
    conn = pymysql.connect(**mysql_settings())

    try:
        yield conn
        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def init_db():
    admin_hash = password_hasher.hash(ADMIN_PASSWORD)

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                CREATE TABLE IF NOT EXISTS moderators (
                    username VARCHAR(80) PRIMARY KEY,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP NOT NULL
                        DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)

            # Admin nur erstellen, wenn er noch nicht existiert.
            # Das Passwort wird bei Neustarts NICHT zurückgesetzt.
            cur.execute(
                """
                INSERT IGNORE INTO moderators
                    (username, password_hash)
                VALUES (%s, %s)
                """,
                (ADMIN_USERNAME, admin_hash),
            )

    app.logger.info("MALVO RADIO Datenbank ist eingerichtet.")


init_db()


# =========================================================
# CSRF SECURITY
# =========================================================

def csrf_valid():
    sent = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")

    return bool(
        sent
        and expected
        and secrets.compare_digest(sent, expected)
    )


def csrf_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):

        if not csrf_valid():
            return jsonify(
                error="CSRF-Prüfung fehlgeschlagen."
            ), 403

        return fn(*args, **kwargs)

    return wrapped


# =========================================================
# MODERATOR AUTHENTICATION
# =========================================================

def moderator_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):

        if not session.get("moderator"):
            return jsonify(
                error="Nicht angemeldet."
            ), 401

        return fn(*args, **kwargs)

    return wrapped


# =========================================================
# ADMIN AUTHENTICATION
# =========================================================

def admin_required(fn):
    @wraps(fn)
    @moderator_required
    def wrapped(*args, **kwargs):

        if session.get("moderator") != ADMIN_USERNAME:
            return jsonify(
                error="Nur der Admin darf diese Funktion nutzen."
            ), 403

        return fn(*args, **kwargs)

    return wrapped


# =========================================================
# WEBSITE
# =========================================================

@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/health")
def health():

    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()

        return jsonify(
            ok=True,
            service="MALVO Radio Backend",
            database="online",
        )

    except Exception:
        app.logger.exception("MySQL health check failed")

        return jsonify(
            ok=False,
            service="MALVO Radio Backend",
            database="offline",
        ), 503


# =========================================================
# CSRF TOKEN API
# =========================================================

@app.get("/api/auth/csrf")
def get_csrf():

    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)

    session.permanent = True

    return jsonify(
        csrf_token=session["csrf_token"]
    )


# =========================================================
# CURRENT USER API
# =========================================================

@app.get("/api/auth/me")
def who_am_i():

    username = session.get("moderator")

    return jsonify(
        authenticated=bool(username),
        username=username,
        is_admin=bool(username == ADMIN_USERNAME),
    )


# =========================================================
# LOGIN
# =========================================================

@app.post("/api/auth/login")
@limiter.limit("5 per minute")
@csrf_required
def login():

    data = request.get_json(silent=True) or {}

    username = str(
        data.get("username", "")
    ).strip()[:80]

    password = data.get("password", "")

    if (
        not username
        or not isinstance(password, str)
        or not password
        or len(password) > 1024
    ):
        return jsonify(
            error="Benutzername oder Passwort falsch."
        ), 401

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute(
                """
                SELECT password_hash
                FROM moderators
                WHERE username = %s
                """,
                (username,),
            )

            row = cur.fetchone()

    if not row:
        return jsonify(
            error="Benutzername oder Passwort falsch."
        ), 401

    try:
        password_hasher.verify(
            row["password_hash"],
            password,
        )

    except (VerifyMismatchError, VerificationError):
        return jsonify(
            error="Benutzername oder Passwort falsch."
        ), 401

    session.clear()

    session["moderator"] = username
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True

    return jsonify(
        ok=True,
        username=username,
        is_admin=(username == ADMIN_USERNAME),
        csrf_token=session["csrf_token"],
    )


# =========================================================
# LOGOUT
# =========================================================

@app.post("/api/auth/logout")
@moderator_required
@csrf_required
def logout():

    session.clear()

    return jsonify(ok=True)


# =========================================================
# ADMIN - MODERATOR LIST
# =========================================================

@app.get("/api/admin/users")
@admin_required
def admin_list_users():

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute(
                """
                SELECT username, created_at
                FROM moderators
                ORDER BY created_at DESC
                """
            )

            users = cur.fetchall()

    for user in users:
        if user["created_at"]:
            user["created_at"] = user[
                "created_at"
            ].isoformat()

    return jsonify(
        ok=True,
        users=users,
        count=len(users),
    )


# =========================================================
# ADMIN - CREATE MODERATOR
# =========================================================

@app.post("/api/admin/users")
@admin_required
@csrf_required
@limiter.limit("10 per hour")
def admin_create_user():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(
            error="Ungültiger JSON-Inhalt."
        ), 400

    username = str(
        data.get("username", "")
    ).strip()

    password = data.get("password", "")

    if not username or len(username) < 3 or len(username) > 80:
        return jsonify(
            error="Der Benutzername muss 3 bis 80 Zeichen haben."
        ), 400

    if username == ADMIN_USERNAME:
        return jsonify(
            error="Dieser Benutzername ist reserviert."
        ), 400

    if (
        not isinstance(password, str)
        or len(password) < 14
        or len(password) > 1024
    ):
        return jsonify(
            error="Das Passwort muss mindestens 14 Zeichen haben."
        ), 400

    password_hash = password_hasher.hash(password)

    try:
        with db() as conn:
            with conn.cursor() as cur:

                cur.execute(
                    """
                    INSERT INTO moderators
                        (username, password_hash)
                    VALUES (%s, %s)
                    """,
                    (username, password_hash),
                )

    except pymysql.err.IntegrityError:
        return jsonify(
            error="Dieser Benutzername existiert bereits."
        ), 409

    return jsonify(
        ok=True,
        message="Moderator wurde erstellt.",
        username=username,
    ), 201


# =========================================================
# ADMIN - DELETE MODERATOR
# =========================================================

@app.delete("/api/admin/users/<username>")
@admin_required
@csrf_required
@limiter.limit("20 per hour")
def admin_delete_user(username):

    username = str(username).strip()

    if not username:
        return jsonify(
            error="Benutzername fehlt."
        ), 400

    if username == ADMIN_USERNAME:
        return jsonify(
            error="Der Admin-Account darf nicht gelöscht werden."
        ), 403

    with db() as conn:
        with conn.cursor() as cur:

            cur.execute(
                """
                DELETE FROM moderators
                WHERE username = %s
                """,
                (username,),
            )

            deleted = cur.rowcount

    if not deleted:
        return jsonify(
            error="Moderator wurde nicht gefunden."
        ), 404

    return jsonify(
        ok=True,
        message="Moderator wurde gelöscht.",
        username=username,
    )


# =========================================================
# MALVO RADIO BOT EVENTS
# =========================================================

@app.post("/api/mod/bot/event")
@moderator_required
@csrf_required
@limiter.limit("30 per minute")
def relay_bot_event():

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify(
            error="Ungültiger JSON-Inhalt."
        ), 400

    allowed_events = {
        "malvo.radio.ping",
        "malvo.radio.onair",
        "malvo.radio.wish",
        "malvo.radio.track",
        "malvo.radio.sync",
    }

    event = payload.get("event")

    if event not in allowed_events:
        return jsonify(
            error="Dieses Event ist nicht erlaubt."
        ), 400

    webhook_url = os.environ.get(
        "MALVO_BOT_WEBHOOK_URL", ""
    ).strip()

    bot_token = os.environ.get(
        "MALVO_BOT_TOKEN", ""
    ).strip()

    if not webhook_url or not bot_token:
        return jsonify(
            error="Bot-Webhook ist noch nicht konfiguriert."
        ), 503

    if (
        os.environ.get("APP_ENV") == "production"
        and not webhook_url.startswith("https://")
    ):
        return jsonify(
            error="In Produktion ist ausschließlich HTTPS erlaubt."
        ), 500

    try:
        response = requests.post(
            webhook_url,
            json=payload,
            headers={
                "Authorization": f"Bearer {bot_token}",
                "Content-Type": "application/json",
            },
            timeout=(3.05, 8),
        )

        response.raise_for_status()

    except requests.RequestException:
        app.logger.warning(
            "Bot-Webhook nicht erreichbar: %s",
            event,
        )

        return jsonify(
            error="Der konfigurierte Bot-Webhook ist nicht erreichbar."
        ), 502

    return jsonify(
        ok=True,
        forwarded_event=event,
    )


# =========================================================
# SECURITY HEADERS
# =========================================================

@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    if os.environ.get("APP_ENV") == "production":
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )

    return response


# =========================================================
# START
# =========================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
