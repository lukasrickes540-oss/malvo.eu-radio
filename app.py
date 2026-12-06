import os
import secrets
import sqlite3
from datetime import timedelta
from functools import wraps
from pathlib import Path

import requests
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_session import Session

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", ""),
    SESSION_TYPE="filesystem",
    SESSION_FILE_DIR=os.environ.get("SESSION_FILE_DIR", str(BASE_DIR / "instance" / "sessions")),
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_USE_SIGNER=True,
    SESSION_COOKIE_NAME="malvo_radio_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16 * 1024,
    DATABASE=os.environ.get("DATABASE_PATH", str(BASE_DIR / "instance" / "malvo.sqlite3")),
)
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY fehlt. Bitte zuerst .env anhand .env.example anlegen.")

Path(app.config["SESSION_FILE_DIR"]).mkdir(parents=True, exist_ok=True)
Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
Session(app)
limiter = Limiter(get_remote_address, app=app, default_limits=[])
password_hasher = PasswordHasher()  # Argon2id mit sicheren Bibliotheks-Defaults


def db():
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS moderators (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")


init_db()


def csrf_valid():
    sent = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    return bool(sent and expected and secrets.compare_digest(sent, expected))


def csrf_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not csrf_valid():
            return jsonify(error="CSRF-Prüfung fehlgeschlagen."), 403
        return fn(*args, **kwargs)
    return wrapped


def moderator_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        username = session.get("moderator")
        if not username:
            return jsonify(error="Nicht angemeldet."), 401
        return fn(*args, **kwargs)
    return wrapped


@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/health")
def health():
    return jsonify(ok=True, service="MALVO Radio Backend")


@app.get("/api/auth/csrf")
def get_csrf():
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(csrf_token=session["csrf_token"])


@app.get("/api/auth/me")
def who_am_i():
    username = session.get("moderator")
    return jsonify(authenticated=bool(username), username=username)


@app.post("/api/auth/login")
@limiter.limit("5 per minute")
@csrf_required
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()[:80]
    password = data.get("password", "")
    if not username or not isinstance(password, str) or not password or len(password) > 1024:
        return jsonify(error="Benutzername oder Passwort falsch."), 401

    with db() as conn:
        row = conn.execute("SELECT password_hash FROM moderators WHERE username = ?", (username,)).fetchone()
    if not row:
        # Vergleichsarbeit auch bei unbekanntem Benutzer durchführen.
        try:
            password_hasher.verify(password_hasher.hash("dummy-password"), password)
        except Exception:
            pass
        return jsonify(error="Benutzername oder Passwort falsch."), 401

    try:
        password_hasher.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError):
        return jsonify(error="Benutzername oder Passwort falsch."), 401

    session.clear()  # verhindert Session-Fixation
    session["moderator"] = username
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(ok=True, username=username, csrf_token=session["csrf_token"])


@app.post("/api/auth/logout")
@csrf_required
def logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/mod/bot/event")
@moderator_required
@csrf_required
@limiter.limit("30 per minute")
def relay_bot_event():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="Ungültiger JSON-Inhalt."), 400

    allowed_events = {
        "malvo.radio.ping",
        "malvo.radio.onair",
        "malvo.radio.wish",
        "malvo.radio.track",
        "malvo.radio.sync",
    }
    event = payload.get("event")
    if event not in allowed_events:
        return jsonify(error="Dieses Event ist nicht erlaubt."), 400

    webhook_url = os.environ.get("MALVO_BOT_WEBHOOK_URL", "").strip()
    bot_token = os.environ.get("MALVO_BOT_TOKEN", "").strip()
    if not webhook_url or not bot_token:
        return jsonify(error="Bot-Webhook ist auf dem Server noch nicht konfiguriert."), 503
    if not webhook_url.startswith("https://") and os.environ.get("APP_ENV") == "production":
        return jsonify(error="In Produktion ist ausschließlich HTTPS für den Bot-Webhook erlaubt."), 500

    try:
        response = requests.post(
            webhook_url,
            json=payload,
            headers={"Authorization": f"Bearer {bot_token}", "Content-Type": "application/json"},
            timeout=(3.05, 8),
        )
        response.raise_for_status()
    except requests.RequestException:
        app.logger.warning("Bot-Webhook konnte nicht erreicht werden (Event: %s)", event)
        return jsonify(error="Der konfigurierte Bot-Webhook ist nicht erreichbar."), 502

    return jsonify(ok=True, forwarded_event=event)


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if os.environ.get("APP_ENV") == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.cli.command("create-admin")
def create_admin():
    """Create or replace a moderator login. Password is entered interactively."""
    import getpass
    username = input("Moderator-Benutzername: ").strip()
    password = getpass.getpass("Neues Passwort (mindestens 14 Zeichen): ")
    confirm = getpass.getpass("Passwort wiederholen: ")
    if not username or len(username) > 80:
        raise SystemExit("Ungültiger Benutzername.")
    if len(password) < 14 or password != confirm:
        raise SystemExit("Passwort zu kurz oder Eingaben stimmen nicht überein.")
    hashed = password_hasher.hash(password)
    with db() as conn:
        conn.execute(
            "INSERT INTO moderators(username, password_hash) VALUES(?, ?) "
            "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
            (username, hashed),
        )
    print(f"Moderator '{username}' wurde gespeichert.")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
