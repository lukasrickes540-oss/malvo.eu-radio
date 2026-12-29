import io
from concurrent.futures import ThreadPoolExecutor, as_completed
import base64
import json
import os
import re
import secrets
import hashlib
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from html import escape as html_escape
from html.parser import HTMLParser
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit, unquote
from zipfile import ZipFile, ZIP_DEFLATED

import pymysql
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from dotenv import load_dotenv
from flask import (
    Flask, jsonify, request, send_from_directory, session,
    send_file, Response
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


# =========================================================
# MALVO.EU RADIO - CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# Keine produktiven Geheimnisse als Code-Standardwerte hinterlegen.
SECRET_KEY = os.environ.get("SECRET_KEY", "d3eb1d7d5e26b69d9d2abd132d4dd462e8e0c18e8846f748c011fdba78294096").strip()
DATABASE_URL = os.environ.get("DATABASE_URL", "mysql://u_cmxi42fk61vct01o1nekvn0c7:505af7ad59e41bf1da589a4defd5079f94081531c87dac30@ethiodeploy-shared-mysql:3306/a_cmxi42fk61vct01o1nekvn0c7").strip()
ADMIN_USERNAME = os.environ.get("MALVO_ADMIN_USERNAME", "dj lukas").strip()
ADMIN_PASSWORD = os.environ.get("MALVO_ADMIN_PASSWORD", "lukas2008!!!!!").strip()
RADIO_BOT_API_KEY = os.environ.get("RADIO_BOT_API_KEY", "d3eb1d7d5e26b69d9d2abd132d4dd462e8e0c18e8846f748c011fdba78294096").strip()
APP_ENV = os.environ.get("APP_ENV", "production").strip().lower()
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true").strip().lower() == "true"

# Team-Portal: mehrere Zugangscodes (Komma-getrennt oder Label:Code)
# Beispiel: TEAM_ACCESS_CODES=studio:Geheim123,gast:GastCode99
TEAM_ACCESS_CODES_RAW = os.environ.get("TEAM_ACCESS_CODES", "").strip()
TEAM_SESSION_HOURS = max(1, min(168, int(os.environ.get("TEAM_SESSION_HOURS", "12") or "12")))


if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY fehlt in den EthioDeploy Env Vars.")
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY muss mindestens 32 Zeichen haben.")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL fehlt. MySQL-Addon verbinden.")
if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError("MALVO_ADMIN_USERNAME oder MALVO_ADMIN_PASSWORD fehlt.")
if len(ADMIN_PASSWORD) < 14:
    raise RuntimeError("MALVO_ADMIN_PASSWORD muss mindestens 14 Zeichen haben.")
if APP_ENV == "production" and not SESSION_COOKIE_SECURE:
    raise RuntimeError("SESSION_COOKIE_SECURE muss in production auf true stehen.")

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_NAME="malvo_radio_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=SESSION_COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

password_hasher = PasswordHasher()
limiter = Limiter(get_remote_address, app=app, default_limits=[])


# =========================================================
# MYSQL
# =========================================================

def mysql_settings():
    url = DATABASE_URL.replace("mysql+pymysql://", "mysql://", 1)
    parsed = urlsplit(url)
    if parsed.scheme not in ("mysql", "mariadb"):
        raise RuntimeError("DATABASE_URL muss eine MySQL-Verbindung sein.")
    if not parsed.hostname or not parsed.username or not parsed.path.strip("/"):
        raise RuntimeError("DATABASE_URL enthält keine vollständigen Verbindungsdaten.")
    return {
        "host": parsed.hostname,
        "port": parsed.port or 3306,
        "user": unquote(parsed.username),
        "password": unquote(parsed.password or ""),
        "database": unquote(parsed.path.lstrip("/")),
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "connect_timeout": 10,
        "read_timeout": 20,
        "write_timeout": 20,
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


def table_columns(cur, table):
    cur.execute(f"SHOW COLUMNS FROM `{table}`")
    return {row["Field"] for row in cur.fetchall()}


def ensure_column(cur, table, column, definition):
    if column not in table_columns(cur, table):
        cur.execute(f"ALTER TABLE `{table}` ADD COLUMN `{column}` {definition}")


def now_iso(value=None):
    if value is None:
        value = datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc).isoformat()
    return str(value)


def audit(actor, action, details=""):
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO audit_logs (actor, action, details, ip_address) VALUES (%s,%s,%s,%s)",
                    (str(actor or "system")[:80], action[:100], str(details)[:1000],
                     request.headers.get("X-Forwarded-For", request.remote_addr or "")[:100])
                )
    except Exception:
        app.logger.exception("Audit-Log konnte nicht geschrieben werden.")


def init_db():
    admin_hash = password_hasher.hash(ADMIN_PASSWORD)
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS moderators (
                    username VARCHAR(80) PRIMARY KEY,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            ensure_column(cur, "moderators", "role", "VARCHAR(20) NOT NULL DEFAULT 'moderator'")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS radio_settings (
                    setting_key VARCHAR(80) PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS site_settings (
                    setting_key VARCHAR(80) PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS support_tickets (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    subject VARCHAR(180) NOT NULL,
                    message TEXT NOT NULL,
                    created_by VARCHAR(80) NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'open',
                    priority VARCHAR(20) NOT NULL DEFAULT 'normal',
                    category VARCHAR(30) NOT NULL DEFAULT 'support',
                    assigned_to VARCHAR(80) NULL,
                    staff_reply TEXT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP,
                    INDEX idx_ticket_status (status),
                    INDEX idx_ticket_created (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            ensure_column(cur, "support_tickets", "category", "VARCHAR(30) NOT NULL DEFAULT 'support'")
            ensure_column(cur, "support_tickets", "assigned_to", "VARCHAR(80) NULL")
            ensure_column(cur, "support_tickets", "dj_account_id", "BIGINT NULL")
            cur.execute("UPDATE support_tickets SET category='dj_application', status='pending' WHERE subject LIKE 'DJ-Bewerbung:%' AND category='support'")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS radio_wishes (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    song_title VARCHAR(180) NOT NULL,
                    artist VARCHAR(180) NOT NULL DEFAULT '',
                    requester VARCHAR(100) NOT NULL DEFAULT 'Anonym',
                    message VARCHAR(500) NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'new',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_wish_status (status),
                    INDEX idx_wish_created (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    label VARCHAR(100) NOT NULL,
                    token_hash CHAR(64) NOT NULL UNIQUE,
                    token_prefix VARCHAR(16) NOT NULL,
                    created_by VARCHAR(80) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    revoked_at TIMESTAMP NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    actor VARCHAR(80) NOT NULL,
                    action VARCHAR(100) NOT NULL,
                    details VARCHAR(1000) NULL,
                    ip_address VARCHAR(100) NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_audit_created (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS dj_accounts (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(80) NOT NULL UNIQUE,
                    display_name VARCHAR(120) NOT NULL,
                    full_name VARCHAR(160) NOT NULL DEFAULT '',
                    email VARCHAR(190) NOT NULL DEFAULT '',
                    music_style VARCHAR(160) NOT NULL DEFAULT '',
                    show_day VARCHAR(40) NOT NULL DEFAULT '',
                    show_time VARCHAR(80) NOT NULL DEFAULT '',
                    password_hash VARCHAR(255) NOT NULL,
                    active TINYINT(1) NOT NULL DEFAULT 1,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    INDEX idx_dj_active (active)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            ensure_column(cur, "dj_accounts", "bio", "TEXT NULL")
            ensure_column(cur, "dj_accounts", "profile_image", "MEDIUMBLOB NULL")
            ensure_column(cur, "dj_accounts", "profile_image_mime", "VARCHAR(40) NULL")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS team_access_codes (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    label VARCHAR(80) NOT NULL DEFAULT '',
                    code_hash VARCHAR(255) NOT NULL,
                    issued_to VARCHAR(120) NOT NULL DEFAULT '',
                    role VARCHAR(40) NOT NULL DEFAULT 'Teammitglied',
                    active TINYINT(1) NOT NULL DEFAULT 1,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_used_at TIMESTAMP NULL,
                    INDEX idx_team_code_active (active)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS team_chat_messages (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    peer_id VARCHAR(64) NOT NULL,
                    display_name VARCHAR(120) NOT NULL,
                    message VARCHAR(1000) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_team_chat_created (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS team_voice_channels (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    name VARCHAR(80) NOT NULL,
                    locked TINYINT(1) NOT NULL DEFAULT 0,
                    created_by VARCHAR(120) NOT NULL DEFAULT '',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            ensure_column(cur, "team_voice_channels", "allowed_roles", "TEXT NULL")
            cur.execute("UPDATE team_voice_channels SET allowed_roles=%s WHERE allowed_roles IS NULL OR allowed_roles=''",
                        (json.dumps(["Moderator", "DJ", "Teammitglied"]),))
            cur.execute("INSERT IGNORE INTO team_voice_channels (id,name,locked,created_by,allowed_roles) VALUES (1,'Team-Lounge',0,'System',%s)",
                        (json.dumps(["Moderator", "DJ", "Teammitglied"]),))
            cur.execute("""
                CREATE TABLE IF NOT EXISTS team_voice_peers (
                    peer_id VARCHAR(64) PRIMARY KEY,
                    display_name VARCHAR(120) NOT NULL,
                    channel_id BIGINT NOT NULL DEFAULT 1,
                    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_team_voice_seen (last_seen),
                    INDEX idx_team_voice_channel (channel_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            ensure_column(cur, "team_voice_peers", "channel_id", "BIGINT NOT NULL DEFAULT 1")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS team_voice_signals (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    from_peer VARCHAR(64) NOT NULL,
                    to_peer VARCHAR(64) NOT NULL,
                    channel_id BIGINT NOT NULL DEFAULT 1,
                    kind VARCHAR(20) NOT NULL,
                    payload LONGTEXT NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_team_signal_recipient (to_peer,id),
                    INDEX idx_team_signal_created (created_at),
                    INDEX idx_team_signal_channel (channel_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            ensure_column(cur, "team_voice_signals", "channel_id", "BIGINT NOT NULL DEFAULT 1")
            ensure_column(cur, "team_access_codes", "issued_to", "VARCHAR(120) NOT NULL DEFAULT ''")
            ensure_column(cur, "team_access_codes", "role", "VARCHAR(40) NOT NULL DEFAULT 'Teammitglied'")
            cur.execute("""CREATE TABLE IF NOT EXISTS team_online_peers (peer_id VARCHAR(64) PRIMARY KEY, display_name VARCHAR(120) NOT NULL, role VARCHAR(40) NOT NULL DEFAULT 'Teammitglied', last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, INDEX idx_team_online_seen (last_seen)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")

            ensure_column(cur, "team_chat_messages", "is_pinned", "TINYINT(1) NOT NULL DEFAULT 0")
            ensure_column(cur, "team_chat_messages", "recipient_peer", "VARCHAR(64) NULL")
            cur.execute("""CREATE TABLE IF NOT EXISTS team_chat_reactions (
                id BIGINT AUTO_INCREMENT PRIMARY KEY, message_id BIGINT NOT NULL,
                peer_id VARCHAR(64) NOT NULL, reaction VARCHAR(16) NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uq_team_reaction (message_id,peer_id,reaction),
                INDEX idx_team_reaction_message (message_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
            cur.execute("""CREATE TABLE IF NOT EXISTS team_shifts (
                id BIGINT AUTO_INCREMENT PRIMARY KEY, title VARCHAR(180) NOT NULL,
                assigned_to VARCHAR(120) NOT NULL, starts_at DATETIME NOT NULL,
                ends_at DATETIME NOT NULL, notes VARCHAR(1000) NULL,
                created_by VARCHAR(120) NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_team_shift_start (starts_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
            cur.execute("""CREATE TABLE IF NOT EXISTS team_polls (
                id BIGINT AUTO_INCREMENT PRIMARY KEY, question VARCHAR(240) NOT NULL,
                options_json TEXT NOT NULL, created_by VARCHAR(120) NOT NULL,
                closes_at DATETIME NULL, active TINYINT(1) NOT NULL DEFAULT 1,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_team_poll_active (active)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
            cur.execute("""CREATE TABLE IF NOT EXISTS team_poll_votes (
                id BIGINT AUTO_INCREMENT PRIMARY KEY, poll_id BIGINT NOT NULL,
                peer_id VARCHAR(64) NOT NULL, option_index INT NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uq_team_poll_vote (poll_id,peer_id),
                INDEX idx_team_poll_votes (poll_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
            cur.execute("""CREATE TABLE IF NOT EXISTS team_warnings (
                id BIGINT AUTO_INCREMENT PRIMARY KEY, member_label VARCHAR(120) NOT NULL,
                reason VARCHAR(1000) NOT NULL, issued_by VARCHAR(120) NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_team_warning_created (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
            # Codes aus Env übernehmen (nur wenn noch keine existieren)
            cur.execute("SELECT COUNT(*) AS n FROM team_access_codes")
            if cur.fetchone()["n"] == 0 and TEAM_ACCESS_CODES_RAW:
                for part in TEAM_ACCESS_CODES_RAW.split(","):
                    part = part.strip()
                    if not part:
                        continue
                    if ":" in part:
                        label, code = part.split(":", 1)
                    else:
                        label, code = "Team", part
                    label = label.strip()[:80] or "Team"
                    code = code.strip()
                    if len(code) < 6:
                        continue
                    cur.execute(
                        "INSERT INTO team_access_codes (label, code_hash, active) VALUES (%s,%s,1)",
                        (label, password_hasher.hash(code))
                    )

            cur.execute("""
                CREATE TABLE IF NOT EXISTS dj_schedule (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    dj_id BIGINT NOT NULL,
                    title VARCHAR(180) NOT NULL,
                    description TEXT NULL,
                    starts_at DATETIME NOT NULL,
                    ends_at DATETIME NOT NULL,
                    created_by VARCHAR(80) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_schedule_start (starts_at),
                    INDEX idx_schedule_dj (dj_id),
                    CONSTRAINT fk_schedule_dj FOREIGN KEY (dj_id)
                        REFERENCES dj_accounts(id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute(
                "INSERT IGNORE INTO moderators (username,password_hash,`role`) VALUES (%s,%s,'admin')",
                (ADMIN_USERNAME, admin_hash)
            )
            # Bestehender Admin wird bei jedem Start als Admin markiert,
            # sein Passwort-Hash wird dabei ausdrücklich NICHT überschrieben.
            cur.execute("UPDATE moderators SET `role`='admin' WHERE username=%s", (ADMIN_USERNAME,))

            cur.execute("""
                CREATE TABLE IF NOT EXISTS radio_live_status (
                    id TINYINT PRIMARY KEY,
                    is_live TINYINT(1) NOT NULL DEFAULT 0,
                    dj_id BIGINT NULL,
                    title VARCHAR(180) NOT NULL DEFAULT '',
                    started_at DATETIME NULL,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP,
                    CONSTRAINT fk_radio_live_dj FOREIGN KEY (dj_id)
                        REFERENCES dj_accounts(id) ON DELETE SET NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("INSERT IGNORE INTO radio_live_status (id,is_live,title) VALUES (1,0,'')")

            defaults = {
                "radio_name": "MALVO.EU RADIO",
                "stream_url": "https://stream.laut.fm/vexorahost",
                "radio_description": "Dein Sound. Dein Moment!",
            }
            for key, value in defaults.items():
                cur.execute(
                    "INSERT IGNORE INTO radio_settings (setting_key,setting_value) VALUES (%s,%s)",
                    (key, value)
                )
            site_defaults = {
                "maintenance_mode": "false",
                "maintenance_message": "Wir sind bald wieder für dich da.",
                "announcement": "",
                "wishlist_private": "true",
                "wishlist_enabled": "true",
            }
            for key, value in site_defaults.items():
                cur.execute(
                    "INSERT IGNORE INTO site_settings (setting_key,setting_value) VALUES (%s,%s)",
                    (key, value)
                )
    app.logger.info("MALVO RADIO Datenbank ist eingerichtet.")


init_db()


# =========================================================
# HELPERS / AUTH / CSRF
# =========================================================

def setting_get(table, key, default=""):
    if table not in ("radio_settings", "site_settings"):
        raise ValueError("Ungültige Settings-Tabelle")
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT setting_value FROM {table} WHERE setting_key=%s", (key,))
            row = cur.fetchone()
    return row["setting_value"] if row else default


def setting_set(table, key, value):
    if table not in ("radio_settings", "site_settings"):
        raise ValueError("Ungültige Settings-Tabelle")
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""INSERT INTO {table} (setting_key,setting_value) VALUES (%s,%s)
                    ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)""",
                (key, str(value))
            )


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
        try:
            with db() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT username FROM moderators WHERE username=%s", (username,))
                    account = cur.fetchone()
        except Exception:
            app.logger.exception("Moderator-Sitzung konnte nicht geprüft werden.")
            return jsonify(error="Anmeldung kann momentan nicht geprüft werden."), 503
        if not account:
            session.clear()
            return jsonify(error="Dein Konto ist nicht mehr aktiv. Bitte erneut anmelden."), 401
        return fn(*args, **kwargs)
    return wrapped


def admin_required(fn):
    @wraps(fn)
    @moderator_required
    def wrapped(*args, **kwargs):
        if session.get("moderator") != ADMIN_USERNAME:
            return jsonify(error="Nur der Admin darf diese Funktion nutzen."), 403
        return fn(*args, **kwargs)
    return wrapped


def current_user():
    return session.get("moderator")


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


# =========================================================
# EMBEDDED ADMIN DASHBOARD
# =========================================================

ADMIN_HTML = r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MALVO.EU RADIO – Admin</title>
<style>
:root{color-scheme:dark;--bg:#080b16;--panel:#11182b;--line:#283653;--text:#f4f7ff;--muted:#a8b4cf;--accent:#8175ff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,#20204a,#090b16 48%);color:var(--text);font:15px Arial,sans-serif}
header{padding:22px 5%;border-bottom:1px solid var(--line);background:rgba(8,11,22,.86);backdrop-filter:blur(16px);display:flex;justify-content:space-between;align-items:center;gap:12px;position:sticky;top:0;z-index:5}
h1{font-size:21px;margin:0}small,.muted{color:var(--muted)}main{max-width:1200px;margin:25px auto;padding:0 18px}
nav{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}.tab,button{background:#242b48;color:white;border:1px solid #3b4569;border-radius:9px;padding:10px 14px;cursor:pointer}
.tab.active,button.primary{background:var(--accent);border-color:var(--accent)}button.danger{background:#6e263b}
.panel{background:linear-gradient(145deg,rgba(20,29,51,.96),rgba(14,19,35,.96));border:1px solid var(--line);border-radius:16px;padding:19px;margin:12px 0;box-shadow:0 12px 32px rgba(0,0,0,.16)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.stat{font-size:26px;font-weight:bold;margin-top:8px}
input,textarea,select{width:100%;padding:11px;margin:6px 0 12px;border-radius:8px;border:1px solid var(--line);background:#090e20;color:white}
textarea{min-height:100px}label{display:block;color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}
.hidden{display:none}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row>*{flex:1}
#notice{padding:10px;border-radius:8px;margin:10px 0;background:#202b43;display:none}
#dashboard .grid>.panel{position:relative;overflow:hidden;min-height:112px;background:linear-gradient(135deg,#171f35,#101626)!important}
#dashboard .stat{font-size:32px;color:#22e3ff;letter-spacing:-1px}
#dashboard .dash-welcome{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;padding:22px;border:1px solid #26334e;border-radius:18px;background:linear-gradient(110deg,#17223a,#15172d 65%,#211735);margin-bottom:14px}
#dashboard .dash-welcome h2{margin:0 0 5px;font-size:22px}
#dashboard .dash-welcome p{margin:0;color:#9aa3c7}
#dashboard .dash-actions{display:flex;gap:8px;flex-wrap:wrap}
#dashboard .dash-actions button{padding:9px 12px}
@media(max-width:600px){header{align-items:flex-start;flex-direction:column}td,th{padding:7px;font-size:13px}}
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&display=swap');
:root{--bg:#0b0d14;--panel:#141826;--line:#262c44;--text:#e8eaf6;--muted:#9aa3c7;--accent:#22e3ff}
body{background:#0b0d14!important;font-family:'Space Grotesk',system-ui,sans-serif!important;color:var(--text)}
header{background:rgba(11,13,20,.9)!important;border-bottom:1px solid var(--line)!important}
h1{letter-spacing:.3px}
.panel{background:#141826!important;border:1px solid #262c44!important;border-radius:20px!important;box-shadow:none!important}
.item,#notice{background:#0b0d14!important;border:1px solid #262c44}
input,textarea,select{background:#0b0d14!important;border:1px solid #3a4262!important;border-radius:12px!important;color:#e8eaf6!important;font-family:inherit}
input:focus,textarea:focus,select:focus{outline:2px solid #22e3ff;outline-offset:1px}
button,.tab{font-family:inherit;background:#1b2036;border:1px solid #3a4262;border-radius:12px;color:#e8eaf6}
button:hover,.tab:hover{border-color:#22e3ff}
.tab.active,button.primary{background:#22e3ff!important;border-color:#22e3ff!important;color:#0b0d14!important;font-weight:700}
#login button,#portal .panel button:not(.danger){background:#22e3ff;border-color:#22e3ff;color:#0b0d14;font-weight:700}
button.danger{background:#ff4fd8!important;border-color:#ff4fd8!important;color:#0b0d14!important}
th{color:#9aa3c7;font-weight:500;letter-spacing:.5px}

#login.admin-login{max-width:430px;margin:7vh auto 30px;padding:30px 28px;background:linear-gradient(155deg,#171d32,#111624)!important;border:1px solid #2a3554!important;border-radius:22px!important;box-shadow:0 22px 65px rgba(0,0,0,.38),0 0 35px rgba(34,227,255,.07)!important}
.admin-login-logo{display:grid;place-items:center;margin:0 auto 18px;width:68px;height:68px;border-radius:20px;background:linear-gradient(135deg,#22e3ff,#ff4fd8);box-shadow:0 0 34px rgba(34,227,255,.25);font-size:30px}
.admin-login-heading{text-align:center;margin-bottom:26px}
.admin-login-heading h2{margin:0 0 7px;font-size:25px;letter-spacing:-.5px}
.admin-login-heading p{margin:0;color:#9aa3c7;font-size:13px;line-height:1.5}
.admin-login label{margin:0 0 7px;font-size:12px;letter-spacing:.5px;text-transform:uppercase}
.admin-login input{padding:14px 15px;margin:0 0 17px;border-radius:12px!important}
.admin-login-submit{width:100%;padding:14px!important;margin-top:3px;justify-content:center;box-shadow:0 7px 22px rgba(34,227,255,.18)}
.admin-login-foot{text-align:center;color:#7883a5;font-size:11px;margin-top:20px}
@media(max-width:520px){#login.admin-login{margin:5vh 0 24px;padding:25px 20px}}

/* MALVO motion system */
.malvo-particles{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:0;opacity:.24;mix-blend-mode:screen}
.malvo-loader,.malvo-transition{position:fixed;inset:0;z-index:99999;display:grid;place-items:center;background:rgba(5,7,18,.97);backdrop-filter:blur(14px);transition:opacity .28s ease,visibility .28s ease}
.malvo-loader.is-hidden,.malvo-transition.is-hidden{opacity:0;visibility:hidden;pointer-events:none}
.malvo-loader-inner{text-align:center;color:#eef2ff;font:700 13px Arial,sans-serif;letter-spacing:.2em}
.malvo-loader-mark{width:62px;height:62px;margin:0 auto 18px;border:3px solid rgba(89,210,255,.18);border-top-color:#45d7ff;border-right-color:#a18bff;border-radius:50%;box-shadow:0 0 24px rgba(69,215,255,.28);animation:malvo-spin .9s linear infinite}
.malvo-loader-name{font-size:clamp(16px,3vw,22px);letter-spacing:.12em;text-shadow:0 0 18px rgba(82,205,255,.55)}
.malvo-loader-sub{margin-top:8px;color:#9daaca;font-size:10px;letter-spacing:.25em}
@keyframes malvo-spin{to{transform:rotate(360deg)}}
@keyframes malvo-glow-pulse{0%,100%{box-shadow:0 0 0 rgba(68,207,255,0)}50%{box-shadow:0 0 24px rgba(68,207,255,.2)}}
@keyframes malvo-eq{0%,100%{transform:scaleY(.22)}50%{transform:scaleY(1)}}
@keyframes malvo-wave{0%,100%{transform:scaleY(.18);opacity:.55}50%{transform:scaleY(1);opacity:1}}
button,a,.btn,.tab,.primary{transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease,filter .2s ease}
button:hover,a:hover,.btn:hover,.tab:hover,.primary:hover{filter:brightness(1.13);text-shadow:0 0 10px rgba(88,207,255,.22)}
button:hover,.btn:hover,.tab:hover,.primary:hover{transform:translateY(-2px);box-shadow:0 8px 26px rgba(66,179,255,.16),0 0 0 1px rgba(139,117,255,.18)}
a:hover{color:#8ce8ff}
.panel,.card,.player,.application,.wish,.official-server,.team-card,.channel-card{animation:malvo-glow-pulse 7s ease-in-out infinite}
.malvo-equalizer{height:24px;display:flex;align-items:center;justify-content:center;gap:4px;margin:10px 0 2px;color:#63dcff}
.malvo-equalizer span{display:block;width:4px;height:100%;border-radius:8px;background:linear-gradient(180deg,#b79aff,#55dcff);transform:scaleY(.2);animation:malvo-eq .8s ease-in-out infinite;animation-play-state:paused;box-shadow:0 0 9px rgba(75,210,255,.5)}
.malvo-equalizer span:nth-child(3n){animation-duration:.58s}.malvo-equalizer span:nth-child(3n+1){animation-duration:1.02s}.malvo-equalizer span:nth-child(4n){animation-delay:-.4s}
.player.is-playing .malvo-equalizer span{animation-play-state:running}
.malvo-waveform{height:26px;display:flex;align-items:center;justify-content:center;gap:3px;margin:7px auto 0;max-width:210px;opacity:.7}
.malvo-waveform i{display:block;width:3px;height:100%;border-radius:6px;background:linear-gradient(180deg,#ae8cff,#4fdcff);transform:scaleY(.18);animation:malvo-wave .9s ease-in-out infinite;animation-play-state:paused}
.is-playing .malvo-waveform i{animation-play-state:running}
.malvo-waveform i:nth-child(4n){animation-delay:-.45s}.malvo-waveform i:nth-child(3n){animation-duration:.65s}
@media(hover:none){button:hover,a:hover,.btn:hover,.tab:hover,.primary:hover{transform:none;box-shadow:none}}
@media(prefers-reduced-motion:reduce){.malvo-particles{display:none}*,*::before,*::after{scroll-behavior:auto!important;animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}.malvo-loader,.malvo-transition{transition:none!important}}


/* MALVO.EU RADIO — Cyberpunk Admin v3 */
:root{color-scheme:dark;--bg:#070b18;--panel:#0d1528;--line:#1d3152;--text:#f4f7ff;--muted:#91a4c7;--cyan:#16cfff;--purple:#a855f7;--pink:#ed4bd2;--green:#22e6a2}
html,body{min-height:100%;background:radial-gradient(ellipse at 75% -10%,#1d1b50 0%,#080d1b 48%,#060914 100%)!important;color:var(--text)}
body:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;background:linear-gradient(115deg,transparent 58%,rgba(22,207,255,.035),transparent 72%),radial-gradient(circle at 8% 85%,rgba(168,85,247,.08),transparent 28%)}
header{height:68px;padding:12px 26px!important;background:rgba(5,9,20,.88)!important;border-bottom:1px solid #1b3155!important;box-shadow:0 8px 35px #0005;z-index:20}
header h1{font-size:18px!important;letter-spacing:.7px!important;text-shadow:0 0 18px #16cfff66}
header small{font-size:11px;letter-spacing:1.5px;text-transform:uppercase}
header button{background:linear-gradient(110deg,#202c50,#171c39)!important;border-color:#354b79!important}
main{max-width:none!important;margin:0!important;padding:24px 28px 50px!important;position:relative;z-index:1}
#notice{grid-column:1/-1;background:#111f38!important;border:1px solid #28517a!important;color:#d9f5ff}
#app{display:grid;grid-template-columns:224px minmax(0,1fr);gap:24px;align-items:start}
#app nav{grid-column:1;grid-row:1;position:sticky;top:88px;display:flex;flex-direction:column;gap:7px;padding:15px 12px;border:1px solid #1b3155;border-radius:20px;background:linear-gradient(180deg,#0d1730ed,#090f20ed);box-shadow:0 18px 50px #0005}
#app nav:before{content:"MALVO.EU  /  CONTROL";padding:7px 10px 13px;color:#7e91b8;font-size:10px;font-weight:700;letter-spacing:1.8px}
#app .tab{width:100%;text-align:left;padding:12px 13px;border:1px solid transparent;background:transparent!important;color:#aab8d5!important;border-radius:11px;font-size:13px;font-weight:600;transition:.2s}
#app .tab:hover{background:#152341!important;border-color:#27476e!important;color:white!important;transform:translateX(2px);box-shadow:0 0 18px #16cfff16}
#app .tab.active{background:linear-gradient(100deg,#173b68,#28205a)!important;border-color:#287dc0!important;color:#fff!important;box-shadow:inset 3px 0 #16cfff,0 0 22px #168cff22}
#app>.page{grid-column:2;grid-row:1;min-width:0}
#dashboard .dash-welcome{position:relative;overflow:hidden;padding:26px 28px!important;border-radius:20px!important;border:1px solid #31527c!important;background:linear-gradient(112deg,#11284a 0%,#171b43 58%,#30174b 100%)!important;box-shadow:0 16px 45px #0005;margin:0 0 18px!important}
#dashboard .dash-welcome:after{content:"♫";position:absolute;right:5%;top:-40px;font-size:190px;font-weight:700;color:#fff;opacity:.035;transform:rotate(-12deg)}
#dashboard .dash-welcome h2{font-size:clamp(21px,2.4vw,30px)!important;letter-spacing:-.7px;margin-bottom:8px!important}
#dashboard .dash-welcome p{font-size:13px!important;color:#b5c8e8!important}
#dashboard .dash-actions{position:relative;z-index:1}
#dashboard .dash-actions button{background:#101b34!important;border-color:#45618b!important;font-size:12px}
#dashboard .grid{grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:13px!important}
#dashboard .grid>.panel{min-height:126px!important;margin:0!important;padding:18px!important;border-radius:17px!important;background:linear-gradient(145deg,#101d35,#0b1224)!important;border:1px solid #23466c!important;box-shadow:0 12px 30px #0003!important;color:#a9bad8;font-size:12px;font-weight:600;letter-spacing:.2px}
#dashboard .grid>.panel:nth-child(2){border-color:#563b8b!important}
#dashboard .grid>.panel:nth-child(3){border-color:#1d6687!important}
#dashboard .grid>.panel:nth-child(4){border-color:#793c79!important}
#dashboard .grid>.panel:nth-child(5),#dashboard .grid>.panel:nth-child(6),#dashboard .grid>.panel:nth-child(7){min-height:105px!important}
#dashboard .stat{font-size:35px!important;font-weight:700;color:#21d4ff!important;text-shadow:0 0 20px #16cfff44;margin-top:12px!important}
#dashboard .grid>.panel:nth-child(2) .stat{color:#bd8cff!important;text-shadow:0 0 20px #a855f744}
#dashboard .grid>.panel:nth-child(4) .stat{color:#ff77db!important}
#dashboard .grid>.panel:nth-child(5) .stat,#dashboard .grid>.panel:nth-child(6) .stat,#dashboard .grid>.panel:nth-child(7) .stat{font-size:28px!important}
#statsUpdated{font-size:11px;margin:12px 2px 18px;color:#7f91b2!important}
#dashboard>.panel{border:1px solid #213b60!important;background:linear-gradient(145deg,#0d172b,#0a1020)!important;border-radius:18px!important;margin-top:16px!important}
#dashboard>.panel h3{margin-top:0;font-size:16px}
#activity{line-height:1.9}
.panel{border-radius:17px!important;border:1px solid #203957!important;background:linear-gradient(145deg,#0f192d,#0a1121)!important;box-shadow:0 12px 32px #0003!important}
input,textarea,select{background:#080f20!important;border:1px solid #294366!important;color:#f4f7ff!important}
input:focus,textarea:focus,select:focus{outline:2px solid #16cfff!important;box-shadow:0 0 18px #16cfff22}
button,.tab{border-radius:10px!important}
button.primary,.tab.active{background:linear-gradient(105deg,#087eb7,#6c39bc)!important;border:1px solid #4e9de2!important;color:white!important}
button.danger{background:linear-gradient(105deg,#8b285e,#572044)!important;border:1px solid #b84785!important;color:#fff!important}
table tr:hover td{background:#13213a}
#login.admin-login{background:linear-gradient(150deg,#111e36,#0a1121)!important;border-color:#31517c!important}
.admin-login-logo{background:linear-gradient(135deg,#12cfff,#8d45ec)!important}
@media(max-width:1050px){#dashboard .grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}}
@media(max-width:760px){main{padding:16px 12px 35px!important}#app{grid-template-columns:1fr;gap:14px}#app nav{grid-column:1;grid-row:auto;position:static;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));padding:10px;gap:5px}#app nav:before{grid-column:1/-1}#app .tab{text-align:center;padding:10px 6px;font-size:11px}#app>.page{grid-column:1;grid-row:2}#dashboard .dash-welcome{padding:20px!important}#dashboard .grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}}
@media(max-width:390px){#dashboard .grid{grid-template-columns:1fr!important}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}}
#app.hidden{display:none!important}
#app>.page.hidden{display:none!important}
#app>.page:not(.hidden){display:block}


/* MALVO MOTION SYSTEM – Neon Blau/Lila, dezent und performant */
:root{--malvo-cyan:#22d3ff;--malvo-violet:#9b5cff;--malvo-glow:rgba(34,211,255,.16)}
@keyframes malvoAmbient{0%,100%{opacity:.48;transform:translate3d(0,0,0) scale(1);background-position:0 0,0 0,0 0,0 0}50%{opacity:.82;transform:translate3d(1%,-.7%,0) scale(1.045);background-position:2% 1%,-2% 2%,90px 55px,-75px 65px}}
@keyframes malvoRise{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:translateY(0)}}
@keyframes malvoPulse{0%,100%{box-shadow:0 0 0 rgba(34,211,255,0)}50%{box-shadow:0 0 22px rgba(34,211,255,.18),0 0 34px rgba(155,92,255,.12)}}
@keyframes malvoBorder{0%,100%{border-color:rgba(34,211,255,.18)}50%{border-color:rgba(155,92,255,.5)}}
body{isolation:isolate}
body:before{content:"";position:fixed;inset:-18%;z-index:-1;pointer-events:none;background:radial-gradient(ellipse at 12% 18%,rgba(34,211,255,.16),transparent 38%),radial-gradient(ellipse at 88% 78%,rgba(155,92,255,.17),transparent 40%),radial-gradient(circle,rgba(125,211,252,.22) 1px,transparent 1.8px),radial-gradient(circle,rgba(167,139,250,.18) 1px,transparent 1.8px);background-size:100% 100%,100% 100%,180px 180px,260px 260px;background-position:0 0,0 0,0 0,0 0;animation:malvoAmbient 22s ease-in-out infinite;will-change:transform,opacity,background-position}
.panel,.card,.tool-panel,.hero,.malvo-onair,.player,.wish,.day,.tr{transition:transform .28s ease,border-color .28s ease,box-shadow .28s ease}
.panel:hover,.card:hover,.tool-panel:hover,.player:hover,.wish:hover,.day:hover,.tr:hover{transform:translateY(-3px);border-color:rgba(34,211,255,.42);box-shadow:0 12px 34px rgba(0,0,0,.2),0 0 24px rgba(34,211,255,.08)}
button,.btn,.primary{transition:transform .22s ease,box-shadow .22s ease,filter .22s ease}
button:hover,.btn:hover,.primary:hover{transform:translateY(-2px);filter:brightness(1.08);box-shadow:0 0 20px rgba(34,211,255,.2),0 0 28px rgba(155,92,255,.12)}
.admin-login,#login,.login-card{animation:malvoRise .65s cubic-bezier(.2,.8,.2,1) both}
.dash-welcome,.portal-head,.hero{animation:malvoRise .7s ease both}
.grid>.panel:nth-child(1),.info-grid>.card:nth-child(1){animation:malvoRise .55s .04s both}
.grid>.panel:nth-child(2),.info-grid>.card:nth-child(2){animation:malvoRise .55s .1s both}
.grid>.panel:nth-child(3),.info-grid>.card:nth-child(3){animation:malvoRise .55s .16s both}
.grid>.panel:nth-child(4),.info-grid>.card:nth-child(4){animation:malvoRise .55s .22s both}
@media(hover:none){.panel:hover,.card:hover,.tool-panel:hover,.player:hover,.wish:hover,.day:hover,.tr:hover,button:hover,.btn:hover,.primary:hover{transform:none;box-shadow:none;filter:none}}
@media(prefers-reduced-motion:reduce){body:before{animation:none!important}.panel,.card,.tool-panel,.hero,.malvo-onair,.player,.wish,.day,.tr,button,.btn,.primary,.admin-login,#login,.login-card,.dash-welcome,.portal-head,.grid>.panel,.info-grid>.card{animation:none!important;transition:none!important;transform:none!important}}

</style></style></head><body>
<header><div><h1>📻 MALVO.EU RADIO – Admin-Zentrale</h1><small>Geschützter Verwaltungsbereich</small></div><button onclick="logout()">Abmelden</button></header>
<main><div id="notice"></div>
<section id="login" class="panel admin-login">
<div class="admin-login-logo"><span>📻</span></div>
<div class="admin-login-heading"><h2>Willkommen zurück!</h2><p>Melde dich bei deiner MALVO.EU RADIO-Zentrale an.</p></div>
<form onsubmit="event.preventDefault();login()">
<label for="username">Benutzername</label><input id="username" name="username" autocomplete="username" placeholder="Dein Benutzername" required>
<label for="password">Passwort</label><input id="password" name="password" type="password" autocomplete="current-password" placeholder="Dein Passwort" required>
<button class="primary admin-login-submit" type="submit">🔐 Sicher anmelden</button>
</form>
<div class="admin-login-foot">MALVO.EU RADIO · Geschützter Admin-Bereich</div>
</section>
<section id="app" class="hidden">
<nav>
<button class="tab active" data-tab="dashboard">Übersicht</button><button class="tab" data-tab="users">Benutzer</button>
<button class="tab" data-tab="radio">Radio</button><button class="tab" data-tab="djs">DJs</button><button class="tab" data-tab="schedule">Sendeplan</button><button class="tab" data-tab="wishes">Musikwünsche</button><button class="tab" data-tab="tickets">Support</button><button class="tab" data-tab="applications">DJ-Bewerbungen</button>
<button class="tab" data-tab="website">Website</button><button class="tab" data-tab="api">API</button><button class="tab" data-tab="teamcodes">Team-Zugang</button>
<button class="tab" data-tab="security">Sicherheit</button><button class="tab" data-tab="backup">Backups</button>
</nav>
<div id="dashboard" class="page">
<div class="dash-welcome"><div><h2>Admin-Dashboard</h2><p>Willkommen zurück in deiner MALVO.EU RADIO Kontrollzentrale.</p></div><div class="dash-actions"><button onclick="stats()">↻ Aktualisieren</button><button onclick="document.querySelector('[data-tab=\'djs\']').click()">🎧 DJs verwalten</button><button onclick="document.querySelector('[data-tab=\'schedule\']').click()">▦ Sendeplan</button></div></div>
<div class="grid">
<div class="panel">♛ Admin-Konten<div class="stat" id="sUsers">–</div></div>
<div class="panel">🎧 Aktive DJs<div class="stat" id="sDjs">–</div></div>
<div class="panel">♫ Neue Musikwünsche<div class="stat" id="sWishes">–</div></div>
<div class="panel">♡ Offene Support-Tickets<div class="stat" id="sTickets">–</div></div>
<div class="panel">✦ DJ-Bewerbungen<div class="stat" id="sApplications">–</div></div>
<div class="panel">◉ Team online<div class="stat" id="sOnlineTeam">–</div></div>
<div class="panel">● DJs gerade LIVE<div class="stat" id="sLiveShows">–</div></div>
<div class="panel">🎧 Radio-Hörer<div class="stat" id="sListeners">–</div><small>laut.fm · aktuell</small></div>
</div>
<p class="muted" id="statsUpdated">Statistiken werden geladen …</p>
<div class="panel"><h3>⚡ Schnellzugriff</h3><div class="dash-actions"><button onclick="document.querySelector('[data-tab=\'radio\']').click()">📻 Radio-Einstellungen</button><button onclick="document.querySelector('[data-tab=\'wishes\']').click()">♫ Musikwünsche</button><button onclick="document.querySelector('[data-tab=\'tickets\']').click()">▣ Support-Tickets</button><button onclick="document.querySelector('[data-tab=\'applications\']').click()">✦ DJ-Bewerbungen</button><button onclick="document.querySelector('[data-tab=\'website\']').click()">⌘ Website</button><button onclick="document.querySelector('[data-tab=\'backup\']').click()">⬇ Backup erstellen</button></div></div>
<div class="panel"><h3>◷ Letzte Aktivitäten</h3><div id="activity" class="muted">Lade …</div></div>
<div class="panel"><h3>🛡️ Systemstatus</h3><p class="muted">Automatische Prüfung alle 30 Sekunden.</p><div id="systemStatus" class="muted">System wird geprüft …</div></div>
</div>
<div id="users" class="page hidden"><div class="panel"><h2>Benutzerverwaltung</h2><div class="row"><div><label>Benutzername</label><input id="newUser"></div><div><label>Passwort (mind. 14 Zeichen)</label><input id="newPass" type="password"></div></div><button class="primary" onclick="createUser()">Moderator erstellen</button><div id="userList"></div></div></div>
<div id="djs" class="page hidden">
<div class="panel"><h2>🎧 DJ-Verwaltung</h2><p class="muted">DJ-Konten erstellen. Die Zugangsdaten und persönlichen Sendeinformationen kannst du anschließend als Nachricht kopieren.</p>
<div class="row"><div><label>Login-Benutzername</label><input id="djUsername" autocomplete="off"></div><div><label>Startpasswort (mind. 14 Zeichen)</label><input id="djPassword" type="password" autocomplete="new-password"></div></div>
<div class="row"><div><label>DJ-Name</label><input id="djDisplayName"></div><div><label>Vor- und Nachname</label><input id="djFullName"></div></div>
<div class="row"><div><label>E-Mail (optional)</label><input id="djEmail" type="email"></div><div><label>Musikrichtung</label><input id="djStyle" placeholder="z. B. EDM, Charts"></div></div>
<div class="row"><div><label>Sendetag</label><input id="djDay" placeholder="z. B. Freitag"></div><div><label>Sendezeit</label><input id="djTime" placeholder="z. B. 19:00–21:00 Uhr"></div></div>
<button class="primary" onclick="createDJ()">DJ-Konto erstellen</button> <button onclick="createAdminDJ()">⭐ Extra-DJ-Konto für Admin erstellen</button><div id="djMessage" class="panel hidden"></div></div>
<div class="panel"><h3>Alle DJs</h3><div id="djList">Lade DJs …</div></div></div>
<div id="schedule" class="page hidden"><div class="panel"><h2>📅 Sendeplan verwalten</h2><label>DJ</label><select id="scheduleDj"></select><label>Sendung</label><input id="scheduleTitle" maxlength="180" placeholder="z. B. MALVO Nightmix"><label>Beginn</label><input id="scheduleStart" type="datetime-local"><label>Ende</label><input id="scheduleEnd" type="datetime-local"><label>Beschreibung</label><textarea id="scheduleDescription" maxlength="2000"></textarea><button class="primary" onclick="createSchedule()">Sendetermin eintragen</button></div><div class="panel"><h3>Geplante Sendungen</h3><div id="scheduleList">Lade Sendeplan …</div></div></div>
<div id="radio" class="page hidden"><div class="panel"><h2>Radio-Verwaltung</h2><div class="panel"><h2>▶️ Laut.fm-Player</h2><p class="muted">Radio-Stream direkt im Admin-Bereich hören.</p><audio id="adminLautAudio" preload="none" src="https://stream.laut.fm/vexorahost"></audio><button class="primary" id="adminLautButton" onclick="toggleAdminLautPlayer()">▶ Abspielen</button><span class="muted" id="adminLautState">Bereit</span></div><label>Sendername</label><input id="radioName"><label>Stream-URL</label><input id="streamUrl"><label>Beschreibung</label><input id="radioDesc"><button class="primary" onclick="saveRadio()">Speichern</button><p class="muted" id="radioStatus"></p></div></div>
<div id="wishes" class="page hidden">
<div class="panel"><h2>🎵 Hörerwünsche</h2><p class="muted">Alle eingegangenen Wünsche ansehen, als erledigt markieren oder löschen.</p><div id="wishList">Lade Wünsche …</div></div>
</div>
<div id="tickets" class="page hidden"><div class="panel"><div class="row" style="align-items:center;justify-content:space-between"><h2>Support-System</h2><button class="danger" onclick="deleteAllTickets()">Alle Support-Tickets löschen</button></div><p class="muted">Tickets priorisieren, zuweisen, beantworten, schließen oder löschen.</p><div id="ticketList"></div></div></div>
<div id="applications" class="page hidden"><div class="panel"><h2>🎧 DJ-Bewerbungen</h2><p class="muted">Bewerbungen von der Website prüfen und den Bearbeitungsstatus setzen.</p><div class="row" style="align-items:center;gap:12px;margin:16px 0"><strong id="applicationGateLabel">Bewerbungsformular wird geladen …</strong><button class="primary" id="applicationGateButton" onclick="toggleApplications()" disabled>Bewerbungen …</button></div><p class="muted">Wenn geschlossen, können Besucher keine neuen Bewerbungen absenden. Vorhandene Bewerbungen bleiben erhalten.</p><div id="applicationList">Lade Bewerbungen …</div></div></div>
<div id="website" class="page hidden"><div class="panel"><h2>Website-Verwaltung</h2><label>Wartungsmodus</label><select id="maintenance"><option value="false">Aus</option><option value="true">Ein</option></select><label>Wartungstext</label><input id="maintenanceMessage"><label>Ankündigung</label><textarea id="announcement"></textarea><button class="primary" onclick="saveWebsite()">Einstellungen speichern</button></div></div>
<div id="api" class="page hidden"><div class="panel"><h2>API-Verwaltung</h2><label>Name des API-Schlüssels</label><input id="apiLabel"><button class="primary" onclick="createKey()">API-Schlüssel erstellen</button><p id="newToken"></p><div id="keyList"></div></div></div>
<div id="teamcodes" class="page hidden"><div class="panel"><h2>🔐 Team-Zugang verwalten</h2><p class="muted">Diese Codes schützen ausschließlich die Team-Seite unter /team. Sie ändern nichts am DJ-Portal oder Admin-Login.</p><div class="row"><div><label>Name / Person</label><input id="teamCodeLabel" maxlength="80" placeholder="z. B. Team Lukas"></div><div><label>Zugangscode (mind. 6 Zeichen)</label><input id="teamCodeValue" type="password" minlength="6" autocomplete="new-password" placeholder="Neuen Code eingeben"></div><div><label>Team-Rolle</label><select id="teamCodeRole"><option>Teammitglied</option><option>DJ</option><option>Moderator</option><option>Admin</option><option>Owner</option></select></div></div><button class="primary" onclick="createTeamCode()">Team-Code erstellen</button><p class="muted">Der Code wird sicher gehasht gespeichert und kann später nicht erneut angezeigt werden. Teile ihn direkt nach dem Erstellen mit der Person.</p></div><div class="panel"><h3>Vorhandene Team-Codes</h3><div id="teamCodeList">Lade Codes …</div></div></div>
<div id="security" class="page hidden">
<div class="panel"><h2>Sicherheit</h2><p class="muted">Passwörter werden mit Argon2 gehasht. Sitzungen sind HTTP-only und CSRF-geschützt.</p>
<h3>Eigenes Admin-Passwort ändern</h3><label for="oldAdminPassword">Aktuelles Passwort</label><input id="oldAdminPassword" type="password" autocomplete="current-password">
<label for="newAdminPassword">Neues Passwort (mindestens 14 Zeichen)</label><input id="newAdminPassword" type="password" autocomplete="new-password">
<button class="primary" onclick="changeAdminPassword()">Passwort sicher ändern</button>
</div>
<div class="panel"><h3>Aktivitätsprotokoll</h3><div id="auditList"></div></div></div>
<div id="backup" class="page hidden"><div class="panel"><h2>🗄️ Backup-Center</h2><p class="muted">Exportiert Radio-, DJ-, Bewerbungs-, Support- und Team-Daten. Profilbilder werden im JSON-Backup Base64-kodiert. Das Backup wird direkt heruntergeladen und nicht dauerhaft auf dem Server gespeichert.</p><button class="primary" onclick="backup()">⬇ Vollständiges Backup herunterladen</button><p id="backupStatus" class="muted"></p><small>Backups können vertrauliche Daten enthalten. Bitte sicher aufbewahren. Eine automatische Wiederherstellung ist derzeit nicht aktiviert.</small></div></div>
</section></main>
<script>
let csrf='';
async function api(url,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json','X-CSRF-Token':csrf};let r=await fetch(url,opts);let d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Fehler '+r.status);return d}
function note(t){let n=document.getElementById('notice');n.textContent=t;n.style.display='block';setTimeout(()=>n.style.display='none',5000)}
async function token(){let r=await fetch('/api/auth/csrf');let d=await r.json();csrf=d.csrf_token}
async function login(){try{await token();let d=await api('/api/auth/login',{method:'POST',body:JSON.stringify({username:username.value,password:password.value,})});csrf=d.csrf_token;password.value='';showApp()}catch(e){note(e.message)}}
async function logout(){try{await api('/api/auth/logout',{method:'POST',body:'{}'})}catch(e){}location.reload()}
function showApp(){document.getElementById('login').classList.add('hidden');document.getElementById('app').classList.remove('hidden');loadAll()}
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));b.classList.add('active');document.querySelectorAll('.page').forEach(x=>x.classList.add('hidden'));document.getElementById(b.dataset.tab).classList.remove('hidden')});
async function loadAll(){await Promise.allSettled([stats(),systemStatus(),users(),radio(),djs(),schedule(),wishes(),tickets(),applications(),website(),keys(),teamCodes(),audit()]);if(!window.malvoStatsTimer)window.malvoStatsTimer=setInterval(()=>{stats().catch(()=>{});systemStatus().catch(()=>{})},30000)}
async function systemStatus(){const box=document.getElementById('systemStatus');if(!box)return;try{const d=await api('/api/admin/system-status');const row=(name,ok,detail)=>'<div class="status-row"><strong>'+esc(name)+'</strong><span>'+(ok?'🟢 Online':'🔴 Prüfen')+'</span><small>'+esc(detail||'')+'</small></div>';const bot=d.bot||{};const botDetail=bot.configured?(bot.gateway_connected?'Discord verbunden':'Heartbeat: '+(bot.last_seen_at||'noch keiner')+' · '+(bot.radio_count||0)+' Radio(s)'):'RADIO_BOT_API_KEY in den Env Vars fehlt';box.innerHTML=[row('Webserver',d.backend,'Flask-Anwendung'),row('MySQL-Datenbank',d.database,d.database?'Verbindung erfolgreich':'Datenbank nicht erreichbar'),row('laut.fm-Schnittstelle',d.lautfm,d.lautfm?'Hörerzahlen abrufbar':'Schnittstelle momentan nicht erreichbar'),row('Radio-Bot',bot.online,botDetail)].join('');}catch(e){box.textContent='Systemstatus konnte nicht geladen werden: '+e.message}}
async function stats(){let d=await api('/api/admin/stats');sUsers.textContent=d.users;sDjs.textContent=d.active_djs;sWishes.textContent=d.new_wishes;sTickets.textContent=d.open_tickets;sApplications.textContent=d.pending_applications;sOnlineTeam.textContent=d.online_team;sLiveShows.textContent=d.live_shows;sListeners.textContent=d.listeners_available?d.listeners:'–';statsUpdated.textContent='Zuletzt aktualisiert: '+new Date(d.refreshed_at||Date.now()).toLocaleString('de-DE')+' · Aktualisierung alle 30 Sekunden';activity.innerHTML=(d.recent||[]).map(x=>`<p>${esc(x.created_at)} – ${esc(x.actor)}: ${esc(x.action)}</p>`).join('')||'Keine Aktivitäten'}
async function users(){let d=await api('/api/admin/users');userList.innerHTML='<table><tr><th>Name</th><th>Rolle</th><th>Erstellt</th><th></th></tr>'+d.users.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td>${u.created_at||''}</td><td>${u.protected?'Geschütztes Hauptkonto':'<button class="danger" onclick=\'delUser('+JSON.stringify(u.username)+')\'>Löschen</button>'}</td></tr>`).join('')+'</table>'}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function createUser(){try{await api('/api/admin/users',{method:'POST',body:JSON.stringify({username:newUser.value,password:newPass.value})});newUser.value='';newPass.value='';await users();note('Moderator erstellt')}catch(e){note(e.message)}}
async function delUser(u){if(!confirm('Benutzer '+u+' löschen?'))return;try{await api('/api/admin/users/'+encodeURIComponent(u),{method:'DELETE'});await users()}catch(e){note(e.message)}}
async function djs(){let d=await api('/api/admin/djs');scheduleDj.innerHTML=d.djs.filter(x=>x.active).map(x=>'<option value="'+x.id+'">'+esc(x.display_name)+'</option>').join('')||'<option value="">Erst DJ-Konto erstellen</option>';djList.innerHTML='<table><tr><th>Bild</th><th>DJ</th><th>Login</th><th>Sendung</th><th>Status</th><th>Aktion</th></tr>'+d.djs.map(x=>`<tr><td>${x.avatar_url?'<img src="'+esc(x.avatar_url)+'" alt="" style="width:38px;height:38px;object-fit:cover;border-radius:50%">':'🎧'}</td><td>${esc(x.display_name)}</td><td>${esc(x.username)}</td><td>${esc(x.show_day)} ${esc(x.show_time)}</td><td>${x.active?'Aktiv':'Deaktiviert'}</td><td><button onclick="toggleDJ(${x.id},${x.active?0:1})">${x.active?'Deaktivieren':'Aktivieren'}</button> <button class="danger" onclick="deleteDJ(${x.id})">Löschen</button></td></tr>`).join('')+'</table>'||'Noch keine DJs angelegt.'}
async function createAdminDJ(){if(!confirm('Ein zusätzliches DJ-Konto für den Admin erstellen?'))return;try{let d=await api('/api/admin/djs/admin-account',{method:'POST',body:JSON.stringify({})});let msg='⭐ MALVO Admin-DJ-Zugang\n\nLogin: '+d.username+'\nStartpasswort: '+d.password+'\nDJ-Portal: /dj\n\nBitte das Passwort sicher speichern und nach dem ersten Login ändern.';djMessage.textContent=msg;djMessage.classList.remove('hidden');await navigator.clipboard.writeText(msg).catch(()=>{});await djs();note('Admin-DJ-Konto erstellt. Zugangsdaten werden einmalig angezeigt.')}catch(e){note(e.message)}}
async function createDJ(){try{let data={username:djUsername.value, password:djPassword.value, display_name:djDisplayName.value, full_name:djFullName.value, email:djEmail.value, music_style:djStyle.value, show_day:djDay.value, show_time:djTime.value};let d=await api('/api/admin/djs',{method:'POST',body:JSON.stringify(data)});let msg=`🎧 Willkommen bei MALVO.EU RADIO!\n\nDein DJ-Zugang:\nLogin: ${data.username}\nStartpasswort: ${data.password}\nDJ-Portal: https://malvo-eu-radio.ethiodeploy.app/dj\n\nDJ-Name: ${data.display_name}\nSendetag: ${data.show_day||'Noch offen'}\nSendezeit: ${data.show_time||'Noch offen'}\nMusikrichtung: ${data.music_style||'Noch offen'}\n\nBitte melde dich an und ändere dein Startpasswort nach dem ersten Login.\n\nMALVO.EU RADIO – DEIN SOUND. DEIN MOMENT!`;djMessage.textContent=msg;djMessage.classList.remove('hidden');await navigator.clipboard.writeText(msg).catch(()=>{});djPassword.value='';await djs();note('DJ-Konto erstellt. Nachricht wurde zum Kopieren bereitgestellt.')}catch(e){note(e.message)}}
async function toggleDJ(id,active){try{await api('/api/admin/djs/'+id,{method:'PATCH',body:JSON.stringify({active:!!active})});await djs()}catch(e){note(e.message)}}
async function deleteDJ(id){if(!confirm('DJ-Konto wirklich löschen?'))return;try{await api('/api/admin/djs/'+id,{method:'DELETE'});await djs()}catch(e){note(e.message)}}
async function radio(){let d=await api('/api/admin/radio');radioName.value=d.radio_name;streamUrl.value=d.stream_url;radioDesc.value=d.radio_description;radioStatus.textContent='Radio-Einstellungen aus der Datenbank geladen.'}
async function saveRadio(){try{await api('/api/admin/radio',{method:'POST',body:JSON.stringify({radio_name:radioName.value,stream_url:streamUrl.value,radio_description:radioDesc.value})});note('Radio-Einstellungen gespeichert')}catch(e){note(e.message)}}
async function schedule(){let d=await api('/api/admin/schedule');scheduleList.innerHTML=d.items.map(x=>'<div class="panel"><b>'+esc(x.title)+'</b> · '+esc(x.dj_name)+'<p>'+esc(x.starts_at)+' – '+esc(x.ends_at)+'</p><p>'+esc(x.description||'')+'</p><button class="danger" onclick="deleteSchedule('+x.id+')">Termin löschen</button></div>').join('')||'Noch keine Sendungen geplant.'}
async function createSchedule(){try{if(!scheduleDj.value)throw Error('Bitte zuerst einen aktiven DJ anlegen.');await api('/api/admin/schedule',{method:'POST',body:JSON.stringify({dj_id:Number(scheduleDj.value),title:scheduleTitle.value,starts_at:scheduleStart.value,ends_at:scheduleEnd.value,description:scheduleDescription.value})});scheduleTitle.value='';scheduleDescription.value='';await schedule();note('Sendetermin gespeichert.')}catch(e){note(e.message)}}
async function deleteSchedule(id){if(!confirm('Sendetermin löschen?'))return;try{await api('/api/admin/schedule/'+id,{method:'DELETE'});await schedule()}catch(e){note(e.message)}}
async function wishes(){let d=await api('/api/admin/wishes');wishList.innerHTML=d.wishes.map(w=>`<div class="panel"><b>#${w.id} – ${esc(w.song_title)}</b><p>${esc(w.artist||'Interpret unbekannt')} · Wunsch von ${esc(w.requester)}</p><p>${esc(w.message||'')}</p><small>${w.created_at} · Status: ${esc(w.status)}</small><p><button onclick="updateWish(${w.id},'done')">Erledigt</button> <button onclick="updateWish(${w.id},'new')">Wieder öffnen</button> <button class="danger" onclick="deleteWish(${w.id})">Löschen</button></p></div>`).join('')||'Noch keine Hörerwünsche eingegangen.'}
async function updateWish(id,status){try{await api('/api/admin/wishes/'+id,{method:'PATCH',body:JSON.stringify({status})});await wishes()}catch(e){note(e.message)}}
async function deleteWish(id){if(!confirm('Diesen Wunsch wirklich löschen?'))return;try{await api('/api/admin/wishes/'+id,{method:'DELETE'});await wishes()}catch(e){note(e.message)}}
async function tickets(){
 let d=await api('/api/admin/tickets');
 ticketList.innerHTML=d.tickets.map(function(t){
  return '<div class="panel"><b>#'+t.id+' – '+esc(t.subject)+'</b><p>'+esc(t.message)+'</p><small>'+esc(t.created_by)+' · '+esc(t.created_at)+' · '+esc(t.status)+'</small>'+
  '<label>Priorität</label><select id="priority'+t.id+'"><option value="low" '+(t.priority==='low'?'selected':'')+'>Niedrig</option><option value="normal" '+(!t.priority||t.priority==='normal'?'selected':'')+'>Normal</option><option value="high" '+(t.priority==='high'?'selected':'')+'>Hoch</option><option value="urgent" '+(t.priority==='urgent'?'selected':'')+'>Dringend</option></select>'+
  '<label>Zuständig</label><input id="assignee'+t.id+'" maxlength="80" value="'+esc(t.assigned_to||'')+'" placeholder="Teammitglied">'+
  '<label>Antwort / interne Notiz</label><textarea id="reply'+t.id+'" placeholder="Antwort / Notiz">'+esc(t.staff_reply||'')+'</textarea>'+
  '<label>Status</label><select id="status'+t.id+'"><option value="open" '+(t.status==='open'?'selected':'')+'>Offen</option><option value="in_progress" '+(t.status==='in_progress'?'selected':'')+'>In Bearbeitung</option><option value="closed" '+(t.status==='closed'?'selected':'')+'>Geschlossen</option></select>'+
  '<button onclick="updateTicket('+t.id+')">Speichern</button> <button class="danger" onclick="deleteTicket('+t.id+')">Ticket löschen</button></div>';
 }).join('')||'Keine offenen Support-Tickets.';
}
async function toggleAdminLautPlayer(){const audio=document.getElementById('adminLautAudio'),button=document.getElementById('adminLautButton'),state=document.getElementById('adminLautState');if(!audio||!button)return;if(audio.paused){button.disabled=true;state.textContent='Verbinde …';try{await audio.play();button.textContent='Ⅱ Pausieren';state.textContent='Stream läuft'}catch(e){state.textContent='Stream konnte nicht gestartet werden';note('Laut.fm-Stream konnte nicht gestartet werden.')}finally{button.disabled=false}}else{audio.pause();button.textContent='▶ Abspielen';state.textContent='Pausiert'}}
async function applications(){
 let gate=await api('/api/admin/applications/settings');
 window.djApplicationsEnabled=gate.enabled;
 applicationGateLabel.textContent=gate.enabled?'Bewerbungen sind geöffnet':'Bewerbungen sind geschlossen';
 applicationGateButton.textContent=gate.enabled?'Bewerbungen schließen':'Bewerbungen öffnen';
 applicationGateButton.disabled=false;
 let d=await api('/api/admin/applications');
 applicationList.innerHTML=d.applications.map(function(a){
  return '<div class="panel"><b>#'+a.id+' – '+esc(a.subject)+'</b><p style="white-space:pre-wrap">'+esc(a.message)+'</p><small>'+esc(a.created_by)+' · '+esc(a.created_at)+'</small>'+
  '<label>Bewerbungsstatus</label><select id="applicationStatus'+a.id+'"><option value="pending" '+(a.status==='pending'?'selected':'')+'>Neu</option><option value="reviewing" '+(a.status==='reviewing'?'selected':'')+'>Wird geprüft</option><option value="accepted" '+(a.status==='accepted'?'selected':'')+'>Angenommen</option><option value="rejected" '+(a.status==='rejected'?'selected':'')+'>Abgelehnt</option></select> '+
  '<button onclick="updateApplication('+a.id+')">Status speichern</button> <button class="danger" onclick="deleteTicket('+a.id+')">Bewerbung löschen</button></div>';
 }).join('')||'Noch keine DJ-Bewerbungen eingegangen.';
}
async function updateApplication(id){try{const d=await api('/api/admin/applications/'+id,{method:'PATCH',body:JSON.stringify({status:document.getElementById('applicationStatus'+id).value})});if(d.dj_account){const credentials='MALVO.EU RADIO – DJ-Zugang\nLogin: '+d.dj_account.username+'\nStartpasswort: '+d.dj_account.password+'\nDJ-Portal: '+d.dj_account.portal_url+'\n\nBitte nach dem ersten Login das Passwort ändern.';await navigator.clipboard.writeText(credentials).catch(()=>{});alert('DJ-Bewerbung angenommen! Das DJ-Konto wurde automatisch erstellt.\n\n'+credentials+'\n\nDie Zugangsdaten wurden – falls dein Browser es erlaubt – in die Zwischenablage kopiert.');}else if(d.account_exists){note('Bewerbung gespeichert. Für diese Bewerbung existiert bereits ein DJ-Konto.')}await Promise.all([applications(),stats(),audit()]);if(!d.dj_account&&!d.account_exists)note('Bewerbungsstatus gespeichert')}catch(e){note(e.message)}}
async function toggleApplications(){try{const enabled=!window.djApplicationsEnabled;await api('/api/admin/applications/settings',{method:'POST',body:JSON.stringify({enabled})});await applications();await audit();note(enabled?'DJ-Bewerbungen geöffnet':'DJ-Bewerbungen geschlossen')}catch(e){note(e.message)}}
async function deleteTicket(id){if(!confirm('Ticket #'+id+' wirklich endgültig löschen?'))return;try{await api('/api/admin/tickets/'+id,{method:'DELETE'});await Promise.all([tickets(),applications(),stats(),audit()]);note('Ticket gelöscht')}catch(e){note(e.message)}}
async function deleteAllTickets(){if(!confirm('WIRKLICH ALLE Support-Tickets endgültig löschen? Diese Aktion kann nicht rückgängig gemacht werden.'))return;try{const d=await api('/api/admin/tickets',{method:'DELETE',body:'{}'});await Promise.all([tickets(),stats()]);note((d.deleted||0)+' Tickets gelöscht')}catch(e){note(e.message)}}
async function updateTicket(id){try{await api('/api/admin/tickets/'+id,{method:'PATCH',body:JSON.stringify({status:document.getElementById('status'+id).value,staff_reply:document.getElementById('reply'+id).value,priority:document.getElementById('priority'+id).value,assigned_to:document.getElementById('assignee'+id).value})});await Promise.all([tickets(),stats(),audit()]);note('Ticket aktualisiert')}catch(e){note(e.message)}}
async function website(){let d=await api('/api/admin/website');maintenance.value=d.maintenance_mode;maintenanceMessage.value=d.maintenance_message;announcement.value=d.announcement}
async function saveWebsite(){try{await api('/api/admin/website',{method:'POST',body:JSON.stringify({maintenance_mode:maintenance.value,maintenance_message:maintenanceMessage.value,announcement:announcement.value})});note('Website-Einstellungen gespeichert')}catch(e){note(e.message)}}
async function keys(){let d=await api('/api/admin/api-keys');keyList.innerHTML='<table><tr><th>Name</th><th>Prefix</th><th>Erstellt</th><th></th></tr>'+d.keys.map(k=>`<tr><td>${esc(k.label)}</td><td>${esc(k.token_prefix)}</td><td>${k.created_at}</td><td><button class="danger" onclick="revokeKey(${k.id})">Widerrufen</button></td></tr>`).join('')+'</table>'}
async function teamCodes(){let d=await api('/api/admin/team-codes');teamCodeList.innerHTML='<table><tr><th>Name</th><th>Rolle</th><th>Status</th><th>Erstellt</th><th>Zuletzt benutzt</th><th>Aktion</th></tr>'+d.codes.map(c=>`<tr><td>${esc(c.label)}</td><td><select onchange="setTeamRole(${c.id},this.value)"><option ${c.role==='Teammitglied'?'selected':''}>Teammitglied</option><option ${c.role==='DJ'?'selected':''}>DJ</option><option ${c.role==='Moderator'?'selected':''}>Moderator</option><option ${c.role==='Admin'?'selected':''}>Admin</option><option ${c.role==='Owner'?'selected':''}>Owner</option></select></td><td>${c.active?'Aktiv':'Gesperrt'}</td><td>${esc(c.created_at||'')}</td><td>${esc(c.last_used_at||'Noch nie')}</td><td><button onclick="toggleTeamCode(${c.id},${c.active?0:1})">${c.active?'Sperren':'Aktivieren'}</button> <button class="danger" onclick="deleteTeamCode(${c.id})">Löschen</button></td></tr>`).join('')+'</table>'+(d.codes.length?'':'Noch keine Team-Codes angelegt.')}
async function createTeamCode(){try{const label=teamCodeLabel.value.trim(),code=teamCodeValue.value,role=teamCodeRole.value;const d=await api('/api/admin/team-codes',{method:'POST',body:JSON.stringify({label,code,role})});teamCodeValue.value='';teamCodeLabel.value='';teamCodeRole.value='Teammitglied';await teamCodes();note('Team-Code erstellt. Code jetzt sicher kopieren und weitergeben.');alert('Team-Code wurde erstellt. Der eingegebene Code lautet:\n\n'+code+'\n\nBitte jetzt sicher kopieren und weitergeben. Er wird nicht im Admin-Bereich gespeichert oder erneut angezeigt.')}catch(e){note(e.message)}}
async function toggleTeamCode(id,active){try{await api('/api/admin/team-codes/'+id,{method:'PATCH',body:JSON.stringify({active:!!active})});await teamCodes()}catch(e){note(e.message)}}
async function setTeamRole(id,role){try{await api('/api/admin/team-codes/'+id,{method:'PATCH',body:JSON.stringify({role})});note('Team-Rolle gespeichert.')}catch(e){note(e.message);await teamCodes()}}
async function deleteTeamCode(id){if(!confirm('Diesen Team-Code endgültig löschen?'))return;try{await api('/api/admin/team-codes/'+id,{method:'DELETE'});await teamCodes()}catch(e){note(e.message)}}
async function createKey(){try{let d=await api('/api/admin/api-keys',{method:'POST',body:JSON.stringify({label:apiLabel.value})});newToken.textContent='Diesen Schlüssel jetzt sicher kopieren – er wird nur einmal angezeigt: '+d.token;apiLabel.value='';await keys()}catch(e){note(e.message)}}
async function revokeKey(id){try{await api('/api/admin/api-keys/'+id,{method:'DELETE'});await keys()}catch(e){note(e.message)}}
async function changeAdminPassword(){try{await api('/api/auth/password',{method:'POST',body:JSON.stringify({old_password:oldAdminPassword.value,new_password:newAdminPassword.value})});oldAdminPassword.value='';newAdminPassword.value='';note('Admin-Passwort wurde geändert.');await audit()}catch(e){note(e.message)}}
async function audit(){let d=await api('/api/admin/audit');auditList.innerHTML=d.logs.map(x=>`<p>${esc(x.created_at)} · <b>${esc(x.actor)}</b> · ${esc(x.action)} · ${esc(x.details||'')} · IP: ${esc(x.ip_address||'unbekannt')}</p>`).join('')||'Keine Einträge'}
async function backup(){try{backupStatus.textContent='Backup wird erstellt …';let r=await fetch('/api/admin/backup');if(!r.ok){let d=await r.json().catch(()=>({}));throw Error(d.error||'Backup fehlgeschlagen')}let b=await r.blob(),a=document.createElement('a'),url=URL.createObjectURL(b);a.href=url;a.download='malvo-backup-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1500);backupStatus.textContent='Backup erfolgreich heruntergeladen ('+Math.round(b.size/1024)+' KB).';await audit()}catch(e){backupStatus.textContent='';note(e.message)}}
(async()=>{try{await token();let d=await api('/api/auth/me');if(d.authenticated&&d.is_admin)showApp();else if(d.authenticated)note('Dieses Konto hat keinen Admin-Zugriff.')}catch(e){note(e.message)}})();
</script>
<script>
(()=> {
 const reduce=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 const body=document.body;
 const canvas=document.createElement('canvas');canvas.className='malvo-particles';canvas.setAttribute('aria-hidden','true');body.prepend(canvas);
 const ctx=canvas.getContext('2d');
 let w=0,h=0,raf=0,particles=[];
 function resize(){const dpr=Math.min(window.devicePixelRatio||1,1.5);w=window.innerWidth;h=window.innerHeight;canvas.width=Math.floor(w*dpr);canvas.height=Math.floor(h*dpr);ctx.setTransform(dpr,0,0,dpr,0,0);particles=Array.from({length:Math.min(38,Math.max(14,Math.floor(w/38)))},()=>({x:Math.random()*w,y:Math.random()*h,r:Math.random()*1.8+.5,vx:(Math.random()-.5)*.24,vy:(Math.random()-.5)*.22,a:Math.random()*.42+.12}));}
 function draw(){ctx.clearRect(0,0,w,h);for(const p of particles){p.x+=p.vx;p.y+=p.vy;if(p.x<-5)p.x=w+5;if(p.x>w+5)p.x=-5;if(p.y<-5)p.y=h+5;if(p.y>h+5)p.y=-5;ctx.beginPath();ctx.arc(p.x,p.y,p.r,0,Math.PI*2);ctx.fillStyle='rgba(104,207,255,'+p.a+')';ctx.shadowBlur=12;ctx.shadowColor='#6c8cff';ctx.fill();}ctx.shadowBlur=0;raf=requestAnimationFrame(draw);}
 resize();window.addEventListener('resize',resize,{passive:true});if(!reduce&&ctx)draw();
 const loader=document.createElement('div');loader.className='malvo-loader';loader.innerHTML='<div class="malvo-loader-inner"><div class="malvo-loader-mark"></div><div class="malvo-loader-name">MALVO.EU RADIO</div><div class="malvo-loader-sub">DEIN SOUND. DEIN MOMENT.</div></div>';body.append(loader);
 const hide=()=>{loader.classList.add('is-hidden');setTimeout(()=>loader.remove(),350);};
 if(document.readyState==='complete')setTimeout(hide,260);else window.addEventListener('load',()=>setTimeout(hide,180),{once:true});
 window.addEventListener('pageshow',hide);
 if(!reduce){document.addEventListener('click',e=>{const a=e.target.closest&&e.target.closest('a[href]');if(!a||e.defaultPrevented||e.button!==0||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||a.target==='_blank'||a.hasAttribute('download'))return;let u;try{u=new URL(a.href,location.href)}catch(_){return}if(u.origin!==location.origin||u.pathname===location.pathname&&u.search===location.search||u.hash&&u.pathname===location.pathname)return;e.preventDefault();const cover=document.createElement('div');cover.className='malvo-transition';cover.innerHTML='<div class="malvo-loader-inner"><div class="malvo-loader-mark"></div><div class="malvo-loader-name">MALVO.EU RADIO</div><div class="malvo-loader-sub">SEITENWECHSEL …</div></div>';body.append(cover);requestAnimationFrame(()=>cover.classList.remove('is-hidden'));setTimeout(()=>location.href=u.href,190);},{capture:true});}
 document.querySelectorAll('.malvo-equalizer').forEach(el=>{if(!el.children.length)for(let i=0;i<18;i++)el.append(document.createElement('span'));});
 const wave=document.querySelector('.malvo-waveform');if(wave&&!wave.children.length)for(let i=0;i<28;i++)wave.append(document.createElement('i'));
})();
</script>

</body></html>"""


@app.get("/admin")
def admin_dashboard():
    # Static HTML/CSS/JS — not a Jinja template (}} in CSS/JS caused 500 with render_template_string).
    return Response(ADMIN_HTML, mimetype="text/html; charset=utf-8")


# =========================================================
# WEBSITE / MAINTENANCE
# =========================================================

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(self), geolocation=()")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith(("/api/auth/", "/api/admin/", "/api/dj/")) or request.path in ("/admin", "/dj", "/team"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


@app.before_request
def maintenance_gate():
    if request.path.startswith("/api/auth/") or request.path in ("/health", "/admin", "/team") or request.path.startswith("/api/team/"):
        return None
    if request.path.startswith("/api/admin/") and session.get("moderator") == ADMIN_USERNAME:
        return None
    if setting_get("site_settings", "maintenance_mode", "false").lower() == "true":
        if request.path.startswith("/api/"):
            return jsonify(error="Wartungsmodus aktiv.", maintenance=True), 503
        return (
            "<!doctype html><html lang='de'><meta charset='utf-8'><title>Wartung</title>"
            "<body style='background:#090b16;color:white;font:18px Arial;text-align:center;padding:12vh 20px'>"
            "<h1>📻 MALVO.EU RADIO</h1><h2>Wir sind kurz offline.</h2><p>"
            + html_escape(setting_get("site_settings", "maintenance_message", "Wir sind bald wieder da."))
            + "</p></body></html>",
            503,
        )
    return None


@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


# Öffentliche laut.fm-Hörerzahl mit kurzem Cache, damit Admin und DJ dieselbe Quelle nutzen.
_lautfm_listener_cache = {"value": None, "checked_at": None}

def fetch_lautfm_listener_count():
    now = datetime.now(timezone.utc)
    checked = _lautfm_listener_cache.get("checked_at")
    if checked and (now - checked).total_seconds() < 15:
        return _lautfm_listener_cache.get("value"), checked.isoformat()
    try:
        req = urllib.request.Request(
            "https://api.laut.fm/station/vexorahost/listeners",
            headers={"User-Agent": "MALVO.EU-RADIO/1.0", "Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            raw = response.read(4096).decode("utf-8").strip()
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            payload = raw
        if isinstance(payload, dict):
            payload = payload.get("listeners", payload.get("count"))
        if isinstance(payload, str):
            payload = payload.strip().strip('"')
        count = int(payload)
        if count < 0:
            raise ValueError("Ungültige Hörerzahl")
        _lautfm_listener_cache["value"] = count
        _lautfm_listener_cache["checked_at"] = now
        return count, now.isoformat()
    except Exception:
        app.logger.warning("laut.fm-Hörerzahl momentan nicht abrufbar.")
        return _lautfm_listener_cache.get("value"), (
            checked.isoformat() if checked else None
        )


@app.get("/api/site/listeners")
def site_listener_count():
    count, updated_at = fetch_lautfm_listener_count()
    return jsonify(
        listeners=count,
        available=count is not None,
        updated_at=updated_at,
        source="laut.fm"
    )


@app.get("/impressum")
def impressum():
    return send_from_directory(BASE_DIR, "impressum.html")


@app.get("/team")
def team_page():
    return send_from_directory(BASE_DIR, "team.html")


def team_unlocked():
    return bool(session.get("team_access"))


@app.get("/api/team/status")
def team_access_status():
    return jsonify(unlocked=team_unlocked(), csrf=session.get("team_csrf", ""))


@app.post("/api/team/unlock")
@limiter.limit("10 per minute")
def team_unlock():
    data = json_body()
    code = str(data.get("code", "")).strip()
    if len(code) < 6 or len(code) > 200:
        return jsonify(error="Ungültiger Zugangscode."), 400
    matched = None
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, label, code_hash, role FROM team_access_codes WHERE active=1")
            rows = cur.fetchall()
            for row in rows:
                try:
                    password_hasher.verify(row["code_hash"], code)
                    matched = row
                    break
                except (VerifyMismatchError, VerificationError):
                    continue
            if not matched:
                return jsonify(error="Zugangscode ist falsch."), 403
            cur.execute("UPDATE team_access_codes SET last_used_at=NOW() WHERE id=%s", (matched["id"],))
    session.permanent = True
    session["team_access"] = True
    session["team_access_label"] = matched["label"]
    session["team_access_id"] = matched["id"]
    session["team_role"] = matched.get("role") or "Teammitglied"
    session["team_peer_id"] = secrets.token_urlsafe(24)
    session["team_csrf"] = secrets.token_urlsafe(32)
    audit("team", "team_unlock", f"Code '{matched['label']}' (ID {matched['id']})")
    return jsonify(ok=True, label=matched["label"], role=session["team_role"], csrf=session["team_csrf"])


@app.post("/api/team/lock")
def team_lock():
    session.pop("team_access", None)
    session.pop("team_access_label", None)
    session.pop("team_role", None)
    peer_id = session.pop("team_peer_id", None)
    session.pop("team_csrf", None)
    session.pop("team_access_id", None)
    if peer_id:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM team_voice_peers WHERE peer_id=%s", (peer_id,))
                cur.execute("DELETE FROM team_online_peers WHERE peer_id=%s", (peer_id,))
                cur.execute("DELETE FROM team_voice_signals WHERE to_peer=%s OR from_peer=%s", (peer_id, peer_id))
    return jsonify(ok=True)



def team_session_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        access_id = session.get("team_access_id")
        if not team_unlocked() or not session.get("team_peer_id") or not access_id:
            return jsonify(error="Bitte zuerst den Team-Zugangscode eingeben."), 401
        try:
            with db() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT label,role FROM team_access_codes WHERE id=%s AND active=1",
                        (access_id,)
                    )
                    access = cur.fetchone()
        except Exception:
            app.logger.exception("Team-Sitzung konnte nicht geprüft werden.")
            return jsonify(error="Team-Zugang kann momentan nicht geprüft werden."), 503
        if not access:
            for key in ("team_access", "team_access_label", "team_access_id", "team_role", "team_peer_id", "team_csrf"):
                session.pop(key, None)
            return jsonify(error="Dein Team-Zugang wurde deaktiviert. Bitte erneut anmelden."), 401
        # Rollenänderungen und Sperrungen gelten sofort für bestehende Sitzungen.
        session["team_role"] = access.get("role") or "Teammitglied"
        session["team_access_label"] = access["label"]
        return fn(*args, **kwargs)
    return wrapped


def team_csrf_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        sent = request.headers.get("X-Team-CSRF", "")
        expected = session.get("team_csrf", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            return jsonify(error="Sicherheitsprüfung fehlgeschlagen. Bitte Seite neu laden."), 403
        return fn(*args, **kwargs)
    return wrapped


@app.get("/api/team/chat")
@team_session_required
def team_chat_list():
    try:
        after = max(0, int(request.args.get("after", "0")))
    except (TypeError, ValueError):
        after = 0
    full = request.args.get("all") == "1"
    with db() as conn:
        with conn.cursor() as cur:
            if full:
                cur.execute("""SELECT id,peer_id,display_name,message,created_at,is_pinned FROM team_chat_messages
                               WHERE recipient_peer IS NULL OR recipient_peer=%s OR peer_id=%s
                               ORDER BY id DESC LIMIT 100""", (session["team_peer_id"],session["team_peer_id"]))
            else:
                cur.execute("""SELECT id,peer_id,display_name,message,created_at,is_pinned FROM team_chat_messages
                               WHERE id>%s AND (recipient_peer IS NULL OR recipient_peer=%s OR peer_id=%s)
                               ORDER BY id ASC LIMIT 100""", (after,session["team_peer_id"],session["team_peer_id"]))
            rows = cur.fetchall()
            cur.execute("""SELECT message_id,reaction,COUNT(*) AS count,
                                  SUM(peer_id=%s) AS mine
                           FROM team_chat_reactions GROUP BY message_id,reaction""",
                        (session["team_peer_id"],))
            reaction_rows = cur.fetchall()
    reaction_map = {}
    for reaction in reaction_rows:
        reaction_map.setdefault(int(reaction["message_id"]), []).append({
            "reaction": reaction["reaction"], "count": int(reaction["count"]),
            "mine": bool(reaction["mine"])
        })
    for row in rows:
        row["id"] = int(row["id"])
        row["is_pinned"] = bool(row.get("is_pinned"))
        row["reactions"] = reaction_map.get(int(row["id"]), [])
        row["created_at"] = now_iso(row["created_at"])
    if full:
        rows.reverse()
    return jsonify(messages=rows, peer_id=session["team_peer_id"], role=session.get("team_role", "Teammitglied"))


@app.post("/api/team/chat")
@team_session_required
@team_csrf_required
@limiter.limit("30 per minute")
def team_chat_send():
    message = str(json_body().get("message", "")).strip()
    if not message or len(message) > 1000:
        return jsonify(error="Nachricht muss zwischen 1 und 1000 Zeichen lang sein."), 400
    label = str(session.get("team_access_label") or "Team").strip()[:120]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""INSERT INTO team_chat_messages (peer_id,display_name,message)
                           VALUES (%s,%s,%s)""",
                        (session["team_peer_id"], label, message))
            message_id = cur.lastrowid
    return jsonify(ok=True, id=message_id), 201



@app.delete("/api/team/chat/<int:message_id>")
@team_session_required
@team_csrf_required
@limiter.limit("30 per minute")
def team_chat_delete(message_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT peer_id FROM team_chat_messages WHERE id=%s", (message_id,))
            row = cur.fetchone()
            if not row:
                return jsonify(error="Nachricht wurde nicht gefunden."), 404
            is_manager = session.get("team_role") in ("Owner", "Admin")
            is_author = row["peer_id"] == session.get("team_peer_id")
            if not (is_manager or is_author):
                return jsonify(error="Du darfst nur deine eigenen Nachrichten löschen."), 403
            cur.execute("DELETE FROM team_chat_messages WHERE id=%s", (message_id,))
    return jsonify(ok=True)


@app.post("/api/team/presence")
@team_session_required
@team_csrf_required
@limiter.limit("12 per minute")
def team_presence_heartbeat():
    peer_id = session["team_peer_id"]
    label = str(session.get("team_access_label") or "Team").strip()[:120]
    role = str(session.get("team_role") or "Teammitglied")[:40]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""INSERT INTO team_online_peers (peer_id,display_name,role,last_seen) VALUES (%s,%s,%s,NOW()) ON DUPLICATE KEY UPDATE display_name=VALUES(display_name),role=VALUES(role),last_seen=NOW()""", (peer_id,label,role))
            cur.execute("DELETE FROM team_online_peers WHERE last_seen < DATE_SUB(NOW(), INTERVAL 45 SECOND)")
            cur.execute("SELECT peer_id,display_name,role FROM team_online_peers WHERE last_seen >= DATE_SUB(NOW(), INTERVAL 30 SECOND) ORDER BY display_name ASC")
            peers = cur.fetchall()
    return jsonify(peers=peers, peer_id=peer_id)


@app.get("/api/team/voice/channels")
@team_session_required
def team_voice_channels_list():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,name,locked,allowed_roles FROM team_voice_channels ORDER BY id ASC")
            channels = cur.fetchall()
            cur.execute("""SELECT channel_id,COUNT(*) AS count FROM team_voice_peers
                           WHERE last_seen >= DATE_SUB(NOW(), INTERVAL 30 SECOND) GROUP BY channel_id""")
            counts = {int(row["channel_id"]): int(row["count"]) for row in cur.fetchall()}
    member_role = str(session.get("team_role") or "Teammitglied")
    is_manager = member_role in ("Owner", "Admin")
    visible_channels = []
    for channel in channels:
        channel["id"] = int(channel["id"])
        channel["locked"] = bool(channel["locked"])
        try:
            channel["allowed_roles"] = json.loads(channel.get("allowed_roles") or "[]")
        except (TypeError, ValueError):
            channel["allowed_roles"] = ["Moderator", "DJ", "Teammitglied"]
        # Normale Teammitglieder erhalten nur Kanäle, für deren Rolle sie freigeschaltet sind.
        if is_manager or member_role in channel["allowed_roles"]:
            channel["count"] = counts.get(channel["id"], 0)
            visible_channels.append(channel)
    return jsonify(channels=visible_channels, role=member_role)


def team_voice_manager_required():
    return session.get("team_role") in ("Owner", "Admin")


@app.post("/api/team/voice/channels")
@team_session_required
@team_csrf_required
@limiter.limit("10 per hour")
def team_voice_channel_create():
    if not team_voice_manager_required():
        return jsonify(error="Nur Owner und Admin dürfen Sprachkanäle erstellen."), 403
    name = str(json_body().get("name", "")).strip()
    if not name or len(name) > 80:
        return jsonify(error="Bitte einen Namen mit maximal 80 Zeichen eingeben."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO team_voice_channels (name,created_by) VALUES (%s,%s)",
                        (name, str(session.get("team_access_label") or "Team")[:120]))
            channel_id = cur.lastrowid
    return jsonify(ok=True, id=channel_id), 201


@app.patch("/api/team/voice/channels/<int:channel_id>")
@team_session_required
@team_csrf_required
def team_voice_channel_update(channel_id):
    if not team_voice_manager_required():
        return jsonify(error="Nur Owner und Admin dürfen Sprachkanäle sperren."), 403
    data = json_body()
    allowed_roles = data.get("allowed_roles")
    if "locked" not in data and "allowed_roles" not in data:
        return jsonify(error="Keine Änderung angegeben."), 400
    valid_roles = {"Moderator", "DJ", "Teammitglied"}
    if allowed_roles is not None:
        if not isinstance(allowed_roles, list) or any(role not in valid_roles for role in allowed_roles):
            return jsonify(error="Ungültige Rollen-Auswahl."), 400
        allowed_roles = list(dict.fromkeys(allowed_roles))
    with db() as conn:
        with conn.cursor() as cur:
            if "locked" in data:
                cur.execute("UPDATE team_voice_channels SET locked=%s WHERE id=%s",
                            (1 if data.get("locked") else 0, channel_id))
            if allowed_roles is not None:
                cur.execute("UPDATE team_voice_channels SET allowed_roles=%s WHERE id=%s",
                            (json.dumps(allowed_roles), channel_id))
            cur.execute("SELECT id FROM team_voice_channels WHERE id=%s", (channel_id,))
            if not cur.fetchone():
                return jsonify(error="Sprachkanal nicht gefunden."), 404
    return jsonify(ok=True)


@app.post("/api/team/voice/heartbeat")
@team_session_required
@team_csrf_required
@limiter.limit("12 per minute")
def team_voice_heartbeat():
    peer_id = session["team_peer_id"]
    label = str(session.get("team_access_label") or "Team").strip()[:120]
    try:
        channel_id = max(1, int(json_body().get("channel_id", 1)))
    except (TypeError, ValueError):
        return jsonify(error="Ungültiger Sprachkanal."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,locked FROM team_voice_channels WHERE id=%s", (channel_id,))
            channel = cur.fetchone()
            if not channel:
                return jsonify(error="Sprachkanal nicht gefunden."), 404
            cur.execute("SELECT channel_id FROM team_voice_peers WHERE peer_id=%s", (peer_id,))
            existing = cur.fetchone()
            try:
                allowed_roles = json.loads(channel.get("allowed_roles") or "[]")
            except (TypeError, ValueError):
                allowed_roles = ["Moderator", "DJ", "Teammitglied"]
            member_role = str(session.get("team_role") or "Teammitglied")
            if not team_voice_manager_required() and member_role not in allowed_roles:
                return jsonify(error="Du hast keine Berechtigung für diesen Sprachkanal."), 403
            if channel["locked"] and not team_voice_manager_required() and not (existing and int(existing["channel_id"]) == channel_id):
                return jsonify(error="Dieser Sprachkanal ist gesperrt."), 403
            cur.execute("""INSERT INTO team_voice_peers (peer_id,display_name,channel_id,last_seen)
                           VALUES (%s,%s,%s,NOW())
                           ON DUPLICATE KEY UPDATE display_name=VALUES(display_name),channel_id=VALUES(channel_id),last_seen=NOW()""",
                        (peer_id, label, channel_id))
            cur.execute("DELETE FROM team_voice_peers WHERE last_seen < DATE_SUB(NOW(), INTERVAL 45 SECOND)")
            cur.execute("DELETE FROM team_voice_signals WHERE created_at < DATE_SUB(NOW(), INTERVAL 10 MINUTE)")
            cur.execute("""SELECT peer_id,display_name FROM team_voice_peers
                           WHERE channel_id=%s AND last_seen >= DATE_SUB(NOW(), INTERVAL 30 SECOND) AND peer_id<>%s""",
                        (channel_id, peer_id))
            peers = cur.fetchall()
    return jsonify(peers=peers, peer_id=peer_id, channel_id=channel_id)


@app.post("/api/team/voice/signal")
@team_session_required
@team_csrf_required
@limiter.limit("120 per minute")
def team_voice_signal_send():
    data = json_body()
    to_peer = str(data.get("to_peer", "")).strip()[:64]
    kind = str(data.get("kind", "")).strip()
    try:
        channel_id = max(1, int(data.get("channel_id", 1)))
    except (TypeError, ValueError):
        return jsonify(error="Ungültiger Sprachkanal."), 400
    payload = data.get("payload")
    if not to_peer or to_peer == session["team_peer_id"] or kind not in ("offer", "answer", "candidate", "leave"):
        return jsonify(error="Ungültige Sprachverbindung."), 400
    if payload is None:
        payload = {}
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded) > 20000:
        return jsonify(error="Signal ist zu groß."), 413
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT peer_id FROM team_voice_peers
                           WHERE peer_id=%s AND channel_id=%s AND last_seen >= DATE_SUB(NOW(), INTERVAL 45 SECOND)""",
                        (to_peer, channel_id))
            if not cur.fetchone():
                return jsonify(error="Teammitglied ist nicht mehr in diesem Sprachkanal."), 404
            cur.execute("""INSERT INTO team_voice_signals (from_peer,to_peer,channel_id,kind,payload)
                           VALUES (%s,%s,%s,%s,%s)""",
                        (session["team_peer_id"], to_peer, channel_id, kind, encoded))
            signal_id = cur.lastrowid
    return jsonify(ok=True, id=signal_id), 201


@app.get("/api/team/voice/signals")
@team_session_required
def team_voice_signal_poll():
    try:
        after = max(0, int(request.args.get("after", "0")))
        channel_id = max(1, int(request.args.get("channel_id", "1")))
    except (TypeError, ValueError):
        after, channel_id = 0, 1
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,from_peer,kind,payload FROM team_voice_signals
                           WHERE to_peer=%s AND channel_id=%s AND id>%s ORDER BY id ASC LIMIT 100""",
                        (session["team_peer_id"], channel_id, after))
            rows = cur.fetchall()
    for row in rows:
        try:
            row["payload"] = json.loads(row["payload"])
        except (TypeError, ValueError):
            row["payload"] = {}
    return jsonify(signals=rows)


@app.post("/api/team/voice/leave")
@team_session_required
@team_csrf_required
def team_voice_leave():
    peer_id = session["team_peer_id"]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM team_voice_peers WHERE peer_id=%s", (peer_id,))
            cur.execute("DELETE FROM team_voice_signals WHERE to_peer=%s OR from_peer=%s", (peer_id, peer_id))
    return jsonify(ok=True)



@app.get("/api/team/dashboard")
@team_session_required
def team_dashboard():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM team_online_peers WHERE last_seen >= NOW() - INTERVAL 45 SECOND")
            online = cur.fetchone()["n"]
            cur.execute("""SELECT s.title,d.display_name AS dj_name,s.started_at
                           FROM radio_live_status s LEFT JOIN dj_accounts d ON d.id=s.dj_id
                           WHERE s.id=1 AND s.is_live=1 LIMIT 1""")
            live = cur.fetchone()
            cur.execute("SELECT COUNT(*) AS n FROM radio_wishes WHERE status='new'")
            wishes = cur.fetchone()["n"]
            cur.execute("""SELECT id,title,assigned_to,starts_at,ends_at,notes
                           FROM team_shifts WHERE ends_at >= NOW()
                           ORDER BY starts_at ASC LIMIT 8""")
            shifts = cur.fetchall()
            cur.execute("""SELECT id,question,options_json,created_by,closes_at,created_at
                           FROM team_polls WHERE active=1 ORDER BY id DESC LIMIT 10""")
            polls = cur.fetchall()
    for item in shifts:
        item["starts_at"] = now_iso(item["starts_at"]); item["ends_at"] = now_iso(item["ends_at"])
    for item in polls:
        item["options"] = json.loads(item.pop("options_json") or "[]")
        item["created_at"] = now_iso(item["created_at"])
        item["closes_at"] = now_iso(item["closes_at"]) if item["closes_at"] else None
    listeners, _ = fetch_lautfm_listener_count()
    return jsonify(online=online, live=live, wishes=wishes, listeners=listeners,
                   listeners_available=listeners is not None, shifts=shifts, polls=polls,
                   role=session.get("team_role", "Teammitglied"))


@app.post("/api/team/shifts")
@team_session_required
@team_csrf_required
@limiter.limit("15 per hour")
def team_shift_create():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen Dienste eintragen."), 403
    data = json_body()
    title = str(data.get("title", "")).strip()[:180]
    assigned = str(data.get("assigned_to", "")).strip()[:120]
    notes = str(data.get("notes", "")).strip()[:1000]
    try:
        starts = datetime.fromisoformat(str(data.get("starts_at", "")).replace("Z", "+00:00")).replace(tzinfo=None)
        ends = datetime.fromisoformat(str(data.get("ends_at", "")).replace("Z", "+00:00")).replace(tzinfo=None)
    except (TypeError, ValueError):
        return jsonify(error="Bitte gültige Start- und Endzeiten angeben."), 400
    if len(title) < 2 or len(assigned) < 2 or ends <= starts or (ends-starts).total_seconds() > 86400:
        return jsonify(error="Bitte Titel, Person und einen gültigen Zeitraum (max. 24 Stunden) angeben."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""INSERT INTO team_shifts (title,assigned_to,starts_at,ends_at,notes,created_by)
                           VALUES (%s,%s,%s,%s,%s,%s)""",
                        (title,assigned,starts,ends,notes,session.get("team_access_label","Team")))
            shift_id = cur.lastrowid
    audit(session.get("team_access_label","Team"), "team_shift_created", f"Dienst #{shift_id}: {title}")
    return jsonify(ok=True,id=shift_id), 201


@app.delete("/api/team/shifts/<int:shift_id>")
@team_session_required
@team_csrf_required
def team_shift_delete(shift_id):
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen Dienste löschen."), 403
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM team_shifts WHERE id=%s", (shift_id,))
            changed = cur.rowcount
    if not changed: return jsonify(error="Dienst nicht gefunden."), 404
    audit(session.get("team_access_label","Team"), "team_shift_deleted", f"Dienst #{shift_id}")
    return jsonify(ok=True)


@app.post("/api/team/chat/<int:message_id>/pin")
@team_session_required
@team_csrf_required
def team_chat_pin(message_id):
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen Nachrichten anheften."), 403
    pinned = bool(json_body().get("pinned"))
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE team_chat_messages SET is_pinned=%s WHERE id=%s", (1 if pinned else 0,message_id))
            changed = cur.rowcount
    if not changed: return jsonify(error="Nachricht nicht gefunden."), 404
    audit(session.get("team_access_label","Team"), "team_chat_pin", f"Nachricht #{message_id}: {pinned}")
    return jsonify(ok=True,pinned=pinned)


@app.post("/api/team/chat/<int:message_id>/react")
@team_session_required
@team_csrf_required
@limiter.limit("60 per minute")
def team_chat_react(message_id):
    reaction = str(json_body().get("reaction","")).strip()
    if reaction not in ("👍","❤️","😂","🎧","🔥"): return jsonify(error="Reaktion nicht erlaubt."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM team_chat_messages WHERE id=%s",(message_id,))
            if not cur.fetchone(): return jsonify(error="Nachricht nicht gefunden."),404
            cur.execute("SELECT id FROM team_chat_reactions WHERE message_id=%s AND peer_id=%s AND reaction=%s",
                        (message_id,session["team_peer_id"],reaction))
            existing=cur.fetchone()
            if existing: cur.execute("DELETE FROM team_chat_reactions WHERE id=%s",(existing["id"],))
            else: cur.execute("INSERT INTO team_chat_reactions (message_id,peer_id,reaction) VALUES (%s,%s,%s)",
                              (message_id,session["team_peer_id"],reaction))
    return jsonify(ok=True)


@app.post("/api/team/polls")
@team_session_required
@team_csrf_required
@limiter.limit("10 per hour")
def team_poll_create():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen Umfragen erstellen."),403
    data=json_body(); question=str(data.get("question","")).strip()[:240]
    options=data.get("options")
    if not isinstance(options,list): options=[]
    options=[str(x).strip()[:100] for x in options if str(x).strip()][:8]
    if len(question)<5 or len(options)<2 or len(set(options))!=len(options):
        return jsonify(error="Bitte eine Frage und mindestens zwei unterschiedliche Antwortmöglichkeiten angeben."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO team_polls (question,options_json,created_by) VALUES (%s,%s,%s)",
                        (question,json.dumps(options,ensure_ascii=False),session.get("team_access_label","Team")))
            poll_id=cur.lastrowid
    audit(session.get("team_access_label","Team"),"team_poll_created",f"Umfrage #{poll_id}")
    return jsonify(ok=True,id=poll_id),201


@app.post("/api/team/polls/<int:poll_id>/vote")
@team_session_required
@team_csrf_required
@limiter.limit("30 per minute")
def team_poll_vote(poll_id):
    try: option=int(json_body().get("option_index"))
    except (TypeError,ValueError): return jsonify(error="Ungültige Auswahl."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT options_json,active,closes_at FROM team_polls WHERE id=%s",(poll_id,))
            poll=cur.fetchone()
            if not poll or not poll["active"]: return jsonify(error="Diese Umfrage ist geschlossen."),404
            options=json.loads(poll["options_json"] or "[]")
            if option<0 or option>=len(options): return jsonify(error="Ungültige Antwort."),400
            cur.execute("""INSERT INTO team_poll_votes (poll_id,peer_id,option_index)
                           VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE option_index=VALUES(option_index),created_at=NOW()""",
                        (poll_id,session["team_peer_id"],option))
    return jsonify(ok=True)


@app.get("/api/team/polls/<int:poll_id>/results")
@team_session_required
def team_poll_results(poll_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT options_json,active FROM team_polls WHERE id=%s",(poll_id,))
            poll=cur.fetchone()
            if not poll: return jsonify(error="Umfrage nicht gefunden."),404
            options=json.loads(poll["options_json"] or "[]")
            cur.execute("SELECT option_index,COUNT(*) AS votes FROM team_poll_votes WHERE poll_id=%s GROUP BY option_index",(poll_id,))
            counts={int(x["option_index"]):int(x["votes"]) for x in cur.fetchall()}
            cur.execute("SELECT option_index FROM team_poll_votes WHERE poll_id=%s AND peer_id=%s",(poll_id,session["team_peer_id"]))
            own=cur.fetchone()
    return jsonify(question_options=options,counts=[counts.get(i,0) for i in range(len(options))],
                   own_vote=int(own["option_index"]) if own else None,active=bool(poll["active"]))


@app.post("/api/team/warnings")
@team_session_required
@team_csrf_required
@limiter.limit("10 per hour")
def team_warning_create():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen Verwarnungen dokumentieren."),403
    data=json_body(); member=str(data.get("member_label","")).strip()[:120]; reason=str(data.get("reason","")).strip()[:1000]
    if len(member)<2 or len(reason)<5: return jsonify(error="Bitte Teammitglied und Grund angeben."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO team_warnings (member_label,reason,issued_by) VALUES (%s,%s,%s)",
                        (member,reason,session.get("team_access_label","Team")))
            warning_id=cur.lastrowid
    audit(session.get("team_access_label","Team"),"team_warning_created",f"Verwarnung #{warning_id} für {member}")
    return jsonify(ok=True,id=warning_id),201


@app.get("/api/team/warnings")
@team_session_required
def team_warning_list():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Keine Berechtigung."),403
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,member_label,reason,issued_by,created_at FROM team_warnings ORDER BY id DESC LIMIT 100")
            rows=cur.fetchall()
    for row in rows: row["created_at"]=now_iso(row["created_at"])
    return jsonify(warnings=rows)


@app.get("/api/team/activity")
@team_session_required
def team_activity():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen das Aktivitätsprotokoll sehen."),403
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT actor,action,details,created_at FROM audit_logs ORDER BY id DESC LIMIT 50")
            rows=cur.fetchall()
    for row in rows: row["created_at"]=now_iso(row["created_at"])
    return jsonify(logs=rows)



@app.get("/api/team/roles")
@team_session_required
def team_roles_list():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Keine Berechtigung."),403
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,label,issued_to,role,active FROM team_access_codes ORDER BY label ASC")
            rows=cur.fetchall()
    return jsonify(members=rows,can_assign_owner=session.get("team_role")=="Owner")


@app.patch("/api/team/roles/<int:code_id>")
@team_session_required
@team_csrf_required
def team_role_update(code_id):
    actor_role=session.get("team_role")
    if actor_role not in ("Owner","Admin"):
        return jsonify(error="Keine Berechtigung."),403
    role=str(json_body().get("role","")).strip()
    allowed=("Admin","Moderator","DJ","Teammitglied")
    if role=="Owner" and actor_role!="Owner":
        return jsonify(error="Nur Owner dürfen Owner-Rechte vergeben."),403
    if role not in allowed+("Owner",):
        return jsonify(error="Ungültige Rolle."),400
    if int(session.get("team_access_id") or 0)==code_id:
        return jsonify(error="Deine eigene Rolle kann hier nicht geändert werden."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT role,label FROM team_access_codes WHERE id=%s",(code_id,))
            target=cur.fetchone()
            if not target: return jsonify(error="Teammitglied nicht gefunden."),404
            if target["role"]=="Owner" and actor_role!="Owner":
                return jsonify(error="Nur Owner dürfen Owner-Rollen ändern."),403
            if target["role"]=="Admin" and actor_role!="Owner":
                return jsonify(error="Nur Owner dürfen Admin-Rollen ändern."),403
            cur.execute("UPDATE team_access_codes SET role=%s WHERE id=%s",(role,code_id))
    audit(session.get("team_access_label","Team"),"team_role_changed",f"{target['label']}: {role}")
    return jsonify(ok=True)


@app.get("/api/team/members")
def team_members_protected():
    """Team-Liste nur mit gültigem Zugangscode (Session)."""
    if not team_unlocked():
        return jsonify(error="Bitte zuerst den Team-Zugangscode eingeben."), 401
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,display_name,music_style,show_day,show_time,bio,
                                   CASE WHEN profile_image IS NOT NULL THEN CONCAT('/api/site/djs/',id,'/avatar') ELSE NULL END AS avatar_url
                           FROM dj_accounts WHERE active=1 ORDER BY display_name ASC LIMIT 100""")
            rows = cur.fetchall()
    return jsonify(djs=rows, access_label=session.get("team_access_label", ""), role=session.get("team_role", "Teammitglied"))


# Admin: Team-Codes verwalten
@app.get("/api/admin/team-codes")
@admin_required
def admin_list_team_codes():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,label,issued_to,role,active,created_at,last_used_at
                           FROM team_access_codes ORDER BY id DESC""")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
        row["last_used_at"] = now_iso(row["last_used_at"]) if row.get("last_used_at") else None
    return jsonify(codes=rows)


@app.post("/api/admin/team-codes")
@admin_required
@csrf_required
@limiter.limit("20 per hour")
def admin_create_team_code():
    data = json_body()
    label = str(data.get("label", "Team")).strip()[:80] or "Team"
    code = str(data.get("code", "")).strip()
    role = str(data.get("role", "Teammitglied")).strip()
    if role not in ("Owner", "Admin", "Moderator", "DJ", "Teammitglied"):
        return jsonify(error="Ungültige Team-Rolle."), 400
    if len(code) < 6 or len(code) > 200:
        return jsonify(error="Der Code muss mindestens 6 Zeichen haben."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO team_access_codes (label, code_hash, role, active) VALUES (%s,%s,%s,1)",
                (label, password_hasher.hash(code), role)
            )
            code_id = cur.lastrowid
    audit(current_user(), "team_code_created", f"{label} (ID {code_id})")
    return jsonify(ok=True, id=code_id, label=label), 201


@app.patch("/api/admin/team-codes/<int:code_id>")
@admin_required
@csrf_required
def admin_toggle_team_code(code_id):
    data = json_body()
    if "role" in data:
        role = str(data.get("role", "")).strip()
        if role not in ("Owner", "Admin", "Moderator", "DJ", "Teammitglied"):
            return jsonify(error="Ungültige Team-Rolle."), 400
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE team_access_codes SET role=%s WHERE id=%s", (role, code_id))
                if not cur.rowcount:
                    return jsonify(error="Code nicht gefunden."), 404
        audit(current_user(), "team_role_updated", f"Team-Code {code_id}: {role}")
        return jsonify(ok=True, role=role)
    active = 1 if data.get("active") else 0
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE team_access_codes SET active=%s WHERE id=%s", (active, code_id))
            if not cur.rowcount:
                return jsonify(error="Code nicht gefunden."), 404
    audit(current_user(), "team_code_toggled", f"ID {code_id}: active={active}")
    return jsonify(ok=True)


@app.delete("/api/admin/team-codes/<int:code_id>")
@admin_required
@csrf_required
def admin_delete_team_code(code_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM team_access_codes WHERE id=%s", (code_id,))
            if not cur.rowcount:
                return jsonify(error="Code nicht gefunden."), 404
    audit(current_user(), "team_code_deleted", f"ID {code_id}")
    return jsonify(ok=True)



@app.get("/health")
def health():
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return jsonify(ok=True, service="MALVO Radio Backend", database="online")
    except Exception:
        app.logger.exception("MySQL health check failed")
        return jsonify(ok=False, service="MALVO Radio Backend", database="offline"), 503


# =========================================================
# AUTH
# =========================================================

@app.get("/api/auth/csrf")
def get_csrf():
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(csrf_token=session["csrf_token"])


@app.get("/api/auth/me")
def who_am_i():
    username = current_user()
    return jsonify(authenticated=bool(username), username=username, is_admin=bool(username == ADMIN_USERNAME))


@app.post("/api/auth/login")
@limiter.limit("5 per minute")
@csrf_required
def login():
    data = json_body()
    username = str(data.get("username", "")).strip()[:80]
    password = data.get("password", "")
    if not username or not isinstance(password, str) or not password or len(password) > 1024:
        audit(username or "unknown", "login_failed", "Ungültige Zugangsdaten")
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM moderators WHERE username=%s", (username,))
            row = cur.fetchone()
    if not row:
        audit(username, "login_failed", "Ungültige Zugangsdaten")
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    try:
        password_hasher.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError):
        audit(username, "login_failed", "Ungültige Zugangsdaten")
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    session.clear()
    session["moderator"] = username
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    audit(username, "login", "Anmeldung erfolgreich")
    return jsonify(ok=True, username=username, is_admin=(username == ADMIN_USERNAME), csrf_token=session["csrf_token"])


@app.post("/api/auth/logout")
@moderator_required
@csrf_required
def logout():
    actor = current_user()
    session.clear()
    audit(actor, "logout", "Abmeldung")
    return jsonify(ok=True)


@app.post("/api/auth/password")
@moderator_required
@csrf_required
@limiter.limit("5 per hour")
def change_password():
    data = json_body()
    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")
    if not isinstance(old_password, str) or not isinstance(new_password, str) or len(new_password) < 14:
        return jsonify(error="Das neue Passwort muss mindestens 14 Zeichen haben."), 400
    username = current_user()
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM moderators WHERE username=%s", (username,))
            row = cur.fetchone()
            if not row:
                return jsonify(error="Benutzer nicht gefunden."), 404
            try:
                password_hasher.verify(row["password_hash"], old_password)
            except (VerifyMismatchError, VerificationError):
                return jsonify(error="Das bisherige Passwort ist falsch."), 400
            cur.execute("UPDATE moderators SET password_hash=%s WHERE username=%s",
                        (password_hasher.hash(new_password), username))
    audit(username, "password_changed", "Eigenes Passwort geändert")
    return jsonify(ok=True)


# =========================================================
# ADMIN - USERS
# =========================================================

@app.get("/api/admin/users")
@admin_required
def admin_list_users():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT username,`role`,created_at FROM moderators ORDER BY created_at DESC")
            users = cur.fetchall()
    for user in users:
        user["created_at"] = now_iso(user["created_at"])
        user["protected"] = user["username"] == ADMIN_USERNAME
    return jsonify(ok=True, users=users, count=len(users))


@app.post("/api/admin/users")
@admin_required
@csrf_required
@limiter.limit("10 per hour")
def admin_create_user():
    data = json_body()
    username = str(data.get("username", "")).strip()
    password = data.get("password", "")
    if len(username) < 3 or len(username) > 80:
        return jsonify(error="Der Benutzername muss 3 bis 80 Zeichen haben."), 400
    if username == ADMIN_USERNAME:
        return jsonify(error="Dieser Benutzername ist reserviert."), 400
    if not isinstance(password, str) or len(password) < 14 or len(password) > 1024:
        return jsonify(error="Das Passwort muss mindestens 14 Zeichen haben."), 400
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO moderators (username,password_hash,`role`) VALUES (%s,%s,'moderator')",
                            (username, password_hasher.hash(password)))
    except pymysql.err.IntegrityError:
        return jsonify(error="Dieser Benutzername existiert bereits."), 409
    audit(current_user(), "user_created", username)
    return jsonify(ok=True, message="Moderator wurde erstellt.", username=username), 201


@app.delete("/api/admin/users/<username>")
@admin_required
@csrf_required
@limiter.limit("20 per hour")
def admin_delete_user(username):
    username = username.strip()
    if not username or username == ADMIN_USERNAME or username == current_user():
        return jsonify(error="Dieses geschützte Admin-Konto kann nicht gelöscht werden."), 403
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM moderators WHERE username=%s AND username<>%s",
                        (username, ADMIN_USERNAME))
            deleted = cur.rowcount
    if not deleted:
        return jsonify(error="Moderator wurde nicht gefunden."), 404
    audit(current_user(), "user_deleted", username)
    return jsonify(ok=True, username=username)


# =========================================================
# DJ PORTAL - separate DJ accounts and sessions
# =========================================================

DJ_PORTAL_HTML = r"""<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MALVO.EU RADIO – DJ Portal</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#0b0d14;
  --bg2:#11141f;
  --card:#151827;
  --card2:#1a1f32;
  --line:#2a3050;
  --line2:#3a4262;
  --text:#f0f2ff;
  --soft:#c5c9dc;
  --mute:#8b93b0;
  --cyan:#22e3ff;
  --cyan-dim:rgba(34,227,255,.12);
  --pink:#ff4fd8;
  --pink-dim:rgba(255,79,216,.12);
  --green:#2d8a59;
  --danger:#ff4fd8;
  --radius:18px;
  --shadow:0 18px 40px rgba(0,0,0,.28);
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{
  min-height:100vh;
  background:
    radial-gradient(ellipse 80% 50% at 50% -10%, #1a2248 0%, transparent 55%),
    radial-gradient(ellipse 40% 30% at 90% 20%, rgba(34,227,255,.06) 0%, transparent 50%),
    var(--bg);
  color:var(--text);
  font:15px/1.5 'Space Grotesk', system-ui, sans-serif;
}
a{color:var(--cyan);text-decoration:none}
a:hover{text-decoration:underline}

/* Header */
.top{
  position:sticky;top:0;z-index:20;
  display:flex;align-items:center;justify-content:space-between;gap:16px;
  padding:18px 6%;
  background:rgba(11,13,20,.82);
  backdrop-filter:blur(18px);
  border-bottom:1px solid var(--line);
}
.brand{display:flex;align-items:center;gap:12px}
.brand-badge{
  width:42px;height:42px;border-radius:12px;
  background:linear-gradient(135deg,var(--cyan),var(--pink));
  display:grid;place-items:center;font-size:20px;
  box-shadow:0 0 24px rgba(34,227,255,.25);
}
.brand h1{margin:0;font-size:1.15rem;font-weight:700;letter-spacing:.2px}
.brand p{margin:2px 0 0;font-size:.78rem;color:var(--mute)}

/* Layout */
main{max-width:920px;margin:0 auto;padding:28px 18px 60px}

/* Notice */
#notice{
  min-height:0;
  margin:0 0 16px;
  padding:0;
  border-radius:12px;
  color:var(--soft);
  font-size:.92rem;
  transition:all .2s;
}
#notice:not(:empty){
  padding:12px 16px;
  background:var(--cyan-dim);
  border:1px solid rgba(34,227,255,.25);
  color:var(--cyan);
}

/* Cards */
.card{
  background:linear-gradient(160deg,var(--card) 0%, var(--card2) 100%);
  border:1px solid var(--line);
  border-radius:var(--radius);
  padding:22px 22px 20px;
  margin-bottom:16px;
  box-shadow:var(--shadow);
}
.card h2{
  margin:0 0 6px;
  font-size:1.2rem;
  font-weight:700;
}
.card h3{
  margin:0 0 14px;
  font-size:1rem;
  font-weight:600;
  display:flex;align-items:center;gap:8px;
}
.card .sub{margin:0 0 18px;color:var(--mute);font-size:.9rem}

/* Login */
#login{max-width:420px;margin:40px auto}
#login .card{padding:28px 26px}
.logo-row{
  text-align:center;margin-bottom:22px;
}
.logo-row .icon{
  width:64px;height:64px;border-radius:18px;margin:0 auto 14px;
  background:linear-gradient(135deg,var(--cyan),var(--pink));
  display:grid;place-items:center;font-size:28px;
  box-shadow:0 0 32px rgba(34,227,255,.3);
}
.logo-row h2{margin:0;font-size:1.35rem}
.logo-row p{margin:6px 0 0;color:var(--mute);font-size:.9rem}

/* Form */
label{
  display:block;
  margin:0 0 6px;
  font-size:.78rem;
  font-weight:500;
  color:var(--mute);
  letter-spacing:.3px;
  text-transform:uppercase;
}
input,textarea,select{
  width:100%;
  padding:13px 14px;
  margin:0 0 14px;
  border-radius:12px;
  border:1px solid var(--line2);
  background:#0c0f1a;
  color:var(--text);
  font:inherit;
  transition:border-color .15s, box-shadow .15s;
}
input:focus,textarea:focus,select:focus{
  outline:none;
  border-color:var(--cyan);
  box-shadow:0 0 0 3px rgba(34,227,255,.15);
}
textarea{min-height:110px;resize:vertical}

/* Buttons */
button,.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;
  padding:12px 18px;
  border:0;
  border-radius:12px;
  background:linear-gradient(135deg,var(--cyan),#1ab8d4);
  color:#0b0d14;
  font:600 0.95rem 'Space Grotesk', system-ui, sans-serif;
  cursor:pointer;
  transition:transform .12s, box-shadow .12s, filter .12s;
  box-shadow:0 6px 20px rgba(34,227,255,.2);
}
button:hover,.btn:hover{filter:brightness(1.06);transform:translateY(-1px)}
button:active{transform:translateY(0)}
button.ghost{
  background:transparent;
  color:var(--soft);
  border:1px solid var(--line2);
  box-shadow:none;
}
button.ghost:hover{border-color:var(--cyan);color:var(--cyan);filter:none}
button.danger{
  background:linear-gradient(135deg,var(--pink),#d63ab8);
  color:#0b0d14;
  box-shadow:0 6px 20px rgba(255,79,216,.2);
}
button.full{width:100%}
.btn-row{display:flex;gap:10px;flex-wrap:wrap;margin-top:4px}

/* Portal header row */
.portal-head{
  display:flex;align-items:flex-start;justify-content:space-between;gap:14px;
  margin-bottom:6px;
}
.portal-head h2{margin:0;font-size:1.35rem}
.portal-head .sub{margin:4px 0 0}

/* Info grid */
.info-grid{
  display:grid;
  grid-template-columns:repeat(2,1fr);
  gap:12px;
  margin:18px 0 8px;
}
@media(min-width:640px){
  .info-grid{grid-template-columns:repeat(4,1fr)}
}
.info-item{
  background:rgba(12,15,26,.7);
  border:1px solid var(--line);
  border-radius:14px;
  padding:14px 14px 12px;
}
.info-item small{
  display:block;
  font-size:.72rem;
  text-transform:uppercase;
  letter-spacing:.4px;
  color:var(--mute);
  margin-bottom:6px;
}
.info-item strong{
  display:block;
  font-size:1.02rem;
  font-weight:600;
  color:var(--text);
  word-break:break-word;
}
#email:not(:empty){
  display:inline-block;
  margin-top:8px;
  padding:6px 12px;
  background:var(--cyan-dim);
  border-radius:999px;
  color:var(--cyan);
  font-size:.88rem;
}

/* Bio */
.bio-box{
  background:rgba(12,15,26,.55);
  border:1px solid var(--line);
  border-radius:14px;
  padding:14px 16px;
  color:var(--soft);
  min-height:48px;
  white-space:pre-wrap;
}

/* Schedule items */
.sched-item{
  background:rgba(12,15,26,.7);
  border:1px solid var(--line);
  border-radius:14px;
  padding:14px 16px;
  margin-bottom:10px;
}
.sched-item:last-child{margin-bottom:0}
.sched-item b{display:block;font-size:1rem;margin-bottom:4px}
.sched-item .when{color:var(--cyan);font-size:.88rem;margin-bottom:4px}
.sched-item .desc{color:var(--mute);font-size:.9rem;margin:0}

/* Links card */
.links p{margin:0 0 8px;color:var(--soft)}
.links p:last-child{margin-bottom:0}
.links code,.links .mono{
  font-family:ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size:.88rem;
  color:var(--cyan);
  word-break:break-all;
}

.hidden{display:none!important}

/* Footer note */
.foot{
  text-align:center;
  margin-top:28px;
  color:var(--mute);
  font-size:.82rem;
}

/* ========== Animations ========== */
@keyframes fadeInUp {
  from { opacity: 0; transform: translateY(18px); }
  to   { opacity: 1; transform: translateY(0); }
}
@keyframes fadeIn {
  from { opacity: 0; }
  to   { opacity: 1; }
}
@keyframes scaleIn {
  from { opacity: 0; transform: scale(.94); }
  to   { opacity: 1; transform: scale(1); }
}
@keyframes softGlow {
  0%, 100% { box-shadow: 0 0 24px rgba(34,227,255,.22); }
  50%      { box-shadow: 0 0 36px rgba(255,79,216,.28); }
}
@keyframes slideDown {
  from { opacity: 0; max-height: 0; padding-top: 0; padding-bottom: 0; margin-bottom: 0; }
  to   { opacity: 1; max-height: 120px; }
}
@keyframes shimmer {
  0%   { background-position: -200% 0; }
  100% { background-position: 200% 0; }
}
@keyframes pulseDot {
  0%, 100% { transform: scale(1); opacity: 1; }
  50%      { transform: scale(1.25); opacity: .7; }
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }
}

.top {
  animation: fadeIn .45s ease both;
}
#login .card {
  animation: scaleIn .5s cubic-bezier(.22,1,.36,1) both;
}
#portal .card {
  opacity: 0;
  animation: fadeInUp .55s cubic-bezier(.22,1,.36,1) both;
}
#portal .card:nth-child(1) { animation-delay: .05s; }
#portal .card:nth-child(2) { animation-delay: .12s; }
#portal .card:nth-child(3) { animation-delay: .18s; }
#portal .card:nth-child(4) { animation-delay: .24s; }
#portal .card:nth-child(5) { animation-delay: .30s; }
#portal .card:nth-child(6) { animation-delay: .36s; }

.brand-badge {
  animation: softGlow 3.2s ease-in-out infinite;
}
#login .logo-row .icon {
  animation: softGlow 3.2s ease-in-out infinite, scaleIn .55s cubic-bezier(.22,1,.36,1) both;
}

.info-item {
  transition: transform .2s ease, border-color .2s ease, background .2s ease;
}
.info-item:hover {
  transform: translateY(-3px);
  border-color: rgba(34,227,255,.35);
  background: rgba(34,227,255,.06);
}

.sched-item {
  transition: transform .18s ease, border-color .18s ease;
}
.sched-item:hover {
  transform: translateX(4px);
  border-color: rgba(34,227,255,.3);
}

button, .btn {
  transition: transform .15s ease, box-shadow .2s ease, filter .15s ease, background .2s ease;
}
button:hover, .btn:hover {
  filter: brightness(1.08);
  transform: translateY(-2px);
  box-shadow: 0 10px 28px rgba(34,227,255,.32);
}
button:active, .btn:active {
  transform: translateY(0) scale(.98);
}
button.ghost:hover {
  box-shadow: 0 0 0 1px rgba(34,227,255,.4), 0 8px 20px rgba(34,227,255,.12);
}
button.danger:hover {
  box-shadow: 0 10px 28px rgba(255,79,216,.35);
}

#notice:not(:empty) {
  animation: fadeInUp .35s ease both;
}

input, textarea {
  transition: border-color .18s ease, box-shadow .18s ease, background .18s ease;
}
input:focus, textarea:focus {
  border-color: var(--cyan);
  box-shadow: 0 0 0 3px rgba(34,227,255,.18);
}

.card {
  transition: border-color .25s ease, box-shadow .25s ease;
}
.card:hover {
  border-color: rgba(42,48,80,.95);
  box-shadow: 0 22px 48px rgba(0,0,0,.34);
}

/* subtle loading shimmer for schedule placeholder */
.sched-loading {
  background: linear-gradient(90deg, transparent, rgba(34,227,255,.08), transparent);
  background-size: 200% 100%;
  animation: shimmer 1.4s linear infinite;
  border-radius: 12px;
  min-height: 48px;
}


/* MALVO motion system */
.malvo-particles{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:0;opacity:.24;mix-blend-mode:screen}
.malvo-loader,.malvo-transition{position:fixed;inset:0;z-index:99999;display:grid;place-items:center;background:rgba(5,7,18,.97);backdrop-filter:blur(14px);transition:opacity .28s ease,visibility .28s ease}
.malvo-loader.is-hidden,.malvo-transition.is-hidden{opacity:0;visibility:hidden;pointer-events:none}
.malvo-loader-inner{text-align:center;color:#eef2ff;font:700 13px Arial,sans-serif;letter-spacing:.2em}
.malvo-loader-mark{width:62px;height:62px;margin:0 auto 18px;border:3px solid rgba(89,210,255,.18);border-top-color:#45d7ff;border-right-color:#a18bff;border-radius:50%;box-shadow:0 0 24px rgba(69,215,255,.28);animation:malvo-spin .9s linear infinite}
.malvo-loader-name{font-size:clamp(16px,3vw,22px);letter-spacing:.12em;text-shadow:0 0 18px rgba(82,205,255,.55)}
.malvo-loader-sub{margin-top:8px;color:#9daaca;font-size:10px;letter-spacing:.25em}
@keyframes malvo-spin{to{transform:rotate(360deg)}}
@keyframes malvo-glow-pulse{0%,100%{box-shadow:0 0 0 rgba(68,207,255,0)}50%{box-shadow:0 0 24px rgba(68,207,255,.2)}}
@keyframes malvo-eq{0%,100%{transform:scaleY(.22)}50%{transform:scaleY(1)}}
@keyframes malvo-wave{0%,100%{transform:scaleY(.18);opacity:.55}50%{transform:scaleY(1);opacity:1}}
button,a,.btn,.tab,.primary{transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease,filter .2s ease}
button:hover,a:hover,.btn:hover,.tab:hover,.primary:hover{filter:brightness(1.13);text-shadow:0 0 10px rgba(88,207,255,.22)}
button:hover,.btn:hover,.tab:hover,.primary:hover{transform:translateY(-2px);box-shadow:0 8px 26px rgba(66,179,255,.16),0 0 0 1px rgba(139,117,255,.18)}
a:hover{color:#8ce8ff}
.panel,.card,.player,.application,.wish,.official-server,.team-card,.channel-card{animation:malvo-glow-pulse 7s ease-in-out infinite}
.malvo-equalizer{height:24px;display:flex;align-items:center;justify-content:center;gap:4px;margin:10px 0 2px;color:#63dcff}
.malvo-equalizer span{display:block;width:4px;height:100%;border-radius:8px;background:linear-gradient(180deg,#b79aff,#55dcff);transform:scaleY(.2);animation:malvo-eq .8s ease-in-out infinite;animation-play-state:paused;box-shadow:0 0 9px rgba(75,210,255,.5)}
.malvo-equalizer span:nth-child(3n){animation-duration:.58s}.malvo-equalizer span:nth-child(3n+1){animation-duration:1.02s}.malvo-equalizer span:nth-child(4n){animation-delay:-.4s}
.player.is-playing .malvo-equalizer span{animation-play-state:running}
.malvo-waveform{height:26px;display:flex;align-items:center;justify-content:center;gap:3px;margin:7px auto 0;max-width:210px;opacity:.7}
.malvo-waveform i{display:block;width:3px;height:100%;border-radius:6px;background:linear-gradient(180deg,#ae8cff,#4fdcff);transform:scaleY(.18);animation:malvo-wave .9s ease-in-out infinite;animation-play-state:paused}
.is-playing .malvo-waveform i{animation-play-state:running}
.malvo-waveform i:nth-child(4n){animation-delay:-.45s}.malvo-waveform i:nth-child(3n){animation-duration:.65s}
@media(hover:none){button:hover,a:hover,.btn:hover,.tab:hover,.primary:hover{transform:none;box-shadow:none}}
@media(prefers-reduced-motion:reduce){.malvo-particles{display:none}*,*::before,*::after{scroll-behavior:auto!important;animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}.malvo-loader,.malvo-transition{transition:none!important}}

/* DJ Portal dashboard refresh */
main{max-width:1180px;padding-top:34px}
#portal{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;align-items:start}
#portal>.card{margin:0;min-width:0}
#portal>.card:first-child,#djSchedulePanel,#portal>.card.links{grid-column:1/-1}
#portal>.card:first-child{background:linear-gradient(125deg,rgba(26,37,77,.96),rgba(22,18,49,.96));border-color:rgba(95,177,255,.25)}
#portal .info-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
#portal .info-item{min-width:0}
.dj-section-kicker{font-size:.68rem;letter-spacing:.2em;color:#7e9cff;font-weight:800;margin-bottom:8px}
.dj-player-row{display:flex;align-items:center;gap:16px;padding:17px;border-radius:16px;background:linear-gradient(110deg,rgba(31,53,92,.62),rgba(54,34,91,.42));border:1px solid rgba(112,154,255,.22)}
.dj-play-button{width:54px;height:54px;border-radius:50%;font-size:20px;flex:none;background:linear-gradient(135deg,#35d9ff,#8b70ff);box-shadow:0 0 24px rgba(77,169,255,.28)}
.dj-player-meta{display:flex;flex-direction:column;gap:3px;min-width:0}.dj-player-meta span{color:var(--mute);font-size:.8rem}
.dj-equalizer{margin-left:auto;height:32px;display:flex;align-items:center;gap:4px}.dj-equalizer i{display:block;width:4px;height:30%;border-radius:8px;background:linear-gradient(#b38cff,#45d9ff)}.dj-equalizer i:nth-child(2){height:65%}.dj-equalizer i:nth-child(3){height:90%}.dj-equalizer i:nth-child(4){height:48%}
#djPlayerPanel.is-playing .dj-equalizer i{animation:malvo-eq .65s ease-in-out infinite}#djPlayerPanel.is-playing .dj-equalizer i:nth-child(2){animation-delay:-.3s}#djPlayerPanel.is-playing .dj-equalizer i:nth-child(3){animation-delay:-.5s}
.dj-live-top{display:flex;align-items:center;justify-content:space-between;gap:12px}.dj-live-top h3{margin-bottom:0}.dj-live-badge{font-size:.68rem;letter-spacing:.12em;font-weight:800;border:1px solid rgba(151,160,185,.3);border-radius:999px;padding:6px 11px;color:#aab3c9;background:rgba(120,130,160,.08)}
#djLivePanel.is-live .dj-live-badge{color:#5dffb0;border-color:rgba(93,255,176,.38);background:rgba(93,255,176,.09);box-shadow:0 0 18px rgba(93,255,176,.12)}
.dj-live-title-info{font-size:1.15rem;font-weight:700;margin:16px 0 10px;color:#e7eaff}
#djWishPanel{border-color:rgba(139,112,255,.24)}
#djWishToggle{background:linear-gradient(110deg,#5b82ff,#936bff)}
@media(max-width:720px){main{padding:18px 13px 42px}#portal{grid-template-columns:1fr;gap:13px}#portal>.card:first-child,#djSchedulePanel,#portal>.card.links{grid-column:auto}#portal .info-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.card{padding:18px}.portal-head{align-items:flex-start;gap:12px}.dj-player-row{padding:13px}}


/* MALVO MOTION SYSTEM – Neon Blau/Lila, dezent und performant */
:root{--malvo-cyan:#22d3ff;--malvo-violet:#9b5cff;--malvo-glow:rgba(34,211,255,.16)}
@keyframes malvoAmbient{0%,100%{opacity:.48;transform:translate3d(0,0,0) scale(1);background-position:0 0,0 0,0 0,0 0}50%{opacity:.82;transform:translate3d(1%,-.7%,0) scale(1.045);background-position:2% 1%,-2% 2%,90px 55px,-75px 65px}}
@keyframes malvoRise{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:translateY(0)}}
@keyframes malvoPulse{0%,100%{box-shadow:0 0 0 rgba(34,211,255,0)}50%{box-shadow:0 0 22px rgba(34,211,255,.18),0 0 34px rgba(155,92,255,.12)}}
@keyframes malvoBorder{0%,100%{border-color:rgba(34,211,255,.18)}50%{border-color:rgba(155,92,255,.5)}}
body{isolation:isolate}
body:before{content:"";position:fixed;inset:-18%;z-index:-1;pointer-events:none;background:radial-gradient(ellipse at 12% 18%,rgba(34,211,255,.16),transparent 38%),radial-gradient(ellipse at 88% 78%,rgba(155,92,255,.17),transparent 40%),radial-gradient(circle,rgba(125,211,252,.22) 1px,transparent 1.8px),radial-gradient(circle,rgba(167,139,250,.18) 1px,transparent 1.8px);background-size:100% 100%,100% 100%,180px 180px,260px 260px;background-position:0 0,0 0,0 0,0 0;animation:malvoAmbient 22s ease-in-out infinite;will-change:transform,opacity,background-position}
.panel,.card,.tool-panel,.hero,.malvo-onair,.player,.wish,.day,.tr{transition:transform .28s ease,border-color .28s ease,box-shadow .28s ease}
.panel:hover,.card:hover,.tool-panel:hover,.player:hover,.wish:hover,.day:hover,.tr:hover{transform:translateY(-3px);border-color:rgba(34,211,255,.42);box-shadow:0 12px 34px rgba(0,0,0,.2),0 0 24px rgba(34,211,255,.08)}
button,.btn,.primary{transition:transform .22s ease,box-shadow .22s ease,filter .22s ease}
button:hover,.btn:hover,.primary:hover{transform:translateY(-2px);filter:brightness(1.08);box-shadow:0 0 20px rgba(34,211,255,.2),0 0 28px rgba(155,92,255,.12)}
.admin-login,#login,.login-card{animation:malvoRise .65s cubic-bezier(.2,.8,.2,1) both}
.dash-welcome,.portal-head,.hero{animation:malvoRise .7s ease both}
.grid>.panel:nth-child(1),.info-grid>.card:nth-child(1){animation:malvoRise .55s .04s both}
.grid>.panel:nth-child(2),.info-grid>.card:nth-child(2){animation:malvoRise .55s .1s both}
.grid>.panel:nth-child(3),.info-grid>.card:nth-child(3){animation:malvoRise .55s .16s both}
.grid>.panel:nth-child(4),.info-grid>.card:nth-child(4){animation:malvoRise .55s .22s both}
@media(hover:none){.panel:hover,.card:hover,.tool-panel:hover,.player:hover,.wish:hover,.day:hover,.tr:hover,button:hover,.btn:hover,.primary:hover{transform:none;box-shadow:none;filter:none}}
@media(prefers-reduced-motion:reduce){body:before{animation:none!important}.panel,.card,.tool-panel,.hero,.malvo-onair,.player,.wish,.day,.tr,button,.btn,.primary,.admin-login,#login,.login-card,.dash-welcome,.portal-head,.grid>.panel,.info-grid>.card{animation:none!important;transition:none!important;transform:none!important}}


/* MALVO DJ PORTAL – VISUAL POLISH 2026 */
:root{--dj-blue:#43d8ff;--dj-purple:#9b78ff;--dj-glass:rgba(17,22,42,.82)}
html{scroll-behavior:smooth}
body{background-color:#080b16}
.top{padding:14px clamp(16px,5vw,64px);background:rgba(7,10,22,.86);border-bottom:1px solid rgba(89,164,255,.2);box-shadow:0 10px 35px rgba(0,0,0,.2)}
.brand-badge{border-radius:15px;background:linear-gradient(140deg,#36dfff 0%,#687dff 52%,#bd75ff 100%);box-shadow:0 0 28px rgba(70,174,255,.28)}
.brand h1{letter-spacing:.07em}
main{max-width:1240px;padding:38px 22px 76px}
#portal{gap:20px}
#portal>.card{position:relative;overflow:hidden;background:linear-gradient(145deg,rgba(20,27,51,.96),rgba(12,17,34,.96));border:1px solid rgba(112,145,220,.19);border-radius:22px;box-shadow:0 18px 48px rgba(0,0,0,.24),inset 0 1px 0 rgba(255,255,255,.025);padding:24px}
#portal>.card:before{content:"";position:absolute;inset:0 auto auto 22px;width:78px;height:2px;background:linear-gradient(90deg,var(--dj-blue),var(--dj-purple));opacity:.8}
#portal>.card:hover{border-color:rgba(92,191,255,.4);box-shadow:0 22px 55px rgba(0,0,0,.3),0 0 28px rgba(67,160,255,.07);transform:translateY(-3px)}
#portal>.card:first-child{background:radial-gradient(ellipse at 92% 5%,rgba(124,93,255,.2),transparent 38%),linear-gradient(120deg,rgba(20,39,76,.98),rgba(21,19,49,.98));border-color:rgba(94,177,255,.3);padding:28px}
#portal>.card:first-child .portal-head{align-items:center;margin-bottom:16px}
#portal>.card:first-child .portal-head h2{font-size:clamp(1.35rem,3vw,1.9rem);letter-spacing:-.025em}
#portal>.card:first-child .portal-head .sub{font-size:.94rem}
#portal .info-grid{grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-top:22px}
#portal .info-item{background:rgba(6,12,29,.54);border:1px solid rgba(119,158,235,.16);border-radius:16px;padding:16px;min-height:88px}
#portal .info-item small{letter-spacing:.08em}
#portal .info-item strong{font-size:1.13rem}
#portal .info-item:hover{border-color:rgba(67,216,255,.48);box-shadow:0 0 22px rgba(67,216,255,.08)}
#portal .card h3{font-size:1.06rem;letter-spacing:-.01em}
#portal .card .sub{line-height:1.65}
#djPlayerPanel .dj-player-row{border-radius:18px;background:linear-gradient(110deg,rgba(27,66,106,.55),rgba(63,40,107,.42));border-color:rgba(105,160,255,.25)}
#djPlayerPanel .dj-play-button{width:60px;height:60px;background:linear-gradient(135deg,#36dfff,#8874ff);box-shadow:0 0 30px rgba(75,178,255,.3)}
#djLivePanel{background:radial-gradient(ellipse at 100% 0,rgba(49,219,170,.08),transparent 45%),linear-gradient(145deg,rgba(20,27,51,.96),rgba(12,17,34,.96))}
#djLivePanel.is-live{border-color:rgba(71,255,173,.38);box-shadow:0 0 28px rgba(71,255,173,.08)}
#djLiveStart{background:linear-gradient(120deg,#ff557e,#ff805d);color:#fff;box-shadow:0 8px 24px rgba(255,85,126,.18)}
#djLiveEnd{border-color:rgba(255,125,146,.35);color:#ff9cad}
#djWishPanel{background:radial-gradient(ellipse at 100% 0,rgba(143,106,255,.13),transparent 45%),linear-gradient(145deg,rgba(20,27,51,.96),rgba(12,17,34,.96))}
#djWishToggle{border-radius:13px}
#djWishList>div,.sched-item{background:rgba(7,13,29,.65);border:1px solid rgba(116,151,222,.18);border-radius:15px;padding:16px}
#djIncomingWishes{min-width:0}
#djWishCount{display:inline-flex;align-items:center;padding:7px 11px;border:1px solid rgba(91,167,255,.2);border-radius:999px;background:rgba(68,139,255,.08)}
#djScheduleList .sched-item{margin-bottom:11px}
input,textarea,select{background:rgba(6,11,25,.82);border-color:rgba(124,150,207,.25);border-radius:13px}
input:focus,textarea:focus,select:focus{border-color:var(--dj-blue);box-shadow:0 0 0 3px rgba(67,216,255,.12),0 0 20px rgba(67,216,255,.06)}
button,.btn{border-radius:13px}
button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:2px solid var(--dj-blue);outline-offset:3px}
#portal>.card.links{background:linear-gradient(110deg,rgba(15,28,52,.96),rgba(26,19,53,.96))}
#portal>.card.links .mono{display:inline-block;padding:5px 8px;border-radius:8px;background:rgba(67,216,255,.07)}
.foot{padding-top:8px;letter-spacing:.1em}
@media(max-width:720px){main{padding:22px 13px 48px}#portal{gap:14px}#portal>.card{padding:19px;border-radius:18px}#portal>.card:first-child{padding:21px}#portal .info-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:420px){.top{padding:12px 14px}.brand h1{font-size:1rem}.brand-badge{width:38px;height:38px}#portal .info-grid{gap:8px}#portal .info-item{padding:12px;min-height:80px}#portal .info-item strong{font-size:1rem}.portal-head{flex-wrap:wrap}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}

/* DJ portal redesign: warm studio-console palette */
:root{--bg:#0b0f10;--bg2:#111716;--card:#151c1a;--card2:#1a2420;--line:#2b3932;--line2:#405147;--text:#f4f4eb;--soft:#cbd2c8;--mute:#9ba99d;--cyan:#f3bd55;--cyan-dim:rgba(243,189,85,.11);--pink:#ff795e;--pink-dim:rgba(255,121,94,.12);--green:#42d99b;--danger:#ff795e;--dj-blue:#f3bd55;--dj-purple:#ff795e;--dj-glass:rgba(20,27,24,.92)}
body{background:radial-gradient(ellipse 75% 42% at 50% -12%,rgba(196,126,49,.16),transparent 65%),radial-gradient(ellipse 38% 30% at 92% 18%,rgba(67,199,147,.07),transparent 70%),#0b0f10}
body:before{background:radial-gradient(ellipse at 10% 18%,rgba(243,189,85,.09),transparent 38%),radial-gradient(ellipse at 90% 78%,rgba(66,217,155,.07),transparent 40%),radial-gradient(circle,rgba(243,189,85,.12) 1px,transparent 1.8px),radial-gradient(circle,rgba(255,121,94,.1) 1px,transparent 1.8px)}
.top{background:rgba(11,15,16,.88);border-bottom-color:rgba(243,189,85,.18);box-shadow:0 12px 36px rgba(0,0,0,.24)}
.brand-badge{background:linear-gradient(140deg,#f3bd55,#ff795e);color:#17140d;box-shadow:0 0 26px rgba(243,189,85,.2);animation:softGlow 4s ease-in-out infinite}
.brand h1{letter-spacing:.1em}.brand p{letter-spacing:.13em;text-transform:uppercase;font-size:.67rem}
main{max-width:1280px;padding-top:34px}
#login{max-width:470px;margin:clamp(38px,9vh,100px) auto}
#login .card{padding:34px;background:linear-gradient(145deg,rgba(27,35,31,.98),rgba(17,23,21,.98));border-color:rgba(243,189,85,.22);box-shadow:0 28px 80px rgba(0,0,0,.45),inset 0 1px rgba(255,255,255,.035)}
#login .logo-row .icon{border-radius:20px;background:linear-gradient(135deg,#f3bd55,#ff795e);color:#17140d;box-shadow:0 0 28px rgba(243,189,85,.19);animation:scaleIn .55s cubic-bezier(.22,1,.36,1) both}
#login .logo-row h2{font-size:1.55rem;letter-spacing:-.04em}
#login .logo-row p{max-width:290px;margin:8px auto 0;line-height:1.6}
#login button.full{background:linear-gradient(110deg,#f3bd55,#f09a52);color:#17140d;box-shadow:0 8px 24px rgba(243,189,85,.16)}
#portal{gap:16px}
#portal>.card{background:linear-gradient(150deg,rgba(24,32,28,.98),rgba(17,23,21,.98));border-color:rgba(153,177,157,.15);border-radius:20px;box-shadow:0 18px 45px rgba(0,0,0,.24),inset 0 1px rgba(255,255,255,.025);padding:24px}
#portal>.card:before{background:linear-gradient(90deg,#f3bd55,#42d99b);width:64px;left:24px}
#portal>.card:first-child{background:radial-gradient(ellipse at 95% 0,rgba(243,189,85,.12),transparent 38%),linear-gradient(125deg,#1d2822,#141c18 68%,#1b211a);border-color:rgba(243,189,85,.25);padding:30px}
#portal>.card:first-child .portal-head h2{font-size:clamp(1.5rem,3vw,2.1rem);letter-spacing:-.05em}
#portal>.card:first-child .portal-head .sub{color:#b4c0b5}
#portal .info-item{background:rgba(8,13,11,.48);border-color:rgba(161,183,164,.13);border-radius:14px;min-height:90px}
#portal .info-item:hover{background:rgba(243,189,85,.055);border-color:rgba(243,189,85,.38);box-shadow:0 8px 24px rgba(0,0,0,.16)}
#portal .info-item small{color:#9eaa9f;letter-spacing:.09em}
#portal .info-item strong{color:#f4f4eb}
.dj-section-kicker{color:#e4b85c;letter-spacing:.19em}
#djPlayerPanel .dj-player-row{background:linear-gradient(110deg,rgba(49,58,43,.62),rgba(40,42,30,.4));border-color:rgba(243,189,85,.2)}
#djPlayerPanel .dj-play-button{background:linear-gradient(135deg,#f3bd55,#f08b54);color:#17140d;box-shadow:0 0 28px rgba(243,189,85,.2)}
#djPlayerPanel.is-playing .dj-play-button{box-shadow:0 0 0 6px rgba(66,217,155,.1),0 0 30px rgba(66,217,155,.2)}
.dj-equalizer i{background:linear-gradient(#f3bd55,#42d99b)}
#djLivePanel{background:radial-gradient(ellipse at 100% 0,rgba(66,217,155,.09),transparent 44%),linear-gradient(150deg,rgba(24,32,28,.98),rgba(17,23,21,.98))}
#djLivePanel.is-live{border-color:rgba(66,217,155,.42);box-shadow:0 0 28px rgba(66,217,155,.09)}
#djLivePanel.is-live .dj-live-badge{color:#62eaae;border-color:rgba(66,217,155,.45);background:rgba(66,217,155,.1)}
#djBotStatusPanel.is-bot-online{border-color:rgba(66,217,155,.32);background:radial-gradient(ellipse at 100% 0,rgba(66,217,155,.08),transparent 44%),linear-gradient(150deg,rgba(24,32,28,.98),rgba(17,23,21,.98))}
#djBotStatusPanel .dj-live-badge.is-live{color:#62eaae;border-color:rgba(66,217,155,.45);background:rgba(66,217,155,.1)}
.dj-bot-last-seen{display:block;color:#9ba99d;font-size:.78rem}
#djLiveStart{background:linear-gradient(120deg,#ff795e,#f0a24f);color:#1b130f;box-shadow:0 8px 24px rgba(255,121,94,.15)}
#djLiveEnd{border-color:rgba(255,121,94,.34);color:#ff9b83}
#djWishPanel{background:radial-gradient(ellipse at 100% 0,rgba(243,189,85,.09),transparent 45%),linear-gradient(150deg,rgba(24,32,28,.98),rgba(17,23,21,.98));border-color:rgba(243,189,85,.18)}
#djWishToggle{background:linear-gradient(110deg,#e7b44f,#db9651);color:#1b170d;box-shadow:0 8px 22px rgba(243,189,85,.12)}
#djWishCount{border-color:rgba(243,189,85,.2);background:rgba(243,189,85,.07);color:#f3d48f}
#djWishList>div,.sched-item{background:rgba(8,13,11,.5);border-color:rgba(161,183,164,.14);border-radius:14px}
.sched-item .when{color:#e9bd62}
input,textarea,select{background:rgba(8,13,11,.72);border-color:rgba(161,183,164,.2)}
input:focus,textarea:focus,select:focus{border-color:#f3bd55;box-shadow:0 0 0 3px rgba(243,189,85,.12),0 0 20px rgba(243,189,85,.05)}
button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline-color:#f3bd55}
#portal>.card.links{background:linear-gradient(110deg,rgba(25,34,29,.98),rgba(20,28,24,.98))}
#portal>.card.links .mono{background:rgba(243,189,85,.07)}
.foot{color:#849187;letter-spacing:.13em}
@media(max-width:720px){main{padding:20px 13px 44px}#portal{gap:13px}#portal>.card{padding:19px;border-radius:17px}#portal>.card:first-child{padding:22px}#login .card{padding:27px 22px}}
@media(prefers-reduced-motion:reduce){#portal>.card:hover,.info-item:hover,.sched-item:hover{transform:none}}

</style>
</head>
<body>
<header class="top">
  <div class="brand">
    <div class="brand-badge">🎛</div>
    <div>
      <h1>MALVO.EU RADIO</h1>
      <p>Studio Control · DJ Portal</p>
    </div>
  </div>
  <button class="ghost" type="button" onclick="location.href='/'">Zur Radio-Seite</button>
</header>

<main>
  <p id="notice"></p>

  <section id="login">
    <div class="card">
      <div class="logo-row">
        <div class="icon">🎧</div>
        <h2>DJ-Anmeldung</h2>
        <p>Melde dich mit deinem persönlichen DJ-Zugang an.</p>
      </div>
      <label for="username">Benutzername</label>
      <input id="username" autocomplete="username" placeholder="Dein Login">
      <label for="password">Passwort</label>
      <input id="password" type="password" autocomplete="current-password" placeholder="••••••••••••••">
      <button class="full" type="button" onclick="login()">Anmelden</button>
    </div>
  </section>

  <section id="portal" class="hidden">
    <div class="card">
      <div class="portal-head">
        <div>
          <h2 id="welcome">Willkommen!</h2>
          <p class="sub">Dein persönlicher DJ-Bereich bei MALVO.EU RADIO</p>
        </div>
        <button class="ghost" type="button" onclick="logout()">Abmelden</button>
      </div>

      <div class="info-grid">
        <div class="info-item"><small>DJ-Name</small><strong id="djName">–</strong></div>
        <div class="info-item"><small>Musikrichtung</small><strong id="style">–</strong></div>
        <div class="info-item"><small>Sendetag</small><strong id="day">–</strong></div>
        <div class="info-item"><small>Sendezeit</small><strong id="time">–</strong></div>
        <div class="info-item"><small>🎧 Live-Hörer</small><strong id="djListenerCount">–</strong><small id="djListenerUpdated">laut.fm · wird geladen</small></div>
      </div>
      <div id="email"></div>
    </div>

    <div class="card" id="djBotStatusPanel">
      <div class="dj-live-top"><div><div class="dj-section-kicker">VERBINDUNG ZUM STUDIO-PC</div><h3>🤖 Radio-Bot</h3></div><span id="djBotStatusBadge" class="dj-live-badge">WIRD GEPRÜFT</span></div>
      <p id="djBotStatusText" class="sub" aria-live="polite">Bot-Status wird geladen …</p>
      <small id="djBotLastSeen" class="dj-bot-last-seen"></small>
    </div>

    <div class="card" id="djWishPanel">
      <h3>🎵 Wunschbox steuern</h3>
      <p class="sub">Du kannst die öffentliche Wunschbox auf der Startseite öffnen oder vorübergehend schließen.</p>
      <p id="djWishState" class="sub" aria-live="polite">Status wird geladen …</p>
      <button id="djWishToggle" type="button" onclick="toggleDJWishbox()">Wunschbox …</button>
    </div>

    <div class="card" id="djIncomingWishes">
      <div class="portal-head"><div><h3>📨 Eingehende Musikwünsche</h3><p class="sub">Neue Wünsche von der Startseite erscheinen hier automatisch.</p></div><button class="ghost" type="button" onclick="loadDJWishes()">↻ Aktualisieren</button></div>
      <p id="djWishCount" class="sub" aria-live="polite">Wünsche werden geladen …</p>
      <div id="djWishList" aria-live="polite"><p class="sub">Lade Musikwünsche …</p></div>
    </div>

    <div class="card" id="djPlayerPanel">
      <div class="dj-section-kicker">MALVO.EU RADIO · PLAYER</div>
      <h3>🎶 Radio-Stream</h3>
      <p class="sub">Höre den MALVO.EU RADIO-Stream direkt in deinem DJ-Portal.</p>
      <div class="dj-player-row">
        <button id="djStreamButton" class="dj-play-button" type="button" onclick="toggleDJStream()">▶</button>
        <div class="dj-player-meta"><strong id="djStreamState">Stream bereit</strong><span>laut.fm · vexorahost</span></div>
        <div class="dj-equalizer" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i></div>
      </div>
      <audio id="djStream" preload="none" src="https://stream.laut.fm/vexorahost"></audio>
    </div>

    <div class="card" id="djLivePanel">
      <div class="dj-live-top"><div><div class="dj-section-kicker">STUDIOSTATUS</div><h3>🔴 Mein Live-Status</h3></div><span id="djLiveBadge" class="dj-live-badge">OFF AIR</span></div>
      <div id="djLiveTitleInfo" class="dj-live-title-info">Aktuell keine Live-Sendung</div>
      <p class="sub">Mit „LIVE GEHEN“ wird dein Sendestatus auf der MALVO-Startseite angezeigt. Der Knopf startet nicht selbst den Audiostream.</p>
      <label for="djLiveTitle">Sendungsname (optional)</label>
      <input id="djLiveTitle" maxlength="180" placeholder="z. B. MALVO Nightmix">
      <p id="djLiveState" class="sub" aria-live="polite">Live-Status wird geladen …</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button id="djLiveStart" type="button" onclick="startDJLive()">🔴 LIVE GEHEN</button>
        <button id="djLiveEnd" class="ghost" type="button" onclick="stopDJLive()" hidden>LIVE BEENDEN</button>
      </div>
    </div>

    <div class="card">
      <h3>👤 Über mich</h3>
      <div id="djBioText" class="bio-box">Noch keine Beschreibung hinterlegt.</div>
    </div>

    <div class="card">
      <h3>🖼️ Mein Profilbild</h3>
      <p class="sub">Lade ein eigenes Bild hoch (PNG, JPG oder WebP, maximal 1,5 MB).</p>
      <div style="display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:14px">
        <img id="djAvatarPreview" alt="Dein Profilbild" src="" style="width:104px;height:104px;object-fit:cover;border-radius:50%;border:2px solid var(--cyan);background:#0c0f1a">
        <div style="flex:1;min-width:180px"><label for="djAvatarFile">Bild auswählen</label><input id="djAvatarFile" type="file" accept="image/png,image/jpeg,image/webp"><button type="button" onclick="uploadDJAvatar()">Profilbild speichern</button></div>
      </div>
    </div>

    <div class="card">
      <h3>✏️ Profil bearbeiten</h3>
      <p class="sub">Kurzer Text über dich – sichtbar für das Team und optional auf der Website.</p>
      <label for="djDisplayNameInput">Dein DJ-Name</label>
      <input id="djDisplayNameInput" maxlength="120" placeholder="Dein angezeigter DJ-Name">
      <label for="djBioInput">Bio / Über mich</label>
      <textarea id="djBioInput" maxlength="1500" placeholder="Schreib etwas über deinen Stil, deine Shows …"></textarea>
      <button type="button" onclick="saveDJProfile()">Profil speichern</button>
    </div>

    <div class="card">
      <h3>🗓️ Mein Sendeplan</h3>
      <p class="sub">Trage deine eigenen Sendungen ein. Deine Termine erscheinen nach dem Speichern auch auf der öffentlichen Website.</p>
      <label for="djShowTitle">Name der Sendung</label>
      <input id="djShowTitle" maxlength="180" placeholder="z. B. MALVO Nightmix">
      <label for="djShowStart">Beginn</label>
      <input id="djShowStart" type="datetime-local">
      <label for="djShowEnd">Ende</label>
      <input id="djShowEnd" type="datetime-local">
      <label for="djShowDescription">Beschreibung (optional)</label>
      <textarea id="djShowDescription" maxlength="2000" placeholder="Worum geht es in deiner Sendung?"></textarea>
      <button type="button" onclick="createDJShow()">Sendung eintragen</button>
      <p class="sub" style="margin-top:14px">Deine kommenden Sendetermine</p>
      <div id="djScheduleList"><div class="sched-loading"></div></div>
    </div>

    <div class="card">
      <h3>🔐 Passwort ändern</h3>
      <p class="sub">Mindestens 14 Zeichen. Nach dem ersten Login bitte das Startpasswort ändern.</p>
      <label for="oldPassword">Aktuelles Passwort</label>
      <input id="oldPassword" type="password" autocomplete="current-password">
      <label for="newPassword">Neues Passwort</label>
      <input id="newPassword" type="password" autocomplete="new-password">
      <button type="button" onclick="changePassword()">Passwort ändern</button>
    </div>

    <div class="card links">
      <h3>📻 MALVO.EU RADIO</h3>
      <p>Website: <a href="https://malvo-eu-radio.ethiodeploy.app" target="_blank" rel="noopener">malvo-eu-radio.ethiodeploy.app</a></p>
      <p>Stream: <span class="mono">https://stream.laut.fm/vexorahost</span></p>
      <p class="sub" style="margin-top:12px;margin-bottom:0">Bei Fragen einfach dem Radio-Team schreiben.</p>
    </div>

    <p class="foot">MALVO.EU RADIO · Dein Sound. Dein Moment.</p>
  </section>
</main>

<script>
let csrf='';
const $=id=>document.getElementById(id);
async function token(){let r=await fetch('/api/dj/csrf');let d=await r.json();csrf=d.csrf_token}
async function api(url,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json','X-CSRF-Token':csrf};let r=await fetch(url,opts);let d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Fehler '+r.status);return d}
function msg(t){$('notice').textContent=t||''}
function show(d){
  $('login').classList.add('hidden');
  $('portal').classList.remove('hidden');
  $('welcome').textContent='Willkommen, '+d.display_name+'!';
  $('djName').textContent=d.display_name||'–';
  $('style').textContent=d.music_style||'Nicht angegeben';
  $('day').textContent=d.show_day||'Noch offen';
  $('time').textContent=d.show_time||'Noch offen';
  $('email').textContent=d.email||'';
  $('djBioText').textContent=d.bio||'Noch keine Beschreibung hinterlegt.';
  $('djDisplayNameInput').value=d.display_name||'';
  $('djBioInput').value=d.bio||'';
  $('djAvatarPreview').src=d.avatar_url || 'data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 width=%22104%22 height=%22104%22%3E%3Crect width=%22104%22 height=%22104%22 rx=%2252%22 fill=%22%231b2036%22/%3E%3Ctext x=%2252%22 y=%2263%22 text-anchor=%22middle%22 font-size=%2240%22 fill=%22%2322e3ff%22%3E'+encodeURIComponent((d.display_name||'DJ').trim().slice(0,1).toUpperCase())+'%3C/text%3E%3C/svg%3E';
  loadDJSchedule();
  loadDJBotStatus();
  if(!window.djBotStatusTimer)window.djBotStatusTimer=setInterval(loadDJBotStatus,30000);
  loadDJLiveStatus();
  loadDJWishbox();
  loadDJWishes();
  if(!window.djWishesTimer)window.djWishesTimer=setInterval(loadDJWishes,30000);
  loadDJListenerCount();
  if(!window.djListenerTimer)window.djListenerTimer=setInterval(loadDJListenerCount,30000);
}
async function loadDJBotStatus(){try{const d=await api('/api/dj/bot-status');const badge=$('djBotStatusBadge');$('djBotStatusPanel').classList.toggle('is-bot-online',!!d.online);badge.classList.toggle('is-live',!!d.online);badge.textContent=d.online?'BOT ONLINE':'BOT OFFLINE';$('djBotStatusText').textContent=d.online?(d.gateway_connected?'Discord verbunden':'Bot läuft, Discord-Verbindung wird aufgebaut.'):'Der Bot meldet sich gerade nicht. Prüfe, ob er auf deinem PC läuft.';$('djBotLastSeen').textContent=d.last_seen_at?'Letzter Kontakt: '+new Date(d.last_seen_at).toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'})+' Uhr · '+d.connected_radios+' LiveKit-Radio(s) verbunden':(d.configured?'Warte auf den ersten Heartbeat vom Bot.':'RADIO_BOT_API_KEY in den Umgebungsvariablen fehlt.')}catch(e){$('djBotStatusText').textContent='Bot-Status konnte nicht geladen werden: '+e.message}}
async function saveDJProfile(){try{const display_name=$('djDisplayNameInput').value.trim();if(display_name.length<2||display_name.length>120)throw Error('Dein DJ-Name muss 2 bis 120 Zeichen haben.');await api('/api/dj/profile',{method:'POST',body:JSON.stringify({display_name,bio:$('djBioInput').value})});$('djBioText').textContent=$('djBioInput').value||'Noch keine Beschreibung hinterlegt.';$('djName').textContent=display_name;$('welcome').textContent='Willkommen, '+display_name+'!';msg('DJ-Name und Profil gespeichert.')}catch(e){msg(e.message)}}
async function uploadDJAvatar(){const f=$('djAvatarFile').files[0];if(!f){msg('Bitte zuerst ein Bild auswählen.');return}const data=new FormData();data.append('avatar',f);try{const r=await fetch('/api/dj/avatar',{method:'POST',headers:{'X-CSRF-Token':csrf},body:data});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Upload fehlgeschlagen.');$('djAvatarPreview').src=d.avatar_url+'?v='+Date.now();$('djAvatarFile').value='';msg('Dein Profilbild wurde gespeichert.')}catch(e){msg(e.message)}}
async function loadDJListenerCount(){try{const r=await fetch('/api/site/listeners',{cache:'no-store'});const d=await r.json();if(!r.ok||!d.available)throw new Error('Hörerzahl nicht verfügbar');$('djListenerCount').textContent=Number(d.listeners).toLocaleString('de-DE');$('djListenerUpdated').textContent='laut.fm · aktuell';}catch(e){$('djListenerCount').textContent='–';$('djListenerUpdated').textContent='Zahl momentan nicht verfügbar';}}
async function loadDJSchedule(){try{$('djScheduleList').innerHTML='<div class="sched-loading"></div>';let r=await fetch('/api/dj/schedule');let d=await r.json();const items=d.items||[];const safe=v=>String(v||'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));$('djScheduleList').innerHTML=items.length?items.map((x,i)=>'<div class="sched-item" style="animation:fadeInUp .4s ease both;animation-delay:'+(i*.06)+'s"><b>'+safe(x.title)+'</b><div class="when">'+safe(x.starts_at)+' – '+safe(x.ends_at)+'</div><p class="desc">'+safe(x.description)+'</p><button class="ghost" type="button" onclick="deleteDJShow('+Number(x.id)+')">Termin löschen</button></div>').join(''):'<p class="sub" style="margin:0">Noch keine Sendetermine eingetragen.</p>'}catch(e){$('djScheduleList').textContent=e.message}}
async function loadDJWishes(){try{const d=await api('/api/dj/wishes');const wishes=d.wishes||[];const pending=wishes.filter(w=>w.status==='new').length;const safe=v=>String(v||'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));$('djWishCount').textContent=pending+' neue Wünsche · '+wishes.length+' insgesamt';$('djWishList').innerHTML=wishes.length?wishes.map(w=>'<article class="sched-item"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>'+safe(w.song_title)+'</b><span class="dj-live-badge '+(w.status==='new'?'is-live':'')+'">'+(w.status==='new'?'NEU':'ERLEDIGT')+'</span></div><div class="when">'+(safe(w.artist)||'Interpret unbekannt')+' · von '+safe(w.requester)+' · '+safe(w.created_at)+'</div>'+(w.message?'<p class="desc">'+safe(w.message)+'</p>':'')+(w.status==='new'?'<button type="button" class="ghost" onclick="completeDJWish('+Number(w.id)+')">✓ Als erledigt markieren</button>':'<button type="button" class="ghost" onclick="reopenDJWish('+Number(w.id)+')">↶ Wieder öffnen</button>')+' <button type="button" class="ghost" onclick="deleteDJWish('+Number(w.id)+')">🗑️ Löschen</button>'+'</article>').join(''):'<p class="sub">Noch keine Musikwünsche eingegangen.</p>';}catch(e){$('djWishCount').textContent=e.message;$('djWishList').textContent='Musikwünsche konnten nicht geladen werden.';}}
async function setDJWishStatus(id,status){try{await api('/api/dj/wishes/'+id,{method:'PATCH',body:JSON.stringify({status})});await loadDJWishes();msg(status==='done'?'Wunsch als erledigt markiert.':'Wunsch wieder geöffnet.')}catch(e){msg(e.message)}}
function completeDJWish(id){return setDJWishStatus(id,'done')}
function reopenDJWish(id){return setDJWishStatus(id,'new')}
async function deleteDJWish(id){if(!confirm('Diesen Musikwunsch wirklich endgültig löschen?'))return;try{await api('/api/dj/wishes/'+id,{method:'DELETE'});await loadDJWishes();msg('Musikwunsch wurde gelöscht.')}catch(e){msg(e.message)}}
async function loadDJWishbox(){try{const d=await api('/api/dj/wishlist');$('djWishState').textContent=d.enabled?'Die Wunschbox ist geöffnet. Besucher können Wünsche senden.':'Die Wunschbox ist geschlossen. Besucher können keine Wünsche senden.';$('djWishToggle').textContent=d.enabled?'🔴 Wunschbox ausschalten':'🟢 Wunschbox einschalten';}catch(e){$('djWishState').textContent=e.message;$('djWishToggle').disabled=true}}
async function toggleDJWishbox(){const b=$('djWishToggle');b.disabled=true;try{const current=await api('/api/dj/wishlist');const d=await api('/api/dj/wishlist',{method:'POST',body:JSON.stringify({enabled:!current.enabled})});await loadDJWishbox();msg(d.enabled?'Wunschbox wurde geöffnet.':'Wunschbox wurde geschlossen.')}catch(e){msg(e.message)}finally{b.disabled=false}}
async function toggleDJStream(){const audio=$('djStream'),button=$('djStreamButton');if(audio.paused){button.disabled=true;$('djStreamState').textContent='Verbinde mit dem Stream …';try{await audio.play();button.textContent='Ⅱ';$('djStreamState').textContent='Stream läuft';$('djPlayerPanel').classList.add('is-playing')}catch(e){$('djStreamState').textContent='Stream konnte nicht gestartet werden. Bitte erneut versuchen.';msg('Der Stream konnte nicht gestartet werden.')}finally{button.disabled=false}}else{audio.pause();audio.src='https://stream.laut.fm/vexorahost';button.textContent='▶';$('djStreamState').textContent='Stream pausiert';$('djPlayerPanel').classList.remove('is-playing')}}
$('djStream').addEventListener('playing',()=>{$('djStreamState').textContent='Stream läuft'});
$('djStream').addEventListener('error',()=>{$('djStreamState').textContent='Stream momentan nicht erreichbar';$('djStreamButton').textContent='▶'});
async function loadDJLiveStatus(){try{const d=await api('/api/dj/live');$('djLiveState').textContent=d.is_mine?'Du bist aktuell LIVE.':d.is_live?'Aktuell sendet '+(d.dj_name||'ein anderer DJ')+'.':'Du bist aktuell nicht live.';$('djLiveStart').hidden=!!d.is_live;$('djLiveEnd').hidden=!d.is_mine;$('djLiveTitle').disabled=!!d.is_live&&!d.is_mine;$('djLivePanel').classList.toggle('is-live',!!d.is_live);$('djLiveBadge').textContent=d.is_live?'ON AIR':'OFF AIR';$('djLiveTitleInfo').textContent=d.is_live?(d.title||'Live-Sendung'):'Aktuell keine Live-Sendung';}catch(e){$('djLiveState').textContent=e.message}}
async function startDJLive(){try{await api('/api/dj/live',{method:'POST',body:JSON.stringify({title:$('djLiveTitle').value})});await loadDJLiveStatus();msg('Dein LIVE-Status ist jetzt auf der Website sichtbar.')}catch(e){msg(e.message)}}
async function stopDJLive(){try{await api('/api/dj/live/end',{method:'POST',body:'{}'});await loadDJLiveStatus();msg('Dein LIVE-Status wurde beendet.')}catch(e){msg(e.message)}}
async function createDJShow(){try{const title=$('djShowTitle').value.trim(),starts=$('djShowStart').value,ends=$('djShowEnd').value;if(!title||!starts||!ends)throw Error('Bitte Name, Beginn und Ende ausfüllen.');await api('/api/dj/schedule',{method:'POST',body:JSON.stringify({title,starts_at:starts,ends_at:ends,description:$('djShowDescription').value})});$('djShowTitle').value='';$('djShowStart').value='';$('djShowEnd').value='';$('djShowDescription').value='';await loadDJSchedule();msg('Deine Sendung wurde in den Sendeplan eingetragen.')}catch(e){msg(e.message)}}
async function deleteDJShow(id){if(!confirm('Diesen Sendetermin wirklich löschen?'))return;try{await api('/api/dj/schedule/'+id,{method:'DELETE'});await loadDJSchedule();msg('Sendetermin gelöscht.')}catch(e){msg(e.message)}}
async function login(){try{await token();let d=await api('/api/dj/login',{method:'POST',body:JSON.stringify({username:$('username').value,password:$('password').value})});csrf=d.csrf_token;$('password').value='';show(d.dj);msg('Erfolgreich angemeldet.')}catch(e){msg(e.message)}}
async function logout(){try{await api('/api/dj/logout',{method:'POST',body:'{}'})}catch(e){}location.reload()}
async function changePassword(){try{await api('/api/dj/password',{method:'POST',body:JSON.stringify({old_password:$('oldPassword').value,new_password:$('newPassword').value})});$('oldPassword').value='';$('newPassword').value='';msg('Passwort erfolgreich geändert.')}catch(e){msg(e.message)}}
(async()=>{try{await token();let r=await fetch('/api/dj/me');let d=await r.json();if(d.authenticated)show(d.dj)}catch(e){msg(e.message)}})();
</script>

<script>
(()=> {
 const reduce=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 const body=document.body;
 const canvas=document.createElement('canvas');canvas.className='malvo-particles';canvas.setAttribute('aria-hidden','true');body.prepend(canvas);
 const ctx=canvas.getContext('2d');
 let w=0,h=0,raf=0,particles=[];
 function resize(){const dpr=Math.min(window.devicePixelRatio||1,1.5);w=window.innerWidth;h=window.innerHeight;canvas.width=Math.floor(w*dpr);canvas.height=Math.floor(h*dpr);ctx.setTransform(dpr,0,0,dpr,0,0);particles=Array.from({length:Math.min(38,Math.max(14,Math.floor(w/38)))},()=>({x:Math.random()*w,y:Math.random()*h,r:Math.random()*1.8+.5,vx:(Math.random()-.5)*.24,vy:(Math.random()-.5)*.22,a:Math.random()*.42+.12}));}
 function draw(){ctx.clearRect(0,0,w,h);for(const p of particles){p.x+=p.vx;p.y+=p.vy;if(p.x<-5)p.x=w+5;if(p.x>w+5)p.x=-5;if(p.y<-5)p.y=h+5;if(p.y>h+5)p.y=-5;ctx.beginPath();ctx.arc(p.x,p.y,p.r,0,Math.PI*2);ctx.fillStyle='rgba(104,207,255,'+p.a+')';ctx.shadowBlur=12;ctx.shadowColor='#6c8cff';ctx.fill();}ctx.shadowBlur=0;raf=requestAnimationFrame(draw);}
 resize();window.addEventListener('resize',resize,{passive:true});if(!reduce&&ctx)draw();
 const loader=document.createElement('div');loader.className='malvo-loader';loader.innerHTML='<div class="malvo-loader-inner"><div class="malvo-loader-mark"></div><div class="malvo-loader-name">MALVO.EU RADIO</div><div class="malvo-loader-sub">DEIN SOUND. DEIN MOMENT.</div></div>';body.append(loader);
 const hide=()=>{loader.classList.add('is-hidden');setTimeout(()=>loader.remove(),350);};
 if(document.readyState==='complete')setTimeout(hide,260);else window.addEventListener('load',()=>setTimeout(hide,180),{once:true});
 window.addEventListener('pageshow',hide);
 if(!reduce){document.addEventListener('click',e=>{const a=e.target.closest&&e.target.closest('a[href]');if(!a||e.defaultPrevented||e.button!==0||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||a.target==='_blank'||a.hasAttribute('download'))return;let u;try{u=new URL(a.href,location.href)}catch(_){return}if(u.origin!==location.origin||u.pathname===location.pathname&&u.search===location.search||u.hash&&u.pathname===location.pathname)return;e.preventDefault();const cover=document.createElement('div');cover.className='malvo-transition';cover.innerHTML='<div class="malvo-loader-inner"><div class="malvo-loader-mark"></div><div class="malvo-loader-name">MALVO.EU RADIO</div><div class="malvo-loader-sub">SEITENWECHSEL …</div></div>';body.append(cover);requestAnimationFrame(()=>cover.classList.remove('is-hidden'));setTimeout(()=>location.href=u.href,190);},{capture:true});}
 document.querySelectorAll('.malvo-equalizer').forEach(el=>{if(!el.children.length)for(let i=0;i<18;i++)el.append(document.createElement('span'));});
 const wave=document.querySelector('.malvo-waveform');if(wave&&!wave.children.length)for(let i=0;i<28;i++)wave.append(document.createElement('i'));
})();
</script>

</body>
</html>"""

@app.get("/dj")
def dj_portal():
    # Static HTML — same Jinja pitfall as /admin
    return Response(DJ_PORTAL_HTML, mimetype="text/html; charset=utf-8")

@app.get("/api/dj/csrf")
def dj_csrf():
    if not session.get("dj_csrf"):
        session["dj_csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(csrf_token=session["dj_csrf"])

def dj_csrf_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        sent = request.headers.get("X-CSRF-Token", "")
        expected = session.get("dj_csrf", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            return jsonify(error="Sicherheitsprüfung fehlgeschlagen. Bitte Seite neu laden."), 403
        return fn(*args, **kwargs)
    return wrapped

def dj_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        dj_id = session.get("dj_id")
        if not dj_id:
            return jsonify(error="Bitte als DJ anmelden."), 401
        try:
            with db() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT id FROM dj_accounts WHERE id=%s AND active=1", (dj_id,))
                    account = cur.fetchone()
        except Exception:
            app.logger.exception("DJ-Sitzung konnte nicht geprüft werden.")
            return jsonify(error="DJ-Anmeldung kann momentan nicht geprüft werden."), 503
        if not account:
            session.clear()
            return jsonify(error="Dein DJ-Zugang ist nicht mehr aktiv. Bitte erneut anmelden."), 401
        return fn(*args, **kwargs)
    return wrapped


@app.get("/api/dj/bot-status")
@dj_required
def dj_radio_bot_status():
    return jsonify(radio_bot_status_snapshot())

def dj_public_data(row):
    return {"id": row["id"], "username": row["username"], "display_name": row["display_name"],
            "full_name": row["full_name"], "email": row["email"], "music_style": row["music_style"],
            "show_day": row["show_day"], "show_time": row["show_time"], "bio": row.get("bio", ""),
            "avatar_url": f"/api/site/djs/{row['id']}/avatar" if row.get("profile_image") else ""}

@app.post("/api/dj/login")
@limiter.limit("5 per minute")
@dj_csrf_required
def dj_login():
    data = json_body(); username = str(data.get("username", "")).strip()[:80]; password = data.get("password", "")
    if not username or not isinstance(password, str) or not password or len(password) > 1024:
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM dj_accounts WHERE username=%s AND active=1", (username,)); row = cur.fetchone()
    if not row:
        return jsonify(error="Benutzername oder Passwort falsch oder DJ-Zugang deaktiviert."), 401
    try: password_hasher.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError): return jsonify(error="Benutzername oder Passwort falsch."), 401
    session.clear(); session["dj_id"] = row["id"]; session["dj_csrf"] = secrets.token_urlsafe(32); session.permanent = True
    return jsonify(ok=True, dj=dj_public_data(row), csrf_token=session["dj_csrf"])

@app.get("/api/dj/me")
@dj_required
def dj_me():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM dj_accounts WHERE id=%s AND active=1", (session["dj_id"],)); row = cur.fetchone()
    if not row:
        session.clear(); return jsonify(authenticated=False), 401
    return jsonify(authenticated=True, dj=dj_public_data(row))

@app.post("/api/dj/logout")
@dj_required
@dj_csrf_required
def dj_logout():
    session.clear(); return jsonify(ok=True)

@app.get("/api/dj/live")
@dj_required
def dj_live_status():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT s.is_live,s.dj_id,s.title,s.started_at,d.display_name AS dj_name
                           FROM radio_live_status s LEFT JOIN dj_accounts d ON d.id=s.dj_id
                           WHERE s.id=1 AND s.started_at >= NOW() - INTERVAL 8 HOUR""")
            row=cur.fetchone()
    active=bool(row and row["is_live"] and row["dj_id"])
    return jsonify(is_live=active,is_mine=bool(active and row["dj_id"]==session["dj_id"]),
                   title=row["title"] if active else "",dj_name=row["dj_name"] if active else "")


@app.post("/api/dj/live")
@dj_required
@dj_csrf_required
@limiter.limit("10 per hour")
def dj_start_live():
    data=json_body()
    title=str(data.get("title","")).strip()[:180]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,display_name FROM dj_accounts WHERE id=%s AND active=1",(session["dj_id"],))
            dj=cur.fetchone()
            if not dj:
                return jsonify(error="DJ-Konto nicht gefunden oder deaktiviert."),404
            cur.execute("""SELECT s.is_live,s.dj_id,s.started_at,
                                   (s.started_at >= NOW() - INTERVAL 8 HOUR) AS is_fresh,
                                   COALESCE(d.active,0) AS dj_active
                            FROM radio_live_status s
                            LEFT JOIN dj_accounts d ON d.id=s.dj_id
                            WHERE s.id=1 FOR UPDATE""")
            state=cur.fetchone()
            if state and state["is_live"] and state["is_fresh"] and state["dj_active"] and state["dj_id"] != session["dj_id"]:
                return jsonify(error="Ein anderer DJ ist bereits als LIVE eingetragen."),409
            if not title:
                cur.execute("""SELECT title FROM dj_schedule WHERE dj_id=%s AND starts_at<=NOW() AND ends_at>NOW()
                               ORDER BY starts_at DESC LIMIT 1""",(session["dj_id"],))
                scheduled=cur.fetchone()
                title=(scheduled["title"] if scheduled else "Live-Sendung")
            cur.execute("""UPDATE radio_live_status SET is_live=1,dj_id=%s,title=%s,started_at=NOW()
                           WHERE id=1""",(session["dj_id"],title))
    audit(f"DJ:{session['dj_id']}","dj_live_started",title)
    return jsonify(ok=True,is_live=True,title=title,dj_name=dj["display_name"])


@app.post("/api/dj/live/end")
@dj_required
@dj_csrf_required
@limiter.limit("10 per hour")
def dj_stop_live():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE radio_live_status SET is_live=0,dj_id=NULL,title='',started_at=NULL WHERE id=1 AND is_live=1 AND dj_id=%s",
                        (session["dj_id"],))
            changed=cur.rowcount
    if not changed:
        return jsonify(error="Du bist aktuell nicht als LIVE eingetragen."),409
    audit(f"DJ:{session['dj_id']}","dj_live_ended","Live-Status beendet")
    return jsonify(ok=True,is_live=False)


@app.post("/api/dj/password")
@dj_required
@dj_csrf_required
@limiter.limit("5 per hour")
def dj_change_password():
    data=json_body(); old=data.get("old_password", ""); new=data.get("new_password", "")
    if not isinstance(old,str) or not isinstance(new,str) or len(new)<14 or len(new)>1024:
        return jsonify(error="Das neue Passwort muss mindestens 14 Zeichen haben."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM dj_accounts WHERE id=%s AND active=1",(session["dj_id"],)); row=cur.fetchone()
            if not row: return jsonify(error="DJ-Konto nicht gefunden."),404
            try: password_hasher.verify(row["password_hash"],old)
            except (VerifyMismatchError,VerificationError): return jsonify(error="Das bisherige Passwort ist falsch."),400
            cur.execute("UPDATE dj_accounts SET password_hash=%s WHERE id=%s",(password_hasher.hash(new),session["dj_id"]))
    return jsonify(ok=True)

@app.post("/api/dj/profile")
@dj_required
@dj_csrf_required
@limiter.limit("10 per hour")
def dj_update_profile():
    data=json_body()
    bio=str(data.get("bio","")).strip()[:1500]
    display_name=str(data.get("display_name","")).strip()
    if len(display_name)<2 or len(display_name)>120:
        return jsonify(error="Dein DJ-Name muss 2 bis 120 Zeichen haben."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE dj_accounts SET display_name=%s,bio=%s WHERE id=%s AND active=1",
                        (display_name,bio,session["dj_id"]))
            if not cur.rowcount:
                cur.execute("SELECT id FROM dj_accounts WHERE id=%s AND active=1",(session["dj_id"],))
                if not cur.fetchone():
                    return jsonify(error="DJ-Konto nicht gefunden."),404
    audit("DJ:"+str(session["dj_id"]),"dj_profile_updated",f"Anzeigename geändert: {display_name}")
    return jsonify(ok=True,display_name=display_name)


@app.get("/api/admin/djs")
@admin_required
def admin_list_djs():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,username,display_name,full_name,email,music_style,show_day,show_time,active,created_at,
                                   CASE WHEN profile_image IS NOT NULL THEN CONCAT('/api/site/djs/',id,'/avatar') ELSE NULL END AS avatar_url
                            FROM dj_accounts ORDER BY created_at DESC""")
            rows=cur.fetchall()
    for row in rows: row["created_at"]=now_iso(row["created_at"])
    return jsonify(djs=rows)

@app.get("/api/site/djs/<int:dj_id>/avatar")
def public_dj_avatar(dj_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT profile_image,profile_image_mime FROM dj_accounts WHERE id=%s AND active=1", (dj_id,))
            row=cur.fetchone()
    if not row or not row.get("profile_image"):
        return jsonify(error="Profilbild nicht gefunden."),404
    return send_file(io.BytesIO(row["profile_image"]), mimetype=row["profile_image_mime"] or "image/jpeg", max_age=300)


@app.post("/api/dj/avatar")
@dj_required
@dj_csrf_required
@limiter.limit("10 per hour")
def dj_upload_avatar():
    uploaded=request.files.get("avatar")
    if not uploaded or not uploaded.filename:
        return jsonify(error="Bitte ein Bild auswählen."),400
    raw=uploaded.read(1572865)
    if not raw or len(raw)>1572864:
        return jsonify(error="Das Bild darf maximal 1,5 MB groß sein."),400
    signatures=((b"\x89PNG\r\n\x1a\n","image/png"),(b"\xff\xd8\xff","image/jpeg"),(b"RIFF","image/webp"))
    mime=next((m for sig,m in signatures if raw.startswith(sig)),None)
    if mime=="image/webp" and (len(raw)<12 or raw[8:12]!=b"WEBP"):
        mime=None
    if not mime:
        return jsonify(error="Erlaubt sind nur echte PNG-, JPG- oder WebP-Bilder."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE dj_accounts SET profile_image=%s,profile_image_mime=%s WHERE id=%s AND active=1", (raw,mime,session["dj_id"]))
            if not cur.rowcount:
                return jsonify(error="DJ-Konto nicht gefunden oder deaktiviert."),404
    return jsonify(ok=True,avatar_url=f"/api/site/djs/{session['dj_id']}/avatar")


@app.post("/api/admin/djs/admin-account")
@admin_required
@csrf_required
@limiter.limit("3 per hour")
def admin_create_admin_dj():
    """Create one separate DJ login for the administrator; password is shown only once."""
    username = "malvo_admin_dj"
    password = secrets.token_urlsafe(24)
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO dj_accounts (username,display_name,full_name,email,music_style,show_day,show_time,password_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (username, "MALVO Admin", "MALVO Admin", "", "Alle Musikrichtungen", "", "",
                     password_hasher.hash(password))
                )
                dj_id = cur.lastrowid
    except pymysql.err.IntegrityError:
        return jsonify(error="Das Admin-DJ-Konto existiert bereits. Bitte nutze den normalen DJ-Passwort-Reset oder ändere das Passwort im DJ-Portal."), 409
    audit(current_user(), "admin_dj_created", f"Separates Admin-DJ-Konto erstellt (ID {dj_id})")
    return jsonify(ok=True, id=dj_id, username=username, password=password), 201


@app.post("/api/admin/djs")
@admin_required
@csrf_required
@limiter.limit("20 per hour")
def admin_create_dj():
    data=json_body(); username=str(data.get("username", "")).strip(); password=data.get("password", "")
    display=str(data.get("display_name", "")).strip(); full=str(data.get("full_name", "")).strip()
    email=str(data.get("email", "")).strip(); style=str(data.get("music_style", "")).strip()
    day=str(data.get("show_day", "")).strip(); show_time=str(data.get("show_time", "")).strip()
    if len(username)<3 or len(username)>80 or len(display)<2 or len(display)>120:
        return jsonify(error="Login muss 3–80 Zeichen und DJ-Name mindestens 2 Zeichen haben."),400
    if not isinstance(password,str) or len(password)<14 or len(password)>1024:
        return jsonify(error="Das Startpasswort muss mindestens 14 Zeichen haben."),400
    if email and (len(email)>190 or "@" not in email): return jsonify(error="Bitte eine gültige E-Mail-Adresse eintragen."),400
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO dj_accounts (username,display_name,full_name,email,music_style,show_day,show_time,password_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (username,display,full,email,style,day,show_time,password_hasher.hash(password)))
                dj_id=cur.lastrowid
    except pymysql.err.IntegrityError: return jsonify(error="Dieser DJ-Login existiert bereits."),409
    audit(current_user(),"dj_created",f"DJ {display} (ID {dj_id})")
    return jsonify(ok=True,id=dj_id),201

@app.patch("/api/admin/djs/<int:dj_id>")
@admin_required
@csrf_required
def admin_update_dj(dj_id):
    active=1 if json_body().get("active") else 0
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE dj_accounts SET active=%s WHERE id=%s",(active,dj_id)); changed=cur.rowcount
    if not changed: return jsonify(error="DJ nicht gefunden oder unverändert."),404
    audit(current_user(),"dj_status_changed",f"DJ {dj_id}: active={active}")
    return jsonify(ok=True)

@app.delete("/api/admin/djs/<int:dj_id>")
@admin_required
@csrf_required
def admin_delete_dj(dj_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM dj_accounts WHERE id=%s",(dj_id,)); changed=cur.rowcount
    if not changed: return jsonify(error="DJ nicht gefunden."),404
    audit(current_user(),"dj_deleted",f"DJ {dj_id}")
    return jsonify(ok=True)


# =========================================================
# HÖRERWÜNSCHE
# =========================================================

@app.get("/api/admin/schedule")
@admin_required
def admin_list_schedule():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT s.id,s.dj_id,s.title,s.description,s.starts_at,s.ends_at,d.display_name AS dj_name
                           FROM dj_schedule s JOIN dj_accounts d ON d.id=s.dj_id
                           ORDER BY s.starts_at ASC LIMIT 500""")
            rows=cur.fetchall()
    for row in rows:
        row["starts_at"]=row["starts_at"].strftime("%d.%m.%Y %H:%M")
        row["ends_at"]=row["ends_at"].strftime("%d.%m.%Y %H:%M")
    return jsonify(items=rows)


@app.post("/api/admin/schedule")
@admin_required
@csrf_required
@limiter.limit("30 per hour")
def admin_create_schedule():
    data=json_body()
    try:
        dj_id=int(data.get("dj_id"))
        title=str(data.get("title","")).strip()[:180]
        description=str(data.get("description","")).strip()[:2000]
        starts=datetime.fromisoformat(str(data.get("starts_at","")).replace("Z","+00:00")).replace(tzinfo=None)
        ends=datetime.fromisoformat(str(data.get("ends_at","")).replace("Z","+00:00")).replace(tzinfo=None)
    except (TypeError,ValueError):
        return jsonify(error="Bitte DJ sowie gültige Start- und Endzeiten angeben."),400
    if len(title)<2 or ends<=starts:
        return jsonify(error="Titel ist zu kurz oder das Ende liegt nicht nach dem Beginn."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM dj_accounts WHERE id=%s AND active=1",(dj_id,))
            if not cur.fetchone():
                return jsonify(error="Aktiver DJ wurde nicht gefunden."),404
            cur.execute("INSERT INTO dj_schedule (dj_id,title,description,starts_at,ends_at,created_by) VALUES (%s,%s,%s,%s,%s,%s)",
                        (dj_id,title,description,starts,ends,current_user()))
            item_id=cur.lastrowid
    audit(current_user(),"schedule_created",f"Sendung {title} (ID {item_id})")
    return jsonify(ok=True,id=item_id),201


@app.delete("/api/admin/schedule/<int:item_id>")
@admin_required
@csrf_required
def admin_delete_schedule(item_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM dj_schedule WHERE id=%s",(item_id,))
            changed=cur.rowcount
    if not changed:
        return jsonify(error="Sendetermin nicht gefunden."),404
    audit(current_user(),"schedule_deleted",f"Sendetermin {item_id}")
    return jsonify(ok=True)


@app.post("/api/dj/schedule")
@dj_required
@dj_csrf_required
@limiter.limit("20 per hour")
def dj_create_schedule():
    data=json_body()
    try:
        title=str(data.get("title","")).strip()[:180]
        description=str(data.get("description","")).strip()[:2000]
        starts=datetime.fromisoformat(str(data.get("starts_at","")).replace("Z","+00:00")).replace(tzinfo=None)
        ends=datetime.fromisoformat(str(data.get("ends_at","")).replace("Z","+00:00")).replace(tzinfo=None)
    except (TypeError,ValueError):
        return jsonify(error="Bitte gültigen Namen sowie Beginn und Ende angeben."),400
    if len(title)<2 or ends<=starts:
        return jsonify(error="Der Sendungstitel ist zu kurz oder das Ende liegt nicht nach dem Beginn."),400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM dj_accounts WHERE id=%s AND active=1",(session["dj_id"],))
            if not cur.fetchone():
                return jsonify(error="DJ-Konto nicht gefunden oder deaktiviert."),404
            cur.execute("INSERT INTO dj_schedule (dj_id,title,description,starts_at,ends_at,created_by) VALUES (%s,%s,%s,%s,%s,%s)",
                        (session["dj_id"],title,description,starts,ends,f"DJ:{session['dj_id']}"))
            item_id=cur.lastrowid
    return jsonify(ok=True,id=item_id),201


@app.delete("/api/dj/schedule/<int:item_id>")
@dj_required
@dj_csrf_required
def dj_delete_schedule(item_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM dj_schedule WHERE id=%s AND dj_id=%s",(item_id,session["dj_id"]))
            changed=cur.rowcount
    if not changed:
        return jsonify(error="Sendetermin nicht gefunden oder gehört nicht zu deinem Konto."),404
    return jsonify(ok=True)


@app.get("/api/dj/schedule")
@dj_required
def dj_own_schedule():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,title,description,starts_at,ends_at FROM dj_schedule
                           WHERE dj_id=%s AND ends_at>=NOW() ORDER BY starts_at ASC LIMIT 100""",
                        (session["dj_id"],))
            rows=cur.fetchall()
    for row in rows:
        row["starts_at"]=now_iso(row["starts_at"])
        row["ends_at"]=now_iso(row["ends_at"])
    return jsonify(items=rows)


@app.get("/api/dj/wishes")
@dj_required
def dj_list_wishes():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,song_title,artist,requester,message,status,created_at
                           FROM radio_wishes
                           ORDER BY CASE WHEN status='new' THEN 0 ELSE 1 END, created_at DESC
                           LIMIT 100""")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
    return jsonify(wishes=rows)


@app.patch("/api/dj/wishes/<int:wish_id>")
@dj_required
@dj_csrf_required
@limiter.limit("30 per hour")
def dj_update_wish(wish_id):
    status = str(json_body().get("status", ""))
    if status not in ("new", "done"):
        return jsonify(error="Ungültiger Wunschstatus."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE radio_wishes SET status=%s WHERE id=%s", (status, wish_id))
            changed = cur.rowcount
    if not changed:
        return jsonify(error="Wunsch nicht gefunden."), 404
    audit(f"DJ:{session['dj_id']}", "radio_wish_updated", f"Wunsch #{wish_id}: {status}")
    return jsonify(ok=True)


@app.delete("/api/dj/wishes/<int:wish_id>")
@dj_required
@dj_csrf_required
@limiter.limit("20 per hour")
def dj_delete_wish(wish_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM radio_wishes WHERE id=%s", (wish_id,))
            changed = cur.rowcount
    if not changed:
        return jsonify(error="Wunsch nicht gefunden."), 404
    audit(f"DJ:{session['dj_id']}", "radio_wish_deleted", f"Wunsch #{wish_id}")
    return jsonify(ok=True)


@app.get("/api/dj/wishlist")
@dj_required
def dj_get_wishlist():
    return jsonify(enabled=setting_get("site_settings", "wishlist_enabled", "true") == "true")


@app.post("/api/dj/wishlist")
@dj_required
@dj_csrf_required
def dj_set_wishlist():
    data = json_body()
    if not isinstance(data.get("enabled"), bool):
        return jsonify(error="Ungültiger Wunschbox-Status."), 400
    enabled = "true" if data["enabled"] else "false"
    setting_set("site_settings", "wishlist_enabled", enabled)
    audit(current_user() or "DJ", "wishlist_toggled", f"enabled={enabled}")
    return jsonify(ok=True, enabled=data["enabled"])


@app.post("/api/radio/wishes")
@limiter.limit("5 per hour")
def submit_radio_wish():
    if setting_get("site_settings", "wishlist_enabled", "true") != "true":
        return jsonify(error="Die Wunschbox ist momentan geschlossen."), 403
    data = json_body()
    title = str(data.get("song_title", data.get("title", ""))).strip()[:180]
    artist = str(data.get("artist", "")).strip()[:180]
    requester = str(data.get("requester", data.get("name", "Anonym"))).strip()[:100] or "Anonym"
    message = str(data.get("message", "")).strip()[:500]
    if len(title) < 2:
        return jsonify(error="Bitte einen Songtitel angeben."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO radio_wishes (song_title,artist,requester,message) VALUES (%s,%s,%s,%s)",
                        (title, artist, requester, message))
            wish_id = cur.lastrowid
    return jsonify(ok=True, wish_id=wish_id), 201


@app.get("/api/admin/wishes")
@admin_required
def admin_list_wishes():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,song_title,artist,requester,message,status,created_at FROM radio_wishes ORDER BY created_at DESC LIMIT 500")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
    return jsonify(wishes=rows)


@app.patch("/api/admin/wishes/<int:wish_id>")
@admin_required
@csrf_required
def admin_update_wish(wish_id):
    status = str(json_body().get("status", "new"))
    if status not in ("new", "done"):
        return jsonify(error="Ungültiger Wunschstatus."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE radio_wishes SET status=%s WHERE id=%s", (status, wish_id))
            changed = cur.rowcount
    if not changed:
        return jsonify(error="Wunsch nicht gefunden."), 404
    audit(current_user(), "radio_wish_updated", f"Wunsch #{wish_id}: {status}")
    return jsonify(ok=True)


@app.delete("/api/admin/wishes/<int:wish_id>")
@admin_required
@csrf_required
def admin_delete_wish(wish_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM radio_wishes WHERE id=%s", (wish_id,))
            changed = cur.rowcount
    if not changed:
        return jsonify(error="Wunsch nicht gefunden."), 404
    audit(current_user(), "radio_wish_deleted", f"Wunsch #{wish_id}")
    return jsonify(ok=True)


# =========================================================
# SUPPORT
# =========================================================

@app.post("/api/support/tickets")
@moderator_required
@csrf_required
@limiter.limit("10 per hour")
def create_ticket():
    data = json_body()
    subject = str(data.get("subject", "")).strip()[:180]
    message = str(data.get("message", "")).strip()
    if len(subject) < 3 or len(message) < 5 or len(message) > 10000:
        return jsonify(error="Betreff oder Nachricht ist ungültig."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO support_tickets (subject,message,created_by) VALUES (%s,%s,%s)",
                        (subject, message, current_user()))
            ticket_id = cur.lastrowid
    audit(current_user(), "support_ticket_created", f"Ticket #{ticket_id}")
    return jsonify(ok=True, ticket_id=ticket_id), 201


@app.get("/api/support/tickets")
@moderator_required
def own_tickets():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,subject,message,status,staff_reply,created_at,updated_at
                           FROM support_tickets WHERE created_by=%s ORDER BY created_at DESC""",
                        (current_user(),))
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
        row["updated_at"] = now_iso(row["updated_at"])
    return jsonify(tickets=rows)


@app.get("/api/admin/tickets")
@admin_required
def admin_tickets():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM support_tickets WHERE category='support' ORDER BY created_at DESC LIMIT 300")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
        row["updated_at"] = now_iso(row["updated_at"])
    return jsonify(tickets=rows)


@app.patch("/api/admin/tickets/<int:ticket_id>")
@admin_required
@csrf_required
def admin_update_ticket(ticket_id):
    data = json_body()
    status = str(data.get("status", "open"))
    reply = str(data.get("staff_reply", ""))[:10000]
    priority = str(data.get("priority", "normal"))
    assigned_to = str(data.get("assigned_to", "")).strip()[:80] or None
    if status not in ("open", "in_progress", "closed"):
        return jsonify(error="Ungültiger Ticket-Status."), 400
    if priority not in ("low", "normal", "high", "urgent"):
        return jsonify(error="Ungültige Priorität."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE support_tickets SET status=%s,staff_reply=%s,priority=%s,assigned_to=%s WHERE id=%s AND category='support'",
                        (status, reply, priority, assigned_to, ticket_id))
            changed = cur.rowcount
    if not changed:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM support_tickets WHERE id=%s AND category='support'", (ticket_id,))
                if not cur.fetchone():
                    return jsonify(error="Ticket nicht gefunden."), 404
    audit(current_user(), "support_ticket_updated", f"Ticket #{ticket_id}: {status}")
    return jsonify(ok=True)


@app.delete("/api/admin/tickets/<int:ticket_id>")
@admin_required
@csrf_required
def admin_delete_ticket(ticket_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM support_tickets WHERE id=%s", (ticket_id,))
            deleted = cur.rowcount
    if not deleted:
        return jsonify(error="Ticket nicht gefunden."), 404
    audit(current_user(), "support_ticket_deleted", f"Ticket #{ticket_id} gelöscht")
    return jsonify(ok=True, deleted=deleted)


@app.delete("/api/admin/tickets")
@admin_required
@csrf_required
def admin_delete_all_tickets():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM support_tickets WHERE category='support'")
            count = cur.fetchone()["n"]
            cur.execute("DELETE FROM support_tickets WHERE category='support'")
    audit(current_user(), "support_tickets_deleted_all", f"{count} Tickets vollständig gelöscht")
    return jsonify(ok=True, deleted=count)


# =========================================================
# WEBSITE SETTINGS / MAINTENANCE
# =========================================================

@app.get("/api/admin/website")
@admin_required
def admin_get_website():
    keys = ("maintenance_mode", "maintenance_message", "announcement", "wishlist_private")
    return jsonify({key: setting_get("site_settings", key, "") for key in keys})


@app.post("/api/admin/website")
@admin_required
@csrf_required
def admin_save_website():
    data = json_body()
    maintenance = "true" if str(data.get("maintenance_mode", "false")).lower() in ("true", "1", "yes") else "false"
    message = str(data.get("maintenance_message", ""))[:500]
    announcement = str(data.get("announcement", ""))[:2000]
    setting_set("site_settings", "maintenance_mode", maintenance)
    setting_set("site_settings", "maintenance_message", message)
    setting_set("site_settings", "announcement", announcement)
    audit(current_user(), "website_settings_updated", f"maintenance={maintenance}")
    return jsonify(ok=True)




# =========================================================
# MDR WELT NEWS – public RSS preview, cached for 10 minutes
# =========================================================

_MDR_NEWS_CACHE = {"expires": 0, "items": []}


class _NewsTextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        value = " ".join((data or "").split())
        if value:
            self.parts.append(value)


def _news_plain_text(value, limit=240):
    parser = _NewsTextParser()
    try:
        parser.feed(value or "")
    except Exception:
        return ""
    return " ".join(parser.parts)[:limit]


@app.get("/api/site/news")
@limiter.limit("30 per minute")
def public_mdr_world_news():
    now = datetime.now(timezone.utc).timestamp()
    if _MDR_NEWS_CACHE["expires"] > now:
        return jsonify(items=_MDR_NEWS_CACHE["items"], source="MDR", updated_at=now_iso(datetime.now(timezone.utc)))

    feed_url = "https://www.mdr.de/nachrichten/index-rss.xml"
    try:
        request_obj = urllib.request.Request(
            feed_url,
            headers={"User-Agent": "MALVO.EU-RADIO-News/1.0 (+https://malvo.eu)"}
        )
        with urllib.request.urlopen(request_obj, timeout=8) as response:
            if response.status != 200:
                raise RuntimeError("MDR-Feed nicht erreichbar")
            raw = response.read(2_000_000)
        root = ET.fromstring(raw)
        items = []
        for node in root.findall(".//item"):
            title = _news_plain_text(node.findtext("title", ""), 180)
            link = (node.findtext("link", "") or "").strip()
            description = _news_plain_text(node.findtext("description", ""), 260)
            pub_date = _news_plain_text(node.findtext("pubDate", ""), 80)
            parsed = urlsplit(link)
            if parsed.scheme != "https" or parsed.hostname not in ("www.mdr.de", "mdr.de"):
                continue
            # Only world / international coverage is shown in this section.
            if "/nachrichten/welt/" not in parsed.path and "/nachrichten/osteuropa/" not in parsed.path:
                continue
            if not title:
                continue
            items.append({
                "title": title,
                "description": description,
                "url": link,
                "published": pub_date
            })
            if len(items) >= 8:
                break

        _MDR_NEWS_CACHE["items"] = items
        _MDR_NEWS_CACHE["expires"] = now + 600
        return jsonify(items=items, source="MDR", updated_at=now_iso(datetime.now(timezone.utc)))
    except Exception:
        app.logger.warning("MDR-Weltnachrichten konnten nicht geladen werden.", exc_info=True)
        cached = _MDR_NEWS_CACHE["items"]
        return jsonify(items=cached, source="MDR", unavailable=not bool(cached)), 200


# =========================================================
# AKTUELLE VERKEHRSMELDUNGEN - OFFIZIELLE AUTOBAHN-API
# =========================================================

_TRAFFIC_CACHE = {"expires": 0, "items": []}
_AUTOBAHN_API = "https://verkehr.autobahn.de/o/autobahn"


def _fetch_road_warnings(road):
    """Lädt veröffentlichte Warnungen einer Autobahn von der Autobahn GmbH."""
    safe_road = re.sub(r"[^A-Za-z0-9]", "", str(road or "").upper())[:8]
    if not safe_road.startswith("A"):
        return []
    url = f"{_AUTOBAHN_API}/{safe_road}/services/warning"
    req = urllib.request.Request(
        url, headers={"User-Agent": "MALVO.EU-RADIO-Verkehr/1.0"}
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        payload = json.loads(response.read(1_000_000).decode("utf-8"))
    rows = payload.get("warning", []) if isinstance(payload, dict) else []
    result = []
    for row in rows[:30]:
        if not isinstance(row, dict):
            continue
        description_value = row.get("description", "")
        if isinstance(description_value, list):
            description_value = " · ".join(str(part) for part in description_value if part)
        description = _news_plain_text(str(description_value), 700)
        title = _news_plain_text(row.get("title", ""), 180)
        subtitle = _news_plain_text(row.get("subtitle", ""), 180)
        combined = (title + " " + subtitle + " " + description).lower()
        if "unfall" in combined or "kollision" in combined:
            kind = "Unfall"
        elif "stau" in combined or "stockender verkehr" in combined or "verkehrsstau" in combined:
            kind = "Stau"
        elif "baustelle" in combined or "arbeitsstelle" in combined:
            kind = "Baustelle"
        elif "sperrung" in combined or "gesperrt" in combined:
            kind = "Sperrung"
        else:
            kind = "Verkehrshinweis"
        coordinate = row.get("coordinate") or {}
        result.append({
            "road": safe_road,
            "type": kind,
            "title": title or safe_road,
            "subtitle": subtitle,
            "description": description,
            "start": str(row.get("startTimestamp") or "")[:40],
            "lat": coordinate.get("lat"),
            "lon": coordinate.get("long")
        })
    return result


@app.get("/api/site/traffic")
@limiter.limit("12 per minute")
def public_traffic_information():
    now = datetime.now(timezone.utc).timestamp()
    if _TRAFFIC_CACHE["expires"] > now:
        return jsonify(items=_TRAFFIC_CACHE["items"], source="Autobahn GmbH", cached=True)

    try:
        req = urllib.request.Request(
            _AUTOBAHN_API + "/",
            headers={"User-Agent": "MALVO.EU-RADIO-Verkehr/1.0"}
        )
        with urllib.request.urlopen(req, timeout=6) as response:
            roads_payload = json.loads(response.read(200_000).decode("utf-8"))
        roads = roads_payload.get("roads", []) if isinstance(roads_payload, dict) else []
        items = []
        # Begrenzte Parallelität: ein Abruf pro veröffentlichter Autobahn, Cache 3 Minuten.
        with ThreadPoolExecutor(max_workers=24) as pool:
            futures = [pool.submit(_fetch_road_warnings, road) for road in roads[:120]]
            for future in as_completed(futures, timeout=35):
                try:
                    items.extend(future.result())
                except Exception:
                    app.logger.debug("Verkehrsdaten einer Autobahn nicht erreichbar.", exc_info=True)
        items.sort(key=lambda item: (item["type"] != "Unfall", item["type"] != "Stau", item["road"], item["title"]))
        _TRAFFIC_CACHE["items"] = items[:250]
        _TRAFFIC_CACHE["expires"] = now + 180
        return jsonify(
            items=_TRAFFIC_CACHE["items"],
            source="Autobahn GmbH",
            updated_at=now_iso(datetime.now(timezone.utc)),
            cached=False
        )
    except Exception:
        app.logger.warning("Verkehrsmeldungen konnten nicht vollständig geladen werden.", exc_info=True)
        return jsonify(
            items=_TRAFFIC_CACHE["items"],
            source="Autobahn GmbH",
            unavailable=not bool(_TRAFFIC_CACHE["items"]),
            cached=True
        ), 200



@app.get("/api/site/public-settings")
def public_site_settings():
    return jsonify(maintenance_mode=setting_get("site_settings", "maintenance_mode", "false") == "true",
                   announcement=setting_get("site_settings", "announcement", ""),
                   wishlist_enabled=setting_get("site_settings", "wishlist_enabled", "true") == "true",
                    dj_applications_enabled=setting_get("site_settings", "dj_applications_enabled", "true") == "true")


# =========================================================
# API KEY MANAGEMENT
# =========================================================

@app.get("/api/site/djs")
def public_dj_profiles():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,display_name,music_style,show_day,show_time,bio,
                                   CASE WHEN profile_image IS NOT NULL THEN CONCAT('/api/site/djs/',id,'/avatar') ELSE NULL END AS avatar_url
                           FROM dj_accounts WHERE active=1 ORDER BY display_name ASC LIMIT 100""")
            rows = cur.fetchall()
    return jsonify(djs=rows)


@app.get("/api/site/schedule")
def public_radio_schedule():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT s.id,s.title,s.description,s.starts_at,s.ends_at,
                                  d.display_name AS dj_name
                           FROM dj_schedule s
                           JOIN dj_accounts d ON d.id=s.dj_id
                           WHERE d.active=1 AND s.ends_at>=NOW()
                           ORDER BY s.starts_at ASC LIMIT 100""")
            rows = cur.fetchall()
    for row in rows:
        row["starts_at"] = now_iso(row["starts_at"])
        row["ends_at"] = now_iso(row["ends_at"])
    return jsonify(items=rows)


@app.get("/api/site/onair")
@app.get("/api/site/on-air")
def public_on_air_status():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT s.title,s.started_at,d.display_name AS dj_name
                           FROM radio_live_status s
                           JOIN dj_accounts d ON d.id=s.dj_id
                           WHERE s.id=1 AND s.is_live=1 AND d.active=1
                             AND s.started_at >= NOW() - INTERVAL 8 HOUR
                           LIMIT 1""")
            row=cur.fetchone()
    if not row:
        return jsonify(active=False,is_live=False)
    return jsonify(active=True,is_live=True,title=row["title"],dj_name=row["dj_name"],
                   started_at=now_iso(row["started_at"]))


@app.get("/api/admin/applications/settings")
@admin_required
def admin_application_settings():
    return jsonify(enabled=setting_get("site_settings", "dj_applications_enabled", "true") == "true")


@app.post("/api/admin/applications/settings")
@admin_required
@csrf_required
def admin_update_application_settings():
    enabled = json_body().get("enabled")
    if not isinstance(enabled, bool):
        return jsonify(error="Ungültige Einstellung."), 400
    setting_set("site_settings", "dj_applications_enabled", "true" if enabled else "false")
    audit(current_user(), "dj_applications_gate_updated", "DJ-Bewerbungen " + ("geöffnet" if enabled else "geschlossen"))
    return jsonify(ok=True, enabled=enabled)


@app.get("/api/team/applications/settings")
@team_session_required
def team_application_settings():
    return jsonify(enabled=setting_get("site_settings", "dj_applications_enabled", "true") == "true",
                   can_manage=session.get("team_role") in ("Owner", "Admin"))


@app.post("/api/team/applications/settings")
@team_session_required
@team_csrf_required
def team_update_application_settings():
    if session.get("team_role") not in ("Owner", "Admin"):
        return jsonify(error="Nur Owner und Admin dürfen DJ-Bewerbungen öffnen oder schließen."), 403
    enabled = json_body().get("enabled")
    if not isinstance(enabled, bool):
        return jsonify(error="Ungültige Einstellung."), 400
    setting_set("site_settings", "dj_applications_enabled", "true" if enabled else "false")
    audit(session.get("team_access_label", "Team"), "dj_applications_gate_updated",
          "DJ-Bewerbungen " + ("geöffnet" if enabled else "geschlossen"))
    return jsonify(ok=True, enabled=enabled)


@app.post("/api/site/dj-application")
@limiter.limit("3 per hour")
def public_dj_application():
    if setting_get("site_settings", "dj_applications_enabled", "true") != "true":
        return jsonify(error="Die DJ-Bewerbungen sind momentan geschlossen."), 403
    data = json_body()
    name = str(data.get("name", "")).strip()[:120]
    style = str(data.get("music_style", "")).strip()[:160]
    experience = str(data.get("experience", "")).strip()[:1000]
    availability = str(data.get("availability", "")).strip()[:500]
    message = str(data.get("message", "")).strip()[:3000]
    if len(name) < 2 or len(style) < 2:
        return jsonify(error="Bitte Name und Musikrichtung angeben."), 400

    details = (
        f"Name: {name}\nMusikrichtung: {style}\n"
        f"Erfahrung: {experience or 'Keine Angabe'}\n"
        f"Verfügbarkeit: {availability or 'Keine Angabe'}\n"
        f"Nachricht: {message or 'Keine weitere Nachricht'}"
    )
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO support_tickets
                   (subject,message,created_by,priority,category,status)
                   VALUES (%s,%s,%s,'normal','dj_application','pending')""",
                (f"DJ-Bewerbung: {name}", details, f"Website: {name}")
            )
            application_id = cur.lastrowid
    return jsonify(ok=True, application_id=application_id), 201


@app.get("/api/admin/applications")
@admin_required
def admin_applications():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,subject,message,created_by,status,priority,created_at,updated_at
                           FROM support_tickets WHERE category='dj_application'
                           ORDER BY created_at DESC LIMIT 300""")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
        row["updated_at"] = now_iso(row["updated_at"])
    return jsonify(applications=rows)


@app.patch("/api/admin/applications/<int:application_id>")
@admin_required
@csrf_required
def admin_update_application(application_id):
    status = str(json_body().get("status", "pending"))
    if status not in ("pending", "reviewing", "accepted", "rejected"):
        return jsonify(error="Ungültiger Bewerbungsstatus."), 400

    created_account = None
    account_exists = False
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,subject,message,dj_account_id
                           FROM support_tickets
                           WHERE id=%s AND category='dj_application'
                           FOR UPDATE""", (application_id,))
            application = cur.fetchone()
            if not application:
                return jsonify(error="DJ-Bewerbung nicht gefunden."), 404

            dj_account_id = application.get("dj_account_id")
            if status == "accepted":
                if dj_account_id:
                    cur.execute("SELECT id FROM dj_accounts WHERE id=%s", (dj_account_id,))
                    account_exists = bool(cur.fetchone())
                if not account_exists:
                    subject = str(application.get("subject") or "")
                    details = str(application.get("message") or "")
                    applicant_name = subject.partition(":")[2].strip()
                    music_style = ""
                    for line in details.splitlines():
                        key, separator, value = line.partition(":")
                        if separator and key.strip().lower() == "name":
                            applicant_name = value.strip() or applicant_name
                        elif separator and key.strip().lower() in ("musikrichtung", "music_style"):
                            music_style = value.strip()
                    applicant_name = (applicant_name or f"DJ {application_id}")[:120]
                    username = f"malvo_dj_{application_id}"
                    temporary_password = secrets.token_urlsafe(18)
                    cur.execute(
                        """INSERT INTO dj_accounts
                           (username,display_name,full_name,email,music_style,password_hash)
                           VALUES (%s,%s,%s,'',%s,%s)""",
                        (username, applicant_name, applicant_name, music_style[:160],
                         password_hasher.hash(temporary_password))
                    )
                    dj_account_id = cur.lastrowid
                    cur.execute("UPDATE support_tickets SET dj_account_id=%s WHERE id=%s",
                                (dj_account_id, application_id))
                    created_account = {
                        "username": username,
                        "password": temporary_password,
                        "display_name": applicant_name,
                        "portal_url": "https://malvo-eu-radio.ethiodeploy.app/dj"
                    }

            cur.execute("UPDATE support_tickets SET status=%s WHERE id=%s AND category='dj_application'",
                        (status, application_id))

    audit(current_user(), "dj_application_updated",
          f"Bewerbung #{application_id}: {status}" +
          (f", DJ-Konto erstellt (ID {dj_account_id})" if created_account else ""))
    return jsonify(ok=True, dj_account=created_account, account_exists=account_exists)


@app.get("/api/admin/api-keys")
@admin_required
def list_api_keys():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id,label,token_prefix,created_by,created_at,revoked_at
                           FROM api_keys ORDER BY created_at DESC""")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
        row["revoked_at"] = now_iso(row["revoked_at"]) if row["revoked_at"] else None
    return jsonify(keys=rows)


@app.post("/api/admin/api-keys")
@admin_required
@csrf_required
@limiter.limit("10 per hour")
def create_api_key():
    label = str(json_body().get("label", "")).strip()[:100]
    if len(label) < 2:
        return jsonify(error="Bitte einen Namen mit mindestens 2 Zeichen eingeben."), 400
    token = "malvo_" + secrets.token_urlsafe(36)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    prefix = token[:16]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO api_keys (label,token_hash,token_prefix,created_by) VALUES (%s,%s,%s,%s)",
                        (label, token_hash, prefix, current_user()))
            key_id = cur.lastrowid
    audit(current_user(), "api_key_created", f"{label} (ID {key_id})")
    return jsonify(ok=True, id=key_id, token=token), 201


@app.delete("/api/admin/api-keys/<int:key_id>")
@admin_required
@csrf_required
def revoke_api_key(key_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE api_keys SET revoked_at=NOW() WHERE id=%s AND revoked_at IS NULL", (key_id,))
            changed = cur.rowcount
    if not changed:
        return jsonify(error="Aktiver API-Schlüssel nicht gefunden."), 404
    audit(current_user(), "api_key_revoked", f"ID {key_id}")
    return jsonify(ok=True)


# =========================================================
# STATS / AUDIT / BACKUP
# =========================================================

@app.get("/api/admin/system-status")
@admin_required
def admin_system_status():
    database_ok = False
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                database_ok = cur.fetchone() is not None
    except Exception:
        app.logger.exception("Admin system status: MySQL nicht erreichbar")

    listener_count, _checked_at = fetch_lautfm_listener_count()
    return jsonify(
        backend=True,
        database=database_ok,
        lautfm=listener_count is not None,
        bot=radio_bot_status_snapshot(),
        checked_at=datetime.now(timezone.utc).isoformat()
    )


def radio_bot_status_snapshot():
    configured = len(RADIO_BOT_API_KEY) >= 24
    offline = {
        "configured": configured,
        "online": False,
        "gateway_connected": False,
        "live_dj": False,
        "maintenance": False,
        "radio_count": 0,
        "connected_radios": 0,
        "last_seen_at": ""
    }
    if not configured:
        return offline
    try:
        raw = setting_get("site_settings", "radio_bot_heartbeat", "")
        heartbeat = json.loads(raw) if raw else {}
        if not isinstance(heartbeat, dict):
            return offline
        seen_at = str(heartbeat.get("seen_at", ""))
        seen_time = datetime.fromisoformat(seen_at.replace("Z", "+00:00"))
        if seen_time.tzinfo is None:
            seen_time = seen_time.replace(tzinfo=timezone.utc)
        age_seconds = (datetime.now(timezone.utc) - seen_time.astimezone(timezone.utc)).total_seconds()
        status = heartbeat.get("status", {})
        if not isinstance(status, dict):
            status = {}
        radio_count = max(0, min(1000, int(status.get("radio_count", 0))))
        connected_radios = max(0, min(radio_count, int(status.get("connected_radios", 0))))
        return {
            "configured": True,
            "online": 0 <= age_seconds <= 90,
            "gateway_connected": bool(status.get("gateway_connected")),
            "live_dj": bool(status.get("live_dj")),
            "maintenance": bool(status.get("maintenance")),
            "radio_count": radio_count,
            "connected_radios": connected_radios,
            "last_seen_at": seen_time.astimezone(timezone.utc).isoformat()
        }
    except Exception:
        app.logger.exception("Radio-Bot-Status konnte nicht gelesen werden.")
        return offline


@app.post("/api/bot/status")
@limiter.limit("30 per minute")
def radio_bot_status_heartbeat():
    if len(RADIO_BOT_API_KEY) < 24:
        return jsonify(error="Radio-Bot-Status ist nicht konfiguriert."), 503
    authorization = request.headers.get("Authorization", "")
    supplied_key = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not supplied_key or not secrets.compare_digest(supplied_key, RADIO_BOT_API_KEY):
        return jsonify(error="Nicht autorisiert."), 401
    data = json_body()
    radios = data.get("radios", [])
    if not isinstance(radios, list):
        radios = []
    heartbeat = {
        "seen_at": datetime.now(timezone.utc).isoformat(),
        "status": {
            "gateway_connected": bool(data.get("gateway_connected")),
            "live_dj": bool(data.get("live_dj")),
            "maintenance": bool(data.get("maintenance")),
            "radio_count": min(len(radios), 1000),
            "connected_radios": min(sum(1 for radio in radios[:1000]
                                         if isinstance(radio, dict) and radio.get("connected")), 1000)
        }
    }
    setting_set("site_settings", "radio_bot_heartbeat", json.dumps(heartbeat, separators=(",", ":")))
    return jsonify(ok=True)


@app.get("/api/admin/stats")
@admin_required
def admin_stats():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM moderators")
            users = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n FROM dj_accounts WHERE active=1")
            active_djs = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n FROM radio_wishes WHERE status='new'")
            new_wishes = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n FROM support_tickets WHERE category='support' AND status!='closed'")
            tickets = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n FROM support_tickets WHERE category='dj_application' AND status IN ('pending','reviewing')")
            applications = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n FROM team_online_peers WHERE last_seen >= NOW() - INTERVAL 45 SECOND")
            online_team = cur.fetchone()["n"]
            cur.execute("""SELECT COUNT(*) AS n FROM radio_live_status s
                           JOIN dj_accounts d ON d.id=s.dj_id
                           WHERE s.id=1 AND s.is_live=1 AND d.active=1
                             AND s.started_at >= NOW() - INTERVAL 8 HOUR""")
            live_shows = cur.fetchone()["n"]
            cur.execute("SELECT actor,action,details,created_at FROM audit_logs ORDER BY id DESC LIMIT 8")
            recent = cur.fetchall()
    listener_count, _listener_checked_at = fetch_lautfm_listener_count()
    for row in recent:
        row["created_at"] = now_iso(row["created_at"])
    return jsonify(users=users, active_djs=active_djs, new_wishes=new_wishes,
                   open_tickets=tickets, pending_applications=applications,
                   online_team=online_team, live_shows=live_shows, listeners=listener_count, listeners_available=listener_count is not None, recent=recent,
                   refreshed_at=datetime.now(timezone.utc).isoformat())


@app.get("/api/admin/audit")
@admin_required
def admin_audit():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT actor,action,details,ip_address,created_at FROM audit_logs ORDER BY id DESC LIMIT 100")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
    return jsonify(logs=rows)


@app.get("/api/admin/backup")
@admin_required
def admin_backup():
    tables = ["moderators", "dj_accounts", "radio_settings", "site_settings", "support_tickets",
              "radio_wishes", "api_keys", "dj_schedule", "radio_live_status", "audit_logs",
              "team_access_codes", "team_chat_messages", "team_chat_reactions", "team_shifts",
              "team_polls", "team_poll_votes", "team_warnings", "team_voice_channels",
              "team_voice_peers", "team_voice_signals", "team_online_peers"]
    export = {"format": "MALVO.EU RADIO database export", "version": 2,
              "created_at": datetime.now(timezone.utc).isoformat(), "tables": {}}
    import base64
    with db() as conn:
        with conn.cursor() as cur:
            for table in tables:
                cur.execute(f"SELECT * FROM `{table}`")
                rows = cur.fetchall()
                clean_rows = []
                for row in rows:
                    clean = {}
                    for key, value in row.items():
                        if isinstance(value, datetime):
                            clean[key] = value.isoformat()
                        elif isinstance(value, (bytes, bytearray, memoryview)):
                            clean[key] = {"encoding": "base64", "data": base64.b64encode(bytes(value)).decode("ascii")}
                        else:
                            clean[key] = value
                    clean_rows.append(clean)
                export["tables"][table] = clean_rows
    payload = json.dumps(export, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    export["sha256"] = hashlib.sha256(payload).hexdigest()
    payload = json.dumps(export, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    memory_file = io.BytesIO(payload)
    memory_file.seek(0)
    audit(current_user(), "backup_created", "JSON-Datenbankexport")
    return send_file(memory_file, mimetype="application/json", as_attachment=True,
                     download_name=f"malvo-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json")


# =========================================================
# SECURITY HEADERS / ERRORS
# =========================================================

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(self), geolocation=()"
    response.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") or request.path == "/admin" else "public, max-age=300"
    if APP_ENV == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Die Anfrage ist zu groß."), 413


@app.errorhandler(500)
def server_error(_error):
    app.logger.exception("Interner Serverfehler")
    return jsonify(error="Interner Serverfehler."), 500


# =========================================================
# START
# =========================================================

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
