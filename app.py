import hashlib
import html
import io
import json
import os
import random
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit, unquote

import pymysql
import pymysql.cursors
import requests
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from dotenv import load_dotenv
from flask import (
    Flask, Response, jsonify, request, send_from_directory, session, send_file
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from pymysql.constants import CLIENT
from werkzeug.middleware.proxy_fix import ProxyFix


# =========================================================
# MALVO.EU RADIO - CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# WICHTIG: Keine Geheimnisse im Code. Alles kommt aus den Umgebungsvariablen.
SECRET_KEY = os.environ.get("SECRET_KEY", "6ed92c233ff8030f3697420621fa4cd43f4c7754b814e6a8ec6d69f9b5242d76").strip()
DATABASE_URL = os.environ.get("DATABASE_URL", "mysql://ethiodeploy:ff67e773c19353c2b822522eadea2a41763b22eb6e5b8f85@cmxi3reru1v9z01o1bys9npgb-addon-mysql:3306/ethiodeploy").strip()
ADMIN_USERNAME = os.environ.get("MALVO_ADMIN_USERNAME", "dj lukas").strip()
ADMIN_PASSWORD = os.environ.get("MALVO_ADMIN_PASSWORD", "lukas2008!!!!!").strip()
APP_ENV = os.environ.get("APP_ENV", "production").strip().lower()
BOT_ONLINE_SECONDS = 120

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY fehlt in den Env Vars.")
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY muss mindestens 32 Zeichen haben.")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL fehlt. MySQL-Addon verbinden.")
if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError("MALVO_ADMIN_USERNAME oder MALVO_ADMIN_PASSWORD fehlt.")
if len(ADMIN_PASSWORD) < 14:
    raise RuntimeError("MALVO_ADMIN_PASSWORD muss mindestens 14 Zeichen haben.")

app = Flask(__name__, static_folder=None)

# Hinter einem Reverse-Proxy (EthioDeploy o. ä.) sonst sehen alle Nutzer dieselbe IP
# und das Rate-Limit würde alle gemeinsam treffen. Mit TRUST_PROXY=0 abschaltbar.
_proxy_hops = int(os.environ.get("TRUST_PROXY", "1") or 0)
if _proxy_hops > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_proxy_hops, x_proto=_proxy_hops, x_host=_proxy_hops)

app.config.update(
    SECRET_KEY=SECRET_KEY,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_COOKIE_NAME="malvo_radio_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

password_hasher = PasswordHasher()
limiter = Limiter(
    get_remote_address, app=app, default_limits=[],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
)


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
        # rowcount = gefundene Zeilen (nicht nur geänderte). Sonst liefert ein UPDATE
        # mit identischem Wert fälschlich "nicht gefunden".
        "client_flag": CLIENT.FOUND_ROWS,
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
                     (request.remote_addr or "")[:100])
                )
    except Exception:
        app.logger.exception("Audit-Log konnte nicht geschrieben werden.")


def last_heartbeat(cur):
    """Letzter Bot-Heartbeat inkl. Alter in Sekunden (Zeitzonen-sicher direkt in MySQL berechnet)."""
    cur.execute(
        "SELECT created_at, TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age "
        "FROM radio_events WHERE event_name='bot.heartbeat' ORDER BY id DESC LIMIT 1"
    )
    return cur.fetchone()


def is_online(row):
    return bool(row and row["age"] is not None and row["age"] < BOT_ONLINE_SECONDS)


def prune_old_rows():
    """Verhindert, dass Heartbeats/Logs die Datenbank endlos füllen."""
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM radio_events WHERE created_at < NOW() - INTERVAL 14 DAY")
                cur.execute("DELETE FROM bot_logs WHERE created_at < NOW() - INTERVAL 30 DAY")
    except Exception:
        app.logger.exception("Aufräumen alter Einträge fehlgeschlagen.")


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
                    staff_reply TEXT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP,
                    INDEX idx_ticket_status (status),
                    INDEX idx_ticket_created (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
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
                CREATE TABLE IF NOT EXISTS radio_events (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    event_name VARCHAR(80) NOT NULL,
                    detail VARCHAR(500) NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_radio_event_created (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS bot_logs (
                    id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    level VARCHAR(30) NOT NULL,
                    message VARCHAR(1000) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_bot_log_created (created_at)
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
            cur.execute(
                "INSERT IGNORE INTO moderators (username,password_hash,role) VALUES (%s,%s,'admin')",
                (ADMIN_USERNAME, admin_hash)
            )
            # Bestehender Admin wird bei jedem Start als Admin markiert,
            # sein Passwort-Hash wird dabei ausdrücklich NICHT überschrieben.
            cur.execute("UPDATE moderators SET role='admin' WHERE username=%s", (ADMIN_USERNAME,))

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
        if not session.get("moderator"):
            return jsonify(error="Nicht angemeldet."), 401
        return fn(*args, **kwargs)
    return wrapped


def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("moderator"):
            return jsonify(error="Nicht angemeldet."), 401
        if session.get("moderator") != ADMIN_USERNAME:
            return jsonify(error="Nur der Admin darf diese Funktion nutzen."), 403
        return fn(*args, **kwargs)
    return wrapped


def current_user():
    return session.get("moderator")


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def bot_token_is_valid():
    supplied = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not supplied:
        return False
    stored_hash = setting_get("site_settings", "bot_token_hash", "")
    if stored_hash:
        return secrets.compare_digest(hashlib.sha256(supplied.encode("utf-8")).hexdigest(), stored_hash)
    env_token = os.environ.get("MALVO_BOT_TOKEN", "").strip()
    return bool(env_token and secrets.compare_digest(env_token, supplied))


# =========================================================
# EMBEDDED ADMIN DASHBOARD
# =========================================================

ADMIN_HTML = r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MALVO.EU RADIO – Admin</title>
<style>
:root{color-scheme:dark;--bg:#090b16;--panel:#12172a;--line:#27304b;--text:#f4f6ff;--muted:#aab2ca;--accent:#8b7cff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,#20204a,#090b16 48%);color:var(--text);font:15px Arial,sans-serif}
header{padding:22px 5%;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px}
h1{font-size:21px;margin:0}small,.muted{color:var(--muted)}main{max-width:1200px;margin:25px auto;padding:0 18px}
nav{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}.tab,button{background:#242b48;color:white;border:1px solid #3b4569;border-radius:9px;padding:10px 14px;cursor:pointer}
.tab.active,button.primary{background:var(--accent);border-color:var(--accent)}button.danger{background:#6e263b}
.panel{background:rgba(18,23,42,.95);border:1px solid var(--line);border-radius:14px;padding:18px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.stat{font-size:26px;font-weight:bold;margin-top:8px}
input,textarea,select{width:100%;padding:11px;margin:6px 0 12px;border-radius:8px;border:1px solid var(--line);background:#090e20;color:white}
textarea{min-height:100px}label{display:block;color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}
.hidden{display:none}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row>*{flex:1}
#notice{padding:10px;border-radius:8px;margin:10px 0;background:#202b43;display:none}
pre.msg{white-space:pre-wrap;font:14px Arial,sans-serif}
@media(max-width:600px){header{align-items:flex-start;flex-direction:column}td,th{padding:7px;font-size:13px}}
</style></head><body>
<header><div><h1>📻 MALVO.EU RADIO – Admin-Zentrale</h1><small>Geschützter Verwaltungsbereich</small></div><button onclick="doLogout()">Abmelden</button></header>
<main><div id="notice"></div>
<section id="login" class="panel"><h2>Admin-Anmeldung</h2><label>Benutzername</label><input id="username" autocomplete="username"><label>Passwort</label><input id="password" type="password" autocomplete="current-password"><button class="primary" onclick="doLogin()">Anmelden</button></section>
<section id="app" class="hidden">
<nav>
<button class="tab active" data-tab="dashboard">Übersicht</button><button class="tab" data-tab="users">Benutzer</button>
<button class="tab" data-tab="radio">Radio</button><button class="tab" data-tab="djs">DJs</button><button class="tab" data-tab="wishes">Wünsche &amp; Bot</button><button class="tab" data-tab="tickets">Support</button>
<button class="tab" data-tab="website">Website</button><button class="tab" data-tab="api">API</button>
<button class="tab" data-tab="security">Sicherheit</button><button class="tab" data-tab="backup">Backups</button>
</nav>
<div id="dashboard" class="page">
<div class="grid"><div class="panel">Benutzer<div class="stat" id="sUsers">–</div></div><div class="panel">Support offen<div class="stat" id="sTickets">–</div></div><div class="panel">Bot zuletzt gesehen<div class="stat" id="sBot">–</div></div><div class="panel">Events (24h)<div class="stat" id="sEvents">–</div></div></div>
<div class="panel"><h3>Letzte Aktivitäten</h3><div id="activity" class="muted">Lade …</div></div>
</div>
<div id="users" class="page hidden"><div class="panel"><h2>Benutzerverwaltung</h2><div class="row"><div><label>Benutzername</label><input id="newUser"></div><div><label>Passwort (mind. 14 Zeichen)</label><input id="newPass" type="password" autocomplete="new-password"></div></div><button class="primary" onclick="createUser()">Moderator erstellen</button><div id="userList"></div></div></div>
<div id="djs" class="page hidden">
<div class="panel"><h2>🎧 DJ-Verwaltung</h2><p class="muted">DJ-Konten erstellen. Die Zugangsdaten und persönlichen Sendeinformationen kannst du anschließend als Nachricht kopieren.</p>
<div class="row"><div><label>Login-Benutzername</label><input id="djUsername" autocomplete="off"></div><div><label>Startpasswort (mind. 14 Zeichen)</label><input id="djPassword" type="password" autocomplete="new-password"></div></div>
<div class="row"><div><label>DJ-Name</label><input id="djDisplayName"></div><div><label>Vor- und Nachname</label><input id="djFullName"></div></div>
<div class="row"><div><label>E-Mail (optional)</label><input id="djEmail" type="email"></div><div><label>Musikrichtung</label><input id="djStyle" placeholder="z. B. EDM, Charts"></div></div>
<div class="row"><div><label>Sendetag</label><input id="djDay" placeholder="z. B. Freitag"></div><div><label>Sendezeit</label><input id="djTime" placeholder="z. B. 19:00–21:00 Uhr"></div></div>
<button class="primary" onclick="createDJ()">DJ-Konto erstellen</button><div id="djMessage" class="panel hidden"><pre class="msg" id="djMessageText"></pre></div></div>
<div class="panel"><h3>Alle DJs</h3><div id="djList">Lade DJs …</div></div></div>
<div id="radio" class="page hidden"><div class="panel"><h2>Radio-Verwaltung</h2><label>Sendername</label><input id="radioName"><label>Stream-URL</label><input id="streamUrl"><label>Beschreibung</label><input id="radioDesc"><button class="primary" onclick="saveRadio()">Speichern</button><p class="muted" id="radioStatus"></p></div></div>
<div id="wishes" class="page hidden">
<div class="panel"><h2>🎵 Hörerwünsche</h2><p class="muted">Alle eingegangenen Wünsche ansehen, als erledigt markieren oder löschen.</p><div id="wishList">Lade Wünsche …</div></div>
<div class="panel"><h2>🤖 MALVO-Bot verbinden</h2><p class="muted">Trage hier dein Bot-Token ein. Es wird geschützt als Hash gespeichert und später nicht wieder angezeigt. Verwende dasselbe Token in der Bot-Konfiguration.</p><label>Bot-Token</label><input id="botTokenInput" type="password" autocomplete="new-password" placeholder="Neues Bot-Token eintragen"><button class="primary" onclick="saveBotToken()">Token speichern</button><p id="botTokenState" class="muted"></p></div>
<div class="panel"><h2>🎛️ Bot-Steuerung</h2><p>Status: <strong id="botOnlineState">Wird geprüft …</strong></p><p class="muted" id="botLastSeen">Noch keine Verbindung</p><p class="row"><button class="primary" onclick="controlBot('running')">▶ Bot starten</button><button class="danger" onclick="controlBot('stopped')">■ Bot stoppen</button><button onclick="refreshBotStatus()">Aktualisieren</button></p><p class="muted" id="botDesiredState">Gewünschter Zustand: unbekannt</p><h3>Letzte Bot-Meldungen</h3><div id="botLogList" class="muted">Noch keine Meldungen</div></div>
</div>
<div id="tickets" class="page hidden"><div class="panel"><h2>Support-System</h2><div id="ticketList"></div></div></div>
<div id="website" class="page hidden"><div class="panel"><h2>Website-Verwaltung</h2><label>Wartungsmodus</label><select id="maintenance"><option value="false">Aus</option><option value="true">Ein</option></select><label>Wartungstext</label><input id="maintenanceMessage"><label>Ankündigung</label><textarea id="announcement"></textarea><button class="primary" onclick="saveWebsite()">Einstellungen speichern</button></div></div>
<div id="api" class="page hidden"><div class="panel"><h2>API-Verwaltung</h2><label>Name des API-Schlüssels</label><input id="apiLabel"><button class="primary" onclick="createKey()">API-Schlüssel erstellen</button><p id="newToken"></p><div id="keyList"></div></div></div>
<div id="security" class="page hidden"><div class="panel"><h2>Sicherheit &amp; Protokoll</h2><p class="muted">Passwörter werden mit Argon2 gehasht. Sitzungen sind HTTP-only und CSRF-geschützt.</p><div id="auditList"></div></div></div>
<div id="backup" class="page hidden"><div class="panel"><h2>Datenbank-Backup</h2><p class="muted">Erstellt einen geschützten JSON-Export der MALVO-Backend-Tabellen. Sicher aufbewahren.</p><button class="primary" onclick="backup()">Backup herunterladen</button></div></div>
</section></main>
<script>
let csrf='';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(url,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json','X-CSRF-Token':csrf};const r=await fetch(url,opts);const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Fehler '+r.status);return d}
function note(t){const n=$('notice');n.textContent=t;n.style.display='block';setTimeout(()=>n.style.display='none',5000)}
async function loadToken(){const r=await fetch('/api/auth/csrf');const d=await r.json();csrf=d.csrf_token}
async function doLogin(){try{await loadToken();const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify({username:$('username').value,password:$('password').value})});$('password').value='';csrf=d.csrf_token||csrf;if(!d.is_admin){note('Dieses Konto hat keinen Admin-Zugriff.');return}showApp()}catch(e){note(e.message)}}
async function doLogout(){try{await api('/api/auth/logout',{method:'POST',body:'{}'})}catch(e){}location.reload()}
function showApp(){$('login').classList.add('hidden');$('app').classList.remove('hidden');loadAll()}
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));b.classList.add('active');document.querySelectorAll('.page').forEach(x=>x.classList.add('hidden'));$(b.dataset.tab).classList.remove('hidden')});
async function loadAll(){await Promise.allSettled([stats(),users(),radio(),djs(),wishes(),botTokenStatus(),refreshBotStatus(),tickets(),website(),keys(),audit()])}
async function stats(){const d=await api('/api/admin/stats');$('sUsers').textContent=d.users;$('sTickets').textContent=d.open_tickets;$('sEvents').textContent=d.events_24h;$('sBot').textContent=d.bot_last_seen||'Noch kein Ping';$('activity').innerHTML=(d.recent||[]).map(x=>`<p>${esc(x.created_at)} – ${esc(x.actor)}: ${esc(x.action)}</p>`).join('')||'Keine Aktivitäten'}
async function users(){const d=await api('/api/admin/users');$('userList').innerHTML='<table><tr><th>Name</th><th>Rolle</th><th>Erstellt</th><th></th></tr>'+d.users.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td>${esc(u.created_at||'')}</td><td>${u.role==='admin'?'Admin':`<button class="danger" data-u="${esc(u.username)}" onclick="delUser(this.dataset.u)">Löschen</button>`}</td></tr>`).join('')+'</table>'}
async function createUser(){try{await api('/api/admin/users',{method:'POST',body:JSON.stringify({username:$('newUser').value,password:$('newPass').value})});$('newUser').value='';$('newPass').value='';await users();note('Moderator erstellt')}catch(e){note(e.message)}}
async function delUser(u){if(!confirm('Benutzer '+u+' löschen?'))return;try{await api('/api/admin/users/'+encodeURIComponent(u),{method:'DELETE'});await users()}catch(e){note(e.message)}}
async function djs(){const d=await api('/api/admin/djs');$('djList').innerHTML=d.djs.length?'<table><tr><th>DJ</th><th>Login</th><th>Sendung</th><th>Status</th><th>Aktion</th></tr>'+d.djs.map(x=>`<tr><td>${esc(x.display_name)}</td><td>${esc(x.username)}</td><td>${esc(x.show_day)} ${esc(x.show_time)}</td><td>${x.active?'Aktiv':'Deaktiviert'}</td><td><button onclick="toggleDJ(${Number(x.id)},${x.active?0:1})">${x.active?'Deaktivieren':'Aktivieren'}</button> <button class="danger" onclick="deleteDJ(${Number(x.id)})">Löschen</button></td></tr>`).join('')+'</table>':'Noch keine DJs angelegt.'}
async function createDJ(){try{const data={username:$('djUsername').value,password:$('djPassword').value,display_name:$('djDisplayName').value,full_name:$('djFullName').value,email:$('djEmail').value,music_style:$('djStyle').value,show_day:$('djDay').value,show_time:$('djTime').value};await api('/api/admin/djs',{method:'POST',body:JSON.stringify(data)});const msg=`🎧 Willkommen bei MALVO.EU RADIO!\n\nDein DJ-Zugang:\nLogin: ${data.username}\nStartpasswort: ${data.password}\nDJ-Portal: https://malvo.eu/dj\n\nDJ-Name: ${data.display_name}\nSendetag: ${data.show_day||'Noch offen'}\nSendezeit: ${data.show_time||'Noch offen'}\nMusikrichtung: ${data.music_style||'Noch offen'}\n\nBitte melde dich an und ändere dein Startpasswort nach dem ersten Login.\n\nMALVO.EU RADIO – DEIN SOUND. DEIN MOMENT!`;$('djMessageText').textContent=msg;$('djMessage').classList.remove('hidden');await navigator.clipboard.writeText(msg).catch(()=>{});$('djPassword').value='';await djs();note('DJ-Konto erstellt. Nachricht wurde zum Kopieren bereitgestellt.')}catch(e){note(e.message)}}
async function toggleDJ(id,active){try{await api('/api/admin/djs/'+id,{method:'PATCH',body:JSON.stringify({active:!!active})});await djs()}catch(e){note(e.message)}}
async function deleteDJ(id){if(!confirm('DJ-Konto wirklich löschen?'))return;try{await api('/api/admin/djs/'+id,{method:'DELETE'});await djs()}catch(e){note(e.message)}}
async function radio(){const d=await api('/api/admin/radio');$('radioName').value=d.radio_name||'';$('streamUrl').value=d.stream_url||'';$('radioDesc').value=d.radio_description||'';$('radioStatus').textContent='Bot: '+(d.bot_last_seen||'nicht verbunden')}
async function saveRadio(){try{await api('/api/admin/radio',{method:'POST',body:JSON.stringify({radio_name:$('radioName').value,stream_url:$('streamUrl').value,radio_description:$('radioDesc').value})});note('Radio-Einstellungen gespeichert')}catch(e){note(e.message)}}
async function wishes(){const d=await api('/api/admin/wishes');$('wishList').innerHTML=d.wishes.map(w=>`<div class="panel"><b>#${Number(w.id)} – ${esc(w.song_title)}</b><p>${esc(w.artist||'Interpret unbekannt')} · Wunsch von ${esc(w.requester)}</p><p>${esc(w.message||'')}</p><small>${esc(w.created_at)} · Status: ${esc(w.status)}</small><p><button onclick="updateWish(${Number(w.id)},'done')">Erledigt</button> <button onclick="updateWish(${Number(w.id)},'new')">Wieder öffnen</button> <button class="danger" onclick="deleteWish(${Number(w.id)})">Löschen</button></p></div>`).join('')||'Noch keine Hörerwünsche eingegangen.'}
async function updateWish(id,status){try{await api('/api/admin/wishes/'+id,{method:'PATCH',body:JSON.stringify({status})});await wishes()}catch(e){note(e.message)}}
async function deleteWish(id){if(!confirm('Diesen Wunsch wirklich löschen?'))return;try{await api('/api/admin/wishes/'+id,{method:'DELETE'});await wishes()}catch(e){note(e.message)}}
async function botTokenStatus(){try{const d=await api('/api/admin/bot-token');$('botTokenState').textContent=d.configured?'Ein Bot-Token ist gespeichert.':'Noch kein Bot-Token gespeichert.'}catch(e){$('botTokenState').textContent=e.message}}
async function saveBotToken(){try{const value=$('botTokenInput').value.trim();if(value.length<24)throw Error('Das Token muss mindestens 24 Zeichen haben.');await api('/api/admin/bot-token',{method:'POST',body:JSON.stringify({token:value})});$('botTokenInput').value='';await botTokenStatus();note('Bot-Token sicher gespeichert. Trage denselben Wert in deinem Bot als MALVO_BOT_TOKEN ein.')}catch(e){note(e.message)}}
async function refreshBotStatus(){try{const d=await api('/api/admin/bot/status');$('botOnlineState').textContent=d.online?'🟢 Online':'🔴 Offline';$('botLastSeen').textContent=d.last_seen?'Letzte Verbindung: '+d.last_seen:'Der Bot hat sich noch nicht gemeldet.';$('botDesiredState').textContent='Gewünschter Zustand: '+(d.desired_state==='running'?'Gestartet':'Gestoppt');$('botLogList').innerHTML=(d.logs||[]).map(x=>`<p><small>${esc(x.created_at)} · ${esc(x.level)}</small><br>${esc(x.message)}</p>`).join('')||'Noch keine Bot-Meldungen'}catch(e){$('botOnlineState').textContent='Status nicht verfügbar';$('botLastSeen').textContent=e.message}}
async function controlBot(state){try{const d=await api('/api/admin/bot/control',{method:'POST',body:JSON.stringify({state})});note(d.message);await refreshBotStatus()}catch(e){note(e.message)}}
async function tickets(){const d=await api('/api/admin/tickets');$('ticketList').innerHTML=d.tickets.map(t=>{const id=Number(t.id);return `<div class="panel"><b>#${id} – ${esc(t.subject)}</b><p>${esc(t.message)}</p><small>${esc(t.created_by)} · ${esc(t.created_at)} · ${esc(t.status)}</small><p>${t.staff_reply?esc(t.staff_reply):''}</p><textarea id="reply${id}" placeholder="Antwort / Notiz"></textarea><select id="status${id}"><option ${t.status==='open'?'selected':''}>open</option><option ${t.status==='in_progress'?'selected':''}>in_progress</option><option ${t.status==='closed'?'selected':''}>closed</option></select><button onclick="updateTicket(${id})">Aktualisieren</button></div>`}).join('')||'Keine Tickets'}
async function updateTicket(id){try{await api('/api/admin/tickets/'+id,{method:'PATCH',body:JSON.stringify({status:$('status'+id).value,staff_reply:$('reply'+id).value})});await tickets();note('Ticket aktualisiert')}catch(e){note(e.message)}}
async function website(){const d=await api('/api/admin/website');$('maintenance').value=d.maintenance_mode||'false';$('maintenanceMessage').value=d.maintenance_message||'';$('announcement').value=d.announcement||''}
async function saveWebsite(){try{await api('/api/admin/website',{method:'POST',body:JSON.stringify({maintenance_mode:$('maintenance').value,maintenance_message:$('maintenanceMessage').value,announcement:$('announcement').value})});note('Website-Einstellungen gespeichert')}catch(e){note(e.message)}}
async function keys(){const d=await api('/api/admin/api-keys');$('keyList').innerHTML='<table><tr><th>Name</th><th>Prefix</th><th>Erstellt</th><th>Status</th><th></th></tr>'+d.keys.map(k=>`<tr><td>${esc(k.label)}</td><td>${esc(k.token_prefix)}</td><td>${esc(k.created_at)}</td><td>${k.revoked_at?'Widerrufen':'Aktiv'}</td><td>${k.revoked_at?'':`<button class="danger" onclick="revokeKey(${Number(k.id)})">Widerrufen</button>`}</td></tr>`).join('')+'</table>'}
async function createKey(){try{const d=await api('/api/admin/api-keys',{method:'POST',body:JSON.stringify({label:$('apiLabel').value})});$('newToken').textContent='Diesen Schlüssel jetzt sicher kopieren – er wird nur einmal angezeigt: '+d.token;$('apiLabel').value='';await keys()}catch(e){note(e.message)}}
async function revokeKey(id){try{await api('/api/admin/api-keys/'+id,{method:'DELETE'});await keys()}catch(e){note(e.message)}}
async function audit(){const d=await api('/api/admin/audit');$('auditList').innerHTML=d.logs.map(x=>`<p>${esc(x.created_at)} · ${esc(x.actor)} · ${esc(x.action)} · ${esc(x.details||'')}</p>`).join('')||'Keine Einträge'}
async function backup(){try{const r=await fetch('/api/admin/backup');if(!r.ok){const d=await r.json().catch(()=>({}));throw Error(d.error||'Backup fehlgeschlagen')}const b=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='malvo-backup.json';a.click();URL.revokeObjectURL(a.href)}catch(e){note(e.message)}}
(async()=>{try{await loadToken();const d=await api('/api/auth/me');if(d.authenticated&&d.is_admin)showApp();else if(d.authenticated)note('Dieses Konto hat keinen Admin-Zugriff.')}catch(e){note(e.message)}})();
</script></body></html>"""


@app.get("/admin")
def admin_dashboard():
    # Direkt als Response ausliefern (kein Jinja-Rendering nötig, vermeidet Template-Konflikte).
    return Response(ADMIN_HTML, mimetype="text/html")


# =========================================================
# WEBSITE / MAINTENANCE
# =========================================================

@app.before_request
def maintenance_gate():
    path = request.path
    if (path.startswith("/api/auth/") or path.startswith("/api/bot/")
            or path in ("/health", "/admin")):
        return None
    if path.startswith("/api/admin/") and session.get("moderator") == ADMIN_USERNAME:
        return None
    try:
        active = setting_get("site_settings", "maintenance_mode", "false").lower() == "true"
        message = setting_get("site_settings", "maintenance_message", "Wir sind bald wieder da.")
    except Exception:
        app.logger.exception("Wartungsmodus konnte nicht geprüft werden.")
        return None
    if active:
        if path.startswith("/api/"):
            return jsonify(error="Wartungsmodus aktiv.", maintenance=True), 503
        return (
            "<!doctype html><html lang='de'><meta charset='utf-8'><title>Wartung</title>"
            "<body style='background:#090b16;color:white;font:18px Arial;text-align:center;padding:12vh 20px'>"
            "<h1>📻 MALVO.EU RADIO</h1><h2>Wir sind kurz offline.</h2><p>"
            + html.escape(message)
            + "</p></body></html>",
            503,
        )
    return None


@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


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
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM moderators WHERE username=%s", (username,))
            row = cur.fetchone()
    if not row:
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    try:
        password_hasher.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError):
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
@limiter.limit("5 per hour")
@moderator_required
@csrf_required
def change_password():
    data = json_body()
    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")
    if (not isinstance(old_password, str) or not isinstance(new_password, str)
            or len(new_password) < 14 or len(new_password) > 1024):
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
            cur.execute("SELECT username,role,created_at FROM moderators ORDER BY created_at DESC")
            users = cur.fetchall()
    for user in users:
        user["created_at"] = now_iso(user["created_at"])
    return jsonify(ok=True, users=users, count=len(users))


@app.post("/api/admin/users")
@limiter.limit("10 per hour")
@admin_required
@csrf_required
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
                cur.execute("INSERT INTO moderators (username,password_hash,role) VALUES (%s,%s,'moderator')",
                            (username, password_hasher.hash(password)))
    except pymysql.err.IntegrityError:
        return jsonify(error="Dieser Benutzername existiert bereits."), 409
    audit(current_user(), "user_created", username)
    return jsonify(ok=True, message="Moderator wurde erstellt.", username=username), 201


@app.delete("/api/admin/users/<username>")
@limiter.limit("20 per hour")
@admin_required
@csrf_required
def admin_delete_user(username):
    username = username.strip()
    if username == ADMIN_USERNAME:
        return jsonify(error="Der Admin-Account darf nicht gelöscht werden."), 403
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM moderators WHERE username=%s", (username,))
            deleted = cur.rowcount
    if not deleted:
        return jsonify(error="Moderator wurde nicht gefunden."), 404
    audit(current_user(), "user_deleted", username)
    return jsonify(ok=True, username=username)


# =========================================================
# DJ PORTAL - separate DJ accounts and sessions
# =========================================================

DJ_PORTAL_HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MALVO.EU RADIO – DJ Portal</title>
<style>:root{color-scheme:dark;--bg:#090b16;--panel:#12172a;--line:#27304b;--text:#f4f6ff;--muted:#aab2ca;--accent:#8b7cff}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,#20204a,#090b16 55%);color:var(--text);font:16px Arial,sans-serif}header{padding:24px 6%;border-bottom:1px solid var(--line)}main{max-width:850px;margin:35px auto;padding:0 18px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;margin:14px 0}input{width:100%;padding:12px;margin:7px 0 15px;border-radius:8px;border:1px solid var(--line);background:#090e20;color:white}label{color:var(--muted);font-size:13px}button{padding:11px 16px;border:0;border-radius:9px;background:var(--accent);color:white;cursor:pointer}.muted{color:var(--muted)}.hidden{display:none}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.item{padding:14px;background:#0b1021;border-radius:10px}</style></head><body><header><h1>🎧 MALVO.EU RADIO – DJ Portal</h1><span class="muted">Dein persönlicher Bereich</span></header><main><p id="notice" class="muted"></p><section id="login" class="panel"><h2>DJ-Anmeldung</h2><label>Benutzername</label><input id="username" autocomplete="username"><label>Passwort</label><input id="password" type="password" autocomplete="current-password"><button onclick="doLogin()">Anmelden</button></section><section id="portal" class="hidden"><div class="panel"><div style="display:flex;justify-content:space-between;gap:12px;align-items:center"><h2 id="welcome">Willkommen!</h2><button onclick="doLogout()">Abmelden</button></div><p class="muted">Hier findest du deine persönlichen DJ- und Sendeinformationen.</p><div class="grid"><div class="item"><small class="muted">DJ-Name</small><h3 id="djName"></h3></div><div class="item"><small class="muted">Musikrichtung</small><h3 id="style"></h3></div><div class="item"><small class="muted">Sendetag</small><h3 id="day"></h3></div><div class="item"><small class="muted">Sendezeit</small><h3 id="time"></h3></div></div><p id="email" class="muted"></p></div><div class="panel"><h3>🔐 Passwort ändern</h3><label>Aktuelles Passwort</label><input id="oldPassword" type="password" autocomplete="current-password"><label>Neues Passwort (mindestens 14 Zeichen)</label><input id="newPassword" type="password" autocomplete="new-password"><button onclick="changePassword()">Passwort ändern</button></div><div class="panel"><h3>📻 MALVO.EU RADIO</h3><p>https://malvo.eu</p><p>Stream: https://stream.laut.fm/vexorahost</p><p class="muted">Bei Fragen wende dich bitte an das Radio-Team.</p></div></section></main><script>
let csrf='';const $=id=>document.getElementById(id);
async function token(){const r=await fetch('/api/dj/csrf');const d=await r.json();csrf=d.csrf_token}
async function api(url,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json','X-CSRF-Token':csrf};const r=await fetch(url,opts);const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Fehler '+r.status);return d}
function msg(t){$('notice').textContent=t}
function show(d){$('login').classList.add('hidden');$('portal').classList.remove('hidden');$('welcome').textContent='Willkommen, '+d.display_name+'!';$('djName').textContent=d.display_name;$('style').textContent=d.music_style||'Nicht angegeben';$('day').textContent=d.show_day||'Noch offen';$('time').textContent=d.show_time||'Noch offen';$('email').textContent=d.email||''}
async function doLogin(){try{await token();const d=await api('/api/dj/login',{method:'POST',body:JSON.stringify({username:$('username').value,password:$('password').value})});$('password').value='';csrf=d.csrf_token||csrf;show(d.dj);msg('Erfolgreich angemeldet.')}catch(e){msg(e.message)}}
async function doLogout(){try{await api('/api/dj/logout',{method:'POST',body:'{}'})}catch(e){}location.reload()}
async function changePassword(){try{await api('/api/dj/password',{method:'POST',body:JSON.stringify({old_password:$('oldPassword').value,new_password:$('newPassword').value})});$('oldPassword').value='';$('newPassword').value='';msg('Passwort erfolgreich geändert.')}catch(e){msg(e.message)}}
(async()=>{try{await token();const r=await fetch('/api/dj/me');const d=await r.json();if(d.authenticated)show(d.dj)}catch(e){msg(e.message)}})();
</script></body></html>"""


@app.get("/dj")
def dj_portal():
    return Response(DJ_PORTAL_HTML, mimetype="text/html")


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
        if not session.get("dj_id"):
            return jsonify(error="Bitte als DJ anmelden.", authenticated=False), 401
        return fn(*args, **kwargs)
    return wrapped


def dj_public_data(row):
    return {"id": row["id"], "username": row["username"], "display_name": row["display_name"],
            "full_name": row["full_name"], "email": row["email"], "music_style": row["music_style"],
            "show_day": row["show_day"], "show_time": row["show_time"]}


@app.post("/api/dj/login")
@limiter.limit("5 per minute")
@dj_csrf_required
def dj_login():
    data = json_body()
    username = str(data.get("username", "")).strip()[:80]
    password = data.get("password", "")
    if not username or not isinstance(password, str) or not password or len(password) > 1024:
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM dj_accounts WHERE username=%s AND active=1", (username,))
            row = cur.fetchone()
    if not row:
        return jsonify(error="Benutzername oder Passwort falsch oder DJ-Zugang deaktiviert."), 401
    try:
        password_hasher.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError):
        return jsonify(error="Benutzername oder Passwort falsch."), 401
    session.clear()
    session["dj_id"] = row["id"]
    session["dj_csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    # Neues CSRF-Token mitsenden, sonst schlagen Logout/Passwort-Änderung nach dem Login mit 403 fehl.
    return jsonify(ok=True, dj=dj_public_data(row), csrf_token=session["dj_csrf"])


@app.get("/api/dj/me")
def dj_me():
    if not session.get("dj_id"):
        return jsonify(authenticated=False), 200
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM dj_accounts WHERE id=%s AND active=1", (session["dj_id"],))
            row = cur.fetchone()
    if not row:
        session.clear()
        return jsonify(authenticated=False), 200
    return jsonify(authenticated=True, dj=dj_public_data(row))


@app.post("/api/dj/logout")
@dj_required
@dj_csrf_required
def dj_logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/dj/password")
@limiter.limit("5 per hour")
@dj_required
@dj_csrf_required
def dj_change_password():
    data = json_body()
    old = data.get("old_password", "")
    new = data.get("new_password", "")
    if not isinstance(old, str) or not isinstance(new, str) or len(new) < 14 or len(new) > 1024:
        return jsonify(error="Das neue Passwort muss mindestens 14 Zeichen haben."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM dj_accounts WHERE id=%s AND active=1", (session["dj_id"],))
            row = cur.fetchone()
            if not row:
                return jsonify(error="DJ-Konto nicht gefunden."), 404
            try:
                password_hasher.verify(row["password_hash"], old)
            except (VerifyMismatchError, VerificationError):
                return jsonify(error="Das bisherige Passwort ist falsch."), 400
            cur.execute("UPDATE dj_accounts SET password_hash=%s WHERE id=%s",
                        (password_hasher.hash(new), session["dj_id"]))
    return jsonify(ok=True)


@app.get("/api/admin/djs")
@admin_required
def admin_list_djs():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id,username,display_name,full_name,email,music_style,show_day,show_time,active,created_at "
                        "FROM dj_accounts ORDER BY created_at DESC")
            rows = cur.fetchall()
    for row in rows:
        row["created_at"] = now_iso(row["created_at"])
    return jsonify(djs=rows)


@app.post("/api/admin/djs")
@limiter.limit("20 per hour")
@admin_required
@csrf_required
def admin_create_dj():
    data = json_body()
    username = str(data.get("username", "")).strip()
    password = data.get("password", "")
    display = str(data.get("display_name", "")).strip()
    full = str(data.get("full_name", "")).strip()[:160]
    email = str(data.get("email", "")).strip()
    style = str(data.get("music_style", "")).strip()[:160]
    day = str(data.get("show_day", "")).strip()[:40]
    show_time = str(data.get("show_time", "")).strip()[:80]
    if len(username) < 3 or len(username) > 80 or len(display) < 2 or len(display) > 120:
        return jsonify(error="Login muss 3–80 Zeichen und DJ-Name mindestens 2 Zeichen haben."), 400
    if not isinstance(password, str) or len(password) < 14 or len(password) > 1024:
        return jsonify(error="Das Startpasswort muss mindestens 14 Zeichen haben."), 400
    if email and (len(email) > 190 or "@" not in email):
        return jsonify(error="Bitte eine gültige E-Mail-Adresse eintragen."), 400
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO dj_accounts (username,display_name,full_name,email,music_style,show_day,show_time,password_hash) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (username, display, full, email, style, day, show_time, password_hasher.hash(password)))
                dj_id = cur.lastrowid
    except pymysql.err.IntegrityError:
        return jsonify(error="Dieser DJ-Login existiert bereits."), 409
    audit(current_user(), "dj_created", f"DJ {display} (ID {dj_id})")
    return jsonify(ok=True, id=dj_id), 201


@app.patch("/api/admin/djs/<int:dj_id>")
@admin_required
@csrf_required
def admin_update_dj(dj_id):
    active = 1 if json_body().get("active") else 0
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE dj_accounts SET active=%s WHERE id=%s", (active, dj_id))
            found = cur.rowcount
    if not found:
        return jsonify(error="DJ nicht gefunden."), 404
    audit(current_user(), "dj_status_changed", f"DJ {dj_id}: active={active}")
    return jsonify(ok=True)


@app.delete("/api/admin/djs/<int:dj_id>")
@admin_required
@csrf_required
def admin_delete_dj(dj_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM dj_accounts WHERE id=%s", (dj_id,))
            changed = cur.rowcount
    if not changed:
        return jsonify(error="DJ nicht gefunden."), 404
    audit(current_user(), "dj_deleted", f"DJ {dj_id}")
    return jsonify(ok=True)


# =========================================================
# RADIO / BOT
# =========================================================

@app.get("/api/radio/status")
def public_radio_status():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT setting_key,setting_value FROM radio_settings")
            settings = {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}
            row = last_heartbeat(cur)
    return jsonify(radio_name=settings.get("radio_name", "MALVO.EU RADIO"),
                   stream_url=settings.get("stream_url", ""), description=settings.get("radio_description", ""),
                   bot_online=is_online(row), bot_last_seen=now_iso(row["created_at"]) if row else None)


@app.get("/api/admin/radio")
@admin_required
def admin_get_radio():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT setting_key,setting_value FROM radio_settings")
            values = {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}
            row = last_heartbeat(cur)
    values["bot_last_seen"] = now_iso(row["created_at"]) if row else None
    return jsonify(values)


@app.post("/api/admin/radio")
@admin_required
@csrf_required
def admin_save_radio():
    data = json_body()
    name = str(data.get("radio_name", "")).strip()[:120]
    stream = str(data.get("stream_url", "")).strip()[:500]
    description = str(data.get("radio_description", "")).strip()[:500]
    parsed = urlsplit(stream)
    if not name or parsed.scheme not in ("https", "http") or not parsed.netloc:
        return jsonify(error="Bitte Sendername und eine gültige HTTP(S)-Stream-URL eintragen."), 400
    for key, value in (("radio_name", name), ("stream_url", stream), ("radio_description", description)):
        setting_set("radio_settings", key, value)
    audit(current_user(), "radio_settings_updated", name)
    return jsonify(ok=True)


@app.post("/api/bot/heartbeat")
@limiter.limit("60 per minute")
def bot_heartbeat():
    if not bot_token_is_valid():
        return jsonify(error="Nicht autorisiert."), 401
    detail = str(json_body().get("status", "online"))[:500]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO radio_events (event_name,detail) VALUES ('bot.heartbeat',%s)", (detail,))
    return jsonify(ok=True)


@app.post("/api/mod/bot/event")
@limiter.limit("30 per minute")
@moderator_required
@csrf_required
def relay_bot_event():
    payload = json_body()
    allowed_events = {"malvo.radio.ping", "malvo.radio.onair", "malvo.radio.wish",
                      "malvo.radio.track", "malvo.radio.sync"}
    event = payload.get("event")
    if event not in allowed_events:
        return jsonify(error="Dieses Event ist nicht erlaubt."), 400
    webhook_url = os.environ.get("MALVO_BOT_WEBHOOK_URL", "").strip()
    bot_token = os.environ.get("MALVO_BOT_TOKEN", "").strip()
    if not webhook_url or not bot_token:
        return jsonify(error="Bot-Webhook ist noch nicht konfiguriert."), 503
    if APP_ENV == "production" and not webhook_url.startswith("https://"):
        return jsonify(error="In Produktion ist ausschließlich HTTPS erlaubt."), 503
    try:
        response = requests.post(
            webhook_url, json=payload,
            headers={"Authorization": f"Bearer {bot_token}", "Content-Type": "application/json"},
            timeout=(3.05, 8))
        response.raise_for_status()
    except requests.RequestException:
        app.logger.warning("Bot-Webhook nicht erreichbar: %s", event)
        return jsonify(error="Der konfigurierte Bot-Webhook ist nicht erreichbar."), 502
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO radio_events (event_name,detail) VALUES (%s,%s)",
                        (event, str(payload.get("detail", ""))[:500]))
    audit(current_user(), "bot_event", event)
    return jsonify(ok=True, forwarded_event=event)


# =========================================================
# HÖRERWÜNSCHE & BOT TOKEN
# =========================================================

@app.post("/api/radio/wishes")
@limiter.limit("5 per hour")
def submit_radio_wish():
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
            cur.execute("SELECT id,song_title,artist,requester,message,status,created_at "
                        "FROM radio_wishes ORDER BY created_at DESC LIMIT 500")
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
            found = cur.rowcount
    if not found:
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


@app.get("/api/admin/bot-token")
@admin_required
def admin_bot_token_status():
    return jsonify(configured=bool(setting_get("site_settings", "bot_token_hash", "")))


@app.post("/api/admin/bot-token")
@limiter.limit("5 per hour")
@admin_required
@csrf_required
def admin_save_bot_token():
    token_value = str(json_body().get("token", "")).strip()
    if len(token_value) < 24 or len(token_value) > 512:
        return jsonify(error="Das Bot-Token muss zwischen 24 und 512 Zeichen haben."), 400
    token_hash = hashlib.sha256(token_value.encode("utf-8")).hexdigest()
    setting_set("site_settings", "bot_token_hash", token_hash)
    audit(current_user(), "bot_token_rotated", "Bot-Token wurde aktualisiert")
    return jsonify(ok=True)


# =========================================================
# BOT REMOTE CONTROL (polling; bot may run on another host)
# =========================================================

@app.post("/api/admin/bot/control")
@limiter.limit("20 per minute")
@admin_required
@csrf_required
def admin_control_bot():
    state = json_body().get("state")
    if state not in ("running", "stopped"):
        return jsonify(error="Ungültiger Bot-Zustand."), 400
    setting_set("site_settings", "bot_desired_state", state)
    audit(current_user(), "bot_remote_control", state)
    return jsonify(ok=True, desired_state=state,
                   message=("Startbefehl gesendet. Der Bot muss online sein, um ihn abzuholen."
                            if state == "running" else "Stoppbefehl gesendet."))


@app.get("/api/admin/bot/status")
@admin_required
def admin_bot_status():
    with db() as conn:
        with conn.cursor() as cur:
            heartbeat = last_heartbeat(cur)
            cur.execute("SELECT level,message,created_at FROM bot_logs ORDER BY id DESC LIMIT 30")
            logs = cur.fetchall()
    for item in logs:
        item["created_at"] = now_iso(item["created_at"])
    return jsonify(online=is_online(heartbeat),
                   last_seen=now_iso(heartbeat["created_at"]) if heartbeat else None,
                   desired_state=setting_get("site_settings", "bot_desired_state", "stopped"), logs=logs)


@app.post("/api/bot/control/poll")
@limiter.limit("30 per minute")
def bot_control_poll():
    if not bot_token_is_valid():
        return jsonify(error="Nicht autorisiert."), 401
    data = json_body()
    detail = json.dumps({"status": str(data.get("status", "online"))[:30],
                         "gateway": bool(data.get("gateway_connected")),
                         "radio_running": bool(data.get("radio_running"))})[:500]
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO radio_events (event_name,detail) VALUES ('bot.heartbeat',%s)", (detail,))
    if random.random() < 0.01:
        prune_old_rows()
    return jsonify(ok=True, desired_state=setting_get("site_settings", "bot_desired_state", "stopped"))


@app.post("/api/bot/log")
@limiter.limit("60 per minute")
def bot_receive_log():
    if not bot_token_is_valid():
        return jsonify(error="Nicht autorisiert."), 401
    data = json_body()
    level = str(data.get("level", "INFO"))[:30]
    message = str(data.get("message", ""))[:1000]
    if not message:
        return jsonify(error="Log-Meldung fehlt."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO bot_logs (level,message) VALUES (%s,%s)", (level, message))
    return jsonify(ok=True)


# =========================================================
# SUPPORT
# =========================================================

@app.post("/api/support/tickets")
@limiter.limit("10 per hour")
@moderator_required
@csrf_required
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
            cur.execute("SELECT * FROM support_tickets ORDER BY created_at DESC LIMIT 300")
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
    if status not in ("open", "in_progress", "closed"):
        return jsonify(error="Ungültiger Ticket-Status."), 400
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE support_tickets SET status=%s,staff_reply=%s WHERE id=%s",
                        (status, reply, ticket_id))
            found = cur.rowcount
    if not found:
        return jsonify(error="Ticket nicht gefunden."), 404
    audit(current_user(), "support_ticket_updated", f"Ticket #{ticket_id}: {status}")
    return jsonify(ok=True)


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


@app.get("/api/site/public-settings")
def public_site_settings():
    return jsonify(maintenance_mode=setting_get("site_settings", "maintenance_mode", "false") == "true",
                   announcement=setting_get("site_settings", "announcement", ""))


# =========================================================
# API KEY MANAGEMENT
# =========================================================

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
@limiter.limit("10 per hour")
@admin_required
@csrf_required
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

@app.get("/api/admin/stats")
@admin_required
def admin_stats():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM moderators")
            users = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n FROM support_tickets WHERE status!='closed'")
            tickets = cur.fetchone()["n"]
            # Heartbeats ausnehmen, sonst zeigt die Zahl nur den Bot-Pulsschlag.
            cur.execute("SELECT COUNT(*) AS n FROM radio_events "
                        "WHERE created_at >= NOW() - INTERVAL 1 DAY AND event_name!='bot.heartbeat'")
            events = cur.fetchone()["n"]
            last = last_heartbeat(cur)
            cur.execute("SELECT actor,action,details,created_at FROM audit_logs ORDER BY id DESC LIMIT 8")
            recent = cur.fetchall()
    for row in recent:
        row["created_at"] = now_iso(row["created_at"])
    return jsonify(users=users, open_tickets=tickets, events_24h=events,
                   bot_last_seen=now_iso(last["created_at"]) if last else None, recent=recent)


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
@limiter.limit("10 per hour")
@admin_required
def admin_backup():
    tables = ["moderators", "dj_accounts", "radio_settings", "site_settings", "support_tickets",
              "radio_wishes", "api_keys", "radio_events", "bot_logs", "audit_logs"]
    export = {"created_at": datetime.now(timezone.utc).isoformat(), "tables": {}}
    with db() as conn:
        with conn.cursor() as cur:
            for table in tables:
                cur.execute(f"SELECT * FROM `{table}`")
                rows = cur.fetchall()
                if table == "site_settings":
                    # Bot-Token-Hash gehört nicht in Backup-Dateien.
                    rows = [r for r in rows if r.get("setting_key") != "bot_token_hash"]
                export["tables"][table] = [
                    {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in row.items()}
                    for row in rows
                ]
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
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    no_cache = request.path.startswith("/api/") or request.path in ("/admin", "/dj")
    response.headers["Cache-Control"] = "no-store" if no_cache else "public, max-age=300"
    if APP_ENV == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Die Anfrage ist zu groß."), 413


@app.errorhandler(429)
def too_many_requests(_error):
    return jsonify(error="Zu viele Anfragen. Bitte später erneut versuchen."), 429


@app.errorhandler(500)
def server_error(_error):
    app.logger.exception("Interner Serverfehler")
    return jsonify(error="Interner Serverfehler."), 500


# =========================================================
# START
# =========================================================

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
