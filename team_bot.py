"""MALVO Team-Bot integration for the existing Flask admin backend."""
import logging
import os
import threading
import traceback
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import requests

log = logging.getLogger("malvo-team-bot")

API_BASE = os.environ.get("MALVO_API_URL", "https://malvo.eu/api/v1").rstrip("/")
GATEWAY_URL = os.environ.get("MALVO_GATEWAY_URL", "https://malvo.eu/bot").rstrip("/")
USER_AGENT = "MALVO.EU-RADIO-TeamBot (https://malvo.eu, 1.0)"
_gateway_started = False
_gateway_lock = threading.Lock()
_gateway_connected = False
_gateway_error = ""
_gateway_thread = None


def _token():
    return os.environ.get("MALVO_BOT_TOKEN", "").strip()


def _request(path, method="GET", body=None):
    token = _token()
    if not token:
        raise RuntimeError("MALVO_BOT_TOKEN fehlt in den EthioDeploy-Umgebungsvariablen.")
    response = requests.request(
        method, API_BASE + path, json=body,
        headers={
            "Authorization": "Bot " + token,
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        timeout=15,
    )
    try:
        data = response.json()
    except ValueError:
        data = {"error": "MALVO hat keine gültige JSON-Antwort gesendet."}
    if not response.ok:
        detail = data.get("error") or data.get("message") or data.get("code")
        code = data.get("code")
        if code and detail and code not in str(detail):
            detail = str(detail) + " (" + str(code) + ")"
        raise RuntimeError(str(detail or "MALVO API-Fehler") + " – HTTP " + str(response.status_code))
    return data


def _save_event(db, event_name, data):
    try:
        user = data.get("user") or data.get("author") or {}
        guild_id = data.get("guild_id") or ""
        summary = (
            user.get("display_name") or user.get("username") or
            data.get("name") or data.get("reason") or
            data.get("content") or data.get("id") or "Ereignis empfangen"
        )
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO malvo_bot_events (event_name,guild_id,summary,created_at) VALUES (%s,%s,%s,%s)",
                    (str(event_name)[:80], str(guild_id)[:80], str(summary)[:500],
                     datetime.now(timezone.utc).replace(tzinfo=None))
                )
    except Exception:
        # Logging darf den Gateway-Thread nicht beenden.
        log.exception("Gateway-Ereignis konnte nicht in der Datenbank gespeichert werden.")


def _gateway_worker(db):
    global _gateway_connected, _gateway_error
    try:
        import socketio
        session = requests.Session()
        session.headers.update({"User-Agent": USER_AGENT})
        client = socketio.Client(
            reconnection=True,
            reconnection_attempts=0,
            reconnection_delay=2,
            reconnection_delay_max=30,
            http_session=session,
            logger=False,
            engineio_logger=False,
        )

        @client.event(namespace="/bot")
        def connect():
            global _gateway_connected, _gateway_error
            _gateway_connected = True
            _gateway_error = ""

        @client.event(namespace="/bot")
        def disconnect():
            global _gateway_connected
            _gateway_connected = False

        @client.on("ready", namespace="/bot")
        def ready(data):
            global _gateway_connected
            _gateway_connected = True
            _save_event(db, "ready", data or {})

        event_names = (
            "message_create", "message_update", "message_delete",
            "member_join", "member_leave", "member_ban", "member_unban",
            "guild_create", "guild_delete", "reaction_add", "reaction_remove",
            "interaction_create", "poll_create", "poll_vote", "poll_close",
            "reconnect",
        )
        for name in event_names:
            def handler(data, event_name=name):
                _save_event(db, event_name, data if isinstance(data, dict) else {})
            client.on(name, handler, namespace="/bot")

        gateway = urlsplit(GATEWAY_URL)
        gateway_origin = f"{gateway.scheme}://{gateway.netloc}"
        gateway_namespace = gateway.path.rstrip("/") or "/"
        while True:
            try:
                client.connect(
                    gateway_origin,
                    namespaces=[gateway_namespace],
                    auth={"token": _token()},
                    transports=["websocket", "polling"],
                    wait_timeout=20,
                )
                client.wait()
            except Exception as exc:
                _gateway_connected = False
                _gateway_error = str(exc)[:300]
                log.exception("Gateway-Verbindung fehlgeschlagen: %s", exc)
                import time
                time.sleep(10)
    except Exception as exc:
        _gateway_connected = False
        _gateway_error = str(exc)[:300]
        log.error("Gateway-Start fehlgeschlagen:\n%s", traceback.format_exc())


def register_team_bot(app, db, admin_required, csrf_required, json_body, audit, current_user):
    global _gateway_started, _gateway_thread
    with app.app_context():
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS malvo_bot_events (
                        id BIGINT AUTO_INCREMENT PRIMARY KEY,
                        event_name VARCHAR(80) NOT NULL,
                        guild_id VARCHAR(80) NULL,
                        summary VARCHAR(500) NULL,
                        created_at DATETIME NOT NULL,
                        INDEX idx_malvo_event_created (created_at)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """)
    if _token() and not _gateway_started:
        with _gateway_lock:
            if not _gateway_started:
                _gateway_thread = threading.Thread(target=_gateway_worker, args=(db,), daemon=True,
                                                   name="malvo-team-bot-gateway")
                _gateway_thread.start()
                _gateway_started = True

    @app.get("/api/admin/team-bot/status")
    @admin_required
    def team_bot_status():
        token = _token()
        if not token:
            return {
                "gateway": False, "bot": None, "guild_count": 0, "guilds": [],
                "events": [], "message": "Token fehlt. MALVO_BOT_TOKEN in EthioDeploy setzen."
            }
        try:
            bot = _request("/users/@me")
            guild_data = _request("/guilds")
            guilds = guild_data if isinstance(guild_data, list) else guild_data.get("guilds", [])
            with db() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT event_name,guild_id,summary,created_at FROM malvo_bot_events ORDER BY id DESC LIMIT 15")
                    events = cur.fetchall()
            for item in events:
                item["created_at"] = item["created_at"].isoformat() if item.get("created_at") else ""
            return {
                "gateway": bool(_gateway_connected),
                "bot": bot.get("user", bot) if isinstance(bot, dict) else None,
                "guild_count": len(guilds),
                "guilds": [{"id": str(g.get("id", "")), "name": str(g.get("name", "Server"))} for g in guilds],
                "events": events,
                "message": _gateway_error or ("Gateway verbunden." if _gateway_connected else "REST-API erreichbar; Gateway verbindet sich.")
            }
        except Exception as exc:
            return {
                "gateway": bool(_gateway_connected), "bot": None, "guild_count": 0,
                "guilds": [], "events": [], "message": str(exc)[:300]
            }, 502

    @app.get("/api/admin/team-bot/guilds/<guild_id>/channels")
    @admin_required
    def team_bot_channels(guild_id):
        try:
            data = _request("/guilds/" + quote(guild_id, safe="") + "/channels")
            channels = data if isinstance(data, list) else data.get("channels", [])
            return {"channels": channels}
        except Exception as exc:
            return {"error": str(exc)[:300]}, 502

    @app.post("/api/admin/team-bot/messages")
    @admin_required
    @csrf_required
    def team_bot_send_message():
        data = json_body()
        channel_id = str(data.get("channel_id", "")).strip()
        content = str(data.get("content", "")).strip()
        if not channel_id or not content or len(content) > 4000:
            return {"error": "Kanal und Nachricht (maximal 4000 Zeichen) sind erforderlich."}, 400
        try:
            result = _request("/channels/" + quote(channel_id, safe="") + "/messages", "POST",
                              {"content": content})
            audit(current_user(), "malvo_team_bot_message_sent", "Kanal " + channel_id)
            return {"ok": True, "message_id": result.get("id") or result.get("message", {}).get("id")}
        except Exception as exc:
            return {"error": str(exc)[:300]}, 502
