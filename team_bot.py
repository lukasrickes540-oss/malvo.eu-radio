import os
from datetime import datetime, timezone

import requests
from flask import jsonify, request


def register_team_bot(app, db, admin_required, csrf_required, json_body, audit, current_user):
    api_url = os.environ.get("MALVO_BOT_API_URL", "").strip().rstrip("/")
    bot_token = os.environ.get("MALVO_BOT_TOKEN", "").strip()

    def bot_headers():
        return {
            "Authorization": f"Bearer {bot_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def bot_request(method, path, payload=None):
        if not api_url or not bot_token:
            return None, "Der Team-Bot ist noch nicht konfiguriert."
        try:
            response = requests.request(
                method,
                f"{api_url}{path}",
                headers=bot_headers(),
                json=payload,
                timeout=8,
            )
            if not response.ok:
                return None, f"Bot-API antwortet mit HTTP {response.status_code}."
            return response.json(), None
        except requests.RequestException:
            app.logger.exception("Team-Bot API request failed")
            return None, "Der Team-Bot ist gerade nicht erreichbar."

    @app.get("/api/admin/team-bot/status")
    @admin_required
    def team_bot_status():
        data, error = bot_request("GET", "/status")
        if error:
            return jsonify(gateway=False, bot=None, guild_count=0, guilds=[], events=[], message=error)
        return jsonify(
            gateway=bool(data.get("gateway", data.get("connected", False))),
            bot=data.get("bot"),
            guild_count=len(data.get("guilds", [])),
            guilds=data.get("guilds", []),
            events=data.get("events", []),
            message="Team-Bot verbunden.",
        )

    @app.get("/api/admin/team-bot/guilds/<guild_id>/channels")
    @admin_required
    def team_bot_channels(guild_id):
        data, error = bot_request("GET", f"/guilds/{guild_id}/channels")
        if error:
            return jsonify(error=error), 503
        channels = data if isinstance(data, list) else data.get("channels", [])
        return jsonify(channels=channels)

    @app.post("/api/admin/team-bot/messages")
    @admin_required
    @csrf_required
    def team_bot_send_message():
        data = json_body()
        channel_id = str(data.get("channel_id", "")).strip()[:100]
        content = str(data.get("content", "")).strip()[:4000]
        if not channel_id or not content:
            return jsonify(error="Kanal und Nachricht sind erforderlich."), 400
        payload, error = bot_request(
            "POST",
            f"/channels/{channel_id}/messages",
            {"content": content},
        )
        if error:
            return jsonify(error=error), 503
        audit(current_user(), "team_bot_message_sent", f"Kanal {channel_id}")
        return jsonify(ok=True, message=payload)

    @app.post("/api/site/bot")
    def public_bot_chat():
        data = json_body()
        message = str(data.get("message", "")).strip()[:500]
        if len(message) < 2:
            return jsonify(error="Bitte eine Nachricht eingeben."), 400

        lowered = message.lower()
        if any(word in lowered for word in ("wunsch", "song", "musik")):
            reply = "Du kannst deinen Musikwunsch direkt unten in der Wunschbox senden. Dort können Interpret, Songtitel und ein Gruß hinterlegt werden."
        elif any(word in lowered for word in ("dj", "bewerb", "moderier")):
            reply = "Interesse am Mikrofon? Öffne den Bereich „DJ werden“ und sende uns deine Bewerbung."
        elif any(word in lowered for word in ("sendeplan", "sendung", "wann")):
            reply = "Alle aktuellen Sendungen findest du im Sendeplan auf dieser Seite."
        elif any(word in lowered for word in ("stream", "hören", "radio", "live")):
            reply = "Mit „Jetzt live hören“ kannst du den Stream starten. Die Lautstärke steuerst du direkt am Player."
        elif any(word in lowered for word in ("hallo", "hi", "hey", "moin")):
            reply = "Moin! Ich bin der MALVO Radio-Assistent. Ich helfe dir beim Stream, Sendeplan, Wunschbox oder bei deiner DJ-Bewerbung."
        else:
            reply = "Ich kann dir bei Stream, Sendeplan, Musikwünschen und DJ-Bewerbungen helfen."

        return jsonify(reply=reply, timestamp=datetime.now(timezone.utc).isoformat())
