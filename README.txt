MALVO.EU RADIO – SICHERHEITS-STARTER
===================================

Enthalten
---------
- index.html: deine Radio-Oberfläche mit beibehaltenem Neon-/Dark-Design.
- app.py: Flask-Server für Login, Logout, Session-Prüfung und Bot-Relay.
- Argon2id-Passworthashes (keine Klartext-Passwörter in HTML/JavaScript).
- Serverseitige Sessions (Flask-Session, Dateispeicher), HttpOnly-/SameSite-Cookie.
- CSRF-Token für Login, Logout und Bot-Events.
- Login- und Bot-Event-Limits.
- Bot-Webhook-URL und Bot-Token kommen ausschließlich aus der Server-.env.
- Bot-Events werden serverseitig an einen fest konfigurierten Webhook gesendet.

WICHTIGER UMFANGSHINWEIS
-----------------------
Das ist eine abgesicherte erste Server-Stufe, noch keine vollständige Migration
aller Radio-Daten. Studio-Status, Wunschliste und Sendeplan werden in dieser
Version weiterhin lokal im Browser (localStorage) gehalten. Sie sind damit noch
nicht zentral zwischen Geräten synchronisiert und sollten nicht als dauerhafte,
serverseitig geschützte Datenbank betrachtet werden. Die nächste Ausbaustufe ist,
diese drei Datenbereiche in SQLite-API-Endpunkte zu verschieben und öffentliche
Wünsche serverseitig zu validieren und zu speichern.

INSTALLATION (Windows)
----------------------
1. Python 3.11 oder neuer installieren.
2. Diesen Ordner auf den Server/PC kopieren.
3. Im Ordner ein Terminal öffnen.
4. Virtuelle Umgebung erstellen und aktivieren:

   py -m venv .venv
   .venv\Scripts\activate
   py -m pip install -r requirements.txt

5. .env.example nach .env kopieren:

   copy .env.example .env

6. In .env SECRET_KEY durch einen zufälligen, langen Wert ersetzen. Zum Erzeugen:

   py -c "import secrets; print(secrets.token_urlsafe(48))"

7. Moderator-Konto anlegen (Passwort wird verdeckt abgefragt):

   flask --app app create-admin

8. Lokal starten:

   py app.py

9. Im Browser öffnen: http://127.0.0.1:5000

BOT-ANBINDUNG
-------------
- Der Radio-Bot kann alle 30 Sekunden seinen Online-Status an `/api/bot/status`
  melden. Dafür muss `RADIO_BOT_API_KEY` sowohl in den EthioDeploy Env Vars als
  auch in der `.env` des Bots identisch gesetzt sein (mindestens 24 Zeichen).
- Admin und DJ-Portal lesen den letzten Status geschützt über ihre jeweilige
  Anmeldung. Die Website zeigt den Bot nach 90 Sekunden ohne Heartbeat als offline.
- MALVO_BOT_WEBHOOK_URL muss auf den tatsächlichen REST-Webhook deines Bots zeigen.
- MALVO_BOT_TOKEN ist das Geheimnis, das dein Bot-Webhook erwartet.
- Die konkrete URL und das erwartete JSON-Schema müssen zu deinem bestehenden
  MALVO-Bot passen. Diese Angaben waren aus der HTML-Datei allein nicht belegbar.
- Das Bot-Relay akzeptiert nur malvo.radio.ping, malvo.radio.onair,
  malvo.radio.wish, malvo.radio.track und malvo.radio.sync.

PRODUKTIONSBETRIEB
------------------
- Ausschließlich hinter HTTPS betreiben (Reverse Proxy wie nginx/Caddy).
- APP_ENV=production und SESSION_COOKIE_SECURE=true setzen.
- SECRET_KEY und Bot-Token niemals committen, teilen oder im Frontend ablegen.
- Bestehende, zuvor im Browser gespeicherte Bot-Tokens widerrufen/rotieren.
- Für den produktiven Betrieb zusätzlich Backups, Monitoring und Updates einrichten.
- Nicht mit dem Flask-Entwicklungsserver öffentlich ins Internet stellen; Gunicorn
  verwenden, z. B.:

  gunicorn --workers 2 --bind 127.0.0.1:8000 app:app

SICHERHEITSHINWEIS
------------------
Der bisherige Demo-Zugang moderator / malvo2026 wurde aus der Oberfläche und dem
JavaScript entfernt. Falls dieses Passwort irgendwo produktiv verwendet wurde,
bitte sofort ändern. Die alte Bot-Konfiguration mit Browser-Token wird beim Laden
entfernt; ein bereits offengelegter Bot-Token muss trotzdem auf dem Bot-Server
widerrufen und neu erstellt werden.
