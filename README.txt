MALVO.EU RADIO
==============

DATEN
-----
DJ-Konten, Admin-Konten, Sendeplan, Musikwünsche, Bewerbungen und
Website-Einstellungen werden in der konfigurierten MySQL-Datenbank gespeichert.
Die Wunschbox sendet an /api/radio/wishes; neue Wünsche erscheinen anschließend
im Adminbereich unter „Musikwünsche“. Ohne erreichbare MySQL-Datenbank startet
das Backend nicht.
Radio-Name und Stream-URL werden im Adminbereich gespeichert. Bei laut.fm zeigt
die Website außerdem die aktuelle Hörerzahl aus der laut.fm-Station-API an;
wenn diese Statistik nicht erreichbar ist, wird keine geschätzte Zahl angezeigt.

EINRICHTUNG
-----------
1. Python 3.11 oder neuer installieren und Abhängigkeiten installieren:

   py -m venv .venv
   .venv\Scripts\activate
   py -m pip install -r requirements.txt

2. .env.example nach .env kopieren und mindestens diese Werte setzen:

   SECRET_KEY             zufälliger Wert mit mindestens 32 Zeichen
   DATABASE_URL           mysql://BENUTZER:PASSWORT@HOST:3306/DATENBANK
   MALVO_ADMIN_USERNAME   gewünschter Admin-Login
   MALVO_ADMIN_PASSWORD   Startpasswort mit mindestens 14 Zeichen

   SECRET_KEY erzeugen:
   py -c "import secrets; print(secrets.token_urlsafe(48))"

3. Für lokalen Betrieb über http://127.0.0.1:5000 in .env setzen:

   APP_ENV=development
   SESSION_COOKIE_SECURE=false

   Im Produktivbetrieb ausschließlich HTTPS verwenden und
   SESSION_COOKIE_SECURE=true setzen.

4. Starten:

   py app.py

Beim ersten Start wird das Admin-Konto mit den konfigurierten Zugangsdaten
angelegt. Spätere Änderungen an MALVO_ADMIN_PASSWORD ändern ein bestehendes
Passwort aus Sicherheitsgründen nicht automatisch. Zum Zurücksetzen:

   flask --app app reset-admin-password

Der Befehl fragt das neue Passwort verdeckt ab. Danach unter /admin anmelden,
DJ-Konten und Support-Konten anlegen. Support-Konten können sich ebenfalls
unter /admin anmelden und dort ausschließlich Musikwünsche ansehen sowie
Support-Tickets beantworten und verwalten. Benutzerverwaltung, DJs, Sendeplan,
Website-Einstellungen, API-Schlüssel, Team-Bot und Backups bleiben dem
Haupt-Admin vorbehalten. DJs melden sich unter /dj an.

BOT
---
Der optionale Team-Bot benötigt MALVO_BOT_API_URL und MALVO_BOT_TOKEN in der
Server-.env. Die API-URL muss die von team_bot.py verwendeten Endpunkte
/status, /guilds/<id>/channels und /channels/<id>/messages bereitstellen.
Ohne Bot-Konfiguration bleibt der Radio-Assistent auf der Website weiterhin
verfügbar; er beantwortet allgemeine Fragen zu Radio, Sendeplan, Wunschbox und
DJ-Bewerbungen.

PRODUKTION
----------
Nicht den Flask-Entwicklungsserver öffentlich bereitstellen. Beispiel:

   gunicorn --workers 2 --bind 127.0.0.1:8000 app:app

SECRET_KEY, Datenbankpasswort und Bot-Token gehören ausschließlich in
geschützte Umgebungsvariablen und dürfen nicht in Git eingecheckt werden.
