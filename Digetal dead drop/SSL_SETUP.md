# Sichere Anzeige (HTTPS / Schloss) — ohne Installation

## Ziel
Browser zeigt ein Schloss, **ohne dass auf dem Handy etwas installiert wird**.
Das geht nur mit HTTPS + selbstsigniertem Zertifikatfilter:

- Beim ersten Öffnen kommt eine Warnung („Verbindung ist nicht privat“).
- Einmalig „Erweitert → Trotzdem fortfahren“ antippen — **keine Installation**.
- Danach: Schloss-Symbol, und der Browser behandelt die Seite als sicheren
  Kontext (Mikrofon/WebCrypto im Voice-Chat funktionieren ohne Chrome-Flag).

## Erledigt (liegt im Projekt)
- `SD_CARD/ssl/server.crt` + `server.key` — **selbstsigniertes** Zertifikat
  für `192.168.4.1` und `dead-drop.local` (825 Tage). Schlüssel geheim halten.
- `SD_CARD/ssl/ca.crt`/`ca.key` — eigene CA (Alternative, wird für die
  „ohne Installation“-Route **nicht** gebraucht; nur falls du sie je
  verteilen willst).

## Noch nötig (Firmware)
Der eingebaute Webserver kann kein TLS. Nächster Schritt ist die Migration
auf **PsychicHttpsServer** (ESP-IDF-HTTPS-Server, in der Arduino-SDK
aktiviert: `CONFIG_ESP_HTTPS_SERVER_ENABLE=1`, `CONFIG_HTTPD_WS_SUPPORT=1`)
inkl. aller Routen und Upload-Handler (Multipart-Streaming statt
Socket-Lesen). Erst danach antwortet das Gerät auf Port 443 mit HTTPS und
die Seite zeigt das Schloss. Bis dahin bleibt HTTP aktiv (Browser: „nicht sicher“).

## Später
- `server.crt` + `server.key` auf die SD-Karte nach `/ssl/` kopieren.
- Nach der Migration: Seite unter `https://192.168.4.1` öffnen,
  einmal „Trotzdem fortfahren“ bestätigen — fertig, nichts installieren.
