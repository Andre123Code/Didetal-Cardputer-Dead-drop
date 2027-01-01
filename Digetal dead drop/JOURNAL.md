# JOURNAL — DIGITAL DEAD DROP

Dieses Journal beschreibt, was das System ist, wie man es benutzt und was
bisher gebaut und geändert wurde. Stand: letzte Firmware auf dem Cardputer
(Flash 54 %, Build erfolgreich, `Hash of data verified`).

## Was ist DIGITAL DEAD DROP?

Ein komplett **offline** laufendes, verschlüsseltes Nachrichten-, Datei-,
Voice-, Wiki-, Log- und QR-System auf dem **M5Stack Cardputer ADV**
(ESP32-S3). Kein Internet, keine Cloud, keine App nötig.

Der Cardputer ist gleichzeitig:

- **WLAN-Hotspot** — SSID `DIGITAL DEAD DROP`, ohne Passwort, IP `192.168.4.1`
- **Webserver** — Webseite per HTTPS (einmal „Erweitert → Trotzdem
  fortfahren“ antippen, dann Schloss) + HTTP fürs Captive Portal,
  das die Seite beim Verbinden automatisch öffnet
- **Eigenständiges Gerät** — Display + Tastatur zum Schreiben, Lesen,
  Senden, Abspielen und Verwalten, alles geht auch ohne Handy/PC
- **SD-Karte als Speicher** — Konten, Nachrichten, Dateien, Wiki, Logs und
  Einstellungen überleben Neustarts (FAT32 nötig, kein exFAT)

## Zugang

- **Admin:** `admin` / `admin123` (Standard, bitte ändern). Am Gerät ist
  der Admin automatisch eingeloggt.
- **Benutzer:** Im Web registrieren (Name + Passwort, mind. 6 Zeichen).
  Private Inbox ist nur für den eigenen Account lesbar. Optional:
  „Remember this device“ (Login überlebt Neustarts, 30 Boots).
- **Anonym geht auch:** Public Room und Versand per 6-stelligem
  Sicherheitscode ohne Konto.

## Sicherheit (kurz)

- Nachrichten/Dateien: **AES-256-GCM**, Schlüssel via PBKDF2-HMAC-SHA256
  (20 000 Runden), zufällige Salt/Nonce. Plus SHA-256-Digest: veränderte
  Dateien werden als `TAMPER DETECTED` abgelehnt, nie angezeigt.
- Passwörter nur als Hash gespeichert. Server sieht immer nur Ciphertext.
- One-Time-Read löscht nach dem ersten Öffnen. Release-/Ablaufzeiten
  möglich. Zeiten laufen über die Geräte-Uptime (Neustart setzt sie zurück).

## Geräte-Menü (Cardputer)

| Nr. | Menüpunkt | Was er macht |
|-----|-----------|--------------|
| 01 | CREATE + SEND | Nachricht schreiben + verschlüsselt senden |
| 02 | MESSAGE VAULT | Verschlüsselte `.ddrop`-Nachrichten öffnen/löschen |
| 03 | SEND FILE (SD) | Datei von SD (≤ 16 KB) verschlüsselt schicken |
| 04 | DEVICE STATUS | Akku, Clients, Speicher, RAM, Uptime (`Q` = WLAN-QR) |
| 05 | VOICE CHANNELS | Voice-Kanäle: zuhören / ENTER halten = sprechen |
| 06 | MEDIA FILES | Bilder, WAV/MP3, MJPEG-AVI, TXT ansehen/abspielen, `S` = Metadaten strippen |
| 07 | SETTINGS | Sprache Deutsch/Englisch, Akku, Status |
| 08 | PUBLIC CHAT | Offener Chat für alle im WLAN |
| 09 | LOGS | Zentrales Ereignis-Protokoll (JSONL auf SD) |
| 10 | POCKET WIKI | Offline-Wiki auf SD lesen |
| 11 | NETWORK MANAGEMENT | Netzwerk-ID, Konten, Geräte, Backup/Restore |
| 12 | QR CODE STUDIO | QR-Codes erzeugen, anzeigen, speichern (s. u.) |

Tasten: Pfeile sind `; , . /`, `` ` `` = ESC, ENTER = OK, DEL = löschen,
`?` = Hilfe. Nach 60 s ohne Eingabe kommt der Uhr-Screensaver.

## Web-Tabs (Handy/PC-Browser)

- **Inbox** — private Nachrichten an mich + privater 1:1-Chat
- **Send & Pickup** — Nachricht/Datei mit 6-stelligem Code hinterlegen
  oder abholen; SD-Dateien auflisten und herunterladen
- **Public Room** — offener Chat
- **Voice** — Voice-Channels (WebRTC, Audio direkt zwischen Geräten;
  Cardputer kann optional mithören/sprechen)
- **Privacy** — Metadata Stripper: GPS/Kamera/Software aus Dateien entfernen
- **Logs** — Ereignis-Logs filtern, exportieren, Aufbewahrung einstellen
- **Wiki** — Offline-Wiki: Suche, Sammlungen, Artikel lesen, Import (Admin)
- **Network** — Netzwerk-Verwaltung: Geräte registrieren, Backup/Restore,
  Migration auf ein neues Gerät
- **QR Studio** — QR-Codes erzeugen (s. u.)
- **Admin** — Benutzerliste, Broadcast, Dateien auf SD hochladen

## QR Code Studio (Menü 12)

10 Typen: Text, URL, WiFi, Kontakt (vCard), E-Mail, Telefon, Standort,
Datei, Dead Drop, Netzwerk.

- Fehlerkorrektur L/M/Q/H, Größe 128–512 px, eigene Farben
- **PNG- und SVG-Export**, auf SD speichern (`/qr/…`), Verlauf (max. 50),
  gespeicherte Codes verwalten — Einstellungen persistent auf SD
- Anzeige direkt auf dem Cardputer-Display oder per Web „Show on device“
- Datei-QR = Download-Link (Login nötig). Dead-Drop-QR = Pickup-Link nur
  mit dem 6-stelligen Code (kein Klartext im QR). Netzwerk-QR = WLAN-Code
  für den offenen Hotspot
- **Scannen geht nur im Browser** (QR-Tab, BarcodeDetector von Chrome):
  Der Cardputer hat keine Kamera. Handy-Kamera geht natürlich auch.

## Medien auf dem Gerät

- **Bilder:** JPG/PNG/BMP anzeigen
- **Audio:** WAV (Streaming, auch große Dateien) und MP3 abspielen
- **Video:** MJPEG-AVI abspielen (ENTER = Pause). MP4/H.264 kann der
  ESP32-S3 nicht decodieren → nur Download im Browser
- **Dateien abholen:** SD-Dateien per Browser herunterladen
  (u. a. avi/bmp/mp3/mov)

## Wie wurde das System gebaut? (Verlauf)

1. **Kern:** AP + Captive Portal + Webserver, Geräte-Menü, Tastatur,
   verschlüsselte Nachrichten (`.ddrop`) im Tresor.
2. **Konten & Inbox:** Registrierung/Login mit Passwort-Hashes, private
   Inbox, Admin, Public Room.
3. **Dead Drops:** 6-stellige Sicherheitscodes, Ablauf/Freigabe/Einmal-Code,
   große Datei-Uploads in Stücken auf SD gestreamt.
4. **Datei-Transfer + Medien:** SD-Dateien listen/herunterladen, Admin-Upload,
   Bilder/TXT am Gerät.
5. **Voice:** Channels mit WebRTC-Signaling, Gerät kann zuhören und
   per ENTER-Halten zurücksprechen.
6. **Pocket Wiki:** Offline-Wiki auf SD mit Suche, Sammlungen, ZIP-Import
   und PC-Konverter (`tools/wiki_convert.py`).
7. **Metadata Stripper + Logs:** Metadaten aus Dateien entfernen,
   zentrales JSONL-Log für alle Module.
8. **HTTPS:** Umstieg auf PsychicHttp(s) — behebt die leere Seite
   (RAM-Limit). HTTP bleibt fürs automatische Öffnen per Captive Portal.
9. **Persistent Network Layer:** Feste Netzwerk-ID, SD-Registry für
   Konten/Geräte, persistente „Remember“-Sessions, Backup/Restore —
   das Netzwerk überlebt Neustarts und Gerätewechsel.
10. **Medien-Wiedergabe:** WAV-Streaming, MP3-Decoder, MJPEG-AVI,
    PNG/BMP — Wiedergabe direkt auf dem Cardputer.
11. **QR Code Studio:** Kompletter QR-Arbeitsbereich auf Gerät + Web
    (s. o.), PNG/SVG-Export auf SD.
12. **Motion Control — wieder entfernt:** Gesten per Accelerometer
    (Schütteln, Kippen, Drehen, Anheben) wurden gebaut, getestet per
    Build/Flash und auf Wunsch wieder komplett ausgebaut
    (Menü, Gesten, Wake, Web-Karte, Endpunkt). Die alte Einstellungsdatei
    `/motion/settings.txt` liegt noch harmlos auf der SD-Karte.

## Wichtige Dateien

- `src/main.cpp` — Firmware, Geräte-UI, Webseiten-Routen, QR Studio
- `src/NetworkLayer.*` — Netzwerk-ID, Registry, Sessions, Backup
- `src/VoiceServer.*`, `src/PocketWiki.*`, `src/MetadataStripper.*`,
  `src/EventLog.*` — Module
- `src/ssl_cert.h` — HTTPS-Zertifikat (**geheim halten**)
- `DESIGN.md` — technische Doku · `DIGITAL_DEAD_DROP_SYSTEM.md` —
  ausführliche System-Erklärung · `tools/wiki_convert.py` — Wiki-Konverter
- Build: `pio run` (Windows-`pio.exe` aus WSL per PowerShell),
  Flash per esptool auf COM13, Offset `0x10000`

## Grenzen (ehrlich)

- SD muss FAT32 sein (exFAT geht nicht). Gerät sendet Dateien ≤ 16 KB,
  Browser-Uploads bis 4 MB gestreamt auf SD.
- MP4 nur als Download (kein Video-Decoder im Chip). Kein QR-Decoding
  auf dem Gerät (keine Kamera).
- Zeitsteuerung (Freigabe/Ablauf) läuft über die Uptime — nach Neustart
  ist sie zurückgesetzt.
- Offener WLAN-Hotspot ist Absicht: nur im vertrauten Umfeld benutzen.
