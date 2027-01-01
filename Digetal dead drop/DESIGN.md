# DIGITAL DEAD DROP — Cardputer ADV

## Stand
Die Firmware läuft auf dem M5Stack Cardputer ADV (ESP32-S3, Arduino/PlatformIO,
Custom-Board `boards/m5stack-cardputer-adv.json`).

- **WLAN-AP ohne Passwort** (auf Nutzerwunsch): SSID `DIGITAL DEAD DROP`,
  IP `192.168.4.1`, lokaler Webserver auf Port 80. Kein Internet nötig.
- **Geräte-UI auf dem Cardputer-Display** (Tastaturbedienung):
  - `01 CREATE + SEND` — Empfänger, Name und Text eingeben, Passphrase setzen.
    Die Nachricht wird mit **AES-256-GCM** verschlüsselt (Schlüssel via
    **PBKDF2-HMAC-SHA256**, 20000 Iterationen, zufällige Salt/Nonce aus
    mbedtls), als `.ddrop` im internen **SPIFFS-Vault** gespeichert und als
    Base64-`.ddrop`-Code in die Web-Inbox des Empfängers gelegt.
  - `02 MESSAGE VAULT` — gespeicherte `.ddrop`-Dateien auflisten, mit
    Passphrase öffnen (Anzeige nur nach erfolgreicher GCM-Authentifizierung),
    mit DEL löschen.
  - `03 SEND FILE (SD)` — Datei von microSD (≤ 16 KiB) auswählen und wie eine
    Nachricht verschlüsselt in Vault + Web-Inbox senden.
  - `04 DEVICE STATUS` — AP, Clients, Vault, Flash/RAM, Uptime.
- **Webseite** (`http://192.168.4.1`): mobilfreundliche Oberfläche mit Tabs
  (Inbox / Send & Pickup / Public Room / Admin), Online-Status, gespeicherter
  Benutzername, Auto-Reload im Public Room und Copy-Button für Codes.
  - **Konten**: Registrierung/Login mit Benutzername + Passwort
    (`/api/auth/register|login|me|logout`). Passwörter werden als
    PBKDF2-HMAC-SHA256-Hash mit zufälligem Salt in SPIFFS gespeichert
    (überlebt Neustarts), Login liefert ein 24h-Token. Die Inbox ist nur für
    den eigenen Account lesbar. X25519-Key optional (Fingerprint).
  - **Sicherheitscodes (Dead Drop)**: Nachricht, `.ddrop`-Text oder Datei
    (Browser-Upload, ≤ 48 KiB, Base64) hinterlegen und einen 6-stelligen
    Code erhalten (`/api/drop/deposit`), Abruf mit Code (`/api/drop/fetch`),
    optional Einmal-Code und Ablaufzeit (1h/24h/7d). Ohne Login möglich
    (anonymer Versand); der Code ist die Berechtigung.
  - Vom Cardputer gesendete Nachrichten bleiben AES-256-GCM-verschlüsselt;
    der Server sieht nur Ciphertext.
  - **One-Time-Read / Release / Expiry / Tamper (Gerät + Web)**: Beim Erstellen
    wählbar: Freigabe erst nach X Minuten, Ablauf nach X Minuten (automatische
    Löschung), One-Time-Read (Löschen nach erfolgreichem Öffnen inkl.
    Inbox-Kopie). Jede `.ddrop` trägt einen SHA-256-Digest über Metadaten +
    Ciphertext; Manipulation wird vor dem Öffnen als „TAMPER DETECTED“
    gemeldet (zusätzlich zur GCM-Authentifizierung). Web-Drops haben
    dieselben Optionen (Release-Auswahl, Ablauf, Einmal-Code).
  - **Auto-Admin auf dem Gerät**: Beim Boot startet eine Admin-Session auf dem
    Cardputer (Statusbildschirm zeigt „ADMIN: AUTO-LOGIN OK“).
  - **Voice (modularer Tab „Voice“)**: Der Cardputer ist nur Signaling- und
    Channel-Server (`src/VoiceServer.cpp`): Channels erstellen/umbenennen/
    löschen, Teilnehmer, Einladungscodes (nur Hash gespeichert, Rate-Limit),
    Ablaufzeiten, Berechtigungen (nur Mitglieder sehen Channels),
    Kick = Peer-Verbindungen trennen (Rekey). Browser bauen direkte
    WebRTC-Mesh-Verbindungen auf: Opus mit Echo-/Rauschunterdrückung,
    DTLS-SRTP-verschlüsselt Gerät-zu-Gerät; der Cardputer sieht keine
    Audiodaten und speichert keine. Push-to-Talk, Mic-/Speaker-Toggle,
    Sprecher-Anzeige, Lautstärke pro Teilnehmer, Auto-Reconnect.
    Kompromisse: Mesh ist für kleine Gruppen (≤ ~6) gedacht; Verschlüsselung
    ist WebRTC-SRTP, kein Signal-Ratchet; Mikrofon braucht einen Secure
    Context (Hinweis in der UI, Chrome-Flag für `http://192.168.4.1`).
    Auf dem Gerät gibt es eine reine Live-Ansicht (Menü `05 VOICE CHANNELS`):
    Channels, Online-Zahlen und Teilnehmernamen — nur Metadaten, keine
    Audio-/Gesprächsdaten werden gespeichert (Anwesenheit nur im RAM).
    Zusätzlich gibt es ein **transparentes Mithören am Gerät**: Clients können
    per Opt-in 16-kHz-PCM-Frames an den Server-Relay schicken (RAM-Ring,
    max. 12 Frames/Channel, nie gespeichert); das Gerät erscheint dabei als
    sichtbarer Teilnehmer „cardputer“ und spielt die Frames über seinen
    Lautsprecher ab (Enter im Channel = Listen, Esc = Stopp). Diese Frames
    sind für den Relay nicht ende-zu-ende-verschlüsselt — nur mit Opt-in
    der sendenden Person nutzen. Verstecktes Abhören der WebRTC-Strecke
    ist nicht möglich/implementiert. **Talk-back**: ENTER im Listen-Modus
    halten = Mikrofon-Frames an alle Teilnehmer (halb-duplex).
  - **Weitere Erweiterungen**: Admin-Broadcast an alle Konten; Chunk-Upload
    im Browser (>48 KB, 32-KB-Blöcke, Server baut per Code zusammen);
    SD-Medien am Gerät (JPEG anzeigen, WAV abspielen, TXT ansehen +
    bearbeiten/speichern, MP4/PDF nur Info + Browser-Download über
    `/api/files/*`); Admin-Upload direkt auf die SD-Karte
    (`/api/admin/upload`, nur Admin-Token, max. 8 MB, gestreamt ohne
    RAM-Puffer); QR-Code für WLAN-Beitritt (Status → `Q`); Uhrzeit-/
    Akku-Bildschirmschoner nach 60 s im Menü; Hilfe mit `?`;
    DE/EN-Umschalter in den Einstellungen (persistiert); Pfeiltasten-
    Navigation (Fn+;/. ,/ für hoch/runter/links/rechts) in allen Listen;
    **Captive Portal**: DNS fängt alle Anfragen (192.168.4.1), OS-Probes
    werden auf die Portal-Seite umgeleitet — das UI öffnet sich beim
    WLAN-Beitritt automatisch.
- **Admin-Account** `admin` (Standardpasswort `admin123`, im Code änderbar):
  Login über `/api/admin/login` liefert ein 30-Minuten-Token; damit lassen sich
  Nutzer auflisten (`/api/admin/users`) und der Public Room leeren.
- **Öffentlicher Raum**: `/api/room` (lesen) und `/api/room/post` (schreiben)
  für alle AP-Nutzer, ohne Registrierung; Nachrichten liegen im RAM
  (max. 200, Verlust bei Neustart) und sind Klartext.

- **Event Logging (zentral)**: Modul `src/EventLog.cpp` — JSONL pro Modul
  unter `/logs/*.jsonl` (SD primär, SPIFFS-Fallback), Rotation 256 KB,
  einstellbares Gesamtlimit (Standard 2 MB), anonyme Geräte-ID,
  Dateinamen-Anonymisierung optional. Alle Module (Auth, Drops,
  Transfers, SD, Tamper, Voice, Privacy) schreiben über `logEvent(...)`;
  keine Passwörter/Schlüssel/Inhalte. Web-Tab **Logs**: Filter nach
  Modul/Severity/Typ/Suche/Zeitraum, Detail-Klick, Live-Polling,
  Export/Clear/Retention nur Admin, Ansehen nur eingeloggt. Auch als
  Geräte-Bildschirm `09 LOGS` (Severity-Filter mit Enter, Live-Refresh);
  Metadata-Stripping am Gerät per `S` in der Medienliste (alle Kategorien).
- **Metadata Stripper (Tab Privacy)**: Modul `src/MetadataStripper.cpp`,
  gestreamt über SD ohne RAM-Last. Scan: JPEG-EXIF inkl. GPS, PNG-Chunks,
  MP3-ID3, PDF-Info/XMP, MP4-Boxen, DOCX-Einträge. Strip echt für
  JPEG/PNG/MP3, PDF per längenerhaltendem Überschreiben (partiell,
  komprimierte Object-Streams nicht erfasst), MP4 nur wenn moov hinter
  mdat liegt, DOCX v1 nur Scan. Ergebnis mit SHA-256-Vergleich
  Original/bereinigt; Original bleibt unter `/privacy`, bereinigte
  Datei als `<name>_clean.<ext>` im Root (Download/Media-Viewer).
- **Pocket Wiki** (Modul `src/PocketWiki.cpp`, Tab **Wiki**, Geräte-Menü
  `10 POCKET WIKI`): Offline-Wissensdatenbank auf SD
  (`/knowledge/collections/<col>/...`, `/knowledge/index.tsv`).
  Artikel (.md/.html/.txt) importieren/suchen/lesen (Web-Reader mit
  Inhaltsverzeichnis, MD-Subset, HTML-Sanitizing, lokale Bilder,
  Favoriten/Verlauf/Fortschritt im Browser), Collections, Metadaten
  editieren, ZIP-Import (nur Stored-Einträge — kein zlib im SDK;
  Deflate wird gemeldet), Volltextsuche gestreamt über SD-Index.
  PC-Tool `tools/wiki_convert.py` (Folder/Wikipedia-API/ZIM→Stored-ZIP,
  ZIM: None+LZMA2 nativ, zstd nur mit `pip install zstandard`).
  Logging über `knowledge_base`. Details: `POCKET_WIKI_PLAN.md`.

- **Persistent Network Layer** (Modul `src/NetworkLayer.cpp`): stabile
  Network-ID + Bootzähler (`/system/network/`), User-Registry mit
  User-IDs/Metadaten auf SD (Migration aus `/accounts.txt`, alte Datei
  wird kompatibel weitergeschrieben), Geräte-Registry (Registrieren →
  pending, Admin vertraut/widerruft), optionale „Remember“-Sessions
  (nur Hashes auf SD, 30 Boot-Ablauf, widerrufbar; Standard-Sessions
  bleiben flüchtig). Inbox (Envelope-Dateien), Public Room
  (`/messages/public.jsonl`) und Dead Drops (`/drops/drops.tsv` +
  Datendateien) überleben Neustarts. Backup/Restore/Export als
  Stored-ZIP, optional AES-256-GCM-verschlüsselt (Backup-Passwort),
  mit Vorab-Backup vor Restore. Web-Tab **Network** + Geräte-Menü
  `11 NETWORK MANAGEMENT`. Boot-Reihenfolge: SD/Identity → Registry →
  Module → AP/Account/Server. Details: `PERSISTENT_NETWORK_PLAN.md`.

## QR Code Studio (Menü 12)
- **QR CODE STUDIO**: 10 Typen (Text, URL, WiFi, Kontakt/vCard, E-Mail, Telefon,
  Standort, Datei, Dead Drop, Netzwerk). Matrix aus der M5GFX-QR-Engine
  (`lgfx_qrcode`, ECC L/M/Q/H), Anzeige auf dem Gerät, Web-Vorschau im Browser,
  eigener PNG-Encoder (Streaming, stored zlib blocks) + SVG-Export, Speichern
  als `/qr/qr_<ts>.png|.svg` auf SD, Verlauf `/qr/history.txt` (max. 50,
  base64-kodierte Payloads), Einstellungen (ECC/Größe/Farben) in
  `/qr/settings.txt`. Datei-QR = Download-URL (Login nötig), Dead-Drop-QR =
  Pickup-Link mit 6-stelligem Code (kein Klartext im QR), Netzwerk-QR =
  Standard-WLAN-QR für den offenen AP. Endpunkte: `/api/qr/{payload,png,svg,
  save,show,history,saved,delete}`.
- **QR-Scan vom Gerät**: Der Cardputer hat keine Kamera und kein Decoder-
  Library ist eingebaut — das Scannen von Bildern läuft über den Browser
  (`BarcodeDetector`, z. B. Chrome) im QR-Tab; das Gerät zeigt nur den
  Hinweis-Screen.
- **Medien-Wiedergabe** (06 MEDIEN-DATEIEN): WAV-Streaming (PCM 8/16 bit),
  MP3 via ESP8266Audio 2.0.0 mit eigenem Speaker-Output, MJPEG-AVI-Video,
  PNG/BMP-Ansicht; Datei-Abholung per Browser für avi/bmp/mp3/mov. MP4/H.264
  bleibt Download-only (kein Hardware-Decoder).

## Bauen & Flashen
- Binärdatei: `.pio/build/m5stack-cardputer-adv/firmware.bin`
  (App-Image, Offset `0x10000`), Kopie als `DIGITAL-DEAD-DROP.bin` im Projektroot.
- Build/Upload aus WSL immer über PowerShell + `pio.exe` (siehe Build-Guide).

## Bekannte Grenzen
- SD-Slot-Pins (MOSI 14/MISO 39/SCK 40/CS 12) stammen aus der ADV-Referenz;
  mit physischer Karte noch nicht verifiziert.
- Dateiübertragung vom Gerät ist auf 16 KiB begrenzt (RAM/Ciphertext-Overhead).
  Browser: Einzel-Upload ≤ ~48 KB im RAM; größere Dateien werden in
  32-KB-Chunks direkt auf die SD-Karte gestreamt (max. 4 MB, Abholung per
  Download-Stream, SHA-256-Digest über die Datei). SD-Erkennung wird alle
  2 s erneut versucht (kein Latch); exFAT-Karten werden nicht unterstützt
  (FAT12/16/32 nötig).
- Browser-E2E-Chat (WebCrypto) ist noch nicht umgesetzt; der offene AP ist
  absichtlich passwortlos — nur im vertrauten Umfeld benutzen.
- Release-/Ablaufzeiten laufen über die Uptime (millis): Nach einem Neustart
  vor Ablauf gilt ein gesperrter Drop als freigegeben (keine vertrauenswürdige
  Uhr offline). Web-Drops liegen im RAM.
- **MP4 kann auf dem ESP32-S3 nicht abgespielt/decodiert werden** (kein
  Video-Decoder in Hardware) — MP4 wird nur gelistet und kann über den
  Browser heruntergeladen werden. JPEG-Anzeige ist auf 512 KB, TXT auf
  32 KB begrenzt.
- Die Webseite läuft per HTTP (Browser zeigt „nicht sicher“). Eigene CA +
  Server-Zertifikat liegen in `SD_CARD/ssl/`; fürs Schloss-Symbol fehlt noch
  die Migration des Webservers auf TLS (ESPAsyncWebServer) — siehe
  `SSL_SETUP.md`.
