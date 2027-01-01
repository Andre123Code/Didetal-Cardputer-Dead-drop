# Plan: Metadata Stripper + zentrales Event Logging

Status: **Planung / Machbarkeitsprüfung** — noch keine Code-Änderung.
Erstellt nach Analyse von `src/main.cpp` (3102 Zeilen) und `src/VoiceServer.cpp` (650 Zeilen).

## 1. Ist-Zustand (Analyse)

- Monolith `main.cpp`: Webserver (23 Routen), Geräte-UI, Krypto (mbedtls),
  Vault/Inbox (SPIFFS), Konten (SPIFFS, PBKDF2), Security-Drops,
  Admin-Upload auf SD, Voice-Signaling ausgelagert in `VoiceServer.cpp` (14 Routen) — gutes Vorbild für neue Module.
- Logging heute: nur verstreute `Serial.println`-Ausgaben (Boot, SD, Tamper,
  Sendestufen). **Keine persistierten Logs, keine Zeitstempel, keine Web-Ansicht.**
- Ereignisse fallen an folgenden Stellen bereits an (nur noch nicht aufgezeichnet):
  Boot/AP-Start, Crypto-Selbsttest, SD mounted/failed, Login/Register (401),
  Drop erstellt/abgeholt/abgelaufen/nicht freigegeben/tamper, Chunk-Upload
  komplett, Admin-Upload, Vault-Tamper (Digest/GCM), Voice Channel/Joint/Kick.
- Speicherpfade vorhanden: SPIFFS (`/accounts.txt`, `/vault`, `/settings.txt`,
  `/voice.txt`), SD-Root + `/drops`. Streaming-Muster (upload/download in
  kleinen Blöcken) ist etabliert; mbedtls SHA-256-Streaming wird schon genutzt.
- Kein Knowledge-Base-Modul vorhanden (Kategorie wird im Logging reserviert).
- Keine RTC-Wanduhr: Zeitstempel = Uptime (`millis()`), wie beim Uhr-Bildschirmschoner.

## 2. Machbarkeit Metadata Stripper (ESP32-S3, SD-streaming, 4-KB-Puffer)

| Format | Scan | Strip | Realistisch? |
|---|---|---|---|
| JPEG (EXIF/GPS) | APP1/TIFF-IFDs inkl. GPS-IFD parsen, Kategorien GPS/Kamera/Software/Kommentar | Segmente beim Kopieren auslassen (APP1/APP13/COM, APP2 optional) | **Ja, echt** |
| PNG | Chunk-Liste (tEXt/zTXt/iTXt, tIME, eXIf, iCCP, pHYs) | Diese Chunks beim Kopieren auslassen | **Ja, echt** |
| MP3 (ID3) | ID3v2-Frames auflisten | ID3v2-Tag + ID3v1-Trailer beim Kopieren überspringen | **Ja, echt** |
| PDF | Info-Dict + XMP-Stream finden | In-Place, längenerhaltend: String-Inhalte + XMP-Stream mit Leerzeichen überschreiben (Offsets bleiben gültig) | **Teilweise** (komprimierte Object-Streams/XRef-Streams nicht erfasst → als „partiell“ kennzeichnen) |
| MP4 | Boxen-Baum (moov/udta/meta/ilst) auflisten | Nur wenn `moov` **nach** `mdat` liegt (Chunk-Offsets bleiben gültig); sonst mit Begründung ablehnen | **Bedingt** |
| DOCX | ZIP-Einträge + `docProps/core.xml` lesen, Kommentare erkennen | ZIP-Neuschreiben mit Roh-Deflate-Kopien möglich, aber aufwendig (Central Directory/DESCRIPTOR) | **v1: nur Scan**, Strip als Folgephase |

Nicht unterstützte Fälle werden im Ergebnis explizit als „nicht entfernt“
ausgewiesen — keine vorgetäuschte Bereinigung.

## 3. Logging-Design

- Neues Modul `src/EventLog.h/.cpp` (wie `VoiceServer`), eine Schnittstelle
  für alle Module: `logEvent(modul, typ, severity, status, text, detailKey)`.
- Format: JSONL, eine Zeile/Ereignis:
  `{"id":seq,"ts":uptime_s,"mod":"SECURITY","type":"AUTH_FAIL","sev":"WARNING","status":"ERROR","msg":"...","dev":"a1b2c3"}`
  Geräte-ID = kurze Zufalls-ID in SPIFFS (keine MAC).
- Ablage: `/logs/<modul>.jsonl` (system, security, privacy, dead_drop,
  file_transfer, voice, knowledge_base). Primär SD; ohne SD Fallback SPIFFS
  (gleicher Aufbau) + einmalige Warnung im Log/Tab.
- Rotation: ab 256 KB → `.1`-Archiv, ältere Archive löschen; Gesamtlimit
  einstellbar (Standard 2 MB), Prüfung bei jedem Write.
- Datenschutz: niemals Passwörter/Schlüssel/Nachrichteninhalte; Dateinamen
  optional anonymisiert (SHA-256-Kurzhash + Endung, Standard: an).
- API: `GET /api/logs` (Filter Modul/Severity/Typ/Suche/Zeitraum, neueste
  zuerst, seitenweise ohne Komplettladen), `GET /api/logs/export` (Admin,
  streamt alle Dateien), `POST /api/logs/clear` + Retention (Admin).
  Anzeigen: jeder eingeloggte Nutzer; Export/Löschen/Retention: nur Admin.
- Web: neuer Tab **Logs** (Filter-Chips, Suche, Zeitraum, Detail-Klick,
  Live-Polling 3 s) und neuer Tab **Privacy** (Stripper-UI). Tab-Leiste umbrechen lassen.

## 4. Metadata Stripper

- Neues Modul `src/MetadataStripper.h/.cpp`, arbeitet auf SD-Dateien:
  `/privacy/<name>.orig` (Upload, gestreamt) → Scan → Bereinigung nach
  Kategorie-Wahl → `/<name>_clean.<ext>` (Root, damit vorhandener
  Download/Media-Viewer funktioniert) + SHA-256 vorher/nachher.
- Endpunkte: `POST /api/privacy/upload` (Admin-Token, Auto-Scan),
  `GET /api/privacy/scan`, `POST /api/privacy/strip` (Optionen als
  Kategorie-Bits), Ergebnis-JSON mit entfernt/nicht-entfernbar-Listen.
- Ablauf-Events (Upload, Scan start/finish, gefunden n, entfernt n,
  fehlgeschlagen, Integrität, gespeichert) → EventLog, Modul `PRIVACY`.
- Optional „automatisch bereinigen“ (Browser-Schalter, lokal gespeichert).

## 5. Umsetzungsphasen

1. **EventLog-Modul** + JSONL/Rotation/Retention + `GET /api/logs` + Logs-Tab (Basis).
2. **Bestehende Module anschließen**: Boot/AP, SD, Auth (Erfolg/Fehlschlag),
   Drops (erstellt/abgeholt/download/abgelaufen/verweigert/tamper),
   Transfers (Admin-/Chunk-Upload), Vault-Tamper, Voice (create/join/kick).
3. **Scanner**: JPEG/PNG/MP3/PDF/MP4/DOCX (Funde kategorisiert, GPS hervorgehoben).
4. **Stripper** JPEG/PNG/MP3 + PDF-In-Place; Integritäts-Hashes; Privacy-Tab-UI.
5. **MP4-Stripping (bedingt)** + DOCX-Scan-Feinschliff; Export/Clear/Retention; Live-Polling.

## 6. Offene Entscheidungen (Vorschlag in Klammern)

1. Logs ansehen: jeder eingeloggte Nutzer, Export/Löschen nur Admin (Vorschlag).
2. Ohne SD-Karte Fallback auf SPIFFS statt nur RAM (Vorschlag: ja).
3. PDF nur längenerhaltendes Überschreiben + MP4/DOCX v1 nur Scan (Vorschlag: ja).
4. Standard-Speicherlimit Logs: 2 MB (Vorschlag).
