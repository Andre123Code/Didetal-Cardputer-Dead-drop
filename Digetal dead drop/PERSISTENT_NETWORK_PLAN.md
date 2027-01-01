# Persistent Network Layer — Analyse & Architektur

## Phase 1: Ist-Zustand (Analyse)
Bereits persistent:
- Accounts: SPIFFS `/accounts.txt` (user|salt|hash|pubkey), PBKDF2-Hashes — überleben Neustart.
- Vault: SPIFFS `/vault/*.ddrop`; Voice-Channels: SPIFFS `/voice.txt`;
  Wiki: SD `/knowledge/...`; Logs: SD JSONL `/logs/*.jsonl` (Fallback SPIFFS);
  Chunk-Drops: SD `/drops/<code>.bin`; Einstellungen: SPIFFS.

Nur im RAM (geht bei Neustart verloren):
- Sessions (24h-Token) und Admin-Tokens
- Private Inbox (`gInbox`) — Nachrichten wären nach Neustart weg
- Public Room (`gPublicRoom`)
- Security-Drop-Codes (RAM-Drops + Metadaten der SD-Drops)
- Presence (Voice-Teilnehmer, Clients) — korrekt flüchtig
- Wiki-Favoriten/Verlauf/Fortschritt: nur Browser-localStorage

Lücken/Inkonsistenzen: keine User-IDs/Meta (Registrierung/letzter Login/Status),
keine Geräte-Registry, keine Netzwerk-Identität, kein Backup/Restore,
keine schemaVersion. Kein zweites System nötig — Bestehendes wird erweitert.

## Phase 2: Architektur (diese Implementierung)
Neues Modul `src/NetworkLayer.h/.cpp`, Routen `/api/network/*` + `/api/auth/*` (Erweiterung):
- **Network Identity:** `/system/network/network.tsv` (ID einmalig erzeugt,
  Name, Version, Schema, Bootzähler) — stabil über Neustarts.
- **User Registry:** SD `/system/registry/users.tsv`
  (userid|user|salt|hash|pubkey|registriert|letzterLogin|status|rechte|geräte);
  Migration aus `/accounts.txt` beim ersten Start, danach schreibt jede
  Änderung atomar (Temp+Rename+Backup) in Registry **und** alte `accounts.txt`
  (Kompatibilität). User-IDs aus persistiertem Zähler — nie Wiederverwendung.
  Gelöschte Konten bleiben als Tombstones (status=deleted) erhalten.
- **Geräte-Registry:** `/system/registry/devices.tsv`
  (deviceId|userId|name|typ|registriert|zuletzt|vertrauen|status|pubkey).
  Registrierung → pending (trust=0); Admin vertraut/widerruft. Name allein = nie Vertrauen.
- **Sessions:** Standard bleibt RAM (24 h, nach Neustart ungültig).
  „Remember this device“: nur SHA-256-Hash des Tokens in
  `/accounts/sessions.tsv` (Bootzähler-Ablauf 30 Boots), einzeln widerrufbar.
- **Shared Storage API:** `netStoreWriteAtomic()` (Temp → .bak → Rename),
  `netStoreRead()`, `netFreeBytes()`, SD-Status — für Registry/Sessions/Config.
- **Persistenz der Module:** Inbox als Envelope-Dateien unter
  `/messages/inbox/<user>/`, Public Room als `/messages/public.jsonl`,
  Dead Drops als `/drops/drops.tsv` + Datendateien (Restlaufzeit bei Neustart
  pausiert). Voice/Wiki/Logs unverändert (schon persistent).
- **Backup/Restore:** ZIP (Stored) aller Kernsdaten nach `/backups/`,
  optional verschlüsselt (AES-256-GCM blöcke, Backup-Passwort PBKDF2);
  Restore mit Vorab-Backup + Bestätigung; Export = Backup-Download.
  Migration auf andere SD/Karte: Backup einspielen → gleiche Network-ID/Daten.
- **Boot-Reihenfolge:** SPIFFS → SD erkennen → Verzeichnisse/Identity →
  Registry migrieren/laden → Geräte/Sessions laden → Log-Boot → Module →
  AP (SSID unverändert) → Server. Ohne SD: eingeschränkter Modus
  (SPIFFS-Fallback für Identity/Registry, keine stillen Überschreibungen).
- **Schema-Version** in network.tsv (aktuell 1); Migrationen nur additiv
  mit vorherigem Backup und Log-Eintrag.

## Bekannte Grenzen
- Zeitstempel sind Uptime-basiert (keine Wall-Clock): Ablaufzeiten
  pausieren bei ausgeschaltetem Gerät statt absolut abzulaufen.
- Backup umfasst keine Log-Dateien (bewusst klein gehalten) und keine
  Browser-Daten (Favoriten/Fortschritt im Wiki laufen über Server-Profil).
