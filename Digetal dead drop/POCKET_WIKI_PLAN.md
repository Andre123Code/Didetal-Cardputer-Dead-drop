# Pocket Wiki — Analyse, Machbarkeit, Plan

Status: Analyse + Plan (wird anschließend umgesetzt).

## Ist-Zustand
- Monolith `main.cpp`: Webserver (Sync), Geräte-UI, SPIFFS (Konten/Vault),
  SD (Medien, Drops, Admin-Upload), mbedtls. Module: `VoiceServer`, `EventLog`,
  `MetadataStripper` (je `.h/.cpp`, Routen in `setup()` registriert).
- Logging-Schnittstelle vorhanden: `logEvent(modul, typ, sev, status, msg, detail)`
  mit JSONL auf SD — das Wiki nutzt Modul `knowledge_base`.
- Keine Wiki-/Artikel-Funktion vorhanden. Kein zlib im Arduino-SDK
  (geprüft) → ZIP-Entpacken auf dem Gerät nur für **Stored**-Einträge
  sinnvoll; Deflate-Einträge werden als Fehler gemeldet.

## Machbarkeit (ESP32-S3, SD-streaming)
| Teil | Machbar? | Anmerkung |
|---|---|---|
| Artikel lagern/lesen (SD) | Ja | Gestreamt, keine RAM-Volltexte |
| Suche über Index (TSV auf SD) | Ja | Stream-Scan, bounded; Volltext-Suche gestreamt mit Treffer-Auszug |
| ZIP-Import | Teilweise ehrlich | Stored-Einträge streamen; Deflate auf dem Gerät nicht verfügbar → Eintrag als Fehler listen (PC-Tool schreibt Stored-ZIPs) |
| ZIM auf dem Gerät | Nein (bewusst) | PC-Tool konvertiert; Cluster sind LZMA2/zstd — auf dem ESP32 nicht realistisch. PC-Tool (Python stdlib + optional `zstandard`) liest None/LZMA2 und zstd mit Modul. |
| Markdown-Renderer | Teilweise | JS-Subset (Headings, Listen, Code, Links, Bilder) mit Escaping; kein 100%-CommonMark |
| HTML-Reader | Ja (clientseitig) | DOMParser + Sanitizing (Script/Styles/Events raus), relative Bilder/Links umschreiben |
| Bilder | Ja | Nur lokal; externe Bilder werden nicht geladen (offline) |

## Architektur
- Neues Modul `src/PocketWiki.h/.cpp`, Routen `/api/wiki/*`, keine Änderungen
  an bestehenden Modulen außer: Setup-Aufruf, Menüpunkt `10`, Web-Tab `Wiki`.
- Speicher (SD): `/knowledge/collections/<col>/<pfad>`, `/knowledge/images/`,
  `/knowledge/index.tsv`, `/knowledge/temp/` (ZIP-Upload).
  Index-Zeile: `pfad \t collection \t titel \t beschreibung \t kategorie \t tags \t groesse \t import_ts \t aender_ts`
  (ID = Pfad `collection/relpfad`, stabil).
- Sicherheit: Pfade gegen `..` geprüft, nur md/html/txt (+Bilder) importierbar,
  Größenlimits (Einzel 8 MB, ZIP 16 MB, entpackt 16 MB), HTML-Sanitizing im
  Client, Import nur mit Admin-Token, Löschen/Bearbeiten nur Admin.
- Reader: Web (Hauptweg) + einfacher Geräte-Reader (Text, MD/HTML grob entfärbt).
  Favoriten/zuletzt gelesen/Fortschritt: Browser-localStorage.
- Logging: Modul `knowledge_base` (Import, Delete, Edit, Collection,
  ZIP, Index-Rebuild, Suche nur als Zähler, Speicherwarnung, korrupte Datei).

## PC-Tool `tools/wiki_convert.py`
- `folder <dir> <collection>`: .md/.html/.txt sammeln, Titel extrahieren,
  Collection-Ordner + `index.tsv` erzeugen, optional Stored-ZIP.
- `wiki <titel…>`: MediaWiki-API (plain text) → .txt-Artikel.
- `zim <file.zim>`: Header/Mime/Dirents/Cluster lesen (None+LZMA2 stdlib,
  zstd nur mit `pip install zstandard`), HTML-Artikel als .html exportieren,
  interne Links erhalten, Bilder optional nach `images/`.

## Phasen
1. Modulgerüst + Speicher/Index + Artikel-Endpunkte (Liste/Lesen/Import/Delete/Update).
2. Suche + Suggest + Stats + Index-Rebuild.
3. ZIP-Import (Stored) mit Vorschau (CD-Parsing).
4. Web-Tab „Wiki“ (Dashboard, Suche, Reader mit TOC/Favoriten/Fortschritt,
   Import-Manager, Storage-Anzeige).
5. Geräte-Screen `10 POCKET WIKI` (Liste + Lesen + Scrollen).
6. PC-Tool `wiki_convert.py` (folder/wiki/zim) + lokale Tests.
7. Logging-Verdrahtung, Doku, Kompilieren, Flashen.
