# DIGITAL DEAD DROP — Gesamtsystem-Erklärung

## Was ist das?
DIGITAL DEAD DROP ist ein komplett offline laufendes, verschlüsseltes
Nachrichten-, Datei- und Wissenssystem auf dem M5Stack Cardputer ADV
(ESP32-S3). Der Cardputer ist gleichzeitig:
- WLAN-Hotspot (SSID "DIGITAL DEAD DROP", **ohne Passwort**, nur lokal)
- Webserver mit eigener Weboberfläche (Handy/PC-Browser, keine App nötig)
- eigenständiges Gerät mit Tastatur + Display zum Erstellen, Lesen,
  Senden und Verwalten von Nachrichten, Dateien, Voice-Channels, Logs
  und einer Offline-Wiki
- Keine Cloud, kein Internet, keine externen Dienste.

Sobald ein Gerät ins WLAN kommt, öffnet sich die Webseite automatisch
(Captive Portal). Die Seite läuft per HTTPS mit selbstsigniertem Zertifikat:
beim ersten Besuch einmal "Erweitert -> Trotzdem fortfahren" antippen
(nichts wird installiert), danach Schloss-Anzeige und volle
Browser-Funktionen (Mikrofon, Verschlüsselung).

## Zugang & Konten (Web)
- Registrierung mit Benutzername + Passwort (mind. 6 Zeichen), optional
  X25519-Public-Key fuer Fingerprint. Passwoerter werden nur als
  PBKDF2-Hash (SHA-256, zufaelliger Salt) gespeichert, Sessions laufen
  24 Stunden (Token). Die private Inbox ist nur fuer den eigenen
  eingeloggt Account lesbar.
- Admin-Konto: Benutzer "admin" / Passwort "admin123" (Standard).
  Admin kann Benutzerlisten sehen, Broadcast-Nachrichten an alle Konten
  schicken, Dateien auf die SD-Karte hochladen, Logs exportieren/loeschen
  und die Log-Aufbewahrung einstellen.
- Anonyme Nutzung ist moeglich: Public Room und Versand per
  Sicherheitscode funktionieren ohne Konto. Die private Inbox braucht Login.

## Nachrichten erstellen & verschluesseln (Geraet + Web)
- Am Geraet: Menue "01 CREATE + SEND" -> Empfaenger, Name, Text,
  Freigabezeit (Minuten, 0 = sofort), Ablauf (Minuten, 0 = nie) und
  "Einmal lesen?" (y/n) einstellen, Passphrase setzen.
- Echte Verschluesselung: AES-256-GCM, Schluessel via PBKDF2-HMAC-SHA256
  (20.000 Iterationen), zufaellige Salt + Nonce aus mbedtls.
  Zusaetzlich SHA-256-Digest ueber Inhalt + Metadaten (Tamper Detection):
  Veraenderte Nachrichten werden mit "TAMPER DETECTED" abgelehnt.
- Gespeicherte Nachrichten liegen verschluesselt im Geraete-Tresor
  (.ddrop-Dateien, ueberleben Neustarts). One-Time-Read loescht die
  Nachricht nach dem ersten erfolgreichen Oeffnen (auch die Inbox-Kopie).
  Gesperrte Nachrichten (Release-Zeit) erscheinen erst danach, abgelaufene
  werden automatisch geloescht.
- Empfaenger bekommt den verschluesselten Code in seine Web-Inbox und
  oeffnet ihn mit der vereinbarten Passphrase. Der Server sieht nur
  Ciphertext. Geheime Inhalte niemals als Klartext in den Chat schreiben.

## Dead Drops (Sicherheitscodes)
- Im Web-Tab "Send & Pickup": Nachricht, .ddrop-Code oder Datei (bis
  48 KB; groessere Dateien werden automatisch in Stücken uebertragen)
  hinterlegen und einen 6-stelligen Sicherheitscode erhalten.
- Optionen: Gueltigkeit 10 Min. / 1 Std. / 24 Std. / 7 Tage,
  Freigabe nicht vor X (jetzt/10 Min./1 Std./24 Std.),
  Einmal-Code (nach Abholung ungueltig). Gro\u00dfe Uploads werden direkt
  auf die SD-Karte gestreamt (bis 4 MB), Abholung als Download.
- Abholung: Code eingeben -> Text/Code kopieren oder Datei herunterladen.
  Falsche/abgelaufene Codes werden abgelehnt (und im Log vermerkt).

## Dateiuebertragung
- Vom Geraet: SD-Dateien (<= 16 KB) waehlen, Empfaenger + Passphrase ->
  verschluesselt in Tresor + Web-Inbox des Empfaengers.
- Vom Browser: Einzeldateien und ZIP-Archive (Stored-Eintraege; der
  mitgelieferte PC-Konverter erzeugt passende ZIPs) in die Wiki-/
  Drop-Ablage hochladen, Integritaet per SHA-256 geprueft.
- Admin-Upload im Admin-Tab schreibt Dateien direkt auf die SD-Karte
  (gestreamt, max. 8 MB, Typen: JPG/PNG/GIF/WAV/TXT/MP4/PDF).

## Chat
- **Public Chat:** Web-Tab "Public Room" oder Geraetemenue
  "08 PUBLIC CHAT". Live, alle im WLAN sehen alles. Eigene Nachrichten
  sind loeschbar (Web-Button bzw. DEL-Taste am Geraet). Am Geraet ist
  der Absendername "cardputer", neue Nachrichten werden im Menue
  als Zaehler angezeigt.
- **Privater Chat (Web):** Im Inbox-Tab 1:1-Unterhaltungen mit einem
  Benutzernamen; Nachrichten landen nur in dessen Inbox (Lesen nur
  eingeloggt), gesendete Kopien bleiben im eigenen Browser.
- **Voice Chat:** Web-Tab "Voice". Verschluesselte Live-Sprache
  (WebRTC/Opus, Geraet-zu-Geraet, SRTP-verschluesselt), der Cardputer
  ist nur Signaling-Server (Channels, Teilnehmer, Einladungen) und
  sieht/hoert/speichert keine Audiodaten. Mit Einladungscode
  schuetzbare Channels, Ablaufzeiten, Kicken (Server trennt die
  Peer-Verbindungen), Push-to-Talk, Mic-/Speaker-Schalter,
  Lautstaerke pro Person, Sprecher-Anzeige, Auto-Reconnect.
  Optional "Cardputer-Lautsprecher": Wer das anhakt, schickt sein Audio
  zusaetzlich an das Geraet - dort als sichtbarer Teilnehmer
  "cardputer" in der Liste, abspielbar ueber den Lautsprecher
  (Enter im Channel = zuhoeren, ENTER halten = vom Geraet sprechen).
  Diese Frames sind der einzige nicht E2E-verschluesselte Weg und
  nur per Opt-in der sendenden Person aktiv; verstecktes Abhoeren
  gibt es nicht.

## Pocket Wiki (Offline-Wissensdatenbank)
- Tabs: Dashboard (Favoriten, zuletzt gelesen), Suche (Titel, Tags,
  Volltext, Vorschlaege), Kategorien, Collections, Import Manager,
  Storage-Statistik. Am Geraet: Menue "10 POCKET WIKI" (Liste + Lesen).
- Formate: Markdown, HTML, TXT. Reader mit Inhaltsverzeichnis,
  internen Links, lokalen Bildern, Codebloecken, Lesefortschritt.
  HTML wird bereinigt angezeigt (keine Skripte aus Artikeln).
- Import: Einzeldateien (Admin), Sammlungen als ZIP, oder per
  PC-Tool "tools/wiki_convert.py" (Ordner-, Wikipedia- und
  ZIM-Dateien -> Speicherkarten-ZIP + Suchindex). ZIP-Inhalte werden
  vor dem Import gelistet; deflatable Eintraege werden als Fehler
  gemeldet statt falsch entpackt.
- Speicher: /knowledge/collections/<sammlung>/..., Index auf SD,
  Suche gestreamt (kein Volltext im RAM), mehrere tausend Artikel moeglich.

## Metadata Stripper (Privacy-Tab)
- Datei hochladen -> automatischer Scan mit Kategorien (GPS wird
  besonders markiert) -> Auswahl, welche Metadaten entfernt werden,
  oder Alles-auf-einmal / automatisch nach dem Scan.
- Echt bereinigt werden: JPEG (EXIF inkl. GPS), PNG (Text-/Zeit-/
  EXIF-/ICC-Chunks), MP3 (ID3-Tags). PDF wird per laengenerhaltendem
  Ueberschreiben bereinigt (partiell, wird angezeigt), MP4 nur wenn
  technisch sicher moeglich, DOCX zunaechst nur Scan.
- Original bleibt in /privacy/, die bereinigte Datei wird separat
  gespeichert - inkl. SHA-256-Vergleich und Erfolgs-/Fehlerliste.

## Logs (zentrales Ereignisprotokoll)
- JSONL-Dateien pro Modul auf SD (/logs/*.jsonl; ohne SD Fallback
  interner Speicher), Rotation bei 256 KB, einstellbares Gesamtlimit
  (Standard 2 MB). Kein Passwort, kein Schluessel, kein Nachrichten-
  inhalt wird geloggt; Dateinamen werden standardmaessig anonymisiert.
- Erfasst werden u. a.: Start/WLAN, SD erkannt/Fehler, Login Erfolg/
  Fehlschlag, Drop erstellt/abgeholt/heruntergeladen/abgelaufen/
  abgelehnt/Tamper, Uploads, Voice-Channel-Aktionen, Wiki-Importe,
  Speicherwarnungen. Web-Tab "Logs": Filter (Modul, Schweregrad, Typ,
  Suche, Zeitraum), Detailansicht, Live-Update, Export/Loeschen/
  Aufbewahrung nur Admin. Am Geraet: Menue "09 LOGS" mit Filter per Enter.

## Geraete-Menue (Cardputer, Tasten)
01 CREATE + SEND (Nachricht erstellen/verschluesseln/senden)
02 MESSAGE VAULT (verschluesselte Nachrichten lesen/loeschen)
03 SEND FILE (SD) (Datei von SD verschluesselt senden)
04 DEVICE STATUS (WLAN, Clients, Speicher, Akku, Crypto-Status; Q = WLAN-QR)
05 VOICE CHANNELS (Channels + Live-Teilnehmer sehen, zuhoeren/sprechen)
06 MEDIA FILES (SD-Medien ansehen: JPEG, WAV, TXT lesen/bearbeiten,
   MP4/PDF-Info + Browser-Download; S = Metadaten strippen)
07 SETTINGS (Sprache DE/EN, Akku, Crypto-Status)
08 PUBLIC CHAT (Textchat live lesen/schreiben)
09 LOGS (Ereignisprotokoll live ansehen)
10 POCKET WIKI (Artikel lesen)

Steuerung: Pfeiltasten sind die Tasten mit Pfeil-Aufdruck
(; , . /) - ohne Fn in Menues, mit Fn in Textfeldern (Cursor).
` = ESC/Zurueck (in Textfeldern Fn+`), ? = Hilfe, Enter = bestaetigen,
DEL (Fn+Backspace) = loeschen. Nach 60 s im Menue zeigt ein
Bildschirmschoner Uhrzeit + Akkustand.

## Sicherheitshinweise
- Das WLAN ist absichtlich ohne Passwort (Auto-Oeffnung der Webseite).
  Nur in vertrauter Umgebung betreiben: Wer im Funkbereich ist, kann
  sich verbinden und z. B. Public-Room- oder Code-Inhalte sehen.
- Private Inhalte immer als .ddrop/vault-verschluesselte Nachricht
  mit eigener Passphrase senden, nie als Klartext-Chat.
- Standard-Adminpasswort "admin123" nach Moeglichkeit aendern,
  wenn das Geraet geteilt wird. Schluessel werden niemals unverschluesselt
  oder in Logs/Exporten gespeichert.
- SD-Karte als FAT32 formatieren (exFAT wird nicht unterstuetzt).
