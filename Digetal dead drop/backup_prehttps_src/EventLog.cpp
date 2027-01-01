/*
 * EventLog module: central JSONL event logging on SD (fallback SPIFFS).
 * One file per module under /logs/<module>.jsonl, rotation at 256 KB to a
 * single ".1" archive, configurable total retention cap. Reads for the web
 * UI are streamed/filtered server-side; whole files are never loaded to RAM.
 */
#include "EventLog.h"

#include <SD.h>
#include <SPIFFS.h>
#include <WiFi.h>
#include <esp_random.h>

#include <algorithm>
#include <string>
#include <vector>

#include "VoiceServer.h"  // voiceSessionUser / voiceIsAdminToken

extern "C" {
#include "mbedtls/sha256.h"
}

namespace {

WebServer* S = nullptr;
uint32_t gSeq = 1000;
String gDevId;
int gRetentionMB = 2;
bool gAnon = true;
const unsigned long kRotateBytes = 256UL * 1024UL;

const char* kMods[] = {"system", "security", "privacy", "dead_drop",
                       "file_transfer", "voice", "knowledge_base"};

String esc(const std::string& s) {
    String out;
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        else if (c == '\n') { out += "\\n"; continue; }
        else if (c == '\r') { out += "\\r"; continue; }
        else if (c == '\t') { out += "\\t"; continue; }
        out += c;
    }
    return out;
}
String esc(const String& s) { return esc(std::string(s.c_str())); }

String shaHexShort(const String& s) {
    uint8_t h[32];
    mbedtls_sha256_ret(reinterpret_cast<const uint8_t*>(s.c_str()), s.length(), h, 0);
    static const char* hex = "0123456789abcdef";
    String out;
    for (int i = 0; i < 4; ++i) { out += hex[h[i] >> 4]; out += hex[h[i] & 0x0F]; }
    return out;
}

fs::FS& logFs() { return ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS; }
bool logOnSd() { return ddEnsureSd(); }

String modPath(const char* mod, bool archive) {
    return String("/logs/") + mod + (archive ? ".jsonl.1" : ".jsonl");
}

void loadLogSettings() {
    File f = SPIFFS.open("/logsettings.txt", FILE_READ);
    if (!f) return;
    String c = f.readString();
    f.close();
    int p = c.indexOf("mb=");
    if (p >= 0) {
        int mb = atoi(c.substring(p + 3).c_str());
        if (mb >= 0 && mb <= 16) gRetentionMB = mb;
    }
    if (c.indexOf("anon=0") >= 0) gAnon = false;
    if (c.indexOf("anon=1") >= 0) gAnon = true;
}

void saveLogSettings() {
    File f = SPIFFS.open("/logsettings.txt", FILE_WRITE);
    if (!f) return;
    f.printf("mb=%d\nanon=%d\n", gRetentionMB, gAnon ? 1 : 0);
    f.close();
}

const String& devId() {
    if (gDevId.length()) return gDevId;
    File f = SPIFFS.open("/logid.txt", FILE_READ);
    if (f) {
        gDevId = f.readString();
        f.close();
        gDevId.trim();
    }
    if (!gDevId.length()) {
        char buf[16];
        snprintf(buf, sizeof(buf), "%08lx", (unsigned long)esp_random());
        gDevId = buf;
        File w = SPIFFS.open("/logid.txt", FILE_WRITE);
        if (w) { w.print(gDevId); w.close(); }
    }
    return gDevId;
}

void enforceRetention() {
    if (gRetentionMB <= 0) return;
    fs::FS& fs = logFs();
    unsigned long cap = (unsigned long)gRetentionMB * 1024UL * 1024UL;
    auto sizeOf = [&](const String& p) -> unsigned long {
        File f = fs.open(p, FILE_READ);
        if (!f) return 0;
        unsigned long s = f.size();
        f.close();
        return s;
    };
    unsigned long total = 0;
    for (const char* m : kMods) total += sizeOf(modPath(m, false)) + sizeOf(modPath(m, true));
    for (const char* m : kMods) {
        if (total <= cap) break;
        String arc = modPath(m, true);
        unsigned long s = sizeOf(arc);
        if (s && fs.remove(arc)) total -= s;
    }
}

void rotateIfNeeded(fs::FS& fs, const String& path) {
    File f = fs.open(path, FILE_READ);
    if (!f) return;
    unsigned long s = f.size();
    f.close();
    if (s > kRotateBytes) {
        fs.remove(path + ".1");
        fs.rename(path, path + ".1");
    }
}

long extractLong(const String& line, const char* key) {
    int p = line.indexOf(key);
    if (p < 0) return 0;
    return atol(line.substring(p + strlen(key)).c_str());
}

bool viewAuthed() {
    String tok = S->arg("token");
    return !voiceSessionUser(tok).empty() || voiceIsAdminToken(tok);
}

void handleLogsGet() {
    if (!viewAuthed()) { S->send(401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    String modF = S->arg("mod"), sevF = S->arg("sev"), typeF = S->arg("type"), q = S->arg("q");
    long fromTs = atol(S->arg("from_ts").c_str());
    long toTs = atol(S->arg("to_ts").c_str());
    int limit = atoi(S->arg("limit").c_str());
    if (limit <= 0) limit = 60;
    if (limit > 200) limit = 200;
    int offset = atoi(S->arg("offset").c_str());
    if (offset < 0) offset = 0;
    struct Entry { long id; long ts; String line; };
    std::vector<Entry> entries;
    fs::FS& fs = logFs();
    for (const char* m : kMods) {
        if (modF.length() && modF != m) continue;
        for (int arcI = 0; arcI < 2; ++arcI) {
            String path = modPath(m, arcI == 1);
            File f = fs.open(path, FILE_READ);
            if (!f) continue;
            while (f.available()) {
                String line = f.readStringUntil('\n');
                line.trim();
                if (!line.length()) continue;
                if (sevF.length() && line.indexOf(String("\"sev\":\"") + sevF + "\"") < 0) continue;
                if (typeF.length() && line.indexOf(String("\"type\":\"") + typeF + "\"") < 0) continue;
                if (q.length() && line.indexOf(q) < 0) continue;
                long ts = extractLong(line, "\"ts\":");
                if (fromTs > 0 && ts < fromTs) continue;
                if (toTs > 0 && ts > toTs) continue;
                Entry e;
                e.id = extractLong(line, "\"id\":");
                e.ts = ts;
                e.line = line;
                entries.push_back(e);
                if (entries.size() > 800) {
                    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
                        return a.ts != b.ts ? a.ts > b.ts : a.id > b.id;
                    });
                    entries.resize(400);
                }
            }
            f.close();
        }
    }
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
        return a.ts != b.ts ? a.ts > b.ts : a.id > b.id;
    });
    String json = String("{\"backend\":\"") + (logOnSd() ? "SD" : "SPIFFS") +
                  "\",\"retention_mb\":" + String(gRetentionMB) + ",\"anon\":" + (gAnon ? "true" : "false") +
                  ",\"total\":" + String(entries.size()) + ",\"logs\":[";
    bool first = true;
    int shown = 0;
    for (const auto& e : entries) {
        if (shown < offset) { shown++; continue; }
        if (shown >= offset + limit) break;
        shown++;
        if (!first) json += ",";
        first = false;
        json += e.line;
    }
    json += "]}";
    S->send(200, "application/json", json);
}

void handleLogsExport() {
    if (!voiceIsAdminToken(S->arg("token"))) {
        S->send(401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    fs::FS& fs = logFs();
    S->sendHeader("Content-Disposition", "attachment; filename=eventlog.jsonl");
    S->send(200, "application/x-ndjson", "");
    for (const char* m : kMods) {
        for (int arcI = 1; arcI >= 0; --arcI) {  // archive first (older), then current
            File f = fs.open(modPath(m, arcI == 1), FILE_READ);
            if (!f) continue;
            while (f.available()) {
                String line = f.readStringUntil('\n');
                if (line.length()) S->sendContent(line + "\n");
            }
            f.close();
        }
    }
    logEvent("security", "LOG_EXPORT", "INFO", "SUCCESS", "Event log exportiert");
}

void handleLogsClear() {
    if (!voiceIsAdminToken(S->arg("token"))) {
        S->send(401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    fs::FS& fs = logFs();
    String modF = S->arg("mod");
    for (const char* m : kMods) {
        if (modF.length() && modF != m) continue;
        fs.remove(modPath(m, false));
        fs.remove(modPath(m, true));
    }
    S->send(200, "application/json", "{\"ok\":true}");
    logEvent("security", "LOG_CLEARED", "WARNING", "SUCCESS", "Event logs geloescht",
             modF.length() ? modF : String("all"));
}

void handleLogsRetention() {
    if (!voiceIsAdminToken(S->arg("token"))) {
        S->send(401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    int mb = atoi(S->arg("mb").c_str());
    if (mb < 0) mb = 0;
    if (mb > 16) mb = 16;
    gRetentionMB = mb;
    if (S->arg("anon") == "0") gAnon = false;
    if (S->arg("anon") == "1") gAnon = true;
    saveLogSettings();
    enforceRetention();
    String json = String("{\"ok\":true,\"retention_mb\":") + String(gRetentionMB) +
                  ",\"anon\":" + (gAnon ? "true" : "false") + "}";
    S->send(200, "application/json", json);
    logEvent("security", "LOG_RETENTION", "INFO", "SUCCESS", "Log-Aufbewahrung gesetzt",
             String("mb=") + String(gRetentionMB));
}

}  // namespace

void eventLogInit() {
    loadLogSettings();
    devId();
    SPIFFS.mkdir("/logs");
}

void logEvent(const char* mod, const char* type, const char* sev, const char* status,
              const String& msg, const String& detail) {
    String d = detail;
    if (d.length() > 400) d = d.substring(0, 400);
    String line = String("{\"id\":") + String(gSeq++) + ",\"ts\":" + String(millis() / 1000UL) +
                  ",\"mod\":\"" + esc(std::string(mod)) + "\",\"type\":\"" + esc(std::string(type)) + "\",\"sev\":\"" +
                  esc(std::string(sev)) + "\",\"status\":\"" + esc(std::string(status)) + "\",\"msg\":\"" + esc(msg) +
                  "\",\"detail\":\"" + esc(d) + "\",\"dev\":\"" + devId() + "\"}";
    fs::FS& fs = logFs();
    SPIFFS.mkdir("/logs");
    if (logOnSd()) SD.mkdir("/logs");
    String path = modPath(mod, false);
    rotateIfNeeded(fs, path);
    File f = fs.open(path, FILE_APPEND);
    if (f) {
        f.println(line);
        f.close();
    }
    enforceRetention();
}

String logAnonName(const String& filename) {
    if (!gAnon) return filename;
    int slash = filename.lastIndexOf('/');
    String base = slash >= 0 ? filename.substring(slash + 1) : filename;
    int dot = base.lastIndexOf('.');
    String ext = dot >= 0 ? base.substring(dot) : String("");
    return shaHexShort(base) + ext;
}

static String extractStr(const String& line, const char* key) {
    String pat = String("\"") + key + "\":\"";
    int p = line.indexOf(pat);
    if (p < 0) return String("");
    p += pat.length();
    String out;
    for (int i = p; i < line.length(); ++i) {
        char c = line[i];
        if (c == '\\' && i + 1 < line.length()) {
            char n = line[++i];
            out += (n == 'n') ? '\n' : (n == 't') ? '\t' : n;
            continue;
        }
        if (c == '"') break;
        out += c;
    }
    return out;
}

std::vector<LogEntryView> eventLogRecent(int limit, const String& sev) {
    struct E { long id, ts; String line; };
    std::vector<E> all;
    fs::FS& fs = logFs();
    for (const char* m : kMods) {
        for (int arcI = 1; arcI >= 0; --arcI) {
            File f = fs.open(modPath(m, arcI == 1), FILE_READ);
            if (!f) continue;
            while (f.available()) {
                String line = f.readStringUntil('\n');
                line.trim();
                if (!line.length()) continue;
                if (sev.length() && line.indexOf(String("\"sev\":\"") + sev + "\"") < 0) continue;
                E e;
                e.id = extractLong(line, "\"id\":");
                e.ts = extractLong(line, "\"ts\":");
                e.line = line;
                all.push_back(e);
                if (all.size() > 800) {
                    std::sort(all.begin(), all.end(), [](const E& a, const E& b) {
                        return a.ts != b.ts ? a.ts > b.ts : a.id > b.id;
                    });
                    all.resize(400);
                }
            }
            f.close();
        }
    }
    std::sort(all.begin(), all.end(), [](const E& a, const E& b) {
        return a.ts != b.ts ? a.ts > b.ts : a.id > b.id;
    });
    std::vector<LogEntryView> out;
    for (const auto& e : all) {
        if ((int)out.size() >= limit) break;
        LogEntryView v;
        v.id = e.id;
        v.ts = e.ts;
        v.mod = extractStr(e.line, "mod");
        v.type = extractStr(e.line, "type");
        v.sev = extractStr(e.line, "sev");
        v.status = extractStr(e.line, "status");
        v.msg = extractStr(e.line, "msg");
        v.detail = extractStr(e.line, "detail");
        out.push_back(v);
    }
    return out;
}

void eventLogSetup(WebServer& server) {
    S = &server;
    server.on("/api/logs", handleLogsGet);
    server.on("/api/logs/export", handleLogsExport);
    server.on("/api/logs/clear", handleLogsClear);
    server.on("/api/logs/retention", handleLogsRetention);
    Serial.println("EVENTLOG module ready");
}
