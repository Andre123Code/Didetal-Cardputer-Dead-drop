/*
 * PocketWiki module: offline knowledge base on SD.
 * Layout: /knowledge/collections/<col>/<files>, /knowledge/index.tsv,
 * /knowledge/temp/import.zip. The index is a TSV (id = "<col>/<relpath>").
 * Everything streams from SD; the full text is never held in RAM.
 * ZIP import supports STORED entries only (no zlib in the Arduino SDK);
 * deflated entries are reported as failed. The PC converter tool
 * (tools/wiki_convert.py) writes stored ZIPs for this path.
 */
#include "PocketWiki.h"
#include "WebAdapter.h"

#include <SD.h>
#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include "EventLog.h"
#include "VoiceServer.h"
#include "NetworkLayer.h"  // ddEnsureSd is in EventLog.h; auth wrappers here

namespace {

const char* kIndexPath = "/knowledge/index.tsv";
bool gStartedLogged = false;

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

bool mkdirs(const String& path) {
    String cur;
    int i = 0;
    while (i <= (int)path.length()) {
        int slash = path.indexOf('/', i);
        String part = slash < 0 ? path.substring(i) : path.substring(i, slash);
        if (part.length()) {
            cur += part;
            SD.mkdir(cur);
            cur += "/";
        }
        if (slash < 0) break;
        i = slash + 1;
    }
    return true;
}

bool ensureWikiDirs() {
    if (!ddEnsureSd()) return false;
    SD.mkdir("/knowledge");
    SD.mkdir("/knowledge/collections");
    SD.mkdir("/knowledge/images");
    SD.mkdir("/knowledge/temp");
    SD.mkdir("/knowledge/collections/personal");
    if (!gStartedLogged) {
        gStartedLogged = true;
        logEvent("knowledge_base", "WIKI_STARTED", "INFO", "SUCCESS", "Pocket Wiki gestartet");
    }
    return true;
}

String extLower(const String& path) {
    int dot = path.lastIndexOf('.');
    if (dot < 0) return String("");
    String e = path.substring(dot + 1);
    e.toLowerCase();
    return e;
}

bool isArticleExt(const String& e) {
    return e == "md" || e == "markdown" || e == "html" || e == "htm" || e == "txt";
}
bool isImageExt(const String& e) {
    return e == "jpg" || e == "jpeg" || e == "png" || e == "gif" || e == "webp";
}

// Clean a user-supplied relative path; "" if invalid (traversal etc).
String sanitizeRel(const String& in) {
    String s = in;
    s.replace('\\', '/');
    while (s.startsWith("/")) s.remove(0, 1);
    if (!s.length() || s.indexOf("..") >= 0 || s.indexOf('\n') >= 0) return String("");
    String out;
    for (size_t i = 0; i < s.length(); ++i) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-' || c == '/' || c == ' ';
        out += ok ? String(c) : String("_");
    }
    while (out.startsWith("/")) out.remove(0, 1);
    return out;
}

String sanitizeCollection(const String& in) {
    if (in.length() < 1 || in.length() > 32) return String("");
    for (size_t i = 0; i < in.length(); ++i) {
        char c = in[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) return String("");
    }
    return in;
}

String idToFsPath(const String& id) { return "/knowledge/collections/" + id; }

struct Idx {
    String id, col, title, desc, cat, tags, path;
    uint32_t size = 0;
    unsigned long imp = 0, mod = 0;
};

std::vector<String> splitTabs(const String& line) {
    std::vector<String> parts;
    int start = 0;
    while (true) {
        int t = line.indexOf('\t', start);
        if (t < 0) { parts.push_back(line.substring(start)); break; }
        parts.push_back(line.substring(start, t));
        start = t + 1;
    }
    return parts;
}

bool parseIdxLine(const String& line, Idx& x) {
    auto p = splitTabs(line);
    if (p.size() < 7) return false;
    x.id = p[0]; x.col = p[1]; x.title = p[2]; x.desc = p[3]; x.cat = p[4]; x.tags = p[5];
    x.path = p[6];
    x.size = p.size() > 7 ? (uint32_t)atol(p[7].c_str()) : 0;
    x.imp = p.size() > 8 ? (unsigned long)atol(p[8].c_str()) : 0;
    x.mod = p.size() > 9 ? (unsigned long)atol(p[9].c_str()) : 0;
    return x.id.length() > 0;
}

String idxLine(const Idx& x) {
    auto clean = [](String s) {
        s.replace('\t', ' ');
        s.replace('\n', ' ');
        s.replace('\r', ' ');
        return s;
    };
    return clean(x.id) + "\t" + clean(x.col) + "\t" + clean(x.title) + "\t" + clean(x.desc) +
           "\t" + clean(x.cat) + "\t" + clean(x.tags) + "\t" + clean(x.path) + "\t" +
           String(x.size) + "\t" + String(x.imp) + "\t" + String(x.mod) + "\n";
}

String extractTitle(const String& fsPath, const String& ext, const String& fallbackStem) {
    File f = SD.open(fsPath);
    if (!f) return fallbackStem;
    String head;
    uint8_t buf[64];
    int n = f.read(buf, sizeof(buf));
    (void)n;
    f.close();
    // read a bit more for title search (first 4 KB)
    File f2 = SD.open(fsPath);
    if (!f2) return fallbackStem;
    std::vector<uint8_t> data(4096);
    int got = f2.read(data.data(), data.size());
    f2.close();
    if (got <= 0) return fallbackStem;
    String text((const char*)data.data(), got);
    if (ext == "md" || ext == "markdown") {
        int i = 0;
        while (i < (int)text.length()) {
            int nl = text.indexOf('\n', i);
            if (nl < 0) nl = text.length();
            String line = text.substring(i, nl);
            line.trim();
            if (line.startsWith("# ")) {
                String t = line.substring(2);
                t.trim();
                if (t.length()) return t.substring(0, 80);
            }
            i = nl + 1;
        }
    } else if (ext == "html" || ext == "htm") {
        String low = text;
        low.toLowerCase();
        int t = low.indexOf("<title");
        if (t >= 0) {
            int gt = low.indexOf('>', t);
            int cl = gt >= 0 ? low.indexOf("</title>", gt) : -1;
            if (gt >= 0 && cl > gt) {
                String title = text.substring(gt + 1, cl);
                title.trim();
                if (title.length()) return title.substring(0, 80);
            }
        }
    } else {
        int i = 0;
        while (i < (int)text.length()) {
            int nl = text.indexOf('\n', i);
            if (nl < 0) nl = text.length();
            String line = text.substring(i, nl);
            line.trim();
            if (line.length()) return line.substring(0, 80);
            i = nl + 1;
        }
    }
    return fallbackStem;
}

uint32_t fileSizeOf(const String& path) {
    File f = SD.open(path);
    if (!f) return 0;
    uint32_t s = f.size();
    f.close();
    return s;
}

// Streaming index rewrite: drop lines with the given id, then append `add` (if id non-empty).
bool rewriteIndexExcluding(const String& dropId, const Idx* add) {
    const char* tmpPath = "/knowledge/index.tsv.tmp";
    SD.remove(tmpPath);
    File in = SD.open(kIndexPath, FILE_READ);
    File out = SD.open(tmpPath, FILE_WRITE);
    if (!out) {
        if (in) in.close();
        return false;
    }
    if (in) {
        while (in.available()) {
            String line = in.readStringUntil('\n');
            line.trim();
            if (!line.length()) continue;
            Idx x;
            if (parseIdxLine(line, x) && x.id == dropId) continue;
            out.println(line);
        }
        in.close();
    }
    if (add) out.print(idxLine(*add));
    out.close();
    SD.remove(kIndexPath);
    return SD.rename(tmpPath, kIndexPath);
}

bool rebuildIndex() {
    if (!ensureWikiDirs()) return false;
    const char* tmpPath = "/knowledge/index.tsv.tmp";
    SD.remove(tmpPath);
    File out = SD.open(tmpPath, FILE_WRITE);
    if (!out) return false;
    int count = 0;
    // walk collections (depth <= 3 via explicit stack of dir paths)
    std::vector<String> stack;
    File cols = SD.open("/knowledge/collections");
    if (cols) {
        File c = cols.openNextFile();
        while (c) {
            if (c.isDirectory()) stack.push_back(String("/knowledge/collections/") + c.name());
            c = cols.openNextFile();
        }
        cols.close();
    }
    while (!stack.empty()) {
        String dir = stack.back();
        stack.pop_back();
        File d = SD.open(dir);
        if (!d) continue;
        File f = d.openNextFile();
        while (f) {
            String name = f.name();
            String full = dir + "/" + name;
            if (f.isDirectory()) {
                int depth = 0;
                for (size_t i = 0; i < full.length(); ++i) if (full[i] == '/') depth++;
                if (depth <= 6) stack.push_back(full);
            } else if (isArticleExt(extLower(name))) {
                String id = full.substring(strlen("/knowledge/collections/"));
                int slash = id.indexOf('/');
                Idx x;
                x.id = id;
                x.col = slash >= 0 ? id.substring(0, slash) : String("personal");
                x.path = id;
                String stem = name.substring(0, name.lastIndexOf('.'));
                x.title = extractTitle(full, extLower(name), stem);
                x.desc = "";
                x.cat = "";
                x.tags = "";
                x.size = f.size();
                x.imp = millis() / 1000UL;
                x.mod = x.imp;
                out.print(idxLine(x));
                count++;
            }
            f = d.openNextFile();
        }
        d.close();
    }
    out.close();
    SD.remove(kIndexPath);
    bool ok = SD.rename(tmpPath, kIndexPath);
    if (ok)
        logEvent("knowledge_base", "INDEX_UPDATED", "SUCCESS", "SUCCESS",
                 "Suchindex aktualisiert", String(count) + " Artikel");
    return ok;
}

std::vector<String> listCollections() {
    std::vector<String> out;
    if (!ensureWikiDirs()) return out;
    File cols = SD.open("/knowledge/collections");
    if (!cols) return out;
    File c = cols.openNextFile();
    while (c) {
        if (c.isDirectory()) out.push_back(String(c.name()));
        c = cols.openNextFile();
    }
    cols.close();
    std::sort(out.begin(), out.end());
    return out;
}

bool authedUserOrAdmin(PsychicRequest* req) {
    String tok = reqArg(req, "token");
    return !voiceSessionUser(tok).empty() || voiceIsAdminToken(tok);
}
bool authedAdmin(PsychicRequest* req) { return voiceIsAdminToken(reqArg(req, "token")); }

void sendJson(PsychicResponse* resp, int code, const String& body) { sendResp(resp, code, "application/json", body); }

String lowerCopy(String s) {
    s.toLowerCase();
    return s;
}

// ---------------------------------------------------------------- handlers ---
void handleWikiCollections(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    if (!SD.exists(kIndexPath)) {
        rebuildIndex();
        logEvent("knowledge_base", "INDEX_RECOVERED", "WARNING", "SUCCESS",
                 "Suchindex wiederhergestellt (fehlte)");
    }
    // count articles per collection from index (streamed)
    std::map<std::string, int> counts;
    File idx = SD.open(kIndexPath, FILE_READ);
    if (idx) {
        while (idx.available()) {
            String line = idx.readStringUntil('\n');
            line.trim();
            Idx x;
            if (parseIdxLine(line, x)) counts[x.col.c_str()]++;
        }
        idx.close();
    }
    String json = "{\"collections\":[";
    bool first = true;
    for (const auto& c : listCollections()) {
        if (!first) json += ",";
        first = false;
        json += String("{\"name\":\"") + esc(c) + "\",\"articles\":" + String(counts[c.c_str()]) + "}";
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleWikiArticles(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String col = reqArg(req, "collection"), q = lowerCopy(reqArg(req, "q")), tag = lowerCopy(reqArg(req, "tag")),
           cat = lowerCopy(reqArg(req, "cat"));
    String json = "{\"articles\":[";
    File idx = SD.open(kIndexPath, FILE_READ);
    bool first = true;
    int shown = 0;
    if (idx) {
        while (idx.available() && shown < 500) {
            String line = idx.readStringUntil('\n');
            Idx x;
            if (!parseIdxLine(line, x)) continue;
            if (col.length() && x.col != col) continue;
            if (cat.length() && lowerCopy(x.cat).indexOf(cat) < 0) continue;
            if (tag.length() && lowerCopy(x.tags).indexOf(tag) < 0) continue;
            if (q.length() && lowerCopy(x.title + " " + x.desc + " " + x.tags).indexOf(q) < 0) continue;
            if (!first) json += ",";
            first = false;
            shown++;
            json += String("{\"id\":\"") + esc(x.id) + "\",\"title\":\"" + esc(x.title) +
                    "\",\"desc\":\"" + esc(x.desc) + "\",\"collection\":\"" + esc(x.col) +
                    "\",\"category\":\"" + esc(x.cat) + "\",\"tags\":\"" + esc(x.tags) +
                    "\",\"size\":" + String(x.size) + ",\"imported\":" + String(x.imp) +
                    ",\"modified\":" + String(x.mod) + "}";
        }
        idx.close();
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleWikiArticle(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String rel = sanitizeRel(reqArg(req, "id"));
    if (!rel.length() || !isArticleExt(extLower(rel))) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_id\"}");
        return;
    }
    String path = idToFsPath(rel);
    File f = SD.open(path);
    if (!f) { sendJson(resp, 404, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    String e = extLower(rel);
    const char* mime = (e == "html" || e == "htm") ? "text/html; charset=utf-8" : "text/plain; charset=utf-8";
    sendFileResp(resp, f, mime);
    f.close();
}

void handleWikiImage(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String rel = sanitizeRel(reqArg(req, "id"));
    if (!rel.length() || !isImageExt(extLower(rel))) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_id\"}");
        return;
    }
    String path = idToFsPath(rel);
    File f = SD.open(path);
    if (!f) { sendJson(resp, 404, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    String e = extLower(rel);
    const char* mime = e == "png" ? "image/png" : e == "gif" ? "image/gif" : e == "webp" ? "image/webp" : "image/jpeg";
    sendFileResp(resp, f, mime);
    f.close();
}

PsychicUploadCtx gWikiUp;
void handleWikiImport(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String col = sanitizeCollection(reqArg(req, "collection"));
    String name = sanitizeRel(reqArg(req, "name"));
    if (!col.length() || !name.length() || (!isArticleExt(extLower(name)) && !isImageExt(extLower(name)))) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_request\"}");
        return;
    }
    int len = (int)req->contentLength();
    if (len <= 0 || len > 8 * 1024 * 1024) {
        sendJson(resp, 413, "{\"ok\":false,\"error\":\"bad_size\"}");
        return;
    }
    String dir = "/knowledge/collections/" + col;
    String parent = name;
    int sl = parent.lastIndexOf('/');
    if (sl >= 0) mkdirs(dir + "/" + parent.substring(0, sl));
    else SD.mkdir(dir);
    String path = dir + "/" + name;
    if (gWikiUp.failed || (int)gWikiUp.written != len) {
        SD.remove("/tmp_wiki.bin");
        logEvent("knowledge_base", "IMPORT_FAILED", "ERROR", "ERROR", "Artikelimport abgebrochen",
                 logAnonName(name));
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"incomplete_upload\"}");
        return;
    }
    SD.remove(path);
    if (!SD.rename("/tmp_wiki.bin", path)) {
        sendJson(resp, 500, "{\"ok\":false,\"error\":\"storage\"}");
        return;
    }
    String id = col + "/" + name;
    String title = name;
    if (isArticleExt(extLower(name))) {
        int slash = name.lastIndexOf('/');
        String stem = slash >= 0 ? name.substring(slash + 1) : name;
        int dot = stem.lastIndexOf('.');
        if (dot >= 0) stem = stem.substring(0, dot);
        title = extractTitle(path, extLower(name), stem);
        Idx x;
        x.id = id; x.col = col; x.title = title; x.desc = ""; x.cat = ""; x.tags = "";
        x.path = id; x.size = (uint32_t)len;
        x.imp = millis() / 1000UL; x.mod = x.imp;
        // keep original import date when overwriting
        File idxf = SD.open(kIndexPath, FILE_READ);
        if (idxf) {
            while (idxf.available()) {
                String line = idxf.readStringUntil('\n');
                Idx old;
                if (parseIdxLine(line, old) && old.id == id) {
                    x.imp = old.imp; x.desc = old.desc; x.cat = old.cat; x.tags = old.tags;
                    break;
                }
            }
            idxf.close();
        }
        rewriteIndexExcluding(id, &x);
    }
    logEvent("knowledge_base", "ARTICLE_IMPORTED", "SUCCESS", "SUCCESS", "Artikel importiert",
             logAnonName(name));
    String json = String("{\"ok\":true,\"id\":\"") + esc(id) + "\",\"title\":\"" + esc(title) +
                  "\",\"size\":" + String(len) + "}";
    sendJson(resp, 200, json);
}

void handleWikiUpdate(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String id = sanitizeRel(reqArg(req, "id"));
    if (!id.length()) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_id\"}"); return; }
    Idx found;
    bool have = false;
    File idxf = SD.open(kIndexPath, FILE_READ);
    if (idxf) {
        while (idxf.available()) {
            String line = idxf.readStringUntil('\n');
            Idx x;
            if (parseIdxLine(line, x) && x.id == id) { found = x; have = true; break; }
        }
        idxf.close();
    }
    if (!have) { sendJson(resp, 404, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    if (req->hasParam("title")) found.title = reqArg(req, "title");
    if (req->hasParam("desc")) found.desc = reqArg(req, "desc");
    if (req->hasParam("category")) found.cat = reqArg(req, "category");
    if (req->hasParam("tags")) found.tags = reqArg(req, "tags");
    found.mod = millis() / 1000UL;
    if (!rewriteIndexExcluding(id, &found)) {
        sendJson(resp, 500, "{\"ok\":false,\"error\":\"storage\"}");
        return;
    }
    logEvent("knowledge_base", "ARTICLE_EDITED", "SUCCESS", "SUCCESS", "Artikel bearbeitet",
             logAnonName(id));
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleWikiDelete(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String id = sanitizeRel(reqArg(req, "id"));
    if (!id.length()) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_id\"}"); return; }
    SD.remove(idToFsPath(id));
    rewriteIndexExcluding(id, nullptr);
    logEvent("knowledge_base", "ARTICLE_DELETED", "INFO", "SUCCESS", "Artikel geloescht",
             logAnonName(id));
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleWikiCollectionCreate(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String col = sanitizeCollection(reqArg(req, "name"));
    if (!col.length()) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_name\"}"); return; }
    SD.mkdir("/knowledge/collections/" + col);
    logEvent("knowledge_base", "COLLECTION_CREATED", "SUCCESS", "SUCCESS", "Collection erstellt", col);
    String json = String("{\"ok\":true,\"collection\":\"") + esc(col) + "\"}";
    sendJson(resp, 200, json);
}

void handleWikiIndexRebuild(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    bool ok = rebuildIndex();
    sendJson(resp, ok ? 200 : 500, ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"storage\"}");
}

void handleWikiSuggest(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String q = lowerCopy(reqArg(req, "q"));
    String json = "{\"suggestions\":[";
    File idx = SD.open(kIndexPath, FILE_READ);
    bool first = true;
    int shown = 0;
    if (idx) {
        while (idx.available() && shown < 10) {
            String line = idx.readStringUntil('\n');
            Idx x;
            if (!parseIdxLine(line, x)) continue;
            if (q.length() && lowerCopy(x.title).indexOf(q) < 0) continue;
            if (!first) json += ",";
            first = false;
            shown++;
            json += String("{\"id\":\"") + esc(x.id) + "\",\"title\":\"" + esc(x.title) + "\"}";
        }
        idx.close();
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleWikiSearch(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String q = lowerCopy(reqArg(req, "q"));
    if (q.length() < 2) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"query_too_short\"}"); return; }
    String colF = reqArg(req, "collection");
    struct Hit { int score; Idx x; String excerpt; };
    std::vector<Hit> hits;
    File idx = SD.open(kIndexPath, FILE_READ);
    if (idx) {
        while (idx.available()) {
            String line = idx.readStringUntil('\n');
            Idx x;
            if (!parseIdxLine(line, x)) continue;
            if (colF.length() && x.col != colF) continue;
            int score = 0;
            if (lowerCopy(x.title).indexOf(q) >= 0) score += 3;
            if (lowerCopy(x.tags).indexOf(q) >= 0) score += 2;
            if (lowerCopy(x.cat + " " + x.desc).indexOf(q) >= 0) score += 1;
            if (score > 0) hits.push_back({score, x, String("")});
        }
        idx.close();
    }
    // full-text scan (streamed) for the rest, bounded
    if ((int)hits.size() < 50) {
        File idx2 = SD.open(kIndexPath, FILE_READ);
        int scanned = 0;
        if (idx2) {
            while (idx2.available() && (int)hits.size() < 50 && scanned < 400) {
                String line = idx2.readStringUntil('\n');
                Idx x;
                if (!parseIdxLine(line, x)) continue;
                if (colF.length() && x.col != colF) continue;
                bool already = false;
                for (const auto& h : hits) if (h.x.id == x.id) { already = true; break; }
                if (already) continue;
                scanned++;
                File af = SD.open(idToFsPath(x.id));
                if (!af) continue;
                String tail;
                uint64_t pos = 0;
                bool found = false;
                uint64_t foundPos = 0;
                uint8_t buf[2048];
                int n;
                String hay;
                while ((n = af.read(buf, sizeof(buf))) > 0 && !found) {
                    String chunk((const char*)buf, n);
                    String window = tail + chunk;
                    String low = lowerCopy(window);
                    int at = low.indexOf(q);
                    if (at >= 0) {
                        found = true;
                        foundPos = pos - tail.length() + at;
                    }
                    tail = window.substring(std::max(0, (int)window.length() - (int)q.length()));
                    pos += n;
                }
                if (found) {
                    af.seek((uint32_t)foundPos);
                    uint8_t eb[200];
                    int en = af.read(eb, sizeof(eb));
                    String ex((const char*)eb, en > 0 ? en : 0);
                    ex.replace('\n', ' ');
                    ex.replace('\r', ' ');
                    hits.push_back({1, x, ex});
                }
                af.close();
            }
            idx2.close();
        }
        if (scanned >= 400)
            logEvent("knowledge_base", "STORAGE_WARNING", "WARNING", "WARNING",
                     "Volltextsuche begrenzt (400 Dateien geprueft)");
    }
    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) { return a.score > b.score; });
    if (hits.size() > 50) hits.resize(50);
    logEvent("knowledge_base", "SEARCH_PERFORMED", "INFO", "SUCCESS", "Suche durchgefuehrt",
             String(hits.size()) + " Treffer");
    String json = "{\"results\":[";
    bool first = true;
    for (const auto& h : hits) {
        if (!first) json += ",";
        first = false;
        json += String("{\"id\":\"") + esc(h.x.id) + "\",\"title\":\"" + esc(h.x.title) +
                "\",\"collection\":\"" + esc(h.x.col) + "\",\"category\":\"" + esc(h.x.cat) +
                "\",\"tags\":\"" + esc(h.x.tags) + "\",\"score\":" + String(h.score) +
                ",\"excerpt\":\"" + esc(h.excerpt) + "\"}";
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleWikiStats(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    int articles = 0;
    uint64_t bytes = 0;
    File idx = SD.open(kIndexPath, FILE_READ);
    if (idx) {
        while (idx.available()) {
            String line = idx.readStringUntil('\n');
            Idx x;
            if (parseIdxLine(line, x)) { articles++; bytes += x.size; }
        }
        idx.close();
    }
    uint64_t imgBytes = 0;
    File imgs = SD.open("/knowledge/images");
    if (imgs) {
        File f = imgs.openNextFile();
        while (f) {
            if (!f.isDirectory()) imgBytes += f.size();
            f = imgs.openNextFile();
        }
        imgs.close();
    }
    uint64_t idxSize = fileSizeOf(kIndexPath);
    uint64_t total = SD.totalBytes(), used = SD.usedBytes();
    if (total > 0 && used > total * 9 / 10)
        logEvent("knowledge_base", "STORAGE_WARNING", "WARNING", "WARNING", "Speicherplatz knapp",
                 String(used / 1024 / 1024) + "/" + String(total / 1024 / 1024) + " MB");
    String json = String("{\"collections\":") + String(listCollections().size()) +
                  ",\"articles\":" + String(articles) + ",\"wiki_bytes\":" + String(bytes) +
                  ",\"images_bytes\":" + String(imgBytes) + ",\"index_bytes\":" +
                  String(idxSize) + ",\"sd_total\":" + String(total) +
                  ",\"sd_used\":" + String(used) + ",\"sd_free\":" + String(total - used) + "}";
    sendJson(resp, 200, json);
}

// -------------------------------------------------------------------- ZIP ---
struct ZipEntry {
    String name;
    uint16_t method = 0;
    uint32_t csize = 0, usize = 0, localOff = 0;
};

bool parseZipCD(File& f, std::vector<ZipEntry>& entries) {
    uint64_t size = f.size();
    if (size < 22) return false;
    uint64_t tailLen = std::min<uint64_t>(size, 16384);
    f.seek((uint32_t)(size - tailLen));
    std::vector<uint8_t> tail((size_t)tailLen);
    size_t got = 0;
    while (got < tail.size()) {
        int n = f.read(tail.data() + got, tail.size() - got);
        if (n <= 0) break;
        got += n;
    }
    tail.resize(got);
    int eocd = -1;
    for (int i = (int)tail.size() - 22; i >= 0; --i) {
        if (tail[i] == 'P' && tail[i + 1] == 'K' && tail[i + 2] == 5 && tail[i + 3] == 6) { eocd = i; break; }
    }
    if (eocd < 0) return false;
    auto le16 = [&](size_t o) -> uint16_t { return tail[o] | (tail[o + 1] << 8); };
    auto le32 = [&](size_t o) -> uint32_t {
        return (uint32_t)tail[o] | ((uint32_t)tail[o + 1] << 8) | ((uint32_t)tail[o + 2] << 16) |
               ((uint32_t)tail[o + 3] << 24);
    };
    uint32_t count = le16(eocd + 10);
    uint32_t cdOff = le32(eocd + 16);
    f.seek(cdOff);
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t hdr[46];
        size_t r = 0;
        while (r < 46) {
            int n = f.read(hdr + r, 46 - r);
            if (n <= 0) return false;
            r += n;
        }
        if (!(hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 1 && hdr[3] == 2)) return false;
        ZipEntry e;
        e.method = hdr[10] | (hdr[11] << 8);
        e.csize = (uint32_t)hdr[20] | ((uint32_t)hdr[21] << 8) | ((uint32_t)hdr[22] << 16) | ((uint32_t)hdr[23] << 24);
        e.usize = (uint32_t)hdr[24] | ((uint32_t)hdr[25] << 8) | ((uint32_t)hdr[26] << 16) | ((uint32_t)hdr[27] << 24);
        uint16_t nlen = hdr[28] | (hdr[29] << 8);
        uint16_t elen = hdr[30] | (hdr[31] << 8);
        uint16_t clen = hdr[32] | (hdr[33] << 8);
        e.localOff = (uint32_t)hdr[42] | ((uint32_t)hdr[43] << 8) | ((uint32_t)hdr[44] << 16) | ((uint32_t)hdr[45] << 24);
        String name;
        for (int k = 0; k < nlen; ++k) { int ch = f.read(); if (ch >= 0) name += (char)ch; }
        for (int k = 0; k < elen + clen; ++k) f.seek(1, SeekCur);
        e.name = name;
        entries.push_back(e);
    }
    return true;
}

PsychicUploadCtx gZipUp;
void handleWikiZipUpload(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    int len = (int)req->contentLength();
    if (len <= 0 || len > 16 * 1024 * 1024) {
        sendJson(resp, 413, "{\"ok\":false,\"error\":\"bad_size\"}");
        return;
    }
    String path = "/knowledge/temp/import.zip";
    if (gZipUp.failed || (int)gZipUp.written != len) {
        SD.remove(path);
        logEvent("knowledge_base", "IMPORT_FAILED", "ERROR", "ERROR", "ZIP-Upload abgebrochen");
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"incomplete_upload\"}");
        return;
    }
    File zf = SD.open(path);
    std::vector<ZipEntry> entries;
    bool ok = zf && parseZipCD(zf, entries);
    if (zf) zf.close();
    if (!ok) {
        logEvent("knowledge_base", "IMPORT_FAILED", "ERROR", "ERROR", "ZIP unguelig (kein Archiv)");
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_zip\"}");
        return;
    }
    String json = "{\"ok\":true,\"entries\":[";
    bool first = true;
    for (const auto& e : entries) {
        if (!first) json += ",";
        first = false;
        json += String("{\"name\":\"") + esc(e.name) + "\",\"method\":" + String(e.method) +
                ",\"size\":" + String(e.usize) + "}";
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleWikiZipImport(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdmin(req)) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String col = sanitizeCollection(reqArg(req, "collection"));
    if (!col.length()) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_collection\"}"); return; }
    String zipPath = "/knowledge/temp/import.zip";
    File zf = SD.open(zipPath);
    if (!zf) { sendJson(resp, 404, "{\"ok\":false,\"error\":\"no_zip_uploaded\"}"); return; }
    std::vector<ZipEntry> entries;
    if (!parseZipCD(zf, entries)) {
        zf.close();
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_zip\"}");
        return;
    }
    int imported = 0;
    uint64_t totalOut = 0;
    std::vector<String> failed;
    for (const auto& e : entries) {
        String name = e.name;
        if (name.endsWith("/")) continue;
        String rel = sanitizeRel(String(e.name.c_str()));
        if (!rel.length()) { failed.push_back(e.name + ": bad path"); continue; }
        String ext = extLower(rel);
        if (!isArticleExt(ext) && !isImageExt(ext)) { failed.push_back(e.name + ": type not allowed"); continue; }
        if (e.method != 0) { failed.push_back(e.name + ": deflate unsupported (use stored ZIP from converter)"); continue; }
        if (e.usize > 4 * 1024 * 1024 || totalOut + e.usize > 16ULL * 1024 * 1024) {
            failed.push_back(e.name + ": too large");
            continue;
        }
        // local header
        zf.seek(e.localOff);
        uint8_t lh[30];
        size_t r = 0;
        while (r < 30) {
            int n = zf.read(lh + r, 30 - r);
            if (n <= 0) break;
            r += n;
        }
        if (r < 30 || !(lh[0] == 'P' && lh[1] == 'K' && lh[2] == 3 && lh[3] == 4)) {
            failed.push_back(e.name + ": bad local header");
            continue;
        }
        uint16_t nlen = lh[26] | (lh[27] << 8);
        uint16_t elen = lh[28] | (lh[29] << 8);
        uint32_t dataStart = e.localOff + 30 + nlen + elen;
        int sl = rel.lastIndexOf('/');
        if (sl >= 0) mkdirs("/knowledge/collections/" + col + "/" + rel.substring(0, sl));
        String dest = "/knowledge/collections/" + col + "/" + rel;
        File out = SD.open(dest, FILE_WRITE);
        if (!out) { failed.push_back(e.name + ": cannot create"); continue; }
        zf.seek(dataStart);
        uint8_t buf[1024];
        uint32_t left = e.csize;
        bool copyOk = true;
        while (left > 0) {
            int want = (int)std::min<uint32_t>(left, sizeof(buf));
            int n = zf.read(buf, want);
            if (n <= 0) { copyOk = false; break; }
            out.write(buf, n);
            left -= n;
        }
        out.close();
        if (!copyOk) {
            SD.remove(dest);
            failed.push_back(e.name + ": copy error");
            continue;
        }
        totalOut += e.usize;
        imported++;
        if (isArticleExt(ext)) {
            String id = col + "/" + rel;
            String stem = rel.substring(sl >= 0 ? sl + 1 : 0);
            int dot = stem.lastIndexOf('.');
            if (dot >= 0) stem = stem.substring(0, dot);
            Idx x;
            x.id = id; x.col = col;
            x.title = extractTitle(dest, ext, stem);
            x.path = id; x.size = e.usize;
            x.imp = millis() / 1000UL; x.mod = x.imp;
            rewriteIndexExcluding(id, &x);
        }
    }
    zf.close();
    SD.remove(zipPath);
    logEvent("knowledge_base", "ZIP_IMPORTED", failed.empty() ? "SUCCESS" : "WARNING",
             failed.empty() ? "SUCCESS" : "WARNING", "ZIP-Import abgeschlossen",
             String(imported) + " imported, " + String(failed.size()) + " failed");
    if (!failed.empty())
        logEvent("knowledge_base", "IMPORT_FAILED", "WARNING", "WARNING",
                 "Einige ZIP-Eintraege fehlgeschlagen", String(failed.size()) + " failed");
    String json = String("{\"ok\":true,\"imported\":") + String(imported) + ",\"failed\":[";
    for (size_t i = 0; i < failed.size(); ++i) {
        if (i) json += ",";
        json += "\"" + esc(failed[i]) + "\"";
    }
    json += "]}";
    sendJson(resp, 200, json);
}

}  // namespace

std::vector<WikiArticleInfo> wikiListForDevice(int maxCount) {
    std::vector<WikiArticleInfo> out;
    if (!ddEnsureSd()) return out;
    File idx = SD.open(kIndexPath, FILE_READ);
    if (!idx) return out;
    while (idx.available() && (int)out.size() < maxCount) {
        String line = idx.readStringUntil('\n');
        line.trim();
        Idx x;
        if (!parseIdxLine(line, x)) continue;
        WikiArticleInfo w;
        w.id = x.id;
        w.title = x.title;
        w.collection = x.col;
        out.push_back(w);
    }
    idx.close();
    return out;
}

bool wikiReadForDevice(const String& id, String& outText, size_t maxBytes) {
    if (!ddEnsureSd()) return false;
    String rel = sanitizeRel(id);
    if (!rel.length()) return false;
    File f = SD.open(idToFsPath(rel));
    if (!f) return false;
    outText = "";
    uint8_t buf[1024];
    while (outText.length() < maxBytes) {
        int want = (int)std::min<size_t>(sizeof(buf), maxBytes - outText.length());
        int n = f.read(buf, want);
        if (n <= 0) break;
        outText += String((const char*)buf, n);
    }
    f.close();
    return outText.length() > 0;
}

String wikiUserFor(PsychicRequest* req) {
    String tok = reqArg(req, "token");
    String u = String(voiceSessionUser(tok).c_str());
    if (!u.length()) {
        String pu;
        if (netSessionUser(tok, pu)) u = pu.c_str();
    }
    if (!u.length() && voiceIsAdminToken(tok)) u = "admin";
    return u;
}

void handleWikiUserData(PsychicRequest* req, PsychicResponse* resp) {
    if (!ensureWikiDirs()) { sendJson(resp, 503, "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String user = wikiUserFor(req);
    if (!user.length()) { sendJson(resp, 401, "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    String path = "/knowledge/users/" + sanitizeRel(user) + ".json";
    SD.mkdir("/knowledge/users");
    if (req->method() == HTTP_POST) {
        req->loadBody();
        String body = req->body();
        if (body.length() > 65536) { sendJson(resp, 413, "{\"ok\":false,\"error\":\"too_big\"}"); return; }
        File f = SD.open(path, FILE_WRITE);
        if (!f) { sendJson(resp, 500, "{\"ok\":false,\"error\":\"storage\"}"); return; }
        f.print(body.c_str());
        f.close();
        sendJson(resp, 200, "{\"ok\":true}");
        return;
    }
    File f = SD.open(path);
    String blob;
    if (f) {
        if (f.size() <= 65536) blob = f.readString();
        f.close();
    }
    String json = String("{\"user\":\"") + esc(user) + "\",\"blob\":\"" + esc(blob) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

void wikiSetup(PsychicHttpServer& server) {
    ensureWikiDirs();
    server.on("/api/wiki/collections", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiCollections(req, resp); return ESP_OK; });
    server.on("/api/wiki/articles", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiArticles(req, resp); return ESP_OK; });
    server.on("/api/wiki/article", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiArticle(req, resp); return ESP_OK; });
    server.on("/api/wiki/image", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiImage(req, resp); return ESP_OK; });
    server.on("/api/wiki/import", HTTP_POST,
                makeUploadHandler("/tmp_wiki.bin", gWikiUp,
                                    [](PsychicRequest* req, PsychicResponse* resp) { handleWikiImport(req, resp); return ESP_OK; }));
    server.on("/api/wiki/article/update", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiUpdate(req, resp); return ESP_OK; });
    server.on("/api/wiki/article/delete", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiDelete(req, resp); return ESP_OK; });
    server.on("/api/wiki/collection/create", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiCollectionCreate(req, resp); return ESP_OK; });
    server.on("/api/wiki/search", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiSearch(req, resp); return ESP_OK; });
    server.on("/api/wiki/suggest", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiSuggest(req, resp); return ESP_OK; });
    server.on("/api/wiki/stats", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiStats(req, resp); return ESP_OK; });
    server.on("/api/wiki/index/rebuild", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiIndexRebuild(req, resp); return ESP_OK; });
    server.on("/api/wiki/zip/upload", HTTP_POST,
                makeUploadHandler("/knowledge/temp/import.zip", gZipUp,
                                    [](PsychicRequest* req, PsychicResponse* resp) { handleWikiZipUpload(req, resp); return ESP_OK; }));
    server.on("/api/wiki/zip/import", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiZipImport(req, resp); return ESP_OK; });
    server.on("/api/wiki/userdata", [](PsychicRequest* req, PsychicResponse* resp) { handleWikiUserData(req, resp); return ESP_OK; });
    Serial.println("POCKET WIKI module ready");
}
