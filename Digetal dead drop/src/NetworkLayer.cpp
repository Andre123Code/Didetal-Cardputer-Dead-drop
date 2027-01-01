/*
 * NetworkLayer: persistent network identity, user/device registries,
 * persistent sessions, shared atomic storage, backup/restore.
 * Primary storage is the SD card; SPIFFS is only a fallback when no card
 * is present (restricted mode). Accounts keep their legacy SPIFFS file in
 * sync via main.cpp (saveAccounts), the SD registry is the richer primary.
 */
#include "NetworkLayer.h"

#include <SD.h>
#include <SPIFFS.h>
#include <esp_random.h>
#include <map>

#include "EventLog.h"
#include "VoiceServer.h"

extern "C" {
#include "mbedtls/base64.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/sha256.h"
}

namespace {

PsychicHttpServer* S = nullptr;
String gNetId, gNetName = "DIGITAL DEAD DROP";
int gNetVersion = 1, gSchema = 1;
unsigned long gBootCount = 0;
bool gRegistryOk = false;
std::map<std::string, NetDevice> gDevices;
// tokenHash -> {username, userid, deviceId, expiryBoot}
struct PersistSession {
    String user, userid, device;
    unsigned long expBoot = 0;
};
std::map<std::string, PersistSession> gSessions;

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

String hexOf(const uint8_t* d, size_t n) {
    static const char* h = "0123456789abcdef";
    String s;
    for (size_t i = 0; i < n; ++i) { s += h[d[i] >> 4]; s += h[d[i] & 0x0F]; }
    return s;
}
String randomHex(int bytes) {
    std::vector<uint8_t> b(bytes);
    for (auto& x : b) x = (uint8_t)(esp_random() & 0xFF);
    return hexOf(b.data(), b.size());
}
String sha256HexStr(const String& s) {
    uint8_t h[32];
    mbedtls_sha256_ret(reinterpret_cast<const uint8_t*>(s.c_str()), s.length(), h, 0);
    return hexOf(h, 32);
}

bool mkdirsNet(const String& path) {
    fs::FS& fs = ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS;
    String cur;
    int i = 0;
    while (i <= (int)path.length()) {
        int slash = path.indexOf('/', i);
        String part = slash < 0 ? path.substring(i) : path.substring(i, slash);
        if (part.length()) {
            cur += part;
            fs.mkdir(cur);
            cur += "/";
        }
        if (slash < 0) break;
        i = slash + 1;
    }
    return true;
}

fs::FS& netFs() { return ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS; }

// ------------------------------------------------------------ storage ---
bool netStoreWriteI(const String& path, const String& content) {
    fs::FS& fs = netFs();
    String tmp = path + ".tmp";
    String bak = path + ".bak";
    File f = fs.open(tmp, FILE_WRITE);
    if (!f) return false;
    f.print(content);
    f.close();
    if (fs.exists(path)) {
        fs.remove(bak);
        fs.rename(path, bak);
    }
    if (!fs.rename(tmp, path)) {
        fs.remove(tmp);
        return false;
    }
    return true;
}

bool netStoreReadI(const String& path, String& out) {
    fs::FS& fs = netFs();
    File f = fs.open(path, FILE_READ);
    if (!f) return false;
    out = f.readString();
    f.close();
    return true;
}

uint64_t netFreeBytesI() {
    if (ddEnsureSd()) {
        uint64_t t = SD.totalBytes();
        return t > SD.usedBytes() ? t - SD.usedBytes() : 0;
    }
    return SPIFFS.totalBytes() > SPIFFS.usedBytes() ? SPIFFS.totalBytes() - SPIFFS.usedBytes() : 0;
}
uint64_t netTotalBytesI() { return ddEnsureSd() ? SD.totalBytes() : SPIFFS.totalBytes(); }
bool netSdReadyNowI() { return ddEnsureSd(); }

std::vector<String> splitCharNet(const String& line, char sep) {
    std::vector<String> out;
    int start = 0;
    while (true) {
        int p = line.indexOf(sep, start);
        if (p < 0) { out.push_back(line.substring(start)); break; }
        out.push_back(line.substring(start, p));
        start = p + 1;
    }
    return out;
}

// ------------------------------------------------------------ identity ---
void loadIdentity() {
    String c;
    if (netStoreReadI("/system/network/network.tsv", c)) {
        int start = 0;
        while (start < (int)c.length()) {
            int nl = c.indexOf('\n', start);
            if (nl < 0) nl = c.length();
            String line = c.substring(start, nl);
            start = nl + 1;
            if (line.startsWith("id=")) gNetId = line.substring(3);
            else if (line.startsWith("name=")) gNetName = line.substring(5);
            else if (line.startsWith("version=")) gNetVersion = atoi(line.substring(8).c_str());
            else if (line.startsWith("schema=")) gSchema = atoi(line.substring(7).c_str());
        }
    }
    gNetId.trim();
    if (!gNetId.length()) {
        gNetId = randomHex(8);
        String body = "id=" + gNetId + "\nname=" + gNetName + "\nversion=" + String(gNetVersion) +
                      "\nschema=" + String(gSchema) + "\ncreatedBoot=" + String(gBootCount) + "\n";
        netStoreWriteI("/system/network/network.tsv", body);
        logEvent("system", "NETWORK_ID_CREATED", "INFO", "SUCCESS", "Netzwerk-Identitaet erstellt",
                 gNetId);
    }
}

unsigned long loadBootCount() {
    String c;
    unsigned long n = 0;
    if (netStoreReadI("/system/registry/bootcount.txt", c)) n = atol(c.c_str());
    n++;
    netStoreWriteI("/system/registry/bootcount.txt", String(n) + "\n");
    return n;
}

// --------------------------------------------------------------- users ---
const char* kUsersPath = "/system/registry/users.tsv";
const char* kCounterPath = "/system/registry/counter.txt";

bool netUsersLoadI(std::map<std::string, NetAccount>& accounts,
                  std::map<std::string, NetUserMeta>& meta) {
    accounts.clear();
    meta.clear();
    String c;
    if (!netStoreReadI(kUsersPath, c)) return false;
    int corrupt = 0;
    int start = 0;
    while (start < (int)c.length()) {
        int nl = c.indexOf('\n', start);
        if (nl < 0) nl = c.length();
        String line = c.substring(start, nl);
        start = nl + 1;
        line.trim();
        if (!line.length()) continue;
        auto p = splitCharNet(line, '\t');
        if (p.size() < 10) { corrupt++; continue; }
        NetAccount a;
        a.saltHex = p[2]; a.hashHex = p[3]; a.pubkeyHex = p[4];
        NetUserMeta m;
        m.userid = p[0]; m.registered = atol(p[5].c_str()); m.lastLogin = atol(p[6].c_str());
        m.status = p[7]; m.rights = p[8]; m.devices = p[9];
        accounts[p[1].c_str()] = a;
        meta[p[1].c_str()] = m;
    }
    if (corrupt > 0)
        logEvent("system", "REGISTRY_CORRUPT", "WARNING", "WARNING",
                 "Berschaedigte Registry-Zeilen uebersprungen", String(corrupt));
    return !accounts.empty();
}

bool netUsersSaveI(const std::map<std::string, NetAccount>& accounts,
                  const std::map<std::string, NetUserMeta>& meta) {
    String body;
    for (const auto& kv : accounts) {
        auto it = meta.find(kv.first);
        NetUserMeta m = it == meta.end() ? NetUserMeta() : it->second;
        body += m.userid + "\t" + kv.first.c_str() + "\t" + kv.second.saltHex + "\t" +
                kv.second.hashHex + "\t" + kv.second.pubkeyHex + "\t" + String(m.registered) +
                "\t" + String(m.lastLogin) + "\t" + m.status + "\t" + m.rights + "\t" + m.devices + "\n";
    }
    return netStoreWriteI(kUsersPath, body);
}

String netNextUserIdI() {
    String c;
    long next = 1001;
    if (netStoreReadI(kCounterPath, c)) next = atol(c.c_str());
    if (next < 1001) next = 1001;
    netStoreWriteI(kCounterPath, String(next + 1) + "\n");
    return String(next);
}

// -------------------------------------------------------------- devices ---
const char* kDevicesPath = "/system/registry/devices.tsv";

void saveDevices() {
    String body;
    for (const auto& kv : gDevices) {
        const NetDevice& d = kv.second;
        body += d.id + "\t" + d.userid + "\t" + d.name + "\t" + d.type + "\t" +
                String(d.registered) + "\t" + String(d.lastSeen) + "\t" + String(d.trust) +
                "\t" + d.status + "\t" + d.rights + "\t" + d.pubkey + "\n";
    }
    netStoreWriteI(kDevicesPath, body);
}

void loadDevices() {
    gDevices.clear();
    String c;
    if (!netStoreReadI(kDevicesPath, c)) return;
    int start = 0;
    while (start < (int)c.length()) {
        int nl = c.indexOf('\n', start);
        if (nl < 0) nl = c.length();
        String line = c.substring(start, nl);
        start = nl + 1;
        line.trim();
        if (!line.length()) continue;
        auto p = splitCharNet(line, '\t');
        if (p.size() < 10) continue;
        NetDevice d;
        d.id = p[0]; d.userid = p[1]; d.name = p[2]; d.type = p[3];
        d.registered = atol(p[4].c_str()); d.lastSeen = atol(p[5].c_str());
        d.trust = atoi(p[6].c_str()); d.status = p[7]; d.rights = p[8]; d.pubkey = p[9];
        gDevices[d.id.c_str()] = d;
    }
}

// -------------------------------------------------------------- sessions ---
const char* kSessionsPath = "/accounts/sessions.tsv";

void saveSessions() {
    String body;
    for (const auto& kv : gSessions) {
        body += String(kv.first.c_str()) + "\t" + kv.second.userid + "\t" + kv.second.user + "\t" +
                kv.second.device + "\t" + String(kv.second.expBoot) + "\n";
    }
    netStoreWriteI(kSessionsPath, body);
}

void netReloadSessionsI() {
    gSessions.clear();
    String c;
    if (!netStoreReadI(kSessionsPath, c)) return;
    int start = 0;
    while (start < (int)c.length()) {
        int nl = c.indexOf('\n', start);
        if (nl < 0) nl = c.length();
        String line = c.substring(start, nl);
        start = nl + 1;
        line.trim();
        if (!line.length()) continue;
        auto p = splitCharNet(line, '\t');
        if (p.size() < 5) continue;
        PersistSession s;
        s.userid = p[1]; s.user = p[2]; s.device = p[3];
        s.expBoot = atol(p[4].c_str());
        if (s.expBoot >= gBootCount) gSessions[p[0].c_str()] = s;
    }
}

String netCreatePersistentSessionI(const String& username, const String& userid,
                                  const String& deviceId) {
    String raw = randomHex(16);
    String hash = sha256HexStr(raw);
    PersistSession s;
    s.user = username;
    s.userid = userid.length() ? userid : username;
    s.device = deviceId;
    s.expBoot = gBootCount + 30;
    gSessions[hash.c_str()] = s;
    saveSessions();
    logEvent("security", "SESSION_REMEMBER", "INFO", "SUCCESS", "Remember-Device Session erstellt",
             username);
    return raw;
}

bool netSessionUserI(const String& rawToken, String& userOut) {
    if (!rawToken.length()) return false;
    String hash = sha256HexStr(rawToken);
    auto it = gSessions.find(hash.c_str());
    if (it == gSessions.end()) return false;
    if (it->second.expBoot < gBootCount) {
        gSessions.erase(it);
        saveSessions();
        return false;
    }
    userOut = it->second.user;
    return true;
}

bool netRevokeSessionI(const String& rawToken) {
    String hash = sha256HexStr(rawToken);
    if (gSessions.erase(hash.c_str()) == 0) return false;
    saveSessions();
    logEvent("security", "SESSION_REVOKED", "WARNING", "SUCCESS", "Persistente Session widerrufen");
    return true;
}

}  // namespace

bool netStoreWrite(const String& path, const String& content) { return netStoreWriteI(path, content); }
bool netStoreRead(const String& path, String& out) { return netStoreReadI(path, out); }

bool netBootInit() {
    mkdirsNet("/system/network");
    mkdirsNet("/system/registry");
    mkdirsNet("/accounts");
    mkdirsNet("/backups");
    gBootCount = loadBootCount();
    loadIdentity();
    loadDevices();
    netReloadSessions();
    gRegistryOk = true;
    logEvent("system", "NETWORK_RECOVERED", "INFO", "SUCCESS", "Netzwerk wiederhergestellt",
             "id=" + gNetId + " boot=" + String(gBootCount) + " sd=" + String(ddEnsureSd() ? 1 : 0));
    return true;
}


namespace {

uint32_t crc32Of(const uint8_t* data, size_t len, uint32_t crc = 0xFFFFFFFFUL) {
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320UL & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return crc;
}

struct BackupEntry {
    String zipName;
    fs::FS* fs;
    String srcPath;
    uint32_t crc = 0, size = 0;
};

bool readExactNet(File& f, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = f.read(buf + got, len - got);
        if (n <= 0) return false;
        got += n;
    }
    return true;
}

void collectDir(std::vector<BackupEntry>& out, fs::FS& fs, const String& dir,
                const String& zipPrefix, int depth) {
    if (depth > 4) return;
    File d = fs.open(dir);
    if (!d) return;
    File f = d.openNextFile();
    while (f) {
        String name = f.name();
        String full = dir + "/" + name;
        String zn = zipPrefix + name;
        if (f.isDirectory()) {
            collectDir(out, fs, full, zn + "/", depth + 1);
        } else {
            BackupEntry e;
            e.zipName = zn;
            e.fs = &fs;
            e.srcPath = full;
            e.size = f.size();
            uint32_t crc = 0xFFFFFFFFUL;
            uint8_t buf[512];
            int n;
            File rf = fs.open(full);
            if (rf) {
                while ((n = rf.read(buf, sizeof(buf))) > 0) crc = crc32Of(buf, n, crc);
                rf.close();
            }
            e.crc = crc ^ 0xFFFFFFFFUL;
            out.push_back(e);
        }
        f = d.openNextFile();
    }
    d.close();
}

void put16(File& f, uint16_t v) {
    uint8_t b[2] = {(uint8_t)(v & 0xFF), (uint8_t)(v >> 8)};
    f.write(b, 2);
}
void put32(File& f, uint32_t v) {
    uint8_t b[4] = {(uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF), (uint8_t)((v >> 16) & 0xFF),
                    (uint8_t)(v >> 24)};
    f.write(b, 4);
}

bool writeStoredZip(const std::vector<BackupEntry>& entries, const String& outPath) {
    File out = SD.open(outPath, FILE_WRITE);
    if (!out) return false;
    struct Cd { String name; uint32_t crc, size, off; };
    std::vector<Cd> cds;
    uint32_t offset = 0;
    uint8_t buf[512];
    for (const auto& e : entries) {
        File in = e.fs->open(e.srcPath, FILE_READ);
        if (!in) continue;
        put32(out, 0x04034b50UL);
        put16(out, 20); put16(out, 0); put16(out, 0); put16(out, 0); put16(out, 0);
        put32(out, e.crc); put32(out, e.size); put32(out, e.size);
        put16(out, (uint16_t)e.zipName.length()); put16(out, 0);
        out.print(e.zipName);
        offset += 30 + e.zipName.length();
        int n;
        while ((n = in.read(buf, sizeof(buf))) > 0) {
            out.write(buf, n);
            offset += n;
        }
        in.close();
        cds.push_back({e.zipName, e.crc, e.size, offset - e.size});
    }
    uint32_t cdStart = offset;
    for (const auto& c : cds) {
        put32(out, 0x02014b50UL);
        put16(out, 20); put16(out, 20); put16(out, 0); put16(out, 0); put16(out, 0); put16(out, 0);
        put32(out, c.crc); put32(out, c.size); put32(out, c.size);
        put16(out, (uint16_t)c.name.length());
        put16(out, 0); put16(out, 0); put16(out, 0); put16(out, 0);
        put32(out, 0); put32(out, c.off);
        out.print(c.name);
        offset += 46 + c.name.length();
    }
    uint32_t cdSize = offset - cdStart;
    put32(out, 0x06054b50UL);
    put16(out, 0); put16(out, 0);
    put16(out, (uint16_t)cds.size()); put16(out, (uint16_t)cds.size());
    put32(out, cdSize); put32(out, cdStart); put16(out, 0);
    out.close();
    return true;
}

bool deriveBackupKey(const String& password, const uint8_t* salt, size_t saltLen,
                     uint8_t* keyOut) {
    mbedtls_md_context_t md;
    mbedtls_md_init(&md);
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    bool ok = info && mbedtls_md_setup(&md, info, 1) == 0 &&
              mbedtls_pkcs5_pbkdf2_hmac(&md, reinterpret_cast<const uint8_t*>(password.c_str()),
                                         password.length(), salt, saltLen, 20000, 32, keyOut) == 0;
    mbedtls_md_free(&md);
    return ok;
}

bool encryptZipFile(const String& zipPath, const String& encPath, const String& password) {
    uint8_t salt[16], nonceBase[12];
    for (auto& b : salt) b = (uint8_t)(esp_random() & 0xFF);
    for (auto& b : nonceBase) b = (uint8_t)(esp_random() & 0xFF);
    uint8_t key[32];
    if (!deriveBackupKey(password, salt, sizeof(salt), key)) return false;
    File in = SD.open(zipPath);
    if (!in) return false;
    File out = SD.open(encPath, FILE_WRITE);
    if (!out) { in.close(); return false; }
    out.print("DDBK1\n");
    out.print(hexOf(salt, sizeof(salt)) + "\n");
    out.print(hexOf(nonceBase, sizeof(nonceBase)) + "\n");
    uint8_t plain[32768], cipher[32768], tag[16];
    uint32_t blockIdx = 0;
    bool ok = true;
    while (true) {
        int n = in.read(plain, sizeof(plain));
        if (n <= 0) break;
        uint8_t nonce[12];
        memcpy(nonce, nonceBase, 12);
        nonce[8] ^= (uint8_t)(blockIdx >> 24);
        nonce[9] ^= (uint8_t)(blockIdx >> 16);
        nonce[10] ^= (uint8_t)(blockIdx >> 8);
        nonce[11] ^= (uint8_t)(blockIdx & 0xFF);
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
             mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, n, nonce, 12, nullptr, 0,
                                       plain, cipher, 16, tag) == 0;
        mbedtls_gcm_free(&gcm);
        if (!ok) break;
        uint8_t lb[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
        out.write(lb, 4);
        out.write(cipher, n);
        out.write(tag, 16);
        blockIdx++;
    }
    in.close();
    out.close();
    memset(key, 0, sizeof(key));
    if (!ok) SD.remove(encPath);
    return ok;
}

bool hexToBytes(const String& hex, uint8_t* out, size_t outLen) {
    if (hex.length() != outLen * 2) return false;
    for (size_t i = 0; i < outLen; ++i) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

bool decryptZipFile(const String& encPath, const String& zipPath, const String& password) {
    File in = SD.open(encPath);
    if (!in) return false;
    String magic = in.readStringUntil('\n'); magic.trim();
    String saltHex = in.readStringUntil('\n'); saltHex.trim();
    String nonceHex = in.readStringUntil('\n'); nonceHex.trim();
    if (magic != "DDBK1") { in.close(); return false; }
    uint8_t salt[16], nonceBase[12];
    if (!hexToBytes(saltHex, salt, 16) || !hexToBytes(nonceHex, nonceBase, 12)) {
        in.close();
        return false;
    }
    uint8_t key[32];
    if (!deriveBackupKey(password, salt, sizeof(salt), key)) { in.close(); return false; }
    File out = SD.open(zipPath, FILE_WRITE);
    if (!out) { in.close(); return false; }
    bool ok = true;
    uint32_t blockIdx = 0;
    while (in.available() >= 4) {
        uint8_t lb[4];
        if (!readExactNet(in, lb, 4)) { ok = false; break; }
        uint32_t n = ((uint32_t)lb[0] << 24) | ((uint32_t)lb[1] << 16) | ((uint32_t)lb[2] << 8) | lb[3];
        if (n == 0 || n > 32768) { ok = false; break; }
        std::vector<uint8_t> cipher(n), tag(16), plain(n);
        if (!readExactNet(in, cipher.data(), n) || !readExactNet(in, tag.data(), 16)) { ok = false; break; }
        uint8_t nonce[12];
        memcpy(nonce, nonceBase, 12);
        nonce[8] ^= (uint8_t)(blockIdx >> 24);
        nonce[9] ^= (uint8_t)(blockIdx >> 16);
        nonce[10] ^= (uint8_t)(blockIdx >> 8);
        nonce[11] ^= (uint8_t)(blockIdx & 0xFF);
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
             mbedtls_gcm_auth_decrypt(&gcm, n, nonce, 12, nullptr, 0, tag.data(), 16,
                                      cipher.data(), plain.data()) == 0;
        mbedtls_gcm_free(&gcm);
        if (!ok) break;
        out.write(plain.data(), n);
        blockIdx++;
    }
    in.close();
    out.close();
    memset(key, 0, sizeof(key));
    return ok;
}

bool createBackupInternal(const String& password, String& outFile, uint32_t& outSize) {
    if (!ddEnsureSd()) return false;
    SD.mkdir("/backups");
    std::vector<BackupEntry> entries;
    auto addIfExists = [&](fs::FS& fs, const String& src, const String& zipName) {
        File probe = fs.open(src);
        if (!probe) return;
        BackupEntry e;
        e.zipName = zipName;
        e.fs = &fs;
        e.srcPath = src;
        e.size = probe.size();
        uint32_t crc = 0xFFFFFFFFUL;
        uint8_t buf[512];
        int n;
        while ((n = probe.read(buf, sizeof(buf))) > 0) crc = crc32Of(buf, n, crc);
        probe.close();
        e.crc = crc ^ 0xFFFFFFFFUL;
        entries.push_back(e);
    };
    addIfExists(SD, "/system/network/network.tsv", "system/network/network.tsv");
    addIfExists(SD, "/system/registry/users.tsv", "system/registry/users.tsv");
    addIfExists(SD, "/system/registry/devices.tsv", "system/registry/devices.tsv");
    addIfExists(SD, "/accounts/sessions.tsv", "accounts/sessions.tsv");
    addIfExists(SD, "/system/registry/counter.txt", "system/registry/counter.txt");
    addIfExists(SD, "/system/registry/bootcount.txt", "system/registry/bootcount.txt");
    addIfExists(SD, "/knowledge/index.tsv", "knowledge/index.tsv");
    addIfExists(SD, "/messages/public.jsonl", "messages/public.jsonl");
    addIfExists(SD, "/drops/drops.tsv", "drops/drops.tsv");
    collectDir(entries, SD, "/knowledge/collections", "knowledge/collections/", 0);
    collectDir(entries, SD, "/messages/inbox", "messages/inbox/", 0);
    collectDir(entries, SD, "/drops", "drops/", 1);
    addIfExists(SPIFFS, "/accounts.txt", "spiffs/accounts.txt");
    addIfExists(SPIFFS, "/settings.txt", "spiffs/settings.txt");
    addIfExists(SPIFFS, "/logsettings.txt", "spiffs/logsettings.txt");
    addIfExists(SPIFFS, "/voice.txt", "spiffs/voice.txt");
    collectDir(entries, SPIFFS, "/vault", "spiffs/vault/", 0);
    String tmpZip = "/backups/.tmp_backup.zip";
    SD.remove(tmpZip);
    if (!writeStoredZip(entries, tmpZip)) return false;
    String base = "backup_" + String(gBootCount) + "_" + randomHex(2);
    if (password.length()) {
        String enc = "/backups/" + base + ".enc";
        if (!encryptZipFile(tmpZip, enc, password)) { SD.remove(tmpZip); return false; }
        SD.remove(tmpZip);
        File f = SD.open(enc);
        outSize = f ? f.size() : 0;
        if (f) f.close();
        outFile = base + ".enc";
    } else {
        String dest = "/backups/" + base + ".zip";
        SD.remove(dest);
        if (!SD.rename(tmpZip, dest)) { SD.remove(tmpZip); return false; }
        File f = SD.open(dest);
        outSize = f ? f.size() : 0;
        if (f) f.close();
        outFile = base + ".zip";
    }
    logEvent("system", "BACKUP_CREATED", "SUCCESS", "SUCCESS", "Backup erstellt",
             outFile + " size=" + String(outSize) + (password.length() ? " encrypted" : ""));
    return true;
}

struct ZipEntryInfo {
    String name;
    uint16_t method = 0;
    uint32_t csize = 0, usize = 0, localOff = 0;
};

bool parseZipCDNet(File& f, std::vector<ZipEntryInfo>& entries) {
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
        if (!readExactNet(f, hdr, 46)) return false;
        if (!(hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 1 && hdr[3] == 2)) return false;
        ZipEntryInfo e;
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

bool restoreZipFile(const String& zipPath, int& restored, int& failed) {
    File zf = SD.open(zipPath);
    if (!zf) return false;
    std::vector<ZipEntryInfo> entries;
    if (!parseZipCDNet(zf, entries)) { zf.close(); return false; }
    restored = 0;
    failed = 0;
    uint8_t buf[1024];
    for (const auto& e : entries) {
        if (e.method != 0) { failed++; continue; }
        bool toSpiffs = e.name.startsWith("spiffs/");
        String rel = toSpiffs ? e.name.substring(7) : e.name;
        if (rel.indexOf("..") >= 0 || !rel.length()) { failed++; continue; }
        bool allowed = false;
        if (toSpiffs) {
            allowed = rel.startsWith("accounts.txt") || rel.startsWith("settings.txt") ||
                      rel.startsWith("logsettings.txt") || rel.startsWith("voice.txt") ||
                      rel.startsWith("vault/");
        } else {
            allowed = rel.startsWith("system/") || rel.startsWith("accounts/") ||
                      rel.startsWith("knowledge/") || rel.startsWith("drops/") ||
                      rel.startsWith("messages/");
        }
        if (!allowed) { failed++; continue; }
        // local header -> data start
        zf.seek(e.localOff);
        uint8_t lh[30];
        if (!readExactNet(zf, lh, 30)) { failed++; continue; }
        uint16_t nlen = lh[26] | (lh[27] << 8);
        uint16_t elen = lh[28] | (lh[29] << 8);
        uint32_t dataStart = e.localOff + 30 + nlen + elen;
        fs::FS& dfs = toSpiffs ? (fs::FS&)SPIFFS : (fs::FS&)SD;
        String dest = toSpiffs ? (rel.startsWith("/") ? rel : "/" + rel) : "/" + rel;
        int sl = dest.lastIndexOf('/');
        if (sl > 0) {
            String dir = dest.substring(0, sl);
            String cur;
            int i = 1;
            while (i <= (int)dir.length()) {
                int s2 = dir.indexOf('/', i);
                String part = s2 < 0 ? dir.substring(i) : dir.substring(i, s2);
                if (part.length()) { cur += "/" + part; dfs.mkdir(cur); }
                if (s2 < 0) break;
                i = s2 + 1;
            }
        }
        File out = dfs.open(dest, FILE_WRITE);
        if (!out) { failed++; continue; }
        zf.seek(dataStart);
        uint32_t left = e.csize;
        bool okc = true;
        while (left > 0) {
            int want = (int)std::min<uint32_t>(left, sizeof(buf));
            int n = zf.read(buf, want);
            if (n <= 0) { okc = false; break; }
            out.write(buf, n);
            left -= n;
        }
        out.close();
        if (okc) restored++;
        else failed++;
    }
    zf.close();
    return true;
}

bool authedUserN(PsychicRequest* req) {
    String tok = reqArg(req, "token");
    String u;
    return voiceIsAdminToken(tok) || !voiceSessionUser(tok).empty() || netSessionUserI(tok, u);
}
bool authedAdminN(PsychicRequest* req) { return voiceIsAdminToken(reqArg(req, "token")); }

void handleNetStatus(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    NetStatusInfo st = netStatusInfo();
    String json = String("{\"id\":\"") + esc(st.id) + "\",\"name\":\"" + esc(st.name) +
                  "\",\"version\":" + String(st.version) + ",\"schema\":" + String(st.schema) +
                  ",\"bootcount\":" + String(st.bootcount) + ",\"sd_ok\":" + (st.sdOk ? "true" : "false") +
                  ",\"registry_ok\":" + (st.registryOk ? "true" : "false") +
                  ",\"sd_free\":" + String(st.sdFree) + ",\"sd_total\":" + String(st.sdTotal) +
                  ",\"accounts\":" + String(st.accounts) + ",\"devices\":" + String(st.devices) +
                  ",\"sessions\":" + String(st.sessions) + ",\"last_backup\":\"" + esc(st.lastBackup) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

void handleNetDevices(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdminN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    String json = "{\"devices\":[";
    bool first = true;
    for (const auto& kv : gDevices) {
        const NetDevice& d = kv.second;
        if (!first) json += ",";
        first = false;
        json += String("{\"id\":\"") + esc(d.id) + "\",\"user\":\"" + esc(d.userid) +
                "\",\"name\":\"" + esc(d.name) + "\",\"type\":\"" + esc(d.type) +
                "\",\"trust\":" + String(d.trust) + ",\"status\":\"" + esc(d.status) +
                "\",\"registered\":" + String(d.registered) + "}";
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}

void handleNetDeviceRegister(PsychicRequest* req, PsychicResponse* resp) {
    String tok = reqArg(req, "token");
    String user;
    bool isAdmin = voiceIsAdminToken(tok);
    if (!isAdmin) {
        user = String(voiceSessionUser(tok).c_str());
        if (!user.length()) netSessionUserI(tok, user);
        if (!user.length()) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    } else user = reqArg(req, "user");
    if (!user.length()) user = "admin";
    NetDevice d;
    d.id = randomHex(6);
    d.userid = user;
    d.name = reqArg(req, "name");
    d.type = reqArg(req, "type");
    d.pubkey = reqArg(req, "pubkey");
    d.registered = millis() / 1000UL;
    d.lastSeen = d.registered;
    d.trust = 0;
    d.status = "pending";
    d.rights = "user";
    if (!d.name.length()) d.name = "unnamed";
    // strip tabs/newlines from free-text fields
    auto clean = [](String s) { s.replace('\t', ' '); s.replace('\n', ' '); s.replace('\r', ' '); return s; };
    d.name = clean(d.name); d.type = clean(d.type); d.pubkey = clean(d.pubkey);
    gDevices[d.id.c_str()] = d;
    saveDevices();
    logEvent("system", "DEVICE_REGISTERED", "INFO", "SUCCESS", "Gerät registriert (pending)", d.id);
    String json = String("{\"ok\":true,\"id\":\"") + esc(d.id) + "\",\"trust\":0}";
    sendResp(resp, 200, "application/json", json);
}

void handleNetDeviceTrust(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdminN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    String id = reqArg(req, "id");
    auto it = gDevices.find(id.c_str());
    if (it == gDevices.end()) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    it->second.trust = 1;
    it->second.status = "active";
    saveDevices();
    logEvent("system", "DEVICE_TRUSTED", "WARNING", "SUCCESS", "Gerät autorisiert", id);
    sendResp(resp, 200, "application/json", "{\"ok\":true}");
}

void handleNetDeviceRevoke(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdminN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    String id = reqArg(req, "id");
    auto it = gDevices.find(id.c_str());
    if (it == gDevices.end()) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    it->second.trust = 0;
    it->second.status = "revoked";
    saveDevices();
    logEvent("system", "DEVICE_REVOKED", "WARNING", "SUCCESS", "Gerät widerrufen", id);
    sendResp(resp, 200, "application/json", "{\"ok\":true}");
}

void handleNetBackup(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdminN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    String pw = reqArg(req, "password");
    String outFile;
    uint32_t outSize = 0;
    if (!netCreateBackup(pw, outFile, outSize)) {
        sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"backup_failed (SD?)\"}");
        return;
    }
    String json = String("{\"ok\":true,\"file\":\"") + esc(outFile) + "\",\"size\":" + String(outSize) +
                  ",\"encrypted\":" + (pw.length() ? "true" : "false") + "}";
    sendResp(resp, 200, "application/json", json);
}

void handleNetBackupDownload(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdminN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    String file = reqArg(req, "file");
    int slash = file.lastIndexOf('/');
    if (slash >= 0) file = file.substring(slash + 1);
    if (file.indexOf("..") >= 0 || (!file.endsWith(".zip") && !file.endsWith(".enc"))) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_file\"}");
        return;
    }
    String path = "/backups/" + file;
    File f = SD.open(path);
    if (!f) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    { String cd = String("attachment; filename=") + file; resp->addHeader("Content-Disposition", cd.c_str()); }
    sendFileResp(resp, f, "application/octet-stream");
    f.close();
}

PsychicUploadCtx gRestoreUp;

void handleNetRestoreApply(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedAdminN(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (reqArg(req, "confirm") != "1") {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"confirm_required\"}");
        return;
    }
    String pw = reqArg(req, "password");
    String src = "/backups/restore.bin";
    File probe = SD.open(src);
    if (!probe) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"no_restore_file\"}"); return; }
    uint8_t magic[6] = {0};
    probe.read(magic, 6);
    probe.close();
    String zipPath = src;
    bool encrypted = memcmp(magic, "DDBK1\n", 6) == 0;
    if (encrypted) {
        zipPath = "/backups/restore_plain.zip";
        SD.remove(zipPath);
        if (!decryptZipFile(src, zipPath, pw)) {
            sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"decrypt_failed\"}");
            return;
        }
    }
    String preFile;
    uint32_t preSize = 0;
    netCreateBackup("", preFile, preSize);  // safety backup before restore
    int restored = 0, failed = 0;
    bool ok = restoreZipFile(zipPath, restored, failed);
    if (encrypted) SD.remove(zipPath);
    if (!ok) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"restore_failed\"}");
        return;
    }
    loadDevices();
    netReloadSessionsI();
    netReloadUsers();
    logEvent("system", "NETWORK_RESTORED", "WARNING", "SUCCESS", "Netzwerk wiederhergestellt",
             String(restored) + " restored, " + String(failed) + " failed, pre=" + preFile);
    String json = String("{\"ok\":true,\"restored\":") + String(restored) +
                  ",\"failed\":" + String(failed) + ",\"pre_backup\":\"" + esc(preFile) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

void handleNetSessionRevoke(PsychicRequest* req, PsychicResponse* resp) {
    String tok = reqArg(req, "token");
    if (netRevokeSessionI(tok)) {
        sendResp(resp, 200, "application/json", "{\"ok\":true}");
    } else {
        sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}");
    }
}

}  // namespace

bool netUsersLoad(std::map<std::string, NetAccount>& a, std::map<std::string, NetUserMeta>& m) {
    return netUsersLoadI(a, m);
}
bool netUsersSave(const std::map<std::string, NetAccount>& a,
                  const std::map<std::string, NetUserMeta>& m) {
    return netUsersSaveI(a, m);
}
String netNextUserId() { return netNextUserIdI(); }
String netCreatePersistentSession(const String& u, const String& uid, const String& d) {
    return netCreatePersistentSessionI(u, uid, d);
}
bool netSessionUser(const String& t, String& out) { return netSessionUserI(t, out); }
bool netRevokeSession(const String& t) { return netRevokeSessionI(t); }
void netReloadSessions() { netReloadSessionsI(); }

bool netCreateBackup(const String& password, String& outFile, uint32_t& outSize) {
    return createBackupInternal(password, outFile, outSize);
}

NetStatusInfo netStatusInfo() {
    NetStatusInfo st;
    st.id = gNetId;
    st.name = gNetName;
    st.version = gNetVersion;
    st.schema = gSchema;
    st.bootcount = gBootCount;
    st.sdOk = ddEnsureSd();
    st.sdTotal = netTotalBytesI();
    st.sdFree = netFreeBytesI();
    st.registryOk = gRegistryOk;
    st.devices = (int)gDevices.size();
    st.sessions = (int)gSessions.size();
    String usersContent;
    if (netStoreReadI(kUsersPath, usersContent)) {
        int n = 0;
        for (size_t i = 0; i < usersContent.length(); ++i) if (usersContent[i] == '\n') n++;
        st.accounts = n;
    }
    if (st.sdOk) {
        File d = SD.open("/backups");
        if (d) {
            File f = d.openNextFile();
            String best;
            while (f) {
                String nm = f.name();
                if (!f.isDirectory() && nm.startsWith("backup_") && nm > best) best = nm;
                f = d.openNextFile();
            }
            d.close();
            int sl = best.lastIndexOf('/');
            st.lastBackup = sl >= 0 ? best.substring(sl + 1) : best;
        }
    }
    return st;
}

std::vector<NetDevice> netDevicesList() {
    std::vector<NetDevice> out;
    for (const auto& kv : gDevices) out.push_back(kv.second);
    return out;
}

uint64_t netFreeBytes() { return netFreeBytesI(); }
uint64_t netTotalBytes() { return netTotalBytesI(); }
bool netSdReadyNow() { return netSdReadyNowI(); }

void netSetup(PsychicHttpServer& server) {
    server.on("/api/network/status", [](PsychicRequest* req, PsychicResponse* resp) { handleNetStatus(req, resp); return ESP_OK; });
    server.on("/api/network/devices", [](PsychicRequest* req, PsychicResponse* resp) { handleNetDevices(req, resp); return ESP_OK; });
    server.on("/api/network/device/register", [](PsychicRequest* req, PsychicResponse* resp) { handleNetDeviceRegister(req, resp); return ESP_OK; });
    server.on("/api/network/device/trust", [](PsychicRequest* req, PsychicResponse* resp) { handleNetDeviceTrust(req, resp); return ESP_OK; });
    server.on("/api/network/device/revoke", [](PsychicRequest* req, PsychicResponse* resp) { handleNetDeviceRevoke(req, resp); return ESP_OK; });
    server.on("/api/network/backup", [](PsychicRequest* req, PsychicResponse* resp) { handleNetBackup(req, resp); return ESP_OK; });
    server.on("/api/network/backup/download", [](PsychicRequest* req, PsychicResponse* resp) { handleNetBackupDownload(req, resp); return ESP_OK; });
    server.on("/api/network/restore/apply", [](PsychicRequest* req, PsychicResponse* resp) { handleNetRestoreApply(req, resp); return ESP_OK; });
    server.on("/api/network/session/revoke", [](PsychicRequest* req, PsychicResponse* resp) { handleNetSessionRevoke(req, resp); return ESP_OK; });
    server.on("/api/network/restore/upload", HTTP_POST,
              makeUploadHandler("/backups/restore.bin", gRestoreUp,
                                [](PsychicRequest* req, PsychicResponse* resp) {
                                    if (gRestoreUp.failed || (int)gRestoreUp.written != (int)req->contentLength()) {
                                        sendResp(resp, 400, "application/json",
                                                 "{\"ok\":false,\"error\":\"incomplete_upload\"}");
                                    } else {
                                        sendResp(resp, 200, "application/json",
                                                 String("{\"ok\":true,\"size\":") + String((uint32_t)gRestoreUp.written) + "}");
                                    }
                                    return ESP_OK;
                                }));
    Serial.println("NETWORK LAYER module ready");
}
