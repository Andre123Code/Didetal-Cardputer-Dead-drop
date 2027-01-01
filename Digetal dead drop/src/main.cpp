/*
 * DIGITAL DEAD DROP (M5Stack Cardputer ADV / ESP32-S3)
 *
 * The Cardputer is simultaneously:
 *  - a local WLAN access point + web server (no internet, no cloud), and
 *  - a standalone device: messages are composed on its keyboard/display,
 *    encrypted with AES-256-GCM (PBKDF2-HMAC-SHA256 key derivation,
 *    random salt + nonce from mbedtls) and stored as .ddrop files in the
 *    internal SPIFFS vault. The .ddrop text is queued into the web inbox
 *    for the named recipient; the server only ever sees ciphertext.
 *  - files on microSD (<= 16 KiB) can be picked on the device, encrypted
 *    the same way, stored in the vault and queued for a recipient.
 *
 * A message is only shown after successful GCM authentication; a failed
 * tag check is reported as an error and no plaintext is displayed.
 */
#include <M5Cardputer.h>
#include <DNSServer.h>
#include "VoiceServer.h"
#include "EventLog.h"
#include "MetadataStripper.h"
#include "PocketWiki.h"
#include "NetworkLayer.h"
#include "utility/Keyboard/KeyboardReader/TCA8418.h"  // force ADV keyboard reader
#include <SD.h>
#include <SPI.h>
#include <SPIFFS.h>
#include "WebAdapter.h"
#include <AudioGeneratorMP3.h>
#include <AudioFileSourceSD.h>
#include <AudioOutput.h>
#include "ssl_cert.h"
#include <WiFi.h>

#include <algorithm>
#include <cmath>
#include <functional>
#include <cstring>
#include <map>
#include <string>
#include <vector>

extern "C" {
#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/sha256.h"
}

static const char* kApSsid = "DIGITAL DEAD DROP";  // open AP (no WPA password)

// shortcut: default admin password in source; change before any real deployment
static const char* kAdminUser = "admin";
static const char* kAdminPassword = "admin123";
static const unsigned long kAdminTokenTtlMs = 30UL * 60UL * 1000UL;
static const unsigned long kUserTokenTtlMs = 24UL * 60UL * 60UL * 1000UL;
static const size_t kMaxDropData = 70000;  // chars (base64/text) per security-code drop

static const size_t kSaltLen = 16;
static const size_t kNonceLen = 12;
static const size_t kTagLen = 16;
static const size_t kKeyLen = 32;
static const uint32_t kIterations = 20000;
static const size_t kMaxBody = 1200;
static const size_t kMaxFile = 16 * 1024;  // SD files sent from the device

PsychicHttpsServer server;
PsychicHttpServer httpServer(80);
DNSServer dnsServer;  // captive portal: answers every DNS query with the AP IP

// ---------------------------------------------------------------- state ---
static std::map<std::string, std::vector<uint8_t>> gUsers;  // name -> X25519 pubkey
struct Envelope {
    std::string id, from, to, data;
    unsigned long ts = 0;
};
static std::map<std::string, std::vector<Envelope>> gInbox;
static std::string gSelf = "cardputer";
static std::map<std::string, unsigned long> gAdminTokens;  // token -> expiry (millis)
static std::vector<Envelope> gPublicRoom;                  // public room, RAM only

using Account = NetAccount;
static std::map<std::string, Account> gAccounts;
static std::map<std::string, NetUserMeta> gUserMeta;
struct UserSession {
    std::string user;
    unsigned long exp = 0;
};
static std::map<std::string, UserSession> gUserTokens;
struct StoredDrop {
    std::string data, from, kind, name, digest;
    String sdPath;  // when set, payload lives on SD (large chunked uploads)
    String dataPath;  // RAM drops persisted to this file (loaded lazily)
    uint32_t size = 0;
    unsigned long exp = 0, releaseAt = 0;
    bool onetime = false;
};
static bool gDeviceAdmin = false;  // physical device starts with an admin session
static bool gCryptoOk = false;     // result of the boot crypto self-test
static bool langDe = false;        // device UI language (persisted in /settings.txt)
static const char* TR(const char* en, const char* de) { return langDe ? de : en; }
static void saveSettings();
static std::map<std::string, StoredDrop> gSecurityDrops;  // 6-digit code -> payload
struct ChunkUpload {
    std::vector<char> got;  // per-part received flags
    String code, sdPath;
    size_t written = 0;
    unsigned long exp = 0;
};
static std::map<std::string, ChunkUpload> gChunkUploads;  // upload id -> SD file being assembled
static bool ensureSd();  // defined with the device SD helpers below

struct Drop {
    String id, title, to, kind;
    unsigned long ts = 0;  // creation time = millis() uptime at creation
    uint32_t iterations = kIterations;
    unsigned long releaseMin = 0, expireMin = 0;  // 0 = now / never
    bool onetime = false;                          // delete after reading
    std::vector<uint8_t> salt, nonce, tag, cipher;
    String raw;
};

// ---------------------------------------------------------------- crypto ---
static mbedtls_entropy_context gEntropy;
static mbedtls_ctr_drbg_context gDrbg;
static bool gDrbgReady = false;

static bool initCrypto() {
    mbedtls_entropy_init(&gEntropy);
    mbedtls_ctr_drbg_init(&gDrbg);
    const unsigned char personal[] = "DIGITAL DEAD DROP";
    int ret = mbedtls_ctr_drbg_seed(&gDrbg, mbedtls_entropy_func, &gEntropy, personal,
                                     sizeof(personal) - 1);
    gDrbgReady = (ret == 0);
    return gDrbgReady;
}

static bool randomBytes(uint8_t* out, size_t len) {
    return gDrbgReady && mbedtls_ctr_drbg_random(&gDrbg, out, len) == 0;
}

static void wipe(std::vector<uint8_t>& v) { std::fill(v.begin(), v.end(), 0); }

static bool deriveKey(const String& password, const std::vector<uint8_t>& salt,
                      uint32_t iterations, std::vector<uint8_t>& key) {
    key.assign(kKeyLen, 0);
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) return false;
    mbedtls_md_context_t md;
    mbedtls_md_init(&md);
    bool ok = mbedtls_md_setup(&md, info, 1) == 0 &&
              mbedtls_pkcs5_pbkdf2_hmac(&md, reinterpret_cast<const unsigned char*>(password.c_str()),
                                         password.length(), salt.data(), salt.size(), iterations,
                                         static_cast<uint32_t>(kKeyLen), key.data()) == 0;
    mbedtls_md_free(&md);
    return ok;
}

static String makeAad(const Drop& d) {
    return String("DDROP1|AES-256-GCM|") + d.kind + "|" + d.to + "|" + d.title;
}

static bool encryptDrop(const String& password, const std::vector<uint8_t>& plain, Drop& d) {
    d.salt.assign(kSaltLen, 0);
    d.nonce.assign(kNonceLen, 0);
    d.tag.assign(kTagLen, 0);
    if (!randomBytes(d.salt.data(), d.salt.size()) || !randomBytes(d.nonce.data(), d.nonce.size()))
        return false;
    std::vector<uint8_t> key;
    if (!deriveKey(password, d.salt, d.iterations, key)) return false;
    d.cipher.assign(plain.size(), 0);
    String aad = makeAad(d);
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key.data(), 256) == 0 &&
              mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plain.size(), d.nonce.data(),
                                         d.nonce.size(),
                                         reinterpret_cast<const unsigned char*>(aad.c_str()), aad.length(),
                                         plain.data(), d.cipher.data(), d.tag.size(), d.tag.data()) == 0;
    mbedtls_gcm_free(&gcm);
    wipe(key);
    return ok;
}

static bool decryptDrop(const Drop& d, const String& password, std::vector<uint8_t>& plain) {
    std::vector<uint8_t> key;
    if (!deriveKey(password, d.salt, d.iterations, key)) return false;
    plain.assign(d.cipher.size(), 0);
    String aad = makeAad(d);
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    bool ok = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key.data(), 256) == 0 &&
              mbedtls_gcm_auth_decrypt(&gcm, d.cipher.size(), d.nonce.data(), d.nonce.size(),
                                        reinterpret_cast<const unsigned char*>(aad.c_str()), aad.length(),
                                        d.tag.data(), d.tag.size(), d.cipher.data(), plain.data()) == 0;
    mbedtls_gcm_free(&gcm);
    wipe(key);
    if (!ok) wipe(plain);
    return ok;
}

// --------------------------------------------------------------- helpers ---
static String toHex(const uint8_t* data, size_t len) {
    static const char* h = "0123456789abcdef";
    String s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s += h[data[i] >> 4];
        s += h[data[i] & 0x0F];
    }
    return s;
}
static String toHex(const std::vector<uint8_t>& v) { return toHex(v.data(), v.size()); }

static bool fromHex(const String& s, std::vector<uint8_t>& out) {
    if (s.length() % 2) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    for (size_t i = 0; i < s.length(); i += 2) {
        int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

static String hexOfString(const String& s) {
    return toHex(reinterpret_cast<const uint8_t*>(s.c_str()), s.length());
}
static String stringOfHex(const String& s) {
    std::vector<uint8_t> v;
    if (!fromHex(s, v)) return String("");
    return String(reinterpret_cast<const char*>(v.data()), static_cast<unsigned int>(v.size()));
}

static String sha256Hex(const std::vector<uint8_t>& data) {
    uint8_t hash[32];
    if (mbedtls_sha256_ret(data.data(), data.size(), hash, 0) != 0) return String("");
    return toHex(hash, 32);
}

static String base64Encode(const String& s) {
    size_t cap = ((s.length() + 2) / 3) * 4 + 4;
    std::vector<unsigned char> buf(cap);
    size_t olen = 0;
    if (mbedtls_base64_encode(buf.data(), buf.size(), &olen,
                               reinterpret_cast<const unsigned char*>(s.c_str()), s.length()) != 0)
        return String("");
    return String(reinterpret_cast<char*>(buf.data()), static_cast<unsigned int>(olen));
}

static String jsonEscape(const std::string& s) {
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

static String baseName(const String& path) {
    int i = path.lastIndexOf('/');
    return i >= 0 ? path.substring(i + 1) : path;
}
static bool endsWith(const String& s, const String& suf) {
    return s.length() >= suf.length() && s.substring(s.length() - suf.length()) == suf;
}

static std::vector<String> wrapText(const String& text, int width) {
    std::vector<String> out;
    String para;
    for (size_t i = 0; i <= text.length(); ++i) {
        char c = (i < text.length()) ? text[i] : '\n';
        if (c == '\r') continue;
        if (c == '\n') {
            if (para.isEmpty()) out.push_back("");
            while (!para.isEmpty()) {
                out.push_back(para.substring(0, width));
                para.remove(0, width);
            }
            para = "";
        } else {
            para += c;
        }
    }
    return out;
}

// ------------------------------------------------------------ .ddrop I/O ---
// Tamper detection: SHA-256 over all metadata + ciphertext. Any changed
// byte (cipher, salt, nonce, tag or metadata) makes the digest mismatch.
static String dropDigest(const Drop& d) {
    String payload = toHex(d.salt) + toHex(d.nonce) + toHex(d.tag) + toHex(d.cipher) +
                     hexOfString(d.title) + hexOfString(d.to) + d.kind + String(d.ts) +
                     String(d.iterations) + (d.onetime ? "1" : "0") + String(d.releaseMin) +
                     String(d.expireMin);
    std::vector<uint8_t> v(payload.c_str(), payload.c_str() + payload.length());
    return sha256Hex(v);
}

static String serializeDrop(const Drop& d) {
    String s = "DDROP1\n";
    s += "id=" + d.id + "\n";
    s += "kind=" + d.kind + "\n";
    s += "alg=AES-256-GCM\n";
    s += "iterations=" + String(d.iterations) + "\n";
    s += "created=" + String(d.ts) + "\n";
    s += "release_min=" + String(d.releaseMin) + "\n";
    s += "expire_min=" + String(d.expireMin) + "\n";
    s += "onetime=" + String(d.onetime ? 1 : 0) + "\n";
    s += "title=" + hexOfString(d.title) + "\n";
    s += "to=" + hexOfString(d.to) + "\n";
    s += "salt=" + toHex(d.salt) + "\n";
    s += "nonce=" + toHex(d.nonce) + "\n";
    s += "tag=" + toHex(d.tag) + "\n";
    s += "cipher=" + toHex(d.cipher) + "\n";
    s += "digest=" + dropDigest(d) + "\n";
    return s;
}

static bool parseDrop(const String& raw, Drop& d) {
    std::map<String, String> f;
    int start = 0;
    while (start < (int)raw.length()) {
        int nl = raw.indexOf('\n', start);
        if (nl < 0) nl = raw.length();
        String line = raw.substring(start, nl);
        if (line.endsWith("\r")) line.remove(line.length() - 1);
        int eq = line.indexOf('=');
        if (eq > 0) f[line.substring(0, eq)] = line.substring(eq + 1);
        start = nl + 1;
    }
    if (f["alg"] != "AES-256-GCM") return false;
    d = Drop();
    d.raw = raw;
    d.id = f["id"];
    d.kind = f["kind"].length() ? f["kind"] : "message";
    d.ts = (unsigned long)atol(f["created"].c_str());
    d.iterations = (uint32_t)atol(f["iterations"].c_str());
    if (d.iterations == 0 || d.iterations > 100000) d.iterations = kIterations;
    d.title = stringOfHex(f["title"]);
    d.to = stringOfHex(f["to"]);
    d.releaseMin = (unsigned long)atol(f["release_min"].c_str());
    d.expireMin = (unsigned long)atol(f["expire_min"].c_str());
    d.onetime = f["onetime"] == "1";
    bool ok = fromHex(f["salt"], d.salt) && fromHex(f["nonce"], d.nonce) &&
              fromHex(f["tag"], d.tag) && fromHex(f["cipher"], d.cipher) &&
              d.salt.size() == kSaltLen && d.nonce.size() == kNonceLen && d.tag.size() == kTagLen;
    if (!ok) return false;
    if (f.count("digest") && dropDigest(d) != f["digest"]) return false;  // tampered
    return true;
}

static bool saveDropToVault(const Drop& d) {
    SPIFFS.mkdir("/vault");
    File f = SPIFFS.open("/vault/" + d.id + ".ddrop", FILE_WRITE);
    if (!f) return false;
    f.print(d.raw);
    f.close();
    return true;
}

static std::vector<String> splitChar(const String& line, char sep) {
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

static String sanitizeFsPart(const String& s) {
    String out;
    for (size_t i = 0; i < s.length(); ++i) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        out += ok ? String(c) : String("_");
    }
    return out.length() ? out : String("x");
}

static void persistEnvelope(const Envelope& e) {
    fs::FS& fs = ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS;
    String dir = "/messages/inbox/" + sanitizeFsPart(String(e.to.c_str()));
    fs.mkdir("/messages");
    fs.mkdir("/messages/inbox");
    fs.mkdir(dir);
    File f = fs.open(dir + "/" + sanitizeFsPart(String(e.id.c_str())) + ".txt", FILE_WRITE);
    if (!f) return;
    f.print(String(e.id.c_str()) + "\n" + String(e.from.c_str()) + "\n" + String(e.to.c_str()) +
            "\n" + String(e.ts) + "\n" + String(e.data.c_str()) + "\n");
    f.close();
}

static void unpersistEnvelope(const String& user, const String& id) {
    fs::FS& fs = ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS;
    fs.remove("/messages/inbox/" + sanitizeFsPart(user) + "/" + sanitizeFsPart(id) + ".txt");
}

static void loadInboxAll() {
    fs::FS& fs = ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS;
    File root = fs.open("/messages/inbox");
    if (!root) return;
    File uf = root.openNextFile();
    while (uf) {
        if (uf.isDirectory()) {
            String uname = uf.name();
            String dir = "/messages/inbox/" + uname;
            File df = fs.open(dir);
            if (df) {
                File ef = df.openNextFile();
                while (ef) {
                    if (!ef.isDirectory()) {
                        String content = ef.readString();
                        int p1 = content.indexOf('\n');
                        int p2 = p1 >= 0 ? content.indexOf('\n', p1 + 1) : -1;
                        int p3 = p2 >= 0 ? content.indexOf('\n', p2 + 1) : -1;
                        int p4 = p3 >= 0 ? content.indexOf('\n', p3 + 1) : -1;
                        if (p4 >= 0) {
                            Envelope e;
                            e.id = content.substring(0, p1).c_str();
                            e.from = content.substring(p1 + 1, p2).c_str();
                            e.to = content.substring(p2 + 1, p3).c_str();
                            e.ts = (unsigned long)atol(content.substring(p3 + 1, p4).c_str());
                            e.data = content.substring(p4 + 1).c_str();
                            gInbox[e.to].push_back(e);
                        }
                    }
                    ef = df.openNextFile();
                }
                df.close();
            }
        }
        uf = root.openNextFile();
    }
    root.close();
}

static void persistPublic(const Envelope& e) {
    fs::FS& fs = ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS;
    fs.mkdir("/messages");
    File f = fs.open("/messages/public.jsonl", FILE_APPEND);
    if (!f) return;
    String line = String(e.id.c_str()) + "\t" + String(e.from.c_str()) + "\t" + String(e.ts) +
                  "\t" + base64Encode(String(e.data.c_str())) + "\n";
    f.print(line);
    f.close();
}

static void loadPublicRoom() {
    fs::FS& fs = ddEnsureSd() ? (fs::FS&)SD : (fs::FS&)SPIFFS;
    File f = fs.open("/messages/public.jsonl", FILE_READ);
    if (!f) return;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (!line.length()) continue;
        int t1 = line.indexOf('\t');
        int t2 = t1 >= 0 ? line.indexOf('\t', t1 + 1) : -1;
        int t3 = t2 >= 0 ? line.indexOf('\t', t2 + 1) : -1;
        if (t3 < 0) continue;
        String b64 = line.substring(t3 + 1);
        std::vector<uint8_t> raw(b64.length() * 3 / 4 + 4);
        size_t olen = 0;
        if (mbedtls_base64_decode(raw.data(), raw.size(), &olen,
                                  reinterpret_cast<const uint8_t*>(b64.c_str()),
                                  b64.length()) != 0)
            continue;
        Envelope e;
        e.id = line.substring(0, t1).c_str();
        e.from = line.substring(t1 + 1, t2).c_str();
        e.to = "public";
        e.ts = (unsigned long)atol(line.substring(t2 + 1, t3).c_str());
        e.data = String(reinterpret_cast<const char*>(raw.data()), (unsigned int)olen).c_str();
        gPublicRoom.push_back(e);
    }
    f.close();
    while (gPublicRoom.size() > 200) gPublicRoom.erase(gPublicRoom.begin());
}

static void saveDropsMeta() {
    if (!ddEnsureSd()) return;
    SD.mkdir("/drops");
    String body;
    for (auto& kv : gSecurityDrops) {
        StoredDrop& d = kv.second;
        if (!d.sdPath.length() && !d.dataPath.length()) {
            String dp = String("/drops/") + kv.first.c_str() + ".dat";
            File df = SD.open(dp, FILE_WRITE);
            if (df) {
                df.print(d.data.c_str());
                df.close();
                d.dataPath = dp;
            }
        }
        unsigned long expRem = d.exp > millis() ? (d.exp - millis()) / 1000UL : 0;
        unsigned long relRem = d.releaseAt > millis() ? (d.releaseAt - millis()) / 1000UL : 0;
        auto clean = [](String v) {
            v.replace('\t', ' ');
            v.replace('\n', ' ');
            v.replace('\r', ' ');
            return v;
        };
        body += String(kv.first.c_str()) + "\t" + clean(String(d.from.c_str())) + "\t" + clean(String(d.kind.c_str())) +
                "\t" + clean(String(d.name.c_str())) + "\t" + String(d.digest.c_str()) + "\t" +
                (d.onetime ? "1" : "0") + "\t" + String(expRem) + "\t" + String(relRem) + "\t" +
                String(d.sdPath.c_str()) + "\t" + String(d.size) + "\t" + String(d.dataPath.c_str()) + "\n";
    }
    netStoreWrite("/drops/drops.tsv", body);
}

static void loadDropsMeta() {
    if (!ddEnsureSd()) return;
    String c;
    if (!netStoreRead("/drops/drops.tsv", c)) return;
    int start = 0, restored = 0;
    while (start < (int)c.length()) {
        int nl = c.indexOf('\n', start);
        if (nl < 0) nl = c.length();
        String line = c.substring(start, nl);
        start = nl + 1;
        line.trim();
        if (!line.length()) continue;
        auto parts = splitChar(line, '\t');
        if (parts.size() < 11) continue;
        unsigned long expRem = (unsigned long)atol(parts[6].c_str());
        if (expRem == 0) continue;  // expired while off
        StoredDrop d;
        d.from = parts[1].c_str(); d.kind = parts[2].c_str(); d.name = parts[3].c_str(); d.digest = parts[4].c_str();
        d.onetime = parts[5] == "1";
        d.exp = millis() + expRem * 1000UL;
        d.releaseAt = millis() + (unsigned long)atol(parts[7].c_str()) * 1000UL;
        d.sdPath = parts[8].c_str();
        d.size = (uint32_t)atol(parts[9].c_str());
        d.dataPath = parts[10].c_str();
        gSecurityDrops[parts[0].c_str()] = d;
        restored++;
    }
    if (restored)
        logEvent("dead_drop", "DROPS_RESTORED", "INFO", "SUCCESS", "Dead Drops wiederhergestellt",
                 String(restored));
}

static void queueDrop(const Drop& d) {
    Envelope e;
    e.id = d.id.c_str();
    e.from = gSelf;
    e.to = d.to.c_str();
    e.data = base64Encode(d.raw).c_str();  // ciphertext only, as .ddrop text
    e.ts = d.ts;
    gInbox[e.to].push_back(e);
    persistEnvelope(e);
}

static void removeFromInbox(const String& id) {
    for (auto& kv : gInbox) {
        for (const auto& e : kv.second)
            if (e.id == id.c_str()) unpersistEnvelope(String(kv.first.c_str()), id);
        auto& v = kv.second;
        v.erase(std::remove_if(v.begin(), v.end(),
                                [&](const Envelope& e) { return e.id == id.c_str(); }),
                v.end());
    }
}

static bool readFileStr(const String& path, String& out);

static bool readDropMeta(const String& path, unsigned long& created, unsigned long& releaseMin,
                         unsigned long& expireMin, bool& onetime) {
    created = releaseMin = expireMin = 0;
    onetime = false;
    String raw;
    if (!readFileStr(path, raw)) return false;
    int start = 0;
    while (start < (int)raw.length()) {
        int nl = raw.indexOf('\n', start);
        if (nl < 0) nl = raw.length();
        String line = raw.substring(start, nl);
        start = nl + 1;
        if (line.startsWith("created=")) created = (unsigned long)atol(line.substring(8).c_str());
        else if (line.startsWith("release_min=")) releaseMin = (unsigned long)atol(line.substring(12).c_str());
        else if (line.startsWith("expire_min=")) expireMin = (unsigned long)atol(line.substring(11).c_str());
        else if (line.startsWith("onetime=")) onetime = line.substring(8) == "1";
    }
    return true;
}

// Times are millis() uptime based. After a reboot (millis < created) a not-yet
// released drop is treated as released: there is no trusted clock offline.
static bool dropReleasedAt(unsigned long created, unsigned long releaseMin) {
    if (releaseMin == 0) return true;
    unsigned long now = millis();
    if (now < created) return true;
    return now >= created + releaseMin * 60000UL;
}
static bool dropExpiredAt(unsigned long created, unsigned long expireMin) {
    if (expireMin == 0) return false;
    unsigned long now = millis();
    if (now < created) return false;
    return now >= created + expireMin * 60000UL;
}
static unsigned long minutesLeft(unsigned long created, unsigned long minutes) {
    if (minutes == 0) return 0;
    unsigned long now = millis();
    if (now < created) return minutes;
    unsigned long until = created + minutes * 60000UL;
    if (now >= until) return 0;
    return (until - now + 59999UL) / 60000UL;
}

static std::vector<String> gVaultFiles;
static void refreshVault() {
    gVaultFiles.clear();
    File root = SPIFFS.open("/vault");
    if (!root) return;
    File f = root.openNextFile();
    while (f) {
        String name = f.name();
        if (!f.isDirectory() && endsWith(name, ".ddrop")) {
            String path = name.startsWith("/") ? name : "/vault/" + name;
            unsigned long created, relMin, expMin;
            bool onetime;
            if (readDropMeta(path, created, relMin, expMin, onetime) && dropExpiredAt(created, expMin)) {
                SPIFFS.remove(path);  // expired: auto-delete
            } else {
                gVaultFiles.push_back(path);
            }
        }
        f = root.openNextFile();
    }
    root.close();
    std::sort(gVaultFiles.begin(), gVaultFiles.end());
}

static bool readFileStr(const String& path, String& out) {
    File f = SPIFFS.open(path, FILE_READ);
    if (!f) return false;
    out = f.readString();
    f.close();
    return true;
}

static String newId(const char* prefix) {
    uint8_t r[4];
    randomBytes(r, 4);
    return String(prefix) + "_" + String(millis()) + "_" + toHex(r, 4);
}

static bool finishDrop(const String& password, const std::vector<uint8_t>& plain, Drop& d) {
    Serial.printf("SEND encrypt start: kind=%s len=%u to=%s\n", d.kind.c_str(),
                  (unsigned)plain.size(), d.to.c_str());
    if (!encryptDrop(password, plain, d)) {
        Serial.println("SEND FAIL at encrypt (rng/key/gcm)");
        return false;
    }
    d.raw = serializeDrop(d);
    if (!saveDropToVault(d)) {
        Serial.println("SEND FAIL at vault save (SPIFFS)");
        return false;
    }
    queueDrop(d);
    refreshVault();
    Serial.println("SEND OK: saved + queued id=" + d.id);
    return true;
}

// ------------------------------------------------------------------- web ---
static const char kHtml[] PROGMEM = R"HTML(<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DIGITAL DEAD DROP</title><style>
*{box-sizing:border-box}
body{background:#000;color:#e8fff8;font-family:monospace;margin:0 auto;max-width:560px;padding:14px}
h1{color:#0ff;font-size:20px;margin:4px 0}
h2{color:#0ff;font-size:15px;margin:18px 0 8px}
p.hint{color:#7fd8c8;font-size:12px;line-height:1.55;margin:4px 0 10px}
.pill{display:inline-block;border:1px solid #0f0;color:#0f0;border-radius:20px;padding:4px 10px;font-size:12px;margin:6px 0}
.pill.off{border-color:#f33;color:#f66}
#msg{display:none;border:1px solid #0f0;color:#0f0;border-radius:8px;padding:10px;margin:10px 0;font-size:13px}
#msg.err{border-color:#f33;color:#f88}
#msg.show{display:block}
.tabs{display:flex;gap:8px;margin:12px 0;flex-wrap:wrap}
.tab{flex:1 1 90px}
section{display:none}
section.active{display:block}
label{display:block;color:#7fd8c8;font-size:12px;margin:10px 0 4px}
input,textarea,select{width:100%;background:#001a1a;color:#0ff;border:1px solid #066;border-radius:8px;padding:12px;font-size:16px;font-family:inherit}
textarea{min-height:96px;resize:vertical}
input:focus,textarea:focus,select:focus{outline:2px solid #0ff}
input:disabled{opacity:.5}
button{width:100%;min-height:48px;background:#000;color:#0ff;border:1px solid #0ff;border-radius:8px;padding:12px;font-size:15px;font-family:inherit;margin:8px 0;cursor:pointer}
button:active{background:#003333}
button.primary{background:#003b3b;color:#7fffff}
button.danger{border-color:#f66;color:#f88}
button:disabled{opacity:.35}
.tab.active{background:#003b3b;color:#7fffff}
.row{display:flex;gap:8px;align-items:center}
.row button{flex:1}
.flexrow{display:flex;gap:10px;flex-wrap:wrap}
.flexrow>div{flex:1;min-width:140px}
.check{display:flex;gap:8px;align-items:center;color:#7fd8c8;font-size:13px;margin-top:18px}
.check input{width:auto}
.card{border:1px solid #0ff;border-radius:10px;padding:12px;margin:12px 0;background:#001111}
.card .card{border-color:#066}
.meta{color:#7fd8c8;font-size:12px;margin-bottom:6px}
.body{font-size:15px;line-height:1.45;word-wrap:break-word}
pre{white-space:pre-wrap;word-break:break-all;color:#0f0;font-size:11px;background:#000;border:1px solid #033;border-radius:6px;padding:8px}
.empty{border:1px dashed #066;border-radius:8px;padding:14px;color:#7fd8c8;text-align:center;font-size:13px}
#roomList{max-height:46vh;overflow:auto}
.codebox{font-size:34px;letter-spacing:8px;text-align:center;color:#0f0;border:2px solid #0f0;border-radius:10px;padding:14px;margin:10px 0}
details{margin:10px 0;color:#7fd8c8;font-size:13px}
summary{cursor:pointer;color:#0ff;padding:6px 0}
.voiceGrid{display:grid;grid-template-columns:1fr;gap:12px}
@media(min-width:680px){.voiceGrid{grid-template-columns:230px 1fr}}
.mini{width:auto;display:inline-block;padding:6px 10px;min-height:36px;font-size:12px;margin:6px 6px 0 0}
.card.activeChan{border-color:#0f0;background:#002211}
.part{display:flex;align-items:center;gap:8px;border:1px solid #066;border-radius:8px;padding:8px;margin:6px 0;background:#001111}
.part.speaking{border-color:#0f0;background:#003311}
.part .nm{flex:1;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.part input[type=range]{width:92px;padding:0}
.part .mini{margin:0}
footer{color:#557;font-size:11px;text-align:center;margin:18px 0 6px}
</style></head><body>
<h1>DIGITAL DEAD DROP</h1>
<div><span class="pill" id="pill">checking connection...</span></div>
<div id="msg" role="status"></div>

<div class="card" id="authCard">
<h2 style="margin-top:0">Account</h2>
<p class="hint" id="authState">Not logged in. Create an account for your private inbox - or just continue anonymously.</p>
<label for="u">Username (3-24 letters, numbers, _ or -)</label>
<input id="u" placeholder="e.g. alice" autocomplete="username">
<label for="pw">Password (at least 6 characters)</label>
<input id="pw" type="password" placeholder="Password" autocomplete="current-password">
<div class="row"><button id="btnLoginU">Log in</button><button id="btnRegU">Create account</button></div>
<label class="check"><input type="checkbox" id="rememberMe"> Remember this device (30 days, survive reboots)</label>
<button id="btnLogoutU" style="display:none">Log out</button>
<details><summary>Optional: register X25519 key</summary>
<p class="hint">Only needed to publish your fingerprint. Inbox, sending and room work without it.</p>
<label for="p">X25519 public key (64 hex characters)</label>
<input id="p" placeholder="Paste key in hex"></details>
</div>

<nav class="tabs">
<button class="tab active" data-t="inbox">Inbox</button>
<button class="tab" data-t="send">Send &amp; Pickup</button>
<button class="tab" data-t="room">Public Room</button>
<button class="tab" data-t="voice">Voice</button>
<button class="tab" data-t="privacy">Privacy</button>
<button class="tab" data-t="logs">Logs</button>
<button class="tab" data-t="wiki">Wiki</button>
<button class="tab" data-t="network">Network</button>
<button class="tab" data-t="qr">QR Studio</button>
<button class="tab" data-t="admin">Admin</button>
</nav>

<section id="inbox" class="active">
<p class="hint">Encrypted messages sent to you appear here. Your inbox is private: only you (logged in) can open it.</p>
<button class="primary" id="btnInbox">Open my inbox</button>
<div id="inboxList"><div class="empty">Tap &quot;Open my inbox&quot; after logging in.</div></div>
<h2>Private chat</h2>
<p class="hint">1:1 conversation: messages land only in the recipient inbox (reading needs their login). Your sent copies stay in this browser.</p>
<label for="chatTo">Recipient username</label>
<input id="chatTo" placeholder="e.g. bob">
<div id="chatList"><div class="empty">Type a username to open the conversation.</div></div>
<label for="chatMsg">Private message</label>
<input id="chatMsg" maxlength="1000" placeholder="Write privately...">
<button id="btnChatSend">Send private message</button>
</section>

<section id="send">
<h2>Send with a security code</h2>
<p class="hint">Store a message, a .ddrop code or a file on this device and get a 6-digit code. Anyone with the code can pick it up - share the code on a separate, safe channel. No account needed (anonymous sending).</p>
<label for="kind">What are you sending?</label>
<select id="kind">
<option value="message">Message (text)</option>
<option value="code">Code (.ddrop text)</option>
<option value="file">File (choose below, max 48 KB)</option>
</select>
<label for="payload">Message / code text</label>
<textarea id="payload" placeholder="Type a message or paste a .ddrop code..."></textarea>
<label for="file">Or choose a file</label>
<input id="file" type="file">
<div class="flexrow">
<div><label for="ttl">Code valid for</label>
<select id="ttl"><option value="10">10 minutes</option><option value="60">1 hour</option><option value="1440" selected>24 hours</option><option value="10080">7 days</option></select></div>
<div><label for="release">Release at (not before)</label>
<select id="release"><option value="0" selected>Now</option><option value="10">In 10 minutes</option><option value="60">In 1 hour</option><option value="1440">In 24 hours</option></select></div>
<div><label class="check"><input type="checkbox" id="onetime" checked> One-time code (invalid after pickup)</label></div>
</div>
<button class="primary" id="btnDeposit">Create security code</button>
<div id="dropResult"></div>
<h2>Pick up with a code</h2>
<label for="code">6-digit security code</label>
<input id="code" inputmode="numeric" maxlength="6" placeholder="e.g. 482913">
<button class="primary" id="btnFetch">Fetch</button>
<div id="fetchResult"></div>
<h2>Files on the Cardputer SD card</h2>
<p class="hint">Photos, text, WAV, MP4 and PDFs stored on the device. Tap a file to download it (login required; MP4 plays in your browser, not on the Cardputer).</p>
<button id="btnSdList">List SD files</button>
<div id="sdList"></div>
</section>

<section id="room">
<p class="hint">Open chat for everyone in this WLAN. Not encrypted - anyone here can read it. You can post anonymously.</p>
<div id="roomList"><div class="empty">Loading room...</div></div>
<label for="m">Message</label>
<input id="m" placeholder="Write a message..." maxlength="1000">
<button class="primary" id="btnPost">Post message</button>
<div class="row"><button id="btnRoom">Refresh</button>
<label class="check"><input type="checkbox" id="auto" checked> Auto-refresh (5s)</label></div>
</section>

<section id="voice">
<p class="hint">Private voice channels. Audio goes directly between the devices (encrypted by WebRTC) - this Cardputer only manages channels and connections.</p>
<div id="voiceWarn" class="empty" style="display:none">Microphone is blocked by the browser: this page needs a secure context. In Chrome open <b>chrome://flags/#unsafely-treat-insecure-origin-as-secure</b>, add <b>http://192.168.4.1</b>, relaunch, then reload this page.</div>
<div class="voiceGrid">
<div>
<h2>Channels</h2>
<div id="chanList"><div class="empty">Loading channels...</div></div>
<label for="cname">New channel name</label>
<input id="cname" placeholder="e.g. Gaming" maxlength="32">
<div class="flexrow">
<div><label for="cttl">Expires</label>
<select id="cttl"><option value="0" selected>Never</option><option value="60">1 hour</option><option value="1440">24 hours</option></select></div>
<div><label class="check"><input type="checkbox" id="prot"> Protect with invite code</label></div>
</div>
<button class="primary" id="btnCreateChan">Create channel</button>
<label for="joinCode">Join with invite code</label>
<input id="joinCode" inputmode="numeric" maxlength="6" placeholder="6-digit code">
<button id="btnJoinCode">Join by code</button>
</div>
<div>
<h2 id="voiceChanName">Not in a channel</h2>
<div id="partList"><div class="empty">Join a channel to talk.</div></div>
<div class="row"><button id="btnMic">Mic: ON</button><button id="btnSpk">Speakers: ON</button></div>
<div class="row"><button id="btnPTTMode">Push-to-talk: OFF</button><button id="btnPTTHold">HOLD TO TALK</button></div>
<label class="check"><input type="checkbox" id="devListen"> Also send my audio to the Cardputer speaker (admin device can hear me - I see "cardputer" in the list)</label>
<button id="btnLeave" class="danger" disabled>Leave voice</button>
<div id="remoteAudios" style="display:none"></div>
</div>
</div>
</section>

<section id="privacy">
<h2>Metadata Stripper</h2>
<p class="hint">Upload a file: it is scanned for GPS / camera / software / comment metadata. The original stays in <b>/privacy</b> on the SD card; the cleaned copy is saved separately.</p>
<label for="privFile">File (JPG, PNG, PDF, MP3, MP4, DOCX)</label>
<input id="privFile" type="file">
<label class="check"><input type="checkbox" id="privAuto"> Strip automatically after scan (all categories)</label>
<button class="primary" id="btnPrivUpload">Upload + scan</button>
<div id="privFindings"><div class="empty">No scan yet.</div></div>
<div id="privStripBox" style="display:none">
<h2>Remove metadata</h2>
<label class="check"><input type="checkbox" id="privGps" checked> GPS location data</label>
<label class="check"><input type="checkbox" id="privCamera" checked> Camera / author info</label>
<label class="check"><input type="checkbox" id="privSoftware" checked> Software / producer</label>
<label class="check"><input type="checkbox" id="privComment" checked> Comments</label>
<label class="check"><input type="checkbox" id="privOther" checked> Other (XMP, ICC, dates)</label>
<button class="primary" id="btnPrivStrip">Strip selected metadata</button>
</div>
<div id="privResult"></div>
</section>

<section id="logs">
<h2>Event Logs</h2>
<p class="hint" id="logBackend">Central event log for the whole system (no passwords, keys or message contents are logged).</p>
<div class="flexrow">
<div><label for="logMod">Module</label>
<select id="logMod"><option value="">All modules</option><option>system</option><option>security</option><option>privacy</option><option>dead_drop</option><option>file_transfer</option><option>voice</option><option>knowledge_base</option></select></div>
<div><label for="logSev">Severity</label>
<select id="logSev"><option value="">All severities</option><option>INFO</option><option>SUCCESS</option><option>WARNING</option><option>ERROR</option><option>CRITICAL</option></select></div>
<div><label for="logRange">Time range</label>
<select id="logRange"><option value="0">All time</option><option value="3600">Last hour</option><option value="86400">Last day</option></select></div>
</div>
<label for="logQ">Search</label>
<input id="logQ" placeholder="Search logs...">
<label for="logType">Event type (optional)</label>
<input id="logType" placeholder="e.g. DROP_FETCHED">
<div class="row"><button id="btnLogRefresh">Refresh</button>
<label class="check"><input type="checkbox" id="logLive" checked> Live (3s)</label></div>
<div id="logList"><div class="empty">Loading logs...</div></div>
<pre id="logDetail" style="display:none"></pre>
<h2>Export / retention (admin)</h2>
<div class="flexrow">
<div><label for="logRet">Retention (MB, 0 = unlimited)</label>
<select id="logRet"><option>0</option><option>1</option><option selected>2</option><option>4</option><option>8</option><option>16</option></select></div>
<div><label class="check"><input type="checkbox" id="logAnon" checked> Anonymize filenames in logs</label></div>
</div>
<button id="btnLogRet">Save retention</button>
<button id="btnLogExport">Export logs (.jsonl)</button>
<button class="danger" id="btnLogClear">Clear all logs</button>
</section>

<section id="wiki">
<h2>Pocket Wiki</h2>
<p class="hint">Offline knowledge base on this device. Search, browse collections and read articles - everything local, no internet.</p>
<div id="wikiStats" class="empty">Loading wiki stats...</div>
<label for="wikiQ">Search (title, tags, full text)</label>
<input id="wikiQ" placeholder="e.g. ESP32, Linux, recipes...">
<div id="wikiSuggest"></div>
<button class="primary" id="btnWikiSearch">Search</button>
<div id="wikiResults"></div>
<div class="flexrow">
<div><label for="wikiColSel">Collection</label><select id="wikiColSel"></select></div>
<div><label for="wikiCat">Category (optional)</label><input id="wikiCat" placeholder="filter"></div>
</div>
<button id="btnWikiBrowse">Browse collection</button>
<div id="wikiArticles"></div>
<h2>Article</h2>
<div id="wikiToc"></div>
<div id="wikiReader"><div class="empty">Open an article to read it here.</div></div>
<h2>Dashboard</h2>
<div id="wikiDash"></div>
<details><summary>Import manager (admin)</summary>
<label for="wikiNewCol">New collection name</label>
<input id="wikiNewCol" placeholder="e.g. linux">
<button id="btnWikiCol">Create collection</button>
<label for="wikiFile">Import single file (.md/.html/.txt/image) into selected collection</label>
<input id="wikiFile" type="file" accept=".md,.markdown,.html,.htm,.txt,.jpg,.jpeg,.png,.gif,.webp">
<button id="btnWikiImport">Import file</button>
<label for="wikiZipFile">ZIP archive (stored entries; converter tool creates them)</label>
<input id="wikiZipFile" type="file" accept=".zip">
<button id="btnWikiZipUpload">Upload ZIP + list entries</button>
<div id="wikiZipInfo"></div>
<button id="btnWikiZipImport" class="primary">Import ZIP into selected collection</button>
<p class="hint">Large collections: use the PC converter (tools/wiki_convert.py) - it writes a stored ZIP the device can unpack, plus the search index.</p>
</details>
</section>

<section id="network">
<h2>Network Management</h2>
<p class="hint">Persistent local network identity, accounts and devices - survives reboots and firmware updates.</p>
<div id="netStats" class="empty">Loading network status...</div>
<div class="row"><button id="btnNetRefresh">Refresh</button></div>
<h2>Registered devices (admin)</h2>
<label for="devName">Device name</label>
<input id="devName" placeholder="e.g. Pixel 8">
<label for="devType">Type</label>
<input id="devType" placeholder="smartphone / pc / cardputer">
<label for="devUser">Username (optional, admin only)</label>
<input id="devUser" placeholder="owner username">
<button id="btnDevRegister">Register device (pending approval)</button>
<div id="netDevices"></div>
<h2>Backup &amp; Restore (admin)</h2>
<label for="backupPw">Backup password (optional, empty = unencrypted)</label>
<input id="backupPw" type="password" placeholder="Backup password">
<button class="primary" id="btnNetBackup">Create backup</button>
<div id="netBackupInfo"></div>
<label for="restoreFile">Restore file (.zip/.enc from a backup)</label>
<input id="restoreFile" type="file" accept=".zip,.enc">
<label for="restorePw">Restore password (if encrypted backup)</label>
<input id="restorePw" type="password">
<label class="check"><input type="checkbox" id="restoreConfirm"> Replace current network data (a safety backup is created first)</label>
<button class="danger" id="btnNetRestore">Restore now</button>
<div id="netRestoreInfo"></div>
<p class="hint">Migration: create a backup, copy it to the new device/SD card, then restore there. Do not run two devices with the same network ID at the same time.</p>
</section>


<section id="qr">
<h2>QR Code Studio</h2>
<p class="hint">Generate QR codes for text, links, WLAN, contacts, files, dead drops and this network. Export as PNG/SVG, save on the Cardputer SD card, or show a code directly on the device display.</p>
<label for="qrType">QR type</label>
<select id="qrType">
<option value="0">Text</option><option value="1">URL</option><option value="2">WiFi</option>
<option value="3">Contact (vCard)</option><option value="4">Email</option><option value="5">Phone</option>
<option value="6">Location</option><option value="7">File (SD download link)</option>
<option value="8">Dead Drop (pickup link)</option><option value="9">Network (join this WLAN)</option>
</select>
<div id="qrFwrap0"><label for="qrF0" id="qrL0">Text</label><input id="qrF0"></div>
<div id="qrFwrap1"><label for="qrF1" id="qrL1">Field 2</label><input id="qrF1"></div>
<div id="qrFwrap2"><label for="qrF2" id="qrL2">Field 3</label><input id="qrF2"></div>
<div class="flexrow">
<div><label for="qrEcc">Error correction</label><select id="qrEcc"><option value="0">L (low)</option><option value="1" selected>M (medium)</option><option value="2">Q (quartile)</option><option value="3">H (high)</option></select></div>
<div><label for="qrSize">Size (px)</label><select id="qrSize"><option>128</option><option selected>256</option><option>384</option><option>512</option></select></div>
<div><label for="qrFg">Foreground</label><input id="qrFg" type="color" value="#000000"></div>
<div><label for="qrBg">Background</label><input id="qrBg" type="color" value="#ffffff"></div>
</div>
<button class="primary" id="btnQrGen">Generate preview</button>
<div id="qrPreview" style="text-align:center"></div>
<pre id="qrPayload" style="display:none"></pre>
<div class="row"><button id="btnQrSvg">Open SVG</button><button id="btnQrDownload">Download PNG</button></div>
<div class="row"><button id="btnQrSave">Save PNG+SVG on SD</button><button id="btnQrShow">Show on Cardputer</button></div>
<h2>Scan a QR image</h2>
<p class="hint">Uses your browser's built-in QR detector (BarcodeDetector, e.g. Chrome on Android/Windows). The Cardputer has no camera, so scanning happens here - images never leave this WLAN.</p>
<input id="qrScanFile" type="file" accept="image/*">
<div id="qrScanResult"></div>
<h2>History &amp; saved codes</h2>
<div class="row"><button id="btnQrHist">Refresh history</button><button id="btnQrSaved">Saved codes</button></div>
<div id="qrHistList"><div class="empty">Tap Refresh history.</div></div>
</section>

<section id="admin">
<p class="hint" id="adminState">Not logged in.</p>
<label for="au">Admin username</label>
<input id="au" value="admin" autocomplete="username">
<label for="apw">Admin password</label>
<input id="apw" type="password" placeholder="Admin password">
<button class="primary" id="btnLogin">Log in as admin</button>
<button id="btnLogoutA" style="display:none">Log out (admin)</button>
<button id="btnUsers" disabled>List users</button>
<button class="danger" id="btnClear" disabled>Clear public room</button>
<label for="bcmsg">Broadcast message to all registered users</label>
<input id="bcmsg" placeholder="Message for everyone" maxlength="2000">
<button id="btnBroadcast" disabled>Send broadcast</button>
<label for="adminFile">Upload file to Cardputer SD card (admin only)</label>
<input id="adminFile" type="file">
<button id="btnAdminUpload" disabled>Upload to SD</button>
<p class="hint">Allowed: jpg, png, gif, wav, txt, mp4, pdf (max 8 MB). The file appears under MEDIA FILES on the device.</p>
<div id="usersList"></div>
</section>

<details><summary>How it works</summary>
<p class="hint">1. Stay connected to the &quot;DIGITAL DEAD DROP&quot; WLAN.<br>
2. Create an account to get a private inbox, or send anonymously with a security code.<br>
3. Messages from the Cardputer arrive in the recipient inbox as encrypted codes.<br>
4. The public room is for quick local chat; private content belongs in a code with a passphrase, or a one-time security code.</p></details>
<footer>LOCAL ONLY - NO INTERNET - AES-256-GCM</footer>

<script>
const $=id=>document.getElementById(id);
let UT=localStorage.getItem('ddUserToken')||'', CU='';
let AT=sessionStorage.getItem('ddToken')||'';
function say(t,ok){let m=$('msg');m.textContent=t;m.className='show'+(ok?'':' err');}
function upt(ts){return 't+'+Math.round((ts||0)/1000)+'s';}
function card(list,metaText,bodyText){
 let c=document.createElement('div');c.className='card';
 let mt=document.createElement('div');mt.className='meta';mt.textContent=metaText;
 let bd=document.createElement('div');bd.className='body';bd.textContent=bodyText;
 c.appendChild(mt);c.appendChild(bd);list.appendChild(c);return c;}
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{
 document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('active',x===b));
 document.querySelectorAll('section').forEach(s=>s.classList.toggle('active',s.id===b.dataset.t));
 if(b.dataset.t==='voice')loadChannels();
 if(b.dataset.t==='logs')loadLogs();
 if(b.dataset.t==='wiki')loadWiki();
 if(b.dataset.t==='network')loadNet();
 if(b.dataset.t==='qr')loadQrTab();});
if(!CU)$('u').value=localStorage.getItem('ddUser')||'';
$('u').onchange=()=>localStorage.setItem('ddUser',$('u').value.trim());
async function api(path){let r=await fetch(path);let j=null;try{j=await r.json();}catch(e){}
 if(!r.ok){let er=new Error((j&&j.error)||('HTTP '+r.status));er.code=j&&j.error;er.left=j&&j.left_s;throw er;}return j;}
async function status(){
 try{let j=await api('/status');let p=$('pill');p.classList.remove('off');
  p.textContent='ONLINE - '+j.clients+' client(s) - room: '+(j.room_messages||0)+' msg';}
 catch(e){let p=$('pill');p.classList.add('off');p.textContent='OFFLINE - reconnect to DIGITAL DEAD DROP WLAN';}}
function authUI(){
 $('authState').textContent=CU?('Logged in as '+CU+'. Your inbox is private.'):'Not logged in. Create an account for your private inbox - or just continue anonymously.';
 $('btnLogoutU').style.display=CU?'block':'none';
 $('btnLoginU').disabled=!!CU;$('btnRegU').disabled=!!CU;$('u').disabled=!!CU;}
function authOK(j){CU=j.user;UT=j.token;localStorage.setItem('ddUserToken',UT);localStorage.setItem('ddUser',CU);$('u').value=CU;authUI();}
$('btnLoginU').onclick=async()=>{
 let u=$('u').value.trim(),pw=$('pw').value;
 if(!u||!pw)return say('Enter username and password.',false);
 try{let j=await api('/api/auth/login?user='+encodeURIComponent(u)+'&pass='+encodeURIComponent(pw)+'&remember='+($('rememberMe').checked?'1':'0'));
  if(j.remember_token)localStorage.setItem('ddRememberToken',j.remember_token);
  authOK(j);$('pw').value='';say('Welcome back, '+CU+'.');}
 catch(e){say('Login failed: '+e.message+'. Wrong password or no account yet?',false);}};
$('btnRegU').onclick=async()=>{
 let u=$('u').value.trim(),pw=$('pw').value,p=$('p').value.trim();
 if(u.length<3)return say('Username needs at least 3 characters.',false);
 if(pw.length<6)return say('Password needs at least 6 characters.',false);
 let path='/api/auth/register?user='+encodeURIComponent(u)+'&pass='+encodeURIComponent(pw);
 if(p)path+='&pubkey='+encodeURIComponent(p);
 try{let j=await api(path);authOK(j);$('pw').value='';
  say('Account created. You are logged in as '+CU+'.');}
 catch(e){say('Registration failed: '+e.message,false);}};
$('btnLogoutU').onclick=async()=>{
 try{await api('/api/auth/logout?token='+encodeURIComponent(UT));}catch(e){}
 UT='';CU='';localStorage.removeItem('ddUserToken');authUI();say('Logged out.');};
if(!UT){let rt=localStorage.getItem('ddRememberToken');if(rt)UT=rt;}
(async()=>{if(UT){try{let j=await api('/api/auth/me?token='+encodeURIComponent(UT));
 CU=j.user;$('u').value=CU;authUI();}catch(e){UT='';localStorage.removeItem('ddUserToken');authUI();}}})();
$('btnInbox').onclick=async()=>{
 if(!CU||!UT)return say('Log in or create an account to open your inbox. (Anonymous sending works in Send & Pickup.)',false);
 let list=$('inboxList');list.innerHTML='';
 try{let j=await api('/api/inbox?name='+encodeURIComponent(CU)+'&token='+encodeURIComponent(UT));
  if(!j.inbox.length){list.innerHTML='<div class="empty">Inbox is empty. Codes sent to '+CU+' will appear here.</div>';return;}
  j.inbox.forEach(e=>{
   let c=document.createElement('div');c.className='card';
   let mt=document.createElement('div');mt.className='meta';
   mt.textContent='from '+e.from+' - '+upt(e.ts);
   let det=document.createElement('details');let sum=document.createElement('summary');
   sum.textContent='Encrypted code ('+e.data.length+' chars)';
   let pre=document.createElement('pre');pre.textContent=e.data;
   let btn=document.createElement('button');btn.textContent='Copy code';
   btn.onclick=async()=>{try{await navigator.clipboard.writeText(e.data);say('Code copied.');}
    catch(err){say('Copy failed - open the code and long-press to copy.',false);}};
   det.appendChild(sum);det.appendChild(pre);c.appendChild(mt);c.appendChild(det);c.appendChild(btn);
   list.appendChild(c);});
  say(j.inbox.length+' entr'+(j.inbox.length===1?'y':'ies')+' in inbox.');}
 catch(e){list.innerHTML='<div class="empty">Could not load inbox.</div>';say('Inbox failed: '+e.message,false);}};
function fileB64(file){return file.arrayBuffer().then(buf=>{
 let bytes=new Uint8Array(buf),s='',CH=0x8000;
 for(let i=0;i<bytes.length;i+=CH)s+=String.fromCharCode.apply(null,bytes.subarray(i,i+CH));
 return btoa(s);});}
function copyBtn(text,label){let b=document.createElement('button');b.textContent=label||'Copy';
 b.onclick=async()=>{try{await navigator.clipboard.writeText(text);say('Copied.');}
  catch(e){say('Copy failed - long-press the text to copy.',false);}};return b;}
$('btnDeposit').onclick=async()=>{
 let kind=$('kind').value,data=$('payload').value,name='';
 const f=$('file').files[0];
 let j=null;
 try{
  if(f&&f.size>49152){j=await depositChunked(f);}
  else{
   if(f){kind='file';name=f.name;data=await fileB64(f);}
   else if(!data.trim())return say('Type a message/code or choose a file.',false);
   let from=CU||$('u').value.trim()||'anonymous';
   let path='/api/drop/deposit?data='+encodeURIComponent(data)+'&kind='+encodeURIComponent(kind)+
    '&name='+encodeURIComponent(name)+'&from='+encodeURIComponent(from)+
    '&ttl_min='+encodeURIComponent($('ttl').value)+'&release_min='+encodeURIComponent($('release').value)+'&onetime='+($('onetime').checked?'1':'0')+
    '&token='+encodeURIComponent(UT);
   j=await api(path);}
  let box=$('dropResult');box.innerHTML='';
  let cd=document.createElement('div');cd.className='card';
  let mt=document.createElement('div');mt.className='meta';
  mt.textContent='Your security code'+(j.onetime?' (one-time)':'')+' - valid '+j.expires_in_min+' min after release'+(j.release_min>0?' - releases in '+j.release_min+' min':'')+'. Share it safely!';
  let big=document.createElement('div');big.className='codebox';big.textContent=j.code;
  cd.appendChild(mt);cd.appendChild(big);cd.appendChild(copyBtn(j.code,'Copy code'));box.appendChild(cd);
  say('Stored. Give the code to the recipient.');}
 catch(e){say('Deposit failed: '+e.message,false);}};
$('btnFetch').onclick=async()=>{
 let code=$('code').value.trim();
 if(!/^\d{6}$/.test(code))return say('Enter the 6-digit code.',false);
 let box=$('fetchResult');box.innerHTML='';
 try{let j=await api('/api/drop/fetch?code='+encodeURIComponent(code));
  let c=document.createElement('div');c.className='card';
  let left=j.left_s>=3600?Math.round(j.left_s/3600)+'h':Math.round(j.left_s/60)+' min';
  let mt=document.createElement('div');mt.className='meta';
  mt.textContent='from '+j.from+' - '+j.kind+(j.name?' - '+j.name:'')+' - expires in '+left+(j.onetime?' - one-time: code now invalid':'');
  c.appendChild(mt);
  if(j.download_url){
   let bd=document.createElement('div');bd.className='body';
   bd.textContent='Large file: '+(j.name||'download')+' ('+Math.round((j.size||0)/1024)+' KB, stored on Cardputer SD)';
   let btn=document.createElement('button');btn.textContent='Download file';btn.className='primary';
   btn.onclick=()=>{window.open(j.download_url,'_blank');};
   c.appendChild(bd);c.appendChild(btn);
  }else if(j.kind==='file'&&j.data){
   let bd=document.createElement('div');bd.className='body';
   bd.textContent='File: '+(j.name||'download')+' ('+Math.round(j.data.length*3/4)+' bytes)';
   let btn=document.createElement('button');btn.textContent='Download file';btn.className='primary';
   btn.onclick=()=>{try{let bin=atob(j.data);let arr=new Uint8Array(bin.length);
     for(let i=0;i<bin.length;i++)arr[i]=bin.charCodeAt(i);
     let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([arr]));
     a.download=j.name||'file.bin';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);}
    catch(e){say('Download failed: '+e.message,false);}};
   c.appendChild(bd);c.appendChild(btn);
  }else{
   let pre=document.createElement('pre');pre.textContent=j.data;c.appendChild(pre);
   c.appendChild(copyBtn(j.data,'Copy content'));}
  box.appendChild(c);say('Fetched from '+(j.from||'sender')+'.');}
 catch(e){box.innerHTML='<div class="empty">No drop for this code (wrong, expired or not released yet).</div>';
  if(e.code==='not_released')say('Not released yet. Wait about '+Math.max(1,Math.round((e.left||0)/60))+' minute(s), then try again.',false);
  else say('Fetch failed: '+e.message,false);}};
async function readRoom(quiet){
 let list=$('roomList');
 try{let j=await api('/api/room');list.innerHTML='';
  if(!j.messages.length){list.innerHTML='<div class="empty">Room is empty. Say hello below.</div>';return;}
  j.messages.forEach(e=>{
   let c=card(list,e.from+' - '+upt(e.ts),e.data);
   if(e.from===myName()||AT){
    let db=document.createElement('button');db.textContent='Delete';db.className='mini danger';
    db.onclick=async()=>{try{await api('/api/room/delete?id='+enc(e.id)+'&token='+enc(AT)+'&name='+enc(myName()));readRoom(true);}catch(err){say('Delete failed: '+err.message,false);}};
    c.appendChild(db);}});
  list.scrollTop=list.scrollHeight;}
 catch(e){if(!quiet){list.innerHTML='<div class="empty">Could not load room.</div>';say('Room failed: '+e.message,false);}}}
$('btnPost').onclick=async()=>{
 let m=$('m').value.trim();if(!m)return say('Write a message first.',false);
 let u=CU||$('u').value.trim()||'guest';
 try{await api('/api/room/post?name='+encodeURIComponent(u)+'&data='+encodeURIComponent(m));
  $('m').value='';say('Posted to public room.');readRoom(true);$('m').focus();}
 catch(e){say('Post failed: '+e.message,false);}};
$('m').addEventListener('keydown',e=>{if(e.key==='Enter')$('btnPost').click();});
$('btnRoom').onclick=()=>readRoom(false);
setInterval(()=>{if($('auto').checked&&!document.hidden)readRoom(true);},5000);
function adminUI(){
 $('adminState').textContent=AT?'Logged in as admin (token valid 30 min).':'Not logged in.';
 $('btnUsers').disabled=!AT;$('btnClear').disabled=!AT;$('btnBroadcast').disabled=!AT;$('btnAdminUpload').disabled=!AT;
 $('btnLogoutA').style.display=AT?'block':'none';}
$('btnLogin').onclick=async()=>{
 try{let j=await api('/api/admin/login?user='+encodeURIComponent($('au').value.trim())+'&pass='+encodeURIComponent($('apw').value));
  AT=j.token||'';sessionStorage.setItem('ddToken',AT);adminUI();say('Admin login OK.');}
 catch(e){AT='';sessionStorage.removeItem('ddToken');adminUI();say('Admin login failed: '+e.message,false);}};
$('btnLogoutA').onclick=()=>{AT='';sessionStorage.removeItem('ddToken');adminUI();say('Logged out (admin).');};
$('btnUsers').onclick=async()=>{
 let list=$('usersList');list.innerHTML='';
 try{let j=await api('/api/admin/users?token='+encodeURIComponent(AT));
  if(!j.users.length){list.innerHTML='<div class="empty">No registered users yet.</div>';return;}
  j.users.forEach(u=>card(list,u.name,'Fingerprint: '+String(u.fingerprint||'').slice(0,24)+'...'));}
 catch(e){say('List users failed: '+e.message,false);}};
$('btnClear').onclick=async()=>{
 if(!confirm('Clear all public room messages?'))return;
 try{await api('/api/admin/room/clear?token='+encodeURIComponent(AT));
  say('Public room cleared.');readRoom(true);}
 catch(e){say('Clear failed: '+e.message,false);}};
// ---------------- voice (WebRTC mesh; Cardputer = signaling only) ----------------
let voice={cid:null,cname:'',owner:'',stream:null,peers:{},an:{},mic:true,spk:true,ptt:false,pttHeld:false,actx:null,timers:[]};
function enc(s){return encodeURIComponent(s);}
function myName(){return CU||$('u').value.trim()||'guest';}
function safeId(u){return String(u).replace(/[^A-Za-z0-9_-]/g,'_');}
if(!navigator.mediaDevices)$('voiceWarn').style.display='block';
async function loadChannels(){
 let list=$('chanList');
 try{let j=await api('/api/voice/channels?token='+enc(UT)+'&name='+enc(myName()));
  list.innerHTML='';
  if(!j.channels.length){list.innerHTML='<div class="empty">No channels visible. Create one below.</div>';return;}
  j.channels.forEach(ch=>{
   let c=document.createElement('div');c.className='card'+(voice.cid===ch.id?' activeChan':'');
   let mt=document.createElement('div');mt.className='meta';
   mt.textContent=ch.name+(ch.protected?' [code]':'')+' - '+(ch.present||0)+' online - owner: '+ch.owner;
   c.appendChild(mt);
   let jb=document.createElement('button');jb.textContent='Join';jb.className='mini';
   jb.onclick=()=>joinChan(ch.id,ch.name,ch.owner,false);
   c.appendChild(jb);
   if(ch.owner===myName()||AT){
    let rb=document.createElement('button');rb.textContent='Rename';rb.className='mini';
    rb.onclick=async()=>{let n=prompt('New channel name:',ch.name);if(!n)return;
     try{await api('/api/voice/rename?cid='+enc(ch.id)+'&cname='+enc(n)+'&token='+enc(UT)+'&name='+enc(myName()));loadChannels();}catch(e){say('Rename failed: '+e.message,false);}};
    let ib=document.createElement('button');ib.textContent='New invite code';ib.className='mini';
    ib.onclick=async()=>{try{let j2=await api('/api/voice/invite/new?cid='+enc(ch.id)+'&token='+enc(UT)+'&name='+enc(myName()));say('New invite code for '+ch.name+': '+j2.invite_code);}catch(e){say('Invite failed: '+e.message,false);}};
    let db=document.createElement('button');db.textContent='Delete';db.className='mini danger';
    db.onclick=async()=>{if(!confirm('Delete channel '+ch.name+'?'))return;
     try{await api('/api/voice/delete?cid='+enc(ch.id)+'&token='+enc(UT)+'&name='+enc(myName()));
      if(voice.cid===ch.id)leaveVoice(true);loadChannels();say('Channel deleted.');}catch(e){say('Delete failed: '+e.message,false);}};
    c.appendChild(rb);c.appendChild(ib);c.appendChild(db);}
   list.appendChild(c);});
 }catch(e){list.innerHTML='<div class="empty">Could not load channels.</div>';}}
function addAnalyser(key,stream){
 try{let src=voice.actx.createMediaStreamSource(stream);let an=voice.actx.createAnalyser();
  an.fftSize=512;src.connect(an);voice.an[key]={an,data:new Uint8Array(an.fftSize)};}catch(e){}}
function setMicTrack(){
 if(!voice.stream)return;
 let on=voice.ptt?voice.pttHeld:voice.mic;
 voice.stream.getAudioTracks().forEach(t=>t.enabled=on);}
function micUI(){$('btnMic').textContent='Mic: '+(voice.mic?'ON':'OFF');}
async function ensureMic(){
 if(voice.stream)return;
 if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){
  $('voiceWarn').style.display='block';
  throw new Error('microphone blocked by browser (secure context needed - see hint above)');}
 voice.stream=await navigator.mediaDevices.getUserMedia({audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true}});
 if(!voice.actx)voice.actx=new (window.AudioContext||window.webkitAudioContext)();
 addAnalyser(myName(),voice.stream);
 setMicTrack();}
async function heartbeat(){
 if(!voice.cid)return;
 try{let j=await api('/api/voice/heartbeat?cid='+enc(voice.cid)+'&token='+enc(UT)+'&name='+enc(myName()));
  renderParticipants(j.participants||[]);}catch(e){}}
function renderParticipants(list){
 let box=$('partList');box.innerHTML='';
 if(!list.length){box.innerHTML='<div class="empty">No one here yet. Share the channel name or invite code.</div>';return;}
 const me=myName();
 Object.keys(voice.peers).forEach(u=>{if(!list.includes(u))closePeer(u);});
 list.forEach(u=>{
  let row=document.createElement('div');row.className='part';row.id='prow-'+safeId(u);
  let nm=document.createElement('div');nm.className='nm';nm.textContent=u+(u===me?' (you)':'');
  row.appendChild(nm);
  if(u!==me){
   let vol=document.createElement('input');vol.type='range';vol.min=0;vol.max=100;vol.value=100;vol.title='Volume';
   vol.oninput=()=>{let p=voice.peers[u];if(p&&p.audio)p.audio.volume=vol.value/100;};
   row.appendChild(vol);
   if(voice.owner===me||AT){
    let kb=document.createElement('button');kb.textContent='Kick';kb.className='mini danger';
    kb.onclick=async()=>{try{await api('/api/voice/kick?cid='+enc(voice.cid)+'&target='+enc(u)+'&token='+enc(UT)+'&name='+enc(me));heartbeat();}catch(e){say('Kick failed: '+e.message,false);}};
    row.appendChild(kb);}
   if(!voice.peers[u]&&me<u)initiate(u);
  }
  box.appendChild(row);});}
function closePeer(u){
 let p=voice.peers[u];if(!p)return;
 try{p.pc.close();}catch(e){}
 if(p.audio){p.audio.srcObject=null;p.audio.remove();}
 delete voice.peers[u];delete voice.an[u];
 let r=$('prow-'+safeId(u));if(r)r.classList.remove('speaking');}
function getPeer(u){
 if(voice.peers[u])return voice.peers[u].pc;
 let pc=new RTCPeerConnection({iceServers:[]});
 let rec={pc,pending:[],audio:null};voice.peers[u]=rec;
 pc.onicecandidate=e=>{if(e.candidate)sendSig(u,'ice',JSON.stringify(e.candidate));};
 pc.ontrack=e=>{let a=document.createElement('audio');a.autoplay=true;a.srcObject=e.streams[0];a.muted=!voice.spk;
  $('remoteAudios').appendChild(a);rec.audio=a;addAnalyser(u,e.streams[0]);};
 pc.onconnectionstatechange=()=>{if(pc.connectionState==='failed'||pc.connectionState==='closed')setTimeout(()=>closePeer(u),1200);};
 return pc;}
async function initiate(u){
 let pc=getPeer(u);if(pc.signalingState!=='stable')return;
 try{let offer=await pc.createOffer({offerToReceiveAudio:true});await pc.setLocalDescription(offer);
  sendSig(u,'offer',JSON.stringify(pc.localDescription));}catch(e){}}
async function sendSig(to,type,objStr){
 try{await api('/api/voice/signal?cid='+enc(voice.cid)+'&to='+enc(to)+'&type='+type+'&data='+enc(objStr)+'&token='+enc(UT)+'&name='+enc(myName()));}catch(e){}}
async function flushIce(u){let p=voice.peers[u];if(!p)return;
 for(let c of p.pending){try{await p.pc.addIceCandidate(c);}catch(e){}}p.pending=[];}
async function pollSignals(){
 if(!voice.cid)return;
 try{let j=await api('/api/voice/signal/poll?cid='+enc(voice.cid)+'&token='+enc(UT)+'&name='+enc(myName()));
  for(let m of (j.messages||[])){
   if(m.type==='kicked'){say('You were removed from this channel.');leaveVoice(false);return;}
   let data;try{data=JSON.parse(m.data);}catch(e){continue;}
   let pc=getPeer(m.from);
   if(m.type==='offer'){
    if(pc.signalingState==='have-local-offer')continue;
    await pc.setRemoteDescription(data);await flushIce(m.from);
    let ans=await pc.createAnswer();await pc.setLocalDescription(ans);
    sendSig(m.from,'answer',JSON.stringify(pc.localDescription));
   }else if(m.type==='answer'){
    if(pc.signalingState==='have-local-offer'){await pc.setRemoteDescription(data);await flushIce(m.from);}
   }else if(m.type==='ice'){
    if(pc.remoteDescription)pc.addIceCandidate(data).catch(()=>{});
    else voice.peers[m.from].pending.push(data);
   }
  }}catch(e){}}
function speakingLoop(){
 Object.entries(voice.an).forEach(([u,v])=>{
  v.an.getByteTimeDomainData(v.data);let s=0;
  for(let i=0;i<v.data.length;i+=8){let d=v.data[i]-128;s+=d*d;}
  let rms=Math.sqrt(s/(v.data.length/8));
  let el=$('prow-'+safeId(u));if(el)el.classList.toggle('speaking',rms>6);});}
async function joinChan(cid,name,owner,already){
 if(voice.cid)await leaveVoice(true);
 try{
  await ensureMic();
  if(!already)await api('/api/voice/join?cid='+enc(cid)+'&name='+enc(myName())+'&token='+enc(UT));
  voice.cid=cid;voice.cname=name;voice.owner=owner||'';
  $('voiceChanName').textContent=name;
  $('btnLeave').disabled=false;
  say('Joined '+name+'. Talk now - participants connect automatically.');
  loadChannels();heartbeat();pollSignals();
  voice.timers.push(setInterval(heartbeat,5000));
  voice.timers.push(setInterval(pollSignals,1000));
  voice.timers.push(setInterval(speakingLoop,200));
  relSeq=0;relNextT=0;
  if($('devListen').checked)startDevCapture();
 }catch(e){say('Join failed: '+e.message,false);}}
async function leaveVoice(skipServer){
 stopDevCapture();
 voice.timers.forEach(clearInterval);voice.timers=[];
 Object.keys(voice.peers).forEach(closePeer);
 if(voice.stream){voice.stream.getTracks().forEach(t=>t.stop());voice.stream=null;}
 voice.an={};
 if(voice.cid&&!skipServer){try{await api('/api/voice/leave?cid='+enc(voice.cid)+'&token='+enc(UT)+'&name='+enc(myName()));}catch(e){}}
 voice.cid=null;voice.cname='';voice.owner='';
 $('voiceChanName').textContent='Not in a channel';
 $('partList').innerHTML='<div class="empty">Join a channel to talk.</div>';
 $('btnLeave').disabled=true;loadChannels();}
$('btnCreateChan').onclick=async()=>{
 let n=$('cname').value.trim();if(!n)return say('Enter a channel name.',false);
 try{let j=await api('/api/voice/create?cname='+enc(n)+'&protect='+($('prot').checked?'1':'0')+'&ttl_min='+enc($('cttl').value)+'&token='+enc(UT)+'&name='+enc(myName()));
  say('Channel created.'+(j.invite_code?' Invite code: '+j.invite_code:''));
  $('cname').value='';await loadChannels();joinChan(j.id,n,myName(),true);}
 catch(e){say('Create failed: '+e.message,false);}};
$('btnJoinCode').onclick=async()=>{
 let code=$('joinCode').value.trim();
 if(!/^\d{6}$/.test(code))return say('Enter the 6-digit invite code.',false);
 try{await ensureMic();
  let j=await api('/api/voice/join?code='+enc(code)+'&name='+enc(myName())+'&token='+enc(UT));
  joinChan(j.cid,j.name,'',true);}
 catch(e){say('Join by code failed: '+e.message,false);}};
$('btnMic').onclick=()=>{voice.mic=!voice.mic;micUI();setMicTrack();};
$('btnSpk').onclick=()=>{voice.spk=!voice.spk;$('btnSpk').textContent='Speakers: '+(voice.spk?'ON':'OFF');
 Object.values(voice.peers).forEach(p=>{if(p.audio)p.audio.muted=!voice.spk;});};
$('btnPTTMode').onclick=()=>{voice.ptt=!voice.ptt;$('btnPTTMode').textContent='Push-to-talk: '+(voice.ptt?'ON (hold button)':'OFF');setMicTrack();};
(()=>{let hold=$('btnPTTHold');
 hold.addEventListener('pointerdown',e=>{e.preventDefault();if(!voice.ptt)return;voice.pttHeld=true;setMicTrack();hold.classList.add('primary');});
 let up=()=>{voice.pttHeld=false;setMicTrack();hold.classList.remove('primary');};
 hold.addEventListener('pointerup',up);hold.addEventListener('pointerleave',up);hold.addEventListener('pointercancel',up);})();
$('btnLeave').onclick=()=>leaveVoice(false);
window.addEventListener('pagehide',()=>{if(voice.cid){try{fetch('/api/voice/leave?cid='+enc(voice.cid)+'&token='+enc(UT)+'&name='+enc(myName()),{keepalive:true});}catch(e){}}});
micUI();
// Opt-in: send 16 kHz PCM frames to the Cardputer speaker (visible admin listen).
let devCap=null;
function startDevCapture(){
 if(devCap||!voice.stream||!voice.actx)return;
 let src=voice.actx.createMediaStreamSource(voice.stream);
 let proc=voice.actx.createScriptProcessor(4096,1,1);
 let gain=voice.actx.createGain();gain.gain.value=0;
 src.connect(proc);proc.connect(gain);gain.connect(voice.actx.destination);
 let buf=[],ratio=voice.actx.sampleRate/16000;
 proc.onaudioprocess=e=>{
  if(!$('devListen').checked)return;
  let inp=e.inputBuffer.getChannelData(0);
  for(let pos=0;pos<inp.length;pos+=ratio)buf.push(inp[Math.floor(pos)]);
  while(buf.length>=1600){
   let slice=buf.splice(0,1600),bytes=new Uint8Array(slice.length*2);
   for(let i=0;i<slice.length;i++){let v=Math.max(-1,Math.min(1,slice[i]));let s=v<0?v*0x8000:v*0x7FFF;bytes[i*2]=s&255;bytes[i*2+1]=(s>>8)&255;}
   let bin='',CH=0x8000;
   for(let i=0;i<bytes.length;i+=CH)bin+=String.fromCharCode.apply(null,bytes.subarray(i,i+CH));
   fetch('/api/voice/frame?cid='+enc(voice.cid)+'&token='+enc(UT)+'&name='+enc(myName()),{method:'POST',body:btoa(bin)}).catch(()=>{});
  }};
 devCap={src,proc,gain};
}
function stopDevCapture(){
 if(!devCap)return;
 try{devCap.proc.disconnect();devCap.src.disconnect();devCap.gain.disconnect();}catch(e){}
 devCap=null;}
$('devListen').onchange=()=>{
 if($('devListen').checked){if(voice.cid)startDevCapture();say('Cardputer speaker send ON - the device can hear you.');}
 else{stopDevCapture();say('Cardputer speaker send OFF.');}};
// Chunked large upload (>48 KB): 32 KB slices, assembled server-side by code.
async function depositChunked(file){
 let upload='u'+Date.now()+Math.floor(Math.random()*1000000);
 let parts=Math.ceil(file.size/32768),last=null;
 for(let i=0;i<parts;i++){
  let blob=file.slice(i*32768,(i+1)*32768);
  let buf=new Uint8Array(await blob.arrayBuffer()),s='',CH=0x8000;
  for(let k=0;k<buf.length;k+=CH)s+=String.fromCharCode.apply(null,buf.subarray(k,k+CH));
  let path='/api/drop/deposit?data='+enc(btoa(s))+'&kind=file&name='+enc(file.name)+
   '&from='+enc(CU||$('u').value.trim()||'anonymous')+
   '&ttl_min='+enc($('ttl').value)+'&release_min='+enc($('release').value)+
   '&onetime='+($('onetime').checked?'1':'0')+'&token='+enc(UT)+
   '&part='+i+'&parts='+parts+'&upload='+upload;
  last=await api(path);
  say('Uploading chunk '+(i+1)+'/'+parts+'...');
  if(last.complete)break;
 }
 return last;}
// Play "cardputer" relay frames (device microphone talk-back).
let relSeq=0,relActx=null,relNextT=0;
async function pollRelayFrames(){
 if(!voice.cid)return;
 try{let j=await api('/api/voice/frames?cid='+enc(voice.cid)+'&after='+relSeq+'&token='+enc(UT)+'&name='+enc(myName()));
  for(let fr of (j.frames||[])){
   relSeq=fr.seq;
   if(fr.from!=='cardputer')continue;
   if(!relActx)relActx=new (window.AudioContext||window.webkitAudioContext)();
   let bin=atob(fr.data),n=bin.length/2;
   let buf=relActx.createBuffer(1,n,16000),ch=buf.getChannelData(0);
   for(let i=0;i<n;i++){let v=(bin.charCodeAt(i*2)|(bin.charCodeAt(i*2+1)<<8));if(v>=32768)v-=65536;ch[i]=v/32768;}
   let src=relActx.createBufferSource();src.buffer=buf;src.connect(relActx.destination);
   let t=Math.max(relActx.currentTime+0.05,relNextT);src.start(t);relNextT=t+buf.duration;
  }}catch(e){}}
setInterval(pollRelayFrames,400);
// SD file list + download links (login required).
$('btnSdList').onclick=async()=>{
 let box=$('sdList');box.innerHTML='';
 try{let j=await api('/api/files/list?token='+enc(UT));
  if(!UT)throw new Error('login_required');
  if(!j.files.length){box.innerHTML='<div class="empty">No media files on SD. Insert a card with photos, txt, wav or mp4.</div>';return;}
  j.files.forEach(f=>{
   let a=document.createElement('a');a.className='card';a.style.display='block';a.style.color='#0ff';
   a.href='/api/files/download?path='+enc(f.name)+'&token='+enc(UT);a.download=f.name.split('/').pop();
   a.textContent=f.name+' ('+Math.round(f.size/1024)+' KB)';
   box.appendChild(a);});}
 catch(e){box.innerHTML='<div class="empty">Could not list SD files (login or insert SD card).</div>';say('SD list failed: '+e.message,false);}};
// Admin broadcast to all registered users.
$('btnBroadcast').onclick=async()=>{
 let m=$('bcmsg').value.trim();if(!m)return say('Write a broadcast message first.',false);
 try{let j=await api('/api/admin/broadcast?token='+enc(AT)+'&data='+enc(m));
  say('Broadcast sent to '+j.recipients+' user(s).');$('bcmsg').value='';}
 catch(e){say('Broadcast failed: '+e.message,false);}};
// Admin SD upload (streamed POST body).
$('btnAdminUpload').onclick=async()=>{
 let f=$('adminFile').files[0];
 if(!f)return say('Choose a file first.',false);
 say('Uploading '+f.name+' ('+Math.round(f.size/1024)+' KB) ...');
 try{let r=await fetch('/api/admin/upload?token='+enc(AT)+'&name='+enc(f.name),{method:'POST',body:f});
  let j=null;try{j=await r.json();}catch(e){}
  if(!r.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
  say('Uploaded to SD: '+j.name+' ('+Math.round(j.size/1024)+' KB). See MEDIA FILES on the device.');}
 catch(e){say('Upload failed: '+e.message,false);}};
// Private 1:1 chat (web). Received: server inbox. Sent: this browser only.
function chatKey(){return 'ddChat:'+(CU||$('u').value.trim()||'guest')+':'+$('chatTo').value.trim();}
async function renderChat(){
 let to=$('chatTo').value.trim(),box=$('chatList');box.innerHTML='';
 if(!to){box.innerHTML='<div class="empty">Type a username to open the conversation.</div>';return;}
 let sent=[];try{sent=JSON.parse(localStorage.getItem(chatKey())||'[]');}catch(e){}
 let items=[];
 sent.forEach(m=>items.push({dir:'out',text:m.t}));
 if(UT){try{let j=await api('/api/inbox?name='+enc(CU||$('u').value.trim())+'&token='+enc(UT));
  (j.inbox||[]).filter(e=>e.from===to).forEach(e=>items.push({dir:'in',text:e.data}));}catch(e){}}
 if(!items.length){box.innerHTML='<div class="empty">No messages with '+to+' yet. Say hello below.</div>';return;}
 items.forEach(m=>card(box,m.dir==='in'?(to+' (received)'):'You',m.text));}
$('btnChatSend').onclick=async()=>{
 let to=$('chatTo').value.trim(),m=$('chatMsg').value.trim();
 if(!to)return say('Enter recipient username.',false);
 if(!m)return say('Write a message first.',false);
 try{await api('/api/chat?to='+enc(to)+'&from='+enc(CU||$('u').value.trim()||'anonymous')+'&token='+enc(UT)+'&data='+enc(m));
  let k=chatKey(),arr=[];try{arr=JSON.parse(localStorage.getItem(k)||'[]');}catch(e){}
  arr.push({t:m});if(arr.length>100)arr=arr.slice(-100);
  localStorage.setItem(k,JSON.stringify(arr));
  $('chatMsg').value='';renderChat();}
 catch(e){say('Send failed: '+e.message,false);}};
$('chatTo').addEventListener('change',renderChat);
$('chatMsg').addEventListener('keydown',e=>{if(e.key==='Enter')$('btnChatSend').click();});
// ---------------- Privacy: metadata stripper ----------------
let privName='';
function renderFindings(list){
 let box=$('privFindings');box.innerHTML='';
 if(!list||!list.length){box.innerHTML='<div class="empty">No sensitive metadata found.</div>';$('privStripBox').style.display='none';return;}
 ['GPS','CAMERA','SOFTWARE','COMMENT','OTHER'].forEach(cat=>{
  let items=list.filter(f=>f.cat===cat);if(!items.length)return;
  let h=document.createElement('h2');h.textContent=cat+(cat==='GPS'?' - SENSITIVE':'');box.appendChild(h);
  items.forEach(f=>card(box,f.key,f.val));});
 $('privStripBox').style.display='block';}
function renderStripResult(j){
 let box=$('privResult');box.innerHTML='';
 let c=document.createElement('div');c.className='card';
 let mt=document.createElement('div');mt.className='meta';
 mt.textContent=(j.ok?'Cleaned file: ':'Strip failed: ')+j.out_name;
 c.appendChild(mt);
 let bd=document.createElement('div');bd.className='body';
 bd.textContent='Removed: '+(j.removed&&j.removed.length?j.removed.join(', '):'none')+
  '\nNot removed: '+(j.failed&&j.failed.length?j.failed.join(', '):'none')+
  '\nSHA-256 original: '+(j.sha256_orig||'')+'\nSHA-256 cleaned: '+(j.sha256_clean||'')+
  '\nSize: '+j.size_orig+' -> '+j.size_clean+' bytes';
 c.appendChild(bd);
 if(j.ok){let a=document.createElement('button');a.textContent='Download cleaned file';a.className='primary';
  a.onclick=()=>window.open('/api/files/download?path='+enc('/'+j.out_name)+'&token='+enc(AT),'_blank');c.appendChild(a);}
 box.appendChild(c);}
async function doStrip(){
 let q='/api/privacy/strip?token='+enc(AT)+'&name='+enc(privName)+
  '&gps='+($('privGps').checked?'1':'0')+'&camera='+($('privCamera').checked?'1':'0')+
  '&software='+($('privSoftware').checked?'1':'0')+'&comment='+($('privComment').checked?'1':'0')+
  '&other='+($('privOther').checked?'1':'0');
 try{let j=await api(q);renderStripResult(j);say(j.ok?'Stripping done.':'Strip not fully possible - see result.');}
 catch(e){say('Strip failed: '+e.message,false);}}
$('btnPrivUpload').onclick=async()=>{
 let f=$('privFile').files[0];
 if(!f)return say('Choose a file first.',false);
 say('Uploading + scanning '+f.name+' ...');
 try{let r=await fetch('/api/privacy/upload?token='+enc(AT)+'&name='+enc(f.name),{method:'POST',body:f});
  let j=null;try{j=await r.json();}catch(e){}
  if(!r.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
  privName=j.name;renderFindings(j.findings);
  say('Scan done: '+(j.findings?j.findings.length:0)+' metadata item(s) found.');
  if($('privAuto').checked&&j.findings&&j.findings.length)doStrip();}
 catch(e){say('Upload/scan failed: '+e.message,false);}};
$('btnPrivStrip').onclick=doStrip;
// ---------------- Logs tab ----------------
function fmtTs(s){s=s||0;let h=String(Math.floor(s/3600)).padStart(2,'0'),m=String(Math.floor(s/60)%60).padStart(2,'0'),x=String(s%60).padStart(2,'0');return 'T+'+h+':'+m+':'+x;}
async function loadLogs(){
 let list=$('logList');let token=UT||AT;
 if(!token){list.innerHTML='<div class="empty">Log in to view logs.</div>';return;}
 let path='/api/logs?token='+enc(token)+'&mod='+enc($('logMod').value)+'&sev='+enc($('logSev').value)+
  '&type='+enc($('logType').value.trim())+'&q='+enc($('logQ').value.trim())+'&limit=80';
 try{let j=await api(path);let logs=j.logs||[];
  $('logBackend').textContent='Backend: '+j.backend+' · retention '+j.retention_mb+' MB · filenames '+(j.anon?'anonymized':'plain')+' (device uptime clock)';
  $('logRet').value=String(j.retention_mb||2);
  let range=parseInt($('logRange').value)||0;
  if(range>0&&logs.length){let newest=logs[0].ts;logs=logs.filter(e=>e.ts>=newest-range);}
  list.innerHTML='';
  if(!logs.length){list.innerHTML='<div class="empty">No log entries match.</div>';return;}
  logs.forEach(e=>{
   let c=document.createElement('div');c.className='card';
   let col=e.sev==='CRITICAL'||e.sev==='ERROR'?'#f66':e.sev==='WARNING'?'#fa3':e.sev==='SUCCESS'?'#0f0':'#0ff';
   c.style.borderLeft='4px solid '+col;c.style.cursor='pointer';
   let mt=document.createElement('div');mt.className='meta';
   mt.textContent='['+fmtTs(e.ts)+'] ['+String(e.mod).toUpperCase()+'] ['+e.sev+'] '+e.type+' - '+e.status;
   let bd=document.createElement('div');bd.className='body';bd.textContent=e.msg+(e.detail?' - '+e.detail:'');
   c.appendChild(mt);c.appendChild(bd);
   c.onclick=()=>{let pre=$('logDetail');pre.style.display='block';pre.textContent=JSON.stringify(e,null,2);};
   list.appendChild(c);});
 }catch(err){list.innerHTML='<div class="empty">Could not load logs: '+err.message+'</div>';}}
$('btnLogRefresh').onclick=loadLogs;
['logMod','logSev','logRange'].forEach(id=>$(id).addEventListener('change',loadLogs));
$('logQ').addEventListener('change',loadLogs);
setInterval(()=>{if($('logLive').checked&&$('logs').classList.contains('active'))loadLogs();},3000);
$('btnLogRet').onclick=async()=>{
 try{let j=await api('/api/logs/retention?token='+enc(AT)+'&mb='+enc($('logRet').value)+'&anon='+($('logAnon').checked?'1':'0'));
  say('Retention saved: '+j.retention_mb+' MB.');loadLogs();}
 catch(e){say('Retention failed: '+e.message,false);}};
$('btnLogExport').onclick=()=>{if(!AT)return say('Admin login required for export.',false);window.open('/api/logs/export?token='+enc(AT),'_blank');};
$('btnLogClear').onclick=async()=>{
 if(!confirm('Delete ALL event logs?'))return;
 try{await api('/api/logs/clear?token='+enc(AT));say('Logs cleared.');loadLogs();}
 catch(e){say('Clear failed: '+e.message,false);}};
// ---------------- Pocket Wiki ----------------
let wikiCurId='',wikiZipReady=false;
function wikiTok(){return UT||AT;}
function escHtml(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function wikiResolve(url,curId){
 if(/^(https?:|mailto:|data:|javascript:)/i.test(url))return '';
 if(url.startsWith('#'))return url;
 let base=curId.slice(0,curId.lastIndexOf('/')+1);
 let parts=(base+url).split('/'),out=[];
 for(let p of parts){if(p==='.'||p==='')continue;else if(p==='..')out.pop();else out.push(p);}
 return out.join('/');}
function wikiImgSrc(url,curId){
 let id=wikiResolve(url,curId);if(!id||id.startsWith('#'))return '';
 return '/api/wiki/image?id='+enc(id)+'&token='+enc(wikiTok());}
function inlineMd(s,curId){
 s=s.replace(/`([^`]+)`/g,'<code>$1</code>');
 s=s.replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>');
 s=s.replace(/(^|[^*])\*([^*\n]+)\*/g,'$1<em>$2</em>');
 s=s.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g,(m,alt,url)=>{
  let src=wikiImgSrc(url,curId);
  return src?'<img alt="'+escHtml(alt)+'" src="'+src+'">':'<span>['+escHtml(alt)+']</span>';});
 s=s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g,(m,t,url)=>{
  let id=wikiResolve(url,curId);
  if(!id)return t;
  if(id.startsWith('#'))return '<a href="'+id+'">'+t+'</a>';
  return '<a href="#" data-wiki="'+escHtml(id)+'">'+t+'</a>';});
 return s;}
function mdRender(text,curId){
 let lines=text.split('\n'),html='',inCode=false,hi=0;
 for(let raw of lines){
  let line=raw;
  if(line.trim().startsWith('```')){html+=inCode?'</code></pre>':'<pre><code>';inCode=!inCode;continue;}
  if(inCode){html+=escHtml(line)+'\n';continue;}
  let m=line.match(/^(#{1,6})\s+(.*)$/);
  if(m){let lv=m[1].length;hi++;html+='<h'+lv+' id="wh'+hi+'">'+inlineMd(escHtml(m[2]),curId)+'</h'+lv+'>';continue;}
  if(/^\s*---+\s*$/.test(line)){html+='<hr>';continue;}
  if(/^\s*>\s?/.test(line)){html+='<blockquote>'+inlineMd(escHtml(line.replace(/^\s*>\s?/,'')),curId)+'</blockquote>';continue;}
  if(/^\s*[-*]\s+/.test(line)){html+='<div>'+inlineMd(escHtml(line.replace(/^\s*[-*]\s+/,'')),curId)+'</div>';continue;}
  if(line.trim()===''){continue;}
  html+='<p>'+inlineMd(escHtml(line),curId)+'</p>';
 }
 if(inCode)html+='</code></pre>';
 return html;}
function sanitizeHtml(text,curId){
 let doc=new DOMParser().parseFromString(text,'text/html');
 doc.querySelectorAll('script,style,iframe,object,embed,link,meta,form,base,title').forEach(e=>e.remove());
 doc.querySelectorAll('*').forEach(el=>{
  [...el.attributes].forEach(a=>{
   let n=a.name.toLowerCase(),v=a.value||'';
   if(n.startsWith('on'))el.removeAttribute(a.name);
   if((n==='href'||n==='src')&&/^\s*javascript:/i.test(v))el.removeAttribute(a.name);});
  if(el.tagName==='IMG'){
   let src=el.getAttribute('src')||'';
   if(src&&!/^(https?:|data:)/i.test(src)){let s=wikiImgSrc(src,curId);if(s)el.setAttribute('src',s);else el.removeAttribute('src');}}
  if(el.tagName==='A'){
   let href=el.getAttribute('href')||'';
   if(href&&!/^(https?:|mailto:)/i.test(href)&&!href.startsWith('#')){
    let id=wikiResolve(href.split('#')[0],curId);
    if(id){el.setAttribute('href','#');el.setAttribute('data-wiki',id);}else el.removeAttribute('href');}}});
 let hs=doc.querySelectorAll('h1,h2,h3');let i=0;
 hs.forEach(h=>{h.id='wh'+(++i);});
 return doc.body?doc.body.innerHTML:'';}
function wikiFavs(){try{return JSON.parse(localStorage.getItem('wikiFavs')||'[]');}catch(e){return[];}}
function wikiRecent(){try{return JSON.parse(localStorage.getItem('wikiRecent')||'[]');}catch(e){return[];}}
function renderWikiDash(){
 let box=$('wikiDash');box.innerHTML='';
 let favs=wikiFavs(),rec=wikiRecent();
 let mk=(title,arr)=>{
  let h=document.createElement('h2');h.textContent=title;box.appendChild(h);
  if(!arr.length){let d=document.createElement('div');d.className='empty';d.textContent='Nothing here yet.';box.appendChild(d);return;}
  arr.forEach(a=>{let c=document.createElement('div');c.className='card';c.style.cursor='pointer';
   c.textContent=a.title||a.id;c.onclick=()=>openArticle(a.id,a.title);box.appendChild(c);});};
 mk('Favorites',favs);mk('Recently viewed',rec);}
function toggleFav(id,title){
 let favs=wikiFavs(),i=favs.findIndex(f=>f.id===id);
 if(i>=0)favs.splice(i,1);else favs.push({id,title});
 localStorage.setItem('wikiFavs',JSON.stringify(favs));wikiCloudSave();renderWikiDash();}
function pushRecent(id,title){
 let r=wikiRecent().filter(x=>x.id!==id);r.unshift({id,title});r=r.slice(0,20);
 localStorage.setItem('wikiRecent',JSON.stringify(r));wikiCloudSave();renderWikiDash();}
async function openArticle(id,title){
 wikiCurId=id;
 let reader=$('wikiReader');reader.innerHTML='<div class="empty">Loading...</div>';
 try{
  let r=await fetch('/api/wiki/article?id='+enc(id)+'&token='+enc(wikiTok()));
  if(!r.ok)throw new Error('HTTP '+r.status);
  let text=await r.text();
  let ext=(id.split('.').pop()||'').toLowerCase();
  let html='';
  if(ext==='md'||ext==='markdown')html=mdRender(text,id);
  else if(ext==='html'||ext==='htm')html=sanitizeHtml(text,id);
  else html='<pre>'+escHtml(text)+'</pre>';
  reader.innerHTML='';
  let bar=document.createElement('div');bar.className='row';
  let fav=document.createElement('button');
  let isFav=wikiFavs().some(f=>f.id===id);
  fav.textContent=isFav?'Favorited':'Add to favorites';
  fav.onclick=()=>{toggleFav(id,title||id);fav.textContent=wikiFavs().some(f=>f.id===id)?'Favorited':'Add to favorites';};
  bar.appendChild(fav);reader.appendChild(bar);
  let art=document.createElement('article');art.innerHTML=html;reader.appendChild(art);
  // TOC
  let toc=$('wikiToc');toc.innerHTML='';
  let heads=art.querySelectorAll('h1,h2,h3');
  if(heads.length){
   let ul=document.createElement('div');ul.className='card';
   let th=document.createElement('div');th.className='meta';th.textContent='Contents';ul.appendChild(th);
   heads.forEach(h=>{let a=document.createElement('a');a.href='#';a.style.display='block';a.style.color='#0ff';
    a.style.paddingLeft=((parseInt(h.tagName[1])||1)-1)*12+'px';a.textContent=h.textContent||'';
    a.onclick=e=>{e.preventDefault();h.scrollIntoView({behavior:'smooth'});};
    ul.appendChild(a);});
   toc.appendChild(ul);}
  art.querySelectorAll('a[data-wiki]').forEach(a=>{a.onclick=e=>{e.preventDefault();openArticle(a.getAttribute('data-wiki'),'');};});
  pushRecent(id,title||id);
  // reading progress
  let progKey='wikiProg:'+id;
  art.addEventListener('scroll',()=>{},true);
  let saved=parseFloat(localStorage.getItem(progKey)||'0');
  if(saved>0)setTimeout(()=>{let mx=art.scrollHeight-art.clientHeight;if(mx>0)art.scrollTop=mx*saved;},50);
  let tick=null;
  art.onscroll=()=>{if(tick)return;tick=setTimeout(()=>{tick=null;
   let mx=art.scrollHeight-art.clientHeight;
   if(mx>0){localStorage.setItem(progKey,String(art.scrollTop/mx));wikiCloudSave();}},300);};
 }catch(e){reader.innerHTML='<div class="empty">Could not load article: '+escHtml(e.message)+'</div>';}}
async function loadWiki(){
 await wikiCloudLoad();
 if(!wikiTok()){$('wikiStats').textContent='Log in to use Pocket Wiki.';return;}
 try{let st=await api('/api/wiki/stats?token='+enc(wikiTok()));
  $('wikiStats').textContent=st.articles+' articles · '+st.collections+' collections · index '+Math.round((st.index_bytes||0)/1024)+' KB · SD free '+Math.round((st.sd_free||0)/1048576)+' MB';
 }catch(e){$('wikiStats').textContent='Wiki stats failed: '+e.message;}
 try{let j=await api('/api/wiki/collections?token='+enc(wikiTok()));
  let sel=$('wikiColSel');let cur=sel.value;sel.innerHTML='';
  (j.collections||[]).forEach(c=>{let o=document.createElement('option');o.value=c.name;o.textContent=c.name+' ('+c.articles+')';sel.appendChild(o);});
  if(cur)sel.value=cur;
  if(j.collections&&j.collections.length)wikiBrowse();
 }catch(e){}
 renderWikiDash();}
async function wikiBrowse(){
 let col=$('wikiColSel').value,cat=$('wikiCat').value.trim();
 let box=$('wikiArticles');box.innerHTML='<div class="empty">Loading...</div>';
 try{let j=await api('/api/wiki/articles?token='+enc(wikiTok())+'&collection='+enc(col)+'&cat='+enc(cat));
  box.innerHTML='';
  if(!j.articles.length){box.innerHTML='<div class="empty">No articles in this collection.</div>';return;}
  j.articles.forEach(a=>{
   let c=document.createElement('div');c.className='card';c.style.cursor='pointer';
   let mt=document.createElement('div');mt.className='meta';
   mt.textContent=a.title+' · '+Math.round((a.size||0)/1024)+' KB'+(a.category?' · '+a.category:'')+(a.tags?' · '+a.tags:'');
   c.appendChild(mt);
   c.onclick=()=>openArticle(a.id,a.title);
   if(AT){
    let row=document.createElement('div');
    let eb=document.createElement('button');eb.textContent='Edit metadata';eb.className='mini';
    eb.onclick=async ev=>{ev.stopPropagation();
     let nt=prompt('Title:',a.title);if(nt===null)return;
     let nd=prompt('Description:',a.desc||'');if(nd===null)return;
     let nc=prompt('Category:',a.category||'');if(nc===null)return;
     let ng=prompt('Tags (comma separated):',a.tags||'');if(ng===null)return;
     try{await api('/api/wiki/article/update?token='+enc(AT)+'&id='+enc(a.id)+'&title='+enc(nt)+'&desc='+enc(nd)+'&category='+enc(nc)+'&tags='+enc(ng));wikiBrowse();say('Article updated.');}
     catch(e2){say('Update failed: '+e2.message,false);}};
    let db=document.createElement('button');db.textContent='Delete';db.className='mini danger';
    db.onclick=async ev=>{ev.stopPropagation();if(!confirm('Delete article '+a.title+'?'))return;
     try{await api('/api/wiki/article/delete?token='+enc(AT)+'&id='+enc(a.id));wikiBrowse();loadWiki();say('Deleted.');}
     catch(e2){say('Delete failed: '+e2.message,false);}};
    row.appendChild(eb);row.appendChild(db);c.appendChild(row);}
   box.appendChild(c);});
 }catch(e){box.innerHTML='<div class="empty">Could not load articles.</div>';}}
$('btnWikiBrowse').onclick=wikiBrowse;
$('wikiColSel').addEventListener('change',wikiBrowse);
async function wikiSearch(){
 let q=$('wikiQ').value.trim();if(q.length<2)return say('Type at least 2 characters.',false);
 let box=$('wikiResults');box.innerHTML='<div class="empty">Searching...</div>';
 try{let j=await api('/api/wiki/search?token='+enc(wikiTok())+'&q='+enc(q)+'&collection='+enc($('wikiColSel').value));
  box.innerHTML='';
  if(!j.results.length){box.innerHTML='<div class="empty">No hits for "'+escHtml(q)+'".</div>';return;}
  j.results.forEach(r=>{
   let c=document.createElement('div');c.className='card';c.style.cursor='pointer';
   let mt=document.createElement('div');mt.className='meta';mt.textContent=r.title+' · score '+r.score;
   c.appendChild(mt);
   if(r.excerpt){let bd=document.createElement('div');bd.className='body';bd.textContent=r.excerpt;c.appendChild(bd);}
   c.onclick=()=>openArticle(r.id,r.title);
   box.appendChild(c);});
 }catch(e){box.innerHTML='<div class="empty">Search failed: '+escHtml(e.message)+'</div>';}}
$('btnWikiSearch').onclick=wikiSearch;
$('wikiQ').addEventListener('keydown',e=>{if(e.key==='Enter')wikiSearch();});
$('wikiQ').addEventListener('input',async()=>{
 let q=$('wikiQ').value.trim(),box=$('wikiSuggest');
 if(q.length<2){box.innerHTML='';return;}
 try{let j=await api('/api/wiki/suggest?token='+enc(wikiTok())+'&q='+enc(q));
  box.innerHTML='';
  (j.suggestions||[]).forEach(sg=>{
   let d=document.createElement('div');d.className='card';d.style.cursor='pointer';d.textContent=sg.title;
   d.onclick=()=>{$('wikiQ').value=sg.title;box.innerHTML='';openArticle(sg.id,sg.title);};
   box.appendChild(d);});}catch(e){}});
$('btnWikiCol').onclick=async()=>{
 let n=$('wikiNewCol').value.trim();if(!n)return say('Enter collection name.',false);
 try{await api('/api/wiki/collection/create?token='+enc(AT)+'&name='+enc(n));$('wikiNewCol').value='';loadWiki();say('Collection created.');}
 catch(e){say('Create collection failed: '+e.message,false);}};
$('btnWikiImport').onclick=async()=>{
 let f=$('wikiFile').files[0];if(!f)return say('Choose a file first.',false);
 let col=$('wikiColSel').value;if(!col)return say('Select a collection.',false);
 try{say('Importing '+f.name+' ...');
  let r=await fetch('/api/wiki/import?token='+enc(AT)+'&collection='+enc(col)+'&name='+enc(f.name),{method:'POST',body:f});
  let j=null;try{j=await r.json();}catch(e){}
  if(!r.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
  say('Imported: '+j.title);wikiBrowse();loadWiki();}
 catch(e){say('Import failed: '+e.message,false);}};
$('btnWikiZipUpload').onclick=async()=>{
 let f=$('wikiZipFile').files[0];if(!f)return say('Choose a ZIP first.',false);
 try{say('Uploading ZIP ...');
  let r=await fetch('/api/wiki/zip/upload?token='+enc(AT),{method:'POST',body:f});
  let j=null;try{j=await r.json();}catch(e){}
  if(!r.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
  wikiZipReady=true;
  let box=$('wikiZipInfo');box.innerHTML='';
  (j.entries||[]).forEach(en=>{
   let d=document.createElement('div');d.className='body';
   d.textContent=en.name+' ('+Math.round((en.size||0)/1024)+' KB'+(en.method!==0?', deflate - will fail':'')+')';
   box.appendChild(d);});
  say((j.entries||[]).length+' ZIP entries listed.');}
 catch(e){say('ZIP upload failed: '+e.message,false);}};
$('btnWikiZipImport').onclick=async()=>{
 if(!wikiZipReady)return say('Upload a ZIP first.',false);
 let col=$('wikiColSel').value;if(!col)return say('Select a collection.',false);
 try{let j=await api('/api/wiki/zip/import?token='+enc(AT)+'&collection='+enc(col));
  say('ZIP import: '+j.imported+' imported, '+(j.failed?j.failed.length:0)+' failed.');
  if(j.failed&&j.failed.length)alert('Failed entries:\n'+j.failed.join('\n'));
  wikiBrowse();loadWiki();}
 catch(e){say('ZIP import failed: '+e.message,false);}};
// ---------------- Network Management tab ----------------
async function loadNet(){
 let token=AT||UT;let box=$('netStats');
 if(!token){box.textContent='Log in to view network status.';return;}
 try{let j=await api('/api/network/status?token='+enc(token));
  box.textContent='Network '+j.name+' · ID '+j.id+' · schema v'+j.schema+' · boot #'+j.bootcount+' · SD '+(j.sd_ok?'OK':'FEHLT')+' · free '+Math.round((j.sd_free||0)/1048576)+' MB · accounts '+j.accounts+' · devices '+j.devices+' · sessions '+j.sessions+' · last backup '+(j.last_backup||'-');
 }catch(e){box.textContent='Network status failed: '+e.message;}
 renderNetDevices();}
async function renderNetDevices(){
 let box=$('netDevices');box.innerHTML='';
 if(!AT){box.innerHTML='<div class="empty">Admin login needed for device list.</div>';return;}
 try{let j=await api('/api/network/devices?token='+enc(AT));
  if(!j.devices.length){box.innerHTML='<div class="empty">No registered devices.</div>';return;}
  j.devices.forEach(d=>{
   let c=document.createElement('div');c.className='card';
   let mt=document.createElement('div');mt.className='meta';
   mt.textContent=d.name+' · '+d.type+' · '+d.status+' · trust '+d.trust;
   c.appendChild(mt);
   let tb=document.createElement('button');tb.textContent='Trust';tb.className='mini';
   tb.onclick=async()=>{try{await api('/api/network/device/trust?token='+enc(AT)+'&id='+enc(d.id));renderNetDevices();}catch(e){say('Trust failed: '+e.message,false);}};
   let rb=document.createElement('button');rb.textContent='Revoke';rb.className='mini danger';
   rb.onclick=async()=>{try{await api('/api/network/device/revoke?token='+enc(AT)+'&id='+enc(d.id));renderNetDevices();}catch(e){say('Revoke failed: '+e.message,false);}};
   c.appendChild(tb);c.appendChild(rb);box.appendChild(c);});
 }catch(e){box.innerHTML='<div class="empty">Devices failed: '+escHtml(e.message)+'</div>';}}
$('btnNetRefresh').onclick=loadNet;
$('btnDevRegister').onclick=async()=>{
 let n=$('devName').value.trim();if(!n)return say('Enter device name.',false);
 try{let j=await api('/api/network/device/register?token='+enc(AT||UT)+'&name='+enc(n)+'&type='+enc($('devType').value.trim())+'&user='+enc($('devUser').value.trim()));
  say('Device registered (pending approval): '+j.id);renderNetDevices();}
 catch(e){say('Register failed: '+e.message,false);}};
$('btnNetBackup').onclick=async()=>{
 try{let j=await api('/api/network/backup?token='+enc(AT)+'&password='+enc($('backupPw').value));
  let box=$('netBackupInfo');box.innerHTML='';
  let c=document.createElement('div');c.className='card';
  c.textContent='Backup: '+j.file+' ('+Math.round(j.size/1024)+' KB'+(j.encrypted?', encrypted':'')+')';
  let a=document.createElement('button');a.textContent='Download backup';a.className='primary';
  a.onclick=()=>window.open('/api/network/backup/download?token='+enc(AT)+'&file='+enc(j.file),'_blank');
  c.appendChild(a);box.appendChild(c);
  say('Backup created.');loadNet();}
 catch(e){say('Backup failed: '+e.message,false);}};
$('btnNetRestore').onclick=async()=>{
 let f=$('restoreFile').files[0];
 if(!f)return say('Choose a backup file first.',false);
 if(!$('restoreConfirm').checked)return say('Please confirm the restore checkbox.',false);
 try{say('Uploading restore file ...');
  let r=await fetch('/api/network/restore/upload?token='+enc(AT),{method:'POST',body:f});
  let uj=null;try{uj=await r.json();}catch(e){}
  if(!r.ok)throw new Error((uj&&uj.error)||('HTTP '+r.status));
  let j=await api('/api/network/restore/apply?token='+enc(AT)+'&confirm=1&password='+enc($('restorePw').value));
  $('netRestoreInfo').textContent='Restored '+j.restored+' files, '+j.failed+' failed. Safety backup: '+j.pre_backup+'. Please reboot the Cardputer.';
  say('Restore done - please reboot the device.');loadNet();}
 catch(e){say('Restore failed: '+e.message,false);}};
// Wiki userdata cloud sync (favorites/recent/progress per user)
let wikiCloudT=null;
function wikiCloudSave(){
 clearTimeout(wikiCloudT);
 wikiCloudT=setTimeout(async()=>{
  if(!wikiTok())return;
  let prog={};
  for(let i=0;i<localStorage.length;i++){let k=localStorage.key(i);if(k&&k.startsWith('wikiProg:'))prog[k]=localStorage.getItem(k);}
  let blob=JSON.stringify({favs:wikiFavs(),recent:wikiRecent(),progress:prog});
  try{await fetch('/api/wiki/userdata?token='+enc(wikiTok()),{method:'POST',body:blob});}catch(e){}
 },600);}
async function wikiCloudLoad(){
 if(!wikiTok())return;
 try{let j=await api('/api/wiki/userdata?token='+enc(wikiTok()));
  if(j&&j.blob){try{let b=JSON.parse(j.blob);
   if(b.favs)localStorage.setItem('wikiFavs',JSON.stringify(b.favs));
   if(b.recent)localStorage.setItem('wikiRecent',JSON.stringify(b.recent));
   if(b.progress)for(let k in b.progress)localStorage.setItem(k,String(b.progress[k]));
  }catch(e){}}
 }catch(e){}}

// ---------------- QR Code Studio ----------------
const QR_LBL=[['Text'],['URL'],['SSID','Password (empty = open)','Auth (WPA/nopass/WEP)'],
 ['Name','Phone','Email'],['To','Subject','Body'],['Phone number'],['Latitude','Longitude'],
 [],['6-digit pickup code'],[]];
const QR_TIPS=['Any text', 'https://example.com works too (added automatically)',
 'WiFi: SSID + password', 'vCard contact', 'mailto: link', 'tel: number', 'geo: coordinates',
 'Path on the SD card, e.g. /photo.jpg (login needed for download)', 'Code from Send & Pickup', 'Joins DIGITAL DEAD DROP'];
const MO_ACTS=['None','Wake','Open QR Studio','Main menu','Next view','Previous view','Navigate (tilt)'];
function qrFieldUI(){
 let t=+$('qrType').value,lbl=QR_LBL[t];
 for(let i=0;i<3;i++){$('qrFwrap'+i).style.display=(i<lbl.length)?'block':'none';
  if(i<lbl.length)$('qrL'+i).textContent=lbl[i]+': '+QR_TIPS[t];}
 $('qrF0').placeholder=QR_TIPS[t];}
$('qrType').onchange=qrFieldUI;
function qrParams(){
 return 'type='+enc($('qrType').value)+'&f1='+enc($('qrF0').value)+'&f2='+enc($('qrF1').value)+
  '&f3='+enc($('qrF2').value)+'&ecc='+enc($('qrEcc').value)+'&size='+enc($('qrSize').value)+
  '&fg='+enc($('qrFg').value.replace('#',''))+'&bg='+enc($('qrBg').value.replace('#',''));}
$('btnQrGen').onclick=async()=>{
 let box=$('qrPreview');box.innerHTML='<div class="empty">Generating...</div>';
 try{let j=await api('/api/qr/payload?'+qrParams());
  let pre=$('qrPayload');pre.style.display='block';pre.textContent='Payload: '+j.payload;
  let img=document.createElement('img');img.alt='QR code';img.style.maxWidth='100%';
  img.style.background='#fff';img.style.padding='10px';
  img.src='/api/qr/png?'+qrParams()+'&_='+Date.now();
  img.onerror=()=>{box.innerHTML='<div class="empty">QR too long for error correction level.</div>';};
  box.innerHTML='';box.appendChild(img);}
 catch(e){box.innerHTML='<div class="empty">Failed: '+escHtml(e.message)+'</div>';}};
$('btnQrSvg').onclick=()=>window.open('/api/qr/svg?'+qrParams(),'_blank');
$('btnQrDownload').onclick=()=>{let a=document.createElement('a');a.href='/api/qr/png?'+qrParams();a.download='dead-drop-qr.png';a.click();};
$('btnQrSave').onclick=async()=>{
 if(!UT&&!AT)return say('Log in first to save QR codes on the SD card.',false);
 try{let j=await api('/api/qr/save?'+qrParams()+'&token='+enc(AT||UT));
  say('Saved on SD: '+j.png+' and '+j.svg);loadQrHist();}
 catch(e){say('Save failed: '+e.message,false);}};
$('btnQrShow').onclick=async()=>{
 if(!UT&&!AT)return say('Log in first to show a QR code on the device.',false);
 try{await api('/api/qr/show?'+qrParams()+'&token='+enc(AT||UT));
  say('QR code is now on the Cardputer display (menu 12 QR CODE STUDIO).');}
 catch(e){say('Show failed: '+e.message,false);}};
function qrRenderList(entries,mode){
 let box=$('qrHistList');box.innerHTML='';
 if(!entries.length){box.innerHTML='<div class="empty">Nothing here yet.</div>';return;}
 entries.forEach(e=>{
  let c=document.createElement('div');c.className='card';
  let mt=document.createElement('div');mt.className='meta';
  mt.textContent='Type '+e.type+' - ECC '+'LMQH'[e.ecc]+' - '+e.size+'px'+(e.saved!=='-'?' - saved':'');
  c.appendChild(mt);
  let bd=document.createElement('div');bd.className='body';bd.textContent=e.payload;c.appendChild(bd);
  let sh=document.createElement('button');sh.textContent='Show on device';sh.className='mini';
  sh.onclick=async()=>{try{await api('/api/qr/show?type=0&f1='+enc(e.payload)+'&ecc='+e.ecc+'&size='+e.size+'&token='+enc(AT||UT));say('Showing on device.');}catch(err){say('Show failed: '+err.message,false);}};
  let del=document.createElement('button');del.textContent='Delete';del.className='mini danger';
  del.onclick=async()=>{if(!confirm('Delete this QR history entry?'))return;
   try{await api('/api/qr/delete?ts='+e.ts+'&token='+enc(AT||UT));loadQrHist();say('Deleted.');}catch(err){say('Delete failed: '+err.message,false);}};
  c.appendChild(sh);c.appendChild(del);box.appendChild(c);});}
async function loadQrHist(){
 if(!UT&&!AT){$('qrHistList').innerHTML='<div class="empty">Log in to view QR history.</div>';return;}
 try{let j=await api('/api/qr/history?token='+enc(AT||UT));qrRenderList(j.entries||[],'hist');}
 catch(e){$('qrHistList').innerHTML='<div class="empty">History failed: '+escHtml(e.message)+'</div>';}}
$('btnQrHist').onclick=loadQrHist;
$('btnQrSaved').onclick=async()=>{
 if(!UT&&!AT)return say('Log in first.',false);
 try{let j=await api('/api/qr/saved?token='+enc(AT||UT));qrRenderList(j.entries||[],'saved');}
 catch(e){say('Saved list failed: '+e.message,false);}};
$('qrScanFile').onchange=async()=>{
 let f=$('qrScanFile').files[0],box=$('qrScanResult');if(!f)return;
 if(!('BarcodeDetector' in window)){
  box.innerHTML='<div class="empty">This browser has no QR detector (BarcodeDetector). Try Chrome on Android/Windows, or scan with your phone camera.</div>';return;}
 try{let bmp=await createImageBitmap(f);
  let det=new BarcodeDetector({formats:['qr_code']});
  let codes=await det.detect(bmp);
  if(!codes.length){box.innerHTML='<div class="empty">No QR code found in this image.</div>';return;}
  box.innerHTML='';codes.forEach(cd=>{
   let c=document.createElement('div');c.className='card';
   let pre=document.createElement('pre');pre.textContent=cd.rawValue;c.appendChild(pre);
   c.appendChild(copyBtn(cd.rawValue,'Copy decoded text'));box.appendChild(c);});
  say('QR decoded.');}
 catch(e){box.innerHTML='<div class="empty">Decode failed: '+escHtml(e.message)+'</div>';}};
function loadQrTab(){qrFieldUI();loadQrHist();
 let h=location.hash||'',m=h.match(/code=(\d{6})/);
 if(m){$('code').value=m[1];say('Pickup code from QR: '+m[1]+' - open Send & Pickup and tap Fetch.');}}
qrFieldUI();
(function(){let m=(location.hash||'').match(/code=(\d{6})/);if(m){$('code').value=m[1];let b=document.querySelector('[data-t="send"]');if(b)b.click();say('Pickup code from QR: '+m[1]+' - tap Fetch.');}})();

adminUI();authUI();status();setInterval(status,10000);readRoom(true);
</script></body></html>)HTML";

static void handleRoot(PsychicRequest* req, PsychicResponse* resp) { resp->send(200, "text/html", kHtml); }

// Captive portal: OS connectivity probes / foreign hosts -> redirect to the
// portal page so joining the WLAN opens the web UI automatically.
static void handlePortal(PsychicRequest* req, PsychicResponse* resp) {
    String uri = req->url();
    String host = req->header("Host");
    bool probe = uri.indexOf("generate_204") >= 0 || uri.indexOf("hotspot-detect") >= 0 ||
                 uri.indexOf("connecttest") >= 0 || uri.indexOf("ncsi") >= 0 ||
                 uri.indexOf("canonical") >= 0;
    if (probe || host != "192.168.4.1") {
        resp->redirect("https://192.168.4.1/");
        return;
    }
    sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}");
}

static void handleStatus(PsychicRequest* req, PsychicResponse* resp) {
    String json = String("{\"status\":\"secure\",\"ap\":\"") + kApSsid +
                  "\",\"ap_ip\":\"192.168.4.1\",\"clients\":" + WiFi.softAPgetStationNum() +
                  ",\"admin\":\"" + kAdminUser + "\",\"public_room\":true,\"room_messages\":" +
                  gPublicRoom.size() + "}";
    sendResp(resp, 200, "application/json", json);
}

static bool adminAuthorized(PsychicRequest* req);  // defined with the admin handlers below

static bool validUsername(const String& s) {
    if (s.length() < 3 || s.length() > 24) return false;
    for (size_t i = 0; i < s.length(); ++i) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static std::string aliasOrAnon(const String& s) {
    if (s.length() >= 1 && s.length() <= 24) {
        bool ok = true;
        for (size_t i = 0; i < s.length(); ++i) {
            char c = s[i];
            ok = ok && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ');
        }
        if (ok) return s.c_str();
    }
    return "anonymous";
}

static bool saveAccounts() {
    File f = SPIFFS.open("/accounts.txt", FILE_WRITE);
    if (!f) return false;
    for (const auto& kv : gAccounts) {
        f.print(String(kv.first.c_str()) + "|" + kv.second.saltHex + "|" + kv.second.hashHex +
                "|" + kv.second.pubkeyHex + "\n");
    }
    f.close();
    netUsersSave(gAccounts, gUserMeta);  // SD registry (primary, richer)
    return true;
}

static void loadAccounts() {
    gAccounts.clear();
    gUserMeta.clear();
    gUsers.clear();
    std::map<std::string, NetAccount> na;
    std::map<std::string, NetUserMeta> nm;
    if (netUsersLoad(na, nm) && !na.empty()) {
        gAccounts = na;
        gUserMeta = nm;
        for (auto& kv : gAccounts) {
            std::vector<uint8_t> key;
            if (fromHex(kv.second.pubkeyHex, key) && key.size() == 32) gUsers[kv.first] = key;
        }
        return;
    }
    // legacy SPIFFS fallback (/accounts.txt), then migrate into the registry
    String content;
    if (!readFileStr("/accounts.txt", content)) return;
    int start = 0;
    while (start < (int)content.length()) {
        int nl = content.indexOf('\n', start);
        if (nl < 0) nl = content.length();
        String line = content.substring(start, nl);
        start = nl + 1;
        if (line.endsWith("\r")) line.remove(line.length() - 1);
        int p1 = line.indexOf('|');
        int p2 = (p1 > 0) ? line.indexOf('|', p1 + 1) : -1;
        int p3 = (p2 > 0) ? line.indexOf('|', p2 + 1) : -1;
        if (p1 <= 0 || p2 <= 0) continue;
        String user = line.substring(0, p1);
        if (!validUsername(user)) continue;
        Account a;
        a.saltHex = line.substring(p1 + 1, p2);
        a.hashHex = (p3 > p2) ? line.substring(p2 + 1, p3) : line.substring(p2 + 1);
        a.pubkeyHex = (p3 > p2) ? line.substring(p3 + 1) : String("");
        gAccounts[user.c_str()] = a;
        std::vector<uint8_t> key;
        if (fromHex(a.pubkeyHex, key) && key.size() == 32) gUsers[user.c_str()] = key;
    }
    if (!gAccounts.empty()) {
        for (auto& kv : gAccounts) {
            if (!gUserMeta.count(kv.first)) {
                NetUserMeta mm;
                mm.userid = netNextUserId();
                gUserMeta[kv.first] = mm;
            }
        }
        netUsersSave(gAccounts, gUserMeta);
        logEvent("system", "MIGRATION", "INFO", "SUCCESS", "Accounts in Registry migriert",
                 String(gAccounts.size()) + " users");
    }
}

void netReloadUsers() { loadAccounts(); }

static std::string sessionUser(const String& token) {
    auto it = gUserTokens.find(token.c_str());
    if (it == gUserTokens.end()) {
        String pu;
        if (netSessionUser(token, pu)) return pu.c_str();
        return "";
    }
    if (millis() > it->second.exp) {
        gUserTokens.erase(it);
        return "";
    }
    return it->second.user;
}

// Hooks for the VoiceServer module.
std::string voiceSessionUser(const String& token) { return sessionUser(token); }
bool voiceIsAdminToken(const String& token) {
    auto it = gAdminTokens.find(token.c_str());
    if (it == gAdminTokens.end()) return false;
    if (millis() > it->second) {
        gAdminTokens.erase(it);
        return false;
    }
    return true;
}

static String makeTokenHex() {
    uint8_t raw[16];
    if (!randomBytes(raw, sizeof(raw))) return String("");
    return toHex(raw, sizeof(raw));
}

static void handleAuthRegister(PsychicRequest* req, PsychicResponse* resp) {
    String user = reqArg(req, "user"), pass = reqArg(req, "pass"), pub = reqArg(req, "pubkey");
    if (!validUsername(user)) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"invalid_username\"}");
        return;
    }
    if (pass.length() < 6) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"password_too_short\"}");
        return;
    }
    if (gAccounts.count(user.c_str())) {
        logEvent("security", "AUTH_FAIL", "WARNING", "ERROR", "Registrierung: Name belegt", user);
        sendResp(resp, 409, "application/json", "{\"ok\":false,\"error\":\"username_taken\"}");
        return;
    }
    std::vector<uint8_t> key;
    if (pub.length() && (!fromHex(pub, key) || key.size() != 32)) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_pubkey\"}");
        return;
    }
    std::vector<uint8_t> salt(kSaltLen, 0), hash;
    if (!randomBytes(salt.data(), salt.size()) || !deriveKey(pass, salt, kIterations, hash)) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"rng\"}");
        return;
    }
    Account a;
    a.saltHex = toHex(salt);
    a.hashHex = toHex(hash);
    a.pubkeyHex = pub;
    gAccounts[user.c_str()] = a;
    {
        NetUserMeta mm;
        mm.userid = netNextUserId();
        mm.registered = millis() / 1000UL;
        gUserMeta[user.c_str()] = mm;
    }
    if (!saveAccounts()) {
        gAccounts.erase(user.c_str());
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"storage\"}");
        return;
    }
    if (pub.length()) gUsers[user.c_str()] = key;
    gSelf = user.c_str();
    logEvent("security", "ACCOUNT_CREATED", "SUCCESS", "SUCCESS", "Konto erstellt", user);
    {
        auto mit = gUserMeta.find(user.c_str());
        if (mit != gUserMeta.end() && (mit->second.status == "disabled" || mit->second.status == "deleted")) {
            logEvent("security", "AUTH_FAIL", "WARNING", "ERROR", "Login durch gesperrtes Konto", user);
            sendResp(resp, 403, "application/json", "{\"ok\":false,\"error\":\"account_disabled\"}");
            return;
        }
    }
    String token = makeTokenHex();
    if (token.isEmpty()) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"rng\"}");
        return;
    }
    UserSession s;
    s.user = user.c_str();
    s.exp = millis() + kUserTokenTtlMs;
    gUserTokens[token.c_str()] = s;
    String json = String("{\"ok\":true,\"user\":\"") + jsonEscape(user.c_str()) + "\",\"token\":\"" + token + "\"";
    if (pub.length()) json += ",\"fingerprint\":\"" + sha256Hex(key) + "\"";
    json += "}";
    sendResp(resp, 200, "application/json", json);
}

static void handleAuthLogin(PsychicRequest* req, PsychicResponse* resp) {
    String user = reqArg(req, "user"), pass = reqArg(req, "pass");
    auto it = gAccounts.find(user.c_str());
    if (it == gAccounts.end()) {
        logEvent("security", "AUTH_FAIL", "WARNING", "ERROR", "Fehlgeschlagene Authentifizierung", user);
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"bad_credentials\"}");
        return;
    }
    std::vector<uint8_t> salt, expected, hash;
    if (!fromHex(it->second.saltHex, salt) || !fromHex(it->second.hashHex, expected) ||
        !deriveKey(pass, salt, kIterations, hash) || !(hash == expected)) {
        logEvent("security", "AUTH_FAIL", "WARNING", "ERROR", "Fehlgeschlagene Authentifizierung", user);
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"bad_credentials\"}");
        return;
    }
    String token = makeTokenHex();
    if (token.isEmpty()) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"rng\"}");
        return;
    }
    UserSession s;
    s.user = user.c_str();
    s.exp = millis() + kUserTokenTtlMs;
    gUserTokens[token.c_str()] = s;
    gSelf = user.c_str();
    {
        auto mit = gUserMeta.find(user.c_str());
        if (mit != gUserMeta.end()) mit->second.lastLogin = millis() / 1000UL;
    }
    saveAccounts();
    String rememberToken;
    if (reqArg(req, "remember") == "1") {
        String uid;
        auto mit = gUserMeta.find(user.c_str());
        if (mit != gUserMeta.end()) uid = mit->second.userid;
        rememberToken = netCreatePersistentSession(user, uid, reqArg(req, "device_id"));
    }
    logEvent("security", "AUTH_OK", "SUCCESS", "SUCCESS", "Login erfolgreich", user);
    String json = String("{\"ok\":true,\"user\":\"") + jsonEscape(user.c_str()) +
                  "\",\"token\":\"" + token + "\",\"expires_in_s\":86400";
    if (rememberToken.length()) json += ",\"remember_token\":\"" + rememberToken + "\"";
    json += "}";
    sendResp(resp, 200, "application/json", json);
}

static void handleAuthMe(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = sessionUser(reqArg(req, "token"));
    if (user.empty()) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"not_logged_in\"}");
        return;
    }
    String json = String("{\"ok\":true,\"user\":\"") + jsonEscape(user) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

static void handleAuthLogout(PsychicRequest* req, PsychicResponse* resp) {
    gUserTokens.erase(reqArg(req, "token").c_str());
    netRevokeSession(reqArg(req, "token"));
    sendResp(resp, 200, "application/json", "{\"ok\":true}");
}

static void handleRegister(PsychicRequest* req, PsychicResponse* resp) {
    String name = reqArg(req, "name");
    String pubhex = reqArg(req, "pubkey");
    std::vector<uint8_t> key;
    if (name.isEmpty() || !fromHex(pubhex, key) || key.size() != 32) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_request\"}");
        return;
    }
    gUsers[name.c_str()] = key;
    gSelf = name.c_str();
    String json = String("{\"ok\":true,\"name\":\"") + jsonEscape(name.c_str()) +
                  "\",\"fingerprint\":\"" + sha256Hex(key) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

static void handleFingerprint(PsychicRequest* req, PsychicResponse* resp) {
    String name = reqArg(req, "name");
    auto it = gUsers.find(name.c_str());
    if (it == gUsers.end()) {
        sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"unknown_user\"}");
        return;
    }
    String json = String("{\"name\":\"") + jsonEscape(name.c_str()) +
                  "\",\"fingerprint\":\"" + sha256Hex(it->second) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

static void handleChat(PsychicRequest* req, PsychicResponse* resp) {
    String to = reqArg(req, "to"), data = reqArg(req, "data");
    if (to.isEmpty() || data.isEmpty()) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_request\"}");
        return;
    }
    Envelope e;
    e.id = (to + ":" + String(millis())).c_str();
    std::string sessUser = sessionUser(reqArg(req, "token"));
    e.from = sessUser.empty() ? aliasOrAnon(reqArg(req, "from")) : sessUser;
    e.to = to.c_str();
    e.data = data.c_str();
    e.ts = millis();
    gInbox[e.to].push_back(e);
    persistEnvelope(e);
    sendResp(resp, 200, "application/json", "{\"ok\":true}");
}

static void handleInbox(PsychicRequest* req, PsychicResponse* resp) {
    String name = reqArg(req, "name");
    std::string sessUser = sessionUser(reqArg(req, "token"));
    if (!adminAuthorized(req) && sessUser != name.c_str()) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}");
        return;
    }
    String json = "{\"inbox\":[";
    auto it = gInbox.find(name.c_str());
    if (it != gInbox.end()) {
        bool first = true;
        for (const auto& e : it->second) {
            if (!first) json += ",";
            first = false;
            json += "{\"id\":\"" + jsonEscape(e.id) + "\",\"from\":\"" + jsonEscape(e.from) +
                    "\",\"to\":\"" + jsonEscape(e.to) + "\",\"data\":\"" + jsonEscape(e.data) +
                    "\",\"ts\":" + String(e.ts) + "}";
        }
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}

// --------------------------------------------------------- admin + room ---
static bool adminAuthorized(PsychicRequest* req) {
    String token = reqArg(req, "token");
    auto it = gAdminTokens.find(token.c_str());
    if (it == gAdminTokens.end()) return false;
    if (millis() > it->second) {
        gAdminTokens.erase(it);
        return false;
    }
    return true;
}

static void handleAdminLogin(PsychicRequest* req, PsychicResponse* resp) {
    if (reqArg(req, "user") != kAdminUser || reqArg(req, "pass") != kAdminPassword) {
        logEvent("security", "AUTH_FAIL", "WARNING", "ERROR", "Fehlgeschlagener Admin-Login", "admin");
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"bad_credentials\"}");
        return;
    }
    uint8_t raw[16];
    if (!randomBytes(raw, sizeof(raw))) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"rng\"}");
        return;
    }
    String token = toHex(raw, sizeof(raw));
    gAdminTokens[token.c_str()] = millis() + kAdminTokenTtlMs;
    String json = String("{\"ok\":true,\"user\":\"") + kAdminUser + "\",\"token\":\"" + token +
                  "\",\"expires_in_s\":1800}";
    sendResp(resp, 200, "application/json", json);
}

static void handleAdminUsers(PsychicRequest* req, PsychicResponse* resp) {
    if (!adminAuthorized(req)) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    String json = "{\"users\":[";
    bool first = true;
    for (const auto& u : gUsers) {
        if (!first) json += ",";
        first = false;
        json += String("{\"name\":\"") + jsonEscape(u.first) + "\",\"fingerprint\":\"" +
                sha256Hex(u.second) + "\"}";
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}

static void handleAdminClearRoom(PsychicRequest* req, PsychicResponse* resp) {
    if (!adminAuthorized(req)) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    gPublicRoom.clear();
    sendResp(resp, 200, "application/json", "{\"ok\":true,\"room\":\"public\",\"cleared\":true}");
}

// Admin broadcast: queue one inbox message for every registered account.
static void handleAdminBroadcast(PsychicRequest* req, PsychicResponse* resp) {
    if (!adminAuthorized(req)) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    String data = reqArg(req, "data");
    if (data.isEmpty() || data.length() > 2000) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_data\"}");
        return;
    }
    int n = 0;
    for (const auto& kv : gAccounts) {
        Envelope e;
        e.id = ("bcast:" + String(millis()) + ":" + String(n)).c_str();
        e.from = kAdminUser;
        e.to = kv.first;
        e.data = data.c_str();
        e.ts = millis();
        gInbox[kv.first].push_back(e);
        persistEnvelope(e);
        n++;
    }
    String json = String("{\"ok\":true,\"recipients\":") + String(n) + "}";
    sendResp(resp, 200, "application/json", json);
}

static void handleRoomMessages(PsychicRequest* req, PsychicResponse* resp) {
    String json = "{\"room\":\"public\",\"messages\":[";
    bool first = true;
    for (const auto& e : gPublicRoom) {
        if (!first) json += ",";
        first = false;
        json += "{\"id\":\"" + jsonEscape(e.id) + "\",\"from\":\"" + jsonEscape(e.from) +
                "\",\"data\":\"" + jsonEscape(e.data) + "\",\"ts\":" + String(e.ts) + "}";
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}

static void handleRoomPost(PsychicRequest* req, PsychicResponse* resp) {
    String name = reqArg(req, "name").length() ? reqArg(req, "name") : String("guest");
    String data = reqArg(req, "data");
    if (data.isEmpty() || data.length() > 1000 || name.length() > 48) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_request\"}");
        return;
    }
    Envelope e;
    e.id = ("room:" + String(millis())).c_str();
    e.from = name.c_str();
    e.to = "public";
    e.data = data.c_str();
    e.ts = millis();
    gPublicRoom.push_back(e);
    persistPublic(e);
    if (gPublicRoom.size() > 200) gPublicRoom.erase(gPublicRoom.begin());
    String json = String("{\"ok\":true,\"id\":\"") + jsonEscape(e.id) + "\"}";
    sendResp(resp, 200, "application/json", json);
}

static void handleRoomDelete(PsychicRequest* req, PsychicResponse* resp) {
    String id = reqArg(req, "id");
    std::string user = sessionUser(reqArg(req, "token"));
    if (user.empty()) user = aliasOrAnon(reqArg(req, "name"));
    for (auto it = gPublicRoom.begin(); it != gPublicRoom.end(); ++it) {
        if (it->id == id.c_str()) {
            if (it->from != user && !adminAuthorized(req)) {
                sendResp(resp, 403, "application/json", "{\"ok\":false,\"error\":\"forbidden\"}");
                return;
            }
            gPublicRoom.erase(it);
            sendResp(resp, 200, "application/json", "{\"ok\":true}");
            return;
        }
    }
    sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}");
}

static String sha256FileHex(const String& path) {
    File f = SD.open(path);
    if (!f) return String("");
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts_ret(&ctx, 0);
    uint8_t buf[1024];
    int n;
    while ((n = f.read(buf, sizeof(buf))) > 0) mbedtls_sha256_update_ret(&ctx, buf, n);
    f.close();
    uint8_t hash[32];
    mbedtls_sha256_finish_ret(&ctx, hash);
    mbedtls_sha256_free(&ctx);
    return toHex(hash, 32);
}

// ----------------------------------------------------- security-code drops ---
static void handleDropDeposit(PsychicRequest* req, PsychicResponse* resp) {
    String data = reqArg(req, "data");
    if (data.isEmpty() || data.length() > kMaxDropData) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_data\"}");
        return;
    }
    if (gSecurityDrops.size() >= 20) {
        sendResp(resp, 413, "application/json", "{\"ok\":false,\"error\":\"drop_limit\"}");
        return;
    }
    unsigned long ttlMin = (unsigned long)atol(reqArg(req, "ttl_min").c_str());
    if (ttlMin == 0) ttlMin = 1440;
    if (ttlMin > 10080) ttlMin = 10080;
    unsigned long releaseMin = (unsigned long)atol(reqArg(req, "release_min").c_str());
    if (releaseMin > 10080) releaseMin = 10080;
    String kind = reqArg(req, "kind");
    if (kind != "message" && kind != "file" && kind != "code") kind = "code";
    String name = reqArg(req, "name");
    if (name.length() > 80) name = name.substring(0, 80);
    std::string sessUser = sessionUser(reqArg(req, "token"));
    std::string from = sessUser.empty() ? aliasOrAnon(reqArg(req, "from")) : sessUser;
    if (reqArg(req, "upload").length()) {  // chunked upload streamed to SD
        String upload = reqArg(req, "upload");
        int part = atoi(reqArg(req, "part").c_str());
        int parts = atoi(reqArg(req, "parts").c_str());
        if (upload.length() > 32 || parts < 1 || parts > 128 || part < 0 || part >= parts) {
            sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_chunk\"}");
            return;
        }
        if (!ensureSd()) {
            sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"sd_required\"}");
            return;
        }
        for (auto it = gChunkUploads.begin(); it != gChunkUploads.end();) {
            if (millis() > it->second.exp) {
                if (it->second.sdPath.length()) SD.remove(it->second.sdPath);
                it = gChunkUploads.erase(it);
            } else ++it;
        }
        ChunkUpload& up = gChunkUploads[upload.c_str()];
        if ((int)up.got.size() != parts) {
            up.got.assign(parts, 0);
            up.written = 0;
            up.code = "";
            up.sdPath = "";
        }
        if (up.code.isEmpty()) {
            String cand;
            for (int tries = 0; tries < 10 && cand.isEmpty(); ++tries) {
                uint8_t b[4];
                if (!randomBytes(b, 4)) break;
                uint32_t n = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
                String c2 = String(100000UL + (n % 900000UL));
                if (!gSecurityDrops.count(c2.c_str())) cand = c2;
            }
            if (cand.isEmpty()) {
                sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"rng\"}");
                return;
            }
            up.code = cand;
            SD.mkdir("/drops");
            up.sdPath = "/drops/" + up.code + ".bin";
            File nf = SD.open(up.sdPath, FILE_WRITE);
            if (!nf) {
                sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"storage\"}");
                return;
            }
            nf.close();
        }
        std::vector<uint8_t> raw(data.length() * 3 / 4 + 4);
        size_t olen = 0;
        if (mbedtls_base64_decode(raw.data(), raw.size(), &olen,
                                  reinterpret_cast<const uint8_t*>(data.c_str()),
                                  data.length()) != 0) {
            sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_base64\"}");
            return;
        }
        File af = SD.open(up.sdPath, FILE_APPEND);
        if (!af) {
            sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"storage\"}");
            return;
        }
        af.write(raw.data(), olen);
        af.close();
        up.written += olen;
        up.got[part] = 1;
        up.exp = millis() + 600000UL;  // 10 min to deliver the next parts
        if (up.written > 4 * 1024 * 1024) {
            SD.remove(up.sdPath);
            gChunkUploads.erase(upload.c_str());
            sendResp(resp, 413, "application/json", "{\"ok\":false,\"error\":\"file_too_large\"}");
            return;
        }
        bool complete = true;
        for (char g : up.got) if (!g) complete = false;
        if (!complete) {
            String j = String("{\"ok\":true,\"part\":") + String(part) +
                       ",\"complete\":false,\"code\":\"" + up.code + "\"}";
            sendResp(resp, 200, "application/json", j);
            return;
        }
        StoredDrop d;
        d.sdPath = up.sdPath;
        d.size = (uint32_t)up.written;
        d.from = from;
        d.kind = "file";
        d.name = name.c_str();
        d.digest = sha256FileHex(up.sdPath).c_str();
        d.releaseAt = millis() + releaseMin * 60000UL;
        d.exp = d.releaseAt + ttlMin * 60000UL;
        d.onetime = reqArg(req, "onetime") == "1";
        String codeFinal = up.code;
        gSecurityDrops[codeFinal.c_str()] = d;
        logEvent("file_transfer", "UPLOAD_DONE", "SUCCESS", "SUCCESS", "Chunk-Upload abgeschlossen (SD)",
                 logAnonName(name) + " size=" + String(d.size));
        saveDropsMeta();
        gChunkUploads.erase(upload.c_str());
        String json = String("{\"ok\":true,\"code\":\"") + codeFinal + "\",\"from\":\"" +
                      jsonEscape(from) + "\",\"kind\":\"file\",\"expires_in_min\":" +
                      String(ttlMin) + ",\"release_min\":" + String(releaseMin) +
                      ",\"onetime\":" + (d.onetime ? "true" : "false") +
                      ",\"size\":" + String(d.size) + "}";
        sendResp(resp, 200, "application/json", json);
        return;
    }
    String code;
    for (int tries = 0; tries < 10 && code.isEmpty(); ++tries) {
        uint8_t b[4];
        if (!randomBytes(b, 4)) break;
        uint32_t n = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
        String cand = String(100000UL + (n % 900000UL));
        if (!gSecurityDrops.count(cand.c_str())) code = cand;
    }
    if (code.isEmpty()) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"rng\"}");
        return;
    }
    StoredDrop d;
    d.data = data.c_str();
    d.from = from;
    d.kind = kind.c_str();
    d.name = name.c_str();
    d.releaseAt = millis() + releaseMin * 60000UL;
    d.exp = d.releaseAt + ttlMin * 60000UL;
    d.onetime = reqArg(req, "onetime") == "1";
    {
        std::vector<uint8_t> v(data.c_str(), data.c_str() + data.length());
        d.digest = sha256Hex(v).c_str();  // tamper detection for stored payloads
    }
    gSecurityDrops[code.c_str()] = d;
    logEvent("dead_drop", "DROP_CREATED", "SUCCESS", "SUCCESS", "Neuer Drop erstellt",
             "code .." + code.substring(code.length() - 2) + " kind=" + kind);
    saveDropsMeta();
    String json = String("{\"ok\":true,\"code\":\"") + code + "\",\"from\":\"" + jsonEscape(from) +
                  "\",\"kind\":\"" + jsonEscape(d.kind) + "\",\"expires_in_min\":" + String(ttlMin) +
                  ",\"release_min\":" + String(releaseMin) +
                  ",\"onetime\":" + (d.onetime ? "true" : "false") + "}";
    sendResp(resp, 200, "application/json", json);
}

static void handleDropFetch(PsychicRequest* req, PsychicResponse* resp) {
    String code = reqArg(req, "code");
    auto it = gSecurityDrops.find(code.c_str());
    if (it == gSecurityDrops.end()) {
        logEvent("dead_drop", "DROP_DENIED", "WARNING", "ERROR", "Zugriff verweigert: Code unbekannt", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
        sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"code_not_found\"}");
        return;
    }
    if (millis() > it->second.exp) {
        if (it->second.sdPath.length()) SD.remove(it->second.sdPath);
        gSecurityDrops.erase(it);
        saveDropsMeta();
        logEvent("dead_drop", "DROP_EXPIRED", "INFO", "WARNING", "Drop abgelaufen", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
        sendResp(resp, 410, "application/json", "{\"ok\":false,\"error\":\"code_expired\"}");
        return;
    }
    if (millis() < it->second.releaseAt) {
        unsigned long leftS = (it->second.releaseAt - millis()) / 1000UL;
        String j = String("{\"ok\":false,\"error\":\"not_released\",\"left_s\":") + String(leftS) + "}";
        logEvent("dead_drop", "DROP_NOT_RELEASED", "INFO", "INFO", "Drop noch nicht freigegeben", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
        sendResp(resp, 403, "application/json", j);
        return;
    }
    if (it->second.sdPath.length()) {  // large file on SD: hand out download URL
        if (!it->second.digest.empty() &&
            sha256FileHex(it->second.sdPath).c_str() != it->second.digest) {
            SD.remove(it->second.sdPath);
            gSecurityDrops.erase(it);
        saveDropsMeta();
            logEvent("dead_drop", "DROP_TAMPER", "CRITICAL", "ERROR", "Manipulation erkannt (Drop)", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
            sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"tamper_detected\"}");
            return;
        }
        StoredDrop d = it->second;
        unsigned long leftS2 = (d.exp - millis()) / 1000UL;
        String json = String("{\"ok\":true,\"code\":\"") + jsonEscape(code.c_str()) +
                      "\",\"from\":\"" + jsonEscape(d.from) + "\",\"kind\":\"file\",\"name\":\"" +
                      jsonEscape(d.name) + "\",\"onetime\":" + (d.onetime ? "true" : "false") +
                      ",\"left_s\":" + String(leftS2) + ",\"size\":" + String(d.size) +
                      ",\"download_url\":\"/api/drop/download?code=" + code + "\"}";
        logEvent("dead_drop", "DROP_FETCHED", "INFO", "SUCCESS", "Drop abgeholt (SD-Datei)", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
        sendResp(resp, 200, "application/json", json);
        return;
    }
    if (it->second.data.empty() && it->second.dataPath.length()) {
        File df = SD.open(it->second.dataPath);
        if (df) {
            it->second.data = df.readString().c_str();
            df.close();
        }
    }
    {
        std::vector<uint8_t> v(it->second.data.c_str(), it->second.data.c_str() + it->second.data.size());
        if (!it->second.digest.empty() && sha256Hex(v).c_str() != it->second.digest) {
            gSecurityDrops.erase(it);
        saveDropsMeta();
            logEvent("dead_drop", "DROP_TAMPER", "CRITICAL", "ERROR", "Manipulation erkannt (Drop)", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
            sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"tamper_detected\"}");
            return;
        }
    }
    StoredDrop d = it->second;
    unsigned long leftS = (d.exp - millis()) / 1000UL;
    if (d.onetime) gSecurityDrops.erase(it);
        saveDropsMeta();
    String json = String("{\"ok\":true,\"code\":\"") + jsonEscape(code.c_str()) +
                  "\",\"from\":\"" + jsonEscape(d.from) + "\",\"kind\":\"" + jsonEscape(d.kind) +
                  "\",\"name\":\"" + jsonEscape(d.name) + "\",\"onetime\":" +
                  (d.onetime ? "true" : "false") + ",\"left_s\":" + String(leftS) +
                  ",\"data\":\"" + jsonEscape(d.data) + "\"}";
    logEvent("dead_drop", "DROP_FETCHED", "INFO", "SUCCESS", "Drop abgeholt", String("von ") + d.from.c_str());
    sendResp(resp, 200, "application/json", json);
}

static void handleDropDownload(PsychicRequest* req, PsychicResponse* resp) {
    String code = reqArg(req, "code");
    auto it = gSecurityDrops.find(code.c_str());
    if (it == gSecurityDrops.end()) {
        sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"code_not_found\"}");
        return;
    }
    if (millis() > it->second.exp) {
        if (it->second.sdPath.length()) SD.remove(it->second.sdPath);
        gSecurityDrops.erase(it);
        saveDropsMeta();
        sendResp(resp, 410, "application/json", "{\"ok\":false,\"error\":\"code_expired\"}");
        return;
    }
    if (millis() < it->second.releaseAt) {
        sendResp(resp, 403, "application/json", "{\"ok\":false,\"error\":\"not_released\"}");
        return;
    }
    if (!it->second.sdPath.length()) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"not_a_file_drop\"}");
        return;
    }
    if (!it->second.digest.empty() && sha256FileHex(it->second.sdPath).c_str() != it->second.digest) {
        SD.remove(it->second.sdPath);
        gSecurityDrops.erase(it);
        saveDropsMeta();
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"tamper_detected\"}");
        return;
    }
    File f = SD.open(it->second.sdPath);
    if (!f) {
        sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}");
        return;
    }
    bool onetime = it->second.onetime;
    String path = it->second.sdPath;
    logEvent("dead_drop", "DROP_DOWNLOADED", "SUCCESS", "SUCCESS", "Drop heruntergeladen", "code .." + code.substring(code.length() >= 2 ? code.length() - 2 : 0));
    sendFileResp(resp, f, "application/octet-stream");
    f.close();
    if (onetime) {  // one-time read: delete after download
        SD.remove(path);
        gSecurityDrops.erase(code.c_str());
        saveDropsMeta();
    }
}

// ------------------------------------------------------------- device UI ---
enum class Screen {
    Menu, Input, VaultList, DropView, FileList, Notice, Status, VoiceList, VoiceDetail,
    VoiceListen, MediaList, MediaView, SettingsScr, HelpScr, ClockScr, QrScr, PublicChat, LogScr,
    WikiList, WikiRead, NetHome, NetList, NetText,
    QrHome, QrTypeList, QrShow, QrHist, QrSaved, QrSettingsScr, QrFileList
};
enum class Purpose {
    None, ComposeTo, ComposeTitle, ComposeBody, ComposeRelease, ComposeExpire, ComposeOnce,
    ComposePass, VaultPass, FileTo, FileExpire, FilePass, PubMsg,
    QrF1, QrF2, QrF3, QrF4
};

static Screen screen = Screen::Menu;
static Purpose purpose = Purpose::None;
static bool dirty = true;
static int menuSel = 0;
static int listSel = 0;
static int viewScroll = 0;

static String inputBuf, inputTitle, inputLabel, inputError;
static bool inputMasked = false;
static size_t inputMax = 128;

static String composeTo, composeTitle, composeBody, fileTo, filePath;
static unsigned long composeReleaseMin = 0, composeExpireMin = 0, fileExpireMin = 0;
static bool composeOnetime = false;
static std::vector<String> vaultLines, noticeLines;
static String noticeTitle, viewTitle, viewMeta;
static Screen noticeReturn = Screen::Menu;

static std::vector<VoiceChanInfo> voiceList;
static std::vector<std::string> voiceParts;
static int voiceSel = 0;
static String voiceSelCid, voiceSelName;
static String listenCid;
static uint32_t listenSeq = 0;
static unsigned long listenPlayed = 0;
static bool speakerBegun = false, micBegun = false;
static std::vector<String> gMediaFiles;
static int mediaSel = 0, mediaKind = 0, mediaScroll = 0;  // kind: 0 image, 1 audio, 2 txt, 3 txt-edit, 4 info, 5 avi-video
static int mediaImgType = 0;  // 0 jpg, 1 png, 2 bmp (for kind 0)
static int audioMode = 0;     // 0 wav stream, 1 mp3 generator
static bool mediaPlaying = false;
static File mediaPlayFile;
static uint32_t wavRate = 44100, wavDataOff = 0, wavDataLen = 0, wavPos = 0;
static uint16_t wavCh = 1, wavBits = 16;
static uint32_t aviMoviStart = 0, aviDelayMs = 100, aviNextAt = 0;
static bool aviPaused = false;
class SpeakerAudioOutput : public AudioOutput {
  public:
    bool begin() override {
        if (!speakerBegun) { M5Cardputer.Speaker.begin(); speakerBegun = true; }
        return true;
    }
    bool ConsumeSample(int16_t sample[2]) override {
        if (pos_ >= 1024 && !flushBuf()) return false;
        int32_t v = channels == 2 ? (sample[0] + sample[1]) / 2 : sample[0];
        buf_[pos_++] = Amplify((int16_t)v);
        return true;
    }
    void flush() override { flushBuf(); }
    bool stop() override { flushBuf(); return true; }
  private:
    int16_t buf_[1024];
    int pos_ = 0;
    bool flushBuf() {
        if (pos_ == 0) return true;
        if (M5Cardputer.Speaker.isPlaying()) return false;
        M5Cardputer.Speaker.playRaw(buf_, pos_, hertz ? hertz : 16000, false);
        pos_ = 0;
        return true;
    }
};
static AudioGeneratorMP3* mp3Gen = nullptr;
static AudioFileSourceSD* mp3Src = nullptr;
static SpeakerAudioOutput* mp3Out = nullptr;
static int16_t pcmChunk[1024];
static String mediaPath, mediaText, mediaEditBuf;
static std::vector<String> mediaLines;
static std::vector<uint8_t> mediaData;
static unsigned long lastKeyMs = 0;
static int inputCursor = 0;  // text cursor position in inputBuf
static unsigned long lastRepeatMs = 0, repeatStartMs = 0;  // key auto-repeat
static int pubScroll = 0;  // public chat scroll offset (lines from the end)
static size_t lastSeenPub = 0;  // public room size when last viewed on device
static int logSevIdx = 0, logScroll = 0;  // device LOGS screen filter + scroll
static int netSel = 0, netListSel = 0, netScroll = 0;
static String netListTitle, netTextTitle, netTextBody;
static std::vector<String> netListItems;
static std::vector<WikiArticleInfo> wikiArts;
static int wikiSel = 0, wikiScroll = 0;
static String wikiSelId, wikiSelTitle;
static std::vector<String> wikiLines;

static bool gSdReady = false;
static unsigned long lastSdTry = 0, lastSdFailLog = 0;
static bool sdTriedOnce = false;
static std::vector<String> gSdFiles;

static void showNotice(const String& title, const std::vector<String>& lines, Screen ret) {
    noticeTitle = title;
    noticeLines = lines;
    noticeReturn = ret;
    screen = Screen::Notice;
    dirty = true;
}

static void setScreen(Screen s) {
    screen = s;
    dirty = true;
    if (s == Screen::VaultList) {
        refreshVault();
        listSel = std::min(listSel, (int)gVaultFiles.size() - 1);
        if (listSel < 0) listSel = 0;
    }
    if (s == Screen::FileList) {
        listSel = std::min(listSel, (int)gSdFiles.size() - 1);
        if (listSel < 0) listSel = 0;
    }
}

static void startInput(Purpose p, const String& title, const String& label, bool masked, size_t maxLen) {
    purpose = p;
    inputTitle = title;
    inputLabel = label;
    inputBuf = "";
    inputCursor = 0;
    inputError = "";
    inputMasked = masked;
    inputMax = maxLen;
    setScreen(Screen::Input);
}

// SD on the ADV SPI bus (SCK 40 / MISO 39 / MOSI 14 / CS 12, as in the
// official M5Cardputer sdcard example). Failures are NOT latched: retry at
// most every 2 s so inserting the card later still works without reboot.
static bool ensureSd() {
    if (gSdReady) return true;
    if (sdTriedOnce && millis() - lastSdTry < 2000UL) return false;
    lastSdTry = millis();
    if (sdTriedOnce) SD.end();
    sdTriedOnce = true;
    SPI.begin(40, 39, 14, 12);
    gSdReady = SD.begin(12, SPI, 25000000);
    if (gSdReady) {
        Serial.printf("SD mounted: type=%d total=%llu MB used=%llu MB\n", (int)SD.cardType(),
                      SD.totalBytes() / 1024 / 1024, SD.usedBytes() / 1024 / 1024);
        logEvent("system", "SD_MOUNTED", "SUCCESS", "SUCCESS", "microSD erkannt",
                 String(SD.totalBytes() / 1024 / 1024) + " MB");
    } else {
        Serial.println("SD init failed (no card, or not FAT12/16/32 - exFAT is unsupported)");
        if (millis() - lastSdFailLog > 60000UL) {
            lastSdFailLog = millis();
            logEvent("system", "SD_ERROR", "WARNING", "WARNING", "microSD nicht erkannt");
        }
    }
    return gSdReady;
}

bool ddEnsureSd() { return ensureSd(); }

static void refreshSdFiles() {
    gSdFiles.clear();
    if (!gSdReady) return;
    File root = SD.open("/");
    if (!root) return;
    File f = root.openNextFile();
    while (f) {
        String name = f.name();
        if (!f.isDirectory() && f.size() > 0 && f.size() <= kMaxFile)
            gSdFiles.push_back(name.startsWith("/") ? name : "/" + name);
        f = root.openNextFile();
    }
    root.close();
    std::sort(gSdFiles.begin(), gSdFiles.end());
}

static String fileExtLower(const String& path) {
    int dot = path.lastIndexOf('.');
    if (dot < 0) return String("");
    String e = path.substring(dot + 1);
    e.toLowerCase();
    return e;
}
static bool isMediaFile(const String& path) {
    String e = fileExtLower(path);
    return e == "jpg" || e == "jpeg" || e == "png" || e == "gif" || e == "wav" ||
           e == "txt" || e == "mp4" || e == "pdf" || e == "mp3" || e == "docx" ||
           e == "avi" || e == "bmp" || e == "mov";
}

static void refreshMediaFiles() {
    gMediaFiles.clear();
    if (!ensureSd()) return;
    File root = SD.open("/");
    if (!root) return;
    File f = root.openNextFile();
    while (f) {
        String name = f.name();
        if (!f.isDirectory() && isMediaFile(name))
            gMediaFiles.push_back(name.startsWith("/") ? name : "/" + name);
        f = root.openNextFile();
    }
    root.close();
    std::sort(gMediaFiles.begin(), gMediaFiles.end());
}

// ------------------------------------------------------- SD media over web ---
static bool webAuthed(PsychicRequest* req) {
    return !sessionUser(reqArg(req, "token")).empty() || adminAuthorized(req);
}
static void handleFilesList(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureSd()) { sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String json = "{\"files\":[";
    File root = SD.open("/");
    bool first = true;
    if (root) {
        File f = root.openNextFile();
        while (f) {
            String name = f.name();
            if (!f.isDirectory() && isMediaFile(name)) {
                if (!first) json += ",";
                first = false;
                json += String("{\"name\":\"") + jsonEscape(name.startsWith("/") ? name.c_str() : ("/" + name).c_str()) +
                        "\",\"size\":" + String(f.size()) + "}";
            }
            f = root.openNextFile();
        }
        root.close();
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}
static void handleFilesDownload(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    if (!ensureSd()) { sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String path = reqArg(req, "path");
    if (!path.startsWith("/")) path = "/" + path;
    if (path.indexOf("..") >= 0 || !isMediaFile(path)) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_path\"}");
        return;
    }
    File f = SD.open(path);
    if (!f) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    String e = fileExtLower(path);
    const char* mime = "application/octet-stream";
    if (e == "mp4") mime = "video/mp4";
    else if (e == "jpg" || e == "jpeg") mime = "image/jpeg";
    else if (e == "png") mime = "image/png";
    else if (e == "gif") mime = "image/gif";
    else if (e == "wav") mime = "audio/wav";
    else if (e == "txt") mime = "text/plain";
    else if (e == "pdf") mime = "application/pdf";
    else if (e == "avi") mime = "video/x-msvideo";
    else if (e == "bmp") mime = "image/bmp";
    else if (e == "mp3") mime = "audio/mpeg";
    else if (e == "mov") mime = "video/quicktime";
    sendFileResp(resp, f, mime);
    f.close();
}

// Admin-only upload of a file onto the SD card (streamed, not buffered in RAM).
static PsychicUploadCtx gAdminUp;
static void handleAdminUpload(PsychicRequest* req, PsychicResponse* resp) {
    if (!adminAuthorized(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}"); return; }
    if (!ensureSd()) { sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"no_sd\"}"); return; }
    String name = reqArg(req, "name");
    int slash = std::max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
    if (slash >= 0) name = name.substring(slash + 1);
    String clean;
    for (size_t i = 0; i < name.length(); ++i) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        clean += ok ? String(c) : String("_");
    }
    name = clean;
    if (name.isEmpty() || name.length() > 64 || !isMediaFile(name)) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_name\"}");
        return;
    }
    int len = (int)req->contentLength();
    if (len <= 0 || len > 8 * 1024 * 1024) {
        SD.remove("/tmp_admin.bin");
        sendResp(resp, 413, "application/json", "{\"ok\":false,\"error\":\"bad_size\"}");
        return;
    }
    if (gAdminUp.failed || (int)gAdminUp.written != len) {
        SD.remove("/tmp_admin.bin");
        logEvent("file_transfer", "UPLOAD_FAIL", "ERROR", "ERROR", "Admin-Upload abgebrochen", logAnonName(name));
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"incomplete_upload\"}");
        return;
    }
    SD.remove("/" + name);
    if (!SD.rename("/tmp_admin.bin", "/" + name)) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"storage\"}");
        return;
    }
    logEvent("file_transfer", "UPLOAD_DONE", "SUCCESS", "SUCCESS", "Admin-Upload abgeschlossen", logAnonName(name) + " size=" + String(len));
    String json = String("{\"ok\":true,\"name\":\"") + jsonEscape(name.c_str()) +
                  "\",\"size\":" + String(len) + "}";
    sendResp(resp, 200, "application/json", json);
}


// ------------------------------------------------------- QR Code Studio ---
// QR matrices come from the M5GFX encoder (lgfx_qrcode, already linked via
// M5GFX). The three functions are forward-declared here instead of including
// lgfx_qrcode.h, whose generic MODE_*/ECC_* macros would pollute this file.
struct QrCodeRaw {
    uint8_t version, size, ecc, mode, mask;
    uint8_t* modules;
};
extern "C" {
uint16_t lgfx_qrcode_getBufferSize(uint8_t version);
int8_t lgfx_qrcode_initBytes(QrCodeRaw* qrcode, uint8_t* modules, uint8_t version, uint8_t ecc,
                             uint8_t* data, uint16_t length);
}
struct QrMatrix {
    int size = 0;  // modules per side (without quiet zone)
    std::vector<uint8_t> mod;
    bool dark(int x, int y) const {
        if (x < 0 || y < 0 || x >= size || y >= size) return false;
        size_t off = (size_t)y * (size_t)size + (size_t)x;
        return (mod[off >> 3] >> (7 - (off & 7))) & 1;
    }
};
static bool qrEncodeMatrix(const String& payload, int ecc, QrMatrix& out) {
    if (payload.isEmpty() || payload.length() > 1200) return false;
    static uint8_t buf[4096];  // version 40 grid: (177*177+7)/8 = 3916 bytes
    ecc = std::max(0, std::min(3, ecc));  // 0=L 1=M 2=Q 3=H
    for (int v = 1; v <= 40; ++v) {
        QrCodeRaw q;
        memset(&q, 0, sizeof(q));
        int8_t r = lgfx_qrcode_initBytes(&q, buf, (uint8_t)v, (uint8_t)ecc,
                                         (uint8_t*)payload.c_str(), (uint16_t)payload.length());
        if (r >= 0) {
            out.size = q.size;
            out.mod.assign(buf, buf + lgfx_qrcode_getBufferSize((uint8_t)v));
            return true;
        }
    }
    return false;
}

static bool parseHexColor(const String& s, uint32_t& out) {
    String t = s;
    if (t.startsWith("#")) t = t.substring(1);
    if (t.length() != 6) return false;
    char* e = nullptr;
    long v = strtol(t.c_str(), &e, 16);
    if (!e || *e) return false;
    out = (uint32_t)v;
    return true;
}
static uint32_t qrColorOr(const String& s, uint32_t dflt) {
    uint32_t v;
    return parseHexColor(s, v) ? v : dflt;
}
static String hex6(uint32_t v) {
    char b[8];
    snprintf(b, sizeof(b), "%06lX", (unsigned long)(v & 0xFFFFFF));
    return b;
}
static String urlEncQr(const String& s) {
    static const char* h = "0123456789ABCDEF";
    String o;
    for (size_t i = 0; i < s.length(); ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '_' || c == '.' || c == '~';
        if (ok) o += (char)c;
        else { o += '%'; o += h[c >> 4]; o += h[c & 15]; }
    }
    return o;
}

static const char* kQrTypeEn[] = {"Text", "URL", "WiFi", "Contact (vCard)", "Email",
                                  "Phone", "Location", "File", "Dead Drop", "Network"};
static const char* kQrTypeDe[] = {"Text", "URL", "WLAN", "Kontakt (vCard)", "E-Mail",
                                  "Telefon", "Standort", "Datei", "Dead Drop", "Netzwerk"};
static const char* qrTypeName(int t) {
    t = std::max(0, std::min(9, t));
    return langDe ? kQrTypeDe[t] : kQrTypeEn[t];
}
// type: 0 Text 1 URL 2 WiFi 3 Contact 4 Email 5 Phone 6 Location 7 File 8 DeadDrop 9 Network
static String buildQrPayload(int type, const String* f) {
    auto at = [&](int i) { return f ? f[i] : String(""); };
    String f1 = at(0), f2 = at(1), f3 = at(2);
    switch (type) {
        case 1: {
            String u = f1;
            if (u.indexOf("://") < 0) u = "https://" + u;
            return u;
        }
        case 2: {
            auto esc = [](const String& in) {
                String o;
                for (size_t i = 0; i < in.length(); ++i) {
                    char c = in[i];
                    if (c == '\\' || c == ';' || c == ',' || c == ':' || c == '"') o += '\\';
                    o += c;
                }
                return o;
            };
            String auth = f3.isEmpty() ? String("WPA") : f3;
            return "WIFI:T:" + auth + ";S:" + esc(f1) + ";P:" + esc(f2) + ";;";
        }
        case 3:
            return "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:" + f1 + "\r\nTEL:" + f2 +
                   "\r\nEMAIL:" + f3 + "\r\nEND:VCARD";
        case 4: {
            String u = "mailto:" + f1, q;
            if (!f2.isEmpty()) q += "subject=" + urlEncQr(f2);
            if (!f3.isEmpty()) { if (!q.isEmpty()) q += "&"; q += "body=" + urlEncQr(f3); }
            if (!q.isEmpty()) u += "?" + q;
            return u;
        }
        case 5: return "tel:" + f1;
        case 6: return "geo:" + f1 + "," + f2;
        case 7: return "https://192.168.4.1/api/files/download?path=" + urlEncQr(f1);
        case 8: return "https://192.168.4.1/#code=" + f1;  // code only, never plaintext
        case 9: return "WIFI:T:nopass;S:" + String(kApSsid) + ";;";
        default: return f1;
    }
}

struct QrSettings {
    int ecc = 1;           // 0=L 1=M 2=Q 3=H
    int px = 256;          // export size in pixels
    String fg = "000000", bg = "FFFFFF";
};
static QrSettings gQrSet;
static bool kvGet(const String& content, const char* key, String& out) {
    String k = String(key) + "=";
    int i = content.indexOf(k);
    if (i < 0) return false;
    int j = content.indexOf('\n', i);
    out = (j < 0 ? content.substring(i + (int)k.length()) : content.substring(i + (int)k.length(), j));
    out.trim();
    return true;
}
static void qrSettingsLoad() {
    String c, v;
    if (!netStoreRead("/qr/settings.txt", c)) return;
    if (kvGet(c, "ecc", v)) gQrSet.ecc = std::max(0, std::min(3, atoi(v.c_str())));
    if (kvGet(c, "px", v)) { int px = atoi(v.c_str()); if (px >= 64 && px <= 512) gQrSet.px = px; }
    if (kvGet(c, "fg", v) && v.length() == 6) gQrSet.fg = v;
    if (kvGet(c, "bg", v) && v.length() == 6) gQrSet.bg = v;
}
static void qrSettingsSave() {
    String c = "ecc=" + String(gQrSet.ecc) + "\npx=" + String(gQrSet.px) + "\nfg=" + gQrSet.fg +
               "\nbg=" + gQrSet.bg + "\n";
    netStoreWrite("/qr/settings.txt", c);
}

// base64 for history storage (payload may contain newlines/separators)
static String b64Enc(const String& s) {
    size_t need = ((s.length() + 2) / 3) * 4 + 1;
    std::vector<char> dst(need);
    size_t olen = 0;
    if (mbedtls_base64_encode((unsigned char*)dst.data(), need, &olen,
                              (const unsigned char*)s.c_str(), s.length()) != 0) return "";
    return String(dst.data(), (unsigned int)olen);
}
static bool b64Dec(const String& s, String& out) {
    std::vector<uint8_t> dst(s.length() * 3 / 4 + 4);
    size_t olen = 0;
    if (mbedtls_base64_decode(dst.data(), dst.size(), &olen,
                              (const unsigned char*)s.c_str(), s.length()) != 0) return false;
    out = String((const char*)dst.data(), (unsigned int)olen);
    return true;
}
static bool splitNQr(const String& line, char sep, String* parts, int want) {
    int n = 0, start = 0;
    while (n < want - 1) {
        int i = line.indexOf(sep, start);
        if (i < 0) break;
        parts[n++] = line.substring(start, i);
        start = i + 1;
    }
    if (start <= (int)line.length()) parts[n++] = line.substring(start);
    return n == want;
}
struct QrHistEntry {
    unsigned long ts = 0;
    int type = 0, ecc = 1, px = 256;
    String saved = "-";  // "-" or "/qr/qr_<ts>.png"
    String payload;
};
static std::vector<QrHistEntry> qrHistoryLoad() {
    std::vector<QrHistEntry> out;
    String c;
    if (!netStoreRead("/qr/history.txt", c)) return out;
    int start = 0;
    while (start < (int)c.length()) {
        int nl = c.indexOf('\n', start);
        String line = c.substring(start, nl < 0 ? (int)c.length() : nl);
        start = nl < 0 ? (int)c.length() : nl + 1;
        if (line.isEmpty()) continue;
        String parts[6];
        if (!splitNQr(line, '|', parts, 6)) continue;
        QrHistEntry e;
        e.ts = strtoul(parts[0].c_str(), nullptr, 10);
        e.type = std::max(0, std::min(9, atoi(parts[1].c_str())));
        e.ecc = std::max(0, std::min(3, atoi(parts[2].c_str())));
        e.px = std::max(64, std::min(512, atoi(parts[3].c_str())));
        e.saved = parts[4].isEmpty() ? String("-") : parts[4];
        if (!b64Dec(parts[5], e.payload)) continue;
        out.push_back(e);
    }
    return out;
}
static bool qrHistorySaveAll(const std::vector<QrHistEntry>& v) {
    String body;
    for (const auto& e : v) {
        body += String(e.ts) + "|" + String(e.type) + "|" + String(e.ecc) + "|" + String(e.px) +
                "|" + e.saved + "|" + b64Enc(e.payload) + "\n";
    }
    return netStoreWrite("/qr/history.txt", body);
}
static void qrHistoryAppend(int type, const String& payload, int ecc, int px, const String& saved) {
    auto v = qrHistoryLoad();
    QrHistEntry e;
    e.ts = millis();
    e.type = type;
    e.ecc = ecc;
    e.px = px;
    e.saved = saved.isEmpty() ? String("-") : saved;
    e.payload = payload;
    v.push_back(e);
    if ((int)v.size() > 50) v.erase(v.begin(), v.end() - 50);
    qrHistorySaveAll(v);
}

// -------------------------------------------------- PNG / SVG export ------
struct IoSink {
    virtual bool w(const uint8_t* p, size_t n) = 0;
    virtual ~IoSink() {}
};
struct FileSink : IoSink {
    File& f;
    explicit FileSink(File& ff) : f(ff) {}
    bool w(const uint8_t* p, size_t n) override { return n == 0 || f.write(p, n) == n; }
};
struct RespSink : IoSink {
    PsychicResponse* r;
    explicit RespSink(PsychicResponse* rr) : r(rr) {}
    bool w(const uint8_t* p, size_t n) override { if (n) r->sendChunk((uint8_t*)p, n); return true; }
};
static uint32_t pngCrcRaw(uint32_t state, const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        state ^= p[i];
        for (int k = 0; k < 8; ++k) state = (state & 1) ? (0xEDB88320u ^ (state >> 1)) : (state >> 1);
    }
    return state;
}
static bool sinkU32be(IoSink& s, uint32_t v) {
    uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    return s.w(b, 4);
}
static bool pngChunk(IoSink& s, const char* type, const uint8_t* data, size_t len) {
    uint8_t hdr[4];
    memcpy(hdr, type, 4);
    uint32_t crc = 0xFFFFFFFFu;
    crc = pngCrcRaw(crc, hdr, 4);
    if (data && len) crc = pngCrcRaw(crc, data, len);
    crc ^= 0xFFFFFFFFu;
    return sinkU32be(s, (uint32_t)len) && s.w(hdr, 4) && (!len || s.w(data, len)) && sinkU32be(s, crc);
}
// Minimal PNG encoder: 8-bit RGB, zlib with stored (uncompressed) blocks.
// Streams scanline by scanline, so even 512px exports stay low-RAM.
static bool qrWritePng(IoSink& s, const QrMatrix& m, int px, uint32_t fg, uint32_t bg) {
    px = std::max(8, std::min(512, px));
    int N = m.size + 8;  // quiet zone 4 modules per side
    int scale = std::max(1, px / std::max(1, N));
    int W = N * scale;
    static const uint8_t sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    if (!s.w(sig, 8)) return false;
    uint8_t ihdr[13];
    ihdr[0] = (W >> 24) & 255; ihdr[1] = (W >> 16) & 255; ihdr[2] = (W >> 8) & 255; ihdr[3] = W & 255;
    ihdr[4] = ihdr[0]; ihdr[5] = ihdr[1]; ihdr[6] = ihdr[2]; ihdr[7] = ihdr[3];
    ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = ihdr[11] = ihdr[12] = 0;
    if (!pngChunk(s, "IHDR", ihdr, 13)) return false;
    std::vector<uint8_t> idat;
    idat.reserve(40000);
    std::function<bool()> flushIdat = [&]() -> bool {
        if (idat.empty()) return true;
        bool ok = pngChunk(s, "IDAT", idat.data(), idat.size());
        idat.clear();
        return ok;
    };
    std::function<bool(const uint8_t*, size_t)> pushIdat = [&](const uint8_t* p, size_t n) -> bool {
        idat.insert(idat.end(), p, p + n);
        return idat.size() < 32768 || flushIdat();
    };
    uint8_t zh[2] = {0x78, 0x01};
    if (!pushIdat(zh, 2)) return false;
    std::vector<uint8_t> raw;
    raw.reserve(32768);
    std::function<bool(bool)> emitBlock = [&](bool final) -> bool {
        uint8_t h[5];
        uint16_t len = (uint16_t)raw.size();
        uint16_t nl = (uint16_t)~len;
        h[0] = final ? 1 : 0; h[1] = len & 255; h[2] = (len >> 8) & 255;
        h[3] = nl & 255; h[4] = (nl >> 8) & 255;
        return pushIdat(h, 5) && pushIdat(raw.data(), raw.size());
    };
    uint32_t adA = 1, adB = 0;
    uint8_t fgc[3] = {(uint8_t)(fg >> 16), (uint8_t)(fg >> 8), (uint8_t)fg};
    uint8_t bgc[3] = {(uint8_t)(bg >> 16), (uint8_t)(bg >> 8), (uint8_t)bg};
    std::vector<uint8_t> row((size_t)W * 3 + 1);
    for (int y = 0; y < W; ++y) {
        row[0] = 0;
        int my = y / scale - 4;
        for (int x = 0; x < W; ++x) {
            const uint8_t* c = m.dark(x / scale - 4, my) ? fgc : bgc;
            row[1 + (size_t)x * 3] = c[0];
            row[1 + (size_t)x * 3 + 1] = c[1];
            row[1 + (size_t)x * 3 + 2] = c[2];
        }
        for (size_t i = 0; i < row.size(); ++i) { adA = (adA + row[i]) % 65521; adB = (adB + adA) % 65521; }
        raw.insert(raw.end(), row.begin(), row.end());
        if (raw.size() >= 32768) {
            if (!emitBlock(false)) return false;
            raw.clear();
        }
    }
    if (!emitBlock(true)) return false;
    uint32_t adler = (adB << 16) | adA;
    uint8_t ad[4] = {(uint8_t)(adler >> 24), (uint8_t)(adler >> 16), (uint8_t)(adler >> 8), (uint8_t)adler};
    if (!pushIdat(ad, 4)) return false;
    if (!flushIdat()) return false;
    return pngChunk(s, "IEND", nullptr, 0);
}
static bool qrWriteSvg(IoSink& s, const QrMatrix& m, int px, uint32_t fg, uint32_t bg) {
    px = std::max(8, std::min(512, px));
    int N = m.size + 8;
    char head[220];
    snprintf(head, sizeof(head),
             "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%d\" height=\"%d\" viewBox=\"0 0 %d %d\" shape-rendering=\"crispEdges\">",
             px, px, N, N);
    if (!s.w((const uint8_t*)head, strlen(head))) return false;
    String rect = "<rect width=\"" + String(N) + "\" height=\"" + String(N) + "\" fill=\"#" + hex6(bg) + "\"/>";
    if (!s.w((const uint8_t*)rect.c_str(), rect.length())) return false;
    String path = "<path fill=\"#" + hex6(fg) + "\" d=\"";
    if (!s.w((const uint8_t*)path.c_str(), path.length())) return false;
    String buf;
    buf.reserve(8192);
    for (int y = 0; y < m.size; ++y) {
        for (int x = 0; x < m.size; ++x) {
            if (!m.dark(x, y)) continue;
            buf += "M" + String(x + 4) + " " + String(y + 4) + "h1v1h-1z";
            if (buf.length() > 4096) {
                if (!s.w((const uint8_t*)buf.c_str(), buf.length())) return false;
                buf = "";
            }
        }
    }
    if (buf.length() && !s.w((const uint8_t*)buf.c_str(), buf.length())) return false;
    const char* tail = "\"/></svg>";
    return s.w((const uint8_t*)tail, strlen(tail));
}
static bool qrSaveFiles(const String& payload, int type, int ecc, int px, uint32_t fg, uint32_t bg,
                        String& outStem) {
    (void)type;
    if (!ensureSd()) return false;
    SD.mkdir("/qr");
    QrMatrix m;
    if (!qrEncodeMatrix(payload, ecc, m)) return false;
    String stem = "/qr/qr_" + String(millis());
    outStem = stem;
    File pf = SD.open(stem + ".png", FILE_WRITE);
    if (!pf) return false;
    FileSink ps(pf);
    bool ok = qrWritePng(ps, m, px, fg, bg);
    pf.close();
    if (!ok) return false;
    File sf = SD.open(stem + ".svg", FILE_WRITE);
    if (!sf) return false;
    FileSink ss(sf);
    ok = qrWriteSvg(ss, m, px, fg, bg);
    sf.close();
    if (!ok) return false;
    logEvent("qr_studio", "QR_SAVED", "SUCCESS", "SUCCESS", "QR-Code gespeichert", logAnonName(stem + ".png"));
    return true;
}

// QR device-screen state
static int qrSel = 0, qrTypeSel = 0, qrType = 0, qrFieldIdx = 0, qrPickMode = 0, qrPickSel = 0;
static int qrHistSel = 0, qrSavedSel = 0, qrSetSel = 0, qrCurType = 0, qrCurEcc = 1;
static String qrFields[4];
static String qrCurPayload;
static std::vector<QrHistEntry> qrHistEntries;
static std::vector<int> qrSavedIdx;
static void qrRefreshHist() {
    qrHistEntries = qrHistoryLoad();
    qrSavedIdx.clear();
    for (int i = 0; i < (int)qrHistEntries.size(); ++i)
        if (qrHistEntries[i].saved != "-") qrSavedIdx.push_back(i);
}
struct QrFieldSpec {
    const char* en;
    const char* de;
    size_t maxLen;
    bool masked;
};
static const QrFieldSpec kQrTypeFields[10][4] = {
    {{"QR text:", "QR-Text:", 256, false}},
    {{"URL:", "URL:", 256, false}},
    {{"SSID:", "SSID:", 32, false},
     {"Password (empty = open):", "Passwort (leer = offen):", 63, true},
     {"Auth WPA/nopass/WEP:", "Auth WPA/nopass/WEP:", 7, false}},
    {{"Name:", "Name:", 48, false}, {"Phone:", "Telefon:", 32, false}, {"Email:", "E-Mail:", 64, false}},
    {{"To:", "An:", 64, false}, {"Subject:", "Betreff:", 80, false}, {"Body:", "Text:", 256, false}},
    {{"Phone number:", "Telefonnummer:", 32, false}},
    {{"Latitude:", "Breitengrad:", 16, false}, {"Longitude:", "Laengengrad:", 16, false}},
    {{nullptr, nullptr, 0, false}},
    {{"6-digit code:", "6-stelliger Code:", 6, false}},
    {{nullptr, nullptr, 0, false}},
};
static const int kQrTypeFieldCount[10] = {1, 1, 3, 3, 3, 1, 2, 0, 1, 0};
static void showQr(int type, const String& payload) {
    qrCurType = type;
    qrCurPayload = payload;
    qrCurEcc = gQrSet.ecc;
    setScreen(Screen::QrShow);
}
static void qrStartFieldInput() {
    static const Purpose kP[4] = {Purpose::QrF1, Purpose::QrF2, Purpose::QrF3, Purpose::QrF4};
    const QrFieldSpec& sp = kQrTypeFields[qrType][qrFieldIdx];
    startInput(kP[qrFieldIdx], String("QR: ") + qrTypeName(qrType), TR(sp.en, sp.de), sp.masked, sp.maxLen);
}
static void startQrType(int type) {
    qrType = type;
    qrFieldIdx = 0;
    for (int i = 0; i < 4; ++i) qrFields[i] = "";
    if (type == 9) {
        String payload = buildQrPayload(9, qrFields);
        qrHistoryAppend(9, payload, gQrSet.ecc, gQrSet.px, "-");
        showQr(9, payload);
    } else if (type == 7) {
        if (!ensureSd()) {
            showNotice("SD CARD", {"NO MICROSD CARD DETECTED"}, Screen::QrHome);
            return;
        }
        refreshMediaFiles();
        qrPickMode = 0;
        qrPickSel = 0;
        setScreen(Screen::QrFileList);
    } else if (type == 8 && !gSecurityDrops.empty()) {
        qrPickMode = 1;
        qrPickSel = 0;
        setScreen(Screen::QrFileList);
    } else {
        qrStartFieldInput();
    }
}
static bool qrDrawOnDisplay(const String& payload, int ecc, int x0, int y0, int maxPx) {
    auto& d = M5Cardputer.Display;
    QrMatrix m;
    if (!qrEncodeMatrix(payload, ecc, m)) {
        d.setTextColor(TFT_RED, TFT_BLACK);
        d.drawString("QR TOO LONG", x0, y0 + 20);
        d.setTextColor(TFT_WHITE, TFT_BLACK);
        return false;
    }
    int N = m.size + 8;
    int modpx = std::max(1, maxPx / std::max(1, N));
    int W = N * modpx;
    uint32_t fgc = qrColorOr(gQrSet.fg, 0), bgc = qrColorOr(gQrSet.bg, 0xFFFFFF);
    uint16_t fg565 = d.color565((fgc >> 16) & 255, (fgc >> 8) & 255, fgc & 255);
    uint16_t bg565 = d.color565((bgc >> 16) & 255, (bgc >> 8) & 255, bgc & 255);
    d.fillRect(x0, y0, W, W, bg565);
    for (int y = 0; y < m.size; ++y)
        for (int x = 0; x < m.size; ++x)
            if (m.dark(x, y)) d.fillRect(x0 + (x + 4) * modpx, y0 + (y + 4) * modpx, modpx, modpx, fg565);
    return true;
}

// ------------------------------------------------------------ QR web API --
static void qrReadFields(PsychicRequest* req, String* f) {
    f[0] = reqArg(req, "f1");
    f[1] = reqArg(req, "f2");
    f[2] = reqArg(req, "f3");
    f[3] = reqArg(req, "f4");
}
static int qrClampInt(const String& s, int dflt, int lo, int hi) {
    if (s.isEmpty()) return dflt;
    return std::max(lo, std::min(hi, atoi(s.c_str())));
}
static void handleQrPayload(PsychicRequest* req, PsychicResponse* resp) {
    String f[4];
    qrReadFields(req, f);
    int type = qrClampInt(reqArg(req, "type"), 0, 0, 9);
    String payload = buildQrPayload(type, f);
    sendResp(resp, 200, "application/json",
             "{\"ok\":true,\"type\":" + String(type) + ",\"payload\":\"" + jsonEscape(payload.c_str()) + "\"}");
}
static void handleQrExport(PsychicRequest* req, PsychicResponse* resp, bool svg) {
    String f[4];
    qrReadFields(req, f);
    int type = qrClampInt(reqArg(req, "type"), 0, 0, 9);
    int ecc = qrClampInt(reqArg(req, "ecc"), gQrSet.ecc, 0, 3);
    int px = qrClampInt(reqArg(req, "size"), gQrSet.px, 64, 512);
    uint32_t fg = qrColorOr(reqArg(req, "fg"), qrColorOr(gQrSet.fg, 0));
    uint32_t bg = qrColorOr(reqArg(req, "bg"), qrColorOr(gQrSet.bg, 0xFFFFFF));
    String payload = buildQrPayload(type, f);
    QrMatrix m;
    if (!qrEncodeMatrix(payload, ecc, m)) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"too_long\"}");
        return;
    }
    resp->setCode(200);
    resp->setContentType(svg ? "image/svg+xml" : "image/png");
    resp->sendHeaders();
    RespSink sink(resp);
    if (svg) qrWriteSvg(sink, m, px, fg, bg);
    else qrWritePng(sink, m, px, fg, bg);
    resp->finishChunking();
}
static void handleQrSave(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    String f[4];
    qrReadFields(req, f);
    int type = qrClampInt(reqArg(req, "type"), 0, 0, 9);
    int ecc = qrClampInt(reqArg(req, "ecc"), gQrSet.ecc, 0, 3);
    int px = qrClampInt(reqArg(req, "size"), gQrSet.px, 64, 512);
    uint32_t fg = qrColorOr(reqArg(req, "fg"), qrColorOr(gQrSet.fg, 0));
    uint32_t bg = qrColorOr(reqArg(req, "bg"), qrColorOr(gQrSet.bg, 0xFFFFFF));
    String payload = buildQrPayload(type, f);
    String stem;
    if (!qrSaveFiles(payload, type, ecc, px, fg, bg, stem)) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"storage_or_too_long\"}");
        return;
    }
    qrHistoryAppend(type, payload, ecc, px, stem + ".png");
    sendResp(resp, 200, "application/json",
             String("{\"ok\":true,\"png\":\"") + jsonEscape((stem + ".png").c_str()) + "\",\"svg\":\"" +
                 jsonEscape((stem + ".svg").c_str()) + "\"}");
}
static void handleQrShow(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    String f[4];
    qrReadFields(req, f);
    int type = qrClampInt(reqArg(req, "type"), 0, 0, 9);
    int ecc = qrClampInt(reqArg(req, "ecc"), gQrSet.ecc, 0, 3);
    int px = qrClampInt(reqArg(req, "size"), gQrSet.px, 64, 512);
    String fg = reqArg(req, "fg"), bg = reqArg(req, "bg");
    if (fg.length() == 6) gQrSet.fg = fg;
    if (bg.length() == 6) gQrSet.bg = bg;
    gQrSet.ecc = ecc;
    gQrSet.px = px;
    qrSettingsSave();
    String payload = buildQrPayload(type, f);
    QrMatrix m;
    if (!qrEncodeMatrix(payload, ecc, m)) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"too_long\"}");
        return;
    }
    qrHistoryAppend(type, payload, ecc, px, "-");
    qrCurType = type;
    qrCurPayload = payload;
    qrCurEcc = ecc;
    setScreen(Screen::QrShow);
    sendResp(resp, 200, "application/json", "{\"ok\":true}");
}
static String qrEntryJson(const QrHistEntry& e) {
    return "{\"ts\":" + String(e.ts) + ",\"type\":" + String(e.type) + ",\"ecc\":" + String(e.ecc) +
           ",\"size\":" + String(e.px) + ",\"saved\":\"" + jsonEscape(e.saved.c_str()) +
           "\",\"payload\":\"" + jsonEscape(e.payload.c_str()) + "\"}";
}
static void handleQrHistory(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    auto v = qrHistoryLoad();
    String json = "{\"entries\":[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) json += ",";
        json += qrEntryJson(v[i]);
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}
static void handleQrSaved(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    auto v = qrHistoryLoad();
    String json = "{\"entries\":[";
    bool first = true;
    for (const auto& e : v) {
        if (e.saved == "-") continue;
        if (!first) json += ",";
        first = false;
        json += qrEntryJson(e);
    }
    json += "]}";
    sendResp(resp, 200, "application/json", json);
}
static void handleQrDelete(PsychicRequest* req, PsychicResponse* resp) {
    if (!webAuthed(req)) { sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}"); return; }
    unsigned long ts = strtoul(reqArg(req, "ts").c_str(), nullptr, 10);
    auto v = qrHistoryLoad();
    bool found = false;
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i].ts == ts) {
            if (v[i].saved != "-" && ensureSd()) {
                SD.remove(v[i].saved);
                String svg = v[i].saved;
                if (svg.endsWith(".png")) svg = svg.substring(0, svg.length() - 4) + ".svg";
                SD.remove(svg);
            }
            v.erase(v.begin() + (long)i);
            found = true;
            break;
        }
    }
    if (!found) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    qrHistorySaveAll(v);
    qrRefreshHist();
    sendResp(resp, 200, "application/json", "{\"ok\":true}");
}
static void qrSetup(PsychicHttpServer& srv) {
    srv.on("/api/qr/payload", [](PsychicRequest* req, PsychicResponse* resp) { handleQrPayload(req, resp); return ESP_OK; });
    srv.on("/api/qr/png", [](PsychicRequest* req, PsychicResponse* resp) { handleQrExport(req, resp, false); return ESP_OK; });
    srv.on("/api/qr/svg", [](PsychicRequest* req, PsychicResponse* resp) { handleQrExport(req, resp, true); return ESP_OK; });
    srv.on("/api/qr/save", [](PsychicRequest* req, PsychicResponse* resp) { handleQrSave(req, resp); return ESP_OK; });
    srv.on("/api/qr/show", [](PsychicRequest* req, PsychicResponse* resp) { handleQrShow(req, resp); return ESP_OK; });
    srv.on("/api/qr/history", [](PsychicRequest* req, PsychicResponse* resp) { handleQrHistory(req, resp); return ESP_OK; });
    srv.on("/api/qr/saved", [](PsychicRequest* req, PsychicResponse* resp) { handleQrSaved(req, resp); return ESP_OK; });
    srv.on("/api/qr/delete", [](PsychicRequest* req, PsychicResponse* resp) { handleQrDelete(req, resp); return ESP_OK; });
}

// -------------------------------------------------------------- drawing ---
static void header(const String& title) {
    auto& d = M5Cardputer.Display;
    d.fillScreen(TFT_BLACK);
    d.setTextSize(1);
    d.setTextColor(TFT_CYAN, TFT_BLACK);
    d.drawString(title, 6, 4);
    d.drawFastHLine(0, 16, d.width(), TFT_CYAN);
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}
static void footer(const String& s) {
    auto& d = M5Cardputer.Display;
    d.setTextColor(TFT_DARKGREY, TFT_BLACK);
    d.drawString(s, 6, d.height() - 14);
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}
static void line(const String& s, int row, uint16_t color = TFT_WHITE) {
    auto& d = M5Cardputer.Display;
    d.setTextColor(color, TFT_BLACK);
    d.drawString(s.substring(0, 40), 6, 22 + row * 11);
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}

static void drawSelList(const std::vector<String>& items, int selIdx) {
    auto& d = M5Cardputer.Display;
    if (items.empty()) { line("(empty)", 0, TFT_DARKGREY); return; }
    int page = selIdx / 6;
    for (int i = page * 6; i < std::min((int)items.size(), page * 6 + 6); ++i) {
        bool sel = i == selIdx;
        d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
        d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
        d.drawString(items[i].substring(0, 38), 16, 22 + (i - page * 6) * 13);
    }
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}

static void navArrows(const Keyboard_Class::KeysState& st, int& idx, int count, bool wrapSel = true) {
    if (count <= 0) return;
    if (st.up) idx = wrapSel ? (idx - 1 + count) % count : std::max(0, idx - 1);
    if (st.down) idx = wrapSel ? (idx + 1) % count : std::min(count - 1, idx + 1);
    if (st.left) idx = wrapSel ? (idx - 6 + count) % count : std::max(0, idx - 6);
    if (st.right) idx = wrapSel ? (idx + 6) % count : std::min(count - 1, idx + 6);
    for (char c : st.word)
        if (c >= '1' && c <= '9') { int n = c - '1'; if (n < count) idx = n; }
}

static void drawScreen() {
    auto& d = M5Cardputer.Display;
    const char* items[] = {TR("01 CREATE + SEND", "01 ERSTELLEN + SENDEN"),
                           TR("02 MESSAGE VAULT", "02 NACHRICHTEN-TRESOR"),
                           TR("03 SEND FILE (SD)", "03 DATEI SENDEN (SD)"),
                           TR("04 DEVICE STATUS", "04 GERAETE-STATUS"),
                           TR("05 VOICE CHANNELS", "05 VOICE-KANAELE"),
                           TR("06 MEDIA FILES", "06 MEDIEN-DATEIEN"),
                           TR("07 SETTINGS", "07 EINSTELLUNGEN"),
                           TR("08 PUBLIC CHAT", "08 OEFFENTLICHER CHAT"),
                           TR("09 LOGS", "09 PROTOKOLLE"),
                           TR("10 POCKET WIKI", "10 TASCHEN-WIKI"),
                           TR("11 NETWORK MANAGEMENT", "11 NETZWERK"),
                           TR("12 QR CODE STUDIO", "12 QR-CODE-STUDIO")};
    switch (screen) {
        case Screen::Menu: {
            header("DIGITAL DEAD DROP");
            line("SYSTEM STATUS: SECURE", 0, TFT_GREEN);
            line(String("VAULT FILES: ") + gVaultFiles.size(), 1);
            line("ENCRYPTION: AES-256-GCM", 2);
            int startIdx = menuSel > 4 ? menuSel - 4 : 0;
            for (int i = startIdx; i < std::min(startIdx + 5, 12); ++i) {
                bool sel = (i == menuSel);
                int y = 58 + (i - startIdx) * 12;
                d.setTextColor(sel ? TFT_GREEN : TFT_CYAN, TFT_BLACK);
                d.drawString(sel ? ">" : " ", 6, y);
                String label = items[i];
                if (i == 7) {  // public chat unread badge
                    int unread = (int)gPublicRoom.size() - (int)lastSeenPub;
                    if (unread > 0) label += " (" + String(unread) + ")";
                }
                d.drawString(label, 16, y);
            }
            d.setTextColor(TFT_WHITE, TFT_BLACK);
            footer(TR("UP/DOWN + ENTER   WEB: 192.168.4.1", "HOCH/RUNTER + ENTER   WEB: 192.168.4.1"));
            break;
        }
        case Screen::Input: {
            header(inputTitle);
            line(inputLabel, 0, TFT_CYAN);
            String shown = inputBuf;
            if (inputMasked) {
                shown = "";
                for (size_t i = 0; i < inputBuf.length(); ++i) shown += '*';
            }
            int cur = std::min(inputCursor, (int)shown.length());
            int tailStart = std::max(0, cur - 30);
            if (tailStart > 0) shown = shown.substring(tailStart);
            int curPos = std::min(cur - tailStart, (int)shown.length());
            shown = shown.substring(0, curPos) + "|" + shown.substring(curPos);
            auto lines = wrapText(shown, 38);
            int showFrom = std::max(0, (int)lines.size() - 3);
            for (int i = showFrom; i < (int)lines.size(); ++i) line(lines[i], 2 + (i - showFrom), TFT_GREEN);
            line(String("CHARS: ") + inputBuf.length() + "/" + inputMax, 6, TFT_DARKGREY);
            if (!inputError.isEmpty()) line(inputError, 7, TFT_RED);
            footer("ENTER=NEXT/STORE  ESC=CANCEL  DEL=BACK");
            break;
        }
        case Screen::VaultList: {
            header(TR("MESSAGE VAULT", "NACHRICHTEN-TRESOR"));
            if (gVaultFiles.empty()) {
                line("NO ENCRYPTED MESSAGES", 0, TFT_RED);
                line("CREATE AND SEND ONE FIRST", 1);
            } else {
                int page = listSel / 6;
                for (int i = page * 6; i < std::min((int)gVaultFiles.size(), page * 6 + 6); ++i) {
                    bool sel = (i == listSel);
                    d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                    d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
                    String label = baseName(gVaultFiles[i]).substring(0, 22);
                    unsigned long created, relMin, expMin;
                    bool onetime;
                    if (readDropMeta(gVaultFiles[i], created, relMin, expMin, onetime)) {
                        if (!dropReleasedAt(created, relMin)) label += " [LOCKED]";
                        if (onetime) label += " [1-READ]";
                    }
                    d.drawString(label, 16, 22 + (i - page * 6) * 13);
                }
                d.setTextColor(TFT_WHITE, TFT_BLACK);
            }
            footer("ENTER=OPEN  DEL=DELETE  ESC=MENU");
            break;
        }
        case Screen::DropView: {
            header("MESSAGE");
            line(viewTitle.substring(0, 38), 0, TFT_CYAN);
            line(viewMeta.substring(0, 38), 1, TFT_GREEN);
            for (int i = 0; i < 6; ++i) {
                int idx = viewScroll + i;
                if (idx < (int)vaultLines.size()) line(vaultLines[idx], 3 + i);
            }
            footer("UP/DOWN=SCROLL  ESC=MENU");
            break;
        }
        case Screen::FileList: {
            header(TR("SEND FILE FROM SD", "DATEI SENDEN (SD)"));
            if (gSdFiles.empty()) {
                line("NO FILES <=16KB ON SD", 0, TFT_RED);
            } else {
                int page = listSel / 6;
                for (int i = page * 6; i < std::min((int)gSdFiles.size(), page * 6 + 6); ++i) {
                    bool sel = (i == listSel);
                    d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                    d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
                    d.drawString(baseName(gSdFiles[i]).substring(0, 30), 16, 22 + (i - page * 6) * 13);
                }
                d.setTextColor(TFT_WHITE, TFT_BLACK);
            }
            footer("ENTER=SELECT  ESC=MENU");
            break;
        }
        case Screen::VoiceList: {
            voiceList = voiceChannelsSnapshot();
            if (voiceSel >= (int)voiceList.size()) voiceSel = std::max(0, (int)voiceList.size() - 1);
            header(TR("VOICE CHANNELS", "VOICE-KANAELE"));
            if (voiceList.empty()) {
                line("NO CHANNELS", 0, TFT_RED);
                line("CREATE ONE IN THE BROWSER", 1);
            } else {
                int page = voiceSel / 6;
                for (int i = page * 6; i < std::min((int)voiceList.size(), page * 6 + 6); ++i) {
                    bool sel = (i == voiceSel);
                    d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                    d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
                    String label = voiceList[i].name.substring(0, 20) + " (" +
                                   String(voiceList[i].present) + "/" + String(voiceList[i].members) + ")" +
                                   (voiceList[i].prot ? " [CODE]" : "");
                    d.drawString(label, 16, 22 + (i - page * 6) * 13);
                }
                d.setTextColor(TFT_WHITE, TFT_BLACK);
            }
            footer("ENTER=PARTICIPANTS  ESC=MENU");
            break;
        }
        case Screen::VoiceDetail: {
            voiceParts = voiceParticipantsSnapshot(voiceSelCid);
            header(voiceSelName.length() ? voiceSelName : String("CHANNEL"));
            if (voiceParts.empty()) {
                line("NO ONE ONLINE", 0, TFT_RED);
            } else {
                for (int i = 0; i < (int)voiceParts.size() && i < 8; ++i)
                    line(String(i + 1) + ". " + String(voiceParts[i].c_str()), i);
            }
            footer("ENTER=LISTEN LIVE  ESC=BACK");
            break;
        }
        case Screen::VoiceListen: {
            header(voiceSelName.length() ? voiceSelName : String("CHANNEL"));
            line("LISTENING LIVE", 0, TFT_GREEN);
            line("ON CARDPUER SPEAKER", 1);
            line(String("FRAMES PLAYED: ") + listenPlayed, 2);
            line("VISIBLE AS: cardputer", 3, TFT_CYAN);
            footer("ESC=STOP LISTENING");
            break;
        }
        case Screen::MediaList: {
            refreshMediaFiles();
            if (mediaSel >= (int)gMediaFiles.size()) mediaSel = std::max(0, (int)gMediaFiles.size() - 1);
            header(TR("MEDIA FILES", "MEDIEN-DATEIEN"));
            if (gMediaFiles.empty()) {
                if (!gSdReady) line(TR("SD INIT FAILED - INSERT FAT32 CARD", "SD FEHLER - FAT32 KARTE EINLEGEN"), 0, TFT_RED);
                else line(TR("NO MEDIA FILES ON SD", "KEINE MEDIEN AUF SD"), 0, TFT_RED);
                line("JPG / WAV / TXT / MP4", 1);
            } else {
                int page = mediaSel / 6;
                for (int i = page * 6; i < std::min((int)gMediaFiles.size(), page * 6 + 6); ++i) {
                    bool sel = (i == mediaSel);
                    d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                    d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
                    d.drawString(baseName(gMediaFiles[i]).substring(0, 36), 16, 22 + (i - page * 6) * 13);
                }
                d.setTextColor(TFT_WHITE, TFT_BLACK);
            }
            footer(TR("ENTER=OPEN  S=STRIP METADATA  ESC=MENU", "ENTER=OEFFNEN  S=METADATEN ENTFERNEN  ESC=MENU"));
            break;
        }
        case Screen::MediaView: {
            if (mediaKind == 0) {
                header(baseName(mediaPath));
                if (!mediaData.empty()) {
                    if (mediaImgType == 1)
                        d.drawPng(mediaData.data(), (uint32_t)mediaData.size(), 0, 18, 240, 100, 0, 0, 1.0f);
                    else if (mediaImgType == 2)
                        d.drawBmp(mediaData.data(), (uint32_t)mediaData.size(), 0, 18, 240, 100, 0, 0, 1.0f);
                    else
                        d.drawJpg(mediaData.data(), (uint32_t)mediaData.size(), 0, 18, 240, 100, 0, 0, 1.0f);
                }
                footer("ESC=BACK");
            } else if (mediaKind == 1) {
                header(baseName(mediaPath));
                line(mediaPlaying ? "PLAYING..." : "FINISHED", 0, TFT_GREEN);
                line(audioMode == 1 ? "MP3 FILE" : "WAV FILE", 1);
                footer("ESC=STOP + BACK");
            } else if (mediaKind == 5) {
                header(baseName(mediaPath));
                line(mediaPlaying ? (aviPaused ? "PAUSED" : "PLAYING...") : "FINISHED", 0, TFT_GREEN);
                line("MJPEG AVI", 1);
                footer("ENTER=PAUSE/PLAY  ESC=STOP");
            } else if (mediaKind == 3) {
                header(baseName(mediaPath) + " EDIT");
                auto lines = wrapText(mediaEditBuf, 38);
                int from = std::max(0, (int)lines.size() - 7);
                for (int i = from; i < (int)lines.size(); ++i) line(lines[i], i - from);
                footer(TR("TYPE, ENTER=SAVE, ESC=CANCEL", "TIPPEN, ENTER=SPEICHERN, ESC=ABBRUCH"));
            } else if (mediaKind == 2) {
                header(baseName(mediaPath));
                for (int i = 0; i < 8; ++i) {
                    int idx = mediaScroll + i;
                    if (idx < (int)mediaLines.size()) line(mediaLines[idx], i);
                }
                footer(TR("ENTER=EDIT  ESC=BACK", "ENTER=BEARBEITEN  ESC=ZURUECK"));
            } else {
                header(baseName(mediaPath));
                line(mediaText, 0, TFT_CYAN);
                line(TR("NO PLAYBACK ON DEVICE", "KEINE WIEDERGABE AUF GERAET"), 1, TFT_RED);
                line(TR("DOWNLOAD VIA BROWSER (SEND TAB)", "UEBER BROWSER LADEN (SENDEN-TAB)"), 2);
                footer("ESC=BACK");
            }
            break;
        }
        case Screen::SettingsScr: {
            header(TR("SETTINGS", "EINSTELLUNGEN"));
            line(String(TR("LANGUAGE", "SPRACHE")) + ": " + (langDe ? "DEUTSCH" : "ENGLISH"), 0, TFT_GREEN);
            line(String("BATTERY: ") + String(M5Cardputer.Power.getBatteryLevel()) + "%", 1);
            line("AP: DIGITAL DEAD DROP (OPEN)", 2);
            line(String("CRYPTO: ") + (gCryptoOk ? "OK" : "FAIL"), 3, gCryptoOk ? TFT_GREEN : TFT_RED);
            footer(TR("ENTER=TOGGLE LANGUAGE  ESC=MENU", "ENTER=SPRACHE WECHSELN  ESC=MENU"));
            break;
        }
        case Screen::HelpScr: {
            header(TR("HELP / KEYS", "HILFE / TASTEN"));
            line(TR("ARROW KEYS ; , . / : MOVE", "PFEILTASTEN ; , . / : BEWEGEN"), 0);
            line("FN + ARROWS: IN TEXT FIELDS", 1);
            line("ENTER: OK", 2);
            line("` = ESC (BACK)", 3);
            line("DEL: DELETE (VAULT)", 4);
            line(TR("VOICE: HOLD ENTER = TALK", "VOICE: ENTER HALTEN = SPRECHEN"), 5);
            line("?: HELP", 6);
            footer("ESC=MENU");
            break;
        }
        case Screen::ClockScr: {
            d.fillScreen(TFT_BLACK);
            unsigned long s = millis() / 1000UL;
            char buf[16];
            snprintf(buf, sizeof(buf), "%02lu:%02lu:%02lu", s / 3600UL, (s / 60UL) % 60UL, s % 60UL);
            d.setTextSize(2);
            d.setTextColor(TFT_CYAN, TFT_BLACK);
            d.drawString(buf, 36, 48);
            d.setTextSize(1);
            d.setTextColor(TFT_GREEN, TFT_BLACK);
            d.drawString(String("BATTERY ") + String(M5Cardputer.Power.getBatteryLevel()) + "%", 72, 84);
            d.setTextColor(TFT_DARKGREY, TFT_BLACK);
            d.drawString(TR("PRESS ANY KEY", "TASTE DRUECKEN"), 66, 108);
            d.setTextColor(TFT_WHITE, TFT_BLACK);
            break;
        }
        case Screen::QrScr: {
            d.fillScreen(TFT_WHITE);
            d.setTextColor(TFT_BLACK, TFT_WHITE);
            d.qrcode("WIFI:T:nopass;S:DIGITAL DEAD DROP;;", 70, 14, 100, 3);
            d.setTextColor(TFT_BLACK, TFT_WHITE);
            d.drawString(TR("SCAN TO JOIN WLAN", "SCANNEN FUERS WLAN"), 48, 118);
            d.setTextColor(TFT_WHITE, TFT_BLACK);
            break;
        }
        case Screen::PublicChat: {
            header(TR("PUBLIC CHAT", "OEFFENTLICHER CHAT"));
            lastSeenPub = gPublicRoom.size();
            std::vector<String> lines;
            for (const auto& e : gPublicRoom) {
                auto w = wrapText(String(e.from.c_str()) + ": " + String(e.data.c_str()), 38);
                lines.insert(lines.end(), w.begin(), w.end());
            }
            if (lines.empty()) {
                line(TR("NO MESSAGES YET", "NOCH KEINE NACHRICHTEN"), 0, TFT_RED);
            } else {
                int maxScroll = std::max(0, (int)lines.size() - 8);
                if (pubScroll > maxScroll) pubScroll = maxScroll;
                int endLine = (int)lines.size() - pubScroll;
                int startLine = std::max(0, endLine - 8);
                for (int i = startLine; i < endLine; ++i) line(lines[i], i - startLine);
            }
            footer(TR("ENTER=WRITE  ESC=MENU", "ENTER=SCHREIBEN  ESC=MENU"));
            break;
        }
        case Screen::LogScr: {
            static const char* sevNames[] = {"ALL", "CRITICAL", "ERROR", "WARNING", "SUCCESS", "INFO"};
            String sev = logSevIdx == 0 ? String("") : String(sevNames[logSevIdx]);
            auto entries = eventLogRecent(60, sev);
            if (logScroll > (int)entries.size()) logScroll = entries.size();
            header(String(TR("LOGS", "PROTOKOLLE")) + ": " + sevNames[logSevIdx]);
            if (entries.empty()) {
                line(TR("NO LOG ENTRIES", "KEINE EINTRAGE"), 0, TFT_RED);
            } else {
                for (int i = 0; i < 4; ++i) {
                    int idx = logScroll + i;
                    if (idx >= (int)entries.size()) break;
                    const auto& e = entries[idx];
                    unsigned long s = e.ts < 0 ? 0 : (unsigned long)e.ts;
                    char tb[16];
                    snprintf(tb, sizeof(tb), "T+%02lu:%02lu:%02lu", s / 3600UL, (s / 60UL) % 60UL, s % 60UL);
                    uint16_t col = TFT_CYAN;
                    if (e.sev == "CRITICAL" || e.sev == "ERROR") col = TFT_RED;
                    else if (e.sev == "WARNING") col = TFT_YELLOW;
                    else if (e.sev == "SUCCESS") col = TFT_GREEN;
                    line(String(tb) + " [" + e.sev + "] " + e.type, i * 2, col);
                    String second = e.msg;
                    if (e.detail.length()) second += " - " + e.detail;
                    line(second, i * 2 + 1);
                }
            }
            footer(TR("ENTER=FILTER  ARROWS=SCROLL  ESC=MENU", "ENTER=FILTER  PFEILE=BLATTERN  ESC=MENU"));
            break;
        }
        case Screen::WikiList: {
            wikiArts = wikiListForDevice(60);
            if (wikiSel >= (int)wikiArts.size()) wikiSel = std::max(0, (int)wikiArts.size() - 1);
            header(TR("POCKET WIKI", "TASCHEN-WIKI"));
            if (wikiArts.empty()) {
                line(TR("NO ARTICLES - IMPORT VIA WEB TAB", "KEINE ARTIKEL - IMPORT UEBER WEB"), 0, TFT_RED);
            } else {
                int page = wikiSel / 6;
                for (int i = page * 6; i < std::min((int)wikiArts.size(), page * 6 + 6); ++i) {
                    bool sel = (i == wikiSel);
                    d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                    d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
                    d.drawString(wikiArts[i].title.substring(0, 36), 16, 22 + (i - page * 6) * 13);
                }
                d.setTextColor(TFT_WHITE, TFT_BLACK);
            }
            footer(TR("ENTER=READ  ESC=MENU", "ENTER=LESEN  ESC=MENU"));
            break;
        }
        case Screen::WikiRead: {
            header(wikiSelTitle.length() ? wikiSelTitle : String("WIKI"));
            for (int i = 0; i < 8; ++i) {
                int idx = wikiScroll + i;
                if (idx < (int)wikiLines.size()) line(wikiLines[idx], i);
            }
            footer(TR("ARROWS=SCROLL  ESC=BACK", "PFEILE=BLATTERN  ESC=ZURUECK"));
            break;
        }
        case Screen::NetHome: {
            header(TR("NETWORK MANAGEMENT", "NETZWERK"));
            std::vector<String> items = {TR("01 Network Status", "01 Netzwerk-Status"),
                                         TR("02 Accounts", "02 Konten"),
                                         TR("03 Registered Devices", "03 Registrierte Geraete"),
                                         TR("04 Storage Status", "04 Speicher-Status"),
                                         TR("05 Create Backup", "05 Backup erstellen"),
                                         TR("06 Restore Backup", "06 Backup wiederherstellen"),
                                         TR("07 Export Network", "07 Netzwerk exportieren"),
                                         TR("08 Network Migration", "08 Netzwerk-Migration"),
                                         TR("09 Recovery Status", "09 Wiederherstellung")};
            drawSelList(items, netSel);
            footer("ENTER=OPEN  ESC=MENU");
            break;
        }
        case Screen::NetList: {
            header(netListTitle);
            drawSelList(netListItems, netListSel);
            footer("ESC=BACK");
            break;
        }
        case Screen::NetText: {
            header(netTextTitle);
            auto lines = wrapText(netTextBody, 38);
            int maxScroll = std::max(0, (int)lines.size() - 8);
            if (netScroll > maxScroll) netScroll = maxScroll;
            for (int i = 0; i < 8; ++i) {
                int idx = netScroll + i;
                if (idx < (int)lines.size()) line(lines[idx], i);
            }
            footer("ARROWS=SCROLL  ESC=BACK");
            break;
        }
        case Screen::QrHome: {
            header("QR CODE STUDIO");
            std::vector<String> items = {TR("01 Generate QR", "01 QR erzeugen"),
                                         TR("02 WiFi QR", "02 WLAN-QR"),
                                         TR("03 Network QR", "03 Netzwerk-QR"),
                                         TR("04 Dead Drop QR", "04 Dead-Drop-QR"),
                                         TR("05 File QR", "05 Datei-QR"),
                                         TR("06 Scan QR", "06 QR scannen"),
                                         TR("07 QR History", "07 QR-Verlauf"),
                                         TR("08 Saved QR Codes", "08 Gespeicherte QRs"),
                                         TR("09 Settings", "09 Einstellungen")};
            drawSelList(items, qrSel);
            footer(TR("ENTER=OPEN  ESC=MENU", "ENTER=OEFFNEN  ESC=MENU"));
            break;
        }
        case Screen::QrTypeList: {
            header(TR("CHOOSE QR TYPE", "QR-TYP WAEHLEN"));
            std::vector<String> items;
            for (int i = 0; i < 10; ++i) items.push_back(String(i + 1) + " " + qrTypeName(i));
            drawSelList(items, qrTypeSel);
            footer("ENTER=SELECT  ESC=BACK");
            break;
        }
        case Screen::QrShow: {
            header(String("QR: ") + qrTypeName(qrCurType));
            qrDrawOnDisplay(qrCurPayload, qrCurEcc, 6, 20, 92);
            d.setTextColor(TFT_GREEN, TFT_BLACK);
            d.drawString(String("ECC: ") + "LMQH"[qrCurEcc], 106, 22);
            d.setTextColor(TFT_WHITE, TFT_BLACK);
            auto plines = wrapText(qrCurPayload, 17);
            for (int i = 0; i < (int)plines.size() && i < 6; ++i)
                d.drawString(plines[i], 106, 34 + i * 11);
            footer(TR("S=SAVE SD  ESC=BACK", "S=AUF SD SPEICHERN  ESC=ZURUECK"));
            break;
        }
        case Screen::QrHist: {
            header(TR("QR HISTORY", "QR-VERLAUF"));
            std::vector<String> items;
            for (auto& e : qrHistEntries)
                items.push_back(String(qrTypeName(e.type)) + ": " + e.payload.substring(0, 24));
            drawSelList(items, qrHistSel);
            footer(TR("ENTER=SHOW  DEL=DELETE  ESC=BACK", "ENTER=ZEIGEN  DEL=LOESCHEN  ESC=ZURUECK"));
            break;
        }
        case Screen::QrSaved: {
            header(TR("SAVED QR CODES", "GESPEICHERTE QR-CODES"));
            std::vector<String> items;
            for (int idx : qrSavedIdx) items.push_back(baseName(qrHistEntries[idx].saved));
            drawSelList(items, qrSavedSel);
            footer(TR("ENTER=SHOW  ESC=BACK", "ENTER=ZEIGEN  ESC=ZURUECK"));
            break;
        }
        case Screen::QrSettingsScr: {
            header(TR("QR SETTINGS (SD)", "QR-EINSTELLUNGEN (SD)"));
            static const char* eccNames[] = {"L", "M", "Q", "H"};
            static const char* fgPresets[] = {"000000", "000080", "8B0000", "006400", "4B0082"};
            static const char* bgPresets[] = {"FFFFFF", "000000", "FFFACD", "E0FFFF", "FFE4E1"};
            (void)fgPresets; (void)bgPresets;
            String fgU = gQrSet.fg; fgU.toUpperCase();
            String bgU = gQrSet.bg; bgU.toUpperCase();
            std::vector<String> items = {
                String("ECC: ") + eccNames[std::max(0, std::min(3, gQrSet.ecc))],
                String("EXPORT SIZE: ") + gQrSet.px + " px",
                "FOREGROUND: #" + fgU,
                "BACKGROUND: #" + bgU,
            };
            drawSelList(items, qrSetSel);
            footer(TR("ENTER=CHANGE  ESC=BACK", "ENTER=AENDERN  ESC=ZURUECK"));
            break;
        }
        case Screen::QrFileList: {
            header(qrPickMode == 0 ? TR("FILE QR - CHOOSE FILE", "DATEI-QR - DATEI WAEHLEN")
                                   : TR("DEAD DROP QR - CHOOSE CODE", "DEAD-DROP-QR - CODE WAEHLEN"));
            std::vector<String> items;
            if (qrPickMode == 0) {
                for (auto& fn : gMediaFiles) items.push_back(baseName(fn));
            } else {
                for (auto& kv : gSecurityDrops) items.push_back(String("code ..") + String(kv.first.c_str()).substring(4));
            }
            drawSelList(items, qrPickSel);
            footer("ENTER=SELECT  ESC=BACK");
            break;
        }
        case Screen::Notice: {
            header(noticeTitle);
            for (int i = 0; i < (int)noticeLines.size() && i < 8; ++i) line(noticeLines[i], i);
            footer("ENTER=BACK");
            break;
        }
        case Screen::Status: {
            header(TR("DEVICE STATUS", "GERAETE-STATUS"));
            line(String("AP: ") + kApSsid + "  " + String(M5Cardputer.Power.getBatteryLevel()) + "%", 0, TFT_GREEN);
            line("AP IP: 192.168.4.1 (OPEN)", 1);
            line(String("CLIENTS: ") + WiFi.softAPgetStationNum(), 2);
            line(String("VAULT: ") + gVaultFiles.size() + " FILES", 3);
            if (SPIFFS.totalBytes() > 0)
                line(String("FLASH USED: ") + (SPIFFS.usedBytes() / 1024) + "/" +
                         (SPIFFS.totalBytes() / 1024) + " KB", 4);
            line(String("FREE RAM: ") + (ESP.getFreeHeap() / 1024) + " KB", 5);
            line(String("UPTIME: ") + (millis() / 1000) + " S", 6);
            line(gDeviceAdmin ? "ADMIN: AUTO-LOGIN OK" : "ADMIN: NOT LOGGED IN", 7,
                 gDeviceAdmin ? TFT_GREEN : TFT_RED);
            line(String("CRYPTO: ") + (gCryptoOk ? "OK" : "FAIL"), 8,
                 gCryptoOk ? TFT_GREEN : TFT_RED);
            footer("Q = WLAN QR CODE   ESC=MENU");
            break;
        }
    }
}

// ----------------------------------------------------------------- flows ---
static bool parseMinutesInput(const String& s, unsigned long cap, unsigned long& out) {
    out = 0;
    if (s.isEmpty()) return true;  // empty = 0 (now / never)
    for (size_t i = 0; i < s.length(); ++i)
        if (s[i] < '0' || s[i] > '9') return false;
    unsigned long v = (unsigned long)atol(s.c_str());
    out = v > cap ? cap : v;
    return true;
}

static bool mediaReadExact(File& f, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = f.read(buf + got, len - got);
        if (n <= 0) return false;
        got += n;
    }
    return true;
}
static uint32_t mediaLe32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void stopMediaPlayback() {
    if (mp3Gen) { mp3Gen->stop(); delete mp3Gen; mp3Gen = nullptr; }
    if (mp3Src) { mp3Src->close(); delete mp3Src; mp3Src = nullptr; }
    if (mp3Out) { delete mp3Out; mp3Out = nullptr; }
    M5Cardputer.Speaker.stop();
    if (mediaPlayFile) mediaPlayFile.close();
    mediaPlaying = false;
    aviPaused = false;
}

static bool parseWavHeader(File& f) {
    f.seek(0);
    uint8_t h[12];
    if (!mediaReadExact(f, h, 12) || memcmp(h, "RIFF", 4) || memcmp(h + 8, "WAVE", 4)) return false;
    wavCh = 1; wavRate = 44100; wavBits = 16; wavDataOff = 0; wavDataLen = 0;
    while ((uint32_t)f.position() + 8 <= f.size()) {
        uint8_t ch[8];
        if (!mediaReadExact(f, ch, 8)) break;
        uint32_t csz = mediaLe32(ch + 4);
        uint32_t cur = f.position();
        if (!memcmp(ch, "fmt ", 4)) {
            uint8_t fmt[16];
            if (!mediaReadExact(f, fmt, 16)) return false;
            uint16_t audioFmt = fmt[0] | (fmt[1] << 8);
            wavCh = fmt[2] | (fmt[3] << 8);
            wavRate = mediaLe32(fmt + 4);
            wavBits = fmt[14] | (fmt[15] << 8);
            if (audioFmt != 1) return false;  // PCM only
            f.seek(cur + csz + (csz & 1));
        } else if (!memcmp(ch, "data", 4)) {
            wavDataOff = cur;
            wavDataLen = csz;
            return wavCh >= 1 && wavCh <= 2 && wavRate >= 4000 && wavRate <= 48000 &&
                   (wavBits == 8 || wavBits == 16);
        } else {
            f.seek(cur + csz + (csz & 1));
        }
    }
    return false;
}

static bool aviFindMovi(File& f) {
    f.seek(0);
    uint8_t h[12];
    if (!mediaReadExact(f, h, 12) || memcmp(h, "RIFF", 4) || memcmp(h + 8, "AVI ", 4)) return false;
    aviDelayMs = 100;
    while ((uint32_t)f.position() + 8 <= f.size()) {
        uint8_t ch[8];
        if (!mediaReadExact(f, ch, 8)) break;
        uint32_t csz = mediaLe32(ch + 4);
        uint32_t start = f.position();  // data start (for LIST: type field)
        if (!memcmp(ch, "LIST", 4)) {
            uint8_t lt[4];
            if (!mediaReadExact(f, lt, 4)) break;
            if (!memcmp(lt, "movi", 4)) {
                aviMoviStart = f.position();
                return true;
            }
            if (!memcmp(lt, "hdrl", 4)) {
                uint32_t listEnd = start + csz;
                uint32_t p = f.position();
                while (p + 8 <= listEnd) {
                    f.seek(p);
                    uint8_t sh[8];
                    if (!mediaReadExact(f, sh, 8)) break;
                    uint32_t ssz = mediaLe32(sh + 4);
                    if (!memcmp(sh, "avih", 4) && ssz >= 16) {
                        uint8_t av[16];
                        if (mediaReadExact(f, av, 16)) {
                            uint32_t us = mediaLe32(av);
                            if (us >= 1000) aviDelayMs = std::min<uint32_t>(std::max<uint32_t>(us / 1000, 16), 1000);
                        }
                        break;
                    }
                    p = f.position() + ssz + (ssz & 1);
                    if (ssz == 0) break;
                }
            }
            f.seek(start + csz + (csz & 1));
        } else {
            f.seek(start + csz + (csz & 1));
        }
    }
    return false;
}

static uint8_t wavRawBuf[8192];
static void wavStreamStep() {
    if (!mediaPlaying || audioMode != 0) return;
    if (M5Cardputer.Speaker.isPlaying()) return;
    if (wavPos >= wavDataLen) {
        mediaPlaying = false;
        dirty = true;
        return;
    }
    mediaPlayFile.seek(wavDataOff + wavPos);
    uint32_t want = std::min<uint32_t>(wavDataLen - wavPos, sizeof(wavRawBuf));
    int n = mediaPlayFile.read(wavRawBuf, want);
    if (n <= 0) {
        mediaPlaying = false;
        dirty = true;
        return;
    }
    int frames = 0;
    if (wavBits == 16) {
        int maxFrames = n / (wavCh * 2);
        frames = std::min(maxFrames, 1024);
        for (int i = 0; i < frames; ++i) {
            const uint8_t* p = wavRawBuf + i * wavCh * 2;
            int16_t v = (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
            pcmChunk[i] = v;
        }
    } else {
        int maxFrames = n / wavCh;
        frames = std::min(maxFrames, 1024);
        for (int i = 0; i < frames; ++i) pcmChunk[i] = (int16_t)((wavRawBuf[i * wavCh] - 128) * 256);
    }
    if (frames > 0) M5Cardputer.Speaker.playRaw(pcmChunk, frames, wavRate);
    wavPos += n;
}

static void aviStepFrame() {
    if (!mediaPlayFile) { mediaPlaying = false; return; }
    while (true) {
        if ((uint32_t)mediaPlayFile.position() + 8 > mediaPlayFile.size()) {
            mediaPlayFile.seek(aviMoviStart);  // loop the video
            continue;
        }
        uint8_t ch[8];
        if (!mediaReadExact(mediaPlayFile, ch, 8)) { mediaPlaying = false; return; }
        uint32_t csz = mediaLe32(ch + 4);
        uint32_t dataPos = mediaPlayFile.position();
        bool isVid = !memcmp(ch, "00dc", 4) || !memcmp(ch, "00db", 4);
        if (isVid && csz > 0 && csz <= 384 * 1024) {
            mediaData.assign(csz, 0);
            if (!mediaReadExact(mediaPlayFile, mediaData.data(), csz)) { mediaPlaying = false; return; }
            mediaPlayFile.seek(dataPos + csz + (csz & 1));
            M5Cardputer.Display.drawJpg(mediaData.data(), (uint32_t)mediaData.size(), 0, 18, 240, 100, 0, 0, 1.0f);
            aviNextAt = millis() + aviDelayMs;
            return;
        }
        mediaPlayFile.seek(dataPos + csz + (csz & 1));
    }
}

static void openMedia(const String& path) {
    String ext = fileExtLower(path);
    mediaPath = path;
    mediaKind = 4;
    mediaData.clear();
    mediaText = "";
    mediaLines.clear();
    mediaScroll = 0;
    mediaEditBuf = "";
    File f = SD.open(path);
    if (!f) {
        showNotice("ERROR", {TR("CANNOT OPEN FILE", "DATEI NICHT OEFFENBAR")}, Screen::MediaList);
        return;
    }
    size_t sz = f.size();
    bool keepFile = false;
    if (ext == "jpg" || ext == "jpeg" || ext == "png" || ext == "bmp") {
        if (sz > 512 * 1024) {
            f.close();
            showNotice("ERROR", {"IMAGE TOO BIG (MAX 512 KB)"}, Screen::MediaList);
            return;
        }
        mediaData.assign(sz, 0);
        f.read(mediaData.data(), sz);
        mediaImgType = ext == "png" ? 1 : ext == "bmp" ? 2 : 0;
        mediaKind = 0;
    } else if (ext == "mp3") {
        String pathCopy = path;
        f.close();
        keepFile = true;  // already closed above
        if (!speakerBegun) {
            M5Cardputer.Speaker.begin();
            speakerBegun = true;
        }
        mp3Src = new AudioFileSourceSD(pathCopy.c_str());
        mp3Out = new SpeakerAudioOutput();
        mp3Gen = new AudioGeneratorMP3();
        if (!mp3Gen->begin(mp3Src, mp3Out)) {
            delete mp3Gen; mp3Gen = nullptr;
            delete mp3Src; mp3Src = nullptr;
            delete mp3Out; mp3Out = nullptr;
            showNotice("ERROR", {"MP3 CANNOT DECODE"}, Screen::MediaList);
            return;
        }
        mediaKind = 1;
        audioMode = 1;
        mediaPlaying = true;
    } else if (ext == "avi") {
        if (aviFindMovi(f)) {
            mediaPlayFile = f;
            keepFile = true;
            mediaKind = 5;
            mediaPlaying = true;
            aviPaused = false;
            aviNextAt = 0;
        } else {
            f.close();
            showNotice("ERROR", {"NOT MJPEG AVI"}, Screen::MediaList);
            return;
        }
    } else if (ext == "wav") {
        if (!parseWavHeader(f)) {
            f.close();
            showNotice("ERROR", {"WAV NOT SUPPORTED (PCM 8/16 BIT)"}, Screen::MediaList);
            return;
        }
        mediaPlayFile = f;
        keepFile = true;
        wavPos = 0;
        audioMode = 0;
        mediaKind = 1;
        mediaPlaying = true;
    } else if (ext == "txt") {
        if (sz > 32768) {
            f.close();
            showNotice("ERROR", {"TEXT TOO BIG (MAX 32 KB)"}, Screen::MediaList);
            return;
        }
        mediaText = f.readString();
        mediaLines = wrapText(mediaText, 38);
        mediaKind = 2;
    } else {
        mediaText = String(sz) + " bytes";
        mediaKind = 4;
    }
    if (!keepFile) f.close();
    setScreen(Screen::MediaView);
}

static String stripWikiMarkup(const String& in, bool html) {
    String out;
    bool inTag = false;
    for (size_t i = 0; i < in.length(); ++i) {
        char c = in[i];
        if (html && c == '<') { inTag = true; continue; }
        if (html && c == '>') { inTag = false; continue; }
        if (inTag) continue;
        if (!html && (c == '#' || c == '*' || c == '`')) continue;
        out += c;
    }
    return out;
}

static void openWikiDevice() {
    if (wikiSel < 0 || wikiSel >= (int)wikiArts.size()) return;
    wikiSelId = wikiArts[wikiSel].id;
    wikiSelTitle = wikiArts[wikiSel].title;
    String text;
    if (!wikiReadForDevice(wikiSelId, text, 16384)) {
        showNotice("ERROR", {TR("CANNOT READ ARTICLE", "ARTIKEL NICHT LESBAR")}, Screen::WikiList);
        return;
    }
    String e = wikiSelId;
    e.toLowerCase();
    bool html = e.endsWith(".html") || e.endsWith(".htm");
    wikiLines = wrapText(stripWikiMarkup(text, html), 38);
    wikiScroll = 0;
    setScreen(Screen::WikiRead);
}

static void cancelInput() {
    Purpose was = purpose;
    purpose = Purpose::None;
    inputBuf = "";
    composeTo = composeTitle = composeBody = fileTo = "";
    composeReleaseMin = composeExpireMin = fileExpireMin = 0;
    composeOnetime = false;
    if (was == Purpose::QrF1 || was == Purpose::QrF2 || was == Purpose::QrF3 || was == Purpose::QrF4)
        setScreen(Screen::QrHome);
    else if (was == Purpose::PubMsg) setScreen(Screen::PublicChat);
    else if (was == Purpose::VaultPass) setScreen(Screen::VaultList);
    else if (was == Purpose::FileTo || was == Purpose::FileExpire || was == Purpose::FilePass) {
        if (!gSdFiles.empty()) setScreen(Screen::FileList);
        else setScreen(Screen::Menu);
    } else setScreen(Screen::Menu);
}

static void sendComposed() {
    Drop drop;
    drop.id = newId("msg");
    drop.title = composeTitle.length() ? composeTitle : String("UNTITLED");
    drop.to = composeTo;
    drop.kind = "message";
    drop.ts = millis();
    drop.releaseMin = composeReleaseMin;
    drop.expireMin = composeExpireMin;
    drop.onetime = composeOnetime;
    std::vector<uint8_t> plain(composeBody.c_str(), composeBody.c_str() + composeBody.length());
    String to = composeTo;
    bool ok = finishDrop(inputBuf, plain, drop);
    wipe(plain);
    inputBuf = "";
    composeTo = composeTitle = composeBody = "";
    composeReleaseMin = composeExpireMin = 0;
    composeOnetime = false;
    purpose = Purpose::None;
    if (ok) {
        showNotice("MESSAGE SENT", {"TO: " + to, "VAULT: SAVED (.ddrop)", "WEB INBOX: QUEUED", "",
                                     "RECIPIENT OPENS IT WITH", "THE PASSPHRASE YOU SET"},
                   Screen::Menu);
    } else {
        showNotice("ERROR", {"ENCRYPTION OR STORAGE FAILED"}, Screen::Menu);
    }
}

static void sendSelectedFile() {
    File f = SD.open(filePath);
    if (!f) {
        showNotice("ERROR", {"CANNOT OPEN SD FILE"}, Screen::Menu);
        return;
    }
    std::vector<uint8_t> plain(f.size());
    f.read(plain.data(), plain.size());
    f.close();
    Drop drop;
    drop.id = newId("file");
    drop.title = baseName(filePath);
    drop.to = fileTo;
    drop.kind = "file";
    drop.ts = millis();
    drop.expireMin = fileExpireMin;
    String to = fileTo;
    size_t sz = plain.size();
    bool ok = finishDrop(inputBuf, plain, drop);
    wipe(plain);
    inputBuf = "";
    fileTo = "";
    fileExpireMin = 0;
    purpose = Purpose::None;
    if (ok) {
        showNotice("FILE SENT", {"TO: " + to, "SIZE: " + String(sz) + " BYTES", "VAULT: SAVED", "WEB INBOX: QUEUED"},
                   Screen::Menu);
    } else {
        showNotice("ERROR", {"ENCRYPTION OR STORAGE FAILED"}, Screen::Menu);
    }
}

static void openVaultEntry() {
    String path = gVaultFiles[listSel];
    String raw;
    if (!readFileStr(path, raw)) {
        showNotice("ERROR", {"CANNOT READ VAULT FILE"}, Screen::VaultList);
        return;
    }
    Drop drop;
    if (!parseDrop(raw, drop)) {
        inputBuf = "";
        purpose = Purpose::None;
        Serial.println("TAMPER DETECTED (digest/format): " + path);
        logEvent("security", "TAMPER_DETECTED", "CRITICAL", "ERROR", "Manipulation erkannt (Vault-Digest)", logAnonName(path));
        showNotice("TAMPER DETECTED", {"FILE WAS MANIPULATED OR", "IS CORRUPTED",
                                       "NOT OPENED"},
                   Screen::VaultList);
        return;
    }
    if (!dropReleasedAt(drop.ts, drop.releaseMin)) {
        inputBuf = "";
        purpose = Purpose::None;
        showNotice("NOT RELEASED YET",
                   {"WAIT ABOUT " + String(minutesLeft(drop.ts, drop.releaseMin)) + " MIN",
                    "UNTIL RELEASE TIME"},
                   Screen::VaultList);
        return;
    }
    std::vector<uint8_t> plain;
    if (!decryptDrop(drop, inputBuf, plain)) {
        inputBuf = "";
        Serial.println("TAMPER DETECTED (GCM auth): " + path);
        logEvent("security", "TAMPER_DETECTED", "CRITICAL", "ERROR", "Manipulation erkannt (GCM-Auth)", logAnonName(path));
        showNotice("DECRYPT FAILED", {"WRONG PASSPHRASE OR", "FILE WAS MANIPULATED",
                                      "AUTHENTICATION ERROR"},
                   Screen::VaultList);
        return;
    }
    inputBuf = "";
    purpose = Purpose::None;
    viewTitle = drop.title.length() ? drop.title : baseName(path);
    viewMeta = String("TO ") + (drop.to.length() ? drop.to : String("-")) + "  " + drop.kind;
    if (drop.onetime) {
        SPIFFS.remove(path);  // one-time read: delete vault copy + queued inbox code
        removeFromInbox(drop.id);
        refreshVault();
        viewMeta += "  ONE-TIME: DELETED";
    }
    viewScroll = 0;
    bool binary = false;
    size_t n = std::min<size_t>(plain.size(), 512);
    for (size_t i = 0; i < n; ++i) if (plain[i] == 0) binary = true;
    if (binary) {
        vaultLines = {"BINARY FILE", "SIZE: " + String(plain.size()) + " BYTES",
                      "ENCRYPTED COPY IS IN THE INBOX"};
        String hex;
        for (size_t i = 0; i < std::min<size_t>(plain.size(), 64); ++i) hex += toHex(plain.data() + i, 1) + " ";
        auto more = wrapText(hex, 38);
        vaultLines.insert(vaultLines.end(), more.begin(), more.end());
    } else {
        String text(reinterpret_cast<const char*>(plain.data()), static_cast<unsigned int>(plain.size()));
        vaultLines = wrapText(text, 38);
    }
    wipe(plain);
    setScreen(Screen::DropView);
}

static void startFileFlow() {
    if (!ensureSd()) {
        showNotice("SD CARD", {"NO MICROSD CARD DETECTED", "", "INSERT A CARD AND", "TRY AGAIN"},
                   Screen::Menu);
        return;
    }
    refreshSdFiles();
    if (gSdFiles.empty()) {
        showNotice("SD CARD", {"NO FILES <=16KB FOUND", "ON THE CARD"}, Screen::Menu);
        return;
    }
    listSel = 0;
    setScreen(Screen::FileList);
}

static void activateMenu() {
    switch (menuSel) {
        case 0:
            composeTo = composeTitle = composeBody = "";
            startInput(Purpose::ComposeTo, TR("CREATE MESSAGE", "NACHRICHT ERSTELLEN"), TR("RECIPIENT NAME:", "EMPFAENGER:"), false, 48);
            break;
        case 1:
            noticeReturn = Screen::VaultList;
            setScreen(Screen::VaultList);
            break;
        case 2:
            startFileFlow();
            break;
        case 3:
            refreshVault();
            setScreen(Screen::Status);
            break;
        case 4:
            voiceSel = 0;
            setScreen(Screen::VoiceList);
            break;
        case 5:
            refreshMediaFiles();
            mediaSel = 0;
            setScreen(Screen::MediaList);
            break;
        case 6:
            setScreen(Screen::SettingsScr);
            break;
        case 7:
            pubScroll = 0;
            setScreen(Screen::PublicChat);
            break;
        case 8:
            logScroll = 0;
            setScreen(Screen::LogScr);
            break;
        case 9:
            wikiSel = 0;
            setScreen(Screen::WikiList);
            break;
        case 10:
            netSel = 0;
            setScreen(Screen::NetHome);
            break;
        case 11:
            qrSel = 0;
            setScreen(Screen::QrHome);
            break;
    }
}

static void processInputEnter() {
    switch (purpose) {
        case Purpose::ComposeTo:
            if (inputBuf.isEmpty()) { inputError = "RECIPIENT REQUIRED"; return; }
            composeTo = inputBuf;
            startInput(Purpose::ComposeTitle, TR("CREATE MESSAGE", "NACHRICHT ERSTELLEN"), TR("MESSAGE NAME:", "NAME:"), false, 64);
            break;
        case Purpose::ComposeTitle:
            composeTitle = inputBuf;
            startInput(Purpose::ComposeBody, TR("MESSAGE TEXT", "NACHRICHTENTEXT"), TR("TYPE, ENTER=DONE:", "TIPPEN, ENTER=FERTIG:"), false, kMaxBody);
            break;
        case Purpose::ComposeBody:
            if (inputBuf.isEmpty()) { inputError = "MESSAGE CANNOT BE EMPTY"; return; }
            composeBody = inputBuf;
            startInput(Purpose::ComposeRelease, TR("RELEASE TIME", "FREIGABEZEIT"), TR("RELEASE IN MINUTES (0=NOW):", "FREIGABE IN MINUTEN (0=SOFORT):"), false, 5);
            break;
        case Purpose::ComposeRelease:
            if (!parseMinutesInput(inputBuf, 43200, composeReleaseMin)) {
                inputError = "NUMBERS ONLY";
                return;
            }
            startInput(Purpose::ComposeExpire, TR("EXPIRY", "ABLAUF"), TR("EXPIRE IN MINUTES (0=NEVER):", "ABLAUF IN MINUTEN (0=NIE):"), false, 5);
            break;
        case Purpose::ComposeExpire:
            if (!parseMinutesInput(inputBuf, 43200, composeExpireMin)) {
                inputError = "NUMBERS ONLY";
                return;
            }
            startInput(Purpose::ComposeOnce, TR("ONE-TIME READ", "EINMAL LESEN"), TR("DELETE AFTER READ? (y/n):", "NACH LESEN LOESCHEN? (y/n):"), false, 1);
            break;
        case Purpose::ComposeOnce:
            composeOnetime = inputBuf.length() && (inputBuf[0] == 'y' || inputBuf[0] == 'Y');
            startInput(Purpose::ComposePass, TR("ENCRYPT + SEND", "VERSCHLUESSELN + SENDEN"), "PASSPHRASE (>=6):", true, 64);
            break;
        case Purpose::ComposePass:
            if (inputBuf.length() < 6) { inputError = "PASSPHRASE TOO SHORT"; return; }
            sendComposed();
            break;
        case Purpose::VaultPass:
            if (inputBuf.isEmpty()) { inputError = "PASSPHRASE REQUIRED"; return; }
            openVaultEntry();
            break;
        case Purpose::FileTo:
            if (inputBuf.isEmpty()) { inputError = "RECIPIENT REQUIRED"; return; }
            fileTo = inputBuf;
            startInput(Purpose::FileExpire, TR("FILE EXPIRY", "DATEI-ABLAUF"), TR("EXPIRE IN MINUTES (0=NEVER):", "ABLAUF IN MINUTEN (0=NIE):"), false, 5);
            break;
        case Purpose::FileExpire:
            if (!parseMinutesInput(inputBuf, 43200, fileExpireMin)) {
                inputError = "NUMBERS ONLY";
                return;
            }
            startInput(Purpose::FilePass, TR("ENCRYPT FILE + SEND", "DATEI VERSCHLUESSELN + SENDEN"), "PASSPHRASE (>=6):", true, 64);
            break;
        case Purpose::FilePass:
            if (inputBuf.length() < 6) { inputError = "PASSPHRASE TOO SHORT"; return; }
            sendSelectedFile();
            break;
        case Purpose::PubMsg: {
            if (inputBuf.isEmpty()) { inputError = TR("MESSAGE REQUIRED", "NACHRICHT FEHLT"); return; }
            Envelope e;
            e.id = ("room:" + String(millis())).c_str();
            e.from = "cardputer";
            e.to = "public";
            e.data = inputBuf.c_str();
            e.ts = millis();
            gPublicRoom.push_back(e);
            persistPublic(e);
            if (gPublicRoom.size() > 200) gPublicRoom.erase(gPublicRoom.begin());
            inputBuf = "";
            purpose = Purpose::None;
            pubScroll = 0;
            setScreen(Screen::PublicChat);
            break;
        }
        case Purpose::QrF1:
        case Purpose::QrF2:
        case Purpose::QrF3:
        case Purpose::QrF4: {
            qrFields[qrFieldIdx] = inputBuf;
            qrFieldIdx++;
            if (qrFieldIdx < kQrTypeFieldCount[qrType]) {
                qrStartFieldInput();
            } else {
                String payload = buildQrPayload(qrType, qrFields);
                qrHistoryAppend(qrType, payload, gQrSet.ecc, gQrSet.px, "-");
                inputBuf = "";
                purpose = Purpose::None;
                showQr(qrType, payload);
            }
            break;
        }
        default:
            break;
    }
}

static void processKeys() {
    auto status = M5Cardputer.Keyboard.keysState();
    lastKeyMs = millis();
    // Bare arrow keys: there are no dedicated arrow keys on the Cardputer -
    // the arrows are printed on ; , . / - treat them as arrows outside text
    // inputs (inside inputs they stay punctuation; Fn+arrows still work there).
    if (screen != Screen::Input && !(screen == Screen::MediaView && mediaKind == 3) && !status.fn) {
        for (char c : status.word) {
            if (c == ';') status.up = true;
            else if (c == '.') status.down = true;
            else if (c == ',') status.left = true;
            else if (c == '/') status.right = true;
            else if (c == '`' || c == '~') status.esc = true;  // bare ` = ESC outside text fields
        }
    }
    if (screen == Screen::ClockScr) { setScreen(Screen::Menu); return; }
    if (screen == Screen::QrScr) { setScreen(Screen::Status); return; }
    if (status.esc && screen == Screen::MediaView) {
        stopMediaPlayback();
        mediaData.clear();
        setScreen(Screen::MediaList);
        return;
    }
    if (status.esc && screen == Screen::Input) { cancelInput(); return; }
    if (status.esc && screen == Screen::VoiceDetail) { setScreen(Screen::VoiceList); return; }
    if (status.esc && screen == Screen::WikiRead) { setScreen(Screen::WikiList); return; }
    if ((status.esc && screen == Screen::NetList) || (status.esc && screen == Screen::NetText)) {
        setScreen(Screen::NetHome);
        return;
    }
    if (status.esc && screen == Screen::VoiceListen) {
        if (micBegun) {
            M5Cardputer.Mic.end();
            micBegun = false;
        }
        voiceExitListen(listenCid);
        setScreen(Screen::VoiceList);
        return;
    }
    if (status.esc && (screen == Screen::QrShow || screen == Screen::QrHist || screen == Screen::QrSaved ||
                       screen == Screen::QrSettingsScr || screen == Screen::QrFileList ||
                       screen == Screen::QrTypeList)) {
        setScreen(Screen::QrHome);
        return;
    }
    if (status.esc && screen != Screen::Menu) { setScreen(Screen::Menu); return; }

    if (screen == Screen::Menu) {
        if (status.up && menuSel > 0) menuSel--;
        if (status.down && menuSel < 11) menuSel++;
        if (status.left) menuSel = (menuSel + 11) % 12;
        if (status.right) menuSel = (menuSel + 1) % 12;
        for (char c : status.word) {
            if (c >= '1' && c <= '9') menuSel = c - '1';
            if (c == '?') { setScreen(Screen::HelpScr); return; }
        }
        if (status.enter) activateMenu();
    } else if (screen == Screen::Input) {
        if (inputCursor > (int)inputBuf.length()) inputCursor = inputBuf.length();
        if (status.left && inputCursor > 0) inputCursor--;
        if (status.right && inputCursor < (int)inputBuf.length()) inputCursor++;
        if (status.backspace && inputCursor > 0) {
            inputBuf.remove(inputCursor - 1, 1);
            inputCursor--;
        }
        for (char c : status.word) {
            if (c >= 32 && c < 127 && inputBuf.length() < inputMax) {
                char s[2] = {c, '\0'};
                inputBuf = inputBuf.substring(0, inputCursor) + String(s) +
                           inputBuf.substring(inputCursor);
                inputCursor++;
            }
        }
        if (status.enter) processInputEnter();
    } else if (screen == Screen::VaultList) {
        if (status.up && listSel > 0) listSel--;
        if (status.down && listSel + 1 < (int)gVaultFiles.size()) listSel++;
        if (!gVaultFiles.empty()) {
            if (status.left) listSel = std::max(0, listSel - 6);
            if (status.right) listSel = std::min((int)gVaultFiles.size() - 1, listSel + 6);
        }
        if (status.del && !gVaultFiles.empty()) {
            SPIFFS.remove(gVaultFiles[listSel]);
            refreshVault();
            if (listSel >= (int)gVaultFiles.size()) listSel = std::max(0, (int)gVaultFiles.size() - 1);
            showNotice("DELETED", {"ENCRYPTED FILE REMOVED"}, Screen::VaultList);
            return;
        }
        if (status.enter && !gVaultFiles.empty()) {
            unsigned long created, relMin, expMin;
            bool onetime;
            if (readDropMeta(gVaultFiles[listSel], created, relMin, expMin, onetime) &&
                !dropReleasedAt(created, relMin)) {
                showNotice("NOT RELEASED YET",
                           {"WAIT ABOUT " + String(minutesLeft(created, relMin)) + " MIN"},
                           Screen::VaultList);
                return;
            }
            noticeReturn = Screen::VaultList;
            startInput(Purpose::VaultPass, TR("DECRYPT MESSAGE", "NACHRICHT OEFFNEN"), "PASSPHRASE:", true, 64);
        }
    } else if (screen == Screen::FileList) {
        if (status.up && listSel > 0) listSel--;
        if (status.down && listSel + 1 < (int)gSdFiles.size()) listSel++;
        if (!gSdFiles.empty()) {
            if (status.left) listSel = std::max(0, listSel - 6);
            if (status.right) listSel = std::min((int)gSdFiles.size() - 1, listSel + 6);
        }
        if (status.enter && !gSdFiles.empty()) {
            filePath = gSdFiles[listSel];
            startInput(Purpose::FileTo, TR("SEND FILE", "DATEI SENDEN"), TR("RECIPIENT NAME:", "EMPFAENGER:"), false, 48);
        }
    } else if (screen == Screen::VoiceList) {
        voiceList = voiceChannelsSnapshot();
        if (status.up && voiceSel > 0) voiceSel--;
        if (status.down && voiceSel + 1 < (int)voiceList.size()) voiceSel++;
        if (!voiceList.empty()) {
            if (status.left) voiceSel = std::max(0, voiceSel - 6);
            if (status.right) voiceSel = std::min((int)voiceList.size() - 1, voiceSel + 6);
        }
        if (status.enter && !voiceList.empty()) {
            voiceSelCid = voiceList[voiceSel].id;
            voiceSelName = voiceList[voiceSel].name;
            setScreen(Screen::VoiceDetail);
        }
    } else if (screen == Screen::VoiceDetail) {
        if (status.enter) {
            listenCid = voiceSelCid;
            listenSeq = voiceLastSeq(listenCid);
            listenPlayed = 0;
            voiceEnterListen(listenCid);
            setScreen(Screen::VoiceListen);
        }
    } else if (screen == Screen::VoiceListen) {
        // ENTER held = talk-back (handled in loop); ESC stops listening.
    } else if (screen == Screen::PublicChat) {
        if (status.del) {  // delete my last public message
            for (int i = (int)gPublicRoom.size() - 1; i >= 0; --i) {
                if (gPublicRoom[i].from == "cardputer") {
                    gPublicRoom.erase(gPublicRoom.begin() + i);
                    break;
                }
            }
        }
        if (status.up) pubScroll++;
        if (status.down && pubScroll > 0) pubScroll--;
        if (status.left) pubScroll += 8;
        if (status.right && pubScroll > 0) pubScroll = std::max(0, pubScroll - 8);
        if (status.enter)
            startInput(Purpose::PubMsg, TR("PUBLIC CHAT", "OEFFENTLICHER CHAT"),
                       TR("MESSAGE:", "NACHRICHT:"), false, 200);
    } else if (screen == Screen::LogScr) {
        static const int sevCount = 6;
        if (status.up && logScroll > 0) logScroll--;
        if (status.down) logScroll++;
        if (status.left) logScroll = std::max(0, logScroll - 4);
        if (status.right) logScroll += 4;
        if (status.enter) {
            logSevIdx = (logSevIdx + 1) % sevCount;
            logScroll = 0;
        }
    } else if (screen == Screen::WikiList) {
        if (status.up && wikiSel > 0) wikiSel--;
        if (status.down && wikiSel + 1 < (int)wikiArts.size()) wikiSel++;
        if (!wikiArts.empty()) {
            if (status.left) wikiSel = std::max(0, wikiSel - 6);
            if (status.right) wikiSel = std::min((int)wikiArts.size() - 1, wikiSel + 6);
        }
        if (status.enter) openWikiDevice();
    } else if (screen == Screen::WikiRead) {
        if (status.up && wikiScroll > 0) wikiScroll--;
        if (status.down && wikiScroll + 8 < (int)wikiLines.size()) wikiScroll++;
        if (status.left) wikiScroll = std::max(0, wikiScroll - 8);
        if (status.right) wikiScroll = std::min(std::max(0, (int)wikiLines.size() - 8), wikiScroll + 8);
    } else if (screen == Screen::NetHome) {
        static const char* netItems[] = {"01 Network Status", "02 Accounts", "03 Registered Devices",
                                         "04 Storage Status", "05 Create Backup", "06 Restore Backup",
                                         "07 Export Network", "08 Network Migration", "09 Recovery Status"};
        navArrows(status, netSel, 9);
        if (status.enter) {
            NetStatusInfo st = netStatusInfo();
            auto showNet = [&](const String& t, const String& b) {
                netTextTitle = t; netTextBody = b; netScroll = 0; setScreen(Screen::NetText);
            };
            switch (netSel) {
                case 0:
                    showNet("NETWORK STATUS",
                            "ID: " + st.id + "\nName: " + st.name + "\nVersion: " + String(st.version) +
                            "  Schema: " + String(st.schema) + "\nBoot #" + String(st.bootcount) +
                            "\nSD: " + String(st.sdOk ? "OK" : "FEHLT") + "  Free: " +
                            String(st.sdFree / 1024 / 1024) + "/" + String(st.sdTotal / 1024 / 1024) + " MB" +
                            "\nAccounts: " + String(st.accounts) + "  Devices: " + String(st.devices) +
                            "\nSessions (persistent): " + String(st.sessions) +
                            "\nLast backup: " + (st.lastBackup.length() ? st.lastBackup : String("-")));
                    break;
                case 1: {
                    netListTitle = TR("ACCOUNTS", "KONTEN");
                    netListItems.clear();
                    for (auto& kv : gAccounts) {
                        String line = String(kv.first.c_str());
                        auto mit = gUserMeta.find(kv.first);
                        if (mit != gUserMeta.end())
                            line += " [" + mit->second.userid + "/" + mit->second.status + "]";
                        netListItems.push_back(line);
                    }
                    if (netListItems.empty()) netListItems.push_back("(none)");
                    netListSel = 0;
                    setScreen(Screen::NetList);
                    break;
                }
                case 2: {
                    netListTitle = TR("DEVICES", "GERAETE");
                    netListItems.clear();
                    for (auto& dv : netDevicesList())
                        netListItems.push_back(dv.name + " (" + dv.status + ")");
                    if (netListItems.empty()) netListItems.push_back("(none)");
                    netListSel = 0;
                    setScreen(Screen::NetList);
                    break;
                }
                case 3:
                    showNet("STORAGE STATUS",
                            "SD total: " + String(st.sdTotal / 1024 / 1024) + " MB\nSD free: " +
                            String(st.sdFree / 1024 / 1024) + " MB\nAccounts: " + String(st.accounts) +
                            "\nRegistry: " + String(st.registryOk ? "OK" : "FEHLER"));
                    break;
                case 4: {
                    String file; uint32_t sz = 0;
                    bool ok = netCreateBackup("", file, sz);
                    showNet("BACKUP", ok ? ("Created:\n" + file + "\n" + String(sz) + " bytes")
                                         : "FAILED - insert SD card first.");
                    break;
                }
                case 5:
                    showNet("RESTORE", "Restore läuft über die Web-Oberfläche:\n"
                                        "Network-Tab -> Backup wiederherstellen.\n"
                                        "Vor dem Wiederherstellen wird automatisch ein Sicherungs-Backup erstellt.");
                    break;
                case 6:
                    showNet("EXPORT", "Export läuft über die Web-Oberfläche:\n"
                                       "Network-Tab -> Backup erstellen -> Download.");
                    break;
                case 7:
                    showNet("MIGRATION", "So migrierst du das Netzwerk:\n"
                                          "1. Backup erstellen (Web oder hier).\n"
                                          "2. Neues Gerät mit derselben Firmware flashen.\n"
                                          "3. SD-Karte (oder nur die Backup-Datei) übertragen.\n"
                                          "4. Im Network-Tab wiederherstellen und bestätigen.\n"
                                          "Danach hat das neue Gerät dieselbe Network-ID und alle Daten. "
                                          "Nicht zwei Geräte mit derselben ID gleichzeitig aktiv betreiben.");
                    break;
                case 8:
                    showNet("RECOVERY STATUS",
                            "Boot #" + String(st.bootcount) + "\nRegistry: " +
                            String(st.registryOk ? "OK" : "FEHLER") + "\nNetwork-ID: " + st.id +
                            "\nLetztes Backup: " + (st.lastBackup.length() ? st.lastBackup : String("-")) +
                            "\nSD: " + String(st.sdOk ? "OK" : "FEHLT"));
                    break;
            }
        }
    } else if (screen == Screen::NetList) {
        navArrows(status, netListSel, netListItems.empty() ? 1 : (int)netListItems.size(), false);
        if (status.esc) setScreen(Screen::NetHome);
    } else if (screen == Screen::NetText) {
        if (status.up && netScroll > 0) netScroll--;
        if (status.down) netScroll++;
        if (status.left) netScroll = std::max(0, netScroll - 8);
        if (status.right) netScroll += 8;
        if (status.esc) setScreen(Screen::NetHome);
    } else if (screen == Screen::QrHome) {
        navArrows(status, qrSel, 9, false);
        if (status.enter) {
            switch (qrSel) {
                case 0: qrTypeSel = 0; setScreen(Screen::QrTypeList); break;
                case 1: startQrType(2); break;
                case 2: startQrType(9); break;
                case 3: startQrType(8); break;
                case 4: startQrType(7); break;
                case 5:
                    showNotice("SCAN QR",
                               {"NO CAMERA ON THE CARDPUETR", "DECODE A QR IMAGE",
                                "IN THE BROWSER QR TAB", "(SCAN IMAGE)"},
                               Screen::QrHome);
                    break;
                case 6: qrRefreshHist(); qrHistSel = 0; setScreen(Screen::QrHist); break;
                case 7: qrRefreshHist(); qrSavedSel = 0; setScreen(Screen::QrSaved); break;
                case 8: qrSetSel = 0; setScreen(Screen::QrSettingsScr); break;
            }
        }
    } else if (screen == Screen::QrTypeList) {
        navArrows(status, qrTypeSel, 10, false);
        if (status.enter) startQrType(qrTypeSel);
    } else if (screen == Screen::QrShow) {
        for (char c : status.word) {
            if (c == 's' || c == 'S') {
                String stem;
                uint32_t fg = qrColorOr(gQrSet.fg, 0), bg = qrColorOr(gQrSet.bg, 0xFFFFFF);
                if (qrSaveFiles(qrCurPayload, qrCurType, qrCurEcc, gQrSet.px, fg, bg, stem)) {
                    qrHistoryAppend(qrCurType, qrCurPayload, qrCurEcc, gQrSet.px, stem + ".png");
                    qrRefreshHist();
                    showNotice("QR SAVED", {stem + ".png", stem + ".svg"}, Screen::QrShow);
                } else {
                    showNotice("ERROR", {"SD SAVE FAILED (INSERT SD)"}, Screen::QrShow);
                }
                return;
            }
        }
        if (status.enter) setScreen(Screen::QrHome);
    } else if (screen == Screen::QrHist) {
        navArrows(status, qrHistSel, (int)qrHistEntries.size(), false);
        if (status.enter && !qrHistEntries.empty() && qrHistSel < (int)qrHistEntries.size()) {
            const auto& e = qrHistEntries[qrHistSel];
            int t = e.type;
            String pl = e.payload;
            showQr(t, pl);
        }
        if (status.del && !qrHistEntries.empty() && qrHistSel < (int)qrHistEntries.size()) {
            QrHistEntry e = qrHistEntries[qrHistSel];
            if (e.saved != "-" && ensureSd()) {
                SD.remove(e.saved);
                String svg = e.saved;
                if (svg.endsWith(".png")) svg = svg.substring(0, svg.length() - 4) + ".svg";
                SD.remove(svg);
            }
            qrHistEntries.erase(qrHistEntries.begin() + qrHistSel);
            qrHistorySaveAll(qrHistEntries);
            qrRefreshHist();
            if (qrHistSel >= (int)qrHistEntries.size()) qrHistSel = std::max(0, (int)qrHistEntries.size() - 1);
            showNotice("DELETED", {"HISTORY ENTRY REMOVED"}, Screen::QrHist);
            return;
        }
    } else if (screen == Screen::QrSaved) {
        navArrows(status, qrSavedSel, (int)qrSavedIdx.size(), false);
        if (status.enter && qrSavedSel < (int)qrSavedIdx.size()) {
            const auto& e = qrHistEntries[qrSavedIdx[qrSavedSel]];
            int t = e.type;
            String pl = e.payload;
            showQr(t, pl);
        }
    } else if (screen == Screen::QrSettingsScr) {
        navArrows(status, qrSetSel, 4, false);
        if (status.enter) {
            static const int kPx[] = {128, 256, 384, 512};
            static const char* kFg[] = {"000000", "000080", "8B0000", "006400", "4B0082"};
            static const char* kBg[] = {"FFFFFF", "000000", "FFFACD", "E0FFFF", "FFE4E1"};
            auto cyclePreset = [](String& cur, const char** presets, int n) {
                int idx = -1;
                for (int i = 0; i < n; ++i) if (cur.equalsIgnoreCase(presets[i])) idx = i;
                cur = presets[(idx + 1) % n];
            };
            switch (qrSetSel) {
                case 0: gQrSet.ecc = (gQrSet.ecc + 1) % 4; break;
                case 1: {
                    int idx = 1;
                    for (int i = 0; i < 4; ++i) if (kPx[i] == gQrSet.px) idx = i;
                    gQrSet.px = kPx[(idx + 1) % 4];
                    break;
                }
                case 2: cyclePreset(gQrSet.fg, kFg, 5); break;
                case 3: cyclePreset(gQrSet.bg, kBg, 5); break;
            }
            qrSettingsSave();
        }
    } else if (screen == Screen::QrFileList) {
        int count = qrPickMode == 0 ? (int)gMediaFiles.size() : (int)gSecurityDrops.size();
        navArrows(status, qrPickSel, count, false);
        if (status.enter) {
            if (qrPickMode == 0) {
                if (gMediaFiles.empty() || qrPickSel >= (int)gMediaFiles.size()) {
                    showNotice("ERROR", {"NO MEDIA FILE ON SD"}, Screen::QrFileList);
                    return;
                }
                qrFields[0] = gMediaFiles[qrPickSel];
                String payload = buildQrPayload(7, qrFields);
                qrHistoryAppend(7, payload, gQrSet.ecc, gQrSet.px, "-");
                showQr(7, payload);
            } else {
                if (gSecurityDrops.empty()) {
                    showNotice("ERROR", {"NO DEAD DROPS"}, Screen::QrFileList);
                    return;
                }
                auto it = gSecurityDrops.begin();
                std::advance(it, std::min(qrPickSel, (int)gSecurityDrops.size() - 1));
                qrFields[0] = it->first.c_str();  // 6-digit code only, no plaintext
                String payload = buildQrPayload(8, qrFields);
                qrHistoryAppend(8, payload, gQrSet.ecc, gQrSet.px, "-");
                showQr(8, payload);
            }
        }
    } else if (screen == Screen::MediaList) {
        refreshMediaFiles();
        if (status.up && mediaSel > 0) mediaSel--;
        if (status.down && mediaSel + 1 < (int)gMediaFiles.size()) mediaSel++;
        if (!gMediaFiles.empty()) {
            if (status.left) mediaSel = std::max(0, mediaSel - 6);
            if (status.right) mediaSel = std::min((int)gMediaFiles.size() - 1, mediaSel + 6);
        }
        if (status.enter && !gMediaFiles.empty()) openMedia(gMediaFiles[mediaSel]);
        for (char c : status.word) {
            if ((c == 's' || c == 'S') && !gMediaFiles.empty()) {
                String outName;
                std::vector<String> removed, failed;
                bool ok = stripperDeviceStrip(gMediaFiles[mediaSel], outName, removed, failed);
                if (ok) {
                    showNotice("METADATA STRIPPED",
                               {outName, String(removed.size()) + " removed"}, Screen::MediaList);
                } else {
                    showNotice("STRIP FAILED",
                               {failed.empty() ? String("unknown") : failed[0]}, Screen::MediaList);
                }
                return;
            }
        }
    } else if (screen == Screen::MediaView) {
        if (mediaKind == 3) {
            if (status.backspace && mediaEditBuf.length()) mediaEditBuf.remove(mediaEditBuf.length() - 1);
            for (char c : status.word)
                if (c >= 32 && c < 127 && mediaEditBuf.length() < 4096) mediaEditBuf += c;
            if (status.enter) {
                File f = SD.open(mediaPath, FILE_WRITE);
                if (f) {
                    f.print(mediaEditBuf);
                    f.close();
                    mediaText = mediaEditBuf;
                    mediaLines = wrapText(mediaText, 38);
                    mediaKind = 2;
                    mediaScroll = 0;
                } else {
                    showNotice("ERROR", {TR("SAVE FAILED", "SPEICHERN FEHLGESCHLAGSEN")}, Screen::MediaList);
                    return;
                }
            }
        } else if (mediaKind == 2) {
            if (status.up && mediaScroll > 0) mediaScroll--;
            if (status.down && mediaScroll + 8 < (int)mediaLines.size()) mediaScroll++;
            if (status.left) mediaScroll = std::max(0, mediaScroll - 8);
            if (status.right) mediaScroll = std::min(std::max(0, (int)mediaLines.size() - 8), mediaScroll + 8);
            if (status.enter) {
                mediaKind = 3;
                mediaEditBuf = mediaText;
            }
        } else if (mediaKind == 5) {
            if (status.enter) aviPaused = !aviPaused;
        } else {
            if (status.enter) {
                if (mediaKind == 1) stopMediaPlayback();
                mediaData.clear();
                setScreen(Screen::MediaList);
                return;
            }
        }
    } else if (screen == Screen::SettingsScr) {
        if (status.enter) {
            langDe = !langDe;
            saveSettings();
        }
    } else if (screen == Screen::HelpScr) {
        if (status.enter) setScreen(Screen::Menu);
    } else if (screen == Screen::DropView) {
        if (status.up && viewScroll > 0) viewScroll--;
        if (status.down && viewScroll + 6 < (int)vaultLines.size()) viewScroll++;
        if (status.left) viewScroll = std::max(0, viewScroll - 6);
        if (status.right)
            viewScroll = std::min(std::max(0, (int)vaultLines.size() - 6), viewScroll + 6);
        if (status.enter) setScreen(Screen::Menu);
    } else if (screen == Screen::Notice) {
        if (status.enter) setScreen(noticeReturn);
    } else if (screen == Screen::Status) {
        for (char c : status.word)
            if (c == 'q' || c == 'Q') { setScreen(Screen::QrScr); return; }
        if (status.enter) setScreen(Screen::Menu);
    }
    dirty = true;
}

static void saveSettings() {
    File f = SPIFFS.open("/settings.txt", FILE_WRITE);
    if (!f) return;
    f.print(langDe ? "lang=de\n" : "lang=en\n");
    f.close();
}
static void loadSettings() {
    String c;
    if (readFileStr("/settings.txt", c)) langDe = c.indexOf("lang=de") >= 0;
}

// ------------------------------------------------------------------ main ---
void setup() {
    Serial.begin(115200);
    Serial.println("DIGITAL DEAD DROP boot");
    M5Cardputer.begin(true);
    // Force the ADV (TCA8418) keyboard reader instead of trusting board
    // auto-detection, which may pick the wrong reader and break Fn/arrows.
    M5Cardputer.Keyboard.begin(std::unique_ptr<TCA8418KeyboardReader>(new TCA8418KeyboardReader()));
    Serial.printf("Board detected: %d (forced TCA8418 keyboard reader)\n", (int)M5.getBoard());
    M5Cardputer.Display.setRotation(0);  // landscape 240x135 (rotation 1 = portrait on this M5GFX)
    M5Cardputer.Display.setTextSize(1);
    Serial.printf("Display: %dx%d rot=%d\n", M5Cardputer.Display.width(),
                  M5Cardputer.Display.height(), M5Cardputer.Display.getRotation());
    if (!SPIFFS.begin(true)) Serial.println("SPIFFS mount failed");
    if (!initCrypto()) Serial.println("CRYPTO INIT FAILED");
    netBootInit();
    loadAccounts();
    loadInboxAll();
    loadPublicRoom();
    loadDropsMeta();
    loadSettings();
    qrSettingsLoad();
    eventLogInit();
    logEvent("system", "BOOT", "INFO", "INFO", "Cardputer gestartet");
    lastKeyMs = millis();
    {  // auto admin login on the physical device (token itself is never shown)
        String tok = makeTokenHex();
        if (tok.length()) {
            gAdminTokens[tok.c_str()] = millis() + kAdminTokenTtlMs;
            gDeviceAdmin = true;
        }
    }
    {  // crypto boot self-test (encrypt+decrypt roundtrip), result on Status screen
        Drop t;
        t.title = "selftest";
        t.to = "selftest";
        t.kind = "message";
        t.ts = millis();
        std::vector<uint8_t> plain = {'t', 'e', 's', 't'};
        std::vector<uint8_t> dec;
        gCryptoOk = encryptDrop("selftest-pass", plain, t) &&
                    decryptDrop(t, "selftest-pass", dec) && dec == plain;
        Serial.println(gCryptoOk ? "CRYPTO SELFTEST OK" : "CRYPTO SELFTEST FAIL");
        logEvent("security", "CRYPTO_TEST", gCryptoOk ? "SUCCESS" : "ERROR",
                 gCryptoOk ? "SUCCESS" : "ERROR",
                 gCryptoOk ? "Sicherheitspruefung (Crypto-Selbsttest) erfolgreich"
                           : "Crypto-Selbsttest fehlgeschlagen");
    }

    WiFi.mode(WIFI_AP);
    WiFi.setHostname("DIGITAL-DEAD-DROP");
    WiFi.softAP(kApSsid);  // no password, per user request
    dnsServer.start(53, "*", WiFi.softAPIP());  // captive portal DNS
    server.onNotFound([](PsychicRequest* req, PsychicResponse* resp) { handlePortal(req, resp); return ESP_OK; });
    Serial.println("AP started (open): DIGITAL DEAD DROP @ 192.168.4.1");
    logEvent("system", "AP_START", "SUCCESS", "SUCCESS", "WLAN-Hotspot gestartet", "DIGITAL DEAD DROP");

    server.on("/", [](PsychicRequest* req, PsychicResponse* resp) { handleRoot(req, resp); return ESP_OK; });
    server.on("/status", [](PsychicRequest* req, PsychicResponse* resp) { handleStatus(req, resp); return ESP_OK; });
    server.on("/api/register", [](PsychicRequest* req, PsychicResponse* resp) { handleRegister(req, resp); return ESP_OK; });
    server.on("/api/fingerprint", [](PsychicRequest* req, PsychicResponse* resp) { handleFingerprint(req, resp); return ESP_OK; });
    server.on("/api/chat", [](PsychicRequest* req, PsychicResponse* resp) { handleChat(req, resp); return ESP_OK; });
    server.on("/api/inbox", [](PsychicRequest* req, PsychicResponse* resp) { handleInbox(req, resp); return ESP_OK; });
    server.on("/api/auth/register", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthRegister(req, resp); return ESP_OK; });
    server.on("/api/auth/login", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthLogin(req, resp); return ESP_OK; });
    server.on("/api/auth/me", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthMe(req, resp); return ESP_OK; });
    server.on("/api/auth/logout", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthLogout(req, resp); return ESP_OK; });
    server.on("/api/drop/deposit", [](PsychicRequest* req, PsychicResponse* resp) { handleDropDeposit(req, resp); return ESP_OK; });
    server.on("/api/drop/fetch", [](PsychicRequest* req, PsychicResponse* resp) { handleDropFetch(req, resp); return ESP_OK; });
    server.on("/api/drop/download", [](PsychicRequest* req, PsychicResponse* resp) { handleDropDownload(req, resp); return ESP_OK; });
    server.on("/api/admin/login", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminLogin(req, resp); return ESP_OK; });
    server.on("/api/admin/users", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminUsers(req, resp); return ESP_OK; });
    server.on("/api/admin/room/clear", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminClearRoom(req, resp); return ESP_OK; });
    server.on("/api/admin/broadcast", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminBroadcast(req, resp); return ESP_OK; });
    server.on("/api/files/list", [](PsychicRequest* req, PsychicResponse* resp) { handleFilesList(req, resp); return ESP_OK; });
    server.on("/api/files/download", [](PsychicRequest* req, PsychicResponse* resp) { handleFilesDownload(req, resp); return ESP_OK; });
    server.on("/api/admin/upload", HTTP_POST,
                makeUploadHandler("/tmp_admin.bin", gAdminUp,
                                    [](PsychicRequest* req, PsychicResponse* resp) { handleAdminUpload(req, resp); return ESP_OK; }));
    server.on("/api/room", [](PsychicRequest* req, PsychicResponse* resp) { handleRoomMessages(req, resp); return ESP_OK; });
    server.on("/api/room/post", [](PsychicRequest* req, PsychicResponse* resp) { handleRoomPost(req, resp); return ESP_OK; });
    server.on("/api/room/delete", [](PsychicRequest* req, PsychicResponse* resp) { handleRoomDelete(req, resp); return ESP_OK; });
    voiceSetup(server);
    eventLogSetup(server);
    stripperSetup(server);
    wikiSetup(server);
    netSetup(server);
    qrSetup(server);
    httpServer.on("/", [](PsychicRequest* req, PsychicResponse* resp) { handleRoot(req, resp); return ESP_OK; });
    httpServer.on("/status", [](PsychicRequest* req, PsychicResponse* resp) { handleStatus(req, resp); return ESP_OK; });
    httpServer.on("/api/register", [](PsychicRequest* req, PsychicResponse* resp) { handleRegister(req, resp); return ESP_OK; });
    httpServer.on("/api/fingerprint", [](PsychicRequest* req, PsychicResponse* resp) { handleFingerprint(req, resp); return ESP_OK; });
    httpServer.on("/api/chat", [](PsychicRequest* req, PsychicResponse* resp) { handleChat(req, resp); return ESP_OK; });
    httpServer.on("/api/inbox", [](PsychicRequest* req, PsychicResponse* resp) { handleInbox(req, resp); return ESP_OK; });
    httpServer.on("/api/auth/register", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthRegister(req, resp); return ESP_OK; });
    httpServer.on("/api/auth/login", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthLogin(req, resp); return ESP_OK; });
    httpServer.on("/api/auth/me", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthMe(req, resp); return ESP_OK; });
    httpServer.on("/api/auth/logout", [](PsychicRequest* req, PsychicResponse* resp) { handleAuthLogout(req, resp); return ESP_OK; });
    httpServer.on("/api/drop/deposit", [](PsychicRequest* req, PsychicResponse* resp) { handleDropDeposit(req, resp); return ESP_OK; });
    httpServer.on("/api/drop/fetch", [](PsychicRequest* req, PsychicResponse* resp) { handleDropFetch(req, resp); return ESP_OK; });
    httpServer.on("/api/drop/download", [](PsychicRequest* req, PsychicResponse* resp) { handleDropDownload(req, resp); return ESP_OK; });
    httpServer.on("/api/admin/login", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminLogin(req, resp); return ESP_OK; });
    httpServer.on("/api/admin/users", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminUsers(req, resp); return ESP_OK; });
    httpServer.on("/api/admin/room/clear", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminClearRoom(req, resp); return ESP_OK; });
    httpServer.on("/api/admin/broadcast", [](PsychicRequest* req, PsychicResponse* resp) { handleAdminBroadcast(req, resp); return ESP_OK; });
    httpServer.on("/api/files/list", [](PsychicRequest* req, PsychicResponse* resp) { handleFilesList(req, resp); return ESP_OK; });
    httpServer.on("/api/files/download", [](PsychicRequest* req, PsychicResponse* resp) { handleFilesDownload(req, resp); return ESP_OK; });
    httpServer.on("/api/admin/upload", HTTP_POST,
                makeUploadHandler("/tmp_admin.bin", gAdminUp,
                                    [](PsychicRequest* req, PsychicResponse* resp) { handleAdminUpload(req, resp); return ESP_OK; }));
    httpServer.on("/api/room", [](PsychicRequest* req, PsychicResponse* resp) { handleRoomMessages(req, resp); return ESP_OK; });
    httpServer.on("/api/room/post", [](PsychicRequest* req, PsychicResponse* resp) { handleRoomPost(req, resp); return ESP_OK; });
    httpServer.on("/api/room/delete", [](PsychicRequest* req, PsychicResponse* resp) { handleRoomDelete(req, resp); return ESP_OK; });
    voiceSetup(httpServer);
    eventLogSetup(httpServer);
    stripperSetup(httpServer);
    wikiSetup(httpServer);
    netSetup(httpServer);
    qrSetup(httpServer);
    server.config.max_uri_handlers = 96;
    server.ssl_config.httpd.max_uri_handlers = 96;
    server.ssl_config.httpd.ctrl_port = 32769;  // distinct from HTTP instance below
    server.setCertificate(kServerCert, kServerKey);
    esp_err_t httpsErr = server.begin();
    Serial.printf("HTTPS server begin: %d\n", (int)httpsErr);
    httpServer.config.max_uri_handlers = 96;
    httpServer.config.ctrl_port = 20424;  // distinct ctrl port or 2nd httpd fails to start
    httpServer.onNotFound([](PsychicRequest* redirectReq, PsychicResponse* redirectResp) {
        return redirectResp->redirect("http://192.168.4.1/");
    });
    esp_err_t httpErr = httpServer.begin();
    Serial.printf("HTTP(portal) server begin: %d\n", (int)httpErr);

    refreshVault();
    setScreen(Screen::Menu);
}

void loop() {
    dnsServer.processNextRequest();
    static unsigned long lastVoiceTick = 0;
    if ((screen == Screen::VoiceList || screen == Screen::VoiceDetail || screen == Screen::VoiceListen ||
         screen == Screen::PublicChat || screen == Screen::LogScr || screen == Screen::WikiList ||
         screen == Screen::NetHome) &&
        millis() - lastVoiceTick > 2000UL) {
        lastVoiceTick = millis();
        if (screen == Screen::VoiceListen) voiceEnterListen(listenCid);  // stay visible
        dirty = true;  // live refresh of channel/participant view
    }
    if (screen == Screen::VoiceListen) {
        bool talk = M5Cardputer.Keyboard.keysState().enter;  // hold ENTER = talk-back
        if (talk) {
            if (speakerBegun) {
                M5Cardputer.Speaker.end();
                speakerBegun = false;
            }
            if (!micBegun) {
                M5Cardputer.Mic.begin();
                micBegun = true;
            }
            static int16_t micBuf[1600];
            if (M5Cardputer.Mic.record(micBuf, 1600, 16000)) {
                std::vector<int16_t> sam(micBuf, micBuf + 1600);
                voicePushFrame(listenCid, sam, "cardputer");
            }
        } else {
            if (micBegun) {
                M5Cardputer.Mic.end();
                micBegun = false;
            }
            VoiceAudioFrame fr;
            if (voiceTakeFrame(listenCid, listenSeq, fr)) {
                if (!speakerBegun) {
                    M5Cardputer.Speaker.begin();
                    speakerBegun = true;
                }
                M5Cardputer.Speaker.playRaw(fr.samples.data(), fr.samples.size(), 16000);
                listenSeq = fr.seq;
                listenPlayed++;
                dirty = true;
            }
        }
    }
    if (screen == Screen::Menu && lastKeyMs > 0 && millis() - lastKeyMs > 60000UL)
        setScreen(Screen::ClockScr);  // idle screensaver (clock + battery)
    if (screen == Screen::MediaView && mediaKind == 1) {
        if (audioMode == 0) {
            wavStreamStep();
        } else if (mp3Gen && !mp3Gen->loop()) {
            stopMediaPlayback();
            dirty = true;
        }
    } else if (screen == Screen::MediaView && mediaKind == 5 && mediaPlaying && !aviPaused &&
               millis() >= aviNextAt) {
        aviStepFrame();
    }
    M5Cardputer.update();
    if (M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) processKeys();
    {  // key auto-repeat: holding a key repeats after 450 ms (arrows, text, backspace)
        auto& ks = M5Cardputer.Keyboard.keysState();
        bool repeatable = ks.up || ks.down || ks.left || ks.right || ks.backspace || !ks.word.empty();
        if (screen != Screen::Input && !(screen == Screen::MediaView && mediaKind == 3) && !ks.fn) {
            for (char c : ks.word)
                if (c == ';' || c == '.' || c == ',' || c == '/') repeatable = true;
        }
        if (repeatable && screen != Screen::VoiceListen) {
            if (repeatStartMs == 0) repeatStartMs = millis();
            if (millis() - repeatStartMs > 450UL && millis() - lastRepeatMs > 130UL) {
                lastRepeatMs = millis();
                processKeys();
            }
        } else {
            repeatStartMs = 0;
        }
    }
    if (dirty) {
        drawScreen();
        dirty = false;
    }
    delay(2);
}
