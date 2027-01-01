/*
 * VoiceServer module (modular addition, does not touch existing features).
 *
 * Architecture: the Cardputer is the SIGNALING + channel-management server.
 * Browser clients establish direct WebRTC peer connections (mesh) between
 * each other: Opus audio with DTLS-SRTP encryption flows device-to-device
 * over the local WLAN and never reaches the Cardputer. The server only
 * routes SDP/ICE offers and answers, manages channels/participants and
 * checks permissions. No audio is stored anywhere.
 *
 * Limits (documented compromises): mesh peer connections are meant for
 * small groups (roughly <= 6 people). Encryption is WebRTC's SRTP, not a
 * Signal-style ratchet; removing a member closes their peer connections
 * (server pushes a "kicked" signal), which is the rekey operation here.
 * Channel expiry uses millis() uptime like the rest of the firmware.
 */
#include "VoiceServer.h"
#include "WebAdapter.h"
#include "EventLog.h"

#include <SPIFFS.h>
#include <WiFi.h>
#include <esp_random.h>

#include <algorithm>
#include <deque>
#include <map>
#include <string>
#include <utility>
#include <vector>

extern "C" {
#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"
}

namespace {


struct Channel {
    String id, name, owner, inviteHash;
    std::vector<std::string> members;  // usernames (owner included)
    unsigned long created = 0, ttlMin = 0;  // ttlMin 0 = never expires
};
struct Sig {
    std::string from, type, data;
    unsigned long ts = 0;
};

std::map<std::string, Channel> gChans;
std::map<std::string, unsigned long> gPresence;                 // "cid|user" -> last seen
std::map<std::string, std::vector<Sig>> gSigQ;                  // "cid|toUser" -> queue
std::map<std::string, std::pair<int, unsigned long>> gJoinFails;  // ip -> {fails, lockUntil}
struct AudioFrame {
    std::string from;
    std::vector<int16_t> samples;
    uint32_t seq = 0;
};
std::map<std::string, std::deque<AudioFrame>> gFrames;  // cid -> opt-in PCM frames (RAM only)
std::map<std::string, uint32_t> gFrameSeq;               // cid -> last seq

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

String sha256HexStr(const String& s) {
    uint8_t hash[32];
    if (mbedtls_sha256_ret(reinterpret_cast<const uint8_t*>(s.c_str()), s.length(), hash, 0) != 0)
        return String("");
    static const char* h = "0123456789abcdef";
    String out;
    for (int i = 0; i < 32; ++i) {
        out += h[hash[i] >> 4];
        out += h[hash[i] & 0x0F];
    }
    return out;
}

String sanitizeName(const String& s, int maxLen) {
    String out;
    for (size_t i = 0; i < s.length() && (int)out.length() < maxLen; ++i) {
        char c = s[i];
        if (c == '\t' || c == '\n' || c == '\r' || c == '|' || c == ';') out += '-';
        else out += c;
    }
    return out;
}

std::string aliasOrAnonLocal(const String& s) {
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

std::string userOf(PsychicRequest* req) {
    std::string u = voiceSessionUser(reqArg(req, "token"));
    if (!u.empty()) return u;
    return aliasOrAnonLocal(reqArg(req, "name"));
}

bool isMember(const Channel& c, const std::string& user) {
    return std::find(c.members.begin(), c.members.end(), user) != c.members.end();
}

bool channelExpired(const Channel& c) {
    if (c.ttlMin == 0 || c.id == "general") return false;
    unsigned long now = millis();
    if (now < c.created) return false;  // reboot: uptime clock restarted
    return now >= c.created + c.ttlMin * 60000UL;
}

void touchPresence(const std::string& cid, const std::string& user) {
    gPresence[cid + "|" + user] = millis();
}

std::vector<std::string> presentUsers(const std::string& cid) {
    std::vector<std::string> out;
    std::string prefix = cid + "|";
    for (const auto& kv : gPresence) {
        if (kv.first.rfind(prefix, 0) == 0 && millis() - kv.second < 45000UL)
            out.push_back(kv.first.substr(prefix.size()));
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

void saveChannels() {
    File f = SPIFFS.open("/voice.txt", FILE_WRITE);
    if (!f) return;
    for (const auto& kv : gChans) {
        const Channel& c = kv.second;
        String members;
        for (size_t i = 0; i < c.members.size(); ++i) {
            if (i) members += ";";
            members += c.members[i].c_str();
        }
        f.print(c.id + "\t" + c.name + "\t" + c.owner + "\t" + c.inviteHash + "\t" +
                String(c.created) + "\t" + String(c.ttlMin) + "\t" + members + "\n");
    }
    f.close();
}

void loadChannels() {
    gChans.clear();
    File f = SPIFFS.open("/voice.txt", FILE_READ);
    if (f) {
        String content = f.readString();
        f.close();
        int start = 0;
        while (start < (int)content.length()) {
            int nl = content.indexOf('\n', start);
            if (nl < 0) nl = content.length();
            String line = content.substring(start, nl);
            start = nl + 1;
            std::vector<String> parts;
            int p = 0;
            while (true) {
                int t = line.indexOf('\t', p);
                if (t < 0) { parts.push_back(line.substring(p)); break; }
                parts.push_back(line.substring(p, t));
                p = t + 1;
            }
            if (parts.size() < 6 || parts[0].isEmpty()) continue;
            Channel c;
            c.id = parts[0]; c.name = parts[1]; c.owner = parts[2]; c.inviteHash = parts[3];
            c.created = (unsigned long)atol(parts[4].c_str());
            c.ttlMin = (unsigned long)atol(parts[5].c_str());
            if (parts.size() > 6 && parts[6].length()) {
                int m = 0;
                while (m < (int)parts[6].length()) {
                    int sc = parts[6].indexOf(';', m);
                    if (sc < 0) sc = parts[6].length();
                    String u = parts[6].substring(m, sc);
                    if (u.length()) c.members.push_back(u.c_str());
                    m = sc + 1;
                }
            }
            gChans[c.id.c_str()] = c;
        }
    }
    if (!gChans.count("general")) {
        Channel g;
        g.id = "general";
        g.name = "General";
        g.owner = "system";
        g.created = millis();
        gChans["general"] = g;
        saveChannels();
    }
}

void cleanupExpired() {
    bool changed = false;
    for (auto it = gChans.begin(); it != gChans.end();) {
        if (channelExpired(it->second)) {
            String cid = it->second.id;
            it = gChans.erase(it);
            std::string prefix = cid.c_str();
            prefix += "|";
            for (auto p = gPresence.begin(); p != gPresence.end();) {
                if (p->first.rfind(prefix, 0) == 0) p = gPresence.erase(p);
                else ++p;
            }
            for (auto q = gSigQ.begin(); q != gSigQ.end();) {
                if (q->first.rfind(prefix, 0) == 0) q = gSigQ.erase(q);
                else ++q;
            }
            gFrames.erase(cid.c_str());
            gFrameSeq.erase(cid.c_str());
            changed = true;
        } else ++it;
    }
    if (changed) saveChannels();
}

Channel* findChannel(const String& cid) {
    auto it = gChans.find(cid.c_str());
    return it == gChans.end() ? nullptr : &it->second;
}

bool canManage(PsychicRequest* req, const Channel& c, const std::string& user) {
    return user == c.owner.c_str() || voiceIsAdminToken(reqArg(req, "token"));
}

void sendJson(PsychicResponse* resp, int code, const String& body) { sendResp(resp, code, "application/json", body); }

String newInviteCode() {
    return String(100000UL + (esp_random() % 900000UL));
}

String newChannelId() {
    for (int tries = 0; tries < 20; ++tries) {
        uint32_t r = esp_random();
        static const char* h = "0123456789abcdef";
        String id;
        for (int i = 0; i < 8; ++i) { id += h[(r >> (i * 4)) & 0xF]; }
        if (!gChans.count(id.c_str())) return id;
    }
    return String("ch") + String(millis());
}

void handleChannels(PsychicRequest* req, PsychicResponse* resp) {
    cleanupExpired();
    std::string user = userOf(req);
    String json = "{\"channels\":[";
    bool first = true;
    for (const auto& kv : gChans) {
        const Channel& c = kv.second;
        bool visible = c.id == "general" || isMember(c, user);
        if (!visible) continue;
        if (!first) json += ",";
        first = false;
        json += String("{\"id\":\"") + esc(c.id.c_str()) + "\",\"name\":\"" + esc(c.name.c_str()) +
                "\",\"owner\":\"" + esc(c.owner.c_str()) + "\",\"members\":" + String(c.members.size()) +
                ",\"present\":" + String(presentUsers(c.id.c_str()).size()) +
                ",\"protected\":" + (c.inviteHash.length() ? "true" : "false") +
                ",\"you\":" + (isMember(c, user) ? "true" : "false") + "}";
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleCreate(PsychicRequest* req, PsychicResponse* resp) {
    cleanupExpired();
    String name = sanitizeName(reqArg(req, "cname"), 32);
    if (name.isEmpty()) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"name_required\"}");
        return;
    }
    std::string user = userOf(req);
    Channel c;
    c.id = newChannelId();
    c.name = name;
    c.owner = user.c_str();
    c.created = millis();
    c.ttlMin = (unsigned long)atol(reqArg(req, "ttl_min").c_str());
    if (c.ttlMin > 10080) c.ttlMin = 10080;
    c.members.push_back(user);
    String code;
    if (reqArg(req, "protect") == "1") {
        code = newInviteCode();
        c.inviteHash = sha256HexStr(code);
    }
    gChans[c.id.c_str()] = c;
    saveChannels();
    touchPresence(c.id.c_str(), user);
    logEvent("voice", "CHANNEL_CREATED", "INFO", "SUCCESS", "Voice-Channel erstellt", c.name);
    String json = String("{\"ok\":true,\"id\":\"") + esc(c.id.c_str()) + "\"";
    if (code.length()) json += ",\"invite_code\":\"" + code + "\"";
    json += "}";
    sendJson(resp, 200, json);
}

void handleJoin(PsychicRequest* req, PsychicResponse* resp) {
    cleanupExpired();
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = cid.length() ? findChannel(cid) : nullptr;
    if (!c && reqArg(req, "code").length()) {  // join by invite code alone
        String want = sha256HexStr(reqArg(req, "code"));
        for (auto& kv : gChans) {
            if (kv.second.inviteHash.length() && kv.second.inviteHash == want) { c = &kv.second; break; }
        }
    }
    if (!c) {
        sendJson(resp, 404, "{\"ok\":false,\"error\":\"channel_not_found\"}");
        return;
    }
    String ip = req->client()->remoteIP().toString();
    auto& fails = gJoinFails[ip.c_str()];
    if (fails.second > millis()) {
        sendJson(resp, 429, "{\"ok\":false,\"error\":\"too_many_attempts\"}");
        return;
    }
    if (c->inviteHash.length() && sha256HexStr(reqArg(req, "code")) != c->inviteHash) {
        if (++fails.first >= 5) { fails.second = millis() + 60000UL; fails.first = 0; }
        logEvent("voice", "JOIN_DENIED", "WARNING", "ERROR", "Falscher Einladungscode", String(user.c_str()));
        sendJson(resp, 403, "{\"ok\":false,\"error\":\"bad_invite_code\"}");
        return;
    }
    fails.first = 0;
    if (!isMember(*c, user) && c->id != "general") c->members.push_back(user);
    if (c->id == "general" && !isMember(*c, user)) c->members.push_back(user);
    touchPresence(c->id.c_str(), user);
    logEvent("voice", "CHANNEL_JOINED", "INFO", "SUCCESS", "Voice-Channel betreten", c->name);
    saveChannels();
    String json = String("{\"ok\":true,\"cid\":\"") + esc(c->id.c_str()) + "\",\"name\":\"" +
                  esc(c->name.c_str()) + "\"}";
    sendJson(resp, 200, json);
}

void handleLeave(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    gPresence.erase(std::string(reqArg(req, "cid").c_str()) + "|" + user);
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleParticipants(PsychicRequest* req, PsychicResponse* resp, bool touch) {
    cleanupExpired();
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = findChannel(cid);
    if (!c || !isMember(*c, user)) {
        sendJson(resp, 403, "{\"ok\":false,\"error\":\"not_a_member\"}");
        return;
    }
    if (touch) touchPresence(cid.c_str(), user);
    String json = String("{\"cid\":\"") + esc(cid.c_str()) + "\",\"participants\":[";
    bool first = true;
    for (const auto& u : presentUsers(cid.c_str())) {
        if (!first) json += ",";
        first = false;
        json += "\"" + esc(u) + "\"";
    }
    json += "]}";
    sendJson(resp, 200, json);
}

void handleRename(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    Channel* c = findChannel(reqArg(req, "cid"));
    if (!c || !canManage(req, *c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}"); return; }
    String name = sanitizeName(reqArg(req, "cname"), 32);
    if (name.isEmpty()) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"name_required\"}"); return; }
    c->name = name;
    saveChannels();
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleDelete(PsychicRequest* req, PsychicResponse* resp) {
    cleanupExpired();
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = findChannel(cid);
    if (!c || !canManage(req, *c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}"); return; }
    if (cid == "general") { sendJson(resp, 400, "{\"ok\":false,\"error\":\"cannot_delete_general\"}"); return; }
    gChans.erase(cid.c_str());
    std::string prefix = cid.c_str();
    prefix += "|";
    for (auto p = gPresence.begin(); p != gPresence.end();) {
        if (p->first.rfind(prefix, 0) == 0) p = gPresence.erase(p);
        else ++p;
    }
    for (auto q = gSigQ.begin(); q != gSigQ.end();) {
        if (q->first.rfind(prefix, 0) == 0) q = gSigQ.erase(q);
        else ++q;
    }
    saveChannels();
    logEvent("voice", "CHANNEL_DELETED", "WARNING", "SUCCESS", "Voice-Channel geloescht", cid);
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleInviteNew(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    Channel* c = findChannel(reqArg(req, "cid"));
    if (!c || !canManage(req, *c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}"); return; }
    String code = newInviteCode();
    c->inviteHash = sha256HexStr(code);
    saveChannels();
    String json = String("{\"ok\":true,\"invite_code\":\"") + code + "\"}";
    sendJson(resp, 200, json);
}

void handleKick(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = findChannel(cid);
    if (!c || !canManage(req, *c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"forbidden\"}"); return; }
    std::string target = reqArg(req, "target").c_str();
    if (target == c->owner.c_str() || target.empty()) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_target\"}");
        return;
    }
    c->members.erase(std::remove(c->members.begin(), c->members.end(), target), c->members.end());
    gPresence.erase(std::string(cid.c_str()) + "|" + target);
    // Tell the removed client to tear down its peer connections (rekey step:
    // remaining members rebuild fresh SRTP sessions without this member).
    Sig s;
    s.from = user;
    s.type = "kicked";
    s.data = "{}";
    s.ts = millis();
    gSigQ[std::string(cid.c_str()) + "|" + target].push_back(s);
    saveChannels();
    logEvent("voice", "CHANNEL_KICK", "WARNING", "SUCCESS", "Teilnehmer entfernt", target.c_str());
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleSignalSend(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    String cid = reqArg(req, "cid"), to = reqArg(req, "to"), type = reqArg(req, "type"), data = reqArg(req, "data");
    Channel* c = findChannel(cid);
    if (!c || !isMember(*c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"not_a_member\"}"); return; }
    if (type != "offer" && type != "answer" && type != "ice" && type != "kicked") {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_type\"}");
        return;
    }
    if (to.isEmpty() || data.length() > 9000) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_signal\"}");
        return;
    }
    touchPresence(cid.c_str(), user);
    Sig s;
    s.from = user;
    s.type = type.c_str();
    s.data = data.c_str();
    s.ts = millis();
    auto& q = gSigQ[std::string(cid.c_str()) + "|" + to.c_str()];
    q.push_back(s);
    if (q.size() > 60) q.erase(q.begin());
    sendJson(resp, 200, "{\"ok\":true}");
}

void handleSignalPoll(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = findChannel(cid);
    if (!c || !isMember(*c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"not_a_member\"}"); return; }
    touchPresence(cid.c_str(), user);
    std::string key = std::string(cid.c_str()) + "|" + user;
    auto& q = gSigQ[key];
    String json = "{\"messages\":[";
    bool first = true;
    for (const auto& s : q) {
        if (!first) json += ",";
        first = false;
        json += "{\"from\":\"" + esc(s.from) + "\",\"type\":\"" + esc(s.type) +
                "\",\"data\":\"" + esc(s.data) + "\"}";
    }
    json += "]}";
    q.clear();
    sendJson(resp, 200, json);
}

// Opt-in device-speaker relay: clients POST base64 int16 PCM (16 kHz mono).
// Frames live in a small RAM ring (max 12/channel) and are never stored.
void handleFramePost(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = findChannel(cid);
    if (!c || !isMember(*c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"not_a_member\"}"); return; }
    int len = (int)req->contentLength();
    if (len <= 0 || len > 20000) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_frame\"}"); return; }
    req->loadBody();
    String body = req->body();
    if ((int)body.length() != len) { sendJson(resp, 400, "{\"ok\":false,\"error\":\"incomplete_frame\"}"); return; }
    std::vector<uint8_t> raw((size_t)len * 3 / 4 + 4);
    size_t olen = 0;
    if (mbedtls_base64_decode(raw.data(), raw.size(), &olen,
                              reinterpret_cast<const uint8_t*>(body.c_str()), body.length()) != 0 ||
        olen == 0 || olen % 2 || olen > 16000) {
        sendJson(resp, 400, "{\"ok\":false,\"error\":\"bad_base64\"}");
        return;
    }
    AudioFrame fr;
    fr.from = user;
    fr.seq = ++gFrameSeq[cid.c_str()];
    fr.samples.reserve(olen / 2);
    for (size_t i = 0; i + 1 < olen; i += 2) {
        int16_t v = (int16_t)((uint16_t)raw[i] | ((uint16_t)raw[i + 1] << 8));
        fr.samples.push_back(v);
    }
    auto& dq = gFrames[cid.c_str()];
    dq.push_back(fr);
    while (dq.size() > 12) dq.pop_front();
    touchPresence(cid.c_str(), user);
    String json = String("{\"ok\":true,\"seq\":") + String(fr.seq) + "}";
    sendJson(resp, 200, json);
}

// Browser playback of relay frames (only "cardputer" mic frames are played).
void handleFramesGet(PsychicRequest* req, PsychicResponse* resp) {
    std::string user = userOf(req);
    String cid = reqArg(req, "cid");
    Channel* c = findChannel(cid);
    if (!c || !isMember(*c, user)) { sendJson(resp, 403, "{\"ok\":false,\"error\":\"not_a_member\"}"); return; }
    touchPresence(cid.c_str(), user);
    unsigned long after = (unsigned long)atol(reqArg(req, "after").c_str());
    String json = "{\"frames\":[";
    bool first = true;
    auto it = gFrames.find(cid.c_str());
    int sent = 0;
    if (it != gFrames.end()) {
        for (const auto& fr : it->second) {
            if (fr.seq <= after || sent >= 20) continue;
            sent++;
            std::vector<uint8_t> bytes;
            bytes.reserve(fr.samples.size() * 2);
            for (int16_t v : fr.samples) {
                uint16_t u = (uint16_t)v;
                bytes.push_back(u & 0xFF);
                bytes.push_back((u >> 8) & 0xFF);
            }
            std::vector<unsigned char> enc(bytes.size() * 4 / 3 + 4);
            size_t olen = 0;
            String b64;
            if (mbedtls_base64_encode(enc.data(), enc.size(), &olen, bytes.data(), bytes.size()) == 0)
                b64 = String(reinterpret_cast<char*>(enc.data()), (unsigned int)olen);
            if (!first) json += ",";
            first = false;
            json += "{\"from\":\"" + esc(fr.from) + "\",\"seq\":" + String(fr.seq) +
                    ",\"data\":\"" + b64 + "\"}";
        }
    }
    json += "]}";
    sendJson(resp, 200, json);
}

}  // namespace

std::vector<VoiceChanInfo> voiceChannelsSnapshot() {
    std::vector<VoiceChanInfo> out;
    for (const auto& kv : gChans) {
        if (channelExpired(kv.second)) continue;
        VoiceChanInfo info;
        info.id = kv.second.id;
        info.name = kv.second.name;
        info.present = (int)presentUsers(kv.second.id.c_str()).size();
        info.members = (int)kv.second.members.size();
        info.prot = kv.second.inviteHash.length() > 0;
        out.push_back(info);
    }
    std::sort(out.begin(), out.end(),
              [](const VoiceChanInfo& a, const VoiceChanInfo& b) { return a.name < b.name; });
    return out;
}

uint32_t voiceLastSeq(const String& cid) {
    auto it = gFrameSeq.find(cid.c_str());
    return it == gFrameSeq.end() ? 0 : it->second;
}

bool voiceTakeFrame(const String& cid, uint32_t afterSeq, VoiceAudioFrame& out) {
    auto it = gFrames.find(cid.c_str());
    if (it == gFrames.end()) return false;
    for (const auto& fr : it->second) {
        if (fr.seq > afterSeq) {
            out.from = fr.from.c_str();
            out.samples = fr.samples;
            out.seq = fr.seq;
            return true;
        }
    }
    return false;
}

void voicePushFrame(const String& cid, const std::vector<int16_t>& samples, const char* from) {
    if (samples.empty()) return;
    AudioFrame fr;
    fr.from = from;
    fr.seq = ++gFrameSeq[cid.c_str()];
    fr.samples = samples;
    auto& dq = gFrames[cid.c_str()];
    dq.push_back(fr);
    while (dq.size() > 12) dq.pop_front();
    touchPresence(cid.c_str(), from);
}

void voiceEnterListen(const String& cid) { touchPresence(cid.c_str(), "cardputer"); }
void voiceExitListen(const String& cid) {
    gPresence.erase(std::string(cid.c_str()) + "|cardputer");
}

std::vector<std::string> voiceParticipantsSnapshot(const String& cid) {
    auto it = gChans.find(cid.c_str());
    if (it == gChans.end() || channelExpired(it->second)) return {};
    return presentUsers(cid.c_str());
}

void voiceSetup(PsychicHttpServer& server) {
    loadChannels();
    server.on("/api/voice/channels", [](PsychicRequest* req, PsychicResponse* resp) { handleChannels(req, resp); return ESP_OK; });
    server.on("/api/voice/create", [](PsychicRequest* req, PsychicResponse* resp) { handleCreate(req, resp); return ESP_OK; });
    server.on("/api/voice/join", [](PsychicRequest* req, PsychicResponse* resp) { handleJoin(req, resp); return ESP_OK; });
    server.on("/api/voice/leave", [](PsychicRequest* req, PsychicResponse* resp) { handleLeave(req, resp); return ESP_OK; });
    server.on("/api/voice/heartbeat", [](PsychicRequest* req, PsychicResponse* resp) { handleParticipants(req, resp, true); return ESP_OK; });
    server.on("/api/voice/participants", [](PsychicRequest* req, PsychicResponse* resp) { handleParticipants(req, resp, false); return ESP_OK; });
    server.on("/api/voice/rename", [](PsychicRequest* req, PsychicResponse* resp) { handleRename(req, resp); return ESP_OK; });
    server.on("/api/voice/delete", [](PsychicRequest* req, PsychicResponse* resp) { handleDelete(req, resp); return ESP_OK; });
    server.on("/api/voice/invite/new", [](PsychicRequest* req, PsychicResponse* resp) { handleInviteNew(req, resp); return ESP_OK; });
    server.on("/api/voice/kick", [](PsychicRequest* req, PsychicResponse* resp) { handleKick(req, resp); return ESP_OK; });
    server.on("/api/voice/signal", [](PsychicRequest* req, PsychicResponse* resp) { handleSignalSend(req, resp); return ESP_OK; });
    server.on("/api/voice/signal/poll", [](PsychicRequest* req, PsychicResponse* resp) { handleSignalPoll(req, resp); return ESP_OK; });
    server.on("/api/voice/frame", HTTP_POST, [](PsychicRequest* req, PsychicResponse* resp) { handleFramePost(req, resp); return ESP_OK; });
    server.on("/api/voice/frames", [](PsychicRequest* req, PsychicResponse* resp) { handleFramesGet(req, resp); return ESP_OK; });
    Serial.println("VOICE module ready, channels=" + String(gChans.size()));
}
