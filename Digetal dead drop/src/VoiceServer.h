#pragma once
#include <PsychicHttpServer.h>
#include <string>
#include <vector>

struct VoiceChanInfo {
    String id, name;
    int present = 0, members = 0;
    bool prot = false;
};
// Read-only snapshots for the on-device channel view (metadata only,
// presence lives in RAM only; nothing about conversations is stored).
std::vector<VoiceChanInfo> voiceChannelsSnapshot();
std::vector<std::string> voiceParticipantsSnapshot(const String& cid);

// Transparent device listening: the Cardputer joins the presence list as
// "cardputer" (visible to everyone) and plays opt-in PCM frames that
// clients relay through RAM. Frames are never written to storage.
struct VoiceAudioFrame {
    String from;
    std::vector<int16_t> samples;
    uint32_t seq = 0;
};
uint32_t voiceLastSeq(const String& cid);
bool voiceTakeFrame(const String& cid, uint32_t afterSeq, VoiceAudioFrame& out);
void voiceEnterListen(const String& cid);
void voiceExitListen(const String& cid);
// Device microphone talk-back: push one PCM frame (16 kHz mono) into the relay.
void voicePushFrame(const String& cid, const std::vector<int16_t>& samples, const char* from);

// Implemented in main.cpp (wraps the existing account/session state).
std::string voiceSessionUser(const String& token);
bool voiceIsAdminToken(const String& token);

// Registers all /api/voice/* routes. Call once in setup() after SPIFFS.begin().
void voiceSetup(PsychicHttpServer& server);
