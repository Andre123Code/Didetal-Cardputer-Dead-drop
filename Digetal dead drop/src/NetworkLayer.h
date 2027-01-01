#pragma once
#include <WebAdapter.h>
#include <map>
#include <string>
#include <vector>

struct NetAccount {
    String saltHex, hashHex, pubkeyHex;
};
struct NetUserMeta {
    String userid;
    unsigned long registered = 0, lastLogin = 0;
    String status = "active";   // active | disabled | deleted
    String rights = "user";     // user | admin
    String devices = "";        // comma-separated device ids
};

struct NetDevice {
    String id, userid, name, type, pubkey;
    unsigned long registered = 0, lastSeen = 0;
    int trust = 0;              // 0 pending/revoked, 1 trusted
    String status = "pending";  // pending | active | revoked
    String rights = "user";
};

struct NetStatusInfo {
    String id, name;
    int version = 1, schema = 1;
    unsigned long bootcount = 0;
    bool sdOk = false, registryOk = false;
    uint64_t sdFree = 0, sdTotal = 0;
    int accounts = 0, devices = 0, sessions = 0;
    String lastBackup;
};

// Boot sequence: dirs, boot counter, network identity, devices, sessions.
bool netBootInit();
// Shared storage helpers (atomic temp+backup+rename) on SD (fallback SPIFFS).
bool netStoreWrite(const String& path, const String& content);
bool netStoreRead(const String& path, String& out);
uint64_t netFreeBytes();
uint64_t netTotalBytes();
bool netSdReadyNow();

// User registry (primary on SD, see PERSISTENT_NETWORK_PLAN.md).
bool netUsersLoad(std::map<std::string, NetAccount>& accounts,
                  std::map<std::string, NetUserMeta>& meta);
bool netUsersSave(const std::map<std::string, NetAccount>& accounts,
                  const std::map<std::string, NetUserMeta>& meta);
String netNextUserId();

// Persistent "remember this device" sessions (only hashes are stored).
String netCreatePersistentSession(const String& username, const String& userid,
                                  const String& deviceId);
bool netSessionUser(const String& rawToken, String& userOut);
bool netRevokeSession(const String& rawToken);

// Backup / restore / status for Web UI + device menu.
bool netCreateBackup(const String& password, String& outFile, uint32_t& outSize);
NetStatusInfo netStatusInfo();
std::vector<NetDevice> netDevicesList();
void netReloadSessions();

// Implemented in main.cpp: reload accounts from registry/legacy file.
void netReloadUsers();

void netSetup(PsychicHttpServer& server);
