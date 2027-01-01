#pragma once
#include <Arduino.h>
#include <PsychicHttpServer.h>
#include <vector>

// Implemented in main.cpp (wraps the existing throttled SD mount logic).
bool ddEnsureSd();

void eventLogInit();  // load settings + device id (call after SPIFFS.begin)
void eventLogSetup(PsychicHttpServer& server);  // registers /api/logs/*

// Central logging interface used by all modules.
// sev: INFO | SUCCESS | WARNING | ERROR | CRITICAL
// status: SUCCESS | WARNING | ERROR | INFO
// Never pass passwords, keys or message contents in msg/detail.
void logEvent(const char* mod, const char* type, const char* sev, const char* status,
              const String& msg, const String& detail = "");

// Privacy helper: shorten a filename to "<hash8>.<ext>" when anonymization is on.
String logAnonName(const String& filename);

struct LogEntryView {
    long id = 0, ts = 0;
    String mod, type, sev, status, msg, detail;
};
// Newest-first snapshot for the on-device LOGS screen (sev "" = all).
std::vector<LogEntryView> eventLogRecent(int limit, const String& sev);
