#pragma once
#include <PsychicHttpServer.h>
#include <string>
#include <vector>

// Registers /api/wiki/* routes. Storage lives on SD under /knowledge/.
void wikiSetup(PsychicHttpServer& server);

struct WikiArticleInfo {
    String id, title, collection;
};
// Small helpers for the on-device reader (index on SD, streamed reads).
std::vector<WikiArticleInfo> wikiListForDevice(int maxCount);
bool wikiReadForDevice(const String& id, String& outText, size_t maxBytes);
