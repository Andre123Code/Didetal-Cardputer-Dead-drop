#pragma once
#include <WebServer.h>
#include <string>
#include <vector>

// Registers /api/privacy/* routes (upload -> auto-scan, scan, strip).
void stripperSetup(WebServer& server);

// On-device strip (all categories) for the media browser on the Cardputer.
bool stripperDeviceStrip(const String& sdPath, String& outName,
                         std::vector<String>& removed, std::vector<String>& failed);
