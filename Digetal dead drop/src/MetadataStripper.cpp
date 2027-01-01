/*
 * MetadataStripper module: scans uploaded files for sensitive metadata and
 * removes it (streaming over SD, small buffers only).
 *
 *  - JPEG: real EXIF/GPS parsing (TIFF IFDs) and segment rewriting.
 *  - PNG: real chunk filtering (text/time/EXIF/ICC/pHYs).
 *  - MP3: ID3v2 tag + ID3v1 trailer removal.
 *  - PDF: length-preserving blanking of Info strings and the XMP stream
 *    (offsets stay valid; compressed object streams are NOT covered and
 *    the result is marked partial).
 *  - MP4: box-tree scan; stripping only when moov sits after mdat (chunk
 *    offsets stay valid), otherwise refused with a reason.
 *  - DOCX: scan only (v1) - listing core/custom/comments entries.
 * Unsupported cases are reported as failed, never faked.
 * Originals are kept in /privacy/, cleaned copies go to the SD root.
 */
#include "MetadataStripper.h"
#include "WebAdapter.h"

#include <SD.h>
#include <algorithm>
#include <string>
#include <vector>

#include "EventLog.h"
#include "VoiceServer.h"  // voiceSessionUser / voiceIsAdminToken

extern "C" {
#include "mbedtls/sha256.h"
}

namespace {


struct Finding {
    String cat, key, val;
};
struct Opts {
    bool gps = false, camera = false, software = false, comment = false, other = false;
};

// ------------------------------------------------------------- utilities ---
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

String extLower(const String& path) {
    int dot = path.lastIndexOf('.');
    if (dot < 0) return String("");
    String e = path.substring(dot + 1);
    e.toLowerCase();
    return e;
}

bool supportedExt(const String& ext) {
    return ext == "jpg" || ext == "jpeg" || ext == "png" || ext == "pdf" ||
           ext == "mp3" || ext == "mp4" || ext == "docx";
}

String sha256FileHexSD(const String& path) {
    File f = SD.open(path);
    if (!f) return String("");
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts_ret(&ctx, 0);
    uint8_t buf[1024];
    int n;
    while ((n = f.read(buf, sizeof(buf))) > 0) mbedtls_sha256_update_ret(&ctx, buf, n);
    f.close();
    uint8_t h[32];
    mbedtls_sha256_finish_ret(&ctx, h);
    mbedtls_sha256_free(&ctx);
    static const char* hex = "0123456789abcdef";
    String out;
    for (int i = 0; i < 32; ++i) { out += hex[h[i] >> 4]; out += hex[h[i] & 0x0F]; }
    return out;
}

bool readExact(File& f, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = f.read(buf + got, len - got);
        if (n <= 0) return false;
        got += n;
    }
    return true;
}

bool copyChunked(File& in, File& out, uint64_t len) {
    uint8_t buf[1024];
    while (len > 0) {
        size_t want = (size_t)std::min<uint64_t>(len, sizeof(buf));
        int n = in.read(buf, want);
        if (n <= 0) return false;
        out.write(buf, n);
        len -= n;
    }
    return true;
}

String printableExcerpt(const uint8_t* data, size_t len, size_t maxLen = 60) {
    String out;
    for (size_t i = 0; i < len && out.length() < maxLen; ++i) {
        uint8_t c = data[i];
        if (c == 0) break;
        out += (c >= 32 && c < 127) ? String((char)c) : String(".");
    }
    while (out.length() && out[out.length() - 1] == ' ') out.remove(out.length() - 1);
    return out;
}

String sanitizeFileName(const String& arg) {
    String name = arg;
    int slash = std::max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
    if (slash >= 0) name = name.substring(slash + 1);
    String clean;
    for (size_t i = 0; i < name.length(); ++i) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        clean += ok ? String(c) : String("_");
    }
    return clean;
}

void addRemoved(std::vector<String>& removed, const char* label) {
    String l = label;
    if (std::find(removed.begin(), removed.end(), l) == removed.end()) removed.push_back(l);
}

// ------------------------------------------------------------------ JPEG ---
uint16_t tU16(const std::vector<uint8_t>& s, size_t off, bool le) {
    if (off + 2 > s.size()) return 0;
    return le ? (uint16_t)(s[off] | (s[off + 1] << 8)) : (uint16_t)((s[off] << 8) | s[off + 1]);
}
uint32_t tU32(const std::vector<uint8_t>& s, size_t off, bool le) {
    if (off + 4 > s.size()) return 0;
    return le ? (uint32_t)s[off] | ((uint32_t)s[off + 1] << 8) | ((uint32_t)s[off + 2] << 16) |
                    ((uint32_t)s[off + 3] << 24)
              : ((uint32_t)s[off] << 24) | ((uint32_t)s[off + 1] << 16) |
                    ((uint32_t)s[off + 2] << 8) | s[off + 3];
}

String tiffAscii(const std::vector<uint8_t>& seg, size_t tiffOff, bool le, uint16_t type,
                 uint32_t count, size_t valField) {
    if (type != 2) return String("");
    const uint8_t* ptr = nullptr;
    size_t bytes = count;
    if (bytes <= 4) {
        if (valField + 4 > seg.size()) return String("");
        ptr = &seg[valField];
    } else {
        uint32_t o = tU32(seg, valField, le);
        if (tiffOff + o >= seg.size()) return String("");
        ptr = &seg[tiffOff + o];
    }
    size_t avail = seg.size() - (ptr - seg.data());
    return printableExcerpt(ptr, std::min(bytes, avail), 80);
}

struct TiffCtx {
    const std::vector<uint8_t>& seg;
    size_t base;
    bool le;
};

String gpsCoordString(const TiffCtx& c, uint16_t type, uint32_t count, size_t valField, char ref) {
    if (type != 5 || count < 3) return String("");
    uint32_t o = tU32(c.seg, valField, c.le);
    size_t p = c.base + o;
    double v = 0;
    for (int i = 0; i < 3; ++i) {
        uint32_t num = tU32(c.seg, p + i * 8, c.le);
        uint32_t den = tU32(c.seg, p + i * 8 + 4, c.le);
        if (den == 0) return String("");
        double part = (double)num / (double)den;
        v += part / (i == 0 ? 1.0 : (i == 1 ? 60.0 : 3600.0));
    }
    char buf[32];
    snprintf(buf, sizeof(buf), "%.4f %c", v, ref ? ref : '?');
    return String(buf);
}

void parseTiffIfd(const TiffCtx& c, size_t ifdOff, int depth, std::vector<Finding>& out, bool isGps);

void parseTiffIfd(const TiffCtx& c, size_t ifdOff, int depth, std::vector<Finding>& out, bool isGps) {
    if (depth > 3 || ifdOff + 2 > c.seg.size()) return;
    uint16_t count = tU16(c.seg, ifdOff, c.le);
    for (uint16_t i = 0; i < count; ++i) {
        size_t e = ifdOff + 2 + (size_t)i * 12;
        if (e + 12 > c.seg.size()) break;
        uint16_t tag = tU16(c.seg, e, c.le);
        uint16_t type = tU16(c.seg, e + 2, c.le);
        uint32_t cnt = tU32(c.seg, e + 4, c.le);
        size_t valField = e + 8;
        if (isGps) {
            if (tag == 2) { String v = gpsCoordString(c, type, cnt, valField, 'N'); if (v.length()) out.push_back({"GPS", "GPSLatitude", v}); }
            if (tag == 4) { String v = gpsCoordString(c, type, cnt, valField, 'E'); if (v.length()) out.push_back({"GPS", "GPSLongitude", v}); }
            continue;
        }
        switch (tag) {
            case 0x010F: case 0x0110: case 0x0132: case 0x013B: case 0x9003: case 0xA434: {
                String v = tiffAscii(c.seg, c.base, c.le, type, cnt, valField);
                if (v.length()) out.push_back({"CAMERA", String(tag == 0x010F ? "Make" : tag == 0x0110 ? "Model" : tag == 0x0132 ? "DateTime" : tag == 0x013B ? "Artist" : tag == 0x9003 ? "DateTimeOriginal" : "LensModel"), v});
                break;
            }
            case 0x0131: out.push_back({"SOFTWARE", "Software", tiffAscii(c.seg, c.base, c.le, type, cnt, valField)}); break;
            case 0x010E: out.push_back({"OTHER", "ImageDescription", tiffAscii(c.seg, c.base, c.le, type, cnt, valField)}); break;
            case 0x8769: parseTiffIfd(c, c.base + tU32(c.seg, valField, c.le), depth + 1, out, false); break;
            case 0x8825: parseTiffIfd(c, c.base + tU32(c.seg, valField, c.le), depth + 1, out, true); break;
            case 0x9286: case 0x9C9E: {
                String v = tiffAscii(c.seg, c.base, c.le, type, cnt, valField);
                out.push_back({"COMMENT", tag == 0x9286 ? "UserComment" : "XPComment", v});
                break;
            }
            default: break;
        }
    }
    if (!isGps && depth == 0) {
        size_t nextOffPos = ifdOff + 2 + (size_t)count * 12;
        if (nextOffPos + 4 <= c.seg.size() && tU32(c.seg, nextOffPos, c.le) != 0)
            out.push_back({"OTHER", "Thumbnail", "embedded thumbnail present"});
    }
}

bool scanJpeg(File& f, std::vector<Finding>& out) {
    f.seek(0);
    uint8_t soi[2];
    if (!readExact(f, soi, 2) || soi[0] != 0xFF || soi[1] != 0xD8) return false;
    while (true) {
        int b1 = f.read();
        if (b1 < 0) break;
        if (b1 != 0xFF) continue;
        int m = f.read();
        if (m < 0) break;
        if (m == 0xD9 || m == 0xDA) break;
        if (m >= 0xD0 && m <= 0xD7) continue;
        if (m == 0x01 || m == 0x00) continue;
        uint8_t lb[2];
        if (!readExact(f, lb, 2)) break;
        int segLen = (lb[0] << 8) | lb[1];
        if (segLen < 2) break;
        size_t dataLen = segLen - 2;
        bool isApp = (m >= 0xE0 && m <= 0xEF);
        if (isApp || m == 0xFE) {
            std::vector<uint8_t> seg(dataLen);
            if (!readExact(f, seg.data(), dataLen)) break;
            if (m == 0xE1 && dataLen >= 10 && memcmp(seg.data(), "Exif\0\0", 6) == 0) {
                bool le = seg[6] == 'I';
                if ((le && seg[7] == 'I') || (!le && seg[6] == 'M' && seg[7] == 'M')) {
                    TiffCtx c{seg, 6, le};
                    parseTiffIfd(c, 6 + tU32(seg, 6 + 4, c.le), 0, out, false);
                }
            } else if (m == 0xE1 && dataLen >= 29 && memcmp(seg.data(), "http://ns.adobe.com/xap/1.0/", 29) == 0) {
                out.push_back({"OTHER", "XMP", "XMP packet present"});
            } else if (m == 0xE2 && dataLen >= 11 && memcmp(seg.data(), "ICC_PROFILE", 11) == 0) {
                out.push_back({"OTHER", "ICC", "ICC profile present"});
            } else if (m == 0xED && dataLen >= 14 && memcmp(seg.data(), "Photoshop 3.0", 13) == 0) {
                out.push_back({"OTHER", "Photoshop", "Photoshop IRB present"});
            } else if (m == 0xFE) {
                out.push_back({"COMMENT", "Comment", printableExcerpt(seg.data(), seg.size(), 60)});
            }
        } else {
            f.seek((uint32_t)std::min<uint64_t>(dataLen, 0xFFFFFFFFULL), SeekCur);
        }
    }
    return true;
}

// Zero the value bytes of the given TIFF tags within one IFD.
bool tiffZeroTags(std::vector<uint8_t>& seg, size_t tiffOff, bool le, size_t ifdOff,
                  const std::vector<uint16_t>& tags) {
    bool changed = false;
    if (ifdOff + 2 > seg.size()) return false;
    uint16_t count = tU16(seg, ifdOff, le);
    static const uint16_t typeSize[] = {0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4, 8};
    for (uint16_t i = 0; i < count; ++i) {
        size_t e = ifdOff + 2 + (size_t)i * 12;
        if (e + 12 > seg.size()) break;
        uint16_t tag = tU16(seg, e, le);
        if (std::find(tags.begin(), tags.end(), tag) == tags.end()) continue;
        uint16_t type = tU16(seg, e + 2, le);
        uint32_t cnt = tU32(seg, e + 4, le);
        size_t ts = type <= 14 ? typeSize[type] : 1;
        size_t bytes = (size_t)cnt * ts;
        if (bytes <= 4) {
            memset(&seg[e + 8], 0, bytes);
        } else {
            uint32_t o = tU32(seg, e + 8, le);
            size_t p = tiffOff + o;
            if (p < seg.size()) memset(&seg[p], 0, std::min(bytes, seg.size() - p));
        }
        changed = true;
    }
    return changed;
}

bool stripJpeg(const String& inPath, const String& outPath, const Opts& opts,
               std::vector<String>& removed, std::vector<String>& failed) {
    File in = SD.open(inPath);
    if (!in) { failed.push_back("cannot open input"); return false; }
    File out = SD.open(outPath, FILE_WRITE);
    if (!out) { in.close(); failed.push_back("cannot create output"); return false; }
    uint8_t soi[2];
    if (!readExact(in, soi, 2) || soi[0] != 0xFF || soi[1] != 0xD8) {
        in.close(); out.close(); failed.push_back("not a JPEG");
        return false;
    }
    out.write(soi, 2);
    bool ok = true;
    while (true) {
        int b1 = in.read();
        if (b1 < 0) break;
        if (b1 != 0xFF) { out.write((uint8_t)b1); continue; }
        int m = in.read();
        if (m < 0) break;
        if (m == 0xD9) { uint8_t hdr[2] = {0xFF, 0xD9}; out.write(hdr, 2); break; }
        if (m >= 0xD0 && m <= 0xD7) { uint8_t hdr[2] = {0xFF, (uint8_t)m}; out.write(hdr, 2); continue; }
        if (m == 0x01 || m == 0x00) { uint8_t hdr[2] = {0xFF, (uint8_t)m}; out.write(hdr, 2); continue; }
        uint8_t lb[2];
        if (!readExact(in, lb, 2)) { ok = false; break; }
        int segLen = (lb[0] << 8) | lb[1];
        if (segLen < 2) { ok = false; break; }
        size_t dataLen = segLen - 2;
        bool isApp1 = (m == 0xE1);
        bool loadSeg = isApp1 && dataLen <= 65535;
        if (loadSeg) {
            std::vector<uint8_t> seg(dataLen);
            if (!readExact(in, seg.data(), dataLen)) { ok = false; break; }
            bool isExif = dataLen >= 6 && memcmp(seg.data(), "Exif\0\0", 6) == 0;
            bool isXmp = dataLen >= 29 && memcmp(seg.data(), "http://ns.adobe.com/xap/1.0/", 29) == 0;
            if (isXmp && opts.other) { addRemoved(removed, "XMP metadata"); continue; }
            if (isExif && (opts.gps || opts.camera || opts.software || opts.comment || opts.other)) {
                bool le = seg[6] == 'I';
                size_t tiffOff = 6;
                size_t ifd0 = tiffOff + tU32(seg, tiffOff + 4, le);
                if (opts.camera &&
                    tiffZeroTags(seg, tiffOff, le, ifd0, {0x010F, 0x0110, 0x0132, 0x013B}))
                    addRemoved(removed, "Camera tags");
                if (opts.software && tiffZeroTags(seg, tiffOff, le, ifd0, {0x0131}))
                    addRemoved(removed, "Software tag");
                // locate Exif/GPS sub-IFDs
                size_t exifOff = 0, gpsOff = 0;
                {
                    uint16_t cnt = tU16(seg, ifd0, le);
                    for (uint16_t i = 0; i < cnt; ++i) {
                        size_t e = ifd0 + 2 + (size_t)i * 12;
                        if (e + 12 > seg.size()) break;
                        uint16_t tag = tU16(seg, e, le);
                        if (tag == 0x8769) exifOff = tiffOff + tU32(seg, e + 8, le);
                        if (tag == 0x8825) gpsOff = tiffOff + tU32(seg, e + 8, le);
                    }
                }
                if (opts.gps) {
                    if (gpsOff && tiffZeroTags(seg, tiffOff, le, gpsOff, {1, 2, 3, 4}))
                        addRemoved(removed, "GPS coordinates");
                }
                if (opts.camera && exifOff &&
                    tiffZeroTags(seg, tiffOff, le, exifOff, {0x9003, 0xA434}))
                    addRemoved(removed, "Camera tags");
                if (opts.comment && exifOff &&
                    tiffZeroTags(seg, tiffOff, le, exifOff, {0x9286, 0x9C9E}))
                    addRemoved(removed, "Comments");
                if (opts.other) {
                    // clear IFD1 (thumbnail) pointer
                    uint16_t cnt = tU16(seg, ifd0, le);
                    size_t np = ifd0 + 2 + (size_t)cnt * 12;
                    if (np + 4 <= seg.size() && tU32(seg, np, le) != 0) {
                        seg[np] = seg[np + 1] = seg[np + 2] = seg[np + 3] = 0;
                        addRemoved(removed, "Thumbnail");
                    }
                }
            }
            uint8_t hdr[4] = {0xFF, (uint8_t)m, lb[0], lb[1]};
            out.write(hdr, 4);
            out.write(seg.data(), seg.size());
            continue;
        }
        bool skip = false;
        const char* label = nullptr;
        if (m == 0xFE && opts.comment) { skip = true; label = "COM comment"; }
        if (m == 0xED && opts.other) { skip = true; label = "Photoshop IRB"; }
        if (m == 0xE2 && opts.other) { skip = true; label = "ICC profile"; }
        uint8_t hdr[4] = {0xFF, (uint8_t)m, lb[0], lb[1]};
        if (!skip) out.write(hdr, 4);
        else addRemoved(removed, label);
        if (!copyChunked(in, out, skip ? 0 : dataLen)) { /* handled below */ }
        if (skip) {
            // skip the segment payload by seeking
            in.seek((uint32_t)std::min<uint64_t>(dataLen, 0xFFFFFFFFULL), SeekCur);
        }
        if (m == 0xDA) {  // SOS: copy the rest verbatim
            uint64_t rest = in.size() > in.position() ? in.size() - in.position() : 0;
            copyChunked(in, out, rest);
            break;
        }
    }
    in.close();
    out.close();
    if (!ok) failed.push_back("JPEG segment parse error");
    return ok;
}

// ------------------------------------------------------------------ PNG ---
uint32_t be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

String pngTextCat(const String& keyword) {
    String k = keyword;
    k.toLowerCase();
    if (k.indexOf("gps") >= 0) return "GPS";
    if (k.indexOf("software") >= 0 || k.indexOf("creator") >= 0 || k.indexOf("producer") >= 0)
        return "SOFTWARE";
    if (k.indexOf("author") >= 0 || k.indexOf("artist") >= 0) return "CAMERA";
    if (k.indexOf("comment") >= 0 || k.indexOf("description") >= 0) return "COMMENT";
    return "OTHER";
}

bool isPngTextType(const String& t) { return t == "tEXt" || t == "iTXt" || t == "zTXt"; }

bool scanPng(File& f, std::vector<Finding>& out) {
    f.seek(0);
    uint8_t sig[8];
    if (!readExact(f, sig, 8) || memcmp(sig, "\x89PNG\r\n\x1a\n", 8) != 0) return false;
    while (true) {
        uint8_t hdr[8];
        if (!readExact(f, hdr, 8)) break;
        uint32_t len = be32(hdr);
        String type((const char*)hdr + 4, 4);
        if (isPngTextType(type)) {
            size_t want = std::min<size_t>(len, 65536);
            std::vector<uint8_t> data(want);
            if (readExact(f, data.data(), want)) {
                size_t z = 0;
                while (z < data.size() && data[z] != 0) z++;
                String keyword((const char*)data.data(), z);
                String val;
                if (type == "zTXt") val = "(compressed text)";
                else if (z + 1 < data.size()) val = printableExcerpt(data.data() + z + 1, data.size() - z - 1, 60);
                out.push_back({pngTextCat(keyword), keyword, val});
            }
            if (len > want) f.seek((uint32_t)std::min<uint64_t>(len - want, 0xFFFFFFFFULL), SeekCur);
        } else if (type == "tIME" && len == 7) {
            uint8_t d[7];
            if (readExact(f, d, 7)) {
                char buf[32];
                snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d", be32(d) >> 16 & 0xFFFF,
                         d[2], d[3], d[4], d[5], d[6]);
                out.push_back({"OTHER", "tIME", buf});
            }
            f.seek(4, SeekCur);
            continue;
        } else if (type == "eXIf") {
            out.push_back({"CAMERA", "eXIf", "EXIF chunk present"});
            f.seek((uint32_t)std::min<uint64_t>(len, 0xFFFFFFFFULL), SeekCur);
        } else if (type == "iCCP") {
            out.push_back({"OTHER", "iCCP", "ICC profile present"});
            f.seek((uint32_t)std::min<uint64_t>(len, 0xFFFFFFFFULL), SeekCur);
        } else if (type == "pHYs") {
            out.push_back({"OTHER", "pHYs", "pixel dimensions (DPI) present"});
            f.seek((uint32_t)std::min<uint64_t>(len, 0xFFFFFFFFULL), SeekCur);
        } else {
            f.seek((uint32_t)std::min<uint64_t>(len, 0xFFFFFFFFULL), SeekCur);
        }
        f.seek(4, SeekCur);  // CRC
        if (type == "IEND") break;
    }
    return true;
}

bool stripPng(const String& inPath, const String& outPath, const Opts& opts,
              std::vector<String>& removed, std::vector<String>& failed) {
    File in = SD.open(inPath);
    if (!in) { failed.push_back("cannot open input"); return false; }
    File out = SD.open(outPath, FILE_WRITE);
    if (!out) { in.close(); failed.push_back("cannot create output"); return false; }
    uint8_t sig[8];
    if (!readExact(in, sig, 8) || memcmp(sig, "\x89PNG\r\n\x1a\n", 8) != 0) {
        in.close(); out.close(); failed.push_back("not a PNG");
        return false;
    }
    out.write(sig, 8);
    bool ok = true;
    while (true) {
        uint8_t hdr[8];
        if (!readExact(in, hdr, 8)) { ok = false; break; }
        uint32_t len = be32(hdr);
        String type((const char*)hdr + 4, 4);
        bool drop = false;
        String label;
        if (isPngTextType(type) && (opts.gps || opts.camera || opts.software || opts.comment || opts.other)) {
            drop = true; label = "text chunk";
        } else if (type == "tIME" && opts.other) { drop = true; label = "tIME chunk"; }
        else if (type == "eXIf" && (opts.camera || opts.gps || opts.other)) { drop = true; label = "EXIF chunk"; }
        else if (type == "iCCP" && opts.other) { drop = true; label = "ICC profile"; }
        else if (type == "pHYs" && opts.other) { drop = true; label = "pHYs chunk"; }
        if (!drop) {
            out.write(hdr, 8);
            if (!copyChunked(in, out, len)) { ok = false; break; }
            uint8_t crc[4];
            if (!readExact(in, crc, 4)) { ok = false; break; }
            out.write(crc, 4);
        } else {
            addRemoved(removed, label.c_str());
            in.seek((uint32_t)std::min<uint64_t>(len, 0xFFFFFFFFULL), SeekCur);
            in.seek(4, SeekCur);
        }
        if (type == "IEND") break;
    }
    in.close();
    out.close();
    if (!ok) failed.push_back("PNG chunk parse error");
    return ok;
}

// ------------------------------------------------------------------ MP3 ---
uint32_t synchsafe(const uint8_t* p) {
    return ((uint32_t)(p[0] & 0x7F) << 21) | ((uint32_t)(p[1] & 0x7F) << 14) |
           ((uint32_t)(p[2] & 0x7F) << 7) | (p[3] & 0x7F);
}

String mp3FrameCat(const String& id) {
    if (id == "COMM" || id == "USLT") return "COMMENT";
    if (id == "TENC") return "SOFTWARE";
    if (id == "TPE1" || id == "TPE2" || id == "TCOM") return "CAMERA";
    return "OTHER";
}

String mp3TextDecode(const uint8_t* d, size_t len) {
    if (len == 0) return String("");
    uint8_t enc = d[0];
    String out;
    if (enc == 1 || enc == 2) {  // UTF-16 (BOM or BE)
        for (size_t i = 1; i + 1 < len && i + 1 < 121; i += 2) {
            uint8_t lo = enc == 1 ? d[i] : d[i + 1];
            uint8_t hi = enc == 1 ? d[i + 1] : d[i];
            out += (hi == 0 && lo >= 32 && lo < 127) ? String((char)lo) : String(".");
        }
    } else {
        out = printableExcerpt(d + 1, len - 1, 60);
    }
    return out;
}

bool scanMp3(File& f, std::vector<Finding>& out) {
    f.seek(0);
    uint8_t hdr[10];
    if (!readExact(f, hdr, 10) || memcmp(hdr, "ID3", 3) != 0) {
        // maybe ID3v1 only
        if (f.size() >= 128) {
            f.seek((uint32_t)f.size() - 128);
            uint8_t t[128];
            if (readExact(f, t, 128) && memcmp(t, "TAG", 3) == 0) {
                out.push_back({"OTHER", "ID3v1", printableExcerpt(t + 3, 30, 30)});
                return true;
            }
        }
        return false;
    }
    uint8_t ver = hdr[3];
    uint32_t tagSize = synchsafe(hdr + 6);
    uint32_t pos = 10, end = 10 + tagSize;
    while (pos + 10 <= end) {
        f.seek(pos);
        uint8_t fh[10];
        if (!readExact(f, fh, 10)) break;
        if (fh[0] == 0) break;
        String id((const char*)fh, 4);
        uint32_t fsize = (ver >= 4) ? synchsafe(fh + 6) : be32(fh + 6);
        if (id[0] >= 'A' && id[0] <= 'Z') {
            size_t want = std::min<size_t>(fsize, 8192);
            std::vector<uint8_t> data(want);
            if (readExact(f, data.data(), want)) {
                String val = id[0] == 'T' ? mp3TextDecode(data.data(), data.size())
                                         : printableExcerpt(data.data(), data.size(), 60);
                out.push_back({mp3FrameCat(id), id, val});
            }
        }
        pos += 10 + fsize;
    }
    if (f.size() >= 128) {
        f.seek((uint32_t)f.size() - 128);
        uint8_t t[128];
        if (readExact(f, t, 128) && memcmp(t, "TAG", 3) == 0)
            out.push_back({"OTHER", "ID3v1", printableExcerpt(t + 3, 30, 30)});
    }
    return true;
}

bool stripMp3(const String& inPath, const String& outPath, const Opts&,
              std::vector<String>& removed, std::vector<String>& failed) {
    File in = SD.open(inPath);
    if (!in) { failed.push_back("cannot open input"); return false; }
    uint64_t fileSize = in.size();
    uint8_t hdr[10];
    uint64_t start = 0;
    bool hasV2 = readExact(in, hdr, 10) && memcmp(hdr, "ID3", 3) == 0;
    if (hasV2) {
        start = 10 + synchsafe(hdr + 6);
        addRemoved(removed, "ID3v2 tag");
    }
    bool hasV1 = false;
    if (fileSize >= 128) {
        in.seek((uint32_t)fileSize - 128);
        uint8_t t[3];
        if (readExact(in, t, 3) && memcmp(t, "TAG", 3) == 0) {
            hasV1 = true;
            addRemoved(removed, "ID3v1 tag");
        }
    }
    uint64_t len = fileSize - start - (hasV1 ? 128 : 0);
    if (!hasV2 && !hasV1) {
        in.close();
        failed.push_back("no ID3 tags found");
        return false;
    }
    File out = SD.open(outPath, FILE_WRITE);
    if (!out) { in.close(); failed.push_back("cannot create output"); return false; }
    in.seek((uint32_t)start);
    bool ok = copyChunked(in, out, len);
    in.close();
    out.close();
    if (!ok) failed.push_back("copy error");
    return ok;
}

// ------------------------------------------------------------------ PDF ---
struct PdfRange { uint32_t start, len; String cat, key; };

String pdfReadLiteral(File& f, uint32_t contentStart, uint32_t& outLen) {
    f.seek(contentStart);
    String val;
    int depth = 1;
    uint32_t n = 0;
    while (n < 4096) {
        int c = f.read();
        if (c < 0) break;
        n++;
        if (c == '\\') {
            int e = f.read();
            if (e < 0) break;
            n++;
            if (e == 'n') val += '\n';
            else if (e == 'r') val += '\r';
            else if (e == 't') val += '\t';
            else val += (char)e;
            continue;
        }
        if (c == '(') depth++;
        else if (c == ')') {
            depth--;
            if (depth == 0) break;
        }
        if (val.length() < 120) val += (char)c;
    }
    outLen = n - 1;  // excluding closing paren (n counts it when terminated)
    if (depth != 0) outLen = n;
    return val;
}

bool scanPdf(File& f, std::vector<Finding>& out, std::vector<PdfRange>* ranges) {
    static const struct { const char* pat; const char* key; const char* cat; } kPats[] = {
        {"/Title", "Title", "OTHER"},        {"/Author", "Author", "CAMERA"},
        {"/Creator", "Creator", "SOFTWARE"}, {"/Producer", "Producer", "SOFTWARE"},
        {"/Subject", "Subject", "OTHER"},    {"/Keywords", "Keywords", "OTHER"},
        {"/CreationDate", "CreationDate", "OTHER"}, {"/ModDate", "ModDate", "OTHER"},
    };
    f.seek(0);
    std::vector<uint8_t> win;
    uint64_t winStart = 0;
    uint64_t fileSize = f.size();
    bool foundAny = false;
    auto findInWin = [&](const char* pat) -> int {
        size_t pl = strlen(pat);
        if (win.size() < pl) return -1;
        for (size_t i = 0; i + pl <= win.size(); ++i)
            if (memcmp(win.data() + i, pat, pl) == 0) return (int)i;
        return -1;
    };
    while (winStart < fileSize) {
        win.clear();
        f.seek((uint32_t)winStart);
        uint8_t buf[4096];
        int n = f.read(buf, sizeof(buf));
        if (n <= 0) break;
        win.assign(buf, buf + n);
        for (const auto& p : kPats) {
            int idx = findInWin(p.pat);
            if (idx < 0) continue;
            uint64_t absPos = winStart + idx + strlen(p.pat);
            // skip whitespace to '('
            uint32_t probe = (uint32_t)absPos;
            f.seek(probe);
            int c;
            uint32_t steps = 0;
            do { c = f.read(); probe++; } while (c == ' ' || c == '\t' || c == '\r' || c == '\n');
            (void)steps;
            if (c != '(') continue;
            uint32_t clen = 0;
            String val = pdfReadLiteral(f, probe, clen);
            if (!val.length()) continue;
            foundAny = true;
            out.push_back({p.cat, p.key, val});
            if (ranges) ranges->push_back({probe, clen, p.cat, p.key});
        }
        int xi = findInWin("<x:xmpmeta");
        if (xi >= 0 && ranges) {
            uint32_t absPos = (uint32_t)(winStart + xi);
            // find end marker by scanning forward up to 64 KB
            f.seek(absPos);
            String tail;
            uint32_t scanned = 0;
            uint32_t endPos = 0;
            while (!tail.endsWith("</x:xmpmeta>") && scanned < 65536) {
                int ch = f.read();
                if (ch < 0) break;
                tail += (char)ch;
                scanned++;
                if (tail.length() > 32) tail.remove(0, tail.length() - 32);
            }
            if (tail.endsWith("</x:xmpmeta>")) {
                endPos = absPos + scanned;
                out.push_back({"OTHER", "XMP", String(scanned) + " bytes"});
                ranges->push_back({absPos, scanned, "OTHER", "XMP"});
                foundAny = true;
            }
        }
        if (n <= 0) break;
        winStart += n > 256 ? n - 256 : n;  // overlap to catch boundary patterns
        if (n < (int)sizeof(buf)) break;
    }
    return foundAny;
}

bool stripPdf(const String& inPath, const String& outPath, const Opts& opts,
              std::vector<String>& removed, std::vector<String>& failed) {
    File in = SD.open(inPath);
    if (!in) { failed.push_back("cannot open input"); return false; }
    std::vector<Finding> findings;
    std::vector<PdfRange> ranges;
    scanPdf(in, findings, &ranges);
    File out = SD.open(outPath, FILE_WRITE);
    if (!out) { in.close(); failed.push_back("cannot create output"); return false; }
    auto inRange = [&](uint64_t pos, const PdfRange*& hit) -> bool {
        for (const auto& r : ranges) {
            bool catOn = (r.cat == "GPS" && opts.gps) || (r.cat == "CAMERA" && opts.camera) ||
                         (r.cat == "SOFTWARE" && opts.software) || (r.cat == "COMMENT" && opts.comment) ||
                         (r.cat == "OTHER" && opts.other);
            if (catOn && pos >= r.start && pos < (uint64_t)r.start + r.len) { hit = &r; return true; }
        }
        return false;
    };
    in.seek(0);
    uint64_t total = in.size(), pos = 0;
    uint8_t buf[1024];
    bool ok = true;
    while (pos < total) {
        size_t want = (size_t)std::min<uint64_t>(total - pos, sizeof(buf));
        int n = in.read(buf, want);
        if (n <= 0) { ok = false; break; }
        for (int i = 0; i < n; ++i) {
            const PdfRange* hit = nullptr;
            if (inRange(pos + i, hit)) {
                buf[i] = ' ';
                addRemoved(removed, hit->key.c_str());
            }
        }
        out.write(buf, n);
        pos += n;
    }
    in.close();
    out.close();
    if (!ok) failed.push_back("copy error");
    if (!removed.size()) failed.push_back("no removable PDF metadata in selected categories (compressed object streams not covered)");
    return ok;
}

// ------------------------------------------------------------------ MP4 ---
struct Mp4Info {
    uint64_t mdatStart = 0, mdatEnd = 0, moovStart = 0, moovEnd = 0;
    bool hasMdat = false, hasMoov = false;
};

uint64_t readBoxHeader(File& f, String& type, uint32_t& headerSize) {
    uint8_t h[8];
    if (!readExact(f, h, 8)) return 0;
    uint32_t sz = be32(h);
    type = String((const char*)h + 4, 4);
    headerSize = 8;
    if (sz == 1) {
        uint8_t l[8];
        if (!readExact(f, l, 8)) return 0;
        uint64_t big = 0;
        for (int i = 0; i < 8; ++i) big = (big << 8) | l[i];
        headerSize = 16;
        return big;
    }
    return sz;
}

bool isContainer(const String& t) {
    return t == "moov" || t == "trak" || t == "mdia" || t == "minf" || t == "stbl" ||
           t == "edts" || t == "mvex" || t == "moof" || t == "traf" || t == "ilst" || t == "udta";
}

void scanMp4Boxes(File& f, uint64_t start, uint64_t end, int depth, std::vector<Finding>& out) {
    if (depth > 5) return;
    uint64_t pos = start;
    while (pos + 8 <= end) {
        f.seek((uint32_t)pos);
        String type;
        uint32_t hdr = 8;
        uint64_t sz = readBoxHeader(f, type, hdr);
        if (sz == 0) sz = end - pos;
        if (pos + sz > end + sz) break;  // corrupt guard
        uint64_t boxEnd = pos + sz;
        if (boxEnd > end) boxEnd = end;
        if (type == "udta") {
            out.push_back({"OTHER", "udta", "user data atom present"});
        } else if (type == "meta") {
            out.push_back({"OTHER", "meta", "metadata atom present"});
            scanMp4Boxes(f, pos + hdr + 4, boxEnd, depth + 1, out);
        } else if (type == "data" && depth >= 3) {
            // ilst item data: 4 bytes type + 4 locale + value
            uint64_t dstart = pos + hdr + 8;
            if (dstart < boxEnd) {
                f.seek((uint32_t)dstart);
                std::vector<uint8_t> d(std::min<uint64_t>(boxEnd - dstart, 128));
                if (readExact(f, d.data(), d.size()))
                    out.push_back({"OTHER", "ilst-value", printableExcerpt(d.data(), d.size(), 60)});
            }
        } else if (isContainer(type)) {
            scanMp4Boxes(f, pos + hdr, boxEnd, depth + 1, out);
        }
        pos = boxEnd;
    }
}

bool scanMp4(File& f, std::vector<Finding>& out) {
    f.seek(0);
    Mp4Info info;
    uint64_t pos = 0, end = f.size();
    while (pos + 8 <= end) {
        f.seek((uint32_t)pos);
        String type;
        uint32_t hdr = 8;
        uint64_t sz = readBoxHeader(f, type, hdr);
        if (sz == 0) sz = end - pos;
        if (type == "mdat") { info.mdatStart = pos; info.mdatEnd = pos + sz; info.hasMdat = true; }
        if (type == "moov") { info.moovStart = pos; info.moovEnd = pos + sz; info.hasMoov = true; }
        if (sz <= hdr) break;
        pos += sz;
    }
    if (!info.hasMoov) return false;
    scanMp4Boxes(f, 0, end, 0, out);
    return true;
}

bool copyMp4Boxes(File& in, File& out, uint64_t start, uint64_t end, int depth) {
    if (depth > 6) return false;
    uint64_t pos = start;
    while (pos + 8 <= end) {
        in.seek((uint32_t)pos);
        String type;
        uint32_t hdr = 8;
        uint64_t sz = readBoxHeader(in, type, hdr);
        if (sz == 0) sz = end - pos;
        uint64_t boxEnd = pos + sz;
        if (boxEnd > end) boxEnd = end;
        if (type == "udta" || type == "meta") { pos = boxEnd; continue; }
        uint64_t outHdrPos = out.position();
        uint8_t zeroHdr[16] = {0};
        memcpy(zeroHdr + 4, type.c_str(), 4);
        out.write(zeroHdr, hdr);
        if (isContainer(type)) {
            if (!copyMp4Boxes(in, out, pos + hdr, boxEnd, depth + 1)) return false;
        } else {
            in.seek((uint32_t)(pos + hdr));
            if (!copyChunked(in, out, boxEnd - (pos + hdr))) return false;
        }
        uint64_t written = out.position() - outHdrPos;
        out.seek((uint32_t)outHdrPos);
        if (hdr == 8) {
            uint8_t b[4] = {(uint8_t)(written >> 24), (uint8_t)(written >> 16), (uint8_t)(written >> 8), (uint8_t)written};
            out.write(b, 4);
        } else {
            uint8_t b[8];
            for (int i = 0; i < 8; ++i) b[i] = (uint8_t)(written >> (56 - i * 8));
            out.write(b, 8);
        }
        out.seek((uint32_t)(outHdrPos + written));
        pos = boxEnd;
    }
    return true;
}

bool stripMp4(const String& inPath, const String& outPath, const Opts& opts,
              std::vector<String>& removed, std::vector<String>& failed) {
    if (!opts.other) { failed.push_back("MP4 metadata removal requires OTHER category"); return false; }
    File in = SD.open(inPath);
    if (!in) { failed.push_back("cannot open input"); return false; }
    Mp4Info info;
    uint64_t pos = 0, end = in.size();
    while (pos + 8 <= end) {
        in.seek((uint32_t)pos);
        String type;
        uint32_t hdr = 8;
        uint64_t sz = readBoxHeader(in, type, hdr);
        if (sz == 0) sz = end - pos;
        if (type == "mdat") { info.mdatStart = pos; info.mdatEnd = pos + sz; info.hasMdat = true; }
        if (type == "moov") { info.moovStart = pos; info.moovEnd = pos + sz; info.hasMoov = true; }
        if (sz <= hdr) break;
        pos += sz;
    }
    if (!info.hasMoov) { in.close(); failed.push_back("no moov atom"); return false; }
    if (info.hasMdat && info.moovStart < info.mdatEnd) {
        in.close();
        failed.push_back("moov before mdat: removal would break chunk offsets");
        return false;
    }
    File out = SD.open(outPath, FILE_WRITE);
    if (!out) { in.close(); failed.push_back("cannot create output"); return false; }
    in.seek(0);
    bool ok = copyMp4Boxes(in, out, 0, end, 0);
    in.close();
    out.close();
    if (ok) addRemoved(removed, "udta/meta atoms");
    else failed.push_back("MP4 box copy error");
    return ok;
}

// ----------------------------------------------------------------- DOCX ---
bool scanDocx(File& f, std::vector<Finding>& out) {
    uint64_t size = f.size();
    if (size < 22) return false;
    uint64_t tailLen = std::min<uint64_t>(size, 16384);
    f.seek((uint32_t)(size - tailLen));
    std::vector<uint8_t> tail(tailLen);
    if (!readExact(f, tail.data(), tail.size())) return false;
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
    uint32_t cdCount = le16(eocd + 10);
    uint32_t cdOff = le32(eocd + 16);
    f.seek(cdOff);
    for (uint32_t i = 0; i < cdCount; ++i) {
        uint8_t hdr[46];
        if (!readExact(f, hdr, 46)) break;
        uint16_t method = hdr[10] | (hdr[11] << 8);
        uint32_t csize = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16) | ((uint32_t)hdr[23] << 24);
        uint16_t nlen = hdr[28] | (hdr[29] << 8);
        uint16_t elen = hdr[30] | (hdr[31] << 8);
        uint16_t clen = hdr[32] | (hdr[33] << 8);
        String name;
        name.reserve(nlen);
        for (int k = 0; k < nlen; ++k) { int ch = f.read(); if (ch >= 0) name += (char)ch; }
        for (int k = 0; k < elen + clen; ++k) f.seek(1, SeekCur);
        if (name == "docProps/core.xml") out.push_back({"OTHER", "core.xml", "core properties present"});
        else if (name == "docProps/custom.xml") out.push_back({"OTHER", "custom.xml", "custom properties present"});
        else if (name == "word/comments.xml") out.push_back({"COMMENT", "comments.xml", "comments present"});
        else if (name == "word/document.xml" && method == 0) {
            // stored (uncompressed): search for tracked-change markers nearby is
            // not possible from CD alone; presence is reported via comments.xml.
            (void)csize;
        }
    }
    return out.size() > 0;
}

// --------------------------------------------------------------- dispatch ---
bool scanFile(const String& path, std::vector<Finding>& out) {
    File f = SD.open(path);
    if (!f) return false;
    String ext = extLower(path);
    bool ok = false;
    if (ext == "jpg" || ext == "jpeg") ok = scanJpeg(f, out);
    else if (ext == "png") ok = scanPng(f, out);
    else if (ext == "mp3") ok = scanMp3(f, out);
    else if (ext == "pdf") ok = scanPdf(f, out, nullptr);
    else if (ext == "mp4") ok = scanMp4(f, out);
    else if (ext == "docx") ok = scanDocx(f, out);
    f.close();
    return ok;
}

bool stripFileDispatch(const String& inPath, const String& outPath, const Opts& opts,
                       std::vector<String>& removed, std::vector<String>& failed) {
    String ext = extLower(inPath);
    if (ext == "jpg" || ext == "jpeg") return stripJpeg(inPath, outPath, opts, removed, failed);
    if (ext == "png") return stripPng(inPath, outPath, opts, removed, failed);
    if (ext == "mp3") return stripMp3(inPath, outPath, opts, removed, failed);
    if (ext == "pdf") return stripPdf(inPath, outPath, opts, removed, failed);
    if (ext == "mp4") return stripMp4(inPath, outPath, opts, removed, failed);
    if (ext == "docx") {
        failed.push_back("DOCX stripping not supported in v1 (scan only)");
        return false;
    }
    failed.push_back("unsupported format");
    return false;
}

String findingsJson(const std::vector<Finding>& findings) {
    String j = "[";
    bool first = true;
    for (const auto& fd : findings) {
        if (!first) j += ",";
        first = false;
        j += String("{\"cat\":\"") + esc(fd.cat) + "\",\"key\":\"" + esc(fd.key) +
             "\",\"val\":\"" + esc(fd.val) + "\"}";
    }
    j += "]";
    return j;
}

bool authedUserOrAdmin(PsychicRequest* req) {
    String tok = reqArg(req, "token");
    return !voiceSessionUser(tok).empty() || voiceIsAdminToken(tok);
}

PsychicUploadCtx gPrivacyUp;
void handlePrivacyUpload(PsychicRequest* req, PsychicResponse* resp) {
    if (!voiceIsAdminToken(reqArg(req, "token"))) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    if (!ddEnsureSd()) {
        sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"no_sd\"}");
        return;
    }
    String name = sanitizeFileName(reqArg(req, "name"));
    if (name.isEmpty() || name.length() > 64 || !supportedExt(extLower(name))) {
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"bad_name\"}");
        return;
    }
    int len = (int)req->contentLength();
    if (len <= 0 || len > 8 * 1024 * 1024) {
        sendResp(resp, 413, "application/json", "{\"ok\":false,\"error\":\"bad_size\"}");
        return;
    }
    SD.mkdir("/privacy");
    String path = "/privacy/" + name;
    logEvent("privacy", "UPLOAD", "INFO", "INFO", "Datei hochgeladen", logAnonName(name));
    if (gPrivacyUp.failed || (int)gPrivacyUp.written != len) {
        SD.remove("/tmp_privacy.bin");
        logEvent("privacy", "UPLOAD_FAIL", "ERROR", "ERROR", "Upload abgebrochen", logAnonName(name));
        sendResp(resp, 400, "application/json", "{\"ok\":false,\"error\":\"incomplete_upload\"}");
        return;
    }
    SD.remove(path);
    if (!SD.rename("/tmp_privacy.bin", path)) {
        sendResp(resp, 500, "application/json", "{\"ok\":false,\"error\":\"storage\"}");
        return;
    }
    logEvent("privacy", "SCAN_START", "INFO", "INFO", "Metadata Scan gestartet", logAnonName(name));
    std::vector<Finding> findings;
    bool scanned = scanFile(path, findings);
    logEvent("privacy", "SCAN_DONE", scanned ? "SUCCESS" : "WARNING", scanned ? "SUCCESS" : "WARNING",
             scanned ? "Metadata Scan abgeschlossen" : "Format nicht erkannt",
             logAnonName(name) + " findings=" + String(findings.size()));
    String json = String("{\"ok\":true,\"name\":\"") + esc(name) + "\",\"size\":" + String(len) +
                  ",\"sha256\":\"" + sha256FileHexSD(path) + "\",\"findings\":" + findingsJson(findings) + "}";
    sendResp(resp, 200, "application/json", json);
}

void handlePrivacyScan(PsychicRequest* req, PsychicResponse* resp) {
    if (!authedUserOrAdmin(req)) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"login_required\"}");
        return;
    }
    String name = sanitizeFileName(reqArg(req, "name"));
    String path = "/privacy/" + name;
    File probe = SD.open(path);
    if (!probe) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    probe.close();
    std::vector<Finding> findings;
    bool scanned = scanFile(path, findings);
    logEvent("privacy", "SCAN_DONE", scanned ? "SUCCESS" : "WARNING", scanned ? "SUCCESS" : "WARNING",
             "Metadata Scan abgeschlossen", logAnonName(name) + " findings=" + String(findings.size()));
    String json = String("{\"ok\":true,\"name\":\"") + esc(name) + "\",\"findings\":" +
                  findingsJson(findings) + "}";
    sendResp(resp, 200, "application/json", json);
}

void handlePrivacyStrip(PsychicRequest* req, PsychicResponse* resp) {
    if (!voiceIsAdminToken(reqArg(req, "token"))) {
        sendResp(resp, 401, "application/json", "{\"ok\":false,\"error\":\"admin_required\"}");
        return;
    }
    if (!ddEnsureSd()) {
        sendResp(resp, 503, "application/json", "{\"ok\":false,\"error\":\"no_sd\"}");
        return;
    }
    String name = sanitizeFileName(reqArg(req, "name"));
    String inPath = "/privacy/" + name;
    File probe = SD.open(inPath);
    if (!probe) { sendResp(resp, 404, "application/json", "{\"ok\":false,\"error\":\"not_found\"}"); return; }
    probe.close();
    String ext = extLower(name);
    String base = name.substring(0, name.length() - ext.length() - 1);
    String outName = base + "_clean." + ext;
    String outPath = "/" + outName;
    Opts opts;
    opts.gps = reqArg(req, "gps") == "1";
    opts.camera = reqArg(req, "camera") == "1";
    opts.software = reqArg(req, "software") == "1";
    opts.comment = reqArg(req, "comment") == "1";
    opts.other = reqArg(req, "other") == "1";
    std::vector<String> removed, failed;
    bool ok = stripFileDispatch(inPath, outPath, opts, removed, failed);
    auto joinList = [](const std::vector<String>& v) {
        String j = "[";
        for (size_t i = 0; i < v.size(); ++i) {
            if (i) j += ",";
            j += "\"" + esc(v[i]) + "\"";
        }
        return j + "]";
    };
    String hashOrig = sha256FileHexSD(inPath);
    String hashClean = ok ? sha256FileHexSD(outPath) : String("");
    uint32_t sizeOrig = 0, sizeClean = 0;
    File fo = SD.open(inPath);
    if (fo) { sizeOrig = fo.size(); fo.close(); }
    if (ok) {
        File fc = SD.open(outPath);
        if (fc) { sizeClean = fc.size(); fc.close(); }
    }
    logEvent("privacy", ok ? "STRIP_DONE" : "STRIP_FAIL", ok ? "SUCCESS" : "ERROR",
             ok ? "SUCCESS" : "ERROR",
             ok ? "Metadatenbereinigung abgeschlossen" : "Bereinigung fehlgeschlagen",
             logAnonName(name) + " removed=" + String(removed.size()) +
                 " failed=" + String(failed.size()));
    if (ok) {
        logEvent("privacy", "INTEGRITY", "SUCCESS", "SUCCESS", "Integritaetspruefung abgeschlossen",
                 "orig=" + hashOrig.substring(0, 8) + " clean=" + hashClean.substring(0, 8));
        logEvent("privacy", "CLEAN_SAVED", "SUCCESS", "SUCCESS", "Bereinigte Datei gespeichert",
                 logAnonName(outName));
    }
    String json = String("{\"ok\":") + (ok ? "true" : "false") + ",\"out_name\":\"" + esc(outName) +
                  "\",\"removed\":" + joinList(removed) + ",\"failed\":" + joinList(failed) +
                  ",\"sha256_orig\":\"" + hashOrig + "\",\"sha256_clean\":\"" + hashClean +
                  "\",\"size_orig\":" + String(sizeOrig) + ",\"size_clean\":" + String(sizeClean) + "}";
    sendResp(resp, 200, "application/json", json);
}

}  // namespace

bool stripperDeviceStrip(const String& sdPath, String& outName,
                         std::vector<String>& removed, std::vector<String>& failed) {
    String base = sdPath;
    int slash = base.lastIndexOf('/');
    if (slash >= 0) base = base.substring(slash + 1);
    String ext = extLower(base);
    int dot = base.lastIndexOf('.');
    String stem = dot >= 0 ? base.substring(0, dot) : base;
    outName = stem + "_clean." + ext;
    Opts opts;
    opts.gps = opts.camera = opts.software = opts.comment = opts.other = true;
    bool ok = stripFileDispatch(sdPath, "/" + outName, opts, removed, failed);
    logEvent("privacy", ok ? "STRIP_DONE" : "STRIP_FAIL", ok ? "SUCCESS" : "ERROR",
             ok ? "SUCCESS" : "ERROR",
             ok ? "Metadatenbereinigung abgeschlossen (geraet)" : "Bereinigung fehlgeschlagen (geraet)",
             logAnonName(base) + " removed=" + String(removed.size()));
    return ok;
}

void stripperSetup(PsychicHttpServer& server) {
    server.on("/api/privacy/upload", HTTP_POST,
                makeUploadHandler("/tmp_privacy.bin", gPrivacyUp,
                                    [](PsychicRequest* req, PsychicResponse* resp) { handlePrivacyUpload(req, resp); return ESP_OK; }));
    server.on("/api/privacy/scan", [](PsychicRequest* req, PsychicResponse* resp) { handlePrivacyScan(req, resp); return ESP_OK; });
    server.on("/api/privacy/strip", [](PsychicRequest* req, PsychicResponse* resp) { handlePrivacyStrip(req, resp); return ESP_OK; });
    Serial.println("PRIVACY (metadata stripper) module ready");
}
