#pragma once
// Small compatibility helpers for the PsychicHttp(s) migration: they map
// the old sync-WebServer idioms (arg/send/streamFile) onto PsychicRequest.
#include <PsychicHttp.h>
#include <PsychicHttpsServer.h>
#include <SD.h>

static inline String reqArg(PsychicRequest* req, const char* name) {
    return req->getParam(name, "");
}

static inline esp_err_t sendResp(PsychicResponse* resp, int code, const char* type,
                                 const String& content) {
    return resp->send(code, type, content.c_str());
}

struct PsychicUploadCtx {
    File f;
    bool open = false;
    bool failed = false;
    uint64_t written = 0;
};

// Streams a raw POST body to a temp file on SD (chunk by chunk, no RAM
// buffering); the final handler then validates/renames/processes it.
static inline PsychicUploadHandler* makeUploadHandler(const char* tmpPath, PsychicUploadCtx& ctx,
                                                      PsychicHttpRequestCallback onDone) {
    auto* uh = new PsychicUploadHandler();
    uh->onUpload([&ctx, tmpPath](PsychicRequest* req, const String& filename, uint64_t index,
                                 uint8_t* data, size_t len, bool last) {
        (void)req; (void)filename;
        if (index == 0) {
            ctx.failed = false;
            ctx.written = 0;
            ctx.f = SD.open(tmpPath, FILE_WRITE);
            ctx.open = (bool)ctx.f;
            if (!ctx.open) ctx.failed = true;
        }
        if (ctx.open) {
            if (ctx.f.write(data, len) != len) ctx.failed = true;
            ctx.written += len;
        }
        if (last && ctx.open) {
            ctx.f.close();
            ctx.open = false;
        }
        return ESP_OK;
    });
    uh->onRequest([onDone](PsychicRequest* req, PsychicResponse* resp) { return onDone(req, resp); });
    return uh;
}

static inline esp_err_t sendFileResp(PsychicResponse* resp, File& f, const char* mime) {
    resp->setCode(200);
    resp->setContentType(mime);
    resp->sendHeaders();
    uint8_t buf[1024];
    int n;
    while ((n = f.read(buf, sizeof(buf))) > 0) resp->sendChunk(buf, n);
    return resp->finishChunking();
}
