/* RFC 6455 WebSocket binary frame & HTTP Upgrade handshake parser (src/websocket.cpp):
 * exercises client/server frame decoding (fragmentation, masking, extended 16/64-bit lengths,
 * streaming UTF-8 validation, close status/reason codes, interleaved PING/PONG control frames)
 * and HTTP Upgrade handshake header validation (WebSocketBegin/EndClientHandshake,
 * WebSocketBegin/EndServerHandshake). */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "websocket.cpp"

uint64_t tt_boottime_100ns(void) { return 1000000; }

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    uint8_t chunk_sz = (in.byte() % 64) + 1;
    if (in.n > 32768) in.n = 32768;

    /* 1. Wire frame parser (both client and server roles, with optional masking/utf8 flags) */
    if ((mode & 3) != 3) {
        bool is_client = (mode & 1) != 0;
        WEB_SOCKET_PROPERTY props[3];
        ULONG nprops = 0;
        ULONG rbuf_sz = 256u + ((mode >> 2) & 3u) * 256u;
        props[nprops++] = { WEB_SOCKET_RECEIVE_BUFFER_SIZE_PROPERTY_TYPE, &rbuf_sz, sizeof rbuf_sz };
        BOOL dis_utf8 = (mode & 16) ? TRUE : FALSE;
        props[nprops++] = { WEB_SOCKET_DISABLE_UTF8_VERIFICATION_PROPERTY_TYPE, &dis_utf8, sizeof dis_utf8 };
        BOOL dis_mask = (mode & 32) ? TRUE : FALSE;
        if (!is_client && dis_mask)
            props[nprops++] = { WEB_SOCKET_DISABLE_MASKING_PROPERTY_TYPE, &dis_mask, sizeof dis_mask };

        WEB_SOCKET_HANDLE h = nullptr;
        HRESULT hr = is_client
            ? tt_WebSocketCreateClientHandle(props, nprops, &h)
            : tt_WebSocketCreateServerHandle(props, nprops, &h);
        if (hr == WS_S_OK && h) {
            /* Move directly to WS_ACTIVE so we can exercise the wire frame state machine */
            if (WsRef hr_ref = ws_get(h)) {
                pthread_mutex_lock(&hr_ref->mu);
                hr_ref->state = WS_OPEN;
                pthread_mutex_unlock(&hr_ref->mu);
            }

            BYTE caller_buf[128];
            size_t pos = 0;
            for (int iter = 0; iter < 64; iter++) {
                WEB_SOCKET_BUFFER rbuf{};
                if (mode & 64) {
                    rbuf.Data.pbBuffer = caller_buf;
                    rbuf.Data.ulBufferLength = sizeof caller_buf;
                    tt_WebSocketReceive(h, &rbuf, (PVOID)(uintptr_t)(iter + 1));
                } else {
                    tt_WebSocketReceive(h, nullptr, (PVOID)(uintptr_t)(iter + 1));
                }

                bool progressed = false;
                for (int step = 0; step < 16; step++) {
                    WEB_SOCKET_BUFFER bufs[4]{};
                    ULONG cnt = 4;
                    WEB_SOCKET_ACTION act = WEB_SOCKET_NO_ACTION;
                    WEB_SOCKET_BUFFER_TYPE bt{};
                    PVOID app_ctx = nullptr, act_ctx = nullptr;
                    HRESULT ghr = tt_WebSocketGetAction(h, WEB_SOCKET_ALL_ACTION_QUEUE, bufs, &cnt, &act, &bt, &app_ctx, &act_ctx);
                    if (ghr != WS_S_OK || act == WEB_SOCKET_NO_ACTION) break;
                    progressed = true;
                    if (act == WEB_SOCKET_RECEIVE_FROM_NETWORK_ACTION) {
                        ULONG give = 0;
                        if (pos < in.n && cnt > 0 && bufs[0].Data.pbBuffer && bufs[0].Data.ulBufferLength > 0) {
                            size_t avail = in.n - pos;
                            size_t take = std::min<size_t>(avail, std::min<size_t>(chunk_sz, bufs[0].Data.ulBufferLength));
                            memcpy(bufs[0].Data.pbBuffer, in.p + pos, take);
                            pos += take;
                            give = (ULONG)take;
                        }
                        tt_WebSocketCompleteAction(h, act_ctx, give);
                        if (give == 0) break;
                    } else if (act == WEB_SOCKET_SEND_TO_NETWORK_ACTION) {
                        ULONG total = 0;
                        for (ULONG k = 0; k < cnt; k++) total += bufs[k].Data.ulBufferLength;
                        tt_WebSocketCompleteAction(h, act_ctx, total);
                    } else {
                        tt_WebSocketCompleteAction(h, act_ctx, 0);
                        if (act == WEB_SOCKET_INDICATE_RECEIVE_COMPLETE_ACTION) break;
                    }
                }
                if (!progressed || pos >= in.n) break;
            }
            tt_WebSocketAbortHandle(h);
            tt_WebSocketDeleteHandle(h);
        }
    } else {
        /* 2. HTTP Upgrade handshake header parser (client & server) */
        std::vector<std::pair<std::string, std::string>> pairs;
        size_t pos = 0;
        while (pos < in.n && pairs.size() < 16) {
            size_t nl = pos;
            while (nl < in.n && in.p[nl] != '\n') nl++;
            size_t colon = pos;
            while (colon < nl && in.p[colon] != ':') colon++;
            if (colon > pos && colon < nl) {
                pairs.emplace_back(
                    std::string((const char *)in.p + pos, colon - pos),
                    std::string((const char *)in.p + colon + 1, nl - colon - 1));
            }
            pos = (nl < in.n) ? nl + 1 : in.n;
        }

        std::vector<WEB_SOCKET_HTTP_HEADER> hdrs;
        hdrs.reserve(pairs.size());
        for (auto &kv : pairs) {
            hdrs.push_back({ (char *)kv.first.data(), (ULONG)kv.first.size(),
                             (char *)kv.second.data(), (ULONG)kv.second.size() });
        }

        const char *subp[2] = { "chat", "superchat" };
        const char *exts[1] = { "permessage-deflate" };

        /* Server handshake with fuzzed client request headers */
        WEB_SOCKET_HANDLE sh = nullptr;
        if (tt_WebSocketCreateServerHandle(nullptr, 0, &sh) == WS_S_OK && sh) {
            WEB_SOCKET_HTTP_HEADER *resp = nullptr;
            ULONG resp_cnt = 0;
            if (tt_WebSocketBeginServerHandshake(sh, subp[0], exts, 1,
                    hdrs.empty() ? nullptr : hdrs.data(), (ULONG)hdrs.size(),
                    &resp, &resp_cnt) == WS_S_OK) {
                tt_WebSocketEndServerHandshake(sh);
            }
            tt_WebSocketDeleteHandle(sh);
        }

        /* Client handshake with fuzzed server response headers */
        WEB_SOCKET_HANDLE ch = nullptr;
        if (tt_WebSocketCreateClientHandle(nullptr, 0, &ch) == WS_S_OK && ch) {
            WEB_SOCKET_HTTP_HEADER *req = nullptr;
            ULONG req_cnt = 0;
            if (tt_WebSocketBeginClientHandshake(ch, subp, 2, exts, 1, nullptr, 0, &req, &req_cnt) == WS_S_OK) {
                ULONG sel_ext[4]{}, sel_ext_cnt = 4, sel_sub = 0;
                tt_WebSocketEndClientHandshake(ch, hdrs.empty() ? nullptr : hdrs.data(),
                    (ULONG)hdrs.size(), sel_ext, &sel_ext_cnt, &sel_sub);
            }
            tt_WebSocketDeleteHandle(ch);
        }
    }

    /* 3. Direct helper fuzzing: base64_decode_exact16, split_comma_tokens, valid_utf8_complete */
    if (in.n <= 512) {
        std::string s((const char *)in.p, in.n);
        base64_decode_exact16(s);
        split_comma_tokens(s);
        valid_token_str(s);
        valid_utf8_complete(in.p, in.n);
    }
    return 0;
}
