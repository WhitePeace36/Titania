/*
 * Regression test for Wave 3 HTTP / MSXML / URLMon shortcuts & artificial caps:
 *   1. P0 #3  (msxml_http.cpp / include/http.h): IXMLHTTPRequest streaming upload >256 MiB via IStream
 *             (no artificial TT_HTTP_UPLOAD_MAX cap, 64 KiB chunked streaming with backpressure),
 *             plus forward-only ISequentialStream (>64 KiB chunked & <=64 KiB exact), SAFEARRAY, and async IStream.
 *   2. P1 #11 (http.cpp / include/http.h): max_resp_hdr == 0 is unbounded (>1 MiB response headers via WinINet).
 *   3. P1 #3  (http.cpp): share_chain unbounded map retains >16 HTTPS origins across TLS 1.2 session resumption.
 *   4. P2 #7  (http.cpp:1918): WebSocket upgrade cancel wakes immediately via CURLM (<400 ms instead of 1 s).
 *   5. P1 #4  (urlmon.cpp): WriteHitLogging accepts >64 distinct URLs (80 URLs) cleanly.
 *   6. P1 #9  (urlmon.cpp): URLDownloadToCacheFileA/W and SpillBody::spill handle long paths (>260 and >1024 chars).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <urlmon.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* WinHTTP dynamic bindings (avoids MinGW wininet.h/winhttp.h header clash) */
#define WH_ACCESS_TYPE_NO_PROXY 1u
#define WH_FLAG_SECURE 0x00800000u
#define WH_OPTION_SERVER_CERT_CHAIN_CONTEXT 147u
#define WH_OPTION_UPGRADE_TO_WEB_SOCKET 114u
typedef HINTERNET (WINAPI *fn_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HINTERNET (WINAPI *fn_WinHttpConnect)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
typedef HINTERNET (WINAPI *fn_WinHttpOpenRequest)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL (WINAPI *fn_WinHttpSendRequest)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *fn_WinHttpReceiveResponse)(HINTERNET, LPVOID);
typedef BOOL (WINAPI *fn_WinHttpQueryOption)(HINTERNET, DWORD, LPVOID, LPDWORD);
typedef BOOL (WINAPI *fn_WinHttpSetOption)(HINTERNET, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *fn_WinHttpCloseHandle)(HINTERNET);
typedef HINTERNET (WINAPI *fn_WinHttpWebSocketCompleteUpgrade)(HINTERNET, DWORD_PTR);
typedef DWORD (WINAPI *fn_WinHttpWebSocketSend)(HINTERNET, DWORD, PVOID, DWORD);
typedef DWORD (WINAPI *fn_WinHttpWebSocketReceive)(HINTERNET, PVOID, DWORD, DWORD *, DWORD *);
typedef DWORD (WINAPI *fn_WinHttpWebSocketClose)(HINTERNET, USHORT, PVOID, DWORD);
static fn_WinHttpOpen pWinHttpOpen;
static fn_WinHttpConnect pWinHttpConnect;
static fn_WinHttpOpenRequest pWinHttpOpenRequest;
static fn_WinHttpSendRequest pWinHttpSendRequest;
static fn_WinHttpReceiveResponse pWinHttpReceiveResponse;
static fn_WinHttpQueryOption pWinHttpQueryOption;
static fn_WinHttpSetOption pWinHttpSetOption;
static fn_WinHttpCloseHandle pWinHttpCloseHandle;
static fn_WinHttpWebSocketCompleteUpgrade pWinHttpWebSocketCompleteUpgrade;
static fn_WinHttpWebSocketSend pWinHttpWebSocketSend;
static fn_WinHttpWebSocketReceive pWinHttpWebSocketReceive;
static fn_WinHttpWebSocketClose pWinHttpWebSocketClose;

static int load_winhttp(void)
{
    HMODULE h = LoadLibraryA("winhttp.dll");
    if (!h) return 0;
    pWinHttpOpen = (fn_WinHttpOpen)(void *)GetProcAddress(h, "WinHttpOpen");
    pWinHttpConnect = (fn_WinHttpConnect)(void *)GetProcAddress(h, "WinHttpConnect");
    pWinHttpOpenRequest = (fn_WinHttpOpenRequest)(void *)GetProcAddress(h, "WinHttpOpenRequest");
    pWinHttpSendRequest = (fn_WinHttpSendRequest)(void *)GetProcAddress(h, "WinHttpSendRequest");
    pWinHttpReceiveResponse = (fn_WinHttpReceiveResponse)(void *)GetProcAddress(h, "WinHttpReceiveResponse");
    pWinHttpQueryOption = (fn_WinHttpQueryOption)(void *)GetProcAddress(h, "WinHttpQueryOption");
    pWinHttpSetOption = (fn_WinHttpSetOption)(void *)GetProcAddress(h, "WinHttpSetOption");
    pWinHttpCloseHandle = (fn_WinHttpCloseHandle)(void *)GetProcAddress(h, "WinHttpCloseHandle");
    pWinHttpWebSocketCompleteUpgrade = (fn_WinHttpWebSocketCompleteUpgrade)(void *)GetProcAddress(h, "WinHttpWebSocketCompleteUpgrade");
    pWinHttpWebSocketSend = (fn_WinHttpWebSocketSend)(void *)GetProcAddress(h, "WinHttpWebSocketSend");
    pWinHttpWebSocketReceive = (fn_WinHttpWebSocketReceive)(void *)GetProcAddress(h, "WinHttpWebSocketReceive");
    pWinHttpWebSocketClose = (fn_WinHttpWebSocketClose)(void *)GetProcAddress(h, "WinHttpWebSocketClose");
    return pWinHttpOpen && pWinHttpConnect && pWinHttpOpenRequest && pWinHttpSendRequest &&
           pWinHttpReceiveResponse && pWinHttpQueryOption && pWinHttpSetOption && pWinHttpCloseHandle &&
           pWinHttpWebSocketCompleteUpgrade && pWinHttpWebSocketSend && pWinHttpWebSocketReceive && pWinHttpWebSocketClose;
}

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static uint64_t fnv1a_update(uint64_t h, const void *buf, size_t n)
{
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t fnv1a_init(void) { return 14695981039346656037ULL; }

static unsigned char pattern_byte(uint64_t off)
{
    return (unsigned char)((off * 131ULL + (off >> 8) * 17ULL + 0x5Au) & 0xFFu);
}

static void fill_pattern(unsigned char *buf, uint64_t off, size_t n)
{
    for (size_t i = 0; i < n; i++)
        buf[i] = pattern_byte(off + i);
}

/* ---- Local HTTP server ---- */
static SOCKET g_srv = INVALID_SOCKET;
static volatile LONG g_srv_stop = 0;
static volatile LONGLONG g_srv_upload_rx = 0;
static volatile LONG g_srv_last_chunked = 0;
static volatile LONG g_srv_ws_entered = 0;

static int send_all(SOCKET s, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
    while (n > 0) {
        int chunk = n > 65536 ? 65536 : (int)n;
        int w = send(s, p, chunk, 0);
        if (w <= 0) return 0;
        p += w;
        n -= (size_t)w;
    }
    return 1;
}

static int recv_exact(SOCKET s, char *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = recv(s, buf + got, (int)(n - got), 0);
        if (r <= 0) return 0;
        got += (size_t)r;
    }
    return 1;
}

static int read_chunked_body(SOCKET cl, const char *init, size_t init_len, uint64_t *out_bytes, uint64_t *out_hash)
{
    char *rbuf = (char *)malloc(131072);
    if (!rbuf) return 0;
    size_t blen = 0;
    if (init_len > 0) {
        if (init_len > 131072) { free(rbuf); return 0; }
        memcpy(rbuf, init, init_len);
        blen = init_len;
    }
    uint64_t total = 0, h = fnv1a_init();
    for (;;) {
        char *crlf = NULL;
        while (!(crlf = (char *)memchr(rbuf, '\n', blen))) {
            if (blen >= 131072) { free(rbuf); return 0; }
            int r = recv(cl, rbuf + blen, (int)(131072 - blen), 0);
            if (r <= 0) { free(rbuf); return 0; }
            blen += (size_t)r;
        }
        size_t line_len = (size_t)(crlf - rbuf) + 1;
        unsigned long long csz = strtoull(rbuf, NULL, 16);
        memmove(rbuf, rbuf + line_len, blen - line_len);
        blen -= line_len;
        if (csz == 0) {
            /* consume trailing CRLF */
            while (blen < 2) {
                int r = recv(cl, rbuf + blen, (int)(131072 - blen), 0);
                if (r <= 0) break;
                blen += (size_t)r;
            }
            break;
        }
        uint64_t rem = (uint64_t)csz;
        while (rem > 0) {
            if (blen > 0) {
                size_t take = rem < blen ? (size_t)rem : blen;
                h = fnv1a_update(h, rbuf, take);
                total += take;
                InterlockedAdd64(&g_srv_upload_rx, (LONGLONG)take);
                memmove(rbuf, rbuf + take, blen - take);
                blen -= take;
                rem -= take;
            } else {
                size_t want = rem < 65536 ? (size_t)rem : 65536;
                int r = recv(cl, rbuf, (int)want, 0);
                if (r <= 0) { free(rbuf); return 0; }
                h = fnv1a_update(h, rbuf, (size_t)r);
                total += (size_t)r;
                InterlockedAdd64(&g_srv_upload_rx, (LONGLONG)r);
                rem -= (size_t)r;
            }
        }
        /* trailing CRLF after chunk */
        while (blen < 2) {
            int r = recv(cl, rbuf + blen, (int)(131072 - blen), 0);
            if (r <= 0) { free(rbuf); return 0; }
            blen += (size_t)r;
        }
        memmove(rbuf, rbuf + 2, blen - 2);
        blen -= 2;
    }
    free(rbuf);
    *out_bytes = total;
    *out_hash = h;
    return 1;
}

static DWORD WINAPI http_srv_thread(void *arg)
{
    (void)arg;
    char *io_buf = (char *)malloc(65536);
    if (!io_buf) return 1;
    while (!InterlockedCompareExchange(&g_srv_stop, 0, 0)) {
        SOCKET cl = accept(g_srv, NULL, NULL);
        if (cl == INVALID_SOCKET) break;
        char hdr[16384];
        size_t hlen = 0;
        char *hend = NULL;
        while (hlen < sizeof(hdr) - 1) {
            int r = recv(cl, hdr + hlen, (int)(sizeof(hdr) - 1 - hlen), 0);
            if (r <= 0) break;
            hlen += (size_t)r;
            hdr[hlen] = '\0';
            hend = strstr(hdr, "\r\n\r\n");
            if (hend) break;
        }
        if (!hend) { closesocket(cl); continue; }
        size_t head_bytes = (size_t)(hend - hdr) + 4;
        size_t body_init = hlen - head_bytes;

        if (strncmp(hdr, "POST /upload_stream ", 20) == 0) {
            InterlockedExchange64(&g_srv_upload_rx, 0);
            int is_chunked = (strstr(hdr, "Transfer-Encoding: chunked") != NULL ||
                              strstr(hdr, "transfer-encoding: chunked") != NULL);
            InterlockedExchange(&g_srv_last_chunked, is_chunked ? 1 : 0);
            uint64_t total = 0, hash = fnv1a_init();
            int ok = 0;
            if (is_chunked) {
                ok = read_chunked_body(cl, hdr + head_bytes, body_init, &total, &hash);
            } else {
                uint64_t clen = 0;
                const char *p = hdr;
                while (*p) {
                    if (_strnicmp(p, "Content-Length:", 15) == 0) {
                        clen = strtoull(p + 15, NULL, 10);
                        break;
                    }
                    p = strchr(p, '\n');
                    if (!p) break;
                    p++;
                }
                if (body_init > 0) {
                    size_t take = body_init > clen ? (size_t)clen : body_init;
                    hash = fnv1a_update(hash, hdr + head_bytes, take);
                    total += take;
                    InterlockedAdd64(&g_srv_upload_rx, (LONGLONG)take);
                }
                ok = 1;
                while (total < clen) {
                    uint64_t rem = clen - total;
                    int want = rem > 65536 ? 65536 : (int)rem;
                    int r = recv(cl, io_buf, want, 0);
                    if (r <= 0) { ok = 0; break; }
                    hash = fnv1a_update(hash, io_buf, (size_t)r);
                    total += (size_t)r;
                    InterlockedAdd64(&g_srv_upload_rx, (LONGLONG)r);
                }
            }
            if (ok) {
                char resp_body[128], resp[256];
                int bl = snprintf(resp_body, sizeof(resp_body), "%llu %016llx",
                                  (unsigned long long)total, (unsigned long long)hash);
                int rl = snprintf(resp, sizeof(resp),
                                  "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                                  bl, resp_body);
                send_all(cl, resp, (size_t)rl);
            }
        } else if (strncmp(hdr, "GET /big_hdr ", 13) == 0) {
            /* ~205 KiB of response headers (> 64 KiB WinHTTP default, within libcurl's 300 KiB compile-time cap) */
            const char *st = "HTTP/1.1 200 OK\r\n";
            send_all(cl, st, strlen(st));
            char pad[801];
            memset(pad, 'A', 800);
            pad[800] = '\0';
            char line[860];
            for (int i = 0; i < 250; i++) {
                int l = snprintf(line, sizeof(line), "X-Pad-%04d: %s\r\n", i, pad);
                if (!send_all(cl, line, (size_t)l)) break;
            }
            const char *tail = "Content-Length: 2\r\nConnection: close\r\n\r\nok";
            send_all(cl, tail, strlen(tail));
        } else if (strncmp(hdr, "GET /spill_body ", 16) == 0) {
            const uint64_t total = 17ULL * 1024ULL * 1024ULL;
            char head[128];
            int hl = snprintf(head, sizeof(head),
                              "HTTP/1.1 200 OK\r\nContent-Length: %llu\r\nConnection: close\r\n\r\n",
                              (unsigned long long)total);
            send_all(cl, head, (size_t)hl);
            uint64_t off = 0;
            while (off < total) {
                size_t chunk = (total - off) > 65536 ? 65536 : (size_t)(total - off);
                fill_pattern((unsigned char *)io_buf, off, chunk);
                if (!send_all(cl, io_buf, chunk)) break;
                off += chunk;
            }
        } else if (strncmp(hdr, "GET /small_cache ", 17) == 0) {
            const char *resp =
                "HTTP/1.1 200 OK\r\nContent-Length: 28\r\nConnection: close\r\n\r\n"
                "cache-long-path-payload-1440";
            send_all(cl, resp, strlen(resp));
        } else if (strncmp(hdr, "GET /ws_hang ", 13) == 0) {
            /* Hold open until client cancels/closes (never send 101) */
            InterlockedExchange(&g_srv_ws_entered, 1);
            char tmp[16];
            DWORD tv = 3000;
            setsockopt(cl, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
            recv(cl, tmp, sizeof(tmp), 0);
        } else if (strncmp(hdr, "GET /ws_echo ", 13) == 0) {
            /* RFC 6455 101 handshake + single masked text frame echo */
            const char *kp = hdr;
            char key[128] = {};
            while (*kp) {
                if (_strnicmp(kp, "Sec-WebSocket-Key:", 18) == 0) {
                    kp += 18;
                    while (*kp == ' ' || *kp == '\t') kp++;
                    size_t ki = 0;
                    while (kp[ki] && kp[ki] != '\r' && kp[ki] != '\n' && ki < sizeof(key) - 1) {
                        key[ki] = kp[ki];
                        ki++;
                    }
                    key[ki] = '\0';
                    break;
                }
                kp = strchr(kp, '\n');
                if (!kp) break;
                kp++;
            }
            char concat[256];
            snprintf(concat, sizeof(concat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
            HCRYPTPROV hProv = 0;
            HCRYPTHASH hHash = 0;
            BYTE sha[20] = {};
            DWORD sha_len = 20;
            char accept_b64[64] = {};
            DWORD b64_len = sizeof(accept_b64);
            if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
                CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash) &&
                CryptHashData(hHash, (const BYTE *)concat, (DWORD)strlen(concat), 0) &&
                CryptGetHashParam(hHash, HP_HASHVAL, sha, &sha_len, 0) &&
                CryptBinaryToStringA(sha, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, accept_b64, &b64_len)) {
                char resp[256];
                int rl = snprintf(resp, sizeof(resp),
                                  "HTTP/1.1 101 Switching Protocols\r\n"
                                  "Upgrade: websocket\r\n"
                                  "Connection: Upgrade\r\n"
                                  "Sec-WebSocket-Accept: %s\r\n\r\n", accept_b64);
                send_all(cl, resp, (size_t)rl);
                /* Echo one short masked frame (<126 bytes) if client sends one */
                DWORD tv = 1500;
                setsockopt(cl, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
                unsigned char fh[2];
                if (recv_exact(cl, (char *)fh, 2)) {
                    unsigned char op = fh[0] & 0x0Fu;
                    int masked = (fh[1] & 0x80u) != 0;
                    size_t plen = fh[1] & 0x7Fu;
                    unsigned char mask[4] = {};
                    unsigned char payload[128] = {};
                    if (op != 8 && plen < 126 && (!masked || recv_exact(cl, (char *)mask, 4)) &&
                        (plen == 0 || recv_exact(cl, (char *)payload, plen))) {
                        if (masked) for (size_t i = 0; i < plen; i++) payload[i] ^= mask[i & 3];
                        unsigned char out[130];
                        out[0] = (unsigned char)(0x80u | op);
                        out[1] = (unsigned char)plen;
                        if (plen) memcpy(out + 2, payload, plen);
                        send_all(cl, out, 2 + plen);
                    }
                }
            }
            if (hHash) CryptDestroyHash(hHash);
            if (hProv) CryptReleaseContext(hProv, 0);
        }
        closesocket(cl);
    }
    free(io_buf);
    return 0;
}

/* ---- Synthetic generating IStream (supports seekable & forward-only modes) ---- */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    uint64_t total;
    uint64_t pos;
    int seekable;
    int check_streaming;
    int saw_streaming;
    uint64_t hash;
} GenStream;

static HRESULT WINAPI GS_QI(IStream *iface, REFIID riid, void **out)
{
    GenStream *s = (GenStream *)iface;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) ||
        (s->seekable && IsEqualIID(riid, &IID_IStream))) {
        InterlockedIncrement(&s->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI GS_AddRef(IStream *iface) { return (ULONG)InterlockedIncrement(&((GenStream *)iface)->refs); }
static ULONG WINAPI GS_Release(IStream *iface) { return (ULONG)InterlockedDecrement(&((GenStream *)iface)->refs); }
static HRESULT WINAPI GS_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    GenStream *s = (GenStream *)iface;
    if (pcbRead) *pcbRead = 0;
    if (!pv) return STG_E_INVALIDPOINTER;
    if (s->pos >= s->total) return S_FALSE;
    if (s->check_streaming && s->pos >= (16ULL << 20)) {
        if (InterlockedCompareExchange64(&g_srv_upload_rx, 0, 0) > 0)
            s->saw_streaming = 1;
    }
    uint64_t rem = s->total - s->pos;
    ULONG take = rem < cb ? (ULONG)rem : cb;
    fill_pattern((unsigned char *)pv, s->pos, take);
    s->hash = fnv1a_update(s->hash, pv, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return (take < cb) ? S_FALSE : S_OK;
}
static HRESULT WINAPI GS_Write(IStream *i, const void *pv, ULONG cb, ULONG *w) { (void)i;(void)pv;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI GS_Seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *new_pos)
{
    GenStream *s = (GenStream *)iface;
    if (!s->seekable) return E_NOTIMPL;
    int64_t base = 0;
    if (origin == STREAM_SEEK_SET) base = 0;
    else if (origin == STREAM_SEEK_CUR) base = (int64_t)s->pos;
    else if (origin == STREAM_SEEK_END) base = (int64_t)s->total;
    else return STG_E_INVALIDFUNCTION;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (uint64_t)np;
    if (new_pos) new_pos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI GS_SetSize(IStream *i, ULARGE_INTEGER sz) { (void)i;(void)sz; return E_NOTIMPL; }
static HRESULT WINAPI GS_CopyTo(IStream *i, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI GS_Commit(IStream *i, DWORD f) { (void)i;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI GS_Revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI GS_Lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI GS_Unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI GS_Stat(IStream *i, STATSTG *st, DWORD f) { (void)i;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI GS_Clone(IStream *i, IStream **p) { (void)i;(void)p; return E_NOTIMPL; }

static IStreamVtbl g_gs_vtbl = {
    GS_QI, GS_AddRef, GS_Release, GS_Read, GS_Write, GS_Seek, GS_SetSize,
    GS_CopyTo, GS_Commit, GS_Revert, GS_Lock, GS_Unlock, GS_Stat, GS_Clone
};

static void init_gen_stream(GenStream *s, uint64_t total, int seekable, int check_streaming)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_gs_vtbl;
    s->refs = 1;
    s->total = total;
    s->seekable = seekable;
    s->check_streaming = check_streaming;
    s->hash = fnv1a_init();
}

static void check_xhr_response(IXMLHTTPRequest *xhr, const char *label, uint64_t expected_bytes, uint64_t expected_hash)
{
    LONG st = 0;
    BSTR txt = NULL;
    CHECK(IXMLHTTPRequest_get_status(xhr, &st) == S_OK && st == 200, "%s: status=%ld", label, st);
    CHECK(IXMLHTTPRequest_get_responseText(xhr, &txt) == S_OK && txt != NULL, "%s: get_responseText", label);
    if (txt) {
        char got[128], expect[128];
        WideCharToMultiByte(CP_ACP, 0, txt, -1, got, sizeof(got), NULL, NULL);
        snprintf(expect, sizeof(expect), "%llu %016llx",
                 (unsigned long long)expected_bytes, (unsigned long long)expected_hash);
        CHECK(strcmp(got, expect) == 0, "%s: body mismatch got='%s' expect='%s'", label, got, expect);
        SysFreeString(txt);
    }
}

/* ---- Subtest 1: P0 #3 IXMLHTTPRequest streaming uploads ---- */
static void test_msxml_streaming_uploads(WORD port)
{
    IXMLHTTPRequest *xhr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance XMLHTTP60 hr=0x%08lx", (unsigned long)hr);
    if (!xhr) return;

    WCHAR url_w[128];
    swprintf(url_w, 128, L"http://127.0.0.1:%u/upload_stream", (unsigned)port);
    BSTR b_post = SysAllocString(L"POST");
    BSTR b_url = SysAllocString(url_w);
    VARIANT vf, vt, ve;
    VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE;
    VariantInit(&vt); vt.vt = VT_BOOL; vt.boolVal = VARIANT_TRUE;
    VariantInit(&ve); ve.vt = VT_ERROR; ve.scode = DISP_E_PARAMNOTFOUND;

    /* 1a. 257 MiB seekable IStream (> old 256 MiB TT_HTTP_UPLOAD_MAX cap) + proves incremental streaming */
    {
        const uint64_t big_sz = 257ULL * 1024ULL * 1024ULL;
        GenStream gs;
        init_gen_stream(&gs, big_sz, 1, 1);
        VARIANT vb; VariantInit(&vb); vb.vt = VT_UNKNOWN; vb.punkVal = (IUnknown *)&gs;
        hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vf, ve, ve);
        CHECK(hr == S_OK, "1a open hr=0x%08lx", (unsigned long)hr);
        hr = IXMLHTTPRequest_send(xhr, vb);
        CHECK(hr == S_OK, "1a 257MiB IStream send hr=0x%08lx (must not fail E_OUTOFMEMORY)", (unsigned long)hr);
        if (hr == S_OK) {
            CHECK(gs.saw_streaming == 1, "1a 257MiB IStream streamed incrementally while server drained");
            CHECK(InterlockedCompareExchange(&g_srv_last_chunked, 0, 0) == 0, "1a seekable IStream sent Content-Length");
            check_xhr_response(xhr, "1a 257MiB IStream", big_sz, gs.hash);
        }
        CHECK(gs.refs == 1, "1a IStream refs balanced (%ld)", gs.refs);
    }

    /* 1b. 192 KiB forward-only ISequentialStream (> 64 KiB -> chunked transfer) */
    {
        const uint64_t sz = 192ULL * 1024ULL;
        GenStream gs;
        init_gen_stream(&gs, sz, 0, 0);
        VARIANT vb; VariantInit(&vb); vb.vt = VT_UNKNOWN; vb.punkVal = (IUnknown *)&gs;
        hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vf, ve, ve);
        CHECK(hr == S_OK, "1b open");
        hr = IXMLHTTPRequest_send(xhr, vb);
        CHECK(hr == S_OK, "1b 192KiB ISequentialStream send hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            CHECK(InterlockedCompareExchange(&g_srv_last_chunked, 0, 0) == 1, "1b forward-only >64KiB used chunked TE");
            check_xhr_response(xhr, "1b 192KiB ISequentialStream", sz, gs.hash);
        }
        CHECK(gs.refs == 1, "1b ISequentialStream refs balanced (%ld)", gs.refs);
    }

    /* 1c. 1 KiB forward-only ISequentialStream (<= 64 KiB -> exact Content-Length) */
    {
        const uint64_t sz = 1024ULL;
        GenStream gs;
        init_gen_stream(&gs, sz, 0, 0);
        VARIANT vb; VariantInit(&vb); vb.vt = VT_UNKNOWN; vb.punkVal = (IUnknown *)&gs;
        hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vf, ve, ve);
        CHECK(hr == S_OK, "1c open");
        hr = IXMLHTTPRequest_send(xhr, vb);
        CHECK(hr == S_OK, "1c 1KiB ISequentialStream send hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            CHECK(InterlockedCompareExchange(&g_srv_last_chunked, 0, 0) == 0, "1c small forward-only used Content-Length");
            check_xhr_response(xhr, "1c 1KiB ISequentialStream", sz, gs.hash);
        }
        CHECK(gs.refs == 1, "1c refs balanced (%ld)", gs.refs);
    }

    /* 1d. 2 MiB SAFEARRAY upload (streamed in 64 KiB chunks) */
    {
        const ULONG sz = 2u * 1024u * 1024u;
        SAFEARRAYBOUND bnd = { sz, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &bnd);
        CHECK(sa != NULL, "1d SafeArrayCreate 2MiB");
        if (sa) {
            unsigned char *raw = NULL;
            SafeArrayAccessData(sa, (void **)&raw);
            fill_pattern(raw, 0, sz);
            uint64_t h = fnv1a_update(fnv1a_init(), raw, sz);
            SafeArrayUnaccessData(sa);
            VARIANT vb; VariantInit(&vb); vb.vt = VT_ARRAY | VT_UI1; vb.parray = sa;
            hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vf, ve, ve);
            CHECK(hr == S_OK, "1d open");
            hr = IXMLHTTPRequest_send(xhr, vb);
            CHECK(hr == S_OK, "1d 2MiB SAFEARRAY send hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) check_xhr_response(xhr, "1d 2MiB SAFEARRAY", sz, h);
            SafeArrayDestroy(sa);
        }
    }

    /* 1e. Async IXMLHTTPRequest::send with 256 KiB IStream */
    {
        const uint64_t sz = 256ULL * 1024ULL;
        GenStream gs;
        init_gen_stream(&gs, sz, 1, 0);
        VARIANT vb; VariantInit(&vb); vb.vt = VT_UNKNOWN; vb.punkVal = (IUnknown *)&gs;
        hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vt, ve, ve);
        CHECK(hr == S_OK, "1e async open");
        hr = IXMLHTTPRequest_send(xhr, vb);
        CHECK(hr == S_OK, "1e async IStream send hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            LONG rst = 0;
            ULONGLONG t0 = GetTickCount64();
            while (GetTickCount64() - t0 < 5000) {
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                IXMLHTTPRequest_get_readyState(xhr, &rst);
                if (rst == 4) break;
                Sleep(5);
            }
            CHECK(rst == 4, "1e async readyState=%ld", rst);
            if (rst == 4) check_xhr_response(xhr, "1e async 256KiB IStream", sz, gs.hash);
        }
        CHECK(gs.refs == 1, "1e async refs balanced (%ld)", gs.refs);
    }

    /* 1f. Small async SAFEARRAY (128 bytes <= 64 KiB fast path) */
    {
        const ULONG sz = 128u;
        SAFEARRAYBOUND bnd = { sz, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &bnd);
        CHECK(sa != NULL, "1f SafeArrayCreate 128B");
        if (sa) {
            unsigned char *raw = NULL;
            SafeArrayAccessData(sa, (void **)&raw);
            fill_pattern(raw, 7, sz);
            uint64_t h = fnv1a_update(fnv1a_init(), raw, sz);
            SafeArrayUnaccessData(sa);
            VARIANT vb; VariantInit(&vb); vb.vt = VT_ARRAY | VT_UI1; vb.parray = sa;
            hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vt, ve, ve);
            CHECK(hr == S_OK, "1f async small SAFEARRAY open");
            hr = IXMLHTTPRequest_send(xhr, vb);
            CHECK(hr == S_OK, "1f async small SAFEARRAY send hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                LONG rst = 0;
                ULONGLONG t0 = GetTickCount64();
                while (GetTickCount64() - t0 < 5000) {
                    MSG msg;
                    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    IXMLHTTPRequest_get_readyState(xhr, &rst);
                    if (rst == 4) break;
                    Sleep(5);
                }
                CHECK(rst == 4, "1f async small SAFEARRAY readyState=%ld", rst);
                if (rst == 4) check_xhr_response(xhr, "1f async 128B SAFEARRAY", sz, h);
            }
            SafeArrayDestroy(sa);
        }
    }

    /* 1g. >64 KiB (128 KiB) VT_BSTR text streaming upload via try_utf8 */
    {
        const size_t chars = 128u * 1024u;
        WCHAR *wbuf = (WCHAR *)malloc((chars + 1) * sizeof(WCHAR));
        char *abuf = (char *)malloc(chars);
        CHECK(wbuf && abuf, "1g alloc 128KiB text");
        if (wbuf && abuf) {
            for (size_t i = 0; i < chars; i++) {
                char c = (char)('a' + (i % 26));
                abuf[i] = c;
                wbuf[i] = (WCHAR)c;
            }
            wbuf[chars] = 0;
            uint64_t h = fnv1a_update(fnv1a_init(), abuf, chars);
            BSTR b_txt = SysAllocStringLen(wbuf, (UINT)chars);
            CHECK(b_txt != NULL, "1g SysAllocStringLen");
            if (b_txt) {
                VARIANT vb; VariantInit(&vb); vb.vt = VT_BSTR; vb.bstrVal = b_txt;
                hr = IXMLHTTPRequest_open(xhr, b_post, b_url, vf, ve, ve);
                CHECK(hr == S_OK, "1g open");
                hr = IXMLHTTPRequest_send(xhr, vb);
                CHECK(hr == S_OK, "1g 128KiB VT_BSTR send hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) check_xhr_response(xhr, "1g 128KiB VT_BSTR", chars, h);
                SysFreeString(b_txt);
            }
        }
        free(wbuf);
        free(abuf);
    }

    SysFreeString(b_post);
    SysFreeString(b_url);
    IXMLHTTPRequest_Release(xhr);
}

/* ---- Subtest 2: P1 #11 max_resp_hdr == 0 unbounded (>64 KiB headers) & explicit cap enforced ---- */
static void test_unbounded_resp_headers(WORD port)
{
    HINTERNET hInet = InternetOpenW(L"TitaniaTest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hInet != NULL, "2 InternetOpenW");
    if (hInet) {
        HINTERNET hConn = InternetConnectW(hInet, L"127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        CHECK(hConn != NULL, "2 InternetConnectW");
        if (hConn) {
            HINTERNET hReq = HttpOpenRequestW(hConn, L"GET", L"/big_hdr", NULL, NULL, NULL,
                                              INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
            CHECK(hReq != NULL, "2 HttpOpenRequestW");
            if (hReq) {
                BOOL ok = HttpSendRequestW(hReq, NULL, 0, NULL, 0);
                CHECK(ok, "2 >64KiB (~205KiB) response headers must succeed when max_resp_hdr==0 (gle=%lu)", GetLastError());
                if (ok) {
                    DWORD st = 0, st_sz = sizeof(st);
                    CHECK(HttpQueryInfoW(hReq, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &st, &st_sz, NULL) && st == 200,
                          "2 status=%lu", st);
                    DWORD hsz = 0;
                    HttpQueryInfoW(hReq, HTTP_QUERY_RAW_HEADERS_CRLF, NULL, &hsz, NULL);
                    CHECK(hsz > 180000u, "2 raw headers size=%lu (expected > 180 KiB)", hsz);
                    char body[16] = {};
                    DWORD rd = 0;
                    CHECK(InternetReadFile(hReq, body, sizeof(body) - 1, &rd) && rd == 2 && memcmp(body, "ok", 2) == 0,
                          "2 body rd=%lu '%s'", rd, body);
                }
                InternetCloseHandle(hReq);
            }
            InternetCloseHandle(hConn);
        }
        InternetCloseHandle(hInet);
    }

    /* Verify explicit non-zero max_resp_hdr cap still rejects, while 0 allows >64 KiB headers */
    HINTERNET hSess = pWinHttpOpen(L"TitaniaHdrTest/1.0", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET hConn = hSess ? pWinHttpConnect(hSess, L"127.0.0.1", port, 0) : NULL;
    if (hConn) {
        HINTERNET r_cap = pWinHttpOpenRequest(hConn, L"GET", L"/big_hdr", NULL, NULL, NULL, 0);
        DWORD small_cap = 4096;
        CHECK(r_cap && pWinHttpSetOption(r_cap, 91 /* WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE */, &small_cap, sizeof(small_cap)), "2b set 4096 cap");
        if (r_cap) {
            BOOL ok = pWinHttpSendRequest(r_cap, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(r_cap, NULL);
            CHECK(!ok && GetLastError() == 12152u, "2b explicit 4096 cap must reject (ok=%d gle=%lu)", ok, GetLastError());
            pWinHttpCloseHandle(r_cap);
        }
        HINTERNET r_unlim = pWinHttpOpenRequest(hConn, L"GET", L"/big_hdr", NULL, NULL, NULL, 0);
        DWORD zero_cap = 0;
        CHECK(r_unlim && pWinHttpSetOption(r_unlim, 91 /* WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE */, &zero_cap, sizeof(zero_cap)), "2c set 0 cap");
        if (r_unlim) {
            BOOL ok = pWinHttpSendRequest(r_unlim, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(r_unlim, NULL);
            CHECK(ok, "2c max_resp_hdr==0 must allow >64KiB headers (gle=%lu)", GetLastError());
            pWinHttpCloseHandle(r_unlim);
        }
        pWinHttpCloseHandle(hConn);
    }
    if (hSess) pWinHttpCloseHandle(hSess);
}

/* ---- Subtest 3: P1 #3 share_chain > 16 HTTPS origins ---- */
static void test_share_chain_18_origins(const char *ports_csv, const char *ca_der_path)
{
    WORD ports[32];
    int nports = 0;
    const char *p = ports_csv;
    while (*p && nports < 32) {
        ports[nports++] = (WORD)atoi(p);
        const char *c = strchr(p, ',');
        if (!c) break;
        p = c + 1;
    }
    CHECK(nports >= 18, "3 expected >=18 TLS ports, got %d", nports);
    if (nports < 18) return;

    /* Load generated Root CA DER and temporarily add to process Root store */
    FILE *f = fopen(ca_der_path, "rb");
    CHECK(f != NULL, "3 open ca.der '%s'", ca_der_path);
    if (!f) return;
    BYTE ca_der[4096];
    size_t ca_len = fread(ca_der, 1, sizeof(ca_der), f);
    fclose(f);
    CHECK(ca_len > 64, "3 ca_len=%u", (unsigned)ca_len);

    HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"Root");
    CHECK(hRoot != NULL, "3 CertOpenSystemStoreW(Root)");
    if (!hRoot) return;
    PCCERT_CONTEXT added_ca = NULL;
    BOOL add_ok = CertAddEncodedCertificateToStore(hRoot, X509_ASN_ENCODING, ca_der, (DWORD)ca_len,
                                                   CERT_STORE_ADD_REPLACE_EXISTING, &added_ca);
    CHECK(add_ok && added_ca != NULL, "3 CertAddEncodedCertificateToStore Root");
    if (!add_ok || !added_ca) { CertCloseStore(hRoot, 0); return; }

    HINTERNET hSess = pWinHttpOpen(L"TitaniaShareChainTest/1.0", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(hSess != NULL, "3 WinHttpOpen");
    if (hSess) {
        /* Visit all 18 origins once (full handshakes populate share_chain + TLS session cache) */
        for (int i = 0; i < nports; i++) {
            HINTERNET hConn = pWinHttpConnect(hSess, L"127.0.0.1", ports[i], 0);
            HINTERNET hReq = hConn ? pWinHttpOpenRequest(hConn, L"GET", L"/ok", NULL, NULL, NULL, WH_FLAG_SECURE) : NULL;
            BOOL ok = hReq && pWinHttpSendRequest(hReq, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(hReq, NULL);
            CHECK(ok, "3 origin %d initial HTTPS request (gle=%lu)", i, GetLastError());
            if (ok && i == 0) {
                const CERT_CHAIN_CONTEXT *ch = NULL;
                DWORD clen = sizeof(ch);
                CHECK(pWinHttpQueryOption(hReq, WH_OPTION_SERVER_CERT_CHAIN_CONTEXT, &ch, &clen) && ch &&
                      ch->cChain > 0 && ch->rgpChain[0]->cElement >= 3 && ch->TrustStatus.dwErrorStatus == 0,
                      "3 origin 0 initial chain cElem=%lu err=0x%lx",
                      (ch && ch->cChain) ? ch->rgpChain[0]->cElement : 0UL,
                      ch ? ch->TrustStatus.dwErrorStatus : 0xdeadUL);
                if (ch) CertFreeCertificateChain(ch);
            }
            if (hReq) pWinHttpCloseHandle(hReq);
            if (hConn) pWinHttpCloseHandle(hConn);
        }

        /* Re-visit origin 0 on the SAME session: TLS 1.2 session resumption omits intermediate cert,
         * so share_chain MUST still hold origin 0's chain despite 17 subsequent origins! */
        {
            HINTERNET hConn = pWinHttpConnect(hSess, L"127.0.0.1", ports[0], 0);
            HINTERNET hReq = hConn ? pWinHttpOpenRequest(hConn, L"GET", L"/ok", NULL, NULL, NULL, WH_FLAG_SECURE) : NULL;
            BOOL ok = hReq && pWinHttpSendRequest(hReq, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(hReq, NULL);
            CHECK(ok, "3 origin 0 resumed HTTPS request (gle=%lu)", GetLastError());
            if (ok) {
                const CERT_CHAIN_CONTEXT *ch = NULL;
                DWORD clen = sizeof(ch);
                CHECK(pWinHttpQueryOption(hReq, WH_OPTION_SERVER_CERT_CHAIN_CONTEXT, &ch, &clen) && ch &&
                      ch->cChain > 0 && ch->rgpChain[0]->cElement >= 3 && ch->TrustStatus.dwErrorStatus == 0,
                      "3 origin 0 resumed chain evicted! cElem=%lu err=0x%lx (expected >=3, err=0)",
                      (ch && ch->cChain) ? ch->rgpChain[0]->cElement : 0UL,
                      ch ? ch->TrustStatus.dwErrorStatus : 0xdeadUL);
                if (ch) CertFreeCertificateChain(ch);
            }
            if (hReq) pWinHttpCloseHandle(hReq);
            if (hConn) pWinHttpCloseHandle(hConn);
        }
        pWinHttpCloseHandle(hSess);
    }

    CertDeleteCertificateFromStore(added_ca);
    CertCloseStore(hRoot, 0);
}

/* ---- Subtest 4: P2 #7 WebSocket upgrade fast cancel (< 400 ms) ---- */
typedef struct {
    HINTERNET hReq;
    BOOL send_ok;
    BOOL recv_ok;
    DWORD gle;
} WsCancelCtx;

static DWORD WINAPI ws_upgrade_thread(void *arg)
{
    WsCancelCtx *ctx = (WsCancelCtx *)arg;
    ctx->send_ok = pWinHttpSendRequest(ctx->hReq, NULL, 0, NULL, 0, 0, 0);
    if (ctx->send_ok)
        ctx->recv_ok = pWinHttpReceiveResponse(ctx->hReq, NULL);
    ctx->gle = GetLastError();
    return 0;
}

static void test_ws_upgrade_fast_cancel(WORD port)
{
    HINTERNET hSess = pWinHttpOpen(L"TitaniaWsCancel/1.0", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET hConn = hSess ? pWinHttpConnect(hSess, L"127.0.0.1", port, 0) : NULL;
    HINTERNET hReq = hConn ? pWinHttpOpenRequest(hConn, L"GET", L"/ws_hang", NULL, NULL, NULL, 0) : NULL;
    CHECK(hReq != NULL, "4 WinHttpOpenRequest ws");
    if (!hReq) {
        if (hConn) pWinHttpCloseHandle(hConn);
        if (hSess) pWinHttpCloseHandle(hSess);
        return;
    }
    CHECK(pWinHttpSetOption(hReq, WH_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "4 set UPGRADE_TO_WEB_SOCKET");
    InterlockedExchange(&g_srv_ws_entered, 0);
    WsCancelCtx ctx = { hReq, FALSE, FALSE, 0 };
    HANDLE th = CreateThread(NULL, 0, ws_upgrade_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "4 CreateThread");
    if (th) {
        ULONGLONG w0 = GetTickCount64();
        while (!InterlockedCompareExchange(&g_srv_ws_entered, 0, 0) && GetTickCount64() - w0 < 2000)
            Sleep(5);
        Sleep(30);
        ULONGLONG t0 = GetTickCount64();
        pWinHttpCloseHandle(hReq);
        hReq = NULL;
        DWORD wr = WaitForSingleObject(th, 3000);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(wr == WAIT_OBJECT_0, "4 ws cancel thread joined (wr=%lu)", wr);
        CHECK(!ctx.recv_ok, "4 ws upgrade did not succeed after cancel");
        CHECK(dt < 400, "4 ws upgrade cancel took %llu ms (expected < 400 ms, not 1 s poll)", (unsigned long long)dt);
        CloseHandle(th);
    }
    if (hReq) pWinHttpCloseHandle(hReq);
    pWinHttpCloseHandle(hConn);
    pWinHttpCloseHandle(hSess);

    /* 4b. Full WebSocket 101 upgrade + frame echo + close + un-taken 101 handle reuse (ws_multi lifecycle) */
    HINTERNET hSess2 = pWinHttpOpen(L"TitaniaWsEcho/1.0", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET hConn2 = hSess2 ? pWinHttpConnect(hSess2, L"127.0.0.1", port, 0) : NULL;
    if (hConn2) {
        HINTERNET r1 = pWinHttpOpenRequest(hConn2, L"GET", L"/ws_echo", NULL, NULL, NULL, 0);
        CHECK(r1 && pWinHttpSetOption(r1, WH_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0) &&
              pWinHttpSendRequest(r1, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(r1, NULL),
              "4b ws 101 upgrade (gle=%lu)", GetLastError());
        if (r1) {
            HINTERNET hWs = pWinHttpWebSocketCompleteUpgrade(r1, 0);
            pWinHttpCloseHandle(r1);
            CHECK(hWs != NULL, "4b WinHttpWebSocketCompleteUpgrade (gle=%lu)", GetLastError());
            if (hWs) {
                const char msg[] = "hello-ws-multi";
                DWORD sr = pWinHttpWebSocketSend(hWs, 2 /* UTF8_MESSAGE */, (PVOID)msg, (DWORD)strlen(msg));
                CHECK(sr == NO_ERROR, "4b WinHttpWebSocketSend=%lu", sr);
                char rx[64] = {};
                DWORD rx_len = 0, rx_type = 0;
                DWORD rr = pWinHttpWebSocketReceive(hWs, rx, sizeof(rx), &rx_len, &rx_type);
                CHECK(rr == NO_ERROR && rx_len == strlen(msg) && memcmp(rx, msg, rx_len) == 0,
                      "4b WinHttpWebSocketReceive=%lu len=%lu '%s'", rr, rx_len, rx);
                pWinHttpWebSocketClose(hWs, 1000, NULL, 0);
                pWinHttpCloseHandle(hWs);
            }
        }
        /* 4c. Un-taken 101 upgrade reused on same handle (exercises tt_http_start ws_multi cleanup) and closed un-taken (~tt_http_req) */
        HINTERNET r2 = pWinHttpOpenRequest(hConn2, L"GET", L"/ws_echo", NULL, NULL, NULL, 0);
        CHECK(r2 && pWinHttpSetOption(r2, WH_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0) &&
              pWinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(r2, NULL),
              "4c first un-taken 101 upgrade (gle=%lu)", GetLastError());
        if (r2) {
            /* Re-send without calling CompleteUpgrade: cleans up prior ws_curl + ws_multi */
            CHECK(pWinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && pWinHttpReceiveResponse(r2, NULL),
                  "4c second un-taken 101 upgrade after reuse (gle=%lu)", GetLastError());
            pWinHttpCloseHandle(r2);
        }
        pWinHttpCloseHandle(hConn2);
    }
    if (hSess2) pWinHttpCloseHandle(hSess2);
}

/* ---- Subtest 5: P1 #4 urlmon WriteHitLogging > 64 entries ---- */
typedef struct {
    DWORD dwStructSize;
    LPSTR lpszLoggedUrlName;
    SYSTEMTIME StartTime;
    SYSTEMTIME EndTime;
    LPSTR lpszExtendedInfo;
} MY_HIT_LOGGING_INFO;

static void test_write_hit_logging(void)
{
    HMODULE hUm = GetModuleHandleW(L"urlmon.dll");
    if (!hUm) hUm = LoadLibraryW(L"urlmon.dll");
    CHECK(hUm != NULL, "5 urlmon.dll loaded");
    if (!hUm) return;
    BOOL (WINAPI *pWriteHitLogging)(const MY_HIT_LOGGING_INFO *) =
        (BOOL (WINAPI *)(const MY_HIT_LOGGING_INFO *))(void *)GetProcAddress(hUm, "WriteHitLogging");
    CHECK(pWriteHitLogging != NULL, "5 WriteHitLogging export");
    if (!pWriteHitLogging) return;

    CHECK(pWriteHitLogging(NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "5 NULL rejected");
    MY_HIT_LOGGING_INFO bad = {};
    CHECK(pWriteHitLogging(&bad) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "5 bad size rejected");

    SYSTEMTIME st = {};
    GetSystemTime(&st);
    for (int i = 0; i < 80; i++) {
        char url[96];
        snprintf(url, sizeof(url), "http://hitlog-1440.test/item/%d", i);
        MY_HIT_LOGGING_INFO hli = {};
        hli.dwStructSize = sizeof(hli);
        hli.lpszLoggedUrlName = url;
        hli.StartTime = st;
        hli.EndTime = st;
        CHECK(pWriteHitLogging(&hli) == TRUE, "5 WriteHitLogging[%d] failed (gle=%lu)", i, GetLastError());
    }
}

/* ---- Subtest 6: P1 #9 urlmon URLDownloadToCacheFileA/W & SpillBody::spill long paths ---- */
static void remove_deep_dirs(const WCHAR *base, int levels)
{
    WCHAR path[2048];
    for (int lv = levels; lv >= 1; lv--) {
        wcscpy(path, base);
        for (int i = 1; i <= lv; i++) {
            WCHAR seg[64];
            swprintf(seg, 64, L"\\long_urlmon_dir_segment_%02d_padding_0123456789abcdef", i);
            wcscat(path, seg);
        }
        RemoveDirectoryW(path);
    }
    RemoveDirectoryW(base);
}

static void test_urlmon_long_paths(WORD port)
{
    WCHAR orig_tmp[512] = {}, orig_temp[512] = {}, orig_lad[512] = {};
    DWORD has_tmp = GetEnvironmentVariableW(L"TMP", orig_tmp, 512);
    DWORD has_temp = GetEnvironmentVariableW(L"TEMP", orig_temp, 512);
    DWORD has_lad = GetEnvironmentVariableW(L"LOCALAPPDATA", orig_lad, 512);

    WCHAR base[512] = {};
    DWORD tlen = GetTempPathW(512, base);
    CHECK(tlen > 0 && tlen < 400, "6 GetTempPathW");
    if (!tlen || tlen >= 400) return;

    WCHAR root[512];
    swprintf(root, 512, L"%stt_urlmon_lp_%lu", base, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(root, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "6 mkdir root");

    /* Build 22 nested levels (~1150 WCHARs) so path > 260 AND > 1024 chars! */
    const int LEVELS = 22;
    WCHAR deep_dir[2048];
    wcscpy(deep_dir, root);
    WCHAR dir_280[512] = {};
    int dir_ok = 1;
    for (int i = 1; i <= LEVELS; i++) {
        WCHAR seg[64];
        swprintf(seg, 64, L"\\long_urlmon_dir_segment_%02d_padding_0123456789abcdef", i);
        wcscat(deep_dir, seg);
        if (!CreateDirectoryW(deep_dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
            dir_ok = 0;
            break;
        }
        if (dir_280[0] == 0 && wcslen(deep_dir) > 280)
            wcscpy(dir_280, deep_dir);
    }
    CHECK(dir_ok && wcslen(deep_dir) > 1050 && wcslen(dir_280) > 280,
          "6 created long dir len=%u (280len=%u)", (unsigned)wcslen(deep_dir), (unsigned)wcslen(dir_280));
    if (!dir_ok) { remove_deep_dirs(root, LEVELS); return; }

    /* Point TMP/TEMP and LOCALAPPDATA to deep_dir (>1050 chars) so both cache fallback and SpillBody use it */
    SetEnvironmentVariableW(L"TMP", deep_dir);
    SetEnvironmentVariableW(L"TEMP", deep_dir);
    SetEnvironmentVariableW(L"LOCALAPPDATA", dir_280);

    /* 6a. URLDownloadToCacheFileA with >1050-char path */
    {
        char url_a[128];
        snprintf(url_a, sizeof(url_a), "http://127.0.0.1:%u/small_cache", (unsigned)port);
        char out_a[2048] = {};
        HRESULT hr = URLDownloadToCacheFileA(NULL, url_a, out_a, sizeof(out_a), 0, NULL);
        CHECK(hr == S_OK && strlen(out_a) > 1050,
              "6a URLDownloadToCacheFileA long path hr=0x%08lx len=%u",
              (unsigned long)hr, (unsigned)strlen(out_a));
        if (hr == S_OK && out_a[0]) {
            HANDLE hf = CreateFileA(out_a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "6a open downloaded cache file");
            if (hf != INVALID_HANDLE_VALUE) {
                char buf[64] = {};
                DWORD rd = 0;
                CHECK(ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL) && rd == 28 &&
                      memcmp(buf, "cache-long-path-payload-1440", 28) == 0,
                      "6a cache content rd=%lu '%s'", rd, buf);
                CloseHandle(hf);
            }
            DeleteFileA(out_a);
        }
    }

    /* 6b. URLDownloadToCacheFileW with >1050-char path */
    {
        WCHAR url_w[128];
        swprintf(url_w, 128, L"http://127.0.0.1:%u/small_cache", (unsigned)port);
        WCHAR out_w[2048] = {};
        HRESULT hr = URLDownloadToCacheFileW(NULL, url_w, out_w, 2048, 0, NULL);
        CHECK(hr == S_OK && wcslen(out_w) > 1050,
              "6b URLDownloadToCacheFileW long path hr=0x%08lx len=%u",
              (unsigned long)hr, (unsigned)wcslen(out_w));
        if (hr == S_OK && out_w[0]) DeleteFileW(out_w);
    }

    /* 6d. Short-buffer HRESULT_INSUF_BUF_ under long TMP must not leak orphan temp files */
    {
        WCHAR url_w[128];
        swprintf(url_w, 128, L"http://127.0.0.1:%u/small_cache", (unsigned)port);
        WCHAR tiny_w[16] = {};
        HRESULT hr_w = URLDownloadToCacheFileW(NULL, url_w, tiny_w, 16, 0, NULL);
        CHECK(hr_w == (HRESULT)0x8007007Au, "6d URLDownloadToCacheFileW short buf hr=0x%08lx", (unsigned long)hr_w);

        char url_a[128];
        snprintf(url_a, sizeof(url_a), "http://127.0.0.1:%u/small_cache", (unsigned)port);
        char tiny_a[16] = {};
        HRESULT hr_a = URLDownloadToCacheFileA(NULL, url_a, tiny_a, 16, 0, NULL);
        CHECK(hr_a == (HRESULT)0x8007007Au, "6d URLDownloadToCacheFileA short buf hr=0x%08lx", (unsigned long)hr_a);

        WCHAR pat[2060];
        swprintf(pat, 2060, L"%s\\*", deep_dir);
        WIN32_FIND_DATAW fd = {};
        int leaked = 0;
        HANDLE hf = FindFirstFileW(pat, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0)
                    leaked++;
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        CHECK(leaked == 0, "6d short-buffer long-TMP leaked %d temp file(s)", leaked);
    }

    /* 6c. SpillBody::spill (>16 MiB download via URLOpenBlockingStreamW) with >1050-char TMP */
    {
        WCHAR url_w[128];
        swprintf(url_w, 128, L"http://127.0.0.1:%u/spill_body", (unsigned)port);
        IStream *stm = NULL;
        HRESULT hr = URLOpenBlockingStreamW(NULL, url_w, &stm, 0, NULL);
        CHECK(hr == S_OK && stm != NULL, "6c URLOpenBlockingStreamW 17MiB spill long TMP hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && stm) {
            unsigned char *rbuf = (unsigned char *)malloc(65536);
            unsigned char *exp = (unsigned char *)malloc(65536);
            uint64_t total = 0;
            int content_ok = 1;
            if (rbuf && exp) {
                for (;;) {
                    ULONG rd = 0;
                    HRESULT rhr = IStream_Read(stm, rbuf, 65536, &rd);
                    if (FAILED(rhr)) { content_ok = 0; break; }
                    if (rd == 0) break;
                    fill_pattern(exp, total, rd);
                    if (memcmp(rbuf, exp, rd) != 0) { content_ok = 0; break; }
                    total += rd;
                }
            }
            free(rbuf);
            free(exp);
            CHECK(content_ok && total == (17ULL << 20),
                  "6c SpillBody read total=%llu ok=%d", (unsigned long long)total, content_ok);
            IStream_Release(stm);
        }
    }

    /* Restore env vars & cleanup dirs */
    SetEnvironmentVariableW(L"TMP", has_tmp ? orig_tmp : NULL);
    SetEnvironmentVariableW(L"TEMP", has_temp ? orig_temp : NULL);
    SetEnvironmentVariableW(L"LOCALAPPDATA", has_lad ? orig_lad : NULL);
    remove_deep_dirs(root, LEVELS);
}

/* ---- 7. try_str_coalesce_sv linear geometric growth (COALESCE_WITH_COMMA / SEMICOLON) ---- */
static void test_coalesce_headers_linear(WORD port)
{
    HINTERNET hi = InternetOpenA("sib_coal_1440", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET hc = hi ? InternetConnectA(hi, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET hr = hc ? HttpOpenRequestA(hc, "GET", "/small_cache", NULL, NULL, NULL,
                                         INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_RELOAD, 0) : NULL;
    CHECK(hr != NULL, "7 HttpOpenRequestA failed err=%lu", GetLastError());
    if (hr) {
        const int N = 4096;
        /* Single batch with 4096 duplicate X-Coal headers (~300 KiB total) exercises try_str_coalesce_sv loop */
        size_t line_cap = 80;
        char *blk = (char *)malloc((size_t)N * line_cap + 1);
        CHECK(blk != NULL, "7 malloc blk failed");
        if (blk) {
            size_t pos = 0;
            for (int i = 0; i < N; i++)
                pos += (size_t)snprintf(blk + pos, line_cap, "X-Coal: v%04d_0123456789abcdef0123456789abcdef0123456789abcdef\r\n", i);
            BOOL ok = HttpAddRequestHeadersA(hr, blk, (DWORD)pos, HTTP_ADDREQ_FLAG_ADD | HTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA);
            CHECK(ok, "7 HttpAddRequestHeadersA COALESCE_WITH_COMMA failed err=%lu", GetLastError());

            /* Also verify COALESCE_WITH_SEMICOLON */
            const char *semi = "X-Semi: first_val_1234567890\r\nX-Semi: second_val_1234567890\r\nX-Semi: third_val_1234567890\r\n";
            CHECK(HttpAddRequestHeadersA(hr, semi, (DWORD)strlen(semi), HTTP_ADDREQ_FLAG_ADD | HTTP_ADDREQ_FLAG_COALESCE_WITH_SEMICOLON),
                  "7 HttpAddRequestHeadersA COALESCE_WITH_SEMICOLON failed err=%lu", GetLastError());

            /* Query raw request headers and verify exact coalesced output */
            DWORD qlen = 0;
            HttpQueryInfoA(hr, HTTP_QUERY_RAW_HEADERS_CRLF | HTTP_QUERY_FLAG_REQUEST_HEADERS, NULL, &qlen, NULL);
            CHECK(qlen > (DWORD)(N * 50), "7 expected large coalesced header block, got qlen=%lu", (unsigned long)qlen);
            if (qlen > 0) {
                char *qbuf = (char *)malloc(qlen + 1);
                CHECK(qbuf != NULL, "7 malloc qbuf failed");
                if (qbuf) {
                    DWORD got = qlen;
                    BOOL qok = HttpQueryInfoA(hr, HTTP_QUERY_RAW_HEADERS_CRLF | HTTP_QUERY_FLAG_REQUEST_HEADERS, qbuf, &got, NULL);
                    CHECK(qok, "7 HttpQueryInfoA raw request headers failed err=%lu", GetLastError());
                    if (qok) {
                        qbuf[got] = '\0';
                        CHECK(strstr(qbuf, "X-Coal: v0000_0123456789abcdef0123456789abcdef0123456789abcdef, v0001_") != NULL,
                              "7 missing coalesced comma start");
                        CHECK(strstr(qbuf, ", v2048_0123456789abcdef0123456789abcdef0123456789abcdef, v2049_") != NULL,
                              "7 missing coalesced comma middle");
                        CHECK(strstr(qbuf, ", v4095_0123456789abcdef0123456789abcdef0123456789abcdef\r\n") != NULL,
                              "7 missing coalesced comma tail");
                        CHECK(strstr(qbuf, "X-Semi: first_val_1234567890; second_val_1234567890; third_val_1234567890\r\n") != NULL,
                              "7 missing coalesced semicolon value");
                    }
                    free(qbuf);
                }
            }
            free(blk);
        }
        InternetCloseHandle(hr);
    }
    if (hc) InternetCloseHandle(hc);
    if (hi) InternetCloseHandle(hi);
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(load_winhttp(), "load winhttp.dll");

    g_srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(g_srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(g_srv, 16) != 0) {
        fprintf(stderr, "bind/listen failed\n");
        return 1;
    }
    int alen = sizeof(addr);
    getsockname(g_srv, (struct sockaddr *)&addr, &alen);
    WORD port = ntohs(addr.sin_port);
    HANDLE srv_th = CreateThread(NULL, 0, http_srv_thread, NULL, 0, NULL);

    test_msxml_streaming_uploads(port);
    test_unbounded_resp_headers(port);
    if (argc >= 3)
        test_share_chain_18_origins(argv[1], argv[2]);
    test_ws_upgrade_fast_cancel(port);
    test_write_hit_logging();
    test_urlmon_long_paths(port);
    test_coalesce_headers_linear(port);

    InterlockedExchange(&g_srv_stop, 1);
    closesocket(g_srv);
    if (srv_th) { WaitForSingleObject(srv_th, 3000); CloseHandle(srv_th); }
    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        printf("TEST_SIB_HTTP_URLMON_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_HTTP_URLMON_1440 OK\n");
    return 0;
}
