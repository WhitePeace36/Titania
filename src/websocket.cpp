/*
 * Windows WebSocket Protocol Component API (websocket.dll) — RFC 6455 state machine.
 *
 * Pure protocol engine (no socket I/O): implements all 13 exports for client and server
 * opening handshakes (Sec-WebSocket-Key / Sec-WebSocket-Accept SHA-1 + Base64, subprotocol
 * and extension negotiation) and the full RFC 6455 framing + action queue state machine
 * (FIN, opcodes, 7/16/64-bit lengths, client masking/unmasking, fragmentation, streaming
 * UTF-8 verification, automatic PING->PONG replies, CLOSE handshake, abort & delete).
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/random.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <deque>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

typedef LONG HRESULT;

/* ---- HRESULTs (winerror.h / websocket.h) ---- */
constexpr HRESULT WS_S_OK                            = (HRESULT)0x00000000L;
constexpr HRESULT WS_E_ILLEGAL_METHOD_CALL           = (HRESULT)0x8000000EL;
constexpr HRESULT WS_E_ABORT                         = (HRESULT)0x80004004L;
constexpr HRESULT WS_E_FAIL                          = (HRESULT)0x80004005L;
constexpr HRESULT WS_E_OUTOFMEMORY                   = (HRESULT)0x8007000EL;
constexpr HRESULT WS_E_INVALIDARG                    = (HRESULT)0x80070057L;
constexpr HRESULT WS_E_INSUFFICIENT_BUFFER           = (HRESULT)0x8007007AL;
constexpr HRESULT WS_E_INVALID_PROTOCOL_OPERATION    = (HRESULT)0x83760001L;
constexpr HRESULT WS_E_INVALID_PROTOCOL_FORMAT       = (HRESULT)0x83760002L;
constexpr HRESULT WS_E_PROTOCOL_EXTENSIONS_NOT_SUPP  = (HRESULT)0x83760003L;
constexpr HRESULT WS_E_SUBPROTOCOL_NOT_SUPPORTED     = (HRESULT)0x83760004L;
constexpr HRESULT WS_E_PROTOCOL_VERSION_NOT_SUPP     = (HRESULT)0x83760005L;

/* ---- Windows SDK websocket.h ABI types ---- */
typedef HANDLE WEB_SOCKET_HANDLE;

enum WEB_SOCKET_CLOSE_STATUS : int32_t {
    WEB_SOCKET_SUCCESS_CLOSE_STATUS                 = 1000,
    WEB_SOCKET_ENDPOINT_UNAVAILABLE_CLOSE_STATUS    = 1001,
    WEB_SOCKET_PROTOCOL_ERROR_CLOSE_STATUS          = 1002,
    WEB_SOCKET_INVALID_DATA_TYPE_CLOSE_STATUS       = 1003,
    WEB_SOCKET_EMPTY_CLOSE_STATUS                   = 1005,
    WEB_SOCKET_ABORTED_CLOSE_STATUS                 = 1006,
    WEB_SOCKET_INVALID_PAYLOAD_CLOSE_STATUS         = 1007,
    WEB_SOCKET_POLICY_VIOLATION_CLOSE_STATUS        = 1008,
    WEB_SOCKET_MESSAGE_TOO_BIG_CLOSE_STATUS         = 1009,
    WEB_SOCKET_UNSUPPORTED_EXTENSIONS_CLOSE_STATUS  = 1010,
    WEB_SOCKET_SERVER_ERROR_CLOSE_STATUS            = 1011,
    WEB_SOCKET_SECURE_HANDSHAKE_ERROR_CLOSE_STATUS  = 1015,
};

enum WEB_SOCKET_PROPERTY_TYPE : int32_t {
    WEB_SOCKET_RECEIVE_BUFFER_SIZE_PROPERTY_TYPE        = 0,
    WEB_SOCKET_SEND_BUFFER_SIZE_PROPERTY_TYPE           = 1,
    WEB_SOCKET_DISABLE_MASKING_PROPERTY_TYPE            = 2,
    WEB_SOCKET_ALLOCATED_BUFFER_PROPERTY_TYPE           = 3,
    WEB_SOCKET_DISABLE_UTF8_VERIFICATION_PROPERTY_TYPE  = 4,
    WEB_SOCKET_KEEPALIVE_INTERVAL_PROPERTY_TYPE         = 5,
    WEB_SOCKET_SUPPORTED_VERSIONS_PROPERTY_TYPE         = 6,
};

enum WEB_SOCKET_ACTION_QUEUE : int32_t {
    WEB_SOCKET_SEND_ACTION_QUEUE    = 0x1,
    WEB_SOCKET_RECEIVE_ACTION_QUEUE = 0x2,
    WEB_SOCKET_ALL_ACTION_QUEUE     = 0x3,
};

enum WEB_SOCKET_BUFFER_TYPE : uint32_t {
    WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE       = 0x80000000u,
    WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE      = 0x80000001u,
    WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE     = 0x80000002u,
    WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE    = 0x80000003u,
    WEB_SOCKET_CLOSE_BUFFER_TYPE              = 0x80000004u,
    WEB_SOCKET_PING_PONG_BUFFER_TYPE          = 0x80000005u,
    WEB_SOCKET_UNSOLICITED_PONG_BUFFER_TYPE   = 0x80000006u,
};

enum WEB_SOCKET_ACTION : int32_t {
    WEB_SOCKET_NO_ACTION                        = 0,
    WEB_SOCKET_SEND_TO_NETWORK_ACTION           = 1,
    WEB_SOCKET_INDICATE_SEND_COMPLETE_ACTION    = 2,
    WEB_SOCKET_RECEIVE_FROM_NETWORK_ACTION      = 3,
    WEB_SOCKET_INDICATE_RECEIVE_COMPLETE_ACTION = 4,
};

struct WEB_SOCKET_PROPERTY {
    int32_t Type;
    PVOID   pvValue;
    ULONG   ulValueSize;
};
static_assert(sizeof(WEB_SOCKET_PROPERTY) == (TT_64 ? 24 : 12), "WEB_SOCKET_PROPERTY size");

struct WEB_SOCKET_HTTP_HEADER {
    char  *pcName;
    ULONG  ulNameLength;
    char  *pcValue;
    ULONG  ulValueLength;
};
static_assert(sizeof(WEB_SOCKET_HTTP_HEADER) == (TT_64 ? 32 : 16), "WEB_SOCKET_HTTP_HEADER size");

union WEB_SOCKET_BUFFER {
    struct {
        BYTE  *pbBuffer;
        ULONG  ulBufferLength;
    } Data;
    struct {
        BYTE  *pbReason;
        ULONG  ulReasonLength;
        USHORT usStatus;
    } CloseStatus;
};
static_assert(sizeof(WEB_SOCKET_BUFFER) == (TT_64 ? 16 : 12), "WEB_SOCKET_BUFFER size");

/* RFC 6455 constants */
constexpr const char *WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
constexpr ULONG WS_PROTOCOL_VERSION = 13;
constexpr ULONG WS_DEFAULT_BUF_SIZE = 4096;
constexpr ULONG WS_MIN_BUF_SIZE     = 16;
constexpr ULONG WS_DEFAULT_KEEPALIVE_MS = 30000;

enum {
    OP_CONT   = 0,
    OP_TEXT   = 1,
    OP_BINARY = 2,
    OP_CLOSE  = 8,
    OP_PING   = 9,
    OP_PONG   = 10,
};

/* ---- helpers ---- */
void fill_random(BYTE *dst, size_t n)
{
    if (!n) return;
    if (RAND_bytes(dst, (int)n) == 1) return;
    if (tt_getrandom_full(dst, n)) return;
    uint64_t seed = tt_qpc_100ns() ^ (uint64_t)(uintptr_t)dst;
    for (size_t i = 0; i < n; i++) {
        seed = seed * 6364136223846793005ull + 1442695040888963407ull;
        dst[i] = (BYTE)(seed >> 56);
    }
}

void b64_encode_fixed(const BYTE *in, size_t n, char *out)
{
    static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = kB64[(v >> 18) & 63];
        out[o++] = kB64[(v >> 12) & 63];
        out[o++] = kB64[(v >> 6) & 63];
        out[o++] = kB64[v & 63];
        i += 3;
    }
    if (i < n) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = kB64[(v >> 18) & 63];
        out[o++] = kB64[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? kB64[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
}

bool base64_decode_exact16(std::string_view s)
{
    if (s.size() != 24 || s[22] != '=' || s[23] != '=') return false;
    for (size_t i = 0; i < 22; i++) {
        int v = tt_base64_val((unsigned char)s[i]);
        if (v < 0) return false;
        if (i == 21 && (v & 0x0F) != 0) return false;
    }
    return true;
}

bool compute_accept(std::string_view key, char out[29])
{
    if (key.size() != 24) return false;
    char combined[24 + 36];
    memcpy(combined, key.data(), 24);
    memcpy(combined + 24, WS_GUID, 36);
    BYTE digest[20];
    unsigned int dlen = 0;
    if (!EVP_Digest(combined, sizeof combined, digest, &dlen, EVP_sha1(), nullptr) || dlen != 20)
        return false;
    b64_encode_fixed(digest, 20, out);
    return true;
}

std::string_view trim_ows(std::string_view s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
    return s.substr(a, b - a);
}

bool iequals(std::string_view a, const char *b)
{
    return b && tt_ascii_ieq(a, std::string_view(b));
}

template <class Fn>
void for_each_comma_token(std::string_view s, Fn &&fn)
{
    size_t pos = 0;
    while (pos <= s.size()) {
        size_t comma = s.find(',', pos);
        size_t end = comma == std::string_view::npos ? s.size() : comma;
        std::string_view tok = trim_ows(s.substr(pos, end - pos));
        if (!tok.empty() && !fn(tok)) return;
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
}

std::string_view ext_base_name(std::string_view ext)
{
    size_t semi = ext.find(';');
    return trim_ows(semi == std::string_view::npos ? ext : ext.substr(0, semi));
}

bool valid_token_str(std::string_view s)
{
    if (s.empty()) return false;
    for (unsigned char c : s)
        if (c <= 0x20 || c >= 0x7F || c == ',' || c == ';' || c == '"' || c == '\\') return false;
    return true;
}

/* Streaming RFC 3629 / RFC 6455 §8.1 UTF-8 validator (fail-fast on invalid 2nd byte:
 * rejects overlongs, UTF-16 surrogates, and codepoints > U+10FFFF immediately). */
struct Utf8State {
    uint8_t expect = 0;
    uint8_t lo = 0x80;
    uint8_t hi = 0xBF;

    void reset() { expect = 0; lo = 0x80; hi = 0xBF; }

    bool feed(const BYTE *p, size_t n)
    {
        for (size_t i = 0; i < n; i++) {
            BYTE b = p[i];
            if (expect == 0) {
                if (b < 0x80) continue;
                else if (b >= 0xC2 && b <= 0xDF) { expect = 1; lo = 0x80; hi = 0xBF; }
                else if (b == 0xE0) { expect = 2; lo = 0xA0; hi = 0xBF; }
                else if ((b >= 0xE1 && b <= 0xEC) || (b >= 0xEE && b <= 0xEF)) { expect = 2; lo = 0x80; hi = 0xBF; }
                else if (b == 0xED) { expect = 2; lo = 0x80; hi = 0x9F; }
                else if (b == 0xF0) { expect = 3; lo = 0x90; hi = 0xBF; }
                else if (b >= 0xF1 && b <= 0xF3) { expect = 3; lo = 0x80; hi = 0xBF; }
                else if (b == 0xF4) { expect = 3; lo = 0x80; hi = 0x8F; }
                else return false;
            } else {
                if (b < lo || b > hi) return false;
                lo = 0x80;
                hi = 0xBF;
                expect--;
            }
        }
        return true;
    }

    bool finish() const { return expect == 0; }
};

bool valid_utf8_complete(const BYTE *p, size_t n)
{
    Utf8State st;
    return st.feed(p, n) && st.finish();
}

bool valid_wire_close_code(USHORT code)
{
    if (code < 1000) return false;
    if (code == 1004 || code == 1005 || code == 1006 || code == 1015) return false;
    if (code >= 1016 && code <= 2999) return false;
    if (code >= 5000) return false;
    return true;
}

/* ---- Handle state ---- */
enum WsState {
    WS_CREATED = 0,
    WS_HANDSHAKE_STARTED = 1,
    WS_OPEN = 2,
};

struct WsGuestBuf {
    BYTE *p = nullptr;
    size_t n = 0;
    WsGuestBuf() = default;
    WsGuestBuf(WsGuestBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    WsGuestBuf &operator=(WsGuestBuf &&o) noexcept {
        if (this != &o) { tt_heap_free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    WsGuestBuf(const WsGuestBuf &) = delete;
    WsGuestBuf &operator=(const WsGuestBuf &) = delete;
    ~WsGuestBuf() { tt_heap_free(p); }
    void reset() { tt_heap_free(p); p = nullptr; n = 0; }
    bool alloc(size_t sz) {
        BYTE *q = (BYTE *)tt_heap_alloc(sz ? sz : 1, false);
        if (!q) return false;
        tt_heap_free(p);
        p = q;
        n = sz;
        return true;
    }
    BYTE *data() const { return p; }
    size_t size() const { return n; }
};

struct SendItem {
    WsGuestBuf wire;
    size_t wire_offset = 0;
    WEB_SOCKET_BUFFER_TYPE buf_type = WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
    PVOID app_ctx = nullptr;
    bool is_internal = false;
};

struct RecvReq {
    BYTE *caller_buf = nullptr;
    ULONG caller_len = 0;
    PVOID app_ctx = nullptr;
};

enum ActionKind {
    ACT_NONE = 0,
    ACT_SEND_NET = 1,
    ACT_SEND_DONE = 2,
    ACT_RECV_NET = 3,
    ACT_RECV_DONE = 4,
};

struct WsHandle {
    static constexpr uint32_t MAGIC = 0x57534F43u; /* 'WSOC' */
    uint32_t magic = MAGIC;
    std::atomic<int> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    bool is_client = true;
    bool aborted = false;
    bool deleted = false;
    WsState state = WS_CREATED;

    /* Properties */
    ULONG recv_buf_size = WS_DEFAULT_BUF_SIZE;
    ULONG send_buf_size = WS_DEFAULT_BUF_SIZE;
    ULONG keepalive_ms = WS_DEFAULT_KEEPALIVE_MS;
    bool disable_masking = false;
    bool disable_utf8 = false;

    /* Handshake state */
    std::string expected_accept;
    std::vector<std::string> client_subprotocols;
    std::vector<std::string> client_extensions;
    WsGuestBuf hdr_slab;
    ULONG hdr_count = 0;

    /* Send state */
    int tx_frag_op = 0;
    bool close_sent = false;
    Utf8State tx_utf8;
    std::deque<SendItem> send_queue;
    bool has_pending_pong = false;
    std::vector<BYTE> pending_pong_payload;
    bool send_in_flight = false;
    ActionKind send_act_kind = ACT_NONE;
    uintptr_t send_act_token = 0;
    size_t send_act_requested = 0;
    WsGuestBuf aborted_send_wire;
    uintptr_t aborted_send_token = 0;

    /* Receive state */
    std::deque<RecvReq> recv_queue;
    WsGuestBuf rx_net_buf;
    WsGuestBuf rx_out_buf;
    tt::TryBuf rx_raw;
    size_t rx_raw_pos = 0;
    bool rx_eof = false;
    HRESULT rx_proto_err = WS_S_OK;

    bool rx_in_frame = false;
    int rx_frame_op = 0;
    bool rx_frame_fin = true;
    bool rx_frame_masked = false;
    BYTE rx_mask_key[4] = {};
    ULONGLONG rx_frame_remaining = 0;
    ULONGLONG rx_frame_offset = 0;
    int rx_msg_op = 0;
    Utf8State rx_utf8;
    bool rx_close_received = false;
    bool rx_close_delivered = false;

    bool recv_in_flight = false;
    ActionKind recv_act_kind = ACT_NONE;
    uintptr_t recv_act_token = 0;
    bool recv_act_was_close = false;

    uintptr_t next_token = 1;

    ~WsHandle() { pthread_mutex_destroy(&mu); }
};

pthread_mutex_t g_map_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, WsHandle *> *g_hmap = nullptr;
uintptr_t g_hnext = 0x50000;

WsHandle *ws_ref(WsHandle *h) { if (h) h->refs.fetch_add(1, std::memory_order_relaxed); return h; }
void ws_unref(WsHandle *h)
{
    if (h && h->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        tt::kill_magic(h->magic);
        delete h;
    }
}

struct WsRef {
    WsHandle *p = nullptr;
    WsRef() = default;
    explicit WsRef(WsHandle *h) : p(h) {}
    WsRef(const WsRef &) = delete;
    WsRef &operator=(const WsRef &) = delete;
    ~WsRef() { ws_unref(p); }
    explicit operator bool() const { return p != nullptr; }
    WsHandle *operator->() const { return p; }
    WsHandle *get() const { return p; }
};

WsRef ws_get(WEB_SOCKET_HANDLE hh)
{
    WsHandle *h = nullptr;
    {
        tt::SysvScopedLock lk(g_map_mu);
        if (g_hmap) {
            auto it = g_hmap->find((uintptr_t)hh);
            if (it != g_hmap->end() && !it->second->deleted)
                h = ws_ref(it->second);
        }
    }
    return WsRef(h);
}

WEB_SOCKET_HANDLE ws_publish(WsHandle *h)
{
    tt::SysvScopedLock lk(g_map_mu);
    if (!g_hmap) g_hmap = new (std::nothrow) std::unordered_map<uintptr_t, WsHandle *>();
    if (!g_hmap) return nullptr;
    uintptr_t id = ++g_hnext;
    (*g_hmap)[id] = h;
    return (WEB_SOCKET_HANDLE)id;
}

WsHandle *ws_detach(WEB_SOCKET_HANDLE hh)
{
    WsHandle *h = nullptr;
    tt::SysvScopedLock lk(g_map_mu);
    if (g_hmap) {
        auto it = g_hmap->find((uintptr_t)hh);
        if (it != g_hmap->end()) {
            h = it->second;
            h->deleted = true;
            g_hmap->erase(it);
        }
    }
    return h;
}

struct ParsedWsProps {
    ULONG recv_buf_size = 4096;
    ULONG send_buf_size = 4096;
    bool disable_masking = false;
    bool disable_utf8 = false;
    ULONG keepalive_ms = 30000;
};

HRESULT parse_properties(ParsedWsProps &out, const WEB_SOCKET_PROPERTY *props, ULONG count)
{
    if (count == 0) return WS_S_OK;
    size_t bytes = 0;
    if (!props || !tt::checked_mul((size_t)count, sizeof(WEB_SOCKET_PROPERTY), &bytes) ||
        !tt_mem_readable(props, bytes))
        return WS_E_INVALIDARG;
    for (ULONG i = 0; i < count; i++) {
        WEB_SOCKET_PROPERTY p{};
        if (!tt_peek_copy(&p, &props[i], sizeof p)) return WS_E_INVALIDARG;
        switch (p.Type) {
        case WEB_SOCKET_RECEIVE_BUFFER_SIZE_PROPERTY_TYPE: {
            ULONG v = 0;
            if (!p.pvValue || p.ulValueSize != sizeof(ULONG) || !tt_peek_copy(&v, p.pvValue, sizeof v))
                return WS_E_INVALIDARG;
            if (v < WS_MIN_BUF_SIZE) return WS_E_INVALIDARG;
            out.recv_buf_size = v;
            break;
        }
        case WEB_SOCKET_SEND_BUFFER_SIZE_PROPERTY_TYPE: {
            ULONG v = 0;
            if (!p.pvValue || p.ulValueSize != sizeof(ULONG) || !tt_peek_copy(&v, p.pvValue, sizeof v))
                return WS_E_INVALIDARG;
            if (v < WS_MIN_BUF_SIZE) return WS_E_INVALIDARG;
            out.send_buf_size = v;
            break;
        }
        case WEB_SOCKET_DISABLE_MASKING_PROPERTY_TYPE: {
            BOOL v = 0;
            if (!p.pvValue || p.ulValueSize != sizeof(BOOL) || !tt_peek_copy(&v, p.pvValue, sizeof v))
                return WS_E_INVALIDARG;
            out.disable_masking = (v != 0);
            break;
        }
        case WEB_SOCKET_ALLOCATED_BUFFER_PROPERTY_TYPE: {
            if (!p.pvValue || p.ulValueSize == 0) return WS_E_INVALIDARG;
            break;
        }
        case WEB_SOCKET_DISABLE_UTF8_VERIFICATION_PROPERTY_TYPE: {
            BOOL v = 0;
            if (!p.pvValue || p.ulValueSize != sizeof(BOOL) || !tt_peek_copy(&v, p.pvValue, sizeof v))
                return WS_E_INVALIDARG;
            out.disable_utf8 = (v != 0);
            break;
        }
        case WEB_SOCKET_KEEPALIVE_INTERVAL_PROPERTY_TYPE: {
            ULONG v = 0;
            if (!p.pvValue || p.ulValueSize != sizeof(ULONG) || !tt_peek_copy(&v, p.pvValue, sizeof v))
                return WS_E_INVALIDARG;
            out.keepalive_ms = v;
            break;
        }
        default:
            return WS_E_INVALIDARG;
        }
    }
    return WS_S_OK;
}

bool build_header_array(WsHandle *h, const std::pair<std::string_view, std::string_view> *pairs, size_t count)
{
    h->hdr_slab.reset();
    h->hdr_count = 0;
    if (!count) return true;
    size_t arr_bytes = 0;
    if (!tt::checked_mul<size_t>(count, sizeof(WEB_SOCKET_HTTP_HEADER), &arr_bytes)) return false;
    size_t total = arr_bytes;
    for (size_t i = 0; i < count; i++) {
        size_t n1 = 0, n2 = 0;
        if (!tt::checked_add<size_t>(pairs[i].first.size(), 1u, &n1) ||
            !tt::checked_add<size_t>(pairs[i].second.size(), 1u, &n2) ||
            !tt::checked_add<size_t>(total, n1, &total) ||
            !tt::checked_add<size_t>(total, n2, &total))
            return false;
    }
    if (!h->hdr_slab.alloc(total)) return false;
    auto *arr = reinterpret_cast<WEB_SOCKET_HTTP_HEADER *>(h->hdr_slab.data());
    char *strp = reinterpret_cast<char *>(h->hdr_slab.data() + arr_bytes);
    for (size_t i = 0; i < count; i++) {
        std::string_view nm = pairs[i].first;
        std::string_view vl = pairs[i].second;
        memcpy(strp, nm.data(), nm.size());
        strp[nm.size()] = '\0';
        arr[i].pcName = strp;
        arr[i].ulNameLength = (ULONG)nm.size();
        strp += nm.size() + 1;

        memcpy(strp, vl.data(), vl.size());
        strp[vl.size()] = '\0';
        arr[i].pcValue = strp;
        arr[i].ulValueLength = (ULONG)vl.size();
        strp += vl.size() + 1;
    }
    h->hdr_count = (ULONG)count;
    return true;
}

bool build_wire_frame(int op, bool fin, bool mask, const BYTE *payload, size_t len, WsGuestBuf &out)
{
    size_t hdr_len = 2 + (len < 126 ? 0 : (len < 65536 ? 2 : 8)) + (mask ? 4 : 0);
    if (len > SIZE_MAX - hdr_len) return false;
    BYTE hdr[14];
    size_t at = 0;
    hdr[at++] = (BYTE)((fin ? 0x80u : 0u) | (unsigned)(op & 0x0F));
    BYTE mbit = mask ? 0x80u : 0u;
    if (len < 126) {
        hdr[at++] = (BYTE)(mbit | (BYTE)len);
    } else if (len < 65536) {
        hdr[at++] = (BYTE)(mbit | 126u);
        hdr[at++] = (BYTE)(len >> 8);
        hdr[at++] = (BYTE)(len & 0xFFu);
    } else {
        hdr[at++] = (BYTE)(mbit | 127u);
        uint64_t n64 = (uint64_t)len;
        for (int i = 7; i >= 0; i--) hdr[at++] = (BYTE)(n64 >> (i * 8));
    }
    BYTE key[4] = {};
    if (mask) {
        fill_random(key, 4);
        memcpy(hdr + at, key, 4);
        at += 4;
    }
    if (!out.alloc(at + len)) return false;
    memcpy(out.data(), hdr, at);
    if (len) {
        BYTE *dst = out.data() + at;
        memcpy(dst, payload, len);
        if (mask) {
            for (size_t i = 0; i < len; i++) dst[i] ^= key[i & 3];
        }
    }
    return true;
}

static size_t g_ws_max_rx_raw = 0;
static WINAPI __attribute__((noinline, cold)) size_t ws_max_rx_raw_init_slow()
{
    size_t cap = SIZE_MAX;
    if (getenv("TITANIA_TEST_HOOKS")) {
        if (const char *s = getenv("TITANIA_TEST_WS_RX_MAX")) {
            unsigned long long v = strtoull(s, nullptr, 10);
            if (v > 0 && v < SIZE_MAX) cap = (size_t)v;
        }
    }
    __atomic_store_n(&g_ws_max_rx_raw, cap, __ATOMIC_RELAXED);
    return cap;
}
size_t ws_max_rx_raw()
{
    size_t cap = __atomic_load_n(&g_ws_max_rx_raw, __ATOMIC_RELAXED);
    return __builtin_expect(cap != 0, 1) ? cap : ws_max_rx_raw_init_slow();
}

void compact_rx_raw(WsHandle *h)
{
    if (h->rx_raw_pos == 0) return;
    if (h->rx_raw_pos >= h->rx_raw.size()) {
        h->rx_raw = tt::TryBuf();
        h->rx_raw_pos = 0;
    } else if (h->rx_raw_pos >= 65536) {
        h->rx_raw.drop_front(h->rx_raw_pos);
        h->rx_raw_pos = 0;
    }
}

uintptr_t alloc_action_token(WsHandle *h)
{
    uintptr_t t = h->next_token++;
    if (t == 0) t = h->next_token++;
    return t;
}

HRESULT emit_send_action(WsHandle *h, WEB_SOCKET_BUFFER *bufs, ULONG *buf_count,
                         WEB_SOCKET_ACTION *action, WEB_SOCKET_BUFFER_TYPE *buf_type,
                         PVOID *app_ctx, PVOID *act_ctx)
{
    if (h->send_in_flight) return WS_S_OK;
    /* Promote a coalesced automatic PONG only at a frame boundary (never splice into a
     * partially-transmitted frame whose wire_offset > 0). */
    if (h->has_pending_pong && (h->send_queue.empty() || h->send_queue.front().wire_offset == 0)) {
        SendItem pong;
        bool built = build_wire_frame(OP_PONG, true, h->is_client && !h->disable_masking,
                                      h->pending_pong_payload.data(), h->pending_pong_payload.size(), pong.wire);
        pong.buf_type = WEB_SOCKET_PING_PONG_BUFFER_TYPE;
        pong.app_ctx = nullptr;
        pong.is_internal = true;
        if (built && pong.wire.size()) {
            if (!tt::try_deque_push_ok(h->send_queue)) return WS_E_OUTOFMEMORY;
            h->has_pending_pong = false;
            h->pending_pong_payload.clear();
            h->send_queue.push_front(std::move(pong));
        } else {
            h->has_pending_pong = false;
            h->pending_pong_payload.clear();
        }
    }
    while (!h->send_queue.empty()) {
        SendItem &it = h->send_queue.front();
        if (it.wire_offset < it.wire.size()) {
            if (*buf_count < 1) {
                *buf_count = 1;
                return WS_E_INSUFFICIENT_BUFFER;
            }
            size_t rem = it.wire.size() - it.wire_offset;
            size_t chunk = std::min<size_t>(rem, h->send_buf_size);
            bufs[0].Data.pbBuffer = it.wire.data() + it.wire_offset;
            bufs[0].Data.ulBufferLength = (ULONG)chunk;
            *buf_count = 1;
            *action = WEB_SOCKET_SEND_TO_NETWORK_ACTION;
            if (buf_type) *buf_type = it.buf_type;
            if (app_ctx) *app_ctx = it.app_ctx;
            h->send_in_flight = true;
            h->send_act_kind = ACT_SEND_NET;
            h->send_act_requested = chunk;
            h->send_act_token = alloc_action_token(h);
            *act_ctx = (PVOID)h->send_act_token;
            return WS_S_OK;
        }
        /* Wire fully sent; non-internal items indicate send complete */
        if (!it.is_internal) {
            *buf_count = 0;
            *action = WEB_SOCKET_INDICATE_SEND_COMPLETE_ACTION;
            if (buf_type) *buf_type = it.buf_type;
            if (app_ctx) *app_ctx = it.app_ctx;
            h->send_in_flight = true;
            h->send_act_kind = ACT_SEND_DONE;
            h->send_act_requested = 0;
            h->send_act_token = alloc_action_token(h);
            *act_ctx = (PVOID)h->send_act_token;
            return WS_S_OK;
        }
        h->send_queue.pop_front();
    }
    return WS_S_OK;
}

void enqueue_internal_pong(WsHandle *h, const BYTE *payload, size_t len)
{
    if (h->close_sent) return;
    /* RFC 6455 §5.5.2: coalesce multiple unacknowledged PINGs into the latest payload so
     * a peer flooding PINGs cannot grow memory unboundedly, and emit only at frame boundaries. */
    h->pending_pong_payload.assign(payload, payload + len);
    h->has_pending_pong = true;
}

struct StagedRecvCopy {
    BYTE *dst = nullptr;
    std::unique_ptr<BYTE[]> data;
    size_t len = 0;
};

HRESULT emit_recv_action(WsHandle *h, bool allow_send_fallback,
                         WEB_SOCKET_BUFFER *bufs, ULONG *buf_count,
                         WEB_SOCKET_ACTION *action, WEB_SOCKET_BUFFER_TYPE *buf_type,
                         PVOID *app_ctx, PVOID *act_ctx, StagedRecvCopy *staged)
{
    if (h->recv_in_flight || h->recv_queue.empty()) return WS_S_OK;
    if (h->rx_close_received || h->rx_close_delivered) {
        h->recv_queue.clear();
        return WS_S_OK;
    }
    if (h->rx_proto_err != WS_S_OK) return h->rx_proto_err;

    RecvReq &req = h->recv_queue.front();
    bool queued_pong = false;

    for (;;) {
        size_t avail = h->rx_raw.size() - h->rx_raw_pos;
        if (!h->rx_in_frame) {
            if (avail < 2) break;
            const BYTE *p = (const BYTE *)h->rx_raw.data() + h->rx_raw_pos;
            BYTE b0 = p[0], b1 = p[1];
            bool fin = (b0 & 0x80u) != 0;
            BYTE rsv = (BYTE)(b0 & 0x70u);
            int op = b0 & 0x0F;
            bool masked = (b1 & 0x80u) != 0;
            uint64_t len7 = b1 & 0x7Fu;

            if (rsv != 0) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
            if (h->is_client && masked) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
            if (!h->is_client && !h->disable_masking && !masked) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }

            size_t ext = (len7 == 126) ? 2 : (len7 == 127 ? 8 : 0);
            size_t hdr_need = 2 + ext + (masked ? 4 : 0);
            if (avail < hdr_need) break;

            uint64_t plen = len7;
            if (len7 == 126) {
                plen = ((uint64_t)p[2] << 8) | p[3];
                if (plen < 126) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
            } else if (len7 == 127) {
                if (p[2] & 0x80u) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
                plen = 0;
                for (int i = 0; i < 8; i++) plen = (plen << 8) | p[2 + i];
                if (plen < 65536) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
            }

            bool is_ctrl = (op >= 8);
            bool valid_op = (op == OP_CONT || op == OP_TEXT || op == OP_BINARY ||
                             op == OP_CLOSE || op == OP_PING || op == OP_PONG);
            if (!valid_op) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
            if (is_ctrl) {
                if (!fin || plen > 125) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
            } else {
                if (op == OP_TEXT || op == OP_BINARY) {
                    if (h->rx_msg_op != 0) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
                } else { /* OP_CONT */
                    if (h->rx_msg_op == 0) { h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT; return h->rx_proto_err; }
                }
            }

            if (masked) memcpy(h->rx_mask_key, p + 2 + ext, 4);
            h->rx_raw_pos += hdr_need;
            h->rx_in_frame = true;
            h->rx_frame_op = op;
            h->rx_frame_fin = fin;
            h->rx_frame_masked = masked;
            h->rx_frame_remaining = plen;
            h->rx_frame_offset = 0;
            if (op == OP_TEXT || op == OP_BINARY) {
                h->rx_msg_op = op;
                h->rx_utf8.reset();
            }
            compact_rx_raw(h);
            avail = h->rx_raw.size() - h->rx_raw_pos;
        }

        /* Control frame: must have complete payload (<= 125 bytes) before acting */
        if (h->rx_frame_op >= 8) {
            if (avail < (size_t)h->rx_frame_remaining) break;
            BYTE ctrl[125];
            size_t clen = (size_t)h->rx_frame_remaining;
            if (clen) {
                memcpy(ctrl, h->rx_raw.data() + h->rx_raw_pos, clen);
                if (h->rx_frame_masked) {
                    for (size_t i = 0; i < clen; i++) ctrl[i] ^= h->rx_mask_key[i & 3];
                }
                h->rx_raw_pos += clen;
                compact_rx_raw(h);
            }
            int op = h->rx_frame_op;
            h->rx_in_frame = false;
            h->rx_frame_remaining = 0;

            if (op == OP_PING) {
                enqueue_internal_pong(h, ctrl, clen);
                queued_pong = true;
                continue;
            }
            if (op == OP_PONG) {
                continue;
            }
            /* OP_CLOSE */
            if (clen == 1) {
                h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT;
                return h->rx_proto_err;
            }
            USHORT code = WEB_SOCKET_EMPTY_CLOSE_STATUS;
            size_t rlen = 0;
            if (clen >= 2) {
                code = (USHORT)(((USHORT)ctrl[0] << 8) | ctrl[1]);
                if (!valid_wire_close_code(code)) {
                    h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT;
                    return h->rx_proto_err;
                }
                rlen = clen - 2;
                if (rlen && !h->disable_utf8 && !valid_utf8_complete(ctrl + 2, rlen)) {
                    h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT;
                    return h->rx_proto_err;
                }
            }
            BYTE *rptr = nullptr;
            if (rlen) {
                if (req.caller_buf && req.caller_len >= rlen) {
                    std::unique_ptr<BYTE[]> sb(new (std::nothrow) BYTE[rlen]);
                    if (!sb) return WS_E_OUTOFMEMORY;
                    memcpy(sb.get(), ctrl + 2, rlen);
                    staged->dst = req.caller_buf;
                    staged->data = std::move(sb);
                    staged->len = rlen;
                    rptr = req.caller_buf;
                } else {
                    if (h->rx_out_buf.size() < rlen && !h->rx_out_buf.alloc(rlen))
                        return WS_E_OUTOFMEMORY;
                    memcpy(h->rx_out_buf.data(), ctrl + 2, rlen);
                    rptr = h->rx_out_buf.data();
                }
            }
            bufs[0].CloseStatus.pbReason = rptr;
            bufs[0].CloseStatus.ulReasonLength = (ULONG)rlen;
            bufs[0].CloseStatus.usStatus = code;
            *buf_count = 1;
            *action = WEB_SOCKET_INDICATE_RECEIVE_COMPLETE_ACTION;
            if (buf_type) *buf_type = WEB_SOCKET_CLOSE_BUFFER_TYPE;
            if (app_ctx) *app_ctx = req.app_ctx;
            h->rx_close_received = true;
            h->recv_in_flight = true;
            h->recv_act_kind = ACT_RECV_DONE;
            h->recv_act_was_close = true;
            h->recv_act_token = alloc_action_token(h);
            *act_ctx = (PVOID)h->recv_act_token;
            return WS_S_OK;
        }

        /* Data frame (OP_TEXT / OP_BINARY / OP_CONT) */
        if (h->rx_frame_remaining == 0) {
            bool is_final = h->rx_frame_fin;
            if (is_final && h->rx_msg_op == OP_TEXT && !h->disable_utf8 && !h->rx_utf8.finish()) {
                h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT;
                return h->rx_proto_err;
            }
            WEB_SOCKET_BUFFER_TYPE bt = (h->rx_msg_op == OP_TEXT)
                ? (is_final ? WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE : WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE)
                : (is_final ? WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE : WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE);
            h->rx_in_frame = false;
            if (is_final) h->rx_msg_op = 0;

            bufs[0].Data.pbBuffer = req.caller_buf;
            bufs[0].Data.ulBufferLength = 0;
            *buf_count = 1;
            *action = WEB_SOCKET_INDICATE_RECEIVE_COMPLETE_ACTION;
            if (buf_type) *buf_type = bt;
            if (app_ctx) *app_ctx = req.app_ctx;
            h->recv_in_flight = true;
            h->recv_act_kind = ACT_RECV_DONE;
            h->recv_act_was_close = false;
            h->recv_act_token = alloc_action_token(h);
            *act_ctx = (PVOID)h->recv_act_token;
            return WS_S_OK;
        }

        if (avail == 0) break;

        size_t cap = req.caller_buf ? (size_t)req.caller_len : (size_t)h->recv_buf_size;
        size_t take = (size_t)std::min<uint64_t>(std::min<uint64_t>(avail, h->rx_frame_remaining), cap);
        BYTE *work = nullptr;
        BYTE *out_ptr = nullptr;
        std::unique_ptr<BYTE[]> sb;
        if (req.caller_buf) {
            sb.reset(new (std::nothrow) BYTE[take]);
            if (!sb) return WS_E_OUTOFMEMORY;
            work = sb.get();
            out_ptr = req.caller_buf;
        } else {
            if (h->rx_out_buf.size() < take && !h->rx_out_buf.alloc(take))
                return WS_E_OUTOFMEMORY;
            work = h->rx_out_buf.data();
            out_ptr = work;
        }
        memcpy(work, h->rx_raw.data() + h->rx_raw_pos, take);
        if (h->rx_frame_masked) {
            for (size_t i = 0; i < take; i++)
                work[i] ^= h->rx_mask_key[(h->rx_frame_offset + i) & 3];
        }
        if (h->rx_msg_op == OP_TEXT && !h->disable_utf8) {
            if (!h->rx_utf8.feed(work, take)) {
                h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT;
                return h->rx_proto_err;
            }
        }
        h->rx_raw_pos += take;
        h->rx_frame_offset += take;
        h->rx_frame_remaining -= take;
        compact_rx_raw(h);

        bool is_final = h->rx_frame_fin && (h->rx_frame_remaining == 0);
        if (is_final && h->rx_msg_op == OP_TEXT && !h->disable_utf8 && !h->rx_utf8.finish()) {
            h->rx_proto_err = WS_E_INVALID_PROTOCOL_FORMAT;
            return h->rx_proto_err;
        }
        if (req.caller_buf) {
            staged->dst = req.caller_buf;
            staged->data = std::move(sb);
            staged->len = take;
        }
        WEB_SOCKET_BUFFER_TYPE bt = (h->rx_msg_op == OP_TEXT)
            ? (is_final ? WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE : WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE)
            : (is_final ? WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE : WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE);
        if (h->rx_frame_remaining == 0) h->rx_in_frame = false;
        if (is_final) h->rx_msg_op = 0;

        bufs[0].Data.pbBuffer = out_ptr;
        bufs[0].Data.ulBufferLength = (ULONG)take;
        *buf_count = 1;
        *action = WEB_SOCKET_INDICATE_RECEIVE_COMPLETE_ACTION;
        if (buf_type) *buf_type = bt;
        if (app_ctx) *app_ctx = req.app_ctx;
        h->recv_in_flight = true;
        h->recv_act_kind = ACT_RECV_DONE;
        h->recv_act_was_close = false;
        h->recv_act_token = alloc_action_token(h);
        *act_ctx = (PVOID)h->recv_act_token;
        return WS_S_OK;
    }

    /* If a PING just queued an automatic PONG and caller asked for ALL queues, flush PONG first */
    if (queued_pong && allow_send_fallback && !h->send_in_flight &&
        (h->has_pending_pong || !h->send_queue.empty())) {
        return emit_send_action(h, bufs, buf_count, action, buf_type, app_ctx, act_ctx);
    }

    if (h->rx_eof) return WS_E_FAIL;

    /* Need more wire bytes from network */
    if (h->rx_net_buf.size() < h->recv_buf_size && !h->rx_net_buf.alloc(h->recv_buf_size))
        return WS_E_OUTOFMEMORY;
    bufs[0].Data.pbBuffer = h->rx_net_buf.data();
    bufs[0].Data.ulBufferLength = (ULONG)h->recv_buf_size;
    *buf_count = 1;
    *action = WEB_SOCKET_RECEIVE_FROM_NETWORK_ACTION;
    if (app_ctx) *app_ctx = nullptr;
    h->recv_in_flight = true;
    h->recv_act_kind = ACT_RECV_NET;
    h->recv_act_was_close = false;
    h->recv_act_token = alloc_action_token(h);
    *act_ctx = (PVOID)h->recv_act_token;
    return WS_S_OK;
}

} // namespace

/* ---- 13 exported APIs ---- */

static HRESULT snap_ws_headers(const WEB_SOCKET_HTTP_HEADER *hdrs, ULONG count,
                               std::vector<std::pair<std::string, std::string>> &out, bool &bad_content)
{
    bad_content = false;
    std::vector<std::pair<std::string, std::string>>().swap(out);
    if (!count) return WS_S_OK;
    size_t bytes = 0;
    if (!hdrs || !tt::checked_mul<size_t>(count, sizeof *hdrs, &bytes) || !tt_mem_readable(hdrs, bytes))
        return WS_E_INVALIDARG;
    struct Slice { size_t n_off, n_len, v_off, v_len; };
    tt::TryBuf slice_tb;
    tt::TryBuf buf;
    size_t total_bytes = 0;
    for (ULONG i = 0; i < count; i++) {
        WEB_SOCKET_HTTP_HEADER h{};
        if (!tt_peek_copy(&h, &hdrs[i], sizeof h)) return WS_E_INVALIDARG;
        if (!h.pcName || h.ulNameLength == 0 || (h.ulValueLength > 0 && !h.pcValue)) {
            bad_content = true;
            return WS_S_OK;
        }
        size_t next_tot = 0;
        if (!tt::checked_add<size_t>(total_bytes, h.ulNameLength, &next_tot) ||
            !tt::checked_add<size_t>(next_tot, h.ulValueLength, &next_tot))
            return WS_E_INVALIDARG;
        if (!tt_mem_readable(h.pcName, h.ulNameLength) ||
            (h.ulValueLength > 0 && !tt_mem_readable(h.pcValue, h.ulValueLength)))
            return WS_E_INVALIDARG;
        size_t n_off = buf.size();
        if (!buf.append(h.pcName, h.ulNameLength)) return WS_E_OUTOFMEMORY;
        size_t v_off = buf.size();
        if (h.ulValueLength > 0 && !buf.append(h.pcValue, h.ulValueLength)) return WS_E_OUTOFMEMORY;
        Slice sl = { n_off, h.ulNameLength, v_off, h.ulValueLength };
        if (!slice_tb.append(&sl, sizeof sl)) return WS_E_OUTOFMEMORY;
        total_bytes = next_tot;
    }
    size_t n_slices = slice_tb.size() / sizeof(Slice);
    size_t vec_bytes = 0, nul_bytes = 0, probe_bytes = 0;
    if (n_slices > out.max_size() || total_bytes >= std::string().max_size() ||
        !tt::checked_mul<size_t>(n_slices, sizeof(out[0]), &vec_bytes) ||
        !tt::checked_mul<size_t>(n_slices, 2u, &nul_bytes) ||
        !tt::checked_add<size_t>(vec_bytes, total_bytes, &probe_bytes) ||
        !tt::checked_add<size_t>(probe_bytes, nul_bytes, &probe_bytes) ||
        !tt::try_alloc_probe(probe_bytes))
        return WS_E_OUTOFMEMORY;
    out.reserve(n_slices);
    const Slice *sp = (const Slice *)slice_tb.data();
    for (size_t i = 0; i < n_slices; i++) {
        out.emplace_back(std::string(buf.data() + sp[i].n_off, sp[i].n_len),
                         sp[i].v_len ? std::string(buf.data() + sp[i].v_off, sp[i].v_len) : std::string());
    }
    return WS_S_OK;
}

static HRESULT snap_ws_cstrs(const char **arr, ULONG count, std::vector<std::string> &out, bool &bad_content)
{
    bad_content = false;
    std::vector<std::string>().swap(out);
    if (!count) return WS_S_OK;
    size_t bytes = 0;
    if (!arr || !tt::checked_mul<size_t>(count, sizeof *arr, &bytes) || !tt_mem_readable(arr, bytes))
        return WS_E_INVALIDARG;
    for (ULONG i = 0; i < count; i++) {
        const char *s = nullptr;
        if (!tt_peek_copy(&s, &arr[i], sizeof s)) { std::vector<std::string>().swap(out); return WS_E_INVALIDARG; }
        if (!s) { std::vector<std::string>().swap(out); bad_content = true; return WS_S_OK; }
        std::string item;
        tt_probe_str_status st = tt_peek_cstr_u8(s, item, SIZE_MAX, false);
        if (st == TT_PROBE_STR_OOM) { std::vector<std::string>().swap(out); return WS_E_OUTOFMEMORY; }
        if (st != TT_PROBE_STR_OK) { std::vector<std::string>().swap(out); return WS_E_INVALIDARG; }
        if (!tt::try_vec_grow(out, out.size() + 1u)) { std::vector<std::string>().swap(out); return WS_E_OUTOFMEMORY; }
        out.push_back(std::move(item));
    }
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketGetGlobalProperty(WEB_SOCKET_PROPERTY_TYPE eType, PVOID pvValue, ULONG *pulSize)
{
    ULONG cur = 0;
    /* Win11 26100 oracle (sweep94): NULL pvValue returns E_INVALIDARG with *pulSize unchanged. */
    if (!pvValue || !pulSize || !tt_probe_peek_copy(&cur, pulSize, sizeof cur)) return WS_E_INVALIDARG;
    ULONG val = 0;
    if (eType == WEB_SOCKET_SUPPORTED_VERSIONS_PROPERTY_TYPE) {
        val = WS_PROTOCOL_VERSION;
    } else if (eType == WEB_SOCKET_KEEPALIVE_INTERVAL_PROPERTY_TYPE) {
        val = WS_DEFAULT_KEEPALIVE_MS;
    } else {
        return WS_E_INVALIDARG;
    }
    ULONG need = sizeof(ULONG);
    if (cur < need) {
        if (!tt_probe_poke_copy(pulSize, &need, sizeof need)) return WS_E_INVALIDARG;
        return WS_E_INSUFFICIENT_BUFFER;
    }
    if (!tt_probe_poke_copy(pvValue, &val, sizeof val) ||
        !tt_probe_poke_copy(pulSize, &need, sizeof need))
        return WS_E_INVALIDARG;
    return WS_S_OK;
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static HRESULT create_handle(bool is_client, const WEB_SOCKET_PROPERTY *pProperties,
                             ULONG ulPropertyCount, WEB_SOCKET_HANDLE *phWebSocket)
{
    if (!phWebSocket || !tt_mem_writable(phWebSocket, sizeof *phWebSocket)) {
        ULONG_PTR info[2] = { 1 /* write */, (ULONG_PTR)phWebSocket };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return WS_E_INVALIDARG;
    }
    *phWebSocket = nullptr;
    ParsedWsProps parsed;
    HRESULT hr = parse_properties(parsed, pProperties, ulPropertyCount);
    if (hr != WS_S_OK) return hr;
    constexpr size_t ws_probe = sizeof(WsHandle) +
        (sizeof(SendItem) > 512u ? sizeof(SendItem) : 512u) +
        (sizeof(RecvReq) > 512u ? sizeof(RecvReq) : 512u) + 2u * 32u * sizeof(void *);
    WsHandle *h = tt::try_alloc_probe(ws_probe) ? new (std::nothrow) WsHandle : nullptr;
    if (!h) return WS_E_OUTOFMEMORY;
    h->is_client = is_client;
    h->recv_buf_size = parsed.recv_buf_size;
    h->send_buf_size = parsed.send_buf_size;
    h->disable_masking = parsed.disable_masking;
    h->disable_utf8 = parsed.disable_utf8;
    h->keepalive_ms = parsed.keepalive_ms;
    WEB_SOCKET_HANDLE pub = ws_publish(h);
    if (!pub) {
        delete h;
        return WS_E_OUTOFMEMORY;
    }
    *phWebSocket = pub;
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketCreateClientHandle(const WEB_SOCKET_PROPERTY *pProperties,
                                                     ULONG ulPropertyCount,
                                                     WEB_SOCKET_HANDLE *phWebSocket)
{
    return create_handle(true, pProperties, ulPropertyCount, phWebSocket);
}

static WINAPI HRESULT tt_WebSocketCreateServerHandle(const WEB_SOCKET_PROPERTY *pProperties,
                                                     ULONG ulPropertyCount,
                                                     WEB_SOCKET_HANDLE *phWebSocket)
{
    return create_handle(false, pProperties, ulPropertyCount, phWebSocket);
}

static WINAPI void tt_WebSocketAbortHandle(WEB_SOCKET_HANDLE hWebSocket)
{
    WsRef h = ws_get(hWebSocket);
    if (!h) return;
    tt::SysvScopedLock lk(h->mu);
    h->aborted = true;
    /* Keep any in-flight SEND_TO_NETWORK wire buffer alive until CompleteAction / DeleteHandle. */
    if (h->send_in_flight && h->send_act_kind == ACT_SEND_NET && !h->send_queue.empty()) {
        h->aborted_send_wire = std::move(h->send_queue.front().wire);
        h->aborted_send_token = h->send_act_token;
    }
    h->send_queue.clear();
    h->has_pending_pong = false;
    h->pending_pong_payload.clear();
    h->recv_queue.clear();
    h->send_in_flight = false;
    h->recv_in_flight = false;
    h->send_act_kind = ACT_NONE;
    h->recv_act_kind = ACT_NONE;
}

static WINAPI void tt_WebSocketDeleteHandle(WEB_SOCKET_HANDLE hWebSocket)
{
    if (!hWebSocket) return;
    WsHandle *h = ws_detach(hWebSocket);
    if (!h) return;
    {
        tt::SysvScopedLock lk(h->mu);
        h->aborted = true;
    }
    ws_unref(h);
}

static WINAPI HRESULT tt_WebSocketBeginClientHandshake(
    WEB_SOCKET_HANDLE hWebSocket,
    const char **pszSubprotocols, ULONG ulSubprotocolCount,
    const char **pszExtensions, ULONG ulExtensionCount,
    const WEB_SOCKET_HTTP_HEADER *pInitialHeaders, ULONG ulInitialHeaderCount,
    WEB_SOCKET_HTTP_HEADER **pAdditionalHeaders, ULONG *pulAdditionalHeaderCount)
{
    WEB_SOCKET_HTTP_HEADER *null_hdr = nullptr;
    ULONG zero_cnt = 0;
    if (!pAdditionalHeaders || !pulAdditionalHeaderCount ||
        !tt_poke_copy(pAdditionalHeaders, &null_hdr, sizeof null_hdr) ||
        !tt_poke_copy(pulAdditionalHeaderCount, &zero_cnt, sizeof zero_cnt))
        return WS_E_INVALIDARG;
    if ((ulSubprotocolCount && !pszSubprotocols) ||
        (ulExtensionCount && !pszExtensions) ||
        (ulInitialHeaderCount && !pInitialHeaders))
        return WS_E_INVALIDARG;

    std::vector<std::pair<std::string, std::string>> init_hdrs;
    std::vector<std::string> subprotos, exts;
    bool bad_hdr = false, bad_sub = false, bad_ext = false;
    HRESULT shr = snap_ws_headers(pInitialHeaders, ulInitialHeaderCount, init_hdrs, bad_hdr);
    if (shr == WS_S_OK) shr = snap_ws_cstrs(pszSubprotocols, ulSubprotocolCount, subprotos, bad_sub);
    if (shr == WS_S_OK) shr = snap_ws_cstrs(pszExtensions, ulExtensionCount, exts, bad_ext);
    if (shr != WS_S_OK) return shr;

    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    WEB_SOCKET_HTTP_HEADER *out_hdrs = nullptr;
    ULONG out_cnt = 0;
    {
        tt::SysvScopedLock lk(h->mu);
        if (!h->is_client || h->aborted || h->state != WS_CREATED)
            return WS_E_ILLEGAL_METHOD_CALL;
        if (bad_hdr || bad_sub || bad_ext) return WS_E_INVALIDARG;

        std::string subproto_hdr;
        size_t sub_len = 0;
        for (const auto &sp : subprotos) {
            if (!valid_token_str(sp)) return WS_E_INVALIDARG;
            if ((sub_len && !tt::checked_add<size_t>(sub_len, 2u, &sub_len)) ||
                !tt::checked_add<size_t>(sub_len, sp.size(), &sub_len))
                return WS_E_OUTOFMEMORY;
        }
        if (sub_len) {
            if (!tt::try_str_reserve(subproto_hdr, sub_len)) return WS_E_OUTOFMEMORY;
            for (const auto &sp : subprotos) {
                if (!subproto_hdr.empty()) subproto_hdr.append(", ", 2u);
                subproto_hdr.append(sp);
            }
        }

        std::string ext_hdr;
        size_t ext_len = 0;
        for (const auto &ex : exts) {
            if (ex.empty()) return WS_E_INVALIDARG;
            if ((ext_len && !tt::checked_add<size_t>(ext_len, 2u, &ext_len)) ||
                !tt::checked_add<size_t>(ext_len, ex.size(), &ext_len))
                return WS_E_OUTOFMEMORY;
        }
        if (ext_len) {
            if (!tt::try_str_reserve(ext_hdr, ext_len)) return WS_E_OUTOFMEMORY;
            for (const auto &ex : exts) {
                if (!ext_hdr.empty()) ext_hdr.append(", ", 2u);
                ext_hdr.append(ex);
            }
        }

        BYTE rnd[16];
        fill_random(rnd, sizeof rnd);
        char key[25], accept[29];
        b64_encode_fixed(rnd, sizeof rnd, key);
        if (!compute_accept(std::string_view(key, 24), accept)) return WS_E_FAIL;
        if (!tt::try_str_reserve(h->expected_accept, 28u)) return WS_E_OUTOFMEMORY;

        std::pair<std::string_view, std::string_view> hdrs[6];
        size_t nhdrs = 0;
        hdrs[nhdrs++] = { "Connection", "Upgrade" };
        hdrs[nhdrs++] = { "Upgrade", "websocket" };
        hdrs[nhdrs++] = { "Sec-WebSocket-Key", std::string_view(key, 24) };
        hdrs[nhdrs++] = { "Sec-WebSocket-Version", "13" };
        if (!subproto_hdr.empty()) hdrs[nhdrs++] = { "Sec-WebSocket-Protocol", subproto_hdr };
        if (!ext_hdr.empty()) hdrs[nhdrs++] = { "Sec-WebSocket-Extensions", ext_hdr };

        if (!build_header_array(h.get(), hdrs, nhdrs)) return WS_E_OUTOFMEMORY;
        h->expected_accept.assign(accept, 28u);
        h->client_subprotocols = std::move(subprotos);
        h->client_extensions = std::move(exts);
        h->state = WS_HANDSHAKE_STARTED;

        out_hdrs = reinterpret_cast<WEB_SOCKET_HTTP_HEADER *>(h->hdr_slab.data());
        out_cnt = h->hdr_count;
    }
    if (!tt_poke_copy(pAdditionalHeaders, &out_hdrs, sizeof out_hdrs) ||
        !tt_poke_copy(pulAdditionalHeaderCount, &out_cnt, sizeof out_cnt))
        return WS_E_INVALIDARG;
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketEndClientHandshake(
    WEB_SOCKET_HANDLE hWebSocket,
    const WEB_SOCKET_HTTP_HEADER *pResponseHeaders, ULONG ulResponseHeaderCount,
    ULONG *pulSelectedExtensions, ULONG *pulSelectedExtensionCount,
    ULONG *pulSelectedSubprotocol)
{
    if (ulResponseHeaderCount > 0 && !pResponseHeaders) return WS_E_INVALIDARG;
    if ((pulSelectedExtensionCount && !tt_mem_writable(pulSelectedExtensionCount, sizeof *pulSelectedExtensionCount)) ||
        (pulSelectedSubprotocol && !tt_mem_writable(pulSelectedSubprotocol, sizeof *pulSelectedSubprotocol)))
        return WS_E_INVALIDARG;
    ULONG ext_cap = pulSelectedExtensionCount ? *pulSelectedExtensionCount : 0;
    if (pulSelectedExtensionCount && pulSelectedExtensions && ext_cap > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul<size_t>(ext_cap, sizeof(ULONG), &bytes) || !tt_mem_writable(pulSelectedExtensions, bytes))
            return WS_E_INVALIDARG;
    }

    std::vector<std::pair<std::string, std::string>> resp_hdrs;
    bool bad_hdr = false;
    HRESULT shr = snap_ws_headers(pResponseHeaders, ulResponseHeaderCount, resp_hdrs, bad_hdr);
    if (shr != WS_S_OK) return shr;

    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    ULONG sel_proto = (ULONG)-1;
    std::vector<ULONG> sel_exts;
    bool insuf = false;
    {
        tt::SysvScopedLock lk(h->mu);
        if (!h->is_client || h->aborted || h->state != WS_HANDSHAKE_STARTED)
            return WS_E_ILLEGAL_METHOD_CALL;
        if (bad_hdr) return WS_E_INVALIDARG;

        bool has_upgrade = false, has_conn = false, has_proto = false, has_ext = false;
        size_t accept_cnt = 0;
        std::string_view accept_val;
        for (const auto &hdr : resp_hdrs) {
            const std::string &nm = hdr.first;
            const std::string &vl = hdr.second;
            if (iequals(nm, "Upgrade")) {
                for_each_comma_token(vl, [&](std::string_view tok) {
                    if (iequals(tok, "websocket")) { has_upgrade = true; return false; }
                    return true;
                });
            } else if (iequals(nm, "Connection")) {
                for_each_comma_token(vl, [&](std::string_view tok) {
                    if (iequals(tok, "Upgrade")) { has_conn = true; return false; }
                    return true;
                });
            } else if (iequals(nm, "Sec-WebSocket-Accept")) {
                accept_val = vl;
                accept_cnt++;
            } else if (iequals(nm, "Sec-WebSocket-Protocol")) {
                has_proto = true;
            } else if (iequals(nm, "Sec-WebSocket-Extensions")) {
                has_ext = true;
            }
        }

        if (!has_upgrade || !has_conn || accept_cnt != 1 ||
            trim_ows(accept_val) != h->expected_accept)
            return WS_E_INVALID_PROTOCOL_FORMAT;

        if (has_proto) {
            size_t proto_toks = 0;
            std::string_view proto_tok;
            for (const auto &hdr : resp_hdrs) {
                if (!iequals(hdr.first, "Sec-WebSocket-Protocol")) continue;
                for_each_comma_token(hdr.second, [&](std::string_view tok) {
                    proto_tok = tok;
                    proto_toks++;
                    return proto_toks <= 1;
                });
                if (proto_toks > 1) break;
            }
            if (proto_toks != 1) return WS_E_INVALID_PROTOCOL_FORMAT;
            bool found = false;
            for (size_t i = 0; i < h->client_subprotocols.size(); i++) {
                if (h->client_subprotocols[i] == proto_tok) {
                    sel_proto = (ULONG)i;
                    found = true;
                    break;
                }
            }
            if (!found) return WS_E_SUBPROTOCOL_NOT_SUPPORTED;
        }

        if (has_ext) {
            HRESULT ext_hr = WS_S_OK;
            for (const auto &hdr : resp_hdrs) {
                if (!iequals(hdr.first, "Sec-WebSocket-Extensions")) continue;
                for_each_comma_token(hdr.second, [&](std::string_view entry) {
                    std::string_view bname = ext_base_name(entry);
                    bool found = false;
                    for (size_t i = 0; i < h->client_extensions.size(); i++) {
                        if (ext_base_name(h->client_extensions[i]) == bname) {
                            if (!tt::try_vec_grow(sel_exts, sel_exts.size() + 1u)) {
                                ext_hr = WS_E_OUTOFMEMORY;
                                return false;
                            }
                            sel_exts.push_back((ULONG)i);
                            found = true;
                            break;
                        }
                    }
                    if (!found) { ext_hr = WS_E_PROTOCOL_EXTENSIONS_NOT_SUPP; return false; }
                    return true;
                });
                if (ext_hr != WS_S_OK) return ext_hr;
            }
        }

        if (pulSelectedExtensionCount && !sel_exts.empty() &&
            (!pulSelectedExtensions || ext_cap < (ULONG)sel_exts.size())) {
            insuf = true;
        } else {
            h->hdr_slab.reset();
            h->hdr_count = 0;
            h->state = WS_OPEN;
        }
    }

    if (insuf) {
        ULONG need = (ULONG)sel_exts.size();
        if (!tt_poke_copy(pulSelectedExtensionCount, &need, sizeof need))
            return WS_E_INVALIDARG;
        return WS_E_INSUFFICIENT_BUFFER;
    }
    if (pulSelectedExtensionCount) {
        ULONG cnt = (ULONG)sel_exts.size();
        if (!sel_exts.empty() &&
            !tt_poke_copy(pulSelectedExtensions, sel_exts.data(), sel_exts.size() * sizeof(ULONG)))
            return WS_E_INVALIDARG;
        if (!tt_poke_copy(pulSelectedExtensionCount, &cnt, sizeof cnt))
            return WS_E_INVALIDARG;
    }
    if (pulSelectedSubprotocol &&
        !tt_poke_copy(pulSelectedSubprotocol, &sel_proto, sizeof sel_proto))
        return WS_E_INVALIDARG;
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketBeginServerHandshake(
    WEB_SOCKET_HANDLE hWebSocket,
    const char *pszSubprotocolSelected,
    const char **pszExtensionSelected, ULONG ulExtensionSelectedCount,
    const WEB_SOCKET_HTTP_HEADER *pRequestHeaders, ULONG ulRequestHeaderCount,
    WEB_SOCKET_HTTP_HEADER **pResponseHeaders, ULONG *pulResponseHeaderCount)
{
    WEB_SOCKET_HTTP_HEADER *null_hdr = nullptr;
    ULONG zero_cnt = 0;
    if (!pResponseHeaders || !pulResponseHeaderCount ||
        !tt_poke_copy(pResponseHeaders, &null_hdr, sizeof null_hdr) ||
        !tt_poke_copy(pulResponseHeaderCount, &zero_cnt, sizeof zero_cnt))
        return WS_E_INVALIDARG;
    if (!pRequestHeaders || ulRequestHeaderCount == 0) return WS_E_INVALIDARG;
    if (ulExtensionSelectedCount > 0 && !pszExtensionSelected) return WS_E_INVALIDARG;

    std::string subproto_sel;
    if (pszSubprotocolSelected) {
        bool oom = false;
        if (!tt_peek_guest_astr(pszSubprotocolSelected, subproto_sel, false, &oom))
            return oom ? WS_E_OUTOFMEMORY : WS_E_INVALIDARG;
    }
    std::vector<std::pair<std::string, std::string>> req_hdrs;
    std::vector<std::string> ext_sels;
    bool bad_hdr = false, bad_ext = false;
    HRESULT shr = snap_ws_headers(pRequestHeaders, ulRequestHeaderCount, req_hdrs, bad_hdr);
    if (shr == WS_S_OK) shr = snap_ws_cstrs(pszExtensionSelected, ulExtensionSelectedCount, ext_sels, bad_ext);
    if (shr != WS_S_OK) return shr;

    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    WEB_SOCKET_HTTP_HEADER *out_hdrs = nullptr;
    ULONG out_cnt = 0;
    {
        tt::SysvScopedLock lk(h->mu);
        if (h->is_client || h->aborted || h->state != WS_CREATED)
            return WS_E_ILLEGAL_METHOD_CALL;
        if (bad_hdr || bad_ext) return WS_E_INVALIDARG;

        bool has_upgrade = false, has_conn = false;
        size_t key_cnt = 0, ver_cnt = 0, host_cnt = 0;
        std::string_view key_val, ver_val, host_val;
        for (const auto &hdr : req_hdrs) {
            const std::string &nm = hdr.first;
            const std::string &vl = hdr.second;
            if (iequals(nm, "Upgrade")) {
                for_each_comma_token(vl, [&](std::string_view tok) {
                    if (iequals(tok, "websocket")) { has_upgrade = true; return false; }
                    return true;
                });
            } else if (iequals(nm, "Connection")) {
                for_each_comma_token(vl, [&](std::string_view tok) {
                    if (iequals(tok, "Upgrade")) { has_conn = true; return false; }
                    return true;
                });
            } else if (iequals(nm, "Sec-WebSocket-Key")) {
                key_val = vl; key_cnt++;
            } else if (iequals(nm, "Sec-WebSocket-Version")) {
                ver_val = vl; ver_cnt++;
            } else if (iequals(nm, "Host")) {
                host_val = vl; host_cnt++;
            }
        }

        if (!has_upgrade || !has_conn)
            return WS_E_INVALID_PROTOCOL_FORMAT;

        if (ver_cnt == 0) return WS_E_INVALID_PROTOCOL_FORMAT;
        if (ver_cnt != 1 || trim_ows(ver_val) != "13")
            return WS_E_PROTOCOL_VERSION_NOT_SUPP;

        if (key_cnt != 1 || host_cnt != 1 || trim_ows(host_val).empty())
            return WS_E_INVALID_PROTOCOL_FORMAT;

        std::string_view key = trim_ows(key_val);
        if (!base64_decode_exact16(key)) return WS_E_INVALID_PROTOCOL_FORMAT;

        if (!subproto_sel.empty()) {
            if (!valid_token_str(subproto_sel)) return WS_E_INVALIDARG;
            bool offered = false;
            for (const auto &hdr : req_hdrs) {
                if (!iequals(hdr.first, "Sec-WebSocket-Protocol")) continue;
                for_each_comma_token(hdr.second, [&](std::string_view tok) {
                    if (tok == subproto_sel) { offered = true; return false; }
                    return true;
                });
                if (offered) break;
            }
            if (!offered) return WS_E_SUBPROTOCOL_NOT_SUPPORTED;
        }

        std::string ext_resp;
        size_t ext_resp_len = 0;
        for (const auto &es : ext_sels) {
            if (es.empty()) return WS_E_INVALIDARG;
            std::string_view want_ext = ext_base_name(es);
            bool offered = false;
            for (const auto &hdr : req_hdrs) {
                if (!iequals(hdr.first, "Sec-WebSocket-Extensions")) continue;
                for_each_comma_token(hdr.second, [&](std::string_view entry) {
                    if (ext_base_name(entry) == want_ext) { offered = true; return false; }
                    return true;
                });
                if (offered) break;
            }
            if (!offered) return WS_E_PROTOCOL_EXTENSIONS_NOT_SUPP;
            if ((ext_resp_len && !tt::checked_add<size_t>(ext_resp_len, 2u, &ext_resp_len)) ||
                !tt::checked_add<size_t>(ext_resp_len, es.size(), &ext_resp_len))
                return WS_E_OUTOFMEMORY;
        }
        if (ext_resp_len) {
            if (!tt::try_str_reserve(ext_resp, ext_resp_len)) return WS_E_OUTOFMEMORY;
            for (const auto &es : ext_sels) {
                if (!ext_resp.empty()) ext_resp.append(", ", 2u);
                ext_resp.append(es);
            }
        }

        char accept[29];
        if (!compute_accept(key, accept)) return WS_E_FAIL;

        std::pair<std::string_view, std::string_view> resp[5];
        size_t nresp = 0;
        resp[nresp++] = { "Upgrade", "websocket" };
        resp[nresp++] = { "Connection", "Upgrade" };
        resp[nresp++] = { "Sec-WebSocket-Accept", std::string_view(accept, 28) };
        if (!subproto_sel.empty())
            resp[nresp++] = { "Sec-WebSocket-Protocol", subproto_sel };
        if (!ext_resp.empty())
            resp[nresp++] = { "Sec-WebSocket-Extensions", ext_resp };

        if (!build_header_array(h.get(), resp, nresp)) return WS_E_OUTOFMEMORY;
        h->state = WS_HANDSHAKE_STARTED;

        out_hdrs = reinterpret_cast<WEB_SOCKET_HTTP_HEADER *>(h->hdr_slab.data());
        out_cnt = h->hdr_count;
    }
    if (!tt_poke_copy(pResponseHeaders, &out_hdrs, sizeof out_hdrs) ||
        !tt_poke_copy(pulResponseHeaderCount, &out_cnt, sizeof out_cnt))
        return WS_E_INVALIDARG;
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketEndServerHandshake(WEB_SOCKET_HANDLE hWebSocket)
{
    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    tt::SysvScopedLock lk(h->mu);
    if (h->is_client || h->aborted || h->state != WS_HANDSHAKE_STARTED)
        return WS_E_ILLEGAL_METHOD_CALL;
    h->hdr_slab.reset();
    h->hdr_count = 0;
    h->state = WS_OPEN;
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketSend(WEB_SOCKET_HANDLE hWebSocket,
                                       WEB_SOCKET_BUFFER_TYPE BufferType,
                                       WEB_SOCKET_BUFFER *pBuffer,
                                       PVOID Context)
{
    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    WEB_SOCKET_BUFFER bsnap{};
    bool has_buf = false;
    tt::TryBuf payload_copy;
    if (pBuffer &&
        BufferType != WEB_SOCKET_PING_PONG_BUFFER_TYPE &&
        BufferType != WEB_SOCKET_UNSOLICITED_PONG_BUFFER_TYPE) {
        if (!tt_mem_readable(pBuffer, sizeof *pBuffer)) return WS_E_INVALIDARG;
        bsnap = *pBuffer;
        has_buf = true;
        if (BufferType == WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
            BufferType == WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE ||
            BufferType == WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
            BufferType == WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE) {
            /* WEB_SOCKET_BUFFER::Data.ulBufferLength is 32-bit ULONG; framed wire buffer adds up to 14 header bytes. */
            if (bsnap.Data.ulBufferLength > 0 && bsnap.Data.pbBuffer &&
                (size_t)bsnap.Data.ulBufferLength <= (size_t)UINT32_MAX - 14) {
                if (!tt_mem_readable(bsnap.Data.pbBuffer, bsnap.Data.ulBufferLength))
                    return WS_E_INVALIDARG;
                if (!payload_copy.append(bsnap.Data.pbBuffer, bsnap.Data.ulBufferLength))
                    return WS_E_OUTOFMEMORY;
            }
        } else if (BufferType == WEB_SOCKET_CLOSE_BUFFER_TYPE) {
            if (bsnap.CloseStatus.ulReasonLength > 0 && bsnap.CloseStatus.ulReasonLength <= 123 &&
                bsnap.CloseStatus.pbReason) {
                if (!tt_mem_readable(bsnap.CloseStatus.pbReason, bsnap.CloseStatus.ulReasonLength))
                    return WS_E_INVALIDARG;
                if (!payload_copy.append(bsnap.CloseStatus.pbReason, bsnap.CloseStatus.ulReasonLength))
                    return WS_E_OUTOFMEMORY;
            }
        }
    }

    tt::SysvScopedLock lk(h->mu);
    if (h->state != WS_OPEN || h->aborted) return WS_E_ILLEGAL_METHOD_CALL;
    if (h->close_sent) return WS_E_INVALID_PROTOCOL_OPERATION;

    int wire_op = 0;
    bool fin = true;
    const BYTE *payload = nullptr;
    size_t plen = 0;
    BYTE close_buf[125];
    int next_frag = h->tx_frag_op;
    Utf8State next_utf8 = h->tx_utf8;
    bool mark_close = false;

    switch (BufferType) {
    case WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE:
    case WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE:
    case WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE:
    case WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE: {
        bool is_utf8 = (BufferType == WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
                        BufferType == WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE);
        fin = (BufferType == WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
               BufferType == WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE);
        int msg_op = is_utf8 ? OP_TEXT : OP_BINARY;
        if (h->tx_frag_op != 0 && h->tx_frag_op != msg_op)
            return WS_E_INVALID_PROTOCOL_FORMAT;
        if (has_buf) {
            if (bsnap.Data.ulBufferLength > 0 && !bsnap.Data.pbBuffer)
                return WS_E_INVALIDARG;
            if ((size_t)bsnap.Data.ulBufferLength > (size_t)UINT32_MAX - 14)
                return WS_E_OUTOFMEMORY;
            payload = (const BYTE *)payload_copy.data();
            plen = payload_copy.size();
        }
        if (is_utf8 && !h->disable_utf8) {
            if (h->tx_frag_op == 0) next_utf8.reset();
            if ((plen && !next_utf8.feed(payload, plen)) || (fin && !next_utf8.finish()))
                return WS_E_INVALID_PROTOCOL_FORMAT;
        }
        wire_op = (h->tx_frag_op != 0) ? OP_CONT : msg_op;
        next_frag = fin ? 0 : msg_op;
        break;
    }
    case WEB_SOCKET_CLOSE_BUFFER_TYPE: {
        wire_op = OP_CLOSE;
        fin = true;
        mark_close = true;
        if (has_buf) {
            USHORT st = bsnap.CloseStatus.usStatus;
            ULONG rlen = bsnap.CloseStatus.ulReasonLength;
            const BYTE *rptr = bsnap.CloseStatus.pbReason;
            if (rlen > 123 || (rlen > 0 && !rptr) || (st == 0 && rlen > 0))
                return WS_E_INVALIDARG;
            if (st == WEB_SOCKET_EMPTY_CLOSE_STATUS) {
                if (rlen > 0) return WS_E_INVALIDARG;
                plen = 0;
            } else if (st != 0) {
                if (!valid_wire_close_code(st)) return WS_E_INVALIDARG;
                if (rlen && !h->disable_utf8 && !valid_utf8_complete((const BYTE *)payload_copy.data(), rlen))
                    return WS_E_INVALID_PROTOCOL_FORMAT;
                close_buf[0] = (BYTE)(st >> 8);
                close_buf[1] = (BYTE)(st & 0xFFu);
                if (rlen) memcpy(close_buf + 2, payload_copy.data(), rlen);
                payload = close_buf;
                plen = 2 + rlen;
            }
        }
        break;
    }
    case WEB_SOCKET_PING_PONG_BUFFER_TYPE:
    case WEB_SOCKET_UNSOLICITED_PONG_BUFFER_TYPE: {
        if (pBuffer) return WS_E_INVALIDARG;
        wire_op = (BufferType == WEB_SOCKET_PING_PONG_BUFFER_TYPE) ? OP_PING : OP_PONG;
        fin = true;
        break;
    }
    default:
        return WS_E_INVALIDARG;
    }

    SendItem item;
    if (!build_wire_frame(wire_op, fin, h->is_client && !h->disable_masking, payload, plen, item.wire))
        return WS_E_OUTOFMEMORY;
    item.buf_type = BufferType;
    item.app_ctx = Context;
    item.is_internal = false;

    if (!tt::try_deque_push_ok(h->send_queue))
        return WS_E_OUTOFMEMORY;
    h->tx_frag_op = next_frag;
    h->tx_utf8 = next_utf8;
    if (mark_close) h->close_sent = true;
    h->send_queue.push_back(std::move(item));
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketReceive(WEB_SOCKET_HANDLE hWebSocket,
                                          WEB_SOCKET_BUFFER *pBuffer,
                                          PVOID Context)
{
    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    WEB_SOCKET_BUFFER bsnap{};
    if (pBuffer) {
        if (!tt_mem_readable(pBuffer, sizeof *pBuffer)) return WS_E_INVALIDARG;
        bsnap = *pBuffer;
        if (bsnap.Data.pbBuffer && bsnap.Data.ulBufferLength >= 256 &&
            !tt_mem_writable(bsnap.Data.pbBuffer, bsnap.Data.ulBufferLength))
            return WS_E_INVALIDARG;
    }

    tt::SysvScopedLock lk(h->mu);
    if (h->state != WS_OPEN || h->aborted) return WS_E_ILLEGAL_METHOD_CALL;
    if (pBuffer && (!bsnap.Data.pbBuffer || bsnap.Data.ulBufferLength < 256))
        return WS_E_INVALIDARG;
    if (h->rx_close_received || h->rx_close_delivered)
        return WS_E_INVALID_PROTOCOL_OPERATION;

    RecvReq req;
    if (pBuffer) {
        req.caller_buf = bsnap.Data.pbBuffer;
        req.caller_len = bsnap.Data.ulBufferLength;
    }
    req.app_ctx = Context;
    if (!tt::try_deque_push_ok(h->recv_queue))
        return WS_E_OUTOFMEMORY;
    h->recv_queue.push_back(req);
    return WS_S_OK;
}

static WINAPI HRESULT tt_WebSocketGetAction(WEB_SOCKET_HANDLE hWebSocket,
                                            WEB_SOCKET_ACTION_QUEUE eActionQueue,
                                            WEB_SOCKET_BUFFER *pDataBuffers,
                                            ULONG *pulDataBufferCount,
                                            WEB_SOCKET_ACTION *pAction,
                                            WEB_SOCKET_BUFFER_TYPE *pBufferType,
                                            PVOID *pvApplicationContext,
                                            PVOID *pvActionContext)
{
    if (!pulDataBufferCount || !pAction || !pvActionContext) return WS_E_INVALIDARG;
    ULONG buf_cap = 0;
    if (!tt_mem_writable(pulDataBufferCount, sizeof *pulDataBufferCount) ||
        !tt_peek_copy(&buf_cap, pulDataBufferCount, sizeof buf_cap) ||
        !tt_mem_writable(pAction, sizeof *pAction) ||
        !tt_mem_writable(pvActionContext, sizeof *pvActionContext) ||
        (pBufferType && !tt_mem_writable(pBufferType, sizeof *pBufferType)) ||
        (pvApplicationContext && !tt_mem_writable(pvApplicationContext, sizeof *pvApplicationContext)))
        return WS_E_INVALIDARG;
    if (buf_cap > 0) {
        size_t bytes = 0;
        if (!pDataBuffers || !tt::checked_mul<size_t>(buf_cap, sizeof *pDataBuffers, &bytes) ||
            !tt_mem_writable(pDataBuffers, bytes))
            return WS_E_INVALIDARG;
    }
    if (eActionQueue != WEB_SOCKET_SEND_ACTION_QUEUE &&
        eActionQueue != WEB_SOCKET_RECEIVE_ACTION_QUEUE &&
        eActionQueue != WEB_SOCKET_ALL_ACTION_QUEUE)
        return WS_E_INVALIDARG;

    WEB_SOCKET_ACTION no_act = WEB_SOCKET_NO_ACTION;
    PVOID null_p = nullptr;
    if (!tt_poke_copy(pAction, &no_act, sizeof no_act) ||
        !tt_poke_copy(pvActionContext, &null_p, sizeof null_p) ||
        (pvApplicationContext && !tt_poke_copy(pvApplicationContext, &null_p, sizeof null_p)))
        return WS_E_INVALIDARG;

    WsRef h = ws_get(hWebSocket);
    if (!h) return WS_E_INVALIDARG;

    HRESULT hr = WS_S_OK;
    WEB_SOCKET_BUFFER local_buf{};
    ULONG out_count = buf_cap;
    ULONG final_count = 0;
    WEB_SOCKET_ACTION out_act = WEB_SOCKET_NO_ACTION;
    WEB_SOCKET_BUFFER_TYPE out_type = WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE;
    bool have_type = false;
    PVOID out_app = nullptr;
    PVOID out_ctx = nullptr;
    StagedRecvCopy staged;
    bool handled = false;
    {
        tt::SysvScopedLock lk(h->mu);
        if (h->state != WS_OPEN) {
            hr = WS_E_ILLEGAL_METHOD_CALL;
            final_count = 0;
            handled = true;
        } else if (h->aborted) {
            hr = WS_S_OK;
            final_count = 0;
            handled = true;
        } else {
            bool want_send = (eActionQueue & WEB_SOCKET_SEND_ACTION_QUEUE) != 0;
            bool want_recv = (eActionQueue & WEB_SOCKET_RECEIVE_ACTION_QUEUE) != 0;

            if (want_recv && !h->recv_in_flight && !h->recv_queue.empty()) {
                if (out_count < 1) {
                    hr = WS_E_INSUFFICIENT_BUFFER;
                    final_count = 1;
                    handled = true;
                } else {
                    hr = emit_recv_action(h.get(), want_send, &local_buf, &out_count, &out_act,
                                          pBufferType ? &out_type : nullptr,
                                          pvApplicationContext ? &out_app : nullptr, &out_ctx, &staged);
                    if (hr != WS_S_OK || out_act != WEB_SOCKET_NO_ACTION) {
                        final_count = (hr != WS_S_OK && hr != WS_E_INSUFFICIENT_BUFFER) ? 0 : out_count;
                        have_type = (pBufferType && hr == WS_S_OK && out_act != WEB_SOCKET_NO_ACTION);
                        handled = true;
                    }
                }
            }

            if (!handled && want_send && !h->send_in_flight && (h->has_pending_pong || !h->send_queue.empty())) {
                hr = emit_send_action(h.get(), &local_buf, &out_count, &out_act,
                                      pBufferType ? &out_type : nullptr,
                                      pvApplicationContext ? &out_app : nullptr, &out_ctx);
                if (hr != WS_S_OK || out_act != WEB_SOCKET_NO_ACTION) {
                    final_count = (hr != WS_S_OK && hr != WS_E_INSUFFICIENT_BUFFER) ? 0 : out_count;
                    have_type = (pBufferType && hr == WS_S_OK && out_act != WEB_SOCKET_NO_ACTION);
                    handled = true;
                }
            }
        }
    }

    bool ok = true;
    if (staged.dst && staged.len > 0)
        ok = tt_poke_copy(staged.dst, staged.data.get(), staged.len);
    if (ok && final_count > 0 && hr == WS_S_OK && out_act != WEB_SOCKET_NO_ACTION)
        ok = tt_poke_copy(pDataBuffers, &local_buf, sizeof local_buf);
    if (ok) ok = tt_poke_copy(pulDataBufferCount, &final_count, sizeof final_count);
    if (ok) ok = tt_poke_copy(pAction, &out_act, sizeof out_act);
    if (ok && have_type) ok = tt_poke_copy(pBufferType, &out_type, sizeof out_type);
    if (ok && pvApplicationContext) ok = tt_poke_copy(pvApplicationContext, &out_app, sizeof out_app);
    if (ok) ok = tt_poke_copy(pvActionContext, &out_ctx, sizeof out_ctx);
    if (!ok) {
        if (out_ctx) {
            uintptr_t tok = (uintptr_t)out_ctx;
            tt::SysvScopedLock lk(h->mu);
            if (h->recv_in_flight && h->recv_act_token == tok) {
                if (h->recv_act_kind == ACT_RECV_DONE) {
                    if (!h->recv_queue.empty()) h->recv_queue.pop_front();
                    if (h->recv_act_was_close) {
                        h->rx_close_delivered = true;
                        h->recv_queue.clear();
                    }
                }
                h->recv_in_flight = false;
                h->recv_act_kind = ACT_NONE;
                h->recv_act_was_close = false;
                h->recv_act_token = 0;
            } else if (h->send_in_flight && h->send_act_token == tok) {
                h->send_in_flight = false;
                h->send_act_kind = ACT_NONE;
                h->send_act_requested = 0;
                h->send_act_token = 0;
            }
        }
        return WS_E_INVALIDARG;
    }
    return hr;
}

static WINAPI void tt_WebSocketCompleteAction(WEB_SOCKET_HANDLE hWebSocket,
                                              PVOID pvActionContext,
                                              ULONG ulBytesTransferred)
{
    if (!pvActionContext) return;
    WsRef h = ws_get(hWebSocket);
    if (!h) return;

    uintptr_t tok = (uintptr_t)pvActionContext;
    tt::SysvScopedLock lk(h->mu);
    if (h->aborted) {
        if (h->aborted_send_token && h->aborted_send_token == tok) {
            h->aborted_send_wire.reset();
            h->aborted_send_token = 0;
        }
        return;
    }

    if (h->send_in_flight && h->send_act_token == tok) {
        if (h->send_act_kind == ACT_SEND_NET) {
            if (!h->send_queue.empty()) {
                SendItem &it = h->send_queue.front();
                size_t rem = it.wire.size() - it.wire_offset;
                if (ulBytesTransferred == 0 && rem > 0) {
                    h->aborted = true;
                    h->send_queue.clear();
                } else {
                    size_t adv = std::min<size_t>(ulBytesTransferred, rem);
                    it.wire_offset += adv;
                    if (it.is_internal && it.wire_offset >= it.wire.size())
                        h->send_queue.pop_front();
                }
            }
        } else if (h->send_act_kind == ACT_SEND_DONE) {
            if (!h->send_queue.empty()) h->send_queue.pop_front();
        }
        h->send_in_flight = false;
        h->send_act_kind = ACT_NONE;
        h->send_act_token = 0;
        h->send_act_requested = 0;
    } else if (h->recv_in_flight && h->recv_act_token == tok) {
        if (h->recv_act_kind == ACT_RECV_NET) {
            if (ulBytesTransferred == 0) {
                h->rx_eof = true;
            } else {
                size_t n = std::min<size_t>(ulBytesTransferred, h->rx_net_buf.size());
                if (n) {
                    const size_t max_rx = ws_max_rx_raw();
                    if (h->rx_raw_pos > 0 && (h->rx_raw.size() > max_rx || n > max_rx - h->rx_raw.size())) {
                        h->rx_raw.drop_front(h->rx_raw_pos);
                        h->rx_raw_pos = 0;
                    }
                    size_t avail = h->rx_raw.size() - h->rx_raw_pos;
                    if (n > max_rx || avail > max_rx - n || !h->rx_raw.append(h->rx_net_buf.data(), n)) {
                        h->aborted = true;
                        h->rx_raw = tt::TryBuf();
                        h->rx_raw_pos = 0;
                        h->recv_queue.clear();
                    }
                }
            }
        } else if (h->recv_act_kind == ACT_RECV_DONE) {
            if (h->recv_act_was_close) h->rx_close_delivered = true;
            if (!h->recv_queue.empty()) h->recv_queue.pop_front();
        }
        h->recv_in_flight = false;
        h->recv_act_kind = ACT_NONE;
        h->recv_act_token = 0;
        h->recv_act_was_close = false;
    }
}

TT_EXPORTS("websocket", websocket,
    TT_X(WebSocketCreateClientHandle),
    TT_X(WebSocketCreateServerHandle),
    TT_X(WebSocketDeleteHandle),
    TT_X(WebSocketAbortHandle),
    TT_X(WebSocketGetGlobalProperty),
    TT_X(WebSocketBeginClientHandshake),
    TT_X(WebSocketEndClientHandshake),
    TT_X(WebSocketBeginServerHandshake),
    TT_X(WebSocketEndServerHandshake),
    TT_X(WebSocketSend),
    TT_X(WebSocketReceive),
    TT_X(WebSocketGetAction),
    TT_X(WebSocketCompleteAction))
