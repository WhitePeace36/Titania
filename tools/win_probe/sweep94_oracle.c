/*
 * sweep94_oracle.c - Sweep Pack 94: WebSocket-Protocol-Loopback/ODBC-SQL-Env/WLDAP32-BER-DN/
 *                    WIC-Metadata-EXIF-XMP/AVIFile-VFW-Stream Fuzzer #60
 *
 * Five stateful domains (200 x 5 = 1,000 steps), completely headless and offline:
 *   1. fuzz.websocket_proto (200 steps): websocket.dll full in-memory client + server RFC 6455 loopback state machine
 *                              (WebSocketCreateClientHandle/ServerHandle, Begin/EndClientHandshake, Begin/EndServerHandshake,
 *                              WebSocketSend/Receive/GetAction/CompleteAction across UTF-8/binary/fragment/ping/pong/close
 *                              frames, subprotocols, malformed handshakes/wire frames, AbortHandle, GetGlobalProperty)
 *   2. fuzz.odbc_sql_env    (200 steps): odbc32.dll ODBC 3.x handle/attribute/diagnostic state machine (SQLAllocHandle
 *                              ENV/DBC/STMT/DESC, SQLSetEnvAttr/GetEnvAttr, SQLSetConnectAttrW/GetConnectAttrW,
 *                              SQLDriversW/SQLDataSourcesW, SQLGetDiagRecW/SQLGetDiagFieldW, SQLDriverConnectW strictly
 *                              with SQL_DRIVER_NOPROMPT on nonexistent/malformed strings, SQLDisconnect, SQLEndTran,
 *                              SQLGetInfoW, SQLGetFunctions, SQLFreeHandle parent/child ordering & invalid-state precedence)
 *   3. fuzz.wldap_ber_dn    (200 steps): wldap32.dll offline ASN.1 BER & LDAP DN/option state machine (ber_alloc_t/
 *                              ber_printf/ber_flatten/ber_init/ber_scanf/ber_peek_tag/ber_skip_tag/ber_first_element/
 *                              ber_next_element/ber_free, plus offline ldap_initW/ldap_set_optionW/ldap_get_optionW/
 *                              ldap_explode_dnW/ldap_dn2ufnW/ldap_ufn2dnW/ldap_err2stringW/ldap_unbind)
 *   4. fuzz.wic_meta_exif   (200 steps): windowscodecs.dll metadata query writer/reader & block-reader pipeline across
 *                              in-memory PNG/JPEG/TIFF containers (IWICBitmapEncoder -> GetMetadataQueryWriter ->
 *                              SetMetadataByName /tEXt, gAMA, sRGB, EXIF /ifd/{ushort=...}, XMP PROPVARIANT types ->
 *                              Commit -> IWICBitmapDecoder -> IWICMetadataQueryReader::GetMetadataByName/GetEnumerator/
 *                              GetLocation + IWICMetadataBlockReader + CreateQueryReaderFromBlockReader +
 *                              CreateQueryWriterFromReader + CreateMetadataWriter)
 *   5. fuzz.avifil_vfw_stream (200 steps): avifil32.dll stateful AVI container round-trip on temp files (AVIFileInit/
 *                              AVIFileOpenW(OF_CREATE|OF_WRITE) -> AVIFileCreateStreamW/AVIStreamSetFormat/AVIStreamWrite/
 *                              AVIFileInfoW -> close & reopen OF_READ -> AVIFileGetStream/AVIStreamInfoW/ReadFormat/Read/
 *                              SampleToTime/TimeToSample/Length/Start/FindSample + CreateEditableStream/EditStreamCopy/
 *                              Cut/Paste/Clone/SetInfoW)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, Sec-WebSocket-Key/Accept values, temp paths, timestamps or uninitialized padding.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <sql.h>
#include <sqlext.h>
#include <sqlucode.h>
#include <winldap.h>
#include <winber.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <mmsystem.h>
#include <vfw.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

/* COM calls go through the vtable slot; every slot is pinned against the SDK headers in the pack's checker. */
typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* Temp directory (never logged) and the COM/OLE helpers every COM domain shares, all resolved at run time. */
static WCHAR g_tmp[MAX_PATH];
static HMODULE g_ole32;
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static void (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_PropVariantClear)(PROPVARIANT *);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 40) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
    g_ole32 = LoadLibraryA("ole32.dll");
    LOAD(g_ole32, CoInitializeEx); LOAD(g_ole32, CoUninitialize); LOAD(g_ole32, CoCreateInstance); LOAD(g_ole32, CoTaskMemFree);
    LOAD(g_ole32, PropVariantClear); LOAD(g_ole32, CreateStreamOnHGlobal);
}

/* g_tmp + name; empty when the temp directory is unknown so callers fail cleanly */
static void tmp_path(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}


/* =========================================================================
 * 1. fuzz.websocket_proto: websocket.dll in-memory client + server loopback state machine. Two handles (client &
 *    server), two in-memory wire queues (c2s, s2c), full RFC 6455 handshake (BeginClientHandshake ->
 *    BeginServerHandshake -> EndServerHandshake -> EndClientHandshake, plus malformed/subprotocol variants),
 *    Send/Receive/GetAction/CompleteAction across UTF-8, binary, fragmented, ping/pong, unsolicited pong and close
 *    frames, invalid UTF-8 with/without verification, corrupt wire injection, AbortHandle and GlobalProperty.
 *    Never logs Sec-WebSocket-Key/Accept values, raw masked bytes, or pointers (contexts are small integer tags).
 * ========================================================================= */
typedef struct { ULONG Type; PVOID pvValue; ULONG ulValueSize; } WS1_PROP;
typedef struct { PCHAR pcName; ULONG ulNameLength; PCHAR pcValue; ULONG ulValueLength; } WS1_HDR;
typedef union {
    struct { PBYTE pbBuffer; ULONG ulBufferLength; } Data;
    struct { PBYTE pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} WS1_BUF;

static HRESULT (WINAPI *p_WebSocketCreateClientHandle)(const WS1_PROP *, ULONG, void **);
static HRESULT (WINAPI *p_WebSocketCreateServerHandle)(const WS1_PROP *, ULONG, void **);
static void    (WINAPI *p_WebSocketDeleteHandle)(void *);
static void    (WINAPI *p_WebSocketAbortHandle)(void *);
static HRESULT (WINAPI *p_WebSocketBeginClientHandshake)(void *, PCSTR *, ULONG, PCSTR *, ULONG, const WS1_HDR *, ULONG, WS1_HDR **, ULONG *);
static HRESULT (WINAPI *p_WebSocketEndClientHandshake)(void *, const WS1_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
static HRESULT (WINAPI *p_WebSocketBeginServerHandshake)(void *, PCSTR, PCSTR *, ULONG, const WS1_HDR *, ULONG, WS1_HDR **, ULONG *);
static HRESULT (WINAPI *p_WebSocketEndServerHandshake)(void *);
static HRESULT (WINAPI *p_WebSocketSend)(void *, ULONG, WS1_BUF *, PVOID);
static HRESULT (WINAPI *p_WebSocketReceive)(void *, WS1_BUF *, PVOID);
static HRESULT (WINAPI *p_WebSocketGetAction)(void *, ULONG, WS1_BUF *, ULONG *, ULONG *, ULONG *, PVOID *, PVOID *);
static HRESULT (WINAPI *p_WebSocketCompleteAction)(void *, PVOID, ULONG);
static HRESULT (WINAPI *p_WebSocketGetGlobalProperty)(ULONG, PVOID, ULONG *);

#define WS1_WIRE_CAP 4096
#define WS1_TX_SLOTS 16
static struct {
    void *cli, *srv;
    int ready; /* 1 when both handshakes completed */
    int nomask, noutf8;
    BYTE wire[2][WS1_WIRE_CAP]; /* 0: c->s, 1: s->c */
    ULONG whead[2], wtail[2];
    BYTE tx[2][WS1_TX_SLOTS][128];
    ULONG tx_idx[2];
    BYTE rxbuf[2][256];
    int rx_pending[2];
    uint32_t seq;
} WS1;

static void ws1_wire_reset(void)
{
    WS1.whead[0] = WS1.wtail[0] = WS1.whead[1] = WS1.wtail[1] = 0;
    WS1.rx_pending[0] = WS1.rx_pending[1] = 0;
}

static ULONG ws1_wire_len(int dir) { return WS1.wtail[dir] - WS1.whead[dir]; }

static ULONG ws1_wire_push(int dir, const BYTE *p, ULONG n)
{
    if (WS1.whead[dir] > 0 && WS1.wtail[dir] + n > WS1_WIRE_CAP) {
        ULONG rem = ws1_wire_len(dir);
        memmove(WS1.wire[dir], WS1.wire[dir] + WS1.whead[dir], rem);
        WS1.whead[dir] = 0;
        WS1.wtail[dir] = rem;
    }
    ULONG avail = WS1_WIRE_CAP - WS1.wtail[dir];
    if (n > avail) n = avail;
    if (n) memcpy(WS1.wire[dir] + WS1.wtail[dir], p, n);
    WS1.wtail[dir] += n;
    return n;
}

static ULONG ws1_wire_pop(int dir, BYTE *p, ULONG n)
{
    ULONG avail = ws1_wire_len(dir);
    if (n > avail) n = avail;
    if (n) memcpy(p, WS1.wire[dir] + WS1.whead[dir], n);
    WS1.whead[dir] += n;
    if (WS1.whead[dir] == WS1.wtail[dir]) WS1.whead[dir] = WS1.wtail[dir] = 0;
    return n;
}

static void ws1_reset_pair(int nomask, int noutf8, int submode, char *o, size_t on)
{
    WS1_PROP props[2];
    ULONG nprop = 0;
    BOOL b_mask = TRUE, b_utf8 = TRUE;
    HRESULT hc, hs, h1 = S_FALSE, h2 = S_FALSE, h3 = S_FALSE, h4 = S_FALSE;
    static PCSTR kSubs[2] = { "chat", "superchat" };
    WS1_HDR *chdr = NULL, *shdr = NULL;
    ULONG nchdr = 0, nshdr = 0, sel_sub = 999;

    if (WS1.cli) { p_WebSocketAbortHandle(WS1.cli); p_WebSocketDeleteHandle(WS1.cli); WS1.cli = NULL; }
    if (WS1.srv) { p_WebSocketAbortHandle(WS1.srv); p_WebSocketDeleteHandle(WS1.srv); WS1.srv = NULL; }
    ws1_wire_reset();
    WS1.ready = 0;
    WS1.nomask = nomask;
    WS1.noutf8 = noutf8;

    if (nomask) { props[nprop].Type = 2 /* DISABLE_MASKING */; props[nprop].pvValue = &b_mask; props[nprop].ulValueSize = sizeof(b_mask); nprop++; }
    if (noutf8) { props[nprop].Type = 4 /* DISABLE_UTF8_VERIFICATION */; props[nprop].pvValue = &b_utf8; props[nprop].ulValueSize = sizeof(b_utf8); nprop++; }
    hc = p_WebSocketCreateClientHandle(nprop ? props : NULL, nprop, &WS1.cli);
    hs = p_WebSocketCreateServerHandle(noutf8 ? &props[nprop - 1] : NULL, noutf8 ? 1u : 0u, &WS1.srv);

    if (SUCCEEDED(hc) && SUCCEEDED(hs) && submode != 3) {
        h1 = p_WebSocketBeginClientHandshake(WS1.cli, submode ? kSubs : NULL, submode ? 2u : 0u, NULL, 0, NULL, 0, &chdr, &nchdr);
        if (SUCCEEDED(h1)) {
            WS1_HDR req[16];
            ULONG nreq = nchdr < 15 ? nchdr : 15;
            for (ULONG i = 0; i < nreq; i++) req[i] = chdr[i];
            req[nreq].pcName = "Host"; req[nreq].ulNameLength = 4;
            req[nreq].pcValue = "sw94.invalid"; req[nreq].ulValueLength = 12;
            nreq++;
            const char *pick = (submode == 1) ? "chat" : (submode == 2 ? "superchat" : NULL);
            h2 = p_WebSocketBeginServerHandshake(WS1.srv, pick, NULL, 0, req, nreq, &shdr, &nshdr);
            if (SUCCEEDED(h2)) {
                /* EndClientHandshake MUST read shdr before EndServerHandshake frees it! */
                h4 = p_WebSocketEndClientHandshake(WS1.cli, shdr, nshdr, NULL, NULL, submode ? &sel_sub : NULL);
                h3 = p_WebSocketEndServerHandshake(WS1.srv);
                if (SUCCEEDED(h3) && SUCCEEDED(h4)) WS1.ready = 1;
            }
        }
    }
    if (o) snprintf(o, on, "hs:m%d,u%d,s%d:c%08lX,s%08lX,b1=%08lX(%lu),b2=%08lX(%lu),e1=%08lX,e2=%08lX,sub%lu,r%d",
                    nomask, noutf8, submode, H(hc), H(hs), H(h1), H(nchdr), H(h2), H(nshdr), H(h3), H(h4), H(sel_sub), WS1.ready);
}

/* Pump send or receive actions for endpoint `ep` (0=client, 1=server), returning concise summary. */
static void ws1_pump(int ep, ULONG queue, ULONG max_chunk, char *o, size_t on)
{
    void *h = ep ? WS1.srv : WS1.cli;
    int tx_dir = ep ? 1 : 0;
    int rx_dir = ep ? 0 : 1;
    size_t l = 0;
    if (!h) { snprintf(o, on, "nohandle"); return; }
    o[0] = 0;
    for (int it = 0; it < 12; it++) {
        WS1_BUF bufs[4];
        ULONG nbuf = 4, act = 0, btype = 0;
        PVOID app_ctx = NULL, act_ctx = NULL;
        HRESULT hr = p_WebSocketGetAction(h, queue, bufs, &nbuf, &act, &btype, &app_ctx, &act_ctx);
        if (FAILED(hr)) {
            l += (size_t)snprintf(o + l, on - l, "%sE%08lX", it ? ";" : "", H(hr));
            break;
        }
        if (act == 0 /* NO_ACTION */) {
            if (!it) snprintf(o, on, "none");
            break;
        }
        ULONG xfer = 0;
        if (act == 1 /* SEND_TO_NETWORK */) {
            for (ULONG i = 0; i < nbuf; i++) {
                ULONG lim = max_chunk && bufs[i].Data.ulBufferLength > max_chunk ? max_chunk : bufs[i].Data.ulBufferLength;
                ULONG pushed = ws1_wire_push(tx_dir, bufs[i].Data.pbBuffer, lim);
                xfer += pushed;
                if (pushed < bufs[i].Data.ulBufferLength) break;
            }
            p_WebSocketCompleteAction(h, act_ctx, xfer);
            l += (size_t)snprintf(o + l, on - l, "%sSTN:%lu", it ? ";" : "", H(xfer));
        } else if (act == 2 /* INDICATE_SEND_COMPLETE */) {
            p_WebSocketCompleteAction(h, act_ctx, 0);
            l += (size_t)snprintf(o + l, on - l, "%sSC:%lu", it ? ";" : "", H((uintptr_t)app_ctx));
        } else if (act == 3 /* RECEIVE_FROM_NETWORK */) {
            for (ULONG i = 0; i < nbuf; i++) {
                ULONG lim = max_chunk && bufs[i].Data.ulBufferLength > max_chunk ? max_chunk : bufs[i].Data.ulBufferLength;
                ULONG popped = ws1_wire_pop(rx_dir, bufs[i].Data.pbBuffer, lim);
                xfer += popped;
                if (popped < bufs[i].Data.ulBufferLength) break;
            }
            p_WebSocketCompleteAction(h, act_ctx, xfer);
            l += (size_t)snprintf(o + l, on - l, "%sRFN:%lu", it ? ";" : "", H(xfer));
            if (xfer == 0) break;
        } else if (act == 4 /* INDICATE_RECEIVE_COMPLETE */) {
            WS1.rx_pending[ep] = 0;
            uint32_t hash = 2166136261u;
            ULONG tot = 0;
            USHORT cst = 0;
            if (btype == 0x80000004u /* CLOSE */) {
                if (nbuf > 0) {
                    cst = bufs[0].CloseStatus.usStatus;
                    tot = bufs[0].CloseStatus.ulReasonLength;
                    if (bufs[0].CloseStatus.pbReason && tot) hash = fnv_acc(hash, bufs[0].CloseStatus.pbReason, tot);
                }
            } else {
                for (ULONG i = 0; i < nbuf; i++) {
                    tot += bufs[i].Data.ulBufferLength;
                    if (bufs[i].Data.pbBuffer && bufs[i].Data.ulBufferLength)
                        hash = fnv_acc(hash, bufs[i].Data.pbBuffer, bufs[i].Data.ulBufferLength);
                }
            }
            p_WebSocketCompleteAction(h, act_ctx, 0);
            l += (size_t)snprintf(o + l, on - l, "%sRC:t%lX,n%lu,st%u,c%lu,h%08lX", it ? ";" : "", H(btype & 0xFFu), H(tot), cst, H((uintptr_t)app_ctx), H(tot ? hash : 0));
        } else {
            p_WebSocketCompleteAction(h, act_ctx, 0);
            l += (size_t)snprintf(o + l, on - l, "%sA%lu", it ? ";" : "", H(act));
        }
        if (l + 24 >= on) break;
    }
}

static void ws1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int ep = (int)(c & 1);
    void *h = ep ? WS1.srv : WS1.cli;
    char s1[240];
    HRESULT hr;
    switch (op) {
    case 0: /* rebuild pair + handshake */
        ws1_reset_pair((int)(a & 1), (int)((a >> 1) & 1), (int)(b % 4), v, vn);
        break;
    case 1: case 2: case 3: { /* Send UTF-8 / Binary / Fragment / Ping / Unsolicited Pong */
        static const ULONG kBt[6] = {
            0x80000000u /* UTF8_MSG */, 0x80000001u /* UTF8_FRAG */, 0x80000002u /* BIN_MSG */,
            0x80000003u /* BIN_FRAG */, 0x80000005u /* PING_PONG */, 0x80000006u /* UNSOLICITED_PONG */
        };
        ULONG bt = kBt[a % 6];
        ULONG idx = WS1.tx_idx[ep]++ % WS1_TX_SLOTS;
        BYTE *buf = WS1.tx[ep][idx];
        ULONG len = (b % 5 == 0) ? 0u : (1u + (b % 48u));
        WS1_BUF wb;
        memset(&wb, 0, sizeof(wb));
        if (bt == 0x80000000u || bt == 0x80000001u) {
            if (d % 7 == 0 && len >= 2) {
                /* Deliberately invalid UTF-8 sequence (overlong / lone continuation) */
                buf[0] = 0xFF; buf[1] = 0xFE;
                for (ULONG i = 2; i < len; i++) buf[i] = (BYTE)('A' + (i % 26));
            } else {
                for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)('a' + ((i + d) % 26));
            }
        } else {
            for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)((i * 29u + d * 7u) & 0xFFu);
        }
        wb.Data.pbBuffer = buf;
        wb.Data.ulBufferLength = len;
        ULONG tag = ++WS1.seq & 0xFFFu;
        hr = h ? p_WebSocketSend(h, bt, (d % 11 == 0 && len == 0) ? NULL : &wb, (PVOID)(uintptr_t)tag) : E_POINTER;
        snprintf(v, vn, "send:%d,t%lX,n%lu,bad%d:%08lX", ep, H(bt & 0xFFu), H(len), d % 7 == 0, H(hr));
        break;
    }
    case 4: { /* Send Close frame */
        static const USHORT kSt[6] = { 1000, 1001, 1002, 1005, 1007, 3000 };
        static const char kRsn[] = "sw94-bye";
        WS1_BUF wb;
        memset(&wb, 0, sizeof(wb));
        wb.CloseStatus.usStatus = kSt[a % 6];
        wb.CloseStatus.pbReason = (b & 1) ? (PBYTE)(uintptr_t)kRsn : NULL;
        wb.CloseStatus.ulReasonLength = (b & 1) ? (ULONG)strlen(kRsn) : 0u;
        hr = h ? p_WebSocketSend(h, 0x80000004u /* CLOSE */, &wb, (PVOID)(uintptr_t)(++WS1.seq & 0xFFFu)) : E_POINTER;
        snprintf(v, vn, "close:%d,st%u,r%u:%08lX", ep, kSt[a % 6], b & 1, H(hr));
        break;
    }
    case 5: case 6: { /* Queue Receive (internal buffer or caller static buffer) */
        WS1_BUF wb;
        memset(&wb, 0, sizeof(wb));
        wb.Data.pbBuffer = WS1.rxbuf[ep];
        wb.Data.ulBufferLength = (b & 1) ? 16u : (ULONG)sizeof(WS1.rxbuf[ep]);
        int use_ext = (a & 1) && !WS1.rx_pending[ep];
        hr = h ? p_WebSocketReceive(h, use_ext ? &wb : NULL, (PVOID)(uintptr_t)(++WS1.seq & 0xFFFu)) : E_POINTER;
        if (SUCCEEDED(hr) && use_ext) WS1.rx_pending[ep] = 1;
        snprintf(v, vn, "recv:%d,ext%d,cap%lu:%08lX", ep, use_ext, H(wb.Data.ulBufferLength), H(hr));
        break;
    }
    case 7: case 8: case 9: case 10: { /* Pump SEND, RECEIVE, or ALL action queue (optionally trickle-chunked) */
        ULONG q = (op == 7) ? 1u : (op == 8 ? 2u : 3u);
        ULONG chunk = (d % 4 == 0) ? (1u + (b % 7u)) : 0u;
        ws1_pump(ep, q, chunk, s1, sizeof(s1));
        snprintf(v, vn, "pump:%d,q%lu,ch%lu:%s", ep, H(q), H(chunk), s1);
        break;
    }
    case 11: { /* Full round-trip: pump sender's SEND queue, queue receiver's RECV, pump receiver's ALL queue */
        char s2[140];
        int peer = ep ^ 1;
        ws1_pump(ep, 1u, 0, s1, sizeof(s1));
        if (peer ? WS1.srv : WS1.cli) p_WebSocketReceive(peer ? WS1.srv : WS1.cli, NULL, (PVOID)(uintptr_t)(++WS1.seq & 0xFFFu));
        ws1_pump(peer, 3u, 0, s2, sizeof(s2));
        snprintf(v, vn, "rt:%d->%d:tx[%s],rx[%s]", ep, peer, s1, s2);
        break;
    }
    case 12: { /* WebSocketGetGlobalProperty */
        ULONG vals[4] = { 0, 0, 0, 0 };
        ULONG sz = (b & 1) ? 2u : (ULONG)sizeof(vals);
        ULONG prop = (a % 3 == 0) ? 6u /* SUPPORTED_VERSIONS */ : (a % 3 == 1 ? 0u : 99u);
        hr = p_WebSocketGetGlobalProperty(prop, (b & 2) ? NULL : vals, &sz);
        snprintf(v, vn, "gprop:t%lu,sm%u,np%u:%08lX,sz%lu,v0=%lu", H(prop), b & 1, (b >> 1) & 1, H(hr), H(sz), H(vals[0]));
        break;
    }
    case 13: { /* Malformed handshake rejection tests on fresh temporary handles */
        void *tmp = NULL;
        WS1_HDR *out = NULL;
        ULONG nout = 0;
        if (a & 1) {
            /* Bad server handshake inputs */
            static WS1_HDR kBadReq[3][3] = {
                { { "Upgrade", 7, "notws", 5 }, { "Connection", 10, "Upgrade", 7 }, { "Sec-WebSocket-Version", 21, "13", 2 } },
                { { "Upgrade", 7, "websocket", 9 }, { "Connection", 10, "Upgrade", 7 }, { "Sec-WebSocket-Version", 21, "8", 1 } },
                { { "Upgrade", 7, "websocket", 9 }, { "Connection", 10, "Upgrade", 7 }, { "Sec-WebSocket-Key", 17, "bad", 3 } },
            };
            hr = p_WebSocketCreateServerHandle(NULL, 0, &tmp);
            HRESULT h2 = SUCCEEDED(hr) ? p_WebSocketBeginServerHandshake(tmp, NULL, NULL, 0, kBadReq[b % 3], 3, &out, &nout) : hr;
            if (tmp) p_WebSocketDeleteHandle(tmp);
            snprintf(v, vn, "badhs:srv,v%u:%08lX,%08lX,n%lu", b % 3, H(hr), H(h2), H(nout));
        } else {
            /* Bad client EndClientHandshake response (wrong Sec-WebSocket-Accept) */
            static WS1_HDR kBadResp[3] = {
                { "Upgrade", 7, "websocket", 9 }, { "Connection", 10, "Upgrade", 7 }, { "Sec-WebSocket-Accept", 20, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=", 28 }
            };
            hr = p_WebSocketCreateClientHandle(NULL, 0, &tmp);
            HRESULT h1 = SUCCEEDED(hr) ? p_WebSocketBeginClientHandshake(tmp, NULL, 0, NULL, 0, NULL, 0, &out, &nout) : hr;
            HRESULT h2 = SUCCEEDED(h1) ? p_WebSocketEndClientHandshake(tmp, kBadResp, (b & 1) ? 3u : 1u, NULL, NULL, NULL) : h1;
            if (tmp) p_WebSocketDeleteHandle(tmp);
            snprintf(v, vn, "badhs:cli,c%u:%08lX,%08lX,%08lX", (b & 1) ? 3u : 1u, H(hr), H(h1), H(h2));
        }
        break;
    }
    case 14: { /* Property validation on WebSocketCreateClientHandle */
        WS1_PROP pr;
        ULONG u32 = (b & 1) ? 0u : 1024u;
        void *tmp = NULL;
        pr.Type = a % 8;
        pr.pvValue = &u32;
        pr.ulValueSize = (d & 1) ? sizeof(u32) : 2u;
        hr = p_WebSocketCreateClientHandle(&pr, 1, &tmp);
        if (tmp) p_WebSocketDeleteHandle(tmp);
        snprintf(v, vn, "mkprop:t%lu,v%lu,sz%lu:%08lX", H(pr.Type), H(u32), H(pr.ulValueSize), H(hr));
        break;
    }
    case 15: { /* Inject malformed RFC 6455 wire bytes into c->s or s->c (protocol error path) */
        static const BYTE kBadWire[4][6] = {
            { 0x8F, 0x00, 0, 0, 0, 0 },       /* unknown opcode 0xF */
            { 0xF1, 0x01, 'A', 0, 0, 0 },     /* reserved RSV1/2/3 bits set */
            { 0x08, 0x00, 0, 0, 0, 0 },       /* fragmented control frame (FIN=0, close) */
            { 0x81, 0x02, 0xFF, 0xFE, 0, 0 }, /* unmasked/bad-UTF8 text frame */
        };
        static const ULONG kBadLen[4] = { 2, 3, 2, 4 };
        int idx = (int)(a % 4);
        ULONG pushed = ws1_wire_push(ep, kBadWire[idx], kBadLen[idx]);
        snprintf(v, vn, "inj:d%d,k%d:p%lu,w%lu", ep, idx, H(pushed), H(ws1_wire_len(ep)));
        break;
    }
    default: { /* AbortHandle + subsequent Send/GetAction error code */
        if (h) p_WebSocketAbortHandle(h);
        WS1_BUF wb;
        BYTE one = 0x41;
        wb.Data.pbBuffer = &one;
        wb.Data.ulBufferLength = 1;
        hr = h ? p_WebSocketSend(h, 0x80000002u, &wb, (PVOID)1) : E_POINTER;
        snprintf(v, vn, "abort:%d:send%08lX", ep, H(hr));
        break;
    }
    }
}

static void fuzz_websocket_proto(void)
{
    const uint64_t seed = 0x9401AE850C700001ULL;
    HMODULE m = LoadLibraryA("websocket.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&WS1, 0, sizeof(WS1));
    LOAD(m, WebSocketCreateClientHandle); LOAD(m, WebSocketCreateServerHandle); LOAD(m, WebSocketDeleteHandle);
    LOAD(m, WebSocketAbortHandle); LOAD(m, WebSocketBeginClientHandshake); LOAD(m, WebSocketEndClientHandshake);
    LOAD(m, WebSocketBeginServerHandshake); LOAD(m, WebSocketEndServerHandshake); LOAD(m, WebSocketSend);
    LOAD(m, WebSocketReceive); LOAD(m, WebSocketGetAction); LOAD(m, WebSocketCompleteAction); LOAD(m, WebSocketGetGlobalProperty);
    if (m && p_WebSocketCreateClientHandle && p_WebSocketCreateServerHandle && p_WebSocketDeleteHandle &&
        p_WebSocketAbortHandle && p_WebSocketBeginClientHandshake && p_WebSocketEndClientHandshake &&
        p_WebSocketBeginServerHandshake && p_WebSocketEndServerHandshake && p_WebSocketSend && p_WebSocketReceive &&
        p_WebSocketGetAction && p_WebSocketCompleteAction && p_WebSocketGetGlobalProperty) {
        ws1_reset_pair(1, 0, 1, NULL, 0);
        ok = 1;
    }
    run_domain("websocket_proto", seed, 17, ok, stage, ws1_step);
    if (WS1.cli) { p_WebSocketAbortHandle(WS1.cli); p_WebSocketDeleteHandle(WS1.cli); }
    if (WS1.srv) { p_WebSocketAbortHandle(WS1.srv); p_WebSocketDeleteHandle(WS1.srv); }
}

/* =========================================================================
 * 2. fuzz.odbc_sql_env: odbc32.dll ODBC 3.x Driver Manager handle, attribute and diagnostic state machine.
 *    Two ENV slots (one with ODBC_VERSION set, one dynamically toggled/recreated), two DBC slots (allocated on
 *    either ENV), plus STMT/DESC allocation attempts on unconnected DBCs (08003), parent-before-child SQLFreeHandle
 *    precedence (HY010), SQLSetEnvAttr/SQLGetEnvAttr, SQLSetConnectAttrW/SQLGetConnectAttrW, SQLDriversW/
 *    SQLDataSourcesW (never logging runner-specific driver lists, only return codes/SQLSTATE/presence),
 *    SQLDriverConnectW strictly with SQL_DRIVER_NOPROMPT on nonexistent/malformed strings, SQLDisconnect,
 *    SQLEndTran, SQLGetInfoW, SQLGetFunctions, SQLGetDiagRecW and SQLGetDiagFieldW.
 * ========================================================================= */
static SQLRETURN (WINAPI *p_SQLAllocHandle)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
static SQLRETURN (WINAPI *p_SQLFreeHandle)(SQLSMALLINT, SQLHANDLE);
static SQLRETURN (WINAPI *p_SQLSetEnvAttr)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER);
static SQLRETURN (WINAPI *p_SQLGetEnvAttr)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
static SQLRETURN (WINAPI *p_SQLSetConnectAttrW)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER);
static SQLRETURN (WINAPI *p_SQLGetConnectAttrW)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);
static SQLRETURN (WINAPI *p_SQLDriversW)(SQLHENV, SQLUSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *);
static SQLRETURN (WINAPI *p_SQLDataSourcesW)(SQLHENV, SQLUSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *);
static SQLRETURN (WINAPI *p_SQLGetDiagRecW)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLWCHAR *, SQLINTEGER *, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *);
static SQLRETURN (WINAPI *p_SQLGetDiagFieldW)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *);
static SQLRETURN (WINAPI *p_SQLDriverConnectW)(SQLHDBC, SQLHWND, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLUSMALLINT);
static SQLRETURN (WINAPI *p_SQLDisconnect)(SQLHDBC);
static SQLRETURN (WINAPI *p_SQLEndTran)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT);
static SQLRETURN (WINAPI *p_SQLGetInfoW)(SQLHDBC, SQLUSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *);
static SQLRETURN (WINAPI *p_SQLGetFunctions)(SQLHDBC, SQLUSMALLINT, SQLUSMALLINT *);

#define O2_ENVS 2
#define O2_DBCS 2
static struct {
    SQLHENV env[O2_ENVS];
    SQLHDBC dbc[O2_DBCS];
    int dbc_parent[O2_DBCS]; /* which env slot owns dbc[i], or -1 */
    int env_ver[O2_ENVS];    /* 0=unset, 2=OV_ODBC2, 3=OV_ODBC3, 38=OV_ODBC3_80 */
} O2;

/* Fetch SQLSTATE + native error from record 1 of the given handle. */
static void o2_diag(SQLSMALLINT htype, SQLHANDLE h, char *o, size_t on)
{
    SQLWCHAR st[8];
    SQLWCHAR msg[96];
    SQLINTEGER nat = 0;
    SQLSMALLINT ml = 0;
    char sa[16];
    if (!h) { snprintf(o, on, "-"); return; }
    memset(st, 0, sizeof(st));
    memset(msg, 0, sizeof(msg));
    SQLRETURN r = p_SQLGetDiagRecW(htype, h, 1, st, &nat, msg, 95, &ml);
    if (r == SQL_SUCCESS || r == SQL_SUCCESS_WITH_INFO) {
        w2a(st, 6, sa, sizeof(sa));
        snprintf(o, on, "%s/%ld", sa, (long)nat);
    } else {
        snprintf(o, on, "d%d", (int)r);
    }
}

static void o2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int es = (int)(a % O2_ENVS), ds = (int)(b % O2_DBCS);
    char dg[48];
    SQLRETURN rc, rc2;
    switch (op) {
    case 0: { /* Allocate ENV handle */
        if (O2.env[es]) { snprintf(v, vn, "allocenv:%d:exists", es); break; }
        SQLHANDLE h = SQL_NULL_HANDLE;
        rc = p_SQLAllocHandle(SQL_HANDLE_ENV, (c % 5 == 0) ? (SQLHANDLE)(uintptr_t)1 : SQL_NULL_HANDLE, &h);
        if (rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) { O2.env[es] = (SQLHENV)h; O2.env_ver[es] = 0; }
        snprintf(v, vn, "allocenv:%d,badin%d:%d,h%d", es, c % 5 == 0, (int)rc, h != SQL_NULL_HANDLE);
        break;
    }
    case 1: { /* SetEnvAttr (ODBC_VERSION, CONNECTION_POOLING, CP_MATCH, OUTPUT_NTS, invalid attr) */
        static const SQLINTEGER kAttr[6] = {
            SQL_ATTR_ODBC_VERSION, SQL_ATTR_CONNECTION_POOLING, SQL_ATTR_CP_MATCH, SQL_ATTR_OUTPUT_NTS, 99999, SQL_ATTR_ODBC_VERSION
        };
        static const uintptr_t kVer[4] = { SQL_OV_ODBC2, SQL_OV_ODBC3, 380 /* SQL_OV_ODBC3_80 */, 99 };
        int ai = (int)(b % 6);
        uintptr_t val = 0;
        if (ai == 0 || ai == 5) val = kVer[d % 4];
        else if (ai == 1) val = (d % 4);
        else if (ai == 2) val = (d % 3);
        else if (ai == 3) val = (d & 1) ? SQL_TRUE : SQL_FALSE;
        else val = d % 4;
        SQLHENV he = (c % 7 == 0) ? SQL_NULL_HENV : O2.env[es];
        rc = p_SQLSetEnvAttr(he, kAttr[ai], (SQLPOINTER)val, (d & 8) ? SQL_IS_INTEGER : 0);
        if ((rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) && he && (ai == 0 || ai == 5)) O2.env_ver[es] = (int)val;
        o2_diag(SQL_HANDLE_ENV, he, dg, sizeof(dg));
        snprintf(v, vn, "setenv:%d,a%d,v%lu,n%d:%d,%s", es, ai, H(val), c % 7 == 0, (int)rc, dg);
        break;
    }
    case 2: { /* GetEnvAttr */
        static const SQLINTEGER kAttr[5] = {
            SQL_ATTR_ODBC_VERSION, SQL_ATTR_CONNECTION_POOLING, SQL_ATTR_CP_MATCH, SQL_ATTR_OUTPUT_NTS, 99999
        };
        SQLINTEGER val = -1, sl = -1;
        SQLHENV he = O2.env[es];
        rc = p_SQLGetEnvAttr(he, kAttr[b % 5], &val, (d & 1) ? (SQLINTEGER)sizeof(val) : 0, &sl);
        o2_diag(SQL_HANDLE_ENV, he, dg, sizeof(dg));
        snprintf(v, vn, "getenv:%d,a%u:%d,v%ld,%s", es, b % 5, (int)rc, (long)val, dg);
        break;
    }
    case 3: { /* Allocate DBC handle under ENV */
        if (O2.dbc[ds]) { snprintf(v, vn, "allocdbc:%d:exists", ds); break; }
        SQLHANDLE h = SQL_NULL_HANDLE;
        SQLHENV he = (c % 6 == 0) ? SQL_NULL_HENV : O2.env[es];
        rc = p_SQLAllocHandle(SQL_HANDLE_DBC, he, &h);
        if ((rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) && h) { O2.dbc[ds] = (SQLHDBC)h; O2.dbc_parent[ds] = es; }
        o2_diag(SQL_HANDLE_ENV, he, dg, sizeof(dg));
        snprintf(v, vn, "allocdbc:%d<-e%d,n%d:%d,h%d,%s", ds, es, c % 6 == 0, (int)rc, h != SQL_NULL_HANDLE, dg);
        break;
    }
    case 4: { /* Allocate STMT or DESC on unconnected DBC (must fail with 08003) or bad handle type */
        static const SQLSMALLINT kHt[4] = { SQL_HANDLE_STMT, SQL_HANDLE_DESC, 99, SQL_HANDLE_DBC };
        SQLHANDLE h = SQL_NULL_HANDLE;
        SQLSMALLINT ht = kHt[c % 4];
        SQLHANDLE par = (ht == SQL_HANDLE_DBC) ? SQL_NULL_HANDLE : (SQLHANDLE)O2.dbc[ds];
        rc = p_SQLAllocHandle(ht, par, &h);
        if ((rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) && h) p_SQLFreeHandle(ht, h);
        o2_diag(SQL_HANDLE_DBC, O2.dbc[ds], dg, sizeof(dg));
        snprintf(v, vn, "allocchild:t%d,d%d:%d,h%d,%s", (int)ht, ds, (int)rc, h != SQL_NULL_HANDLE, dg);
        break;
    }
    case 5: { /* Free DBC or attempt freeing ENV while child DBCs exist */
        if (c & 1) {
            SQLHENV he = O2.env[es];
            rc = p_SQLFreeHandle(SQL_HANDLE_ENV, he);
            if (rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) { O2.env[es] = NULL; O2.env_ver[es] = 0; }
            o2_diag(SQL_HANDLE_ENV, (rc == SQL_ERROR) ? he : NULL, dg, sizeof(dg));
            snprintf(v, vn, "freeenv:%d:%d,%s", es, (int)rc, dg);
        } else {
            SQLHDBC hd = (d % 5 == 0) ? SQL_NULL_HDBC : O2.dbc[ds];
            rc = p_SQLFreeHandle(SQL_HANDLE_DBC, hd);
            if ((rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) && hd) { O2.dbc[ds] = NULL; O2.dbc_parent[ds] = -1; }
            snprintf(v, vn, "freedbc:%d,n%d:%d", ds, d % 5 == 0, (int)rc);
        }
        break;
    }
    case 6: { /* FreeHandle with mismatched handle type / invalid type */
        SQLHANDLE target = (a & 1) ? (SQLHANDLE)O2.env[es] : (SQLHANDLE)O2.dbc[ds];
        SQLSMALLINT wrong_type = (a & 1) ? SQL_HANDLE_DBC : ((c & 1) ? SQL_HANDLE_STMT : 99);
        rc = p_SQLFreeHandle(wrong_type, target);
        snprintf(v, vn, "freebad:src%u,t%d:%d", a & 1, (int)wrong_type, (int)rc);
        break;
    }
    case 7: case 8: { /* SQLSetConnectAttrW */
        static const SQLINTEGER kCa[8] = {
            SQL_ATTR_LOGIN_TIMEOUT, SQL_ATTR_ACCESS_MODE, SQL_ATTR_AUTOCOMMIT, SQL_ATTR_CONNECTION_TIMEOUT,
            SQL_ATTR_ODBC_CURSORS, SQL_ATTR_PACKET_SIZE, SQL_ATTR_CURRENT_CATALOG, 88888
        };
        int ci = (int)(c % 8);
        SQLHDBC hd = O2.dbc[ds];
        if (ci == 6) {
            static SQLWCHAR kCat[] = L"sw94_cat";
            rc = p_SQLSetConnectAttrW(hd, kCa[ci], kCat, (d & 1) ? SQL_NTS : (SQLINTEGER)(8 * sizeof(SQLWCHAR)));
        } else {
            uintptr_t val = (ci == 0 || ci == 3) ? (uintptr_t)(d % 30) :
                            (ci == 1 || ci == 2) ? (uintptr_t)(d % 3) :
                            (ci == 4) ? (uintptr_t)(d % 4) : (uintptr_t)(512u * (1u + (d % 4u)));
            rc = p_SQLSetConnectAttrW(hd, kCa[ci], (SQLPOINTER)val, SQL_IS_UINTEGER);
        }
        o2_diag(SQL_HANDLE_DBC, hd, dg, sizeof(dg));
        snprintf(v, vn, "setconn:%d,a%d,d%u:%d,%s", ds, ci, d % 30, (int)rc, dg);
        break;
    }
    case 9: case 10: { /* SQLGetConnectAttrW */
        static const SQLINTEGER kCa[8] = {
            SQL_ATTR_LOGIN_TIMEOUT, SQL_ATTR_ACCESS_MODE, SQL_ATTR_AUTOCOMMIT, SQL_ATTR_CONNECTION_TIMEOUT,
            SQL_ATTR_ODBC_CURSORS, SQL_ATTR_CONNECTION_DEAD, SQL_ATTR_CURRENT_CATALOG, 88888
        };
        int ci = (int)(c % 8);
        SQLHDBC hd = O2.dbc[ds];
        SQLINTEGER sl = -1;
        if (ci == 6) {
            SQLWCHAR buf[32];
            char s1[40];
            memset(buf, 0, sizeof(buf));
            rc = p_SQLGetConnectAttrW(hd, kCa[ci], buf, (d & 1) ? 4 : (SQLINTEGER)sizeof(buf), &sl);
            w2a(buf, 28, s1, sizeof(s1));
            o2_diag(SQL_HANDLE_DBC, hd, dg, sizeof(dg));
            snprintf(v, vn, "getconn:%d,cat,sm%u:%d,sl%ld,'%s',%s", ds, d & 1, (int)rc, (long)sl, s1, dg);
        } else {
            SQLUINTEGER uval = 0xDEADBEEFu;
            rc = p_SQLGetConnectAttrW(hd, kCa[ci], &uval, (SQLINTEGER)sizeof(uval), &sl);
            o2_diag(SQL_HANDLE_DBC, hd, dg, sizeof(dg));
            snprintf(v, vn, "getconn:%d,a%d:%d,v%lu,%s", ds, ci, (int)rc, H(rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO ? uval : 0u), dg);
        }
        break;
    }
    case 11: { /* SQLDriverConnectW with SQL_DRIVER_NOPROMPT on malformed/unknown strings */
        static const WCHAR *const kCs[6] = {
            L"DRIVER={SW94NoSuchDriver};", L"DSN=SW94NoSuchDSN;", L"", L"BADSYNTAX",
            L"FILEDSN=C:\\sw94_no_such_dir\\x.dsn;", L"DRIVER={SW94NoSuchDriver};UID=a;PWD=b;"
        };
        SQLWCHAR out[64];
        SQLSMALLINT outlen = -1;
        SQLHDBC hd = O2.dbc[ds];
        const WCHAR *cs = kCs[c % 6];
        memset(out, 0, sizeof(out));
        rc = p_SQLDriverConnectW(hd, NULL, (SQLWCHAR *)(uintptr_t)cs, (d & 1) ? SQL_NTS : (SQLSMALLINT)wcslen(cs),
                                 out, 64, &outlen, SQL_DRIVER_NOPROMPT);
        if (rc == SQL_SUCCESS || rc == SQL_SUCCESS_WITH_INFO) p_SQLDisconnect(hd);
        o2_diag(SQL_HANDLE_DBC, hd, dg, sizeof(dg));
        snprintf(v, vn, "drvconn:%d,s%u,nts%u:%d,%s", ds, c % 6, d & 1, (int)rc, dg);
        break;
    }
    case 12: { /* SQLDriversW (direction validation & truncation; never logs runner driver names) */
        static const SQLUSMALLINT kDir[4] = { SQL_FETCH_FIRST, SQL_FETCH_NEXT, 99, SQL_FETCH_FIRST };
        SQLWCHAR desc[64], attr[64];
        SQLSMALLINT dl = -1, al = -1;
        SQLHENV he = O2.env[es];
        SQLSMALLINT cap = (d & 1) ? 2 : 64;
        memset(desc, 0, sizeof(desc));
        memset(attr, 0, sizeof(attr));
        rc = p_SQLDriversW(he, kDir[c % 4], desc, cap, &dl, attr, cap, &al);
        o2_diag(SQL_HANDLE_ENV, he, dg, sizeof(dg));
        snprintf(v, vn, "drivers:%d,dir%u,cap%d:%d,has%d,%s", es, c % 4, (int)cap, (int)rc, dl > 0, dg);
        break;
    }
    case 13: { /* SQLDataSourcesW */
        static const SQLUSMALLINT kDir[4] = { SQL_FETCH_FIRST_USER, SQL_FETCH_FIRST_SYSTEM, SQL_FETCH_NEXT, 99 };
        SQLWCHAR dsn[64], desc[64];
        SQLSMALLINT dl = -1, sl = -1;
        SQLHENV he = O2.env[es];
        rc = p_SQLDataSourcesW(he, kDir[c % 4], dsn, 64, &dl, desc, 64, &sl);
        o2_diag(SQL_HANDLE_ENV, he, dg, sizeof(dg));
        snprintf(v, vn, "dsns:%d,dir%u:%d,%s", es, c % 4, (int)rc, dg);
        break;
    }
    case 14: { /* SQLGetDiagFieldW & SQLGetDiagRecW record boundary checks */
        SQLHANDLE target = (c & 1) ? (SQLHANDLE)O2.dbc[ds] : (SQLHANDLE)O2.env[es];
        SQLSMALLINT htype = (c & 1) ? SQL_HANDLE_DBC : SQL_HANDLE_ENV;
        SQLINTEGER num = -1, nat = -1;
        SQLRETURN drc = -99;
        SQLWCHAR st[8];
        SQLSMALLINT sl = -1;
        char sa[16] = "-";
        rc = p_SQLGetDiagFieldW(htype, target, 0, SQL_DIAG_NUMBER, &num, 0, NULL);
        rc2 = p_SQLGetDiagFieldW(htype, target, 0, SQL_DIAG_RETURNCODE, &drc, 0, NULL);
        memset(st, 0, sizeof(st));
        SQLSMALLINT rec = (SQLSMALLINT)(d % 3); /* 0=invalid, 1=first, 2=second */
        SQLRETURN rc3 = p_SQLGetDiagFieldW(htype, target, rec, SQL_DIAG_SQLSTATE, st, (SQLSMALLINT)sizeof(st), &sl);
        if (rc3 == SQL_SUCCESS || rc3 == SQL_SUCCESS_WITH_INFO) w2a(st, 6, sa, sizeof(sa));
        SQLRETURN rc4 = p_SQLGetDiagFieldW(htype, target, rec, SQL_DIAG_NATIVE, &nat, 0, NULL);
        snprintf(v, vn, "diagf:t%d,r%d:n%d/%ld,rc%d/%d,st%d/%s,nat%d/%ld", (int)htype, (int)rec, (int)rc, (long)num, (int)rc2, (int)drc, (int)rc3, sa, (int)rc4, (long)nat);
        break;
    }
    case 15: { /* SQLDisconnect / SQLEndTran on unconnected DBC or ENV */
        if (c & 1) {
            rc = p_SQLDisconnect(O2.dbc[ds]);
            o2_diag(SQL_HANDLE_DBC, O2.dbc[ds], dg, sizeof(dg));
            snprintf(v, vn, "disc:%d:%d,%s", ds, (int)rc, dg);
        } else {
            SQLSMALLINT htype = (d & 1) ? SQL_HANDLE_ENV : SQL_HANDLE_DBC;
            SQLHANDLE target = (d & 1) ? (SQLHANDLE)O2.env[es] : (SQLHANDLE)O2.dbc[ds];
            SQLSMALLINT comp = (d & 2) ? SQL_ROLLBACK : ((d & 4) ? 99 : SQL_COMMIT);
            rc = p_SQLEndTran(htype, target, comp);
            o2_diag(htype, target, dg, sizeof(dg));
            snprintf(v, vn, "endtran:t%d,c%d:%d,%s", (int)htype, (int)comp, (int)rc, dg);
        }
        break;
    }
    default: { /* SQLGetInfoW / SQLGetFunctions on unconnected DBC (must fail with 08003) */
        SQLHDBC hd = O2.dbc[ds];
        if (c & 1) {
            SQLWCHAR buf[32];
            SQLSMALLINT cb = -1;
            memset(buf, 0, sizeof(buf));
            rc = p_SQLGetInfoW(hd, SQL_DM_VER, buf, (SQLSMALLINT)sizeof(buf), &cb);
            o2_diag(SQL_HANDLE_DBC, hd, dg, sizeof(dg));
            snprintf(v, vn, "getinfo:%d:%d,has%d,%s", ds, (int)rc, cb > 0, dg);
        } else {
            SQLUSMALLINT sup = 99;
            rc = p_SQLGetFunctions(hd, (d & 1) ? SQL_API_SQLALLOCHANDLE : 9999, &sup);
            o2_diag(SQL_HANDLE_DBC, hd, dg, sizeof(dg));
            snprintf(v, vn, "getfn:%d,f%u:%d,s%u,%s", ds, d & 1, (int)rc, sup, dg);
        }
        break;
    }
    }
}

static void fuzz_odbc_sql_env(void)
{
    const uint64_t seed = 0x94020DBC50100002ULL;
    HMODULE m = LoadLibraryA("odbc32.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&O2, 0, sizeof(O2));
    O2.dbc_parent[0] = O2.dbc_parent[1] = -1;
    {
        /* SQLAllocHandle is macro-aliased to SQLAllocHandleStd in sqlext.h; resolve both cleanly. */
        FARPROC fp = m ? GetProcAddress(m, "SQLAllocHandle") : NULL;
        memcpy(&p_SQLAllocHandle, &fp, sizeof(fp));
    }
    LOAD(m, SQLFreeHandle); LOAD(m, SQLSetEnvAttr); LOAD(m, SQLGetEnvAttr); LOAD(m, SQLSetConnectAttrW);
    LOAD(m, SQLGetConnectAttrW); LOAD(m, SQLDriversW); LOAD(m, SQLDataSourcesW); LOAD(m, SQLGetDiagRecW);
    LOAD(m, SQLGetDiagFieldW); LOAD(m, SQLDriverConnectW); LOAD(m, SQLDisconnect); LOAD(m, SQLEndTran);
    LOAD(m, SQLGetInfoW); LOAD(m, SQLGetFunctions);
    if (m && p_SQLAllocHandle && p_SQLFreeHandle && p_SQLSetEnvAttr && p_SQLGetEnvAttr && p_SQLSetConnectAttrW &&
        p_SQLGetConnectAttrW && p_SQLDriversW && p_SQLDataSourcesW && p_SQLGetDiagRecW && p_SQLGetDiagFieldW &&
        p_SQLDriverConnectW && p_SQLDisconnect && p_SQLEndTran && p_SQLGetInfoW && p_SQLGetFunctions) {
        SQLHANDLE h = SQL_NULL_HANDLE;
        if (p_SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &h) == SQL_SUCCESS) {
            O2.env[0] = (SQLHENV)h;
            if (p_SQLSetEnvAttr(O2.env[0], SQL_ATTR_ODBC_VERSION, (SQLPOINTER)(uintptr_t)SQL_OV_ODBC3, 0) == SQL_SUCCESS)
                O2.env_ver[0] = SQL_OV_ODBC3;
            if (p_SQLAllocHandle(SQL_HANDLE_DBC, O2.env[0], &h) == SQL_SUCCESS) {
                O2.dbc[0] = (SQLHDBC)h;
                O2.dbc_parent[0] = 0;
            }
        }
        ok = 1;
    }
    run_domain("odbc_sql_env", seed, 17, ok, stage, o2_step);
    for (int i = 0; i < O2_DBCS; i++) if (O2.dbc[i]) p_SQLFreeHandle(SQL_HANDLE_DBC, O2.dbc[i]);
    for (int i = 0; i < O2_ENVS; i++) if (O2.env[i]) p_SQLFreeHandle(SQL_HANDLE_ENV, O2.env[i]);
}

/* =========================================================================
 * 3. fuzz.wldap_ber_dn: wldap32.dll completely offline ASN.1 BER & LDAP DN/option state machine.
 *    Two BER encoder slots (ber_alloc_t, ber_printf: bool, int, enum, null, string, octet, sequence, set, custom
 *    tag, ber_flatten -> flat BERVAL byte buffer), two BER decoder slots (ber_init from flattened or malformed
 *    ASN.1 blobs, ber_peek_tag, ber_skip_tag, ber_first_element, ber_next_element, ber_scanf), plus two offline
 *    LDAP* handles from ldap_initW("sw94.invalid" / "127.0.0.1", never connected), ldap_set_optionW/get_optionW,
 *    ldap_explode_dnW, ldap_dn2ufnW, ldap_ufn2dnW, ldap_err2stringW and ldap_unbind. All BERAPI/LDAPAPI are __cdecl.
 * ========================================================================= */
static BerElement *(BERAPI *p_ber_alloc_t)(INT);
static void        (BERAPI *p_ber_free)(BerElement *, INT);
static void        (BERAPI *p_ber_bvfree)(BERVAL *);
static BerElement *(BERAPI *p_ber_init)(BERVAL *);
static INT         (BERAPI *p_ber_flatten)(BerElement *, PBERVAL *);
static INT         (BERAPI *p_ber_printf)(BerElement *, PSTR, ...);
static ULONG       (BERAPI *p_ber_scanf)(BerElement *, PSTR, ...);
static ULONG       (BERAPI *p_ber_peek_tag)(BerElement *, ULONG *);
static ULONG       (BERAPI *p_ber_skip_tag)(BerElement *, ULONG *);
static ULONG       (BERAPI *p_ber_first_element)(BerElement *, ULONG *, CHAR **);
static ULONG       (BERAPI *p_ber_next_element)(BerElement *, ULONG *, CHAR *);

static LDAP   *(LDAPAPI *p_ldap_initW)(const PWCHAR, ULONG);
static ULONG   (LDAPAPI *p_ldap_unbind)(LDAP *);
static ULONG   (LDAPAPI *p_ldap_get_optionW)(LDAP *, int, void *);
static ULONG   (LDAPAPI *p_ldap_set_optionW)(LDAP *, int, const void *);
static PWCHAR *(LDAPAPI *p_ldap_explode_dnW)(const PWCHAR, ULONG);
static ULONG   (LDAPAPI *p_ldap_value_freeW)(PWCHAR *);
static PWCHAR  (LDAPAPI *p_ldap_dn2ufnW)(const PWCHAR);
static ULONG   (LDAPAPI *p_ldap_ufn2dnW)(const PWCHAR, PWCHAR *);
static void    (LDAPAPI *p_ldap_memfreeW)(PWCHAR);
static PWCHAR  (LDAPAPI *p_ldap_err2stringW)(ULONG);

#define L3_SLOTS 2
static struct {
    BerElement *enc[L3_SLOTS];
    BerElement *dec[L3_SLOTS];
    CHAR *opaque[L3_SLOTS];
    BYTE flat[L3_SLOTS][512];
    ULONG flat_len[L3_SLOTS];
    LDAP *ld[L3_SLOTS];
} L3;

static const WCHAR *const kL3Dn[8] = {
    L"CN=Alice Smith,OU=Engineering,DC=example,DC=com",
    L"cn=bob\\,jr,ou=Ops+l=Berlin,dc=sw94,dc=invalid",
    L"CN=\"Quoted, Name\",O=Acme,C=US",
    L"UID=user123",
    L"",
    L"malformed_no_equals",
    L"CN=a\\20b\\3Dc,DC=test",
    L"CN=One,OU=Two,OU=Three,DC=a,DC=b,DC=c",
};

static const WCHAR *const kL3Ufn[5] = {
    L"Alice Smith, Engineering, example.com",
    L"Bob, Sales, US",
    L"SingleComponent",
    L"",
    L"CN=AlreadyDN,DC=example,DC=com",
};

static void l3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(a % L3_SLOTS);
    char s1[160];
    switch (op) {
    case 0: { /* Allocate/reallocate BER encoder */
        BerElement *nb = p_ber_alloc_t((b & 1) ? LBER_USE_DER : 0);
        if (nb) {
            if (L3.enc[s]) p_ber_free(L3.enc[s], 1);
            L3.enc[s] = nb;
        }
        snprintf(v, vn, "beralloc:%d,der%u:%d", s, b & 1, nb != NULL);
        break;
    }
    case 1: case 2: { /* ber_printf primitive or constructed encodings */
        BerElement *be = L3.enc[s];
        INT r = -99;
        if (!be) { snprintf(v, vn, "berpf:%d:noenc", s); break; }
        switch (b % 8) {
        case 0: r = p_ber_printf(be, "i", (int)(d % 100000) - 50000); break;
        case 1: r = p_ber_printf(be, "b", (int)(d & 1)); break;
        case 2: r = p_ber_printf(be, "e", (int)(d % 16)); break;
        case 3: r = p_ber_printf(be, "n"); break;
        case 4: {
            static const char *const kStr[4] = { "hello", "", "sw94_ber", "a\xC3\xA9" };
            r = p_ber_printf(be, "s", kStr[d % 4]);
            break;
        }
        case 5: {
            BYTE oct[16];
            ULONG olen = d % 17;
            for (ULONG i = 0; i < olen; i++) oct[i] = (BYTE)(i * 19u + d);
            r = p_ber_printf(be, "o", (char *)oct, (ULONG)olen);
            break;
        }
        case 6:
            r = p_ber_printf(be, "{isb}", (int)(d % 500), "seqitem", (int)((d >> 1) & 1));
            break;
        default:
            r = p_ber_printf(be, "[tios]", (ULONG)(0x80u + (d % 8u)), (int)(d % 100), "raw", 3UL, "end");
            break;
        }
        snprintf(v, vn, "berpf:%d,k%u:%d", s, b % 8, r);
        break;
    }
    case 3: { /* Nested sequence / set structure via ber_printf */
        BerElement *be = L3.enc[s];
        if (!be) { snprintf(v, vn, "bernest:%d:noenc", s); break; }
        INT r1 = p_ber_printf(be, "{");
        INT r2 = p_ber_printf(be, "i{sn}", (int)(b % 1000), "nested");
        INT r3 = p_ber_printf(be, "[ie]}", (int)(d % 50), (int)(d % 5));
        snprintf(v, vn, "bernest:%d:%d,%d,%d", s, r1, r2, r3);
        break;
    }
    case 4: { /* ber_flatten -> store deterministic bytes in L3.flat[s] */
        BerElement *be = L3.enc[s];
        PBERVAL bv = NULL;
        if (!be) { snprintf(v, vn, "berflat:%d:noenc", s); break; }
        INT r = p_ber_flatten(be, &bv);
        ULONG n = 0;
        uint32_t h = 0;
        if (r == 0 && bv && bv->bv_val) {
            n = bv->bv_len;
            h = afnv(bv->bv_val, n);
            L3.flat_len[s] = n < sizeof(L3.flat[s]) ? n : (ULONG)sizeof(L3.flat[s]);
            memcpy(L3.flat[s], bv->bv_val, L3.flat_len[s]);
            p_ber_bvfree(bv);
        } else if (bv) {
            p_ber_bvfree(bv);
        }
        snprintf(v, vn, "berflat:%d:%d,n%lu,h%08lX", s, r, H(n), H(h));
        break;
    }
    case 5: { /* ber_init decoder from flattened slot or canned/malformed BER blob */
        static const BYTE kCanned[4][12] = {
            { 0x30, 0x09, 0x02, 0x01, 0x2A, 0x04, 0x04, 't', 'e', 's', 't', 0 }, /* SEQ { INT 42, OCTET "test" } */
            { 0x31, 0x06, 0x01, 0x01, 0xFF, 0x05, 0x00, 0x00, 0, 0, 0, 0 },       /* SET { BOOL TRUE, NULL } */
            { 0x30, 0x0A, 0x02, 0x01, 0x01, 0, 0, 0, 0, 0, 0, 0 },                /* truncated length */
            { 0x02, 0x85, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0 },                   /* malformed >4 byte length */
        };
        static const ULONG kCLen[4] = { 11, 7, 5, 4 };
        BERVAL bv;
        int src = (int)(b % 5);
        if (src == 0 && L3.flat_len[s] > 0) {
            bv.bv_len = L3.flat_len[s];
            bv.bv_val = (PCHAR)L3.flat[s];
        } else {
            int ci = (src > 0 ? src - 1 : 0) % 4;
            bv.bv_len = kCLen[ci];
            bv.bv_val = (PCHAR)(uintptr_t)kCanned[ci];
        }
        BerElement *nd = p_ber_init(&bv);
        if (nd) {
            if (L3.dec[s]) p_ber_free(L3.dec[s], 1);
            L3.dec[s] = nd;
            L3.opaque[s] = NULL;
        }
        snprintf(v, vn, "berinit:%d,src%d,n%lu:%d", s, src, H(bv.bv_len), nd != NULL);
        break;
    }
    case 6: { /* ber_peek_tag / ber_skip_tag */
        BerElement *bd = L3.dec[s];
        ULONG len = 0;
        if (!bd) { snprintf(v, vn, "bertag:%d:nodec", s); break; }
        ULONG tag = (b & 1) ? p_ber_skip_tag(bd, &len) : p_ber_peek_tag(bd, &len);
        snprintf(v, vn, "%s:%d:%08lX,len%lu", (b & 1) ? "berskip" : "berpeek", s, H(tag), H(tag == (ULONG)LBER_ERROR ? 0 : len));
        break;
    }
    case 7: { /* ber_first_element / ber_next_element */
        BerElement *bd = L3.dec[s];
        ULONG len = 0;
        if (!bd) { snprintf(v, vn, "beriter:%d:nodec", s); break; }
        if ((b & 1) || !L3.opaque[s]) {
            L3.opaque[s] = NULL;
            ULONG tag = p_ber_first_element(bd, &len, &L3.opaque[s]);
            if (tag == (ULONG)LBER_ERROR) L3.opaque[s] = NULL;
            snprintf(v, vn, "berfirst:%d:%08lX,len%lu,op%d", s, H(tag), H(tag == (ULONG)LBER_ERROR ? 0 : len), L3.opaque[s] != NULL);
        } else {
            ULONG tag = p_ber_next_element(bd, &len, L3.opaque[s]);
            snprintf(v, vn, "bernext:%d:%08lX,len%lu", s, H(tag), H(tag == (ULONG)LBER_ERROR ? 0 : len));
        }
        break;
    }
    case 8: case 9: { /* ber_scanf variants */
        BerElement *bd = L3.dec[s];
        if (!bd) { snprintf(v, vn, "berscan:%d:nodec", s); break; }
        ULONG tag;
        switch (b % 6) {
        case 0: { int iv = -77; tag = p_ber_scanf(bd, "i", &iv); snprintf(v, vn, "berscan:%d,i:%08lX,%d", s, H(tag), iv); break; }
        case 1: { int bv = -77; tag = p_ber_scanf(bd, "b", &bv); snprintf(v, vn, "berscan:%d,b:%08lX,%d", s, H(tag), bv); break; }
        case 2: { int ev = -77; tag = p_ber_scanf(bd, "e", &ev); snprintf(v, vn, "berscan:%d,e:%08lX,%d", s, H(tag), ev); break; }
        case 3: { tag = p_ber_scanf(bd, "n"); snprintf(v, vn, "berscan:%d,n:%08lX", s, H(tag)); break; }
        case 4: {
            PBERVAL ob = NULL;
            tag = p_ber_scanf(bd, "O", &ob);
            uint32_t h = (tag != (ULONG)LBER_ERROR && ob && ob->bv_val) ? afnv(ob->bv_val, ob->bv_len) : 0;
            ULONG olen = (tag != (ULONG)LBER_ERROR && ob) ? ob->bv_len : 0;
            if (ob) p_ber_bvfree(ob);
            snprintf(v, vn, "berscan:%d,O:%08lX,n%lu,h%08lX", s, H(tag), H(olen), H(h));
            break;
        }
        default: {
            int iv = -77;
            PBERVAL ob = NULL;
            tag = p_ber_scanf(bd, "{iO}", &iv, &ob);
            uint32_t h = (tag != (ULONG)LBER_ERROR && ob && ob->bv_val) ? afnv(ob->bv_val, ob->bv_len) : 0;
            ULONG olen = (tag != (ULONG)LBER_ERROR && ob) ? ob->bv_len : 0;
            if (ob) p_ber_bvfree(ob);
            snprintf(v, vn, "berscan:%d,seq:%08lX,i%d,n%lu,h%08lX", s, H(tag), iv, H(olen), H(h));
            break;
        }
        }
        break;
    }
    case 10: { /* ldap_initW / ldap_unbind (strictly offline with fixed literal hosts) */
        if (L3.ld[s] && (b & 1)) {
            ULONG rc = p_ldap_unbind(L3.ld[s]);
            L3.ld[s] = NULL;
            snprintf(v, vn, "unbind:%d:%lu", s, H(rc));
        } else {
            static const WCHAR *const kHosts[3] = { L"sw94.invalid", L"127.0.0.1", L"sw94-a.invalid sw94-b.invalid" };
            ULONG port = (d & 1) ? 636u : 389u;
            LDAP *nl = p_ldap_initW((PWCHAR)(uintptr_t)kHosts[c % 3], port);
            if (nl) {
                if (L3.ld[s]) p_ldap_unbind(L3.ld[s]);
                L3.ld[s] = nl;
            }
            snprintf(v, vn, "init:%d,h%u,p%lu:%d", s, c % 3, H(port), nl != NULL);
        }
        break;
    }
    case 11: case 12: { /* ldap_set_optionW */
        static const int kOpt[7] = {
            LDAP_OPT_PROTOCOL_VERSION, LDAP_OPT_SIZELIMIT, LDAP_OPT_TIMELIMIT, LDAP_OPT_DEREF,
            LDAP_OPT_REFERRAL_HOP_LIMIT, LDAP_OPT_REFERRALS, LDAP_OPT_AUTO_RECONNECT
        };
        int oi = (int)(b % 7);
        LDAP *ld = (c % 9 == 0) ? NULL : L3.ld[s];
        ULONG rc;
        if (oi >= 5) {
            const void *flag = (d & 1) ? LDAP_OPT_ON : LDAP_OPT_OFF;
            rc = p_ldap_set_optionW(ld, kOpt[oi], flag);
            snprintf(v, vn, "setopt:%d,o%d,f%u,n%d:%lu", s, oi, d & 1, c % 9 == 0, H(rc));
        } else {
            ULONG val = (oi == 0) ? (2u + (d % 3u)) : (d % 64u);
            rc = p_ldap_set_optionW(ld, kOpt[oi], &val);
            snprintf(v, vn, "setopt:%d,o%d,v%lu,n%d:%lu", s, oi, H(val), c % 9 == 0, H(rc));
        }
        break;
    }
    case 13: case 14: { /* ldap_get_optionW */
        static const int kOpt[8] = {
            LDAP_OPT_PROTOCOL_VERSION, LDAP_OPT_SIZELIMIT, LDAP_OPT_TIMELIMIT, LDAP_OPT_DEREF,
            LDAP_OPT_REFERRAL_HOP_LIMIT, LDAP_OPT_REFERRALS, LDAP_OPT_AUTO_RECONNECT, LDAP_OPT_HOST_NAME
        };
        int oi = (int)(b % 8);
        LDAP *ld = L3.ld[s];
        if (!ld) { snprintf(v, vn, "getopt:%d:nold", s); break; }
        if (oi == 7) {
            PWCHAR host = NULL;
            ULONG rc = p_ldap_get_optionW(ld, LDAP_OPT_HOST_NAME, &host);
            w2a(rc == 0 ? host : NULL, 48, s1, sizeof(s1));
            snprintf(v, vn, "getopt:%d,host:%lu,'%s'", s, H(rc), s1);
        } else {
            uintptr_t out = 0;
            ULONG rc = p_ldap_get_optionW(ld, kOpt[oi], &out);
            /* For boolean pointer options, collapse any non-zero ON flag to 1. */
            ULONG norm = (oi >= 5) ? (out != 0 ? 1u : 0u) : (ULONG)(out & 0xFFFFFFFFu);
            snprintf(v, vn, "getopt:%d,o%d:%lu,%lu", s, oi, H(rc), H(rc == 0 ? norm : 0u));
        }
        break;
    }
    case 15: { /* ldap_explode_dnW */
        const WCHAR *dn = kL3Dn[b % 8];
        ULONG notypes = d & 1;
        PWCHAR *parts = p_ldap_explode_dnW((PWCHAR)(uintptr_t)dn, notypes);
        size_t l = 0;
        int cnt = 0;
        s1[0] = 0;
        if (parts) {
            for (; parts[cnt] && cnt < 8; cnt++) {
                char t[32];
                w2a(parts[cnt], 28, t, sizeof(t));
                l += (size_t)snprintf(s1 + l, sizeof(s1) - l, "%s%s", cnt ? "|" : "", t);
                if (l + 8 >= sizeof(s1)) break;
            }
            p_ldap_value_freeW(parts);
        }
        snprintf(v, vn, "explode:dn%u,nt%lu:ok%d,c%d,'%s'", b % 8, H(notypes), parts != NULL, cnt, s1);
        break;
    }
    case 16: { /* ldap_dn2ufnW + ldap_ufn2dnW */
        if (c & 1) {
            PWCHAR ufn = p_ldap_dn2ufnW((PWCHAR)(uintptr_t)kL3Dn[b % 8]);
            w2a(ufn, 80, s1, sizeof(s1));
            if (ufn) p_ldap_memfreeW(ufn);
            snprintf(v, vn, "dn2ufn:dn%u:ok%d,'%s'", b % 8, ufn != NULL, s1);
        } else {
            PWCHAR out = NULL;
            ULONG rc = p_ldap_ufn2dnW((PWCHAR)(uintptr_t)kL3Ufn[b % 5], &out);
            w2a(out, 80, s1, sizeof(s1));
            if (out) p_ldap_memfreeW(out);
            snprintf(v, vn, "ufn2dn:u%u:%lu,ok%d,'%s'", b % 5, H(rc), out != NULL, s1);
        }
        break;
    }
    default: { /* ldap_err2stringW across standard & unknown LDAP error codes */
        static const ULONG kErr[10] = { 0, 1, 2, 16, 32, 34, 49, 81, 89, 9999 };
        ULONG ec = kErr[b % 10];
        PWCHAR es = p_ldap_err2stringW(ec);
        w2a(es, 64, s1, sizeof(s1));
        snprintf(v, vn, "errstr:%lu:ok%d,'%s'", H(ec), es != NULL, s1);
        break;
    }
    }
}

static void fuzz_wldap_ber_dn(void)
{
    const uint64_t seed = 0x94031DAFBE500003ULL;
    HMODULE m = LoadLibraryA("wldap32.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&L3, 0, sizeof(L3));
    LOAD(m, ber_alloc_t); LOAD(m, ber_free); LOAD(m, ber_bvfree); LOAD(m, ber_init); LOAD(m, ber_flatten);
    LOAD(m, ber_printf); LOAD(m, ber_scanf); LOAD(m, ber_peek_tag); LOAD(m, ber_skip_tag);
    LOAD(m, ber_first_element); LOAD(m, ber_next_element);
    LOAD(m, ldap_initW); LOAD(m, ldap_unbind); LOAD(m, ldap_get_optionW); LOAD(m, ldap_set_optionW);
    LOAD(m, ldap_explode_dnW); LOAD(m, ldap_value_freeW); LOAD(m, ldap_dn2ufnW); LOAD(m, ldap_ufn2dnW);
    LOAD(m, ldap_memfreeW); LOAD(m, ldap_err2stringW);
    if (m && p_ber_alloc_t && p_ber_free && p_ber_bvfree && p_ber_init && p_ber_flatten && p_ber_printf &&
        p_ber_scanf && p_ber_peek_tag && p_ber_skip_tag && p_ber_first_element && p_ber_next_element &&
        p_ldap_initW && p_ldap_unbind && p_ldap_get_optionW && p_ldap_set_optionW && p_ldap_explode_dnW &&
        p_ldap_value_freeW && p_ldap_dn2ufnW && p_ldap_ufn2dnW && p_ldap_memfreeW && p_ldap_err2stringW) {
        L3.enc[0] = p_ber_alloc_t(LBER_USE_DER);
        L3.enc[1] = p_ber_alloc_t(LBER_USE_DER);
        L3.ld[0] = p_ldap_initW((PWCHAR)L"sw94.invalid", 389);
        L3.ld[1] = p_ldap_initW((PWCHAR)L"127.0.0.1", 636);
        ok = 1;
    }
    run_domain("wldap_ber_dn", seed, 18, ok, stage, l3_step);
    for (int i = 0; i < L3_SLOTS; i++) {
        if (L3.enc[i]) p_ber_free(L3.enc[i], 1);
        if (L3.dec[i]) p_ber_free(L3.dec[i], 1);
        if (L3.ld[i]) p_ldap_unbind(L3.ld[i]);
    }
}

/* =========================================================================
 * 4. fuzz.wic_meta_exif: windowscodecs.dll metadata query writer/reader & block-reader pipeline across
 *    in-memory PNG, JPEG and TIFF containers (3 slots). Each slot builds a tiny 4x4 image via IWICBitmapEncoder
 *    on an HGLOBAL IStream, writes PROPVARIANT metadata via IWICMetadataQueryWriter (tEXt, gAMA, sRGB, EXIF IFD,
 *    XMP, invalid paths, RemoveMetadataByName), commits, decodes via IWICBitmapDecoder, and inspects via
 *    IWICMetadataQueryReader (GetMetadataByName, GetLocation, GetEnumerator), IWICMetadataBlockReader
 *    (GetCount, GetReaderByIndex, CreateQueryReaderFromBlockReader), CreateQueryWriterFromReader and standalone
 *    IWICComponentFactory::CreateMetadataWriter (SetValue/GetValue/GetCount/RemoveValue).
 * ========================================================================= */
static const GUID kW4CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kW4IID_CompFactory  = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const GUID kW4IID_BlockReader  = { 0xfeaa2a8d, 0xb3f3, 0x43e4, { 0xb2, 0x5c, 0xd1, 0xde, 0x99, 0x0a, 0x1a, 0xe1 } };
static const GUID kW4GUID_Png         = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID kW4GUID_Jpeg        = { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0, 0xc0, 0x17, 0x58, 0x02, 0x8e, 0x10, 0x57 } };
static const GUID kW4GUID_Tiff        = { 0x163bcc30, 0xe2e9, 0x4f0b, { 0x96, 0x1d, 0xa3, 0xe9, 0xfd, 0xb7, 0x88, 0xa3 } };
static const GUID kW4GUID_24bppBGR    = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID kW4GUID_VendorMS    = { 0xf0e749ca, 0xedef, 0x4589, { 0xa7, 0x3a, 0xee, 0x0e, 0x62, 0x6a, 0x2a, 0x2b } };
static const GUID kW4FMT_tEXt         = { 0x568d8936, 0xc0a9, 0x4923, { 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc } };
static const GUID kW4FMT_Ifd          = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
static const GUID kW4FMT_Exif         = { 0x1c3c4f9d, 0xb84a, 0x467d, { 0x94, 0x93, 0x36, 0xcf, 0xbd, 0x59, 0xea, 0x57 } };
static const GUID kW4FMT_Xmp          = { 0xbb5acc38, 0xf216, 0x4cec, { 0xa6, 0xc5, 0x5f, 0x6e, 0x73, 0x97, 0x63, 0xa9 } };

#define W4_SLOTS 3 /* 0=PNG, 1=JPEG, 2=TIFF */
static struct {
    IWICComponentFactory *fac;
    IStream *stm[W4_SLOTS];
    IWICBitmapEncoder *enc[W4_SLOTS];
    IWICBitmapFrameEncode *fenc[W4_SLOTS];
    IWICMetadataQueryWriter *qw[W4_SLOTS];
    IWICBitmapDecoder *dec[W4_SLOTS];
    IWICBitmapFrameDecode *fdec[W4_SLOTS];
    IWICMetadataQueryReader *qr[W4_SLOTS];
    IWICMetadataWriter *mw;
    int mw_kind;
    int co;
} W4;

static const GUID *const kW4Cont[W4_SLOTS] = { &kW4GUID_Png, &kW4GUID_Jpeg, &kW4GUID_Tiff };

static const WCHAR *const kW4PngPaths[6] = {
    L"/tEXt/{str=Title}", L"/tEXt/{str=Author}", L"/tEXt/{str=Comment}", L"/gAMA/ImageGamma", L"/sRGB/RenderingIntent", L"/bogus/bad"
};
static const WCHAR *const kW4JpgPaths[6] = {
    L"/app1/ifd/{ushort=270}", L"/app1/ifd/{ushort=271}", L"/app1/ifd/{ushort=274}",
    L"/app1/ifd/exif/{ushort=33434}", L"/xmp/dc:title", L"/app1/bogus/{ushort=99999}"
};
static const WCHAR *const kW4TifPaths[6] = {
    L"/ifd/{ushort=270}", L"/ifd/{ushort=274}", L"/ifd/{ushort=305}", L"/ifd/{ushort=315}", L"/ifd/xmp/dc:title", L"no_slash"
};

static const WCHAR *w4_path(int s, uint32_t idx)
{
    idx %= 6;
    if (s == 0) return kW4PngPaths[idx];
    if (s == 1) return kW4JpgPaths[idx];
    return kW4TifPaths[idx];
}

static void w4_clear_enc(int s)
{
    com_clear((void **)&W4.qw[s]);
    com_clear((void **)&W4.fenc[s]);
    com_clear((void **)&W4.enc[s]);
}

static void w4_clear_dec(int s)
{
    com_clear((void **)&W4.qr[s]);
    com_clear((void **)&W4.fdec[s]);
    com_clear((void **)&W4.dec[s]);
}

/* Format deterministic PROPVARIANT summary and clear it. */
static void w4_pv_desc(PROPVARIANT *pv, char *o, size_t on)
{
    char t[48];
    switch (pv->vt) {
    case VT_EMPTY: snprintf(o, on, "empty"); break;
    case VT_UI1: snprintf(o, on, "u1:%u", (unsigned)pv->bVal); break;
    case VT_UI2: snprintf(o, on, "u2:%u", (unsigned)pv->uiVal); break;
    case VT_UI4: snprintf(o, on, "u4:%lu", H(pv->ulVal)); break;
    case VT_I4: snprintf(o, on, "i4:%ld", (long)pv->lVal); break;
    case VT_UI8: snprintf(o, on, "u8:%08lX%08lX", H(pv->uhVal.HighPart), H(pv->uhVal.LowPart)); break;
    case VT_LPSTR:
        snprintf(o, on, "astr:'%.32s'", pv->pszVal ? pv->pszVal : "");
        break;
    case VT_LPWSTR:
        w2a(pv->pwszVal, 32, t, sizeof(t));
        snprintf(o, on, "wstr:'%s'", t);
        break;
    case VT_BLOB:
        snprintf(o, on, "blob:%lu,h%08lX", H(pv->blob.cbSize), H(pv->blob.pBlobData ? afnv(pv->blob.pBlobData, pv->blob.cbSize) : 0));
        break;
    case VT_UNKNOWN:
        snprintf(o, on, "unk:%d", pv->punkVal != NULL);
        break;
    default:
        snprintf(o, on, "vt%u", (unsigned)pv->vt);
        break;
    }
    if (p_PropVariantClear) p_PropVariantClear(pv);
}

static HRESULT w4_begin_encode(int s)
{
    IStream *stm = NULL;
    IWICBitmapEncoder *enc = NULL;
    IWICBitmapFrameEncode *fe = NULL;
    IWICMetadataQueryWriter *qw = NULL;
    GUID pf = kW4GUID_24bppBGR;
    BYTE px[4 * 4 * 3];
    w4_clear_enc(s);
    w4_clear_dec(s);
    com_clear((void **)&W4.stm[s]);
    HRESULT hr = p_CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (SUCCEEDED(hr)) hr = W4.fac->lpVtbl->CreateEncoder(W4.fac, kW4Cont[s], &kW4GUID_VendorMS, &enc);
    if (SUCCEEDED(hr)) hr = enc->lpVtbl->Initialize(enc, stm, WICBitmapEncoderNoCache);
    if (SUCCEEDED(hr)) hr = enc->lpVtbl->CreateNewFrame(enc, &fe, NULL);
    if (SUCCEEDED(hr)) hr = fe->lpVtbl->Initialize(fe, NULL);
    if (SUCCEEDED(hr)) hr = fe->lpVtbl->SetSize(fe, 4, 4);
    if (SUCCEEDED(hr)) hr = fe->lpVtbl->SetPixelFormat(fe, &pf);
    for (size_t i = 0; i < sizeof(px); i++) px[i] = (BYTE)((i * 17u + s * 53u) & 0xFFu);
    if (SUCCEEDED(hr)) hr = fe->lpVtbl->WritePixels(fe, 4, 12, sizeof(px), px);
    if (SUCCEEDED(hr)) fe->lpVtbl->GetMetadataQueryWriter(fe, &qw);
    if (SUCCEEDED(hr)) {
        W4.stm[s] = stm;
        W4.enc[s] = enc;
        W4.fenc[s] = fe;
        W4.qw[s] = qw;
    } else {
        com_rel(qw); com_rel(fe); com_rel(enc); com_rel(stm);
    }
    return hr;
}

static void w4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(a % W4_SLOTS);
    char s1[120];
    HRESULT hr, hr2;
    switch (op) {
    case 0: /* begin fresh encode in slot s */
        hr = w4_begin_encode(s);
        snprintf(v, vn, "begin:%d:%08lX,qw%d", s, H(hr), W4.qw[s] != NULL);
        break;
    case 1: case 2: case 3: { /* SetMetadataByName with matched or mismatched PROPVARIANT types */
        static char kA[4][24] = { "SW94 Title", "Author-One", "Desc 123", "" };
        static WCHAR kW[4][24] = { L"SW94 Wide", L"Rating5", L"Tag-X", L"" };
        PROPVARIANT pv;
        const WCHAR *path = w4_path(s, b);
        if (!W4.qw[s]) { snprintf(v, vn, "set:%d:noqw", s); break; }
        memset(&pv, 0, sizeof(pv));
        switch (d % 6) {
        case 0: pv.vt = VT_LPSTR; pv.pszVal = kA[c % 4]; break;
        case 1: pv.vt = VT_LPWSTR; pv.pwszVal = kW[c % 4]; break;
        case 2: pv.vt = VT_UI2; pv.uiVal = (USHORT)(1 + (c % 8)); break;
        case 3: pv.vt = VT_UI4; pv.ulVal = 45455u + (c % 100u); break;
        case 4: pv.vt = VT_UI1; pv.bVal = (BYTE)(c % 4); break;
        default: pv.vt = VT_UI8; pv.uhVal.LowPart = 1u; pv.uhVal.HighPart = 100u + (c % 50u); break;
        }
        hr = W4.qw[s]->lpVtbl->SetMetadataByName(W4.qw[s], path, &pv);
        snprintf(v, vn, "set:%d,p%u,vt%u:%08lX", s, b % 6, (unsigned)pv.vt, H(hr));
        break;
    }
    case 4: { /* RemoveMetadataByName on active query writer */
        const WCHAR *path = w4_path(s, b);
        if (!W4.qw[s]) { snprintf(v, vn, "rem:%d:noqw", s); break; }
        hr = W4.qw[s]->lpVtbl->RemoveMetadataByName(W4.qw[s], path);
        snprintf(v, vn, "rem:%d,p%u:%08lX", s, b % 6, H(hr));
        break;
    }
    case 5: { /* Query active writer with GetMetadataByName + GetLocation */
        PROPVARIANT pv;
        WCHAR loc[64];
        UINT lc = 0;
        const WCHAR *path = w4_path(s, b);
        if (!W4.qw[s]) { snprintf(v, vn, "qwget:%d:noqw", s); break; }
        memset(&pv, 0, sizeof(pv));
        hr = W4.qw[s]->lpVtbl->GetMetadataByName(W4.qw[s], path, &pv);
        w4_pv_desc(&pv, s1, sizeof(s1));
        memset(loc, 0, sizeof(loc));
        hr2 = W4.qw[s]->lpVtbl->GetLocation(W4.qw[s], 64, loc, &lc);
        char la[48];
        w2a(SUCCEEDED(hr2) ? loc : NULL, 40, la, sizeof(la));
        snprintf(v, vn, "qwget:%d,p%u:%08lX,%s;loc%08lX/%u'%s'", s, b % 6, H(hr), s1, H(hr2), lc, la);
        break;
    }
    case 6: case 7: { /* Commit frame + encoder, rewind stream, decode frame & get MetadataQueryReader */
        LARGE_INTEGER z;
        IWICBitmapDecoder *dec = NULL;
        IWICBitmapFrameDecode *fd = NULL;
        IWICMetadataQueryReader *qr = NULL;
        UINT fcnt = 0;
        if (!W4.fenc[s] || !W4.enc[s] || !W4.stm[s]) { snprintf(v, vn, "commit:%d:noenc", s); break; }
        hr = W4.fenc[s]->lpVtbl->Commit(W4.fenc[s]);
        hr2 = SUCCEEDED(hr) ? W4.enc[s]->lpVtbl->Commit(W4.enc[s]) : hr;
        w4_clear_enc(s);
        w4_clear_dec(s);
        z.QuadPart = 0;
        if (SUCCEEDED(hr2)) W4.stm[s]->lpVtbl->Seek(W4.stm[s], z, STREAM_SEEK_SET, NULL);
        HRESULT h3 = SUCCEEDED(hr2) ? W4.fac->lpVtbl->CreateDecoderFromStream(W4.fac, W4.stm[s], &kW4GUID_VendorMS, WICDecodeMetadataCacheOnLoad, &dec) : hr2;
        if (SUCCEEDED(h3) && dec) dec->lpVtbl->GetFrameCount(dec, &fcnt);
        HRESULT h4 = (SUCCEEDED(h3) && dec) ? dec->lpVtbl->GetFrame(dec, 0, &fd) : h3;
        HRESULT h5 = (SUCCEEDED(h4) && fd) ? fd->lpVtbl->GetMetadataQueryReader(fd, &qr) : h4;
        if (SUCCEEDED(h3)) { W4.dec[s] = dec; W4.fdec[s] = fd; W4.qr[s] = qr; }
        else { com_rel(qr); com_rel(fd); com_rel(dec); }
        snprintf(v, vn, "commit:%d:%08lX,%08lX,dec%08lX,fc%u,f%08lX,qr%08lX", s, H(hr), H(hr2), H(h3), fcnt, H(h4), H(h5));
        break;
    }
    case 8: case 9: case 10: { /* GetMetadataByName on decoded IWICMetadataQueryReader */
        PROPVARIANT pv;
        const WCHAR *path = w4_path(s, b);
        if (!W4.qr[s]) { snprintf(v, vn, "qrget:%d:noqr", s); break; }
        memset(&pv, 0, sizeof(pv));
        hr = W4.qr[s]->lpVtbl->GetMetadataByName(W4.qr[s], path, &pv);
        w4_pv_desc(&pv, s1, sizeof(s1));
        snprintf(v, vn, "qrget:%d,p%u:%08lX,%s", s, b % 6, H(hr), s1);
        break;
    }
    case 11: { /* GetLocation + GetContainerFormat + GetEnumerator on decoded query reader */
        GUID cf;
        WCHAR loc[64];
        UINT lc = 0;
        IEnumString *en = NULL;
        if (!W4.qr[s]) { snprintf(v, vn, "qrenum:%d:noqr", s); break; }
        memset(&cf, 0, sizeof(cf));
        hr = W4.qr[s]->lpVtbl->GetContainerFormat(W4.qr[s], &cf);
        memset(loc, 0, sizeof(loc));
        hr2 = W4.qr[s]->lpVtbl->GetLocation(W4.qr[s], (b & 1) ? 0 : 64, (b & 1) ? NULL : loc, &lc);
        HRESULT h3 = W4.qr[s]->lpVtbl->GetEnumerator(W4.qr[s], &en);
        int cnt = 0;
        size_t l = 0;
        s1[0] = 0;
        if (SUCCEEDED(h3) && en) {
            LPOLESTR items[8];
            ULONG got = 0;
            memset(items, 0, sizeof(items));
            if (SUCCEEDED(en->lpVtbl->Next(en, 8, items, &got))) {
                cnt = (int)got;
                for (ULONG i = 0; i < got; i++) {
                    if (l < sizeof(s1)) {
                        char t[24];
                        w2a(items[i], 20, t, sizeof(t));
                        int nw = snprintf(s1 + l, sizeof(s1) - l, "%s%s", i ? "," : "", t);
                        if (nw > 0) l += ((size_t)nw < sizeof(s1) - l) ? (size_t)nw : (sizeof(s1) - l);
                    }
                    if (items[i] && p_CoTaskMemFree) p_CoTaskMemFree(items[i]);
                }
            }
            en->lpVtbl->Release(en);
        }
        snprintf(v, vn, "qrenum:%d:cf%08lX/%d,loc%08lX/%u,en%08lX,n%d[%s]", s, H(hr), IsEqualGUID(&cf, kW4Cont[s]), H(hr2), lc, H(h3), cnt, s1);
        break;
    }
    case 12: { /* IWICMetadataBlockReader + CreateQueryReaderFromBlockReader */
        IWICMetadataBlockReader *br = NULL;
        IWICMetadataReader *mr = NULL;
        IWICMetadataQueryReader *qr2 = NULL;
        UINT cnt = 0, mcnt = 0;
        if (!W4.fdec[s]) { snprintf(v, vn, "block:%d:nodec", s); break; }
        hr = W4.fdec[s]->lpVtbl->QueryInterface(W4.fdec[s], &kW4IID_BlockReader, (void **)&br);
        hr2 = (SUCCEEDED(hr) && br) ? br->lpVtbl->GetCount(br, &cnt) : hr;
        HRESULT h3 = (SUCCEEDED(hr2) && br && cnt > 0) ? br->lpVtbl->GetReaderByIndex(br, b % cnt, &mr) : S_FALSE;
        if (SUCCEEDED(h3) && mr) mr->lpVtbl->GetCount(mr, &mcnt);
        HRESULT h4 = (SUCCEEDED(hr) && br) ? W4.fac->lpVtbl->CreateQueryReaderFromBlockReader(W4.fac, br, &qr2) : hr;
        com_rel(qr2);
        com_rel(mr);
        com_rel(br);
        snprintf(v, vn, "block:%d:qi%08lX,c%08lX/%u,r%08lX/m%u,q%08lX", s, H(hr), H(hr2), cnt, H(h3), mcnt, H(h4));
        break;
    }
    case 13: { /* CreateQueryWriterFromReader */
        IWICMetadataQueryWriter *qw2 = NULL;
        if (!W4.qr[s]) { snprintf(v, vn, "qwfromr:%d:noqr", s); break; }
        hr = W4.fac->lpVtbl->CreateQueryWriterFromReader(W4.fac, W4.qr[s], &kW4GUID_VendorMS, &qw2);
        GUID cf;
        memset(&cf, 0, sizeof(cf));
        hr2 = (SUCCEEDED(hr) && qw2) ? qw2->lpVtbl->GetContainerFormat(qw2, &cf) : hr;
        com_rel(qw2);
        snprintf(v, vn, "qwfromr:%d:%08lX,cf%08lX/%d", s, H(hr), H(hr2), IsEqualGUID(&cf, kW4Cont[s]));
        break;
    }
    case 14: { /* Standalone CreateMetadataWriter (tEXt / Ifd / Exif / XMP) */
        static const GUID *const kFmt[4] = { &kW4FMT_tEXt, &kW4FMT_Ifd, &kW4FMT_Exif, &kW4FMT_Xmp };
        IWICMetadataWriter *mw = NULL;
        int fk = (int)(b % 4);
        hr = W4.fac->lpVtbl->CreateMetadataWriter(W4.fac, kFmt[fk], &kW4GUID_VendorMS, WICMetadataCreationFailUnknown, &mw);
        if (SUCCEEDED(hr) && mw) { com_rel(W4.mw); W4.mw = mw; W4.mw_kind = fk; }
        snprintf(v, vn, "mkmeta:k%d:%08lX", fk, H(hr));
        break;
    }
    default: { /* SetValue / GetValue / GetCount / RemoveValue on standalone IWICMetadataWriter */
        static char kKey[2][16] = { "Keyword", "TextEntry" };
        static char kVal[2][16] = { "SW94Meta", "Value94" };
        PROPVARIANT id, val, got;
        UINT cnt = 0;
        if (!W4.mw) { snprintf(v, vn, "metaop:nomw"); break; }
        memset(&id, 0, sizeof(id));
        memset(&val, 0, sizeof(val));
        memset(&got, 0, sizeof(got));
        if (W4.mw_kind == 0) {
            id.vt = VT_LPSTR; id.pszVal = kKey[b & 1];
            val.vt = VT_LPSTR; val.pszVal = kVal[c & 1];
        } else if (W4.mw_kind == 1 || W4.mw_kind == 2) {
            id.vt = VT_UI2; id.uiVal = (USHORT)(270 + (b % 3));
            val.vt = VT_LPSTR; val.pszVal = kVal[c & 1];
        } else {
            id.vt = VT_LPWSTR; id.pwszVal = (LPWSTR)L"dc:title";
            val.vt = VT_LPWSTR; val.pwszVal = (LPWSTR)L"SW94Xmp";
        }
        if (d % 3 == 0) {
            hr = W4.mw->lpVtbl->SetValue(W4.mw, NULL, &id, &val);
            W4.mw->lpVtbl->GetCount(W4.mw, &cnt);
            snprintf(v, vn, "metaset:k%d:%08lX,c%u", W4.mw_kind, H(hr), cnt);
        } else if (d % 3 == 1) {
            hr = W4.mw->lpVtbl->GetValue(W4.mw, NULL, &id, &got);
            w4_pv_desc(&got, s1, sizeof(s1));
            snprintf(v, vn, "metaget:k%d:%08lX,%s", W4.mw_kind, H(hr), s1);
        } else {
            hr = W4.mw->lpVtbl->RemoveValue(W4.mw, NULL, &id);
            W4.mw->lpVtbl->GetCount(W4.mw, &cnt);
            snprintf(v, vn, "metarem:k%d:%08lX,c%u", W4.mw_kind, H(hr), cnt);
        }
        break;
    }
    }
}

static void fuzz_wic_meta_exif(void)
{
    const uint64_t seed = 0x94041C3E7AEF0004ULL;
    HMODULE m = LoadLibraryA("windowscodecs.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&W4, 0, sizeof(W4));
    if (m && p_CoInitializeEx && p_CoUninitialize && p_CoCreateInstance && p_CreateStreamOnHGlobal && p_PropVariantClear) {
        HRESULT ci = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        W4.co = SUCCEEDED(ci);
        HRESULT hr = p_CoCreateInstance(&kW4CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER, &kW4IID_CompFactory, (void **)&W4.fac);
        if (SUCCEEDED(hr) && W4.fac) {
            for (int i = 0; i < W4_SLOTS; i++) w4_begin_encode(i);
            if (W4.qw[0]) {
                PROPVARIANT pv;
                memset(&pv, 0, sizeof(pv));
                pv.vt = VT_LPSTR; pv.pszVal = "InitTitle";
                W4.qw[0]->lpVtbl->SetMetadataByName(W4.qw[0], L"/tEXt/{str=Title}", &pv);
                if (SUCCEEDED(W4.fenc[0]->lpVtbl->Commit(W4.fenc[0])) && SUCCEEDED(W4.enc[0]->lpVtbl->Commit(W4.enc[0]))) {
                    LARGE_INTEGER z; z.QuadPart = 0;
                    w4_clear_enc(0);
                    W4.stm[0]->lpVtbl->Seek(W4.stm[0], z, STREAM_SEEK_SET, NULL);
                    if (SUCCEEDED(W4.fac->lpVtbl->CreateDecoderFromStream(W4.fac, W4.stm[0], &kW4GUID_VendorMS, WICDecodeMetadataCacheOnLoad, &W4.dec[0])) && W4.dec[0]) {
                        if (SUCCEEDED(W4.dec[0]->lpVtbl->GetFrame(W4.dec[0], 0, &W4.fdec[0])) && W4.fdec[0])
                            W4.fdec[0]->lpVtbl->GetMetadataQueryReader(W4.fdec[0], &W4.qr[0]);
                    }
                }
            }
            W4.fac->lpVtbl->CreateMetadataWriter(W4.fac, &kW4FMT_Ifd, &kW4GUID_VendorMS, WICMetadataCreationFailUnknown, &W4.mw);
            W4.mw_kind = 1;
            ok = 1;
        } else {
            snprintf(stage, sizeof(stage), "nofac:%08lX", H(hr));
        }
    }
    run_domain("wic_meta_exif", seed, 16, ok, stage, w4_step);
    com_clear((void **)&W4.mw);
    for (int i = 0; i < W4_SLOTS; i++) {
        w4_clear_enc(i);
        w4_clear_dec(i);
        com_clear((void **)&W4.stm[i]);
    }
    com_clear((void **)&W4.fac);
    if (W4.co) p_CoUninitialize();
}

/* =========================================================================
 * 5. fuzz.avifil_vfw_stream: avifil32.dll stateful AVI container round-trip on two temp .avi files (never logged).
 *    Creates AVI files via AVIFileOpenW(OF_CREATE|OF_WRITE), adds video (16x16 24-bpp BI_RGB) and audio (PCM 8kHz
 *    8-bit mono) streams via AVIFileCreateStreamW, sets formats via AVIStreamSetFormat, writes samples/frames via
 *    AVIStreamWrite, closes and reopens OF_READ, queries AVIFileInfoW / AVIFileGetStream / AVIStreamInfoW /
 *    AVIStreamReadFormat / AVIStreamRead / AVIStreamStart / AVIStreamLength / AVIStreamSampleToTime /
 *    AVIStreamTimeToSample / AVIStreamFindSample, and exercises editable streams (CreateEditableStream,
 *    EditStreamCopy, EditStreamCut, EditStreamPaste, EditStreamClone, EditStreamSetInfoW).
 * ========================================================================= */
static void    (WINAPI *p_AVIFileInit)(void);
static void    (WINAPI *p_AVIFileExit)(void);
static HRESULT (WINAPI *p_AVIFileOpenW)(PAVIFILE *, LPCWSTR, UINT, LPCLSID);
static ULONG   (WINAPI *p_AVIFileRelease)(PAVIFILE);
static HRESULT (WINAPI *p_AVIFileInfoW)(PAVIFILE, LPAVIFILEINFOW, LONG);
static HRESULT (WINAPI *p_AVIFileCreateStreamW)(PAVIFILE, PAVISTREAM *, AVISTREAMINFOW *);
static HRESULT (WINAPI *p_AVIFileGetStream)(PAVIFILE, PAVISTREAM *, DWORD, LONG);
static ULONG   (WINAPI *p_AVIStreamRelease)(PAVISTREAM);
static HRESULT (WINAPI *p_AVIStreamInfoW)(PAVISTREAM, LPAVISTREAMINFOW, LONG);
static HRESULT (WINAPI *p_AVIStreamSetFormat)(PAVISTREAM, LONG, LPVOID, LONG);
static HRESULT (WINAPI *p_AVIStreamReadFormat)(PAVISTREAM, LONG, LPVOID, LONG *);
static HRESULT (WINAPI *p_AVIStreamWrite)(PAVISTREAM, LONG, LONG, LPVOID, LONG, DWORD, LONG *, LONG *);
static HRESULT (WINAPI *p_AVIStreamRead)(PAVISTREAM, LONG, LONG, LPVOID, LONG, LONG *, LONG *);
static LONG    (WINAPI *p_AVIStreamStart)(PAVISTREAM);
static LONG    (WINAPI *p_AVIStreamLength)(PAVISTREAM);
static LONG    (WINAPI *p_AVIStreamSampleToTime)(PAVISTREAM, LONG);
static LONG    (WINAPI *p_AVIStreamTimeToSample)(PAVISTREAM, LONG);
static LONG    (WINAPI *p_AVIStreamFindSample)(PAVISTREAM, LONG, LONG);
static HRESULT (WINAPI *p_CreateEditableStream)(PAVISTREAM *, PAVISTREAM);
static HRESULT (WINAPI *p_EditStreamCopy)(PAVISTREAM, LONG *, LONG *, PAVISTREAM *);
static HRESULT (WINAPI *p_EditStreamCut)(PAVISTREAM, LONG *, LONG *, PAVISTREAM *);
static HRESULT (WINAPI *p_EditStreamPaste)(PAVISTREAM, LONG *, LONG *, PAVISTREAM, LONG, LONG);
static HRESULT (WINAPI *p_EditStreamClone)(PAVISTREAM, PAVISTREAM *);
static HRESULT (WINAPI *p_EditStreamSetInfoW)(PAVISTREAM, LPAVISTREAMINFOW, LONG);

#define A5_ED 2
static struct {
    WCHAR path[2][MAX_PATH];
    PAVIFILE wf, rf;
    PAVISTREAM ws[2]; /* 0=video, 1=audio on wf */
    PAVISTREAM rs[2]; /* 0=video, 1=audio on rf */
    PAVISTREAM ed[A5_ED];
    int wfile_idx, rfile_idx;
    int w_frames, w_asamp;
    int inited;
} A5;

static void a5_close_read(void)
{
    for (int i = 0; i < A5_ED; i++) if (A5.ed[i]) { p_AVIStreamRelease(A5.ed[i]); A5.ed[i] = NULL; }
    for (int i = 0; i < 2; i++) if (A5.rs[i]) { p_AVIStreamRelease(A5.rs[i]); A5.rs[i] = NULL; }
    if (A5.rf) { p_AVIFileRelease(A5.rf); A5.rf = NULL; }
}

static void a5_close_write(void)
{
    for (int i = 0; i < 2; i++) if (A5.ws[i]) { p_AVIStreamRelease(A5.ws[i]); A5.ws[i] = NULL; }
    if (A5.wf) { p_AVIFileRelease(A5.wf); A5.wf = NULL; }
}

static HRESULT a5_build_sample_file(int idx, int nframes, int naudio)
{
    PAVIFILE pf = NULL;
    PAVISTREAM sv = NULL, sa = NULL;
    AVISTREAMINFOW si;
    BITMAPINFOHEADER bih;
    WAVEFORMATEX wfx;
    BYTE vbuf[8 * 8 * 3], abuf[256];
    if (idx == A5.rfile_idx) a5_close_read();
    if (idx == A5.wfile_idx) a5_close_write();
    DeleteFileW(A5.path[idx]);
    HRESULT hr = p_AVIFileOpenW(&pf, A5.path[idx], OF_CREATE | OF_WRITE, NULL);
    if (FAILED(hr) || !pf) return hr;
    memset(&si, 0, sizeof(si));
    si.fccType = streamtypeVIDEO;
    si.fccHandler = 0;
    si.dwScale = 1;
    si.dwRate = 25;
    si.dwSuggestedBufferSize = sizeof(vbuf);
    si.rcFrame.right = 8;
    si.rcFrame.bottom = 8;
    wcscpy(si.szName, L"SW94Vid");
    hr = p_AVIFileCreateStreamW(pf, &sv, &si);
    if (SUCCEEDED(hr) && sv) {
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(bih);
        bih.biWidth = 8;
        bih.biHeight = 8;
        bih.biPlanes = 1;
        bih.biBitCount = 24;
        bih.biCompression = BI_RGB;
        bih.biSizeImage = sizeof(vbuf);
        hr = p_AVIStreamSetFormat(sv, 0, &bih, sizeof(bih));
        for (int f = 0; SUCCEEDED(hr) && f < nframes; f++) {
            for (size_t i = 0; i < sizeof(vbuf); i++) vbuf[i] = (BYTE)((i * 11u + (unsigned)f * 37u + (unsigned)idx) & 0xFFu);
            hr = p_AVIStreamWrite(sv, f, 1, vbuf, sizeof(vbuf), (f % 2 == 0) ? AVIIF_KEYFRAME : 0, NULL, NULL);
        }
    }
    if (SUCCEEDED(hr) && naudio > 0) {
        memset(&si, 0, sizeof(si));
        si.fccType = streamtypeAUDIO;
        si.dwScale = 1;
        si.dwRate = 8000;
        si.dwSampleSize = 1;
        wcscpy(si.szName, L"SW94Aud");
        hr = p_AVIFileCreateStreamW(pf, &sa, &si);
        if (SUCCEEDED(hr) && sa) {
            memset(&wfx, 0, sizeof(wfx));
            wfx.wFormatTag = WAVE_FORMAT_PCM;
            wfx.nChannels = 1;
            wfx.nSamplesPerSec = 8000;
            wfx.nAvgBytesPerSec = 8000;
            wfx.nBlockAlign = 1;
            wfx.wBitsPerSample = 8;
            hr = p_AVIStreamSetFormat(sa, 0, &wfx, sizeof(wfx));
            if (SUCCEEDED(hr)) {
                if (naudio > (int)sizeof(abuf)) naudio = (int)sizeof(abuf);
                for (int i = 0; i < naudio; i++) abuf[i] = (BYTE)(0x80u + ((i * 13 + idx) & 0x3F));
                hr = p_AVIStreamWrite(sa, 0, naudio, abuf, naudio, AVIIF_KEYFRAME, NULL, NULL);
            }
        }
    }
    if (sa) p_AVIStreamRelease(sa);
    if (sv) p_AVIStreamRelease(sv);
    p_AVIFileRelease(pf);
    return hr;
}

static PAVISTREAM a5_pick_read_stream(uint32_t k)
{
    PAVISTREAM arr[4] = { A5.rs[0], A5.rs[1], A5.ed[0], A5.ed[1] };
    return arr[k % 4];
}

static void a5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int fi = (int)(a & 1), es = (int)(b % A5_ED);
    HRESULT hr, hr2;
    switch (op) {
    case 0: { /* Open temp AVI file for writing (OF_CREATE | OF_WRITE) */
        if (fi == A5.rfile_idx) a5_close_read();
        a5_close_write();
        DeleteFileW(A5.path[fi]);
        hr = p_AVIFileOpenW(&A5.wf, A5.path[fi], OF_CREATE | OF_WRITE, NULL);
        A5.wfile_idx = fi;
        A5.w_frames = A5.w_asamp = 0;
        snprintf(v, vn, "wopen:%d:%08lX", fi, H(hr));
        break;
    }
    case 1: { /* Create video (0) or audio (1) stream on writer + SetFormat */
        int st = (int)(b & 1);
        AVISTREAMINFOW si;
        if (!A5.wf) { snprintf(v, vn, "wstream:%d:nowf", st); break; }
        if (A5.ws[st]) { p_AVIStreamRelease(A5.ws[st]); A5.ws[st] = NULL; }
        memset(&si, 0, sizeof(si));
        if (st == 0) {
            si.fccType = streamtypeVIDEO; si.dwScale = 1; si.dwRate = (d & 1) ? 30 : 25;
            si.dwSuggestedBufferSize = 8 * 8 * 3; si.rcFrame.right = 8; si.rcFrame.bottom = 8;
            wcscpy(si.szName, L"Vid");
        } else {
            si.fccType = streamtypeAUDIO; si.dwScale = 1; si.dwRate = 8000; si.dwSampleSize = 1;
            wcscpy(si.szName, L"Aud");
        }
        hr = p_AVIFileCreateStreamW(A5.wf, &A5.ws[st], &si);
        hr2 = S_FALSE;
        if (SUCCEEDED(hr) && A5.ws[st]) {
            if (st == 0) {
                BITMAPINFOHEADER bih;
                memset(&bih, 0, sizeof(bih));
                bih.biSize = sizeof(bih); bih.biWidth = 8; bih.biHeight = 8; bih.biPlanes = 1;
                bih.biBitCount = 24; bih.biCompression = BI_RGB; bih.biSizeImage = 8 * 8 * 3;
                hr2 = p_AVIStreamSetFormat(A5.ws[st], 0, &bih, sizeof(bih));
            } else {
                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof(wfx));
                wfx.wFormatTag = WAVE_FORMAT_PCM; wfx.nChannels = 1; wfx.nSamplesPerSec = 8000;
                wfx.nAvgBytesPerSec = 8000; wfx.nBlockAlign = 1; wfx.wBitsPerSample = 8;
                hr2 = p_AVIStreamSetFormat(A5.ws[st], 0, &wfx, sizeof(wfx));
            }
        }
        snprintf(v, vn, "wstream:%d,r%u:%08lX,fmt%08lX", st, d & 1, H(hr), H(hr2));
        break;
    }
    case 2: case 3: { /* AVIStreamWrite on video or audio writer stream */
        int st = (int)(b & 1);
        LONG sw = -1, bw = -1;
        if (!A5.ws[st]) { snprintf(v, vn, "write:%d:nows", st); break; }
        if (st == 0) {
            BYTE px[8 * 8 * 3];
            LONG pos = (d & 1) ? -1 : A5.w_frames;
            for (size_t i = 0; i < sizeof(px); i++) px[i] = (BYTE)((i * 7u + (unsigned)A5.w_frames * 23u + d) & 0xFFu);
            hr = p_AVIStreamWrite(A5.ws[0], pos, 1, px, sizeof(px), (d & 2) ? AVIIF_KEYFRAME : 0, &sw, &bw);
            if (SUCCEEDED(hr)) A5.w_frames++;
            snprintf(v, vn, "write:v,p%ld,kf%u:%08lX,sw%ld,bw%ld", pos, (d >> 1) & 1, H(hr), sw, bw);
        } else {
            BYTE pcm[64];
            LONG ns = 8 + (LONG)(c % 48);
            LONG pos = (d & 1) ? -1 : A5.w_asamp;
            for (LONG i = 0; i < ns; i++) pcm[i] = (BYTE)(0x80u + ((i + d) & 0x3F));
            hr = p_AVIStreamWrite(A5.ws[1], pos, ns, pcm, ns, AVIIF_KEYFRAME, &sw, &bw);
            if (SUCCEEDED(hr)) A5.w_asamp += ns;
            snprintf(v, vn, "write:a,p%ld,n%ld:%08lX,sw%ld,bw%ld", pos, ns, H(hr), sw, bw);
        }
        break;
    }
    case 4: { /* Finalize writer and reopen same file OF_READ */
        int target = A5.wf ? A5.wfile_idx : fi;
        a5_close_write();
        a5_close_read();
        hr = p_AVIFileOpenW(&A5.rf, A5.path[target], OF_READ, NULL);
        A5.rfile_idx = target;
        hr2 = S_FALSE;
        HRESULT h3 = S_FALSE;
        if (SUCCEEDED(hr) && A5.rf) {
            hr2 = p_AVIFileGetStream(A5.rf, &A5.rs[0], streamtypeVIDEO, 0);
            h3 = p_AVIFileGetStream(A5.rf, &A5.rs[1], streamtypeAUDIO, 0);
        }
        snprintf(v, vn, "ropen:%d:%08lX,v%08lX,a%08lX", target, H(hr), H(hr2), H(h3));
        break;
    }
    case 5: { /* Build a complete sample AVI file (video+audio) and open it OF_READ */
        int nf = 3 + (int)(b % 5);
        int na = 32 + (int)(c % 96);
        hr = a5_build_sample_file(fi, nf, na);
        hr2 = S_FALSE;
        if (SUCCEEDED(hr)) {
            a5_close_read();
            hr2 = p_AVIFileOpenW(&A5.rf, A5.path[fi], OF_READ, NULL);
            A5.rfile_idx = fi;
            if (SUCCEEDED(hr2) && A5.rf) {
                p_AVIFileGetStream(A5.rf, &A5.rs[0], streamtypeVIDEO, 0);
                p_AVIFileGetStream(A5.rf, &A5.rs[1], streamtypeAUDIO, 0);
                if (A5.rs[0]) p_CreateEditableStream(&A5.ed[0], A5.rs[0]);
            }
        }
        snprintf(v, vn, "build:%d,f%d,a%d:%08lX,ro%08lX", fi, nf, na, H(hr), H(hr2));
        break;
    }
    case 6: { /* AVIFileInfoW + AVIFileGetStream out-of-range check */
        AVIFILEINFOW info;
        PAVISTREAM extra = NULL;
        PAVIFILE pf = (b & 1) && A5.wf ? A5.wf : A5.rf;
        if (!pf) { snprintf(v, vn, "finfo:nofile"); break; }
        memset(&info, 0, sizeof(info));
        LONG sz = (d % 5 == 0) ? 16 : (LONG)sizeof(info);
        hr = p_AVIFileInfoW(pf, &info, sz);
        hr2 = p_AVIFileGetStream(pf, &extra, (d & 1) ? 0u : streamtypeVIDEO, (LONG)(c % 4));
        if (extra) p_AVIStreamRelease(extra);
        snprintf(v, vn, "finfo:sz%d:%08lX,st%lu,w%lu,h%lu,sc%lu,rt%lu,ln%lu;get%u:%08lX",
                 d % 5 != 0, H(hr), H(info.dwStreams), H(info.dwWidth), H(info.dwHeight), H(info.dwScale), H(info.dwRate), H(info.dwLength), c % 4, H(hr2));
        break;
    }
    case 7: { /* AVIStreamInfoW + Start/Length/SampleToTime/TimeToSample */
        PAVISTREAM ps = a5_pick_read_stream(c);
        AVISTREAMINFOW si;
        if (!ps) { snprintf(v, vn, "sinfo:%u:nostream", c % 4); break; }
        memset(&si, 0, sizeof(si));
        hr = p_AVIStreamInfoW(ps, &si, (d % 5 == 0) ? 16 : (LONG)sizeof(si));
        LONG st = p_AVIStreamStart(ps);
        LONG ln = p_AVIStreamLength(ps);
        LONG smp = (LONG)(b % 16);
        LONG tm = p_AVIStreamSampleToTime(ps, smp);
        LONG back = p_AVIStreamTimeToSample(ps, tm >= 0 ? tm : 0);
        snprintf(v, vn, "sinfo:%u:%08lX,t%08lX,sc%lu,rt%lu,st%ld,ln%ld,ss%lu;s%ld->t%ld->%ld",
                 c % 4, H(hr), H(si.fccType), H(si.dwScale), H(si.dwRate), st, ln, H(si.dwSampleSize), smp, tm, back);
        break;
    }
    case 8: { /* AVIStreamReadFormat (size query + read) */
        PAVISTREAM ps = a5_pick_read_stream(c);
        BYTE fbuf[128];
        LONG cb = 0, cb2;
        if (!ps) { snprintf(v, vn, "rfmt:%u:nostream", c % 4); break; }
        hr = p_AVIStreamReadFormat(ps, 0, NULL, &cb);
        memset(fbuf, 0, sizeof(fbuf));
        cb2 = (d & 1) ? 8 : (LONG)sizeof(fbuf);
        hr2 = p_AVIStreamReadFormat(ps, 0, fbuf, &cb2);
        snprintf(v, vn, "rfmt:%u,sm%u:sz%08lX/%ld,rd%08lX/%ld,h%08lX", c % 4, d & 1, H(hr), cb, H(hr2), cb2,
                 H(SUCCEEDED(hr2) && cb2 > 0 ? afnv(fbuf, (size_t)(cb2 < 128 ? cb2 : 128)) : 0));
        break;
    }
    case 9: case 10: { /* AVIStreamRead (data, size-only NULL, convenient -1, out-of-range) */
        PAVISTREAM ps = a5_pick_read_stream(c);
        BYTE buf[256];
        LONG plb = -1, pls = -1;
        if (!ps) { snprintf(v, vn, "read:%u:nostream", c % 4); break; }
        LONG start = (LONG)(a % 12) - 1; /* -1..10 */
        LONG ns = (b % 4 == 0) ? AVISTREAMREAD_CONVENIENT : (LONG)(1 + (b % 8));
        memset(buf, 0, sizeof(buf));
        if (d % 4 == 0) {
            hr = p_AVIStreamRead(ps, start, ns, NULL, 0, &plb, &pls);
            snprintf(v, vn, "read:%u,s%ld,n%ld,null:%08lX,b%ld,sc%ld", c % 4, start, ns, H(hr), plb, pls);
        } else {
            LONG cap = (d & 1) ? 16 : (LONG)sizeof(buf);
            hr = p_AVIStreamRead(ps, start, ns, buf, cap, &plb, &pls);
            uint32_t h = (SUCCEEDED(hr) && plb > 0) ? afnv(buf, (size_t)(plb < cap ? plb : cap)) : 0;
            snprintf(v, vn, "read:%u,s%ld,n%ld,c%ld:%08lX,b%ld,sc%ld,h%08lX", c % 4, start, ns, cap, H(hr), plb, pls, H(h));
        }
        break;
    }
    case 11: { /* AVIStreamFindSample */
        static const LONG kFl[4] = { FIND_NEXT | FIND_KEY, FIND_PREV | FIND_KEY, FIND_NEXT | FIND_ANY, FIND_PREV | FIND_ANY };
        PAVISTREAM ps = a5_pick_read_stream(c);
        if (!ps) { snprintf(v, vn, "find:%u:nostream", c % 4); break; }
        LONG pos = (LONG)(a % 10);
        LONG r = p_AVIStreamFindSample(ps, pos, kFl[b % 4]);
        snprintf(v, vn, "find:%u,p%ld,f%u:%ld", c % 4, pos, b % 4, r);
        break;
    }
    case 12: { /* CreateEditableStream (from read stream or NULL empty) */
        PAVISTREAM src = (d % 3 == 0) ? NULL : A5.rs[c & 1];
        PAVISTREAM ne = NULL;
        hr = p_CreateEditableStream(&ne, src);
        if (SUCCEEDED(hr) && ne) {
            if (A5.ed[es]) p_AVIStreamRelease(A5.ed[es]);
            A5.ed[es] = ne;
        }
        snprintf(v, vn, "mkedit:%d,src%d:%08lX,ln%ld", es, (d % 3 == 0) ? -1 : (int)(c & 1), H(hr), (SUCCEEDED(hr) && ne) ? p_AVIStreamLength(ne) : -1L);
        break;
    }
    case 13: { /* EditStreamCopy or EditStreamCut into other editable slot */
        PAVISTREAM src = A5.ed[es];
        PAVISTREAM out = NULL;
        LONG st = (LONG)(a % 5), ln = 1 + (LONG)(c % 4);
        if (!src) { snprintf(v, vn, "edcut:%d:noed", es); break; }
        hr = (d & 1) ? p_EditStreamCut(src, &st, &ln, &out) : p_EditStreamCopy(src, &st, &ln, &out);
        if (SUCCEEDED(hr) && out) {
            int dst = es ^ 1;
            if (A5.ed[dst]) p_AVIStreamRelease(A5.ed[dst]);
            A5.ed[dst] = out;
        }
        snprintf(v, vn, "%s:%d,s%ld,l%ld:%08lX,rem%ld,out%ld", (d & 1) ? "edcut" : "edcopy", es, st, ln, H(hr),
                 p_AVIStreamLength(src), (SUCCEEDED(hr) && out) ? p_AVIStreamLength(out) : -1L);
        break;
    }
    case 14: { /* EditStreamPaste */
        PAVISTREAM dst = A5.ed[es], src = (d & 1) ? A5.ed[es ^ 1] : A5.rs[0];
        LONG pos = (LONG)(a % 6), ln = 1 + (LONG)(c % 3);
        if (!dst || !src) { snprintf(v, vn, "edpaste:%d:noed", es); break; }
        hr = p_EditStreamPaste(dst, &pos, &ln, src, 0, ln);
        snprintf(v, vn, "edpaste:%d,p%ld,l%ld:%08lX,tot%ld", es, pos, ln, H(hr), p_AVIStreamLength(dst));
        break;
    }
    case 15: { /* EditStreamClone / EditStreamSetInfoW */
        PAVISTREAM src = A5.ed[es];
        if (!src) { snprintf(v, vn, "edmisc:%d:noed", es); break; }
        if (d & 1) {
            PAVISTREAM cl = NULL;
            hr = p_EditStreamClone(src, &cl);
            LONG ln = (SUCCEEDED(hr) && cl) ? p_AVIStreamLength(cl) : -1;
            if (cl) p_AVIStreamRelease(cl);
            snprintf(v, vn, "edclone:%d:%08lX,ln%ld", es, H(hr), ln);
        } else {
            AVISTREAMINFOW si;
            memset(&si, 0, sizeof(si));
            hr = p_AVIStreamInfoW(src, &si, sizeof(si));
            if (SUCCEEDED(hr)) {
                si.dwRate = 30;
                wcscpy(si.szName, L"SW94Edited");
                hr2 = p_EditStreamSetInfoW(src, &si, sizeof(si));
            } else hr2 = hr;
            snprintf(v, vn, "edsetinfo:%d:%08lX,%08lX", es, H(hr), H(hr2));
        }
        break;
    }
    default: { /* Open non-existent AVI file (error code check) */
        PAVIFILE bad = NULL;
        WCHAR nope[MAX_PATH];
        tmp_path(nope, MAX_PATH, L"sw94_does_not_exist_99.avi");
        hr = p_AVIFileOpenW(&bad, nope, OF_READ, NULL);
        if (bad) p_AVIFileRelease(bad);
        snprintf(v, vn, "badopen:%08lX", H(hr));
        break;
    }
    }
}

static void fuzz_avifil_vfw_stream(void)
{
    const uint64_t seed = 0x9405A71F11320005ULL;
    HMODULE m = LoadLibraryA("avifil32.dll");
    char stage[48] = "nodll";
    int ok = 0;
    memset(&A5, 0, sizeof(A5));
    A5.wfile_idx = A5.rfile_idx = -1;
    LOAD(m, AVIFileInit); LOAD(m, AVIFileExit); LOAD(m, AVIFileOpenW); LOAD(m, AVIFileRelease); LOAD(m, AVIFileInfoW);
    LOAD(m, AVIFileCreateStreamW); LOAD(m, AVIFileGetStream); LOAD(m, AVIStreamRelease); LOAD(m, AVIStreamInfoW);
    LOAD(m, AVIStreamSetFormat); LOAD(m, AVIStreamReadFormat); LOAD(m, AVIStreamWrite); LOAD(m, AVIStreamRead);
    LOAD(m, AVIStreamStart); LOAD(m, AVIStreamLength); LOAD(m, AVIStreamSampleToTime); LOAD(m, AVIStreamTimeToSample);
    LOAD(m, AVIStreamFindSample); LOAD(m, CreateEditableStream); LOAD(m, EditStreamCopy); LOAD(m, EditStreamCut);
    LOAD(m, EditStreamPaste); LOAD(m, EditStreamClone); LOAD(m, EditStreamSetInfoW);
    if (m && p_AVIFileInit && p_AVIFileExit && p_AVIFileOpenW && p_AVIFileRelease && p_AVIFileInfoW &&
        p_AVIFileCreateStreamW && p_AVIFileGetStream && p_AVIStreamRelease && p_AVIStreamInfoW && p_AVIStreamSetFormat &&
        p_AVIStreamReadFormat && p_AVIStreamWrite && p_AVIStreamRead && p_AVIStreamStart && p_AVIStreamLength &&
        p_AVIStreamSampleToTime && p_AVIStreamTimeToSample && p_AVIStreamFindSample && p_CreateEditableStream &&
        p_EditStreamCopy && p_EditStreamCut && p_EditStreamPaste && p_EditStreamClone && p_EditStreamSetInfoW && g_tmp[0]) {
        p_AVIFileInit();
        A5.inited = 1;
        tmp_path(A5.path[0], MAX_PATH, L"sw94_a0.avi");
        tmp_path(A5.path[1], MAX_PATH, L"sw94_a1.avi");
        if (SUCCEEDED(a5_build_sample_file(0, 4, 64))) {
            if (SUCCEEDED(p_AVIFileOpenW(&A5.rf, A5.path[0], OF_READ, NULL)) && A5.rf) {
                A5.rfile_idx = 0;
                p_AVIFileGetStream(A5.rf, &A5.rs[0], streamtypeVIDEO, 0);
                p_AVIFileGetStream(A5.rf, &A5.rs[1], streamtypeAUDIO, 0);
                if (A5.rs[0]) p_CreateEditableStream(&A5.ed[0], A5.rs[0]);
            }
        }
        ok = 1;
    }
    run_domain("avifil_vfw_stream", seed, 17, ok, stage, a5_step);
    a5_close_read();
    a5_close_write();
    if (A5.inited) p_AVIFileExit();
    for (int i = 0; i < 2; i++) if (A5.path[i][0]) DeleteFileW(A5.path[i]);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep94_oracle: 5 stateful WebSocket/ODBC/WLDAP-BER/WIC-Metadata/AVIFile-VFW fuzzers x 200 steps = 1000 transitions\n");
    fuzz_websocket_proto();
    fuzz_odbc_sql_env();
    fuzz_wldap_ber_dn();
    fuzz_wic_meta_exif();
    fuzz_avifil_vfw_stream();
    fflush(stdout);
    return 0;
}
