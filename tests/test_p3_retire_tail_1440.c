/* Regression test for Hunt 63/65/66/67 P3 retire-drain tail:
 *  1. crypt32_ext: I_CryptWalkAllLruCacheEntries TerminateThread/ExitThread retire + repush drain
 *  2. comctl32: SetWindowSubclass TerminateThread/ExitThread retire + drain
 *  3. winscard: SCardGetStatusChangeW TerminateThread after SCardReleaseContext retire + drain
 *  4. iphlpapi: NotifyIpInterfaceChange initial-callback ExitThread + CancelMibChangeNotify2 retire + drain
 *  5. wmvcore: AsyncState::thread_end_host 1->0 retire on ExitThread & TerminateThread (no leak!) + RefClock
 *  6. webservices_channel: service_host_accept_thread at_end=true accept_undo/host_undo on ExitThread/TerminateThread,
 *     plus host_stop_all same-fiber self-close vs off-thread join
 *  7. com_runtime, combase_internal_ext, msvfw32, mf_ext, mmdevapi, shell32_ui, winmm_driver, wldap32 smoke/retire
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. crypt32_ext: LRU walk ExitThread / TerminateThread + drain_retired_lru_walks
 * ========================================================================= */
typedef struct {
    DWORD cbSize;
    DWORD dwFlags;
    void (WINAPI *pfnOnRemoval)(void *pvData, void *pvRemovalContext);
    DWORD (WINAPI *pfnHash)(const void *pId);
    DWORD cBuckets;
    DWORD cMaxEntries;
    DWORD dwTimeoutMs;
} LRU_CFG_T;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} CRYPT_BLOB_T;

typedef BOOL (WINAPI *pfn_CreateLru_t)(const LRU_CFG_T *, void **);
typedef BOOL (WINAPI *pfn_CreateLruEntry_t)(void *, const CRYPT_BLOB_T *, void *, void **);
typedef BOOL (WINAPI *pfn_InsertLru_t)(void *, void *);
typedef void (WINAPI *pfn_WalkLru_t)(void *, BOOL (WINAPI *)(void *, void *), void *);
typedef void (WINAPI *pfn_ReleaseLruEntry_t)(void *);
typedef void *(WINAPI *pfn_FreeLru_t)(void *, DWORD, void *);

typedef struct {
    pfn_WalkLru_t walk;
    void *cache;
    HANDLE entered_ev;
    HANDLE block_ev;
    int do_exit;
} LruWalkArg;

static BOOL WINAPI lru_walk_cb(void *data, void *arg)
{
    (void)data;
    LruWalkArg *a = (LruWalkArg *)arg;
    SetEvent(a->entered_ev);
    if (a->do_exit) ExitThread(0);
    WaitForSingleObject(a->block_ev, 5000);
    return TRUE;
}

static DWORD WINAPI lru_walk_thread(void *arg)
{
    LruWalkArg *a = (LruWalkArg *)arg;
    a->walk(a->cache, lru_walk_cb, a);
    return 0;
}

static void test_crypt32_lru_retire(void)
{
    HMODULE hc32 = LoadLibraryA("crypt32.dll");
    CHECK(hc32 != NULL, "load crypt32");
    if (!hc32) return;
    pfn_CreateLru_t fnCreate = (pfn_CreateLru_t)(void *)GetProcAddress(hc32, "I_CryptCreateLruCache");
    pfn_CreateLruEntry_t fnCreateEntry = (pfn_CreateLruEntry_t)(void *)GetProcAddress(hc32, "I_CryptCreateLruEntry");
    pfn_InsertLru_t fnInsert = (pfn_InsertLru_t)(void *)GetProcAddress(hc32, "I_CryptInsertLruEntry");
    pfn_WalkLru_t fnWalk = (pfn_WalkLru_t)(void *)GetProcAddress(hc32, "I_CryptWalkAllLruCacheEntries");
    pfn_ReleaseLruEntry_t fnRelease = (pfn_ReleaseLruEntry_t)(void *)GetProcAddress(hc32, "I_CryptReleaseLruEntry");
    pfn_FreeLru_t fnFree = (pfn_FreeLru_t)(void *)GetProcAddress(hc32, "I_CryptFreeLruCache");
    CHECK(fnCreate && fnCreateEntry && fnInsert && fnWalk && fnRelease && fnFree, "crypt32 LRU exports");
    if (!fnCreate || !fnCreateEntry || !fnInsert || !fnWalk || !fnRelease || !fnFree) return;

    for (int iter = 0; iter < 8; iter++) {
        LRU_CFG_T cfg;
        memset(&cfg, 0, sizeof(cfg));
        void *cache = NULL;
        CHECK(fnCreate(&cfg, &cache) && cache != NULL, "LRU create iter=%d", iter);
        if (!cache) continue;

        for (int k = 0; k < 4; k++) {
            BYTE kb[4] = { (BYTE)iter, (BYTE)k, 0xA5, 0x5A };
            CRYPT_BLOB_T blob = { sizeof(kb), kb };
            void *entry = NULL;
            if (fnCreateEntry(cache, &blob, (void *)(uintptr_t)(k + 1), &entry) && entry) {
                fnInsert(entry, NULL);
                fnRelease(entry);
            }
        }

        LruWalkArg a;
        a.walk = fnWalk;
        a.cache = cache;
        a.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        a.block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        a.do_exit = (iter & 1);

        HANDLE th = CreateThread(NULL, 0, lru_walk_thread, &a, 0, NULL);
        CHECK(th != NULL, "LRU walk thread iter=%d", iter);
        if (th) {
            CHECK(WaitForSingleObject(a.entered_ev, 3000) == WAIT_OBJECT_0, "LRU walk entered iter=%d", iter);
            /* Free cache while walk holds entry refs so unwind retires both LruWalk and lru_entry nodes */
            fnFree(cache, 0, NULL);
            cache = NULL;
            if (!a.do_exit) TerminateThread(th, 1);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "LRU walk join iter=%d", iter);
            CloseHandle(th);
        }
        CloseHandle(a.entered_ev);
        CloseHandle(a.block_ev);
        if (cache) fnFree(cache, 0, NULL);
    }

    /* Trigger a fresh cache/entry cycle to ensure retired walks & entries drain cleanly */
    LRU_CFG_T cfg;
    memset(&cfg, 0, sizeof(cfg));
    void *c2 = NULL;
    CHECK(fnCreate(&cfg, &c2) && c2 != NULL, "LRU post-drain create");
    if (c2) {
        BYTE kb[4] = { 9, 9, 9, 9 };
        CRYPT_BLOB_T blob = { sizeof(kb), kb };
        void *e2 = NULL;
        if (fnCreateEntry(c2, &blob, (void *)(uintptr_t)42, &e2) && e2) {
            fnInsert(e2, NULL);
            fnRelease(e2);
        }
        fnFree(c2, 0, NULL);
    }
}

/* =========================================================================
 * 2. comctl32: SetWindowSubclass + ExitThread/TerminateThread -> retired_chains
 * ========================================================================= */
typedef LRESULT (CALLBACK *SUBCLASSPROC_T)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *pfn_SetWindowSubclass_t)(HWND, SUBCLASSPROC_T, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *pfn_RemoveWindowSubclass_t)(HWND, SUBCLASSPROC_T, UINT_PTR);
typedef LRESULT (WINAPI *pfn_DefSubclassProc_t)(HWND, UINT, WPARAM, LPARAM);

static pfn_DefSubclassProc_t g_def_subclass = NULL;
static pfn_RemoveWindowSubclass_t g_rm_subclass = NULL;
static HANDLE g_sub_entered = NULL;
static HANDLE g_sub_block = NULL;
static volatile LONG g_sub_do_exit = 0;

static LRESULT CALLBACK test_sub_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)ref;
    if (msg == WM_USER + 77) {
        if (g_rm_subclass) g_rm_subclass(hwnd, test_sub_proc, id);
        SetEvent(g_sub_entered);
        if (g_sub_do_exit) ExitThread(0);
        WaitForSingleObject(g_sub_block, 5000);
        return 0;
    }
    return g_def_subclass ? g_def_subclass(hwnd, msg, wp, lp) : DefWindowProcW(hwnd, msg, wp, lp);
}

typedef struct {
    pfn_SetWindowSubclass_t set_sub;
    int do_exit;
} SubThreadArg;

static DWORD WINAPI sub_thread_proc(void *p)
{
    SubThreadArg *a = (SubThreadArg *)p;
    HWND hw = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    if (!hw) return 1;
    g_sub_do_exit = a->do_exit;
    a->set_sub(hw, test_sub_proc, 1, 0);
    SendMessageW(hw, WM_USER + 77, 0, 0);
    DestroyWindow(hw);
    return 0;
}

static void test_comctl32_retire(void)
{
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "load comctl32");
    if (!hcc) return;
    pfn_SetWindowSubclass_t fnSet = (pfn_SetWindowSubclass_t)(void *)GetProcAddress(hcc, "SetWindowSubclass");
    g_rm_subclass = (pfn_RemoveWindowSubclass_t)(void *)GetProcAddress(hcc, "RemoveWindowSubclass");
    g_def_subclass = (pfn_DefSubclassProc_t)(void *)GetProcAddress(hcc, "DefSubclassProc");
    CHECK(fnSet && g_rm_subclass && g_def_subclass, "comctl32 subclass exports");
    if (!fnSet || !g_rm_subclass || !g_def_subclass) return;

    for (int i = 0; i < 6; i++) {
        g_sub_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_sub_block = CreateEventA(NULL, TRUE, FALSE, NULL);
        SubThreadArg a = { fnSet, i & 1 };
        HANDLE th = CreateThread(NULL, 0, sub_thread_proc, &a, 0, NULL);
        CHECK(th != NULL, "comctl32 thread %d", i);
        if (th) {
            CHECK(WaitForSingleObject(g_sub_entered, 3000) == WAIT_OBJECT_0, "comctl32 entered %d", i);
            if (!a.do_exit) TerminateThread(th, 1);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "comctl32 join %d", i);
            CloseHandle(th);
        }
        CloseHandle(g_sub_entered);
        CloseHandle(g_sub_block);
    }

    /* Post-drain sanity */
    HWND hw = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    if (hw) {
        CHECK(fnSet(hw, test_sub_proc, 2, 0), "comctl32 post-drain SetWindowSubclass");
        g_rm_subclass(hw, test_sub_proc, 2);
        DestroyWindow(hw);
    }
}

/* =========================================================================
 * 3. winscard: SCardGetStatusChangeW TerminateThread after SCardReleaseContext
 * ========================================================================= */
typedef ULONG_PTR SCARDCONTEXT_T;
typedef struct {
    const WCHAR *szReader;
    void *pvUserData;
    DWORD dwCurrentState;
    DWORD dwEventState;
    DWORD cbAtr;
    BYTE rgbAtr[36];
} SCARD_RS_W;

typedef LONG (WINAPI *pfn_SCardEstablishContext_t)(DWORD, const void *, const void *, SCARDCONTEXT_T *);
typedef LONG (WINAPI *pfn_SCardReleaseContext_t)(SCARDCONTEXT_T);
typedef LONG (WINAPI *pfn_SCardGetStatusChangeW_t)(SCARDCONTEXT_T, DWORD, SCARD_RS_W *, DWORD);

typedef struct {
    pfn_SCardGetStatusChangeW_t fn;
    SCARDCONTEXT_T ctx;
    HANDLE ready_ev;
} ScardWaitArg;

static DWORD WINAPI scard_wait_thread(void *p)
{
    ScardWaitArg *a = (ScardWaitArg *)p;
    SCARD_RS_W rs;
    memset(&rs, 0, sizeof(rs));
    rs.szReader = L"\\\\?PnP?\\Notification";
    rs.dwCurrentState = 0;
    SetEvent(a->ready_ev);
    a->fn(a->ctx, INFINITE, &rs, 1);
    return 0;
}

static void test_winscard_retire(void)
{
    HMODULE hsc = LoadLibraryA("winscard.dll");
    CHECK(hsc != NULL, "load winscard");
    if (!hsc) return;
    pfn_SCardEstablishContext_t fnEst = (pfn_SCardEstablishContext_t)(void *)GetProcAddress(hsc, "SCardEstablishContext");
    pfn_SCardReleaseContext_t fnRel = (pfn_SCardReleaseContext_t)(void *)GetProcAddress(hsc, "SCardReleaseContext");
    pfn_SCardGetStatusChangeW_t fnWait = (pfn_SCardGetStatusChangeW_t)(void *)GetProcAddress(hsc, "SCardGetStatusChangeW");
    CHECK(fnEst && fnRel && fnWait, "winscard exports");
    if (!fnEst || !fnRel || !fnWait) return;

    for (int i = 0; i < 6; i++) {
        SCARDCONTEXT_T ctx = 0;
        LONG rc = fnEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx);
        CHECK(rc == 0 && ctx != 0, "SCardEstablishContext rc=%ld iter=%d", rc, i);
        if (rc != 0) continue;

        ScardWaitArg a = { fnWait, ctx, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, scard_wait_thread, &a, 0, NULL);
        CHECK(th != NULL, "scard thread iter=%d", i);
        if (th) {
            WaitForSingleObject(a.ready_ev, 2000);
            Sleep(15);
            /* Mark context dead while waiter is inside SCardGetStatusChangeW, then hard-terminate waiter */
            fnRel(ctx);
            TerminateThread(th, 1);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "scard join iter=%d", i);
            CloseHandle(th);
        } else {
            fnRel(ctx);
        }
        CloseHandle(a.ready_ev);
    }

    SCARDCONTEXT_T ctx2 = 0;
    CHECK(fnEst(0, NULL, NULL, &ctx2) == 0 && ctx2 != 0, "winscard post-drain establish");
    if (ctx2) fnRel(ctx2);
}

/* =========================================================================
 * 4. iphlpapi: NotifyIpInterfaceChange initial-cb ExitThread + CancelMibChangeNotify2
 * ========================================================================= */
typedef DWORD (WINAPI *pfn_NotifyIpInterfaceChange_t)(USHORT, void (WINAPI *)(void *, void *, int), void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *pfn_CancelMibChangeNotify2_t)(HANDLE);

typedef struct {
    pfn_NotifyIpInterfaceChange_t fn_notify;
    HANDLE entered_ev;
    HANDLE cancel_done_ev;
    HANDLE sub_h;
} IpNotifyArg;

static void WINAPI ip_notify_cb(void *ctx, void *row, int ntype)
{
    (void)row; (void)ntype;
    IpNotifyArg *a = (IpNotifyArg *)ctx;
    SetEvent(a->entered_ev);
    WaitForSingleObject(a->cancel_done_ev, 300);
    ExitThread(0);
}

static DWORD WINAPI ip_notify_thread(void *p)
{
    IpNotifyArg *a = (IpNotifyArg *)p;
    a->fn_notify(AF_UNSPEC, ip_notify_cb, a, TRUE, &a->sub_h);
    return 0;
}

static void test_iphlpapi_retire(void)
{
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hip != NULL, "load iphlpapi");
    if (!hip) return;
    pfn_NotifyIpInterfaceChange_t fnNotify = (pfn_NotifyIpInterfaceChange_t)(void *)GetProcAddress(hip, "NotifyIpInterfaceChange");
    pfn_CancelMibChangeNotify2_t fnCancel = (pfn_CancelMibChangeNotify2_t)(void *)GetProcAddress(hip, "CancelMibChangeNotify2");
    CHECK(fnNotify && fnCancel, "iphlpapi exports");
    if (!fnNotify || !fnCancel) return;

    for (int i = 0; i < 4; i++) {
        IpNotifyArg a;
        a.fn_notify = fnNotify;
        a.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        a.cancel_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        a.sub_h = NULL;

        HANDLE th = CreateThread(NULL, 0, ip_notify_thread, &a, 0, NULL);
        CHECK(th != NULL, "iphlpapi thread %d", i);
        if (th) {
            if (WaitForSingleObject(a.entered_ev, 3000) == WAIT_OBJECT_0) {
                /* Wait for thread to exit from initial callback; note_lock / retired_subs drain */
                SetEvent(a.cancel_done_ev);
            }
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "iphlpapi join %d", i);
            CloseHandle(th);
            if (a.sub_h) fnCancel(a.sub_h);
        }
        CloseHandle(a.entered_ev);
        CloseHandle(a.cancel_done_ev);
    }
}

/* =========================================================================
 * 5. wmvcore: AsyncState::thread_end_host 1->0 retire on ExitThread & TerminateThread
 * ========================================================================= */
static const GUID LOCAL_IID_IWMReaderCallback =
    { 0x96406bd8, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID LOCAL_IID_IWMReaderAdvanced2 =
    { 0xae14a945, 0xb90c, 0x4d0d, { 0x91, 0x27, 0x80, 0xd6, 0x65, 0xf7, 0xd7, 0x3e } };
static const GUID LOCAL_IID_IReferenceClock =
    { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct L_IWMReaderCallback L_IWMReaderCallback;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(L_IWMReaderCallback *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReaderCallback *);
    ULONG   (WINAPI *Release)(L_IWMReaderCallback *);
    HRESULT (WINAPI *OnStatus)(L_IWMReaderCallback *, int, HRESULT, int, BYTE *, void *);
    HRESULT (WINAPI *OnSample)(L_IWMReaderCallback *, DWORD, ULONGLONG, ULONGLONG, DWORD, IUnknown *, void *);
} L_IWMReaderCallbackVtbl;
struct L_IWMReaderCallback { const L_IWMReaderCallbackVtbl *lpVtbl; };

typedef struct L_IWMReader L_IWMReader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(L_IWMReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReader *);
    ULONG   (WINAPI *Release)(L_IWMReader *);
    HRESULT (WINAPI *Open)(L_IWMReader *, const WCHAR *, L_IWMReaderCallback *, void *);
    HRESULT (WINAPI *Close)(L_IWMReader *);
    HRESULT (WINAPI *GetOutputCount)(L_IWMReader *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(L_IWMReader *, DWORD, IUnknown **);
    HRESULT (WINAPI *SetOutputProps)(L_IWMReader *, DWORD, IUnknown *);
    HRESULT (WINAPI *GetOutputFormatCount)(L_IWMReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(L_IWMReader *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *Start)(L_IWMReader *, ULONGLONG, ULONGLONG, float, void *);
    HRESULT (WINAPI *Stop)(L_IWMReader *);
    HRESULT (WINAPI *Pause)(L_IWMReader *);
    HRESULT (WINAPI *Resume)(L_IWMReader *);
} L_IWMReaderVtbl;
struct L_IWMReader { const L_IWMReaderVtbl *lpVtbl; };

typedef struct L_IWMReaderAdvanced2 L_IWMReaderAdvanced2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(L_IWMReaderAdvanced2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReaderAdvanced2 *);
    ULONG   (WINAPI *Release)(L_IWMReaderAdvanced2 *);
    void *pad[25]; /* IWMReaderAdvanced (22 methods) + SetPlayMode/GetPlayMode/GetBufferProgress */
    void *pad2[3]; /* GetDownloadProgress/GetSaveAsProgress/SaveFileAs */
    void *pad3[4]; /* GetProtocolName/StartAtMarker/GetOutputSetting/SetOutputSetting */
    void *pad4[3]; /* Preroll/SetLogClientID/GetLogClientID */
    void *pad5[2]; /* StopBuffering/OpenStream? Let's match exact slot count! */
} L_IWMReaderAdvanced2Vtbl_Unused;

/* Exact vtable from test_h12_w3b_mf_wmv_1440.c for IWMReaderAdvanced2::OpenStream (slot 39) */
typedef HRESULT (WINAPI *pfn_OpenStream_t)(void *self, IStream *stm, L_IWMReaderCallback *cb, void *ctx);

static void make_pcm_wav(BYTE *buf, ULONG total_size)
{
    ULONG data_sz = total_size - 44;
    ULONG riff_sz = total_size - 8;
    memset(buf, 0, total_size);
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16; WORD fmt_tag = 1, ch = 1, align = 2, bps = 16;
    DWORD rate = 8000, avg = 16000;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &fmt_tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
}

typedef struct {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
} MemWavStream;

static HRESULT WINAPI mws_qi(IStream *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((MemWavStream *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mws_addref(IStream *T) { return (ULONG)InterlockedIncrement(&((MemWavStream *)T)->refs); }
static ULONG WINAPI mws_release(IStream *T) { return (ULONG)InterlockedDecrement(&((MemWavStream *)T)->refs); }
static HRESULT WINAPI mws_read(IStream *T, void *pv, ULONG cb, ULONG *rd)
{
    MemWavStream *s = (MemWavStream *)T;
    ULONG avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (rd) *rd = n;
    return S_OK;
}
static HRESULT WINAPI mws_write(IStream *T, const void *pv, ULONG cb, ULONG *wr) { (void)T;(void)pv;(void)cb;(void)wr; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI mws_seek(IStream *T, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *npos)
{
    MemWavStream *s = (MemWavStream *)T;
    LONGLONG base = orig == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (orig == STREAM_SEEK_END ? (LONGLONG)s->size : 0);
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    if ((ULONGLONG)np > s->size) np = s->size;
    s->pos = (ULONG)np;
    if (npos) npos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI mws_setsize(IStream *T, ULARGE_INTEGER sz) { (void)T;(void)sz; return E_NOTIMPL; }
static HRESULT WINAPI mws_copyto(IStream *T, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mws_commit(IStream *T, DWORD f) { (void)T;(void)f; return S_OK; }
static HRESULT WINAPI mws_revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI mws_lock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI mws_unlock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI mws_stat(IStream *T, STATSTG *st, DWORD f)
{
    MemWavStream *s = (MemWavStream *)T;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->size;
    return S_OK;
}
static HRESULT WINAPI mws_clone(IStream *T, IStream **o) { (void)T; if (o) *o = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_mws_vtbl = {
    mws_qi, mws_addref, mws_release,
    mws_read, mws_write, mws_seek, mws_setsize, mws_copyto,
    mws_commit, mws_revert, mws_lock, mws_unlock, mws_stat, mws_clone
};

typedef struct {
    L_IWMReaderCallback iface;
    LONG refs;
    L_IWMReader *reader_to_release;
    IUnknown *adv2_to_release;
    HANDLE opened_ev;
    HANDLE wait_ev;
    volatile DWORD deliv_tid;
    int mode; /* 0 = self-release + ExitThread, 1 = self-release + wait for TerminateThread */
} WmvCb;

static HRESULT WINAPI wcb_qi(L_IWMReaderCallback *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &LOCAL_IID_IWMReaderCallback)) {
        InterlockedIncrement(&((WmvCb *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wcb_addref(L_IWMReaderCallback *T) { return (ULONG)InterlockedIncrement(&((WmvCb *)T)->refs); }
static ULONG WINAPI wcb_release(L_IWMReaderCallback *T) { return (ULONG)InterlockedDecrement(&((WmvCb *)T)->refs); }
static HRESULT WINAPI wcb_on_status(L_IWMReaderCallback *T, int st, HRESULT hr, int dt, BYTE *val, void *ctx)
{
    WmvCb *c = (WmvCb *)T;
    (void)hr; (void)dt; (void)val; (void)ctx;
    if (st == 1 /* WMT_OPENED */) {
        c->deliv_tid = GetCurrentThreadId();
        /* Wait until OpenStream() has returned on main thread and handed ownership to us */
        WaitForSingleObject(c->wait_ev, 5000);
        /* Drop owner AsyncReader refs FROM the delivery thread so AsyncState::refs drops 2 -> 1! */
        if (c->adv2_to_release) { c->adv2_to_release->lpVtbl->Release(c->adv2_to_release); c->adv2_to_release = NULL; }
        if (c->reader_to_release) { c->reader_to_release->lpVtbl->Release(c->reader_to_release); c->reader_to_release = NULL; }
        SetEvent(c->opened_ev);
        if (c->mode == 0) {
            ExitThread(0);
        } else {
            /* Block until main thread calls TerminateThread -> triggers at_end=true thread_end_host 1->0! */
            for (;;) Sleep(1000);
        }
    }
    return S_OK;
}
static HRESULT WINAPI wcb_on_sample(L_IWMReaderCallback *T, DWORD out, ULONGLONG ts, ULONGLONG dur, DWORD flags, IUnknown *buf, void *ctx)
{
    (void)T;(void)out;(void)ts;(void)dur;(void)flags;(void)buf;(void)ctx;
    return S_OK;
}
static const L_IWMReaderCallbackVtbl g_wcb_vtbl = {
    wcb_qi, wcb_addref, wcb_release, wcb_on_status, wcb_on_sample
};

typedef HRESULT (WINAPI *pfn_WMCreateReader_t)(IUnknown *, DWORD, L_IWMReader **);

static void test_wmvcore_async_state_retire(void)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "load wmvcore");
    if (!hwmv) return;
    pfn_WMCreateReader_t fnCreate = (pfn_WMCreateReader_t)(void *)GetProcAddress(hwmv, "WMCreateReader");
    CHECK(fnCreate != NULL, "WMCreateReader export");
    if (!fnCreate) return;

    BYTE wav[44 + 640];
    make_pcm_wav(wav, sizeof(wav));

    /* Write temp WAV file so we can call standard IWMReader::Open without vtable offset guessing */
    WCHAR tmp_dir[MAX_PATH], wav_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
    swprintf(wav_path, MAX_PATH, L"%ls\\p3_retire_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp wav");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wav, sizeof(wav), &wr, NULL);
        CloseHandle(hf);
    }

    for (int mode = 0; mode < 2; mode++) {
        L_IWMReader *r = NULL;
        CHECK(fnCreate(NULL, 0, &r) == S_OK && r != NULL, "WMCreateReader mode=%d", mode);
        if (!r) continue;

        /* Exercise IReferenceClock QI + Release too */
        IUnknown *rc = NULL;
        if (r->lpVtbl->QueryInterface(r, &LOCAL_IID_IReferenceClock, (void **)&rc) == S_OK && rc)
            rc->lpVtbl->Release(rc);

        WmvCb cb;
        memset(&cb, 0, sizeof(cb));
        cb.iface.lpVtbl = &g_wcb_vtbl;
        cb.refs = 1;
        cb.reader_to_release = r;
        cb.opened_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        cb.wait_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        cb.mode = mode;

        HRESULT hr = r->lpVtbl->Open(r, wav_path, &cb.iface, NULL);
#ifndef _WIN64
        if (hr == (HRESULT)0xC00D0026) {
            /* 32-bit FFmpeg not installed on this host */
            r->lpVtbl->Release(r);
            CloseHandle(cb.opened_ev);
            CloseHandle(cb.wait_ev);
            continue;
        }
#endif
        CHECK(hr == S_OK, "IWMReader::Open mode=%d hr=%#lx", mode, (unsigned long)hr);
        if (hr == S_OK) {
            /* Now let the delivery thread release the AsyncReader and exit/terminate while holding the last AsyncState ref */
            SetEvent(cb.wait_ev);
            CHECK(WaitForSingleObject(cb.opened_ev, 5000) == WAIT_OBJECT_0, "WMT_OPENED mode=%d", mode);
            DWORD tid = cb.deliv_tid;
            HANDLE hDeliv = tid ? OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, tid) : NULL;
            if (mode == 1 && hDeliv) {
                Sleep(15);
                TerminateThread(hDeliv, 1);
            }
            if (hDeliv) {
                CHECK(WaitForSingleObject(hDeliv, 5000) == WAIT_OBJECT_0, "delivery thread exit mode=%d", mode);
                CloseHandle(hDeliv);
            }
            /* Drain retired AsyncState: trigger another WMCreateReader + park so tt_retire_obj_drain runs */
            for (int tries = 0; tries < 50 && InterlockedCompareExchange(&cb.refs, 0, 0) > 1; tries++) {
                L_IWMReader *tmp = NULL;
                if (fnCreate(NULL, 0, &tmp) == S_OK && tmp) tmp->lpVtbl->Release(tmp);
                Sleep(10);
            }
            CHECK(InterlockedCompareExchange(&cb.refs, 0, 0) == 1,
                  "AsyncState::thread_end_host 1->0 leaked AsyncState (cb.refs=%ld, want 1) mode=%d",
                  (long)cb.refs, mode);
        } else {
            r->lpVtbl->Release(r);
        }
        CloseHandle(cb.opened_ev);
        CloseHandle(cb.wait_ev);
    }

    DeleteFileW(wav_path);
}

/* =========================================================================
 * 6. webservices_channel: service_host_accept_thread at_end=true & host_stop_all
 * ========================================================================= */
typedef struct { ULONG length; WCHAR *chars; } WS_STR_T;
typedef struct { WS_STR_T url; void *headers; void *extensions; void *identity; } WS_EP_ADDR_T;
typedef struct { const void *properties; ULONG propertyCount; } WS_CH_PROPS_T;
typedef struct {
    WS_EP_ADDR_T address;
    int channelBinding;
    int channelType;
    const void *securityDescription;
    const void *contract;
    HRESULT (WINAPI *authorizationCallback)(const void *opCtx, BOOL *authorized, void *err);
    const void *properties;
    ULONG propertyCount;
    WS_CH_PROPS_T channelProperties;
} WS_SVC_EP_T;

typedef HRESULT (WINAPI *pfn_WsCreateServiceHost_t)(const void **, USHORT, const void *, ULONG, void **, void *);
typedef HRESULT (WINAPI *pfn_WsOpenServiceHost_t)(void *, const void *, void *);
typedef HRESULT (WINAPI *pfn_WsCloseServiceHost_t)(void *, const void *, void *);
typedef void (WINAPI *pfn_WsFreeServiceHost_t)(void *);

static USHORT pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    USHORT port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        int len = sizeof(sa);
        if (getsockname(s, (struct sockaddr *)&sa, &len) == 0)
            port = ntohs(sa.sin_port);
    }
    closesocket(s);
    return port;
}

static void send_tiny_http_post(USHORT port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        const char *body =
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><Ping/></s:Body></s:Envelope>";
        char req[512];
        int n = snprintf(req, sizeof(req),
            "POST /svc HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Type: application/soap+xml; charset=utf-8\r\n"
            "Content-Length: %u\r\n"
            "Connection: close\r\n\r\n%s",
            (unsigned)strlen(body), body);
        send(s, req, n, 0);
        char buf[256];
        recv(s, buf, sizeof(buf), 0);
    }
    closesocket(s);
}

static HANDLE g_ws_cb_entered = NULL;
static HANDLE g_ws_cb_release = NULL;
static volatile DWORD g_ws_accept_tid = 0;
static volatile LONG g_ws_cb_mode = 0;
static volatile LONG g_ws_cb_done = 0;
static void *g_ws_host_self = NULL;
static pfn_WsCloseServiceHost_t g_ws_close_fn = NULL;
static void *g_ws_orig_fiber = NULL;
static volatile HRESULT g_ws_fiber_close_hr = E_FAIL;

static VOID WINAPI ws_sibling_fiber_proc(LPVOID lpParam)
{
    (void)lpParam;
    /* Running on sibling fiber F2 on the accept thread (tt_pin_count(e) == 0, pthread_equal == true):
     * host_stop_all MUST detach instead of calling pthread_join(pthread_self()) -> EDEADLK. */
    if (g_ws_close_fn && g_ws_host_self)
        g_ws_fiber_close_hr = g_ws_close_fn(g_ws_host_self, NULL, NULL);
    SwitchToFiber(g_ws_orig_fiber);
}

static HRESULT WINAPI ws_auth_cb(const void *opCtx, BOOL *authorized, void *err)
{
    (void)opCtx; (void)err;
    g_ws_accept_tid = GetCurrentThreadId();
    SetEvent(g_ws_cb_entered);
    LONG mode = g_ws_cb_mode;
    if (mode == 0 || mode == 1) {
        /* Wait for TerminateThread from main thread -> triggers at_end=true accept_undo + host_undo */
        for (;;) Sleep(1000);
    } else if (mode == 2) {
        /* Same-fiber self-close: tt_pin_count(e) == 1 -> must detach without deadlock */
        if (g_ws_close_fn && g_ws_host_self)
            g_ws_close_fn(g_ws_host_self, NULL, NULL);
        InterlockedExchange(&g_ws_cb_done, 1);
        *authorized = FALSE;
        return S_OK;
    } else if (mode == 4) {
        /* Same-thread cross-fiber close: convert to F1, switch to sibling F2 (tt_pin_count == 0), call WsCloseServiceHost */
        g_ws_fiber_close_hr = E_FAIL;
        g_ws_orig_fiber = ConvertThreadToFiber(NULL);
        if (g_ws_orig_fiber) {
            void *f2 = CreateFiber(0, ws_sibling_fiber_proc, NULL);
            if (f2) {
                SwitchToFiber(f2);
                DeleteFiber(f2);
            }
            ConvertFiberToThread();
            g_ws_orig_fiber = NULL;
        }
        InterlockedExchange(&g_ws_cb_done, 1);
        *authorized = FALSE;
        return S_OK;
    } else {
        /* Off-thread WsCloseServiceHost must pthread_join and wait until callback finishes */
        WaitForSingleObject(g_ws_cb_release, 3000);
        Sleep(40);
        InterlockedExchange(&g_ws_cb_done, 1);
        *authorized = FALSE;
        return S_OK;
    }
}

typedef struct { USHORT port; } ClientArg;
static DWORD WINAPI ws_client_thread(void *p)
{
    ClientArg *a = (ClientArg *)p;
    send_tiny_http_post(a->port);
    return 0;
}

static void test_webservices_host_retire(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "load webservices");
    if (!hws) return;
    pfn_WsCreateServiceHost_t fnCreate = (pfn_WsCreateServiceHost_t)(void *)GetProcAddress(hws, "WsCreateServiceHost");
    pfn_WsOpenServiceHost_t fnOpen = (pfn_WsOpenServiceHost_t)(void *)GetProcAddress(hws, "WsOpenServiceHost");
    pfn_WsCloseServiceHost_t fnClose = (pfn_WsCloseServiceHost_t)(void *)GetProcAddress(hws, "WsCloseServiceHost");
    pfn_WsFreeServiceHost_t fnFree = (pfn_WsFreeServiceHost_t)(void *)GetProcAddress(hws, "WsFreeServiceHost");
    CHECK(fnCreate && fnOpen && fnClose && fnFree, "webservices host exports");
    if (!fnCreate || !fnOpen || !fnClose || !fnFree) return;
    g_ws_close_fn = fnClose;

    /* Modes: 0=TerminateThread+Close+Free, 1=TerminateThread+Free, 2=same-fiber self-close,
     * 3=off-thread join, 4=same-thread cross-fiber close (sibling fiber F2) */
    for (int mode = 0; mode < 5; mode++) {
        USHORT port = pick_free_port();
        CHECK(port != 0, "pick_free_port mode=%d", mode);
        if (!port) continue;

        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/svc", (unsigned)port);
        WS_SVC_EP_T ep;
        memset(&ep, 0, sizeof(ep));
        ep.address.url.length = (ULONG)ulen;
        ep.address.url.chars = url;
        ep.channelBinding = 0;   /* WS_HTTP_CHANNEL_BINDING */
        ep.channelType = 0x10;   /* WS_CHANNEL_TYPE_REPLY */
        ep.authorizationCallback = ws_auth_cb;

        const void *eplist[1] = { &ep };
        void *host = NULL;
        g_ws_cb_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_ws_cb_release = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_ws_accept_tid = 0;
        g_ws_cb_mode = mode;
        g_ws_cb_done = 0;

        CHECK(fnCreate(eplist, 1, NULL, 0, &host, NULL) == S_OK && host != NULL, "WsCreateServiceHost mode=%d", mode);
        g_ws_host_self = host;
        CHECK(fnOpen(host, NULL, NULL) == S_OK, "WsOpenServiceHost mode=%d", mode);

        ClientArg ca = { port };
        HANDLE cth = CreateThread(NULL, 0, ws_client_thread, &ca, 0, NULL);
        CHECK(WaitForSingleObject(g_ws_cb_entered, 5000) == WAIT_OBJECT_0, "ws_auth_cb entered mode=%d", mode);

        if (mode == 0 || mode == 1) {
            DWORD tid = g_ws_accept_tid;
            HANDLE ath = tid ? OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, tid) : NULL;
            CHECK(ath != NULL, "OpenThread accept worker mode=%d", mode);
            if (ath) {
                CHECK(TerminateThread(ath, 1), "TerminateThread accept worker mode=%d", mode);
                CHECK(WaitForSingleObject(ath, 3000) == WAIT_OBJECT_0, "accept worker join mode=%d", mode);
                CloseHandle(ath);
            }
        } else if (mode == 3) {
            SetEvent(g_ws_cb_release);
        }

        if (mode == 0 || mode == 3) {
            CHECK(fnClose(host, NULL, NULL) == S_OK, "WsCloseServiceHost mode=%d", mode);
            if (mode == 3) {
                CHECK(InterlockedCompareExchange(&g_ws_cb_done, 0, 0) == 1,
                      "WsCloseServiceHost returned before accept callback finished!");
            }
        } else if (mode == 2 || mode == 4) {
            /* Give self-closing / cross-fiber callback a moment to return, then free host */
            for (int t = 0; t < 100 && !InterlockedCompareExchange(&g_ws_cb_done, 0, 0); t++) Sleep(10);
            CHECK(InterlockedCompareExchange(&g_ws_cb_done, 0, 0) == 1, "self/cross-fiber close callback finished mode=%d", mode);
            if (mode == 4) CHECK(g_ws_fiber_close_hr == S_OK, "cross-fiber WsCloseServiceHost hr=%#lx", (unsigned long)g_ws_fiber_close_hr);
        }
        /* mode == 1 skips WsCloseServiceHost and goes straight to WsFreeServiceHost */
        fnFree(host);
        g_ws_host_self = NULL;

        if (cth) {
            WaitForSingleObject(cth, 3000);
            CloseHandle(cth);
        }
        CloseHandle(g_ws_cb_entered);
        CloseHandle(g_ws_cb_release);
    }

    WSACleanup();
}

/* =========================================================================
 * 7. Remaining updated DLLs smoke/drain coverage:
 *    com_runtime, combase_internal_ext, msvfw32, mf_ext, mmdevapi, shell32, winmm, wldap32
 * ========================================================================= */
static void test_remaining_subsystems_smoke(void)
{
    /* com_runtime + combase_internal_ext */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    HMODULE hole = GetModuleHandleA("ole32.dll");
    if (hole) {
        void (WINAPI *fnFreeUnused)(DWORD, DWORD) = (void (WINAPI *)(DWORD, DWORD))(void *)GetProcAddress(hole, "CoFreeUnusedLibrariesEx");
        if (fnFreeUnused) fnFreeUnused(0, 0);
        HRESULT (WINAPI *fnGetRot)(DWORD, void **) = (HRESULT (WINAPI *)(DWORD, void **))(void *)GetProcAddress(hole, "GetRunningObjectTable");
        IUnknown *rot = NULL;
        if (fnGetRot && SUCCEEDED(fnGetRot(0, (void **)&rot)) && rot) rot->lpVtbl->Release(rot);
    }
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        HRESULT (WINAPI *fnStdM)(IUnknown *, DWORD, IUnknown **) =
            (HRESULT (WINAPI *)(IUnknown *, DWORD, IUnknown **))(void *)GetProcAddress(hcb, "CoGetStdMarshalEx");
        if (fnStdM) {
            IUnknown *ftm = NULL;
            if (SUCCEEDED(CoCreateFreeThreadedMarshaler(NULL, &ftm)) && ftm) {
                IUnknown *sm = NULL;
                if (SUCCEEDED(fnStdM(ftm, 1, &sm)) && sm) sm->lpVtbl->Release(sm);
                ftm->lpVtbl->Release(ftm);
            }
        }
    }
    CoUninitialize();

    /* msvfw32: ICOpen/ICClose + DrawDibOpen/DrawDibClose */
    HMODULE hvfw = LoadLibraryA("msvfw32.dll");
    if (hvfw) {
        HANDLE (WINAPI *fnICOpen)(DWORD, DWORD, UINT) = (HANDLE (WINAPI *)(DWORD, DWORD, UINT))(void *)GetProcAddress(hvfw, "ICOpen");
        LRESULT (WINAPI *fnICClose)(HANDLE) = (LRESULT (WINAPI *)(HANDLE))(void *)GetProcAddress(hvfw, "ICClose");
        HANDLE (WINAPI *fnDDOpen)(void) = (HANDLE (WINAPI *)(void))(void *)GetProcAddress(hvfw, "DrawDibOpen");
        BOOL (WINAPI *fnDDClose)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(hvfw, "DrawDibClose");
        if (fnICOpen && fnICClose) {
            HANDLE hic = fnICOpen(0x63646976u /* 'vidc' */, 0x20424944u /* 'DIB ' */, 2 /* ICMODE_DECOMPRESS */);
            if (hic) fnICClose(hic);
        }
        if (fnDDOpen && fnDDClose) {
            HANDLE hdd = fnDDOpen();
            CHECK(hdd != NULL, "DrawDibOpen");
            if (hdd) CHECK(fnDDClose(hdd), "DrawDibClose");
        }
    }

    /* mf_ext */
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        HRESULT (WINAPI *fnSAR)(IUnknown **) = (HRESULT (WINAPI *)(IUnknown **))(void *)GetProcAddress(hmf, "MFCreateAudioRendererActivate");
        if (fnSAR) {
            IUnknown *act = NULL;
            if (SUCCEEDED(fnSAR(&act)) && act) act->lpVtbl->Release(act);
        }
    }

    /* mmdevapi + winmm_driver */
    HMODULE hmm = LoadLibraryA("winmm.dll");
    if (hmm) {
        UINT (WINAPI *fnMidiDevs)(void) = (UINT (WINAPI *)(void))(void *)GetProcAddress(hmm, "midiOutGetNumDevs");
        if (fnMidiDevs) (void)fnMidiDevs();
        HANDLE (WINAPI *fnOpenDrv)(const WCHAR *, const WCHAR *, LPARAM) =
            (HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, LPARAM))(void *)GetProcAddress(hmm, "OpenDriver");
        if (fnOpenDrv) (void)fnOpenDrv(L"nonexistent_drv_1440.dll", NULL, 0);
    }

    /* shell32_ui */
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (hsh) {
        HANDLE (WINAPI *fnCreatePsxa)(HKEY, const WCHAR *, UINT) =
            (HANDLE (WINAPI *)(HKEY, const WCHAR *, UINT))(void *)GetProcAddress(hsh, "SHCreatePropSheetExtArray");
        void (WINAPI *fnDestroyPsxa)(HANDLE) =
            (void (WINAPI *)(HANDLE))(void *)GetProcAddress(hsh, "SHDestroyPropSheetExtArray");
        if (fnCreatePsxa && fnDestroyPsxa) {
            HANDLE h = fnCreatePsxa(HKEY_CLASSES_ROOT, L"NonExistentSubKey1440", 4);
            if (h) fnDestroyPsxa(h);
        }
    }

    /* wldap32 (LDAPAPI = __cdecl on i386) */
    HMODULE hld = LoadLibraryA("wldap32.dll");
    if (hld) {
        void *(__cdecl *fnInitW)(WCHAR *, ULONG) = (void *(__cdecl *)(WCHAR *, ULONG))(void *)GetProcAddress(hld, "ldap_initW");
        ULONG (__cdecl *fnUnbind)(void *) = (ULONG (__cdecl *)(void *))(void *)GetProcAddress(hld, "ldap_unbind");
        if (fnInitW && fnUnbind) {
            void *ld = fnInitW(L"127.0.0.1", 389);
            CHECK(ld != NULL, "ldap_initW");
            if (ld) fnUnbind(ld);
        }
    }
}

int main(void)
{
    test_crypt32_lru_retire();
    test_comctl32_retire();
    test_winscard_retire();
    test_iphlpapi_retire();
    test_wmvcore_async_state_retire();
    test_webservices_host_retire();
    test_remaining_subsystems_smoke();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_P3_RETIRE_TAIL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_RETIRE_TAIL_1440 OK\n");
    return 0;
}
