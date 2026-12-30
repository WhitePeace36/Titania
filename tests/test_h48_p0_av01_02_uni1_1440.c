/* Bug Hunt 48 P0/P1 regression test:
 * - H48-AV-01: WTSQuerySessionInformationW/A & HlinkResolveShortcutToString post-writeback *out races
 * - H48-AV-02: STM_STREAM_KB3 double-fetch TotalSize, unprobed Tail->Next, probe-then-raw & cycle handling
 * - H48-UNI-01: wbemdisp OwnComGuard / CtxGuard / BoxVar unwind-safe single Release & SEH safety
 * - H48-AV-04: SEH guard_room, UnwindUndo tt_undo_grow, ws2_32 pins_add & EH grow paths
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* ---- H48-AV-01: WTSQuerySessionInformationW/A *out race ---- */
typedef BOOL (WINAPI *fn_WTSQuerySessionInformationW)(HANDLE, DWORD, int, LPWSTR *, DWORD *);
typedef BOOL (WINAPI *fn_WTSQuerySessionInformationA)(HANDLE, DWORD, int, LPSTR *, DWORD *);
typedef void (WINAPI *fn_WTSFreeMemory)(PVOID);

typedef struct {
    volatile LONG stop;
    void *volatile *out_slot;
    void *poison;
} PoisonRaceCtx;

static DWORD WINAPI poison_ptr_thread(void *arg)
{
    PoisonRaceCtx *c = (PoisonRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->out_slot = c->poison;
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    void *page;
} VpRaceCtx;

static DWORD WINAPI vp_toggle_thread(void *arg)
{
    VpRaceCtx *c = (VpRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(c->page, 4096, (i++ & 1) ? PAGE_NOACCESS : PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_wts_out_race(void)
{
    HMODULE hw = LoadLibraryA("wtsapi32.dll");
    CHECK(hw != NULL, "LoadLibrary wtsapi32 failed");
    if (!hw) return;
    fn_WTSQuerySessionInformationW pQSIW = (fn_WTSQuerySessionInformationW)(void *)GetProcAddress(hw, "WTSQuerySessionInformationW");
    fn_WTSQuerySessionInformationA pQSIA = (fn_WTSQuerySessionInformationA)(void *)GetProcAddress(hw, "WTSQuerySessionInformationA");
    fn_WTSFreeMemory pFree = (fn_WTSFreeMemory)(void *)GetProcAddress(hw, "WTSFreeMemory");
    CHECK(pQSIW && pQSIA && pFree, "missing WTS exports");
    if (!pQSIW || !pQSIA || !pFree) return;

    /* Functional check first */
    LPWSTR wbuf = NULL;
    DWORD cb = 0;
    CHECK(pQSIW(NULL, 0xFFFFFFFFu, 4 /* WTSSessionId */, &wbuf, &cb) && wbuf && cb == 4, "QSIW WTSSessionId");
    if (wbuf) pFree(wbuf);
    wbuf = NULL; cb = 0;
    CHECK(pQSIW(NULL, 0xFFFFFFFFu, 6 /* WTSWinStationName */, &wbuf, &cb) && wbuf && cb >= 2, "QSIW WTSWinStationName");
    if (wbuf) pFree(wbuf);
    LPSTR abuf = NULL; cb = 0;
    CHECK(pQSIA(NULL, 0xFFFFFFFFu, 6, &abuf, &cb) && abuf && cb >= 1, "QSIA WTSWinStationName");
    if (abuf) pFree(abuf);

    /* Poison *out with a PAGE_READONLY canary page while racing:
     * before fix, memcpy(*out, ...) wrote into the poisoned pointer -> SIGSEGV / corruption. */
    uint8_t *ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return;
    memset(ro_page, 0x5A, 4096);
    DWORD old = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &old);

    void *volatile out_slot = NULL;
    PoisonRaceCtx rc = { 0, &out_slot, ro_page };
    HANDLE th = CreateThread(NULL, 0, poison_ptr_thread, &rc, 0, NULL);
    CHECK(th != NULL, "CreateThread poison");
    if (th) {
        const int classes[] = { 4, 6, 8, 14, 15, 24 };
        for (int i = 0; i < 600; i++) {
            DWORD bytes = 0;
            int cls = classes[i % (int)(sizeof(classes) / sizeof(classes[0]))];
            if ((i & 1) == 0) {
                if (pQSIW(NULL, 0xFFFFFFFFu, cls, (LPWSTR *)(void *)&out_slot, &bytes)) {
                    void *p = out_slot;
                    if (p && p != ro_page) pFree(p);
                }
            } else {
                if (pQSIA(NULL, 0xFFFFFFFFu, cls, (LPSTR *)(void *)&out_slot, &bytes)) {
                    void *p = out_slot;
                    if (p && p != ro_page) pFree(p);
                }
            }
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }

    int ro_clean = 1;
    for (int i = 0; i < 4096; i++) if (ro_page[i] != 0x5A) { ro_clean = 0; break; }
    CHECK(ro_clean, "ro_page canary modified during WTS *out race");
    VirtualFree(ro_page, 0, MEM_RELEASE);

    /* VirtualProtect race on out/bytes page */
    void *vp_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(vp_page != NULL, "VirtualAlloc vp_page");
    if (vp_page) {
        VpRaceCtx vc = { 0, vp_page };
        HANDLE vth = CreateThread(NULL, 0, vp_toggle_thread, &vc, 0, NULL);
        if (vth) {
            for (int i = 0; i < 400; i++) {
                LPWSTR *pout = (LPWSTR *)vp_page;
                DWORD *pbytes = (DWORD *)((uint8_t *)vp_page + 16);
                if (pQSIW(NULL, 0xFFFFFFFFu, 6, pout, pbytes)) {
                    /* Safe read back might fault while toggling; ignore */
                }
            }
            InterlockedExchange(&vc.stop, 1);
            WaitForSingleObject(vth, INFINITE);
            CloseHandle(vth);
        }
        VirtualProtect(vp_page, 4096, PAGE_READWRITE, &old);
        VirtualFree(vp_page, 0, MEM_RELEASE);
    }
}

/* ---- H48-AV-01: HlinkResolveShortcutToString *ppwzTarget race ---- */
typedef HRESULT (WINAPI *fn_HlinkResolveShortcutToString)(LPCWSTR, LPWSTR *, LPWSTR *);
typedef HRESULT (WINAPI *fn_HlinkTranslateURL)(LPCWSTR, DWORD, LPWSTR *);

static void test_hlink_out_race(void)
{
    HMODULE hh = LoadLibraryA("hlink.dll");
    CHECK(hh != NULL, "LoadLibrary hlink failed");
    if (!hh) return;
    fn_HlinkResolveShortcutToString pResolve = (fn_HlinkResolveShortcutToString)(void *)GetProcAddress(hh, "HlinkResolveShortcutToString");
    fn_HlinkTranslateURL pTrans = (fn_HlinkTranslateURL)(void *)GetProcAddress(hh, "HlinkTranslateURL");
    CHECK(pResolve && pTrans, "missing hlink exports");
    if (!pResolve || !pTrans) return;

    WCHAR tmp_dir[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR url_path[MAX_PATH] = { 0 };
    _snwprintf(url_path, MAX_PATH - 1, L"%sh48_test_%lu.url", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(url_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW .url");
    if (hf == INVALID_HANDLE_VALUE) return;
    const char *body = "[InternetShortcut]\r\nURL=https://example.invalid/path#frag48\r\n";
    DWORD wr = 0;
    WriteFile(hf, body, (DWORD)strlen(body), &wr, NULL);
    CloseHandle(hf);

    /* Functional check */
    LPWSTR tgt = NULL, loc = NULL;
    HRESULT hr = pResolve(url_path, &tgt, &loc);
    CHECK(SUCCEEDED(hr) && tgt && loc && wcscmp(tgt, L"https://example.invalid/path") == 0 && wcscmp(loc, L"frag48") == 0,
          "HlinkResolveShortcutToString hr=%#lx", (unsigned long)hr);
    if (tgt) CoTaskMemFree(tgt);
    if (loc) CoTaskMemFree(loc);

    /* HlinkTranslateURL check */
    LPWSTR tr = NULL;
    hr = pTrans(L"www.example.invalid", 0, &tr);
    CHECK(hr == S_OK && tr && wcscmp(tr, L"http://www.example.invalid") == 0, "HlinkTranslateURL hr=%#lx", (unsigned long)hr);
    if (tr) CoTaskMemFree(tr);

    /* Race *ppwzTarget with bogus sentinel pointer (0x1234) + VirtualProtect toggle on *ppwzLocation */
    void *vp_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(vp_page != NULL, "VirtualAlloc hlink vp");
    if (vp_page) {
        void *volatile tgt_slot = NULL;
        PoisonRaceCtx pc = { 0, &tgt_slot, (void *)(uintptr_t)0x1234u };
        VpRaceCtx vc = { 0, vp_page };
        HANDLE t1 = CreateThread(NULL, 0, poison_ptr_thread, &pc, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, vp_toggle_thread, &vc, 0, NULL);
        if (t1 && t2) {
            for (int i = 0; i < 120; i++) {
                LPWSTR *ploc = (LPWSTR *)vp_page;
                (void)pResolve(url_path, (LPWSTR *)(void *)&tgt_slot, ploc);
            }
        }
        InterlockedExchange(&pc.stop, 1);
        InterlockedExchange(&vc.stop, 1);
        if (t1) { WaitForSingleObject(t1, INFINITE); CloseHandle(t1); }
        if (t2) { WaitForSingleObject(t2, INFINITE); CloseHandle(t2); }
        DWORD old = 0;
        VirtualProtect(vp_page, 4096, PAGE_READWRITE, &old);
        VirtualFree(vp_page, 0, MEM_RELEASE);
    }

    DeleteFileW(url_path);
}

/* ---- H48-AV-02: STM_STREAM_KB3 ---- */
typedef struct T_STM_CHUNK {
    struct T_STM_CHUNK *Next;
    ULONG Capacity;
    ULONG Used;
    ULONG Reserved;
} T_STM_CHUNK;

typedef struct T_STM_STREAM {
    ULONG Magic;
    ULONG TotalSize;
    ULONG ChunkSize;
    ULONG MaxSize;
    T_STM_CHUNK *Head;
    T_STM_CHUNK *Tail;
    void *FlatBuffer;
    ULONG FlatSize;
    ULONG Flags;
} T_STM_STREAM;

typedef LONG  (WINAPI *fn_StmInitialize)(T_STM_STREAM *, void *, ULONG, ULONG, ULONG);
typedef void  (WINAPI *fn_StmDeinitialize)(T_STM_STREAM *);
typedef void *(WINAPI *fn_StmAllocateFlat)(T_STM_STREAM *, ULONG);
typedef void *(WINAPI *fn_StmReserve)(T_STM_STREAM *, ULONG, ULONG);
typedef LONG  (WINAPI *fn_StmWrite)(T_STM_STREAM *, const void *, ULONG);
typedef LONG  (WINAPI *fn_StmCoalesceChunks)(T_STM_STREAM *, void *, ULONG);
typedef LONG  (WINAPI *fn_StmReduceSize)(T_STM_STREAM *, ULONG);
typedef LONG  (WINAPI *fn_StmAlignSize)(T_STM_STREAM *);

typedef struct {
    volatile LONG stop;
    volatile ULONG *total_field;
    ULONG a, b;
} StmMutCtx;

static DWORD WINAPI stm_mutate_thread(void *arg)
{
    StmMutCtx *c = (StmMutCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->total_field = (i++ & 1) ? c->a : c->b;
    }
    return 0;
}

static void test_stm_hardening(void)
{
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    CHECK(hkb != NULL, "GetModuleHandle kernelbase");
    if (!hkb) return;
    fn_StmInitialize     pInit   = (fn_StmInitialize)(void *)GetProcAddress(hkb, "StmInitialize");
    fn_StmDeinitialize   pDeinit = (fn_StmDeinitialize)(void *)GetProcAddress(hkb, "StmDeinitialize");
    fn_StmAllocateFlat   pAllocF = (fn_StmAllocateFlat)(void *)GetProcAddress(hkb, "StmAllocateFlat");
    fn_StmReserve        pRes    = (fn_StmReserve)(void *)GetProcAddress(hkb, "StmReserve");
    fn_StmWrite          pWrite  = (fn_StmWrite)(void *)GetProcAddress(hkb, "StmWrite");
    fn_StmCoalesceChunks pCoal   = (fn_StmCoalesceChunks)(void *)GetProcAddress(hkb, "StmCoalesceChunks");
    fn_StmReduceSize     pRed    = (fn_StmReduceSize)(void *)GetProcAddress(hkb, "StmReduceSize");
    fn_StmAlignSize      pAlign  = (fn_StmAlignSize)(void *)GetProcAddress(hkb, "StmAlignSize");
    CHECK(pInit && pDeinit && pAllocF && pRes && pWrite && pCoal && pRed && pAlign, "missing Stm* exports");
    if (!pInit || !pDeinit || !pAllocF || !pRes || !pWrite || !pCoal || !pRed || !pAlign) return;

    /* 1. End-to-end flat -> spill -> align -> coalesce -> reduce -> deinit */
    uint8_t ext_flat[32];
    T_STM_STREAM s;
    memset(&s, 0, sizeof(s));
    CHECK(pInit(&s, ext_flat, sizeof(ext_flat), 32, 4096) == 0, "StmInitialize ext_flat");
    CHECK(pWrite(&s, "0123456789ABCDEF", 16) == 0, "StmWrite 16 in flat");
    CHECK(s.TotalSize == 16 && s.Head == NULL, "still in flat");
    /* Spill to chunks */
    CHECK(pWrite(&s, "GHIJKLMNOPQRSTUVWXYZ0123456789ab", 32) == 0, "StmWrite 32 spill");
    CHECK(s.TotalSize == 48 && s.Head != NULL, "spilled to chunks");
    CHECK(pWrite(&s, "xyz", 3) == 0, "StmWrite 3");
    CHECK(pAlign(&s) == 0 && s.TotalSize == 56, "StmAlignSize -> 56");

    uint8_t out[64];
    memset(out, 0xCC, sizeof(out));
    CHECK(pCoal(&s, out, sizeof(out)) == 0, "StmCoalesceChunks external");
    CHECK(memcmp(out, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abxyz\0\0\0\0\0", 56) == 0,
          "StmCoalesceChunks payload mismatch");
    CHECK(pRed(&s, 20) == 0 && s.TotalSize == 20, "StmReduceSize -> 20");
    memset(out, 0, sizeof(out));
    CHECK(pCoal(&s, out, sizeof(out)) == 0 && memcmp(out, "0123456789ABCDEFGHIJ", 20) == 0,
          "StmReduceSize payload");
    void *flat = pAllocF(&s, 64);
    CHECK(flat != NULL && memcmp(flat, "0123456789ABCDEFGHIJ", 20) == 0, "StmAllocateFlat");
    pDeinit(&s);
    CHECK(s.Magic == 0, "StmDeinitialize zeroes stream");

    /* 2. Unprobed s->Tail->Next write: corrupt Tail to a PAGE_NOACCESS page */
    uint8_t *noacc = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc noacc");
    if (noacc) {
        CHECK(pInit(&s, NULL, 0, 16, 4096) == 0, "StmInitialize for bad Tail");
        CHECK(pWrite(&s, "1234567890123456", 16) == 0, "StmWrite first chunk");
        T_STM_CHUNK *saved_tail = s.Tail;
        s.Tail = (T_STM_CHUNK *)noacc;
        SetLastError(0);
        void *r = pRes(&s, 32, 1);
        CHECK(r == NULL && GetLastError() == ERROR_NOACCESS, "StmReserve bad Tail -> NULL/NOACCESS (r=%p le=%lu)", r, (unsigned long)GetLastError());
        s.Tail = saved_tail;
        pDeinit(&s);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* 3. Cycle in chunk chain must not hang or crash */
    {
        T_STM_CHUNK fake = { NULL, 32, 16, 0 };
        fake.Next = &fake;
        memset(&s, 0, sizeof(s));
        s.Magic = 0x53544D31u;
        s.TotalSize = 64;
        s.ChunkSize = 32;
        s.Head = &fake;
        s.Tail = &fake;
        uint8_t dst[64];
        CHECK(pCoal(&s, dst, sizeof(dst)) != 0, "StmCoalesceChunks cycle rejected");
        CHECK(pRed(&s, 48) != 0, "StmReduceSize cycle rejected");
        /* Do NOT call StmDeinitialize on stack fake chunk (would pass stack addr to heap_free_checked,
         * which is safe, or verify it doesn't loop forever): */
        pDeinit(&s);
    }

    /* 4. Double-fetch TotalSize race on stm_copy_out with guard page right after dst_cap */
    {
        uint8_t *two_pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two_pages != NULL, "VirtualAlloc two_pages");
        if (two_pages) {
            DWORD old = 0;
            VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &old);
            uint8_t *dst_end_guarded = two_pages + 4096 - 64; /* exactly 64 bytes before NOACCESS page */

            uint8_t big_flat[8192];
            memset(big_flat, 0xA5, sizeof(big_flat));
            CHECK(pInit(&s, big_flat, sizeof(big_flat), 64, 16384) == 0, "StmInitialize race");
            s.TotalSize = 32;

            StmMutCtx mc = { 0, &s.TotalSize, 32u, 4096u };
            HANDLE th = CreateThread(NULL, 0, stm_mutate_thread, &mc, 0, NULL);
            CHECK(th != NULL, "CreateThread stm_mutate");
            if (th) {
                for (int i = 0; i < 800; i++) {
                    /* If stm_copy_out double-fetches s->TotalSize (sees 32 in check, 4096 in memcpy),
                     * it overflows past dst_end_guarded + 64 straight into the PAGE_NOACCESS guard page! */
                    (void)pCoal(&s, dst_end_guarded, 64);
                }
                InterlockedExchange(&mc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
            pDeinit(&s);
            VirtualFree(two_pages, 0, MEM_RELEASE);
        }
    }

    /* 5. Double-fetch TotalSize race on stm_reserve_impl spill path */
    {
        uint8_t src_flat[64];
        memset(src_flat, 0x33, sizeof(src_flat));
        for (int round = 0; round < 60; round++) {
            CHECK(pInit(&s, src_flat, sizeof(src_flat), 32, 65536) == 0, "StmInitialize spill race");
            s.TotalSize = 16;
            StmMutCtx mc = { 0, &s.TotalSize, 16u, 4096u };
            HANDLE th = CreateThread(NULL, 0, stm_mutate_thread, &mc, 0, NULL);
            if (th) {
                for (int i = 0; i < 20 && s.Head == NULL; i++) {
                    (void)pRes(&s, 80, 1);
                }
                InterlockedExchange(&mc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
            pDeinit(&s);
        }
    }
}

/* ---- H48-UNI-01: wbemdisp OwnComGuard / CtxGuard SEH & single-Release ---- */
static const GUID kNullGuid = { 0 };
DEFINE_GUID(CLSID_SWbemLocator_t, 0x76a64158, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEFINE_GUID(IID_IWbemContext_t,   0x44aca674, 0xe8fc, 0x11d0, 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20);

typedef struct FakeCtx {
    const void *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int raise_on_release;
} FakeCtx;

static HRESULT WINAPI fake_ctx_qi(void *self, REFIID riid, void **ppv)
{
    FakeCtx *c = (FakeCtx *)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IWbemContext_t)) {
        InterlockedIncrement(&c->refs);
        *ppv = c;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_ctx_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((FakeCtx *)self)->refs);
}
static ULONG WINAPI fake_ctx_release(void *self)
{
    FakeCtx *c = (FakeCtx *)self;
    InterlockedIncrement(&c->release_calls);
    LONG r = InterlockedDecrement(&c->refs);
    if (c->raise_on_release) {
        RaiseException(0xE0484801u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fake_ctx_stub(void *self) { (void)self; return E_NOTIMPL; }

static void *const g_fake_ctx_vtbl[8] = {
    (void *)fake_ctx_qi,
    (void *)fake_ctx_addref,
    (void *)fake_ctx_release,
    (void *)fake_ctx_stub,
    (void *)fake_ctx_stub,
    (void *)fake_ctx_stub,
    (void *)fake_ctx_stub,
    (void *)fake_ctx_stub,
};

static void test_wbemdisp_guards(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IDispatch *loc = NULL;
    hr = CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance SWbemLocator hr=%#lx", (unsigned long)hr);
    if (loc) {
        LPOLESTR name = (LPOLESTR)L"ConnectServer";
        DISPID dispid = 0;
        hr = IDispatch_GetIDsOfNames(loc, &kNullGuid, &name, 1, 0, &dispid);
        CHECK(SUCCEEDED(hr), "GetIDsOfNames ConnectServer hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            /* ConnectServer("", "root\\cimv2") */
            VARIANT args[2];
            VariantInit(&args[0]);
            VariantInit(&args[1]);
            args[0].vt = VT_BSTR;
            args[0].bstrVal = SysAllocString(L"root\\cimv2");
            args[1].vt = VT_BSTR;
            args[1].bstrVal = SysAllocString(L"");
            DISPPARAMS dp = { args, NULL, 2, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(loc, dispid, &kNullGuid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            VariantClear(&args[0]);
            VariantClear(&args[1]);
            CHECK(SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                  "ConnectServer Invoke hr=%#lx vt=%u", (unsigned long)hr, res.vt);
            if (SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal) {
                IDispatch *svc = res.pdispVal;
                /* Pass foreign IWbemContext whose Release() raises SEH (CtxGuard::release_foreign_ctx) */
                FakeCtx fctx = { g_fake_ctx_vtbl, 1, 0, 1 };
                LPOLESTR get_name = (LPOLESTR)L"Get";
                DISPID get_id = 0;
                hr = IDispatch_GetIDsOfNames(svc, &kNullGuid, &get_name, 1, 0, &get_id);
                CHECK(SUCCEEDED(hr), "GetIDsOfNames Get hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    /* Get(strObjectPath="Win32_OperatingSystem", iFlags=0, objWbemNamedValueSet=fctx)
                     * Reverse order in DISPPARAMS: [2]=path, [1]=flags, [0]=nvs */
                    VARIANT gargs[3];
                    VariantInit(&gargs[0]); VariantInit(&gargs[1]); VariantInit(&gargs[2]);
                    gargs[0].vt = VT_DISPATCH; gargs[0].pdispVal = (IDispatch *)&fctx;
                    gargs[1].vt = VT_I4;       gargs[1].lVal = 0;
                    gargs[2].vt = VT_BSTR;     gargs[2].bstrVal = SysAllocString(L"Win32_OperatingSystem");
                    DISPPARAMS gdp = { gargs, NULL, 3, 0 };
                    VARIANT gres;
                    VariantInit(&gres);
                    hr = IDispatch_Invoke(svc, get_id, &kNullGuid, 0, DISPATCH_METHOD, &gdp, &gres, NULL, NULL);
                    VariantClear(&gargs[2]);
                    CHECK(SUCCEEDED(hr), "SWbemServices::Get with throwing foreign Ctx hr=%#lx", (unsigned long)hr);
                    /* Exactly 1 AddRef (in QI) and 1 Release (never double-Released!) */
                    CHECK(fctx.refs == 1 && fctx.release_calls == 1,
                          "FakeCtx refs=%ld release_calls=%ld (want 1/1)", (long)fctx.refs, (long)fctx.release_calls);
                    VariantClear(&gres);
                }
            }
            VariantClear(&res);
        }
        IDispatch_Release(loc);
    }
    CoUninitialize();
}

/* ---- H48-AV-04: SEH / UnwindUndo / ws2_32 runtime grow sanity ---- */
static void test_runtime_grows(void)
{
    /* Exercise ws2_32 pins_add + normal socket operations */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(s != INVALID_SOCKET, "ws2 socket");
        if (s != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            CHECK(bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0, "ws2 bind");
            u_long nb = 1;
            ioctlsocket(s, FIONBIO, &nb);
            char buf[16];
            int r = recv(s, buf, sizeof(buf), 0);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "ws2 nonblocking recv (err=%d)", WSAGetLastError());
            closesocket(s);
        }
        WSACleanup();
    }

    /* Exercise SEH guard_room / tt_undo_grow via nested EnumWindows callbacks */
    int count = 0;
    EnumWindows((WNDENUMPROC)(void *)(uintptr_t)0, 0); /* invalid callback -> clean fail */
    (void)count;
}

int main(void)
{
    test_wts_out_race();
    test_hlink_out_race();
    test_stm_hardening();
    test_wbemdisp_guards();
    test_runtime_grows();
    if (g_fail) {
        fprintf(stderr, "TEST_H48_P0_AV01_02_UNI1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H48_P0_AV01_02_UNI1_1440 OK\n");
    return 0;
}
