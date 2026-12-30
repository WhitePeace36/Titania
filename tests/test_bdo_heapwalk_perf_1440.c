#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- (a) HeapWalk + HeapLock + concurrent HEAP_NO_SERIALIZE, HeapSummary, _heapused, _heapset, Heap32, GlobalMemoryStatus ---- */
typedef struct {
    HANDLE heap;
    volatile LONG stop;
    volatile LONG iters;
} NoserCtx;

static DWORD WINAPI noser_worker(void *p) {
    NoserCtx *c = (NoserCtx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *a = HeapAlloc(c->heap, HEAP_NO_SERIALIZE, 48);
        if (a) {
            memset(a, 0x5A, 48);
            void *b = HeapReAlloc(c->heap, HEAP_NO_SERIALIZE, a, 96);
            HeapFree(c->heap, HEAP_NO_SERIALIZE, b ? b : a);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

typedef struct {
    DWORD cb;
    SIZE_T cbAllocated;
    SIZE_T cbCommitted;
    SIZE_T cbReserved;
    SIZE_T cbMaxReserve;
} HEAP_SUMMARY_T;

static void test_heap_walk_and_siblings(void) {
    /* 1. Private heap with 10,500 LFH + normal blocks walked under HeapLock (XH_OWNED fast path) */
    HANDLE h = HeapCreate(0, 0, 0);
    CHK(h != NULL, "HeapCreate failed");
    ULONG lfh = 2;
    HeapSetInformation(h, HeapCompatibilityInformation, &lfh, sizeof(lfh));

    const int N = 10500;
    void **ptrs = (void **)calloc(N, sizeof(void *));
    CHK(ptrs != NULL, "calloc ptrs");
    for (int i = 0; i < N; i++) {
        size_t sz = (i % 500 == 0) ? 20000 : (size_t)(16 + (i % 128));
        ptrs[i] = HeapAlloc(h, 0, sz);
        CHK(ptrs[i] != NULL, "HeapAlloc %d", i);
    }
    /* Free every 3rd block to exercise mixed busy/free slots */
    for (int i = 0; i < N; i += 3) {
        CHK(HeapFree(h, 0, ptrs[i]), "HeapFree %d", i);
        ptrs[i] = NULL;
    }

    /* Fast path walk (g_heap_noser_active == 0 -> XH_OWNED) */
    CHK(HeapLock(h), "HeapLock(h)");
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    int busy1 = 0, regions1 = 0;
    while (HeapWalk(h, &e)) {
        if (e.wFlags & PROCESS_HEAP_REGION) regions1++;
        else if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) busy1++;
    }
    CHK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk1 err=%lu", GetLastError());
    CHK(busy1 >= (N - N / 3), "HeapWalk1 busy=%d expected>=%d", busy1, N - N / 3);
    CHK(regions1 >= 1, "HeapWalk1 regions=%d", regions1);
    CHK(HeapUnlock(h), "HeapUnlock(h)");

    /* Concurrent HEAP_NO_SERIALIZE stress on ANOTHER locked heap (forces g_heap_noser_active > 0 -> XH_INNER fallback) */
    HANDLE h2 = HeapCreate(0, 0, 0);
    CHK(h2 != NULL, "HeapCreate h2");
    CHK(HeapLock(h2), "HeapLock(h2)");
    NoserCtx ctx = { h2, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, noser_worker, &ctx, 0, NULL);
    CHK(th != NULL, "CreateThread noser_worker");
    /* Wait briefly so noser_worker is actively hitting heap_noser_call */
    Sleep(5);

    CHK(HeapLock(h), "HeapLock(h) under noser");
    memset(&e, 0, sizeof(e));
    int busy2 = 0;
    while (HeapWalk(h, &e)) {
        if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) busy2++;
    }
    CHK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk2 err=%lu", GetLastError());
    CHK(busy2 == busy1, "XH_OWNED vs XH_INNER parity mismatch: %d vs %d", busy2, busy1);
    CHK(HeapUnlock(h), "HeapUnlock(h) under noser");

    InterlockedExchange(&ctx.stop, 1);
    CHK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join noser_worker");
    CloseHandle(th);
    CHK(ctx.iters > 0, "noser_worker ran %ld iters", ctx.iters);
    CHK(HeapUnlock(h2), "HeapUnlock(h2)");
    CHK(HeapValidate(h2, 0, NULL), "HeapValidate(h2) after noser stress");
    CHK(HeapDestroy(h2), "HeapDestroy(h2)");

    /* Also verify concurrent HEAP_NO_SERIALIZE on the SAME locked heap while walking */
    NoserCtx same_ctx = { h, 0, 0 };
    CHK(HeapLock(h), "HeapLock(h) same-heap stress");
    HANDLE th2 = CreateThread(NULL, 0, noser_worker, &same_ctx, 0, NULL);
    CHK(th2 != NULL, "CreateThread same-heap noser");
    Sleep(5);
    for (int pass = 0; pass < 3; pass++) {
        memset(&e, 0, sizeof(e));
        int cnt = 0;
        while (HeapWalk(h, &e)) {
            cnt++;
            if (cnt > 200000) break;
        }
        CHK(cnt > 0, "same-heap walk pass %d cnt=%d", pass, cnt);
    }
    InterlockedExchange(&same_ctx.stop, 1);
    CHK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0, "join same-heap noser");
    CloseHandle(th2);
    CHK(HeapUnlock(h), "HeapUnlock(h) same-heap stress");

    /* 2. HeapSummary (single-lock tt_heap_summary_internal) */
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    typedef BOOL (WINAPI *hs_t)(HANDLE, DWORD, HEAP_SUMMARY_T *);
    hs_t pHeapSummary = kb ? (hs_t)GetProcAddress(kb, "HeapSummary") : NULL;
    if (pHeapSummary) {
        HEAP_SUMMARY_T sm;
        memset(&sm, 0, sizeof(sm));
        sm.cb = sizeof(sm);
        CHK(pHeapSummary(h, 0, &sm), "HeapSummary(h) failed err=%lu", GetLastError());
        CHK(sm.cbAllocated > 0 && sm.cbCommitted >= sm.cbAllocated && sm.cbReserved >= sm.cbCommitted,
            "HeapSummary bad stats alloc=%zu comm=%zu res=%zu",
            (size_t)sm.cbAllocated, (size_t)sm.cbCommitted, (size_t)sm.cbReserved);
        sm.cb = 4;
        CHK(!pHeapSummary(h, 0, &sm) && GetLastError() == ERROR_INVALID_PARAMETER,
            "HeapSummary bad cb");
    }

    /* 3. _heapset and _heapused */
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    if (msvcrt) {
        typedef int (__cdecl *heapset_t)(unsigned);
        typedef size_t (__cdecl *heapused_t)(size_t *, size_t *);
        heapset_t pHeapSet = (heapset_t)GetProcAddress(msvcrt, "_heapset");
        heapused_t pHeapUsed = (heapused_t)GetProcAddress(msvcrt, "_heapused");
        if (pHeapSet) {
            int r = pHeapSet(0xCC);
            CHK(r == -2 /* _HEAPOK */, "_heapset returned %d", r);
        }
        if (pHeapUsed) {
            size_t used = 0, commit = 0;
            size_t ret = pHeapUsed(&used, &commit);
            CHK(ret == used && used > 0 && commit >= used,
                "_heapused ret=%zu used=%zu commit=%zu", ret, used, commit);
        }
    }

    /* 4. Heap32First / Heap32Next (stack TH32_PHE_ + tt_heap_walk_internal) */
    HEAPENTRY32 he;
    memset(&he, 0, sizeof(he));
    he.dwSize = sizeof(he);
    CHK(Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)h), "Heap32First failed err=%lu", GetLastError());
    int h32_cnt = 1;
    while (Heap32Next(&he)) {
        h32_cnt++;
        if (h32_cnt > 100000) break;
    }
    CHK(GetLastError() == ERROR_NO_MORE_FILES, "Heap32Next end err=%lu", GetLastError());
    CHK(h32_cnt >= busy1, "Heap32 count=%d expected>=%d", h32_cnt, busy1);

    /* 5. GlobalMemoryStatus (TT_NOSP) */
    MEMORYSTATUS ms;
    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatus(&ms);
    CHK(ms.dwLength == sizeof(ms) && ms.dwTotalPhys > 0 && ms.dwTotalVirtual > 0,
        "GlobalMemoryStatus totalPhys=%zu totalVirt=%zu", (size_t)ms.dwTotalPhys, (size_t)ms.dwTotalVirtual);

    for (int i = 0; i < N; i++) if (ptrs[i]) HeapFree(h, 0, ptrs[i]);
    free(ptrs);
    CHK(HeapDestroy(h), "HeapDestroy(h)");
}

/* ---- (b) MF Sample/MediaEvent & ActivateBase/ProxyLocator teardown + H52-UNI-07 ---- */
typedef struct FakeUnk FakeUnk;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeUnk *, const IID *, void **);
    ULONG (WINAPI *AddRef)(FakeUnk *);
    ULONG (WINAPI *Release)(FakeUnk *);
} FakeUnkVtbl;
struct FakeUnk {
    const FakeUnkVtbl *lpVtbl;
    LONG refs;
    LONG released;
    int throw_on_zero;
};
static HRESULT WINAPI fake_qi(FakeUnk *self, const IID *iid, void **out) {
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI fake_addref(FakeUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fake_release(FakeUnk *self) {
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 0) {
        InterlockedIncrement(&self->released);
        if (self->throw_on_zero) RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static const FakeUnkVtbl g_fake_vtbl = { fake_qi, fake_addref, fake_release };

/* Minimal IMFAttributes vtable offsets (SetUnknown = slot 27, Release = slot 2) */
typedef struct {
    void *vtbl[33];
} MinComVtbl;
typedef struct { const MinComVtbl *lpVtbl; } MinCom;

static const GUID kAttr1 = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
static const GUID kAttr2 = { 0x22222222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC } };
static const GUID kNullGuid = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

static void set_unknown_attr(MinCom *obj, const GUID *key, void *unk) {
    typedef HRESULT (WINAPI *setunk_t)(void *, const GUID *, void *);
    setunk_t fn = (setunk_t)obj->lpVtbl->vtbl[27]; /* IMFAttributes::SetUnknown */
    HRESULT hr = fn(obj, key, unk);
    CHK(SUCCEEDED(hr), "SetUnknown hr=0x%08lx", (unsigned long)hr);
}
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static LONG CALLBACK seh_veh_handler(PEXCEPTION_POINTERS ep) {
    if (InterlockedCompareExchange(&g_seh_armed, 0, 1) &&
        ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void release_com_catch_seh(MinCom *obj, int *caught) {
    typedef ULONG (WINAPI *rel_t)(void *);
    rel_t fn = (rel_t)obj->lpVtbl->vtbl[2];
    if (!caught) { fn(obj); return; }
    *caught = 0;
    PVOID h = AddVectoredExceptionHandler(1, seh_veh_handler);
    if (setjmp(g_seh_jmp) == 0) {
        InterlockedExchange(&g_seh_armed, 1);
        fn(obj);
        InterlockedExchange(&g_seh_armed, 0);
    } else {
        *caught = 1;
    }
    if (h) RemoveVectoredExceptionHandler(h);
}

static void test_mf_teardown_and_uni07(void) {
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHK(mfplat != NULL, "LoadLibrary mfplat");
    if (mfplat) {
        typedef HRESULT (WINAPI *cs_t)(void **);
        typedef HRESULT (WINAPI *ce_t)(DWORD, const GUID *, HRESULT, const void *, void **);
        cs_t pCreateSample = (cs_t)GetProcAddress(mfplat, "MFCreateSample");
        ce_t pCreateEvent = (ce_t)GetProcAddress(mfplat, "MFCreateMediaEvent");
        if (pCreateSample) {
            MinCom *s = NULL;
            CHK(SUCCEEDED(pCreateSample((void **)&s)) && s != NULL, "MFCreateSample");
            if (s) {
                FakeUnk u1 = { &g_fake_vtbl, 0, 0, 0 };
                FakeUnk u2 = { &g_fake_vtbl, 0, 0, 1 }; /* throws SEH on last release */
                set_unknown_attr(s, &kAttr1, &u1);
                set_unknown_attr(s, &kAttr2, &u2);
                int caught = 0;
                release_com_catch_seh(s, &caught);
                CHK(caught == 1, "Sample chained-SEH caught=%d", caught);
                CHK(u1.released == 1 && u2.released == 1,
                    "Sample destroy drained both items: u1=%ld u2=%ld", u1.released, u2.released);
            }
        }
        if (pCreateEvent) {
            MinCom *ev = NULL;
            CHK(SUCCEEDED(pCreateEvent(1, &kNullGuid, S_OK, NULL, (void **)&ev)) && ev != NULL, "MFCreateMediaEvent");
            if (ev) {
                FakeUnk u1 = { &g_fake_vtbl, 0, 0, 0 };
                FakeUnk u2 = { &g_fake_vtbl, 0, 0, 1 };
                set_unknown_attr(ev, &kAttr1, &u1);
                set_unknown_attr(ev, &kAttr2, &u2);
                int caught = 0;
                release_com_catch_seh(ev, &caught);
                CHK(caught == 1, "MediaEvent chained-SEH caught=%d", caught);
                CHK(u1.released == 1 && u2.released == 1,
                    "MediaEvent destroy drained both items: u1=%ld u2=%ld", u1.released, u2.released);
            }
        }
    }

    HMODULE mf = LoadLibraryA("mf.dll");
    if (mf) {
        /* ActivateBase teardown with SEH in attribute Release */
        typedef HRESULT (WINAPI *ctsa_t)(void **);
        ctsa_t pCreateTsa = (ctsa_t)GetProcAddress(mf, "MFCreateTranscodeSinkActivate");
        if (pCreateTsa) {
            MinCom *act = NULL;
            CHK(SUCCEEDED(pCreateTsa((void **)&act)) && act != NULL, "MFCreateTranscodeSinkActivate");
            if (act) {
                FakeUnk u1 = { &g_fake_vtbl, 0, 0, 0 };
                FakeUnk u2 = { &g_fake_vtbl, 0, 0, 1 };
                set_unknown_attr(act, &kAttr1, &u1);
                set_unknown_attr(act, &kAttr2, &u2);
                int caught = 0;
                release_com_catch_seh(act, &caught);
                CHK(caught == 1, "ActivateBase chained-SEH caught=%d", caught);
                CHK(u1.released == 1 && u2.released == 1,
                    "ActivateBase destroy drained both items: u1=%ld u2=%ld", u1.released, u2.released);
            }
        }

        /* H52-UNI-07: MFCreateProxyLocator accepts protocol string > 64 chars */
        typedef HRESULT (WINAPI *cpl_t)(const WCHAR *, void *, void **);
        cpl_t pCreateProxy = (cpl_t)GetProcAddress(mf, "MFCreateProxyLocator");
        if (pCreateProxy) {
            WCHAR long_proto[100];
            for (int i = 0; i < 96; i++) long_proto[i] = L'x';
            long_proto[96] = 0;
            MinCom *pl = NULL;
            HRESULT hr = pCreateProxy(long_proto, NULL, (void **)&pl);
            CHK(SUCCEEDED(hr) && pl != NULL, "MFCreateProxyLocator >64 chars hr=0x%08lx", (unsigned long)hr);
            if (pl) release_com_catch_seh(pl, NULL);
        }
    }
}

/* ---- (c) webservices_channel streaming + registry notify/cancel + threadpool waiter cleanup ---- */
typedef struct {
    HKEY key;
    HANDLE ev;
    HANDLE started;
    LONG rc;
} RegNotifyCtx;

static DWORD WINAPI reg_sync_notify_proc(void *p) {
    RegNotifyCtx *c = (RegNotifyCtx *)p;
    SetEvent(c->started);
    c->rc = RegNotifyChangeKeyValue(c->key, TRUE, REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME, c->ev, FALSE);
    return 0;
}

static void test_registry_notify_and_cancel(void) {
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTestBdo1440", 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExA rc=%ld", rc);
    if (hk) {
        /* 1. Normal synchronous notify completion */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE started = CreateEventA(NULL, TRUE, FALSE, NULL);
        RegNotifyCtx ctx = { hk, ev, started, -1 };
        HANDLE th = CreateThread(NULL, 0, reg_sync_notify_proc, &ctx, 0, NULL);
        CHK(th != NULL, "CreateThread reg sync notify");
        WaitForSingleObject(started, 2000);
        Sleep(15);
        DWORD v = 42;
        CHK(RegSetValueExA(hk, "k1", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS, "RegSetValueExA");
        CHK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "reg sync notify join");
        CHK(ctx.rc == ERROR_SUCCESS, "reg sync notify rc=%ld", ctx.rc);
        CHK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "caller event signaled");
        CloseHandle(th);
        CloseHandle(ev);
        CloseHandle(started);

        /* 2. TerminateThread mid-synchronous RegNotifyChangeKeyValue (H52-DLK-05) */
        for (int i = 0; i < 4; i++) {
            ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            started = CreateEventA(NULL, TRUE, FALSE, NULL);
            RegNotifyCtx tctx = { hk, ev, started, -1 };
            th = CreateThread(NULL, 0, reg_sync_notify_proc, &tctx, 0, NULL);
            CHK(th != NULL, "CreateThread reg term %d", i);
            WaitForSingleObject(started, 2000);
            Sleep(15);
            CHK(TerminateThread(th, 9), "TerminateThread reg %d", i);
            CHK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "join reg term %d", i);
            CloseHandle(th);
            CloseHandle(ev);
            CloseHandle(started);
        }
        /* Trigger one more write to ensure no UAF/deadlock on abandoned watch */
        v = 43;
        CHK(RegSetValueExA(hk, "k2", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS, "RegSetValueExA post-term");
        RegCloseKey(hk);
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTestBdo1440");
    }
}

static volatile LONG g_tp_fired = 0;
static VOID CALLBACK tp_wait_cb(PVOID param, BOOLEAN timed_out) {
    (void)timed_out;
    InterlockedIncrement(&g_tp_fired);
    if (param) SetEvent((HANDLE)param);
}

static void test_threadpool_waiter_cleanup(void) {
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wh = NULL;
    CHK(RegisterWaitForSingleObject(&wh, ev, tp_wait_cb, done, 5000, WT_EXECUTEONLYONCE),
        "RegisterWaitForSingleObject failed err=%lu", GetLastError());
    SetEvent(ev);
    CHK(WaitForSingleObject(done, 3000) == WAIT_OBJECT_0, "tp wait fired");
    CHK(g_tp_fired == 1, "g_tp_fired=%ld", g_tp_fired);
    CHK(UnregisterWaitEx(wh, INVALID_HANDLE_VALUE), "UnregisterWaitEx failed err=%lu", GetLastError());
    CloseHandle(ev);
    CloseHandle(done);

    /* Smoke test wglSwapMultipleBuffers TT_NOSP (0 count + invalid count) */
    HMODULE gl = LoadLibraryA("opengl32.dll");
    if (gl) {
        typedef DWORD (WINAPI *wsmb_t)(UINT, const void *);
        wsmb_t pWsmb = (wsmb_t)GetProcAddress(gl, "wglSwapMultipleBuffers");
        if (pWsmb) {
            CHK(pWsmb(0, NULL) == 0, "wglSwapMultipleBuffers(0) != 0");
            SetLastError(0);
            CHK(pWsmb(17, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "wglSwapMultipleBuffers(17)");
        }
    }
}

/* ---- (d) webservices_channel NMF TCP client against peer sending 0xFFFFFFFF + EOF (H52-AV-04) ---- */
static DWORD WINAPI evil_nmf_server(void *p) {
    SOCKET ls = (SOCKET)(uintptr_t)p;
    SOCKET cs = accept(ls, NULL, NULL);
    if (cs != INVALID_SOCKET) {
        /* Read NMF preamble briefly then send 4-byte 0xFFFFFFFF and close */
        char tmp[256];
        recv(cs, tmp, sizeof(tmp), 0);
        unsigned char evil[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
        send(cs, (const char *)evil, 4, 0);
        closesocket(cs);
    }
    closesocket(ls);
    return 0;
}

static void test_webservices_channel_stream(void) {
    HMODULE ws = LoadLibraryA("webservices.dll");
    if (!ws) return;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls); WSACleanup(); return;
    }
    int salen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &salen);
    unsigned short port = ntohs(sa.sin_port);
    HANDLE srv = CreateThread(NULL, 0, evil_nmf_server, (void *)(uintptr_t)ls, 0, NULL);

    typedef HRESULT (WINAPI *wcc_t)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *woc_t)(void *, const void *, const void *, void *);
    typedef HRESULT (WINAPI *wfc_t)(void *);
    typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;
    typedef struct { WS_STRING_ url; void *headers; void *extensions; void *identity; } WS_ENDPOINT_ADDRESS_;
    wcc_t pCreate = (wcc_t)GetProcAddress(ws, "WsCreateChannel");
    woc_t pOpen = (woc_t)GetProcAddress(ws, "WsOpenChannel");
    wfc_t pFree = (wfc_t)GetProcAddress(ws, "WsFreeChannel");
    if (pCreate && pOpen && pFree) {
        void *ch = NULL;
        /* WS_CHANNEL_TYPE_DUPLEX_SESSION=7, WS_TCP_CHANNEL_BINDING=1 */
        HRESULT hr = pCreate(7, 1, NULL, 0, NULL, &ch, NULL);
        CHK(SUCCEEDED(hr) && ch != NULL, "WsCreateChannel hr=0x%08lx", (unsigned long)hr);
        if (ch) {
            WCHAR url[128];
            swprintf(url, 128, L"net.tcp://127.0.0.1:%u/test", (unsigned)port);
            WS_ENDPOINT_ADDRESS_ ep;
            memset(&ep, 0, sizeof(ep));
            ep.url.chars = url;
            ep.url.length = (ULONG)wcslen(url);
            /* Opening against a peer that replies with 0xFFFFFFFF + EOF must fail cleanly, never OOM-abort */
            hr = pOpen(ch, &ep, NULL, NULL);
            CHK(FAILED(hr), "WsOpenChannel against malformed peer should fail cleanly (hr=0x%08lx)", (unsigned long)hr);
            pFree(ch);
        }
    }
    if (srv) { WaitForSingleObject(srv, 3000); CloseHandle(srv); }
    WSACleanup();
}

int main(void) {
    test_heap_walk_and_siblings();
    test_mf_teardown_and_uni07();
    test_registry_notify_and_cancel();
    test_threadpool_waiter_cleanup();
    test_webservices_channel_stream();
    if (g_fail) {
        fprintf(stderr, "TEST_BDO_HEAPWALK_PERF_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BDO_HEAPWALK_PERF_1440 OK\n");
    return 0;
}
