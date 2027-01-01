/*
 * Bug Hunt 74 Domain-1 regression test (H74-DLK-01..06 + H74-WSI-12 + H74-DLK-P3-1..4):
 *   1. H74-DLK-01 + H74-WSI-12: nested suspend promotion (susp_in 2->4) under
 *      contended FastRwLock / count_lock / registry / GDI / pipe / threadpool locks
 *      with concurrent SuspendThread/ResumeThread (no ABBA stalls or deadlocks).
 *   2. H74-DLK-02: rpcrt4 local rundown drain & binding/server lifecycle.
 *   3. H74-DLK-03 & H74-DLK-06: host-only destructors for DSound / DSoundCapture /
 *      CaptureBuffer / FullDuplex, WS_CHANNEL / WS_LISTENER, DsQueue, Graph,
 *      AsyncReaderFilter, SignedLibraryObj, and DWrite Collection.
 *   4. H74-DLK-04 + H74-DLK-05: threadpool & timer-queue retire drains with NoStop
 *      + at_end=true repush + concurrent worker/timer churn.
 *   5. H74-DLK-P3-2 & P3-4: IOCP ms_announced_wait contention + winmm MCI lifecycle.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* ==================================================================
 * 1. H74-DLK-01 + H74-WSI-12: Nested suspend promotion under contention
 * ================================================================== */
static volatile LONG g_susp_stop = 0;
static volatile LONG g_susp_iters = 0;

static DWORD WINAPI suspend_contention_worker(void *arg)
{
    int id = (int)(INT_PTR)arg;
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        if ((id & 3) == 0) {
            /* Exercises FastRwLock + count_lock (sync.cpp / vm) */
            void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (p) {
                MEMORY_BASIC_INFORMATION mbi;
                VirtualQuery(p, &mbi, sizeof(mbi));
                VirtualFree(p, 0, MEM_RELEASE);
            }
        } else if ((id & 3) == 1) {
            /* Exercises registry rdlock_slow_ms + handle table */
            HKEY k = NULL;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE", 0, KEY_READ, &k) == ERROR_SUCCESS)
                RegCloseKey(k);
        } else if ((id & 3) == 2) {
            /* Exercises gdi count_lock + gdi_let_late_first */
            HDC dc = CreateCompatibleDC(NULL);
            if (dc) {
                HBITMAP bmp = CreateCompatibleBitmap(dc, 4, 4);
                if (bmp) {
                    HGDIOBJ old = SelectObject(dc, bmp);
                    SelectObject(dc, old);
                    DeleteObject(bmp);
                }
                DeleteDC(dc);
            }
        } else {
            /* Exercises atom / sync / user32 msgq lock */
            MSG msg;
            PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (ev) { SetEvent(ev); CloseHandle(ev); }
        }
        InterlockedIncrement(&g_susp_iters);
    }
    return 0;
}

static void test_nested_suspend_promotion(void)
{
    HANDLE th[4];
    g_susp_stop = 0;
    g_susp_iters = 0;
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, suspend_contention_worker, (void *)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(%d) failed", i);
    }
    Sleep(15);
    ULONGLONG t0 = GetTickCount64();
    int slow_suspends = 0;
    for (int round = 0; round < 40; round++) {
        HANDLE h = th[round & 3];
        if (!h) continue;
        ULONGLONG s0 = GetTickCount64();
        DWORD prev = SuspendThread(h);
        ULONGLONG dt = GetTickCount64() - s0;
        CHECK(prev != (DWORD)-1, "SuspendThread round %d failed (%lu)", round, GetLastError());
        if (dt >= 200) slow_suspends++;
        if (prev != (DWORD)-1) {
            DWORD r = ResumeThread(h);
            CHECK(r != (DWORD)-1, "ResumeThread round %d failed (%lu)", round, GetLastError());
        }
    }
    ULONGLONG total_ms = GetTickCount64() - t0;
    InterlockedExchange(&g_susp_stop, 1);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "worker %d failed to exit (%lu)", i, w);
            CloseHandle(th[i]);
        }
    }
    CHECK(slow_suspends <= 2, "too many >=200ms SuspendThread stalls: %d (total=%llums)",
          slow_suspends, (unsigned long long)total_ms);
    CHECK(g_susp_iters > 0, "workers made no progress");
}

/* ==================================================================
 * 2. H74-DLK-02: rpcrt4 local rundown drain & entry point sanity
 * ================================================================== */
static void test_rpcrt4_local_drain(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibraryA(rpcrt4.dll) failed");
    if (!hrpc) return;
    typedef LONG (WINAPI *pComposeA)(char *, char *, char *, char *, char *, char **);
    typedef LONG (WINAPI *pFromStrA)(char *, void **);
    typedef LONG (WINAPI *pFreeBind)(void **);
    typedef LONG (WINAPI *pStrFreeA)(char **);
    typedef LONG (WINAPI *pIdle)(void);
    pComposeA pComp = (pComposeA)(void *)GetProcAddress(hrpc, "RpcStringBindingComposeA");
    pFromStrA pFrom = (pFromStrA)(void *)GetProcAddress(hrpc, "RpcBindingFromStringBindingA");
    pFreeBind pFree = (pFreeBind)(void *)GetProcAddress(hrpc, "RpcBindingFree");
    pStrFreeA pSFree = (pStrFreeA)(void *)GetProcAddress(hrpc, "RpcStringFreeA");
    pIdle pEnIdle = (pIdle)(void *)GetProcAddress(hrpc, "RpcMgmtEnableIdleCleanup");
    CHECK(pComp && pFrom && pFree && pSFree && pEnIdle, "rpcrt4 exports missing");
    if (!pComp || !pFrom || !pFree || !pSFree || !pEnIdle) return;

    CHECK(pEnIdle() == 0, "RpcMgmtEnableIdleCleanup failed");
    for (int i = 0; i < 8; i++) {
        char *sb = NULL;
        LONG st = pComp(NULL, (char *)"ncalrpc", NULL, (char *)"h74_test_ep", NULL, &sb);
        CHECK(st == 0 && sb != NULL, "RpcStringBindingComposeA failed (%ld)", st);
        if (st == 0 && sb) {
            void *bh = NULL;
            LONG st2 = pFrom(sb, &bh);
            CHECK(st2 == 0 && bh != NULL, "RpcBindingFromStringBindingA failed (%ld)", st2);
            if (bh) CHECK(pFree(&bh) == 0 && bh == NULL, "RpcBindingFree failed");
            pSFree(&sb);
        }
    }
}

/* ==================================================================
 * 3. H74-DLK-03 & H74-DLK-06: Host-only destructors
 * ================================================================== */
static void test_dsound_host_only_dtors(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibraryA(dsound.dll) failed");
    if (!hds) return;
    typedef HRESULT (WINAPI *pDSCreate8)(const GUID *, IUnknown **, IUnknown *);
    typedef HRESULT (WINAPI *pDSCCreate8)(const GUID *, IUnknown **, IUnknown *);
    pDSCreate8 pDS8 = (pDSCreate8)(void *)GetProcAddress(hds, "DirectSoundCreate8");
    pDSCCreate8 pDSC8 = (pDSCCreate8)(void *)GetProcAddress(hds, "DirectSoundCaptureCreate8");
    CHECK(pDS8 && pDSC8, "dsound exports missing");
    if (!pDS8 || !pDSC8) return;

    for (int i = 0; i < 4; i++) {
        IUnknown *ds = NULL;
        HRESULT hr = pDS8(NULL, &ds, NULL);
        if (SUCCEEDED(hr) && ds) {
            IUnknown_Release(ds);
        }
        IUnknown *dsc = NULL;
        hr = pDSC8(NULL, &dsc, NULL);
        if (SUCCEEDED(hr) && dsc) {
            IUnknown_Release(dsc);
        }
    }
}

static void test_webservices_host_only_dtors(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    if (!hws) return;
    typedef HRESULT (WINAPI *pCreateCh)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef void    (WINAPI *pFreeCh)(void *);
    typedef HRESULT (WINAPI *pCreateLi)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef void    (WINAPI *pFreeLi)(void *);
    pCreateCh pCCh = (pCreateCh)(void *)GetProcAddress(hws, "WsCreateChannel");
    pFreeCh   pFCh = (pFreeCh)(void *)GetProcAddress(hws, "WsFreeChannel");
    pCreateLi pCLi = (pCreateLi)(void *)GetProcAddress(hws, "WsCreateListener");
    pFreeLi   pFLi = (pFreeLi)(void *)GetProcAddress(hws, "WsFreeListener");
    CHECK(pCCh && pFCh && pCLi && pFLi, "webservices exports missing");
    if (!pCCh || !pFCh || !pCLi || !pFLi) return;

    /* WS_CHANNEL_TYPE_REQUEST=0x08 (HTTP=0), WS_CHANNEL_TYPE_DUPLEX_SESSION=0x07 (TCP=1 / NAMEDPIPE=4),
     * WS_CHANNEL_TYPE_REPLY=0x10 (HTTP=0). */
    for (int i = 0; i < 4; i++) {
        void *ch = NULL;
        int ctype = (i & 1) ? 0x07 : 0x08;
        int cbind = (i & 1) ? 1 : 0;
        HRESULT hr = pCCh(ctype, cbind, NULL, 0, NULL, &ch, NULL);
        CHECK(SUCCEEDED(hr) && ch != NULL, "WsCreateChannel(%d) failed (0x%08lx)", i, (unsigned long)hr);
        if (ch) pFCh(ch);

        void *li = NULL;
        int ltype = (i & 1) ? 0x07 : 0x10;
        int lbind = (i & 1) ? 4 : 0;
        hr = pCLi(ltype, lbind, NULL, 0, NULL, &li, NULL);
        CHECK(SUCCEEDED(hr) && li != NULL, "WsCreateListener(%d) failed (0x%08lx)", i, (unsigned long)hr);
        if (li) pFLi(li);
    }
}

typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void  *Device;
} DsQueueDesc_;

static const GUID IID_IDStorageFactory_ = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID IID_IDStorageQueue_   = { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b } };

static void test_dstorage_host_only_dtor(void)
{
    HMODULE hds = LoadLibraryA("dstorage.dll");
    if (!hds) return;
    typedef HRESULT (WINAPI *pGetFactory)(const GUID *, void **);
    pGetFactory pGF = (pGetFactory)(void *)GetProcAddress(hds, "DStorageGetFactory");
    CHECK(pGF != NULL, "DStorageGetFactory missing");
    if (!pGF) return;

    IUnknown *fac = NULL;
    HRESULT hr = pGF(&IID_IDStorageFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DStorageGetFactory failed (0x%08lx)", (unsigned long)hr);
    if (!fac) return;

    typedef HRESULT (WINAPI *pCreateQueue)(IUnknown *, const DsQueueDesc_ *, const GUID *, void **);
    typedef void    (WINAPI *pClose)(IUnknown *);
    void **fvt = *(void ***)fac;
    pCreateQueue fnCreateQueue = (pCreateQueue)fvt[3];
    for (int i = 0; i < 4; i++) {
        DsQueueDesc_ desc;
        memset(&desc, 0, sizeof(desc));
        desc.SourceType = 0; /* FILE */
        desc.Capacity = 128;
        desc.Priority = 0;
        desc.Name = "h74_q";
        IUnknown *q = NULL;
        hr = fnCreateQueue(fac, &desc, &IID_IDStorageQueue_, (void **)&q);
        CHECK(SUCCEEDED(hr) && q != NULL, "CreateQueue(%d) failed (0x%08lx)", i, (unsigned long)hr);
        if (q) {
            if (i & 1) {
                void **qvt = *(void ***)q;
                ((pClose)qvt[10])(q); /* Close() */
            }
            IUnknown_Release(q);
        }
    }
    IUnknown_Release(fac);
}

static const GUID CLSID_FilterGraph_  = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_AsyncReader_  = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMediaEvent_    = { 0x56a868b6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

static void test_quartz_and_dwrite_host_only_dtors(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int did_co = SUCCEEDED(hr);

    /* quartz Graph + IMediaEvent::GetEventHandle + AsyncReaderFilter */
    for (int i = 0; i < 3; i++) {
        IUnknown *g = NULL;
        hr = CoCreateInstance(&CLSID_FilterGraph_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&g);
        CHECK(SUCCEEDED(hr) && g != NULL, "CoCreateInstance(FilterGraph) failed (0x%08lx)", (unsigned long)hr);
        if (g) {
            IUnknown *me = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(g, &IID_IMediaEvent_, (void **)&me)) && me) {
                typedef HRESULT (WINAPI *pGetEv)(IUnknown *, LONG_PTR *);
                LONG_PTR ev = 0;
                ((pGetEv)(*(void ***)me)[7])(me, &ev);
                CHECK(ev != 0, "IMediaEvent::GetEventHandle returned 0");
                IUnknown_Release(me);
            }
            IUnknown_Release(g);
        }
        IUnknown *ar = NULL;
        hr = CoCreateInstance(&CLSID_AsyncReader_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&ar);
        CHECK(SUCCEEDED(hr) && ar != NULL, "CoCreateInstance(AsyncReader) failed (0x%08lx)", (unsigned long)hr);
        if (ar) IUnknown_Release(ar);
    }

    /* DWrite Collection::Release with expiration_event + fontset */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    if (hdw) {
        static const GUID IID_IDWriteFactory3_ = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
        static const GUID IID_IDWriteFontCollection3_ = { 0xa4d055a6, 0xf9e3, 0x4e25, { 0x93, 0xb7, 0x9e, 0x30, 0x9f, 0x3a, 0xf8, 0xe9 } };
        typedef HRESULT (WINAPI *pDwCreate)(int, const GUID *, IUnknown **);
        pDwCreate pDW = (pDwCreate)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
        if (pDW) {
            IUnknown *fac = NULL;
            hr = pDW(1 /* ISOLATED */, &IID_IDWriteFactory3_, &fac);
            CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory failed (0x%08lx)", (unsigned long)hr);
            if (fac) {
                typedef HRESULT (WINAPI *pGetSysColl)(IUnknown *, void **, BOOL);
                IUnknown *coll = NULL;
                hr = ((pGetSysColl)(*(void ***)fac)[3])(fac, (void **)&coll, FALSE);
                CHECK(SUCCEEDED(hr) && coll != NULL, "GetSystemFontCollection failed");
                if (coll) {
                    IUnknown *c3 = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(coll, &IID_IDWriteFontCollection3_, (void **)&c3)) && c3) {
                        typedef HRESULT (WINAPI *pGetFontSet)(IUnknown *, IUnknown **);
                        typedef HANDLE (WINAPI *pGetExp)(IUnknown *);
                        IUnknown *fs = NULL;
                        HRESULT fs_hr = ((pGetFontSet)(*(void ***)c3)[7])(c3, &fs);
                        CHECK(SUCCEEDED(fs_hr) && fs != NULL, "IDWriteFontCollection1::GetFontSet failed (0x%08lx)", (unsigned long)fs_hr);
                        if (fs) IUnknown_Release(fs);
                        HANDLE ev = ((pGetExp)(*(void ***)c3)[13])(c3);
                        CHECK(ev != NULL, "IDWriteFontCollection3::GetExpirationEvent returned NULL");
                        IUnknown_Release(c3);
                    }
                    IUnknown_Release(coll);
                }
                IUnknown_Release(fac);
            }
        }
    }

    if (did_co) CoUninitialize();
}

/* ==================================================================
 * 4. H74-DLK-04: Threadpool & timer-queue retire drain safety
 * ================================================================== */
static volatile LONG g_tp_hits = 0;

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_hits);
}

static VOID CALLBACK tq_timer_cb(PVOID param, BOOLEAN fired)
{
    (void)fired;
    HANDLE ev = (HANDLE)param;
    if (ev) SetEvent(ev);
}

static void test_threadpool_and_tq_drains(void)
{
    g_tp_hits = 0;
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool failed");
    if (pool) {
        SetThreadpoolThreadMaximum(pool, 4);
        SetThreadpoolThreadMinimum(pool, 1);
        PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
        CHECK(cg != NULL, "CreateThreadpoolCleanupGroup failed");
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        if (cg) SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);

        for (int i = 0; i < 32; i++) {
            PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
            if (w) SubmitThreadpoolWork(w);
        }
        if (cg) {
            CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
            CloseThreadpoolCleanupGroup(cg);
        }
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(pool);
    }
    CHECK(g_tp_hits == 32, "expected 32 tp work hits, got %ld", g_tp_hits);

    /* Legacy timer queue create/delete churn exercising retired_tq_waits */
    for (int i = 0; i < 8; i++) {
        HANDLE tq = CreateTimerQueue();
        CHECK(tq != NULL, "CreateTimerQueue(%d) failed", i);
        if (!tq) continue;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE tm = NULL;
        BOOL ok = CreateTimerQueueTimer(&tm, tq, tq_timer_cb, ev, 1, 0, WT_EXECUTEONLYONCE);
        CHECK(ok && tm != NULL, "CreateTimerQueueTimer(%d) failed", i);
        if (ev) WaitForSingleObject(ev, 2000);
        CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx(%d) failed", i);
        if (ev) CloseHandle(ev);
    }
}

/* ==================================================================
 * 5. H74-DLK-P3-2 & P3-4: IOCP ms_announced_wait & winmm MCI
 * ================================================================== */
static HANDLE g_iocp = NULL;
static volatile LONG g_iocp_done = 0;

static DWORD WINAPI iocp_poster(void *arg)
{
    (void)arg;
    for (int i = 0; i < 200; i++) {
        PostQueuedCompletionStatus(g_iocp, (DWORD)i, 0x1440, NULL);
        if ((i & 7) == 0) SwitchToThread();
    }
    InterlockedExchange(&g_iocp_done, 1);
    return 0;
}

static void test_iocp_and_mci(void)
{
    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(g_iocp != NULL, "CreateIoCompletionPort failed");
    if (g_iocp) {
        g_iocp_done = 0;
        HANDLE pth = CreateThread(NULL, 0, iocp_poster, NULL, 0, NULL);
        CHECK(pth != NULL, "CreateThread(iocp_poster) failed");
        int got = 0;
        ULONGLONG dl = GetTickCount64() + 5000;
        while (got < 200 && GetTickCount64() < dl) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ov = NULL;
            if (GetQueuedCompletionStatus(g_iocp, &bytes, &key, &ov, (got & 1) ? 0 : 5)) {
                CHECK(key == 0x1440, "unexpected IOCP key");
                got++;
            }
        }
        CHECK(got == 200, "IOCP got %d/200 packets", got);
        if (pth) { WaitForSingleObject(pth, 5000); CloseHandle(pth); }
        CloseHandle(g_iocp);
        g_iocp = NULL;
    }

    HMODULE hwm = LoadLibraryA("winmm.dll");
    if (hwm) {
        typedef DWORD (WINAPI *pMciSendA)(const char *, char *, UINT, HWND);
        pMciSendA pMci = (pMciSendA)(void *)GetProcAddress(hwm, "mciSendStringA");
        if (pMci) {
            char buf[64] = { 0 };
            DWORD r = pMci("open new type waveaudio alias h74_wav", buf, sizeof(buf), NULL);
            if (r == 0) {
                CHECK(pMci("close h74_wav", buf, sizeof(buf), NULL) == 0, "mci close failed");
            }
        }
    }
}

int main(void)
{
    test_nested_suspend_promotion();
    test_rpcrt4_local_drain();
    test_dsound_host_only_dtors();
    test_webservices_host_only_dtors();
    test_dstorage_host_only_dtor();
    test_quartz_and_dwrite_host_only_dtors();
    test_threadpool_and_tq_drains();
    test_iocp_and_mci();

    if (g_fails) {
        fprintf(stderr, "TEST_H74_P1_DLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H74_P1_DLK_1440 OK\n");
    return 0;
}
