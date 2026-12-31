/*
 * Regression test for Hunt 65 P2:
 *   - H65-DLK-06: 5 resource-bearing TT_RETIRE_DRAIN_HOOKs (dnsapi, kernel32_win10_txf PVC,
 *                 winmm_mci, menu, propsheet) repush UnwindUndo + dnsapi custom allocator deferral.
 *   - H65-DLK-07: Remaining locked -fno-exceptions STL container growth guards & intrusive/batched
 *                 fallbacks (pipe, file_map, file_lock, comm, audio, com_runtime).
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <prsht.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* =========================================================================
 * 1. dnsapi custom allocator + retire-drain hook deferral (H65-DLK-06)
 * ========================================================================= */
typedef void *(WINAPI *dns_alloc_fn_t)(DWORD);
typedef void *(WINAPI *dns_realloc_fn_t)(void *, DWORD);
typedef void (WINAPI *dns_free_fn_t)(void *);
typedef void (WINAPI *DnsApiHeapReset_fn)(void *, void *, void *);
typedef void *(WINAPI *DnsApiAlloc_fn)(DWORD);
typedef void (WINAPI *DnsApiFree_fn)(void *);
typedef LONG (WINAPI *DnsQuery_W_fn)(const WCHAR *, WORD, DWORD, void *, void **, void **);
typedef void (WINAPI *DnsRecordListFree_fn)(void *, int);

typedef struct {
    void *reserved;
} DNS_SERVICE_CANCEL_T;

typedef void (WINAPI *DNS_SERVICE_BROWSE_CB_T)(DWORD, void *, void *);

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    const WCHAR *QueryName;
    union {
        DNS_SERVICE_BROWSE_CB_T pBrowseCallback;
        void *pBrowseCallbackV2;
    };
    void *pQueryContext;
} DNS_SERVICE_BROWSE_REQUEST_T;

typedef LONG (WINAPI *DnsServiceBrowse_fn)(DNS_SERVICE_BROWSE_REQUEST_T *, DNS_SERVICE_CANCEL_T *);
typedef LONG (WINAPI *DnsServiceBrowseCancel_fn)(DNS_SERVICE_CANCEL_T *);

static volatile LONG g_custom_allocs = 0;
static volatile LONG g_custom_frees = 0;
static volatile LONG g_bad_free_thread = 0;
static volatile DWORD g_non_dns_tid = 0;

static void *WINAPI custom_dns_alloc(DWORD sz)
{
    InterlockedIncrement(&g_custom_allocs);
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz ? sz : 1);
}
static void *WINAPI custom_dns_realloc(void *p, DWORD sz)
{
    return HeapReAlloc(GetProcessHeap(), 0, p, sz ? sz : 1);
}
static void WINAPI custom_dns_free(void *p)
{
    if (GetCurrentThreadId() == (DWORD)g_non_dns_tid && g_non_dns_tid != 0)
        InterlockedIncrement(&g_bad_free_thread);
    InterlockedIncrement(&g_custom_frees);
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static void WINAPI dummy_browse_cb(DWORD status, void *ctx, void *recs)
{
    (void)status;
    (void)ctx;
    if (recs) {
        HMODULE h = GetModuleHandleA("dnsapi.dll");
        DnsRecordListFree_fn fl = h ? (DnsRecordListFree_fn)GetProcAddress(h, "DnsRecordListFree") : NULL;
        if (fl) fl(recs, 1);
    }
}

static DWORD WINAPI non_dns_drain_worker(LPVOID arg)
{
    (void)arg;
    g_non_dns_tid = GetCurrentThreadId();
    /* Exercise non-DNS Win32 calls that may run retire-drain hooks. */
    for (int i = 0; i < 16; i++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (ev) { SetEvent(ev); WaitForSingleObject(ev, 0); CloseHandle(ev); }
        Sleep(1);
    }
    g_non_dns_tid = 0;
    return 0;
}

static void test_dnsapi_custom_alloc(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibraryA(dnsapi.dll) failed");
    if (!h) return;

    DnsApiHeapReset_fn pReset = (DnsApiHeapReset_fn)GetProcAddress(h, "DnsApiHeapReset");
    DnsApiAlloc_fn pAlloc = (DnsApiAlloc_fn)GetProcAddress(h, "DnsApiAlloc");
    DnsApiFree_fn pFree = (DnsApiFree_fn)GetProcAddress(h, "DnsApiFree");
    DnsQuery_W_fn pQueryW = (DnsQuery_W_fn)GetProcAddress(h, "DnsQuery_W");
    DnsRecordListFree_fn pRecFree = (DnsRecordListFree_fn)GetProcAddress(h, "DnsRecordListFree");
    DnsServiceBrowse_fn pBrowse = (DnsServiceBrowse_fn)GetProcAddress(h, "DnsServiceBrowse");
    DnsServiceBrowseCancel_fn pCancel = (DnsServiceBrowseCancel_fn)GetProcAddress(h, "DnsServiceBrowseCancel");
    CHECK(pReset && pAlloc && pFree && pQueryW && pRecFree, "dnsapi exports missing");
    if (!pReset || !pAlloc || !pFree) return;

    g_custom_allocs = 0;
    g_custom_frees = 0;
    g_bad_free_thread = 0;
    pReset((void *)custom_dns_alloc, (void *)custom_dns_realloc, (void *)custom_dns_free);

    /* Direct alloc/free through custom allocator */
    void *blk = pAlloc(64);
    CHECK(blk != NULL, "DnsApiAlloc with custom alloc returned NULL");
    CHECK(g_custom_allocs >= 1, "custom alloc not invoked");
    pFree(blk);
    CHECK(g_custom_frees >= 1, "custom free not invoked");

    /* Query localhost (uses custom allocator for DNS_RECORD_) */
    void *recs = NULL;
    LONG qr = pQueryW(L"localhost", 1 /* A */, 0, NULL, &recs, NULL);
    if (qr == 0 && recs) pRecFree(recs, 1);

    /* Start/cancel mDNS browse while custom allocator active + run non-DNS worker thread */
    if (pBrowse && pCancel) {
        for (int i = 0; i < 4; i++) {
            DNS_SERVICE_BROWSE_REQUEST_T req;
            DNS_SERVICE_CANCEL_T can;
            memset(&req, 0, sizeof(req));
            memset(&can, 0, sizeof(can));
            req.Version = 1;
            req.QueryName = L"_http._tcp.local";
            req.pBrowseCallback = dummy_browse_cb;
            LONG br = pBrowse(&req, &can);
            if (br == 9506 /* DNS_REQUEST_PENDING */) {
                HANDLE wt = CreateThread(NULL, 0, non_dns_drain_worker, NULL, 0, NULL);
                Sleep(5);
                pCancel(&can);
                if (wt) {
                    WaitForSingleObject(wt, 5000);
                    CloseHandle(wt);
                }
            }
        }
    }

    /* Reset back to default allocator (drains any deferred custom-allocator retired items safely) */
    pReset(NULL, NULL, NULL);
    CHECK(g_bad_free_thread == 0, "custom dns_free_fn ran on unrelated non-DNS thread (%ld)", g_bad_free_thread);
}

/* =========================================================================
 * 2. kernel32 PVC retire-drain hook (H65-DLK-06)
 * ========================================================================= */
typedef HRESULT (WINAPI *CreatePvc_fn)(const WCHAR *, HANDLE *);
typedef HRESULT (WINAPI *ActivatePvc_fn)(HANDLE, ULONG_PTR *);
typedef HRESULT (WINAPI *DeactivatePvc_fn)(ULONG_PTR);
typedef void (WINAPI *ReleasePvc_fn)(HANDLE);

struct pvc_ctx {
    CreatePvc_fn create;
    ActivatePvc_fn activate;
    ReleasePvc_fn release;
    HANDLE ready_ev;
};

static DWORD WINAPI pvc_worker_exit(LPVOID arg)
{
    struct pvc_ctx *c = (struct pvc_ctx *)arg;
    HANDLE ctx = NULL;
    if (SUCCEEDED(c->create(L"TitaniaTestPkg_1.0.0.0_x64__1234567890abc", &ctx)) && ctx) {
        ULONG_PTR cookie = 0;
        c->activate(ctx, &cookie);
        /* Deliberately exit while active so pvc_drain_hook cleans up PvcThreadSlot */
    }
    return 0;
}

static DWORD WINAPI pvc_worker_term(LPVOID arg)
{
    struct pvc_ctx *c = (struct pvc_ctx *)arg;
    HANDLE ctx = NULL;
    if (SUCCEEDED(c->create(L"TitaniaTestPkg2_1.0.0.0_x64__1234567890abc", &ctx)) && ctx) {
        ULONG_PTR cookie = 0;
        c->activate(ctx, &cookie);
    }
    SetEvent(c->ready_ev);
    Sleep(30000);
    return 0;
}

static void test_pvc_drain(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    struct pvc_ctx c = {
        (CreatePvc_fn)GetProcAddress(k32, "CreatePackageVirtualizationContext"),
        (ActivatePvc_fn)GetProcAddress(k32, "ActivatePackageVirtualizationContext"),
        (ReleasePvc_fn)GetProcAddress(k32, "ReleasePackageVirtualizationContext"),
        NULL
    };
    DeactivatePvc_fn deact = (DeactivatePvc_fn)GetProcAddress(k32, "DeactivatePackageVirtualizationContext");
    if (!c.create || !c.activate || !c.release || !deact) return;

    /* Normal activate/deactivate/release */
    HANDLE h = NULL;
    HRESULT hr = c.create(L"TitaniaMainPkg_1.0.0.0_x64__1234567890abc", &h);
    CHECK(SUCCEEDED(hr) && h != NULL, "CreatePackageVirtualizationContext failed hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && h) {
        ULONG_PTR ck = 0;
        CHECK(SUCCEEDED(c.activate(h, &ck)), "ActivatePackageVirtualizationContext failed");
        CHECK(SUCCEEDED(deact(ck)), "DeactivatePackageVirtualizationContext failed");
        c.release(h);
    }

    /* Exit + TerminateThread churn to drive pvc_drain_hook with repush */
    c.ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        HANDLE t1 = CreateThread(NULL, 0, pvc_worker_exit, &c, 0, NULL);
        if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
        ResetEvent(c.ready_ev);
        HANDLE t2 = CreateThread(NULL, 0, pvc_worker_term, &c, 0, NULL);
        if (t2) {
            WaitForSingleObject(c.ready_ev, 5000);
            TerminateThread(t2, 1);
            WaitForSingleObject(t2, 5000);
            CloseHandle(t2);
        }
    }
    CloseHandle(c.ready_ev);
    CHECK(1, "pvc drain churn survived");
}

/* =========================================================================
 * 3. menu, propsheet, winmm_mci cleanup paths (H65-DLK-06)
 * ========================================================================= */
static void test_menu_propsheet_mci(void)
{
    /* Nested menus create/destroy */
    for (int i = 0; i < 8; i++) {
        HMENU root = CreatePopupMenu();
        HMENU sub1 = CreatePopupMenu();
        HMENU sub2 = CreatePopupMenu();
        CHECK(root && sub1 && sub2, "CreatePopupMenu failed");
        if (root && sub1 && sub2) {
            AppendMenuW(sub2, MF_STRING, 1001, L"Leaf");
            AppendMenuW(sub1, MF_POPUP, (UINT_PTR)sub2, L"Sub2");
            AppendMenuW(root, MF_POPUP, (UINT_PTR)sub1, L"Sub1");
            CHECK(DestroyMenu(root) != 0, "DestroyMenu(root) failed");
        }
    }

    /* PropertySheet page create/destroy */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    if (cc) {
        typedef HPROPSHEETPAGE (WINAPI *CreatePSP_fn)(const PROPSHEETPAGEW *);
        typedef BOOL (WINAPI *DestroyPSP_fn)(HPROPSHEETPAGE);
        CreatePSP_fn pCreate = (CreatePSP_fn)GetProcAddress(cc, "CreatePropertySheetPageW");
        DestroyPSP_fn pDestroy = (DestroyPSP_fn)GetProcAddress(cc, "DestroyPropertySheetPage");
        if (pCreate && pDestroy) {
            struct {
                DLGTEMPLATE dlg;
                WORD menu, cls, title;
            } tmpl;
            memset(&tmpl, 0, sizeof(tmpl));
            tmpl.dlg.style = WS_CHILD;
            tmpl.dlg.cx = 100;
            tmpl.dlg.cy = 60;
            PROPSHEETPAGEW psp;
            memset(&psp, 0, sizeof(psp));
            psp.dwSize = sizeof(psp);
            psp.dwFlags = PSP_DLGINDIRECT;
            psp.pResource = &tmpl.dlg;
            HPROPSHEETPAGE hp = pCreate(&psp);
            CHECK(hp != NULL, "CreatePropertySheetPageW failed");
            if (hp) CHECK(pDestroy(hp) != 0, "DestroyPropertySheetPage failed");
        }
    }

    /* winmm MCI query/close path */
    HMODULE wm = LoadLibraryA("winmm.dll");
    if (wm) {
        typedef DWORD (WINAPI *mciSendStringW_fn)(const WCHAR *, WCHAR *, UINT, HWND);
        mciSendStringW_fn pMci = (mciSendStringW_fn)GetProcAddress(wm, "mciSendStringW");
        if (pMci) {
            WCHAR buf[64] = { 0 };
            pMci(L"sysinfo all quantity", buf, 64, NULL);
            pMci(L"close all", NULL, 0, NULL);
            CHECK(1, "mciSendStringW close all survived");
        }
    }
}

/* =========================================================================
 * 4. pipe: multiple pending overlapped reads + live_pipe list + thread_gone (H65-DLK-07)
 * ========================================================================= */
struct pipe_ov_worker_ctx {
    HANDLE client;
    HANDLE ready_ev;
};

static DWORD WINAPI pipe_ov_reader_thread(LPVOID arg)
{
    struct pipe_ov_worker_ctx *c = (struct pipe_ov_worker_ctx *)arg;
    static char b1[16], b2[16];
    static OVERLAPPED ov1, ov2;
    memset(&ov1, 0, sizeof(ov1));
    memset(&ov2, 0, sizeof(ov2));
    ov1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD got = 0;
    /* Two consecutive pending overlapped reads hit both dq.reads.push_back sites (:5702 and :5663) */
    ReadFile(c->client, b1, sizeof(b1), &got, &ov1);
    ReadFile(c->client, b2, sizeof(b2), &got, &ov2);
    SetEvent(c->ready_ev);
    Sleep(30000);
    return 0;
}

static void test_pipe_paths(void)
{
    WCHAR name[128];
    swprintf(name, 128, L"\\\\.\\pipe\\titania_h65_dlk4_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  4, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov;
    memset(&cov, 0, sizeof(cov));
    cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &cov);

    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW(pipe) failed err=%lu", GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        WaitForSingleObject(cov.hEvent, 3000);

        /* Exercise intrusive live_pipe_add / live_pipe_remove with a batch of pipes */
        HANDLE extras[16];
        for (int i = 0; i < 16; i++) {
            HANDLE r = NULL, w = NULL;
            CreatePipe(&r, &w, NULL, 0);
            extras[i] = r;
            if (w) CloseHandle(w);
        }

        /* Pend 2 overlapped reads on worker thread and TerminateThread -> tt_pipe_thread_gone */
        struct pipe_ov_worker_ctx ctx = { cli, CreateEventW(NULL, FALSE, FALSE, NULL) };
        HANDLE wt = CreateThread(NULL, 0, pipe_ov_reader_thread, &ctx, 0, NULL);
        CHECK(wt != NULL, "CreateThread(pipe_ov_reader_thread) failed");
        if (wt) {
            WaitForSingleObject(ctx.ready_ev, 5000);
            TerminateThread(wt, 0);
            WaitForSingleObject(wt, 5000);
            CloseHandle(wt);
        }
        CloseHandle(ctx.ready_ev);

        /* Verify pipe still usable after thread_gone cancelled those pending reads */
        const char msg[] = "h65ok";
        DWORD nw = 0, nr = 0;
        OVERLAPPED wov, rov;
        memset(&wov, 0, sizeof(wov));
        memset(&rov, 0, sizeof(rov));
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        rov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL wok = WriteFile(srv, msg, 5, &nw, &wov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(srv, &wov, &nw, TRUE);
        char rbuf[16] = { 0 };
        BOOL rok = ReadFile(cli, rbuf, 5, &nr, &rov);
        if (!rok && GetLastError() == ERROR_IO_PENDING) rok = GetOverlappedResult(cli, &rov, &nr, TRUE);
        CHECK(wok && rok && nr == 5 && memcmp(rbuf, msg, 5) == 0,
              "pipe post-cancel I/O mismatch wok=%d rok=%d nr=%lu", wok, rok, nr);
        CloseHandle(wov.hEvent);
        CloseHandle(rov.hEvent);

        for (int i = 0; i < 16; i++) if (extras[i]) CloseHandle(extras[i]);
        CloseHandle(cli);
    }
    CloseHandle(cov.hEvent);
    CloseHandle(srv);
}

/* =========================================================================
 * 5. file_map + file_lock (>32 locks heap path & <=32 SBO path) + comm (H65-DLK-07)
 * ========================================================================= */
static void test_file_map_and_lock(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD dl = GetTempPathW(MAX_PATH, dir);
    CHECK(dl > 0 && dl < MAX_PATH, "GetTempPathW failed");
    swprintf(path, MAX_PATH, L"%s\\titania_h65_dlk4_%lu.bin", dir, (unsigned long)GetCurrentProcessId());

    HANDLE f1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f1 != INVALID_HANDLE_VALUE, "CreateFileW temp failed err=%lu", GetLastError());
    if (f1 == INVALID_HANDLE_VALUE) return;

    BYTE zeros[4096];
    memset(zeros, 0x5A, sizeof(zeros));
    DWORD nw = 0;
    WriteFile(f1, zeros, sizeof(zeros), &nw, NULL);

    /* Multiple mappings on same inode -> file_map_by_ino[key].push_back + file_map_by_obj */
    HANDLE m1 = CreateFileMappingW(f1, NULL, PAGE_READWRITE, 0, 4096, NULL);
    HANDLE m2 = CreateFileMappingW(f1, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(m1 && m2, "CreateFileMappingW failed");
    if (m1 && m2) {
        BYTE *v1 = (BYTE *)MapViewOfFile(m1, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        BYTE *v2 = (BYTE *)MapViewOfFile(m2, FILE_MAP_READ, 0, 0, 4096);
        CHECK(v1 && v2, "MapViewOfFile failed");
        if (v1 && v2) {
            v1[0] = 0xAB;
            CHECK(v2[0] == 0xAB, "file mapping shared view mismatch");
            UnmapViewOfFile(v2);
            UnmapViewOfFile(v1);
        }
        CloseHandle(m2);
        CloseHandle(m1);
    }

    /* File locks: acquire 40 disjoint locks (>32 SBO threshold) on f1 while f2 holds another lock,
     * then close f1 -> tt_flocks_release must release all 40 locks without aborting or leaking! */
    HANDLE f2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f2 != INVALID_HANDLE_VALUE, "CreateFileW f2 failed");
    if (f2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.Offset = 3000;
        CHECK(LockFileEx(f2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov) != 0,
              "f2 anchor lock failed");
        int locked = 0;
        for (DWORD i = 0; i < 40; i++) {
            memset(&ov, 0, sizeof(ov));
            ov.Offset = i * 32;
            if (LockFileEx(f1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov))
                locked++;
        }
        CHECK(locked == 40, "expected 40 locks on f1, got %d", locked);

        /* Close f1 -> triggers tt_flocks_release (>32 path) while f2 still holds its lock */
        CloseHandle(f1);
        f1 = INVALID_HANDLE_VALUE;

        /* Verify all 40 ranges are now unlocked and lockable by f2 */
        int reacquired = 0;
        for (DWORD i = 0; i < 40; i++) {
            memset(&ov, 0, sizeof(ov));
            ov.Offset = i * 32;
            if (LockFileEx(f2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov))
                reacquired++;
        }
        CHECK(reacquired == 40, "expected 40 reacquired locks on f2 after f1 close, got %d", reacquired);

        /* Also test <=32 SBO path on a fresh handle */
        HANDLE f3 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f3 != INVALID_HANDLE_VALUE) {
            memset(&ov, 0, sizeof(ov));
            ov.Offset = 3500;
            CHECK(LockFileEx(f3, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov) != 0,
                  "f3 SBO lock failed");
            CloseHandle(f3);
            memset(&ov, 0, sizeof(ov));
            ov.Offset = 3500;
            CHECK(LockFileEx(f2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov) != 0,
                  "f2 reacquire after f3 SBO close failed");
        }
        CloseHandle(f2);
    }
    if (f1 != INVALID_HANDLE_VALUE) CloseHandle(f1);
    DeleteFileW(path);

    /* comm: verify graceful open failure on non-existent COM99 without crash */
    HANDLE ch = CreateFileW(L"\\\\.\\COM99", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (ch != INVALID_HANDLE_VALUE) CloseHandle(ch);
    CHECK(1, "comm check completed");
}

/* =========================================================================
 * 6. com_runtime (CoRegisterClassObject + ROT) & audio (GetMixFormat) (H65-DLK-07)
 * ========================================================================= */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyObj;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = self;
        IUnknown_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((DummyObj *)self)->refs);
}
static ULONG WINAPI dummy_release(IUnknown *self)
{
    LONG r = InterlockedDecrement(&((DummyObj *)self)->refs);
    if (r == 0) free(self);
    return (ULONG)r;
}
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_com_and_audio(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    /* CoRegisterClassObject + CoRevokeClassObject (classes + classes_by_clsid) */
    DummyObj *obj = (DummyObj *)calloc(1, sizeof(DummyObj));
    obj->lpVtbl = &g_dummy_vtbl;
    obj->refs = 1;
    static const CLSID clsid_test = { 0x65d14401, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
    DWORD ck1 = 0, ck2 = 0;
    hr = CoRegisterClassObject(&clsid_test, (IUnknown *)obj, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck1);
    CHECK(SUCCEEDED(hr) && ck1 != 0, "CoRegisterClassObject #1 failed hr=0x%lx", (unsigned long)hr);
    hr = CoRegisterClassObject(&clsid_test, (IUnknown *)obj, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck2);
    CHECK(SUCCEEDED(hr) && ck2 != 0 && ck2 != ck1, "CoRegisterClassObject #2 failed hr=0x%lx", (unsigned long)hr);
    if (ck1) CHECK(SUCCEEDED(CoRevokeClassObject(ck1)), "CoRevokeClassObject #1 failed");
    if (ck2) CHECK(SUCCEEDED(CoRevokeClassObject(ck2)), "CoRevokeClassObject #2 failed");

    /* ROT Register + GetObject + Revoke (rot + rot_by_comp + rot_by_moniker) */
    IRunningObjectTable *rot = NULL;
    hr = GetRunningObjectTable(0, &rot);
    CHECK(SUCCEEDED(hr) && rot != NULL, "GetRunningObjectTable failed hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rot) {
        IMoniker *mk = NULL;
        hr = CreateItemMoniker(L"!", L"TitaniaH65Dlk4Item", &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateItemMoniker failed hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mk) {
            DWORD rck = 0;
            hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)obj, mk, &rck);
            CHECK(SUCCEEDED(hr) && rck != 0, "ROT::Register failed hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && rck) {
                IUnknown *got = NULL;
                hr = IRunningObjectTable_GetObject(rot, mk, &got);
                CHECK(SUCCEEDED(hr) && got != NULL, "ROT::GetObject failed hr=0x%lx", (unsigned long)hr);
                if (got) IUnknown_Release(got);
                CHECK(SUCCEEDED(IRunningObjectTable_Revoke(rot, rck)), "ROT::Revoke failed");
            }
            IMoniker_Release(mk);
        }
        IRunningObjectTable_Release(rot);
    }
    IUnknown_Release((IUnknown *)obj);

    /* Audio: MMDeviceEnumerator -> Default endpoint -> IAudioClient::GetMixFormat (be.devs + mix_rates) */
    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance(MMDeviceEnumerator) failed hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && en) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint failed hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dev) {
            IAudioClient *ac = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
            CHECK(SUCCEEDED(hr) && ac != NULL, "IMMDevice::Activate(IAudioClient) failed hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ac) {
                WAVEFORMATEX *wfx = NULL;
                hr = IAudioClient_GetMixFormat(ac, &wfx);
                CHECK(SUCCEEDED(hr) && wfx != NULL, "GetMixFormat failed hr=0x%lx", (unsigned long)hr);
                if (wfx) CoTaskMemFree(wfx);
                IAudioClient_Release(ac);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    CoUninitialize();
}

int main(void)
{
    test_dnsapi_custom_alloc();
    test_pvc_drain();
    test_menu_propsheet_mci();
    test_pipe_paths();
    test_file_map_and_lock();
    test_com_and_audio();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H65_P2_DLK4_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H65_P2_DLK4_1440 OK (%d checks)\n", g_checks);
    return 0;
}
