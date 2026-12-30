/*
 * Focused regression tests for Bug Hunt 54 P1/P2 Disjoint Perf + NoStop Cleanup Wave:
 *   H54-PRF-05: WINAPI dispatchers in d3dkmt, gdi_text, iocp, threadpool, user32_misc
 *   H54-PRF-07: WINAPI dispatchers in p3_kernel_sat, tapi32, msxml, p4_com_classes, hid, p3_nobuiltin_c
 *   H54-PRF-08: Shared GDI lock readers GetPath (incl. G_MEMDC fast_mu), GetICMProfileW/A
 *   H54-PRF-10: O(1) swap-and-pop on file_lock wait lists (multi-waiter out-of-order cancel)
 *   H54-DLK-09: NoStop/NoSuspend heap & vector cleanup (ddraw, advapi32_ext, comsvcs, threadpool, iocp)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

/* ---- 1. H54-PRF-08: Shared GDI readers (GetPath + GetICMProfileW/A) ---- */
typedef struct {
    HDC dc;
    volatile LONG stop;
    volatile LONG bad;
} gdi_race_ctx;

static DWORD WINAPI gdi_getpath_reader_thread(void *arg)
{
    gdi_race_ctx *c = (gdi_race_ctx *)arg;
    POINT pts[16];
    BYTE types[16];
    WCHAR wbuf[260];
    char abuf[260];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        int n = GetPath(c->dc, pts, types, 16);
        if (n >= 0 && n != 3) InterlockedIncrement(&c->bad);
        DWORD wn = 260;
        if (!GetICMProfileW(c->dc, &wn, wbuf) || wn == 0) InterlockedIncrement(&c->bad);
        DWORD an = 260;
        if (!GetICMProfileA(c->dc, &an, abuf) || an == 0) InterlockedIncrement(&c->bad);
    }
    return 0;
}

static void test_gdi_shared_readers(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (!dc) return;

    /* GetICMProfileW / A size query, buffer copy, and invalid DC */
    DWORD wn = 0;
    SetLastError(0);
    CHECK(!GetICMProfileW(dc, &wn, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wn > 10,
          "GetICMProfileW size query wn=%lu", (unsigned long)wn);
    WCHAR wbuf[260];
    DWORD wn2 = 260;
    CHECK(GetICMProfileW(dc, &wn2, wbuf) && wn2 == wn && wcsstr(wbuf, L"sRGB") != NULL,
          "GetICMProfileW copy failed");

    DWORD an = 0;
    SetLastError(0);
    CHECK(!GetICMProfileA(dc, &an, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && an > 10,
          "GetICMProfileA size query an=%lu", (unsigned long)an);
    char abuf[260];
    DWORD an2 = 260;
    CHECK(GetICMProfileA(dc, &an2, abuf) && an2 == an && strstr(abuf, "sRGB") != NULL,
          "GetICMProfileA copy failed");

    DWORD dummy = 260;
    SetLastError(0);
    CHECK(!GetICMProfileW((HDC)(ULONG_PTR)0x12345, &dummy, wbuf) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetICMProfileW invalid DC");
    CHECK(!GetICMProfileA((HDC)(ULONG_PTR)0x12345, &dummy, abuf) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetICMProfileA invalid DC");

    /* GetPath on closed path in G_MEMDC */
    CHECK(BeginPath(dc), "BeginPath failed");
    CHECK(MoveToEx(dc, 10, 20, NULL), "MoveToEx failed");
    CHECK(LineTo(dc, 30, 40), "LineTo 1 failed");
    CHECK(LineTo(dc, 50, 60), "LineTo 2 failed");
    CHECK(EndPath(dc), "EndPath failed");

    int cnt = GetPath(dc, NULL, NULL, 0);
    CHECK(cnt == 3, "GetPath count=%d (expected 3)", cnt);
    POINT pts[4];
    BYTE types[4];
    memset(pts, 0, sizeof pts);
    memset(types, 0, sizeof types);
    int got = GetPath(dc, pts, types, 4);
    CHECK(got == 3 && pts[0].x == 10 && pts[0].y == 20 && pts[2].x == 50 && pts[2].y == 60,
          "GetPath points mismatch got=%d (%ld,%ld)->(%ld,%ld)", got, pts[0].x, pts[0].y, pts[2].x, pts[2].y);

    /* Concurrent shared readers + memdc_shared_lock MoveToEx */
    gdi_race_ctx rc = { dc, 0, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, gdi_getpath_reader_thread, &rc, 0, NULL);
    th[1] = CreateThread(NULL, 0, gdi_getpath_reader_thread, &rc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        POINT oldp;
        MoveToEx(dc, i & 63, (i * 3) & 63, &oldp);
    }
    InterlockedExchange(&rc.stop, 1);
    for (int i = 0; i < 2; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    CHECK(rc.bad == 0, "concurrent GDI shared reader errors=%ld", (long)rc.bad);
    DeleteDC(dc);
}

/* ---- 2. H54-PRF-05: GDI Font, User32, IOCP, Threadpool, D3DKMT ---- */
static void test_gdi_fonts_and_user32(void)
{
    HFONT f1 = CreateFontA(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, "Arial");
    CHECK(f1 != NULL, "CreateFontA failed");
    LOGFONTW lfw;
    memset(&lfw, 0, sizeof lfw);
    if (f1) {
        CHECK(GetObjectW(f1, sizeof lfw, &lfw) > 0 && wcscmp(lfw.lfFaceName, L"Arial") == 0,
              "CreateFontA face mismatch");
        DeleteObject(f1);
    }
    HFONT f2 = CreateFontW(18, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Courier New");
    CHECK(f2 != NULL, "CreateFontW failed");
    if (f2) DeleteObject(f2);

    LOGFONTA lfa;
    memset(&lfa, 0, sizeof lfa);
    lfa.lfHeight = 14;
    strcpy(lfa.lfFaceName, "Tahoma");
    HFONT f3 = CreateFontIndirectA(&lfa);
    CHECK(f3 != NULL, "CreateFontIndirectA failed");
    if (f3) DeleteObject(f3);

    ENUMLOGFONTEXDVA elfa;
    memset(&elfa, 0, sizeof elfa);
    elfa.elfEnumLogfontEx.elfLogFont = lfa;
    strcpy((char *)elfa.elfEnumLogfontEx.elfFullName, "Tahoma Regular");
    HFONT f4 = CreateFontIndirectExA(&elfa);
    CHECK(f4 != NULL, "CreateFontIndirectExA failed");
    if (f4) DeleteObject(f4);

    /* user32_misc: WindowFromPoint / ChildWindowFromPointEx / RealChildWindowFromPoint */
    HWND hw = CreateWindowExA(0, "STATIC", "h54", WS_POPUP | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExA failed");
    if (hw) {
        HWND ch = CreateWindowExA(0, "STATIC", "ch", WS_CHILD | WS_VISIBLE, 10, 10, 40, 40, hw, NULL, NULL, NULL);
        POINT pt = { 20, 20 };
        HWND hit1 = ChildWindowFromPointEx(hw, pt, CWP_ALL);
        HWND hit2 = RealChildWindowFromPoint(hw, pt);
        CHECK(hit1 == ch && hit2 == ch, "ChildFromPoint mismatch hit1=%p hit2=%p ch=%p", hit1, hit2, ch);
        POINT spt = { 30, 30 };
        (void)WindowFromPoint(spt);
        if (ch) DestroyWindow(ch);
        DestroyWindow(hw);
    }
}

static volatile LONG g_tp_cb_ran = 0;
static volatile LONG g_tp_fin_ran = 0;
static volatile LONG g_tp_long_ok = 0;

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    if (CallbackMayRunLong(inst)) InterlockedIncrement(&g_tp_long_ok);
    InterlockedIncrement(&g_tp_cb_ran);
}

static void CALLBACK tp_fin_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_fin_ran);
}

static void CALLBACK legacy_wait_cb(void *ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    SetEvent((HANDLE)ctx);
}

static void test_iocp_and_threadpool(void)
{
    /* NtCreateIoCompletion / NtCreateWaitCompletionPacket / NtAssociate / NtCancel */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pNtCreateIoCompletion)(HANDLE *, ACCESS_MASK, void *, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, void *);
    typedef NTSTATUS_ (WINAPI *pNtAssociateWaitCompletionPacket)(HANDLE, HANDLE, HANDLE, void *, void *, NTSTATUS_, ULONG_PTR, BOOLEAN *);
    typedef NTSTATUS_ (WINAPI *pNtCancelWaitCompletionPacket)(HANDLE, BOOLEAN);
    typedef NTSTATUS_ (WINAPI *pNtCancelIoFile)(HANDLE, IO_STATUS_BLOCK_ *);
    typedef NTSTATUS_ (WINAPI *pNtCancelIoFileEx)(HANDLE, IO_STATUS_BLOCK_ *, IO_STATUS_BLOCK_ *);
    typedef NTSTATUS_ (WINAPI *pNtReadFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);

    pNtCreateIoCompletion fCreateIocp = (pNtCreateIoCompletion)(void *)GetProcAddress(nt, "NtCreateIoCompletion");
    pNtCreateWaitCompletionPacket fCreateWcp = (pNtCreateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    pNtAssociateWaitCompletionPacket fAssocWcp = (pNtAssociateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtAssociateWaitCompletionPacket");
    pNtCancelWaitCompletionPacket fCancelWcp = (pNtCancelWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCancelWaitCompletionPacket");
    pNtCancelIoFile fCancelIo = (pNtCancelIoFile)(void *)GetProcAddress(nt, "NtCancelIoFile");
    pNtCancelIoFileEx fCancelIoEx = (pNtCancelIoFileEx)(void *)GetProcAddress(nt, "NtCancelIoFileEx");
    pNtReadFile fNtRead = (pNtReadFile)(void *)GetProcAddress(nt, "NtReadFile");

    HANDLE iocp = NULL, wcp = NULL, ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(fCreateIocp && fCreateIocp(&iocp, 0x1F0003, NULL, 1) == 0 && iocp != NULL, "NtCreateIoCompletion failed");
    CHECK(fCreateWcp && fCreateWcp(&wcp, 0x1F0001, NULL) == 0 && wcp != NULL, "NtCreateWaitCompletionPacket failed");
    if (iocp && wcp && ev && fAssocWcp && fCancelWcp) {
        BOOLEAN already = 1;
        NTSTATUS_ st = fAssocWcp(wcp, iocp, ev, (void *)0x11, (void *)0x22, 0, 7, &already);
        CHECK(st == 0 && already == 0, "NtAssociateWaitCompletionPacket st=0x%lx already=%u", (unsigned long)st, (unsigned)already);
        st = fCancelWcp(wcp, TRUE);
        CHECK(st == 0, "NtCancelWaitCompletionPacket st=0x%lx", (unsigned long)st);
    }
    if (wcp) CloseHandle(wcp);
    if (iocp) CloseHandle(iocp);
    if (ev) CloseHandle(ev);

    /* NtCancelIoFileEx with pending NtReadFile on overlapped named pipe -> exercises UnwindNtPins (H54-DLK-09) */
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\h54_ntpin_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE && fNtRead && fCancelIoEx && fCancelIo) {
        IO_STATUS_BLOCK_ rio = { {0}, 0 }, cio = { {0}, 0 };
        char rbuf[32];
        HANDLE rev = CreateEventA(NULL, TRUE, FALSE, NULL);
        NTSTATUS_ rst = fNtRead(cli, rev, NULL, NULL, &rio, rbuf, sizeof rbuf, NULL, NULL);
        CHECK(rst == 0x103, "NtReadFile pending st=0x%lx", (unsigned long)rst);
        NTSTATUS_ cst = fCancelIoEx(cli, &rio, &cio);
        CHECK(cst == 0, "NtCancelIoFileEx st=0x%lx", (unsigned long)cst);
        WaitForSingleObject(rev, 2000);
        CHECK(fCancelIo(cli, &cio) == 0, "NtCancelIoFile st");
        CHECK(CancelIo(cli), "CancelIo failed");
        CloseHandle(rev);
    }
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);

    /* Threadpool: CleanupGroup + FinalizationCallback + CallbackMayRunLong + RegisterWait/UnregisterWaitEx */
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL, "CreateThreadpoolCleanupGroup failed");
    if (cg) {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
        /* Also set FinalizationCallback (offset in TP_CALLBACK_ENVIRON) via v3 env */
        env.FinalizationCallback = tp_fin_cb;
        PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
        CHECK(w != NULL, "CreateThreadpoolWork failed");
        if (w) SubmitThreadpoolWork(w);
        CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
        CloseThreadpoolCleanupGroup(cg);
        DestroyThreadpoolEnvironment(&env);
        CHECK(g_tp_cb_ran == 1 && g_tp_fin_ran == 1 && g_tp_long_ok == 1,
              "TP work/fin/long mismatch cb=%ld fin=%ld long=%ld",
              (long)g_tp_cb_ran, (long)g_tp_fin_ran, (long)g_tp_long_ok);
    }

    HANDLE wev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wh = NULL;
    CHECK(RegisterWaitForSingleObject(&wh, wev, legacy_wait_cb, done, 5000, WT_EXECUTEONLYONCE) && wh != NULL,
          "RegisterWaitForSingleObject failed");
    if (wh) {
        SetEvent(wev);
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "legacy wait callback timeout");
        CHECK(UnregisterWaitEx(wh, INVALID_HANDLE_VALUE), "UnregisterWaitEx failed");
    }
    CloseHandle(wev);
    CloseHandle(done);
}

/* ---- 3. H54-PRF-10: file_lock multi-waiter swap-and-pop ---- */
static void test_file_lock_swap_and_pop(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(path, sizeof path, "%sh54_flock_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "file_lock open failed");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED o0 = {0};
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &o0), "initial lock failed");
        OVERLAPPED ovs[4];
        HANDLE evs[4];
        for (int i = 0; i < 4; i++) {
            memset(&ovs[i], 0, sizeof ovs[i]);
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ovs[i].hEvent = evs[i];
            BOOL ok = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ovs[i]);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "LockFileEx waiter %d expected pending", i);
        }
        /* Cancel out-of-order: index 1 (middle), index 0 (first), index 3 (last), index 2 (remaining) */
        int order[4] = { 1, 0, 3, 2 };
        for (int k = 0; k < 4; k++) {
            int idx = order[k];
            CHECK(CancelIoEx(h2, &ovs[idx]), "CancelIoEx(%d) failed", idx);
            CHECK(WaitForSingleObject(evs[idx], 3000) == WAIT_OBJECT_0, "wait cancelled %d timeout", idx);
            DWORD br = 0;
            BOOL res = GetOverlappedResult(h2, &ovs[idx], &br, FALSE);
            CHECK(!res && GetLastError() == ERROR_OPERATION_ABORTED, "waiter %d expected ABORTED", idx);
            CloseHandle(evs[idx]);
        }
        CHECK(UnlockFileEx(h1, 0, 64, 0, &o0), "UnlockFileEx failed");
    }
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    DeleteFileA(path);
}

/* ---- 4. H54-PRF-07 + H54-DLK-09: Subsystems, ddraw, advapi32_ext, comsvcs ---- */
static volatile LONG g_dd_cb_count = 0;
static BOOL WINAPI dd_enum_cb_a(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx)
{
    (void)g; (void)ctx;
    if (desc && desc[0] && name && name[0]) InterlockedIncrement(&g_dd_cb_count);
    return TRUE;
}
static BOOL WINAPI dd_enum_ex_cb_a(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx, HMONITOR hm)
{
    (void)g; (void)ctx; (void)hm;
    if (desc && desc[0] && name && name[0]) InterlockedIncrement(&g_dd_cb_count);
    return TRUE;
}

typedef struct { const char *data; ULONG len; ULONG pos; } efs_io_ctx;
static DWORD WINAPI efs_import_cb(PBYTE pbData, PVOID pvCtx, PULONG ulLen)
{
    efs_io_ctx *c = (efs_io_ctx *)pvCtx;
    if (c->pos >= c->len) { *ulLen = 0; return ERROR_SUCCESS; }
    ULONG n = c->len - c->pos;
    if (n > *ulLen) n = *ulLen;
    memcpy(pbData, c->data + c->pos, n);
    c->pos += n;
    *ulLen = n;
    return ERROR_SUCCESS;
}
static DWORD WINAPI efs_export_cb(PBYTE pbData, PVOID pvCtx, ULONG ulLen)
{
    efs_io_ctx *c = (efs_io_ctx *)pvCtx;
    if (ulLen > 0) {
        if (c->pos + ulLen <= c->len && memcmp(pbData, c->data + c->pos, ulLen) == 0)
            c->pos += ulLen;
    }
    return ERROR_SUCCESS;
}

static void test_subsystems_and_dlk09(void)
{
    /* ddraw: DirectDrawEnumerateA / ExA (H54-DLK-09) */
    HMODULE ddraw = LoadLibraryA("ddraw.dll");
    if (ddraw) {
        typedef HRESULT (WINAPI *pDDEnumA)(void *, void *);
        typedef HRESULT (WINAPI *pDDEnumExA)(void *, void *, DWORD);
        pDDEnumA f1 = (pDDEnumA)(void *)GetProcAddress(ddraw, "DirectDrawEnumerateA");
        pDDEnumExA f2 = (pDDEnumExA)(void *)GetProcAddress(ddraw, "DirectDrawEnumerateExA");
        if (f1) CHECK(f1((void *)dd_enum_cb_a, NULL) == S_OK, "DirectDrawEnumerateA failed");
        if (f2) CHECK(f2((void *)dd_enum_ex_cb_a, NULL, 0) == S_OK, "DirectDrawEnumerateExA failed");
        CHECK(g_dd_cb_count == 2, "ddraw enum callbacks=%ld (expected 2)", (long)g_dd_cb_count);
    }

    /* advapi32_ext: OpenEncryptedFileRawW + Write/ReadEncryptedFileRaw (H54-DLK-09) */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (adv) {
        typedef DWORD (WINAPI *pOpenEfsW)(LPCWSTR, ULONG, PVOID *);
        typedef DWORD (WINAPI *pWriteEfs)(void *, PVOID, PVOID);
        typedef DWORD (WINAPI *pReadEfs)(void *, PVOID, PVOID);
        typedef void  (WINAPI *pCloseEfs)(PVOID);
        pOpenEfsW fOpen = (pOpenEfsW)(void *)GetProcAddress(adv, "OpenEncryptedFileRawW");
        pWriteEfs fWrite = (pWriteEfs)(void *)GetProcAddress(adv, "WriteEncryptedFileRaw");
        pReadEfs  fRead  = (pReadEfs)(void *)GetProcAddress(adv, "ReadEncryptedFileRaw");
        pCloseEfs fClose = (pCloseEfs)(void *)GetProcAddress(adv, "CloseEncryptedFileRaw");
        if (fOpen && fWrite && fRead && fClose) {
            WCHAR wtmp[MAX_PATH], wpath[MAX_PATH];
            GetTempPathW(MAX_PATH, wtmp);
            swprintf(wpath, MAX_PATH, L"%sh54_efs_%lu.bin", wtmp, (unsigned long)GetCurrentProcessId());
            const char payload[] = "H54-DLK-09-EncryptedFileRaw-Payload";
            void *ctx = NULL;
            DWORD err = fOpen(wpath, 1 /* CREATE_FOR_IMPORT */, &ctx);
            CHECK(err == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW(IMPORT) err=%lu", (unsigned long)err);
            if (ctx) {
                efs_io_ctx wctx = { payload, (ULONG)sizeof(payload), 0 };
                CHECK(fWrite((void *)efs_import_cb, &wctx, ctx) == ERROR_SUCCESS, "WriteEncryptedFileRaw failed");
                fClose(ctx);
            }
            ctx = NULL;
            err = fOpen(wpath, 0 /* EXPORT */, &ctx);
            CHECK(err == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW(EXPORT) err=%lu", (unsigned long)err);
            if (ctx) {
                efs_io_ctx rctx = { payload, (ULONG)sizeof(payload), 0 };
                CHECK(fRead((void *)efs_export_cb, &rctx, ctx) == ERROR_SUCCESS && rctx.pos == (ULONG)sizeof(payload),
                      "ReadEncryptedFileRaw mismatch pos=%lu", (unsigned long)rctx.pos);
                fClose(ctx);
            }
            DeleteFileW(wpath);
        }
    }

    /* comsvcs: CoEnterServiceDomain / CoLeaveServiceDomain (H54-DLK-09) */
    HMODULE comsvcs = LoadLibraryA("comsvcs.dll");
    if (comsvcs && SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        typedef HRESULT (WINAPI *pEnterSD)(IUnknown *);
        typedef void    (WINAPI *pLeaveSD)(IUnknown *);
        pEnterSD fEnter = (pEnterSD)(void *)GetProcAddress(comsvcs, "CoEnterServiceDomain");
        pLeaveSD fLeave = (pLeaveSD)(void *)GetProcAddress(comsvcs, "CoLeaveServiceDomain");
        static const GUID CLSID_CServiceConfig_ = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
        IUnknown *cfg = NULL;
        HRESULT chr = CoCreateInstance(&CLSID_CServiceConfig_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&cfg);
        CHECK(SUCCEEDED(chr) && cfg != NULL, "CoCreateInstance(CServiceConfig) hr=0x%lx", (unsigned long)chr);
        if (fEnter && fLeave && cfg) {
            CHECK(fEnter(cfg) == S_OK, "CoEnterServiceDomain 1 failed");
            CHECK(fEnter(cfg) == S_OK, "CoEnterServiceDomain 2 failed");
            fLeave(NULL);
            fLeave(NULL); /* pops last frame -> retires & drains ServiceDomainSlot off-NoStop */
        }
        if (cfg) cfg->lpVtbl->Release(cfg);
        CoUninitialize();
    }

    /* H54-PRF-07: tapi32, hid, dxdiagn, chakra/jscript9, msxml6 */
    HMODULE tapi = LoadLibraryA("tapi32.dll");
    if (tapi) {
        typedef LONG (WINAPI *pLineClose)(DWORD);
        typedef LONG (WINAPI *pMmcGet)(DWORD, void *);
        pLineClose fClose = (pLineClose)(void *)GetProcAddress(tapi, "lineClose");
        pMmcGet fMmc = (pMmcGet)(void *)GetProcAddress(tapi, "MMCGetLineInfo");
        if (fClose) CHECK(fClose(0) == (LONG)0x80000050, "tapi lineClose uninit");
        if (fMmc) CHECK(fMmc(0xdeadbeef, NULL) == (LONG)0x80000014, "tapi MMCGetLineInfo invalid");
    }

    HMODULE hid = LoadLibraryA("hid.dll");
    if (hid) {
        typedef void (WINAPI *pGetGuid)(GUID *);
        typedef BOOLEAN (WINAPI *pGetFeat)(HANDLE, void *, ULONG);
        pGetGuid fGuid = (pGetGuid)(void *)GetProcAddress(hid, "HidD_GetHidGuid");
        pGetFeat fFeat = (pGetFeat)(void *)GetProcAddress(hid, "HidD_GetFeature");
        GUID g;
        memset(&g, 0, sizeof g);
        if (fGuid) { fGuid(&g); CHECK(g.Data1 == 0x4D1E55B2u, "HidD_GetHidGuid mismatch"); }
        if (fFeat) {
            BYTE buf[8];
            SetLastError(0);
            CHECK(!fFeat((HANDLE)(ULONG_PTR)0x9999, buf, sizeof buf) && GetLastError() == ERROR_INVALID_HANDLE,
                  "HidD_GetFeature invalid handle");
        }
    }

    HMODULE dxdiag = LoadLibraryA("dxdiagn.dll");
    if (dxdiag) {
        typedef HRESULT (WINAPI *pDGCO)(const GUID *, const GUID *, void **);
        pDGCO fDgco = (pDGCO)(void *)GetProcAddress(dxdiag, "DllGetClassObject");
        if (fDgco) {
            GUID zero = {0};
            void *out = (void *)1;
            HRESULT hr = fDgco(&zero, &IID_IClassFactory, &out);
            CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && out == NULL, "dxdiagn DllGetClassObject hr=0x%lx", (unsigned long)hr);
        }
    }

    HMODULE chakra = LoadLibraryA("chakra.dll");
    if (chakra) {
        typedef unsigned (WINAPI *pJsHasExc)(BYTE *);
        pJsHasExc fHasExc = (pJsHasExc)(void *)GetProcAddress(chakra, "JsHasException");
        if (fHasExc) {
            BYTE b = 1;
            unsigned rc = fHasExc(&b);
            CHECK(rc != 0, "JsHasException without context should fail (rc=%u)", rc);
        }
    }

    /* msxml6: NodeDocHold + PolicyScope */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        static const GUID CLSID_DOMDoc60 = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
        static const GUID IID_IDispatch_ = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        IDispatch *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DOMDoc60, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch_, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%lx", (unsigned long)hr);
        if (doc) {
            LPOLESTR nm = (LPOLESTR)L"loadXML";
            DISPID did = 0;
            hr = doc->lpVtbl->GetIDsOfNames(doc, &IID_NULL, &nm, 1, 0, &did);
            CHECK(SUCCEEDED(hr), "DOMDocument60 GetIDsOfNames(loadXML) hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                VARIANT arg, res;
                VariantInit(&arg);
                VariantInit(&res);
                arg.vt = VT_BSTR;
                arg.bstrVal = SysAllocString(L"<root><item>ok</item></root>");
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                hr = doc->lpVtbl->Invoke(doc, did, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(SUCCEEDED(hr) && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE,
                      "DOMDocument60 loadXML failed hr=0x%lx", (unsigned long)hr);
                VariantClear(&arg);
                VariantClear(&res);
            }
            doc->lpVtbl->Release(doc);
        }
        CoUninitialize();
    }
}

int main(void)
{
    test_gdi_shared_readers();
    test_gdi_fonts_and_user32();
    test_iocp_and_threadpool();
    test_file_lock_swap_and_pop();
    test_subsystems_and_dlk09();
    if (g_fail) {
        fprintf(stderr, "TEST_H54_P1_PERF_DLK9_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H54_P1_PERF_DLK9_1440 OK\n");
    return 0;
}
