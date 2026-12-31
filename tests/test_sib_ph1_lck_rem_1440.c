/*
 * Regression test for SIB-PH1-LCK-07 remaining (mfsource.cpp FileByteStream::Flush,
 * wmvcore.cpp Writer::Flush) and SIB-PH1-LCK-08 remaining (xwindow.cpp table_ready/claim_table):
 *   1. Concurrent cold xwindow table_ready() init across 8 threads (no crash/leak).
 *   2. xwindow claim_table() & cold-process table_ready() SuspendThread responsiveness while
 *      table[0].word == INITIALIZING (~0ULL) (must not hold table_lock across usleep/sweep).
 *   3. MFCreateFile FileByteStream::Flush off-lock sync, parity (read-only, post-Close),
 *      concurrent Flush + Read/Write + SuspendThread, Flush vs Close race, TerminateThread unwind.
 *   4. WMCreateWriter IWMWriter::Flush off-lock sync, pre-BeginWriting, concurrent Flush +
 *      SuspendThread, TerminateThread unwind, and valid ASF output.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfidl.h>
#include <wmsdk.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

typedef INT_PTR (WINAPI *pfn_TitaniaXmTest)(int what, HWND h, const void *in, UINT n,
                                            void *out, UINT outmax, UINT_PTR a, UINT_PTR b);
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateFile)(MF_FILE_ACCESSMODE, MF_FILE_OPENMODE, MF_FILE_FLAGS,
                                           LPCWSTR, IMFByteStream **);
typedef HRESULT (WINAPI *pfn_WMCreateWriter)(IUnknown *, IWMWriter **);

/* ------------------------------------------------------------------ child-init mode */

static DWORD WINAPI child_init_worker(LPVOID arg)
{
    HANDLE ready_ev = (HANDLE)arg;
    SetEvent(ready_ev);
    /* First xwindow call in this fresh process: enters table_ready() -> claim_table(). */
    (void)IsWindow((HWND)(uintptr_t)0x10020);
    return 0;
}

static int run_child_init(const wchar_t *ev_name)
{
    HANDLE done_ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (!done_ev) {
        fprintf(stderr, "child: OpenEventW failed (%lu)\n", GetLastError());
        return 10;
    }
    HANDLE ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, child_init_worker, ready_ev, 0, NULL);
    if (!th) {
        SetEvent(done_ev);
        CloseHandle(done_ev);
        return 11;
    }
    WaitForSingleObject(ready_ev, 2000);
    /* Give worker time to enter claim_table()'s INITIALIZING usleep(1000) loop. */
    Sleep(45);

    ULONGLONG t0 = GetTickCount64();
    DWORD prev = SuspendThread(th);
    ULONGLONG dt = GetTickCount64() - t0;
    DWORD rprev = (prev != (DWORD)-1) ? ResumeThread(th) : (DWORD)-1;

    /* Release parent so it restores slot 0 immediately instead of waiting out 1 s. */
    SetEvent(done_ev);
    CloseHandle(done_ev);

    int rc = 0;
    if (prev != 0) {
        fprintf(stderr, "child: SuspendThread returned %lu (gle=%lu)\n", prev, GetLastError());
        rc = 12;
    }
    if (dt >= 250) {
        fprintf(stderr, "child: SuspendThread stalled %llu ms during cold table_ready/claim_table\n",
                (unsigned long long)dt);
        rc = 13;
    }
    if (rprev != 1) {
        fprintf(stderr, "child: ResumeThread returned %lu\n", rprev);
        rc = 14;
    }
    if (WaitForSingleObject(th, 5000) != WAIT_OBJECT_0) {
        fprintf(stderr, "child: worker did not finish after slot 0 restore\n");
        rc = 15;
    }
    CloseHandle(th);
    CloseHandle(ready_ev);

    /* Confirm HWND table works cleanly after recovery. */
    HWND hw = CreateWindowExW(0, L"STATIC", L"child_ok", WS_POPUP, 0, 0, 16, 16,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!hw || !IsWindow(hw)) {
        fprintf(stderr, "child: CreateWindowExW/IsWindow failed after recovery\n");
        rc = 16;
    }
    if (hw) DestroyWindow(hw);
    return rc;
}

/* ------------------------------------------------------------------ Test 1: concurrent cold xwindow init */

static HANDLE g_xw_start;

static DWORD WINAPI xw_race_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    if (WaitForSingleObject(g_xw_start, 5000) != WAIT_OBJECT_0) {
        InterlockedIncrement(&g_fail);
        return 1;
    }
    HWND wins[4];
    for (int i = 0; i < 4; i++) {
        wins[i] = CreateWindowExW(0, L"STATIC", L"xw_race", WS_POPUP, id * 2, i * 2, 8, 8,
                                  NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(wins[i] != NULL, "xw_race[%d][%d] CreateWindowExW failed (gle=%lu)", id, i, GetLastError());
        if (wins[i]) CHECK(IsWindow(wins[i]), "xw_race[%d][%d] IsWindow false", id, i);
    }
    for (int i = 0; i < 4; i++) {
        if (wins[i]) {
            CHECK(DestroyWindow(wins[i]), "xw_race[%d][%d] DestroyWindow failed", id, i);
            CHECK(!IsWindow(wins[i]), "xw_race[%d][%d] still valid after destroy", id, i);
        }
    }
    return 0;
}

static void test_xwindow_concurrent_init(void)
{
    g_xw_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_xw_start != NULL, "CreateEventW failed");
    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        th[i] = CreateThread(NULL, 0, xw_race_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread[%d] failed", i);
    }
    Sleep(20);
    SetEvent(g_xw_start);
    DWORD wr = WaitForMultipleObjects(8, th, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "concurrent xwindow init wait failed (%lu)", wr);
    for (int i = 0; i < 8; i++) {
        if (th[i]) CloseHandle(th[i]);
    }
    CloseHandle(g_xw_start);
}

/* ------------------------------------------------------------------ Test 2: xwindow claim_table & cold table_ready SuspendThread */

struct reclaim_ctx {
    pfn_TitaniaXmTest xm;
    HANDLE ready_ev;
};

static DWORD WINAPI reclaim_worker(LPVOID arg)
{
    struct reclaim_ctx *c = (struct reclaim_ctx *)arg;
    SetEvent(c->ready_ev);
    c->xm(4, NULL, NULL, 0, NULL, 0, 0, 0);
    return 0;
}

static void test_xwindow_claim_suspend(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_TitaniaXmTest xm = u32 ? (pfn_TitaniaXmTest)(void *)GetProcAddress(u32, "TitaniaXmTest") : NULL;
    CHECK(xm != NULL, "TitaniaXmTest export missing");
    if (!xm) return;

    uint64_t orig[2] = { 0, 0 }, cur[2] = { 0, 0 };
    INT_PTR r = xm(3, NULL, NULL, 0, orig, sizeof orig, 0, 0);
    CHECK(r == 1 && orig[0] != 0, "TitaniaXmTest slot 0 read failed (r=%lld, word=%llu)",
          (long long)r, (unsigned long long)orig[0]);
    if (r != 1 || !orig[0]) return;

    /* 2a: in-process claim_table() while slot 0 == INITIALIZING */
    uint64_t init_val[2] = { ~0ULL, orig[1] };
    CHECK(xm(3, NULL, init_val, sizeof init_val, cur, sizeof cur, 0, 0) == 1, "set slot0 INITIALIZING failed");

    struct reclaim_ctx rc = { xm, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, reclaim_worker, &rc, 0, NULL);
    CHECK(th != NULL, "reclaim_worker CreateThread failed");
    WaitForSingleObject(rc.ready_ev, 2000);
    Sleep(35);

    ULONGLONG t0 = GetTickCount64();
    DWORD prev = SuspendThread(th);
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(prev == 0, "in-process claim_table SuspendThread prev=%lu", prev);
    CHECK(dt < 250, "in-process claim_table SuspendThread stalled %llu ms", (unsigned long long)dt);
    if (prev != (DWORD)-1) {
        CHECK(ResumeThread(th) == 1, "in-process claim_table ResumeThread failed");
    }

    /* Restore slot 0 so worker finishes immediately. */
    CHECK(xm(3, NULL, orig, sizeof orig, cur, sizeof cur, 0, 0) == 1, "restore slot0 failed");
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "reclaim_worker did not exit");
    CloseHandle(th);
    CloseHandle(rc.ready_ev);

    /* 2b: fresh child process entering cold table_ready() -> claim_table() while slot 0 == INITIALIZING */
    wchar_t ev_name[96];
    swprintf(ev_name, 96, L"Local\\sib_ph1_lck_rem_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE done_ev = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(done_ev != NULL, "CreateEventW(%ls) failed", ev_name);

    wchar_t self_path[MAX_PATH], cmd[MAX_PATH + 128];
    DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameW failed");
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --child-init %ls", self_path, ev_name);

    CHECK(xm(3, NULL, init_val, sizeof init_val, cur, sizeof cur, 0, 0) == 1, "set slot0 INITIALIZING (child) failed");

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW child failed (gle=%lu)", GetLastError());
    if (ok) {
        DWORD wr = WaitForSingleObject(done_ev, 4000);
        CHECK(wr == WAIT_OBJECT_0, "child did not signal done_ev (%lu)", wr);
        /* Always restore slot 0 so child's worker exits promptly. */
        CHECK(xm(3, NULL, orig, sizeof orig, cur, sizeof cur, 0, 0) == 1, "restore slot0 (child) failed");
        DWORD wpr = WaitForSingleObject(pi.hProcess, 5000);
        CHECK(wpr == WAIT_OBJECT_0, "child process wait failed (%lu)", wpr);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "child process exited with %lu", ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        xm(3, NULL, orig, sizeof orig, cur, sizeof cur, 0, 0);
    }
    CloseHandle(done_ev);
}

/* ------------------------------------------------------------------ Test 3: mfsource FileByteStream::Flush */

struct mf_flush_ctx {
    IMFByteStream *bs;
    int iters;
    volatile LONG stop;
    volatile LONG bad_hr;
};

static DWORD WINAPI mf_flush_loop(LPVOID arg)
{
    struct mf_flush_ctx *c = (struct mf_flush_ctx *)arg;
    for (int i = 0; i < c->iters && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        HRESULT hr = IMFByteStream_Flush(c->bs);
        if (hr != S_OK) {
            InterlockedExchange(&c->bad_hr, (LONG)hr);
            break;
        }
    }
    return 0;
}

static DWORD WINAPI mf_io_loop(LPVOID arg)
{
    struct mf_flush_ctx *c = (struct mf_flush_ctx *)arg;
    for (int i = 0; i < c->iters && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        QWORD pos = 0, len = 0;
        ULONG wr = 0;
        const BYTE msg[8] = { 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H' };
        if (IMFByteStream_GetLength(c->bs, &len) != S_OK ||
            IMFByteStream_GetCurrentPosition(c->bs, &pos) != S_OK ||
            IMFByteStream_SetCurrentPosition(c->bs, 0) != S_OK ||
            IMFByteStream_Write(c->bs, msg, sizeof msg, &wr) != S_OK || wr != sizeof msg) {
            InterlockedExchange(&c->bad_hr, (LONG)E_FAIL);
            break;
        }
    }
    return 0;
}

static DWORD WINAPI mf_flush_vs_close_worker(LPVOID arg)
{
    struct mf_flush_ctx *c = (struct mf_flush_ctx *)arg;
    for (int i = 0; i < 200; i++) {
        HRESULT hr = IMFByteStream_Flush(c->bs);
        if (hr == E_INVALIDARG) break;   /* Close() ran concurrently */
        if (hr != S_OK) {
            InterlockedExchange(&c->bad_hr, (LONG)hr);
            break;
        }
    }
    return 0;
}

static DWORD WINAPI mf_flush_infinite(LPVOID arg)
{
    IMFByteStream *bs = (IMFByteStream *)arg;
    for (;;) {
        (void)IMFByteStream_Flush(bs);
    }
    return 0;
}

static void test_mfsource_flush(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibraryA(mfplat.dll) failed");
    if (!mf) return;

    pfn_MFStartup pMFStartup = (pfn_MFStartup)(void *)GetProcAddress(mf, "MFStartup");
    pfn_MFShutdown pMFShutdown = (pfn_MFShutdown)(void *)GetProcAddress(mf, "MFShutdown");
    pfn_MFCreateFile pMFCreateFile = (pfn_MFCreateFile)(void *)GetProcAddress(mf, "MFCreateFile");
    CHECK(pMFStartup && pMFShutdown && pMFCreateFile, "mfplat exports missing");
    if (!pMFStartup || !pMFShutdown || !pMFCreateFile) { FreeLibrary(mf); return; }

    CHECK(pMFStartup(MF_VERSION, MFSTARTUP_LITE) == S_OK, "MFStartup failed");

    wchar_t tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(path, MAX_PATH, L"%ls\\sib_ph1_mf_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());

    /* 3a: basic write + Flush + read-back + read-only Flush + post-Close Flush */
    IMFByteStream *bs = NULL;
    HRESULT hr = pMFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST,
                               MF_FILEFLAGS_NONE, path, &bs);
    CHECK(hr == S_OK && bs != NULL, "MFCreateFile RW failed: 0x%08lx", (unsigned long)hr);
    if (bs) {
        const char payload[] = "hello-sib-ph1-lck-07";
        ULONG wr = 0, rd = 0;
        char buf[64] = { 0 };
        QWORD pos = 0;
        CHECK(IMFByteStream_Write(bs, (const BYTE *)payload, (ULONG)(sizeof payload - 1), &wr) == S_OK &&
              wr == sizeof payload - 1, "MF Write failed");
        CHECK(IMFByteStream_Flush(bs) == S_OK, "MF Flush failed");
        CHECK(IMFByteStream_Seek(bs, msoBegin, 0, 0, &pos) == S_OK && pos == 0, "MF Seek failed");
        CHECK(IMFByteStream_Read(bs, (BYTE *)buf, (ULONG)(sizeof payload - 1), &rd) == S_OK &&
              rd == sizeof payload - 1 && memcmp(buf, payload, sizeof payload - 1) == 0, "MF read-back mismatch");

        /* 3b: concurrent Flush + IO + SuspendThread responsiveness */
        struct mf_flush_ctx fc = { bs, 40, 0, 0 };
        HANDLE tf = CreateThread(NULL, 0, mf_flush_loop, &fc, 0, NULL);
        HANDLE ti = CreateThread(NULL, 0, mf_io_loop, &fc, 0, NULL);
        CHECK(tf && ti, "MF concurrent CreateThread failed");
        for (int s = 0; s < 5 && tf; s++) {
            Sleep(2);
            ULONGLONG t0 = GetTickCount64();
            DWORD prev = SuspendThread(tf);
            ULONGLONG dt = GetTickCount64() - t0;
            if (prev != (DWORD)-1) {
                CHECK(dt < 250, "MF Flush SuspendThread stalled %llu ms", (unsigned long long)dt);
                ResumeThread(tf);
            }
        }
        if (tf) { CHECK(WaitForSingleObject(tf, 5000) == WAIT_OBJECT_0, "tf wait"); CloseHandle(tf); }
        if (ti) { CHECK(WaitForSingleObject(ti, 5000) == WAIT_OBJECT_0, "ti wait"); CloseHandle(ti); }
        CHECK(fc.bad_hr == 0, "MF concurrent Flush/IO failed: 0x%08lx", (unsigned long)fc.bad_hr);

        /* 3c: Close RW stream, test post-Close Flush, then test read-only Flush + post-Close Flush */
        CHECK(IMFByteStream_Close(bs) == S_OK, "MF RW Close failed");
        CHECK(IMFByteStream_Flush(bs) == E_INVALIDARG, "MF RW post-Close Flush expected E_INVALIDARG");
        IMFByteStream_Release(bs);

        IMFByteStream *ro = NULL;
        hr = pMFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, path, &ro);
        CHECK(hr == S_OK && ro != NULL, "MFCreateFile RO failed: 0x%08lx", (unsigned long)hr);
        if (ro) {
            CHECK(IMFByteStream_Flush(ro) == S_OK, "MF RO Flush failed");
            CHECK(IMFByteStream_Close(ro) == S_OK, "MF RO Close failed");
            CHECK(IMFByteStream_Flush(ro) == E_INVALIDARG, "MF RO post-Close Flush expected E_INVALIDARG");
            IMFByteStream_Release(ro);
        }
    }

    /* 3d: concurrent Flush vs Close race */
    bs = NULL;
    hr = pMFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, path, &bs);
    CHECK(hr == S_OK && bs != NULL, "MFCreateFile race failed");
    if (bs) {
        struct mf_flush_ctx rc = { bs, 200, 0, 0 };
        HANDLE tw = CreateThread(NULL, 0, mf_flush_vs_close_worker, &rc, 0, NULL);
        CHECK(tw != NULL, "race thread failed");
        Sleep(5);
        CHECK(IMFByteStream_Close(bs) == S_OK, "race Close failed");
        if (tw) { CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0, "race join failed"); CloseHandle(tw); }
        CHECK(rc.bad_hr == 0, "MF Flush vs Close unexpected hr: 0x%08lx", (unsigned long)rc.bad_hr);
        IMFByteStream_Release(bs);
    }

    /* 3e: TerminateThread during Flush loop (verifies fd_undo closes dup_fd & lock_ is never stuck) */
    bs = NULL;
    hr = pMFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, path, &bs);
    CHECK(hr == S_OK && bs != NULL, "MFCreateFile term failed");
    if (bs) {
        HANDLE tk = CreateThread(NULL, 0, mf_flush_infinite, bs, 0, NULL);
        CHECK(tk != NULL, "term thread failed");
        Sleep(15);
        if (tk) {
            CHECK(TerminateThread(tk, 1), "TerminateThread(mf_flush) failed");
            CHECK(WaitForSingleObject(tk, 3000) == WAIT_OBJECT_0, "term thread join failed");
            CloseHandle(tk);
        }
        CHECK(IMFByteStream_Flush(bs) == S_OK, "MF Flush after TerminateThread failed");
        CHECK(IMFByteStream_Close(bs) == S_OK, "MF Close after TerminateThread failed");
        IMFByteStream_Release(bs);
    }

    DeleteFileW(path);
    pMFShutdown();
    FreeLibrary(mf);
}

/* ------------------------------------------------------------------ Test 4: wmvcore Writer::Flush */

struct wm_flush_ctx {
    IWMWriter *w;
    int iters;
    volatile LONG bad_hr;
};

static DWORD WINAPI wm_flush_loop(LPVOID arg)
{
    struct wm_flush_ctx *c = (struct wm_flush_ctx *)arg;
    for (int i = 0; i < c->iters; i++) {
        HRESULT hr = IWMWriter_Flush(c->w);
        if (hr != S_OK) {
            InterlockedExchange(&c->bad_hr, (LONG)hr);
            break;
        }
    }
    return 0;
}

static DWORD WINAPI wm_flush_infinite(LPVOID arg)
{
    IWMWriter *w = (IWMWriter *)arg;
    for (;;) {
        (void)IWMWriter_Flush(w);
    }
    return 0;
}

static void test_wmvcore_flush(int have_av)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibraryA(wmvcore.dll) failed");
    if (!wmv) return;

    pfn_WMCreateWriter pWMCreateWriter = (pfn_WMCreateWriter)(void *)GetProcAddress(wmv, "WMCreateWriter");
    CHECK(pWMCreateWriter != NULL, "WMCreateWriter export missing");
    if (!pWMCreateWriter) { FreeLibrary(wmv); return; }

    IWMWriter *w = NULL;
    HRESULT hr = pWMCreateWriter(NULL, &w);
    CHECK(hr == S_OK && w != NULL, "WMCreateWriter failed: 0x%08lx", (unsigned long)hr);
    if (!w) { FreeLibrary(wmv); return; }

    /* Pre-BeginWriting Flush (mux_io_state_.fd < 0) */
    CHECK(IWMWriter_Flush(w) == S_OK, "WMWriter pre-BeginWriting Flush failed");

    if (!have_av) {
        IWMWriter_Release(w);
        FreeLibrary(wmv);
        return;
    }

    wchar_t tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(path, MAX_PATH, L"%ls\\sib_ph1_wmv_%lu.asf", tdir, (unsigned long)GetCurrentProcessId());

    CHECK(IWMWriter_SetOutputFilename(w, path) == S_OK, "WMWriter SetOutputFilename failed");
    hr = IWMWriter_BeginWriting(w);
    CHECK(hr == S_OK, "WMWriter BeginWriting failed: 0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        for (int i = 0; i < 3; i++) {
            INSSBuffer *buf = NULL;
            CHECK(IWMWriter_AllocateSample(w, 512, &buf) == S_OK && buf != NULL, "AllocateSample failed");
            if (buf) {
                BYTE *ptr = NULL;
                DWORD len = 0;
                if (INSSBuffer_GetBufferAndLength(buf, &ptr, &len) == S_OK && ptr)
                    memset(ptr, 0x20 + i, 512);
                INSSBuffer_SetLength(buf, 512);
                CHECK(IWMWriter_WriteSample(w, 0, (QWORD)i * 1000000ULL, 0, buf) == S_OK,
                      "WriteSample[%d] failed", i);
                INSSBuffer_Release(buf);
            }
        }
        CHECK(IWMWriter_Flush(w) == S_OK, "WMWriter Flush failed");

        /* Concurrent Flush + SuspendThread responsiveness */
        struct wm_flush_ctx wc = { w, 30, 0 };
        HANDLE tf = CreateThread(NULL, 0, wm_flush_loop, &wc, 0, NULL);
        CHECK(tf != NULL, "wm_flush_loop CreateThread failed");
        for (int s = 0; s < 5 && tf; s++) {
            Sleep(2);
            ULONGLONG t0 = GetTickCount64();
            DWORD prev = SuspendThread(tf);
            ULONGLONG dt = GetTickCount64() - t0;
            if (prev != (DWORD)-1) {
                CHECK(dt < 250, "WMWriter Flush SuspendThread stalled %llu ms", (unsigned long long)dt);
                ResumeThread(tf);
            }
        }
        if (tf) { CHECK(WaitForSingleObject(tf, 5000) == WAIT_OBJECT_0, "wm tf wait"); CloseHandle(tf); }
        CHECK(wc.bad_hr == 0, "WMWriter concurrent Flush failed: 0x%08lx", (unsigned long)wc.bad_hr);

        /* TerminateThread during Writer::Flush loop (verifies fd_undo closes dup_fd & mux_lock_ not stuck) */
        HANDLE tk = CreateThread(NULL, 0, wm_flush_infinite, w, 0, NULL);
        CHECK(tk != NULL, "wm term thread failed");
        Sleep(15);
        if (tk) {
            CHECK(TerminateThread(tk, 1), "TerminateThread(wm_flush) failed");
            CHECK(WaitForSingleObject(tk, 3000) == WAIT_OBJECT_0, "wm term join failed");
            CloseHandle(tk);
        }
        CHECK(IWMWriter_Flush(w) == S_OK, "WMWriter Flush after TerminateThread failed");
        CHECK(IWMWriter_EndWriting(w) == S_OK, "WMWriter EndWriting failed");
    }

    IWMWriter_Release(w);

    WIN32_FILE_ATTRIBUTE_DATA fad;
    CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, &fad) &&
          (fad.nFileSizeHigh > 0 || fad.nFileSizeLow > 0),
          "WMWriter output ASF missing or empty");
    DeleteFileW(path);
    FreeLibrary(wmv);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child-init") == 0) {
        wchar_t ev[96];
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, ev, 96);
        return run_child_init(ev);
    }
    int have_av = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-av") == 0) have_av = 0;
    }

    /* Test 1 MUST run before any user32 HWND call so table_ready() runs cold concurrently. */
    test_xwindow_concurrent_init();
    test_xwindow_claim_suspend();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_mfsource_flush();
    test_wmvcore_flush(have_av);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_PH1_LCK_REM_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_LCK_REM_1440 OK\n");
    return 0;
}
