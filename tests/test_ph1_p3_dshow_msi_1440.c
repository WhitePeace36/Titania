/*
 * Regression test for PerfHunt 1 P3 DirectShow / MSI / win_dir_rm / GDI XMM:
 *  1. GDI SetMiterLimit (bit-exact IEEE-754 bounds, error precedence, 0-spill)
 *     and SetWorldTransform/ModifyWorldTransform (valid_xform 24-bit product rounding).
 *  2. PH1-AUD-15: DirectShow MediaStreamFilter WaitUntil/Flush/Stop (ScopedLock),
 *     demux_thread (ScopedLock), and thread_wait() immediate wakeup on non-GUI and
 *     GUI threads (with concurrent SendMessageW delivery).
 *  3. Cached tt_cached_builtin lookups in src/msi_package.cpp (cold + warm MsiOpenPackageW
 *     + CostInitialize/FileCost/CostFinalize + system properties).
 *  4. Cached tt_cached_builtin lookups in src/util/win_dir_rm.h (WinRT StorageFolder
 *     CreateFolderAsync(GenerateUniqueName) + DeleteAsync recursive tree removal).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <amstream.h>
#include <dshow.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static float bits_to_f32(uint32_t u) { float f; memcpy(&f, &u, sizeof f); return f; }
static uint32_t f32_to_bits(float f) { uint32_t u; memcpy(&u, &f, sizeof u); return u; }

/* =========================================================================
 * 1. GDI SetMiterLimit & SetWorldTransform / valid_xform
 * ========================================================================= */
static void test_gdi_miter_and_xform(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (!dc) return;

    float old = -1.0f, cur = -1.0f;
    CHECK(GetMiterLimit(dc, &cur) && cur == 10.0f, "initial miter=%g", cur);

    /* Valid values: 1.0f, 2.5f, FLT_MAX */
    CHECK(SetMiterLimit(dc, 1.0f, &old) && old == 10.0f, "SetMiterLimit(1.0f) old=%g", old);
    CHECK(GetMiterLimit(dc, &cur) && f32_to_bits(cur) == f32_to_bits(1.0f), "get 1.0f");
    CHECK(SetMiterLimit(dc, 2.5f, &old) && f32_to_bits(old) == f32_to_bits(1.0f), "SetMiterLimit(2.5f)");
    CHECK(SetMiterLimit(dc, FLT_MAX, &old) && f32_to_bits(old) == f32_to_bits(2.5f), "SetMiterLimit(FLT_MAX)");
    CHECK(GetMiterLimit(dc, &cur) && f32_to_bits(cur) == f32_to_bits(FLT_MAX), "get FLT_MAX");
    CHECK(SetMiterLimit(dc, 4.0f, NULL), "SetMiterLimit NULL old");

    /* Invalid values: 1 ULP below 1.0f, 0, -0, negative, +-Inf, +-NaN */
    static const uint32_t bad_bits[] = {
        0x3F7FFFFFu, /* 1.0f - 1 ULP */
        0x00000000u, /* +0.0f */
        0x80000000u, /* -0.0f */
        0xBF800000u, /* -1.0f */
        0xC0A00000u, /* -5.0f */
        0x7F800000u, /* +Inf */
        0xFF800000u, /* -Inf */
        0x7FC00000u, /* +qNaN */
        0xFFC00000u, /* -qNaN */
    };
    for (size_t i = 0; i < sizeof(bad_bits) / sizeof(bad_bits[0]); ++i) {
        old = -99.0f;
        BOOL ok = SetMiterLimit(dc, bits_to_f32(bad_bits[i]), &old);
        CHECK(!ok, "SetMiterLimit(bad[%u]=0x%08x) unexpectedly succeeded", (unsigned)i, (unsigned)bad_bits[i]);
        CHECK(old == -99.0f, "old modified on failure idx=%u", (unsigned)i);
    }
    CHECK(GetMiterLimit(dc, &cur) && cur == 4.0f, "miter unchanged after bad values: %g", cur);

    /* Error precedence: unwritable old -> ERROR_NOACCESS before handle check */
    SetLastError(0);
    CHECK(!SetMiterLimit((HDC)(uintptr_t)0x12345678u, 2.0f, (float *)(uintptr_t)0x1u), "unwritable old");
    CHECK(GetLastError() == ERROR_NOACCESS, "unwritable old gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!SetMiterLimit((HDC)(uintptr_t)0x12345678u, 2.0f, NULL), "bad hdc");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "bad hdc gle=%lu", GetLastError());

    /* World transform: requires GM_ADVANCED */
    XFORM id = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    CHECK(!SetWorldTransform(dc, &id), "SetWorldTransform in GM_COMPATIBLE must fail");
    CHECK(SetGraphicsMode(dc, GM_ADVANCED) == GM_COMPATIBLE, "SetGraphicsMode(GM_ADVANCED)");

    XFORM tr = { 2.0f, 0.5f, -0.5f, 3.0f, 10.0f, -20.0f };
    XFORM got = { 0 };
    CHECK(SetWorldTransform(dc, &tr), "SetWorldTransform valid");
    CHECK(GetWorldTransform(dc, &got) && got.eM11 == 2.0f && got.eM22 == 3.0f && got.eDx == 10.0f && got.eDy == -20.0f,
          "GetWorldTransform mismatch");

    /* Singular matrices & NaN/Inf rejected, leaving prior world transform intact */
    XFORM sing1 = { 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f };
    XFORM sing2 = { 2.0f, 4.0f, 1.0f, 2.0f, 0.0f, 0.0f };
    XFORM near_sing = { 0.9999999f, 1.0f, 1.0f, 1.0000001f, 0.0f, 0.0f };
    XFORM nan_x = { bits_to_f32(0x7FC00000u), 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
    XFORM inf_x = { 1.0f, 0.0f, 0.0f, 1.0f, bits_to_f32(0x7F800000u), 0.0f };
    CHECK(!SetWorldTransform(dc, &sing1), "singular 1");
    CHECK(!SetWorldTransform(dc, &sing2), "singular 2");
    CHECK(!SetWorldTransform(dc, &near_sing), "Win11 24-bit rounded singular product must fail");
    CHECK(!SetWorldTransform(dc, &nan_x), "NaN xform must fail");
    CHECK(!SetWorldTransform(dc, &inf_x), "Inf xform must fail");
    CHECK(GetWorldTransform(dc, &got) && got.eM11 == 2.0f && got.eDy == -20.0f, "prior world preserved");

    /* Sub-float-range and super-float-range non-singular diagonals must succeed (double exponent preserved) */
    XFORM tiny = { 1.2e-38f, 0.0f, 0.0f, 1.2e-38f, 0.0f, 0.0f };
    CHECK(SetWorldTransform(dc, &tiny), "1.2e-38 diagonal must succeed");
    XFORM huge = { 1.0e20f, 0.0f, 0.0f, 1.0e20f, 0.0f, 0.0f };
    CHECK(SetWorldTransform(dc, &huge), "1e20 diagonal must succeed");

    /* ModifyWorldTransform into subnormal double product range (1e-38^4 = 1e-152, then * 1e-38^4 = 1e-304, then * 1e-20 = 1e-324 -> underflow) */
    CHECK(ModifyWorldTransform(dc, NULL, MWT_IDENTITY), "MWT_IDENTITY");
    XFORM s38 = { 1.0e-38f, 0.0f, 0.0f, 1.0e-38f, 0.0f, 0.0f };
    CHECK(ModifyWorldTransform(dc, &s38, MWT_LEFTMULTIPLY), "MWT 1e-38");
    CHECK(ModifyWorldTransform(dc, &s38, MWT_LEFTMULTIPLY), "MWT 1e-76");
    CHECK(ModifyWorldTransform(dc, &s38, MWT_LEFTMULTIPLY), "MWT 1e-114");
    CHECK(ModifyWorldTransform(dc, &s38, MWT_LEFTMULTIPLY), "MWT 1e-152 (prod=1e-304 normal)");
    XFORM s5 = { 1.0e-5f, 0.0f, 0.0f, 1.0e-5f, 0.0f, 0.0f };
    CHECK(ModifyWorldTransform(dc, &s5, MWT_LEFTMULTIPLY), "MWT 1e-157 (prod=1e-314 subnormal double!)");

    DeleteDC(dc);
}

/* =========================================================================
 * 2. PH1-AUD-15: DirectShow Waiter/MediaStreamFilter + demux + thread_wait
 * ========================================================================= */
static void put32(BYTE **p, DWORD v) { memcpy(*p, &v, 4); *p += 4; }
static void put16(BYTE **p, WORD v) { memcpy(*p, &v, 2); *p += 2; }
static void putcc(BYTE **p, const char *cc) { memcpy(*p, cc, 4); *p += 4; }

static BOOL write_test_wav(const WCHAR *path)
{
    enum { PCM_BYTES = 4410 };
    static BYTE buf[44 + PCM_BYTES];
    BYTE *p = buf;
    putcc(&p, "RIFF"); put32(&p, 36 + PCM_BYTES); putcc(&p, "WAVE");
    putcc(&p, "fmt "); put32(&p, 16);
    put16(&p, 1); put16(&p, 1); put32(&p, 11025); put32(&p, 22050); put16(&p, 2); put16(&p, 16);
    putcc(&p, "data"); put32(&p, PCM_BYTES);
    for (int i = 0; i < PCM_BYTES; ++i) p[i] = (BYTE)((i * 13) & 0xFF);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD nw = 0;
    BOOL ok = WriteFile(h, buf, sizeof buf, &nw, NULL) && nw == sizeof buf;
    CloseHandle(h);
    return ok;
}

typedef struct {
    IMediaStreamFilter *msf;
    REFERENCE_TIME target;
    HANDLE started;
    HRESULT hr;
} WaitUntilCtx;

static DWORD WINAPI wait_until_worker(void *arg)
{
    WaitUntilCtx *c = (WaitUntilCtx *)arg;
    SetEvent(c->started);
    c->hr = IMediaStreamFilter_WaitUntil(c->msf, c->target);
    return 0;
}

static void test_dshow_waiter(void)
{
    IMediaStreamFilter *msf = NULL;
    IReferenceClock *clk = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMediaStreamFilter, (void **)&msf);
    CHECK(hr == S_OK && msf != NULL, "CoCreateInstance(MediaStreamFilter) hr=%#lx", (unsigned long)hr);
    if (!msf) return;

    hr = CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IReferenceClock, (void **)&clk);
    CHECK(hr == S_OK && clk != NULL, "CoCreateInstance(SystemClock) hr=%#lx", (unsigned long)hr);
    if (!clk) { IMediaStreamFilter_Release(msf); return; }

    CHECK(IMediaStreamFilter_SetSyncSource(msf, clk) == S_OK, "SetSyncSource");
    IReferenceClock *got_clk = NULL;
    CHECK(IMediaStreamFilter_GetSyncSource(msf, &got_clk) == S_OK && got_clk != NULL, "GetSyncSource");
    if (got_clk) IReferenceClock_Release(got_clk);

    REFERENCE_TIME now = 0;
    CHECK(IReferenceClock_GetTime(clk, &now) == S_OK, "GetTime");
    CHECK(IMediaStreamFilter_Run(msf, now) == S_OK, "Run");
    FILTER_STATE st = State_Stopped;
    CHECK(IMediaStreamFilter_GetState(msf, 0, &st) == S_OK && st == State_Running, "GetState Running");

    REFERENCE_TIME st_time = 0;
    CHECK(IMediaStreamFilter_GetCurrentStreamTime(msf, &st_time) == S_OK, "GetCurrentStreamTime");
    CHECK(IMediaStreamFilter_WaitUntil(msf, 0) == S_OK, "WaitUntil(0) immediate S_OK");

    /* Cancel WaitUntil via Flush(FALSE) and verify immediate wakeup with S_FALSE */
    for (int mode = 0; mode < 2; ++mode) {
        if (mode == 1) {
            IReferenceClock_GetTime(clk, &now);
            CHECK(IMediaStreamFilter_Run(msf, now) == S_OK, "Run mode=1");
        }
        WaitUntilCtx ctx = { msf, 200000000LL /* +20s */, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL };
        HANDLE th = CreateThread(NULL, 0, wait_until_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread wait_until");
        WaitForSingleObject(ctx.started, 2000);
        Sleep(25);
        ULONGLONG t0 = GetTickCount64();
        if (mode == 0) CHECK(IMediaStreamFilter_Flush(msf, FALSE) == S_OK, "Flush");
        else CHECK(IMediaStreamFilter_Stop(msf) == S_OK, "Stop");
        DWORD wr = WaitForSingleObject(th, 2000);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(wr == WAIT_OBJECT_0, "WaitUntil thread join mode=%d wr=%lu", mode, wr);
        CHECK(ctx.hr == S_FALSE, "WaitUntil cancelled hr=%#lx (want S_FALSE)", (unsigned long)ctx.hr);
        CHECK(dt < 1000, "WaitUntil cancel latency too high: %llu ms", (unsigned long long)dt);
        CloseHandle(th);
        CloseHandle(ctx.started);
    }

    IMediaStreamFilter_SetSyncSource(msf, NULL);
    IReferenceClock_Release(clk);
    IMediaStreamFilter_Release(msf);
}

static const UINT kPingMsg = WM_USER + 42;
static volatile LONG g_ping_handled = 0;

static LRESULT CALLBACK ping_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == kPingMsg) {
        InterlockedIncrement(&g_ping_handled);
        return (LRESULT)0x12345678;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

typedef struct {
    HWND hwnd;
    HANDLE stop_ev;
    LONG ok_count;
} PingSenderCtx;

static DWORD WINAPI ping_sender_thread(void *arg)
{
    PingSenderCtx *c = (PingSenderCtx *)arg;
    while (WaitForSingleObject(c->stop_ev, 1) == WAIT_TIMEOUT) {
        LRESULT r = SendMessageW(c->hwnd, kPingMsg, 0, 0);
        if (r == (LRESULT)0x12345678) InterlockedIncrement(&c->ok_count);
    }
    return 0;
}

static void run_dshow_stop_cycles(const WCHAR *wav_path, int cycles, const char *label)
{
    /* Exercise ds::thread_join -> ds::thread_wait via SystemClock worker teardown (always works, even without FFmpeg) */
    for (int i = 0; i < cycles; ++i) {
        IReferenceClock *clk = NULL;
        HRESULT chr = CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER,
                                       &IID_IReferenceClock, (void **)&clk);
        CHECK(chr == S_OK && clk != NULL, "%s: SystemClock[%d] hr=%#lx", label, i, (unsigned long)chr);
        if (clk) {
            REFERENCE_TIME now = 0;
            IReferenceClock_GetTime(clk, &now);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD_PTR cookie = 0;
            if (ev && SUCCEEDED(IReferenceClock_AdviseTime(clk, now + 50000000LL, 0, (HEVENT)(uintptr_t)ev, &cookie))) {
                Sleep(2);
                IReferenceClock_Unadvise(clk, cookie);
            }
            if (ev) CloseHandle(ev);
            IReferenceClock_Release(clk); /* triggers ds::thread_join -> ds::thread_wait */
        }
    }

    IGraphBuilder *gb = NULL;
    IMediaControl *mc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "%s: CoCreateInstance(FilterGraph) hr=%#lx", label, (unsigned long)hr);
    if (!gb) return;
    hr = IGraphBuilder_RenderFile(gb, wav_path, NULL);
    if (hr == (HRESULT)0x80040265 /* VFW_E_UNSUPPORTED_STREAM: FFmpeg absent */) {
        printf("%s: RenderFile skipped (no FFmpeg)\n", label);
    } else {
        CHECK(SUCCEEDED(hr), "%s: RenderFile hr=%#lx", label, (unsigned long)hr);
    }
    hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc);
    CHECK(hr == S_OK && mc != NULL, "%s: QI IMediaControl", label);
    if (mc) {
        for (int i = 0; i < cycles; ++i) {
            HRESULT r1 = IMediaControl_Run(mc);
            CHECK(SUCCEEDED(r1), "%s: Run[%d] hr=%#lx", label, i, (unsigned long)r1);
            HRESULT r2 = IMediaControl_Stop(mc);
            CHECK(SUCCEEDED(r2), "%s: Stop[%d] hr=%#lx", label, i, (unsigned long)r2);
        }
        IMediaControl_Release(mc);
    }
    IGraphBuilder_Release(gb);
}

static DWORD WINAPI dshow_nongui_thread(void *arg)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    run_dshow_stop_cycles((const WCHAR *)arg, 8, "non-GUI");
    CoUninitialize();
    return 0;
}

static void test_dshow_demux_and_thread_wait(const WCHAR *tmp_dir)
{
    WCHAR wav_path[MAX_PATH];
    swprintf(wav_path, MAX_PATH, L"%ls\\ph1_p3_1440.wav", tmp_dir);
    CHECK(write_test_wav(wav_path), "write_test_wav");

    /* 1) Non-GUI worker thread (no message queue -> WaitForSingleObject INFINITE fast path) */
    HANDLE nth = CreateThread(NULL, 0, dshow_nongui_thread, wav_path, 0, NULL);
    CHECK(nth != NULL, "CreateThread non-GUI");
    if (nth) {
        CHECK(WaitForSingleObject(nth, 10000) == WAIT_OBJECT_0, "non-GUI dshow join");
        CloseHandle(nth);
    }

    /* 2) GUI thread (has message queue -> MsgWaitForMultipleObjectsEx QS_SENDMESSAGE + SendMessageW concurrency) */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ping_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Ph1P3DshowPingCls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

    PingSenderCtx pctx = { hwnd, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE pth = CreateThread(NULL, 0, ping_sender_thread, &pctx, 0, NULL);
    CHECK(pth != NULL, "CreateThread ping_sender");

    run_dshow_stop_cycles(wav_path, 8, "GUI");

    SetEvent(pctx.stop_ev);
    /* Drain any in-flight SendMessageW while ping_sender exits */
    while (WaitForSingleObject(pth, 0) == WAIT_TIMEOUT) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(1);
    }
    CloseHandle(pth);
    CloseHandle(pctx.stop_ev);
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    CHECK(pctx.ok_count > 0 && g_ping_handled > 0, "SendMessageW responses=%ld handled=%ld",
          (long)pctx.ok_count, (long)g_ping_handled);
    DeleteFileW(wav_path);
}

/* =========================================================================
 * 3. MSI cached tt_cached_builtin lookups (cold + warm package cycles)
 * ========================================================================= */
typedef DWORD MSIHANDLE_;
typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW)(MSIHANDLE_, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiViewExecute)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *pMsiDatabaseCommit)(MSIHANDLE_);
typedef UINT (WINAPI *pMsiCloseHandle)(MSIHANDLE_);
typedef UINT (WINAPI *pMsiOpenPackageW)(LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiDoActionW)(MSIHANDLE_, LPCWSTR);
typedef UINT (WINAPI *pMsiGetPropertyW)(MSIHANDLE_, LPCWSTR, LPWSTR, DWORD *);
typedef int  (WINAPI *pMsiEvaluateConditionW)(MSIHANDLE_, LPCWSTR);
typedef UINT (WINAPI *pMsiGetSummaryInformationW)(MSIHANDLE_, LPCWSTR, UINT, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW)(MSIHANDLE_, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *pMsiSummaryInfoPersist)(MSIHANDLE_);

static BOOL msi_exec(pMsiDatabaseOpenViewW open_v, pMsiViewExecute exec_v, pMsiCloseHandle close_h,
                     MSIHANDLE_ db, LPCWSTR sql)
{
    MSIHANDLE_ v = 0;
    if (open_v(db, sql, &v) != 0) return FALSE;
    UINT r = exec_v(v, 0);
    close_h(v);
    return r == 0;
}

static void test_msi_cached_builtins(const WCHAR *tmp_dir)
{
    HMODULE msi = LoadLibraryW(L"msi.dll");
    CHECK(msi != NULL, "LoadLibraryW(msi.dll)");
    if (!msi) return;

    pMsiOpenDatabaseW open_db = (pMsiOpenDatabaseW)GetProcAddress(msi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW open_v = (pMsiDatabaseOpenViewW)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pMsiViewExecute exec_v = (pMsiViewExecute)GetProcAddress(msi, "MsiViewExecute");
    pMsiDatabaseCommit commit_db = (pMsiDatabaseCommit)GetProcAddress(msi, "MsiDatabaseCommit");
    pMsiCloseHandle close_h = (pMsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle");
    pMsiOpenPackageW open_pkg = (pMsiOpenPackageW)GetProcAddress(msi, "MsiOpenPackageW");
    pMsiDoActionW do_act = (pMsiDoActionW)GetProcAddress(msi, "MsiDoActionW");
    pMsiGetPropertyW get_prop = (pMsiGetPropertyW)GetProcAddress(msi, "MsiGetPropertyW");
    pMsiEvaluateConditionW eval_cond = (pMsiEvaluateConditionW)GetProcAddress(msi, "MsiEvaluateConditionW");
    pMsiGetSummaryInformationW get_si = (pMsiGetSummaryInformationW)GetProcAddress(msi, "MsiGetSummaryInformationW");
    pMsiSummaryInfoSetPropertyW set_si = (pMsiSummaryInfoSetPropertyW)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
    pMsiSummaryInfoPersist persist_si = (pMsiSummaryInfoPersist)GetProcAddress(msi, "MsiSummaryInfoPersist");
    CHECK(open_db && open_v && exec_v && commit_db && close_h && open_pkg && do_act && get_prop && eval_cond &&
          get_si && set_si && persist_si, "msi exports");
    if (!open_db || !open_pkg || !get_si) { FreeLibrary(msi); return; }

    WCHAR db_path[MAX_PATH];
    swprintf(db_path, MAX_PATH, L"%ls\\ph1_p3_1440.msi", tmp_dir);
    DeleteFileW(db_path);

    MSIHANDLE_ db = 0;
    CHECK(open_db(db_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db) == 0 && db != 0, "MsiOpenDatabaseW create");
    if (db) {
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)"), "create Property");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Ph1P3Test')"), "insert ProductName");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11223344-5566-7788-99AA-BBCCDDEEFF01}')"), "insert ProductCode");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')"), "insert ProductVersion");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'TitaniaTest')"), "insert Manufacturer");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)"), "create Directory");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')"), "insert TARGETDIR");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)"), "create Feature");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('Main', 1, 0)"), "insert Feature");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)"), "create Component");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('Comp1', '{11223344-5566-7788-99AA-BBCCDDEEFF02}', 'TARGETDIR', 0)"), "insert Component");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)"), "create FeatureComponents");
        CHECK(msi_exec(open_v, exec_v, close_h, db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'Comp1')"), "insert FeatureComponents");
        MSIHANDLE_ si = 0;
        CHECK(get_si(db, NULL, 10, &si) == 0 && si != 0, "MsiGetSummaryInformationW");
        if (si) {
            CHECK(set_si(si, 1 /* PID_CODEPAGE */, VT_I2, 1252, NULL, NULL) == 0, "si codepage");
            CHECK(set_si(si, 2 /* PIDSI_TITLE */, VT_LPSTR, 0, NULL, L"Installation Database") == 0, "si title");
            CHECK(set_si(si, 7 /* PIDSI_TEMPLATE */, VT_LPSTR, 0, NULL, L"Intel;1033") == 0, "si template");
            CHECK(set_si(si, 9 /* PIDSI_REVNUMBER */, VT_LPSTR, 0, NULL, L"{11223344-5566-7788-99AA-BBCCDDEEFF09}") == 0, "si rev");
            CHECK(set_si(si, 14 /* PIDSI_PAGECOUNT */, VT_I4, 200, NULL, NULL) == 0, "si pagecount");
            CHECK(set_si(si, 15 /* PIDSI_WORDCOUNT */, VT_I4, 2, NULL, NULL) == 0, "si wordcount");
            CHECK(persist_si(si) == 0, "MsiSummaryInfoPersist");
            close_h(si);
        }
        CHECK(commit_db(db) == 0, "MsiDatabaseCommit");
        close_h(db);
    }

    /* Run twice: pass 0 warms MSI_K32/MSI_API slots, pass 1 exercises cached slots */
    for (int pass = 0; pass < 2; ++pass) {
        MSIHANDLE_ pkg = 0;
        UINT r = open_pkg(db_path, &pkg);
        CHECK(r == 0 && pkg != 0, "MsiOpenPackageW pass=%d r=%u", pass, r);
        if (pkg) {
            CHECK(do_act(pkg, L"CostInitialize") == 0, "CostInitialize pass=%d", pass);
            CHECK(do_act(pkg, L"FileCost") == 0, "FileCost pass=%d", pass);
            CHECK(do_act(pkg, L"CostFinalize") == 0, "CostFinalize pass=%d", pass);

            WCHAR val[256];
            DWORD len = 256;
            CHECK(get_prop(pkg, L"ComputerName", val, &len) == 0 && len > 0, "ComputerName pass=%d", pass);
            len = 256;
            CHECK(get_prop(pkg, L"UserLanguageID", val, &len) == 0 && len > 0, "UserLanguageID pass=%d", pass);
            len = 256;
            CHECK(get_prop(pkg, L"SystemLanguageID", val, &len) == 0 && len > 0, "SystemLanguageID pass=%d", pass);
            len = 256;
            CHECK(get_prop(pkg, L"VersionNT", val, &len) == 0 && len > 0, "VersionNT pass=%d", pass);
            CHECK(eval_cond(pkg, L"VersionNT >= 600") == 1, "MsiEvaluateConditionW pass=%d", pass);
            close_h(pkg);
        }
    }

    DeleteFileW(db_path);
    FreeLibrary(msi);
}

/* =========================================================================
 * 4. win_dir_rm.h cached builtins via WinRT StorageFolder
 * ========================================================================= */
typedef void *HSTRING_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkV;
typedef struct {
    IUnkV u;
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspV;
typedef struct { IInspV b; HRESULT (WINAPI *GetFolderFromPathAsync)(void *, HSTRING_T, void **); } ISFStaticsV;
typedef struct { IInspV b; HRESULT (WINAPI *put_Completed)(void *, void *); HRESULT (WINAPI *get_Completed)(void *, void **); HRESULT (WINAPI *GetResults)(void *, void **); } IAsyncOpV;
typedef struct { IInspV b; HRESULT (WINAPI *put_Completed)(void *, void *); HRESULT (WINAPI *get_Completed)(void *, void **); HRESULT (WINAPI *GetResults)(void *); } IAsyncActV;
typedef struct {
    IInspV b;
    HRESULT (WINAPI *CreateFileAsyncDef)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *CreateFileAsync)(void *, HSTRING_T, int32_t, void **);
    HRESULT (WINAPI *CreateFolderAsyncDef)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *CreateFolderAsync)(void *, HSTRING_T, int32_t, void **);
} ISFV;
typedef struct {
    IInspV b;
    HRESULT (WINAPI *RenameAsyncDef)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *RenameAsync)(void *, HSTRING_T, int32_t, void **);
    HRESULT (WINAPI *DeleteAsyncDef)(void *, void **);
    HRESULT (WINAPI *DeleteAsync)(void *, int32_t, void **);
    HRESULT (WINAPI *GetBasicPropertiesAsync)(void *, void **);
    HRESULT (WINAPI *get_Name)(void *, HSTRING_T *);
} ISIV;

static const GUID IID_ISFStatics = { 0x08f327ff, 0x85d5, 0x48b9, { 0xae, 0xe9, 0x28, 0x51, 0x1e, 0x33, 0x9f, 0x9f } };
static const GUID IID_ISI        = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd, 0xe8, 0x8b, 0x10, 0x45, 0x7a, 0x7f, 0x30 } };

static void test_win_dir_rm_cached(const WCHAR *tmp_dir)
{
    HMODULE combase = LoadLibraryW(L"combase.dll");
    CHECK(combase != NULL, "LoadLibraryW(combase.dll)");
    if (!combase) return;

    typedef HRESULT (WINAPI *pRoInit)(int);
    typedef void    (WINAPI *pRoUninit)(void);
    typedef HRESULT (WINAPI *pRoGetAF)(HSTRING_T, const GUID *, void **);
    typedef HRESULT (WINAPI *pWCS)(LPCWSTR, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *pWDS)(HSTRING_T);
    typedef LPCWSTR (WINAPI *pWGB)(HSTRING_T, UINT32 *);
    pRoInit ro_init = (pRoInit)GetProcAddress(combase, "RoInitialize");
    pRoUninit ro_uninit = (pRoUninit)GetProcAddress(combase, "RoUninitialize");
    pRoGetAF ro_af = (pRoGetAF)GetProcAddress(combase, "RoGetActivationFactory");
    pWCS wcs = (pWCS)GetProcAddress(combase, "WindowsCreateString");
    pWDS wds = (pWDS)GetProcAddress(combase, "WindowsDeleteString");
    pWGB wgb = (pWGB)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    CHECK(ro_init && ro_uninit && ro_af && wcs && wds && wgb, "winrt combase exports");
    if (!ro_af || !wcs) { FreeLibrary(combase); return; }

    WCHAR root[MAX_PATH];
    swprintf(root, MAX_PATH, L"%ls\\ph1_p3_dirrm", tmp_dir);
    CreateDirectoryW(root, NULL);

    HSTRING_T hcls = NULL, hroot = NULL, hsub = NULL;
    const WCHAR *cls = L"Windows.Storage.StorageFolder";
    wcs(cls, (UINT32)wcslen(cls), &hcls);
    wcs(root, (UINT32)wcslen(root), &hroot);
    wcs(L"sub", 3, &hsub);

    void *sfs = NULL;
    HRESULT hr = ro_af(hcls, &IID_ISFStatics, &sfs);
    CHECK(hr == S_OK && sfs != NULL, "RoGetActivationFactory(StorageFolder) hr=%#lx", (unsigned long)hr);
    if (sfs) {
        void *op = NULL, *parent = NULL;
        hr = (*(ISFStaticsV **)sfs)->GetFolderFromPathAsync(sfs, hroot, &op);
        CHECK(hr == S_OK && op != NULL, "GetFolderFromPathAsync hr=%#lx", (unsigned long)hr);
        if (op) {
            hr = (*(IAsyncOpV **)op)->GetResults(op, &parent);
            CHECK(hr == S_OK && parent != NULL, "GetFolderFromPathAsync GetResults hr=%#lx", (unsigned long)hr);
            (*(IUnkV **)op)->Release(op);
        }
        if (parent) {
            /* Create "sub" twice with GenerateUniqueName (0) -> exercises tt_win_unique_sibling_path (cold + warm) */
            void *f1 = NULL, *f2 = NULL;
            for (int i = 0; i < 2; ++i) {
                void *cop = NULL, *res = NULL;
                hr = (*(ISFV **)parent)->CreateFolderAsync(parent, hsub, 0 /* GenerateUniqueName */, &cop);
                CHECK(hr == S_OK && cop != NULL, "CreateFolderAsync[%d] hr=%#lx", i, (unsigned long)hr);
                if (cop) {
                    hr = (*(IAsyncOpV **)cop)->GetResults(cop, &res);
                    CHECK(hr == S_OK && res != NULL, "CreateFolderAsync[%d] GetResults hr=%#lx", i, (unsigned long)hr);
                    (*(IUnkV **)cop)->Release(cop);
                }
                if (i == 0) f1 = res; else f2 = res;
            }
            if (f2) {
                void *si2 = NULL;
                if ((*(IUnkV **)f2)->QueryInterface(f2, &IID_ISI, &si2) == S_OK && si2) {
                    HSTRING_T hname = NULL;
                    if ((*(ISIV **)si2)->get_Name(si2, &hname) == S_OK && hname) {
                        LPCWSTR nm = wgb(hname, NULL);
                        CHECK(nm && wcscmp(nm, L"sub (2)") == 0, "unique sibling name='%ls' want 'sub (2)'", nm ? nm : L"");
                        wds(hname);
                    }
                    (*(IUnkV **)si2)->Release(si2);
                }
            }
            /* Populate nested subdirs/files inside sub and sub (2), then DeleteAsync both (cold + warm tt_win_delete_dir_tree) */
            WCHAR nested_dir[MAX_PATH], nested_file[MAX_PATH];
            swprintf(nested_dir, MAX_PATH, L"%ls\\sub\\deep", root);
            CreateDirectoryW(nested_dir, NULL);
            swprintf(nested_file, MAX_PATH, L"%ls\\sub\\deep\\a.txt", root);
            HANDLE hf = CreateFileW(nested_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "hi", 2, &nw, NULL); CloseHandle(hf); }

            void *folders[2] = { f1, f2 };
            for (int i = 0; i < 2; ++i) {
                if (!folders[i]) continue;
                void *si = NULL;
                if ((*(IUnkV **)folders[i])->QueryInterface(folders[i], &IID_ISI, &si) == S_OK && si) {
                    void *act = NULL;
                    hr = (*(ISIV **)si)->DeleteAsync(si, 1 /* PermanentDelete */, &act);
                    CHECK(hr == S_OK && act != NULL, "DeleteAsync[%d] hr=%#lx", i, (unsigned long)hr);
                    if (act) {
                        hr = (*(IAsyncActV **)act)->GetResults(act);
                        CHECK(hr == S_OK, "DeleteAsync[%d] GetResults hr=%#lx", i, (unsigned long)hr);
                        (*(IUnkV **)act)->Release(act);
                    }
                    (*(IUnkV **)si)->Release(si);
                }
                (*(IUnkV **)folders[i])->Release(folders[i]);
            }
            CHECK(GetFileAttributesW(nested_dir) == INVALID_FILE_ATTRIBUTES, "nested_dir deleted");
            WCHAR sub2[MAX_PATH];
            swprintf(sub2, MAX_PATH, L"%ls\\sub (2)", root);
            CHECK(GetFileAttributesW(sub2) == INVALID_FILE_ATTRIBUTES, "sub (2) deleted");
            (*(IUnkV **)parent)->Release(parent);
        }
        (*(IUnkV **)sfs)->Release(sfs);
    }

    wds(hcls); wds(hroot); wds(hsub);
    RemoveDirectoryW(root);
    FreeLibrary(combase);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    WCHAR tmp_base[MAX_PATH], tmp_dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_base);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    swprintf(tmp_dir, MAX_PATH, L"%lsph1_p3_1440_%lu", tmp_base, GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);

    test_gdi_miter_and_xform();
    test_dshow_waiter();
    test_dshow_demux_and_thread_wait(tmp_dir);
    test_msi_cached_builtins(tmp_dir);
    test_win_dir_rm_cached(tmp_dir);

    RemoveDirectoryW(tmp_dir);
    CoUninitialize();

    printf("test_ph1_p3_dshow_msi_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_PH1_P3_DSHOW_MSI_1440 OK\n");
    return g_fail ? 1 : 0;
}
