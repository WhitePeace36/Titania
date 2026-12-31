/* Regression test for w1440-sib-ph1-lck-p3:
 * 1. SIB-PH1-LCK-09: SetupOpenLog / SetupLogErrorW / SetupLogErrorA / SetupCloseLog off-lock I/O
 *    + suspendability & concurrent stress.
 * 2. SIB-PH1-ALC-13: K32QueryWorkingSetEx 16-page mincore sub-slicing on ENOMEM + protection/valid parity.
 * 3. H66 P3-3: CombineTransform (fast scale+translate & slow rotation/shear, edge cases, unaligned,
 *    aliasing, XMM6-15 preservation) & GdiFlush (fast empty win_dc_head & slow dirty window DC, XMM6-15). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef BOOL (WINAPI *pSetupOpenLog_t)(BOOL);
typedef BOOL (WINAPI *pSetupLogErrorW_t)(LPCWSTR, DWORD);
typedef BOOL (WINAPI *pSetupLogErrorA_t)(LPCSTR, DWORD);
typedef void (WINAPI *pSetupCloseLog_t)(void);

static pSetupOpenLog_t pSetupOpenLog;
static pSetupLogErrorW_t pSetupLogErrorW;
static pSetupLogErrorA_t pSetupLogErrorA;
static pSetupCloseLog_t pSetupCloseLog;

static volatile LONG g_log_stop = 0;
static volatile LONG g_log_iters = 0;

static DWORD WINAPI setup_log_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WCHAR wmsg[64];
    char amsg[64];
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&g_log_stop, 0, 0); i++) {
        if (!pSetupOpenLog(FALSE)) return 1;
        swprintf(wmsg, 64, L"sib_lck09_w_%d_%d", id, i);
        snprintf(amsg, sizeof(amsg), "sib_lck09_a_%d_%d", id, i);
        if (!pSetupLogErrorW(wmsg, 0)) { pSetupCloseLog(); return 2; }
        if (!pSetupLogErrorA(amsg, 1)) { pSetupCloseLog(); return 3; }
        pSetupCloseLog();
        InterlockedIncrement(&g_log_iters);
    }
    return 0;
}

static void test_setup_log(void)
{
    HMODULE h = LoadLibraryA("setupapi.dll");
    CHECK(h != NULL, "LoadLibraryA(setupapi.dll) failed err=%lu", GetLastError());
    if (!h) return;
    pSetupOpenLog = (pSetupOpenLog_t)GetProcAddress(h, "SetupOpenLog");
    pSetupLogErrorW = (pSetupLogErrorW_t)GetProcAddress(h, "SetupLogErrorW");
    pSetupLogErrorA = (pSetupLogErrorA_t)GetProcAddress(h, "SetupLogErrorA");
    pSetupCloseLog = (pSetupCloseLog_t)GetProcAddress(h, "SetupCloseLog");
    CHECK(pSetupOpenLog && pSetupLogErrorW && pSetupLogErrorA && pSetupCloseLog, "missing Setup*Log exports");
    if (!pSetupOpenLog || !pSetupLogErrorW || !pSetupLogErrorA || !pSetupCloseLog) return;

    /* Before open: SetupLogErrorW must fail with ERROR_FILE_INVALID (1006). */
    SetLastError(0);
    CHECK(!pSetupLogErrorW(L"before_open", 0), "SetupLogErrorW before open should fail");
    CHECK(GetLastError() == 1006, "expected ERROR_FILE_INVALID (1006), got %lu", GetLastError());

    /* Erase open + concurrent writers + SuspendThread/ResumeThread responsiveness. */
    CHECK(pSetupOpenLog(TRUE), "SetupOpenLog(TRUE) failed err=%lu", GetLastError());
    CHECK(pSetupLogErrorW(L"anchor_line", 0), "anchor SetupLogErrorW failed err=%lu", GetLastError());

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, setup_log_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread setup_log_worker %d failed", i);
    }
    /* Suspend/resume worker 0 repeatedly while workers hammer SetupOpenLog/SetupLogError. */
    for (int s = 0; s < 5; s++) {
        Sleep(1);
        DWORD sc = SuspendThread(th[0]);
        CHECK(sc != (DWORD)-1, "SuspendThread on setup_log_worker failed err=%lu", GetLastError());
        if (sc != (DWORD)-1) {
            Sleep(1);
            CHECK(ResumeThread(th[0]) != (DWORD)-1, "ResumeThread failed err=%lu", GetLastError());
        }
    }
    for (int i = 0; i < 4; i++) {
        CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "worker %d timed out", i);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "worker %d exited with %lu", i, ec);
        CloseHandle(th[i]);
    }
    CHECK(g_log_iters == 160, "expected 160 worker iters, got %ld", g_log_iters);

    /* Close our anchor ref -> refcount drops to 0 -> SetupLogErrorW must fail with 1006 again. */
    pSetupCloseLog();
    SetLastError(0);
    CHECK(!pSetupLogErrorW(L"after_close", 0), "SetupLogErrorW after close should fail");
    CHECK(GetLastError() == 1006, "expected ERROR_FILE_INVALID after close, got %lu", GetLastError());

    /* Verify setupapi.log exists and contains anchor_line. */
    HANDLE f = CreateFileA("C:\\windows\\setupapi.log", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "setupapi.log not created err=%lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        char buf[4096];
        DWORD rd = 0;
        CHECK(ReadFile(f, buf, sizeof(buf) - 1, &rd, NULL) && rd > 0, "ReadFile setupapi.log failed");
        buf[rd] = 0;
        CHECK(strstr(buf, "anchor_line") != NULL, "anchor_line missing from setupapi.log");
        CloseHandle(f);
    }
}

/* ---- SIB-PH1-ALC-13: K32QueryWorkingSetEx 16-page sub-slice fallback ---- */

struct ws_race_ctx {
    uint8_t *base;
    volatile LONG stop;
};

static DWORD WINAPI ws_hole_churn_thread(LPVOID arg)
{
    struct ws_race_ctx *c = (struct ws_race_ctx *)arg;
    /* Churn page 37 (in chunk 2: pages 32..47) between decommit and commit+touch. */
    void *hole_pg = c->base + 37 * 4096;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualFree(hole_pg, 4096, MEM_DECOMMIT);
        VirtualAlloc(hole_pg, 4096, MEM_COMMIT, PAGE_READWRITE);
        *(volatile uint8_t *)hole_pg = 0x5A;
    }
    return 0;
}

static void test_k32_query_working_set_ex(void)
{
    typedef BOOL (WINAPI *pK32QWSEx_t)(HANDLE, PVOID, DWORD);
    pK32QWSEx_t pQWS = (pK32QWSEx_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32QueryWorkingSetEx");
    CHECK(pQWS != NULL, "K32QueryWorkingSetEx export missing");
    if (!pQWS) return;

    const size_t NPAGES = 128; /* 512 KiB = 8 chunks of 16 pages */
    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, NPAGES * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 128 pages failed");
    if (!mem) return;

    /* Touch all pages so they are resident, then decommit pages 17 and 65 (2 separate 16-page chunks). */
    for (size_t i = 0; i < NPAGES; i++) mem[i * 4096] = (uint8_t)(i ^ 0xA5);
    CHECK(VirtualFree(mem + 17 * 4096, 4096, MEM_DECOMMIT), "VirtualFree decommit 17 failed");
    CHECK(VirtualFree(mem + 65 * 4096, 4096, MEM_DECOMMIT), "VirtualFree decommit 65 failed");

    PSAPI_WORKING_SET_EX_INFORMATION info[128];
    memset(info, 0, sizeof(info));
    for (size_t i = 0; i < NPAGES; i++) info[i].VirtualAddress = mem + i * 4096;

    CHECK(pQWS(GetCurrentProcess(), info, (DWORD)sizeof(info)), "K32QueryWorkingSetEx failed err=%lu", GetLastError());
    for (size_t i = 0; i < NPAGES; i++) {
        int expect_valid = (i != 17 && i != 65);
        CHECK((int)info[i].VirtualAttributes.Valid == expect_valid,
              "page %zu: Valid=%u expect=%d", i, (unsigned)info[i].VirtualAttributes.Valid, expect_valid);
        if (expect_valid) {
            CHECK(info[i].VirtualAttributes.Win32Protection == PAGE_READWRITE,
                  "page %zu: prot=0x%x expect 0x%x", i, (unsigned)info[i].VirtualAttributes.Win32Protection, PAGE_READWRITE);
        }
    }

    /* Recommit holes and run concurrent decommit/recommit race on page 37 while querying all 128 pages
     * in one batch so the 16-page mincore ENOMEM sub-slice fallback is exercised under contention. */
    CHECK(VirtualAlloc(mem + 17 * 4096, 4096, MEM_COMMIT, PAGE_READWRITE) != NULL, "recommit 17 failed");
    CHECK(VirtualAlloc(mem + 65 * 4096, 4096, MEM_COMMIT, PAGE_READWRITE) != NULL, "recommit 65 failed");
    mem[17 * 4096] = 1;
    mem[65 * 4096] = 2;

    struct ws_race_ctx ctx = { mem, 0 };
    HANDLE churn = CreateThread(NULL, 0, ws_hole_churn_thread, &ctx, 0, NULL);
    CHECK(churn != NULL, "CreateThread ws_hole_churn_thread failed");
    for (int iter = 0; iter < 60; iter++) {
        memset(info, 0, sizeof(info));
        for (size_t i = 0; i < NPAGES; i++) info[i].VirtualAddress = mem + i * 4096;
        CHECK(pQWS(GetCurrentProcess(), info, (DWORD)sizeof(info)), "racy K32QueryWorkingSetEx iter %d failed", iter);
        /* Pages outside page 37 stay committed & resident throughout and must never be dropped. */
        for (size_t i = 0; i < NPAGES; i++) {
            if (i == 37) continue;
            if (!info[i].VirtualAttributes.Valid) {
                CHECK(0, "iter %d page %zu unexpectedly not Valid during concurrent ENOMEM sub-slice", iter, i);
                break;
            }
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (churn) {
        WaitForSingleObject(churn, 10000);
        CloseHandle(churn);
    }
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- H66 P3-3: CombineTransform & GdiFlush correctness + XMM6-15 preservation ---- */

#ifdef __x86_64__
static int call_combine_check_xmm(XFORM *out, const XFORM *a, const XFORM *b, BOOL *ret_out)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0x1122334455667700ULL + (uint64_t)i * 0x0101010101010101ULL;
    memset(after, 0, sizeof(after));
    BOOL (WINAPI *fn)(XFORM *, const XFORM *, const XFORM *) = CombineTransform;
    BOOL r;
    __asm__ __volatile__(
        "movdqu   0(%[b]), %%xmm6\n\t"
        "movdqu  16(%[b]), %%xmm7\n\t"
        "movdqu  32(%[b]), %%xmm8\n\t"
        "movdqu  48(%[b]), %%xmm9\n\t"
        "movdqu  64(%[b]), %%xmm10\n\t"
        "movdqu  80(%[b]), %%xmm11\n\t"
        "movdqu  96(%[b]), %%xmm12\n\t"
        "movdqu 112(%[b]), %%xmm13\n\t"
        "movdqu 128(%[b]), %%xmm14\n\t"
        "movdqu 144(%[b]), %%xmm15\n\t"
        "subq $40, %%rsp\n\t"
        "movq %[o], %%rcx\n\t"
        "movq %[pa], %%rdx\n\t"
        "movq %[pb], %%r8\n\t"
        "call *%[f]\n\t"
        "addq $40, %%rsp\n\t"
        "movdqu %%xmm6,    0(%[a])\n\t"
        "movdqu %%xmm7,   16(%[a])\n\t"
        "movdqu %%xmm8,   32(%[a])\n\t"
        "movdqu %%xmm9,   48(%[a])\n\t"
        "movdqu %%xmm10,  64(%[a])\n\t"
        "movdqu %%xmm11,  80(%[a])\n\t"
        "movdqu %%xmm12,  96(%[a])\n\t"
        "movdqu %%xmm13, 112(%[a])\n\t"
        "movdqu %%xmm14, 128(%[a])\n\t"
        "movdqu %%xmm15, 144(%[a])\n\t"
        : "=a"(r)
        : [b]"r"(before), [a]"r"(after), [o]"r"(out), [pa]"r"(a), [pb]"r"(b), [f]"r"(fn)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc"
    );
    *ret_out = r;
    return memcmp(before, after, sizeof(before)) == 0;
}

static int call_gdiflush_check_xmm(BOOL *ret_out)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0xAABBCCDDEEFF0000ULL + (uint64_t)i * 0x0203040506070809ULL;
    memset(after, 0, sizeof(after));
    BOOL (WINAPI *fn)(void) = GdiFlush;
    BOOL r;
    __asm__ __volatile__(
        "movdqu   0(%[b]), %%xmm6\n\t"
        "movdqu  16(%[b]), %%xmm7\n\t"
        "movdqu  32(%[b]), %%xmm8\n\t"
        "movdqu  48(%[b]), %%xmm9\n\t"
        "movdqu  64(%[b]), %%xmm10\n\t"
        "movdqu  80(%[b]), %%xmm11\n\t"
        "movdqu  96(%[b]), %%xmm12\n\t"
        "movdqu 112(%[b]), %%xmm13\n\t"
        "movdqu 128(%[b]), %%xmm14\n\t"
        "movdqu 144(%[b]), %%xmm15\n\t"
        "subq $40, %%rsp\n\t"
        "call *%[f]\n\t"
        "addq $40, %%rsp\n\t"
        "movdqu %%xmm6,    0(%[a])\n\t"
        "movdqu %%xmm7,   16(%[a])\n\t"
        "movdqu %%xmm8,   32(%[a])\n\t"
        "movdqu %%xmm9,   48(%[a])\n\t"
        "movdqu %%xmm10,  64(%[a])\n\t"
        "movdqu %%xmm11,  80(%[a])\n\t"
        "movdqu %%xmm12,  96(%[a])\n\t"
        "movdqu %%xmm13, 112(%[a])\n\t"
        "movdqu %%xmm14, 128(%[a])\n\t"
        "movdqu %%xmm15, 144(%[a])\n\t"
        : "=a"(r)
        : [b]"r"(before), [a]"r"(after), [f]"r"(fn)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc"
    );
    *ret_out = r;
    return memcmp(before, after, sizeof(before)) == 0;
}
#endif

static void test_gdi_combine_and_flush(void)
{
    /* GdiFlush fast path (no window DCs yet). */
    BOOL fret = FALSE;
#ifdef __x86_64__
    CHECK(call_gdiflush_check_xmm(&fret), "GdiFlush fast path clobbered XMM6-15");
    CHECK(fret == TRUE, "GdiFlush fast path returned %d", fret);
#else
    CHECK(GdiFlush() == TRUE, "GdiFlush fast path failed");
#endif

    /* CombineTransform: scale + translate fast path. */
    XFORM sa = { 2.0f, 0.0f, 0.0f, 3.0f, 10.0f, -5.0f };
    XFORM sb = { 4.0f, 0.0f, 0.0f, 5.0f, 1.5f, 2.5f };
    XFORM out = { 0 };
    BOOL ret = FALSE;
#ifdef __x86_64__
    CHECK(call_combine_check_xmm(&out, &sa, &sb, &ret), "CombineTransform scale clobbered XMM6-15");
#else
    ret = CombineTransform(&out, &sa, &sb);
#endif
    CHECK(ret == TRUE, "CombineTransform scale returned FALSE");
    CHECK(out.eM11 == 8.0f && out.eM12 == 0.0f && out.eM21 == 0.0f && out.eM22 == 15.0f &&
          out.eDx == 41.5f && out.eDy == -22.5f,
          "CombineTransform scale mismatch: %g %g %g %g %g %g",
          out.eM11, out.eM12, out.eM21, out.eM22, out.eDx, out.eDy);

    /* Aliasing out == a and out == b, plus unaligned buffer. */
    uint8_t raw[sizeof(XFORM) + 3];
    XFORM *unaligned = (XFORM *)(raw + 1);
    memcpy(unaligned, &sa, sizeof(XFORM));
    CHECK(CombineTransform(unaligned, unaligned, &sb) == TRUE, "CombineTransform unaligned alias failed");
    XFORM tmp;
    memcpy(&tmp, unaligned, sizeof(XFORM));
    CHECK(tmp.eM11 == 8.0f && tmp.eM22 == 15.0f && tmp.eDx == 41.5f && tmp.eDy == -22.5f,
          "CombineTransform unaligned alias mismatch");

    /* Zero offset through INF factor must yield 0 + b.dx, not NaN (Win11 off_term parity). */
    XFORM zoff = { 1.0f, -0.0f, 0.0f, 1.0f, 0.0f, -0.0f };
    XFORM infm = { INFINITY, 0.0f, -0.0f, INFINITY, 7.0f, 9.0f };
    CHECK(CombineTransform(&out, &zoff, &infm) == TRUE, "CombineTransform zero*INF failed");
    CHECK(out.eDx == 7.0f && out.eDy == 9.0f && out.eM12 == 0.0f && out.eM21 == 0.0f,
          "CombineTransform zero*INF mismatch: dx=%g dy=%g", out.eDx, out.eDy);

    /* Win11 2^32 offset limit on first transform only (second transform allowed; NaN allowed). */
    XFORM big_dx = { 1.0f, 0.0f, 0.0f, 1.0f, 4294967296.0f, 0.0f };
    XFORM big_dy = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, -4294967296.0f };
    XFORM inf_dx = { 1.0f, 0.0f, 0.0f, 1.0f, INFINITY, 0.0f };
    XFORM nan_dx = { 1.0f, 0.0f, 0.0f, 1.0f, NAN, 0.0f };
    CHECK(CombineTransform(&out, &big_dx, &sb) == FALSE, "|a.eDx| == 2^32 must fail");
    CHECK(CombineTransform(&out, &big_dy, &sb) == FALSE, "|a.eDy| == 2^32 must fail");
    CHECK(CombineTransform(&out, &inf_dx, &sb) == FALSE, "a.eDx == INF must fail");
    CHECK(CombineTransform(&out, &nan_dx, &sb) == TRUE && isnan(out.eDx), "a.eDx == NaN must succeed");
    CHECK(CombineTransform(&out, &sa, &big_dx) == TRUE, "b.eDx == 2^32 must succeed");

    /* General rotation/shear slow path + XMM6-15 preservation + aliasing. */
    XFORM ra = { 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f };
    XFORM rb = { 7.0f, 8.0f, 9.0f, 10.0f, 11.0f, 12.0f };
#ifdef __x86_64__
    CHECK(call_combine_check_xmm(&out, &ra, &rb, &ret), "CombineTransform slow clobbered XMM6-15");
#else
    ret = CombineTransform(&out, &ra, &rb);
#endif
    CHECK(ret == TRUE, "CombineTransform slow failed");
    CHECK(out.eM11 == 25.0f && out.eM12 == 28.0f && out.eM21 == 57.0f && out.eM22 == 64.0f &&
          out.eDx == 100.0f && out.eDy == 112.0f,
          "CombineTransform slow mismatch: %g %g %g %g %g %g",
          out.eM11, out.eM12, out.eM21, out.eM22, out.eDx, out.eDy);
    XFORM alias_b = rb;
    CHECK(CombineTransform(&alias_b, &ra, &alias_b) == TRUE &&
          alias_b.eM11 == 25.0f && alias_b.eDx == 100.0f && alias_b.eDy == 112.0f,
          "CombineTransform slow alias out==b mismatch");

    /* NULL / invalid pointers. */
#ifdef __x86_64__
    CHECK(call_combine_check_xmm(NULL, &sa, &sb, &ret) && ret == FALSE, "CombineTransform NULL out failed");
#else
    CHECK(CombineTransform(NULL, &sa, &sb) == FALSE, "CombineTransform NULL out failed");
#endif
    CHECK(CombineTransform(&out, NULL, &sb) == FALSE, "CombineTransform NULL a failed");
    CHECK(CombineTransform(&out, &sa, NULL) == FALSE, "CombineTransform NULL b failed");
    CHECK(CombineTransform((XFORM *)(uintptr_t)0x1000, &sa, &sb) == FALSE, "CombineTransform bad out failed");

    /* GdiFlush slow path with live window DC + GdiSetBatchLimit(1) + XMM6-15 preservation. */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "SibLckP3GdiFlushCls";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA(wc.lpszClassName, "t", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowA failed err=%lu", GetLastError());
    if (hwnd) {
        HDC hdc = GetDC(hwnd);
        CHECK(hdc != NULL, "GetDC failed");
        if (hdc) {
            PatBlt(hdc, 0, 0, 16, 16, WHITENESS);
#ifdef __x86_64__
            CHECK(call_gdiflush_check_xmm(&fret), "GdiFlush slow path clobbered XMM6-15");
            CHECK(fret == TRUE, "GdiFlush slow path returned %d", fret);
#else
            CHECK(GdiFlush() == TRUE, "GdiFlush slow path failed");
#endif
            DWORD prev = GdiSetBatchLimit(1);
            CHECK(prev == 20 && GdiGetBatchLimit() == 1, "GdiSetBatchLimit(1) failed prev=%lu cur=%lu", prev, GdiGetBatchLimit());
            GdiSetBatchLimit(20);
            ReleaseDC(hwnd, hdc);
        }
        DestroyWindow(hwnd);
    }
    /* Back to empty win_dc_head fast path after DestroyWindow. */
    CHECK(GdiFlush() == TRUE, "GdiFlush post-destroy failed");
}

/* ---- SIB-PH1-LCK-09: StageLock (proton.cpp) stress, TerminateThread unwind & ExitProcess safety ---- */

static volatile LONG g_stage_stop = 0;
static volatile LONG g_stage_calls = 0;

static DWORD WINAPI stage_lock_worker(LPVOID arg)
{
    int loops = (int)(intptr_t)arg;
    for (int i = 0; (loops < 0 || i < loops) && !InterlockedCompareExchange(&g_stage_stop, 0, 0); i++) {
        /* With PROTON_NO_D3D11=1 and .titania-proton-dlls-{64,32} present, LoadLibraryA("d3d11.dll")
         * enters tt_proton_search -> proton_stage_one -> StageLock every call and returns NULL. */
        HMODULE m = LoadLibraryA("d3d11.dll");
        if (m) FreeLibrary(m);
        InterlockedIncrement(&g_stage_calls);
    }
    return 0;
}

static void WINAPI stage_fls_exit_cb(PVOID data)
{
    if (!data) return;
    /* Runs during ExitProcess after terminate_other_threads (tt_process_only_exiter() == true).
     * Must not deadlock on StageLock::cv or flock even if a frozen thread held StageLock. */
    HMODULE m = LoadLibraryA("d3d11.dll");
    if (m) FreeLibrary(m);
}

static int run_stage_child(int exit_race)
{
    if (!exit_race) {
        /* 4 concurrent threads hammering StageLock; terminate 2 mid-flight and verify
         * the remaining 2 finish without stuck gate, lost broadcast, or leaked fd. */
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            int loops = (i < 2) ? 2000 : 30;
            th[i] = CreateThread(NULL, 0, stage_lock_worker, (LPVOID)(intptr_t)loops, 0, NULL);
            if (!th[i]) return 10;
        }
        Sleep(5);
        TerminateThread(th[0], 0);
        TerminateThread(th[1], 0);
        for (int i = 2; i < 4; i++) {
            if (WaitForSingleObject(th[i], 10000) != WAIT_OBJECT_0) return 11 + i;
            CloseHandle(th[i]);
        }
        WaitForSingleObject(th[0], 5000);
        WaitForSingleObject(th[1], 5000);
        CloseHandle(th[0]);
        CloseHandle(th[1]);
        /* One more sequential StageLock pass on main thread after TerminateThread unwinds. */
        HMODULE m = LoadLibraryA("d3d11.dll");
        if (m) FreeLibrary(m);
        return (g_stage_calls >= 60) ? 0 : 15;
    } else {
        DWORD fls = FlsAlloc(stage_fls_exit_cb);
        if (fls == FLS_OUT_OF_INDEXES) return 20;
        FlsSetValue(fls, (PVOID)(uintptr_t)1);
        HANDLE th[2];
        for (int i = 0; i < 2; i++) {
            th[i] = CreateThread(NULL, 0, stage_lock_worker, (LPVOID)(intptr_t)-1, 0, NULL);
            if (!th[i]) return 21;
        }
        Sleep(10);
        ExitProcess(0);
    }
}

static void spawn_stage_child(const char *arg, const char *label)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof(exe));
    CHECK(n > 0 && n < sizeof(exe), "GetModuleFileNameA failed for %s", label);
    if (!n || n >= sizeof(exe)) return;
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(%s) failed err=%lu", label, GetLastError());
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    CHECK(w == WAIT_OBJECT_0, "%s timed out (w=0x%lx)", label, w);
    DWORD ec = 99;
    if (w == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "%s exited with %lu", label, ec);
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_proton_stage_lock(void)
{
    char prefix[MAX_PATH];
    DWORD plen = GetEnvironmentVariableA("TITANIA_PREFIX", prefix, sizeof(prefix));
    CHECK(plen > 0 && plen < sizeof(prefix), "TITANIA_PREFIX missing");
    if (!plen || plen >= sizeof(prefix)) return;

    /* Create an empty proton manifest in the test prefix so proton_stage_one enters StageLock. */
    char mpath[MAX_PATH + 64];
    const char *mname = (sizeof(void *) == 8) ? ".titania-proton-dlls-64" : ".titania-proton-dlls-32";
    snprintf(mpath, sizeof(mpath), "Z:%s\\%s", prefix, mname);
    for (char *p = mpath; *p; p++) if (*p == '/') *p = '\\';
    HANDLE mf = CreateFileA(mpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(mf != INVALID_HANDLE_VALUE, "failed to create manifest %s err=%lu", mpath, GetLastError());
    if (mf == INVALID_HANDLE_VALUE) return;
    CloseHandle(mf);

    SetEnvironmentVariableA("PROTON_NO_D3D11", "1");
    spawn_stage_child("--stage-child", "StageLock TerminateThread+broadcast");
    spawn_stage_child("--stage-exit-child", "StageLock ExitProcess");
    SetEnvironmentVariableA("PROTON_NO_D3D11", NULL);
    DeleteFileA(mpath);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--stage-child") == 0) return run_stage_child(0);
    if (argc >= 2 && strcmp(argv[1], "--stage-exit-child") == 0) return run_stage_child(1);
    test_setup_log();
    test_proton_stage_lock();
    test_k32_query_working_set_ex();
    test_gdi_combine_and_flush();
    if (g_fail) {
        fprintf(stderr, "TEST_SIB_PH1_LCK_P3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_LCK_P3_1440 OK\n");
    return 0;
}
