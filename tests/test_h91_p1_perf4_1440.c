/*
 * Focused dual-arch regression test for Bug Hunt 91 P1+P2 Perf Batch 4:
 *   - H91-PRF-06:
 *     * gdi32!ModifyWorldTransform & CombineTransform (TT_NOSP 0-spill, modes 1..4, invalid modes, NULL/bad ptrs)
 *     * gdi32!GetSystemPaletteEntries (tt_probe_write_range 0-spill, static 20 entries, start/count bounds, NULL/RO ptrs)
 *     * user32!GetKeyboardState (no-queue worker thread -> get_keyboard_state_noqueue TT_NOSP, NULL/RO ptrs)
 *     * ntdll!RtlValidAcl, RtlCopyLuidAndAttributesArray, RtlInitializeSidEx (TT_NOSP sweep sanity)
 *     * kernel32!BaseFormatTimeOut, BaseVerifyUnicodeString, CheckElevationEnabled (TT_NOSP sweep sanity)
 *     * gdiplus!GdipBitmapGetHistogramSize (TT_NOSP sweep sanity)
 *   - H91-PRF-14 (src/process_thread.cpp):
 *     * kernel32!IsWow64Process (self pseudo-handle, NULL handle, real handle, low-rights, invalid handle, NULL/RO/PAGE_GUARD out-ptr)
 *     * kernel32!GetPriorityClass (self pseudo-handle, SetPriorityClass round-trip, real handle, low-rights, invalid/NULL handle)
 *     * kernel32!GetProcessAffinityMask (self pseudo-handle, real handle, low-rights, invalid handle, NULL/RO/PAGE_GUARD out-ptrs)
 *   - x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static jmp_buf g_jb;
static volatile LONG g_catch_mode = 0; /* 0=off, 1=longjmp on AV/guard, 2=count guard and continue */
static volatile DWORD g_last_exc = 0;
static volatile LONG g_guard_hits = 0;
static volatile DWORD g_veh_tid = 0;

static LONG CALLBACK perf4_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_catch_mode == 2 && code == STATUS_GUARD_PAGE_VIOLATION) {
        g_last_exc = code;
        InterlockedIncrement(&g_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_catch_mode == 1 && (code == STATUS_ACCESS_VIOLATION || code == STATUS_GUARD_PAGE_VIOLATION)) {
        g_last_exc = code;
        g_catch_mode = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int approx(float a, float b) { return fabsf(a - b) < 1e-4f; }

static void test_gdi_dc(void *ro_page, void *noacc_page)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32.dll)");
    if (!gdi) return;

    typedef HDC  (WINAPI *pfn_CreateCompatibleDC)(HDC);
    typedef BOOL (WINAPI *pfn_DeleteDC)(HDC);
    typedef int  (WINAPI *pfn_SetGraphicsMode)(HDC, int);
    typedef BOOL (WINAPI *pfn_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
    typedef BOOL (WINAPI *pfn_GetWorldTransform)(HDC, XFORM *);
    typedef BOOL (WINAPI *pfn_CombineTransform)(XFORM *, const XFORM *, const XFORM *);
    typedef UINT (WINAPI *pfn_GetSystemPaletteEntries)(HDC, UINT, UINT, PALETTEENTRY *);

    pfn_CreateCompatibleDC pCreateDC = (pfn_CreateCompatibleDC)(void *)GetProcAddress(gdi, "CreateCompatibleDC");
    pfn_DeleteDC pDeleteDC = (pfn_DeleteDC)(void *)GetProcAddress(gdi, "DeleteDC");
    pfn_SetGraphicsMode pSetGM = (pfn_SetGraphicsMode)(void *)GetProcAddress(gdi, "SetGraphicsMode");
    pfn_ModifyWorldTransform pMWT = (pfn_ModifyWorldTransform)(void *)GetProcAddress(gdi, "ModifyWorldTransform");
    pfn_GetWorldTransform pGWT = (pfn_GetWorldTransform)(void *)GetProcAddress(gdi, "GetWorldTransform");
    pfn_CombineTransform pComb = (pfn_CombineTransform)(void *)GetProcAddress(gdi, "CombineTransform");
    pfn_GetSystemPaletteEntries pGSPE = (pfn_GetSystemPaletteEntries)(void *)GetProcAddress(gdi, "GetSystemPaletteEntries");
    CHECK(pCreateDC && pDeleteDC && pSetGM && pMWT && pGWT && pComb && pGSPE, "gdi32 exports");
    if (!pCreateDC || !pDeleteDC || !pSetGM || !pMWT || !pGWT || !pComb || !pGSPE) return;

    HDC dc = pCreateDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC(NULL)");
    if (!dc) return;

    /* GM_COMPATIBLE: ModifyWorldTransform must fail */
    XFORM x_scale = { 2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f };
    XFORM x_rot = { 0.0f, 1.0f, -1.0f, 0.0f, 5.0f, 7.0f };
    XFORM got;
    BOOL ok;

    XMM_GUARD_BEGIN();
    ok = pMWT(dc, &x_scale, MWT_LEFTMULTIPLY);
    XMM_GUARD_END("ModifyWorldTransform GM_COMPATIBLE");
    CHECK(!ok, "ModifyWorldTransform fails in GM_COMPATIBLE");

    CHECK(pSetGM(dc, GM_ADVANCED) != 0, "SetGraphicsMode(GM_ADVANCED)");

    /* MWT_IDENTITY with NULL x */
    XMM_GUARD_BEGIN();
    ok = pMWT(dc, NULL, MWT_IDENTITY);
    XMM_GUARD_END("ModifyWorldTransform MWT_IDENTITY");
    CHECK(ok, "ModifyWorldTransform MWT_IDENTITY");
    memset(&got, 0, sizeof(got));
    CHECK(pGWT(dc, &got) && approx(got.eM11, 1.0f) && approx(got.eM22, 1.0f) &&
          approx(got.eM12, 0.0f) && approx(got.eM21, 0.0f) && approx(got.eDx, 0.0f) && approx(got.eDy, 0.0f),
          "GetWorldTransform after MWT_IDENTITY");

    /* MWT_SET (4) */
    XMM_GUARD_BEGIN();
    ok = pMWT(dc, &x_scale, 4 /* MWT_SET */);
    XMM_GUARD_END("ModifyWorldTransform MWT_SET");
    CHECK(ok, "ModifyWorldTransform MWT_SET");
    CHECK(pGWT(dc, &got) && approx(got.eM11, 2.0f) && approx(got.eM22, 3.0f) &&
          approx(got.eDx, 10.0f) && approx(got.eDy, 20.0f), "GetWorldTransform after MWT_SET");

    /* MWT_LEFTMULTIPLY (2): x_rot * x_scale */
    XFORM exp_left;
    XMM_GUARD_BEGIN();
    ok = pComb(&exp_left, &x_rot, &x_scale);
    XMM_GUARD_END("CombineTransform non-scale");
    CHECK(ok, "CombineTransform non-scale");

    XMM_GUARD_BEGIN();
    ok = pMWT(dc, &x_rot, MWT_LEFTMULTIPLY);
    XMM_GUARD_END("ModifyWorldTransform MWT_LEFTMULTIPLY");
    CHECK(ok, "ModifyWorldTransform MWT_LEFTMULTIPLY");
    CHECK(pGWT(dc, &got) && approx(got.eM11, exp_left.eM11) && approx(got.eM12, exp_left.eM12) &&
          approx(got.eM21, exp_left.eM21) && approx(got.eM22, exp_left.eM22) &&
          approx(got.eDx, exp_left.eDx) && approx(got.eDy, exp_left.eDy),
          "GetWorldTransform after MWT_LEFTMULTIPLY");

    /* MWT_RIGHTMULTIPLY (3): current * x_scale */
    XFORM exp_right;
    CHECK(pComb(&exp_right, &got, &x_scale), "CombineTransform for right");
    XMM_GUARD_BEGIN();
    ok = pMWT(dc, &x_scale, MWT_RIGHTMULTIPLY);
    XMM_GUARD_END("ModifyWorldTransform MWT_RIGHTMULTIPLY");
    CHECK(ok, "ModifyWorldTransform MWT_RIGHTMULTIPLY");
    CHECK(pGWT(dc, &got) && approx(got.eM11, exp_right.eM11) && approx(got.eM12, exp_right.eM12) &&
          approx(got.eM21, exp_right.eM21) && approx(got.eM22, exp_right.eM22) &&
          approx(got.eDx, exp_right.eDx) && approx(got.eDy, exp_right.eDy),
          "GetWorldTransform after MWT_RIGHTMULTIPLY");

    /* Invalid mode, NULL x, invalid HDC, inaccessible x */
    XMM_GUARD_BEGIN();
    ok = pMWT(dc, &x_scale, 0);
    XMM_GUARD_END("ModifyWorldTransform mode=0");
    CHECK(!ok, "ModifyWorldTransform mode=0 fails");

    XMM_GUARD_BEGIN();
    ok = pMWT(dc, &x_scale, 5);
    XMM_GUARD_END("ModifyWorldTransform mode=5");
    CHECK(!ok, "ModifyWorldTransform mode=5 fails");

    XMM_GUARD_BEGIN();
    ok = pMWT(dc, NULL, MWT_LEFTMULTIPLY);
    XMM_GUARD_END("ModifyWorldTransform NULL x");
    CHECK(!ok, "ModifyWorldTransform NULL x mode=2 fails");

    XMM_GUARD_BEGIN();
    ok = pMWT((HDC)(uintptr_t)0xDEADBEEF, &x_scale, MWT_IDENTITY);
    XMM_GUARD_END("ModifyWorldTransform bad hdc");
    CHECK(!ok, "ModifyWorldTransform bad hdc fails");

    if (noacc_page) {
        XMM_GUARD_BEGIN();
        ok = pMWT(dc, (const XFORM *)noacc_page, MWT_LEFTMULTIPLY);
        XMM_GUARD_END("ModifyWorldTransform noaccess x");
        CHECK(!ok, "ModifyWorldTransform NOACCESS x fails cleanly");
    }

    /* GetSystemPaletteEntries: cold + warm 0-spill calls, static 20 entries, NULL/RO/bounds */
    PALETTEENTRY pal[256];
    UINT r;
    for (int iter = 0; iter < 16; iter++) {
        memset(pal, 0xCC, sizeof(pal));
        XMM_GUARD_BEGIN();
        r = pGSPE(dc, 0, 256, pal);
        XMM_GUARD_END("GetSystemPaletteEntries 0..256");
        CHECK(r == 0, "GetSystemPaletteEntries returns 0 on 32bpp (got %u)", r);
        /* Index 0 is black (0,0,0), index 255 is white (255,255,255), middle 10..245 is black */
        CHECK(pal[0].peRed == 0 && pal[0].peGreen == 0 && pal[0].peBlue == 0, "pal[0] black");
        CHECK(pal[255].peRed == 255 && pal[255].peGreen == 255 && pal[255].peBlue == 255,
              "pal[255] white (got %u,%u,%u)", pal[255].peRed, pal[255].peGreen, pal[255].peBlue);
        CHECK(pal[128].peRed == 0 && pal[128].peGreen == 0 && pal[128].peBlue == 0, "pal[128] black");
    }

    /* Tail slice start=246, n=10 */
    PALETTEENTRY tail[10];
    memset(tail, 0x55, sizeof(tail));
    XMM_GUARD_BEGIN();
    r = pGSPE(dc, 246, 10, tail);
    XMM_GUARD_END("GetSystemPaletteEntries tail");
    CHECK(r == 0 && tail[9].peRed == 255 && tail[9].peGreen == 255 && tail[9].peBlue == 255,
          "GetSystemPaletteEntries tail[9] white");

    /* NULL out, count=0, start>=256, RO out */
    XMM_GUARD_BEGIN();
    r = pGSPE(dc, 0, 16, NULL);
    XMM_GUARD_END("GetSystemPaletteEntries NULL");
    CHECK(r == 0, "GetSystemPaletteEntries NULL returns 0");

    XMM_GUARD_BEGIN();
    r = pGSPE(dc, 0, 0, pal);
    XMM_GUARD_END("GetSystemPaletteEntries n=0");
    CHECK(r == 0, "GetSystemPaletteEntries n=0 returns 0");

    XMM_GUARD_BEGIN();
    r = pGSPE(dc, 256, 10, pal);
    XMM_GUARD_END("GetSystemPaletteEntries start=256");
    CHECK(r == 0, "GetSystemPaletteEntries start=256 returns 0");

    if (ro_page) {
        XMM_GUARD_BEGIN();
        r = pGSPE(dc, 0, 16, (PALETTEENTRY *)ro_page);
        XMM_GUARD_END("GetSystemPaletteEntries RO");
        CHECK(r == 0, "GetSystemPaletteEntries RO returns 0 cleanly");
    }

    pDeleteDC(dc);
}

typedef struct {
    BOOL (WINAPI *pGetKeyboardState)(BYTE *);
    void *ro_page;
} KbdThreadCtx;

static DWORD WINAPI kbd_noqueue_thread(void *arg)
{
    KbdThreadCtx *c = (KbdThreadCtx *)arg;
    BYTE ks[256];
    memset(ks, 0xAA, sizeof(ks));
    BOOL ok;
    XMM_GUARD_BEGIN();
    ok = c->pGetKeyboardState(ks);
    XMM_GUARD_END("GetKeyboardState noqueue");
    CHECK(ok, "GetKeyboardState on fresh no-queue thread succeeds");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = c->pGetKeyboardState(NULL);
    XMM_GUARD_END("GetKeyboardState NULL");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetKeyboardState NULL -> ERROR_NOACCESS");

    if (c->ro_page) {
        SetLastError(0);
        XMM_GUARD_BEGIN();
        ok = c->pGetKeyboardState((BYTE *)c->ro_page);
        XMM_GUARD_END("GetKeyboardState RO");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetKeyboardState RO -> ERROR_NOACCESS");
    }
    return 0;
}

static void test_user32_keyboard_noqueue(void *ro_page)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "LoadLibrary(user32.dll)");
    if (!u32) return;
    KbdThreadCtx ctx;
    ctx.pGetKeyboardState = (BOOL (WINAPI *)(BYTE *))(void *)GetProcAddress(u32, "GetKeyboardState");
    ctx.ro_page = ro_page;
    CHECK(ctx.pGetKeyboardState != NULL, "GetKeyboardState export");
    if (!ctx.pGetKeyboardState) return;

    HANDLE th = CreateThread(NULL, 0, kbd_noqueue_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread kbd_noqueue");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "kbd_noqueue join");
        CloseHandle(th);
    }
}

static void test_process_thread_fastpaths(void *ro_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL  (WINAPI *pfn_IsWow64Process)(HANDLE, PBOOL);
    typedef DWORD (WINAPI *pfn_GetPriorityClass)(HANDLE);
    typedef BOOL  (WINAPI *pfn_SetPriorityClass)(HANDLE, DWORD);
    typedef BOOL  (WINAPI *pfn_GetProcessAffinityMask)(HANDLE, PDWORD_PTR, PDWORD_PTR);

    pfn_IsWow64Process pIsWow64 = (pfn_IsWow64Process)(void *)GetProcAddress(k32, "IsWow64Process");
    pfn_GetPriorityClass pGetPrio = (pfn_GetPriorityClass)(void *)GetProcAddress(k32, "GetPriorityClass");
    pfn_SetPriorityClass pSetPrio = (pfn_SetPriorityClass)(void *)GetProcAddress(k32, "SetPriorityClass");
    pfn_GetProcessAffinityMask pGetAff = (pfn_GetProcessAffinityMask)(void *)GetProcAddress(k32, "GetProcessAffinityMask");
    CHECK(pIsWow64 && pGetPrio && pSetPrio && pGetAff, "kernel32 process_thread exports");
    if (!pIsWow64 || !pGetPrio || !pSetPrio || !pGetAff) return;

    HANDLE hSelfReal = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE hSelfNoQuery = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    HANDLE hInvalid = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK(hSelfReal != NULL && hSelfNoQuery != NULL, "OpenProcess self handles");

    /* ---- 1. IsWow64Process ---- */
    const BOOL expected_self_wow = (sizeof(void *) == 4) ? TRUE : FALSE;
    BOOL wow = 99;
    BOOL ok;

    /* Self pseudo-handle: cold + warm fast path */
    for (int i = 0; i < 64; i++) {
        wow = 99;
        XMM_GUARD_BEGIN();
        ok = pIsWow64(GetCurrentProcess(), &wow);
        XMM_GUARD_END("IsWow64Process self");
        CHECK(ok && wow == expected_self_wow, "IsWow64Process self iter=%d ok=%d wow=%d", i, ok, wow);
    }

    /* NULL handle: Win11 returns TRUE with FALSE on both x64 and x86 */
    for (int i = 0; i < 8; i++) {
        wow = 99;
        XMM_GUARD_BEGIN();
        ok = pIsWow64(NULL, &wow);
        XMM_GUARD_END("IsWow64Process NULL");
        CHECK(ok && wow == FALSE, "IsWow64Process NULL iter=%d ok=%d wow=%d", i, ok, wow);
    }

    /* Real handle with query rights */
    if (hSelfReal) {
        wow = 99;
        XMM_GUARD_BEGIN();
        ok = pIsWow64(hSelfReal, &wow);
        XMM_GUARD_END("IsWow64Process real");
        CHECK(ok && wow == expected_self_wow, "IsWow64Process real ok=%d wow=%d", ok, wow);
    }

    /* Real handle without query rights -> ERROR_ACCESS_DENIED */
    if (hSelfNoQuery) {
        SetLastError(0);
        XMM_GUARD_BEGIN();
        ok = pIsWow64(hSelfNoQuery, &wow);
        XMM_GUARD_END("IsWow64Process no-rights");
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "IsWow64Process no-rights gle=%lu", (unsigned long)GetLastError());
    }

    /* Invalid handle -> ERROR_INVALID_HANDLE */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = pIsWow64(hInvalid, &wow);
    XMM_GUARD_END("IsWow64Process invalid");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "IsWow64Process invalid gle=%lu", (unsigned long)GetLastError());

    /* Invalid handle with NULL out-ptr -> ERROR_INVALID_HANDLE (no AV!) */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = pIsWow64(hInvalid, NULL);
    XMM_GUARD_END("IsWow64Process invalid+NULL");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "IsWow64Process invalid+NULL gle=%lu", (unsigned long)GetLastError());

    /* NULL / RO out-ptr with self and NULL handle -> raises STATUS_ACCESS_VIOLATION */
    g_last_exc = 0; g_catch_mode = 1;
    if (setjmp(g_jb) == 0) {
        pIsWow64(GetCurrentProcess(), NULL);
        g_catch_mode = 0;
        CHECK(0, "IsWow64Process(self, NULL) must raise AV");
    } else {
        CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "IsWow64Process(self, NULL) exc=0x%lx", (unsigned long)g_last_exc);
    }

    g_last_exc = 0; g_catch_mode = 1;
    if (setjmp(g_jb) == 0) {
        pIsWow64(NULL, NULL);
        g_catch_mode = 0;
        CHECK(0, "IsWow64Process(NULL, NULL) must raise AV");
    } else {
        CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "IsWow64Process(NULL, NULL) exc=0x%lx", (unsigned long)g_last_exc);
    }

    if (ro_page) {
        g_last_exc = 0; g_catch_mode = 1;
        if (setjmp(g_jb) == 0) {
            pIsWow64(GetCurrentProcess(), (PBOOL)ro_page);
            g_catch_mode = 0;
            CHECK(0, "IsWow64Process(self, RO) must raise AV");
        } else {
            CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "IsWow64Process(self, RO) exc=0x%lx", (unsigned long)g_last_exc);
        }
    }

    /* PAGE_GUARD out-ptr: must raise STATUS_GUARD_PAGE_VIOLATION once and succeed on continue */
    void *gp_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp_page != NULL, "VirtualAlloc guard page");
    if (gp_page) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(gp_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD");
        g_last_exc = 0;
        InterlockedExchange(&g_guard_hits, 0);
        g_catch_mode = 2;
        ok = pIsWow64(GetCurrentProcess(), (PBOOL)gp_page);
        g_catch_mode = 0;
        CHECK(ok && g_guard_hits == 1 && *(BOOL *)gp_page == expected_self_wow,
              "IsWow64Process PAGE_GUARD ok=%d hits=%ld val=%d", ok, (long)g_guard_hits, *(BOOL *)gp_page);
        VirtualFree(gp_page, 0, MEM_RELEASE);
    }

    /* ---- 2. GetPriorityClass ---- */
    DWORD orig_pc = pGetPrio(GetCurrentProcess());
    CHECK(orig_pc == NORMAL_PRIORITY_CLASS || orig_pc == BELOW_NORMAL_PRIORITY_CLASS ||
          orig_pc == ABOVE_NORMAL_PRIORITY_CLASS || orig_pc == HIGH_PRIORITY_CLASS ||
          orig_pc == IDLE_PRIORITY_CLASS, "initial GetPriorityClass=0x%lx", (unsigned long)orig_pc);

    /* Warm fast path */
    for (int i = 0; i < 64; i++) {
        DWORD pc;
        XMM_GUARD_BEGIN();
        pc = pGetPrio(GetCurrentProcess());
        XMM_GUARD_END("GetPriorityClass self");
        CHECK(pc == orig_pc, "GetPriorityClass self iter=%d pc=0x%lx", i, (unsigned long)pc);
    }

    /* Mutate via SetPriorityClass and observe live proc_page update on 0-spill fast path */
    CHECK(pSetPrio(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS), "SetPriorityClass(BELOW_NORMAL)");
    {
        DWORD pc;
        XMM_GUARD_BEGIN();
        pc = pGetPrio(GetCurrentProcess());
        XMM_GUARD_END("GetPriorityClass after SetPriorityClass");
        CHECK(pc == BELOW_NORMAL_PRIORITY_CLASS, "GetPriorityClass reflects BELOW_NORMAL (got 0x%lx)", (unsigned long)pc);
    }
    if (hSelfReal) {
        DWORD pc;
        XMM_GUARD_BEGIN();
        pc = pGetPrio(hSelfReal);
        XMM_GUARD_END("GetPriorityClass real");
        CHECK(pc == BELOW_NORMAL_PRIORITY_CLASS, "GetPriorityClass real=0x%lx", (unsigned long)pc);
    }
    CHECK(pSetPrio(GetCurrentProcess(), orig_pc), "restore SetPriorityClass");
    CHECK(pGetPrio(GetCurrentProcess()) == orig_pc, "GetPriorityClass restored");

    if (hSelfNoQuery) {
        SetLastError(0);
        DWORD pc;
        XMM_GUARD_BEGIN();
        pc = pGetPrio(hSelfNoQuery);
        XMM_GUARD_END("GetPriorityClass no-rights");
        CHECK(pc == 0 && GetLastError() == ERROR_ACCESS_DENIED, "GetPriorityClass no-rights pc=%lu gle=%lu",
              (unsigned long)pc, (unsigned long)GetLastError());
    }

    SetLastError(0);
    {
        DWORD pc;
        XMM_GUARD_BEGIN();
        pc = pGetPrio(hInvalid);
        XMM_GUARD_END("GetPriorityClass invalid");
        CHECK(pc == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetPriorityClass invalid gle=%lu", (unsigned long)GetLastError());
    }
    SetLastError(0);
    {
        DWORD pc;
        XMM_GUARD_BEGIN();
        pc = pGetPrio(NULL);
        XMM_GUARD_END("GetPriorityClass NULL");
        CHECK(pc == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetPriorityClass NULL gle=%lu", (unsigned long)GetLastError());
    }

    /* ---- 3. GetProcessAffinityMask ---- */
    DWORD_PTR pm0 = 0, sm0 = 0;
    XMM_GUARD_BEGIN();
    ok = pGetAff(GetCurrentProcess(), &pm0, &sm0);
    XMM_GUARD_END("GetProcessAffinityMask cold");
    CHECK(ok && pm0 != 0 && sm0 != 0 && (pm0 & ~sm0) == 0,
          "GetProcessAffinityMask cold ok=%d pm=0x%llx sm=0x%llx",
          ok, (unsigned long long)pm0, (unsigned long long)sm0);

    /* Warm fast path */
    for (int i = 0; i < 64; i++) {
        DWORD_PTR pm = 0, sm = 0;
        XMM_GUARD_BEGIN();
        ok = pGetAff(GetCurrentProcess(), &pm, &sm);
        XMM_GUARD_END("GetProcessAffinityMask warm");
        CHECK(ok && pm == pm0 && sm == sm0, "GetProcessAffinityMask warm iter=%d", i);
    }

    /* Real handle */
    if (hSelfReal) {
        DWORD_PTR pm = 0, sm = 0;
        XMM_GUARD_BEGIN();
        ok = pGetAff(hSelfReal, &pm, &sm);
        XMM_GUARD_END("GetProcessAffinityMask real");
        CHECK(ok && pm == pm0 && sm == sm0, "GetProcessAffinityMask real");
    }

    /* Low-rights handle -> ERROR_ACCESS_DENIED */
    if (hSelfNoQuery) {
        DWORD_PTR pm = 0, sm = 0;
        SetLastError(0);
        XMM_GUARD_BEGIN();
        ok = pGetAff(hSelfNoQuery, &pm, &sm);
        XMM_GUARD_END("GetProcessAffinityMask no-rights");
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessAffinityMask no-rights gle=%lu", (unsigned long)GetLastError());
    }

    /* Invalid handle (including NULL out-ptrs -> ERROR_INVALID_HANDLE, no AV!) */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = pGetAff(hInvalid, NULL, NULL);
    XMM_GUARD_END("GetProcessAffinityMask invalid+NULL");
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "GetProcessAffinityMask invalid+NULL gle=%lu", (unsigned long)GetLastError());

    /* Self pseudo-handle with NULL pm / NULL sm / RO pm / RO sm -> STATUS_ACCESS_VIOLATION */
    {
        DWORD_PTR tmp = 0;
        g_last_exc = 0; g_catch_mode = 1;
        if (setjmp(g_jb) == 0) {
            pGetAff(GetCurrentProcess(), NULL, &tmp);
            g_catch_mode = 0;
            CHECK(0, "GetProcessAffinityMask(self, NULL, &sm) must raise AV");
        } else {
            CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "GetProcessAffinityMask NULL pm exc=0x%lx", (unsigned long)g_last_exc);
        }

        g_last_exc = 0; g_catch_mode = 1;
        if (setjmp(g_jb) == 0) {
            pGetAff(GetCurrentProcess(), &tmp, NULL);
            g_catch_mode = 0;
            CHECK(0, "GetProcessAffinityMask(self, &pm, NULL) must raise AV");
        } else {
            CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "GetProcessAffinityMask NULL sm exc=0x%lx", (unsigned long)g_last_exc);
        }

        if (ro_page) {
            g_last_exc = 0; g_catch_mode = 1;
            if (setjmp(g_jb) == 0) {
                pGetAff(GetCurrentProcess(), (PDWORD_PTR)ro_page, &tmp);
                g_catch_mode = 0;
                CHECK(0, "GetProcessAffinityMask(self, RO, &sm) must raise AV");
            } else {
                CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "GetProcessAffinityMask RO pm exc=0x%lx", (unsigned long)g_last_exc);
            }

            g_last_exc = 0; g_catch_mode = 1;
            if (setjmp(g_jb) == 0) {
                pGetAff(GetCurrentProcess(), &tmp, (PDWORD_PTR)ro_page);
                g_catch_mode = 0;
                CHECK(0, "GetProcessAffinityMask(self, &pm, RO) must raise AV");
            } else {
                CHECK(g_last_exc == STATUS_ACCESS_VIOLATION, "GetProcessAffinityMask RO sm exc=0x%lx", (unsigned long)g_last_exc);
            }
        }
    }

    /* PAGE_GUARD pm -> must raise STATUS_GUARD_PAGE_VIOLATION (not swallowed!) */
    {
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc guard page aff");
        if (gp) {
            DWORD oldp = 0;
            DWORD_PTR sm = 0;
            CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD aff");
            g_last_exc = 0; g_catch_mode = 1;
            if (setjmp(g_jb) == 0) {
                pGetAff(GetCurrentProcess(), (PDWORD_PTR)gp, &sm);
                g_catch_mode = 0;
                CHECK(0, "GetProcessAffinityMask PAGE_GUARD pm must raise STATUS_GUARD_PAGE_VIOLATION");
            } else {
                CHECK(g_last_exc == STATUS_GUARD_PAGE_VIOLATION, "GetProcessAffinityMask PAGE_GUARD exc=0x%lx", (unsigned long)g_last_exc);
            }
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    if (hSelfReal) CloseHandle(hSelfReal);
    if (hSelfNoQuery) CloseHandle(hSelfNoQuery);
}

static void test_nosp_sweep_sanity(void)
{
    /* ntdll: RtlCreateAcl + RtlValidAcl + RtlInitializeSidEx */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        typedef LONG    (WINAPI *pfn_RtlCreateAcl)(void *, ULONG, ULONG);
        typedef BOOLEAN (WINAPI *pfn_RtlValidAcl)(const void *);
        typedef LONG    (__cdecl *pfn_RtlInitializeSidEx)(void *, const BYTE *, BYTE, ...);

        pfn_RtlCreateAcl pCreateAcl = (pfn_RtlCreateAcl)(void *)GetProcAddress(nt, "RtlCreateAcl");
        pfn_RtlValidAcl pValidAcl = (pfn_RtlValidAcl)(void *)GetProcAddress(nt, "RtlValidAcl");
        pfn_RtlInitializeSidEx pInitSidEx = (pfn_RtlInitializeSidEx)(void *)GetProcAddress(nt, "RtlInitializeSidEx");
        if (pCreateAcl && pValidAcl) {
            BYTE acl_buf[64];
            memset(acl_buf, 0, sizeof(acl_buf));
            CHECK(pCreateAcl(acl_buf, sizeof(acl_buf), 2) == 0, "RtlCreateAcl");
            BOOLEAN v;
            XMM_GUARD_BEGIN();
            v = pValidAcl(acl_buf);
            XMM_GUARD_END("RtlValidAcl");
            CHECK(v == TRUE, "RtlValidAcl valid");
            XMM_GUARD_BEGIN();
            v = pValidAcl(NULL);
            XMM_GUARD_END("RtlValidAcl NULL");
            CHECK(v == FALSE, "RtlValidAcl NULL");
        }
        if (pInitSidEx) {
            BYTE sid[68];
            BYTE auth[6] = { 0, 0, 0, 0, 0, 5 };
            LONG st;
            XMM_GUARD_BEGIN();
            st = pInitSidEx(sid, auth, 2, (DWORD)32, (DWORD)544);
            XMM_GUARD_END("RtlInitializeSidEx");
            CHECK(st == 0 && sid[0] == 1 && sid[1] == 2, "RtlInitializeSidEx ok st=0x%lx", (unsigned long)st);
        }
    }

    /* kernel32: BaseFormatTimeOut + CheckElevationEnabled */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (k32) {
        typedef int64_t *(WINAPI *pfn_BaseFormatTimeOut)(int64_t *, DWORD);
        typedef DWORD    (WINAPI *pfn_CheckElevationEnabled)(BOOL *);
        pfn_BaseFormatTimeOut pBFT = (pfn_BaseFormatTimeOut)(void *)GetProcAddress(k32, "BaseFormatTimeOut");
        pfn_CheckElevationEnabled pCEE = (pfn_CheckElevationEnabled)(void *)GetProcAddress(k32, "CheckElevationEnabled");
        if (pBFT) {
            int64_t t = 0;
            int64_t *res;
            XMM_GUARD_BEGIN();
            res = pBFT(&t, 250);
            XMM_GUARD_END("BaseFormatTimeOut 250ms");
            CHECK(res == &t && t == -2500000LL, "BaseFormatTimeOut 250ms");
            XMM_GUARD_BEGIN();
            res = pBFT(&t, INFINITE);
            XMM_GUARD_END("BaseFormatTimeOut INFINITE");
            CHECK(res == NULL, "BaseFormatTimeOut INFINITE");
        }
        if (pCEE) {
            BOOL en = 99;
            DWORD er;
            XMM_GUARD_BEGIN();
            er = pCEE(&en);
            XMM_GUARD_END("CheckElevationEnabled");
            CHECK(er == 0 && en == FALSE, "CheckElevationEnabled er=%lu en=%d", (unsigned long)er, en);
        }
    }

    /* gdiplus: GdipBitmapGetHistogramSize */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    if (gp) {
        typedef int (WINAPI *pfn_GdipBitmapGetHistogramSize)(int, UINT *);
        pfn_GdipBitmapGetHistogramSize pHist =
            (pfn_GdipBitmapGetHistogramSize)(void *)GetProcAddress(gp, "GdipBitmapGetHistogramSize");
        if (pHist) {
            UINT n = 0;
            int st;
            XMM_GUARD_BEGIN();
            st = pHist(0, &n);
            XMM_GUARD_END("GdipBitmapGetHistogramSize");
            CHECK(st == 0 && n == 256, "GdipBitmapGetHistogramSize st=%d n=%u", st, n);
        }
        FreeLibrary(gp);
    }
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, perf4_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc probe pages");

    test_gdi_dc(ro_page, noacc_page);
    test_user32_keyboard_noqueue(ro_page);
    test_process_thread_fastpaths(ro_page);
    test_nosp_sweep_sanity();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (noacc_page) VirtualFree(noacc_page, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H91_P1_PERF4_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H91_P1_PERF4_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
