/*
 * Regression test for Bug Hunt 34 + 35 P1/P2 Perf & Leak Batch:
 *   1. H35-PERF-04: host_clock.h / process.cpp monotonic & boottime clocks, GetProcessTimes/GetThreadTimes put_ft
 *   2. H35-PERF-04: gdi_dc.cpp poke_pt/poke_sz + gdi_region.cpp poke_rect (page-straddling RW->NOACCESS & RW->RW slow paths + coord helpers)
 *   3. H35-PERF-14: kernel32_sysinfo.cpp GetVersion 0-XMM fast path, live PEB mutation parity, custom/unmapped TEB->Peb slow path,
 *                   GetComputerNameA/W, VerifyVersionInfoW, RtlVerifyVersionInfo
 *   4. H34-SC-05 / gdi_misc.cpp: SetICMMode ICM_OFF erase & HDC reuse isolation, GetSysColorBrush lock-free fast path,
 *                   SetSysColors > 0x10000 uncapped + bad-pointer ERROR_NOACCESS, DrawFrameControl size-grip, ExtFloodFill
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
typedef struct {
    void *fn;
    uintptr_t a0, a1, a2, ret;
    xmm128_t want[10], got[10], saved[10];
} xmm_call_ctx;

/* Call fn(a0, a1, a2) with distinct known patterns in XMM6-15, verifying callee preserves all 10 regs. */
static __attribute__((noinline)) uintptr_t call_check_xmm(void *fn, uintptr_t a0, uintptr_t a1, uintptr_t a2, uint64_t seed, int *xmm_ok)
{
    xmm_call_ctx ctx;
    ctx.fn = fn; ctx.a0 = a0; ctx.a1 = a1; ctx.a2 = a2; ctx.ret = 0;
    for (int i = 0; i < 10; i++) {
        ctx.want[i].lo = seed ^ (0x1111111111111111ULL * (uint64_t)(i + 1));
        ctx.want[i].hi = (~seed) ^ (0x2222222222222222ULL * (uint64_t)(i + 1));
    }
    xmm_call_ctx *p = &ctx;
    __asm__ volatile(
        "push %%rbx\n\t"
        "mov %[p], %%rbx\n\t"
        "movdqu %%xmm6,  0x168(%%rbx)\n\t"
        "movdqu %%xmm7,  0x178(%%rbx)\n\t"
        "movdqu %%xmm8,  0x188(%%rbx)\n\t"
        "movdqu %%xmm9,  0x198(%%rbx)\n\t"
        "movdqu %%xmm10, 0x1a8(%%rbx)\n\t"
        "movdqu %%xmm11, 0x1b8(%%rbx)\n\t"
        "movdqu %%xmm12, 0x1c8(%%rbx)\n\t"
        "movdqu %%xmm13, 0x1d8(%%rbx)\n\t"
        "movdqu %%xmm14, 0x1e8(%%rbx)\n\t"
        "movdqu %%xmm15, 0x1f8(%%rbx)\n\t"
        "movdqu 0x028(%%rbx), %%xmm6\n\t"
        "movdqu 0x038(%%rbx), %%xmm7\n\t"
        "movdqu 0x048(%%rbx), %%xmm8\n\t"
        "movdqu 0x058(%%rbx), %%xmm9\n\t"
        "movdqu 0x068(%%rbx), %%xmm10\n\t"
        "movdqu 0x078(%%rbx), %%xmm11\n\t"
        "movdqu 0x088(%%rbx), %%xmm12\n\t"
        "movdqu 0x098(%%rbx), %%xmm13\n\t"
        "movdqu 0x0a8(%%rbx), %%xmm14\n\t"
        "movdqu 0x0b8(%%rbx), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "mov 0x08(%%rbx), %%rcx\n\t"
        "mov 0x10(%%rbx), %%rdx\n\t"
        "mov 0x18(%%rbx), %%r8\n\t"
        "call *0x00(%%rbx)\n\t"
        "add $40, %%rsp\n\t"
        "mov %%rax, 0x20(%%rbx)\n\t"
        "movdqu %%xmm6,  0x0c8(%%rbx)\n\t"
        "movdqu %%xmm7,  0x0d8(%%rbx)\n\t"
        "movdqu %%xmm8,  0x0e8(%%rbx)\n\t"
        "movdqu %%xmm9,  0x0f8(%%rbx)\n\t"
        "movdqu %%xmm10, 0x108(%%rbx)\n\t"
        "movdqu %%xmm11, 0x118(%%rbx)\n\t"
        "movdqu %%xmm12, 0x128(%%rbx)\n\t"
        "movdqu %%xmm13, 0x138(%%rbx)\n\t"
        "movdqu %%xmm14, 0x148(%%rbx)\n\t"
        "movdqu %%xmm15, 0x158(%%rbx)\n\t"
        "movdqu 0x168(%%rbx), %%xmm6\n\t"
        "movdqu 0x178(%%rbx), %%xmm7\n\t"
        "movdqu 0x188(%%rbx), %%xmm8\n\t"
        "movdqu 0x198(%%rbx), %%xmm9\n\t"
        "movdqu 0x1a8(%%rbx), %%xmm10\n\t"
        "movdqu 0x1b8(%%rbx), %%xmm11\n\t"
        "movdqu 0x1c8(%%rbx), %%xmm12\n\t"
        "movdqu 0x1d8(%%rbx), %%xmm13\n\t"
        "movdqu 0x1e8(%%rbx), %%xmm14\n\t"
        "movdqu 0x1f8(%%rbx), %%xmm15\n\t"
        "pop %%rbx\n\t"
        : : [p] "r"(p)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    *xmm_ok = (memcmp(ctx.want, ctx.got, sizeof ctx.want) == 0);
    return ctx.ret;
}
#endif

static uint8_t *get_teb(void)
{
    uint8_t *p;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p));
#else
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(p));
#endif
    return p;
}

static void test_getversion_and_sysinfo(void)
{
    typedef LONG (WINAPI *pRtlVerifyVersionInfo_t)(OSVERSIONINFOEXW *, DWORD, DWORDLONG);
    typedef LONG (WINAPI *pRtlGetVersion_t)(OSVERSIONINFOEXW *);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pRtlVerifyVersionInfo_t pRtlVerify = (pRtlVerifyVersionInfo_t)(void *)GetProcAddress(ntdll, "RtlVerifyVersionInfo");
    pRtlGetVersion_t pRtlGetVer = (pRtlGetVersion_t)(void *)GetProcAddress(ntdll, "RtlGetVersion");

    uint8_t *teb = get_teb();
#ifdef _WIN64
    const size_t teb_peb_off = 0x60;
    const size_t peb_maj_off = 0x118;
    const size_t peb_min_off = 0x11C;
    const size_t peb_bld_off = 0x120;
    const size_t peb_plt_off = 0x124;
#else
    const size_t teb_peb_off = 0x30;
    const size_t peb_maj_off = 0xA4;
    const size_t peb_min_off = 0xA8;
    const size_t peb_bld_off = 0xAC;
    const size_t peb_plt_off = 0xB0;
#endif
    uint8_t **peb_slot = (uint8_t **)(teb + teb_peb_off);
    uint8_t *orig_peb = *peb_slot;
    CHECK(orig_peb != NULL, "TEB->Peb non-null");

    /* Unmanifested PE gets Win8 told-version (6.2.9200) from GetVersion/GetVersionEx, while platform bit comes from live PEB */
    DWORD v0 = GetVersion();
    OSVERSIONINFOEXW gx;
    memset(&gx, 0, sizeof gx);
    gx.dwOSVersionInfoSize = sizeof gx;
    CHECK(GetVersionExW((OSVERSIONINFOW *)&gx), "GetVersionExW baseline");
    DWORD expect0 = ((gx.dwBuildNumber & 0xFFFFu) << 16) | ((gx.dwMinorVersion & 0xFFu) << 8) | (gx.dwMajorVersion & 0xFFu);
    if (gx.dwPlatformId != 2u) expect0 |= 0x80000000u;
    CHECK(v0 == expect0, "GetVersion matches GetVersionExW 0x%08lx == 0x%08lx", (unsigned long)v0, (unsigned long)expect0);

#ifdef _WIN64
    int xmm_ok = 0;
    void *pGetVer = (void *)GetProcAddress(k32, "GetVersion");
    DWORD vx = (DWORD)call_check_xmm(pGetVer, 0, 0, 0, 0xCAFEBABE12345678ULL, &xmm_ok);
    CHECK(vx == v0 && xmm_ok, "GetVersion x64 preserved XMM6-15 (vx=0x%08lx, ok=%d)", (unsigned long)vx, xmm_ok);
#endif

    /* Live PEB mutation parity: OSPlatformId affects GetVersion bit 31 immediately, RtlGetVersion sees all 4 live fields */
    DWORD orig_maj = *(volatile DWORD *)(orig_peb + peb_maj_off);
    DWORD orig_min = *(volatile DWORD *)(orig_peb + peb_min_off);
    WORD  orig_bld = *(volatile WORD  *)(orig_peb + peb_bld_off);
    DWORD orig_plt = *(volatile DWORD *)(orig_peb + peb_plt_off);
    *(volatile DWORD *)(orig_peb + peb_maj_off) = 12;
    *(volatile DWORD *)(orig_peb + peb_min_off) = 3;
    *(volatile WORD  *)(orig_peb + peb_bld_off) = 4567;
    *(volatile DWORD *)(orig_peb + peb_plt_off) = 1; /* non-NT -> bit 31 set */
    DWORD v_mut = GetVersion();
    OSVERSIONINFOEXW rv;
    memset(&rv, 0, sizeof rv);
    rv.dwOSVersionInfoSize = sizeof rv;
    LONG rvs = pRtlGetVer ? pRtlGetVer(&rv) : -1;
    *(volatile DWORD *)(orig_peb + peb_maj_off) = orig_maj;
    *(volatile DWORD *)(orig_peb + peb_min_off) = orig_min;
    *(volatile WORD  *)(orig_peb + peb_bld_off) = orig_bld;
    *(volatile DWORD *)(orig_peb + peb_plt_off) = orig_plt;
    CHECK(v_mut == (v0 | 0x80000000u), "GetVersion live PEB platform mutation 0x%08lx == 0x%08lx", (unsigned long)v_mut, (unsigned long)(v0 | 0x80000000u));
    CHECK(rvs == 0 && rv.dwMajorVersion == 12 && rv.dwMinorVersion == 3 && rv.dwBuildNumber == 4567 && rv.dwPlatformId == 1,
          "RtlGetVersion live PEB mutation (%lu.%lu.%lu plat=%lu)",
          (unsigned long)rv.dwMajorVersion, (unsigned long)rv.dwMinorVersion, (unsigned long)rv.dwBuildNumber, (unsigned long)rv.dwPlatformId);

    /* Custom TEB->Peb slow path */
    uint8_t *fake_peb = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(fake_peb != NULL, "alloc fake_peb");
    if (fake_peb) {
        *(DWORD *)(fake_peb + peb_maj_off) = 7;
        *(DWORD *)(fake_peb + peb_min_off) = 2;
        *(WORD  *)(fake_peb + peb_bld_off) = 1234;
        *(DWORD *)(fake_peb + peb_plt_off) = 1;
        *peb_slot = fake_peb;
        DWORD v_fake = GetVersion();
        *peb_slot = orig_peb;
        CHECK(v_fake == (v0 | 0x80000000u), "GetVersion custom TEB->Peb platform bit 0x%08lx", (unsigned long)v_fake);

        /* Unmapped TEB->Peb falls back cleanly to tt_peb */
        VirtualFree(fake_peb, 0, MEM_RELEASE);
        *peb_slot = fake_peb;
        DWORD v_unmapped = GetVersion();
        *peb_slot = orig_peb;
        CHECK(v_unmapped == v0, "GetVersion unmapped TEB->Peb fallback 0x%08lx == 0x%08lx", (unsigned long)v_unmapped, (unsigned long)v0);
    }

    /* GetComputerNameA/W and VerifyVersionInfoW / RtlVerifyVersionInfo */
    char cnameA[128];
    WCHAR cnameW[128];
    DWORD nA = (DWORD)(sizeof cnameA), nW = (DWORD)(sizeof cnameW / sizeof cnameW[0]);
#ifdef _WIN64
    int ok_xmmA = 0, ok_xmmW = 0;
    BOOL okA = (BOOL)call_check_xmm((void *)GetProcAddress(k32, "GetComputerNameA"), (uintptr_t)cnameA, (uintptr_t)&nA, 0, 0x0102030405060708ULL, &ok_xmmA);
    BOOL okW = (BOOL)call_check_xmm((void *)GetProcAddress(k32, "GetComputerNameW"), (uintptr_t)cnameW, (uintptr_t)&nW, 0, 0x090A0B0C0D0E0F10ULL, &ok_xmmW);
    CHECK(okA && okW && nA > 0 && nA == nW && ok_xmmA && ok_xmmW, "GetComputerNameA/W ok & XMM6-15 preserved");
#else
    BOOL okA = GetComputerNameA(cnameA, &nA);
    BOOL okW = GetComputerNameW(cnameW, &nW);
    CHECK(okA && okW && nA > 0 && nA == nW, "GetComputerNameA/W ok");
#endif

    OSVERSIONINFOEXW vi;
    memset(&vi, 0, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    vi.dwMajorVersion = gx.dwMajorVersion;
    DWORDLONG mask = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
#ifdef _WIN64
    int ok_xmmV1 = 0, ok_xmmV2 = 0;
    BOOL vvo = (BOOL)call_check_xmm((void *)GetProcAddress(k32, "VerifyVersionInfoW"), (uintptr_t)&vi, (uintptr_t)VER_MAJORVERSION, (uintptr_t)mask, 0xFEEDFACECAFE0001ULL, &ok_xmmV1);
    LONG rvv = pRtlVerify ? (LONG)call_check_xmm((void *)pRtlVerify, (uintptr_t)&vi, (uintptr_t)VER_MAJORVERSION, (uintptr_t)mask, 0xFEEDFACECAFE0002ULL, &ok_xmmV2) : 0;
    CHECK(vvo && rvv == 0 && ok_xmmV1 && ok_xmmV2, "VerifyVersionInfoW/RtlVerifyVersionInfo ok & XMM6-15 preserved");
#else
    BOOL vvo = VerifyVersionInfoW(&vi, VER_MAJORVERSION, mask);
    LONG rvv = pRtlVerify ? pRtlVerify(&vi, VER_MAJORVERSION, mask) : 0;
    CHECK(vvo && rvv == 0, "VerifyVersionInfoW/RtlVerifyVersionInfo ok");
#endif
}

static void test_clocks_and_times(void)
{
    LARGE_INTEGER q0, q1;
    ULONGLONG t0 = GetTickCount64();
    CHECK(QueryPerformanceCounter(&q0), "QPC 0");
    Sleep(5);
    CHECK(QueryPerformanceCounter(&q1), "QPC 1");
    ULONGLONG t1 = GetTickCount64();
    CHECK(q1.QuadPart >= q0.QuadPart, "QPC monotonic");
    CHECK(t1 >= t0, "GetTickCount64 monotonic");

    FILETIME c = {0}, e = {0}, k = {0}, u = {0};
    CHECK(GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u), "GetProcessTimes self");
    CHECK((c.dwLowDateTime | c.dwHighDateTime) != 0, "GetProcessTimes creation time non-zero");

    FILETIME tc = {0}, te = {0}, tk = {0}, tu = {0};
    CHECK(GetThreadTimes(GetCurrentThread(), &tc, &te, &tk, &tu), "GetThreadTimes self");
    CHECK((tc.dwLowDateTime | tc.dwHighDateTime) != 0, "GetThreadTimes creation time non-zero");

    /* Fault-safety of put_ft inline tt_poke */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "alloc RO page");
    if (ro) {
        SetLastError(0);
        BOOL ok = GetProcessTimes(GetCurrentProcess(), (FILETIME *)ro, &e, &k, &u);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetProcessTimes RO page -> ERROR_NOACCESS (%lu)", (unsigned long)GetLastError());
        SetLastError(0);
        ok = GetThreadTimes(GetCurrentThread(), (FILETIME *)ro, &te, &tk, &tu);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetThreadTimes RO page -> ERROR_NOACCESS (%lu)", (unsigned long)GetLastError());
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

static void test_gdi_poke_and_regions(void)
{
    /* 2-page buffer: page 0 RW, page 1 NOACCESS -> exercises cold slow paths poke_pt / poke_sz / poke_rect */
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "alloc 2 pages");
    if (!pages) return;

    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "protect page 1 NOACCESS");

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ obm = SelectObject(dc, bm);
    CHECK(dc && bm, "create memdc + bmp");

    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowOrgEx(dc, 10, 20, NULL);
    SetViewportOrgEx(dc, 30, 40, NULL);
    SetWindowExtEx(dc, 100, 200, NULL);
    SetViewportExtEx(dc, 300, 400, NULL);
    SetBrushOrgEx(dc, 5, 7, NULL);
    MoveToEx(dc, 11, 22, NULL);

    /* Straddling RW->NOACCESS: must fail and NOT clobber sentinel bytes in page 0 */
    POINT *bad_pt = (POINT *)(pages + 4096 - 4);
    SIZE  *bad_sz = (SIZE  *)(pages + 4096 - 4);
    RECT  *bad_rc = (RECT  *)(pages + 4096 - 8);
    *(uint32_t *)(pages + 4096 - 4) = 0xDEADBEEFu;
    *(uint32_t *)(pages + 4096 - 8) = 0xCAFEBABEu;

    CHECK(!GetWindowOrgEx(dc, bad_pt) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetWindowOrgEx straddle no clobber");
    CHECK(!GetViewportOrgEx(dc, bad_pt) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetViewportOrgEx straddle no clobber");
    CHECK(!GetBrushOrgEx(dc, bad_pt) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetBrushOrgEx straddle no clobber");
    CHECK(!GetCurrentPositionEx(dc, bad_pt) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetCurrentPositionEx straddle no clobber");
    CHECK(!GetDCOrgEx(dc, bad_pt) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetDCOrgEx straddle no clobber");
    CHECK(!GetWindowExtEx(dc, bad_sz) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetWindowExtEx straddle no clobber");
    CHECK(!GetViewportExtEx(dc, bad_sz) && *(uint32_t *)(pages + 4096 - 4) == 0xDEADBEEFu, "GetViewportExtEx straddle no clobber");
    CHECK(!GetClipBox(dc, bad_rc) && *(uint32_t *)(pages + 4096 - 8) == 0xCAFEBABEu, "GetClipBox straddle no clobber");

    HRGN rgn = CreateRectRgn(1, 2, 13, 14);
    CHECK(rgn != NULL, "CreateRectRgn");
    CHECK(!GetRgnBox(rgn, bad_rc) && *(uint32_t *)(pages + 4096 - 8) == 0xCAFEBABEu, "GetRgnBox straddle no clobber");

    /* Now make page 1 RW: straddling pointers still hit slow paths (poke_pt / poke_sz / poke_rect) and must succeed */
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE, &oldp), "unprotect page 1 RW");
    CHECK(GetWindowOrgEx(dc, bad_pt) && bad_pt->x == 10 && bad_pt->y == 20, "GetWindowOrgEx RW straddle");
    CHECK(GetViewportOrgEx(dc, bad_pt) && bad_pt->x == 30 && bad_pt->y == 40, "GetViewportOrgEx RW straddle");
    CHECK(GetBrushOrgEx(dc, bad_pt) && bad_pt->x == 5 && bad_pt->y == 7, "GetBrushOrgEx RW straddle");
    CHECK(GetCurrentPositionEx(dc, bad_pt) && bad_pt->x == 11 && bad_pt->y == 22, "GetCurrentPositionEx RW straddle");
    CHECK(GetWindowExtEx(dc, bad_sz) && bad_sz->cx == 100 && bad_sz->cy == 200, "GetWindowExtEx RW straddle");
    CHECK(GetViewportExtEx(dc, bad_sz) && bad_sz->cx == 300 && bad_sz->cy == 400, "GetViewportExtEx RW straddle");
    CHECK(GetRgnBox(rgn, bad_rc) == SIMPLEREGION && bad_rc->left == 1 && bad_rc->top == 2 && bad_rc->right == 13 && bad_rc->bottom == 14, "GetRgnBox RW straddle");
    CHECK(GetClipBox(dc, bad_rc) != ERROR, "GetClipBox RW straddle");

    /* ScaleWindowExtEx / ScaleViewportExtEx + LPtoDP/DPtoLP (exercises gdi_lp_to_dp/gdi_dp_to_lp) */
    SIZE old_sz = {0, 0};
    CHECK(ScaleWindowExtEx(dc, 2, 1, 2, 1, &old_sz) && old_sz.cx == 100 && old_sz.cy == 200, "ScaleWindowExtEx");
    CHECK(ScaleViewportExtEx(dc, 1, 2, 1, 2, &old_sz) && old_sz.cx == 300 && old_sz.cy == 400, "ScaleViewportExtEx");
    POINT pt = { 10, 20 };
    CHECK(LPtoDP(dc, &pt, 1) && pt.x == 30 && pt.y == 40, "LPtoDP");
    CHECK(DPtoLP(dc, &pt, 1) && pt.x == 10 && pt.y == 20, "DPtoLP");

    DeleteObject(rgn);
    SelectObject(dc, obm);
    DeleteObject(bm);
    DeleteDC(dc);
    VirtualFree(pages, 0, MEM_RELEASE);
}

static void test_gdi_misc(void)
{
    /* 1. SetICMMode ICM_OFF erase + HDC reuse isolation */
    HDC dc1 = CreateCompatibleDC(NULL);
    CHECK(dc1 != NULL, "create dc1");
    CHECK(SetICMMode(dc1, ICM_QUERY) == ICM_OFF, "fresh DC ICM_QUERY == ICM_OFF");
    CHECK(SetICMMode(dc1, ICM_ON) == ICM_OFF, "SetICMMode ON returns prev OFF");
    CHECK(SetICMMode(dc1, ICM_QUERY) == ICM_ON, "SetICMMode QUERY == ON");
    CHECK(SetICMMode(dc1, ICM_OFF) == ICM_ON, "SetICMMode OFF returns prev ON");
    CHECK(SetICMMode(dc1, ICM_QUERY) == ICM_OFF, "SetICMMode QUERY == OFF after erase");
    CHECK(SetICMMode(dc1, ICM_DONE_OUTSIDEDC) == ICM_OFF, "SetICMMode DONE_OUTSIDEDC");
    CHECK(DeleteDC(dc1), "DeleteDC dc1");

    /* Recreate DCs to trigger handle reuse and verify no stale ICM mode leaks onto a fresh DC */
    for (int i = 0; i < 64; i++) {
        HDC d = CreateCompatibleDC(NULL);
        CHECK(d != NULL && SetICMMode(d, ICM_QUERY) == ICM_OFF, "reused DC #%d starts ICM_OFF", i);
        if (i == 0) SetICMMode(d, ICM_ON);
        DeleteDC(d);
    }

    /* 2. GetSysColorBrush fast path (lock-free, 0-XMM on x64) + bounds */
    CHECK(GetSysColorBrush(-1) == NULL, "GetSysColorBrush(-1) == NULL");
    CHECK(GetSysColorBrush(31) == NULL, "GetSysColorBrush(31) == NULL");
    HBRUSH b0_first = GetSysColorBrush(COLOR_WINDOW);
    CHECK(b0_first != NULL, "GetSysColorBrush(COLOR_WINDOW) non-null");
#ifdef _WIN64
    int xmm_ok = 0;
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HBRUSH b0_fast = (HBRUSH)call_check_xmm((void *)GetProcAddress(u32, "GetSysColorBrush"), (uintptr_t)COLOR_WINDOW, 0, 0, 0xABCDEF0123456789ULL, &xmm_ok);
    CHECK(b0_fast == b0_first && xmm_ok, "GetSysColorBrush fast path stable & XMM6-15 preserved");
#else
    HBRUSH b0_fast = GetSysColorBrush(COLOR_WINDOW);
    CHECK(b0_fast == b0_first, "GetSysColorBrush fast path stable");
#endif

    /* 3. SetSysColors uncapped > 0x10000 + bad pointer ERROR_NOACCESS */
    COLORREF orig_clr = GetSysColor(COLOR_WINDOW);
    const int big_n = 0x10005;
    INT *idxs = (INT *)VirtualAlloc(NULL, (size_t)big_n * sizeof(INT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    COLORREF *clrs = (COLORREF *)VirtualAlloc(NULL, (size_t)big_n * sizeof(COLORREF), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(idxs && clrs, "alloc >0x10000 SetSysColors arrays");
    if (idxs && clrs) {
        for (int i = 0; i < big_n; i++) { idxs[i] = COLOR_WINDOW; clrs[i] = 0x00123456u; }
        clrs[big_n - 1] = 0x00654321u;
        CHECK(SetSysColors(big_n, idxs, clrs), "SetSysColors(n=0x10005) succeeds without artificial 0x10000 cap");
        CHECK(GetSysColor(COLOR_WINDOW) == 0x00654321u, "SetSysColors applied final element 0x%06lx", (unsigned long)GetSysColor(COLOR_WINDOW));
        int idx0 = COLOR_WINDOW;
        CHECK(SetSysColors(1, &idx0, &orig_clr) && GetSysColor(COLOR_WINDOW) == orig_clr, "SetSysColors restored original");
        VirtualFree(idxs, 0, MEM_RELEASE);
        VirtualFree(clrs, 0, MEM_RELEASE);
    }
    SetLastError(0);
    CHECK(!SetSysColors(0x70000000, (const INT *)(uintptr_t)0x1000, (const COLORREF *)(uintptr_t)0x1000) &&
          GetLastError() == ERROR_NOACCESS, "SetSysColors huge bad ptr -> ERROR_NOACCESS");

    /* 4. DrawFrameControl DFCS_SCROLLSIZEGRIP (hoisted brushes) + ExtFloodFill */
    HDC mdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 32;
    bmi.bmiHeader.biHeight = -32;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HBITMAP dib = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ prev = SelectObject(mdc, dib);
    CHECK(mdc && dib && bits, "create 32bpp DIB");
    if (bits) {
        RECT gr = { 0, 0, 16, 16 };
        CHECK(DrawFrameControl(mdc, &gr, DFC_SCROLL, DFCS_SCROLLSIZEGRIP), "DrawFrameControl DFCS_SCROLLSIZEGRIP");
        /* Fill whole 32x32 with green, then ExtFloodFill surface with blue brush */
        for (int i = 0; i < 32 * 32; i++) bits[i] = 0x0000FF00u;
        HBRUSH blue = CreateSolidBrush(RGB(0, 0, 255));
        HGDIOBJ obr = SelectObject(mdc, blue);
        CHECK(ExtFloodFill(mdc, 5, 5, RGB(0, 255, 0), FLOODFILLSURFACE), "ExtFloodFill 32x32");
        CHECK((bits[5 * 32 + 5] & 0xFFFFFFu) == 0x000000FFu, "ExtFloodFill painted blue (0x%08x)", bits[5 * 32 + 5]);
        SelectObject(mdc, obr);
        DeleteObject(blue);
    }
    SelectObject(mdc, prev);
    DeleteObject(dib);
    DeleteDC(mdc);
}

int main(void)
{
    test_getversion_and_sysinfo();
    test_clocks_and_times();
    test_gdi_poke_and_regions();
    test_gdi_misc();
    printf("== test_h35_p1_perf04_gdi_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H35_P1_PERF04_GDI_1440 OK\n");
    return g_fail ? 1 : 0;
}
