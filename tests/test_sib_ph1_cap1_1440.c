/*
 * Regression test for PerfHunt 1 Cache/Cap/Sysfs Sibling P1-P2 fixes:
 *   - SIB-PH1-CAP-01: Wayland pend_alloc/pend_free >4 MiB (1080p/1440p) GDI present pool reuse
 *   - SIB-PH1-CAP-13: AMD ADL hwmon/sysfs TTL & static BAR/max_link_width caches (when AMD GPU present)
 *   - SIB-PH1-CAP-14: powrprof SystemBatteryState (1 s shared cache) & ProcessorInformation (TTL cpufreq cache)
 *   - SIB-PH1-CAP-04: security_objects dir_cache O(1) LRU (>128 dirs without dropping hot root dir) + dir_id check
 *   - SIB-PH1-CAP-07: nls lcid_cache[0..7] full 8-slot fast path & 4-slot fast_loc TLS cache
 *   - SIB-PH1-CAP-11: orpc::lookup hash map + negative cache + CoRegisterPSClsid invalidation
 *   - SIB-PH1-CAP-12: dbghelp SymEnumLines / SymEnumSourceLines (exact/nearest/prev/next/fullpath) & SymEnumTypesByName
 *   - SIB-PH1-CAP-15: diskdev static props, wlanapi sysfs/procfs caches, GetNumaNodeNumberFromHandle,
 *                     GetNumaAvailableMemoryNodeEx, and NtQuerySystemEnvironmentValueEx / GetFirmwareType
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <objbase.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. SIB-PH1-CAP-01: >4 MiB Wayland GDI present */
static void test_cap01_large_gdi_present(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"sib_ph1_cap01_cls";
    RegisterClassW(&wc);
    /* 1920x1080x4 = 7.91 MiB (> old 4 MiB PEND_POOL_MAX_BYTES), then resize to 2560x1440 (14.06 MiB) */
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"cap01", WS_POPUP | WS_VISIBLE,
                             0, 0, 1920, 1080, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW 1920x1080 failed");
    if (!h) return;
    HBRUSH br1 = CreateSolidBrush(RGB(24, 48, 96));
    HBRUSH br2 = CreateSolidBrush(RGB(96, 48, 24));
    for (int f = 0; f < 6; f++) {
        HDC dc = GetDC(h);
        CHECK(dc != NULL, "GetDC 1080p frame %d failed", f);
        if (dc) {
            RECT r = { 0, 0, 1920, 1080 };
            FillRect(dc, &r, (f & 1) ? br1 : br2);
            ReleaseDC(h, dc);
        }
    }
    CHECK(SetWindowPos(h, NULL, 0, 0, 2560, 1440, SWP_NOZORDER | SWP_NOACTIVATE), "resize to 2560x1440 failed");
    for (int f = 0; f < 4; f++) {
        HDC dc = GetDC(h);
        if (dc) {
            RECT r = { 0, 0, 2560, 1440 };
            FillRect(dc, &r, (f & 1) ? br2 : br1);
            ReleaseDC(h, dc);
        }
    }
    DeleteObject(br1);
    DeleteObject(br2);
    DestroyWindow(h);
}

/* ------------------------------------------------------------------ 2. SIB-PH1-CAP-13: AMD ADL telemetry caches */
static void *WINAPI adl_alloc_cb(int n) { return malloc(n > 0 ? (size_t)n : 1u); }

static void test_cap13_amd_adl(void)
{
    HMODULE adl = LoadLibraryA("atiadlxx.dll");
    if (!adl) adl = LoadLibraryA("atiadlxy.dll");
    if (!adl) return; /* no AMD GPU on host/sandbox: skip cleanly */

    typedef int (__cdecl *pfn_Create)(void *(WINAPI *)(int), int, void **);
    typedef int (__cdecl *pfn_Destroy)(void *);
    typedef int (__cdecl *pfn_NumAdapters)(void *, int *);
    typedef int (__cdecl *pfn_MemInfo2)(void *, int, void *);
    typedef int (__cdecl *pfn_Temp5)(void *, int, int, void *);
    typedef int (__cdecl *pfn_TempN)(void *, int, int, int *);
    typedef int (__cdecl *pfn_Act5)(void *, int, void *);
    typedef int (__cdecl *pfn_VramUse)(void *, int, int *);

    pfn_Create pCreate = (pfn_Create)(void *)GetProcAddress(adl, "ADL2_Main_Control_Create");
    pfn_Destroy pDestroy = (pfn_Destroy)(void *)GetProcAddress(adl, "ADL2_Main_Control_Destroy");
    pfn_NumAdapters pNum = (pfn_NumAdapters)(void *)GetProcAddress(adl, "ADL2_Adapter_NumberOfAdapters_Get");
    pfn_MemInfo2 pMem2 = (pfn_MemInfo2)(void *)GetProcAddress(adl, "ADL2_Adapter_MemoryInfo2_Get");
    pfn_Temp5 pTemp5 = (pfn_Temp5)(void *)GetProcAddress(adl, "ADL2_Overdrive5_Temperature_Get");
    pfn_TempN pTempN = (pfn_TempN)(void *)GetProcAddress(adl, "ADL2_OverdriveN_Temperature_Get");
    pfn_Act5 pAct5 = (pfn_Act5)(void *)GetProcAddress(adl, "ADL2_Overdrive5_CurrentActivity_Get");
    pfn_VramUse pVram = (pfn_VramUse)(void *)GetProcAddress(adl, "ADL2_Adapter_VRAMUsage_Get");

    void *ctx = NULL;
    if (pCreate && pDestroy && pNum && pCreate(adl_alloc_cb, 1, &ctx) == 0 && ctx) {
        int n = 0;
        if (pNum(ctx, &n) == 0 && n > 0) {
            BYTE mem2_first[320] = {}, mem2_cur[320] = {};
            int r0 = pMem2 ? pMem2(ctx, 0, mem2_first) : -8;
            CHECK(r0 == 0, "ADL2_Adapter_MemoryInfo2_Get failed: %d", r0);
            for (int k = 0; k < 32; k++) {
                if (pMem2) {
                    memset(mem2_cur, 0, sizeof mem2_cur);
                    CHECK(pMem2(ctx, 0, mem2_cur) == 0, "ADL2_Adapter_MemoryInfo2_Get iter %d failed", k);
                    CHECK(memcmp(mem2_first, mem2_cur, 288) == 0, "MemoryInfo2 static fields changed on iter %d", k);
                }
                if (pTemp5) {
                    struct { int sz; int temp; } t5 = { 8, 0 };
                    int rt = pTemp5(ctx, 0, 0, &t5);
                    CHECK(rt == 0 || rt == -8, "Overdrive5_Temperature_Get unexpected rc=%d", rt);
                }
                if (pTempN) {
                    int tn = 0;
                    int rt = pTempN(ctx, 0, 1, &tn);
                    CHECK(rt == 0 || rt == -8, "OverdriveN_Temperature_Get unexpected rc=%d", rt);
                }
                if (pAct5) {
                    int act[12] = {};
                    act[0] = sizeof(act);
                    int ra = pAct5(ctx, 0, act);
                    CHECK(ra == 0 || ra == -8, "Overdrive5_CurrentActivity_Get unexpected rc=%d", ra);
                }
                if (pVram) {
                    int mb = -1;
                    int rv = pVram(ctx, 0, &mb);
                    CHECK(rv == 0 || rv == -8, "VRAMUsage_Get unexpected rc=%d", rv);
                }
            }
        }
        pDestroy(ctx);
    }
    FreeLibrary(adl);
}

/* ------------------------------------------------------------------ 3. SIB-PH1-CAP-14: powrprof caches */
typedef struct {
    BYTE AcOnLine, BatteryPresent, Charging, Discharging, Spare1[3], Tag;
    DWORD MaxCapacity, RemainingCapacity, Rate, EstimatedTime, DefaultAlert1, DefaultAlert2;
} SYS_BAT_STATE_;

typedef struct {
    ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState;
} PROC_PWR_INFO_;

static void test_cap14_powrprof(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "LoadLibraryA(powrprof.dll) failed");
    if (!pp) return;
    typedef LONG (WINAPI *pfn_CallNtPowerInformation)(int, void *, ULONG, void *, ULONG);
    pfn_CallNtPowerInformation pCNPI = (pfn_CallNtPowerInformation)(void *)GetProcAddress(pp, "CallNtPowerInformation");
    CHECK(pCNPI != NULL, "CallNtPowerInformation missing");
    if (!pCNPI) { FreeLibrary(pp); return; }

    SYSTEM_POWER_STATUS sps = {};
    CHECK(GetSystemPowerStatus(&sps), "GetSystemPowerStatus failed");

    SYS_BAT_STATE_ b0 = {}, b1 = {};
    LONG st = pCNPI(5 /* SystemBatteryState */, NULL, 0, &b0, sizeof(b0));
    CHECK(st == 0, "SystemBatteryState failed: 0x%08lx", (unsigned long)st);
    CHECK((sps.ACLineStatus != 0) == (b0.AcOnLine != 0),
          "ACLineStatus=%u vs AcOnLine=%u mismatch", (unsigned)sps.ACLineStatus, (unsigned)b0.AcOnLine);
    CHECK(((sps.BatteryFlag & 128) == 0) == (b0.BatteryPresent != 0),
          "BatteryFlag=0x%x vs BatteryPresent=%u mismatch", (unsigned)sps.BatteryFlag, (unsigned)b0.BatteryPresent);

    for (int i = 0; i < 64; i++) {
        memset(&b1, 0, sizeof b1);
        CHECK(pCNPI(5, NULL, 0, &b1, sizeof(b1)) == 0, "SystemBatteryState iter %d failed", i);
        CHECK(b1.AcOnLine == b0.AcOnLine && b1.BatteryPresent == b0.BatteryPresent,
              "SystemBatteryState unstable on iter %d", i);
    }

    SYSTEM_INFO si = {};
    GetSystemInfo(&si);
    DWORD ncpus = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    PROC_PWR_INFO_ *p0 = (PROC_PWR_INFO_ *)calloc(ncpus, sizeof(PROC_PWR_INFO_));
    PROC_PWR_INFO_ *p1 = (PROC_PWR_INFO_ *)calloc(ncpus, sizeof(PROC_PWR_INFO_));
    CHECK(p0 && p1, "calloc PROC_PWR_INFO_ failed");
    if (p0 && p1) {
        DWORD dummy = 0;
        CHECK((ULONG)pCNPI(11, &dummy, sizeof(dummy), p0, ncpus * sizeof(PROC_PWR_INFO_)) == 0xC000000Du,
              "ProcessorInformation with non-null input should return STATUS_INVALID_PARAMETER");
        CHECK((ULONG)pCNPI(11, NULL, 0, p0, 4) == 0xC0000023u,
              "ProcessorInformation with tiny buffer should return STATUS_BUFFER_TOO_SMALL");
        CHECK(pCNPI(11, NULL, 0, p0, ncpus * sizeof(PROC_PWR_INFO_)) == 0, "ProcessorInformation first call failed");
        for (DWORD c = 0; c < ncpus; c++) {
            CHECK(p0[c].Number == c && p0[c].MaxMhz > 0 && p0[c].CurrentMhz > 0 && p0[c].MhzLimit > 0,
                  "ProcessorInformation cpu %lu invalid: num=%lu max=%lu cur=%lu lim=%lu",
                  (unsigned long)c, (unsigned long)p0[c].Number, (unsigned long)p0[c].MaxMhz,
                  (unsigned long)p0[c].CurrentMhz, (unsigned long)p0[c].MhzLimit);
        }
        for (int k = 0; k < 64; k++) {
            memset(p1, 0, ncpus * sizeof(PROC_PWR_INFO_));
            CHECK(pCNPI(11, NULL, 0, p1, ncpus * sizeof(PROC_PWR_INFO_)) == 0, "ProcessorInformation iter %d failed", k);
            CHECK(memcmp(p0, p1, ncpus * sizeof(PROC_PWR_INFO_)) == 0 || p1[0].MaxMhz == p0[0].MaxMhz,
                  "ProcessorInformation snapshot mismatch on iter %d", k);
        }
    }
    free(p0);
    free(p1);
    FreeLibrary(pp);
}

/* ------------------------------------------------------------------ 4. SIB-PH1-CAP-04: security_objects dir_cache LRU */
static void test_cap04_security_dir_cache(void)
{
    WCHAR tmp[MAX_PATH] = {}, root[MAX_PATH] = {}, sub[MAX_PATH] = {};
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW failed");
    _snwprintf(root, MAX_PATH, L"%ls\\tt_cap04_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(root, NULL), "CreateDirectoryW root failed");

    BYTE sd_buf[4096];
    DWORD need = 0;
    CHECK(GetFileSecurityW(root, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &need) && need > 0,
          "GetFileSecurityW root initial failed");

    /* Create >150 subdirectories (exceeding old 128-entry FIFO cap) and query all + hot root */
    for (int i = 0; i < 160; i++) {
        _snwprintf(sub, MAX_PATH, L"%ls\\d_%03d", root, i);
        CHECK(CreateDirectoryW(sub, NULL), "CreateDirectoryW sub %d failed", i);
        need = 0;
        CHECK(GetFileSecurityW(sub, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &need) && need > 0,
              "GetFileSecurityW sub %d failed", i);
        if ((i & 15) == 0) {
            need = 0;
            CHECK(GetFileSecurityW(root, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &need) && need > 0,
                  "GetFileSecurityW root touch %d failed", i);
        }
    }
    /* Re-query root and early/late subdirs + verify delete/recreate dir_id invalidation */
    for (int i = 0; i < 160; i += 32) {
        _snwprintf(sub, MAX_PATH, L"%ls\\d_%03d", root, i);
        need = 0;
        CHECK(GetFileSecurityW(sub, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &need) && need > 0,
              "GetFileSecurityW sub requery %d failed", i);
    }
    _snwprintf(sub, MAX_PATH, L"%ls\\d_000", root);
    CHECK(RemoveDirectoryW(sub), "RemoveDirectoryW d_000 failed");
    CHECK(CreateDirectoryW(sub, NULL), "re-CreateDirectoryW d_000 failed");
    need = 0;
    CHECK(GetFileSecurityW(sub, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &need) && need > 0,
          "GetFileSecurityW recreated d_000 failed");

    for (int i = 0; i < 160; i++) {
        _snwprintf(sub, MAX_PATH, L"%ls\\d_%03d", root, i);
        RemoveDirectoryW(sub);
    }
    RemoveDirectoryW(root);
}

/* ------------------------------------------------------------------ 5. SIB-PH1-CAP-07: NLS lcid_cache[8], 4-slot fast_loc & tt_nls_ui */
#ifdef __x86_64__
static __attribute__((noinline)) int cap07_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"  "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"  "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t" "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t" "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t" "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t" "mov %1, %%rcx\n\t" "call *%0\n\t" "add $32, %%rsp\n\t"
        "movdqu %%xmm6,   0(%3)\n\t" "movdqu %%xmm7,  16(%3)\n\t"
        "movdqu %%xmm8,  32(%3)\n\t" "movdqu %%xmm9,  48(%3)\n\t"
        "movdqu %%xmm10, 64(%3)\n\t" "movdqu %%xmm11, 80(%3)\n\t"
        "movdqu %%xmm12, 96(%3)\n\t" "movdqu %%xmm13,112(%3)\n\t"
        "movdqu %%xmm14,128(%3)\n\t" "movdqu %%xmm15,144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int cap07_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag) { (void)tag; fn(ctx); return 1; }
#endif

typedef struct { LANGID u; LANGID s; LCID lcid; const WCHAR *name; WCHAR buf[64]; int n_w; int n_ex; } Cap07UiCtx;
static void cap07_ui_and_fast_cb(void *p)
{
    Cap07UiCtx *c = (Cap07UiCtx *)p;
    c->u = GetUserDefaultUILanguage();
    c->s = GetSystemDefaultUILanguage();
    c->n_w = GetLocaleInfoW(c->lcid, LOCALE_SNAME, c->buf, 64);
    c->n_ex = GetLocaleInfoEx(c->name, LOCALE_SNAME, c->buf, 64);
}

static void test_cap07_nls_caches(void)
{
    static const struct { LCID lcid; const WCHAR *name; const WCHAR *mixed; } locs[8] = {
        { 0x0409, L"en-US", L"EN-us" },
        { 0x0407, L"de-DE", L"DE-de" },
        { 0x040C, L"fr-FR", L"FR-fr" },
        { 0x0411, L"ja-JP", L"JA-jp" },
        { 0x0410, L"it-IT", L"IT-it" },
        { 0x0C0A, L"es-ES", L"ES-es" },
        { 0x0416, L"pt-BR", L"PT-br" },
        { 0x0419, L"ru-RU", L"RU-ru" },
    };
    LCID orig = GetThreadLocale();
    WCHAR buf[64];

    /* Cold + warm tt_nls_ui() via GetUserDefaultUILanguage / GetSystemDefaultUILanguage + XMM6-15 preservation */
    Cap07UiCtx ui_cold = { 0, 0, locs[7].lcid, locs[0].name, {0}, 0, 0 };
    CHECK(cap07_check_xmm(cap07_ui_and_fast_cb, &ui_cold, 0xC01D0001ULL), "XMM6-15 clobbered on cold tt_nls_ui/NLS call");
    CHECK(ui_cold.u != 0 && ui_cold.u == ui_cold.s, "UI language mismatch: user=0x%04x sys=0x%04x", ui_cold.u, ui_cold.s);

    /* Prime all 8 slots of lcid_cache[8] */
    for (int i = 0; i < 8; i++) {
        memset(buf, 0, sizeof buf);
        int n = GetLocaleInfoW(locs[i].lcid, LOCALE_SNAME, buf, 64);
        CHECK(n > 0 && _wcsicmp(buf, locs[i].name) == 0,
              "GetLocaleInfoW(0x%04lx) got '%ls' want '%ls'", (unsigned long)locs[i].lcid, buf, locs[i].name);
    }
    /* Cycle SetThreadLocale & GetLocaleInfoW across all 8 slots (verifies slots [4..7] hit cleanly) */
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 8; i++) {
            CHECK(SetThreadLocale(locs[i].lcid), "SetThreadLocale(0x%04lx) failed", (unsigned long)locs[i].lcid);
            CHECK(GetThreadLocale() == locs[i].lcid, "GetThreadLocale mismatch: got 0x%04lx want 0x%04lx",
                  (unsigned long)GetThreadLocale(), (unsigned long)locs[i].lcid);
            memset(buf, 0, sizeof buf);
            int n = GetLocaleInfoW(locs[i].lcid, LOCALE_SNAME, buf, 64);
            CHECK(n > 0 && _wcsicmp(buf, locs[i].name) == 0,
                  "GetLocaleInfoW cached(0x%04lx) got '%ls'", (unsigned long)locs[i].lcid, buf);
        }
    }
    CHECK(!SetThreadLocale(0x7F), "SetThreadLocale(LOCALE_INVARIANT) must fail");
    CHECK(SetThreadLocale(orig), "restore original thread locale failed");

    /* Exercise 4-slot fast_loc TLS cache alternating across 4 locales + mixed case + invariant/user */
    for (int round = 0; round < 8; round++) {
        for (int i = 0; i < 4; i++) {
            memset(buf, 0, sizeof buf);
            const WCHAR *q = (round & 1) ? locs[i].mixed : locs[i].name;
            int n = GetLocaleInfoEx(q, LOCALE_SNAME, buf, 64);
            CHECK(n > 0 && _wcsicmp(buf, locs[i].name) == 0,
                  "GetLocaleInfoEx('%ls') got '%ls'", q, buf);
        }
    }
    /* Warm fast-path XMM6-15 preservation check across tt_nls_ui + slot 7 lcid_cache + slot 3 fast_loc */
    Cap07UiCtx ui_warm = { 0, 0, locs[0].lcid, locs[3].mixed, {0}, 0, 0 };
    CHECK(cap07_check_xmm(cap07_ui_and_fast_cb, &ui_warm, 0xCAFE0007ULL), "XMM6-15 clobbered on warm tt_nls_ui/NLS fast paths");
    CHECK(ui_warm.u == ui_cold.u && ui_warm.s == ui_cold.s && ui_warm.n_w > 0 && ui_warm.n_ex > 0,
          "warm tt_nls_ui/NLS fast path failed: u=0x%04x s=0x%04x n_w=%d n_ex=%d",
          ui_warm.u, ui_warm.s, ui_warm.n_w, ui_warm.n_ex);
    memset(buf, 0, sizeof buf);
    CHECK(GetLocaleInfoEx(L"", LOCALE_SNAME, buf, 64) == 1 && buf[0] == 0, "invariant locale GetLocaleInfoEx failed");
    CHECK(GetLocaleInfoEx(L"zz-INVALID-999", LOCALE_SNAME, buf, 64) == 0, "invalid locale must fail");
}

/* ------------------------------------------------------------------ 6. SIB-PH1-CAP-11: ORPC hash map + neg cache + invalidation */
static const GUID IID_Cap11_Unreg = { 0x8a4d2c91u, 0x3b77u, 0x4e11u, { 0x9c, 0x10, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
static const GUID IID_Cap11_RegUnreg = { 0x8a4d2c92u, 0x3b77u, 0x4e11u, { 0x9c, 0x10, 0x55, 0x66, 0x77, 0x88, 0x99, 0xbb } };
static const GUID CLSID_PSDispatch_Local = { 0x00020420u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct Cap11Obj {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
} Cap11Obj;

static HRESULT WINAPI cap11_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) ||
        IsEqualIID(riid, &IID_Cap11_Unreg) || IsEqualIID(riid, &IID_Cap11_RegUnreg)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cap11_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((Cap11Obj *)self)->refs); }
static ULONG WINAPI cap11_release(IDispatch *self) { return (ULONG)InterlockedDecrement(&((Cap11Obj *)self)->refs); }
static HRESULT WINAPI cap11_gtic(IDispatch *self, UINT *pct) { (void)self; if (pct) *pct = 0; return S_OK; }
static HRESULT WINAPI cap11_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **pp) { (void)self; (void)i; (void)l; (void)pp; return E_NOTIMPL; }
static HRESULT WINAPI cap11_gids(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI cap11_inv(IDispatch *self, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)self; (void)id; (void)r; (void)l; (void)w; (void)p; (void)res; (void)ei; (void)ae; return E_NOTIMPL; }

static const IDispatchVtbl g_cap11_vtbl = {
    cap11_qi, cap11_addref, cap11_release, cap11_gtic, cap11_gti, cap11_gids, cap11_inv
};

static void test_cap11_orpc_cache(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    Cap11Obj obj = { &g_cap11_vtbl, 1 };

    /* Positive cache hits on builtin IID_IDispatch via MSHCTX_LOCAL -> orpc::export_itf -> orpc::lookup */
    for (int i = 0; i < 16; i++) {
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal iter %d failed", i);
        if (stm) {
            hr = CoMarshalInterface(stm, &IID_IDispatch, (IUnknown *)&obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            CHECK(SUCCEEDED(hr), "CoMarshalInterface(MSHCTX_LOCAL, IDispatch) iter %d hr=0x%08lx", i, (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                LARGE_INTEGER zero = {};
                stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
                CoReleaseMarshalData(stm);
            }
            stm->lpVtbl->Release(stm);
        }
    }

    /* Repeated negative lookups for unregistered IID (exercises orpc::lookup negative cache -> E_NOINTERFACE) */
    for (int i = 0; i < 8; i++) {
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal neg iter %d failed", i);
        if (stm) {
            hr = CoMarshalInterface(stm, &IID_Cap11_Unreg, (IUnknown *)&obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == E_NOINTERFACE, "unregistered IID expected E_NOINTERFACE on iter %d, got hr=0x%08lx", i, (unsigned long)hr);
            stm->lpVtbl->Release(stm);
        }
    }

    /* Register CLSID_PSDispatch via CoRegisterPSClsid -> MUST invalidate ORPC negative cache immediately */
    hr = CoRegisterPSClsid(&IID_Cap11_Unreg, &CLSID_PSDispatch_Local);
    CHECK(SUCCEEDED(hr), "CoRegisterPSClsid failed: 0x%08lx", (unsigned long)hr);
    {
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal post-reg failed");
        if (stm) {
            hr = CoMarshalInterface(stm, &IID_Cap11_Unreg, (IUnknown *)&obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            CHECK(SUCCEEDED(hr),
                  "CoMarshalInterface(MSHCTX_LOCAL) failed after CoRegisterPSClsid (stale neg cache? hr=0x%08lx)", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                LARGE_INTEGER zero = {};
                stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
                CoReleaseMarshalData(stm);
            }
            stm->lpVtbl->Release(stm);
        }
    }

    /* Register via direct HKCR registry write (no CoRegisterPSClsid) -> MUST invalidate ORPC negative cache via tt_reg_generation */
    {
        for (int i = 0; i < 4; i++) {
            IStream *stm = NULL;
            hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal reg-neg iter %d failed", i);
            if (stm) {
                hr = CoMarshalInterface(stm, &IID_Cap11_RegUnreg, (IUnknown *)&obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
                CHECK(hr == E_NOINTERFACE, "reg-unreg IID expected E_NOINTERFACE on iter %d, got hr=0x%08lx", i, (unsigned long)hr);
                stm->lpVtbl->Release(stm);
            }
        }
        const char *sub_ps = "Interface\\{8A4D2C92-3B77-4E11-9C10-5566778899BB}\\ProxyStubClsid32";
        const char *sub_root = "Interface\\{8A4D2C92-3B77-4E11-9C10-5566778899BB}";
        const char *ps_val = "{00020420-0000-0000-C000-000000000046}";
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExA(HKEY_CLASSES_ROOT, sub_ps, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExA(HKCR\\%s) failed: %ld", sub_ps, (long)rc);
        if (rc == ERROR_SUCCESS && hk) {
            rc = RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)ps_val, (DWORD)(strlen(ps_val) + 1));
            CHECK(rc == ERROR_SUCCESS, "RegSetValueExA ProxyStubClsid32 failed: %ld", (long)rc);
            RegCloseKey(hk);
            IStream *stm = NULL;
            hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal post-regwrite failed");
            if (stm) {
                hr = CoMarshalInterface(stm, &IID_Cap11_RegUnreg, (IUnknown *)&obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
                CHECK(SUCCEEDED(hr),
                      "CoMarshalInterface(MSHCTX_LOCAL) failed immediately after HKCR write (stale neg cache? hr=0x%08lx)", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    LARGE_INTEGER zero = {};
                    stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    CoReleaseMarshalData(stm);
                }
                stm->lpVtbl->Release(stm);
            }
            RegDeleteKeyA(HKEY_CLASSES_ROOT, sub_ps);
            RegDeleteKeyA(HKEY_CLASSES_ROOT, sub_root);
        }
    }

    CoUninitialize();
}

/* ------------------------------------------------------------------ 7. SIB-PH1-CAP-12: dbghelp indexed lines & types */
static size_t pdb_u16(BYTE *b, size_t o, WORD v) { memcpy(b + o, &v, 2); return o + 2; }
static size_t pdb_u32(BYTE *b, size_t o, DWORD v) { memcpy(b + o, &v, 4); return o + 4; }
static size_t pdb_str(BYTE *b, size_t o, const char *s) { size_t l = strlen(s) + 1; memcpy(b + o, s, l); return o + l; }

static BOOL write_cap12_pdb(const char *path)
{
    BYTE *img = (BYTE *)calloc(10, 4096);
    if (!img) return FALSE;
    static const GUID g = { 0xCAFE1234u, 0x5678u, 0x9ABCu, { 1, 2, 3, 4, 5, 6, 7, 8 } };

    /* Stream 1 (block 4): PDB Info with /names -> stream 4 */
    BYTE *s1 = img + 4 * 4096;
    size_t o1 = 0;
    o1 = pdb_u32(s1, o1, 20000404);
    o1 = pdb_u32(s1, o1, 0x11223344u);
    o1 = pdb_u32(s1, o1, 1);
    memcpy(s1 + o1, &g, 16); o1 += 16;
    o1 = pdb_u32(s1, o1, 7);
    o1 = pdb_str(s1, o1, "/names");
    o1 = pdb_u32(s1, o1, 1); o1 = pdb_u32(s1, o1, 2);
    o1 = pdb_u32(s1, o1, 1); o1 = pdb_u32(s1, o1, 1); o1 = pdb_u32(s1, o1, 0);
    o1 = pdb_u32(s1, o1, 0); o1 = pdb_u32(s1, o1, 4);

    /* Stream 2 (block 8): TPI with fwdref + full def of "CapWidget" + "OtherStruct" */
    BYTE *s2 = img + 8 * 4096;
    size_t o2 = 56;
    /* 0x1000: LF_STRUCTURE fwdref "CapWidget" (props=0x80) */
    {
        size_t st = o2; o2 += 2;
        o2 = pdb_u16(s2, o2, 0x1505); o2 = pdb_u16(s2, o2, 0); o2 = pdb_u16(s2, o2, 0x0080);
        o2 = pdb_u32(s2, o2, 0); o2 = pdb_u32(s2, o2, 0); o2 = pdb_u32(s2, o2, 0);
        o2 = pdb_u16(s2, o2, 0); o2 = pdb_str(s2, o2, "CapWidget");
        WORD rl = (WORD)(o2 - st - 2); memcpy(s2 + st, &rl, 2);
    }
    /* 0x1001: LF_STRUCTURE full "CapWidget" (size=24) */
    {
        size_t st = o2; o2 += 2;
        o2 = pdb_u16(s2, o2, 0x1505); o2 = pdb_u16(s2, o2, 0); o2 = pdb_u16(s2, o2, 0);
        o2 = pdb_u32(s2, o2, 0); o2 = pdb_u32(s2, o2, 0); o2 = pdb_u32(s2, o2, 0);
        o2 = pdb_u16(s2, o2, 24); o2 = pdb_str(s2, o2, "CapWidget");
        WORD rl = (WORD)(o2 - st - 2); memcpy(s2 + st, &rl, 2);
    }
    /* 0x1002: LF_STRUCTURE full "OtherStruct" (size=16) */
    {
        size_t st = o2; o2 += 2;
        o2 = pdb_u16(s2, o2, 0x1505); o2 = pdb_u16(s2, o2, 0); o2 = pdb_u16(s2, o2, 0);
        o2 = pdb_u32(s2, o2, 0); o2 = pdb_u32(s2, o2, 0); o2 = pdb_u32(s2, o2, 0);
        o2 = pdb_u16(s2, o2, 16); o2 = pdb_str(s2, o2, "OtherStruct");
        WORD rl = (WORD)(o2 - st - 2); memcpy(s2 + st, &rl, 2);
    }
    pdb_u32(s2, 0, 20040203);
    pdb_u32(s2, 4, 56);
    pdb_u32(s2, 8, 0x1000);
    pdb_u32(s2, 12, 0x1003);
    pdb_u32(s2, 16, (DWORD)(o2 - 56));

    /* Stream 4 (block 6): /names */
    BYTE *s4 = img + 6 * 4096;
    size_t o4 = 0;
    o4 = pdb_u32(s4, o4, 0xEFFEEFFEu); o4 = pdb_u32(s4, o4, 1);
    size_t nsz_off = o4; o4 += 4;
    size_t nstart = o4;
    s4[o4++] = 0;
    DWORD off_a = (DWORD)(o4 - nstart); o4 = pdb_str(s4, o4, "C:\\proj\\alpha.c");
    DWORD off_b = (DWORD)(o4 - nstart); o4 = pdb_str(s4, o4, "C:\\proj\\beta.c");
    pdb_u32(s4, nsz_off, (DWORD)(o4 - nstart));

    /* Stream 5 (block 7): C13 lines: alpha.c lines 10, 25, 40; beta.c line 100 */
    BYTE *s5 = img + 7 * 4096;
    size_t o5 = 0;
    o5 = pdb_u32(s5, o5, 0xF4u);
    size_t fchk_lo = o5; o5 += 4;
    size_t fchk_st = o5;
    DWORD fid_a = 0;
    o5 = pdb_u32(s5, o5, off_a); o5 += 4;
    DWORD fid_b = (DWORD)(o5 - fchk_st);
    o5 = pdb_u32(s5, o5, off_b); o5 += 4;
    pdb_u32(s5, fchk_lo, (DWORD)(o5 - fchk_st));

    o5 = pdb_u32(s5, o5, 0xF2u);
    size_t l_lo = o5; o5 += 4;
    size_t l_st = o5;
    o5 = pdb_u32(s5, o5, 0x100); o5 = pdb_u16(s5, o5, 1); o5 = pdb_u16(s5, o5, 0); o5 = pdb_u32(s5, o5, 0x100);
    o5 = pdb_u32(s5, o5, fid_a); o5 = pdb_u32(s5, o5, 3); o5 = pdb_u32(s5, o5, 12 + 3 * 8);
    o5 = pdb_u32(s5, o5, 0x00); o5 = pdb_u32(s5, o5, 10u | 0x80000000u);
    o5 = pdb_u32(s5, o5, 0x10); o5 = pdb_u32(s5, o5, 25u | 0x80000000u);
    o5 = pdb_u32(s5, o5, 0x20); o5 = pdb_u32(s5, o5, 40u | 0x80000000u);
    o5 = pdb_u32(s5, o5, fid_b); o5 = pdb_u32(s5, o5, 1); o5 = pdb_u32(s5, o5, 12 + 1 * 8);
    o5 = pdb_u32(s5, o5, 0x40); o5 = pdb_u32(s5, o5, 100u | 0x80000000u);
    pdb_u32(s5, l_lo, (DWORD)(o5 - l_st));

    /* Stream 3 (block 5): DBI */
    BYTE *s3 = img + 5 * 4096;
    size_t mp = 64;
    pdb_u16(s3, mp + 34, 5);
    pdb_u32(s3, mp + 44, (DWORD)o5);
    mp += 64;
    mp = pdb_str(s3, mp, "alpha.obj");
    mp = pdb_str(s3, mp, "alpha.obj");
    while (mp & 3) s3[mp++] = 0;
    pdb_u32(s3, 0, 0xFFFFFFFFu); pdb_u32(s3, 4, 19990903u); pdb_u32(s3, 8, 1);
    pdb_u32(s3, 24, (DWORD)(mp - 64));

    /* Block 3: Stream directory (6 streams: 0..5) */
    BYTE *dir = img + 3 * 4096;
    size_t od = 0;
    od = pdb_u32(dir, od, 6);
    od = pdb_u32(dir, od, 0);
    od = pdb_u32(dir, od, (DWORD)o1);
    od = pdb_u32(dir, od, (DWORD)o2);
    od = pdb_u32(dir, od, (DWORD)mp);
    od = pdb_u32(dir, od, (DWORD)o4);
    od = pdb_u32(dir, od, (DWORD)o5);
    od = pdb_u32(dir, od, 4); /* stream 1 */
    od = pdb_u32(dir, od, 8); /* stream 2 */
    od = pdb_u32(dir, od, 5); /* stream 3 */
    od = pdb_u32(dir, od, 6); /* stream 4 */
    od = pdb_u32(dir, od, 7); /* stream 5 */

    pdb_u32(img + 2 * 4096, 0, 3);
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    memcpy(img, magic, 32);
    size_t os = 32;
    os = pdb_u32(img, os, 4096); os = pdb_u32(img, os, 1); os = pdb_u32(img, os, 9);
    os = pdb_u32(img, os, (DWORD)od); os = pdb_u32(img, os, 0); os = pdb_u32(img, os, 2);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, 9 * 4096, &wr, NULL) && wr == 9 * 4096;
    CloseHandle(hf);
    free(img);
    return ok;
}

typedef struct { int n; DWORD lines[16]; } LineHits;
static BOOL CALLBACK cb_cap12_line(PSRCCODEINFO li, PVOID ctx)
{
    LineHits *h = (LineHits *)ctx;
    if (h->n < 16) h->lines[h->n] = li->LineNumber;
    h->n++;
    return TRUE;
}
typedef struct { int n; ULONG ids[16]; ULONG sizes[16]; } TypeHits;
static BOOL CALLBACK cb_cap12_type(PSYMBOL_INFO si, ULONG sz, PVOID ctx)
{
    TypeHits *h = (TypeHits *)ctx;
    if (h->n < 16) { h->ids[h->n] = si->TypeIndex; h->sizes[h->n] = sz; }
    h->n++;
    return TRUE;
}

static void test_cap12_dbghelp_indexes(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibraryA(dbghelp.dll) failed");
    if (!dh) return;

    typedef BOOL (WINAPI *pfn_SymInit)(HANDLE, PCSTR, BOOL);
    typedef DWORD64 (WINAPI *pfn_SymLoad64)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD);
    typedef BOOL (WINAPI *pfn_SymClean)(HANDLE);
    typedef BOOL (WINAPI *pfn_EnumLines)(HANDLE, ULONG64, PCSTR, PCSTR, PSYM_ENUMLINES_CALLBACK, PVOID);
    typedef BOOL (WINAPI *pfn_EnumSrcLines)(HANDLE, ULONG64, PCSTR, PCSTR, DWORD, DWORD, PSYM_ENUMLINES_CALLBACK, PVOID);
    typedef BOOL (WINAPI *pfn_EnumTypesByName)(HANDLE, ULONG64, PCSTR, PSYM_ENUMERATESYMBOLS_CALLBACK, PVOID);
    pfn_SymInit pInit = (pfn_SymInit)(void *)GetProcAddress(dh, "SymInitialize");
    pfn_SymLoad64 pLoad = (pfn_SymLoad64)(void *)GetProcAddress(dh, "SymLoadModule64");
    pfn_SymClean pClean = (pfn_SymClean)(void *)GetProcAddress(dh, "SymCleanup");
    pfn_EnumLines pEL = (pfn_EnumLines)(void *)GetProcAddress(dh, "SymEnumLines");
    pfn_EnumSrcLines pESL = (pfn_EnumSrcLines)(void *)GetProcAddress(dh, "SymEnumSourceLines");
    pfn_EnumTypesByName pETBN = (pfn_EnumTypesByName)(void *)GetProcAddress(dh, "SymEnumTypesByName");
    CHECK(pInit && pLoad && pClean && pEL && pESL && pETBN, "dbghelp exports missing");
    if (!pInit || !pLoad || !pClean || !pEL || !pESL || !pETBN) { FreeLibrary(dh); return; }

    char tmp[MAX_PATH] = {}, pdb[MAX_PATH] = {};
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(pdb, sizeof(pdb), "%s\\tt_cap12_%lu.pdb", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(write_cap12_pdb(pdb), "write_cap12_pdb failed");

    HANDLE proc = (HANDLE)(ULONG_PTR)0x123456;
    CHECK(pInit(proc, NULL, FALSE), "SymInitialize failed");
    DWORD64 base = 0x40000000ULL;
    CHECK(pLoad(proc, NULL, pdb, "cap12", base, 0x10000) == base, "SymLoadModule64 failed");

    LineHits lh;
    /* Exact basename & forward-slash full path (uses lines_by_base / lines_by_path) */
    memset(&lh, 0, sizeof lh);
    CHECK(pEL(proc, base, NULL, "ALPHA.C", cb_cap12_line, &lh) && lh.n == 3 &&
          lh.lines[0] == 10 && lh.lines[1] == 25 && lh.lines[2] == 40,
          "SymEnumLines exact basename failed (n=%d)", lh.n);

    memset(&lh, 0, sizeof lh);
    CHECK(pEL(proc, base, NULL, "c:/proj/alpha.c", cb_cap12_line, &lh) && lh.n == 3 && lh.lines[1] == 25,
          "SymEnumLines exact fullpath slash-norm failed (n=%d)", lh.n);

    /* SymEnumSourceLines: exact, NEAREST, PREV, NEXT, FULLPATH */
    memset(&lh, 0, sizeof lh);
    CHECK(pESL(proc, base, NULL, "alpha.c", 25, 0, cb_cap12_line, &lh) && lh.n == 1 && lh.lines[0] == 25,
          "SymEnumSourceLines exact failed (n=%d)", lh.n);

    memset(&lh, 0, sizeof lh);
    CHECK(pESL(proc, base, NULL, "alpha.c", 22, 0x02 /* ESLFLAG_NEAREST */, cb_cap12_line, &lh) &&
          lh.n == 1 && lh.lines[0] == 25, "SymEnumSourceLines NEAREST(22->25) failed (n=%d, l0=%lu)", lh.n, (unsigned long)lh.lines[0]);

    memset(&lh, 0, sizeof lh);
    CHECK(pESL(proc, base, NULL, "alpha.c", 22, 0x04 /* ESLFLAG_PREV */, cb_cap12_line, &lh) &&
          lh.n == 1 && lh.lines[0] == 10, "SymEnumSourceLines PREV(22->10) failed (n=%d, l0=%lu)", lh.n, (unsigned long)lh.lines[0]);

    memset(&lh, 0, sizeof lh);
    CHECK(pESL(proc, base, NULL, "alpha.c", 26, 0x08 /* ESLFLAG_NEXT */, cb_cap12_line, &lh) &&
          lh.n == 1 && lh.lines[0] == 40, "SymEnumSourceLines NEXT(26->40) failed (n=%d, l0=%lu)", lh.n, (unsigned long)lh.lines[0]);

    /* ESLFLAG_FULLPATH must reject basename-only and slash-mismatched paths */
    memset(&lh, 0, sizeof lh);
    CHECK(pESL(proc, base, NULL, "alpha.c", 25, 0x01 /* ESLFLAG_FULLPATH */, cb_cap12_line, &lh) && lh.n == 0,
          "SymEnumSourceLines FULLPATH basename should return 0 (got %d)", lh.n);
    memset(&lh, 0, sizeof lh);
    CHECK(pESL(proc, base, NULL, "C:\\PROJ\\ALPHA.C", 25, 0x01 /* ESLFLAG_FULLPATH */, cb_cap12_line, &lh) &&
          lh.n == 1 && lh.lines[0] == 25, "SymEnumSourceLines FULLPATH exact failed (n=%d)", lh.n);

    /* SymEnumTypesByName: case-insensitive exact name returns both fwdref (0x1000) & full def (0x1001) in id order */
    TypeHits th;
    memset(&th, 0, sizeof th);
    CHECK(pETBN(proc, base, "capwidget", cb_cap12_type, &th) && th.n == 2 &&
          th.ids[0] == 0x1000 && th.ids[1] == 0x1001 && th.sizes[1] == 24,
          "SymEnumTypesByName exact case-insensitive failed (n=%d id0=0x%lx id1=0x%lx)",
          th.n, (unsigned long)th.ids[0], (unsigned long)th.ids[1]);

    memset(&th, 0, sizeof th);
    CHECK(pETBN(proc, base, "Other*", cb_cap12_type, &th) && th.n == 1 && th.ids[0] == 0x1002,
          "SymEnumTypesByName wildcard failed (n=%d)", th.n);

    memset(&th, 0, sizeof th);
    CHECK(pETBN(proc, base, "NoSuchType", cb_cap12_type, &th) && th.n == 0,
          "SymEnumTypesByName missing should return 0 (got %d)", th.n);

    pClean(proc);
    DeleteFileA(pdb);
    FreeLibrary(dh);
}

/* ------------------------------------------------------------------ 8. SIB-PH1-CAP-15: diskdev, wlanapi, NUMA, EFI */
static void test_cap15_sysfs_caches(void)
{
    /* 8a. diskdev: repeated IOCTL_STORAGE_QUERY_PROPERTY (alignment / seek penalty / device ids) */
    HANDLE hd = CreateFileA("\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    if (hd != INVALID_HANDLE_VALUE) {
        static const DWORD props[3] = { 6 /* AccessAlignment */, 7 /* SeekPenalty */, 8 /* DeviceId */ };
        for (int p = 0; p < 3; p++) {
            STORAGE_PROPERTY_QUERY q = {};
            q.PropertyId = (STORAGE_PROPERTY_ID)props[p];
            q.QueryType = PropertyStandardQuery;
            BYTE b0[512] = {}, b1[512] = {};
            DWORD r0 = 0, r1 = 0;
            BOOL ok0 = DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), b0, sizeof(b0), &r0, NULL);
            for (int k = 0; k < 16; k++) {
                memset(b1, 0, sizeof b1);
                r1 = 0;
                BOOL ok1 = DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), b1, sizeof(b1), &r1, NULL);
                CHECK(ok1 == ok0, "diskdev prop %lu result changed on iter %d", (unsigned long)props[p], k);
                if (ok0 && ok1)
                    CHECK(r1 == r0 && memcmp(b0, b1, r0) == 0, "diskdev prop %lu bytes changed on iter %d", (unsigned long)props[p], k);
            }
        }
        CloseHandle(hd);
    }

    /* 8b. wlanapi: repeated WlanEnumInterfaces + WlanQueryInterface */
    HMODULE wl = LoadLibraryA("wlanapi.dll");
    if (wl) {
        typedef DWORD (WINAPI *pfn_Open)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *pfn_Close)(HANDLE, PVOID);
        typedef DWORD (WINAPI *pfn_Enum)(HANDLE, PVOID, PVOID *);
        typedef void  (WINAPI *pfn_Free)(PVOID);
        pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(wl, "WlanOpenHandle");
        pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(wl, "WlanCloseHandle");
        pfn_Enum pEnum = (pfn_Enum)(void *)GetProcAddress(wl, "WlanEnumInterfaces");
        pfn_Free pFree = (pfn_Free)(void *)GetProcAddress(wl, "WlanFreeMemory");
        HANDLE wh = NULL;
        DWORD neg = 0;
        if (pOpen && pClose && pEnum && pFree && pOpen(2, NULL, &neg, &wh) == 0 && wh) {
            for (int i = 0; i < 16; i++) {
                void *list = NULL;
                DWORD rc = pEnum(wh, NULL, &list);
                CHECK(rc == 0 && list != NULL, "WlanEnumInterfaces iter %d rc=%lu", i, (unsigned long)rc);
                if (list) pFree(list);
            }
            pClose(wh, NULL);
        }
        FreeLibrary(wl);
    }

    /* 8c. NUMA: GetNumaHighestNodeNumber, GetNumaAvailableMemoryNodeEx, GetNumaNodeNumberFromHandle (file + socket) */
    ULONG highest = 0;
    CHECK(GetNumaHighestNodeNumber(&highest), "GetNumaHighestNodeNumber failed");
    typedef BOOL (WINAPI *pfn_AvailEx)(USHORT, PULONGLONG);
    typedef BOOL (WINAPI *pfn_FromHandle)(HANDLE, PUSHORT);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_AvailEx pAvailEx = (pfn_AvailEx)(void *)GetProcAddress(k32, "GetNumaAvailableMemoryNodeEx");
    pfn_FromHandle pFromH = (pfn_FromHandle)(void *)GetProcAddress(k32, "GetNumaNodeNumberFromHandle");
    CHECK(pAvailEx && pFromH, "NUMA exports missing");
    if (pAvailEx) {
        for (int i = 0; i < 32; i++) {
            ULONGLONG avail = 0;
            CHECK(pAvailEx(0, &avail) && avail > 0, "GetNumaAvailableMemoryNodeEx(0) iter %d failed", i);
        }
    }
    if (pFromH) {
        char tmp[MAX_PATH] = {}, fpath[MAX_PATH] = {};
        GetTempPathA(sizeof(tmp), tmp);
        snprintf(fpath, sizeof(fpath), "%s\\tt_cap15_numa_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA for NUMA handle failed");
        if (hf != INVALID_HANDLE_VALUE) {
            for (int i = 0; i < 32; i++) {
                USHORT node = 0xFFFF;
                CHECK(pFromH(hf, &node) && node <= highest, "GetNumaNodeNumberFromHandle(file) iter %d failed (node=%u)", i, (unsigned)node);
            }
            CloseHandle(hf);
        }
        WSADATA wsa = {};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (s != INVALID_SOCKET) {
                struct sockaddr_in sa = {};
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sa.sin_port = 0;
                if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                    for (int i = 0; i < 32; i++) {
                        USHORT node = 0xFFFF;
                        CHECK(pFromH((HANDLE)s, &node) && node <= highest,
                              "GetNumaNodeNumberFromHandle(socket) iter %d failed (node=%u)", i, (unsigned)node);
                    }
                }
                closesocket(s);
            }
            WSACleanup();
        }
    }

    /* 8d. EFI: repeated GetFirmwareType + NtQuerySystemEnvironmentValueEx */
    typedef BOOL (WINAPI *pfn_GetFwType)(DWORD *);
    pfn_GetFwType pFw = (pfn_GetFwType)(void *)GetProcAddress(k32, "GetFirmwareType");
    if (pFw) {
        DWORD fw0 = 0;
        CHECK(pFw(&fw0) && (fw0 == 1 || fw0 == 2), "GetFirmwareType initial failed (fw=%lu)", (unsigned long)fw0);
        for (int i = 0; i < 32; i++) {
            DWORD fw1 = 0;
            CHECK(pFw(&fw1) && fw1 == fw0, "GetFirmwareType iter %d changed (%lu vs %lu)", i, (unsigned long)fw1, (unsigned long)fw0);
        }
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US_;
    typedef LONG (WINAPI *pfn_NtQSEVE)(const US_ *, const GUID *, void *, ULONG *, ULONG *);
    pfn_NtQSEVE pQse = nt ? (pfn_NtQSEVE)(void *)GetProcAddress(nt, "NtQuerySystemEnvironmentValueEx") : NULL;
    if (pQse) {
        WCHAR vname[] = L"NonExistentCap15Var";
        US_ us = { (USHORT)(wcslen(vname) * 2), (USHORT)((wcslen(vname) + 1) * 2), vname };
        BYTE buf[16];
        LONG st0 = 0;
        for (int i = 0; i < 16; i++) {
            ULONG blen = sizeof(buf);
            LONG st = pQse(&us, &IID_Cap11_Unreg, buf, &blen, NULL);
            if (i == 0) st0 = st;
            CHECK(st == st0, "NtQuerySystemEnvironmentValueEx iter %d status changed (0x%08lx vs 0x%08lx)",
                  i, (unsigned long)st, (unsigned long)st0);
        }
    }
}

int main(void)
{
    test_cap01_large_gdi_present();
    test_cap13_amd_adl();
    test_cap14_powrprof();
    test_cap04_security_dir_cache();
    test_cap07_nls_caches();
    test_cap11_orpc_cache();
    test_cap12_dbghelp_indexes();
    test_cap15_sysfs_caches();

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_PH1_CAP1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_PH1_CAP1_1440 OK\n");
    return 0;
}
