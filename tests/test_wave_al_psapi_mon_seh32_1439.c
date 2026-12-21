/*
 * test_wave_al_psapi_mon_seh32_1439.c — Dual-arch regression tests for Wave AL:
 *  1. PSAPI Win11 26100 parity (src/kernel32_ext.cpp):
 *     - EnumProcessModules uses LIST_MODULES_DEFAULT (not LIST_MODULES_ALL)
 *     - x64 caller inspecting 32-bit WoW64 process (C:\windows\syswow64\msinfo32.exe):
 *       * main module preserves caller path casing (psapi_main.c:167)
 *       * EnumProcessModules hmods[2] is wow64*.dll (psapi_main.c:184)
 *       * EnumProcessModulesEx 32BIT/64BIT/DEFAULT/ALL disjointness, subset, main-exe placement (psapi_main.c:512,516,521)
 *       * 32-bit DLLs normalized to system32 while main exe stays in SysWOW64 (psapi_main.c:529,533)
 *       * GetModuleBaseNameA, GetModuleFileNameExA, GetModuleInformation on 64-bit WoW64 host modules + bad HMODULE
 *  2. user32:monitor DPI point conversion (src/user32_display.cpp):
 *     - LogicalToPhysicalPointForPerMonitorDPI / PhysicalToLogicalPointForPerMonitorDPI under
 *       PER_MONITOR_AWARE (-3) and PER_MONITOR_AWARE_V2 (-4) targeting a 96-DPI window at 125% monitor scale
 *       (monitor.c:3942, 3945, 3948) plus PM-aware window identity check
 *  3. i386 SEH dispatch_exception (src/seh32.cpp):
 *     - Valid on-stack SEH record runs its handler BEFORE advancing to corrupted/lower Next (NULL, self-loop, PAGE_NOACCESS)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. PSAPI WoW64 parity */

typedef struct {
    LPVOID lpBaseOfDll;
    DWORD SizeOfImage;
    LPVOID EntryPoint;
} MODINFO_T;

typedef BOOL (WINAPI *pEnumProcessModules_t)(HANDLE, HMODULE *, DWORD, DWORD *);
typedef BOOL (WINAPI *pEnumProcessModulesEx_t)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);
typedef DWORD (WINAPI *pGetModuleBaseNameA_t)(HANDLE, HMODULE, LPSTR, DWORD);
typedef DWORD (WINAPI *pGetModuleFileNameExA_t)(HANDLE, HMODULE, LPSTR, DWORD);
typedef BOOL (WINAPI *pGetModuleInformation_t)(HANDLE, HMODULE, MODINFO_T *, DWORD);

#ifndef LIST_MODULES_DEFAULT
#define LIST_MODULES_DEFAULT 0x00
#define LIST_MODULES_32BIT   0x01
#define LIST_MODULES_64BIT   0x02
#define LIST_MODULES_ALL     0x03
#endif

static int mod_in_list(HMODULE m, const HMODULE *arr, DWORD n)
{
    for (DWORD i = 0; i < n; i++)
        if (arr[i] == m) return 1;
    return 0;
}

static int mod_is_subset(const HMODULE *sub, DWORD nsub, const HMODULE *sup, DWORD nsup)
{
    for (DWORD i = 0; i < nsub; i++)
        if (!mod_in_list(sub[i], sup, nsup)) return 0;
    return 1;
}

static int mod_disjoint_from(const HMODULE *a, DWORD na, const HMODULE *b, DWORD nb, DWORD start)
{
    for (DWORD i = start; i < na; i++)
        for (DWORD j = start; j < nb; j++)
            if (a[i] == b[j]) return 0;
    return 1;
}

static void test_psapi_wow64_parity(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE psapi = LoadLibraryA("psapi.dll");
    CHECK(k32 != NULL && psapi != NULL, "load kernel32/psapi failed");
    if (!k32 || !psapi) return;

    pEnumProcessModules_t pEPM = (pEnumProcessModules_t)(void *)GetProcAddress(psapi, "EnumProcessModules");
    pEnumProcessModulesEx_t pEPMEx = (pEnumProcessModulesEx_t)(void *)GetProcAddress(psapi, "EnumProcessModulesEx");
    pGetModuleBaseNameA_t pGMBNA = (pGetModuleBaseNameA_t)(void *)GetProcAddress(psapi, "GetModuleBaseNameA");
    pGetModuleFileNameExA_t pGMFNEA = (pGetModuleFileNameExA_t)(void *)GetProcAddress(psapi, "GetModuleFileNameExA");
    pGetModuleInformation_t pGMI = (pGetModuleInformation_t)(void *)GetProcAddress(psapi, "GetModuleInformation");
    CHECK(pEPM && pEPMEx && pGMBNA && pGMFNEA && pGMI, "psapi exports missing");
    if (!pEPM || !pEPMEx || !pGMBNA || !pGMFNEA || !pGMI) return;

    /* Self check (both arches): EnumProcessModules matches LIST_MODULES_DEFAULT and starts with main exe */
    HMODULE self_def[128] = {0}, self_ex[128] = {0};
    DWORD cb1 = 0, cb2 = 0;
    CHECK(pEPM(GetCurrentProcess(), self_def, sizeof(self_def), &cb1) && cb1 >= sizeof(HMODULE),
          "self EnumProcessModules failed");
    CHECK(pEPMEx(GetCurrentProcess(), self_ex, sizeof(self_ex), &cb2, LIST_MODULES_DEFAULT) && cb2 == cb1,
          "self EnumProcessModulesEx(DEFAULT) mismatch cb1=%lu cb2=%lu", (unsigned long)cb1, (unsigned long)cb2);
    CHECK(self_def[0] == GetModuleHandleA(NULL) && self_ex[0] == GetModuleHandleA(NULL),
          "self main module mismatch");

#ifdef _WIN64
    /* x64 -> 32-bit WoW64 remote process */
    char cmd[MAX_PATH] = "C:\\windows\\syswow64\\msinfo32.exe";
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(%s) failed", cmd);
    if (!ok) return;

    CHECK(WaitForInputIdle(pi.hProcess, 5000) == 0, "WaitForInputIdle failed");

    /* 1. EnumProcessModules (= LIST_MODULES_DEFAULT) */
    HMODULE hmods[16] = {0};
    DWORD cb = 0;
    CHECK(pEPM(pi.hProcess, hmods, sizeof(hmods), &cb), "remote EnumProcessModules failed");
    CHECK(cb >= 3 * sizeof(HMODULE) && (cb % sizeof(HMODULE)) == 0,
          "remote EnumProcessModules cb=%lu", (unsigned long)cb);

    char name[MAX_PATH] = {0};
    CHECK(pGMBNA(pi.hProcess, hmods[0], name, sizeof(name)) > 0 && strcmp(name, "msinfo32.exe") == 0,
          "hmods[0] base name got '%s'", name);
    memset(name, 0, sizeof(name));
    CHECK(pGMFNEA(pi.hProcess, hmods[0], name, sizeof(name)) > 0 && strcmp(name, cmd) == 0,
          "hmods[0] exact case path expected '%s', got '%s'", cmd, name);

    memset(name, 0, sizeof(name));
    CHECK(pGMBNA(pi.hProcess, hmods[2], name, sizeof(name)) > 0, "hmods[2] GetModuleBaseNameA failed");
    for (char *p = name; *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
    CHECK(strstr(name, "wow64") != NULL, "hmods[2] expected wow64*.dll, got '%s'", name);

    /* 2. EnumProcessModulesEx all 4 filter modes */
    HMODULE m32[128] = {0}, m64[128] = {0}, mdef[128] = {0}, mall[128] = {0};
    DWORD cb32 = 0, cb64 = 0, cbdef = 0, cball = 0;
    CHECK(pEPMEx(pi.hProcess, m32, sizeof(m32), &cb32, LIST_MODULES_32BIT), "EPMEx 32BIT failed");
    CHECK(pEPMEx(pi.hProcess, m64, sizeof(m64), &cb64, LIST_MODULES_64BIT), "EPMEx 64BIT failed");
    CHECK(pEPMEx(pi.hProcess, mdef, sizeof(mdef), &cbdef, LIST_MODULES_DEFAULT), "EPMEx DEFAULT failed");
    CHECK(pEPMEx(pi.hProcess, mall, sizeof(mall), &cball, LIST_MODULES_ALL), "EPMEx ALL failed");

    DWORD n32 = cb32 / (DWORD)sizeof(HMODULE);
    DWORD n64 = cb64 / (DWORD)sizeof(HMODULE);
    DWORD ndef = cbdef / (DWORD)sizeof(HMODULE);
    DWORD nall = cball / (DWORD)sizeof(HMODULE);
    CHECK(n32 >= 4 && n64 >= 3 && ndef >= 4 && nall >= n32 + n64,
          "unexpected module counts: n32=%lu n64=%lu ndef=%lu nall=%lu",
          (unsigned long)n32, (unsigned long)n64, (unsigned long)ndef, (unsigned long)nall);
    CHECK(mod_disjoint_from(m32, n32, m64, n64, 0), "32BIT and 64BIT lists must be disjoint");
    CHECK(mod_disjoint_from(m32, n32, mdef, ndef, 1), "32BIT[1..] and DEFAULT[1..] must be disjoint");
    CHECK(!mod_in_list(m32[0], m64, n64), "main 32-bit module must not appear in 64BIT list");
    CHECK(m32[0] == mdef[0] && m32[0] == mall[0], "main module must be first in 32BIT/DEFAULT/ALL");
    CHECK(mod_is_subset(m64, n64, mdef, ndef), "64BIT must be subset of DEFAULT");
    CHECK(mod_is_subset(m32, n32, mall, nall) && mod_is_subset(m64, n64, mall, nall) && mod_is_subset(mdef, ndef, mall, nall),
          "32BIT/64BIT/DEFAULT must all be subsets of ALL");

    /* 3. Directory counts in LIST_MODULES_32BIT: <=1 in SysWOW64 (main exe), >2 in system32 (32-bit DLLs) */
    char wowdir[MAX_PATH] = {0}, sysdir[MAX_PATH] = {0};
    CHECK(GetSystemWow64DirectoryA(wowdir, sizeof(wowdir)) > 0, "GetSystemWow64DirectoryA failed");
    CHECK(GetSystemDirectoryA(sysdir, sizeof(sysdir)) > 0, "GetSystemDirectoryA failed");
    size_t wowlen = strlen(wowdir), syslen = strlen(sysdir);
    unsigned wow_cnt = 0, sys_cnt = 0;
    for (DWORD i = 0; i < n32; i++) {
        char pbuf[MAX_PATH] = {0};
        CHECK(pGMFNEA(pi.hProcess, m32[i], pbuf, sizeof(pbuf)) > 0, "32BIT[%lu] GetModuleFileNameExA failed", (unsigned long)i);
        if (_strnicmp(pbuf, wowdir, wowlen) == 0) wow_cnt++;
        if (_strnicmp(pbuf, sysdir, syslen) == 0) sys_cnt++;
    }
    CHECK(wow_cnt <= 1, "expected <=1 module in %s, got %u", wowdir, wow_cnt);
    CHECK(sys_cnt > 2, "expected >2 modules in %s, got %u", sysdir, sys_cnt);

    /* 4. 64-bit WoW64 host modules query cleanly via BaseName, FileNameEx, ModuleInformation */
    for (DWORD i = 0; i < n64; i++) {
        char bbuf[MAX_PATH] = {0}, fbuf[MAX_PATH] = {0};
        MODINFO_T mi = {0};
        CHECK(pGMBNA(pi.hProcess, m64[i], bbuf, sizeof(bbuf)) > 0, "64BIT[%lu] BaseName failed", (unsigned long)i);
        CHECK(pGMFNEA(pi.hProcess, m64[i], fbuf, sizeof(fbuf)) > 0 && _strnicmp(fbuf, sysdir, syslen) == 0,
              "64BIT[%lu] FileNameEx got '%s'", (unsigned long)i, fbuf);
        CHECK(pGMI(pi.hProcess, m64[i], &mi, sizeof(mi)) && mi.lpBaseOfDll == (LPVOID)m64[i] && mi.SizeOfImage > 0,
              "64BIT[%lu] GetModuleInformation failed", (unsigned long)i);
    }

    /* 5. Invalid HMODULE & invalid filter still return exact Win11 errors */
    HMODULE bad_mod = (HMODULE)(ULONG_PTR)0x7FF0DEADBEEFULL;
    MODINFO_T bad_mi = {0};
    SetLastError(0);
    CHECK(!pGMBNA(pi.hProcess, bad_mod, name, sizeof(name)) && GetLastError() == ERROR_INVALID_HANDLE,
          "bad HMODULE BaseName error");
    SetLastError(0);
    CHECK(!pGMFNEA(pi.hProcess, bad_mod, name, sizeof(name)) && GetLastError() == ERROR_INVALID_HANDLE,
          "bad HMODULE FileNameEx error");
    SetLastError(0);
    CHECK(!pGMI(pi.hProcess, bad_mod, &bad_mi, sizeof(bad_mi)) && GetLastError() == ERROR_INVALID_HANDLE,
          "bad HMODULE GetModuleInformation error");
    SetLastError(0);
    CHECK(!pEPMEx(pi.hProcess, m32, sizeof(m32), &cb32, 0x400) && GetLastError() == ERROR_INVALID_PARAMETER,
          "invalid filter 0x400 error");

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
#endif
}

/* ================================================================== 2. user32:monitor DPI phys_map */

typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER hdr;
    int min_s, cur_s, max_s;
} DC_GET_DPI_T;

typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER hdr;
    int rel_s;
} DC_SET_DPI_T;

typedef HANDLE (WINAPI *pSetThreadDpiAwarenessContext_t)(HANDLE);
typedef BOOL (WINAPI *pL2P_t)(HWND, POINT *);
typedef BOOL (WINAPI *pP2L_t)(HWND, POINT *);

static void test_monitor_dpi_phys_map(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32.dll handle failed");
    if (!u32) return;

    pSetThreadDpiAwarenessContext_t pSetThr = (pSetThreadDpiAwarenessContext_t)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    pL2P_t pL2P = (pL2P_t)(void *)GetProcAddress(u32, "LogicalToPhysicalPointForPerMonitorDPI");
    pP2L_t pP2L = (pP2L_t)(void *)GetProcAddress(u32, "PhysicalToLogicalPointForPerMonitorDPI");
    CHECK(pSetThr && pL2P && pP2L, "DPI exports missing");
    if (!pSetThr || !pL2P || !pP2L) return;

    UINT32 npaths = 0, nmodes = 0;
    CHECK(GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &npaths, &nmodes) == ERROR_SUCCESS && npaths >= 1,
          "GetDisplayConfigBufferSizes failed");
    DISPLAYCONFIG_PATH_INFO *paths = (DISPLAYCONFIG_PATH_INFO *)calloc(npaths, sizeof(*paths));
    DISPLAYCONFIG_MODE_INFO *modes = (DISPLAYCONFIG_MODE_INFO *)calloc(nmodes ? nmodes : 1, sizeof(*modes));
    CHECK(paths && modes, "alloc DisplayConfig buffers failed");
    if (!paths || !modes) { free(paths); free(modes); return; }

    LONG qr = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &npaths, paths, &nmodes, modes, NULL);
    CHECK(qr == ERROR_SUCCESS && npaths >= 1, "QueryDisplayConfig failed: %ld", qr);
    if (qr == ERROR_SUCCESS && npaths >= 1) {
        DC_GET_DPI_T get_dpi;
        memset(&get_dpi, 0, sizeof(get_dpi));
        get_dpi.hdr.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)-3;
        get_dpi.hdr.size = sizeof(get_dpi);
        get_dpi.hdr.adapterId = paths[0].sourceInfo.adapterId;
        get_dpi.hdr.id = paths[0].sourceInfo.id;
        CHECK(DisplayConfigGetDeviceInfo(&get_dpi.hdr) == ERROR_SUCCESS && get_dpi.max_s >= 1,
              "DisplayConfigGetDeviceInfo(-3) failed");

        DC_SET_DPI_T set_dpi;
        memset(&set_dpi, 0, sizeof(set_dpi));
        set_dpi.hdr.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)-4;
        set_dpi.hdr.size = sizeof(set_dpi);
        set_dpi.hdr.adapterId = paths[0].sourceInfo.adapterId;
        set_dpi.hdr.id = paths[0].sourceInfo.id;
        set_dpi.rel_s = 1; /* 125% = 120 DPI */
        CHECK(DisplayConfigSetDeviceInfo(&set_dpi.hdr) == ERROR_SUCCESS, "DisplayConfigSetDeviceInfo(125%%) failed");

        /* Create a 96-DPI window at [100,100]-[200,200] (physical [125,125]-[250,250]) */
        HANDLE old_ctx = pSetThr((HANDLE)(INT_PTR)-1 /* DPI_AWARENESS_CONTEXT_UNAWARE */);
        HWND w96 = CreateWindowExW(0, L"STATIC", L"w96", WS_POPUP | WS_VISIBLE,
                                   100, 100, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(w96 != NULL, "CreateWindowExW(w96) failed");

        /* Test both PER_MONITOR_AWARE (-3) and PER_MONITOR_AWARE_V2 (-4) */
        HANDLE pm_ctxs[2] = { (HANDLE)(INT_PTR)-3, (HANDLE)(INT_PTR)-4 };
        for (int ci = 0; ci < 2 && w96; ci++) {
            pSetThr(pm_ctxs[ci]);
            POINT pt;

            /* Outside [125,250]: returns FALSE, untouched */
            pt.x = 99; pt.y = 99;
            CHECK(!pL2P(w96, &pt) && pt.x == 99 && pt.y == 99, "ctx %d L2P(99)", ci);
            pt.x = 99; pt.y = 99;
            CHECK(!pP2L(w96, &pt) && pt.x == 99 && pt.y == 99, "ctx %d P2L(99)", ci);
            pt.x = 100; pt.y = 100;
            CHECK(!pL2P(w96, &pt) && pt.x == 100 && pt.y == 100, "ctx %d L2P(100)", ci);
            pt.x = 100; pt.y = 100;
            CHECK(!pP2L(w96, &pt) && pt.x == 100 && pt.y == 100, "ctx %d P2L(100)", ci);

            /* monitor.c:3942: (200,200) <-> (250,250) */
            pt.x = 200; pt.y = 200;
            CHECK(pL2P(w96, &pt) && pt.x == 250 && pt.y == 250,
                  "ctx %d L2P(200) got (%ld,%ld)", ci, (long)pt.x, (long)pt.y);
            pt.x = 250; pt.y = 250;
            CHECK(pP2L(w96, &pt) && pt.x == 200 && pt.y == 200,
                  "ctx %d P2L(250) got (%ld,%ld)", ci, (long)pt.x, (long)pt.y);

            /* monitor.c:3945: L2P(201,201) -> (251,251) */
            pt.x = 201; pt.y = 201;
            CHECK(pL2P(w96, &pt) && pt.x == 251 && pt.y == 251,
                  "ctx %d L2P(201) got (%ld,%ld)", ci, (long)pt.x, (long)pt.y);

            /* monitor.c:3948: P2L(201,201) -> (161,161) */
            pt.x = 201; pt.y = 201;
            CHECK(pP2L(w96, &pt) && pt.x == 161 && pt.y == 161,
                  "ctx %d P2L(201) got (%ld,%ld)", ci, (long)pt.x, (long)pt.y);

            /* Per-monitor aware window has 1:1 logical == physical */
            HWND wpm = CreateWindowExW(0, L"STATIC", L"wpm", WS_POPUP | WS_VISIBLE,
                                       200, 200, 100, 100, NULL, NULL, NULL, NULL);
            CHECK(wpm != NULL, "CreateWindowExW(wpm) failed");
            if (wpm) {
                pt.x = 200; pt.y = 200;
                CHECK(pL2P(wpm, &pt) && pt.x == 200 && pt.y == 200, "ctx %d wpm L2P(200)", ci);
                pt.x = 300; pt.y = 300;
                CHECK(pP2L(wpm, &pt) && pt.x == 300 && pt.y == 300, "ctx %d wpm P2L(300)", ci);
                DestroyWindow(wpm);
            }
        }

        if (w96) DestroyWindow(w96);
        if (old_ctx) pSetThr(old_ctx);

        set_dpi.rel_s = get_dpi.cur_s;
        CHECK(DisplayConfigSetDeviceInfo(&set_dpi.hdr) == ERROR_SUCCESS, "restore DPI step failed");
    }
    free(paths);
    free(modes);
}

/* ================================================================== 3. i386 seh32 Next monotonicity */
#ifndef _WIN64

typedef struct {
    void *Next;
    void *Handler;
} seh32_rec_t;

static volatile LONG g_seh_hits = 0;
static volatile LONG g_top_hits = 0;
static volatile DWORD g_top_flags = 0;
static void *g_saved_fs0 = NULL;
static uintptr_t g_saved_sb = 0;
static uintptr_t g_saved_sl = 0;

static inline void *get_fs0(void) { void *v; __asm__ volatile("movl %%fs:0, %0" : "=r"(v)); return v; }
static inline void set_fs0(void *v) { __asm__ volatile("movl %0, %%fs:0" : : "r"(v) : "memory"); }
static inline uintptr_t get_fs4(void) { uintptr_t v; __asm__ volatile("movl %%fs:4, %0" : "=r"(v)); return v; }
static inline void set_fs4(uintptr_t v) { __asm__ volatile("movl %0, %%fs:4" : : "r"(v) : "memory"); }
static inline uintptr_t get_fs8(void) { uintptr_t v; __asm__ volatile("movl %%fs:8, %0" : "=r"(v)); return v; }
static inline void set_fs8(uintptr_t v) { __asm__ volatile("movl %0, %%fs:8" : : "r"(v) : "memory"); }

static int __cdecl seh32_catch_continue(PEXCEPTION_RECORD rec, void *frame, PCONTEXT ctx, void *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionCode == 0xE0001439u) {
        InterlockedIncrement(&g_seh_hits);
        return 0; /* ExceptionContinueExecution */
    }
    return 1;
}

static int __cdecl seh32_search_once(PEXCEPTION_RECORD rec, void *frame, PCONTEXT ctx, void *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionCode == 0xE000143Au || rec->ExceptionCode == 0xE000143Bu)
        InterlockedIncrement(&g_seh_hits);
    return 1; /* ExceptionContinueSearch */
}

static LONG WINAPI top_filter_wave_al(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xE0001439u || code == 0xE000143Au || code == 0xE000143Bu) {
        g_top_flags = ep->ExceptionRecord->ExceptionFlags;
        InterlockedIncrement(&g_top_hits);
        set_fs0(g_saved_fs0);
        set_fs4(g_saved_sb);
        set_fs8(g_saved_sl);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_i386_seh32_next_order(void)
{
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(top_filter_wave_al);
    g_saved_fs0 = get_fs0();
    g_saved_sb = get_fs4();
    g_saved_sl = get_fs8();

    /* Case A: valid on-stack frame with Next == NULL (< &rec) that handles & continues execution */
    {
        seh32_rec_t rec;
        rec.Next = NULL;
        rec.Handler = (void *)seh32_catch_continue;
        g_seh_hits = 0;
        g_top_hits = 0;
        g_top_flags = 0;
        set_fs0(&rec);
        RaiseException(0xE0001439u, 0, 0, NULL);
        set_fs0(g_saved_fs0);
        CHECK(g_seh_hits == 1, "i386 NULL-Next continue: expected 1 SEH hit, got %ld", (long)g_seh_hits);
        CHECK(g_top_hits == 0, "i386 NULL-Next continue: unexpected top filter hit %ld", (long)g_top_hits);
    }

    /* Case B: self-loop frame (rec.Next == &rec) returning ContinueSearch -> runs ONCE then STACK_INVALID */
    {
        seh32_rec_t rec;
        rec.Next = &rec;
        rec.Handler = (void *)seh32_search_once;
        g_seh_hits = 0;
        g_top_hits = 0;
        g_top_flags = 0;
        set_fs0(&rec);
        RaiseException(0xE000143Au, 0, 0, NULL);
        set_fs0(g_saved_fs0);
        CHECK(g_seh_hits == 1, "i386 self-loop: expected 1 SEH hit, got %ld", (long)g_seh_hits);
        CHECK(g_top_hits == 1, "i386 self-loop: expected 1 top filter hit, got %ld", (long)g_top_hits);
        CHECK((g_top_flags & 0x08u /* EXCEPTION_STACK_INVALID */) != 0,
              "i386 self-loop: expected EXCEPTION_STACK_INVALID, got %#lx", (unsigned long)g_top_flags);
    }

    /* Case C: valid frame -> PAGE_NOACCESS Next with expanded stack bounds -> runs ONCE then STACK_INVALID */
    {
        void *noacc = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
        if (noacc) {
            seh32_rec_t rec;
            rec.Next = noacc;
            rec.Handler = (void *)seh32_search_once;
            g_seh_hits = 0;
            g_top_hits = 0;
            g_top_flags = 0;
            uintptr_t na = (uintptr_t)noacc;
            if (na < g_saved_sl) set_fs8(na);
            if (na + 0x1000 > g_saved_sb) set_fs4(na + 0x1000);
            set_fs0(&rec);
            RaiseException(0xE000143Bu, 0, 0, NULL);
            set_fs0(g_saved_fs0);
            set_fs4(g_saved_sb);
            set_fs8(g_saved_sl);
            CHECK(g_seh_hits == 1, "i386 NOACCESS-Next: expected 1 SEH hit, got %ld", (long)g_seh_hits);
            CHECK(g_top_hits == 1, "i386 NOACCESS-Next: expected 1 top filter hit, got %ld", (long)g_top_hits);
            CHECK((g_top_flags & 0x08u) != 0,
                  "i386 NOACCESS-Next: expected EXCEPTION_STACK_INVALID, got %#lx", (unsigned long)g_top_flags);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    SetUnhandledExceptionFilter(prev);
}
#endif

int main(void)
{
    test_psapi_wow64_parity();
    test_monitor_dpi_phys_map();
#ifndef _WIN64
    test_i386_seh32_next_order();
#endif
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_AL_PSAPI_MON_SEH32_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AL_PSAPI_MON_SEH32_1439 OK\n");
    return 0;
}
