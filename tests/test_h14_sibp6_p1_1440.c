/*
 * Regression test for Hunt-14 Priority #6 sibling scan pack 1:
 *   SIB-P6-1  (misc.cpp, portal.cpp): CoWaitForMultipleHandles STA DDE pump DispatchMessageW GuestScratch on non-LAA i386
 *   SIB-P6-2  (nonclient.cpp): WM_NCPAINT GetCursorPos GuestScratch on non-LAA i386
 *   SIB-P6-3  (menu.cpp): TrackPopupMenuEx bounds_of MonitorFromRect/GetMonitorInfoW GuestScratch on non-LAA i386
 *   SIB-P6-4  (shell32_ui.cpp, xps.cpp): SHInvokePrinterCommandW / StartXpsPrintJob OpenPrinterW+StartDocPrinterW GuestScratch
 *   SIB-P6-8  (file_map.cpp): CreateFileMappingW bounded tt_safe_cwcsnlen before tt_w2u
 *   SIB-P6-9  (file_path.cpp): FindFirstStreamW bounded tt_safe_cwcsnlen before tt_win_to_unix
 *   SIB-P6-10 (shell32_fs.cpp): SHELL32_GetSqmableFileName bounded tt_safe_cwcsnlen before PathFindFileNameW
 *   SIB-P6-17 (advapi32_lsa_efs_safer.cpp): LsaQueryCAPs / LsaQueryAppliedCAPIDs / LsaQueryLocalSystemAccessAll overflow-safe packing
 *   SIB-P6-20 (gdi_font_emf_ext.cpp): GdiPlayEMF tt_code_callable + AppCall + UnwindUndo
 *   SIB-P6-23 (loader_api.cpp): EnumResource* tt_code_callable + EnumResourceLanguages* AppCall + UnwindUndo
 *   SIB-P6-24 (user32_misc.cpp): EnumPropsW/A/ExW/ExA tt_code_callable
 *   SIB-P6-25 (kernel32_console_vdm_ext.cpp, kernelbase_nls_ext.cpp): RegisterWaitUntilOOBECompleted & EnumSystemGeoNames tt_code_callable + GuestScratch
 *
 * Prints TEST_H14_SIBP6_P1_1440 OK.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static volatile DWORD g_veh_expect;
static jmp_buf g_veh_jb;

static LONG CALLBACK sibp6_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    if (g_veh_expect && code != g_veh_expect) return EXCEPTION_CONTINUE_SEARCH;
    if (!g_veh_expect && code != EXCEPTION_ACCESS_VIOLATION && code != STATUS_GUARD_PAGE_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = code;
    longjmp(g_veh_jb, 1);
}

#define RUN_SAFE(stmt, msg) do { \
    g_veh_code = 0; g_veh_expect = 0; \
    if (setjmp(g_veh_jb) == 0) { g_veh_armed = 1; stmt; g_veh_armed = 0; } \
    CHECK(g_veh_code == 0, msg " unexpected fault (0x%08lx)", (unsigned long)g_veh_code); \
} while (0)

#define RUN_EXPECT_EXC(stmt, exc_code, msg) do { \
    g_veh_code = 0; g_veh_expect = (exc_code); \
    if (setjmp(g_veh_jb) == 0) { g_veh_armed = 1; stmt; g_veh_armed = 0; } \
    CHECK(g_veh_code == (exc_code), msg " expected exc=0x%08lx got=0x%08lx", (unsigned long)(exc_code), (unsigned long)g_veh_code); \
} while (0)

/* ---- SIB-P6-1 / SIB-P6-2 / SIB-P6-3: misc.cpp, nonclient.cpp, menu.cpp ---- */
static HANDLE g_dde_ev;
static volatile LONG g_dde_seen;

static LRESULT CALLBACK sibp6_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x03E0 /* WM_DDE_INITIATE */) {
        InterlockedIncrement(&g_dde_seen);
        if (g_dde_ev) SetEvent(g_dde_ev);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_sta_dde_nc_menu(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(ole && u32 && gdi, "LoadLibrary ole32/user32/gdi32");
    if (!ole || !u32 || !gdi) return;

    typedef HRESULT (WINAPI *pCoInitEx)(void *, DWORD);
    typedef void    (WINAPI *pCoUninit)(void);
    typedef HRESULT (WINAPI *pCoWait)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *);
    pCoInitEx fnCoInit = (pCoInitEx)GetProcAddress(ole, "CoInitializeEx");
    pCoUninit fnCoUninit = (pCoUninit)GetProcAddress(ole, "CoUninitialize");
    pCoWait   fnCoWait = (pCoWait)GetProcAddress(ole, "CoWaitForMultipleHandles");
    CHECK(fnCoInit && fnCoUninit && fnCoWait, "ole32 exports");
    if (!fnCoInit || !fnCoUninit || !fnCoWait) return;

    HRESULT hr = fnCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    CHECK(SUCCEEDED(hr), "CoInitializeEx STA hr=0x%08lx", (unsigned long)hr);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = sibp6_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibP6P1Class";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW");

    HWND parent = CreateWindowExW(0, L"SibP6P1Class", L"SibP6P1",
        WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    if (parent) {
        /* SIB-P6-1: CoWaitForMultipleHandles pumps posted WM_DDE_INITIATE via DispatchMessageW */
        g_dde_seen = 0;
        g_dde_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(g_dde_ev != NULL, "CreateEventW");
        if (g_dde_ev) {
            CHECK(PostMessageW(parent, 0x03E0 /* WM_DDE_INITIATE */, 0, 0) != FALSE, "PostMessageW WM_DDE_INITIATE");
            DWORD idx = 99;
            hr = fnCoWait(0, 1000, 1, &g_dde_ev, &idx);
            CHECK(hr == S_OK && idx == 0 && g_dde_seen == 1,
                  "SIB-P6-1 CoWaitForMultipleHandles STA DDE pump hr=0x%08lx idx=%lu seen=%ld",
                  (unsigned long)hr, (unsigned long)idx, (long)g_dde_seen);
            CloseHandle(g_dde_ev);
            g_dde_ev = NULL;
        }

        /* SIB-P6-2: nonclient WM_NCPAINT with clip region + scrollbars */
        HWND child = CreateWindowExW(0, L"SibP6P1Class", L"Child",
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_HSCROLL | WS_VSCROLL,
            5, 5, 120, 80, parent, NULL, wc.hInstance, NULL);
        CHECK(child != NULL, "CreateWindowExW child");
        if (child) {
            HRGN rgn = CreateRectRgn(0, 0, 120, 80);
            CHECK(rgn != NULL, "CreateRectRgn");
            if (rgn) {
                RUN_SAFE(DefWindowProcW(child, WM_NCPAINT, (WPARAM)rgn, 0), "SIB-P6-2 WM_NCPAINT");
                DeleteObject(rgn);
            }
            DestroyWindow(child);
        }

        /* SIB-P6-3: menu TrackPopupMenuEx -> bounds_of -> MonitorFromRect + GetMonitorInfoW */
        HMENU hm = CreatePopupMenu();
        CHECK(hm != NULL, "CreatePopupMenu");
        if (hm) {
            AppendMenuW(hm, MF_STRING, 1, L"Item1");
            PostMessageW(parent, WM_CANCELMODE, 0, 0);
            RUN_SAFE(TrackPopupMenuEx(hm, TPM_LEFTALIGN | TPM_TOPALIGN, 20, 20, parent, NULL), "SIB-P6-3 TrackPopupMenuEx");
            DestroyMenu(hm);
        }

        DestroyWindow(parent);
    }
    UnregisterClassW(L"SibP6P1Class", wc.hInstance);
    fnCoUninit();
}

/* ---- SIB-P6-4: shell32_ui.cpp & xps.cpp ---- */
static void test_printers_xps(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibrary shell32");
    if (sh) {
        typedef BOOL (WINAPI *pSHInvokePrinterCommandW)(HWND, UINT, LPCWSTR, LPCWSTR, BOOL);
        pSHInvokePrinterCommandW fnInv = (pSHInvokePrinterCommandW)GetProcAddress(sh, "SHInvokePrinterCommandW");
        CHECK(fnInv != NULL, "SHInvokePrinterCommandW export");
        if (fnInv) {
            SetLastError(0);
            BOOL ok = fnInv(NULL, 0 /* PRINTACTION_OPEN */, L"Microsoft Print to PDF", NULL, FALSE);
            DWORD gle = GetLastError();
            /* OpenPrinterW must succeed (GuestScratch HANDLE) so action 0 reaches ERROR_NOT_SUPPORTED (50), not ERROR_INVALID_PARAMETER (87). */
            CHECK(!ok && gle == ERROR_NOT_SUPPORTED,
                  "SIB-P6-4 SHInvokePrinterCommandW open printer ok=%d gle=%lu (expected 50)", (int)ok, (unsigned long)gle);
        }
    }

    HMODULE xps = LoadLibraryA("xpsprint.dll");
    CHECK(xps != NULL, "LoadLibrary xpsprint");
    if (xps) {
        typedef HRESULT (WINAPI *pStartXpsPrintJob)(LPCWSTR, LPCWSTR, LPCWSTR, HANDLE, HANDLE, const BYTE *, UINT32, void **, void **, void **);
        pStartXpsPrintJob fnStart = (pStartXpsPrintJob)GetProcAddress(xps, "StartXpsPrintJob");
        CHECK(fnStart != NULL, "StartXpsPrintJob export");
        if (fnStart) {
            void *job = NULL, *doc = NULL, *ticket = NULL;
            HRESULT hr = fnStart(L"Microsoft Print to PDF", L"SibP6Job", NULL, NULL, NULL, NULL, 0, &job, &doc, &ticket);
            /* Before fix on non-LAA i386, OpenPrinterW/StartDocPrinterW fail with ERROR_INVALID_PARAMETER -> 0x80070057. */
            CHECK(hr != E_INVALIDARG && hr != (HRESULT)0x80070057u,
                  "SIB-P6-4 StartXpsPrintJob must not fail with E_INVALIDARG from clamped probe (hr=0x%08lx)", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                /* Release COM objects if job succeeded */
                typedef ULONG (WINAPI *pRel)(void *);
                if (job) ((pRel)(*(void ***)job)[2])(job);
                if (doc) ((pRel)(*(void ***)doc)[2])(doc);
                if (ticket) ((pRel)(*(void ***)ticket)[2])(ticket);
            }
        }
    }
}

/* ---- SIB-P6-8 / SIB-P6-9 / SIB-P6-10: under-probed guest strings ---- */
static void test_unterminated_strings(const WCHAR *unterm)
{
    /* SIB-P6-8: CreateFileMappingW */
    HANDLE hm = NULL;
    SetLastError(0);
    RUN_SAFE(hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, unterm),
             "SIB-P6-8 CreateFileMappingW unterminated");
    CHECK(hm == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-P6-8 CreateFileMappingW rejects unterminated name hm=%p gle=%lu", hm, (unsigned long)GetLastError());
    HANDLE hok = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"Local\\sibp6_p1_map_ok");
    CHECK(hok != NULL, "SIB-P6-8 CreateFileMappingW valid name");
    if (hok) CloseHandle(hok);

    /* SIB-P6-9: FindFirstStreamW */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef HANDLE (WINAPI *pFindFirstStreamW)(LPCWSTR, int, void *, DWORD);
    pFindFirstStreamW fnFfs = k32 ? (pFindFirstStreamW)GetProcAddress(k32, "FindFirstStreamW") : NULL;
    CHECK(fnFfs != NULL, "FindFirstStreamW export");
    if (fnFfs) {
        struct { LONGLONG sz; WCHAR name[296]; } fsd;
        memset(&fsd, 0, sizeof(fsd));
        HANDLE hf = INVALID_HANDLE_VALUE;
        SetLastError(0);
        RUN_SAFE(hf = fnFfs(unterm, 0, &fsd, 0), "SIB-P6-9 FindFirstStreamW unterminated");
        CHECK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
              "SIB-P6-9 FindFirstStreamW rejects unterminated path hf=%p gle=%lu", hf, (unsigned long)GetLastError());

        /* Positive check on temp file */
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"sp6", 0, tfile)) {
            hf = fnFfs(tfile, 0, &fsd, 0);
            CHECK(hf != INVALID_HANDLE_VALUE && wcscmp(fsd.name, L"::$DATA") == 0,
                  "SIB-P6-9 FindFirstStreamW valid file");
            if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
            DeleteFileW(tfile);
        }
    }

    /* SIB-P6-10: SHELL32_GetSqmableFileName */
    HMODULE sh = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *pGetSqm)(const WCHAR *, WCHAR *, UINT);
    pGetSqm fnSqm = sh ? (pGetSqm)GetProcAddress(sh, "SHELL32_GetSqmableFileName") : NULL;
    CHECK(fnSqm != NULL, "SHELL32_GetSqmableFileName export");
    if (fnSqm) {
        WCHAR out[64];
        memset(out, 0, sizeof(out));
        HRESULT hr = S_OK;
        RUN_SAFE(hr = fnSqm(unterm, out, 64), "SIB-P6-10 SHELL32_GetSqmableFileName unterminated");
        CHECK(hr == E_INVALIDARG, "SIB-P6-10 SHELL32_GetSqmableFileName rejects unterminated hr=0x%08lx", (unsigned long)hr);

        hr = fnSqm(L"C:\\Windows\\System32\\notepad.exe", out, 64);
        CHECK(hr == S_OK && wcscmp(out, L"notepad.exe") == 0,
              "SIB-P6-10 SHELL32_GetSqmableFileName valid hr=0x%08lx", (unsigned long)hr);
    }
}

/* ---- SIB-P6-17: advapi32_lsa_efs_safer.cpp ---- */
static void test_lsa_packers(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32");
    if (!adv) return;

    typedef LONG (WINAPI *pLsaFreeMemory)(void *);
    typedef LONG (WINAPI *pLsaQueryAppliedCAPIDs)(void *, void ***, ULONG *);
    typedef LONG (WINAPI *pLsaQueryCAPs)(void **, ULONG, void **, ULONG *);
    typedef LONG (WINAPI *pLsaSetLocalSystemAccess)(void *, ULONG);
    typedef LONG (WINAPI *pLsaQueryLocalSystemAccessAll)(ULONG *, void **);

    pLsaFreeMemory fnFree = (pLsaFreeMemory)GetProcAddress(adv, "LsaFreeMemory");
    pLsaQueryAppliedCAPIDs fnQIds = (pLsaQueryAppliedCAPIDs)GetProcAddress(adv, "LsaGetAppliedCAPIDs");
    pLsaQueryCAPs fnQCaps = (pLsaQueryCAPs)GetProcAddress(adv, "LsaQueryCAPs");
    pLsaSetLocalSystemAccess fnSetLsa = (pLsaSetLocalSystemAccess)GetProcAddress(adv, "LsaSetLocalSystemAccess");
    pLsaQueryLocalSystemAccessAll fnQAll = (pLsaQueryLocalSystemAccessAll)GetProcAddress(adv, "LsaQueryLocalSystemAccessAll");
    CHECK(fnFree && fnQIds && fnQCaps && fnSetLsa && fnQAll, "advapi32 LSA exports");
    if (!fnFree || !fnQIds || !fnQCaps || !fnSetLsa || !fnQAll) return;

    void **ids = NULL; ULONG id_cnt = 0;
    LONG st = fnQIds(NULL, &ids, &id_cnt);
    CHECK(st == 0, "SIB-P6-17 LsaQueryAppliedCAPIDs st=0x%08lx", (unsigned long)st);
    if (ids) fnFree(ids);

    void *caps = NULL; ULONG cap_cnt = 0;
    st = fnQCaps(NULL, 0, &caps, &cap_cnt);
    CHECK(st == 0, "SIB-P6-17 LsaQueryCAPs st=0x%08lx", (unsigned long)st);
    if (caps) fnFree(caps);

    /* Minimal valid SID S-1-5-32-544 (16 bytes) */
    BYTE sid[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 };
    st = fnSetLsa(sid, 0x10u);
    CHECK(st == 0, "SIB-P6-17 LsaSetLocalSystemAccess st=0x%08lx", (unsigned long)st);
    ULONG cnt = 0; void *entries = NULL;
    st = fnQAll(&cnt, &entries);
    CHECK(st == 0 && cnt >= 1 && entries != NULL, "SIB-P6-17 LsaQueryLocalSystemAccessAll st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
    if (entries) fnFree(entries);
}

/* ---- SIB-P6-20: gdi_font_emf_ext.cpp GdiPlayEMF ---- */
static volatile LONG g_emf_cb_hits;
static BOOL WINAPI emf_play_ok_cb(HDC hdc, INT page, HANDLE hq)
{
    (void)hdc; (void)page; (void)hq;
    InterlockedIncrement(&g_emf_cb_hits);
    return TRUE;
}
static BOOL WINAPI emf_play_raise_cb(HDC hdc, INT page, HANDLE hq)
{
    (void)hdc; (void)page; (void)hq;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}

static void test_gdi_play_emf(void *rw_page, void *gd_page)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    typedef BOOL (WINAPI *pGdiPlayEMF)(LPWSTR, void *, LPWSTR, void *, HANDLE);
    pGdiPlayEMF fnPlay = gdi ? (pGdiPlayEMF)GetProcAddress(gdi, "GdiPlayEMF") : NULL;
    CHECK(fnPlay != NULL, "GdiPlayEMF export");
    if (!fnPlay) return;

    BOOL ok = TRUE;
    SetLastError(0);
    RUN_SAFE(ok = fnPlay(L"Microsoft Print to PDF", NULL, L"Doc", rw_page, NULL), "SIB-P6-20 GdiPlayEMF rw_page");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "SIB-P6-20 GdiPlayEMF rejects RW cb ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

    ok = TRUE;
    SetLastError(0);
    RUN_SAFE(ok = fnPlay(L"Microsoft Print to PDF", NULL, L"Doc", gd_page, NULL), "SIB-P6-20 GdiPlayEMF gd_page");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "SIB-P6-20 GdiPlayEMF rejects GUARD cb ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

    RUN_EXPECT_EXC(fnPlay(L"Microsoft Print to PDF", NULL, L"Doc", (void *)emf_play_raise_cb, NULL),
                   0xE0001440u, "SIB-P6-20 GdiPlayEMF SEH unwind");

    g_emf_cb_hits = 0;
    ok = fnPlay(L"Microsoft Print to PDF", NULL, L"Doc", (void *)emf_play_ok_cb, NULL);
    CHECK(ok == TRUE && g_emf_cb_hits == 1, "SIB-P6-20 GdiPlayEMF valid cb after unwind");
}

/* ---- SIB-P6-23: loader_api.cpp EnumResource* ---- */
static volatile LONG g_lang_hits;
static BOOL CALLBACK enum_lang_w_ok(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR p)
{
    (void)m; (void)t; (void)n; (void)l; (void)p;
    InterlockedIncrement(&g_lang_hits);
    return TRUE;
}
static BOOL CALLBACK enum_lang_a_ok(HMODULE m, LPCSTR t, LPCSTR n, WORD l, LONG_PTR p)
{
    (void)m; (void)t; (void)n; (void)l; (void)p;
    InterlockedIncrement(&g_lang_hits);
    return TRUE;
}
static BOOL CALLBACK enum_lang_w_raise(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR p)
{
    (void)m; (void)t; (void)n; (void)l; (void)p;
    RaiseException(0xE0001441u, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK enum_lang_a_raise(HMODULE m, LPCSTR t, LPCSTR n, WORD l, LONG_PTR p)
{
    (void)m; (void)t; (void)n; (void)l; (void)p;
    RaiseException(0xE0001442u, 0, 0, NULL);
    return TRUE;
}

static void test_enum_resources(void *rw_page, void *gd_page)
{
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(sh && k32, "LoadLibrary shell32/kernel32");
    if (!sh || !k32) return;

    typedef BOOL (WINAPI *pEnumLangExW)(HMODULE, LPCWSTR, LPCWSTR, ENUMRESLANGPROCW, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *pEnumLangExA)(HMODULE, LPCSTR, LPCSTR, ENUMRESLANGPROCA, LONG_PTR, DWORD, LANGID);
    pEnumLangExW fnExW = (pEnumLangExW)GetProcAddress(k32, "EnumResourceLanguagesExW");
    pEnumLangExA fnExA = (pEnumLangExA)GetProcAddress(k32, "EnumResourceLanguagesExA");

    BOOL ok = TRUE;
    SetLastError(0);
    RUN_SAFE(ok = EnumResourceTypesW(sh, (ENUMRESTYPEPROCW)rw_page, 0), "SIB-P6-23 EnumResourceTypesW rw");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceTypesW rw gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    RUN_SAFE(ok = EnumResourceTypesA(sh, (ENUMRESTYPEPROCA)rw_page, 0), "SIB-P6-23 EnumResourceTypesA rw");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceTypesA rw gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    RUN_SAFE(ok = EnumResourceNamesW(sh, MAKEINTRESOURCEW(16), (ENUMRESNAMEPROCW)rw_page, 0), "SIB-P6-23 EnumResourceNamesW rw");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceNamesW rw gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    RUN_SAFE(ok = EnumResourceNamesA(sh, MAKEINTRESOURCEA(16), (ENUMRESNAMEPROCA)rw_page, 0), "SIB-P6-23 EnumResourceNamesA rw");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceNamesA rw gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    RUN_SAFE(ok = EnumResourceLanguagesW(sh, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), (ENUMRESLANGPROCW)rw_page, 0), "SIB-P6-23 EnumResourceLanguagesW rw");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceLanguagesW rw gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    RUN_SAFE(ok = EnumResourceLanguagesW(sh, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), (ENUMRESLANGPROCW)gd_page, 0), "SIB-P6-23 EnumResourceLanguagesW gd");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceLanguagesW gd gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    RUN_SAFE(ok = EnumResourceLanguagesA(sh, MAKEINTRESOURCEA(16), MAKEINTRESOURCEA(1), (ENUMRESLANGPROCA)rw_page, 0), "SIB-P6-23 EnumResourceLanguagesA rw");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceLanguagesA rw gle=%lu", (unsigned long)GetLastError());

    if (fnExW) {
        SetLastError(0);
        RUN_SAFE(ok = fnExW(sh, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), (ENUMRESLANGPROCW)rw_page, 0, 0, 0), "SIB-P6-23 EnumResourceLanguagesExW rw");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceLanguagesExW rw gle=%lu", (unsigned long)GetLastError());
    }
    if (fnExA) {
        SetLastError(0);
        RUN_SAFE(ok = fnExA(sh, MAKEINTRESOURCEA(16), MAKEINTRESOURCEA(1), (ENUMRESLANGPROCA)rw_page, 0, 0, 0), "SIB-P6-23 EnumResourceLanguagesExA rw");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SIB-P6-23 EnumResourceLanguagesExA rw gle=%lu", (unsigned long)GetLastError());
    }

    RUN_EXPECT_EXC(EnumResourceLanguagesW(sh, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w_raise, 0),
                   0xE0001441u, "SIB-P6-23 EnumResourceLanguagesW SEH unwind");
    RUN_EXPECT_EXC(EnumResourceLanguagesA(sh, "#16", "#1", enum_lang_a_raise, 0),
                   0xE0001442u, "SIB-P6-23 EnumResourceLanguagesA SEH unwind");

    g_lang_hits = 0;
    SetLastError(77);
    ok = EnumResourceLanguagesW(sh, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), enum_lang_w_ok, 0);
    CHECK(ok == TRUE && g_lang_hits >= 1 && GetLastError() == 0, "SIB-P6-23 EnumResourceLanguagesW valid");

    g_lang_hits = 0;
    ok = EnumResourceLanguagesA(sh, "#16", "#1", enum_lang_a_ok, 0);
    CHECK(ok == TRUE && g_lang_hits >= 1 && GetLastError() == 0, "SIB-P6-23 EnumResourceLanguagesA valid");
}

/* ---- SIB-P6-24: user32_misc.cpp EnumProps* ---- */
static void test_enum_props(void *rw_page, void *gd_page)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"PropTest", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW STATIC");
    if (!w) return;
    CHECK(SetPropW(w, L"sibp6_prop", (HANDLE)(ULONG_PTR)0x1234) != FALSE, "SetPropW");

    int r = 0;
    RUN_SAFE(r = EnumPropsW(w, (PROPENUMPROCW)rw_page), "SIB-P6-24 EnumPropsW rw");
    CHECK(r == -1, "SIB-P6-24 EnumPropsW rw ret=%d", r);
    RUN_SAFE(r = EnumPropsA(w, (PROPENUMPROCA)rw_page), "SIB-P6-24 EnumPropsA rw");
    CHECK(r == -1, "SIB-P6-24 EnumPropsA rw ret=%d", r);
    RUN_SAFE(r = EnumPropsExW(w, (PROPENUMPROCEXW)rw_page, 0), "SIB-P6-24 EnumPropsExW rw");
    CHECK(r == -1, "SIB-P6-24 EnumPropsExW rw ret=%d", r);
    RUN_SAFE(r = EnumPropsExA(w, (PROPENUMPROCEXA)rw_page, 0), "SIB-P6-24 EnumPropsExA rw");
    CHECK(r == -1, "SIB-P6-24 EnumPropsExA rw ret=%d", r);

    RUN_SAFE(r = EnumPropsExW(w, (PROPENUMPROCEXW)gd_page, 0), "SIB-P6-24 EnumPropsExW gd");
    CHECK(r == -1, "SIB-P6-24 EnumPropsExW gd ret=%d", r);

    RemovePropW(w, L"sibp6_prop");
    DestroyWindow(w);
}

/* ---- SIB-P6-25: RegisterWaitUntilOOBECompleted & EnumSystemGeoNames ---- */
static volatile LONG g_geo_hits;
static volatile LONG g_geo_bad_addr;

static BOOL CALLBACK geo_addr_cb(LPWSTR name, LPARAM lp)
{
    (void)lp;
    InterlockedIncrement(&g_geo_hits);
    if (!name || !name[0] || !name[1] || name[2] != 0)
        InterlockedIncrement(&g_geo_bad_addr);
#if !defined(_WIN64)
    if ((uintptr_t)name > 0x7FFEFFFFu)
        InterlockedIncrement(&g_geo_bad_addr);
#endif
    return FALSE;
}

static void test_oobe_and_geo(void *rw_page, void *gd_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = LoadLibraryA("kernelbase.dll");
    CHECK(k32 && kb, "kernel32/kernelbase handles");
    if (!k32 || !kb) return;

    typedef BOOL (WINAPI *pRegOOBE)(void (WINAPI *)(void *), void *, void **);
    pRegOOBE fnOOBE = (pRegOOBE)GetProcAddress(k32, "RegisterWaitUntilOOBECompleted");
    CHECK(fnOOBE != NULL, "RegisterWaitUntilOOBECompleted export");
    if (fnOOBE) {
        void *wh = NULL;
        BOOL ok = TRUE;
        SetLastError(0);
        RUN_SAFE(ok = fnOOBE((void (WINAPI *)(void *))rw_page, NULL, &wh), "SIB-P6-25 RegisterWaitUntilOOBECompleted rw");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SIB-P6-25 RegisterWaitUntilOOBECompleted rw ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
        ok = TRUE;
        SetLastError(0);
        RUN_SAFE(ok = fnOOBE((void (WINAPI *)(void *))gd_page, NULL, &wh), "SIB-P6-25 RegisterWaitUntilOOBECompleted gd");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SIB-P6-25 RegisterWaitUntilOOBECompleted gd ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
    }

    typedef BOOL (WINAPI *pEnumGeo)(DWORD, BOOL (WINAPI *)(LPWSTR, LPARAM), LPARAM);
    pEnumGeo fnGeo = (pEnumGeo)GetProcAddress(kb, "EnumSystemGeoNames");
    CHECK(fnGeo != NULL, "EnumSystemGeoNames export");
    if (fnGeo) {
        BOOL ok = TRUE;
        SetLastError(0);
        RUN_SAFE(ok = fnGeo(16 /* GEOCLASS_NATION */, (BOOL (WINAPI *)(LPWSTR, LPARAM))rw_page, 0), "SIB-P6-25 EnumSystemGeoNames rw");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SIB-P6-25 EnumSystemGeoNames rw ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
        ok = TRUE;
        SetLastError(0);
        RUN_SAFE(ok = fnGeo(16 /* GEOCLASS_NATION */, (BOOL (WINAPI *)(LPWSTR, LPARAM))gd_page, 0), "SIB-P6-25 EnumSystemGeoNames gd");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "SIB-P6-25 EnumSystemGeoNames gd ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

        g_geo_hits = 0;
        g_geo_bad_addr = 0;
        ok = fnGeo(16 /* GEOCLASS_NATION */, geo_addr_cb, 0);
        CHECK(ok == TRUE && g_geo_hits == 1 && g_geo_bad_addr == 0,
              "SIB-P6-25 EnumSystemGeoNames GuestScratch hits=%ld bad=%ld", (long)g_geo_hits, (long)g_geo_bad_addr);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, sibp6_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    /* Non-executable RW page */
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    /* Guarded executable page */
    void *gd_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    /* 2-page buffer: page 0 RW, page 1 NOACCESS -> unterminated WCHAR string right at page boundary */
    BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_page && gd_page && two_pages, "VirtualAlloc test pages");
    if (rw_page && gd_page && two_pages) {
        memset(rw_page, 0xC3, 4096);
        memset(gd_page, 0xC3, 4096);
        DWORD oldp = 0;
        CHECK(VirtualProtect(gd_page, 4096, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &oldp) != FALSE, "VirtualProtect PAGE_GUARD");
        CHECK(VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &oldp) != FALSE, "VirtualProtect PAGE_NOACCESS");
        WCHAR *unterm = (WCHAR *)(two_pages + 4096 - 16 * sizeof(WCHAR));
        unterm[0] = L'C'; unterm[1] = L':'; unterm[2] = L'\\';
        for (int i = 3; i < 16; i++) unterm[i] = L'A';

        test_sta_dde_nc_menu();
        test_printers_xps();
        test_unterminated_strings(unterm);
        test_lsa_packers();
        test_gdi_play_emf(rw_page, gd_page);
        test_enum_resources(rw_page, gd_page);
        test_enum_props(rw_page, gd_page);
        test_oobe_and_geo(rw_page, gd_page);

        VirtualFree(rw_page, 0, MEM_RELEASE);
        VirtualFree(gd_page, 0, MEM_RELEASE);
        VirtualFree(two_pages, 0, MEM_RELEASE);
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        fprintf(stderr, "TEST_H14_SIBP6_P1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_SIBP6_P1_1440 OK\n");
    return 0;
}
