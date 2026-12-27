/*
 * Wave 859b regression test:
 *  1. i386 stdcall ESP stack-pop balance for all fixed x86 ABI exports
 *     (apphelp, mpr, gdi32, user32, plus 3-arg win32u!NtUserSetMenu).
 *  2. Fast non-crashing / non-hanging execution of all fixed CRASH/TIMEOUT
 *     exports across gdi32, user32, and win32u (both x64 and i386).
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static jmp_buf g_eto_jb;
static volatile DWORD g_eto_exc = 0;
static volatile int g_eto_armed = 0;
static LONG CALLBACK eto_veh(EXCEPTION_POINTERS *ep)
{
    if (g_eto_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_eto_exc = ep->ExceptionRecord->ExceptionCode;
        g_eto_armed = 0;
        longjmp(g_eto_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [wave_859b:%d]: %s (gle=0x%lx)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#if defined(__i386__)
/* Call a stdcall function pushing `nargs` DWORD arguments (a0..a3), returning
 * the exact number of bytes popped off ESP by the callee. */
static int measure_stdcall_pop(void *fn, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3)
{
    uint32_t args[4] = { a0, a1, a2, a3 };
    int popped = 0;
    __asm__ __volatile__ (
        "movl %%esp, %%esi\n\t"
        "pushl 12(%2)\n\t"
        "pushl 8(%2)\n\t"
        "pushl 4(%2)\n\t"
        "pushl 0(%2)\n\t"
        "movl %%esp, %%edi\n\t"
        "call *%1\n\t"
        "movl %%esp, %%ecx\n\t"
        "subl %%edi, %%ecx\n\t"
        "movl %%esi, %%esp\n\t"
        "movl %%ecx, %0\n\t"
        : "=m"(popped)
        : "r"(fn), "r"(args)
        : "eax", "ecx", "edx", "esi", "edi", "memory", "cc"
    );
    return popped;
}
#endif

static void test_x86_abi_balance(void)
{
    HMODULE hApphelp = LoadLibraryA("apphelp.dll");
    HMODULE hMpr     = LoadLibraryA("mpr.dll");
    HMODULE hGdi32   = GetModuleHandleA("gdi32.dll");
    HMODULE hUser32  = GetModuleHandleA("user32.dll");
    HMODULE hWin32u  = LoadLibraryA("win32u.dll");

    CHECK(hApphelp && hMpr && hGdi32 && hUser32 && hWin32u, "load 5 DLLs");
    if (!hApphelp || !hMpr || !hGdi32 || !hUser32 || !hWin32u) return;

    void *pCheckMsi  = (void *)GetProcAddress(hApphelp, "ApphelpCheckMsiPackage");
    void *pErrTxtA   = (void *)GetProcAddress(hMpr, "MultinetGetErrorTextA");
    void *pErrTxtW   = (void *)GetProcAddress(hMpr, "MultinetGetErrorTextW");
    void *pGdiInit   = (void *)GetProcAddress(hGdi32, "GdiDllInitialize");
    void *pGdiSetPf  = (void *)GetProcAddress(hGdi32, "GdiSetPixelFormat");
    void *pCompat    = (void *)GetProcAddress(hUser32, "GetAppCompatFlags");
    void *pRegHook   = (void *)GetProcAddress(hUser32, "RegisterUserApiHook");
    void *pScrollCh  = (void *)GetProcAddress(hUser32, "ScrollChildren");
    void *pSetWsta   = (void *)GetProcAddress(hUser32, "SetWindowStationUser");
    void *pNtSetMenu = (void *)GetProcAddress(hWin32u, "NtUserSetMenu");

    CHECK(pCheckMsi && pErrTxtA && pErrTxtW && pGdiInit && pGdiSetPf &&
          pCompat && pRegHook && pScrollCh && pSetWsta && pNtSetMenu, "resolve all 10 exports");
    if (!pCheckMsi || !pErrTxtA || !pErrTxtW || !pGdiInit || !pGdiSetPf ||
        !pCompat || !pRegHook || !pScrollCh || !pSetWsta || !pNtSetMenu) return;

#if defined(__i386__)
    char abuf[16] = {0};
    WCHAR wbuf[16] = {0};
    DWORD bsz = 16;
    DWORD hook_stub = 4;

    CHECK(measure_stdcall_pop(pCheckMsi, 0, (uint32_t)(uintptr_t)L"C:\\a.msi", 0, 0) == 16,
          "ApphelpCheckMsiPackage pops 16 bytes");
    bsz = 16;
    CHECK(measure_stdcall_pop(pErrTxtA, (uint32_t)(uintptr_t)abuf, (uint32_t)(uintptr_t)&bsz, 0, 0) == 16,
          "MultinetGetErrorTextA pops 16 bytes");
    bsz = 16;
    CHECK(measure_stdcall_pop(pErrTxtW, (uint32_t)(uintptr_t)wbuf, (uint32_t)(uintptr_t)&bsz, 0, 0) == 16,
          "MultinetGetErrorTextW pops 16 bytes");
    CHECK(measure_stdcall_pop(pGdiInit, (uint32_t)(uintptr_t)hGdi32, DLL_THREAD_ATTACH, 0, 0) == 8,
          "GdiDllInitialize pops 8 bytes");
    CHECK(measure_stdcall_pop(pGdiSetPf, 0, 1, 0, 0) == 8,
          "GdiSetPixelFormat pops 8 bytes");
    CHECK(measure_stdcall_pop(pCompat, 0, 0, 0, 0) == 8,
          "GetAppCompatFlags pops 8 bytes");
    CHECK(measure_stdcall_pop(pRegHook, (uint32_t)(uintptr_t)&hook_stub, 0, 0, 0) == 4,
          "RegisterUserApiHook pops 4 bytes");
    CHECK(measure_stdcall_pop(pScrollCh, 0, WM_VSCROLL, 0, 0) == 12,
          "ScrollChildren pops 12 bytes");
    CHECK(measure_stdcall_pop(pSetWsta, 0, 0, 0, 0) == 16,
          "SetWindowStationUser pops 16 bytes");
    CHECK(measure_stdcall_pop(pNtSetMenu, 0, 0, FALSE, 0) == 12,
          "NtUserSetMenu pops 12 bytes");
#else
    typedef BOOL  (WINAPI *fn_check_msi)(void *, LPCWSTR, DWORD, BOOL);
    typedef DWORD (WINAPI *fn_err_a)(LPSTR, LPDWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_err_w)(LPWSTR, LPDWORD, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_gdi_init)(HANDLE, DWORD);
    typedef BOOL  (WINAPI *fn_gdi_spf)(HDC, int);
    typedef DWORD (WINAPI *fn_compat)(HANDLE, DWORD);
    typedef BOOL  (WINAPI *fn_reg_hook)(const void *);
    typedef void  (WINAPI *fn_scroll_ch)(HWND, UINT, WPARAM);
    typedef BOOL  (WINAPI *fn_set_wsta)(HANDLE, void *, void *, DWORD);
    typedef BOOL  (WINAPI *fn_nt_set_menu)(HWND, HMENU, BOOL);

    char abuf[16] = {0};
    WCHAR wbuf[16] = {0};
    DWORD bsz = 16;
    DWORD hook_stub = 4;

    CHECK(((fn_check_msi)pCheckMsi)(NULL, L"C:\\a.msi", 0, FALSE) == TRUE, "ApphelpCheckMsiPackage x64");
    CHECK(((fn_err_a)pErrTxtA)(abuf, &bsz, 0, 0) == 0, "MultinetGetErrorTextA x64");
    bsz = 16;
    CHECK(((fn_err_w)pErrTxtW)(wbuf, &bsz, 0, 0) == 0, "MultinetGetErrorTextW x64");
    CHECK(((fn_gdi_init)pGdiInit)(hGdi32, DLL_THREAD_ATTACH) == TRUE, "GdiDllInitialize x64");
    CHECK(((fn_gdi_spf)pGdiSetPf)(NULL, 1) == FALSE, "GdiSetPixelFormat x64");
    CHECK(((fn_compat)pCompat)(NULL, 0) == 0, "GetAppCompatFlags x64");
    CHECK(((fn_reg_hook)pRegHook)(&hook_stub) == TRUE, "RegisterUserApiHook x64");
    ((fn_scroll_ch)pScrollCh)(NULL, WM_VSCROLL, 0);
    CHECK(((fn_set_wsta)pSetWsta)(NULL, NULL, NULL, 0) == FALSE, "SetWindowStationUser x64");
    CHECK(((fn_nt_set_menu)pNtSetMenu)(NULL, NULL, FALSE) == FALSE, "NtUserSetMenu x64");
#endif
}

static void test_gdi_safety(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");

    char small_a[16] = "hello";
    WCHAR small_w[16] = L"hello";
    SIZE sz = { 0, 0 };
    WORD gi[8] = { 0 };
    GCP_RESULTSA gcpa;
    GCP_RESULTSW gcpw;
    memset(&gcpa, 0, sizeof(gcpa));
    memset(&gcpw, 0, sizeof(gcpw));
    gcpa.lStructSize = sizeof(gcpa);
    gcpw.lStructSize = sizeof(gcpw);

    /* Huge count (0x7FFFFFFF) must fail fast without std::bad_alloc crash or multi-GB timeout */
    CHECK(!GetTextExtentPoint32A(dc, small_a, 0x7FFFFFFF, &sz), "GetTextExtentPoint32A huge n");
    CHECK(!GetTextExtentPointA(dc, small_a, 0x7FFFFFFF, &sz), "GetTextExtentPointA huge n");
    CHECK(!GetTextExtentExPointA(dc, small_a, 0x7FFFFFFF, 100, NULL, NULL, &sz), "GetTextExtentExPointA huge n");
    CHECK(GetGlyphIndicesA(dc, small_a, 0x7FFFFFFF, gi, 0) == GDI_ERROR, "GetGlyphIndicesA huge n");
    /* Win11 26100 (own-tests/classified.tsv:21927-21928, sweep112:1131-1132):
     * ExtTextOutA/TextOutA with n=0x7FFFFFFF on small_a raises C0000005 on x64 and returns FALSE on x86 */
    {
        PVOID veh = AddVectoredExceptionHandler(1, eto_veh);
        BOOL ok = TRUE;
        g_eto_exc = 0;
        if (setjmp(g_eto_jb) == 0) {
            g_eto_armed = 1;
            ok = ExtTextOutA(dc, 0, 0, 0, NULL, small_a, 0x7FFFFFFFu, NULL);
            g_eto_armed = 0;
        }
        CHECK(!ok || g_eto_exc == EXCEPTION_ACCESS_VIOLATION, "ExtTextOutA huge n");
        ok = TRUE;
        g_eto_exc = 0;
        if (setjmp(g_eto_jb) == 0) {
            g_eto_armed = 1;
            ok = TextOutA(dc, 0, 0, small_a, 0x7FFFFFFF);
            g_eto_armed = 0;
        }
        CHECK(!ok || g_eto_exc == EXCEPTION_ACCESS_VIOLATION, "TextOutA huge n");
        if (veh) RemoveVectoredExceptionHandler(veh);
    }
    CHECK(GetCharacterPlacementA(dc, small_a, 0x7FFFFFFF, 0, &gcpa, 0) == 0, "GetCharacterPlacementA huge n");
    CHECK(GetCharacterPlacementW(dc, small_w, 0x7FFFFFFF, 0, &gcpw, 0) == 0, "GetCharacterPlacementW huge n");

    /* Invalid DC GLE preservation on ExtTextOutA / GetCharacterPlacement */
    SetLastError(0);
    CHECK(!ExtTextOutA((HDC)(ULONG_PTR)0xDEAD, 0, 0, 0, NULL, small_a, 0x7FFFFFFFu, NULL) &&
          GetLastError() == ERROR_INVALID_HANDLE, "ExtTextOutA invalid DC GLE");
    SetLastError(0);
    CHECK(GetCharacterPlacementA(NULL, NULL, 0, 0, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCharacterPlacementA NULL DC GLE");

    /* AddFontMemResourceEx huge size must not crash or deadlock gdi_lock */
    DWORD fcnt = 0;
    CHECK(AddFontMemResourceEx(small_a, 0x7FFFFFFFu, NULL, &fcnt) == NULL, "AddFontMemResourceEx 0x7FFFFFFF");
    CHECK(AddFontMemResourceEx(small_a, 0xFFFFFFFFu, NULL, &fcnt) == NULL, "AddFontMemResourceEx 0xFFFFFFFF");

    /* GetCharWidth*W / GetCharABCWidths*W huge/wrap ranges must fail fast with ERROR_INVALID_PARAMETER */
    int cw[4] = { 0 };
    float cwf[4] = { 0 };
    ABC abc[4];
    ABCFLOAT abcf[4];
    memset(abc, 0, sizeof(abc));
    memset(abcf, 0, sizeof(abcf));
    SetLastError(0);
    CHECK(!GetCharWidth32W(dc, 0, 0x7FFFFFFFu, cw) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharWidth32W 0x7FFFFFFF");
    SetLastError(0);
    CHECK(!GetCharWidth32W(dc, 0, 0xFFFFFFFFu, cw) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharWidth32W 0xFFFFFFFF");
    SetLastError(0);
    CHECK(!GetCharWidthFloatW(dc, 0, 0x7FFFFFFFu, cwf) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharWidthFloatW 0x7FFFFFFF");
    SetLastError(0);
    CHECK(!GetCharWidthFloatW(dc, 0, 0xFFFFFFFFu, cwf) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharWidthFloatW 0xFFFFFFFF");
    /* Win11 26100 (S125-OPEN-26): GetCharABCWidthsW with last > 0xFFFF returns FALSE and preserves LastError */
    SetLastError(0x12345678u);
    CHECK(!GetCharABCWidthsW(dc, 0, 0x7FFFFFFFu, abc) && GetLastError() == 0x12345678u, "GetCharABCWidthsW 0x7FFFFFFF");
    SetLastError(0x12345678u);
    CHECK(!GetCharABCWidthsW(dc, 0, 0xFFFFFFFFu, abc) && GetLastError() == 0x12345678u, "GetCharABCWidthsW 0xFFFFFFFF");
    SetLastError(0);
    CHECK(!GetCharABCWidthsFloatW(dc, 0, 0x7FFFFFFFu, abcf) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharABCWidthsFloatW 0x7FFFFFFF");
    SetLastError(0);
    CHECK(!GetCharABCWidthsFloatW(dc, 0, 0xFFFFFFFFu, abcf) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharABCWidthsFloatW 0xFFFFFFFF");

    /* CreateDC / CreateIC with drive path must fail fast without CUPS timeout */
    DWORD t0 = GetTickCount();
    SetLastError(0);
    CHECK(CreateDCA("Z:\\__tt_no_such_path__", "Z:\\__tt_no_such_path__", NULL, NULL) == NULL &&
          GetLastError() == ERROR_INVALID_PRINTER_NAME, "CreateDCA drive path fails fast");
    CHECK(CreateDCW(L"Z:\\__tt_no_such_path__", L"Z:\\__tt_no_such_path__", NULL, NULL) == NULL &&
          GetLastError() == ERROR_INVALID_PRINTER_NAME, "CreateDCW drive path fails fast");
    CHECK(CreateICA("Z:\\__tt_no_such_path__", "Z:\\__tt_no_such_path__", NULL, NULL) == NULL &&
          GetLastError() == ERROR_INVALID_PRINTER_NAME, "CreateICA drive path fails fast");
    CHECK(GetTickCount() - t0 < 500u, "CreateDC/IC drive path rejected in <500ms");

    if (dc) DeleteDC(dc);
}

static void test_user32_win32u_safety(void)
{
    HMODULE hWin32u = LoadLibraryA("win32u.dll");
    CHECK(hWin32u != NULL, "load win32u");

    /* Unmapped guard page for lock-fault regression checks */
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "reserve NOACCESS page");

    /* 1. Huge-count allocation guards (user32 + win32u) */
    CHECK(BeginDeferWindowPos(0x7FFFFFFF) == NULL, "BeginDeferWindowPos huge n");
    ACCEL acc = { FVIRTKEY, 'A', 1 };
    SetLastError(0);
    CHECK(CreateAcceleratorTableA(&acc, 0x7FFFFFFF) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateAcceleratorTableA huge n");
    SetLastError(0);
    CHECK(CreateAcceleratorTableW(&acc, 0x7FFFFFFF) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateAcceleratorTableW huge n");
    UINT fmt = CF_TEXT;
    CHECK(GetPriorityClipboardFormat(&fmt, 0x7FFFFFFF) == 0, "GetPriorityClipboardFormat huge n");

    if (hWin32u) {
        typedef HANDLE (WINAPI *fn_nt_bdwp)(int);
        typedef HANDLE (WINAPI *fn_nt_cat)(const ACCEL *, int);
        typedef int    (WINAPI *fn_nt_gpcf)(UINT *, int);
        typedef UINT   (WINAPI *fn_nt_gkll)(int, HKL *);

        fn_nt_bdwp pNtBdwp = (fn_nt_bdwp)(void *)GetProcAddress(hWin32u, "NtUserBeginDeferWindowPos");
        fn_nt_cat  pNtCat  = (fn_nt_cat)(void *)GetProcAddress(hWin32u, "NtUserCreateAcceleratorTable");
        fn_nt_gpcf pNtGpcf = (fn_nt_gpcf)(void *)GetProcAddress(hWin32u, "NtUserGetPriorityClipboardFormat");
        fn_nt_gkll pNtGkll = (fn_nt_gkll)(void *)GetProcAddress(hWin32u, "NtUserGetKeyboardLayoutList");

        if (pNtBdwp) CHECK(pNtBdwp(0x7FFFFFFF) == NULL, "NtUserBeginDeferWindowPos huge n");
        if (pNtCat)  CHECK(pNtCat(&acc, 0x7FFFFFFF) == NULL, "NtUserCreateAcceleratorTable huge n");
        if (pNtGpcf) CHECK(pNtGpcf(&fmt, 0x7FFFFFFF) == 0, "NtUserGetPriorityClipboardFormat huge n");
        if (pNtGkll && bad) {
            SetLastError(0);
            CHECK(pNtGkll(4, (HKL *)bad) == 0 && GetLastError() == ERROR_NOACCESS,
                  "NtUserGetKeyboardLayoutList unmapped ptr");
        }
    }

    /* 2. KbdLock safety: unmapped pointers must return ERROR_NOACCESS without deadlocking KbdLock */
    if (bad) {
        SetLastError(0);
        CHECK(!GetKeyboardLayoutNameW((LPWSTR)bad) && GetLastError() == ERROR_NOACCESS,
              "GetKeyboardLayoutNameW unmapped ptr");
        SetLastError(0);
        CHECK(!GetKeyboardLayoutNameW((LPWSTR)(ULONG_PTR)0xDEAD) && GetLastError() == ERROR_NOACCESS,
              "GetKeyboardLayoutNameW bad ptr");
        SetLastError(0);
        CHECK(GetKeyboardLayoutList(4, (HKL *)bad) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetKeyboardLayoutList unmapped ptr");

        BYTE kst[256];
        memset(kst, 0, sizeof(kst));
        WORD ascii_out = 0;
        WCHAR uni_out[4] = { 0 };

        SetLastError(0);
        CHECK(ToAscii('A', 0, (const BYTE *)bad, &ascii_out, 0) == 0 && GetLastError() == ERROR_NOACCESS,
              "ToAscii unmapped state");
        SetLastError(0);
        CHECK(ToAscii('A', 0, kst, (WORD *)bad, 0) == 0 && GetLastError() == ERROR_NOACCESS,
              "ToAscii unmapped out");
        SetLastError(0);
        CHECK(ToUnicode('A', 0, (const BYTE *)bad, uni_out, 4, 0) == 0 && GetLastError() == ERROR_NOACCESS,
              "ToUnicode unmapped state");
        SetLastError(0);
        CHECK(ToUnicode('A', 0, kst, (LPWSTR)bad, 4, 0) == 0 && GetLastError() == ERROR_NOACCESS,
              "ToUnicode unmapped buf");

        /* Verify KbdLock is NOT stuck and valid ToAscii + TranslateMessage work (incl. i386 non-LAA) */
        WCHAR kname[16] = { 0 };
        HKL hkls[4] = { 0 };
        CHECK(GetKeyboardLayoutNameW(kname) == TRUE && kname[0] != 0, "GetKeyboardLayoutNameW works after unmapped");
        CHECK(GetKeyboardLayoutList(4, hkls) >= 1 && hkls[0] != NULL, "GetKeyboardLayoutList works after unmapped");
        CHECK(ToUnicode('A', 0, kst, uni_out, 4, 0) == 1 && uni_out[0] == L'a', "ToUnicode('A') -> 'a'");
        ascii_out = 0;
        CHECK(ToAscii('A', 0, kst, &ascii_out, 0) == 1 && (ascii_out & 0xFF) == 'a', "ToAscii('A') -> 'a'");

        /* Synthetic TranslateMessage WM_KEYDOWN 'A' -> WM_CHAR 'a' */
        MSG kd, chmsg;
        memset(&kd, 0, sizeof(kd));
        memset(&chmsg, 0, sizeof(chmsg));
        kd.hwnd = NULL;
        kd.message = WM_KEYDOWN;
        kd.wParam = 'A';
        kd.lParam = 1;
        CHECK(TranslateMessage(&kd) == TRUE, "TranslateMessage synthetic WM_KEYDOWN");
        CHECK(PeekMessageW(&chmsg, (HWND)(LONG_PTR)-1, WM_CHAR, WM_CHAR, PM_REMOVE) == TRUE && chmsg.wParam == L'a',
              "TranslateMessage posted WM_CHAR 'a'");

        /* CreateAcceleratorTableA unmapped ptr -> ERROR_NOACCESS */
        SetLastError(0);
        CHECK(CreateAcceleratorTableA((LPACCEL)bad, 4) == NULL && GetLastError() == ERROR_NOACCESS,
              "CreateAcceleratorTableA unmapped ptr");

        /* GetPriorityClipboardFormat non-empty clipboard: huge n & unmapped list */
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 4);
            if (hg) {
                char *p = (char *)GlobalLock(hg);
                if (p) { memcpy(p, "ok", 3); GlobalUnlock(hg); }
                SetClipboardData(CF_TEXT, hg);
            }
            CloseClipboard();
            SetLastError(0);
            CHECK(GetPriorityClipboardFormat(&fmt, 0x7FFFFFFF) == -1 && GetLastError() == ERROR_NOACCESS,
                  "GetPriorityClipboardFormat non-empty short stack buf");
            SetLastError(0);
            CHECK(GetPriorityClipboardFormat(&fmt, -1) == -1 && GetLastError() == 0,
                  "GetPriorityClipboardFormat non-empty negative n");
            SetLastError(0);
            CHECK(GetPriorityClipboardFormat((UINT *)bad, 4) == -1 && GetLastError() == ERROR_NOACCESS,
                  "GetPriorityClipboardFormat non-empty unmapped ptr");
            CHECK(GetPriorityClipboardFormat(&fmt, 1) == CF_TEXT, "GetPriorityClipboardFormat matches CF_TEXT");
            if (OpenClipboard(NULL)) { EmptyClipboard(); CloseClipboard(); }
        }

        VirtualFree(bad, 0, MEM_RELEASE);
    }
}

int main(void)
{
    test_x86_abi_balance();
    test_gdi_safety();
    test_user32_win32u_safety();
    if (g_fails) {
        printf("WAVE_859B FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_859B OK\n");
    return 0;
}
