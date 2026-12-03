/* ANSI entry points and small Win32 pieces MFC programs import (4Classic's TClient had them as
 * unresolved import stubs): character tests/case mapping, GetKeyNameTextA, SetClassLongPtrA,
 * SendNotifyMessageA, accelerator tables, DDE lParams, context help ids, WinHelp, tabbed text,
 * GrayString, DrawState, GlobalFlags/LocalFlags, GetShortPathNameA, RegSetValueA, StrFormatKBSizeA,
 * GetThemeSysColor, winspool printers. Headless (memory DCs). */
#include <windows.h>
#include <dde.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static UINT notified;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) notified = (UINT)w;
    return DefWindowProcA(h, m, w, l);
}
static int gray_calls;
static BOOL CALLBACK gray_cb(HDC dc, LPARAM data, int n) { (void)dc; gray_calls += n; return data == 77; }
static int state_cx, state_cy;
static BOOL CALLBACK state_cb(HDC dc, LPARAM l, WPARAM w, int cx, int cy) { (void)dc; (void)w; state_cx = cx; state_cy = cy; return l == 99; }

/* a 64x24 white 32-bit DIB in a memory DC */
static HDC canvas(DWORD **bits, HBITMAP *bm)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 64, -24, 1, 32, BI_RGB } };
    HDC dc = CreateCompatibleDC(NULL);
    *bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)bits, NULL, 0);
    SelectObject(dc, *bm);
    for (int i = 0; i < 64 * 24; i++) (*bits)[i] = 0xFFFFFF;
    return dc;
}
static int count_color(const DWORD *bits, COLORREF c)
{
    DWORD want = (GetRValue(c) << 16) | (GetGValue(c) << 8) | GetBValue(c);
    int n = 0;
    for (int i = 0; i < 64 * 24; i++) if ((bits[i] & 0xFFFFFF) == want) n++;
    return n;
}

int main(void)
{
    /* ---- CharUpperBuffA / CharLowerBuffA: n characters only */
    char s[16] = "abc xyZ1";
    CHECK(CharUpperBuffA(s, 5) == 5 && !strcmp(s, "ABC XyZ1"));
    CHECK(CharLowerBuffA(s, 8) == 8 && !strcmp(s, "abc xyz1"));
    CHECK(CharUpperBuffA(s, 0) == 0 && !strcmp(s, "abc xyz1"));

    /* ---- IsChar*A */
    CHECK(IsCharLowerA('a') && !IsCharLowerA('A') && !IsCharLowerA('1'));
    CHECK(IsCharUpperA('Q') && !IsCharUpperA('q') && !IsCharUpperA('@'));
    CHECK(IsCharAlphaA('z') && !IsCharAlphaA('5') && !IsCharAlphaA(' '));
    CHECK(IsCharAlphaNumericA('5') && IsCharAlphaNumericA('k') && !IsCharAlphaNumericA('.'));

    /* ---- GetKeyNameTextA: scan code 0x1E is 'A' */
    char name[32] = "x";
    CHECK(GetKeyNameTextA(0x1E << 16, name, sizeof name) == 1 && !strcmp(name, "A"));
    CHECK(GetKeyNameTextA(0x1E << 16, name, 1) == 0 && name[0] == 0);   /* no room after the NUL */

    /* ---- classes and windows */
    WNDCLASSA wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = "AnsiCompat"; wc.cbClsExtra = sizeof(LONG_PTR); wc.hInstance = GetModuleHandleA(NULL);
    CHECK(RegisterClassA(&wc));
    HWND w = CreateWindowExA(0, "AnsiCompat", "t", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    CHECK(SetClassLongPtrA(w, 0, 1234) == 0 && GetClassLongPtrA(w, 0) == 1234);
    CHECK(SetClassLongPtrA(w, 0, 5) == 1234);
    /* the class extra bytes and fields (bug: the extra bytes read 0, writes were dropped) */
    CHECK(GetClassLongA(w, GCL_CBCLSEXTRA) == sizeof(LONG_PTR) && GetClassWord(w, GCW_ATOM) != 0);
    CHECK(SetClassLongA(w, 0, 0x77) == 5 && GetClassLongA(w, 0) == 0x77);
    SetLastError(0);
    CHECK(GetClassLongPtrA(w, sizeof(LONG_PTR)) == 0 && GetLastError() == ERROR_INVALID_INDEX);
    CHECK(GetClassLongPtrA(w, GCLP_WNDPROC) == (ULONG_PTR)proc);
    CHECK(SetClassWord(w, 2, 0x1234) == 0 && GetClassWord(w, 2) == 0x1234 && GetClassLongA(w, 0) == 0x12340077);
    CHECK(SetClassWord(w, GCW_ATOM, 1) == 0 && GetLastError() == ERROR_INVALID_INDEX);
    SetLastError(0);
    CHECK(SetClassLongPtrA((HWND)(ULONG_PTR)0xDEAD0, 0, 1) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* ---- SendNotifyMessageA: the own thread's window gets it at once */
    CHECK(SendNotifyMessageA(w, WM_APP + 1, 42, 0) && notified == 42);
    SetLastError(0);
    CHECK(!SendNotifyMessageA((HWND)(ULONG_PTR)0xDEAD0, WM_APP + 1, 1, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* bug: TRUE */

    /* ---- SetWindowContextHelpId / GetWindowContextHelpId */
    CHECK(GetWindowContextHelpId(w) == 0);
    CHECK(SetWindowContextHelpId(w, 4711) && GetWindowContextHelpId(w) == 4711);
    CHECK(SetWindowContextHelpId(w, 0) && GetWindowContextHelpId(w) == 0);
    CHECK(!SetWindowContextHelpId((HWND)(ULONG_PTR)0xDEAD0, 1));

    /* ---- WinHelp: no viewer; HELP_QUIT is fine */
    CHECK(WinHelpA(w, "x.hlp", HELP_QUIT, 0));
    CHECK(!WinHelpA(w, "x.hlp", HELP_CONTENTS, 0));

    /* ---- accelerator tables (ANSI character keys) */
    ACCEL acc[2] = { { FVIRTKEY | FCONTROL, 'S', 100 }, { 0, 'q', 101 } }, back[4];
    HACCEL ha = CreateAcceleratorTableA(acc, 2);
    CHECK(ha != NULL);
    CHECK(CopyAcceleratorTableA(ha, NULL, 0) == 2);
    CHECK(CopyAcceleratorTableA(ha, back, 4) == 2 && back[0].key == 'S' && back[0].cmd == 100 && back[1].key == 'q' && back[1].cmd == 101 && back[1].fVirt == 0);
    CHECK(DestroyAcceleratorTable(ha));
    CHECK(CreateAcceleratorTableA(acc, 0) == NULL);

    /* ---- DDE lParams */
    LPARAM lp = PackDDElParam(WM_DDE_ACK, 0x1234, 0xABCD5678);
    UINT_PTR lo = 0, hi = 0;
    CHECK(lp != 0 && UnpackDDElParam(WM_DDE_ACK, lp, &lo, &hi) && lo == 0x1234 && hi == 0xABCD5678);
    lp = ReuseDDElParam(lp, WM_DDE_ACK, WM_DDE_DATA, 7, 8);
    CHECK(UnpackDDElParam(WM_DDE_DATA, lp, &lo, &hi) && lo == 7 && hi == 8);
    CHECK(FreeDDElParam(WM_DDE_DATA, lp));
    lp = PackDDElParam(WM_DDE_INITIATE, 0x11, 0x22);   /* not packed: MAKELPARAM */
    CHECK(lp == MAKELPARAM(0x11, 0x22) && UnpackDDElParam(WM_DDE_INITIATE, lp, &lo, &hi) && lo == 0x11 && hi == 0x22);
    CHECK(!UnpackDDElParam(WM_DDE_ACK, 0, &lo, &hi) && lo == 0 && hi == 0);

    /* ---- tabbed text: the A forms measure like the W forms */
    DWORD *bits; HBITMAP bm;
    HDC dc = canvas(&bits, &bm);
    INT tab = 40;
    DWORD ea = GetTabbedTextExtentA(dc, "ab\tc", 4, 1, &tab), ew = GetTabbedTextExtentW(dc, L"ab\tc", 4, 1, &tab);
    CHECK(ea == ew && LOWORD(ea) > 40 && HIWORD(ea) > 0);
    CHECK(TabbedTextOutA(dc, 0, 0, "ab\tc", 4, 1, &tab, 0) == (LONG)ew);
    CHECK(GetTabbedTextExtentA(dc, NULL, 3, 0, NULL) == 0);

    /* ---- GrayString: without an output function the text is drawn in COLOR_GRAYTEXT */
    CHECK(GrayStringA(dc, NULL, NULL, (LPARAM)"WWW", 3, 2, 2, 0, 0));
    CHECK(count_color(bits, GetSysColor(COLOR_GRAYTEXT)) > 10);
    CHECK(GrayStringA(dc, NULL, gray_cb, 77, 5, 0, 0, 0, 0) && gray_calls == 5);
    CHECK(!GrayStringA(dc, NULL, gray_cb, 1, 5, 0, 0, 0, 0));   /* the callback's FALSE */
    CHECK(!GrayStringA(dc, NULL, NULL, 0, 3, 0, 0, 0, 0));

    /* ---- DrawState: text, disabled (embossed) text, complex */
    for (int i = 0; i < 64 * 24; i++) bits[i] = 0xFFFFFF;
    SetTextColor(dc, RGB(0, 0, 255));
    CHECK(DrawStateA(dc, NULL, NULL, (LPARAM)"WWW", 3, 2, 2, 0, 0, DST_TEXT));
    CHECK(count_color(bits, RGB(0, 0, 255)) > 10);
    for (int i = 0; i < 64 * 24; i++) bits[i] = 0xFFFFFF;
    CHECK(DrawStateW(dc, NULL, NULL, (LPARAM)L"WWW", 3, 2, 2, 0, 0, DST_TEXT | DSS_DISABLED));
    CHECK(count_color(bits, GetSysColor(COLOR_3DSHADOW)) > 10);
    CHECK(DrawStateA(dc, NULL, state_cb, 99, 0, 3, 4, 20, 10, DST_COMPLEX) && state_cx == 20 && state_cy == 10);
    CHECK(!DrawStateA(dc, NULL, NULL, 99, 0, 3, 4, 20, 10, DST_COMPLEX));   /* no callback */
    DeleteDC(dc); DeleteObject(bm);

    /* ---- GlobalFlags / LocalFlags: fixed memory, no locks */
    HGLOBAL g = GlobalAlloc(GMEM_FIXED, 16);
    CHECK(GlobalFlags(g) == 0);
    CHECK(GlobalFlags(NULL) == GMEM_INVALID_HANDLE);
    GlobalFree(g);
    HLOCAL l = LocalAlloc(LMEM_FIXED, 16);
    CHECK(LocalFlags(l) == 0 && LocalFlags(NULL) == LMEM_INVALID_HANDLE);
    LocalFree(l);

    /* ---- GetShortPathNameA */
    char path[MAX_PATH], sp[MAX_PATH];
    GetWindowsDirectoryA(path, MAX_PATH);
    DWORD n = GetShortPathNameA(path, sp, MAX_PATH);
    CHECK(n > 0 && n == strlen(sp));
    CHECK(GetShortPathNameA(path, sp, 2) == n + 1);   /* too small: the size with the NUL */
    SetLastError(0);
    CHECK(GetShortPathNameA(NULL, sp, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* ---- RegSetValueA: the key's default value, REG_SZ only */
    CHECK(RegSetValueA(HKEY_CURRENT_USER, "Software\\TitaniaAnsiCompat", REG_SZ, "hello", 5) == ERROR_SUCCESS);
    char v[32]; LONG vl = sizeof v;
    CHECK(RegQueryValueA(HKEY_CURRENT_USER, "Software\\TitaniaAnsiCompat", v, &vl) == ERROR_SUCCESS && !strcmp(v, "hello"));
    CHECK(RegSetValueA(HKEY_CURRENT_USER, "Software\\TitaniaAnsiCompat", REG_DWORD, "x", 1) == ERROR_INVALID_PARAMETER);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaAnsiCompat");

    /* ---- StrFormatKBSizeA */
    char kb[32];
    CHECK(StrFormatKBSizeA(2048, kb, sizeof kb) == kb && !strcmp(kb, "2 KB"));
    CHECK(StrFormatKBSizeA(2048, kb, 2) == NULL);

    /* ---- uxtheme GetThemeSysColor, winspool (an unknown printer) */
    DWORD (WINAPI *gtsc)(HANDLE, int) = (void *)GetProcAddress(LoadLibraryA("uxtheme.dll"), "GetThemeSysColor");
    CHECK(gtsc && gtsc(NULL, COLOR_WINDOW) == GetSysColor(COLOR_WINDOW) && gtsc(NULL, COLOR_BTNTEXT) == GetSysColor(COLOR_BTNTEXT));
    HMODULE ws = LoadLibraryA("winspool.drv");
    BOOL (WINAPI *op)(LPSTR, HANDLE *, void *) = (void *)GetProcAddress(ws, "OpenPrinterA");
    HANDLE pr = (HANDLE)1;
    SetLastError(0);
    CHECK(op && !op("No Such Printer", &pr, NULL) && pr == NULL && GetLastError() == ERROR_INVALID_PRINTER_NAME);

#ifdef STUBPOP
    /* an import stub of an API set hosted by ole32 (tests/stubpop.def). Bug: only five host DLLs were searched for
     * the stdcall argument bytes, so the stub returned without popping them (GameInputRedist.dll's
     * CM_Open_Device_Interface_KeyW from api-ms-win-devices-config jumped to 1) */
    {
        void *esp0, *esp1;
        __asm__ volatile("movl %%esp, %0" : "=r"(esp0));
        for (int i = 0; i < 4; i++) CoEnableCallCancellation(NULL);
        __asm__ volatile("movl %%esp, %0" : "=r"(esp1));
        CHECK(esp0 == esp1);
    }
#endif
    DestroyWindow(w);
    if (fails) { printf("%d failure(s)\n", fails); return 1; }
    printf("ANSICOMPAT OK\n");
    return 0;
}
