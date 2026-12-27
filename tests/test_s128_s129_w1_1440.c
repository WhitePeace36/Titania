/*
 * Regression test for Sweep 128 + Sweep 129 Wave 1 (Win11 26100 parity):
 *  1. S128-OPEN-5 (src/user32_geom.cpp): InvalidateRect on invalid HWND -> TRUE + ERROR_INVALID_WINDOW_HANDLE (1400)
 *  2. S129-OPEN-1 (src/user32_geom.cpp): SetWindowPos rejects invalid non-special hWndInsertAfter with 1400 even with SWP_NOZORDER
 *  3. S128-OPEN-3 (src/security.cpp):    CheckTokenMembership preserves *IsMember when SidToCheck == NULL
 *  4. S128-OPEN-4 (src/shell_fileop.cpp): GetDlgItemInt(L"-2147483648", signed) -> 0x80000000 + *lpTranslated = FALSE
 *  5. S129-OPEN-2 (src/pipe.cpp):        SetNamedPipeHandleState rejects PIPE_READMODE_MESSAGE on anonymous pipes with 87
 *  6. S129-OPEN-3 (src/process_thread.cpp, src/kernel32_ext.cpp): IsWow64Process(NULL) / IsWow64Process2(NULL) write 0 on x64 & x86
 *  7. S129-OPEN-7 (src/kernel32_more.cpp): GetFinalPathNameByHandleW/A on anonymous pipe -> 0 + ERROR_BAD_PATHNAME (161)
 *  8. S129-OPEN-8 (src/shell_ext.cpp):   SHGetStockIconInfo rejects unknown flags outside 0x0001C105 with E_INVALIDARG
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static jmp_buf g_jb;
static volatile int g_armed = 0;
static volatile DWORD g_exc = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_exc = ep->ExceptionRecord->ExceptionCode;
        g_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)w; (void)l;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

/* 1 & 2: InvalidateRect invalid HWND + SetWindowPos invalid hWndInsertAfter */
static void test_user32_geom(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TestS128S129W1Cls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"w1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 120, 90, NULL, NULL, wc.hInstance, NULL);
    HWND hw2 = CreateWindowExW(0, wc.lpszClassName, L"w2", WS_OVERLAPPEDWINDOW,
                               20, 20, 120, 90, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, wc.lpszClassName, L"c1", WS_CHILD,
                                 0, 0, 40, 40, hw2, NULL, wc.hInstance, NULL);
    HWND gone = CreateWindowExW(0, wc.lpszClassName, L"g", WS_POPUP,
                                0, 0, 30, 30, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw && hw2 && child && gone, "CreateWindowExW setup");
    DestroyWindow(gone);

    HWND bad = (HWND)(ULONG_PTR)0x123456u;
    RECT rc = { 5, 5, 30, 30 };

    /* S128-OPEN-5: InvalidateRect on invalid HWND -> TRUE + 1400 */
    SetLastError(0x5A5Au);
    BOOL ir1 = InvalidateRect(bad, NULL, FALSE);
    DWORD e1 = GetLastError();
    CHECK(ir1 == TRUE && e1 == ERROR_INVALID_WINDOW_HANDLE,
          "InvalidateRect(bad, NULL) -> %d err=%lu (want 1/1400)", ir1, (unsigned long)e1);

    SetLastError(0x5A5Au);
    BOOL ir2 = InvalidateRect(bad, &rc, TRUE);
    DWORD e2 = GetLastError();
    CHECK(ir2 == TRUE && e2 == ERROR_INVALID_WINDOW_HANDLE,
          "InvalidateRect(bad, &rc) -> %d err=%lu (want 1/1400)", ir2, (unsigned long)e2);

    SetLastError(0x5A5Au);
    BOOL ir3 = InvalidateRect(gone, NULL, FALSE);
    DWORD e3 = GetLastError();
    CHECK(ir3 == TRUE && e3 == ERROR_INVALID_WINDOW_HANDLE,
          "InvalidateRect(destroyed, NULL) -> %d err=%lu (want 1/1400)", ir3, (unsigned long)e3);

    /* ValidateRect & RedrawWindow still return FALSE + 1400 on invalid HWND */
    SetLastError(0x5A5Au);
    CHECK(!ValidateRect(bad, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "ValidateRect(bad) -> 0/1400");
    SetLastError(0x5A5Au);
    CHECK(!RedrawWindow(bad, NULL, NULL, RDW_INVALIDATE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "RedrawWindow(bad) -> 0/1400");

    /* Valid window InvalidateRect still works */
    ValidateRect(hw, NULL);
    RECT out = { 0, 0, 0, 0 };
    CHECK(InvalidateRect(hw, &rc, FALSE) && GetUpdateRect(hw, &out, FALSE),
          "InvalidateRect(valid, &rc) updates rect");

    /* S129-OPEN-1: SetWindowPos rejects invalid non-special hWndInsertAfter even with SWP_NOZORDER */
    SetLastError(0x5A5Au);
    BOOL s1 = SetWindowPos(hw, bad, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE);
    DWORD se1 = GetLastError();
    CHECK(!s1 && se1 == ERROR_INVALID_WINDOW_HANDLE,
          "SetWindowPos(hw, bad) -> %d err=%lu (want 0/1400)", s1, (unsigned long)se1);

    SetLastError(0x5A5Au);
    BOOL s2 = SetWindowPos(hw, bad, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER);
    DWORD se2 = GetLastError();
    CHECK(!s2 && se2 == ERROR_INVALID_WINDOW_HANDLE,
          "SetWindowPos(hw, bad, SWP_NOZORDER) -> %d err=%lu (want 0/1400)", s2, (unsigned long)se2);

    SetLastError(0x5A5Au);
    BOOL s3 = SetWindowPos(hw, gone, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER);
    DWORD se3 = GetLastError();
    CHECK(!s3 && se3 == ERROR_INVALID_WINDOW_HANDLE,
          "SetWindowPos(hw, destroyed, SWP_NOZORDER) -> %d err=%lu (want 0/1400)", s3, (unsigned long)se3);

    /* Special insert-after constants & valid windows still succeed */
    CHECK(SetWindowPos(hw, HWND_TOP, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP HWND_TOP");
    CHECK(SetWindowPos(hw, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP HWND_BOTTOM");
    CHECK(SetWindowPos(hw, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP HWND_TOPMOST");
    CHECK(SetWindowPos(hw, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP HWND_NOTOPMOST");
    CHECK(SetWindowPos(hw, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "SWP HWND_NOTOPMOST + NOZORDER");
    CHECK(SetWindowPos(hw, hw, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP self");
    CHECK(SetWindowPos(hw, hw2, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP valid sibling");
    CHECK(SetWindowPos(hw, child, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE), "SWP valid cross-parent no-op");
    SetLastError(0x5A5Au);
    CHECK(!SetWindowPos(hw, GetDesktopWindow(), 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE) &&
          GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "SWP desktop without NOZORDER -> 0/1400");

    DestroyWindow(hw);
    DestroyWindow(hw2);
}

/* 3: CheckTokenMembership preserves *IsMember when SidToCheck == NULL */
static void test_check_token_membership(void)
{
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    PSID s_world = NULL;
    CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &s_world), "AllocateAndInitializeSid");

    BOOL m = TRUE;
    SetLastError(0x5A5Au);
    BOOL r = CheckTokenMembership(NULL, NULL, &m);
    DWORD e = GetLastError();
    CHECK(!r && e == ERROR_INVALID_PARAMETER && m == TRUE,
          "CheckTokenMembership(NULL, NULL, &m=TRUE) -> r=%d err=%lu m=%d (want 0/87/1)",
          r, (unsigned long)e, m);

    m = 42;
    SetLastError(0x5A5Au);
    r = CheckTokenMembership(NULL, NULL, &m);
    e = GetLastError();
    CHECK(!r && e == ERROR_INVALID_PARAMETER && m == 42,
          "CheckTokenMembership(NULL, NULL, &m=42) -> r=%d err=%lu m=%d (want 0/87/42)",
          r, (unsigned long)e, m);

    typedef BOOL (WINAPI *pCtme_t)(HANDLE, PSID, DWORD, BOOL *);
    pCtme_t pCtme = (pCtme_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "CheckTokenMembershipEx");
    if (pCtme) {
        m = TRUE;
        SetLastError(0x5A5Au);
        r = pCtme(NULL, NULL, 0, &m);
        e = GetLastError();
        CHECK(!r && e == ERROR_INVALID_PARAMETER && m == TRUE,
              "CheckTokenMembershipEx(NULL, NULL, 0, &m=TRUE) -> r=%d err=%lu m=%d",
              r, (unsigned long)e, m);
    }

    SetLastError(0x5A5Au);
    CHECK(!CheckTokenMembership(NULL, s_world, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CheckTokenMembership(NULL, world, NULL) -> 0/87");

    m = FALSE;
    CHECK(CheckTokenMembership(NULL, s_world, &m) && m == TRUE, "CheckTokenMembership(NULL, world) -> 1/1");

    /* Read-only output buffer with valid SID must still raise AV */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO");
    if (ro) {
        g_exc = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            CheckTokenMembership(NULL, s_world, (BOOL *)ro);
            g_armed = 0;
        }
        CHECK(g_exc == EXCEPTION_ACCESS_VIOLATION, "CheckTokenMembership(NULL, world, RO) -> AV");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    FreeSid(s_world);
}

/* 4: GetDlgItemInt on L"-2147483648" returns 0x80000000 with *lpTranslated = FALSE */
static void test_dlg_item_int(void)
{
    struct {
        DLGTEMPLATE t;
        WORD menu, cls, title;
        DLGITEMTEMPLATE it;
        WORD icls_mark, icls_ord, ititle, icreate;
    } tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.t.style = WS_POPUP; tmpl.t.cdit = 1; tmpl.t.cx = 100; tmpl.t.cy = 50;
    tmpl.it.style = WS_CHILD | WS_VISIBLE; tmpl.it.cx = 80; tmpl.it.cy = 14; tmpl.it.id = 101;
    tmpl.icls_mark = 0xFFFF; tmpl.icls_ord = 0x0081;

    HWND hdlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tmpl.t, NULL, dlg_proc, 0);
    CHECK(hdlg != NULL, "CreateDialogIndirectParamW");
    if (!hdlg) return;

    BOOL tr;
    UINT v;

    SetDlgItemTextW(hdlg, 101, L"-2147483648");
    tr = TRUE;
    v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
    CHECK(!tr && v == 0x80000000u,
          "GetDlgItemInt(\"-2147483648\", signed) -> tr=%d v=0x%08X (want 0/0x80000000)", tr, v);
    CHECK(GetDlgItemInt(hdlg, 101, NULL, TRUE) == 0x80000000u,
          "GetDlgItemInt(\"-2147483648\", NULL, signed) -> 0x80000000");

    SetDlgItemTextW(hdlg, 101, L"-2147483647");
    tr = FALSE;
    v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
    CHECK(tr && v == 0x80000001u, "GetDlgItemInt(\"-2147483647\", signed) -> tr=%d v=0x%08X", tr, v);

    SetDlgItemTextW(hdlg, 101, L"-2147483649");
    tr = TRUE;
    v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
    CHECK(!tr && v == 0, "GetDlgItemInt(\"-2147483649\", signed) -> tr=%d v=%u", tr, v);

    SetDlgItemTextW(hdlg, 101, L"2147483647");
    tr = FALSE;
    v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
    CHECK(tr && v == 2147483647u, "GetDlgItemInt(\"2147483647\", signed) -> tr=%d v=%u", tr, v);

    SetDlgItemTextW(hdlg, 101, L"2147483648");
    tr = TRUE;
    v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
    CHECK(!tr && v == 0, "GetDlgItemInt(\"2147483648\", signed) -> tr=%d v=%u", tr, v);
    tr = FALSE;
    v = GetDlgItemInt(hdlg, 101, &tr, FALSE);
    CHECK(tr && v == 0x80000000u, "GetDlgItemInt(\"2147483648\", unsigned) -> tr=%d v=0x%08X", tr, v);

    SetDlgItemTextW(hdlg, 101, L"4294967295");
    tr = FALSE;
    v = GetDlgItemInt(hdlg, 101, &tr, FALSE);
    CHECK(tr && v == 0xFFFFFFFFu, "GetDlgItemInt(\"4294967295\", unsigned)");

    SetDlgItemTextW(hdlg, 101, L"4294967296");
    tr = TRUE;
    v = GetDlgItemInt(hdlg, 101, &tr, FALSE);
    CHECK(!tr && v == 0, "GetDlgItemInt(\"4294967296\", unsigned)");

    DestroyWindow(hdlg);
}

/* 5 & 7: Anonymous pipe SetNamedPipeHandleState(PIPE_READMODE_MESSAGE) & GetFinalPathNameByHandleW/A */
static void test_anon_pipe(void)
{
    HANDLE hr = NULL, hw = NULL;
    CHECK(CreatePipe(&hr, &hw, NULL, 0) && hr && hw, "CreatePipe");

    /* S129-OPEN-2 */
    DWORD mode = PIPE_NOWAIT;
    SetLastError(0x5A5Au);
    CHECK(SetNamedPipeHandleState(hr, &mode, NULL, NULL) && GetLastError() == 0x5A5Au,
          "SetNamedPipeHandleState(anon, PIPE_NOWAIT) -> TRUE/kept");

    mode = PIPE_READMODE_MESSAGE;
    SetLastError(0x5A5Au);
    BOOL r1 = SetNamedPipeHandleState(hr, &mode, NULL, NULL);
    DWORD e1 = GetLastError();
    CHECK(!r1 && e1 == ERROR_INVALID_PARAMETER,
          "SetNamedPipeHandleState(anon_r, PIPE_READMODE_MESSAGE) -> %d err=%lu (want 0/87)",
          r1, (unsigned long)e1);

    mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    SetLastError(0x5A5Au);
    BOOL r2 = SetNamedPipeHandleState(hr, &mode, NULL, NULL);
    DWORD e2 = GetLastError();
    CHECK(!r2 && e2 == ERROR_INVALID_PARAMETER,
          "SetNamedPipeHandleState(anon_r, MESSAGE|NOWAIT) -> %d err=%lu (want 0/87)",
          r2, (unsigned long)e2);

    mode = PIPE_READMODE_MESSAGE;
    SetLastError(0x5A5Au);
    BOOL r3 = SetNamedPipeHandleState(hw, &mode, NULL, NULL);
    DWORD e3 = GetLastError();
    CHECK(!r3 && e3 == ERROR_INVALID_PARAMETER,
          "SetNamedPipeHandleState(anon_w, PIPE_READMODE_MESSAGE) -> %d err=%lu (want 0/87)",
          r3, (unsigned long)e3);

    mode = PIPE_READMODE_BYTE | PIPE_WAIT;
    CHECK(SetNamedPipeHandleState(hr, &mode, NULL, NULL),
          "SetNamedPipeHandleState(anon_r, BYTE|WAIT) -> TRUE");

    /* Named message-mode pipe still accepts PIPE_READMODE_MESSAGE */
    WCHAR pn[80];
    swprintf(pn, 80, L"\\\\.\\pipe\\TestS128S129Msg_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hnp = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(hnp != INVALID_HANDLE_VALUE, "CreateNamedPipeW message");
    if (hnp != INVALID_HANDLE_VALUE) {
        mode = PIPE_READMODE_MESSAGE;
        CHECK(SetNamedPipeHandleState(hnp, &mode, NULL, NULL), "named message pipe accepts PIPE_READMODE_MESSAGE");
        CloseHandle(hnp);
    }

    /* S129-OPEN-7: GetFinalPathNameByHandleW/A on anonymous pipe -> 0 + ERROR_BAD_PATHNAME (161) */
    WCHAR wbuf[MAX_PATH];
    char abuf[MAX_PATH];
    SetLastError(0x5A5Au);
    DWORD lw = GetFinalPathNameByHandleW(hr, wbuf, MAX_PATH, 0);
    DWORD ew = GetLastError();
    CHECK(lw == 0 && ew == ERROR_BAD_PATHNAME,
          "GetFinalPathNameByHandleW(anon_r) -> %lu err=%lu (want 0/161)",
          (unsigned long)lw, (unsigned long)ew);

    SetLastError(0x5A5Au);
    DWORD la = GetFinalPathNameByHandleA(hr, abuf, MAX_PATH, 0);
    DWORD ea = GetLastError();
    CHECK(la == 0 && ea == ERROR_BAD_PATHNAME,
          "GetFinalPathNameByHandleA(anon_r) -> %lu err=%lu (want 0/161)",
          (unsigned long)la, (unsigned long)ea);

    SetLastError(0x5A5Au);
    DWORD lw2 = GetFinalPathNameByHandleW(hw, wbuf, MAX_PATH, VOLUME_NAME_NT);
    DWORD ew2 = GetLastError();
    CHECK(lw2 == 0 && ew2 == ERROR_BAD_PATHNAME,
          "GetFinalPathNameByHandleW(anon_w, NT) -> %lu err=%lu (want 0/161)",
          (unsigned long)lw2, (unsigned long)ew2);

    SetLastError(0x5A5Au);
    CHECK(GetFinalPathNameByHandleW(INVALID_HANDLE_VALUE, wbuf, MAX_PATH, 0) == 0 &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "GetFinalPathNameByHandleW(INVALID) -> 0/6");

    CloseHandle(hr);
    CloseHandle(hw);
}

/* 6: IsWow64Process(NULL) & IsWow64Process2(NULL) write 0 on BOTH x64 and i386 */
static void test_wow64_null(void)
{
    typedef BOOL (WINAPI *fn_iw2)(HANDLE, USHORT *, USHORT *);
    fn_iw2 pIw2 = (fn_iw2)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process2");

    BOOL w = 99;
    CHECK(IsWow64Process(GetCurrentProcess(), &w) && w == (sizeof(void *) == 4 ? TRUE : FALSE),
          "IsWow64Process(self) -> %d", w);

    w = 99;
    SetLastError(0x5A5Au);
    BOOL r1 = IsWow64Process(NULL, &w);
    DWORD e1 = GetLastError();
    CHECK(r1 == TRUE && e1 == 0x5A5Au && w == FALSE,
          "IsWow64Process(NULL, &w) -> r=%d err=%lu w=%d (want 1/kept/0)",
          r1, (unsigned long)e1, w);

    SetLastError(0x5A5Au);
    CHECK(!IsWow64Process((HANDLE)(ULONG_PTR)0xdead0u, &w) && GetLastError() == ERROR_INVALID_HANDLE,
          "IsWow64Process(bad) -> 0/6");

    g_exc = 0;
    if (setjmp(g_jb) == 0) {
        g_armed = 1;
        IsWow64Process(NULL, NULL);
        g_armed = 0;
    }
    CHECK(g_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process(NULL, NULL) -> AV");

    CHECK(pIw2 != NULL, "IsWow64Process2 present");
    if (pIw2) {
        USHORT pm = 0xFFFF, nm = 0xFFFF;
        CHECK(pIw2(GetCurrentProcess(), &pm, &nm) &&
              pm == (sizeof(void *) == 4 ? 0x014Cu : 0u) && nm == 0x8664u,
              "IsWow64Process2(self) -> pm=0x%04X nm=0x%04X", pm, nm);

        pm = 0xFFFF; nm = 0xFFFF;
        SetLastError(0x5A5Au);
        BOOL r2 = pIw2(NULL, &pm, &nm);
        DWORD e2 = GetLastError();
        CHECK(r2 == TRUE && e2 == 0x5A5Au && pm == 0x0000u && nm == 0x8664u,
              "IsWow64Process2(NULL, &pm, &nm) -> r=%d err=%lu pm=0x%04X nm=0x%04X (want 1/kept/0000/8664)",
              r2, (unsigned long)e2, pm, nm);

        pm = 0xFFFF;
        SetLastError(0x5A5Au);
        CHECK(pIw2(NULL, &pm, NULL) && GetLastError() == 0x5A5Au && pm == 0x0000u,
              "IsWow64Process2(NULL, &pm, NULL) -> pm=0x%04X", pm);

        SetLastError(0x5A5Au);
        CHECK(!pIw2((HANDLE)(ULONG_PTR)0xdead0u, &pm, &nm) && GetLastError() == ERROR_INVALID_HANDLE,
              "IsWow64Process2(bad) -> 0/6");

        g_exc = 0;
        if (setjmp(g_jb) == 0) {
            g_armed = 1;
            pIw2(NULL, NULL, &nm);
            g_armed = 0;
        }
        CHECK(g_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process2(NULL, NULL, &nm) -> AV");
    }
}

/* 8: SHGetStockIconInfo rejects unknown flags outside 0x0001C105 with E_INVALIDARG */
static void test_stock_icon_flags(void)
{
    typedef struct {
        DWORD cbSize;
        HICON hIcon;
        int   iSysImageIndex;
        int   iIcon;
        WCHAR szPath[MAX_PATH];
    } StockIconInfo_;
    typedef HRESULT (WINAPI *fn_sii)(UINT, UINT, StockIconInfo_ *);

    HMODULE hsh = LoadLibraryW(L"shell32.dll");
    CHECK(hsh != NULL, "LoadLibraryW(shell32)");
    fn_sii pSii = hsh ? (fn_sii)(void *)GetProcAddress(hsh, "SHGetStockIconInfo") : NULL;
    CHECK(pSii != NULL, "SHGetStockIconInfo export");
    if (!pSii) return;

    StockIconInfo_ sii;
    memset(&sii, 0, sizeof sii); sii.cbSize = sizeof sii;
    HRESULT hr = pSii(0, 0, &sii);
    CHECK(hr == S_OK && sii.szPath[0] != 0, "SHGetStockIconInfo(0, 0) -> hr=0x%08lX path=%d",
          (unsigned long)hr, sii.szPath[0] != 0);

    /* All valid SHGSI_* bits (0x0001C105) combined must succeed */
    memset(&sii, 0, sizeof sii); sii.cbSize = sizeof sii;
    hr = pSii(0, 0x0001C105u, &sii);
    CHECK(hr == S_OK && sii.hIcon != NULL, "SHGetStockIconInfo(0, 0x1C105) -> hr=0x%08lX icon=%p",
          (unsigned long)hr, (void *)sii.hIcon);
    if (sii.hIcon) DestroyIcon(sii.hIcon);

    /* Unknown flags outside 0x0001C105 must fail with E_INVALIDARG and empty path */
    static const UINT bad_flags[] = { 0x00001000u, 0x00000002u, 0x00000008u, 0x00000010u, 0x00020000u, 0x80000000u };
    for (size_t i = 0; i < sizeof bad_flags / sizeof bad_flags[0]; i++) {
        memset(&sii, 0, sizeof sii); sii.cbSize = sizeof sii;
        sii.szPath[0] = L'X';
        hr = pSii(0, bad_flags[i], &sii);
        CHECK(hr == E_INVALIDARG && sii.szPath[0] == 0 && sii.hIcon == NULL,
              "SHGetStockIconInfo(0, 0x%08X) -> hr=0x%08lX path0=%u (want E_INVALIDARG/0)",
              bad_flags[i], (unsigned long)hr, (unsigned)sii.szPath[0]);
    }

    FreeLibrary(hsh);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    test_user32_geom();
    test_check_token_membership();
    test_dlg_item_int();
    test_anon_pipe();
    test_wow64_null();
    test_stock_icon_flags();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_S128_S129_W1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S128_S129_W1_1440 OK\n");
    return 0;
}
