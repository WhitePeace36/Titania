/* user32 functions Microsoft documents and Wine lacks: CalculatePopupWindowPosition, CreateDesktopEx, EndTask,
 * EvaluateProximityToPolygon, GetCIMSSM, GetUnpredictedMessagePos, Get/SetWindowFeedbackSetting,
 * (Un)RegisterPointerInputTarget(Ex), SetProcessRestrictionExemption, SetWindowsHookExAW, SoundSentry */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define FAILS_WITH(e, code) do { SetLastError(0xdead); CHECK(!(e)); CHECK(GetLastError() == (code)); } while (0)

typedef struct { UINT32 pointerId; POINT point; RECT boundingBox, nonOccludedBoundingBox; UINT32 orientation; } HITIN;
typedef struct { UINT16 score; POINT adjustedPoint; } HITOUT;
typedef struct { int deviceType, originId; } MSGSRC;

#define F(ret, name, args) typedef ret (WINAPI *name##_t) args; static name##_t p##name
F(BOOL, CalculatePopupWindowPosition, (const POINT *, const SIZE *, UINT, RECT *, RECT *));
F(HDESK, CreateDesktopExW, (const WCHAR *, const WCHAR *, void *, DWORD, ACCESS_MASK, void *, ULONG, void *));
F(HDESK, CreateDesktopExA, (const char *, const char *, void *, DWORD, ACCESS_MASK, void *, ULONG, void *));
F(BOOL, EndTask, (HWND, BOOL, BOOL));
F(BOOL, EvaluateProximityToPolygon, (UINT32, const POINT *, const HITIN *, HITOUT *));
F(BOOL, GetCIMSSM, (MSGSRC *));
F(DWORD, GetUnpredictedMessagePos, (void));
F(BOOL, SetWindowFeedbackSetting, (HWND, int, DWORD, UINT32, const void *));
F(BOOL, GetWindowFeedbackSetting, (HWND, int, DWORD, UINT32 *, void *));
F(BOOL, RegisterPointerInputTarget, (HWND, DWORD));
F(BOOL, UnregisterPointerInputTarget, (HWND, DWORD));
F(BOOL, RegisterPointerInputTargetEx, (HWND, DWORD, BOOL));
F(BOOL, UnregisterPointerInputTargetEx, (HWND, DWORD));
F(BOOL, SetProcessRestrictionExemption, (BOOL));
F(HHOOK, SetWindowsHookExAW, (int, HOOKPROC, HINSTANCE, DWORD, DWORD));
F(BOOL, SoundSentry, (void));

static int refuse_close, slow_close, hook_hits;
static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CLOSE && slow_close) { SetTimer(h, 1, 400, NULL); return 0; }   /* "saves", then closes from its loop */
    if (m == WM_TIMER && slow_close) { DestroyWindow(h); ExitProcess(7); }
    if (m == WM_CLOSE && refuse_close) return 0;
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK filter_hook(int code, WPARAM w, LPARAM l)
{
    if (code == MSGF_DIALOGBOX && ((MSG *)l)->message == WM_APP) hook_hits++;
    return 1;
}
static HWND mkwnd(HWND parent)
{
    return CreateWindowExW(0, L"docgaps", L"x", parent ? WS_CHILD : WS_OVERLAPPEDWINDOW, 10, 10, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
}

static void test_popup(void)
{
    MONITORINFO mi = { sizeof mi };
    POINT o = { 0, 0 };
    CHECK(GetMonitorInfoW(MonitorFromPoint(o, MONITOR_DEFAULTTOPRIMARY), &mi));
    RECT m = mi.rcWork, r;
    SIZE s = { 100, 50 };
    POINT c = { (m.left + m.right) / 2, (m.top + m.bottom) / 2 };
    CHECK(pCalculatePopupWindowPosition(&c, &s, 0, NULL, &r));
    CHECK(r.left == c.x && r.top == c.y && r.right == c.x + 100 && r.bottom == c.y + 50);
    CHECK(pCalculatePopupWindowPosition(&c, &s, TPM_RIGHTALIGN | TPM_BOTTOMALIGN, NULL, &r));
    CHECK(r.right == c.x && r.bottom == c.y && r.left == c.x - 100 && r.top == c.y - 50);
    CHECK(pCalculatePopupWindowPosition(&c, &s, TPM_CENTERALIGN | TPM_VCENTERALIGN | TPM_WORKAREA, NULL, &r));
    CHECK(r.left == c.x - 50 && r.top == c.y - 25);
    /* a tray flyout: the anchor in the corner, the popup stays on the monitor */
    POINT corner = { m.right - 1, m.bottom - 1 };
    CHECK(pCalculatePopupWindowPosition(&corner, &s, 0, NULL, &r));
    CHECK(r.left >= m.left && r.top >= m.top && r.right <= m.right && r.bottom <= m.bottom);
    CHECK(r.right - r.left == 100 && r.bottom - r.top == 50);
    CHECK(pCalculatePopupWindowPosition(&corner, &s, TPM_CENTERALIGN | TPM_VCENTERALIGN, NULL, &r));
    CHECK(r.right == m.right && r.bottom == m.bottom);
    /* a button's drop-down: below it, above it at the bottom edge; beside it with TPM_HORIZONTAL */
    RECT ex = { c.x - 20, c.y - 20, c.x + 20, c.y + 20 };
    CHECK(pCalculatePopupWindowPosition(&c, &s, TPM_VERTICAL, &ex, &r));
    CHECK(r.top == ex.bottom && r.left == c.x);
    CHECK(pCalculatePopupWindowPosition(&c, &s, TPM_VERTICAL | TPM_BOTTOMALIGN, &ex, &r));
    CHECK(r.bottom == ex.top);
    CHECK(pCalculatePopupWindowPosition(&c, &s, TPM_HORIZONTAL, &ex, &r));
    CHECK(r.left == ex.right && r.top == c.y);
    RECT low = { c.x - 20, m.bottom - 30, c.x + 20, m.bottom };
    POINT at = { c.x - 20, m.bottom };
    CHECK(pCalculatePopupWindowPosition(&at, &s, TPM_VERTICAL, &low, &r));
    CHECK(r.bottom == low.top && r.left == at.x);
    /* larger than the monitor: from its top left corner; extreme anchors */
    SIZE big = { 0x7fffffff, 0x7fffffff };
    CHECK(pCalculatePopupWindowPosition(&o, &big, 0, NULL, &r));
    POINT far_pt = { 0x7fffffff, (LONG)0x80000000 };
    CHECK(pCalculatePopupWindowPosition(&far_pt, &s, 0, NULL, &r));
    CHECK(r.right - r.left == 100 && r.bottom - r.top == 50);
    /* on no monitor: NULL, the primary or the nearest; an empty rectangle is a point */
    HMONITOR prim = MonitorFromPoint(o, MONITOR_DEFAULTTONULL);
    RECT off = { far_pt.x - 10, far_pt.y, far_pt.x, far_pt.y + 10 }, none = { 5, 5, 5, 5 };
    CHECK(prim != NULL && MonitorFromRect(&none, MONITOR_DEFAULTTONULL) == prim);
    CHECK(!MonitorFromPoint(far_pt, MONITOR_DEFAULTTONULL) && !MonitorFromRect(&off, MONITOR_DEFAULTTONULL));
    CHECK(MonitorFromPoint(far_pt, MONITOR_DEFAULTTOPRIMARY) == prim && MonitorFromRect(&off, MONITOR_DEFAULTTOPRIMARY) == prim);
    CHECK(MonitorFromPoint(far_pt, MONITOR_DEFAULTTONEAREST) != NULL);
    HWND w = mkwnd(NULL);
    CHECK(MonitorFromWindow(w, MONITOR_DEFAULTTONULL) == prim);
    SetWindowPos(w, NULL, 30000, 30000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    GetWindowRect(w, &off);
    if (!MonitorFromRect(&off, MONITOR_DEFAULTTONULL)) {   /* it was moved off the screen */
        CHECK(!MonitorFromWindow(w, MONITOR_DEFAULTTONULL));
        CHECK(MonitorFromWindow(w, MONITOR_DEFAULTTOPRIMARY) == prim && MonitorFromWindow(w, MONITOR_DEFAULTTONEAREST) != NULL);
    } else CHECK(!"the window moved off the screen");
    DestroyWindow(w);
    FAILS_WITH(MonitorFromWindow(w, MONITOR_DEFAULTTONULL), ERROR_INVALID_WINDOW_HANDLE);
    CHECK(MonitorFromWindow(NULL, MONITOR_DEFAULTTOPRIMARY) == prim && MonitorFromWindow(NULL, MONITOR_DEFAULTTONEAREST) == prim);
    CHECK(MonitorFromWindow(GetDesktopWindow(), MONITOR_DEFAULTTONULL) == prim);
    CHECK(!MonitorFromRect(NULL, MONITOR_DEFAULTTOPRIMARY));
    SIZE neg = { -1, 5 };
    FAILS_WITH(pCalculatePopupWindowPosition(&c, &neg, 0, NULL, &r), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pCalculatePopupWindowPosition(NULL, &s, 0, NULL, &r), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pCalculatePopupWindowPosition(&c, NULL, 0, NULL, &r), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pCalculatePopupWindowPosition(&c, &s, 0, NULL, NULL), ERROR_INVALID_PARAMETER);
}

static void test_polygon(void)
{
    POINT tri[3] = { { 100, 100 }, { 200, 100 }, { 100, 200 } };
    HITIN in = { 1, { 120, 120 }, { 110, 110, 131, 131 }, { 110, 110, 131, 131 }, 0 };
    HITOUT out;
    CHECK(pEvaluateProximityToPolygon(3, tri, &in, &out));
    CHECK(out.score == 0 && out.adjustedPoint.x == 120 && out.adjustedPoint.y == 120);
    /* left of it, the contact reaches in: the nearest point is on the left edge */
    in.point.x = 95; in.point.y = 150;
    SetRect(&in.boundingBox, 85, 140, 106, 161); in.nonOccludedBoundingBox = in.boundingBox;
    CHECK(pEvaluateProximityToPolygon(3, tri, &in, &out));
    CHECK(out.score > 0 && out.score < 0xFFF && out.adjustedPoint.x == 100 && out.adjustedPoint.y == 150);
    UINT16 near_score = out.score;
    in.point.x = 91;
    CHECK(pEvaluateProximityToPolygon(3, tri, &in, &out) && out.score > near_score);
    /* the bounding box of the triangle contains the point, the triangle does not */
    in.point.x = 190; in.point.y = 190;
    SetRect(&in.boundingBox, 185, 185, 196, 196); in.nonOccludedBoundingBox = in.boundingBox;
    CHECK(pEvaluateProximityToPolygon(3, tri, &in, &out));
    CHECK(out.score == 0xFFF && out.adjustedPoint.x == 190 && out.adjustedPoint.y == 190);
    /* empty contact box; all vertices the same; extreme coordinates */
    SetRect(&in.boundingBox, 0, 0, 0, 0); in.nonOccludedBoundingBox = in.boundingBox;
    CHECK(pEvaluateProximityToPolygon(3, tri, &in, &out) && out.score == 0xFFF);
    POINT dot[3] = { { 190, 192 }, { 190, 192 }, { 190, 192 } };
    SetRect(&in.boundingBox, 185, 185, 196, 196);
    CHECK(pEvaluateProximityToPolygon(3, dot, &in, &out) && out.score > 0 && out.score < 0xFFF && out.adjustedPoint.y == 192);
    POINT huge[3] = { { (LONG)0x80000000, (LONG)0x80000000 }, { 0x7fffffff, (LONG)0x80000000 }, { 0, 0x7fffffff } };
    CHECK(pEvaluateProximityToPolygon(3, huge, &in, &out) && out.score == 0);
    FAILS_WITH(pEvaluateProximityToPolygon(2, tri, &in, &out), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pEvaluateProximityToPolygon(3, NULL, &in, &out), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pEvaluateProximityToPolygon(3, tri, NULL, &out), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pEvaluateProximityToPolygon(3, tri, &in, NULL), ERROR_INVALID_PARAMETER);
}

static void test_feedback(void)
{
    HWND top = mkwnd(NULL), kid = mkwnd(top);
    BOOL on = TRUE, got = 42;
    UINT32 sz = sizeof got;
    CHECK(top && kid);
    CHECK(!pGetWindowFeedbackSetting(top, 1, 0, &sz, &got) && got == 42);   /* not configured: untouched */
    on = FALSE;
    for (int t = 1; t <= 11; t++) CHECK(pSetWindowFeedbackSetting(top, t, 0, sizeof on, &on));
    on = TRUE;
    CHECK(pSetWindowFeedbackSetting(top, 11, 0, sizeof on, &on));
    CHECK(pGetWindowFeedbackSetting(top, 1, 0, &sz, &got) && got == FALSE);
    CHECK(pGetWindowFeedbackSetting(top, 11, 0, &sz, &got) && got == TRUE);
    CHECK(pGetWindowFeedbackSetting(top, 11, 0, &sz, NULL));
    got = 42;
    CHECK(!pGetWindowFeedbackSetting(kid, 11, 0, &sz, &got) && got == 42);
    CHECK(pGetWindowFeedbackSetting(kid, 11, 1 /* GWFS_INCLUDE_ANCESTORS */, &sz, &got) && got == TRUE);
    on = FALSE;
    CHECK(pSetWindowFeedbackSetting(kid, 11, 0, sizeof on, &on));   /* the nearest one counts */
    CHECK(pGetWindowFeedbackSetting(kid, 11, 1, &sz, &got) && got == FALSE);
    CHECK(pSetWindowFeedbackSetting(kid, 11, 0, 0, NULL));          /* reset */
    CHECK(!pGetWindowFeedbackSetting(kid, 11, 0, &sz, &got));
    FAILS_WITH(pSetWindowFeedbackSetting(top, 0, 0, sizeof on, &on), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSetWindowFeedbackSetting(top, 12, 0, sizeof on, &on), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSetWindowFeedbackSetting(top, -1, 0, sizeof on, &on), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSetWindowFeedbackSetting(top, 1, 1, sizeof on, &on), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSetWindowFeedbackSetting(top, 1, 0, 1, &on), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSetWindowFeedbackSetting(top, 1, 0, sizeof on, NULL), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSetWindowFeedbackSetting((HWND)(ULONG_PTR)0xdead, 1, 0, sizeof on, &on), ERROR_INVALID_WINDOW_HANDLE);
    FAILS_WITH(pGetWindowFeedbackSetting(top, 1, 0, NULL, &got), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pGetWindowFeedbackSetting(top, 1, 2, &sz, &got), ERROR_INVALID_PARAMETER);
    sz = 8;
    FAILS_WITH(pGetWindowFeedbackSetting(top, 1, 0, &sz, &got), ERROR_INVALID_PARAMETER);

    /* no UI Access: denied, after the arguments are checked */
    FAILS_WITH(pRegisterPointerInputTarget(top, 2 /* PT_TOUCH */), ERROR_ACCESS_DENIED);
    FAILS_WITH(pUnregisterPointerInputTarget(top, 3 /* PT_PEN */), ERROR_ACCESS_DENIED);
    FAILS_WITH(pRegisterPointerInputTargetEx(top, 2, TRUE), ERROR_ACCESS_DENIED);
    FAILS_WITH(pUnregisterPointerInputTargetEx(top, 2), ERROR_ACCESS_DENIED);
    FAILS_WITH(pRegisterPointerInputTarget(top, 1 /* PT_POINTER */), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pRegisterPointerInputTarget(top, 4 /* PT_MOUSE */), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pRegisterPointerInputTarget(NULL, 2), ERROR_INVALID_WINDOW_HANDLE);
    DestroyWindow(top);
}

static void end_child(const char *self, const char *mode, DWORD want_code)
{
    char cmd[MAX_PATH + 16], line[32] = "";
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    CHECK(CreatePipe(&rd, &wr, &sa, 0));
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);   /* not the pipe: the window handle must be its first line */
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(!"CreateProcess"); return; }
    CloseHandle(wr);
    DWORD n = 0, code = 0;
    CHECK(ReadFile(rd, line, sizeof line - 1, &n, NULL) && n);
    unsigned v = 0;
    sscanf(line, "%x", &v);
    HWND h = (HWND)(ULONG_PTR)v;
    CHECK(IsWindow(h));
    /* SetWindowLong on another process's window stores 4 bytes too (the class has 16 extra bytes) */
    SetWindowLongW(h, 4, 0x11); SetWindowLongW(h, 0, 0x22);
    CHECK(SetWindowLongW(h, 4, 0) == 0x11);
    CHECK(!MonitorFromWindow(h, MONITOR_DEFAULTTONULL) == (want_code == 7));
    CHECK(MonitorFromWindow(h, MONITOR_DEFAULTTOPRIMARY) != NULL && MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST) != NULL);
    if (want_code == 1) {
        CHECK(!pEndTask(h, FALSE, FALSE));
        CHECK(WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT);
    }
    CHECK(pEndTask(h, FALSE, TRUE));
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == want_code);
    if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 9);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(rd);
}
static void test_endtask(const char *self)
{
    FAILS_WITH(pEndTask(NULL, FALSE, TRUE), ERROR_INVALID_WINDOW_HANDLE);
    FAILS_WITH(pEndTask(HWND_BROADCAST, FALSE, TRUE), ERROR_INVALID_WINDOW_HANDLE);
    FAILS_WITH(pEndTask(GetDesktopWindow(), FALSE, TRUE), ERROR_ACCESS_DENIED);
    HWND h = mkwnd(NULL);
    CHECK(pEndTask(h, FALSE, FALSE) && !IsWindow(h));
    h = mkwnd(NULL);
    refuse_close = 1;
    FAILS_WITH(pEndTask(h, FALSE, FALSE), ERROR_TIMEOUT);
    CHECK(IsWindow(h));
    CHECK(pEndTask(h, FALSE, TRUE) && !IsWindow(h));
    refuse_close = 0;

    end_child(self, "child", 1);   /* refuses WM_CLOSE: terminated */
    end_child(self, "slow", 7);    /* closes a little later: not terminated */
}

/* 585 (Wine user32 conformance): the class menu name in both kinds, a STATIC's private slot, SetWindowLong
 * storing 4 bytes, GetMenuItemInfo with a bitmap item, DrawTextEx with a bad DC */
static LRESULT CALLBACK super_static(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    WNDCLASSW st; GetClassInfoW(NULL, L"static", &st);
    if (m == WM_NCCREATE) {   /* before the control has seen the window the slot is the program's */
        SetLastError(0xdeadbeef);
        CHECK(SetWindowLongA(h, 0, 1) == 0 && GetLastError() == 0xdeadbeef);
        CHECK(GetWindowLongA(h, 0) == 1);
    }
    return CallWindowProcW(st.lpfnWndProc, h, m, wp, lp);
}
static void test_585(void)
{
    WNDCLASSEXW wx = { sizeof wx }; WNDCLASSEXA ax = { sizeof ax }; WNDCLASSA ca;
    wx.lpfnWndProc = DefWindowProcW; wx.hInstance = GetModuleHandleW(NULL); wx.lpszClassName = L"docgaps585"; wx.lpszMenuName = L"menu name";
    wx.cbWndExtra = 16; wx.cbClsExtra = 4;
    CHECK(RegisterClassExW(&wx));
    HWND h = CreateWindowExW(0, L"docgaps585", NULL, WS_POPUP, 0, 0, 10, 10, NULL, NULL, wx.hInstance, NULL);
    CHECK(h != NULL);
    const char *na = (const char *)GetClassLongPtrA(h, GCLP_MENUNAME);
    const WCHAR *nw = (const WCHAR *)GetClassLongPtrW(h, GCLP_MENUNAME);
    CHECK(na && !strcmp(na, "menu name")); CHECK(nw && !wcscmp(nw, L"menu name"));
    CHECK(SetClassLongPtrA(h, GCLP_MENUNAME, (LONG_PTR)"nameA"));
    na = (const char *)GetClassLongPtrA(h, GCLP_MENUNAME); nw = (const WCHAR *)GetClassLongPtrW(h, GCLP_MENUNAME);
    CHECK(na && !strcmp(na, "nameA")); CHECK(nw && !wcscmp(nw, L"nameA"));
    SetClassLongPtrW(h, GCLP_MENUNAME, (LONG_PTR)MAKEINTRESOURCEW(7));
    CHECK(GetClassLongPtrA(h, GCLP_MENUNAME) == 7 && GetClassLongPtrW(h, GCLP_MENUNAME) == 7);
    SetClassLongPtrW(h, GCLP_MENUNAME, (LONG_PTR)L"nameW");
    memset(&ax, 0x55, sizeof ax); ax.cbSize = sizeof ax;
    CHECK(GetClassInfoExA(wx.hInstance, "docgaps585", &ax) && ax.lpszMenuName && !strcmp(ax.lpszMenuName, "nameW") && ax.cbClsExtra == 4
          && ax.hIcon == NULL && ax.hbrBackground == NULL && ax.hIconSm == NULL && !strcmp(ax.lpszClassName, "docgaps585"));
    CHECK(GetClassInfoA(wx.hInstance, "docgaps585", &ca) && ca.lpszMenuName && !strcmp(ca.lpszMenuName, "nameW"));
    CHECK(GetClassInfoExW(wx.hInstance, L"docgaps585", &wx) && wx.lpszMenuName && !wcscmp(wx.lpszMenuName, L"nameW"));

    /* SetWindowLong stores one LONG: its neighbour stays; a bad index fails with ERROR_INVALID_INDEX */
    SetWindowLongA(h, 4, 0x11111111); SetWindowLongA(h, 0, 0x22222222);
    CHECK(GetWindowLongA(h, 4) == 0x11111111 && GetWindowLongA(h, 0) == 0x22222222);
    SetWindowLongW(h, 12, 0x33333333);
    CHECK(GetWindowLongW(h, 12) == 0x33333333);
    FAILS_WITH(SetWindowLongA(h, 14, 1), ERROR_INVALID_INDEX);
    FAILS_WITH(SetWindowLongPtrW(h, 16, 1), ERROR_INVALID_INDEX);
    FAILS_WITH(GetWindowLongA(h, 16), ERROR_INVALID_INDEX);
    DestroyWindow(h);

    WNDCLASSW st, sc = { 0 };
    CHECK(GetClassInfoW(NULL, L"static", &st) && st.cbWndExtra >= (int)sizeof(LONG));
    sc = st; sc.lpfnWndProc = super_static; sc.lpszClassName = L"docgaps585s"; sc.cbWndExtra = st.cbWndExtra + 4; sc.hInstance = GetModuleHandleW(NULL);
    CHECK(RegisterClassW(&sc));
    h = CreateWindowExW(0, L"docgaps585s", L"x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, sc.hInstance, NULL);
    CHECK(h != NULL);
    FAILS_WITH(GetWindowLongA(h, 0), ERROR_INVALID_INDEX);
    FAILS_WITH(SetWindowLongA(h, 0, 1), ERROR_INVALID_INDEX);
    FAILS_WITH(SetWindowLongPtrW(h, 0, 1), ERROR_INVALID_INDEX);
    SetWindowLongA(h, st.cbWndExtra, 4);
    CHECK(GetWindowLongA(h, st.cbWndExtra) == 4);
    CHECK(SendMessageW(h, WM_GETTEXTLENGTH, 0, 0) == 1);   /* the control still works */
    DestroyWindow(h);

    HMENU m = CreateMenu(); HBITMAP hb = CreateBitmap(1, 1, 1, 1, NULL);
    char buf[16] = "zz"; MENUITEMINFOA mi = { sizeof mi };
    CHECK(AppendMenuA(m, MF_BITMAP, 5, (const char *)hb) && AppendMenuA(m, MF_STRING, 6, "abc") && AppendMenuA(m, MF_SEPARATOR, 0, NULL));
    mi.fMask = MIIM_TYPE; mi.dwTypeData = buf; mi.cch = sizeof buf;
    CHECK(GetMenuItemInfoA(m, 0, TRUE, &mi) && (mi.fType & MFT_BITMAP) && mi.dwTypeData == (char *)hb && mi.cch == 0 && mi.hbmpItem == hb);
    CHECK(!strcmp(buf, "zz"));                              /* nothing written through the caller's buffer */
    mi.fMask = MIIM_TYPE | MIIM_STRING; mi.dwTypeData = buf; mi.cch = sizeof buf;
    FAILS_WITH(GetMenuItemInfoA(m, 1, TRUE, &mi), ERROR_INVALID_PARAMETER);
    mi.fMask = MIIM_STRING; mi.dwTypeData = buf; mi.cch = 3;
    CHECK(GetMenuItemInfoA(m, 1, TRUE, &mi) && mi.cch == 2 && !strcmp(buf, "ab"));
    mi.dwTypeData = NULL; mi.cch = 0;
    CHECK(GetMenuItemInfoA(m, 1, TRUE, &mi) && mi.cch == 3);
    mi.fMask = MIIM_TYPE | MIIM_STATE; mi.dwTypeData = buf; mi.cch = sizeof buf;
    CHECK(GetMenuItemInfoA(m, 2, TRUE, &mi) && (mi.fType & MFT_SEPARATOR) && mi.dwTypeData == NULL && mi.cch == 0 && (mi.fState & MFS_GRAYED) == MFS_GRAYED);
    /* a system button (bitmap 1 to 6) stays last */
    CHECK(AppendMenuA(m, MF_BITMAP, SC_CLOSE, (const char *)HBMMENU_MBAR_CLOSE) && AppendMenuA(m, MF_STRING, 9, "late"));
    CHECK(GetMenuItemCount(m) == 5 && GetMenuItemID(m, 3) == 9 && GetMenuItemID(m, 4) == SC_CLOSE);
    DestroyMenu(m); DeleteObject(hb);

    RECT rc = { 0, 0, 10, 10 }; DRAWTEXTPARAMS dp = { 0 }; HDC dc = GetDC(NULL);
    SetLastError(0xdeadbeef);
    CHECK(DrawTextExW((HDC)(ULONG_PTR)0xdeadbeef, (WCHAR *)(ULONG_PTR)0xdeadbeef, 100000, &rc, 0, NULL) == 0 && GetLastError() == 0xdeadbeef);
    CHECK(DrawTextExW((HDC)(ULONG_PTR)0xdeadbeef, NULL, -1, (RECT *)(ULONG_PTR)0xdeadbeef, DT_CALCRECT, NULL) == 0);
    dp.cbSize = (UINT)-1; dp.uiLengthDrawn = 1337;
    CHECK(DrawTextExW(dc, (WCHAR *)L"x", 0, &rc, DT_CALCRECT, &dp) != 0);       /* a count of 0: the line height, before the size check */
    CHECK(DrawTextExW(dc, (WCHAR *)L"", -1, &rc, DT_CALCRECT, &dp) == 0 && dp.uiLengthDrawn == 1337);
    CHECK(DrawTextExW(dc, NULL, -1, &rc, 0, NULL) == 0);
    ReleaseDC(NULL, dc);
}

/* 585 review: classes and window extra bytes */
static DWORD WINAPI reg_thread(void *p) { return RegisterClassA((const WNDCLASSA *)p); }
static WNDPROC super_old;
static LRESULT CALLBACK super_any(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE) SetWindowLongW(h, 0, 1);
    return CallWindowProcW(super_old, h, m, wp, lp);
}
static void test_585_classes(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSA c = { 0 };
    c.lpfnWndProc = DefWindowProcA; c.hInstance = inst; c.lpszClassName = "wild585";
    void *bad_menu = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_menu != NULL && (ULONG_PTR)bad_menu > 0xFFFF);
    if (bad_menu) {
        c.lpszMenuName = (const char *)bad_menu;
        FAILS_WITH(RegisterClassA(&c), ERROR_NOACCESS);
        FAILS_WITH(RegisterClassW((WNDCLASSW *)&c), ERROR_NOACCESS);
        VirtualFree(bad_menu, 0, MEM_RELEASE);
    }
    c.lpszMenuName = "good";
    c.cbWndExtra = -1; FAILS_WITH(RegisterClassA(&c), ERROR_INVALID_PARAMETER);
    c.cbWndExtra = 0x7FFFFFF8; FAILS_WITH(RegisterClassA(&c), ERROR_INVALID_PARAMETER);
    c.cbWndExtra = 0; c.cbClsExtra = -8; FAILS_WITH(RegisterClassA(&c), ERROR_INVALID_PARAMETER);
    c.cbClsExtra = 0; c.cbWndExtra = sizeof(LONG_PTR) + 4;
    HANDLE t = CreateThread(NULL, 0, reg_thread, &c, 0, NULL);   /* user32's lock is free */
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code); CloseHandle(t);
    FAILS_WITH(RegisterClassA(&c), ERROR_CLASS_ALREADY_EXISTS);
    HWND h = CreateWindowA("wild585", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, inst, NULL);
    CHECK(h != NULL);
    char *na = (char *)(ULONG_PTR)GetClassLongPtrA(h, GCLP_MENUNAME);
    CHECK(na && !strcmp(na, "good"));
#ifdef _WIN64
    FAILS_WITH(SetClassLongA(h, GCLP_MENUNAME, 0x12345678), ERROR_INVALID_PARAMETER);
    FAILS_WITH(GetWindowLongPtrA(h, sizeof(LONG_PTR)), ERROR_INVALID_INDEX);          /* only a LONG is left there */
    FAILS_WITH(SetWindowLongPtrW(h, sizeof(LONG_PTR), -1), ERROR_INVALID_INDEX);
#endif
    SetLastError(0);
    CHECK(SetWindowLongW(h, sizeof(LONG_PTR), 5) == 0 && GetLastError() == 0 && GetWindowLongA(h, sizeof(LONG_PTR)) == 5);
    CHECK(SetClassLongA(h, GCLP_MENUNAME, 12) && GetClassLongA(h, GCLP_MENUNAME) == 12 && GetClassLongW(h, GCLP_MENUNAME) == 12);
    FAILS_WITH(UnregisterClassA("wild585", inst), ERROR_CLASS_HAS_WINDOWS);
    DestroyWindow(h);
    CHECK(UnregisterClassA("wild585", inst));
    FAILS_WITH(UnregisterClassW(L"wild585", inst), ERROR_CLASS_DOES_NOT_EXIST);
    static const WCHAR *ctl[] = { L"static", L"button", L"edit", L"combobox", L"msctls_progress32", L"SysListView32" };
    for (int i = 0; i < 6; i++) {
        WNDCLASSW st; WCHAR name[40];
        if (!GetClassInfoW(NULL, ctl[i], &st)) { LoadLibraryW(L"comctl32.dll"); if (!GetClassInfoW(NULL, ctl[i], &st)) continue; }
        h = CreateWindowW(ctl[i], L"x", WS_POPUP | (i == 3 ? CBS_DROPDOWN : 0), 0, 0, 50, 50, NULL, NULL, inst, NULL);
        FAILS_WITH(SetWindowWord(h, 0, 1), ERROR_INVALID_INDEX);
        FAILS_WITH(GetWindowWord(h, 0), ERROR_INVALID_INDEX);
        FAILS_WITH(SetWindowLongW(h, 0, 1), ERROR_INVALID_INDEX);
        FAILS_WITH(SetWindowLongPtrA(h, 0, 1), ERROR_INVALID_INDEX);
        SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"y"); SendMessageW(h, WM_SETFONT, 0, 0);
        DestroyWindow(h);
        super_old = st.lpfnWndProc; st.lpfnWndProc = super_any; wsprintfW(name, L"super585%d", i); st.lpszClassName = name; st.hInstance = inst;
        CHECK(RegisterClassW(&st));
        h = CreateWindowW(name, L"x", WS_POPUP | (i == 3 ? CBS_DROPDOWN : 0), 0, 0, 50, 50, NULL, NULL, inst, NULL);
        CHECK(h != NULL);
        SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"y"); SendMessageW(h, WM_SETFONT, 0, 0);
        DestroyWindow(h); CHECK(UnregisterClassW(name, inst));
    }
}
static void test_585_menus(void)
{
    HMENU m = CreateMenu(), s = CreatePopupMenu(); HBITMAP hb = CreateBitmap(1, 1, 1, 1, NULL);
    MENUITEMINFOA mi = { sizeof mi };
    mi.fMask = MIIM_TYPE | MIIM_ID; mi.fType = MFT_BITMAP; mi.dwTypeData = (char *)hb; mi.wID = 5;
    CHECK(InsertMenuItemA(m, 0, TRUE, &mi));
    memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_TYPE;
    CHECK(GetMenuItemInfoA(m, 0, TRUE, &mi) && (mi.fType & MFT_BITMAP) && !(mi.fType & MFT_SEPARATOR) && mi.hbmpItem == hb);
    mi.fMask = MIIM_TYPE | MIIM_STRING; mi.fType = 0; mi.dwTypeData = (char *)"x";
    FAILS_WITH(InsertMenuItemA(m, 0, TRUE, &mi), ERROR_INVALID_PARAMETER);
    FAILS_WITH(SetMenuItemInfoA(m, 0, TRUE, &mi), ERROR_INVALID_PARAMETER);
    mi.fMask = MIIM_FTYPE; mi.fType = MFT_BITMAP;
    FAILS_WITH(SetMenuItemInfoA(m, 0, TRUE, &mi), ERROR_INVALID_PARAMETER);

    /* ModifyMenu keeps the item's place and check marks, also beside a system button */
    CHECK(AppendMenuA(m, MF_BITMAP, SC_CLOSE, (const char *)HBMMENU_MBAR_CLOSE) && SetMenuItemBitmaps(m, 1, MF_BYPOSITION, hb, hb));
    CHECK(ModifyMenuA(m, 1, MF_BYPOSITION | MF_STRING, 77, "text") && GetMenuItemID(m, 1) == 77 && GetMenuItemCount(m) == 2);
    mi.fMask = MIIM_CHECKMARKS;
    CHECK(GetMenuItemInfoA(m, 1, TRUE, &mi) && mi.hbmpChecked == hb && mi.hbmpUnchecked == hb);

    /* a destroyed submenu: the item keeps its handle */
    CHECK(AppendMenuA(m, MF_POPUP, (UINT_PTR)s, "sub") && AppendMenuA(s, MF_STRING, 88, "in"));
    CHECK(GetMenuState(m, 88, MF_BYCOMMAND) == 0 && ModifyMenuA(m, (UINT)(UINT_PTR)s, MF_POPUP, (UINT_PTR)s, "renamed"));
    SetLastError(0xdead);
    CHECK(!AppendMenuA(s, MF_POPUP, (UINT_PTR)s, "self") && !AppendMenuA(s, MF_POPUP, (UINT_PTR)m, "cycle") && GetMenuItemCount(s) == 1);
    CHECK(DestroyMenu(s) && !IsMenu(s) && GetSubMenu(m, 2) == s);
    mi.fMask = MIIM_SUBMENU;
    CHECK(GetMenuItemInfoA(m, 2, TRUE, &mi) && mi.hSubMenu == s);
    CHECK(GetMenuState(m, 2, MF_BYPOSITION) == (UINT)-1 && GetMenuState(m, 88, MF_BYCOMMAND) == (UINT)-1);
    CHECK(DestroyMenu(m));
    HMENU d[40]; int i;
    for (i = 0; i < 40; i++) d[i] = CreatePopupMenu();
    for (i = 1; i < 40 && AppendMenuA(d[i], MF_POPUP, (UINT_PTR)d[i - 1], "t"); i++) {}
    CHECK(i < 40);
    for (i = 0; i < 40; i++) DestroyMenu(d[i]);
    DeleteObject(hb);
    /* a menu template cut short */
    static const WORD bad[] = { 0, 0, MF_POPUP, 'a', 0, MF_POPUP, 'b', 0, MF_END, 5, 'c', 0, MF_END, 6, 'd', 0 };
    m = LoadMenuIndirectW(bad);
    CHECK(m && GetMenuState(m, 5, MF_BYCOMMAND) == 0); DestroyMenu(m);
}
static void test_585_text(void)
{
    RECT rc = { 0, 0, 100, 100 }, r2 = rc; DRAWTEXTPARAMS dp = { sizeof dp }; HDC dc = GetDC(NULL);
    FAILS_WITH(DrawTextExA((HDC)(ULONG_PTR)0xdeadbeef, (char *)(ULONG_PTR)0xdeadbeef, 100000, &rc, 0, NULL), ERROR_INVALID_HANDLE);
    FAILS_WITH(DrawTextA((HDC)(ULONG_PTR)0xdeadbeef, (char *)(ULONG_PTR)0xdeadbeef, -1, &rc, 0), ERROR_INVALID_HANDLE);
    CHECK(DrawTextA(dc, "x", 0, &rc, DT_CALCRECT) == 0);
    CHECK(DrawTextA(dc, "a\0b", 3, &r2, DT_CALCRECT) && DrawTextA(dc, "a", -1, &rc, DT_CALCRECT) && r2.right > rc.right);
    LONG w = rc.right;
    dp.iLeftMargin = 8; dp.iRightMargin = 3;
    SetRect(&rc, 0, 0, 100, 100);
    CHECK(DrawTextExW(dc, (WCHAR *)L"a", -1, &rc, DT_CALCRECT, &dp) && rc.right == w + 11 && dp.uiLengthDrawn == 1);
    SetRect(&rc, 0, 0, 100, 100); dp.uiLengthDrawn = 0;
    CHECK(DrawTextExA(dc, (char *)"a", -1, &rc, DT_CALCRECT, &dp) && rc.right == w + 11 && dp.uiLengthDrawn == 1);
    dp.cbSize = 4; CHECK(DrawTextExA(dc, (char *)"a", -1, &rc, DT_CALCRECT, &dp) == 0);
    char s[32] = "a long piece of text"; SetRect(&rc, 0, 0, w * 8, 100);
    CHECK(DrawTextExA(dc, s, -1, &rc, DT_CALCRECT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL) && strstr(s, "..."));
    CHECK(GetTabbedTextExtentW((HDC)(ULONG_PTR)0xdeadbeef, L"a\tb", 3, 0, NULL) == 0 && TabbedTextOutW((HDC)(ULONG_PTR)0xdeadbeef, 0, 0, L"a", 1, 0, NULL, 0) == 0);
    ReleaseDC(NULL, dc);
}
static UINT sbm_seen; static int idle_seen; static MDICREATESTRUCTW mdi_seen;
static LRESULT CALLBACK spy_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m >= SBM_SETPOS && m <= SBM_GETSCROLLINFO) { sbm_seen = m; return 3; }
    if (m == WM_NCCREATE && (((CREATESTRUCTW *)lp)->dwExStyle & WS_EX_MDICHILD)) mdi_seen = *(MDICREATESTRUCTW *)((CREATESTRUCTW *)lp)->lpCreateParams;
    if (m == WM_ENTERIDLE && wp == MSGF_MENU) { idle_seen++; EndMenu(); PostMessageW(h, WM_NULL, 0, 0); }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_585_messages(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = spy_proc; wc.lpszClassName = L"spy585"; RegisterClassW(&wc);
    HWND h = CreateWindowW(L"spy585", L"", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    MSG m; SCROLLINFO si = { sizeof si, SIF_ALL };
    int lo, hi;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    /* the scroll functions on a control are messages to it */
    CHECK(GetScrollPos(h, SB_CTL) == 3 && sbm_seen == SBM_GETPOS);
    GetScrollRange(h, SB_CTL, &lo, &hi); CHECK(sbm_seen == SBM_GETRANGE);
    CHECK(SetScrollPos(h, SB_CTL, 5, FALSE) == 3 && sbm_seen == SBM_SETSCROLLINFO);
    CHECK(GetScrollInfo(h, SB_CTL, &si) && sbm_seen == SBM_GETSCROLLINFO);
    sbm_seen = 0; CHECK(SetScrollRange(h, SB_CTL, 0, 9, FALSE) && sbm_seen == SBM_SETSCROLLINFO);
    HWND sb = CreateWindowW(L"scrollbar", L"", WS_CHILD, 0, 0, 50, 20, h, NULL, NULL, NULL);
    CHECK(SetScrollRange(sb, SB_CTL, 2, 9, FALSE) && GetScrollRange(sb, SB_CTL, &lo, &hi) && lo == 2 && hi == 9);
    SetScrollPos(sb, SB_CTL, 5, FALSE); CHECK(SetScrollPos(sb, SB_CTL, 6, FALSE) == 5 && GetScrollPos(sb, SB_CTL) == 6);
    /* a bad MSG pointer: the message goes, the queue still works */
    PostMessageW(h, WM_APP, 0, 0);
    FAILS_WITH(PeekMessageW(NULL, h, WM_APP, WM_APP, PM_REMOVE), ERROR_NOACCESS);
    CHECK(GetMessageW(NULL, h, WM_APP, WM_APP) == -1);
    CHECK(!PeekMessageW(&m, h, WM_APP, WM_APP, PM_REMOVE) && PostMessageW(h, WM_APP, 0, 0) && PeekMessageW(&m, h, WM_APP, WM_APP, PM_REMOVE));
    /* an MDI child (of an MDI client: no other parent takes one) gets an MDICREATESTRUCT with the original values */
    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    HWND mdic = CreateWindowW(L"MDICLIENT", NULL, WS_CHILD, 0, 0, 100, 100, h, NULL, NULL, &ccs);
    HWND kid = CreateWindowExW(WS_EX_MDICHILD, L"spy585", L"t", 0, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, mdic, NULL, NULL, (void *)(LONG_PTR)77);
    CHECK(kid && mdi_seen.lParam == 77 && mdi_seen.x == CW_USEDEFAULT && mdi_seen.cy == CW_USEDEFAULT && mdi_seen.style == 0 && !wcscmp(mdi_seen.szTitle, L"t"));
    CHECK((GetWindowLongW(kid, GWL_STYLE) & (WS_CHILD | WS_CAPTION)) == (WS_CHILD | WS_CAPTION));
    /* an open menu tells its owner that it waits */
    HMENU pm = CreatePopupMenu(); AppendMenuA(pm, MF_STRING, 4, "x");
    TrackPopupMenu(pm, TPM_RETURNCMD, 5, 5, 0, h, NULL);
    CHECK(idle_seen > 0); DestroyMenu(pm);
    DestroyWindow(h);
    char buf[64]; DWORD need = 0;
    HDESK d = GetThreadDesktop(GetCurrentThreadId());
    CHECK(GetUserObjectInformationA(d, UOI_TYPE, buf, sizeof buf, &need) && need == 8);
    FAILS_WITH(GetUserObjectInformationA(d, UOI_TYPE, NULL, 0, &need), ERROR_INSUFFICIENT_BUFFER);
    CHECK(need == 16);
}
/* waits that never ended: GetComboBoxInfo and SetClipboardViewer need no answer from the window's thread,
 * HWND_BOTTOM and 0xFFFF as PeekMessage's window mean thread messages */
static HANDLE go, ready;
static HWND busy_combo; static int idle_flags;
static LRESULT CALLBACK viewer_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DRAWCLIPBOARD) idle_flags = (int)InSendMessageEx(NULL);
    return DefWindowProcW(h, m, wp, lp);
}
static HWND viewer;
static DWORD WINAPI busy_thread(void *p)
{
    (void)p;
    busy_combo = CreateWindowW(L"combobox", L"", WS_POPUP | CBS_DROPDOWN, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    viewer = CreateWindowW(L"viewer585", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetEvent(ready);
    WaitForSingleObject(go, 10000);   /* handles no messages meanwhile */
    MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    DestroyWindow(busy_combo); DestroyWindow(viewer);
    return 0;
}
static DWORD WINAPI wait_calls(void *p)
{
    (void)p;
    COMBOBOXINFO ci = { sizeof ci };
    CHECK(GetComboBoxInfo(busy_combo, &ci) && ci.hwndCombo == busy_combo && ci.hwndList && ci.rcItem.right > 0);
    ci.cbSize = 4;
    CHECK(!GetComboBoxInfo(busy_combo, &ci));
    SetClipboardViewer(viewer);
    return 0;
}
static void test_585_waits(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = viewer_proc; wc.lpszClassName = L"viewer585"; RegisterClassW(&wc);
    go = CreateEventW(NULL, TRUE, FALSE, NULL); ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, busy_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    HANDLE t2 = CreateThread(NULL, 0, wait_calls, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
    SetEvent(go);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
    CHECK(idle_flags & ISMEX_NOTIFY);
    CloseHandle(t); CloseHandle(t2);
    MSG m;
    HWND h = mkwnd(NULL);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
    for (int i = 0; i < 3; i++) {
        HWND f = i == 0 ? HWND_BOTTOM : (HWND)(LONG_PTR)(i == 1 ? -1 : 0xFFFF);
        PostMessageW(h, WM_APP, 0, 0); PostThreadMessageW(GetCurrentThreadId(), WM_APP + 1, 0, 0);
        CHECK(PeekMessageW(&m, f, WM_APP, WM_APP + 1, PM_REMOVE) && !m.hwnd && m.message == WM_APP + 1);
        CHECK(!PeekMessageW(&m, f, WM_APP, WM_APP + 1, PM_REMOVE));
        CHECK(PeekMessageW(&m, h, WM_APP, WM_APP, PM_REMOVE));
    }
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wndproc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"docgaps"; wc.cbWndExtra = 16;
    RegisterClassW(&wc);
    MSG msg;
    if (argc > 1) {
        slow_close = !strcmp(argv[1], "slow");
        refuse_close = !slow_close;
        HWND cw = mkwnd(NULL);
        if (slow_close) SetWindowPos(cw, NULL, 30000, 30000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        printf("%x\n", (unsigned)(ULONG_PTR)cw);
        fflush(stdout);
        SetTimer(NULL, 0, 60000, NULL);   /* never outlives a failed test */
        while (GetMessageW(&msg, NULL, 0, 0) > 0 && (msg.hwnd || msg.message != WM_TIMER)) DispatchMessageW(&msg);
        return 5;
    }
    HMODULE u = GetModuleHandleW(L"user32.dll");
#define G(name) if (!(p##name = (name##_t)(void *)GetProcAddress(u, #name))) { printf("FAIL: no %s\n", #name); return 1; }
    G(CalculatePopupWindowPosition) G(CreateDesktopExW) G(CreateDesktopExA) G(EndTask) G(EvaluateProximityToPolygon) G(GetCIMSSM)
    G(GetUnpredictedMessagePos) G(SetWindowFeedbackSetting) G(GetWindowFeedbackSetting) G(RegisterPointerInputTarget)
    G(UnregisterPointerInputTarget) G(RegisterPointerInputTargetEx) G(UnregisterPointerInputTargetEx)
    G(SetProcessRestrictionExemption) G(SetWindowsHookExAW) G(SoundSentry)

    test_585();
    test_585_classes();
    test_585_menus();
    test_585_text();
    test_585_waits();
    test_585_messages();
    test_popup();
    test_polygon();
    test_feedback();

    HDESK d = pCreateDesktopExW(L"docgaps_w", NULL, NULL, 0, GENERIC_ALL, NULL, 512, NULL), d2;
    CHECK(d != NULL);
    d2 = OpenDesktopW(L"docgaps_w", 0, FALSE, GENERIC_ALL);
    CHECK(d2 != NULL);
    CloseDesktop(d2); CloseDesktop(d);
    d = pCreateDesktopExA("docgaps_a", NULL, NULL, 0, GENERIC_ALL, NULL, 0, NULL);
    CHECK(d && CloseDesktop(d));
    FAILS_WITH(pCreateDesktopExW(L"docgaps_x", NULL, NULL, 0, GENERIC_ALL, NULL, 0, &d), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pCreateDesktopExA("docgaps_x", NULL, NULL, 0, GENERIC_ALL, NULL, 0, &d), ERROR_INVALID_PARAMETER);

    HHOOK hk = pSetWindowsHookExAW(WH_MSGFILTER, filter_hook, NULL, GetCurrentThreadId(), 0);
    CHECK(hk != NULL);
    memset(&msg, 0, sizeof msg);
    msg.message = WM_APP;
    CHECK(CallMsgFilterW(&msg, MSGF_DIALOGBOX) && hook_hits == 1);
    CHECK(UnhookWindowsHookEx(hk));
    FAILS_WITH(pSetWindowsHookExAW(WH_MSGFILTER, NULL, NULL, GetCurrentThreadId(), 0), ERROR_INVALID_FILTER_PROC);
    CHECK(pGetUnpredictedMessagePos() == GetMessagePos());

    MSGSRC src = { 7, 7 };
    CHECK(pGetCIMSSM(&src) && src.deviceType == 0 && src.originId == 0);
    FAILS_WITH(pGetCIMSSM(NULL), ERROR_INVALID_PARAMETER);
    FAILS_WITH(pSoundSentry(), ERROR_NOT_SUPPORTED);   /* Win11 26100 (S145-RP-14): ss=0/50 */
    FAILS_WITH(pSetProcessRestrictionExemption(TRUE), ERROR_ACCESS_DENIED);

    test_endtask(argv[0]);
    printf(fails ? "USER32_DOCGAPS: %d failures\n" : "USER32_DOCGAPS OK\n", fails);
    return fails != 0;
}
