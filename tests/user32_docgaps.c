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

int main(int argc, char **argv)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wndproc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"docgaps";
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
    CHECK(pSoundSentry());
    FAILS_WITH(pSetProcessRestrictionExemption(TRUE), ERROR_ACCESS_DENIED);

    test_endtask(argv[0]);
    printf(fails ? "USER32_DOCGAPS: %d failures\n" : "USER32_DOCGAPS OK\n", fails);
    return fails != 0;
}
