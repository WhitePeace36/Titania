/*
 * sweep136_oracle.c - suite "q1440gui4": the children of another process in a program without a manifest (the group "child"
 * of sweep121_oracle.c had no time for them), and question 90: do the metrics depend on the subsystem version in the PE
 * header? Copies of this program get another version there, which is what link /SUBSYSTEM:WINDOWS,5.02 writes.
 */
#define main main_121
#define groups groups_121
#include "sweep121_oracle.c"
#undef main
#undef groups
typedef struct { int n; struct { char key[56], val[72]; } v[160]; } Vals;
static Vals g_v;
static void val(const char *key, const char *fmt, ...)
{
    va_list ap;
    if (g_v.n >= 160) return;
    snprintf(g_v.v[g_v.n].key, sizeof g_v.v[0].key, "%s", key);
    va_start(ap, fmt); vsnprintf(g_v.v[g_v.n].val, sizeof g_v.v[0].val, fmt, ap); va_end(ap);
    g_v.n++;
}
static MINMAXINFO g_mmi;
static LRESULT CALLBACK mmi_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_GETMINMAXINFO) g_mmi = *(MINMAXINFO *)l; return DefWindowProcW(h, m, w, l); }
static int metrics_main(const char *file)
{
    static const struct { const char *n; DWORD st, ex; } s[] = { { "WS_OVERLAPPEDWINDOW", WS_OVERLAPPEDWINDOW, 0 }, { "WS_CAPTION", WS_CAPTION, 0 }, { "WS_THICKFRAME", WS_THICKFRAME, 0 }, { "WS_OVERLAPPEDWINDOW.WS_EX_TOOLWINDOW", WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW } };
    OSVERSIONINFOW os;
    PF(BOOL, (WINAPI *gv))(OSVERSIONINFOW *) = GET(g_k32, "GetVersionExW");
    BYTE *peb = *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30));
    ULONG *ss = (ULONG *)(peb + (sizeof(void *) == 8 ? 0x128 : 0xB4));      /* ImageSubsystem, major, minor version */
    char k[60];
    WNDCLASSW c;
    MINIMIZEDMETRICS mm;
    HANDLE h;
    DWORD n;
    int i;
    memset(&os, 0, sizeof os); os.dwOSVersionInfoSize = sizeof os; gv(&os);
    val("process", "PEB.ImageSubsystemVersion=%lu.%lu GetVersionEx=%lu.%lu", ss[1], ss[2], os.dwMajorVersion, os.dwMinorVersion);
    for (i = 0; i < 100; i++) { snprintf(k, sizeof k, "GetSystemMetrics.%d", i); val(k, "%d", GetSystemMetrics(i)); }
    for (i = 0; i < 2; i++) {
        NONCLIENTMETRICSW nc;
        BOOL r;
        memset(&nc, 0, sizeof nc); nc.cbSize = i ? 504 : 500; nc.iPaddedBorderWidth = -1;
        SetLastError(SEED);
        r = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, nc.cbSize, &nc, 0);
        snprintf(k, sizeof k, "SPI_GETNONCLIENTMETRICS.%d", i ? 504 : 500);
        val(k, "%d/%ld border=%d caption=%dx%d smcaption=%dx%d padded=%d", r, last(), nc.iBorderWidth, nc.iCaptionWidth, nc.iCaptionHeight, nc.iSmCaptionWidth, nc.iSmCaptionHeight, nc.iPaddedBorderWidth);
        snprintf(k, sizeof k, "SPI_GETNONCLIENTMETRICS.%d.scroll_menu", i ? 504 : 500);
        val(k, "scroll=%dx%d menu=%dx%d", nc.iScrollWidth, nc.iScrollHeight, nc.iMenuWidth, nc.iMenuHeight);
        if (r) {
            HDC dc = GetDC(NULL);
            TEXTMETRICW tm;
            memset(&tm, 0, sizeof tm);
            SelectObject(dc, CreateFontIndirectW(&nc.lfCaptionFont));
            GetTextMetricsW(dc, &tm);
            snprintf(k, sizeof k, "GetTextMetricsW.lfCaptionFont.%d", i ? 504 : 500);
            val(k, "ave=%ld height=%ld lfHeight=%ld lfWeight=%ld face=%.12ls", tm.tmAveCharWidth, tm.tmHeight, nc.lfCaptionFont.lfHeight, nc.lfCaptionFont.lfWeight, nc.lfCaptionFont.lfFaceName);
            ReleaseDC(NULL, dc);
        }
    }
    memset(&c, 0, sizeof c); c.lpfnWndProc = mmi_proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440mmi"; RegisterClassW(&c);
    for (i = 0; i < 4; i++) {
        RECT r = { 0, 0, 0, 0 }, w, cl;
        HWND hw;
        AdjustWindowRectEx(&r, s[i].st, FALSE, s[i].ex);
        snprintf(k, sizeof k, "AdjustWindowRectEx.%s", s[i].n); val(k, "%ld,%ld,%ld,%ld", r.left, r.top, r.right, r.bottom);
        hw = CreateWindowExW(s[i].ex, L"q1440mmi", L"", s[i].st, 10, 10, 300, 200, NULL, NULL, c.hInstance, NULL);
        memset(&g_mmi, 0x55, sizeof g_mmi);
        MoveWindow(hw, 0, 0, 1, 1, FALSE);
        snprintf(k, sizeof k, "WM_GETMINMAXINFO.%s", s[i].n); val(k, "min=%ldx%ld max=%ldx%ld maxsize=%ldx%ld maxpos=%ld,%ld", g_mmi.ptMinTrackSize.x, g_mmi.ptMinTrackSize.y, g_mmi.ptMaxTrackSize.x, g_mmi.ptMaxTrackSize.y, g_mmi.ptMaxSize.x, g_mmi.ptMaxSize.y, g_mmi.ptMaxPosition.x, g_mmi.ptMaxPosition.y);
        GetWindowRect(hw, &w); GetClientRect(hw, &cl);
        snprintf(k, sizeof k, "after_MoveWindow_1x1.%s", s[i].n); val(k, "window=%ldx%ld client=%ldx%ld", w.right - w.left, w.bottom - w.top, cl.right, cl.bottom);
        DestroyWindow(hw);
    }
    memset(&mm, 0, sizeof mm); mm.cbSize = sizeof mm;
    i = SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof mm, &mm, 0);
    val("SPI_GETMINIMIZEDMETRICS", "%d width=%d horz=%d vert=%d arrange=%X", i, mm.iWidth, mm.iHorzGap, mm.iVertGap, mm.iArrange);
    h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, &g_v, sizeof g_v, &n, NULL);
    CloseHandle(h);
    return 0;
}
static int with_version(const WCHAR *to, WORD major, WORD minor)
{
    DWORD off = 0, n = 0;
    WORD v[2];
    int ok;
    HANDLE h;
    if (!CopyFileW(g_exe[0], to, FALSE)) return 0;
    SetFileAttributesW(to, FILE_ATTRIBUTE_NORMAL);
    h = CreateFileW(to, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(h, 0x3C, NULL, FILE_BEGIN);
    ok = ReadFile(h, &off, 4, &n, NULL) && n == 4;
    v[0] = major; v[1] = minor;
    SetFilePointer(h, (LONG)off + 24 + 48, NULL, FILE_BEGIN);      /* MajorSubsystemVersion, the same place in PE32 and PE32+ */
    ok = ok && WriteFile(h, v, 4, &n, NULL);
    CloseHandle(h);
    return ok;
}
static void grp_metrics(int arg)
{
    static const WORD ver[][2] = { { 0, 0 }, { 5, 1 }, { 6, 0 }, { 10, 0 } };
    static Vals r[4];
    WCHAR me[MAX_PATH];
    DWORD code[4] = { 0 }, e[4] = { 0 };
    WORD v0[2];
    int i, k;
    (void)arg;
    v0[0] = sizeof(void *) == 8 ? 5 : 4; v0[1] = sizeof(void *) == 8 ? 2 : 0;
    GetModuleFileNameW(NULL, me, MAX_PATH); wcscpy(g_exe[0], me);
    for (i = 0; i < 4; i++) {
        WCHAR p[MAX_PATH], o[MAX_PATH], n[20], cmd[2 * MAX_PATH + 30];
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        HANDLE h;
        DWORD got = 0;
        _snwprintf(n, 20, L"sv%d.exe", i); path_in(p, n); _snwprintf(n, 20, L"sv%d.bin", i); path_in(o, n);
        with_version(p, i ? ver[i][0] : v0[0], i ? ver[i][1] : v0[1]);
        _snwprintf(cmd, 2 * MAX_PATH + 30, L"\"%ls\" metrics \"%ls\"", p, o);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        SetLastError(0);
        if (CreateProcessW(p, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { if (WaitForSingleObject(pi.hProcess, 6000)) TerminateProcess(pi.hProcess, 99); GetExitCodeProcess(pi.hProcess, &code[i]); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } else e[i] = GetLastError();
        h = CreateFileW(o, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) { ReadFile(h, &r[i], sizeof r[i], &got, NULL); CloseHandle(h); }
        INFO(i == 0 ? "start.v_old" : i == 1 ? "start.v5.1" : i == 2 ? "start.v6.0" : "start.v10.0", "version=%u.%u CreateProcess_error=%lu exit_code=%lX values=%d", i ? ver[i][0] : v0[0], i ? ver[i][1] : v0[1], e[i], code[i], r[i].n);
    }
    for (k = 0; k < r[2].n; k++) {
        if (!CASE("%s", r[2].v[k].key)) continue;
        g_ret = !strcmp(r[0].v[k].val, r[2].v[k].val); g_err = SEED; g_exc = 0;     /* 1: the old version and 6.0 are the same */
        ROW("v%u.%u: %s | v5.1: %s | v6.0: %s | v10.0: %s", v0[0], v0[1], r[0].v[k].val, r[1].v[k].val, r[2].v[k].val, r[3].v[k].val);
    }
}
/* question 93: which bits can SetWindowLongW(GWL_EXSTYLE) change */
static void grp_exstyle(int arg)
{
    enum { T = WS_EX_TRANSPARENT, L = WS_EX_LAYERED };
    static const struct { const char *n; DWORD ex; } from[] = { { "NRB_LAYERED_TRANSPARENT", NRB | L | T }, { "NRB_TRANSPARENT", NRB | T }, { "NRB_LAYERED", NRB | L }, { "NRB", NRB }, { "LAYERED_TRANSPARENT", L | T }, { "none", 0 } };
    static const struct { const char *n; DWORD ex; } to[] = { { "0", 0 }, { "NRB_TRANSPARENT", NRB | T }, { "NRB", NRB }, { "TRANSPARENT", T }, { "NRB_LAYERED_TRANSPARENT", NRB | L | T } };
    int c, i, k, v;
    (void)arg;
    gui_init();
    for (c = 0; c < 2; c++) for (v = 0; v < 2; v++) for (i = 0; i < 6; i++) for (k = 0; k < 5; k++) {
        HWND p, h;
        DWORD e, was;
        if (!CASE("%s.%s.%s.set_%s", c ? "top_level" : "child", v ? "visible" : "hidden", from[i].n, to[k].n)) continue;
        p = CreateWindowExW(WS_EX_TOOLWINDOW, L"q1440quiet", L"", WS_POPUP | (v ? WS_VISIBLE : 0), 10, 10, 200, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
        SetLastError(SEED);
        h = CreateWindowExW(from[i].ex, L"q1440quiet", L"", (c ? WS_POPUP : WS_CHILD) | (v ? WS_VISIBLE : 0), 20, 20, 60, 60, c ? NULL : p, NULL, GetModuleHandleW(NULL), NULL);
        e = GetLastError();
        was = (DWORD)GetWindowLongW(h, GWL_EXSTYLE);
        CALL((DWORD)SetWindowLongW(h, GWL_EXSTYLE, (LONG)to[k].ex));
        ROW("window=%d/%lX returned=%lX style: before=%lX afterwards=%lX", h != NULL, h ? 0 : e, (DWORD)g_ret, was, (DWORD)GetWindowLongW(h, GWL_EXSTYLE));
        if (h) DestroyWindow(h);
        DestroyWindow(p);
    }
}
static const Group groups[] = { { "metrics", grp_metrics, 0, 0, 25000 }, { "manifest", grp_manifest, 0, 0, 5000 }, { "exstyle.aware", grp_exstyle, 0, 2, 10000 }, { "exstyle.unaware", grp_exstyle, 0, 1, 10000 }, { "child.unaware", grp_child, 0, 1, 60000 } };
int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "helper")) return helper_main(argv);
    if (argc == 3 && !strcmp(argv[1], "metrics")) { g_k32 = GetModuleHandleW(L"kernel32.dll"); return metrics_main(argv[2]); }
    return frame_main(argc, argv, groups, 5, "q1440gui4");
}
