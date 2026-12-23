/*
 * sweep299_oracle.c - suite "q1440misc7": contexts with unusual flags (WWF-6), fibers (PB-8, FSB-1), how flashing ends (RT2-3-T), clicks on a child of
 *   another thread that answers HTTRANSPARENT (WHL-8), HID button ranges (CTRL-1440-6), waveOutSetVolume without a device (SNU-8), C runtime paths and
 *   numbers in UTF-8 locales (PSTART-8, CRTN-10). Frame and output: q1440.h.
 */
#define grp_own unused_own
#define main unused_main
#include "sweep277_oracle.c"
#undef main
#undef grp_own
#include <mmsystem.h>
#include <setupapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "setupapi.lib")
#endif
/* ==== contexts ==== */
static BYTE f_room[0x20000];
static void __cdecl f_landing(void) { SAY(" | went to the new address"); get("get", GetCurrentThread()); put_row(); NEXT_PROCESS(); }
static void grp_flags(int arg)
{
    static const struct { const char *n; DWORD f; } fl[] = { { "own_arch_10_and_EXCEPTION_REQUEST", ARCH | 0x10 | 0x40000000 }, { "own_arch_10_and_EXCEPTION_ACTIVE", ARCH | 0x10 | 0x08000000 }, { "own_arch_10_and_SERVICE_ACTIVE", ARCH | 0x10 | 0x10000000 }, { "own_arch_10_and_REPORTING", ARCH | 0x10 | 0x80000000 }, { "other_arch_10_and_EXCEPTION_REQUEST", OTHER | 0x10 | 0x40000000 }, { "other_arch_10_and_REPORTING", OTHER | 0x10 | 0x80000000 }, { "10_and_EXCEPTION_REQUEST", 0x10 | 0x40000000 }, { "10_and_REPORTING", 0x10 | 0x80000000 }, { "10_alone", 0x10 }, { "own_arch_10", ARCH | 0x10 }, { "own_arch_alone", ARCH }, { "other_arch_alone", OTHER }, { "0", 0 }, { "own_arch_1", ARCH | 1 }, { "1_alone", 1 }, { "other_arch_1", OTHER | 1 }, { "both_archs_1F", ARCH | OTHER | 0x1F } }; int i, k, z; (void)arg;
    for (z = 0; z < 2; z++) for (k = 0; k < 3; k++) for (i = 0; i < 17; i++) if (CASE("%s.%s.%s", k == 0 ? "NtContinue" : k == 1 ? "SetThreadContext" : "RtlRestoreContext", fl[i].n, z ? "Dr7_0" : "Dr7_armed")) {
        static ALIGNED(16) CONTEXT c; PF(NTS, (WINAPI *cont))(CONTEXT *, BOOLEAN) = GET(g_nt, "NtContinue"); PF(void, (WINAPI *rest))(CONTEXT *, EXCEPTION_RECORD *) = GET(g_nt, "RtlRestoreContext"); ULONG_PTR sp = ((ULONG_PTR)f_room + sizeof f_room - 0x400) & ~(ULONG_PTR)15;
        o_[0] = 0; memset(&c, 0, sizeof c); c.ContextFlags = DRF; c.Dr0 = (ULONG_PTR)vb; c.Dr7 = 0xD0001; SetThreadContext(GetCurrentThread(), &c); memset(&c, 0, sizeof c); c.ContextFlags = ARCH | 0xF; GetThreadContext(GetCurrentThread(), &c); c.PCREG = (ULONG_PTR)f_landing;
#ifdef _WIN64
        c.Rsp = sp - 8;
#else
        c.Esp = (DWORD)sp - 4;
#endif
        c.Dr0 = (ULONG_PTR)va; c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = 0; c.Dr7 = z ? 0 : 0xD0001; c.ContextFlags = fl[i].f;
        if (k == 0) SAY("came back %08lX", cont(&c, FALSE)); else if (k == 1) { BOOL ok; SetLastError(0); ok = SetThreadContext(GetCurrentThread(), &c); SAY("returned %d/%lu", ok, GetLastError()); } else if (rest) { rest(&c, NULL); SAY("came back"); } else SAY("no such function");
        get("get", GetCurrentThread()); put_row(); NEXT_PROCESS(); }
}
/* ==== fibers ==== */
static void *b_main, *b_fib; static DWORD b_fls; static char b_text[1500]; static int b_how;
static void b_where(const char *w)
{
    NT_TIB *t = (NT_TIB *)NtCurrentTeb(); char x; sprintf(b_text + strlen(b_text), " | %s: on the %s stack, GetCurrentFiber=%s", w, (char *)&x >= (char *)t->StackLimit && (char *)&x < (char *)t->StackBase ? "current" : "other", GetCurrentFiber() == b_fib ? "the fiber" : GetCurrentFiber() == b_main ? "the thread's own" : GetCurrentFiber() == NULL ? "0" : (ULONG_PTR)GetCurrentFiber() == 0x1E00 ? "1E00" : "another");
#ifndef _WIN64
    { EXCEPTION_REGISTRATION_RECORD *r = t->ExceptionList; int n = 0; strcat(b_text, " list:"); while (r != (void *)-1 && n++ < 10) { HMODULE m = NULL; char p[MAX_PATH] = "", *b; if (IsBadReadPtr(r, 8)) { strcat(b_text, " bad"); return; } GetModuleHandleExW(6, (const WCHAR *)r->Handler, &m); if (m) GetModuleFileNameA(m, p, MAX_PATH); b = strrchr(p, '\\'); sprintf(b_text + strlen(b_text), " %s@%lX", !m ? "?" : m == GetModuleHandleW(NULL) ? "the_program" : b ? b + 1 : p, (unsigned long)((BYTE *)t->StackBase - (BYTE *)r)); r = r->Next; } strcat(b_text, " end"); }
#endif
}
static void WINAPI b_cb(void *p) { char w[60]; sprintf(w, "FLS callback(%d)", (int)(ULONG_PTR)p); b_where(w); }
static void WINAPI b_run(void *p) { (void)p; FlsSetValue(b_fls, (void *)2); b_where("fiber"); if (b_how == 0) ExitThread(3); if (b_how == 1) return; if (b_how == 2) { SwitchToFiber(b_main); } }
static DWORD WINAPI b_thread(void *p) { (void)p; b_main = ConvertThreadToFiber(NULL); FlsSetValue(b_fls, (void *)1); b_fib = CreateFiber(0, b_run, NULL); SwitchToFiber(b_fib); b_where("back"); if (b_how == 2) DeleteFiber(b_fib); if (b_how == 3) ConvertFiberToThread(); return 4; }
typedef void (__cdecl *trans_t)(unsigned, void *); static void __cdecl tr_a(unsigned c, void *p) { (void)c; (void)p; } static void __cdecl tr_b(unsigned c, void *p) { (void)c; (void)p; }
static void *e_get, *e_main; static char e_text[600];
static const char *e_name(void *p) { return !p ? "0" : p == (void *)tr_a ? "A" : p == (void *)tr_b ? "B" : "its own"; }
static void *e_set(void *n) { return ((void *(__cdecl *)(void *))e_get)(n); }
static void WINAPI e_fiber(void *p) { (void)p; sprintf(e_text + strlen(e_text), " new fiber: set(B) gives %s;", e_name(e_set((void *)tr_b))); SwitchToFiber(e_main); sprintf(e_text + strlen(e_text), " fiber again: set(B) gives %s;", e_name(e_set((void *)tr_b))); SwitchToFiber(e_main); }
static void grp_fibers(int arg)
{
    static const char *const w[] = { "ExitThread_on_the_fiber", "the_fiber_returns", "back_and_DeleteFiber" }; int i, k; (void)arg;
    for (i = 0; i < 3; i++) if (CASE("FLS.%s", w[i])) { HANDLE t; DWORD x = 0; b_how = i; b_text[0] = 0; b_fls = FlsAlloc(b_cb); t = CreateThread(NULL, 0, b_thread, NULL, 0, NULL); if (WaitForSingleObject(t, 3000)) strcat(b_text, " | HUNG"); GetExitCodeThread(t, &x); CALL(1); ROW("exit code %lu%s", x, b_text); NEXT_PROCESS(); }
    for (k = 0; k < 3; k++) for (i = 0; i < 3; i++) if (CASE("%s.%s", k == 0 ? "msvcrt.dll" : k == 1 ? "ucrtbase.dll" : "vcruntime140.dll", i == 0 ? "_set_se_translator" : i == 1 ? "set_terminate" : "set_unexpected")) {
        static const char *const nm[2][3] = { { "?_set_se_translator@@YAP6AXIPEAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z", "?set_terminate@@YAP6AXXZP6AXXZ@Z", "?set_unexpected@@YAP6AXXZP6AXXZ@Z" }, { "?_set_se_translator@@YAP6AXIPAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z", "?set_terminate@@YAP6AXXZP6AXXZ@Z", "?set_unexpected@@YAP6AXXZP6AXXZ@Z" } }, *const pl[] = { "_set_se_translator", "set_terminate", "set_unexpected" }; HMODULE m = LoadLibraryW(k == 0 ? L"msvcrt.dll" : k == 1 ? L"ucrtbase.dll" : L"vcruntime140.dll"); void *f; e_get = m ? GET(m, nm[sizeof(void *) == 4][i]) : NULL; if (!e_get && m) e_get = GET(m, pl[i]); if (!e_get) { SKIPROW(m ? "no_function" : "no_dll"); continue; }
        e_text[0] = 0; e_main = ConvertThreadToFiber(NULL); f = CreateFiber(0, e_fiber, NULL); sprintf(e_text, "set(A) gives %s;", e_name(e_set((void *)tr_a))); SwitchToFiber(f); sprintf(e_text + strlen(e_text), " back: set(A) gives %s;", e_name(e_set((void *)tr_a))); SwitchToFiber(f); sprintf(e_text + strlen(e_text), " back: set(A) gives %s", e_name(e_set((void *)tr_a))); CALL(1); ROW("%s", e_text); NEXT_PROCESS(); }
}
/* ==== windows ==== */
static char m_log[1500]; static DWORD m_t0; static HWND m_top, m_child; static int m_transparent;
static LRESULT CALLBACK m_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCACTIVATE && m_t0 && strlen(m_log) < 1300) sprintf(m_log + strlen(m_log), " %lu:%d", (GetTickCount() - m_t0 + 50) / 100, (int)w);
    if (m == WM_NCHITTEST && h == m_child && m_transparent) return HTTRANSPARENT;
    if ((m == WM_LBUTTONDOWN || m == WM_LBUTTONUP || m == WM_MOUSEMOVE || m == WM_MOUSEWHEEL || m == WM_SETCURSOR || m == WM_MOUSEACTIVATE || m == WM_PARENTNOTIFY) && !m_t0 && strlen(m_log) < 1300) { sprintf(m_log + strlen(m_log), " %s%s:%s", h == m_top ? "parent" : h == m_child ? "child" : "other_window", GetWindowThreadProcessId(h, NULL) == GetCurrentThreadId() ? "" : "(on a foreign thread)", m == WM_LBUTTONDOWN ? "DOWN" : m == WM_LBUTTONUP ? "UP" : m == WM_MOUSEMOVE ? "MOVE" : m == WM_MOUSEWHEEL ? "WHEEL" : m == WM_SETCURSOR ? "SETCURSOR" : m == WM_MOUSEACTIVATE ? "MOUSEACTIVATE" : "PARENTNOTIFY"); if (m == WM_LBUTTONDOWN || m == WM_MOUSEWHEEL) sprintf(m_log + strlen(m_log), "(%d,%d)", (short)LOWORD(l), (short)HIWORD(l)); if (m == WM_MOUSEWHEEL) return 0; }
    return DefWindowProcW(h, m, w, l);
}
static HWND m_make(DWORD style, HWND parent, int x, int y, int cx, int cy) { static int reg; WNDCLASSW c; if (!reg++) { memset(&c, 0, sizeof c); c.lpfnWndProc = m_proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440m"; c.hCursor = LoadCursorW(NULL, (WCHAR *)IDC_ARROW); RegisterClassW(&c); } return CreateWindowExW(parent ? 0 : WS_EX_TOPMOST, L"q1440m", L"x", style | WS_VISIBLE, x, y, cx, cy, parent, NULL, GetModuleHandleW(NULL), NULL); }
static void m_pump(DWORD ms) { MSG m; DWORD t = GetTickCount(); do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (!m_t0 && (m.message == WM_LBUTTONDOWN || m.message == WM_MOUSEWHEEL) && strlen(m_log) < 1300) sprintf(m_log + strlen(m_log), " [%s thread retrieves %s for the %s]", GetWindowThreadProcessId(m_top, NULL) == GetCurrentThreadId() ? "parent's" : "child's", m.message == WM_LBUTTONDOWN ? "DOWN" : "WHEEL", m.hwnd == m_top ? "parent" : m.hwnd == m_child ? "child" : "other window"); DispatchMessageW(&m); } MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT); } while (GetTickCount() - t < ms); }
static DWORD WINAPI m_thread(void *p) { m_child = m_make((int)(ULONG_PTR)p == 2 ? WS_POPUP : WS_CHILD, (int)(ULONG_PTR)p == 2 ? NULL : m_top, (int)(ULONG_PTR)p == 2 ? 150 : 50, (int)(ULONG_PTR)p == 2 ? 150 : 50, 100, 100); for (;;) m_pump(1000); return 0; }
static void grp_flash(int arg)
{
    static const struct { const char *n; DWORD f; UINT c; DWORD t; int after; } c[] = { { "ALL_TIMER.count_3.200_ms", FLASHW_ALL | FLASHW_TIMER, 3, 200 }, { "ALL_TIMER.count_1.200_ms", FLASHW_ALL | FLASHW_TIMER, 1, 200 }, { "ALL_TIMER.count_0.200_ms", FLASHW_ALL | FLASHW_TIMER, 0, 200 }, { "ALL_TIMER.count_2.200_ms", FLASHW_ALL | FLASHW_TIMER, 2, 200 }, { "ALL.count_3.200_ms", FLASHW_ALL, 3, 200 }, { "ALL.count_4.200_ms", FLASHW_ALL, 4, 200 }, { "ALL.count_1.200_ms", FLASHW_ALL, 1, 200 }, { "ALL.count_0.200_ms", FLASHW_ALL, 0, 200 }, { "CAPTION_TIMER.count_3.200_ms", FLASHW_CAPTION | FLASHW_TIMER, 3, 200 }, { "TRAY_TIMER.count_3.200_ms", FLASHW_TRAY | FLASHW_TIMER, 3, 200 }, { "ALL_TIMERNOFG.count_3.200_ms.activated_after_1_s", FLASHW_ALL | FLASHW_TIMERNOFG, 3, 200, 1 }, { "ALL_TIMERNOFG.count_0.200_ms.activated_after_1_s", FLASHW_ALL | FLASHW_TIMERNOFG, 0, 200, 1 }, { "ALL_TIMER.count_3.timeout_0", FLASHW_ALL | FLASHW_TIMER, 3, 0 }, { "ALL_TIMER.count_0.STOP_after_1_s", FLASHW_ALL | FLASHW_TIMER, 0, 200, 2 }, { "ALL_TIMER.count_0.FlashWindow_TRUE_after_1_s", FLASHW_ALL | FLASHW_TIMER, 0, 200, 3 }, { "ALL_TIMER.count_0.FlashWindow_FALSE_after_1_s", FLASHW_ALL | FLASHW_TIMER, 0, 200, 4 } }; int i, s; (void)arg;
    INFO("caret", "GetCaretBlinkTime=%u", GetCaretBlinkTime());
    for (s = 0; s < 2; s++) for (i = 0; i < 16; i++) if (CASE("FlashWindowEx.%s.%s", s ? "active_window" : "inactive_window", c[i].n)) { FLASHWINFO f; HWND w, o; int r2 = -1, fg; if (s && i > 5) { SKIPROW("not_asked"); continue; } m_t0 = 0; w = m_make(WS_OVERLAPPEDWINDOW, NULL, 100, 100, 200, 100); o = m_make(WS_OVERLAPPEDWINDOW, NULL, 400, 100, 200, 100); SetForegroundWindow(s ? w : o); m_pump(120); fg = GetForegroundWindow() == (s ? w : o); m_log[0] = 0; m_t0 = GetTickCount(); f.cbSize = sizeof f; f.hwnd = w; f.dwFlags = c[i].f; f.uCount = c[i].c; f.dwTimeout = c[i].t; CALL(FlashWindowEx(&f)); { LONGLONG r = g_ret; DWORD e = g_err; if (c[i].after) { m_pump(1000); strcat(m_log, " ||"); if (c[i].after == 1) SetForegroundWindow(w); else if (c[i].after == 2) { f.dwFlags = FLASHW_STOP; r2 = FlashWindowEx(&f); } else r2 = FlashWindow(w, c[i].after == 3); m_pump(900); } else m_pump(i == 12 ? 2500 : 1700); g_ret = r; g_err = e; } m_t0 = 0; ROW("foreground as wanted=%d second=%d WM_NCACTIVATE at 100 ms steps:%s", fg, r2, m_log); DestroyWindow(w); DestroyWindow(o); m_pump(20); }
}
static void grp_transparent(int arg)
{
    int i, k; (void)arg;
    for (i = 0; i < 6; i++) for (k = 0; k < 2; k++) if (CASE("%s.%s", i == 0 ? "child_same_thread_HTTRANSPARENT" : i == 1 ? "child_of_another_thread_HTTRANSPARENT" : i == 2 ? "top_window_of_another_thread_HTTRANSPARENT_over_ours" : i == 3 ? "child_of_another_thread_HTCLIENT" : i == 4 ? "STATIC_child_of_another_thread" : "top_window_same_thread_HTTRANSPARENT_over_ours", k ? "wheel" : "click")) {
        INPUT in[2]; int n = 0; HWND at; POINT p = { 200, 200 }; m_t0 = 0; m_transparent = i != 3; m_child = NULL; m_top = m_make(WS_POPUP, NULL, 100, 100, 200, 200); if (i == 0) m_child = m_make(WS_CHILD, m_top, 50, 50, 100, 100); else if (i == 5) m_child = m_make(WS_POPUP, NULL, 150, 150, 100, 100); else if (i == 4) { m_child = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE, 50, 50, 100, 100, m_top, NULL, NULL, NULL); } else { CreateThread(NULL, 0, m_thread, (void *)(ULONG_PTR)i, 0, NULL); while (!m_child) m_pump(10); }
        SetForegroundWindow(m_top); SetFocus(m_top); m_pump(200); SetCursorPos(200, 200); m_pump(200); at = WindowFromPoint(p); m_log[0] = 0; memset(in, 0, sizeof in); in[0].type = in[1].type = INPUT_MOUSE; if (k) { in[0].mi.dwFlags = MOUSEEVENTF_WHEEL; in[0].mi.mouseData = 120; n = 1; } else { in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP; n = 2; } CALL(SendInput((UINT)n, in, sizeof *in)); m_pump(400); ROW("WindowFromPoint=%s;%s", at == m_top ? "parent" : at == m_child ? "child" : "another", m_log); NEXT_PROCESS(); }
}
/* ==== devices ==== */
static void grp_hid(int arg)
{
    HMODULE h = LoadLibraryW(L"hid.dll"); PF(BOOLEAN, (WINAPI *pp))(HANDLE, void **) = h ? GET(h, "HidD_GetPreparsedData") : NULL; PF(NTS, (WINAPI *caps))(void *, void *) = h ? GET(h, "HidP_GetCaps") : NULL; PF(NTS, (WINAPI *bc))(int, void *, USHORT *, void *) = h ? GET(h, "HidP_GetButtonCaps") : NULL; PF(NTS, (WINAPI *vc_))(int, void *, USHORT *, void *) = h ? GET(h, "HidP_GetValueCaps") : NULL; static const GUID g = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0, 0x11, 0x11, 0, 0, 0x30 } }; HDEVINFO s = SetupDiGetClassDevsW(&g, NULL, NULL, 0x12); SP_DEVICE_INTERFACE_DATA d; int i, j, t; (void)arg; d.cbSize = sizeof d;
    for (i = 0; i < 8; i++) if (CASE("device_%d", i)) { static BYTE b[2000], c[200], u[72 * 40]; SP_DEVICE_INTERFACE_DETAIL_DATA_W *x = (void *)b; HANDLE f; void *p = NULL; o_[0] = 0; if (!SetupDiEnumDeviceInterfaces(s, NULL, &g, (DWORD)i, &d)) { CALL(0); ROW("no more devices"); continue; } x->cbSize = sizeof(void *) == 8 ? 8 : 6; SetupDiGetDeviceInterfaceDetailW(s, &d, x, sizeof b, NULL, NULL); f = CreateFileW(x->DevicePath, 0, 3, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE || !pp(f, &p)) { CALL(1); ROW("cannot be opened: %lu", GetLastError()); continue; } caps(p, c); SAY("usage %02X/%02X report lengths in %u out %u;", *(USHORT *)(c + 2), *(USHORT *)c, *(USHORT *)(c + 4), *(USHORT *)(c + 6)); for (t = 0; t < 3; t++) { USHORT n = 40; memset(u, 0xCC, sizeof u); if (bc(t, u, &n, p) == 0x00110000) for (j = 0; j < n && j < 6; j++) { BYTE *q = u + j * 72; SAY(" button cap type %d: page %02X report id %u range=%d ReportCount=%u bytes 16-19 %02X%02X%02X%02X usages %u-%u;", t, *(USHORT *)q, q[2], q[12], *(USHORT *)(q + 16), q[16], q[17], q[18], q[19], *(USHORT *)(q + 56), *(USHORT *)(q + 58)); } n = 40; memset(u, 0xCC, sizeof u); if (vc_(t, u, &n, p) == 0x00110000) for (j = 0; j < n && j < 4; j++) { BYTE *q = u + j * 72; SAY(" value cap type %d: page %02X range=%d BitSize=%u ReportCount=%u;", t, *(USHORT *)q, q[12], *(USHORT *)(q + 18), *(USHORT *)(q + 20)); } } CloseHandle(f); CALL(1); ROW("%s", o_); }
    for (i = 0; i < 6; i++) if (CASE("%s", i == 0 ? "waveOutSetVolume.device_0" : i == 1 ? "waveOutSetVolume.WAVE_MAPPER" : i == 2 ? "waveOutSetVolume.device_7" : i == 3 ? "waveOutGetVolume.device_0" : i == 4 ? "waveOutGetVolume.WAVE_MAPPER" : "waveOutGetVolume.no_pointer")) { DWORD v = 0x12345678; CALL(i < 3 ? waveOutSetVolume((HWAVEOUT)(LONG_PTR)(i == 0 ? 0 : i == 1 ? -1 : 7), 0x80008000) : waveOutGetVolume((HWAVEOUT)(LONG_PTR)(i == 4 ? -1 : 0), i == 5 ? NULL : &v)); ROW("devices=%u volume=%08lX", waveOutGetNumDevs(), v); }
}
/* ==== C runtime ==== */
static void grp_crt(int arg)
{
    static const char *const loc[] = { "C", ".UTF8", "en-US.UTF-8", "fa-IR.UTF-8", "ps-AF.UTF-8", "German_Germany.1252" }, *const pn[] = { "ED_A0_80", "FF", "C3_at_the_end", "valid_C3_A4", "ED_A0_80_ED_B0_80" }, *const pt[] = { "q\xED\xA0\x80", "q\xFF", "q\xC3", "q\xC3\xA4", "q\xED\xA0\x80\xED\xB0\x80" }; int i, k, j; (void)arg;
    for (i = 0; i < 6; i++) for (k = 0; k < 5; k++) for (j = 0; j < 4; j++) if (CASE("ucrtbase.%s.%s.%s", j == 0 ? "fopen_w" : j == 1 ? "_open_creat" : j == 2 ? "_mkdir" : "_access", loc[i], pn[k])) { HMODULE m = LoadLibraryW(L"ucrtbase.dll"); PF(char *, (__cdecl *sl))(int, const char *) = GET(m, "setlocale"); PF(void *, (__cdecl *fo))(const char *, const char *) = GET(m, "fopen"); PF(int, (__cdecl *fc))(void *) = GET(m, "fclose"); PF(int, (__cdecl *op))(const char *, int, ...) = GET(m, "_open"); PF(int, (__cdecl *cl))(int) = GET(m, "_close"); PF(int, (__cdecl *mk))(const char *) = GET(m, "_mkdir"); PF(int, (__cdecl *ac))(const char *, int) = GET(m, "_access"); PF(int *, (__cdecl *en))(void) = GET(m, "_errno"); WCHAR sub[MAX_PATH], q[MAX_PATH]; char nm[300] = ""; WIN32_FIND_DATAW fd; HANDLE h; int er; const char *r; CreateDirectoryW(path_in(sub, L"crt"), NULL); SetCurrentDirectoryW(sub); r = sl(0, loc[i]); *en() = 0; if (j == 0) { void *f = NULL; CALL((f = fo(pt[k], "w")) != NULL); er = *en(); if (f) fc(f); } else if (j == 1) { int f = -1; CALL(f = op(pt[k], 0x101, 0x180)); er = *en(); if (f >= 0) { cl(f); g_ret = 1; } } else { CALL(j == 2 ? mk(pt[k]) : ac(pt[k], 0)); er = *en(); }
        _snwprintf(q, MAX_PATH, L"%ls\\*", sub); h = FindFirstFileW(q, &fd); if (h != INVALID_HANDLE_VALUE) { do if (fd.cFileName[0] != L'.') { int a; strcat(nm, " name"); for (a = 0; fd.cFileName[a]; a++) sprintf(nm + strlen(nm), " %04X", fd.cFileName[a]); _snwprintf(q, MAX_PATH, L"%ls\\%ls", sub, fd.cFileName); DeleteFileW(q); RemoveDirectoryW(q); } while (FindNextFileW(h, &fd)); FindClose(h); } SetCurrentDirectoryW(L"C:\\"); g_err = SEED; ROW("locale=%s errno=%d%s", r ? "set" : "refused", er, nm); sl(0, "C"); }
    for (k = 0; k < 2; k++) for (i = 0; i < 6; i++) if (CASE("%s._gcvt.%s", k ? "msvcrt.dll" : "ucrtbase.dll", loc[i])) { HMODULE m = LoadLibraryW(k ? L"msvcrt.dll" : L"ucrtbase.dll"); PF(char *, (__cdecl *sl))(int, const char *) = GET(m, "setlocale"); PF(char *, (__cdecl *gc))(double, int, char *) = GET(m, "_gcvt"); PF(struct lconv *, (__cdecl *lc))(void) = GET(m, "localeconv"); char b[80], x[300] = ""; const char *r = sl(0, loc[i]); int a, d; static const double v[] = { 1.5, 1e30, -0.001, 5 }; const char *dp = *(char **)lc(); for (a = 0; dp[a]; a++) sprintf(x + strlen(x), "%02x", (unsigned char)dp[a]); for (d = 0; d < 4; d++) { memset(b, 0, sizeof b); CALL(gc(v[d], 5, b) != NULL); strcat(x, " "); for (a = 0; b[a] && a < 20; a++) sprintf(x + strlen(x), "%02x", (unsigned char)b[a]); } g_err = SEED; ROW("locale=%s decimal point %s", r ? "set" : "refused", x); }
}
#ifdef Q299_FLASH      /* sweep304: 40 s of waiting */
static const Group groups7[] = { { "flash", grp_flash, 0, 0, 70000 } };
int main(int argc, char **argv) { (void)grp_flags; (void)grp_fibers; (void)grp_transparent; (void)grp_hid; (void)grp_crt; return frame_main(argc, argv, groups7, 1, "q1440flash"); }
#else
static const Group groups7[] = { { "flags", grp_flags, 0, 0, 20000 }, { "fibers", grp_fibers, 0, 0, 10000 }, { "transparent", grp_transparent, 0, 0, 20000 }, { "hid", grp_hid, 0, 0, 6000 }, { "crt", grp_crt, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)grp_flash; return frame_main(argc, argv, groups7, sizeof groups7 / sizeof *groups7, "q1440misc7"); }
#endif
