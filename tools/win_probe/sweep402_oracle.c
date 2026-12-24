/*
 * sweep402_oracle.c - suite "q1440core5".
 *   ways   a thread that waits alertable, for messages or in SignalObjectAndWait is suspended, its object is signaled and taken back; a periodic timer that ticks meanwhile; an APC and a signal together
 *   block  CreateEnvironmentBlock called by a program that was started with two variables      d3d9   Present and PresentEx of a shown, minimized and hidden window: result and time
 * Frame and output: q1440.h, q20.h.
 */
#define COBJMACROS
#include "q20.h"
#include <d3d9.h>
#include <userenv.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "userenv.lib")
#endif
static void sv_work(int m) { (void)m; }
static double now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return 1000.0 * (double)c.QuadPart / (double)f.QuadPart; }
/* ==== ways ==== */
typedef struct { HANDLE h, other, sig; int way; volatile LONG at; DWORD r; } Wt; static volatile LONG apc_;
static const char *const wn[] = { "WaitForSingleObject", "WaitForSingleObjectEx.alertable", "WaitForMultipleObjectsEx.any.alertable", "WaitForMultipleObjectsEx.all.alertable", "MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx.alertable", "SignalObjectAndWait", "SignalObjectAndWait.alertable" };
static void CALLBACK on_apc(ULONG_PTR p) { (void)p; apc_++; }
static DWORD WINAPI waiter(void *p)
{
    Wt *w = p; HANDLE a[2]; MSG m; a[0] = w->h; a[1] = w->other; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); w->at = 1;
    switch (w->way) { case 0: w->r = WaitForSingleObject(w->h, 1200); break; case 1: w->r = WaitForSingleObjectEx(w->h, 1200, TRUE); break; case 2: w->r = WaitForMultipleObjectsEx(2, a, FALSE, 1200, TRUE); break; case 3: w->r = WaitForMultipleObjectsEx(2, a, TRUE, 1200, TRUE); break; case 4: w->r = MsgWaitForMultipleObjects(1, a, FALSE, 1200, QS_ALLINPUT); break; case 5: w->r = MsgWaitForMultipleObjectsEx(1, a, 1200, QS_ALLINPUT, MWMO_ALERTABLE); break; default: w->r = SignalObjectAndWait(w->sig, w->h, 1200, w->way == 7); }
    return 0;
}
static HANDLE stopped(Wt *w) { HANDLE t; CONTEXT c; t = CreateThread(NULL, 0, waiter, w, 0, NULL); while (!w->at) Sleep(1); Sleep(40); SuspendThread(t); c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(t, &c); return t; }
static void grp_ways(int arg)
{
    static const char *const an[] = { "signal_taken_back", "signal_stays", "APC_then_signal", "signal_then_APC", "APC_then_signal_taken_back" }; int i, k; /* 3 (all): the other object is a signaled manual event */ (void)arg;
    for (i = 0; i < 8; i++) for (k = 0; k < 5; k++) if (CASE("%s.%s", wn[i], an[k])) { static Wt w; HANDLE t; memset(&w, 0, sizeof w); o_[0] = 0; apc_ = 0; w.way = i; w.h = CreateEventW(NULL, 0, 0, NULL); w.other = CreateEventW(NULL, 1, i == 3, NULL); w.sig = CreateEventW(NULL, 1, 0, NULL); t = stopped(&w); if (k == 2 || k == 4) QueueUserAPC(on_apc, t, 0); SetEvent(w.h); if (k == 3) QueueUserAPC(on_apc, t, 0); if (k == 0 || k == 4) SAY("taken back=%lu ", WaitForSingleObject(w.h, 0)); Sleep(20); ResumeThread(t); WaitForSingleObject(t, 3000); SAY("wait=%lX APCs run %ld event %s", w.r, apc_, WaitForSingleObject(w.h, 0) ? "not signaled" : "signaled"); put_row(); CloseHandle(t); CloseHandle(w.h); CloseHandle(w.other); CloseHandle(w.sig); }
    for (i = 0; i < 2; i++) for (k = 0; k < 2; k++) if (CASE("periodic_%s_timer.three_ticks%s", i ? "manual" : "auto", k ? ".then_cancelled" : "")) { static Wt w; HANDLE t; LARGE_INTEGER d; int j; memset(&w, 0, sizeof w); o_[0] = 0; w.h = CreateWaitableTimerW(NULL, i, NULL); w.other = CreateEventW(NULL, 1, 0, NULL); t = stopped(&w); d.QuadPart = -200000; SetWaitableTimer(w.h, &d, 400, NULL, NULL, 0); Sleep(1000); if (k) SAY("CancelWaitableTimer=%d ", CancelWaitableTimer(w.h)); ResumeThread(t); WaitForSingleObject(t, 3000); SAY("wait=%lX polls", w.r); for (j = 0; j < 3; j++) SAY(" %lu", WaitForSingleObject(w.h, 0)); put_row(); CancelWaitableTimer(w.h); CloseHandle(t); CloseHandle(w.h); CloseHandle(w.other); }
}
/* ==== block ==== */
static int block_child(const char *out)
{
    static const char *const vn[] = { "PATH", "PATHEXT", "ComSpec", "SystemRoot", "SystemDrive", "windir", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "ProgramData", "ALLUSERSPROFILE", "PUBLIC", "OS", "TEMP", "TMP", "A" }; FILE *f = fopen(out, "wb"); HANDLE tk = NULL; int i, k; if (!f) return 1; OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &tk);
    for (i = 0; i < 4; i += getenv("A") ? 1 : 2) { WCHAR *b = NULL, *p; int c = 0; BOOL r = CreateEnvironmentBlock((void **)&b, i & 2 ? NULL : tk, i & 1); fprintf(f, "%stoken %s inherit %d: %d", i ? " || " : "", i & 2 ? "NULL" : "own", i & 1, r); if (!r) { fprintf(f, "/%lu", GetLastError()); continue; } for (p = b; *p; p += wcslen(p) + 1) { const WCHAR *e = wcschr(p + 1, L'='); c++; fprintf(f, " %.*ls", (int)(e ? e - p : 0), p); for (k = 0; i == 0 && k < 20; k++) { WCHAR w[40]; _snwprintf(w, 40, L"%hs", vn[k]); if (e && (size_t)(e - p) == wcslen(w) && !_wcsnicmp(w, p, wcslen(w)) && k != 0) fprintf(f, "=%.60ls", e + 1); } } fprintf(f, " (%d names)", c); DestroyEnvironmentBlock(b); } fclose(f); return 0;
}
static void grp_block(int arg)
{
    int i; (void)arg;
    for (i = 0; i < 2; i++) if (CASE("%s", i ? "caller_with_the_normal_environment" : "caller_with_A_and_SystemRoot")) { WCHAR me[MAX_PATH], c[3 * MAX_PATH], f[MAX_PATH], b[400], s[MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE h; int z; o_[0] = 0; GetModuleFileNameW(NULL, me, MAX_PATH); path_in(f, L"block.txt"); DeleteFileW(f); _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" cenv \"%ls\"", me, f); GetWindowsDirectoryW(s, MAX_PATH); wcscpy(b, L"A=1"); z = 4; z += _snwprintf(b + z, 390 - (size_t)z, L"SystemRoot=%ls", s) + 1; b[z] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(me, c, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, i ? NULL : b, NULL, &si, &pi)) { SAY("CreateProcess %lu", GetLastError()); put_row(); continue; } WaitForSingleObject(pi.hProcess, 8000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); h = CreateFileW(f, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) SAY("no answer"); else { static char q[8000]; DWORD g = 0; char *x, *y; int no = 1; ReadFile(h, q, 7999, &g, NULL); q[g] = 0; CloseHandle(h); for (x = strstr(q, " || "), y = q; y; y = x ? x + 4 : NULL, x = x ? strstr(x + 4, " || ") : NULL) { if (x) *x = 0; SAY("%s", y); put_row(); o_[0] = 0; if (x) { if (!CASE("%s.%d", i ? "caller_with_the_normal_environment" : "caller_with_A_and_SystemRoot", ++no)) break; } } continue; } put_row(); }
}
/* ==== d3d9 ==== */
static void grp_d3d9(int arg)
{
    static const char *const sn[] = { "shown", "minimized", "hidden", "covered" }, *const in[] = { "ONE", "IMMEDIATE" }; int ex, s, v, n; (void)arg;
    for (ex = 0; ex < 3; ex++) for (v = 0; v < 2; v++) for (s = 0; s < 4; s++) if (CASE("%s.%s.%s", ex == 0 ? "Direct3D9.Present" : ex == 1 ? "Direct3D9Ex.PresentEx" : "Direct3D9Ex.PresentEx.FLIPEX", in[v], sn[s])) {
        HMODULE m = LoadLibraryW(L"d3d9.dll"); IDirect3D9 *d = NULL; IDirect3D9Ex *dx = NULL; IDirect3DDevice9 *dev = NULL; IDirect3DDevice9Ex *devx = NULL; D3DPRESENT_PARAMETERS pp; HWND w = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, NULL, NULL), o = NULL; HRESULT h, r[30]; double t0, t1; MSG g; int same = 1; o_[0] = 0; memset(&pp, 0, sizeof pp); pp.Windowed = 1; pp.hDeviceWindow = w; pp.SwapEffect = ex == 2 ? D3DSWAPEFFECT_FLIPEX : D3DSWAPEFFECT_DISCARD; pp.BackBufferCount = ex == 2 ? 2 : 1; pp.BackBufferFormat = D3DFMT_X8R8G8B8; pp.BackBufferWidth = 200; pp.BackBufferHeight = 100; pp.PresentationInterval = v ? D3DPRESENT_INTERVAL_IMMEDIATE : D3DPRESENT_INTERVAL_ONE;
        if (!ex) { d = ((IDirect3D9 *(WINAPI *)(UINT))GET(m, "Direct3DCreate9"))(D3D_SDK_VERSION); h = d ? IDirect3D9_CreateDevice(d, 0, D3DDEVTYPE_HAL, w, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &dev) : E_FAIL; } else { h = ((HRESULT (WINAPI *)(UINT, IDirect3D9Ex **))GET(m, "Direct3DCreate9Ex"))(D3D_SDK_VERSION, &dx); if (!h) h = IDirect3D9Ex_CreateDeviceEx(dx, 0, D3DDEVTYPE_HAL, w, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, NULL, &devx); }
        SAY("CreateDevice=%08lX", (unsigned long)h); if (h) { put_row(); DestroyWindow(w); continue; } if (s == 1) ShowWindow(w, SW_MINIMIZE); if (s == 2) ShowWindow(w, SW_HIDE); if (s == 3) o = CreateWindowExW(WS_EX_TOPMOST, L"STATIC", L"", WS_POPUP | WS_VISIBLE, 0, 0, 800, 600, NULL, NULL, NULL, NULL); for (n = 0; n < 20; n++) { while (PeekMessageW(&g, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&g); Sleep(10); }
        t0 = now(); t1 = t0; for (n = 0; n < 30; n++) { if (n == 10) t1 = now(); r[n] = ex ? IDirect3DDevice9Ex_PresentEx(devx, NULL, NULL, NULL, NULL, 0) : IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL); if (n && r[n] != r[0]) same = 0; } t1 = (now() - t1) / 20; SAY(" 30 times: first %08lX last %08lX%s; one lasts %s", (unsigned long)r[0], (unsigned long)r[29], same ? "" : " (not all the same)", t1 < 4 ? "under 4 ms" : t1 < 12 ? "4 to 12 ms" : t1 < 22 ? "one refresh (12 to 22 ms)" : t1 < 60 ? "22 to 60 ms" : "over 60 ms"); if (ex) SAY(" CheckDeviceState=%08lX with NULL %08lX", (unsigned long)IDirect3DDevice9Ex_CheckDeviceState(devx, w), (unsigned long)IDirect3DDevice9Ex_CheckDeviceState(devx, NULL)); else SAY(" TestCooperativeLevel=%08lX", (unsigned long)IDirect3DDevice9_TestCooperativeLevel(dev)); put_row(); if (dev) IDirect3DDevice9_Release(dev); if (devx) IDirect3DDevice9Ex_Release(devx); if (d) IDirect3D9_Release(d); if (dx) IDirect3D9Ex_Release(dx); if (o) DestroyWindow(o); DestroyWindow(w); }
}
static const Group groups[] = { { "ways", grp_ways, 0, 0, 25000 }, { "block", grp_block, 0, 0, 12000 }, { "d3d9", grp_d3d9, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc == 3 && !strcmp(argv[1], "cenv")) return block_child(argv[2]); return frame_main(argc, argv, groups, 3, "q1440core5"); }
