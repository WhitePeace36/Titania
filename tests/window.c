#include <stdio.h>
#include <windows.h>
static int timers, creates, sizes, destroys, paints, paints_at_invalidate = -1; static HWND g_hwnd;
static volatile LONG polled_msg;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: creates++; printf("WM_CREATE\n"); return 0;
    case WM_SIZE: sizes++; printf("WM_SIZE %dx%d\n", LOWORD(l), HIWORD(l)); return 0;
    case WM_TIMER:
        if (++timers == 5) { paints_at_invalidate = paints; InvalidateRect(h, NULL, FALSE); }
        if (timers == 10) PostMessageW(h, WM_CLOSE, 0, 0);
        return 0;
    case WM_PAINT: { PAINTSTRUCT ps; BeginPaint(h, &ps); EndPaint(h, &ps); paints++; return 0; }
    case WM_USER + 2: InterlockedExchange(&polled_msg, (LONG)w); return 0;
    case WM_USER + 1: return w * 2;   /* cross-thread SendMessage */
    case WM_DESTROY: destroys++; printf("WM_DESTROY\n"); PostQuitMessage(42); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI sender(void *p) { LRESULT r = SendMessageW(g_hwnd, WM_USER + 1, 21, 0); printf("cross-thread SendMessage -> %lld\n", (long long)r); return 0; }
static DWORD WINAPI poster(void *p) { Sleep(50); PostMessageW(g_hwnd, WM_USER + 2, 7, 0); return 0; }
static BOOL CALLBACK mon(HMONITOR m, HDC dc, LPRECT r, LPARAM l) {
    MONITORINFOEXW mi = { .cbSize = sizeof mi }; GetMonitorInfoW(m, (MONITORINFO *)&mi);
    printf("monitor %ld,%ld %ldx%ld primary=%d\n", mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top, (int)(mi.dwFlags & 1));
    return TRUE;
}
int main(void) {
    EnumDisplayMonitors(NULL, NULL, mon, 0);
    DEVMODEW dm = { .dmSize = sizeof dm }; int n = 0; while (EnumDisplaySettingsW(NULL, n, &dm)) n++;
    EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm);
    printf("%d display modes, current %lux%lu@%lu\n", n, dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency);
    WNDCLASSEXW wc = { sizeof wc, CS_HREDRAW | CS_VREDRAW, proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"TitaniaTest", NULL };
    if (!RegisterClassExW(&wc)) { printf("RegisterClassEx failed\n"); return 1; }
    RECT r = { 0, 0, 640, 480 }; AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    g_hwnd = CreateWindowExW(0, L"TitaniaTest", L"Titania window test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    RECT cr; GetClientRect(g_hwnd, &cr); printf("client %ldx%ld\n", cr.right, cr.bottom);

    /* window properties: string names are case-insensitive, atoms are separate keys */
    int props_ok = SetPropW(g_hwnd, L"AccessKitAdapter", (HANDLE)0x1234) && SetPropA(g_hwnd, "Other", (HANDLE)0x55) &&
        SetPropW(g_hwnd, (LPCWSTR)MAKEINTATOM(0xC123), (HANDLE)0x77) &&
        GetPropW(g_hwnd, L"accesskitadapter") == (HANDLE)0x1234 && GetPropA(g_hwnd, "OTHER") == (HANDLE)0x55 &&
        GetPropW(g_hwnd, (LPCWSTR)MAKEINTATOM(0xC123)) == (HANDLE)0x77 && GetPropW(g_hwnd, L"missing") == NULL &&
        SetPropW(g_hwnd, L"ACCESSKITADAPTER", (HANDLE)0x4321) && GetPropW(g_hwnd, L"AccessKitAdapter") == (HANDLE)0x4321 &&
        RemovePropW(g_hwnd, L"accessKitAdapter") == (HANDLE)0x4321 && GetPropW(g_hwnd, L"AccessKitAdapter") == NULL &&
        RemovePropA(g_hwnd, "Other") == (HANDLE)0x55;
    printf("window properties: %s\n", props_ok ? "ok" : "FAIL");
    /* CommandLineToArgvW: the result is freed with LocalFree */
    int argc = 0; LPWSTR *argv = CommandLineToArgvW(L"game.exe -w \"a b\" c\\\"d", &argc);
    int argv_ok = argv && argc == 4 && !wcscmp(argv[2], L"a b") && !wcscmp(argv[3], L"c\"d");
    printf("CommandLineToArgvW: argc=%d %s\n", argc, argv_ok ? "ok" : "FAIL");
    if (argv) LocalFree(argv);
    /* a message posted from another thread arrives while this thread polls an empty queue */
    CloseHandle(CreateThread(NULL, 0, poster, NULL, 0, NULL));
    DWORD t0 = GetTickCount(); MSG pm;
    while (!polled_msg && GetTickCount() - t0 < 3000) if (PeekMessageW(&pm, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&pm);
    printf("message posted during PeekMessage polling: %s\n", polled_msg == 7 ? "ok" : "FAIL");
    SetTimer(g_hwnd, 1, 30, NULL);
    CloseHandle(CreateThread(NULL, 0, sender, NULL, 0, NULL));
    MSG msg; while (GetMessageW(&msg, NULL, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    printf("quit code %d, timers=%d, paints=%d (%d before InvalidateRect)\n", (int)msg.wParam, timers, paints, paints_at_invalidate);
    int ok = creates == 1 && destroys == 1 && timers == 10 && msg.wParam == 42 && cr.right == 640 && cr.bottom == 480 &&
             props_ok && argv_ok && polled_msg == 7 && paints_at_invalidate >= 1 && paints > paints_at_invalidate;
    printf("%s\n", ok ? "WINDOW OK" : "WINDOW FAIL");
    return !ok;
}
