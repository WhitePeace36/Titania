#include <stdio.h>
#include <windows.h>
static int timers, creates, sizes, destroys; static HWND g_hwnd;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: creates++; printf("WM_CREATE\n"); return 0;
    case WM_SIZE: sizes++; printf("WM_SIZE %dx%d\n", LOWORD(l), HIWORD(l)); return 0;
    case WM_TIMER: if (++timers == 10) PostMessageW(h, WM_CLOSE, 0, 0); return 0;
    case WM_USER + 1: return w * 2;   /* cross-thread SendMessage */
    case WM_DESTROY: destroys++; printf("WM_DESTROY\n"); PostQuitMessage(42); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI sender(void *p) { LRESULT r = SendMessageW(g_hwnd, WM_USER + 1, 21, 0); printf("cross-thread SendMessage -> %lld\n", (long long)r); return 0; }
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
    WNDCLASSEXW wc = { sizeof wc, CS_HREDRAW | CS_VREDRAW, proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"HalcyonTest", NULL };
    if (!RegisterClassExW(&wc)) { printf("RegisterClassEx failed\n"); return 1; }
    RECT r = { 0, 0, 640, 480 }; AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    g_hwnd = CreateWindowExW(0, L"HalcyonTest", L"Halcyon window test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    RECT cr; GetClientRect(g_hwnd, &cr); printf("client %ldx%ld\n", cr.right, cr.bottom);
    SetTimer(g_hwnd, 1, 30, NULL);
    CloseHandle(CreateThread(NULL, 0, sender, NULL, 0, NULL));
    MSG msg; while (GetMessageW(&msg, NULL, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    printf("quit code %d, timers=%d\n", (int)msg.wParam, timers);
    int ok = creates == 1 && destroys == 1 && timers == 10 && msg.wParam == 42 && cr.right == 640 && cr.bottom == 480;
    printf("%s\n", ok ? "WINDOW OK" : "WINDOW FAIL");
    return !ok;
}
