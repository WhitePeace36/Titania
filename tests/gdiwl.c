/* GDI on Wayland: a window painted with GDI (WM_PAINT, then GetDC drawing) reaches the compositor
 * through wl_shm. The runner takes a compositor screenshot while this runs and looks for the
 * colours; this program checks that painting and presentation complete and the window stays up. */
#include <windows.h>
#include <stdio.h>

static int paints;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush(RGB(255, 0, 128));   /* magenta: what the runner looks for */
        FillRect(dc, &r, b); DeleteObject(b);
        RECT inner = { 20, 20, 120, 80 };
        b = CreateSolidBrush(RGB(0, 200, 0)); FillRect(dc, &inner, b); DeleteObject(b);
        SetBkMode(dc, TRANSPARENT); SetTextColor(dc, RGB(255, 255, 255));
        TextOutW(dc, 20, 100, L"Titania GDI", 11);
        EndPaint(h, &ps);
        paints++;
        return 0;
    }
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

int main(int argc, char **argv)
{
    DWORD ms = argc > 1 ? (DWORD)atoi(argv[1]) : 1500;
    WNDCLASSW wc = {0}; wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"TitaniaGdiWl";
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"TitaniaGdiWl", L"gdi on wayland", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    if (!h) { printf("FAIL CreateWindow\n"); return 1; }
    UpdateWindow(h);
    DWORD end = GetTickCount() + ms; int drawn = 0;
    while (GetTickCount() < end) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (!drawn && GetTickCount() + ms / 2 > end) {   /* halfway: draw outside WM_PAINT, too */
            HDC dc = GetDC(h);
            RECT r = { 200, 20, 300, 80 }; HBRUSH b = CreateSolidBrush(RGB(0, 0, 255));
            FillRect(dc, &r, b); DeleteObject(b); ReleaseDC(h, dc);
            drawn = 1;
            printf("GDIWL SHOWN\n"); fflush(stdout);   /* the runner takes its screenshot now */
        }
        Sleep(10);
    }
    DestroyWindow(h);
    if (paints < 1) { printf("FAIL no WM_PAINT\n"); return 1; }
    printf("GDIWL OK\n");
    return 0;
}
