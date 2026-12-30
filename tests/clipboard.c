/* The clipboard (src/clipboard.cpp): formats and their synthesis (text, images), delayed rendering,
 * owners and listeners, registered formats, errors; with "serve"/"read" the Wayland selection between
 * two processes (text with CRLF, an image through PNG, files through text/uri-list, a registered
 * format, a delayed format). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <shlobj.h>
#include <ole2.h>
#include "strict_stream.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int clip_updates, render_requests, destroy_msgs, render_all_msgs;
static UINT render_fmt;
static BOOL render_all_owner;   /* GetClipboardOwner() was the window in its WM_RENDERALLFORMATS */
static BOOL render_all_other;   /* WM_RENDERALLFORMATS: another thread sets a format meanwhile */
static HGLOBAL global_of(const void *p, size_t n);
static DWORD WINAPI other_set(void *p)
{
    (void)p;
    if (!OpenClipboard(NULL)) return 1;
    SetClipboardData(RegisterClipboardFormatW(L"Other Thread"), global_of("o", 2));
    CloseClipboard();
    return 0;
}
static HGLOBAL global_of(const void *p, size_t n) { HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n); memcpy(GlobalLock(g), p, n); GlobalUnlock(g); return g; }
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CLIPBOARDUPDATE: clip_updates++; return 0;
    case WM_RENDERFORMAT: {   /* delayed rendering: the data is made when someone asks */
        render_requests++; render_fmt = (UINT)w;
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 32);
        memcpy(GlobalLock(g), L"rendered late", 28); GlobalUnlock(g);
        SetClipboardData((UINT)w, g);
        return 0;
    }
    case WM_DESTROYCLIPBOARD: destroy_msgs++; return 0;
    case WM_RENDERALLFORMATS: {   /* the owner is being destroyed: it renders what it still owes */
        render_all_msgs++;
        if (render_all_other) { HANDLE t = CreateThread(NULL, 0, other_set, NULL, 0, NULL); WaitForSingleObject(t, 5000); CloseHandle(t); }
        if (!OpenClipboard(h)) return 0;
        render_all_owner = GetClipboardOwner() == h;
        if (render_all_owner) SetClipboardData(CF_UNICODETEXT, global_of(L"all rendered", 26));
        CloseClipboard();
        return 0;
    }
    }
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
static HWND make_window(const WCHAR *title, BOOL visible)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = L"ClipTest";
    RegisterClassW(&wc);
    return CreateWindowExW(0, L"ClipTest", title, WS_OVERLAPPEDWINDOW | (visible ? WS_VISIBLE : 0), 0, 0, 200, 100, NULL, NULL, NULL, NULL);
}
/* a 2x1 32-bit DIB: red, then green (bottom-up, one row) */
static HGLOBAL make_dib(void)
{
    BITMAPINFOHEADER bh = { sizeof bh, 2, 1, 1, 32, BI_RGB };
    BYTE buf[sizeof bh + 8];
    DWORD px[2] = { 0x00FF0000, 0x0000FF00 };
    memcpy(buf, &bh, sizeof bh); memcpy(buf + sizeof bh, px, 8);
    return global_of(buf, sizeof buf);
}
static DWORD dib_pixel(HANDLE g, int x)
{
    BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)GlobalLock(g);
    DWORD v = ((DWORD *)((BYTE *)bh + bh->biSize))[x] & 0xFFFFFF;
    GlobalUnlock(g);
    return v;
}

/* WM_RENDERALLFORMATS: DestroyWindow of the clipboard owner with delayed formats */
static void test_render_all(void)
{
    UINT seq;
    HWND w = make_window(L"clip all", FALSE), other = make_window(L"clip other", FALSE);
    render_all_msgs = 0;
    CHECK(OpenClipboard(w) && EmptyClipboard());
    SetClipboardData(CF_UNICODETEXT, NULL);
    CHECK(CloseClipboard());
    DestroyWindow(other);   /* not the owner: nothing */
    CHECK(render_all_msgs == 0);
    seq = GetClipboardSequenceNumber();
    clip_updates = 0;
    DestroyWindow(w);   /* bug: never sent, the delayed text was gone with its owner */
    CHECK(render_all_msgs == 1 && render_all_owner);
    CHECK(GetClipboardSequenceNumber() != seq);
    CHECK(GetClipboardOwner() == NULL);   /* the owner is gone, its data stays */
    CHECK(OpenClipboard(NULL));
    HANDLE t = GetClipboardData(CF_UNICODETEXT);
    CHECK(t && !wcscmp((WCHAR *)GlobalLock(t), L"all rendered"));
    if (t) GlobalUnlock(t);
    CHECK(CloseClipboard());
    /* nothing delayed: no WM_RENDERALLFORMATS, the data stays, the owner goes */
    w = make_window(L"clip all 2", FALSE);
    render_all_msgs = 0;
    CHECK(OpenClipboard(w) && EmptyClipboard());
    SetClipboardData(CF_UNICODETEXT, global_of(L"kept", 10));
    CHECK(CloseClipboard());
    DestroyWindow(w);
    CHECK(render_all_msgs == 0 && GetClipboardOwner() == NULL && IsClipboardFormatAvailable(CF_UNICODETEXT));
    /* an owner that does not render: the delayed format gives no data */
    w = make_window(L"clip all 3", FALSE);
    CHECK(OpenClipboard(w) && EmptyClipboard());
    SetClipboardData(CF_DIB, NULL);
    CHECK(CloseClipboard());
    render_all_msgs = 0;
    DestroyWindow(w);   /* the handler renders text only */
    CHECK(render_all_msgs == 1);
    CHECK(OpenClipboard(NULL));
    CHECK(GetClipboardData(CF_DIB) == NULL);
    CHECK(CloseClipboard());
    pump();
    /* another thread's Open/Set/Close while the owner renders all is a change of its own (bug: the flag was
     * process-wide, the change was never announced nor exported) */
    HWND lw = make_window(L"clip listen", FALSE);
    CHECK(AddClipboardFormatListener(lw));
    w = make_window(L"clip all 4", FALSE);
    CHECK(OpenClipboard(w) && EmptyClipboard());
    SetClipboardData(CF_UNICODETEXT, NULL);
    CHECK(CloseClipboard());
    pump();
    clip_updates = 0; render_all_other = TRUE;
    DestroyWindow(w);
    render_all_other = FALSE;
    pump();
    CHECK(clip_updates == 1 && IsClipboardFormatAvailable(RegisterClipboardFormatW(L"Other Thread")));
    RemoveClipboardFormatListener(lw);
    DestroyWindow(lw);
}

/* EmptyClipboard with the owner on another thread that is busy in clipboard calls: WM_DESTROYCLIPBOARD is
 * sent without the clipboard's lock (bug: sent under it, the owner waited for the lock, both hung) */
static HANDLE owner_ready, owner_stop;
static DWORD WINAPI owner_thread(void *p)
{
    (void)p;
    HWND w = make_window(L"clip owner thread", FALSE);
    if (OpenClipboard(w)) { EmptyClipboard(); SetClipboardData(CF_UNICODETEXT, global_of(L"t", 4)); CloseClipboard(); }
    SetEvent(owner_ready);
    DWORD end = GetTickCount() + 1500;
    while ((int)(end - GetTickCount()) > 0) IsClipboardFormatAvailable(CF_TEXT);   /* not pumping meanwhile */
    while (WaitForSingleObject(owner_stop, 0) != WAIT_OBJECT_0) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); }
    DestroyWindow(w);
    return 0;
}
static DWORD WINAPI emptier(void *p) { (void)p; if (OpenClipboard(NULL)) { EmptyClipboard(); CloseClipboard(); } return 0; }
static void test_empty_other_thread(void)
{
    int before = destroy_msgs;
    owner_ready = CreateEventW(NULL, TRUE, FALSE, NULL); owner_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE o = CreateThread(NULL, 0, owner_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(owner_ready, 5000) == WAIT_OBJECT_0);
    HANDLE e = CreateThread(NULL, 0, emptier, NULL, 0, NULL);
    if (WaitForSingleObject(e, 8000) != WAIT_OBJECT_0) { printf("FAIL: EmptyClipboard deadlocked with the owner's thread\n"); TerminateProcess(GetCurrentProcess(), 1); }
    SetEvent(owner_stop);
    CHECK(WaitForSingleObject(o, 5000) == WAIT_OBJECT_0);
    CHECK(destroy_msgs == before + 1);
    CloseHandle(e); CloseHandle(o); CloseHandle(owner_ready); CloseHandle(owner_stop);
}
/* Cross-thread delayed rendering (WM_RENDERFORMAT): owner on thread A holds delayed format while
 * thread B calls OpenClipboard + GetClipboardData; clip_lock must be dropped across SendMessageW
 * so owner's WM_RENDERFORMAT -> SetClipboardData does not ABBA-deadlock. */
static HANDLE render_ready, render_stop;
static DWORD WINAPI delayed_owner_thread(void *p)
{
    (void)p;
    HWND w = make_window(L"clip delayed owner", FALSE);
    if (OpenClipboard(w)) { EmptyClipboard(); SetClipboardData(CF_UNICODETEXT, NULL); CloseClipboard(); }
    SetEvent(render_ready);
    while (WaitForSingleObject(render_stop, 0) != WAIT_OBJECT_0) {
        IsClipboardFormatAvailable(CF_TEXT);   /* contend on clip_lock while pumping */
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
        pump();
    }
    DestroyWindow(w);
    return 0;
}
static DWORD WINAPI delayed_reader_thread(void *p)
{
    int *ok = (int *)p;
    *ok = 0;
    if (OpenClipboard(NULL)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        if (h) {
            const WCHAR *s = (const WCHAR *)GlobalLock(h);
            if (s && !wcscmp(s, L"rendered late")) *ok = 1;
            GlobalUnlock(h);
        }
        CloseClipboard();
    }
    return 0;
}
static void test_render_other_thread(void)
{
    int before = render_requests, ok = 0;
    render_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    render_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE o = CreateThread(NULL, 0, delayed_owner_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(render_ready, 5000) == WAIT_OBJECT_0);
    HANDLE r = CreateThread(NULL, 0, delayed_reader_thread, &ok, 0, NULL);
    if (WaitForSingleObject(r, 5000) != WAIT_OBJECT_0) {
        printf("FAIL: cross-thread WM_RENDERFORMAT deadlocked\n");
        TerminateProcess(GetCurrentProcess(), 1);
    }
    SetEvent(render_stop);
    CHECK(WaitForSingleObject(o, 5000) == WAIT_OBJECT_0);
    CHECK(ok == 1 && render_requests >= before + 1);
    CloseHandle(r); CloseHandle(o); CloseHandle(render_ready); CloseHandle(render_stop);
}

static void test_local(void)
{
    HWND w = make_window(L"clip", FALSE);
    /* failures: not open */
    SetLastError(0);
    CHECK(!SetClipboardData(CF_TEXT, NULL) && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN);
    CHECK(!GetClipboardData(CF_TEXT) && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN);
    CHECK(!EmptyClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN);
    CHECK(!CloseClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN);
    CHECK(!EnumClipboardFormats(0) && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN);
    CHECK(AddClipboardFormatListener(w));
    SetLastError(0);
    CHECK(!AddClipboardFormatListener((HWND)0x1234) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* text: CF_TEXT and CF_OEMTEXT come from CF_UNICODETEXT */
    CHECK(OpenClipboard(w) && EmptyClipboard());
    CHECK(GetOpenClipboardWindow() == w);
    CHECK(SetClipboardData(CF_UNICODETEXT, global_of(L"line1\r\nline2", 26)) != NULL);
    SetLastError(0);
    CHECK(!SetClipboardData(0, global_of("x", 2)) && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN);   /* failure: format 0 */
    CHECK(CloseClipboard());
    pump();
    CHECK(clip_updates == 1 && GetClipboardOwner() == w);
    CHECK(IsClipboardFormatAvailable(CF_TEXT) && IsClipboardFormatAvailable(CF_OEMTEXT) && !IsClipboardFormatAvailable(CF_DIB));
    CHECK(OpenClipboard(NULL));
    HANDLE t = GetClipboardData(CF_TEXT);
    CHECK(t && !strcmp((char *)GlobalLock(t), "line1\r\nline2"));
    if (t) GlobalUnlock(t);
    HANDLE o = GetClipboardData(CF_OEMTEXT);
    CHECK(o != NULL);
    CHECK(GetClipboardData(CF_DIB) == NULL);   /* failure: no such data */
    UINT f = EnumClipboardFormats(0); int n = 0, unicode_first = f == CF_UNICODETEXT;
    while (f) { n++; f = EnumClipboardFormats(f); }
    CHECK(unicode_first && n == CountClipboardFormats() && n >= 3);
    UINT pri[3] = { CF_DIB, CF_TEXT, CF_HDROP };
    CHECK(GetPriorityClipboardFormat(pri, 3) == CF_TEXT);
    UINT none[1] = { CF_HDROP };
    CHECK(GetPriorityClipboardFormat(none, 1) == -1);
    UINT got[8], cnt = 0;
    CHECK(GetUpdatedClipboardFormats(got, 8, &cnt) && cnt == (UINT)n);
    SetLastError(0);
    CHECK(!GetUpdatedClipboardFormats(got, 1, &cnt) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cnt == (UINT)n);
    CHECK(CloseClipboard());
    /* a second thread cannot open it while it is open */
    /* CF_UNICODETEXT from CF_TEXT (synthesized on CloseClipboard); setting text again drops the synthesized copy */
    CHECK(OpenClipboard(w) && EmptyClipboard());
    CHECK(SetClipboardData(CF_TEXT, global_of("ansi", 5)) != NULL && CloseClipboard() && OpenClipboard(w));
    HANDLE u = GetClipboardData(CF_UNICODETEXT);
    CHECK(u && !wcscmp((WCHAR *)GlobalLock(u), L"ansi"));
    if (u) GlobalUnlock(u);
    CHECK(SetClipboardData(CF_TEXT, global_of("two", 4)) != NULL && CloseClipboard() && OpenClipboard(w));
    u = GetClipboardData(CF_UNICODETEXT);
    CHECK(u && !wcscmp((WCHAR *)GlobalLock(u), L"two"));
    if (u) GlobalUnlock(u);
    CHECK(CloseClipboard());
    /* images: CF_BITMAP and CF_DIBV5 from CF_DIB */
    CHECK(OpenClipboard(w) && EmptyClipboard() && SetClipboardData(CF_DIB, make_dib()) && CloseClipboard());
    CHECK(IsClipboardFormatAvailable(CF_BITMAP) && IsClipboardFormatAvailable(CF_DIBV5) && !IsClipboardFormatAvailable(CF_TEXT));
    CHECK(OpenClipboard(w));
    HBITMAP bmp = (HBITMAP)GetClipboardData(CF_BITMAP);
    BITMAP bm;
    CHECK(bmp && GetObjectW(bmp, sizeof bm, &bm) && bm.bmWidth == 2 && bm.bmHeight == 1);
    HDC dc = CreateCompatibleDC(NULL); HGDIOBJ old = SelectObject(dc, bmp);
    CHECK(GetPixel(dc, 0, 0) == RGB(255, 0, 0) && GetPixel(dc, 1, 0) == RGB(0, 255, 0));
    SelectObject(dc, old); DeleteDC(dc);
    HANDLE v5 = GetClipboardData(CF_DIBV5);
    CHECK(v5 && ((BITMAPV5HEADER *)GlobalLock(v5))->bV5Size == sizeof(BITMAPV5HEADER));
    if (v5) GlobalUnlock(v5);
    CHECK(CloseClipboard());
    /* review R2: a CF_DIB 2^28 pixels wide with 16 bytes of pixels. Bug: in a 32-bit process the row size wrapped
     * to 0, the "pixels inside the data" check passed and the CF_DIBV5 synthesis read 1 GiB past them */
    {
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof(BITMAPINFOHEADER) + 16);
        BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)GlobalLock(g);
        memset(bh, 0, sizeof *bh + 16);
        bh->biSize = sizeof *bh; bh->biWidth = 1 << 28; bh->biHeight = 1; bh->biPlanes = 1; bh->biBitCount = 32; bh->biCompression = BI_RGB;
        GlobalUnlock(g);
        CHECK(OpenClipboard(w) && EmptyClipboard() && SetClipboardData(CF_DIB, g));
        CHECK(GetClipboardData(CF_DIBV5) == NULL);
        CHECK(CloseClipboard());
    }
    /* and a DIB from a CF_BITMAP */
    HDC sdc = GetDC(NULL);
    HBITMAP src = CreateCompatibleBitmap(sdc, 3, 2);
    HDC mdc = CreateCompatibleDC(sdc); SelectObject(mdc, src);
    RECT rr = { 0, 0, 3, 2 }; HBRUSH blue = CreateSolidBrush(RGB(0, 0, 255)); FillRect(mdc, &rr, blue); DeleteObject(blue);
    DeleteDC(mdc); ReleaseDC(NULL, sdc);
    CHECK(OpenClipboard(w) && EmptyClipboard() && SetClipboardData(CF_BITMAP, src) && CloseClipboard());
    CHECK(OpenClipboard(w));
    HANDLE d = GetClipboardData(CF_DIB);
    CHECK(d && ((BITMAPINFOHEADER *)GlobalLock(d))->biWidth == 3);
    if (d) { GlobalUnlock(d); CHECK(dib_pixel(d, 0) == 0x0000FF); }
    CHECK(CloseClipboard());
    /* delayed rendering: WM_RENDERFORMAT when the data is asked for; WM_DESTROYCLIPBOARD to the old owner */
    HWND w2 = make_window(L"clip2", FALSE);
    CHECK(OpenClipboard(w) && EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, NULL) == NULL && CloseClipboard());
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && render_requests == 0);
    CHECK(OpenClipboard(w2));
    HANDLE late = GetClipboardData(CF_UNICODETEXT);
    CHECK(render_requests == 1 && render_fmt == CF_UNICODETEXT && late && !wcscmp((WCHAR *)GlobalLock(late), L"rendered late"));
    if (late) GlobalUnlock(late);
    int before_destroy = destroy_msgs;
    CHECK(EmptyClipboard() && destroy_msgs == before_destroy + 1 && GetClipboardOwner() == w2);
    CHECK(CloseClipboard());
    /* registered formats */
    UINT cf = RegisterClipboardFormatW(L"Titania Clip");
    WCHAR name[32];
    CHECK(cf >= 0xC000 && RegisterClipboardFormatA("TITANIA CLIP") == cf && GetClipboardFormatNameW(cf, name, 32) == 12 && !wcscmp(name, L"Titania Clip"));
    SetLastError(0xdeadbeef);
    CHECK(!RegisterClipboardFormatW(L"") && GetLastError() == 0xdeadbeef);
    CHECK(!GetClipboardFormatNameW(CF_TEXT, name, 32));   /* failure: not a registered format */
    CHECK(OpenClipboard(w) && EmptyClipboard() && SetClipboardData(cf, global_of("raw\0data", 8)) && CloseClipboard());
    CHECK(OpenClipboard(w));
    HANDLE r = GetClipboardData(cf);
    CHECK(r && GlobalSize(r) >= 8 && !memcmp(GlobalLock(r), "raw\0data", 8));
    if (r) GlobalUnlock(r);
    CHECK(CloseClipboard());
    /* custom format validation: reject unmapped pointer & discarded moveable handle, accept PAGE_NOACCESS & PAGE_GUARD GMEM_FIXED */
    {
        HGLOBAL h_disc = GlobalAlloc(GMEM_MOVEABLE, 16);
        h_disc = GlobalReAlloc(h_disc, 0, GMEM_MOVEABLE);
        HGLOBAL h_na = GlobalAlloc(GMEM_FIXED, 4096);
        HGLOBAL h_guard = GlobalAlloc(GMEM_FIXED, 4096);
        DWORD oldp = 0;
        CHECK(h_disc && h_na && h_guard);
        CHECK(VirtualProtect(h_na, 4096, PAGE_NOACCESS, &oldp));
        CHECK(VirtualProtect(h_guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(OpenClipboard(w) && EmptyClipboard());
        CHECK(SetClipboardData(cf, (HANDLE)(ULONG_PTR)0xdead0000) == NULL);
        CHECK(SetClipboardData(cf, h_disc) == NULL);
        CHECK(SetClipboardData(cf, h_na) == h_na);
        CHECK(SetClipboardData(cf + 1, h_guard) == h_guard);
        CHECK(CloseClipboard());
        CHECK(VirtualProtect(h_na, 4096, PAGE_READWRITE, &oldp));
        CHECK(VirtualProtect(h_guard, 4096, PAGE_READWRITE, &oldp));
        CHECK(OpenClipboard(w) && EmptyClipboard() && CloseClipboard());
        GlobalFree(h_disc);
    }
    /* cross-process CloseClipboard notifies registered listener exactly once even after SHM query */
    {
        pump();
        int before_upd = clip_updates;
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" set_once", self);
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            DWORD wend = GetTickCount() + 4000;
            DWORD wr = WAIT_TIMEOUT;
            while ((int)(wend - GetTickCount()) > 0) {
                wr = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
                pump();
                if (wr == WAIT_OBJECT_0) break;
            }
            CHECK(wr == WAIT_OBJECT_0);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        DWORD end = GetTickCount() + 2000;
        while ((int)(end - GetTickCount()) > 0 && clip_updates <= before_upd) { pump(); Sleep(10); }
        CHECK(IsClipboardFormatAvailable(CF_TEXT) && GetClipboardSequenceNumber() != 0);
        pump();
        CHECK(clip_updates == before_upd + 1);
    }
    CHECK(RemoveClipboardFormatListener(w) && !RemoveClipboardFormatListener(w));
    DestroyWindow(w2); DestroyWindow(w);
}

/* ---- dropped files: DragAcceptFiles, DragQueryFile, DragQueryPoint, DragFinish ---- */
static HDROP make_hdrop(BOOL wide, POINT pt, BOOL nc)
{
    BYTE buf[256] = { 0 };
    DROPFILES *df = (DROPFILES *)buf;
    df->pFiles = sizeof(DROPFILES); df->pt = pt; df->fNC = nc; df->fWide = wide;
    if (wide) memcpy(buf + sizeof(DROPFILES), L"C:\\one.txt\0D:\\dir\\two.bin\0", 27 * 2);
    else memcpy(buf + sizeof(DROPFILES), "C:\\one.txt\0D:\\dir\\two.bin\0", 27);
    return (HDROP)global_of(buf, sizeof buf);
}
typedef UINT (WINAPI *dqfw_t)(HDROP, UINT, WCHAR *, UINT);
typedef UINT (WINAPI *dqfa_t)(HDROP, UINT, char *, UINT);
typedef BOOL (WINAPI *dqp_t)(HDROP, POINT *);
typedef void (WINAPI *daf_t)(HWND, BOOL);
typedef void (WINAPI *df_t)(HDROP);
static void test_drop(void)
{
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    dqfw_t qw = (dqfw_t)GetProcAddress(sh, "DragQueryFileW"); dqfa_t qa = (dqfa_t)GetProcAddress(sh, "DragQueryFileA");
    dqp_t qp = (dqp_t)GetProcAddress(sh, "DragQueryPoint"); daf_t accept = (daf_t)GetProcAddress(sh, "DragAcceptFiles"); df_t finish = (df_t)GetProcAddress(sh, "DragFinish");
    CHECK(qw && qa && qp && accept && finish);
    if (!qw || !qa || !qp || !accept || !finish) return;
    HWND w = make_window(L"drop", FALSE);
    accept(w, TRUE);
    CHECK(GetWindowLongW(w, GWL_EXSTYLE) & WS_EX_ACCEPTFILES);
    accept(w, FALSE);
    CHECK(!(GetWindowLongW(w, GWL_EXSTYLE) & WS_EX_ACCEPTFILES));
    POINT pt = { 12, 34 };
    HDROP d = make_hdrop(TRUE, pt, FALSE);
    WCHAR wb[64]; char ab[64];
    CHECK(qw(d, 0xFFFFFFFF, NULL, 0) == 2);
    CHECK(qw(d, 1, NULL, 0) == 14);                                    /* the length without a buffer */
    CHECK(qw(d, 1, wb, 64) == 14 && !wcscmp(wb, L"D:\\dir\\two.bin"));
    CHECK(qw(d, 0, wb, 4) == 3 && !wcscmp(wb, L"C:\\"));              /* truncated to the buffer */
    CHECK(qw(d, 2, wb, 64) == 0);                                      /* failure: no third file */
    CHECK(qa(d, 0, ab, 64) == 10 && !strcmp(ab, "C:\\one.txt"));
    POINT got = { 0, 0 };
    CHECK(qp(d, &got) && got.x == 12 && got.y == 34);
    finish(d);
    HDROP a = make_hdrop(FALSE, pt, TRUE);   /* an ANSI list, dropped on the non-client area */
    CHECK(qw(a, 0xFFFFFFFF, NULL, 0) == 2 && qw(a, 1, wb, 64) == 14 && !wcscmp(wb, L"D:\\dir\\two.bin"));
    CHECK(!qp(a, &got) && got.x == 12);
    finish(a);
    CHECK(!qp(NULL, &got) && qw(NULL, 0xFFFFFFFF, NULL, 0) == 0);   /* failure: no handle */
    DestroyWindow(w);
}

/* ---- two processes on a Wayland seat ---- */
/* "HTML Format": the Windows header with byte offsets, then the HTML */
static HGLOBAL make_cf_html(const char *fragment)
{
    char body[512], buf[1024];
    const char *pre = "<html><body>\r\n<!--StartFragment-->", *post = "<!--EndFragment-->\r\n</body></html>";
    snprintf(body, sizeof body, "%s%s%s", pre, fragment, post);
    const char *fmt = "Version:0.9\r\nStartHTML:%08u\r\nEndHTML:%08u\r\nStartFragment:%08u\r\nEndFragment:%08u\r\n";
    unsigned hl = (unsigned)snprintf(NULL, 0, fmt, 0, 0, 0, 0);
    snprintf(buf, sizeof buf, fmt, hl, hl + (unsigned)strlen(body), hl + (unsigned)strlen(pre), hl + (unsigned)(strlen(pre) + strlen(fragment)));
    strcat(buf, body);
    return global_of(buf, strlen(buf) + 1);
}
/* the fragment of an "HTML Format" (StartFragment/EndFragment offsets), and whether StartHTML/EndHTML hold the document */
static BOOL html_fragment(HANDLE h, char *out, size_t n)
{
    const char *s = h ? (const char *)GlobalLock(h) : NULL;
    if (!s) return FALSE;
    const char *a = strstr(s, "StartFragment:"), *e = strstr(s, "EndFragment:"), *sh = strstr(s, "StartHTML:"), *eh = strstr(s, "EndHTML:");
    long fa = a ? atol(a + 14) : -1, fe = e ? atol(e + 12) : -1, ha = sh ? atol(sh + 10) : -1, he = eh ? atol(eh + 8) : -1;
    long len = (long)strlen(s);
    BOOL ok = fa > 0 && fe >= fa && fe <= len && ha > 0 && he <= len && he > ha && !strncmp(s + ha, "<html>", 6) && (size_t)(fe - fa) < n;
    if (ok) { memcpy(out, s + fa, (size_t)(fe - fa)); out[fe - fa] = 0; }
    GlobalUnlock(h);
    return ok;
}
static DWORD dword_of(HANDLE h) { DWORD v = 0; if (h && GlobalSize(h) >= 4) { v = *(DWORD *)GlobalLock(h); GlobalUnlock(h); } return v; }
static void wait_focus(HWND w)
{
    DWORD end = GetTickCount() + 3000;   /* the compositor's keyboard focus gives the serial the selection needs */
    while ((int)(end - GetTickCount()) > 0) { pump(); if (GetForegroundWindow() == w) break; Sleep(20); }
    DWORD settle = GetTickCount() + 300;
    while ((int)(settle - GetTickCount()) > 0) { pump(); Sleep(10); }
}
static int serve(int ms)
{
    HWND w = make_window(L"clip serve", TRUE);
    wait_focus(w);
    char tmp[MAX_PATH], file[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp); snprintf(file, sizeof file, "%stitania clip file.txt", tmp);
    FILE *fp = fopen(file, "w"); if (fp) { fputs("x", fp); fclose(fp); }
    WCHAR wfile[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, file, -1, wfile, MAX_PATH);
    size_t fl = wcslen(wfile) + 1;
    BYTE drop[sizeof(DROPFILES) + (MAX_PATH + 2) * 2] = { 0 };
    DROPFILES *df = (DROPFILES *)drop; df->pFiles = sizeof(DROPFILES); df->fWide = TRUE;
    memcpy(drop + sizeof(DROPFILES), wfile, fl * 2);
    UINT cf = RegisterClipboardFormatW(L"Titania Cross");
    if (!OpenClipboard(w) || !EmptyClipboard()) { printf("FAIL open\n"); return 1; }
    SetClipboardData(CF_UNICODETEXT, global_of(L"cross\r\nprocess", 30));
    SetClipboardData(CF_DIB, make_dib());
    SetClipboardData(CF_HDROP, global_of(drop, sizeof(DROPFILES) + (fl + 1) * 2));
    SetClipboardData(cf, global_of("abc", 4));
    SetClipboardData(RegisterClipboardFormatW(L"Titania Late"), NULL);   /* rendered when the other process asks */
    SetClipboardData(RegisterClipboardFormatW(L"HTML Format"), make_cf_html("<b>bold</b>"));   /* through text/html */
    SetClipboardData(RegisterClipboardFormatW(L"Rich Text Format"), global_of("{\\rtf1 hi}", 11));   /* through text/rtf */
    DWORD cut = DROPEFFECT_MOVE;   /* files cut, not copied */
    SetClipboardData(RegisterClipboardFormatW(L"Preferred DropEffect"), global_of(&cut, 4));
    CloseClipboard();
    printf("SERVING\n"); fflush(stdout);
    DWORD end = GetTickCount() + (DWORD)ms;
    while ((int)(end - GetTickCount()) > 0) { MsgWaitForMultipleObjects(0, NULL, FALSE, 50, QS_ALLINPUT); pump(); }
    DeleteFileA(file);
    return 0;
}
static int read_other(void)
{
    HWND w = make_window(L"clip read", FALSE);
    AddClipboardFormatListener(w);
    ShowWindow(w, SW_SHOW);
    wait_focus(w);
    DWORD end = GetTickCount() + 5000;
    while ((int)(end - GetTickCount()) > 0 && !IsClipboardFormatAvailable(CF_HDROP)) { pump(); Sleep(20); }
    pump();
    CHECK(clip_updates >= 1);
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && IsClipboardFormatAvailable(CF_DIB) && IsClipboardFormatAvailable(CF_HDROP));
    UINT cf = RegisterClipboardFormatW(L"Titania Cross");
    CHECK(IsClipboardFormatAvailable(cf));
    CHECK(GetClipboardOwner() == NULL);   /* another program owns it */
    CHECK(OpenClipboard(w));
    HANDLE t = GetClipboardData(CF_UNICODETEXT);
    CHECK(t && !wcscmp((WCHAR *)GlobalLock(t), L"cross\r\nprocess"));   /* LF on the wire, CRLF again here */
    if (t) GlobalUnlock(t);
    HANDLE a = GetClipboardData(CF_TEXT);
    CHECK(a && !strcmp((char *)GlobalLock(a), "cross\r\nprocess"));
    if (a) GlobalUnlock(a);
    HANDLE d = GetClipboardData(CF_DIB);   /* through image/png */
    CHECK(d && ((BITMAPINFOHEADER *)GlobalLock(d))->biWidth == 2);
    if (d) { GlobalUnlock(d); CHECK(dib_pixel(d, 0) == 0xFF0000 && dib_pixel(d, 1) == 0x00FF00); }
    HANDLE h = GetClipboardData(CF_HDROP);
    WCHAR path[MAX_PATH] = { 0 };
    if (h) {   /* DROPFILES: wide, one path, then the double NUL */
        DROPFILES *df = (DROPFILES *)GlobalLock(h);
        CHECK(df->fWide && df->pFiles == sizeof(DROPFILES));
        WCHAR *p = (WCHAR *)((BYTE *)df + df->pFiles);
        wcsncpy(path, p, MAX_PATH - 1);
        CHECK(p[wcslen(p) + 1] == 0);
        GlobalUnlock(h);
    } else CHECK(h != NULL);
    CHECK(wcsstr(path, L"titania clip file.txt") != NULL && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    HANDLE c = GetClipboardData(cf);
    CHECK(c && !strcmp((char *)GlobalLock(c), "abc"));
    if (c) GlobalUnlock(c);
    HANDLE late = GetClipboardData(RegisterClipboardFormatW(L"Titania Late"));   /* WM_RENDERFORMAT in the other process */
    CHECK(late && !wcscmp((WCHAR *)GlobalLock(late), L"rendered late"));
    if (late) GlobalUnlock(late);
    char frag[256] = "";
    CHECK(html_fragment(GetClipboardData(RegisterClipboardFormatW(L"HTML Format")), frag, sizeof frag) && !strcmp(frag, "<b>bold</b>"));
    HANDLE rtf = GetClipboardData(RegisterClipboardFormatW(L"Rich Text Format"));
    CHECK(rtf && !strcmp((char *)GlobalLock(rtf), "{\\rtf1 hi}"));
    if (rtf) GlobalUnlock(rtf);
    CHECK(dword_of(GetClipboardData(RegisterClipboardFormatW(L"Preferred DropEffect"))) == DROPEFFECT_MOVE);
    CHECK(CloseClipboard());
    if (!fails) printf("CLIPBOARD CROSS OK\n");
    return fails;
}

/* ---- with a native Wayland program (tests/clipnative.sh drives this and tests/wlpeer) ----
 * Commands one per line on stdin, each ends with "DONE <command> <failures so far>":
 *   focus          a new visible window, wait for the compositor's keyboard focus
 *   set PATH       our formats on the clipboard (PATH: a file for CF_HDROP)
 *   bg             CF_UNICODETEXT "background" while another program has the focus (queued until ours)
 *   owned          after bg and focus: the queued clipboard is still ours (no WM_DESTROYCLIPBOARD, our text)
 *   bgempty        EmptyClipboard while another program has the focus
 *   lost           someone else took the clipboard: WM_DESTROYCLIPBOARD, no owner, our data gone
 *   newer TEXT     as lost, and their CF_UNICODETEXT is TEXT (a newer copy beat our queued set)
 *   drip           their text never ends: GetClipboardData fails in time
 *   bomb           their PNG claims a huge image: no CF_DIB, no big allocation
 *   uris PATH      their text/uri-list: CF_HDROP has PATH only (remote hosts and broken escapes skipped)
 *   read PATH      the native program's selection: text, HTML, RTF, files (PATH must be among them), cut, PNG
 *   delayed        delayed CF_UNICODETEXT, then DestroyWindow of the owner (WM_RENDERALLFORMATS) */
static HWND cur_win, bg_win;
static DWORD WINAPI stdin_reader(void *p)
{
    char line[1024];
    DWORD tid = (DWORD)(ULONG_PTR)p;
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = 0;
        PostThreadMessageA(tid, WM_APP, 0, (LPARAM)_strdup(line));
    }
    PostThreadMessageA(tid, WM_APP, 0, (LPARAM)_strdup("quit"));
    return 0;
}
static void pump_for(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((int)(end - GetTickCount()) > 0) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); }
}
static BOOL native_focus(void)
{
    HWND w = make_window(L"clip native", TRUE);
    DWORD end = GetTickCount() + 4000;
    while ((int)(end - GetTickCount()) > 0 && GetForegroundWindow() != w) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); }
    pump_for(200);
    cur_win = w;
    return GetForegroundWindow() == w;
}
static void native_set(const char *path)
{
    WCHAR wpath[MAX_PATH]; MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH);
    size_t fl = wcslen(wpath) + 1;
    BYTE drop[sizeof(DROPFILES) + (MAX_PATH + 2) * 2] = { 0 };
    DROPFILES *df = (DROPFILES *)drop; df->pFiles = sizeof(DROPFILES); df->fWide = TRUE;
    memcpy(drop + sizeof(DROPFILES), wpath, fl * 2);
    DWORD cut = DROPEFFECT_MOVE;
    CHECK(OpenClipboard(cur_win) && EmptyClipboard());
    SetClipboardData(CF_UNICODETEXT, global_of(L"line1\r\nline2 \x00fc", 30));
    SetClipboardData(CF_DIB, make_dib());
    SetClipboardData(CF_HDROP, global_of(drop, sizeof(DROPFILES) + (fl + 1) * 2));
    SetClipboardData(RegisterClipboardFormatW(L"Preferred DropEffect"), global_of(&cut, 4));
    SetClipboardData(RegisterClipboardFormatW(L"HTML Format"), make_cf_html("<b>bold</b>"));
    SetClipboardData(RegisterClipboardFormatW(L"Rich Text Format"), global_of("{\\rtf1 hi}", 11));
    SetClipboardData(RegisterClipboardFormatW(L"Titania Late"), NULL);   /* WM_RENDERFORMAT when the native program asks */
    CHECK(CloseClipboard());
}
static void native_bg(void)
{
    CHECK(GetForegroundWindow() != cur_win);   /* the native program has the focus */
    CHECK(OpenClipboard(cur_win) && EmptyClipboard());
    bg_win = cur_win;
    CHECK(SetClipboardData(CF_UNICODETEXT, global_of(L"background", 22)) != NULL);
    CHECK(CloseClipboard());
    CHECK(OpenClipboard(cur_win));   /* this process has it at once */
    HANDLE t = GetClipboardData(CF_UNICODETEXT);
    CHECK(t && !wcscmp((WCHAR *)GlobalLock(t), L"background"));
    if (t) GlobalUnlock(t);
    CHECK(CloseClipboard());
}
static BOOL text_is(const WCHAR *want)
{
    HANDLE t = GetClipboardData(CF_UNICODETEXT);
    BOOL ok = t && !wcscmp((WCHAR *)GlobalLock(t), want);
    if (t) GlobalUnlock(t);
    return ok;
}
static void native_owned(int destroy_before)
{
    pump_for(500);   /* the compositor's selection event at the focus came (bug: it wiped our queued data) */
    CHECK(destroy_msgs == destroy_before);
    CHECK(GetClipboardOwner() == bg_win);
    CHECK(OpenClipboard(cur_win));
    CHECK(text_is(L"background"));
    CHECK(CloseClipboard());
}
static void native_bgempty(void)
{
    CHECK(GetForegroundWindow() != cur_win);
    CHECK(OpenClipboard(cur_win) && EmptyClipboard() && CloseClipboard());
}
static void native_newer(int destroy_before, const char *text)
{
    WCHAR want[64]; MultiByteToWideChar(CP_UTF8, 0, text, -1, want, 64);
    DWORD end = GetTickCount() + 3000;
    while ((int)(end - GetTickCount()) > 0 && destroy_msgs == destroy_before) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); }
    CHECK(destroy_msgs > destroy_before);   /* bug: our queued set replaced their newer copy */
    CHECK(GetClipboardOwner() == NULL);
    CHECK(OpenClipboard(cur_win));
    CHECK(text_is(want));
    CHECK(CloseClipboard());
}
/* the clipboard holds this text (after the bridge had time to decide on a repeated selection) */
static void native_text(const char *text)
{
    WCHAR want[64]; MultiByteToWideChar(CP_UTF8, 0, text, -1, want, 64);
    pump_for(500);
    CHECK(OpenClipboard(cur_win));
    CHECK(text_is(want));
    CHECK(CloseClipboard());
}
static void wait_format(UINT f) { DWORD end = GetTickCount() + 4000; while ((int)(end - GetTickCount()) > 0 && !IsClipboardFormatAvailable(f)) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); } }
static void native_drip(void)
{
    wait_format(CF_UNICODETEXT);
    CHECK(OpenClipboard(cur_win));
    DWORD t0 = GetTickCount();
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    DWORD dt = GetTickCount() - t0;
    CHECK(h == NULL && dt < 7000);   /* bug: each byte restarted the timeout, the call hung for as long as the peer wrote */
    if (h || dt >= 7000) printf("drip: %p after %lu ms\n", h, (unsigned long)dt);
    CHECK(CloseClipboard());
}
typedef struct { DWORD cb, faults; SIZE_T peak, ws, a, b, c, d, e, f, g; } pmc_t;
static SIZE_T peak_ws(void)
{
    BOOL (WINAPI *get)(HANDLE, pmc_t *, DWORD) = (BOOL (WINAPI *)(HANDLE, pmc_t *, DWORD))GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "K32GetProcessMemoryInfo");
    pmc_t c = { sizeof c };
    return get && get(GetCurrentProcess(), &c, sizeof c) ? c.peak : 0;
}
static void native_bomb(void)
{
    wait_format(CF_DIB);
    CHECK(IsClipboardFormatAvailable(CF_DIB));
    SIZE_T before = peak_ws();
    CHECK(OpenClipboard(cur_win));
    CHECK(GetClipboardData(CF_DIB) == NULL);
    CHECK(CloseClipboard());
    SIZE_T after = peak_ws();
    CHECK(before && after - before < (SIZE_T)64 << 20);   /* bug: a 100-byte PNG made it allocate 256 MiB */
    if (after - before >= (SIZE_T)64 << 20) printf("bomb: peak +%lu MiB\n", (unsigned long)((after - before) >> 20));
}
static void native_uris(const char *path)
{
    wait_format(CF_HDROP);
    CHECK(OpenClipboard(cur_win));
    HANDLE h = GetClipboardData(CF_HDROP);
    WCHAR want[MAX_PATH], got[MAX_PATH] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, path, -1, want, MAX_PATH);
    UINT n = h ? DragQueryFileW((HDROP)h, 0xFFFFFFFF, NULL, 0) : 0;
    CHECK(n == 1 && DragQueryFileW((HDROP)h, 0, got, MAX_PATH) && !lstrcmpiW(got, want));
    for (UINT i = 0; n != 1 && i < n; i++) { DragQueryFileW((HDROP)h, i, got, MAX_PATH); printf("uris: %ls\n", got); }
    CHECK(CloseClipboard());
}
static void native_lost(int destroy_before)
{
    DWORD end = GetTickCount() + 3000;
    while ((int)(end - GetTickCount()) > 0 && destroy_msgs == destroy_before) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); }
    CHECK(destroy_msgs > destroy_before);   /* bug: the old owner was never told (OleIsCurrentClipboard stayed TRUE) */
    CHECK(GetClipboardOwner() == NULL);
    /* without the focus we have not seen their offer: our old text must not be pasted */
    CHECK(OpenClipboard(cur_win));
    HANDLE t = GetClipboardData(CF_UNICODETEXT);
    CHECK(!t || wcscmp((WCHAR *)GlobalLock(t), L"background"));
    if (t) GlobalUnlock(t);
    CHECK(CloseClipboard());
}
static void native_read(const char *path)
{
    DWORD end = GetTickCount() + 4000;
    while ((int)(end - GetTickCount()) > 0 && !IsClipboardFormatAvailable(CF_HDROP)) { MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT); pump(); }
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && IsClipboardFormatAvailable(CF_HDROP) && IsClipboardFormatAvailable(CF_DIB));
    CHECK(OpenClipboard(cur_win));
    HANDLE t = GetClipboardData(CF_UNICODETEXT);
    CHECK(t && !wcscmp((WCHAR *)GlobalLock(t), L"n1\r\nn2 \x00e9"));   /* LF from the native program, CRLF here */
    if (t) GlobalUnlock(t);
    HANDLE a = GetClipboardData(CF_TEXT);
    CHECK(a && !strncmp((char *)GlobalLock(a), "n1\r\nn2 ", 7));
    if (a) GlobalUnlock(a);
    char frag[256] = "";
    CHECK(html_fragment(GetClipboardData(RegisterClipboardFormatW(L"HTML Format")), frag, sizeof frag) && !strcmp(frag, "<i>it</i>"));
    HANDLE rtf = GetClipboardData(RegisterClipboardFormatW(L"Rich Text Format"));
    CHECK(rtf && !strcmp((char *)GlobalLock(rtf), "{\\rtf1 native}"));
    if (rtf) GlobalUnlock(rtf);
    CHECK(dword_of(GetClipboardData(RegisterClipboardFormatW(L"Preferred DropEffect"))) == DROPEFFECT_MOVE);   /* gnome-copied-files "cut" */
    HANDLE h = GetClipboardData(CF_HDROP);
    WCHAR want[MAX_PATH], got[MAX_PATH] = { 0 };
    MultiByteToWideChar(CP_UTF8, 0, path, -1, want, MAX_PATH);
    CHECK(h && DragQueryFileW((HDROP)h, 0xFFFFFFFF, NULL, 0) == 1 && DragQueryFileW((HDROP)h, 0, got, MAX_PATH) && !lstrcmpiW(got, want));
    HANDLE d = GetClipboardData(CF_DIB);   /* the PNG the native program got from us */
    CHECK(d && dib_pixel(d, 0) == 0xFF0000 && dib_pixel(d, 1) == 0x00FF00);
    CHECK(GetClipboardOwner() == NULL);
    CHECK(CloseClipboard());
}
static void native_delayed(void)
{
    render_all_msgs = 0;
    CHECK(OpenClipboard(cur_win) && EmptyClipboard());
    SetClipboardData(CF_UNICODETEXT, NULL);
    CHECK(CloseClipboard());
    DestroyWindow(cur_win);   /* WM_RENDERALLFORMATS: the native program still gets the text */
    cur_win = NULL;
    CHECK(render_all_msgs == 1 && render_all_owner);
}
static int native(void)
{
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    CreateThread(NULL, 0, stdin_reader, (void *)(ULONG_PTR)GetCurrentThreadId(), 0, NULL);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("READY\n");
    int destroy_before = 0;
    for (;;) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 50, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message != WM_APP || m.hwnd) { TranslateMessage(&m); DispatchMessageW(&m); continue; }
            char *line = (char *)m.lParam, *arg = strchr(line, ' ');
            if (arg) *arg++ = 0;
            if (!strcmp(line, "quit")) { free(line); printf("DONE quit %d\n", fails); return fails; }
            if (!strcmp(line, "focus")) CHECK(native_focus());
            else if (!strcmp(line, "set")) { native_set(arg ? arg : ""); destroy_before = destroy_msgs; }
            else if (!strcmp(line, "bg")) { native_bg(); destroy_before = destroy_msgs; }
            else if (!strcmp(line, "owned")) native_owned(destroy_before);
            else if (!strcmp(line, "bgempty")) native_bgempty();
            else if (!strcmp(line, "lost")) native_lost(destroy_before);
            else if (!strcmp(line, "newer")) native_newer(destroy_before, arg ? arg : "");
            else if (!strcmp(line, "text")) native_text(arg ? arg : "");
            else if (!strcmp(line, "drip")) native_drip();
            else if (!strcmp(line, "bomb")) native_bomb();
            else if (!strcmp(line, "uris")) native_uris(arg ? arg : "");
            else if (!strcmp(line, "read")) native_read(arg ? arg : "");
            else if (!strcmp(line, "delayed")) native_delayed();
            else { printf("FAIL unknown command %s\n", line); fails++; }
            printf("DONE %s %d\n", line, fails);
            free(line);
        }
    }
}

/* ---- the OLE clipboard (src/oleclip.cpp) ---- */
typedef struct { IDataObject iface; LONG ref; int getdata_calls; UINT fmt2; strict_stream *ss; } test_do;
typedef struct { IEnumFORMATETC iface; LONG ref; int pos; UINT fmt2; DWORD tymed2; } test_enum;
static HRESULT WINAPI te_qi(IEnumFORMATETC *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumFORMATETC)) { *out = t; t->lpVtbl->AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI te_addref(IEnumFORMATETC *t) { return InterlockedIncrement(&((test_enum *)t)->ref); }
static ULONG WINAPI te_release(IEnumFORMATETC *t) { LONG r = InterlockedDecrement(&((test_enum *)t)->ref); if (!r) free(t); return r; }
static HRESULT WINAPI te_next(IEnumFORMATETC *t, ULONG n, FORMATETC *f, ULONG *got)
{
    test_enum *e = (test_enum *)t; ULONG k = 0;
    for (; k < n && e->pos < 2; k++, e->pos++) {
        FORMATETC x = { e->pos == 0 ? CF_UNICODETEXT : (CLIPFORMAT)e->fmt2, NULL, DVASPECT_CONTENT, -1, e->pos && e->tymed2 ? e->tymed2 : TYMED_HGLOBAL };
        f[k] = x;
    }
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI te_skip(IEnumFORMATETC *t, ULONG n) { ((test_enum *)t)->pos += n; return S_OK; }
static HRESULT WINAPI te_reset(IEnumFORMATETC *t) { ((test_enum *)t)->pos = 0; return S_OK; }
static HRESULT WINAPI te_clone(IEnumFORMATETC *t, IEnumFORMATETC **out) { (void)t; *out = NULL; return E_NOTIMPL; }
static IEnumFORMATETCVtbl te_vtbl = { te_qi, te_addref, te_release, te_next, te_skip, te_reset, te_clone };

static HRESULT WINAPI td_qi(IDataObject *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) { *out = t; t->lpVtbl->AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDataObject *t) { return InterlockedIncrement(&((test_do *)t)->ref); }
static ULONG WINAPI td_release(IDataObject *t) { return InterlockedDecrement(&((test_do *)t)->ref); }   /* static object */
static HRESULT WINAPI td_getdata(IDataObject *t, FORMATETC *f, STGMEDIUM *m)
{
    test_do *d = (test_do *)t;
    d->getdata_calls++;
    if (d->ss && f->cfFormat == d->fmt2 && (f->tymed & TYMED_ISTREAM)) {   /* the program's own stream */
        m->tymed = TYMED_ISTREAM; m->pstm = &d->ss->iface; m->pUnkForRelease = NULL;
        m->pstm->lpVtbl->AddRef(m->pstm);
        return S_OK;
    }
    if (!(f->tymed & TYMED_HGLOBAL)) return DV_E_TYMED;
    const void *src; SIZE_T n;
    static const WCHAR text[] = L"ole clip";
    static const char blob[] = "private-bytes";
    if (f->cfFormat == CF_UNICODETEXT) { src = text; n = sizeof text; }
    else if (f->cfFormat == d->fmt2) { src = blob; n = sizeof blob; }
    else return DV_E_FORMATETC;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n); memcpy(GlobalLock(g), src, n); GlobalUnlock(g);
    m->tymed = TYMED_HGLOBAL; m->hGlobal = g; m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI td_getdatahere(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI td_querygetdata(IDataObject *t, FORMATETC *f) { return f->cfFormat == CF_UNICODETEXT || f->cfFormat == ((test_do *)t)->fmt2 ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI td_canon(IDataObject *t, FORMATETC *a, FORMATETC *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI td_setdata(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)t; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI td_enum(IDataObject *t, DWORD dir, IEnumFORMATETC **out)
{
    if (dir != DATADIR_GET) return E_NOTIMPL;
    test_enum *e = calloc(1, sizeof *e); e->iface.lpVtbl = &te_vtbl; e->ref = 1; e->fmt2 = ((test_do *)t)->fmt2; if (((test_do *)t)->ss) e->tymed2 = TYMED_ISTREAM;
    *out = &e->iface; return S_OK;
}
static HRESULT WINAPI td_dadvise(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI td_dunadvise(IDataObject *t, DWORD c) { (void)t; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI td_enumdadvise(IDataObject *t, IEnumSTATDATA **e) { (void)t; (void)e; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl td_vtbl = { td_qi, td_addref, td_release, td_getdata, td_getdatahere, td_querygetdata, td_canon, td_setdata, td_enum,
                                    td_dadvise, td_dunadvise, td_enumdadvise };
/* a format rendered from the program's IStream (TYMED_ISTREAM) is read up to the stream's size, from its start (bug:
 * 4 KiB reads until one returned nothing: a Read at the end of the program's stream, the Guild Wars 2 crash class) */
static void test_ole_clipboard_stream(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)));
    static BYTE data[8192];
    for (int i = 0; i < (int)sizeof data; i++) data[i] = (BYTE)(i * 13 + 1);
    /* a multiple of the old 4 KiB parts, 1 byte, empty, Stat failing (the end is found by reading there), a stream
     * that cannot seek to its start (read from where it is to its size: bug, its whole size from there, across the end) */
    static const ULONG sizes[] = { 8192, 5000, 1, 0, 8192, 5000 };
    for (int k = 0; k < 6; k++) {
        strict_stream t;
        strict_stream_init(&t, data, sizes[k]);
        t.strict_cross = FALSE;
        if (k == 4) t.stat_hr = E_NOTIMPL;
        if (k == 5) t.seek_set_hr = STG_E_INVALIDFUNCTION;
        t.pos = sizes[k] / 2;   /* wherever the program left it: rendered from the start */
        test_do obj = { { &td_vtbl }, 1, 0, RegisterClipboardFormatW(L"Titania OLE stream format"), &t };
        CHECK(OleSetClipboard(&obj.iface) == S_OK);
        CHECK(OpenClipboard(NULL));
        HANDLE h = GetClipboardData(obj.fmt2);
        CHECK(h != NULL);
        if (h) {
            const BYTE *p = GlobalLock(h);
            ULONG from = k == 5 ? sizes[k] / 2 : 0;
            CHECK(p && GlobalSize(h) >= sizes[k] - from && !memcmp(p, data + from, sizes[k] - from));
            GlobalUnlock(h);
        }
        CloseClipboard();
        CHECK(t.reads > 0 || !sizes[k]);
        if (k != 4) CHECK(strict_stream_ok(&t));
        else CHECK(t.bad_seeks == 0 && t.bad_reads <= 1);
        if (k != 5) CHECK(t.pos == sizes[k] / 2);   /* the program's position is put back (Wine) */
        CHECK(OleSetClipboard(NULL) == S_OK);
        CHECK(t.ref == 1);   /* the medium was released */
    }
    OleUninitialize();
}

static void test_ole_clipboard(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)));
    test_do obj = { { &td_vtbl }, 1, 0, RegisterClipboardFormatW(L"Titania OLE test format") };
    IDataObject *d = &obj.iface;
    CHECK(OleIsCurrentClipboard(NULL) == S_FALSE && OleIsCurrentClipboard(d) == S_FALSE);
    CHECK(OleSetClipboard(d) == S_OK);
    CHECK(obj.ref == 2);                                              /* the clipboard holds a reference */
    CHECK(OleIsCurrentClipboard(d) == S_OK);
    CHECK(obj.getdata_calls == 0);                                    /* delayed rendering */
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && IsClipboardFormatAvailable(obj.fmt2));
    CHECK(IsClipboardFormatAvailable(RegisterClipboardFormatW(L"Ole Private Data")));
    /* user32 readers get the data through WM_RENDERFORMAT */
    CHECK(OpenClipboard(NULL));
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    CHECK(h && !wcscmp((const WCHAR *)GlobalLock(h), L"ole clip"));
    if (h) GlobalUnlock(h);
    CloseClipboard();
    CHECK(obj.getdata_calls == 1);
    /* OleGetClipboard: a data object over the clipboard */
    IDataObject *g = NULL;
    CHECK(OleGetClipboard(&g) == S_OK && g != NULL);
    if (g) {
        FORMATETC f = { (CLIPFORMAT)obj.fmt2, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM m;
        CHECK(g->lpVtbl->QueryGetData(g, &f) == S_OK);
        CHECK(g->lpVtbl->GetData(g, &f, &m) == S_OK && m.tymed == TYMED_HGLOBAL && !strcmp((const char *)GlobalLock(m.hGlobal), "private-bytes"));
        GlobalUnlock(m.hGlobal); ReleaseStgMedium(&m);
        f.tymed = TYMED_ISTREAM;
        CHECK(g->lpVtbl->GetData(g, &f, &m) == S_OK && m.tymed == TYMED_ISTREAM);
        if (m.tymed == TYMED_ISTREAM) { char b[32] = ""; ULONG got = 0; m.pstm->lpVtbl->Read(m.pstm, b, sizeof b, &got); CHECK(got == 14 && !strcmp(b, "private-bytes")); ReleaseStgMedium(&m); }
        FORMATETC bad = { CF_BITMAP, NULL, DVASPECT_CONTENT, -1, TYMED_GDI };
        CHECK(g->lpVtbl->QueryGetData(g, &bad) == DV_E_CLIPFORMAT);
        bad.cfFormat = CF_UNICODETEXT; bad.tymed = TYMED_GDI;
        CHECK(g->lpVtbl->QueryGetData(g, &bad) == S_OK);
        bad.tymed = TYMED_HGLOBAL; bad.dwAspect = DVASPECT_ICON;
        memset(&m, 0, sizeof m);
        CHECK(g->lpVtbl->GetData(g, &bad, &m) == S_OK);
        if (m.tymed) ReleaseStgMedium(&m);
        IEnumFORMATETC *e = NULL;
        CHECK(g->lpVtbl->EnumFormatEtc(g, DATADIR_GET, &e) == S_OK && e);
        if (e) {
            FORMATETC x; ULONG got; int text = 0, priv = 0, n = 0;
            while (e->lpVtbl->Next(e, 1, &x, &got) == S_OK) { n++; if (x.cfFormat == CF_UNICODETEXT) text = 1; if (x.cfFormat == obj.fmt2) priv = 1; }
            CHECK(text && priv && n >= 2);
            e->lpVtbl->Release(e);
        }
        CHECK(g->lpVtbl->EnumFormatEtc(g, DATADIR_SET, &e) == E_NOTIMPL);
        g->lpVtbl->Release(g);
    }
    CHECK(OleGetClipboard(NULL) == E_INVALIDARG);
    /* OleFlushClipboard renders everything and lets go of the object; the data stays */
    obj.getdata_calls = 0;
    CHECK(OleFlushClipboard() == S_OK);
    CHECK(obj.getdata_calls == 2 && obj.ref == 1);
    CHECK(OleIsCurrentClipboard(d) == S_FALSE);
    CHECK(OpenClipboard(NULL));
    h = GetClipboardData(obj.fmt2);
    CHECK(h && !strcmp((const char *)GlobalLock(h), "private-bytes"));
    if (h) GlobalUnlock(h);
    CloseClipboard();
    CHECK(obj.getdata_calls == 2);
    CHECK(OleFlushClipboard() == S_OK);                               /* nothing of ours: nothing to do */
    /* another owner takes over: our object is released */
    CHECK(OleSetClipboard(d) == S_OK && obj.ref == 2);
    CHECK(OpenClipboard(NULL) && EmptyClipboard());
    CloseClipboard();
    CHECK(obj.ref == 1 && OleIsCurrentClipboard(d) == S_FALSE);
    /* OleSetClipboard(NULL) empties the clipboard we own */
    CHECK(OleSetClipboard(d) == S_OK && OleSetClipboard(NULL) == S_OK);
    CHECK(obj.ref == 1 && !IsClipboardFormatAvailable(CF_UNICODETEXT));
    OleUninitialize();
}
static int set_once(void)
{
    if (!OpenClipboard(NULL) || !EmptyClipboard()) return 1;
    if (!SetClipboardData(CF_TEXT, global_of("xproc1", 7))) { CloseClipboard(); return 2; }
    return CloseClipboard() ? 0 : 3;
}
int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "serve")) return serve(atoi(argv[2]));
    if (argc > 1 && !strcmp(argv[1], "read")) return read_other();
    if (argc > 1 && !strcmp(argv[1], "native")) return native();
    if (argc > 1 && !strcmp(argv[1], "set_once")) return set_once();
    test_local();
    test_render_all();
    test_empty_other_thread();
    test_render_other_thread();
    test_drop();
    test_ole_clipboard();
    test_ole_clipboard_stream();
    if (!fails) printf("CLIPBOARD OK\n");
    return fails;
}
