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

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int clip_updates, render_requests, destroy_msgs;
static UINT render_fmt;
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
    }
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
static HGLOBAL global_of(const void *p, size_t n) { HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n); memcpy(GlobalLock(g), p, n); GlobalUnlock(g); return g; }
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
    CHECK(!SetClipboardData(0, global_of("x", 2)) && GetLastError() == ERROR_INVALID_PARAMETER);   /* failure: format 0 */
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
    /* CF_UNICODETEXT from CF_TEXT; setting the text again drops the synthesized copy */
    CHECK(OpenClipboard(w) && EmptyClipboard());
    CHECK(SetClipboardData(CF_TEXT, global_of("ansi", 5)) != NULL);
    HANDLE u = GetClipboardData(CF_UNICODETEXT);
    CHECK(u && !wcscmp((WCHAR *)GlobalLock(u), L"ansi"));
    if (u) GlobalUnlock(u);
    CHECK(SetClipboardData(CF_TEXT, global_of("two", 4)) != NULL);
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
    CHECK(EmptyClipboard() && destroy_msgs == 1 && GetClipboardOwner() == w2);
    CHECK(CloseClipboard());
    /* registered formats */
    UINT cf = RegisterClipboardFormatW(L"Titania Clip");
    WCHAR name[32];
    CHECK(cf >= 0xC000 && RegisterClipboardFormatA("TITANIA CLIP") == cf && GetClipboardFormatNameW(cf, name, 32) == 12 && !wcscmp(name, L"Titania Clip"));
    SetLastError(0);
    CHECK(!RegisterClipboardFormatW(L"") && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GetClipboardFormatNameW(CF_TEXT, name, 32));   /* failure: not a registered format */
    CHECK(OpenClipboard(w) && EmptyClipboard() && SetClipboardData(cf, global_of("raw\0data", 8)) && CloseClipboard());
    CHECK(OpenClipboard(w));
    HANDLE r = GetClipboardData(cf);
    CHECK(r && GlobalSize(r) >= 8 && !memcmp(GlobalLock(r), "raw\0data", 8));
    if (r) GlobalUnlock(r);
    CHECK(CloseClipboard());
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
    CloseClipboard();
    printf("SERVING\n"); fflush(stdout);
    DWORD end = GetTickCount() + (DWORD)ms;
    while ((int)(end - GetTickCount()) > 0) { MsgWaitForMultipleObjects(0, NULL, FALSE, 50, QS_ALLINPUT); pump(); }
    DeleteFileA(file);
    return 0;
}
static int read_other(void)
{
    HWND w = make_window(L"clip read", TRUE);
    AddClipboardFormatListener(w);
    wait_focus(w);
    DWORD end = GetTickCount() + 5000;
    while ((int)(end - GetTickCount()) > 0 && !IsClipboardFormatAvailable(CF_HDROP)) { pump(); Sleep(20); }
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
    CHECK(CloseClipboard());
    if (!fails) printf("CLIPBOARD CROSS OK\n");
    return fails;
}


/* ---- the OLE clipboard (src/oleclip.cpp) ---- */
typedef struct { IDataObject iface; LONG ref; int getdata_calls; UINT fmt2; } test_do;
typedef struct { IEnumFORMATETC iface; LONG ref; int pos; UINT fmt2; } test_enum;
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
        FORMATETC x = { e->pos == 0 ? CF_UNICODETEXT : (CLIPFORMAT)e->fmt2, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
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
    test_enum *e = calloc(1, sizeof *e); e->iface.lpVtbl = &te_vtbl; e->ref = 1; e->fmt2 = ((test_do *)t)->fmt2;
    *out = &e->iface; return S_OK;
}
static HRESULT WINAPI td_dadvise(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI td_dunadvise(IDataObject *t, DWORD c) { (void)t; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI td_enumdadvise(IDataObject *t, IEnumSTATDATA **e) { (void)t; (void)e; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl td_vtbl = { td_qi, td_addref, td_release, td_getdata, td_getdatahere, td_querygetdata, td_canon, td_setdata, td_enum,
                                    td_dadvise, td_dunadvise, td_enumdadvise };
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
        CHECK(g->lpVtbl->QueryGetData(g, &bad) == DV_E_FORMATETC);
        bad.cfFormat = CF_UNICODETEXT; bad.tymed = TYMED_GDI;
        CHECK(g->lpVtbl->QueryGetData(g, &bad) == DV_E_TYMED);
        bad.tymed = TYMED_HGLOBAL; bad.dwAspect = DVASPECT_ICON;
        CHECK(g->lpVtbl->GetData(g, &bad, &m) == DV_E_DVASPECT);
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
int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "serve")) return serve(atoi(argv[2]));
    if (argc > 1 && !strcmp(argv[1], "read")) return read_other();
    test_local();
    test_drop();
    test_ole_clipboard();
    if (!fails) printf("CLIPBOARD OK\n");
    return fails;
}
