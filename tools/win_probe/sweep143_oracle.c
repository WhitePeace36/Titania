/*
 * sweep143_oracle.c - suite "q1440cb2": exceptions out of callbacks, second part (questions 118, 119, 124, 125).
 *   cb      the frame of sweep138_oracle.c with the cases of sweep143_apis.h: an API inside a callback of another API, messages
 *           the system sends, hooks, menus, thread pool, comctl32, wininet, winhttp
 *   state   what an API leaves behind when an exception went through it
 *   trace   RtlCaptureStackBackTrace inside a callback
 * Frame and output: see q1440.h.
 */
#define Q98_APIS_FILE "sweep143_apis.h"
#ifdef __GNUC__
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "sweep138_oracle.c"
#include <mmsystem.h>
#include <richedit.h>
#include <ole2.h>
#ifdef _MSC_VER
#pragma comment(lib, "winmm.lib")
#endif

/* ==== state ==== */
static volatile LONG g_r2;          /* 1: the next callback raises */
static void now(void) { if (InterlockedExchange(&g_r2, 0)) RaiseException(0xE0001234, 0, 0, NULL); }
static LRESULT CALLBACK st_sub(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR d) { (void)id; (void)d; if (m == WM_APP) now(); return DefSubclassProc(h, m, w, l); }
static WNDPROC g_oldproc;
static LRESULT CALLBACK st_own_sub(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) now(); return CallWindowProcW(g_oldproc, h, m, w, l); }
static DWORD CALLBACK st_progress(LARGE_INTEGER a, LARGE_INTEGER b, LARGE_INTEGER c, LARGE_INTEGER d, DWORD s, DWORD r, HANDLE x, HANDLE y, void *p) { (void)a; (void)b; (void)c; (void)d; (void)s; (void)x; (void)y; (void)p; if (r == CALLBACK_CHUNK_FINISHED) now(); return PROGRESS_CONTINUE; }
static int CALLBACK st_mf(HDC d, HANDLETABLE *t, METARECORD *r, int n, LPARAM l) { (void)d; (void)t; (void)r; (void)n; (void)l; now(); return 1; }
static int CALLBACK st_emf(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { (void)d; (void)t; (void)r; (void)n; (void)l; now(); return 1; }
static LRESULT CALLBACK st_parent(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_COMMAND && HIWORD(w) == EN_CHANGE) now(); return DefWindowProcW(h, m, w, l); }
static LRESULT CALLBACK st_mmio(LPSTR i, UINT m, LPARAM a, LPARAM b)
{
    (void)i; (void)a;
    if (m == MMIOM_READ) { if (g_r2 == 2) ExitThread(3); now(); memset((void *)a, 0, (size_t)b); return b; }
    return 0;
}
static HMMIO g_mm;
static DWORD WINAPI mm_reader(void *p) { char b[64]; (void)p; return (DWORD)mmioRead(g_mm, b, 64); }
static DWORD WINAPI mm_closer(void *p) { (void)p; return mmioClose(g_mm, 0) + 100; }
static HRESULT STDMETHODCALLTYPE ds_qi(IDropSource *t, const IID *i, void **o) { if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IDropSource)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ds_ref(IDropSource *t) { (void)t; return 2; }
static int g_dsn;
static HRESULT STDMETHODCALLTYPE ds_go(IDropSource *t, BOOL esc, DWORD k) { (void)t; (void)esc; (void)k; g_dsn++; now(); return DRAGDROP_S_CANCEL; }
static HRESULT STDMETHODCALLTYPE ds_fb(IDropSource *t, DWORD e) { (void)t; (void)e; return DRAGDROP_S_USEDEFAULTCURSORS; }
static IDropSourceVtbl g_dsvt = { ds_qi, ds_ref, ds_ref, ds_go, ds_fb };
static IDropSource g_ds = { &g_dsvt };
static HRESULT STDMETHODCALLTYPE do_qi(IDataObject *t, const IID *i, void **o) { if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IDataObject)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE do_ref(IDataObject *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE do_get(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE do_query(IDataObject *t, FORMATETC *f) { (void)t; (void)f; return DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE do_canon(IDataObject *t, FORMATETC *f, FORMATETC *g) { (void)t; (void)f; (void)g; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_set(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)t; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_enum(IDataObject *t, DWORD d, IEnumFORMATETC **e) { (void)t; (void)d; *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE do_adv(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)a; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE do_un(IDataObject *t, DWORD c) { (void)t; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE do_eadv(IDataObject *t, IEnumSTATDATA **e) { (void)t; *e = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_dovt = { do_qi, do_ref, do_ref, do_get, do_get, do_query, do_canon, do_set, do_enum, do_adv, do_un, do_eadv };
static IDataObject g_do = { &g_dovt };

static HWND st_window(WNDPROC p, const WCHAR *cls)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = p; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, L"", WS_POPUP | WS_VISIBLE, 0, 0, 80, 80, NULL, NULL, wc.hInstance, NULL);
}
static DWORD open_err(const WCHAR *p) { HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0; if (!e) CloseHandle(h); return e; }
static void grp_state(int arg)
{
    static const char *const rn[] = { "no_exception", "exception" };
    int r;
    (void)arg;
    for (r = 0; r < 2; r++) {
        if (CASE("SetWindowSubclass.%s", rn[r])) {
            HWND h = st_window(DefWindowProcW, L"st1");
            LONG_PTR p0 = GetWindowLongPtrW(h, GWLP_WNDPROC), p1, p2, p3;
            int rem, again;
            SetWindowSubclass(h, st_sub, 1, 0); p1 = GetWindowLongPtrW(h, GWLP_WNDPROC);
            g_r2 = r; CALL(SendMessageW(h, WM_APP, 0, 0));
            p2 = GetWindowLongPtrW(h, GWLP_WNDPROC);
            { LONGLONG a = g_ret; DWORD e = g_err, x = g_exc; again = (int)SendMessageW(h, WM_APP, 0, 0); rem = RemoveWindowSubclass(h, st_sub, 1); p3 = GetWindowLongPtrW(h, GWLP_WNDPROC); g_ret = a; g_err = e; g_exc = x; }
            ROW("subclass_changed_the_procedure=%d after_the_call_the_same=%d next_message=%d RemoveWindowSubclass=%d procedure_restored=%d", p1 != p0, p2 == p1, again, rem, p3 == p0);
            DestroyWindow(h);
        }
        if (CASE("SetWindowLongPtrW_subclass.%s", rn[r])) {
            HWND h = st_window(DefWindowProcW, L"st1");
            LONG_PTR p1;
            g_oldproc = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)st_own_sub);
            p1 = GetWindowLongPtrW(h, GWLP_WNDPROC);
            g_r2 = r; CALL(SendMessageW(h, WM_APP, 0, 0));
            ROW("procedure_the_same_afterwards=%d", GetWindowLongPtrW(h, GWLP_WNDPROC) == p1);
            DestroyWindow(h);
        }
        if (CASE("CopyFileExW.progress.%s", rn[r])) {
            WCHAR a[MAX_PATH], b[MAX_PATH], nm[20];
            HANDLE h;
            DWORD n;
            static BYTE big[3 << 20];
            _snwprintf(nm, 20, L"src%d", r); path_in(a, nm); _snwprintf(nm, 20, L"dst%d", r); path_in(b, nm);
            h = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, big, sizeof big, &n, NULL); CloseHandle(h);
            g_r2 = r; CALL(CopyFileExW(a, b, st_progress, NULL, NULL, 0));
            { DWORD e1 = open_err(a), e2 = open_err(b), e3; Sleep(300); e3 = DeleteFileW(b) ? 0 : GetLastError();
              ROW("open_without_sharing: source=%lu target=%lu; DeleteFile(target)=%lu DeleteFile(source)=%lu", e1, e2, e3, DeleteFileW(a) ? 0 : GetLastError()); }
        }
        if (CASE("EnumMetaFile.%s", rn[r])) {
            HDC m = CreateMetaFileW(NULL), d = CreateCompatibleDC(NULL);
            HMETAFILE f;
            PF(BOOL, (WINAPI *pl))(HDC) = GET(LoadLibraryW(L"gdi32.dll"), "GdiIsPlayMetafileDC");
            Rectangle(m, 0, 0, 5, 5); f = CloseMetaFile(m);
            g_r2 = r; CALL(EnumMetaFile(d, f, st_mf, 0));
            ROW("SaveDC=%d GdiIsPlayMetafileDC=%d GetObjectType=%lu", SaveDC(d), pl ? pl(d) : -1, GetObjectType(f));
            DeleteDC(d); DeleteMetaFile(f);
        }
        if (CASE("EnumEnhMetaFile.%s", rn[r])) {
            HDC m = CreateEnhMetaFileW(NULL, NULL, NULL, NULL), d = CreateCompatibleDC(NULL);
            HENHMETAFILE f;
            RECT rc = { 0, 0, 10, 10 };
            PF(BOOL, (WINAPI *pl))(HDC) = GET(LoadLibraryW(L"gdi32.dll"), "GdiIsPlayMetafileDC");
            Rectangle(m, 0, 0, 5, 5); f = CloseEnhMetaFile(m);
            g_r2 = r; CALL(EnumEnhMetaFile(d, f, st_emf, NULL, &rc));
            ROW("SaveDC=%d GdiIsPlayMetafileDC=%d DeleteEnhMetaFile=%d", SaveDC(d), pl ? pl(d) : -1, DeleteEnhMetaFile(f));
            DeleteDC(d);
        }
        if (CASE("EN_CHANGE.EDIT.%s", rn[r])) {
            HWND h = st_window(st_parent, L"st2"), e = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE, 0, 0, 60, 20, h, (HMENU)5, NULL, NULL);
            WCHAR t[20] = L"";
            int second_seen;
            g_r2 = r; CALL(SetWindowTextW(e, L"one"));
            GetWindowTextW(e, t, 20);
            { LONGLONG a = g_ret; DWORD er = g_err, x = g_exc; g_r2 = 1; CALL(SetWindowTextW(e, L"two")); second_seen = g_exc == 0xE0001234; g_r2 = 0; g_ret = a; g_err = er; g_exc = x; }
            ROW("text=%ls the_next_change_is_told_again=%d", t, second_seen);
            DestroyWindow(h);
        }
        if (CASE("EN_CHANGE.RICHEDIT50W.%s", rn[r])) {
            HWND h, e;
            LRESULT m0, m1;
            int second_seen;
            LoadLibraryW(L"msftedit.dll");
            h = st_window(st_parent, L"st2"); e = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | WS_VISIBLE, 0, 0, 60, 20, h, (HMENU)5, NULL, NULL);
            SendMessageW(e, EM_SETEVENTMASK, 0, ENM_CHANGE | ENM_SCROLL);
            m0 = SendMessageW(e, EM_GETEVENTMASK, 0, 0);
            g_r2 = r; CALL(SendMessageW(e, EM_REPLACESEL, 0, (LPARAM)L"one"));
            m1 = SendMessageW(e, EM_GETEVENTMASK, 0, 0);
            { LONGLONG a = g_ret; DWORD er = g_err, x = g_exc; g_r2 = 1; CALL(SendMessageW(e, EM_REPLACESEL, 0, (LPARAM)L"two")); second_seen = g_exc == 0xE0001234; g_r2 = 0; g_ret = a; g_err = er; g_exc = x; }
            ROW("control=%d mask_before=%lX after=%lX the_next_change_is_told_again=%d", e != NULL, (ULONG)m0, (ULONG)m1, second_seen);
            NEXT_PROCESS();
        }
    }
    for (r = 0; r < 3; r++) {
        static const char *const mn[] = { "undisturbed", "ExitThread_in_the_procedure", "exception_in_the_procedure" };
        HANDLE t;
        DWORD w, c = 0;
        MMIOINFO mi;
        if (!CASE("mmioClose.%s", mn[r])) continue;
        memset(&mi, 0, sizeof mi); mi.pIOProc = st_mmio;
        g_mm = mmioOpenW(NULL, &mi, MMIO_READ);
        g_r2 = r == 1 ? 2 : r == 2;
        if (r == 2) { char b[64]; CALL(mmioRead(g_mm, b, 64)); }
        else { t = CreateThread(NULL, 0, mm_reader, NULL, 0, NULL); WaitForSingleObject(t, 3000); GetExitCodeThread(t, &c); }
        g_r2 = 0;
        t = CreateThread(NULL, 0, mm_closer, NULL, 0, NULL);
        w = WaitForSingleObject(t, 2000);
        GetExitCodeThread(t, &w);
        g_ret = w == 259 ? -1 : (LONG)w - 100; g_err = SEED; g_exc = 0;
        ROW("opened=%d reader_exit=%lu (-1: mmioClose does not return within 2 s)", g_mm != NULL, c);
        if (w == 259) NEXT_PROCESS();
    }
    for (r = 0; r < 2; r++) {
        HWND h;
        DWORD ef = 0;
        if (!CASE("DoDragDrop.QueryContinueDrag.%s", rn[r])) continue;
        OleInitialize(NULL);
        h = st_window(DefWindowProcW, L"st1");
        SetForegroundWindow(h);
        PostMessageW(h, WM_MOUSEMOVE, 0, MAKELPARAM(5, 5));
        mouse_event(MOUSEEVENTF_MOVE, 3, 3, 0, 0);
        g_dsn = 0; g_r2 = r;
        CALL(DoDragDrop(&g_do, &g_ds, DROPEFFECT_COPY, &ef));
        { HWND cap = GetCapture(); WCHAR cn[40] = L"none"; if (cap) GetClassNameW(cap, cn, 40); ROW("QueryContinueDrag_calls=%d capture_afterwards=%ls", g_dsn, cn); }
        g_r2 = 0;
        if (CASE("DoDragDrop.QueryContinueDrag.%s.then_again", rn[r])) { g_dsn = 0; CALL(DoDragDrop(&g_do, &g_ds, DROPEFFECT_COPY, &ef)); ROW("QueryContinueDrag_calls=%d capture=%d", g_dsn, GetCapture() != NULL); }
        NEXT_PROCESS();
    }
}

/* ==== trace ==== */
static void *g_fr[64]; static int g_nfr;
static void shoot(void) { if (!g_nfr) { PF(USHORT, (NTAPI *f))(ULONG, ULONG, void **, ULONG *) = GET(g_nt, "RtlCaptureStackBackTrace"); g_nfr = f(0, 62, g_fr, NULL); } }
static BOOL CALLBACK tr_window(HWND h, LPARAM l) { (void)h; (void)l; shoot(); return FALSE; }
static BOOL CALLBACK tr_locale(LPWSTR s, DWORD f, LPARAM l) { (void)s; (void)f; (void)l; shoot(); return FALSE; }
static BOOL CALLBACK tr_once(PINIT_ONCE o, void *p, void **c) { (void)o; (void)p; (void)c; shoot(); return TRUE; }
static int __cdecl tr_cmp(const void *a, const void *b) { shoot(); return *(const int *)a - *(const int *)b; }
static LRESULT CALLBACK tr_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP || (m == WM_CREATE && l && ((CREATESTRUCTW *)l)->lpCreateParams)) shoot(); return DefWindowProcW(h, m, w, l); }
static __declspec(noinline) void tr_api(int k)
{
    int v[3] = { 3, 2, 1 };
    INIT_ONCE o = INIT_ONCE_STATIC_INIT;
    HWND h;
    switch (k) {
    case 0: EnumWindows(tr_window, 0); break;
    case 1: EnumSystemLocalesEx(tr_locale, 0, 0, NULL); break;
    case 2: InitOnceExecuteOnce(&o, tr_once, NULL, NULL); break;
    case 3: ((PF(void, (__cdecl *))(void *, size_t, size_t, void *))GET(LoadLibraryW(L"msvcrt.dll"), "qsort"))(v, 3, sizeof *v, (void *)tr_cmp); break;
    case 4: h = st_window(tr_wnd, L"st3"); SendMessageW(h, WM_APP, 0, 0); DestroyWindow(h); break;
    case 5: st_window(tr_wnd, L"st3"); h = CreateWindowExW(0, L"st3", L"", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, (void *)1); DestroyWindow(h); break;
    }
    if (!g_nfr) g_nfr = -1;
}
static const char *mod_of(void *p)
{
    static char b[MAX_PATH];
    HMODULE m = NULL;
    char *s;
    if (!GetModuleHandleExA(6, p, &m) || !m) return "none";
    if (m == GetModuleHandleW(NULL)) return "program";
    GetModuleFileNameA(m, b, sizeof b);
    s = strrchr(b, '\\'); s = s ? s + 1 : b; _strlwr(s);
    s[strcspn(s, ".")] = 0;
    return s;
}
static void grp_trace(int arg)
{
    static const char *const n[] = { "EnumWindows", "EnumSystemLocalesEx", "InitOnceExecuteOnce", "qsort.msvcrt", "SendMessageW.same_thread", "CreateWindowExW.WM_CREATE" };
    int k, i;
    (void)arg;
    for (k = 0; k < 6; k++) {
        char d[700] = "", last[60] = "";
        int prog = 0, l = 0;
        if (!CASE("RtlCaptureStackBackTrace.%s", n[k])) continue;
        g_nfr = 0;
        tr_api(k);
        for (i = 0; i < g_nfr; i++) {       /* modules in order, neighbours only once */
            const char *m = mod_of(g_fr[i]);
            if (!strcmp(m, last)) continue;
            strcpy(last, m);
            if (!strcmp(m, "program")) prog++;
            l += snprintf(d + l, sizeof d - (size_t)l, "%s%s", l ? "," : "", m);
        }
        g_ret = 1; g_err = SEED; g_exc = 0;
        ROW("modules from the callback outwards: %s; the program's caller of the API is in it=%d", d, prog > 1);
    }
}

static const Group groups[] = {
    { "cb2_env", grp_env, 0, 0, 5000 },
    { "cb2_state", grp_state, 0, 0, 40000 },
    { "cb2_trace", grp_trace, 0, 0, 5000 },
    { "cb2", grp_cb, 0, 0, 80000 },
};
int main(int argc, char **argv)
{
    (void)ROWST; (void)SKIPROW;
    if (argc == 7 && !strcmp(argv[1], "sub")) return sub_main(argv);
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440cb2");
}
