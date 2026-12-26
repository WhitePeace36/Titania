/*
 * Regression tests for Hunt-15 P4/P5/P6 Sibling Fix Worker A (w1440-h15-sib-p46a):
 *   1. ole32_storage.cpp: SIB-H15P4-3 (Stream::CopyTo spoofed vtable downcast), SIB-H15P6-10 (post-AppCall rd/wr)
 *   2. controls.cpp:      SIB-H15P4-9 (non-LAA i386 ExitWindowsEx host-stack SendMessageTimeoutW)
 *   3. hotkey.cpp:        SIB-H15P4-15 (non-LAA i386 msctls_hotkey32 GetKeyNameTextW)
 *   4. propsheet.cpp:     SIB-H15P4-16 (non-LAA i386 modal PropertySheet TranslateMessage)
 *   5. shlwapi_ui.cpp:    SIB-H15P4-19 (SHMessageBoxCheck/Ex stack UAF across SEH unwind + NX proc)
 *   6. amd_ags.cpp:       SIB-H15P6-17 (ags_com_slot_ok NX), SIB-H15P6-14 / SIB-H15P5-11 (post-AppCall out-ptr)
 *   7. threadpool.cpp:    SIB-H15P6-18 (TrySubmitThreadpoolCallback / QueueUserWorkItem NX callback)
 *   8. dxva2.cpp:         SIB-H15P6-21 (StretchRect NX), SIB-H15P6-14 / SIB-H15P5-11 (post-AppCall), SIB-H15P5-4 (SelfPin)
 *   9. kernelbase_state_ext.cpp: SIB-H15P6-22 (BemCreateReference / BemFreeReference NX callback)
 *  10. mscms.cpp:         SIB-H15P6-14 (CheckBitmapBits / TranslateBitmapBits post-callback), SIB-H15P5-13 (NaN/Inf/huge float)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <prsht.h>
#include <setjmp.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_nx_page = NULL;

__attribute__((noinline))
static void clobber_stack(int depth)
{
    volatile unsigned char buf[1024];
    memset((void *)buf, 0xCC, sizeof(buf));
    if (depth > 0) clobber_stack(depth - 1);
}

/* =========================================================================
 * 1. ole32_storage.cpp: SIB-H15P4-3 & SIB-H15P6-10
 * ========================================================================= */
typedef struct {
    IStreamVtbl *lpVtbl;
    ULONG refs;
    void *ro_page;
    int wrote;
} CustomStream;

static HRESULT WINAPI cs_qi(IStream *s, REFIID riid, void **out)
{
    (void)riid;
    *out = s;
    s->lpVtbl->AddRef(s);
    return S_OK;
}
static ULONG WINAPI cs_addref(IStream *s) { return ++((CustomStream *)s)->refs; }
static ULONG WINAPI cs_release(IStream *s) { return --((CustomStream *)s)->refs; }
static HRESULT WINAPI cs_read(IStream *s, void *p, ULONG n, ULONG *r) { (void)s; (void)p; (void)n; if (r) *r = 0; return S_OK; }
static HRESULT WINAPI cs_write(IStream *s, const void *p, ULONG n, ULONG *w)
{
    CustomStream *cs = (CustomStream *)s;
    (void)p;
    if (cs->ro_page) {
        DWORD old = 0;
        VirtualProtect(cs->ro_page, 4096, PAGE_READONLY, &old);
    }
    cs->wrote += (int)n;
    if (w) *w = n;
    return S_OK;
}
static HRESULT WINAPI cs_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np)
{
    (void)s; (void)m; (void)o;
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI cs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI cs_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI cs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI cs_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI cs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI cs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI cs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI cs_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_cs_vtbl = {
    cs_qi, cs_addref, cs_release, cs_read, cs_write, cs_seek, cs_setsize,
    cs_copyto, cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, cs_clone
};

static void test_ole32_storage(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "load ole32");
    if (!ole) return;
    typedef HRESULT (WINAPI *pStgCreateDocfile)(const WCHAR *, DWORD, DWORD, IStorage **);
    pStgCreateDocfile fnCreate = (pStgCreateDocfile)GetProcAddress(ole, "StgCreateDocfile");
    CHECK(fnCreate != NULL, "StgCreateDocfile");
    if (!fnCreate) return;

    IStorage *stg = NULL;
    HRESULT hr = fnCreate(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (!stg) return;

    IStream *s1 = NULL;
    hr = stg->lpVtbl->CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1);
    CHECK(hr == S_OK && s1 != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
    if (!s1) { stg->lpVtbl->Release(stg); return; }

    char data[32];
    memset(data, 0x5A, sizeof(data));
    ULONG put = 0;
    hr = s1->lpVtbl->Write(s1, data, sizeof(data), &put);
    CHECK(hr == S_OK && put == 32, "Write hr=0x%08lx put=%lu", (unsigned long)hr, (unsigned long)put);

    LARGE_INTEGER z = { { 0, 0 } };
    ULARGE_INTEGER cb = { { 16, 0 } }, rd = { { 0, 0 } }, wr = { { 0, 0 } };

    /* SIB-H15P4-3: spoofed Stream vtable pointer MUST fail with STG_E_INVALIDPOINTER without crash */
    s1->lpVtbl->Seek(s1, z, STREAM_SEEK_SET, NULL);
    struct { void *vtbl; uintptr_t junk[16]; } fake_stm;
    fake_stm.vtbl = *(void **)s1;
    for (int i = 0; i < 16; i++) fake_stm.junk[i] = (uintptr_t)0xDEAD0000u + (uintptr_t)i * 8u;
    hr = s1->lpVtbl->CopyTo(s1, (IStream *)&fake_stm, cb, &rd, &wr);
    CHECK(hr == STG_E_INVALIDPOINTER, "spoofed Stream vtable CopyTo hr=0x%08lx", (unsigned long)hr);

    /* SIB-H15P6-10: rd/wr becomes PAGE_READONLY during dst->Write AppCall -> STG_E_INVALIDPOINTER, no SIGSEGV */
    s1->lpVtbl->Seek(s1, z, STREAM_SEEK_SET, NULL);
    ULARGE_INTEGER *out_page = (ULARGE_INTEGER *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_page != NULL, "VirtualAlloc out_page");
    if (out_page) {
        CustomStream cs = { &g_cs_vtbl, 1, out_page, 0 };
        hr = s1->lpVtbl->CopyTo(s1, (IStream *)&cs, cb, &out_page[0], &out_page[1]);
        CHECK(hr == STG_E_INVALIDPOINTER && cs.wrote == 16,
              "post-AppCall RO rd/wr CopyTo hr=0x%08lx wrote=%d", (unsigned long)hr, cs.wrote);
        DWORD old = 0;
        VirtualProtect(out_page, 4096, PAGE_READWRITE, &old);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    /* Sanity: genuine Clone CopyTo still works */
    s1->lpVtbl->Seek(s1, z, STREAM_SEEK_SET, NULL);
    IStream *s2 = NULL;
    hr = s1->lpVtbl->Clone(s1, &s2);
    CHECK(hr == S_OK && s2 != NULL, "Clone hr=0x%08lx", (unsigned long)hr);
    if (s2) {
        LARGE_INTEGER off = { { 16, 0 } };
        s2->lpVtbl->Seek(s2, off, STREAM_SEEK_SET, NULL);
        hr = s1->lpVtbl->CopyTo(s1, s2, cb, &rd, &wr);
        CHECK(hr == S_OK && rd.QuadPart == 16 && wr.QuadPart == 16,
              "Clone CopyTo hr=0x%08lx rd=%llu wr=%llu",
              (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);
        s2->lpVtbl->Release(s2);
    }

    s1->lpVtbl->Release(s1);
    stg->lpVtbl->Release(stg);
}

/* =========================================================================
 * 2. controls.cpp: SIB-H15P4-9 (non-LAA i386 ExitWindowsEx)
 * ========================================================================= */
static int g_ewx_allow = 1, g_ewx_query = 0, g_ewx_end_true = 0, g_ewx_end_false = 0;
static LRESULT CALLBACK ewx_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_QUERYENDSESSION) { g_ewx_query++; return g_ewx_allow ? TRUE : FALSE; }
    if (m == WM_ENDSESSION) { if (w) g_ewx_end_true++; else g_ewx_end_false++; return 0; }
    return DefWindowProcW(h, m, w, l);
}

static void test_controls_exitwindows(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ewx_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibH15P46aEwxWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowW(wc.lpszClassName, L"Ewx", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowW ewx");
    if (!hw) return;

    g_ewx_allow = 1; g_ewx_query = g_ewx_end_true = g_ewx_end_false = 0;
    BOOL ok = ExitWindowsEx(EWX_LOGOFF, 0);
    CHECK(ok == TRUE && g_ewx_query >= 1 && g_ewx_end_true >= 1,
          "ExitWindowsEx allow ok=%d err=%lu q=%d et=%d", ok, (unsigned long)GetLastError(), g_ewx_query, g_ewx_end_true);

    g_ewx_allow = 0; g_ewx_query = g_ewx_end_true = g_ewx_end_false = 0;
    ok = ExitWindowsEx(EWX_LOGOFF, 0);
    CHECK(ok == FALSE && GetLastError() == ERROR_CANCELLED && g_ewx_query >= 1 && g_ewx_end_false >= 1,
          "ExitWindowsEx cancel ok=%d err=%lu q=%d ef=%d", ok, (unsigned long)GetLastError(), g_ewx_query, g_ewx_end_false);

    DestroyWindow(hw);
}

/* =========================================================================
 * 3. hotkey.cpp: SIB-H15P4-15 (non-LAA i386 GetKeyNameTextW)
 * ========================================================================= */
static void test_hotkey(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32");
    if (!cc) return;
    typedef BOOL (WINAPI *pInitCCEx)(const INITCOMMONCONTROLSEX *);
    pInitCCEx fnInit = (pInitCCEx)GetProcAddress(cc, "InitCommonControlsEx");
    if (fnInit) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_HOTKEY_CLASS };
        fnInit(&icc);
    }

    HWND parent = CreateWindowW(L"STATIC", L"hk_parent", WS_OVERLAPPEDWINDOW, 0, 0, 300, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "hk parent");
    if (!parent) return;
    HWND hk = CreateWindowW(L"msctls_hotkey32", L"", WS_CHILD | WS_VISIBLE, 10, 10, 200, 28, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hk != NULL, "create msctls_hotkey32");
    if (!hk) { DestroyWindow(parent); return; }

    SendMessageW(hk, WM_SETFOCUS, 0, 0);
    SendMessageW(hk, HKM_SETHOTKEY, MAKEWORD(0, HOTKEYF_CONTROL), 0);
    POINT pt_mod = { -1, -1 };
    BOOL got1 = GetCaretPos(&pt_mod);
    SendMessageW(hk, HKM_SETHOTKEY, MAKEWORD(VK_F1, HOTKEYF_CONTROL), 0);
    POINT pt_f1 = { -1, -1 };
    BOOL got2 = GetCaretPos(&pt_f1);
    CHECK(got1 && got2 && pt_f1.x > pt_mod.x,
          "hotkey VK_F1 key_name width got=(%d,%d) x=(%ld -> %ld)", got1, got2, (long)pt_mod.x, (long)pt_f1.x);

    SendMessageW(hk, WM_KILLFOCUS, 0, 0);
    DestroyWindow(parent);
}

/* =========================================================================
 * 4. propsheet.cpp: SIB-H15P4-16 (non-LAA i386 modal PropertySheet TranslateMessage)
 * ========================================================================= */
static int g_ps_got_char = 0;
static INT_PTR CALLBACK ps_page_proc(HWND hDlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_INITDIALOG) {
        PostMessageW(hDlg, WM_KEYDOWN, 'A', 0x001E0001);
        SetTimer(hDlg, 1, 800, NULL);
        return TRUE;
    }
    if (msg == WM_CHAR) {
        if (wp == 'A' || wp == 'a') g_ps_got_char = 1;
        KillTimer(hDlg, 1);
        PostMessageW(GetParent(hDlg), WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    if (msg == WM_TIMER && wp == 1) {
        KillTimer(hDlg, 1);
        PostMessageW(GetParent(hDlg), WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    return FALSE;
}

static void test_propsheet(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32");
    if (!cc) return;
    typedef INT_PTR (WINAPI *pPropSheetW)(const PROPSHEETHEADERW *);
    pPropSheetW fnPS = (pPropSheetW)GetProcAddress(cc, "PropertySheetW");
    CHECK(fnPS != NULL, "PropertySheetW");
    if (!fnPS) return;

    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.dt.style = WS_CHILD | WS_CAPTION | DS_CONTROL;
    tmpl.dt.cx = 120;
    tmpl.dt.cy = 80;

    PROPSHEETPAGEW page;
    memset(&page, 0, sizeof(page));
    page.dwSize = sizeof(page);
    page.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    page.pResource = &tmpl.dt;
    page.pszTitle = L"P1";
    page.pfnDlgProc = ps_page_proc;

    PROPSHEETHEADERW hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.dwSize = sizeof(hdr);
    hdr.dwFlags = PSH_PROPSHEETPAGE | PSH_NOAPPLYNOW;
    hdr.pszCaption = L"SibP16";
    hdr.nPages = 1;
    hdr.ppsp = &page;

    g_ps_got_char = 0;
    fnPS(&hdr);
    CHECK(g_ps_got_char == 1, "modal PropertySheet TranslateMessage delivered WM_CHAR (%d)", g_ps_got_char);
}

/* =========================================================================
 * 5. shlwapi_ui.cpp: SIB-H15P4-19 (MsgCheck / MsgCheckEx SEH stack UAF + NX proc)
 * ========================================================================= */
static HHOOK g_cbt_hook = NULL;
static HWND g_captured_dlg = NULL;
static int g_cbt_mode = 0; /* 1 = longjmp on activate, 2 = close on activate */
static jmp_buf g_shl_jb;

static LRESULT CALLBACK shl_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE && wp) {
        g_captured_dlg = (HWND)wp;
        HHOOK h = g_cbt_hook;
        g_cbt_hook = NULL;
        if (h) UnhookWindowsHookEx(h);
        if (g_cbt_mode == 1) {
            longjmp(g_shl_jb, 1);
        } else if (g_cbt_mode == 2) {
            PostMessageW((HWND)wp, WM_COMMAND, IDOK, 0);
        }
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

static int g_ex_longjmp_once = 0, g_ex_seen_init2 = 0, g_ex_seen_user = 0, g_ex_seen_ncdestroy = 0;
static INT_PTR CALLBACK shl_ex_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        if (!g_ex_longjmp_once) {
            g_ex_longjmp_once = 1;
            g_captured_dlg = h;
            longjmp(g_shl_jb, 1);
        }
        g_ex_seen_init2++;
        return TRUE;
    }
    if (msg == WM_USER + 77) { g_ex_seen_user++; SetWindowLongPtrW(h, DWLP_MSGRESULT, 123); return TRUE; }
    if (msg == WM_NCDESTROY) { g_ex_seen_ncdestroy++; return 0; }
    return FALSE;
}

static void test_shlwapi_ui(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "load shlwapi");
    if (!shl) return;
    typedef int (WINAPI *pMsgCheckW)(HWND, const WCHAR *, const WCHAR *, UINT, int, const WCHAR *);
    typedef INT_PTR (WINAPI *pMsgCheckExW)(HWND, HINSTANCE, const WCHAR *, DLGPROC, LPARAM, INT_PTR, const WCHAR *);
    pMsgCheckW fnCheckW = (pMsgCheckW)GetProcAddress(shl, "SHMessageBoxCheckW");
    pMsgCheckExW fnCheckExW = (pMsgCheckExW)GetProcAddress(shl, MAKEINTRESOURCEA(292));
    CHECK(fnCheckW != NULL && fnCheckExW != NULL, "SHMessageBoxCheckW/ExW");
    if (!fnCheckW || !fnCheckExW) return;

    static const WCHAR reg_key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\LowRegistry\\DontShowMeThisDialogAgain";
    static const WCHAR id_name[] = L"SibH15P46aMsgCheck";
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, reg_key, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) {
        RegDeleteValueW(k, id_name);
        RegCloseKey(k);
    }

    /* 5a: SHMessageBoxCheckW unwinds via longjmp in CBT hook -> clobber stack -> tick checkbox & IDOK */
    g_captured_dlg = NULL;
    g_cbt_mode = 1;
    g_cbt_hook = SetWindowsHookExW(WH_CBT, shl_cbt_proc, NULL, GetCurrentThreadId());
    if (setjmp(g_shl_jb) == 0) {
        fnCheckW(NULL, L"Body", L"Cap", MB_OK, 99, id_name);
    }
    if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
    CHECK(g_captured_dlg != NULL && IsWindow(g_captured_dlg), "captured SHMessageBoxCheckW dlg");
    if (g_captured_dlg && IsWindow(g_captured_dlg)) {
        clobber_stack(8);
        /* Review #3: synthetic repeated WM_INITDIALOG with bogus lp must use prev, never deref lp */
        SendMessageW(g_captured_dlg, WM_INITDIALOG, 0, (LPARAM)0x1234);
        HWND cb = GetDlgItem(g_captured_dlg, 0x3001 /* IDC_DONT_SHOW */);
        if (cb) SendMessageW(cb, BM_SETCHECK, BST_CHECKED, 0);
        SendMessageW(g_captured_dlg, WM_COMMAND, IDOK, 0);
        DestroyWindow(g_captured_dlg);
        WCHAR val[16] = { 0 };
        DWORD vlen = sizeof(val), vtype = 0;
        LONG rr = RegGetValueW(HKEY_CURRENT_USER, reg_key, id_name, RRF_RT_REG_SZ, &vtype, val, &vlen);
        CHECK(rr == ERROR_SUCCESS && wcscmp(val, L"NO") == 0,
              "SHMessageBoxCheckW post-SEH MsgCheck survived stack clobber rr=%ld", rr);
        if (RegOpenKeyExW(HKEY_CURRENT_USER, reg_key, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) {
            RegDeleteValueW(k, id_name);
            RegCloseKey(k);
        }
    }

    /* 5b: Build a temporary PE copy with a real RT_DIALOG resource to test SHMessageBoxCheckExW */
    WCHAR exe_path[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 }, tmp_dll[MAX_PATH] = { 0 };
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) && GetTempPathW(MAX_PATH, tmp_dir) &&
        GetTempFileNameW(tmp_dir, L"s46", 0, tmp_dll) && CopyFileW(exe_path, tmp_dll, FALSE)) {
        struct { DLGTEMPLATE dt; WORD menu, cls, title; } dt;
        memset(&dt, 0, sizeof(dt));
        dt.dt.style = WS_POPUP | WS_CAPTION;
        dt.dt.cx = 80; dt.dt.cy = 40;
        HANDLE upd = BeginUpdateResourceW(tmp_dll, FALSE);
        if (upd) {
            UpdateResourceW(upd, MAKEINTRESOURCEW(5) /* RT_DIALOG */, MAKEINTRESOURCEW(999), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), &dt, sizeof(dt));
            EndUpdateResourceW(upd, FALSE);
        }
        HMODULE res_mod = LoadLibraryExW(tmp_dll, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(res_mod != NULL, "LoadLibraryExW temp dialog resource");
        if (res_mod) {
            /* NX proc MUST NOT crash with DEP/NX SIGSEGV */
            g_captured_dlg = NULL;
            g_cbt_mode = 2;
            g_cbt_hook = SetWindowsHookExW(WH_CBT, shl_cbt_proc, NULL, GetCurrentThreadId());
            INT_PTR r_nx = fnCheckExW(NULL, res_mod, MAKEINTRESOURCEW(999), (DLGPROC)g_nx_page, 0, 55, L"SibH15P46aExNx");
            if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
            CHECK(r_nx == IDOK, "SHMessageBoxCheckExW NX proc survived r=%ld", (long)r_nx);

            /* SEH unwind out of WM_INITDIALOG -> clobber stack -> WM_USER+77 & DestroyWindow survive */
            g_captured_dlg = NULL;
            g_ex_longjmp_once = g_ex_seen_init2 = g_ex_seen_user = g_ex_seen_ncdestroy = 0;
            g_cbt_mode = 0;
            g_cbt_hook = SetWindowsHookExW(WH_CBT, shl_cbt_proc, NULL, GetCurrentThreadId()); /* forces non-auto */
            if (setjmp(g_shl_jb) == 0) {
                fnCheckExW(NULL, res_mod, MAKEINTRESOURCEW(999), shl_ex_proc, 0, 55, L"SibH15P46aExSeh");
            }
            if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
            CHECK(g_captured_dlg != NULL && IsWindow(g_captured_dlg), "captured SHMessageBoxCheckExW dlg");
            if (g_captured_dlg && IsWindow(g_captured_dlg)) {
                clobber_stack(8);
                /* Review #3: synthetic repeated WM_INITDIALOG with bogus lp must use prev, never deref lp */
                SendMessageW(g_captured_dlg, WM_INITDIALOG, 0, (LPARAM)0x1234);
                LRESULT ur = SendMessageW(g_captured_dlg, WM_USER + 77, 0, 0);
                DestroyWindow(g_captured_dlg);
                CHECK(ur == 123 && g_ex_seen_init2 == 1 && g_ex_seen_user == 1 && g_ex_seen_ncdestroy == 1,
                      "SHMessageBoxCheckExW post-SEH survived ur=%ld init2=%d user=%d ncd=%d",
                      (long)ur, g_ex_seen_init2, g_ex_seen_user, g_ex_seen_ncdestroy);
            }
            FreeLibrary(res_mod);
        }
        DeleteFileW(tmp_dll);
    }
}

/* =========================================================================
 * 6. threadpool.cpp: SIB-H15P6-18 (NX callbacks rejected)
 * ========================================================================= */
static void test_threadpool(void)
{
    SetLastError(0);
    BOOL ok1 = TrySubmitThreadpoolCallback((PTP_SIMPLE_CALLBACK)g_nx_page, NULL, NULL);
    DWORD err1 = GetLastError();
    CHECK(ok1 == FALSE && err1 == ERROR_INVALID_PARAMETER,
          "TrySubmitThreadpoolCallback NX ok=%d err=%lu", ok1, (unsigned long)err1);

    SetLastError(0);
    BOOL ok2 = QueueUserWorkItem((LPTHREAD_START_ROUTINE)g_nx_page, NULL, 0);
    DWORD err2 = GetLastError();
    CHECK(ok2 == FALSE && err2 == ERROR_INVALID_PARAMETER,
          "QueueUserWorkItem NX ok=%d err=%lu", ok2, (unsigned long)err2);
}

/* =========================================================================
 * 7. kernelbase_state_ext.cpp: SIB-H15P6-22 (BemCreateReference / BemFreeReference NX)
 * ========================================================================= */
static void test_kernelbase_bem(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "load kernelbase");
    if (!kb) return;
    typedef void (WINAPI *BEM_FREE_CB)(void *);
    typedef HRESULT (WINAPI *pBemCreate)(const GUID *, void *, BEM_FREE_CB, void **);
    typedef void (WINAPI *pBemFree)(void *);
    pBemCreate fnCreate = (pBemCreate)GetProcAddress(kb, "BemCreateReference");
    pBemFree fnFree = (pBemFree)GetProcAddress(kb, "BemFreeReference");
    CHECK(fnCreate != NULL && fnFree != NULL, "BemCreateReference/BemFreeReference");
    if (!fnCreate || !fnFree) return;

    GUID g = { 0x12345678, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    int dummy = 42;
    void *ref = (void *)(uintptr_t)0x1234;
    HRESULT hr = fnCreate(&g, &dummy, (BEM_FREE_CB)g_nx_page, &ref);
    CHECK(hr == E_POINTER && ref == NULL, "BemCreateReference NX hr=0x%08lx ref=%p", (unsigned long)hr, ref);

    /* Exec callback made NX before BemFreeReference -> must not jump to NX */
    unsigned char *exec_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(exec_page != NULL, "VirtualAlloc exec_page");
    if (exec_page) {
#ifdef _WIN64
        exec_page[0] = 0xC3; /* ret */
#else
        exec_page[0] = 0xC2; exec_page[1] = 0x04; exec_page[2] = 0x00; /* ret 4 */
#endif
        ref = NULL;
        hr = fnCreate(&g, &dummy, (BEM_FREE_CB)exec_page, &ref);
        CHECK(hr == S_OK && ref != NULL, "BemCreateReference exec hr=0x%08lx ref=%p", (unsigned long)hr, ref);
        if (ref) {
            DWORD old = 0;
            VirtualProtect(exec_page, 4096, PAGE_READWRITE, &old);
            fnFree(ref); /* MUST NOT crash on NX callback */
        }
        VirtualFree(exec_page, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 8. dxva2.cpp: SIB-H15P6-21, SIB-H15P6-14, SIB-H15P5-4, SIB-H15P5-11
 * ========================================================================= */
static const GUID IID_IDirect3DDevice9_t    = { 0xD0223B96, 0xBF7A, 0x43FD, { 0x92, 0xBD, 0xA4, 0x3B, 0x0D, 0x82, 0xB9, 0xEB } };
static const GUID IID_IDirect3DDevice9Ex_t  = { 0xB18B10CE, 0x2649, 0x405A, { 0x87, 0x0F, 0x95, 0xF7, 0x77, 0xD4, 0x31, 0x3A } };
static const GUID IID_IDirectXVideoDecoderService_t   = { 0xFC51A551, 0xD5E7, 0x11D9, { 0xAF, 0x55, 0x00, 0x05, 0x4E, 0x43, 0xFF, 0x02 } };
static const GUID IID_IDirectXVideoProcessorService_t = { 0xFC51A552, 0xD5E7, 0x11D9, { 0xAF, 0x55, 0x00, 0x05, 0x4E, 0x43, 0xFF, 0x02 } };
static const GUID DXVA2_VideoProcSoftwareDevice_t     = { 0x4553d47f, 0xee7e, 0x4e3f, { 0x94, 0x75, 0xdb, 0xf1, 0x37, 0x6c, 0x48, 0x10 } };

typedef struct {
    void **vtbl;
    LONG refs;
    void *ro_on_qi;
    void *ro_on_addref;
    IUnknown *release_on_addref;
} MockD3D;

static HRESULT WINAPI md3d_qi(MockD3D *m, REFIID riid, void **out)
{
    (void)riid;
    if (m->ro_on_qi) {
        DWORD old = 0;
        VirtualProtect(m->ro_on_qi, 4096, PAGE_READONLY, &old);
    }
    *out = m;
    InterlockedIncrement(&m->refs);
    return S_OK;
}
static ULONG WINAPI md3d_addref(MockD3D *m)
{
    if (m->ro_on_addref) {
        DWORD old = 0;
        VirtualProtect(m->ro_on_addref, 4096, PAGE_READONLY, &old);
    }
    if (m->release_on_addref) {
        IUnknown *u = m->release_on_addref;
        m->release_on_addref = NULL;
        u->lpVtbl->Release(u);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI md3d_release(MockD3D *m) { return (ULONG)InterlockedDecrement(&m->refs); }

/* Minimal DXVA2/DXVAHD structs matching src/dxva2.cpp */
typedef struct { UINT Numerator, Denominator; } Rat_t;
typedef struct {
    UINT SampleWidth, SampleHeight;
    UINT SampleFormat;
    UINT Format;
    Rat_t InputSampleFreq;
    Rat_t OutputFrameFreq;
    UINT UABProtectionLevel;
    UINT Reserved;
} DXVA2_VideoDesc_t;
typedef struct {
    GUID guidConfigBitstreamEncryption;
    GUID guidConfigMBcontrolEncryption;
    GUID guidConfigResidDiffEncryption;
    UINT ConfigBitstreamRaw;
    UINT ConfigMBcontrolRasterOrder;
    UINT ConfigResidDiffHost;
    UINT ConfigSpatialResid8;
    UINT ConfigResid8Subtraction;
    UINT ConfigSpatialHost8or9Clipping;
    UINT ConfigSpatialResidInterleaved;
    UINT ConfigIntraResidUnsigned;
    UINT ConfigResidDiffAccelerator;
    UINT ConfigHostInverseScan;
    UINT ConfigSpecificIDCT;
    UINT Config4GroupedCoefs;
    USHORT ConfigMinRenderTargetBuffCount;
    USHORT ConfigDecoderSpecific;
} DXVA2_ConfigPictureDecode_t;
typedef struct {
    int64_t Start, End;
    UINT SampleFormat;
    void *SrcSurface;
    RECT SrcRect, DstRect;
    BYTE Pal[16 * 4];
    int PlanarAlpha;
    DWORD SampleData;
} DXVA2_VideoSample_t;
typedef struct {
    int64_t TargetFrame;
    RECT TargetRect;
    SIZE ConstrictionSize;
    UINT StreamingFlags;
    BYTE BackgroundColor[8];
    UINT DestFormat;
    int ProcAmpValues[4];
    int Alpha;
    int NoiseFilterLuma[3], NoiseFilterChroma[3];
    int DetailFilterLuma[3], DetailFilterChroma[3];
    DWORD DestData;
} DXVA2_VideoProcessBltParams_t;

typedef struct {
    UINT InputFrameFormat;
    Rat_t InputFrameRate;
    UINT InputWidth, InputHeight;
    Rat_t OutputFrameRate;
    UINT OutputWidth, OutputHeight;
} DXVAHD_CONTENT_DESC_t;
typedef struct {
    BOOL Enable;
    UINT OutputIndex;
    UINT InputFrameOrField;
    UINT PastFrames, FutureFrames;
    void **ppPastSurfaces;
    void *pInputSurface;
    void **ppFutureSurfaces;
} DXVAHD_STREAM_DATA_t;
typedef struct { BOOL Enable; RECT TargetRect; } DXVAHD_BLT_STATE_TARGET_RECT_t;
typedef struct { BOOL Enable; RECT SourceRect; } DXVAHD_STREAM_STATE_SOURCE_RECT_t;

typedef struct {
    HRESULT (CALLBACK *CreateDevice)(void *, HANDLE *);
    HRESULT (CALLBACK *ProposeVideoPrivateFormat)(HANDLE, UINT *);
    HRESULT (CALLBACK *GetVideoProcessorDeviceCaps)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, void *);
    HRESULT (CALLBACK *GetVideoProcessorOutputFormats)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, UINT *);
    HRESULT (CALLBACK *GetVideoProcessorInputFormats)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, UINT *);
    HRESULT (CALLBACK *GetVideoProcessorCaps)(HANDLE, const DXVAHD_CONTENT_DESC_t *, UINT, UINT, void *);
    HRESULT (CALLBACK *GetVideoProcessorCustomRates)(HANDLE, const GUID *, UINT, void *);
    HRESULT (CALLBACK *GetVideoProcessorFilterRange)(HANDLE, UINT, void *);
    HRESULT (CALLBACK *DestroyDevice)(HANDLE);
    HRESULT (CALLBACK *CreateVideoProcessor)(HANDLE, const GUID *, HANDLE *);
    HRESULT (CALLBACK *SetVideoProcessBltState)(HANDLE, UINT, UINT, const void *);
    HRESULT (CALLBACK *GetVideoProcessBltStatePrivate)(HANDLE, void *);
    HRESULT (CALLBACK *SetVideoProcessStreamState)(HANDLE, UINT, UINT, UINT, const void *);
    HRESULT (CALLBACK *GetVideoProcessStreamStatePrivate)(HANDLE, UINT, void *);
    HRESULT (CALLBACK *VideoProcessBltHD)(HANDLE, void *, UINT, UINT, const DXVAHD_STREAM_DATA_t *);
    HRESULT (CALLBACK *DestroyVideoProcessor)(HANDLE);
} DXVAHDSW_CALLBACKS_t;

static IUnknown *g_selfpin_vp = NULL;
static int g_sw_in_set = 0, g_sw_destroy_during_set = 0, g_sw_destroy_total = 0;

static HRESULT CALLBACK sw_create_dev(void *d, HANDLE *h) { (void)d; *h = (HANDLE)(uintptr_t)0x111; return S_OK; }
static HRESULT CALLBACK sw_get_devcaps(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, void *c)
{
    (void)h; (void)d; (void)u;
    memset(c, 0, 44);
    ((UINT *)c)[8] = 4; /* MaxInputStreams */
    ((UINT *)c)[9] = 4; /* MaxStreamStates */
    return S_OK;
}
static HRESULT CALLBACK sw_out_fmts(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, UINT *f) { (void)h;(void)d;(void)u;(void)n;(void)f; return S_OK; }
static HRESULT CALLBACK sw_in_fmts(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, UINT *f) { (void)h;(void)d;(void)u;(void)n;(void)f; return S_OK; }
static HRESULT CALLBACK sw_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC_t *d, UINT u, UINT n, void *c) { (void)h;(void)d;(void)u;(void)n;(void)c; return S_OK; }
static HRESULT CALLBACK sw_rates(HANDLE h, const GUID *g, UINT n, void *r) { (void)h;(void)g;(void)n;(void)r; return E_INVALIDARG; }
static HRESULT CALLBACK sw_filter(HANDLE h, UINT f, void *r) { (void)h;(void)f;(void)r; return E_INVALIDARG; }
static HRESULT CALLBACK sw_destroy_dev(HANDLE h) { (void)h; return S_OK; }
static HRESULT CALLBACK sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h;(void)g; *vp = (HANDLE)(uintptr_t)0x222; return S_OK; }
static HRESULT CALLBACK sw_set_blt(HANDLE h, UINT s, UINT sz, const void *d)
{
    (void)h;(void)s;(void)sz;(void)d;
    g_sw_in_set = 1;
    if (g_selfpin_vp) {
        IUnknown *u = g_selfpin_vp;
        g_selfpin_vp = NULL;
        u->lpVtbl->Release(u);
    }
    g_sw_in_set = 0;
    return S_OK;
}
static HRESULT CALLBACK sw_set_stream(HANDLE h, UINT st, UINT s, UINT sz, const void *d)
{
    (void)h;(void)st;(void)s;(void)sz;(void)d;
    g_sw_in_set = 1;
    if (g_selfpin_vp) {
        IUnknown *u = g_selfpin_vp;
        g_selfpin_vp = NULL;
        u->lpVtbl->Release(u);
    }
    g_sw_in_set = 0;
    return S_OK;
}
static HRESULT CALLBACK sw_blt_hd(HANDLE h, void *o, UINT f, UINT n, const DXVAHD_STREAM_DATA_t *s) { (void)h;(void)o;(void)f;(void)n;(void)s; return S_OK; }
static HRESULT CALLBACK sw_destroy_vp(HANDLE h)
{
    (void)h;
    g_sw_destroy_total++;
    if (g_sw_in_set) g_sw_destroy_during_set++;
    return S_OK;
}
static HRESULT CALLBACK sw_plugin(UINT size, void *cbs_out)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS_t)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS_t *c = (DXVAHDSW_CALLBACKS_t *)cbs_out;
    memset(c, 0, sizeof(*c));
    c->CreateDevice = sw_create_dev;
    c->GetVideoProcessorDeviceCaps = sw_get_devcaps;
    c->GetVideoProcessorOutputFormats = sw_out_fmts;
    c->GetVideoProcessorInputFormats = sw_in_fmts;
    c->GetVideoProcessorCaps = sw_vp_caps;
    c->GetVideoProcessorCustomRates = sw_rates;
    c->GetVideoProcessorFilterRange = sw_filter;
    c->DestroyDevice = sw_destroy_dev;
    c->CreateVideoProcessor = sw_create_vp;
    c->SetVideoProcessBltState = sw_set_blt;
    c->SetVideoProcessStreamState = sw_set_stream;
    c->VideoProcessBltHD = sw_blt_hd;
    c->DestroyVideoProcessor = sw_destroy_vp;
    return S_OK;
}

static void test_dxva2(void)
{
    HMODULE dx = LoadLibraryA("dxva2.dll");
    CHECK(dx != NULL, "load dxva2");
    if (!dx) return;
    typedef HRESULT (WINAPI *pCreateVS)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pCreateHD)(void *, const DXVAHD_CONTENT_DESC_t *, UINT, void *, void **);
    pCreateVS fnVS = (pCreateVS)GetProcAddress(dx, "DXVA2CreateVideoService");
    pCreateHD fnHD = (pCreateHD)GetProcAddress(dx, "DXVAHD_CreateDevice");
    CHECK(fnVS != NULL && fnHD != NULL, "DXVA2 exports");
    if (!fnVS || !fnHD) return;

    void *dev_vtbl[40];
    memset(dev_vtbl, 0, sizeof(dev_vtbl));
    dev_vtbl[0] = (void *)md3d_qi;
    dev_vtbl[1] = (void *)md3d_addref;
    dev_vtbl[2] = (void *)md3d_release;
    dev_vtbl[34] = g_nx_page; /* SIB-H15P6-21: StretchRect slot 34 is readable NX! */

    MockD3D dev = { dev_vtbl, 1, NULL, NULL, NULL };
    MockD3D surf = { dev_vtbl, 1, NULL, NULL, NULL };

    /* 8a: VideoProcessor::VideoProcessBlt with NX StretchRect slot 34 */
    void *vps = NULL;
    HRESULT hr = fnVS(&dev, &IID_IDirectXVideoProcessorService_t, &vps);
    CHECK(hr == S_OK && vps != NULL, "CreateVideoService(VPS) hr=0x%08lx", (unsigned long)hr);
    if (vps) {
        typedef HRESULT (WINAPI *pCreateVP)(void *, const GUID *, const DXVA2_VideoDesc_t *, UINT, UINT, void **);
        typedef HRESULT (WINAPI *pBlt)(void *, void *, const DXVA2_VideoProcessBltParams_t *, const DXVA2_VideoSample_t *, UINT, HANDLE *);
        void **vvt = *(void ***)vps;
        DXVA2_VideoDesc_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.SampleWidth = 64; desc.SampleHeight = 64; desc.Format = 21;
        void *vp = NULL;
        hr = ((pCreateVP)vvt[11])(vps, &DXVA2_VideoProcSoftwareDevice_t, &desc, 21, 1, &vp);
        CHECK(hr == S_OK && vp != NULL, "CreateVideoProcessor hr=0x%08lx", (unsigned long)hr);
        if (vp) {
            void **vpvt = *(void ***)vp;
            DXVA2_VideoProcessBltParams_t bp;
            DXVA2_VideoSample_t smp;
            memset(&bp, 0, sizeof(bp));
            memset(&smp, 0, sizeof(smp));
            smp.SrcSurface = &surf;
            hr = ((pBlt)vpvt[8])(vp, &surf, &bp, &smp, 1, NULL);
            CHECK(hr == S_OK, "VideoProcessBlt NX slot 34 hr=0x%08lx", (unsigned long)hr);
            ((IUnknown *)vp)->lpVtbl->Release((IUnknown *)vp);
        }
        ((IUnknown *)vps)->lpVtbl->Release((IUnknown *)vps);
    }

    /* 8b: DxvahdVideoProcessor::VideoProcessBltHD with NX StretchRect slot 34 */
    DXVAHD_CONTENT_DESC_t cdesc;
    memset(&cdesc, 0, sizeof(cdesc));
    cdesc.InputWidth = cdesc.OutputWidth = 64;
    cdesc.InputHeight = cdesc.OutputHeight = 64;
    void *hd_dev = NULL;
    hr = fnHD(&dev, &cdesc, 0, NULL, &hd_dev);
    CHECK(hr == S_OK && hd_dev != NULL, "DXVAHD_CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (hd_dev) {
        typedef HRESULT (WINAPI *pCreateHDVP)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *pBltHD)(void *, void *, UINT, UINT, const DXVAHD_STREAM_DATA_t *);
        void **hdvt = *(void ***)hd_dev;
        void *hd_vp = NULL;
        hr = ((pCreateHDVP)hdvt[10])(hd_dev, &DXVA2_VideoProcSoftwareDevice_t, &hd_vp);
        CHECK(hr == S_OK && hd_vp != NULL, "DXVAHD CreateVideoProcessor hr=0x%08lx", (unsigned long)hr);
        if (hd_vp) {
            void **vpvt = *(void ***)hd_vp;
            DXVAHD_STREAM_DATA_t sd;
            memset(&sd, 0, sizeof(sd));
            sd.Enable = TRUE;
            sd.pInputSurface = &surf;
            hr = ((pBltHD)vpvt[7])(hd_vp, &surf, 0, 1, &sd);
            CHECK(hr == S_OK, "VideoProcessBltHD NX slot 34 hr=0x%08lx", (unsigned long)hr);
            ((IUnknown *)hd_vp)->lpVtbl->Release((IUnknown *)hd_vp);
        }
        ((IUnknown *)hd_dev)->lpVtbl->Release((IUnknown *)hd_dev);
    }

    /* 8c: SIB-H15P6-14 / SIB-H15P5-11 VideoDecoder::GetCreationParameters post-AppCall RO out-ptr + no ref leak */
    void *vds = NULL;
    hr = fnVS(&dev, &IID_IDirectXVideoDecoderService_t, &vds);
    CHECK(hr == S_OK && vds != NULL, "CreateVideoService(VDS) hr=0x%08lx", (unsigned long)hr);
    if (vds) {
        typedef HRESULT (WINAPI *pCreateDec)(void *, const GUID *, const DXVA2_VideoDesc_t *, const DXVA2_ConfigPictureDecode_t *, void **, UINT, void **);
        typedef HRESULT (WINAPI *pGetCP)(void *, GUID *, DXVA2_VideoDesc_t *, DXVA2_ConfigPictureDecode_t *, void ***, UINT *);
        void **vdsvt = *(void ***)vds;
        DXVA2_VideoDesc_t desc;
        DXVA2_ConfigPictureDecode_t cfg;
        memset(&desc, 0, sizeof(desc));
        memset(&cfg, 0, sizeof(cfg));
        desc.SampleWidth = 64; desc.SampleHeight = 64; desc.Format = 21;
        MockD3D rt = { dev_vtbl, 1, NULL, NULL, NULL };
        void *rts[1] = { &rt };
        void *dec = NULL;
        hr = ((pCreateDec)vdsvt[7])(vds, &IID_IDirect3DDevice9_t, &desc, &cfg, rts, 1, &dec);
        CHECK(hr == S_OK && dec != NULL, "CreateVideoDecoder hr=0x%08lx", (unsigned long)hr);
        if (dec) {
            struct CpOut { GUID g; DXVA2_VideoDesc_t d; DXVA2_ConfigPictureDecode_t c; void **arr; UINT n; };
            struct CpOut *outp = (struct CpOut *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void ***rw_arr = (void ***)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(outp != NULL && rw_arr != NULL, "VirtualAlloc CpOut/rw_arr");
            if (outp && rw_arr) {
                /* Review #1: pDecoderRenderTargets stays RW while pNumSurfaces becomes RO during AddRef() -> must leave *rw_arr == NULL */
                *rw_arr = (void **)(uintptr_t)0xBEEF;
                LONG refs_before = rt.refs;
                rt.ro_on_addref = outp;
                void **dvt = *(void ***)dec;
                hr = ((pGetCP)dvt[4])(dec, &outp->g, &outp->d, &outp->c, rw_arr, &outp->n);
                rt.ro_on_addref = NULL;
                CHECK(hr == E_POINTER && *rw_arr == NULL && rt.refs == refs_before,
                      "GetCreationParameters partial RO out hr=0x%08lx arr=%p refs=%ld (expected %ld)",
                      (unsigned long)hr, (void *)*rw_arr, (long)rt.refs, (long)refs_before);
                DWORD old = 0;
                VirtualProtect(outp, 4096, PAGE_READWRITE, &old);
                VirtualFree(outp, 0, MEM_RELEASE);
                VirtualFree(rw_arr, 0, MEM_RELEASE);
            }
            ((IUnknown *)dec)->lpVtbl->Release((IUnknown *)dec);
        }
        ((IUnknown *)vds)->lpVtbl->Release((IUnknown *)vds);
    }

    /* Review #2: ProcessorService::CreateVideoProcessor SelfPin when dev_->AddRef() releases caller's last ref on vps */
    void *vps_pin = NULL;
    hr = fnVS(&dev, &IID_IDirectXVideoProcessorService_t, &vps_pin);
    CHECK(hr == S_OK && vps_pin != NULL, "CreateVideoService(VPS SelfPin) hr=0x%08lx", (unsigned long)hr);
    if (vps_pin) {
        typedef HRESULT (WINAPI *pCreateVP)(void *, const GUID *, const DXVA2_VideoDesc_t *, UINT, UINT, void **);
        void **vvt = *(void ***)vps_pin;
        DXVA2_VideoDesc_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.SampleWidth = 64; desc.SampleHeight = 64; desc.Format = 21;
        void *vp = NULL;
        dev.release_on_addref = (IUnknown *)vps_pin;
        hr = ((pCreateVP)vvt[11])(vps_pin, &DXVA2_VideoProcSoftwareDevice_t, &desc, 21, 1, &vp);
        dev.release_on_addref = NULL;
        CHECK(hr == S_OK && vp != NULL, "ProcessorService::CreateVideoProcessor SelfPin hr=0x%08lx vp=%p", (unsigned long)hr, vp);
        if (vp) ((IUnknown *)vp)->lpVtbl->Release((IUnknown *)vp);
    }

    /* 8d: SIB-H15P5-11 DXVAHD_CreateDevice post-AppCall RO out-ptr + no ref leak */
    void **hd_out = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (hd_out) {
        LONG refs_before = dev.refs;
        dev.ro_on_qi = hd_out;
        hr = fnHD(&dev, &cdesc, 0, NULL, hd_out);
        dev.ro_on_qi = NULL;
        CHECK(hr == E_POINTER && dev.refs == refs_before,
              "DXVAHD_CreateDevice RO out hr=0x%08lx refs=%ld (expected %ld)",
              (unsigned long)hr, (long)dev.refs, (long)refs_before);
        DWORD old = 0;
        VirtualProtect(hd_out, 4096, PAGE_READWRITE, &old);
        VirtualFree(hd_out, 0, MEM_RELEASE);
    }

    /* 8e: SIB-H15P5-4 DxvahdVideoProcessor::SetVideoProcessBltState & SetVideoProcessStreamState SelfPin */
    void *sw_hd = NULL;
    hr = fnHD(&dev, &cdesc, 0, (void *)sw_plugin, &sw_hd);
    CHECK(hr == S_OK && sw_hd != NULL, "DXVAHD_CreateDevice(plugin) hr=0x%08lx", (unsigned long)hr);
    if (sw_hd) {
        typedef HRESULT (WINAPI *pCreateHDVP)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *pSetBlt)(void *, UINT, UINT, const void *);
        typedef HRESULT (WINAPI *pSetStr)(void *, UINT, UINT, UINT, const void *);
        void **hdvt = *(void ***)sw_hd;
        void *vp1 = NULL;
        hr = ((pCreateHDVP)hdvt[10])(sw_hd, &DXVA2_VideoProcSoftwareDevice_t, &vp1);
        CHECK(hr == S_OK && vp1 != NULL, "plugin CreateVP 1 hr=0x%08lx", (unsigned long)hr);
        if (vp1) {
            g_sw_destroy_during_set = g_sw_destroy_total = 0;
            g_selfpin_vp = (IUnknown *)vp1;
            DXVAHD_BLT_STATE_TARGET_RECT_t tr = { TRUE, { 0, 0, 32, 32 } };
            hr = ((pSetBlt)(*(void ***)vp1)[3])(vp1, 0, sizeof(tr), &tr);
            CHECK(hr == S_OK && g_sw_destroy_during_set == 0 && g_sw_destroy_total == 1,
                  "SetVideoProcessBltState SelfPin hr=0x%08lx during=%d total=%d",
                  (unsigned long)hr, g_sw_destroy_during_set, g_sw_destroy_total);
        }
        void *vp2 = NULL;
        hr = ((pCreateHDVP)hdvt[10])(sw_hd, &DXVA2_VideoProcSoftwareDevice_t, &vp2);
        CHECK(hr == S_OK && vp2 != NULL, "plugin CreateVP 2 hr=0x%08lx", (unsigned long)hr);
        if (vp2) {
            g_sw_destroy_during_set = g_sw_destroy_total = 0;
            g_selfpin_vp = (IUnknown *)vp2;
            DXVAHD_STREAM_STATE_SOURCE_RECT_t sr = { TRUE, { 0, 0, 32, 32 } };
            hr = ((pSetStr)(*(void ***)vp2)[5])(vp2, 0, 4, sizeof(sr), &sr);
            CHECK(hr == S_OK && g_sw_destroy_during_set == 0 && g_sw_destroy_total == 1,
                  "SetVideoProcessStreamState SelfPin hr=0x%08lx during=%d total=%d",
                  (unsigned long)hr, g_sw_destroy_during_set, g_sw_destroy_total);
        }
        ((IUnknown *)sw_hd)->lpVtbl->Release((IUnknown *)sw_hd);
    }
}

/* =========================================================================
 * 9. mscms.cpp: SIB-H15P6-14 & SIB-H15P5-13
 * ========================================================================= */
static void *g_mscms_ro_page = NULL;
static BOOL WINAPI mscms_ro_cb(ULONG uMax, ULONG uCur, LPARAM lp)
{
    (void)uMax; (void)lp;
    if (uCur == 0 && g_mscms_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_mscms_ro_page, 4096, PAGE_READONLY, &old);
    }
    return TRUE;
}

static void test_mscms(void)
{
    HMODULE ms = LoadLibraryA("mscms.dll");
    CHECK(ms != NULL, "load mscms");
    if (!ms) return;
    typedef HANDLE (WINAPI *pOpenProfW)(void *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pCloseProf)(HANDLE);
    typedef HANDLE (WINAPI *pCreateMulti)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pDelXform)(HANDLE);
    typedef BOOL (WINAPI *pCheckBmp)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, BYTE *, void *, LPARAM);
    typedef BOOL (WINAPI *pXlatBmp)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM);
    typedef BOOL (WINAPI *pWcsXlat)(HANDLE, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *pWcsCheck)(HANDLE, DWORD, DWORD, DWORD, DWORD, void *, BYTE *);
    typedef BOOL (WINAPI *pGetStdW)(const WCHAR *, DWORD, WCHAR *, DWORD *);

    pOpenProfW fnOpen = (pOpenProfW)GetProcAddress(ms, "OpenColorProfileW");
    pCloseProf fnClose = (pCloseProf)GetProcAddress(ms, "CloseColorProfile");
    pCreateMulti fnCreateMulti = (pCreateMulti)GetProcAddress(ms, "CreateMultiProfileTransform");
    pDelXform fnDel = (pDelXform)GetProcAddress(ms, "DeleteColorTransform");
    pCheckBmp fnCheckBmp = (pCheckBmp)GetProcAddress(ms, "CheckBitmapBits");
    pXlatBmp fnXlatBmp = (pXlatBmp)GetProcAddress(ms, "TranslateBitmapBits");
    pWcsXlat fnWcsXlat = (pWcsXlat)GetProcAddress(ms, "WcsTranslateColors");
    pWcsCheck fnWcsCheck = (pWcsCheck)GetProcAddress(ms, "WcsCheckColors");
    pGetStdW fnGetStd = (pGetStdW)GetProcAddress(ms, "GetStandardColorSpaceProfileW");
    CHECK(fnOpen && fnClose && fnCreateMulti && fnDel && fnCheckBmp && fnXlatBmp && fnWcsXlat && fnWcsCheck && fnGetStd,
          "mscms exports");
    if (!fnOpen || !fnClose || !fnCreateMulti || !fnDel || !fnCheckBmp || !fnXlatBmp || !fnWcsXlat || !fnWcsCheck || !fnGetStd) return;

    WCHAR prof_name[MAX_PATH] = { 0 };
    DWORD sz = sizeof(prof_name);
    BOOL got = fnGetStd(NULL, 0x73524742u /* LCS_sRGB */, prof_name, &sz);
    CHECK(got, "GetStandardColorSpaceProfileW");
    if (!got) return;

    struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } pinfo = {
        1 /* PROFILE_FILENAME */, prof_name, (DWORD)((wcslen(prof_name) + 1) * sizeof(WCHAR))
    };
    HANDLE hp = fnOpen(&pinfo, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp != NULL, "OpenColorProfileW");
    if (!hp) return;

    HANDLE profs[2] = { hp, hp };
    DWORD intents[2] = { 0, 0 };
    HANDLE xform = fnCreateMulti(profs, 2, intents, 2, 0, 0);
    CHECK(xform != NULL, "CreateMultiProfileTransform");
    if (xform) {
        /* 9a: SIB-H15P6-14 CheckBitmapBits & TranslateBitmapBits post-callback RO dst -> FALSE, no SIGSEGV */
        BYTE *src = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *dst = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (src && dst) {
            memset(src, 0x80, 64);
            g_mscms_ro_page = dst;
            BOOL ok = fnCheckBmp(xform, src, 2 /* BM_RGBTRIPLETS */, 4, 2, 16, dst, (void *)mscms_ro_cb, 0);
            CHECK(ok == FALSE, "CheckBitmapBits post-cb RO dst ok=%d", ok);
            DWORD old = 0;
            VirtualProtect(dst, 4096, PAGE_READWRITE, &old);

            g_mscms_ro_page = dst;
            ok = fnXlatBmp(xform, src, 2 /* BM_RGBTRIPLETS */, 4, 2, 16, dst, 2 /* BM_RGBTRIPLETS */, 16, (void *)mscms_ro_cb, 0);
            CHECK(ok == FALSE, "TranslateBitmapBits post-cb RO dst ok=%d", ok);
            VirtualProtect(dst, 4096, PAGE_READWRITE, &old);
            g_mscms_ro_page = NULL;
        }
        if (src) VirtualFree(src, 0, MEM_RELEASE);
        if (dst) VirtualFree(dst, 0, MEM_RELEASE);

        /* 9b: SIB-H15P5-13 WcsTranslateColors / WcsCheckColors with NaN, +/-Inf, +/-1e30f */
        float in_f[12] = {
            NAN, -INFINITY, INFINITY,
            -1e30f, 1e30f, 0.5f,
            NAN, NAN, NAN,
            INFINITY, -INFINITY, 0.0f
        };
        uint16_t out_w[12] = { 0 };
        BOOL ok = fnWcsXlat(xform, 4, 3, 3 /* COLOR_FLOAT */, sizeof(in_f), in_f,
                            3, 2 /* COLOR_WORD */, sizeof(out_w), out_w);
        CHECK(ok == TRUE, "WcsTranslateColors NaN/Inf/huge ok=%d", ok);
        CHECK(out_w[0] == 0 && out_w[1] == 0 && out_w[2] == 65535 &&
              out_w[3] == 0 && out_w[4] == 65535 &&
              out_w[6] == 0 && out_w[7] == 0 && out_w[8] == 0,
              "WcsTranslateColors clamped outputs=[%u,%u,%u, %u,%u,%u, %u,%u,%u]",
              out_w[0], out_w[1], out_w[2], out_w[3], out_w[4], out_w[5], out_w[6], out_w[7], out_w[8]);

        BYTE chk[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
        ok = fnWcsCheck(xform, 4, 3, 3 /* COLOR_FLOAT */, sizeof(in_f), in_f, chk);
        CHECK(ok == TRUE, "WcsCheckColors NaN/Inf/huge ok=%d", ok);

        fnDel(xform);
    }
    fnClose(hp);
}

/* =========================================================================
 * 10. amd_ags.cpp: SIB-H15P6-17, SIB-H15P6-14, SIB-H15P5-11
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *ro_page;
} MockAgsCom;

static HRESULT WINAPI mags_qi(MockAgsCom *m, REFIID riid, void **out)
{
    (void)riid;
    if (m->ro_page) { DWORD old = 0; VirtualProtect(m->ro_page, 4096, PAGE_READONLY, &old); }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mags_addref(MockAgsCom *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mags_release(MockAgsCom *m)
{
    if (m->ro_page) { DWORD old = 0; VirtualProtect(m->ro_page, 4096, PAGE_READONLY, &old); }
    return (ULONG)InterlockedDecrement(&m->refs);
}

static void test_amd_ags(void)
{
#ifdef _WIN64
    HMODULE ags = LoadLibraryA("amd_ags_x64.dll");
#else
    HMODULE ags = LoadLibraryA("amd_ags_x86.dll");
#endif
    if (!ags) return;
    typedef int (__cdecl *pAgsInit)(void **, const void *, void *);
    typedef int (__cdecl *pAgsDeInit)(void *);
    typedef int (__cdecl *pDepth)(void *, void *, int, float, float);
    typedef int (__cdecl *pD11Destroy)(void *, void *, unsigned *, void *, unsigned *);
    typedef int (__cdecl *pD12Destroy)(void *, void *, unsigned *);
    typedef int (__cdecl *pD12Init)(void *, void *, unsigned *);

    pAgsInit fnInit = (pAgsInit)GetProcAddress(ags, "agsInit");
    pAgsDeInit fnDeInit = (pAgsDeInit)GetProcAddress(ags, "agsDeInit");
    pDepth fnDepth = (pDepth)GetProcAddress(ags, "agsDriverExtensionsDX11_SetDepthBounds");
    pD11Destroy fnD11Destroy = (pD11Destroy)GetProcAddress(ags, "agsDriverExtensionsDX11_DestroyDevice");
    pD12Destroy fnD12Destroy = (pD12Destroy)GetProcAddress(ags, "agsDriverExtensionsDX12_DestroyDevice");
    pD12Init fnD12Init = (pD12Init)GetProcAddress(ags, "agsDriverExtensionsDX12_Init");
    if (!fnInit || !fnDeInit) return;

    void *ctx = NULL;
    unsigned char gpu_info[4096];
    memset(gpu_info, 0, sizeof(gpu_info));
    int r = fnInit(&ctx, NULL, gpu_info);
    if (r != 0 || !ctx) {
        printf("amd_ags: no AMD GPU (agsInit=%d), skipping live AGS context checks\n", r);
        return;
    }

    /* SIB-H15P6-17: ags_com_slot_ok must reject readable NX slot 0 */
    if (fnDepth) {
        void *nx_vtbl[4] = { g_nx_page, g_nx_page, g_nx_page, g_nx_page };
        struct { void **vtbl; } fake_dc = { nx_vtbl };
        int dr = fnDepth(ctx, &fake_dc, 1, 0.0f, 1.0f);
        CHECK(dr != 0, "ags SetDepthBounds NX slot 0 rejected dr=%d", dr);
    }

    /* SIB-H15P6-14 / SIB-H15P5-11: post-AppCall RO out-ptr in DX11_DestroyDevice, DX12_DestroyDevice, DX12_Init */
    unsigned *ro_u = (unsigned *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_u) {
        void *mvtbl[4] = { (void *)mags_qi, (void *)mags_addref, (void *)mags_release, NULL };
        MockAgsCom mdev = { mvtbl, 2, ro_u };
        DWORD old = 0;

        if (fnD11Destroy) {
            int dr = fnD11Destroy(ctx, &mdev, ro_u, NULL, NULL);
            CHECK(dr != 0, "ags DX11_DestroyDevice RO dev_refs dr=%d", dr);
            VirtualProtect(ro_u, 4096, PAGE_READWRITE, &old);
        }
        if (fnD12Destroy) {
            mdev.refs = 2;
            int dr = fnD12Destroy(ctx, &mdev, ro_u);
            CHECK(dr != 0, "ags DX12_DestroyDevice RO refs dr=%d", dr);
            VirtualProtect(ro_u, 4096, PAGE_READWRITE, &old);
        }
        if (fnD12Init) {
            int dr = fnD12Init(ctx, &mdev, ro_u);
            CHECK(dr != 0, "ags DX12_Init RO ext dr=%d", dr);
            VirtualProtect(ro_u, 4096, PAGE_READWRITE, &old);
        }
        VirtualFree(ro_u, 0, MEM_RELEASE);
    }

    fnDeInit(ctx);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    g_nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_nx_page != NULL, "VirtualAlloc g_nx_page");
    if (!g_nx_page) return 1;
    memset(g_nx_page, 0xC3, 4096);

    if (!only || !strcmp(only, "ole32"))     test_ole32_storage();
    if (!only || !strcmp(only, "controls"))  test_controls_exitwindows();
    if (!only || !strcmp(only, "hotkey"))    test_hotkey();
    if (!only || !strcmp(only, "propsheet")) test_propsheet();
    if (!only || !strcmp(only, "shlwapi"))   test_shlwapi_ui();
    if (!only || !strcmp(only, "tp"))        test_threadpool();
    if (!only || !strcmp(only, "bem"))       test_kernelbase_bem();
    if (!only || !strcmp(only, "dxva2"))     test_dxva2();
    if (!only || !strcmp(only, "mscms"))     test_mscms();
    if (!only || !strcmp(only, "ags"))       test_amd_ags();

    VirtualFree(g_nx_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_SIB_H15_P46A_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_H15_P46A_1440 OK\n");
    return 0;
}
