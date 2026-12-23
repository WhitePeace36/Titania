/*
 * sweep138_oracle.c - suite "q1440exc": exceptions that leave a callback of the program (question 98).
 * Frame and output: see q1440.h.
 *   cb        every API in a process of its own. The callback raises E0001234 or writes to address 0x10; with a
 *             __try/__except around the API call ("try") or without one ("no_try"). Afterwards the same call without a
 *             fault, first on another thread (does a lock stay behind?), then on the same thread.
 *             The return value is the one of the first call, "-" when it did not come back.
 *   cb_aware  the window functions again in a copy with a manifest for Windows 10
 *   msg       what other threads and nested calls can do with a message while pfnStreamOutput runs
 */
#include "q1440.h"
#include <objbase.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

/* ==== what the process of one case writes down ==== */
typedef struct { volatile DWORD code; volatile LONG n; } Seen;
typedef struct {
    volatile LONG stage, calls, went_on, filter, handler, owner_handler, back, other, other_back, same_back;
    volatile LONG other_calls, same_calls;
    volatile LONGLONG ret, other_ret, same_ret;
    volatile DWORD err, other_err, same_err;
    Seen veh[4], uef[4];
    char extra[200];
} Res;
static Res *R;
static int g_kind, g_try;
static volatile LONG g_raise, g_n;
static WCHAR g_dll[MAX_PATH];

static void see(Seen *s, DWORD c)
{
    int i;
    for (i = 0; i < 4; i++) if (!s[i].n || s[i].code == c) { s[i].code = c; InterlockedIncrement(&s[i].n); return; }
}
static LONG CALLBACK on_veh(EXCEPTION_POINTERS *ep) { if (ep->ExceptionRecord->ExceptionCode >> 30 > 1) see(R->veh, ep->ExceptionRecord->ExceptionCode); return EXCEPTION_CONTINUE_SEARCH; }
static LONG WINAPI on_unhandled(EXCEPTION_POINTERS *ep) { see(R->uef, ep->ExceptionRecord->ExceptionCode); return EXCEPTION_CONTINUE_SEARCH; }
static int on_filter(volatile LONG *n) { InterlockedIncrement(n); return EXCEPTION_EXECUTE_HANDLER; }

/* the body of every callback: the first one of the process raises */
static void count(void) { InterlockedIncrement(R->stage == 1 ? &R->calls : &g_n); }      /* in R at once: the process may die */
static __declspec(noinline) void boom(void)
{
    count();
    if (!InterlockedExchange(&g_raise, 0)) return;
    if (g_kind) *(volatile int *)(ULONG_PTR)0x10 = 1;
    else RaiseException(0xE0001234, 0, 0, NULL);
    InterlockedIncrement(&R->went_on);
}

/* ==== windows ==== */
static UINT g_bm;                   /* the message whose handler raises */
static LRESULT CALLBACK wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_bm) { boom(); return m == WM_CREATE ? 0 : 77; }
    return DefWindowProcW(h, m, w, l);
}
static HWND window(HWND parent)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wnd; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q98";
    RegisterClassW(&wc);
    return CreateWindowExW(0, L"q98", L"q98", parent ? WS_CHILD : WS_POPUP, 0, 0, 20, 20, parent, NULL, wc.hInstance, NULL);
}
static BOOL CALLBACK on_window(HWND h, LPARAM l) { (void)h; boom(); return ++*(int *)l < 2; }
static LONGLONG a_enum_windows(void) { int n = 0; window(NULL); window(NULL); return EnumWindows(on_window, (LPARAM)&n); }
static LONGLONG a_enum_thread(void) { int n = 0; window(NULL); window(NULL); return EnumThreadWindows(GetCurrentThreadId(), on_window, (LPARAM)&n); }
static LONGLONG a_enum_child(void) { int n = 0; HWND p = window(NULL); window(p); window(p); return EnumChildWindows(p, on_window, (LPARAM)&n); }
static LONGLONG a_send(void) { HWND h = window(NULL); g_bm = WM_APP; SetLastError(SEED); return SendMessageW(h, WM_APP, 0, 0); }
static HWND g_other;
static void pump(void) { MSG m; while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m); }
static DWORD WINAPI owner(void *ev)
{
    g_other = window(NULL);
    SetEvent(ev);
    if (!g_try) { pump(); return 0; }
    __try { pump(); } __except (on_filter(&R->owner_handler)) { pump(); }
    return 0;
}
static LONGLONG a_send_other(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD id;
    LONGLONG r;
    g_bm = WM_APP;
    CloseHandle(CreateThread(NULL, 0, owner, ev, 0, &id));
    WaitForSingleObject(ev, 3000);
    SetLastError(SEED);
    r = SendMessageW(g_other, WM_APP, 0, 0);
    PostThreadMessageW(id, WM_QUIT, 0, 0);
    return r;
}
static LONGLONG a_dispatch(void)
{
    HWND h = window(NULL);
    MSG m;
    g_bm = WM_APP;
    PostMessageW(h, WM_APP, 0, 0);
    GetMessageW(&m, h, WM_APP, WM_APP);
    SetLastError(SEED);
    return DispatchMessageW(&m);
}
static void CALLBACK on_timer(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; boom(); }
static LONGLONG a_timer(void)
{
    MSG m;
    UINT_PTR t = SetTimer(NULL, 0, 10, on_timer);
    LONGLONG r;
    GetMessageW(&m, NULL, WM_TIMER, WM_TIMER);
    SetLastError(SEED);
    r = DispatchMessageW(&m);
    KillTimer(NULL, t);
    return r;
}
static LONGLONG a_callproc(void) { HWND h = window(NULL); g_bm = WM_APP; SetLastError(SEED); return CallWindowProcW(wnd, h, WM_APP, 0, 0); }
static LONGLONG a_create(void) { g_bm = WM_CREATE; SetLastError(SEED); return window(NULL) != NULL; }
static LONGLONG a_nccreate(void) { HWND h; g_bm = WM_NCCREATE; SetLastError(SEED); h = window(NULL); return h != NULL; }
static LONGLONG a_destroy(void) { HWND h = window(NULL); g_bm = WM_DESTROY; SetLastError(SEED); return DestroyWindow(h); }
static INT_PTR CALLBACK on_dialog(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)w; (void)l;
    if (m == WM_INITDIALOG) { PostMessageW(h, WM_APP, 0, 0); boom(); return TRUE; }
    if (m == WM_APP) EndDialog(h, 5);
    return FALSE;
}
static LONGLONG a_dialog(void)
{
    static DWORD t[16];
    memset(t, 0, sizeof t);
    ((DLGTEMPLATE *)t)->style = WS_POPUP; ((DLGTEMPLATE *)t)->cx = 40; ((DLGTEMPLATE *)t)->cy = 20;
    SetLastError(SEED);
    return DialogBoxIndirectParamW(GetModuleHandleW(NULL), (DLGTEMPLATE *)t, NULL, on_dialog, 0);
}
static LRESULT CALLBACK on_hook(int c, WPARAM w, LPARAM l) { boom(); return CallNextHookEx(NULL, c, w, l); }
static LONGLONG a_hook(void)
{
    MSG m;
    HHOOK k = SetWindowsHookExW(WH_GETMESSAGE, on_hook, NULL, GetCurrentThreadId());
    LONGLONG r;
    PostThreadMessageW(GetCurrentThreadId(), WM_APP, 0, 0);
    SetLastError(SEED);
    r = GetMessageW(&m, NULL, 0, 0);
    UnhookWindowsHookEx(k);
    return r;
}
static BOOL CALLBACK on_prop(HWND h, LPWSTR s, HANDLE d, ULONG_PTR l) { (void)h; (void)s; (void)d; boom(); return ++*(int *)l < 2; }
static LONGLONG a_props(void) { int n = 0; HWND h = window(NULL); SetPropW(h, L"q98a", h); SetPropW(h, L"q98b", h); SetLastError(SEED); return EnumPropsExW(h, on_prop, (LPARAM)&n); }
static BOOL CALLBACK on_monitor(HMONITOR m, HDC d, RECT *r, LPARAM l) { (void)m; (void)d; (void)r; boom(); return ++*(int *)l < 2; }
static LONGLONG a_monitors(void) { int n = 0; return EnumDisplayMonitors(NULL, NULL, on_monitor, (LPARAM)&n); }
static HDC g_dc;
static BOOL CALLBACK on_gray(HDC d, LPARAM l, int n) { (void)l; (void)n; boom(); return Rectangle(d, 0, 0, 5, 5); }
static LONGLONG a_gray(void) { g_dc = CreateCompatibleDC(NULL); SelectObject(g_dc, CreateBitmap(32, 32, 1, 32, NULL)); SetLastError(SEED); return GrayStringW(g_dc, NULL, on_gray, 1, 1, 0, 0, 20, 20); }
/* ==== gdi32 ==== */
static int CALLBACK on_font(const LOGFONTW *f, const TEXTMETRICW *t, DWORD k, LPARAM l) { (void)f; (void)t; (void)k; boom(); return ++*(int *)l < 2; }
static LONGLONG a_fonts(void) { int n = 0; LOGFONTW f; memset(&f, 0, sizeof f); f.lfCharSet = DEFAULT_CHARSET; g_dc = CreateCompatibleDC(NULL); SetLastError(SEED); return EnumFontFamiliesExW(g_dc, &f, on_font, (LPARAM)&n, 0); }
static void CALLBACK on_dda(int x, int y, LPARAM l) { (void)x; (void)y; (void)l; boom(); }
static LONGLONG a_dda(void) { return LineDDA(0, 0, 3, 0, on_dda, 0); }
/* ==== kernel32, ntdll ==== */
static BOOL CALLBACK on_locale(LPWSTR s, DWORD f, LPARAM l) { (void)s; (void)f; boom(); return ++*(int *)l < 2; }
static LONGLONG a_locales(void) { int n = 0; return EnumSystemLocalesEx(on_locale, 0, (LPARAM)&n, NULL); }
static BOOL CALLBACK on_type(HMODULE m, LPWSTR t, LONG_PTR l) { (void)m; (void)t; boom(); return ++*(int *)l < 2; }
static LONGLONG a_types(void) { int n = 0; HMODULE m = LoadLibraryW(L"shell32.dll"); SetLastError(SEED); return EnumResourceTypesW(m, on_type, (LONG_PTR)&n); }
static BOOL CALLBACK on_name(HMODULE m, LPCWSTR t, LPWSTR s, LONG_PTR l) { (void)m; (void)t; (void)s; boom(); return ++*(int *)l < 2; }
static LONGLONG a_names(void) { int n = 0; HMODULE m = LoadLibraryW(L"shell32.dll"); SetLastError(SEED); return EnumResourceNamesW(m, (LPCWSTR)MAKEINTRESOURCEW(16), on_name, (LONG_PTR)&n); }
static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;                /* one object for all calls of the process */
static BOOL CALLBACK on_once(PINIT_ONCE o, void *p, void **c) { (void)o; (void)p; (void)c; boom(); return TRUE; }
static LONGLONG a_once(void) { return InitOnceExecuteOnce(&g_once, on_once, NULL, NULL); }
static LONGLONG a_rtl_once(void) { PF(LONG, (NTAPI *f))(INIT_ONCE *, void *, void *, void **) = GET(g_nt, "RtlRunOnceExecuteOnce"); return f(&g_once, (void *)on_once, NULL, NULL); }
static void NTAPI on_module(void *e, void *c, BOOLEAN *stop) { (void)e; boom(); if (++*(int *)c > 1) *stop = TRUE; }
static LONGLONG a_modules(void) { int n = 0; PF(LONG, (NTAPI *f))(ULONG, void *, void *) = GET(g_nt, "LdrEnumerateLoadedModules"); return f(0, (void *)on_module, &n); }
static void CALLBACK on_apc(ULONG_PTR p) { (void)p; boom(); }
static LONGLONG a_apc(void) { QueueUserAPC(on_apc, GetCurrentThread(), 0); SetLastError(SEED); return SleepEx(0, TRUE); }
static LONGLONG a_apc_wait(void) { HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL); QueueUserAPC(on_apc, GetCurrentThread(), 0); SetLastError(SEED); return WaitForSingleObjectEx(e, 100, TRUE); }
static void CALLBACK on_fiber(void *back) { boom(); SwitchToFiber(back); }
static LONGLONG a_fiber(void) { void *me = IsThreadAFiber() ? GetCurrentFiber() : ConvertThreadToFiber(NULL); void *f = CreateFiber(0, on_fiber, me); SetLastError(SEED); SwitchToFiber(f); return 1; }
/* ==== C runtime ==== */
static int __cdecl on_compare(const void *a, const void *b) { boom(); return *(const int *)a - *(const int *)b; }
static LONGLONG sort_in(const WCHAR *dll) { int v[4] = { 4, 2, 3, 1 }; PF(void, (__cdecl *f))(void *, size_t, size_t, void *) = GET(LoadLibraryW(dll), "qsort"); SetLastError(SEED); f(v, 4, sizeof *v, (void *)on_compare); return v[0] * 1000 + v[1] * 100 + v[2] * 10 + v[3]; }
static LONGLONG find_in(const WCHAR *dll) { int v[4] = { 1, 2, 3, 4 }, k = 3; PF(int *, (__cdecl *f))(const void *, const void *, size_t, size_t, void *) = GET(LoadLibraryW(dll), "bsearch"); int *p; SetLastError(SEED); p = f(&k, v, 4, sizeof *v, (void *)on_compare); return p ? *p : 0; }
static LONGLONG a_sort1(void) { return sort_in(L"msvcrt.dll"); }
static LONGLONG a_sort2(void) { return sort_in(L"ucrtbase.dll"); }
static LONGLONG a_sort3(void) { return sort_in(L"ntdll.dll"); }
static LONGLONG a_find1(void) { return find_in(L"msvcrt.dll"); }
static LONGLONG a_find2(void) { return find_in(L"ucrtbase.dll"); }
static LONGLONG a_find3(void) { return find_in(L"ntdll.dll"); }
/* ==== crypt32 ==== */
static BOOL WINAPI on_store(const void *s, DWORD f, CERT_SYSTEM_STORE_INFO *i, void *r, void *a) { (void)s; (void)f; (void)i; (void)r; boom(); return ++*(int *)a < 2; }
static LONGLONG a_stores(void) { int n = 0; return CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, &n, on_store); }
static BOOL WINAPI on_oid(PCCRYPT_OID_INFO i, void *a) { (void)i; boom(); return ++*(int *)a < 2; }
static LONGLONG a_oids(void) { int n = 0; return CryptEnumOIDInfo(0, 0, &n, on_oid); }

#define ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
static BYTE g_data[4096], g_blob[8192];
static DWORD g_blob_n;
static HCRYPTMSG g_msg;
static HCRYPTMSG open_msg(int decode, PFN_CMSG_STREAM_OUTPUT out)
{
    CMSG_SIGNED_ENCODE_INFO hi;     /* without signers: no key needed. For CMSG_HASHED Windows never calls pfnStreamOutput */
    CMSG_STREAM_INFO si;
    memset(&hi, 0, sizeof hi); hi.cbSize = sizeof hi;
    memset(&si, 0, sizeof si); si.cbContent = decode ? CMSG_INDEFINITE_LENGTH : sizeof g_data; si.pfnStreamOutput = out;
    return decode ? CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, &si) : CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &hi, NULL, out ? &si : NULL);
}
static void make_blob(void)
{
    HCRYPTMSG m = open_msg(0, NULL);
    g_blob_n = sizeof g_blob;
    CryptMsgUpdate(m, g_data, sizeof g_data, TRUE); CryptMsgGetParam(m, CMSG_CONTENT_PARAM, 0, g_blob, &g_blob_n); CryptMsgClose(m);
}
static BOOL WINAPI on_output(const void *a, BYTE *p, DWORD n, BOOL f) { (void)a; (void)p; (void)n; (void)f; boom(); return TRUE; }
static BOOL feed(HCRYPTMSG m, int decode) { return CryptMsgUpdate(m, decode ? g_blob : g_data, decode ? g_blob_n : (DWORD)sizeof g_data, TRUE); }
static LONGLONG msg_run(int decode)
{
    HCRYPTMSG m;
    if (decode) make_blob();
    m = open_msg(decode, on_output);
    if (!g_msg) g_msg = m;
    SetLastError(SEED);
    return feed(m, decode);
}
static LONGLONG a_encode(void) { return msg_run(0); }
static LONGLONG a_decode(void) { return msg_run(1); }
/* ==== COM: an own IStream ==== */
static int g_com;                   /* 1 Write, 2 QueryInterface, 3 Read raise */
static HRESULT STDMETHODCALLTYPE s_qi(IStream *t, const IID *i, void **o)
{
    if (g_com == 2) boom();
    if (!IsEqualIID(i, &IID_IUnknown) && !IsEqualIID(i, &IID_IStream) && !IsEqualIID(i, &IID_ISequentialStream)) { *o = NULL; return E_NOINTERFACE; }
    *o = t;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE s_ref(IStream *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE s_read(IStream *t, void *p, ULONG n, ULONG *g) { (void)t; (void)p; (void)n; if (g_com == 3) boom(); if (g) *g = 0; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE s_write(IStream *t, const void *p, ULONG n, ULONG *g) { (void)t; (void)p; if (g_com == 1) boom(); if (g) *g = n; return S_OK; }
static HRESULT STDMETHODCALLTYPE s_seek(IStream *t, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)t; (void)d; (void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE s_size(IStream *t, ULARGE_INTEGER n) { (void)t; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE s_copy(IStream *t, IStream *o, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)t; (void)o; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE s_commit(IStream *t, DWORD f) { (void)t; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE s_revert(IStream *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE s_lock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD k) { (void)t; (void)a; (void)b; (void)k; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE s_stat(IStream *t, STATSTG *s, DWORD f) { (void)t; (void)f; memset(s, 0, sizeof *s); return S_OK; }
static HRESULT STDMETHODCALLTYPE s_clone(IStream *t, IStream **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_vt = { (void *)s_qi, s_ref, s_ref, s_read, s_write, s_seek, s_size, s_copy, s_commit, s_revert, s_lock, s_lock, s_stat, s_clone };
static IStream g_st = { &g_vt };
static LONGLONG a_copyto(void)
{
    IStream *s = NULL;
    ULARGE_INTEGER n;
    LARGE_INTEGER z;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_com = 1; z.QuadPart = 0; n.QuadPart = 16;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    s->lpVtbl->Write(s, g_data, 16, NULL); s->lpVtbl->Seek(s, z, 0, NULL);
    return s->lpVtbl->CopyTo(s, &g_st, n, NULL, NULL);
}
static LONGLONG a_marshal(void) { IStream *s = NULL; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); g_com = 2; return CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&g_st, &s); }
static LONGLONG a_unmarshal(void) { IUnknown *u = NULL; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); g_com = 3; return CoGetInterfaceAndReleaseStream(&g_st, &IID_IUnknown, (void **)&u); }
/* ==== DllMain and a TLS callback: a copy of this file, made a DLL. No C runtime in here. ==== */
static DWORD g_dllraise;
static BOOL CALLBACK dll_once(PINIT_ONCE o, void *p, void **c) { (void)o; (void)p; (void)c; if (g_dllraise == L'0') RaiseException(0xE0001234, 0, 0, NULL); else if (g_dllraise == L'1') *(volatile int *)(ULONG_PTR)0x10 = 1; return TRUE; }
static BOOL CALLBACK dll_locale(LPWSTR s, DWORD f, LPARAM l) { (void)s; (void)f; (void)l; dll_once(NULL, NULL, NULL); return FALSE; }
static void in_dll(WCHAR who)
{
    WCHAR e[8];
    if (GetEnvironmentVariableW(L"Q98", e, 8) != 2) return;
    if (who == L'M' && e[0] >= L'X' && e[0] <= L'Z') {       /* sweep143: DllMain calls an API whose callback raises */
        INIT_ONCE o = INIT_ONCE_STATIC_INIT;
        SetEnvironmentVariableW(L"Q98N", L"3");
        g_dllraise = e[1];
        if (e[0] == L'X') InitOnceExecuteOnce(&o, dll_once, NULL, NULL);
        else if (e[0] == L'Z') EnumSystemLocalesEx(dll_locale, 0, 0, NULL);
        else { __try { __try { InitOnceExecuteOnce(&o, dll_once, NULL, NULL); } __except (EXCEPTION_CONTINUE_SEARCH) { } } __finally { SetEnvironmentVariableW(L"Q98F", L"1"); } }
        return;
    }
    if (e[0] != who) return;
    SetEnvironmentVariableW(L"Q98N", who == L'T' ? L"1" : L"2");
    if (e[1] == L'0') RaiseException(0xE0001234, 0, 0, NULL);
    else if (e[1] == L'1') *(volatile int *)(ULONG_PTR)0x10 = 1;
}
static BOOL WINAPI q98_dllmain(HINSTANCE h, DWORD why, void *p) { (void)h; (void)p; if (why == DLL_PROCESS_ATTACH) in_dll(L'M'); return TRUE; }
static void NTAPI q98_on_tls(void *h, DWORD why, void *p) { (void)h; (void)p; if (why == DLL_PROCESS_ATTACH) in_dll(L'T'); }
#ifdef _MSC_VER
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:q98_tls_cb")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_q98_tls_cb")
#endif
#pragma const_seg(".CRT$XLB")
extern const PIMAGE_TLS_CALLBACK q98_tls_cb;
const PIMAGE_TLS_CALLBACK q98_tls_cb = q98_on_tls;
#pragma const_seg()
#else
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK q98_tls_cb = q98_on_tls;
#endif
static LONGLONG load(WCHAR who)
{
    WCHAR e[3] = { who, L'2', 0 }, n[4];
    HMODULE m;
    DWORD er;
    if (InterlockedExchange(&g_raise, 0)) e[1] = g_kind ? L'1' : L'0';
    SetEnvironmentVariableW(L"Q98", e); SetEnvironmentVariableW(L"Q98N", NULL);
    SetLastError(SEED);
    m = LoadLibraryW(g_dll);
    er = GetLastError();
    if (GetEnvironmentVariableW(L"Q98N", n, 4)) count();
    if (m) FreeLibrary(m);
    SetLastError(er);
    return m != NULL;
}
static LONGLONG a_dllmain(void) { return load(L'M'); }
static LONGLONG a_tls(void) { return load(L'T'); }

#ifdef Q98_APIS_FILE        /* another suite with this frame and its own list (sweep143) */
#include Q98_APIS_FILE
#else
static const struct { const char *name; LONGLONG (*fn)(void); int gui; } apis[] = {
    { "EnumWindows", a_enum_windows, 1 }, { "EnumThreadWindows", a_enum_thread, 1 }, { "EnumChildWindows", a_enum_child, 1 }, { "SendMessageW.same_thread", a_send, 1 },
    { "SendMessageW.other_thread", a_send_other, 1 }, { "DispatchMessageW.posted", a_dispatch, 1 }, { "DispatchMessageW.TimerProc", a_timer, 1 }, { "CallWindowProcW", a_callproc, 1 },
    { "CreateWindowExW.WM_CREATE", a_create, 1 }, { "CreateWindowExW.WM_NCCREATE", a_nccreate, 1 }, { "DestroyWindow.WM_DESTROY", a_destroy, 1 }, { "DialogBoxIndirectParamW.WM_INITDIALOG", a_dialog, 1 },
    { "GetMessageW.WH_GETMESSAGE", a_hook, 1 }, { "EnumPropsExW", a_props, 1 }, { "EnumDisplayMonitors", a_monitors, 1 }, { "GrayStringW", a_gray, 1 },
    { "EnumFontFamiliesExW", a_fonts, 0 }, { "LineDDA", a_dda, 0 }, { "EnumSystemLocalesEx", a_locales, 0 }, { "EnumResourceTypesW", a_types, 0 }, { "EnumResourceNamesW", a_names, 0 },
    { "InitOnceExecuteOnce", a_once, 0 }, { "RtlRunOnceExecuteOnce", a_rtl_once, 0 }, { "LdrEnumerateLoadedModules", a_modules, 0 }, { "SleepEx.apc", a_apc, 0 }, { "WaitForSingleObjectEx.apc", a_apc_wait, 0 },
    { "SwitchToFiber", a_fiber, 0 }, { "qsort.msvcrt", a_sort1, 0 }, { "qsort.ucrtbase", a_sort2, 0 }, { "qsort.ntdll", a_sort3, 0 }, { "bsearch.msvcrt", a_find1, 0 }, { "bsearch.ucrtbase", a_find2, 0 },
    { "bsearch.ntdll", a_find3, 0 }, { "CertEnumSystemStore", a_stores, 0 }, { "CryptEnumOIDInfo", a_oids, 0 }, { "CryptMsgUpdate.encode", a_encode, 0 }, { "CryptMsgUpdate.decode", a_decode, 0 },
    { "IStream_CopyTo.Write", a_copyto, 0 }, { "CoMarshalInterThreadInterfaceInStream.QueryInterface", a_marshal, 0 }, { "CoGetInterfaceAndReleaseStream.Read", a_unmarshal, 0 },
    { "LoadLibraryW.DllMain", a_dllmain, 0 }, { "LoadLibraryW.tls_callback", a_tls, 0 },
};
#endif
enum { NAPI = sizeof apis / sizeof *apis, BATCH = 8 };

/* ==== the process of one case: <exe> sub API KIND TRY MAPPING DLL ==== */
static LONGLONG (*g_fn)(void);
static DWORD WINAPI on_other(void *p)
{
    (void)p;
    R->other_ret = g_fn(); R->other_err = GetLastError();
    InterlockedExchange(&R->other_back, 1);
    return 0;
}
static DWORD WINAPI msg_after(void *p)
{
    DWORD t = 0, n = sizeof t;
    BOOL b;
    (void)p;
    SetLastError(SEED);
    b = CryptMsgGetParam(g_msg, CMSG_TYPE_PARAM, 0, &t, &n);
    snprintf(R->extra, sizeof R->extra, " the_same_message.other_thread: CryptMsgGetParam=%d/%lX", b, GetLastError());
    return 0;
}
static int sub_main(char **argv)
{
    HANDLE t;
    int api = atoi(argv[2]);
    g_kind = atoi(argv[3]); g_try = atoi(argv[4]);
    R = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(argv[5], NULL, 10), FILE_MAP_ALL_ACCESS, 0, 0, sizeof *R);
    MultiByteToWideChar(CP_ACP, 0, argv[6], -1, g_dll, MAX_PATH);
    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_fn = apis[api].fn;
    AddVectoredExceptionHandler(1, on_veh);
    SetUnhandledExceptionFilter(on_unhandled);
    g_raise = 1;
    R->stage = 1;
    SetLastError(SEED);
    if (g_try) {
        __try { R->ret = g_fn(); R->err = GetLastError(); R->back = 1; } __except (on_filter(&R->filter)) { R->handler = 1; }
    } else { R->ret = g_fn(); R->err = GetLastError(); R->back = 1; }
    g_raise = 0;
    R->stage = 2;
    if (g_msg) { t = CreateThread(NULL, 0, msg_after, NULL, 0, NULL); if (WaitForSingleObject(t, 1000)) strcpy(R->extra, " the_same_message.other_thread: CryptMsgGetParam=blocks"); }
    t = CreateThread(NULL, 0, on_other, NULL, 0, NULL);
    WaitForSingleObject(t, 1500);
    R->other_calls = InterlockedExchange(&g_n, 0);
    R->stage = 3;
    SetLastError(SEED);
    R->same_ret = g_fn(); R->same_err = GetLastError(); R->same_back = 1;
    R->same_calls = InterlockedExchange(&g_n, 0);
    R->stage = 4;
    ExitProcess(0);
}

static void codes(char *out, const Seen *s)
{
    int i, n = 0;
    strcpy(out, "no");
    for (i = 0; i < 4 && s[i].n; i++) n += sprintf(out + n, "%s%08lXx%ld", i ? "," : "", s[i].code, s[i].n);
}
static void shown(char *out, int back, LONGLONG r, DWORD e, LONG n)
{
    if (!back) strcpy(out, "never_came_back");
    else if (e == SEED) sprintf(out, "%lld/kept callbacks=%ld", (long long)r, n);
    else sprintf(out, "%lld/%lu callbacks=%ld", (long long)r, e, n);
}
/* a copy of this file as a DLL whose entry point is q98_dllmain */
static int make_dll(const WCHAR *exe, const WCHAR *dll)
{
    HANDLE h;
    DWORD off = 0, n, rva = (DWORD)((BYTE *)q98_dllmain - (BYTE *)GetModuleHandleW(NULL));
    WORD ch = 0;
    CopyFileW(exe, dll, FALSE);
    h = CreateFileW(dll, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL);
    SetFilePointer(h, (LONG)off + 22, NULL, FILE_BEGIN); ReadFile(h, &ch, 2, &n, NULL);
    ch |= IMAGE_FILE_DLL;
    SetFilePointer(h, (LONG)off + 22, NULL, FILE_BEGIN); WriteFile(h, &ch, 2, &n, NULL);
    SetFilePointer(h, (LONG)off + 40, NULL, FILE_BEGIN); WriteFile(h, &rva, 4, &n, NULL);
    CloseHandle(h);
    return 1;
}
static void grp_cb(int gui)
{
    static const char *const kn[] = { "raise", "access_violation" };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE map[BATCH], pr[BATCH];
    Res *res[BATCH];
    int id[BATCH], c = 0, n, i;
    WCHAR exe[MAX_PATH], dll[MAX_PATH], cmd[3 * MAX_PATH];
    OSVERSIONINFOW v;
    memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v;
#ifdef _MSC_VER
#pragma warning(suppress: 4996)
#endif
    GetVersionExW(&v);
    INFO("setup", "GetVersionEx=%lu.%lu (10.0: this program has a manifest for Windows 10)", v.dwMajorVersion, v.dwMinorVersion);
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    make_dll(exe, path_in(dll, L"q98.dll"));
    for (i = 0; i < BATCH; i++) { map[i] = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(Res), NULL); res[i] = MapViewOfFile(map[i], FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Res)); }
    while (c < NAPI * 4) {
        DWORD t0 = GetTickCount();
        for (n = 0; n < BATCH && c < NAPI * 4; c++) {
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            if (gui && !apis[c / 4].gui) continue;
            memset(res[n], 0, sizeof(Res)); memset(&si, 0, sizeof si); si.cb = sizeof si;
            id[n] = c; pr[n] = NULL;
            _snwprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" sub %d %d %d %llu \"%ls\"", exe, c / 4, c & 1, !(c & 2), (unsigned long long)(ULONG_PTR)map[n], dll);
            if (CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CloseHandle(pi.hThread); pr[n] = pi.hProcess; }
            n++;
        }
        for (i = 0; i < n; i++) {
            char end[24], ret[24] = "-", err[16] = "-", ve[80], ue[80], o[80] = "not_tried", s[80] = "not_tried", d[900];
            DWORD code = 0, gone = GetTickCount() - t0;
            const Res *r = res[i];
            if (WaitForSingleObject(pr[i], gone < 5000 ? 5000 - gone : 0)) { TerminateProcess(pr[i], 0xDEAD); WaitForSingleObject(pr[i], 3000); strcpy(end, "TIMEOUT"); }
            else { GetExitCodeProcess(pr[i], &code); snprintf(end, sizeof end, "%08lX", code); }
            CloseHandle(pr[i]);
            if (!CASE("%s.%s.%s", apis[id[i] / 4].name, kn[id[i] & 1], id[i] & 2 ? "no_try" : "try")) continue;
            if (r->back) { snprintf(ret, sizeof ret, "%lld", (long long)r->ret); if (r->err == SEED) strcpy(err, "kept"); else snprintf(err, sizeof err, "%lu", r->err); }
            codes(ve, r->veh); codes(ue, r->uef);
            if (r->stage > 2) shown(o, r->other_back, r->other_ret, r->other_err, r->other_calls);
            if (r->stage > 2) shown(s, r->same_back, r->same_ret, r->same_err, r->same_calls);
            snprintf(d, sizeof d, "exit=%s after_step=%ld handler_reached=%ld%s%s callbacks=%ld went_on=%ld vectored=%s unhandled_filter=%s; again: other_thread=%s same_thread=%s%s", end, r->stage,
                     r->handler, r->filter != r->handler ? " filter_ran_only" : "", r->owner_handler ? " handler_of_the_window_thread=1" : "", r->calls, r->went_on, ve, ue, o, s, r->extra);
            line(g_key, "OK", ret, err, d);
        }
    }
}
/* the manifest beside the copy laa.exe */
static void grp_manifest(int arg)
{
    static const char x[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>"
        "<supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application></compatibility></assembly>";
    WCHAR p[MAX_PATH];
    HANDLE h = CreateFileW(path_in(p, L"laa.exe.manifest"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0, f = 0;
    PF(BOOL, (WINAPI *get))(DWORD *) = GET(g_k32, "GetProcessUserModeExceptionPolicy");
    (void)arg;
    WriteFile(h, x, sizeof x - 1, &n, NULL);
    CloseHandle(h);
    INFO("write", "complete=%d", n == sizeof x - 1);
    INFO("policy", "GetProcessUserModeExceptionPolicy=%d flags=%lX", get ? get(&f) : -1, f);
}

/* ==== CryptMsgUpdate: other threads and nested calls while the output callback runs ==== */
static int g_act, g_dec, g_once_only;
static HCRYPTMSG g_m1, g_m2;
static HANDLE g_t;
static volatile LONG g_ir, g_ie, g_came;
static char g_when[40];
static DWORD WINAPI act(void *p)
{
    DWORD t = 0, n = sizeof t;
    BOOL b = FALSE;
    (void)p;
    SetLastError(SEED);
    switch (g_act >> 1) {
    case 0: b = CryptMsgGetParam(g_m1, CMSG_TYPE_PARAM, 0, &t, &n); break;
    case 1: b = CryptMsgGetParam(g_m2, CMSG_TYPE_PARAM, 0, &t, &n); break;
    case 2: b = CryptMsgUpdate(g_m1, g_data, 16, FALSE); break;
    case 3: b = CryptMsgUpdate(g_m1, NULL, 0, TRUE); break;
    case 4: b = feed(g_m2, g_dec); break;
    }
    g_ie = (LONG)GetLastError(); g_ir = b;
    InterlockedExchange(&g_came, 1);
    return 0;
}
static BOOL WINAPI quiet_output(const void *a, BYTE *p, DWORD n, BOOL f) { (void)a; (void)p; (void)n; (void)f; return TRUE; }
static BOOL WINAPI busy_output(const void *a, BYTE *p, DWORD n, BOOL f)
{
    (void)a; (void)p; (void)n; (void)f;
    InterlockedIncrement(&g_n);
    if (g_once_only++) return TRUE;
    if (g_act & 1) { act(NULL); strcpy(g_when, "nested"); }
    else { g_t = CreateThread(NULL, 0, act, NULL, 0, NULL); strcpy(g_when, WaitForSingleObject(g_t, 700) ? "blocked_until_the_callback_ended" : "ran_during_the_callback"); }
    return TRUE;
}
static void grp_msg(int arg)
{
    static const char *const an[] = { "CryptMsgGetParam.same_message", "CryptMsgGetParam.another_message", "CryptMsgUpdate.same_message", "CryptMsgUpdate_final.same_message", "CryptMsgUpdate.another_message" };
    int late;
    (void)arg;
    make_blob();
    for (g_dec = 0; g_dec < 2; g_dec++) for (g_act = 0; g_act < 10; g_act++) {
        if (!CASE("%s.%s.%s", g_dec ? "decode" : "encode", an[g_act >> 1], g_act & 1 ? "from_the_callback" : "from_another_thread")) continue;
        g_n = 0; g_once_only = 0; g_came = 0; g_t = NULL; strcpy(g_when, "no_callback");
        g_m1 = open_msg(g_dec, busy_output); g_m2 = open_msg(g_dec, quiet_output);
        CALL(feed(g_m1, g_dec));
        late = 0;
        if (g_t) late = WaitForSingleObject(g_t, 2000) != 0;
        ROW("callbacks=%ld the_other_call: %s%s ret=%ld err=%08lX", g_n, g_when, late ? " and still blocked" : "", g_ir, (DWORD)g_ie);
    }
}
#ifndef Q98_APIS_FILE
static const Group groups[] = {
    { "exc_env", grp_env, 0, 0, 5000 },
    { "manifest", grp_manifest, 0, 0, 5000 },
    { "msg", grp_msg, 0, 0, 25000 },
    { "cb", grp_cb, 0, 0, 80000 },
    { "cb_aware", grp_cb, 1, 2, 60000 },
};
int main(int argc, char **argv)
{
    (void)ROWST; (void)SKIPROW;
    if (argc == 7 && !strcmp(argv[1], "sub")) return sub_main(argv);
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440exc");
}
#endif
