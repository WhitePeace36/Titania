/* Exceptions that leave a callback of the program (wave 1440, question 98).
 *   rows   one child process per row recorded on Windows 11 26100 (tools/win_probe/sweep138_oracle.c, x64 and x86 are equal):
 *          the callback raises E0001234 or writes to address 0x10, with and without a handler around the API call. The rows
 *          say whether that handler is reached, the process ends (exit code), or the API swallows the exception; how often
 *          vectored handlers and the unhandled filter ran; and whether the same API works afterwards on another thread and
 *          on the same one. Not here: CryptMsgUpdate (crypt32's own tests).
 *   more   both phases and __finally order, longjmp, nested calls, exceptions during an unwind, stack overflow, fibers, and
 *          the state builtins keep across a callback.
 *   rows_thread   the same rows on a new thread with a small stack.
 * callback_exceptions_1440.exe [rows|rows_thread|more|NAME] */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <objbase.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <evntrace.h>
#include <evntprov.h>
#include <activscp.h>
#include <mshtml.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

#define SEED 0xDEADBEEFu
#define CODE 0xE0001234u
#define GET(dll, name) ((void *)GetProcAddress(LoadLibraryW(dll), name))

/* ==== __try/__except/__finally without the compiler's help: the same test for both arches ==== */
struct node {
    int (*filter)(struct node *, EXCEPTION_RECORD *);   /* 1: take it */
    void (*finally)(struct node *);
    char tag;
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct node *n);   /* 1: the handler ran */
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct node *n = *(struct node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) { if (n->finally && !(r->ExceptionFlags & 0x20)) n->finally(n); return ExceptionContinueSearch; }
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct frame { struct frame *prev; void *handler; struct node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) { if (f->n->finally) f->n->finally(f->n); return ExceptionContinueSearch; }
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct node *n)
{
    volatile int caught = 0;
    volatile struct frame f;
    f.prev = (struct frame *)__readfsdword(0); f.handler = seh_call_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
static int take(struct node *n, EXCEPTION_RECORD *r) { (void)r; InterlockedIncrement(&n->asked); return 1; }

/* ==== what the process of one case writes down ==== */
typedef struct { volatile DWORD code; volatile LONG n; } Seen;
typedef struct {
    volatile LONG stage, calls, went_on, handler, owner_handler, back, other_back, same_back, other_calls, same_calls, fails;
    volatile LONGLONG ret, other_ret, same_ret;
    volatile DWORD err;
    Seen veh, uef;
} Res;
static Res *R;
static int g_kind, g_try;
static volatile LONG g_raise, g_n;
static WCHAR g_dll[MAX_PATH];
static int *volatile g_bad = (int *)(ULONG_PTR)0x10;

static void see(Seen *s, DWORD c) { s->code = c; InterlockedIncrement(&s->n); }
static LONG CALLBACK on_veh(EXCEPTION_POINTERS *ep) { if (ep->ExceptionRecord->ExceptionCode >> 30 > 1) see(&R->veh, ep->ExceptionRecord->ExceptionCode); return EXCEPTION_CONTINUE_SEARCH; }
static LONG WINAPI on_unhandled(EXCEPTION_POINTERS *ep) { see(&R->uef, ep->ExceptionRecord->ExceptionCode); return EXCEPTION_CONTINUE_SEARCH; }

/* the body of every callback: the first one of the process raises */
static void count(void) { InterlockedIncrement(R->stage == 1 ? &R->calls : &g_n); }
static void *g_jb[5];
/* longjmp of Microsoft's static C runtime. x86: RtlUnwind only when fs:0 changed since setjmp, else nobody hears of the jump;
 * x64: RtlUnwindEx, as msvcrt's */
#ifdef __i386__
static DWORD g_ms_list;
static __attribute__((noinline, noreturn)) void ms_jump(void) { if (__readfsdword(0) != g_ms_list) RtlUnwind((void *)g_ms_list, NULL, NULL, 0); __builtin_longjmp(g_jb, 1); }
#else
static jmp_buf g_ms_jb;
static __attribute__((noinline, noreturn)) void ms_jump(void) { longjmp(g_ms_jb, 1); }
#endif
static HANDLE g_in_cb, g_go_cb;
static void (*g_boom_in)(void);
static __attribute__((noinline)) void boom(void)   /* g_raise 2: a jump nobody reports instead (jump_out), 3: the thread ends, 4: ms_jump (ms_out), 5: it stays in the callback, 6: a callback of g_boom_in inside this one */
{
    LONG how;
    count();
    if (!(how = InterlockedExchange(&g_raise, 0))) return;
    if (how == 2) __builtin_longjmp(g_jb, 1);
    if (how == 3) ExitThread(3);
    if (how == 4) ms_jump();
    if (how == 6) { g_boom_in(); return; }
    if (how == 5) { SetEvent(g_in_cb); WaitForSingleObject(g_go_cb, INFINITE); return; }
    if (g_kind) *g_bad = 1;
    else RaiseException(CODE, 0, 0, NULL);
    InterlockedIncrement(&R->went_on);
}

/* ==== the recorded APIs ==== */
static UINT g_bm;                   /* the message whose handler raises */
static LRESULT CALLBACK wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_bm) { boom(); return m == WM_CREATE ? 0 : 77; }
    return DefWindowProcW(h, m, w, l);
}
static HWND window_of(WNDPROC p, const WCHAR *cls, HWND parent)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = p; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, cls, parent ? WS_CHILD : WS_POPUP, 0, 0, 20, 20, parent, NULL, wc.hInstance, NULL);
}
static HWND window(HWND parent) { return window_of(wnd, L"q98", parent); }
static BOOL CALLBACK on_window(HWND h, LPARAM l) { (void)h; boom(); return ++*(int *)l < 2; }
static LONGLONG a_enum_windows(void) { int n = 0; window(NULL); window(NULL); return EnumWindows(on_window, (LPARAM)&n); }
static LONGLONG a_enum_thread(void) { int n = 0; window(NULL); window(NULL); return EnumThreadWindows(GetCurrentThreadId(), on_window, (LPARAM)&n); }
static LONGLONG a_enum_child(void) { int n = 0; HWND p = window(NULL); window(p); window(p); return EnumChildWindows(p, on_window, (LPARAM)&n); }
static LONGLONG a_send(void) { HWND h = window(NULL); g_bm = WM_APP; return SendMessageW(h, WM_APP, 0, 0); }
static HWND g_other;
static void pump(void *a) { MSG m; (void)a; while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m); }
static DWORD WINAPI owner(void *ev)
{
    struct node n = { take, NULL, 0, 0, 0 };
    g_other = window(NULL);
    SetEvent(ev);
    if (!g_try) pump(NULL);
    else if (seh_call(pump, NULL, &n)) { R->owner_handler = 1; pump(NULL); }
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
    return DispatchMessageW(&m);
}
static void CALLBACK on_timer(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; boom(); }
static LONGLONG a_timer(void)
{
    MSG m;
    UINT_PTR t = SetTimer(NULL, 0, 10, on_timer);
    LONGLONG r;
    DWORD e;
    GetMessageW(&m, NULL, WM_TIMER, WM_TIMER);
    SetLastError(SEED);
    r = DispatchMessageW(&m);
    e = GetLastError();
    KillTimer(NULL, t);
    SetLastError(e);
    return r;
}
static LONGLONG a_callproc(void) { HWND h = window(NULL); g_bm = WM_APP; return CallWindowProcW(wnd, h, WM_APP, 0, 0); }
static LONGLONG a_create(void) { g_bm = WM_CREATE; return window(NULL) != NULL; }
static LONGLONG a_nccreate(void) { g_bm = WM_NCCREATE; return window(NULL) != NULL; }
static HWND to_paint(void) { HWND h = window(NULL); ShowWindow(h, SW_SHOWNA); InvalidateRect(h, NULL, TRUE); g_bm = WM_PAINT; return h; }
static LONGLONG a_paint(void) { MSG m; to_paint(); return GetMessageW(&m, NULL, WM_PAINT, WM_PAINT) > 0 && DispatchMessageW(&m); }
static LONGLONG a_update(void) { return UpdateWindow(to_paint()); }
static LONGLONG a_destroy(void) { HWND h = window(NULL); g_bm = WM_DESTROY; return DestroyWindow(h); }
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
    return DialogBoxIndirectParamW(GetModuleHandleW(NULL), (DLGTEMPLATE *)t, NULL, on_dialog, 0);
}
static LRESULT CALLBACK on_hook(int c, WPARAM w, LPARAM l) { boom(); return CallNextHookEx(NULL, c, w, l); }
static LONGLONG a_hook(void)
{
    MSG m;
    HHOOK k = SetWindowsHookExW(WH_GETMESSAGE, on_hook, NULL, GetCurrentThreadId());
    LONGLONG r;
    PostThreadMessageW(GetCurrentThreadId(), WM_APP, 0, 0);
    r = GetMessageW(&m, NULL, 0, 0);
    UnhookWindowsHookEx(k);
    return r;
}
static BOOL CALLBACK on_prop(HWND h, LPWSTR s, HANDLE d, ULONG_PTR l) { (void)h; (void)s; (void)d; boom(); return ++*(int *)l < 2; }
static LONGLONG a_props(void) { int n = 0; HWND h = window(NULL); SetPropW(h, L"q98a", h); SetPropW(h, L"q98b", h); return EnumPropsExW(h, on_prop, (LPARAM)&n); }
static BOOL CALLBACK on_monitor(HMONITOR m, HDC d, RECT *r, LPARAM l) { (void)m; (void)d; (void)r; boom(); return ++*(int *)l < 2; }
static LONGLONG a_monitors(void) { int n = 0; return EnumDisplayMonitors(NULL, NULL, on_monitor, (LPARAM)&n); }
static BOOL CALLBACK on_gray(HDC d, LPARAM l, int n) { (void)l; (void)n; boom(); return Rectangle(d, 0, 0, 5, 5); }
static LONGLONG a_gray(void) { HDC d = CreateCompatibleDC(NULL); SelectObject(d, CreateBitmap(32, 32, 1, 32, NULL)); return GrayStringW(d, NULL, on_gray, 1, 1, 0, 0, 20, 20); }
static int CALLBACK on_font(const LOGFONTW *f, const TEXTMETRICW *t, DWORD k, LPARAM l) { (void)f; (void)t; (void)k; boom(); return ++*(int *)l < 2; }
static LONGLONG a_fonts(void) { int n = 0; LOGFONTW f; memset(&f, 0, sizeof f); f.lfCharSet = DEFAULT_CHARSET; return EnumFontFamiliesExW(CreateCompatibleDC(NULL), &f, on_font, (LPARAM)&n, 0); }
static void CALLBACK on_dda(int x, int y, LPARAM l) { (void)x; (void)y; (void)l; boom(); }
static LONGLONG a_dda(void) { return LineDDA(0, 0, 3, 0, on_dda, 0); }
static BOOL CALLBACK on_locale(LPWSTR s, DWORD f, LPARAM l) { (void)s; (void)f; boom(); return ++*(int *)l < 2; }
static LONGLONG a_locales(void) { int n = 0; return EnumSystemLocalesEx(on_locale, 0, (LPARAM)&n, NULL); }
static BOOL CALLBACK on_type(HMODULE m, LPWSTR t, LONG_PTR l) { (void)m; (void)t; boom(); return ++*(int *)l < 2; }
/* (recorded with shell32, which has one type of resource here; user32 has more than one on both) */
static LONGLONG a_types(void) { int n = 0; HMODULE m = LoadLibraryW(L"user32.dll"); SetLastError(SEED); return EnumResourceTypesW(m, on_type, (LONG_PTR)&n); }
static BOOL CALLBACK on_name(HMODULE m, LPCWSTR t, LPWSTR s, LONG_PTR l) { (void)m; (void)t; (void)s; (void)l; boom(); return TRUE; }
static BOOL CALLBACK on_lang(HMODULE m, LPCWSTR t, LPCWSTR s, WORD l, LONG_PTR p) { (void)m; (void)t; (void)s; (void)l; (void)p; boom(); return TRUE; }
static LONGLONG a_langs(void) { return EnumResourceLanguagesW(LoadLibraryW(L"shell32.dll"), (LPCWSTR)MAKEINTRESOURCEW(16), (LPCWSTR)MAKEINTRESOURCEW(1), on_lang, 0); }
static LONGLONG a_names(void) { HMODULE m = LoadLibraryW(L"shell32.dll"); SetLastError(SEED); return EnumResourceNamesW(m, (LPCWSTR)MAKEINTRESOURCEW(16), on_name, 0); }
static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;                /* one object for all calls of the process */
static BOOL CALLBACK on_once(PINIT_ONCE o, void *p, void **c) { (void)o; (void)p; (void)c; boom(); return TRUE; }
static LONGLONG a_once(void) { return InitOnceExecuteOnce(&g_once, on_once, NULL, NULL); }
static LONGLONG a_rtl_once(void) { LONG (NTAPI *f)(INIT_ONCE *, void *, void *, void **) = GET(L"ntdll", "RtlRunOnceExecuteOnce"); return f(&g_once, (void *)on_once, NULL, NULL); }
static void NTAPI on_module(void *e, void *c, BOOLEAN *stop) { (void)e; boom(); if (++*(int *)c > 1) *stop = TRUE; }
static LONGLONG a_modules(void) { int n = 0; LONG (NTAPI *f)(ULONG, void *, void *) = GET(L"ntdll", "LdrEnumerateLoadedModules"); return f(0, (void *)on_module, &n); }
static void CALLBACK on_apc(ULONG_PTR p) { (void)p; boom(); }
static LONGLONG a_apc(void) { QueueUserAPC(on_apc, GetCurrentThread(), 0); return SleepEx(0, TRUE); }
static LONGLONG a_apc_wait(void) { HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL); QueueUserAPC(on_apc, GetCurrentThread(), 0); return WaitForSingleObjectEx(e, 100, TRUE); }
static void CALLBACK on_fiber(void *back) { boom(); SwitchToFiber(back); }
static LONGLONG a_fiber(void) { void *me = ConvertThreadToFiber(NULL), *f = CreateFiber(0, on_fiber, me); SwitchToFiber(f); return 1; }
static int __cdecl on_compare(const void *a, const void *b) { boom(); return *(const int *)a - *(const int *)b; }
static LONGLONG sort_in(const WCHAR *dll) { int v[4] = { 4, 2, 3, 1 }; void (__cdecl *f)(void *, size_t, size_t, void *) = GET(dll, "qsort"); f(v, 4, sizeof *v, (void *)on_compare); return v[0] * 1000 + v[1] * 100 + v[2] * 10 + v[3]; }
static LONGLONG find_in(const WCHAR *dll) { int v[4] = { 1, 2, 3, 4 }, k = 3, *p; int *(__cdecl *f)(const void *, const void *, size_t, size_t, void *) = GET(dll, "bsearch"); p = f(&k, v, 4, sizeof *v, (void *)on_compare); return p ? *p : 0; }
static LONGLONG a_sort1(void) { return sort_in(L"msvcrt.dll"); }
static LONGLONG a_sort2(void) { return sort_in(L"ucrtbase.dll"); }
static LONGLONG a_sort3(void) { return sort_in(L"ntdll.dll"); }
static LONGLONG a_find1(void) { return find_in(L"msvcrt.dll"); }
static LONGLONG a_find2(void) { return find_in(L"ucrtbase.dll"); }
static LONGLONG a_find3(void) { return find_in(L"ntdll.dll"); }
static BOOL WINAPI on_store(const void *s, DWORD f, CERT_SYSTEM_STORE_INFO *i, void *r, void *a) { (void)s; (void)f; (void)i; (void)r; boom(); return ++*(int *)a < 2; }
static LONGLONG a_stores(void) { int n = 0; return CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, &n, on_store); }
static BOOL WINAPI on_oid(PCCRYPT_OID_INFO i, void *a) { (void)i; boom(); return ++*(int *)a < 2; }
static LONGLONG a_oids(void) { int n = 0; return CryptEnumOIDInfo(0, 0, &n, on_oid); }
/* an own IStream */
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
    static BYTE data[16];
    IStream *s = NULL;
    ULARGE_INTEGER n;
    LARGE_INTEGER z;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_com = 1; z.QuadPart = 0; n.QuadPart = 16;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    IStream_Write(s, data, 16, NULL); IStream_Seek(s, z, 0, NULL);
    return IStream_CopyTo(s, &g_st, n, NULL, NULL);
}
static LONGLONG a_marshal(void) { IStream *s = NULL; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); g_com = 2; return CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&g_st, &s); }
static LONGLONG a_unmarshal(void) { IUnknown *u = NULL; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); g_com = 3; return CoGetInterfaceAndReleaseStream(&g_st, &IID_IUnknown, (void **)&u); }
/* DllMain and a TLS callback: a copy of this file, made a DLL. No C runtime in here. */
static void in_dll(WCHAR who)
{
    WCHAR e[8];
    if (GetEnvironmentVariableW(L"Q98", e, 8) != 2 || e[0] != who) return;
    SetEnvironmentVariableW(L"Q98N", L"1");
    if (e[1] == L'0') RaiseException(CODE, 0, 0, NULL);
    else if (e[1] == L'1') *g_bad = 1;
}
static BOOL WINAPI q98_dllmain(HINSTANCE h, DWORD why, void *p) { (void)h; (void)p; if (why == DLL_PROCESS_ATTACH) in_dll(L'M'); return TRUE; }
static void NTAPI q98_on_tls(void *h, DWORD why, void *p) { (void)h; (void)p; if (why == DLL_PROCESS_ATTACH) in_dll(L'T'); }
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK q98_tls_cb = q98_on_tls;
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

enum { REACHED,                  /* the program's handler; without one the unhandled filter and the exception as exit code */
       ENDS,                     /* the unhandled filter once, exit code C000041D, with and without a handler */
       SWALLOWED,                /* the API returns; no filter, no handler */
       NEVER_BACK,               /* REACHED, but the same object never works again: it stays "in progress" */
       OWN_STACK };              /* a fiber has no frame below it: the handler around SwitchToFiber is not reached */
enum { ANY = -1, SAME = 1 };     /* err: ANY not compared; SAME: the exception's code, ERROR_NOACCESS for the access violation */
/* ret/calls: of the call afterwards, on another thread and on the same one; ANY: not compared (depends on the machine) */
static const struct row { const char *name; LONGLONG (*fn)(void); int what, ret, calls, first_ret, first_err; } rows[] = {
    { "EnumWindows", a_enum_windows, REACHED, 0, 2, 0, 0 },
    { "EnumThreadWindows", a_enum_thread, REACHED, 0, 2, 0, 0 },
    { "EnumChildWindows", a_enum_child, REACHED, 0, 2, 0, 0 },
    { "SendMessageW.same_thread", a_send, REACHED, 77, 1, 0, 0 },
    { "SendMessageW.other_thread", a_send_other, ENDS, 0, 0, 0, 0 },
    { "DispatchMessageW.posted", a_dispatch, REACHED, 77, 1, 0, 0 },
    { "DispatchMessageW.TimerProc", a_timer, SWALLOWED, 0, 1, 0, 1400 },
    { "CallWindowProcW", a_callproc, REACHED, 77, 1, 0, 0 },
    { "CreateWindowExW.WM_CREATE", a_create, ENDS, 0, 0, 0, 0 },
    { "CreateWindowExW.WM_NCCREATE", a_nccreate, ENDS, 0, 0, 0, 0 },
    { "DestroyWindow.WM_DESTROY", a_destroy, ENDS, 0, 0, 0, 0 },
    { "DispatchMessageW.WM_PAINT", a_paint, ENDS, 0, 0, 0, 0 },         /* sweep143, cb2; the next one too */
    { "UpdateWindow.WM_PAINT", a_update, ENDS, 0, 0, 0, 0 },
    { "DialogBoxIndirectParamW.WM_INITDIALOG", a_dialog, REACHED, 5, 1, 0, 0 },
    { "GetMessageW.WH_GETMESSAGE", a_hook, ENDS, 0, 0, 0, 0 },
    { "EnumPropsExW", a_props, REACHED, 0, 2, 0, 0 },
    { "EnumDisplayMonitors", a_monitors, ENDS, 0, 0, 0, 0 },
    { "GrayStringW", a_gray, REACHED, 1, 1, 0, 0 },       /* on Windows the call on another thread blocks: not required here */
    { "EnumFontFamiliesExW", a_fonts, REACHED, 0, 2, 0, 0 },
    { "LineDDA", a_dda, REACHED, 1, 3, 0, 0 },
    { "EnumSystemLocalesEx", a_locales, REACHED, 1, 2, 0, 0 },
    { "EnumResourceTypesW", a_types, SWALLOWED, 0, 2, 0, SAME },
    { "EnumResourceNamesW", a_names, SWALLOWED, 1, ANY, 0, SAME },
    { "EnumResourceLanguagesW", a_langs, REACHED, 1, 1, 0, 0 },        /* sweep143, cb2 */
    { "InitOnceExecuteOnce", a_once, NEVER_BACK, 0, 0, 0, 0 },
    { "RtlRunOnceExecuteOnce", a_rtl_once, NEVER_BACK, 0, 0, 0, 0 },
    { "LdrEnumerateLoadedModules", a_modules, REACHED, 0, 2, 0, 0 },
    { "SleepEx.apc", a_apc, REACHED, 192, 1, 0, 0 },
    { "WaitForSingleObjectEx.apc", a_apc_wait, REACHED, 192, 1, 0, 0 },
    { "SwitchToFiber", a_fiber, OWN_STACK, 0, 0, 0, 0 },
    { "qsort.msvcrt", a_sort1, REACHED, 1234, 6, 0, 0 },
    { "qsort.ucrtbase", a_sort2, REACHED, 1234, 6, 0, 0 },
    { "qsort.ntdll", a_sort3, REACHED, 1234, 6, 0, 0 },
    { "bsearch.msvcrt", a_find1, REACHED, 3, 2, 0, 0 },
    { "bsearch.ucrtbase", a_find2, REACHED, 3, 2, 0, 0 },
    { "bsearch.ntdll", a_find3, REACHED, 3, 2, 0, 0 },
    { "CertEnumSystemStore", a_stores, REACHED, 0, 2, 0, 0 },
    { "CryptEnumOIDInfo", a_oids, REACHED, 0, 2, 0, 0 },
    { "IStream_CopyTo.Write", a_copyto, REACHED, 0, 1, 0, 0 },
    { "CoMarshalInterThreadInterfaceInStream.QueryInterface", a_marshal, REACHED, 0, ANY, 0, 0 },
    { "CoGetInterfaceAndReleaseStream.Read", a_unmarshal, REACHED, (int)0x8003001E, 1, 0, 0 },
    { "LoadLibraryW.DllMain", a_dllmain, SWALLOWED, 1, 1, 0, 1114 },
    { "LoadLibraryW.tls_callback", a_tls, SWALLOWED, 1, 1, 1, (int)SEED },
};
enum { NROWS = sizeof rows / sizeof *rows, BATCH = 8 };

static LONGLONG (*g_fn)(void);
static DWORD WINAPI on_other(void *p) { (void)p; R->other_ret = g_fn(); InterlockedExchange(&R->other_back, 1); return 0; }
static void first_call(void *p) { (void)p; SetLastError(SEED); R->ret = g_fn(); R->err = GetLastError(); R->back = 1; }
static void run_row(int i, int kind, int with_try)
{
    struct node n = { take, NULL, 0, 0, 0 };
    HANDLE t;
    g_kind = kind; g_try = with_try;
    g_fn = rows[i].fn;
    SetUnhandledExceptionFilter(on_unhandled);
    g_raise = 1;
    R->stage = 1;
    if (g_try) R->handler = seh_call(first_call, NULL, &n);
    else first_call(NULL);
    g_raise = 0;
    R->stage = 2;
    t = CreateThread(NULL, 0, on_other, NULL, 0, NULL);
    WaitForSingleObject(t, rows[i].what == NEVER_BACK ? 200 : 3000);
    R->other_calls = InterlockedExchange(&g_n, 0);
    R->stage = 3;
    if (rows[i].what != NEVER_BACK) {
        R->same_ret = g_fn(); R->same_back = 1;
        R->same_calls = InterlockedExchange(&g_n, 0);
        R->stage = 4;
    }
}

/* the same row on a new thread with a small stack: nothing of it is there yet when the exception comes */
static DWORD WINAPI row_on_thread(void *c) { int i = (int)(LONG_PTR)c; run_row(i / 8, i & 1, !(i & 2)); return 0; }

/* ==== more: what the rows do not say ==== */
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); R->fails++; } } while (0)
static int hooked(void *f) { CHECK(f || !test_hooks_on(), "Titania's test hook is missing"); return f != NULL; }   /* no hook: Windows */
static char g_log[64];
static void note(char c) { size_t n = strlen(g_log); if (n + 1 < sizeof g_log) g_log[n] = c; }
static void note_node(struct node *n) { note(n->tag); }
static int take_noted(struct node *n, EXCEPTION_RECORD *r) { note('f'); return take(n, r); }
static void do_raise(void *p) { RaiseException(p ? (DWORD)(ULONG_PTR)p : CODE, 0, 0, NULL); }
static jmp_buf g_out;
static int g_how;                   /* 0 raise, 1 longjmp */
static void leave(void *p) { (void)p; if (g_how) longjmp(g_out, 1); do_raise(NULL); }
static LRESULT CALLBACK nest_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct node n = { NULL, note_node, 'w', 0, 0 };
    if (m == WM_APP) { seh_call(leave, NULL, &n); return 1; }
    return DefWindowProcW(h, m, w, l);
}
static void send_app(void *h) { SendMessageW((HWND)h, WM_APP, 0, 0); }
static int g_inner, g_seen;
static int ours(HWND h) { WCHAR c[8]; return GetClassNameW(h, c, 8) && (!wcscmp(c, L"nest") || !wcscmp(c, L"q98")); }   /* not the input method's window */
static BOOL CALLBACK nest_enum(HWND h, LPARAM l)
{
    struct node n = { NULL, note_node, 'e', 0, 0 }, in = { take, NULL, 0, 0, 0 };
    (void)l;
    if (!ours(h)) return TRUE;
    g_seen++;
    if (g_inner) CHECK(seh_call(send_app, h, &in) == 1 && in.code == CODE, "code %#lx", in.code);
    else seh_call(send_app, h, &n);
    return TRUE;
}
static void enum_thread(void *cb) { EnumThreadWindows(GetCurrentThreadId(), (WNDENUMPROC)cb, 0); }
/* a window procedure inside an enumeration's callback: the filter first, then the __finally blocks from the inside out */
static void x_nested(void)
{
    struct node n = { take_noted, NULL, 0, 0, 0 };
    window_of(nest_wnd, L"nest", NULL); window_of(nest_wnd, L"nest", NULL);
    CHECK(seh_call(enum_thread, nest_enum, &n) == 1 && n.code == CODE && n.asked == 1 && !strcmp(g_log, "fwe"), "'%s' asked %ld", g_log, n.asked);
    CHECK(g_seen == 1, "%d", g_seen);
    /* a handler in the outer callback: the enumeration goes on */
    g_inner = 1; g_seen = 0; g_log[0] = 0;
    memset(g_log, 0, sizeof g_log);
    enum_thread(nest_enum);
    CHECK(g_seen == 2 && !strcmp(g_log, "ww"), "seen %d '%s'", g_seen, g_log);
}
static void x_longjmp(void)
{
    volatile int back = 0;
    window_of(nest_wnd, L"nest", NULL); window_of(nest_wnd, L"nest", NULL);
    g_how = 1;
    if (!setjmp(g_out)) enum_thread(nest_enum); else back = 1;
    CHECK(back && g_seen == 1 && !strcmp(g_log, "we"), "back %d seen %d '%s'", back, g_seen, g_log);
    g_seen = 0; g_inner = 0;
    if (!setjmp(g_out)) enum_thread(nest_enum); else back = 2;
    CHECK(back == 2 && g_seen == 1, "back %d seen %d", back, g_seen);
}
static void NTAPI jump_module(void *e, void *c, BOOLEAN *stop) { (void)e; (void)c; (void)stop; longjmp(g_out, 1); }
/* a longjmp gives the loader's lock back, too */
static void x_longjmp_lock(void)
{
    LONG (NTAPI *f)(ULONG, void *, void *) = GET(L"ntdll", "LdrEnumerateLoadedModules");
    volatile int back = 0;
    HANDLE t;
    if (!setjmp(g_out)) f(0, (void *)jump_module, NULL); else back = 1;
    g_fn = a_modules;
    t = CreateThread(NULL, 0, on_other, NULL, 0, NULL);
    CHECK(back && !WaitForSingleObject(t, 3000) && R->other_back, "back %d", back);
}
/* exceptions during the unwind: one that stays inside the __finally, one that leaves it and replaces the first */
static volatile LONG g_fin;
static BOOL CALLBACK quiet_enum(HWND h, LPARAM l) { (void)h; (void)l; return TRUE; }
static void raising_finally(struct node *n)
{
    struct node in = { take, NULL, 0, 0, 0 };
    note(n->tag);
    CHECK(seh_call(do_raise, (void *)(ULONG_PTR)0xE0000002u, &in) == 1 && in.code == 0xE0000002u, "code %#lx", in.code);
    CHECK(seh_call(enum_thread, quiet_enum, &in) == 0, "a call in __finally");
    if (InterlockedExchange(&g_fin, 0)) RaiseException(0xE0000003u, 0, 0, NULL);   /* once: a collided unwind may ask this frame again (x64) */
}
static BOOL CALLBACK finally_enum(HWND h, LPARAM l) { struct node n = { NULL, raising_finally, 'x', 0, 0 }; (void)h; (void)l; seh_call(do_raise, NULL, &n); return TRUE; }
static void x_unwind_raise(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    window(NULL);
    CHECK(seh_call(enum_thread, finally_enum, &n) == 1 && n.code == CODE && !strcmp(g_log, "x"), "code %#lx '%s'", n.code, g_log);
    g_fin = 1;
    CHECK(seh_call(enum_thread, finally_enum, &n) == 1 && n.code == 0xE0000003u, "code %#lx", n.code);
    CHECK(seh_call(enum_thread, quiet_enum, &n) == 0, "afterwards");
}
static __attribute__((noinline)) int deep(volatile char *p) { volatile char b[2000]; b[0] = *p; if (!b[0]) return 0; return deep(b) + b[0]; }
static BOOL CALLBACK deep_enum(HWND h, LPARAM l) { char c = 1; (void)h; (void)l; return deep(&c); }
static DWORD WINAPI overflow_thread(void *p)
{
    struct node n = { take, NULL, 0, 0, 0 };
    (void)p;
    window(NULL);
    CHECK(seh_call(enum_thread, deep_enum, &n) == 1 && n.code == STATUS_STACK_OVERFLOW, "code %#lx", n.code);
    CHECK(seh_call(enum_thread, quiet_enum, &n) == 0, "afterwards");
    return 0;
}
static void x_stack_overflow(void) { HANDLE t = CreateThread(NULL, 0, overflow_thread, NULL, 0, NULL); CHECK(!WaitForSingleObject(t, 4000), "hangs"); }
static void CALLBACK guarded_fiber(void *back)
{
    struct node n = { take, NULL, 0, 0, 0 };
    CHECK(seh_call(enum_thread, finally_enum, &n) == 1 && n.code == CODE, "code %#lx", n.code);
    SwitchToFiber(back);
}
static void switch_to(void *f) { SwitchToFiber(f); }
static void x_fiber(void)
{
    void *me = ConvertThreadToFiber(NULL);
    struct node n = { take, NULL, 0, 0, 0 };
    window(NULL);
    CHECK(seh_call(switch_to, CreateFiber(0, guarded_fiber, me), &n) == 0 && !n.asked, "the switch's handler");
    CHECK(seh_call(enum_thread, finally_enum, &n) == 1 && n.code == CODE, "code %#lx", n.code);
}
static LONG CALLBACK veh_continue(EXCEPTION_POINTERS *ep) { return ep->ExceptionRecord->ExceptionCode == CODE ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH; }
static BOOL CALLBACK raise_enum(HWND h, LPARAM l) { (void)l; if (ours(h)) { do_raise(NULL); g_seen++; } return TRUE; }
static void x_continue(void)
{
    void *v = AddVectoredExceptionHandler(1, veh_continue);
    window(NULL); window(NULL);
    CHECK(EnumThreadWindows(GetCurrentThreadId(), raise_enum, 0) && g_seen == 2, "%d", g_seen);
    RemoveVectoredExceptionHandler(v);
}
static void dispatch(void *m) { DispatchMessageW((MSG *)m); }
/* WM_PAINT left by a longjmp (an exception out of it ends the program: rows): not painted, the window asks again, and it is painted on
 * every later round (bug WS-14: it counted as "being painted" for good: 1 WM_PAINT in 20 rounds, the window froze) */
static int g_paints;
static LRESULT CALLBACK again_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT && !g_paints++) leave(NULL);
    return DefWindowProcW(h, m, w, l);
}
static void x_paint(void)
{
    HWND h = window_of(again_wnd, L"again", NULL);
    volatile int i;
    MSG m;
    ShowWindow(h, SW_SHOWNA);
    for (g_how = 1, i = 0; i < 3; i++) {
        InvalidateRect(h, NULL, TRUE);
        g_paints = 0;
        CHECK(PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE), "no WM_PAINT %d", i);
        if (!setjmp(g_out)) { DispatchMessageW(&m); CHECK(0, "no jump %d", i); }
        CHECK(PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_NOREMOVE), "not asked again %d", i);
    }
}
static void x_paint_again(void)
{
    HWND h = window_of(again_wnd, L"again", NULL);
    volatile int left = 0, i;
    MSG m;
    ShowWindow(h, SW_SHOWNA);
    for (g_how = 1, i = g_paints = 0; i < 20; i++) {
        InvalidateRect(h, NULL, FALSE);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) if (setjmp(g_out)) left++; else DispatchMessageW(&m);
    }
    CHECK(left == 1 && g_paints == 21, "left %d times, %d WM_PAINT", left, g_paints);
    CHECK(!GetUpdateRect(h, NULL, FALSE), "still to be painted");
}
/* the thread's DPI context is the caller's after an exception */
static void x_dpi(void)
{
    DPI_AWARENESS_CONTEXT before = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2), outer;
    HWND h = window(NULL);
    struct node n = { take, NULL, 0, 0, 0 };
    MSG m = { 0 };
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    outer = GetThreadDpiAwarenessContext();
    g_bm = WM_APP; g_raise = 1; m.hwnd = h; m.message = WM_APP;
    CHECK(seh_call(send_app, h, &n) == 1 && AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), outer), "SendMessage: %p, not %p", GetThreadDpiAwarenessContext(), outer);
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    g_raise = 1;
    CHECK(seh_call(dispatch, &m, &n) == 1 && AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), outer), "DispatchMessage: %p, not %p", GetThreadDpiAwarenessContext(), outer);
    SetThreadDpiAwarenessContext(before);
}
/* ---- handles whose close waits for the calls in progress ---- */
static DWORD WINAPI on_thread(void *f) { R->other_ret = ((LONGLONG (*)(void))f)(); InterlockedExchange(&R->other_back, 1); return 0; }
static int soon_ms(LONGLONG (*f)(void), DWORD ms) { R->other_back = 0; return !WaitForSingleObject(CreateThread(NULL, 0, on_thread, (void *)f, 0, NULL), ms) && R->other_back; }
static int soon(LONGLONG (*f)(void)) { return soon_ms(f, 2000); }
static int back_soon(void) { int i; for (i = 0; i < 1000 && !R->other_back; i++) Sleep(5); return R->other_back; }   /* the thread that soon_ms did not wait for */
static LRESULT CALLBACK io_proc(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    (void)info; (void)a; (void)b;
    if (m == MMIOM_READ) { boom(); return 0; }
    return m == MMIOM_SEEK ? 0 : MMSYSERR_NOERROR;
}
static HMMIO g_io;
static void io_read(void *p) { mmioRead(g_io, p, 4); }
static LONGLONG io_close(void) { return mmioClose(g_io, 0); }
static void x_mmio(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    MMIOINFO i;
    char b[4];
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    CHECK(g_io, "mmioOpen: %u", i.wErrorRet);
    g_raise = 1;
    CHECK(seh_call(io_read, b, &n) == 1, "handler");
    CHECK(soon(io_close) && !R->other_ret, "mmioClose: back %ld, %ld", R->other_back, (long)R->other_ret);
}
static LRESULT CALLBACK acm_proc(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b) { (void)id; (void)h; (void)a; (void)b; if (m == 0x600A /* ACMDM_DRIVER_DETAILS */) { boom(); return MMSYSERR_NOERROR; } return 1; }
static HACMDRIVERID g_acm;
static void acm_ask(void *p) { acmDriverDetailsW(g_acm, p, 0); }
static LONGLONG acm_remove(void) { return acmDriverRemove(g_acm, 0); }
static void x_acm(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    static ACMDRIVERDETAILSW d;
    MMRESULT r;
    d.cbStruct = sizeof d;
    r = acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(!r, "acmDriverAdd: %u", r);
    if (r) return;
    g_raise = 1;
    if (seh_call(acm_ask, &d, &n)) CHECK(soon(acm_remove) && !R->other_ret, "acmDriverRemove: back %ld, %ld", R->other_back, (long)R->other_ret);
    else CHECK(0, "handler");
}
static HANDLE g_note;
static void WINAPI on_ip(void *ctx, void *row, int type) { (void)ctx; (void)row; if (type == 3) boom(); }
static void ip_notify(void *p) { DWORD (WINAPI *f)(USHORT, void *, void *, BOOLEAN, HANDLE *) = GET(L"iphlpapi", "NotifyIpInterfaceChange"); (void)p; f(AF_UNSPEC, (void *)on_ip, NULL, TRUE, &g_note); }
static LONGLONG ip_cancel(void) { DWORD (WINAPI *f)(HANDLE) = GET(L"iphlpapi", "CancelMibChangeNotify2"); return f(g_note); }
static void x_iphlpapi(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    g_raise = 1;
    CHECK(seh_call(ip_notify, NULL, &n) == 1, "handler");
    if (g_note) CHECK(soon(ip_cancel) && !R->other_ret, "CancelMibChangeNotify2: back %ld, %ld", R->other_back, (long)R->other_ret);
}
static int jump_out(void (*f)(void));
/* ---- "in a callback" marks ---- */
typedef struct { IMallocSpyVtbl *v; } Spy;
static HRESULT STDMETHODCALLTYPE spy_qi(IMallocSpy *t, const IID *i, void **o) { (void)i; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE spy_ref(IMallocSpy *t) { (void)t; return 2; }
static int g_release_raises;
static ULONG STDMETHODCALLTYPE spy_release(IMallocSpy *t) { (void)t; if (g_release_raises) { g_release_raises = 0; do_raise(NULL); } return 1; }
static int g_revoke;
static HRESULT g_revoked;
static SIZE_T STDMETHODCALLTYPE spy_pre_alloc(IMallocSpy *t, SIZE_T n) { (void)t; boom(); if (g_revoke) g_revoked = CoRevokeMallocSpy(); return n; }
static void *STDMETHODCALLTYPE spy_post_alloc(IMallocSpy *t, void *p) { (void)t; return p; }
static void *STDMETHODCALLTYPE spy_pre_free(IMallocSpy *t, void *p, BOOL f) { (void)t; (void)f; return p; }
static void STDMETHODCALLTYPE spy_post_free(IMallocSpy *t, BOOL f) { (void)t; (void)f; }
static void alloc_one(void *p) { *(void **)p = CoTaskMemAlloc(16); }
static void free_one(void *p) { CoTaskMemFree(p); }
static void jump_alloc(void) { void *p; alloc_one(&p); }
static void x_malloc_spy(void)
{
    static IMallocSpyVtbl v;
    static Spy spy = { &v };
    struct node n = { take, NULL, 0, 0, 0 };
    void *p = NULL;
    HRESULT hr;
    v.QueryInterface = (void *)spy_qi; v.AddRef = spy_ref; v.Release = spy_release; v.PreAlloc = spy_pre_alloc; v.PostAlloc = spy_post_alloc;
    v.PreFree = spy_pre_free; v.PostFree = spy_post_free;
    CoInitialize(NULL);
    CHECK(!(hr = CoRegisterMallocSpy((IMallocSpy *)&spy)), "%#lx", hr);
    g_raise = 1;
    CHECK(seh_call(alloc_one, &p, &n) == 1 && !p, "handler");
    g_n = 0;
    alloc_one(&p);
    CHECK(p && g_n == 1, "the spy is not asked again: %p %ld", p, g_n);
    CoTaskMemFree(p);
    g_raise = 2;
    CHECK(jump_out(jump_alloc), "no jump");
    g_n = 0;
    alloc_one(&p);
    CHECK(p && g_n == 1, "after a jump the spy is not asked: %p %ld", p, g_n);
    CoTaskMemFree(p);
    CHECK(!(hr = CoRevokeMallocSpy()), "CoRevokeMallocSpy: %#lx", hr);
    /* a spy revoked while its block lives is released with the block: that exception must not end the use count twice */
    CoRegisterMallocSpy((IMallocSpy *)&spy);
    alloc_one(&p);
    CHECK((hr = CoRevokeMallocSpy()) == E_ACCESSDENIED, "a spied block is left: %#lx", hr);
    g_release_raises = 1;
    CHECK(seh_call(free_one, p, &n) == 1 && !g_release_raises, "Release: handler");
    CHECK(!(hr = CoRegisterMallocSpy((IMallocSpy *)&spy)), "a new spy: %#lx", hr);
    g_revoke = 1;
    alloc_one(&p);
    g_revoke = 0;
    CHECK(g_revoked == E_ACCESSDENIED, "the new spy is in use, revoked: %#lx", g_revoked);
    CoTaskMemFree(p);
    CHECK((hr = CoRevokeMallocSpy()) == CO_E_OBJNOTREG, "released with the block: %#lx", hr);
}
static int g_mask_off;
static LRESULT CALLBACK parent_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if ((m == WM_NOTIFY && ((NMHDR *)l)->code == 0x702 /* EN_SELCHANGE */) || (m == WM_COMMAND && HIWORD(w) == EN_CHANGE) || m == WM_PRINTCLIENT) {
        if (g_mask_off) { g_mask_off = 0; SendMessageW((HWND)l, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 4 /* ENM_SCROLL */); }
        boom(); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
struct msg { HWND h; UINT m; WPARAM w; LPARAM l; };
static void send_msg(void *p) { struct msg *m = p; SendMessageW(m->h, m->m, m->w, m->l); }
static struct msg g_jump_msg;
static void jump_send(void) { send_msg(&g_jump_msg); }
static void x_richedit(void)
{
    HWND p = window_of(parent_wnd, L"parent", NULL), h;
    struct node n = { take, NULL, 0, 0, 0 };
    struct msg sel = { 0, EM_SETSEL, 1, 2 }, text = { 0, EM_REPLACESEL, 0, (LPARAM)L"x" };
    LoadLibraryW(L"riched20.dll");
    h = CreateWindowExW(0, L"RichEdit20W", L"abcdef", WS_CHILD | WS_VISIBLE, 0, 0, 100, 40, p, NULL, NULL, NULL);
    CHECK(h, "RichEdit20W: %lu", GetLastError());
    sel.h = text.h = h;
    SendMessageW(h, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 0x80001 /* ENM_SELCHANGE | ENM_CHANGE */);
    g_raise = 1;
    CHECK(seh_call(send_msg, &sel, &n) == 1, "EN_SELCHANGE: handler");
    g_n = 0; sel.w = 3; sel.l = 4;
    send_msg(&sel);
    CHECK(g_n == 1, "EN_SELCHANGE not sent again: %ld", g_n);
    g_jump_msg = sel; g_jump_msg.w = 1;
    g_raise = 2;
    CHECK(jump_out(jump_send), "no jump");
    g_n = 0;
    send_msg(&sel);
    CHECK(g_n == 1, "EN_SELCHANGE not sent after a jump: %ld", g_n);
    /* recorded on Windows 11: an exception out of EN_CHANGE leaves it masked, the next change is not told */
    LoadLibraryW(L"msftedit.dll");
    text.h = h = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | WS_VISIBLE, 0, 0, 60, 20, p, NULL, NULL, NULL);
    SendMessageW(h, WM_USER + 69, 0, 5 /* ENM_CHANGE | ENM_SCROLL */);
    g_raise = 1;
    CHECK(h && seh_call(send_msg, &text, &n) == 1, "EN_CHANGE: handler");
    CHECK(SendMessageW(h, WM_USER + 59 /* EM_GETEVENTMASK */, 0, 0) == 4, "the mask after the exception: %#lx", (long)SendMessageW(h, WM_USER + 59, 0, 0));
    g_n = 0;
    send_msg(&text);
    CHECK(g_n == 0, "EN_CHANGE sent again: %ld", g_n);
    SendMessageW(h, WM_USER + 69, 0, 5);
    g_mask_off = 1; g_raise = 1;
    CHECK(seh_call(send_msg, &text, &n) == 1 && !g_mask_off, "EN_CHANGE: handler");
    CHECK(SendMessageW(h, WM_USER + 59 /* EM_GETEVENTMASK */, 0, 0) == 4, "the mask the parent set: %#lx", (long)SendMessageW(h, WM_USER + 59, 0, 0));
}
static HWND g_child;
static void theme_back(void *dc) { HRESULT (WINAPI *f)(HWND, HDC, const RECT *) = GET(L"uxtheme", "DrawThemeParentBackground"); f(g_child, (HDC)dc, NULL); }
static HDC g_theme_dc;
static void jump_theme(void) { theme_back(g_theme_dc); }
static void x_theme(void)
{
    int i;
    HWND p = window_of(parent_wnd, L"parent", NULL);
    HDC dc = CreateCompatibleDC(NULL);
    struct node n = { take, NULL, 0, 0, 0 };
    g_child = window(p);
    g_raise = 1;
    CHECK(seh_call(theme_back, dc, &n) == 1, "handler");
    g_n = 0;
    theme_back(dc);
    CHECK(g_n == 1, "WM_PRINTCLIENT not sent again: %ld", g_n);
    g_theme_dc = dc;
    for (i = 0; i < 12; i++) { g_raise = 2; g_n = 0; CHECK(jump_out(jump_theme) && g_n == 1, "jump %d: %ld", i, g_n); }
    g_n = 0;
    theme_back(dc);
    CHECK(g_n == 1, "WM_PRINTCLIENT not sent after a jump: %ld", g_n);
}
/* a WinEvent hook that jumps out every time is called every time */
static void CALLBACK on_event(HWINEVENTHOOK k, DWORD e, HWND h, LONG o, LONG c, DWORD t, DWORD ms) { (void)k; (void)e; (void)h; (void)o; (void)c; (void)t; (void)ms; boom(); }
static void jump_event(void) { NotifyWinEvent(EVENT_OBJECT_FOCUS, GetDesktopWindow(), OBJID_CLIENT, 0); }
static void x_jump_event(void)
{
    HWINEVENTHOOK k = SetWinEventHook(EVENT_OBJECT_FOCUS, EVENT_OBJECT_FOCUS, GetModuleHandleW(NULL), on_event, GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_INCONTEXT);
    int i;
    CHECK(k, "SetWinEventHook: %lu", GetLastError());
    for (i = 0; i < 100; i++) { g_raise = 2; g_n = 0; CHECK(jump_out(jump_event) && g_n == 1, "event %d: %ld calls", i, g_n); }
    UnhookWinEvent(k);
}
/* ---- WinHTTP: data already there is reported on the calling thread; the request's worker must be free again ---- */
static DWORD WINAPI http_server(void *p)
{
    static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
    char b[2000];
    SOCKET s = accept((SOCKET)p, NULL, NULL);
    recv(s, b, sizeof b, 0);
    send(s, reply, sizeof reply - 1, 0);
    recv(s, b, sizeof b, 0);
    return 0;
}
static HANDLE g_step, g_closed;
static DWORD g_main;
static void CALLBACK on_http(HINTERNET h, DWORD_PTR ctx, DWORD st, void *info, DWORD n)
{
    (void)h; (void)ctx; (void)info; (void)n;
    if (st == WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE && GetCurrentThreadId() == g_main) boom();
    if (st & (WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS)) SetEvent(g_step);
    if (st == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) SetEvent(g_closed);
}
static void http_query(void *r) { WinHttpQueryDataAvailable(r, NULL); }
static HINTERNET g_req;
static char g_data[16];
static LONGLONG http_read(void) { return WinHttpReadData(g_req, g_data, 10, NULL); }
static void http_query_req(void) { http_query(g_req); }
static void winhttp_leave(int how)
{
    struct node n = { take, NULL, 0, 0, 0 };
    struct sockaddr_in a;
    int len = sizeof a;
    WSADATA wd;
    SOCKET l;
    HINTERNET s, c, r;
    WSAStartup(0x202, &wd);
    l = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &len);
    CreateThread(NULL, 0, http_server, (void *)l, 0, NULL);
    g_step = CreateEventW(NULL, FALSE, FALSE, NULL); g_closed = CreateEventW(NULL, TRUE, FALSE, NULL); g_main = GetCurrentThreadId();
    s = WinHttpOpen(L"q98", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    WinHttpSetStatusCallback(s, on_http, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0);
    c = WinHttpConnect(s, L"127.0.0.1", ntohs(a.sin_port), 0);
    r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
    WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 1);
    CHECK(!WaitForSingleObject(g_step, 3000), "send");
    WinHttpReceiveResponse(r, NULL);
    CHECK(!WaitForSingleObject(g_step, 3000), "receive");
    Sleep(100);
    g_req = r;
    g_raise = how;
    if (how == 2) CHECK(jump_out(http_query_req), "no jump");
    else CHECK(seh_call(http_query, r, &n) == 1, "handler");
    ResetEvent(g_step);
    CHECK((how == 2 ? http_read() || GetLastError() == ERROR_IO_PENDING : soon(http_read)) && !WaitForSingleObject(g_step, 3000) && !memcmp(g_data, "0123456789", 10), "WinHttpReadData: '%.10s'", g_data);
    CHECK(WinHttpCloseHandle(r) && !WaitForSingleObject(g_closed, 3000), "the request does not close: %lu", GetLastError());
}
/* recorded on Windows 11 (run16 p5_sweep169, q1440.jump.*, x64 = x86): WinHttpCloseHandle after an exception or a jump out of a
 * status callback of a synchronous request, and in one */
static DWORD g_http_at;
static int g_http_how;
static LONG g_http_closing, g_http_in;
static void CALLBACK on_sync_http(HINTERNET h, DWORD_PTR ctx, DWORD st, void *info, DWORD n)
{
    (void)h; (void)ctx; (void)info; (void)n;
    if (st == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) g_http_closing++;
    if (st != g_http_at) return;
    g_http_at = 0;
    if (g_http_how == 3) { g_http_in = WinHttpCloseHandle(g_req); return; }
    g_raise = g_http_how; boom();
}
static BOOL g_http_ok;
static int ms_out(void (*f)(void));
static void http_go(void) { g_http_ok = WinHttpSendRequest(g_req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(g_req, NULL); }
static void http_go_seh(void *p) { (void)p; http_go(); }
static LONGLONG http_close(void) { return WinHttpCloseHandle(g_req); }
static void x_winhttp_rows(void)
{
    static const DWORD at[] = { WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER, WINHTTP_CALLBACK_STATUS_SENDING_REQUEST, WINHTTP_CALLBACK_STATUS_REQUEST_SENT, WINHTTP_CALLBACK_STATUS_RECEIVING_RESPONSE, WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED };
    static const int hows[] = { 1, 4, 3 };
    WSADATA wd;
    int i, k, other;
    WSAStartup(0x202, &wd);
    for (k = 0; k < 3; k++) for (i = 0; i < 5; i++) for (other = 0; other < (k == 2 ? 1 : 2); other++) {
        struct node n = { take, NULL, 0, 0, 0 };
        struct sockaddr_in a;
        int len = sizeof a, left = 0;
        SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
        HINTERNET s, c;
        BOOL b;
        DWORD e;
        memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &len);
        CreateThread(NULL, 0, http_server, (void *)l, 0, NULL);
        s = WinHttpOpen(L"q98", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        c = WinHttpConnect(s, L"127.0.0.1", ntohs(a.sin_port), 0);
        g_req = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
        WinHttpSetStatusCallback(g_req, on_sync_http, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        g_http_how = hows[k]; g_http_closing = 0; g_http_in = -1; g_http_at = at[i];
        SetLastError(SEED);
        if (k == 0) left = seh_call(http_go_seh, NULL, &n); else if (k == 1) left = ms_out(http_go); else http_go();
        e = GetLastError();
        if (k == 2) {   /* (at CONNECTING Windows loses HANDLE_CLOSING: not copied) */
            CHECK(g_http_in == 1 && (i == 4 ? g_http_ok : !g_http_ok && e == ERROR_WINHTTP_OPERATION_CANCELLED), "WinHttpCloseHandle_inside.at %#lx: %ld, %d/%lu", at[i], g_http_in, g_http_ok, e);
            CHECK(i == 0 || g_http_closing == 1, "WinHttpCloseHandle_inside.at %#lx: HANDLE_CLOSING %ld", at[i], g_http_closing);
        } else {
            SetLastError(SEED);
            b = other ? soon(http_close) && R->other_ret : (BOOL)http_close();
            e = GetLastError();
            CHECK(left && b && (other || !e) && !g_http_closing, "%s.at %#lx, thread %d: left %d, %d/%lu, HANDLE_CLOSING %ld", k ? "longjmp" : "exception", at[i], other, left, b, e, g_http_closing);
        }
        SetLastError(0);
        b = WinHttpCloseHandle(g_req);
        CHECK(!b && GetLastError() == ERROR_INVALID_HANDLE, "at %#lx again: %d/%lu", at[i], b, GetLastError());
        CHECK(WinHttpCloseHandle(c) && WinHttpCloseHandle(s), "connection, session: %lu", GetLastError());
        closesocket(l);
    }
}
static void x_winhttp(void) { winhttp_leave(1); }
static void x_winhttp_jump(void) { winhttp_leave(2); }
/* ---- the first exception of a new thread, at every offset inside a stack page: looking for the program's frame grows
 * the stack (bug: half of the depths found nothing, the exception became the API's own) ---- */
static INIT_ONCE g_onces[64], g_ends[96];
static void depth_locales(void *p) { int n = 0; (void)p; EnumSystemLocalesEx(on_locale, 0, (LPARAM)&n, NULL); }
static void depth_once(void *p) { InitOnceExecuteOnce(p, on_once, NULL, NULL); }
static DWORD WINAPI depth_thread(void *p)
{
    int i = (int)(LONG_PTR)p;
    struct node n = { take, NULL, 0, 0, 0 };
    volatile char *a = _alloca(16 + (i >> 1) * 64);
    a[0] = 1;
    g_raise = 1;
    CHECK(seh_call(i & 1 ? depth_once : depth_locales, &g_onces[i >> 1], &n) == 1 && n.code == CODE, "depth %d: %#lx", i, n.code);
    return a[0] - 1;
}
static void x_new_thread_depths(void)
{
    int i;
    for (i = 0; i < 128; i++) {
        HANDLE t = CreateThread(NULL, 0, depth_thread, (void *)(LONG_PTR)i, 0, NULL);
        CHECK(!WaitForSingleObject(t, 3000), "depth %d hangs", i);
        CloseHandle(t);
    }
}
/* ---- an exception without an API in between never searches the runtime's own frames (x64, Titania's test export) ---- */
static void four_finally(void *p)
{
    struct node n = { NULL, note_node, 'n', 0, 0 };
    int left = (int)(LONG_PTR)p;
    if (left) seh_call(four_finally, (void *)(LONG_PTR)(left - 1), &n); else do_raise(NULL);
}
static void write_bad(void *p) { (void)p; *g_bad = 1; }
static BOOL CALLBACK caught_inside(HWND h, LPARAM l) { struct node n = { take, NULL, 0, 0, 0 }; (void)h; *(int *)l += seh_call(four_finally, (void *)4, &n); return TRUE; }
static void x_no_walks(void)
{
#ifdef __x86_64__
    DWORD (WINAPI *test)(void *, void *, DWORD) = GET(L"kernel32", "TitaniaSehGuardTest"), before, after;
    struct node n = { take, NULL, 0, 0, 0 };
    int inside = 0;
    if (!hooked(test)) return;   /* Windows */
    window(NULL);
    before = test(NULL, NULL, 0x7E57000A);
    CHECK(seh_call(do_raise, NULL, &n) == 1 && seh_call(four_finally, (void *)4, &n) == 1 && !strcmp(g_log, "nnnn"), "'%s'", g_log);
    CHECK(seh_call(write_bad, NULL, &n) == 1, "access violation");
    EnumThreadWindows(GetCurrentThreadId(), caught_inside, (LPARAM)&inside);
    after = test(NULL, NULL, 0x7E57000A);
    CHECK(inside >= 1 && after == before, "%lu walks, %d inside", after - before, inside);
    CHECK(seh_call(enum_thread, finally_enum, &n) == 1 && test(NULL, NULL, 0x7E57000A) > after, "the counter counts nothing");
#endif
}
/* ---- a jump that nobody reports out of a callback: nothing of the dispatcher may lie on the stack it left ---- */
static HWND g_jump;
static LRESULT CALLBACK jump_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_bm) __builtin_longjmp(g_jb, 1);
    return DefWindowProcW(h, m, w, l);
}
static __attribute__((noinline)) int jump_out(void (*f)(void))
{
#ifdef __i386__
    DWORD list = __readfsdword(0);
#endif
    if (!__builtin_setjmp(g_jb)) { f(); return 0; }
#ifdef __i386__
    __writefsdword(0, *(volatile DWORD *)&list);
#endif
    return 1;
}
static __attribute__((noinline)) int ms_out(void (*f)(void))
{
#ifdef __i386__
    g_ms_list = __readfsdword(0);
    return jump_out(f);
#else
    if (!setjmp(g_ms_jb)) { f(); return 0; }
    return 1;
#endif
}
static __attribute__((noinline)) void old_stack_gone(void) { volatile char b[60000]; size_t i; for (i = 0; i < sizeof b; i++) b[i] = 0x41; }
static void jump_create(void) { g_bm = WM_CREATE; window_of(jump_wnd, L"jump", NULL); }
static LONG WINAPI unhandled_ends(EXCEPTION_POINTERS *ep)
{
    CHECK(ep->ExceptionRecord->ExceptionCode == CODE, "%#lx", ep->ExceptionRecord->ExceptionCode);
    R->stage = 4;
    fflush(stdout);
    ExitProcess(0);
}
static void x_jump_create(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    CHECK(jump_out(jump_create), "no jump");
    old_stack_gone();
    CHECK(seh_call(do_raise, NULL, &n) == 1 && n.code == CODE, "%#lx", n.code);
    CHECK(jump_out(jump_create), "no jump");
    old_stack_gone();
    SetUnhandledExceptionFilter(unhandled_ends);
    do_raise(NULL);
    CHECK(0, "went on");
}
static void jump_peek(void) { MSG m; for (;;) { PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); MsgWaitForMultipleObjects(0, NULL, FALSE, 2000, QS_ALLINPUT); } }
static LONGLONG send_jump(void) { return SendMessageW(g_jump, WM_APP, 0, 0); }
static void x_jump_sent(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    HANDLE t;
    g_jump = window_of(jump_wnd, L"jump", NULL);
    g_bm = WM_APP;
    t = CreateThread(NULL, 0, on_thread, (void *)send_jump, 0, NULL);
    CHECK(jump_out(jump_peek), "no jump");
    old_stack_gone();
    CHECK(InSendMessageEx(NULL) == ISMEX_SEND && ReplyMessage(5), "%#lx", InSendMessageEx(NULL));
    CHECK(!WaitForSingleObject(t, 2000) && R->other_ret == 5, "the sender: %ld %d", R->other_back, (int)R->other_ret);
    CHECK(seh_call(do_raise, NULL, &n) == 1 && n.code == CODE, "%#lx", n.code);
}
/* ... out of WM_CREATE, a filter, a __finally block: an exception out of an API at any depth afterwards still finds its handler */
static int jump_filter(struct node *n, EXCEPTION_RECORD *r) { (void)n; (void)r; __builtin_longjmp(g_jb, 1); }
static void jump_finally(struct node *n) { (void)n; __builtin_longjmp(g_jb, 1); }
static void raise_in(void *n) { seh_call(do_raise, NULL, n); }
static void leave_filter(void) { struct node n = { jump_filter, NULL, 0, 0, 0 }; raise_in(&n); }
static void leave_finally(void) { struct node n = { NULL, jump_finally, 0, 0, 0 }, o = { take, NULL, 0, 0, 0 }; seh_call(raise_in, &n, &o); }
static void then_raise(void (*leave)(void))
{
    int i;
    for (i = 0; i < 128; i++) {
        struct node n = { take, NULL, 0, 0, 0 };
        CHECK(jump_out(leave), "no jump");
        if (i % 3 == 2) CHECK(seh_call(do_raise, NULL, &n) == 1 && n.code == CODE, "%d: %#lx", i, n.code);
        else depth_thread((void *)(LONG_PTR)i);
    }
}
static void x_jump_create_api(void) { then_raise(jump_create); }
static void x_jump_filter(void) { then_raise(leave_filter); }
static void x_jump_finally(void) { then_raise(leave_finally); }
/* many jumps out of a callback with state: the exception out of the next call still puts all of it back */
static int g_jumps;
static LRESULT CALLBACK io_jump_proc(LPSTR info, UINT m, LPARAM a, LPARAM b) { if (m == MMIOM_READ && g_jumps > 0) { g_jumps--; __builtin_longjmp(g_jb, 1); } return io_proc(info, m, a, b); }
static void jump_read(void) { char *b = _alloca(4096); io_read(b); }   /* (deeper than the exception's handler, which then ends these calls too) */
static void x_jump_many(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    MMIOINFO i;
    char b[4];
    memset(&i, 0, sizeof i); i.pIOProc = io_jump_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    for (g_jumps = 200; g_jumps;) CHECK(jump_out(jump_read), "no jump");
    g_raise = 1;
    CHECK(seh_call(io_read, b, &n) == 1, "handler");
    CHECK(soon(io_close) && !R->other_ret, "mmioClose: back %ld, %ld", R->other_back, (long)R->other_ret);
}
/* ---- near the end of the stack: the search for the handler itself uses up the last pages (bug: the return address of the
 * API, or of RaiseException, was the pending stack overflow's by then) ---- */
static __attribute__((noinline)) void at_stack_end(void *p)
{
    int i = (int)(LONG_PTR)p;
    char *end = *(char **)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)) /* DeallocationStack */ + 0xA000 + (i / 3) * 0x100, here;
    volatile char *a = _alloca((size_t)(&here - end));
    struct node n = { take, NULL, 0, 0, 0 };
    a[0] = 1;
    g_raise = 1;
    CHECK(seh_call(i % 3 == 2 ? do_raise : i % 3 ? depth_once : depth_locales, i % 3 == 2 ? NULL : &g_ends[i / 3], &n) == 1 && n.code == CODE,
          "%#x bytes left, %s: %#lx", 0xA000 + (i / 3) * 0x100, i % 3 == 2 ? "RaiseException" : i % 3 ? "InitOnceExecuteOnce" : "EnumSystemLocalesEx", n.code);
}
static DWORD WINAPI stack_end_thread(void *p)
{
    struct node n = { take, NULL, 0, 0, 0 };
    /* Titania's room for an overflow's handlers starts higher up than Windows': once it is open the stack goes on */
    if (seh_call(at_stack_end, p, &n)) {
        CHECK(n.code == STATUS_STACK_OVERFLOW, "%#lx", n.code);
        CHECK(seh_call(at_stack_end, p, &n) == 0, "%d: %#lx", (int)(LONG_PTR)p, n.code);
    }
    return 0;
}
static void x_stack_end(void)
{
    int i;
    for (i = 0; i < 96 * 3; i++) {
        HANDLE t = CreateThread(NULL, 0x100000, stack_end_thread, (void *)(LONG_PTR)i, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(!WaitForSingleObject(t, 3000), "%d hangs", i);
        CloseHandle(t);
    }
}
/* ---- the program's own handler around __C_specific_handler (/GS code): no search of the runtime's frames either ---- */
#ifdef __x86_64__
static volatile int g_filtered;
static volatile DWORD g_scope_code;
__attribute__((used)) int scope_filter(EXCEPTION_POINTERS *ep, void *frame) { (void)frame; g_scope_code = ep->ExceptionRecord->ExceptionCode; return 1; }
__attribute__((used)) int wrap_filter(EXCEPTION_POINTERS *ep, void *frame) { (void)frame; g_filtered++; return ep->ExceptionRecord->ExceptionCode == CODE; }
__attribute__((used)) EXCEPTION_DISPOSITION wrap_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    volatile EXCEPTION_DISPOSITION x = __C_specific_handler(r, frame, c, d);
    return x;
}
int wrap_try(void (*fn)(void *));   /* 1: the handler ran */
int scope_try(void *fn, void *a, void *b, void *c);   /* the same with __C_specific_handler itself, as in Microsoft's code; fn(a, b, c) */
__asm__(
    ".text\n.globl scope_try\n.def scope_try; .scl 2; .type 32; .endef\n.seh_proc scope_try\nscope_try:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler __C_specific_handler, @except, @unwind\n"
    "\t.seh_handlerdata\n\t.long 1\n\t.rva 1f, 2f, scope_filter, 3f\n\t.text\n"
    "1:\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tmovq %r8, %rdx\n\tmovq %r9, %r8\n\tcall *%rax\n\tnop\n2:\txorl %eax, %eax\n\taddq $40, %rsp\n\tretq\n"
    "3:\tmovl $1, %eax\n\taddq $40, %rsp\n\tretq\n.seh_endproc\n");
__asm__(
    ".text\n.globl wrap_try\n.def wrap_try; .scl 2; .type 32; .endef\n.seh_proc wrap_try\nwrap_try:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler wrap_handler, @except, @unwind\n"
    "\t.seh_handlerdata\n\t.long 1\n\t.rva 1f, 2f, wrap_filter, 3f\n\t.text\n"
    "1:\tmovq %rcx, %rax\n\txorl %ecx, %ecx\n\tcall *%rax\n\tnop\n2:\txorl %eax, %eax\n\taddq $40, %rsp\n\tretq\n"
    "3:\tmovl $1, %eax\n\taddq $40, %rsp\n\tretq\n.seh_endproc\n");
#endif
static void x_wrapped_handler(void)
{
#ifdef __x86_64__
    DWORD (WINAPI *test)(void *, void *, DWORD) = GET(L"kernel32", "TitaniaSehGuardTest"), before = test ? test(NULL, NULL, 0x7E57000A) : 0;
    CHECK(wrap_try(do_raise) == 1 && g_filtered == 1 && wrap_try(do_raise) == 1 && g_filtered == 2, "%d", g_filtered);
    if (hooked(test)) CHECK(test(NULL, NULL, 0x7E57000A) == before, "%lu walks", test(NULL, NULL, 0x7E57000A) - before);
#endif
}
/* ---- an exception an API raises itself (in the export, and in a function below it), on a new thread at every offset inside a
 * stack page: the caller's handler takes it (bug, x64: looking for the caller grew the stack, and that ended the search) ---- */
static void *g_wow64;
static void bad_wow64(void *p) { BOOL (WINAPI *f)(HANDLE, USHORT *, USHORT *) = p; f(GetCurrentProcess(), NULL, NULL); }
static void big_alloc(void *p) { p = HeapAlloc(p, HEAP_GENERATE_EXCEPTIONS, ~(SIZE_T)0 >> 1); CHECK(0, "HeapAlloc: %p", p); }
static DWORD WINAPI api_raise_thread(void *p)
{
    int i = (int)(LONG_PTR)p;
    struct node n = { take, NULL, 0, 0, 0 };
    void *heap = GetProcessHeap();
    DWORD want = i & 1 ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
    volatile char *a = _alloca(16 + (i >> 2) * 64);
    a[0] = 1;
#ifdef __x86_64__
    if (i & 2) {
        int r = i & 1 ? scope_try((void *)HeapAlloc, heap, (void *)HEAP_GENERATE_EXCEPTIONS, (void *)(~(SIZE_T)0 >> 1)) : scope_try(g_wow64, GetCurrentProcess(), NULL, NULL);
        CHECK(r == 1 && g_scope_code == want, "__C_specific_handler, depth %d: %#lx", i, g_scope_code);
        return a[0] - 1;
    }
#endif
    CHECK(seh_call(i & 1 ? big_alloc : bad_wow64, i & 1 ? heap : g_wow64, &n) == 1 && n.code == want, "depth %d: %#lx", i, n.code);
    return a[0] - 1;
}
static void x_api_raises(void)
{
    int i;
    g_wow64 = GET(L"kernel32", "IsWow64Process2");   /* (not on the new threads: LoadLibrary uses more stack than the search) */
    for (i = 0; i < 256; i++) {
        HANDLE t = CreateThread(NULL, 0, api_raise_thread, (void *)(LONG_PTR)i, 0, NULL);
        CHECK(!WaitForSingleObject(t, 3000), "%d hangs", i);
        CloseHandle(t);
    }
}
/* ---- two fibers inside a callback each: an exception of one leaves the other's call alone and its own ends ---- */
static void *g_fibers[2];
static HMMIO g_ios[2];
static LRESULT CALLBACK fiber_io_proc(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    (void)a; (void)b;
    if (m != MMIOM_READ) return m == MMIOM_SEEK ? 0 : MMSYSERR_NOERROR;
    if (((MMIOINFO *)info)->adwInfo[0]) { SwitchToFiber(g_fibers[0]); return 0; }
    SwitchToFiber(g_fibers[1]);
    boom();
    return 0;
}
static HMMIO fiber_io(DWORD who) { MMIOINFO i; memset(&i, 0, sizeof i); i.pIOProc = fiber_io_proc; i.adwInfo[0] = who; return mmioOpenW(NULL, &i, MMIO_READ); }
static void CALLBACK second_fiber(void *p) { char b[4]; (void)p; mmioRead(g_ios[1], b, 4); SwitchToFiber(g_fibers[0]); }
static void x_two_fibers(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    char b[4];
    g_fibers[0] = ConvertThreadToFiber(NULL); g_fibers[1] = CreateFiber(0, second_fiber, NULL);
    g_ios[0] = fiber_io(0); g_ios[1] = fiber_io(1);
    CHECK(g_ios[0] && g_ios[1], "mmioOpen");
    g_io = g_ios[0]; g_raise = 1;
    CHECK(seh_call(io_read, b, &n) == 1 && n.code == CODE, "%#lx", n.code);
    CHECK(soon(io_close), "mmioClose waits for the call the exception ended");
    SwitchToFiber(g_fibers[1]);
    g_io = g_ios[1];
    CHECK(soon(io_close), "mmioClose waits for the call that returned");
}
/* a switch that gets no memory for the state of the fiber it leaves: the other fiber does not inherit it (x64, Titania's test export) */
static DWORD g_inherited;
static DWORD undo_entries(int no_memory) { DWORD (WINAPI *test)(void *, void *, DWORD) = GET(L"kernel32", "TitaniaSehGuardTest"); return hooked(test) ? test(NULL, (void *)(LONG_PTR)(1 + no_memory), 0x7E57000A) : 0; }
static LRESULT CALLBACK poor_io_proc(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    (void)info; (void)a; (void)b;
    if (m == MMIOM_READ) { CHECK(undo_entries(1), "mmioRead has nothing to put back"); SwitchToFiber(g_fibers[1]); return 0; }
    return m == MMIOM_SEEK ? 0 : MMSYSERR_NOERROR;
}
static void CALLBACK poor_fiber(void *p) { (void)p; g_inherited = undo_entries(0); SwitchToFiber(g_fibers[0]); }
static void x_fiber_no_memory(void)
{
#ifdef __x86_64__
    MMIOINFO i;
    char b[4];
    if (!hooked(GET(L"kernel32", "TitaniaSehGuardTest"))) return;   /* Windows */
    g_fibers[0] = ConvertThreadToFiber(NULL); g_fibers[1] = CreateFiber(0, poor_fiber, NULL);
    memset(&i, 0, sizeof i); i.pIOProc = poor_io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    g_inherited = 99;
    io_read(b);
    CHECK(!g_inherited, "%lu entries of the other fiber", g_inherited);
#endif
}
/* ---- event tracing ---- */
static const GUID g_prov[3] = { { 0x98144001, 1, 1, { 1 } }, { 0x98144002, 1, 1, { 1 } }, { 0x98144003, 1, 1, { 1 } } };
static REGHANDLE g_reg;
static TRACEHANDLE g_sess;
static int g_traced;
static void NTAPI on_enable(const GUID *s, ULONG on, UCHAR l, ULONGLONG a, ULONGLONG b, EVENT_FILTER_DESCRIPTOR *f, void *c) { (void)s; (void)on; (void)l; (void)a; (void)b; (void)f; (void)c; boom(); }
static LONGLONG etw_unregister(void) { return EventUnregister(g_reg); }
static void etw_enable(void *g) { EnableTraceEx2(g_sess, g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0xFF, 0, 0, NULL); }
static ULONG WINAPI on_trace_inner(WMIDPREQUESTCODE c, void *ctx, ULONG *n, void *b) { (void)c; (void)ctx; (void)n; (void)b; boom(); return 0; }
static ULONG WINAPI on_trace(WMIDPREQUESTCODE c, void *ctx, ULONG *len, void *b)
{
    struct node n = { take, NULL, 0, 0, 0 };
    TRACEHANDLE h = c == WMI_ENABLE_EVENTS ? GetTraceLoggerHandle(b) : 0;
    (void)ctx; (void)len;
    if (!h) return 0;
    CHECK(GetTraceEnableFlags(h) == 0x1234 && GetTraceEnableLevel(h) == 3, "%#lx %d", GetTraceEnableFlags(h), GetTraceEnableLevel(h));
    g_raise = 1;
    CHECK(seh_call(etw_enable, (void *)&g_prov[2], &n) == 1, "handler in the outer callback");
    CHECK(GetTraceEnableFlags(h) == 0x1234 && GetTraceEnableLevel(h) == 3, "the outer callback's values: %#lx %d", GetTraceEnableFlags(h), GetTraceEnableLevel(h));
    g_traced++;
    return 0;
}
static void x_etw(void)
{
    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } s;
    struct node n = { take, NULL, 0, 0, 0 };
    TRACE_GUID_REGISTRATION r[2] = { { &g_prov[1], NULL }, { &g_prov[2], NULL } };
    TRACEHANDLE h[2];
    memset(&s, 0, sizeof s);
    s.p.Wnode.BufferSize = sizeof s; s.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID; s.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    CHECK(!StartTraceW(&g_sess, L"q98session", &s.p), "StartTrace");
    CHECK(!EventRegister(&g_prov[0], on_enable, NULL, &g_reg), "EventRegister");
    g_raise = 1;
    CHECK(seh_call(etw_enable, (void *)&g_prov[0], &n) == 1, "handler");
    CHECK(soon(etw_unregister), "EventUnregister waits for the callback the exception ended");
    CHECK(!RegisterTraceGuidsW(on_trace, NULL, &g_prov[1], 1, &r[0], NULL, NULL, &h[0]) && !RegisterTraceGuidsW(on_trace_inner, NULL, &g_prov[2], 1, &r[1], NULL, NULL, &h[1]), "RegisterTraceGuids");
    CHECK(!EnableTrace(TRUE, 0x1234, 3, &g_prov[1], g_sess) && g_traced == 1, "%d", g_traced);
    ControlTraceW(g_sess, NULL, &s.p, EVENT_TRACE_CONTROL_STOP);
}
/* ---- scripts ---- */
static int g_enters, g_leave_raises;
static HRESULT STDMETHODCALLTYPE t_qi(IDispatch *t, const IID *i, void **o) { *o = NULL; if (!IsEqualGUID(i, &IID_IUnknown) && !IsEqualGUID(i, &IID_IDispatch)) return E_NOINTERFACE; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE t_ref(IDispatch *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE t_count(IDispatch *t, UINT *n) { (void)t; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE t_info(IDispatch *t, UINT i, LCID l, ITypeInfo **o) { (void)t; (void)i; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE t_ids(IDispatch *t, const IID *i, LPOLESTR *s, UINT n, LCID l, DISPID *id) { (void)t; (void)i; (void)s; (void)n; (void)l; *id = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE t_invoke(IDispatch *t, DISPID d, const IID *i, LCID l, WORD f, DISPPARAMS *p, VARIANT *r, EXCEPINFO *e, UINT *a)
{ (void)t; (void)d; (void)i; (void)l; (void)f; (void)p; (void)e; (void)a; boom(); if (r) { V_VT(r) = VT_I4; V_I4(r) = 5; } return S_OK; }
static IDispatchVtbl g_item_vt = { t_qi, t_ref, t_ref, t_count, t_info, t_ids, t_invoke };
static IDispatch g_item = { &g_item_vt };
static HRESULT STDMETHODCALLTYPE site_qi(IActiveScriptSite *t, const IID *i, void **o) { *o = NULL; if (!IsEqualGUID(i, &IID_IUnknown) && !IsEqualGUID(i, &IID_IActiveScriptSite)) return E_NOINTERFACE; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE site_ref(IActiveScriptSite *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE site_lcid(IActiveScriptSite *t, LCID *l) { (void)t; *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_item(IActiveScriptSite *t, LPCOLESTR s, DWORD m, IUnknown **u, ITypeInfo **i) { (void)t; (void)s; if (i) *i = NULL; if (u) *u = m & SCRIPTINFO_IUNKNOWN ? (IUnknown *)&g_item : NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_version(IActiveScriptSite *t, BSTR *s) { (void)t; *s = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE site_end(IActiveScriptSite *t, const VARIANT *v, const EXCEPINFO *e) { (void)t; (void)v; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_state(IActiveScriptSite *t, SCRIPTSTATE s) { (void)t; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_error(IActiveScriptSite *t, IActiveScriptError *e) { (void)t; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_enter(IActiveScriptSite *t) { (void)t; g_enters++; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_leave(IActiveScriptSite *t) { (void)t; if (g_leave_raises) { g_leave_raises = 0; do_raise(NULL); } return S_OK; }
static IActiveScriptSiteVtbl g_site_vt = { site_qi, site_ref, site_ref, site_lcid, site_item, site_version, site_end, site_state, site_error, site_enter, site_leave };
static IActiveScriptSite g_site = { &g_site_vt };
static IActiveScriptParse *g_parse;
static IDispatch *g_script;
static void run_script(void *code) { g_parse->lpVtbl->ParseScriptText(g_parse, code, NULL, NULL, NULL, 0, 0, 0, NULL, NULL); }
static void call_script(void *name)
{
    DISPPARAMS p = { NULL, NULL, 0, 0 };
    LPOLESTR s = name;
    DISPID id = 0;
    HRESULT hr = IDispatch_GetIDsOfNames(g_script, &IID_NULL, &s, 1, LOCALE_USER_DEFAULT, &id);
    CHECK(!hr, "%#lx", hr);
    IDispatch_Invoke(g_script, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &p, NULL, NULL, NULL);
}
static void x_script(void)
{
    static const GUID jscript = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
#ifdef _WIN64
    static const GUID iid_parse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
    static const GUID iid_parse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
    IActiveScript *as = NULL;
    HRESULT hr;
    int i;
    CoInitialize(NULL);
    hr = CoCreateInstance(&jscript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(!hr && !IActiveScript_QueryInterface(as, &iid_parse, (void **)&g_parse), "JScript: %#lx", hr);
    if (!g_parse) return;
    IActiveScript_SetScriptSite(as, &g_site);
    g_parse->lpVtbl->InitNew(g_parse);
    IActiveScript_AddNamedItem(as, L"t", SCRIPTITEM_ISVISIBLE);
    IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);
    run_script(L"function g() { return t.m(); } function f(n) { return n ? f(n - 1) + 1 : t.m(); }");
    IActiveScript_GetScriptDispatch(as, NULL, &g_script);
    for (i = 0; i < 4; i++) {
        static const char *const what[] = { "a named item's method", "the script's dispatch", "OnLeaveScript", "60 script calls (more than 256 frames of the engine)" };
        struct node n = { take, NULL, 0, 0, 0 };
        EXCEPINFO ei;
        g_raise = i != 2; g_leave_raises = i == 2;
        CHECK(seh_call(i == 1 ? call_script : run_script, i == 0 ? L"t.m()" : i == 1 ? L"g" : i == 2 ? L"1" : L"f(60)", &n) == 1 && n.code == CODE, "%s: %#lx", what[i], n.code);
        memset(&ei, 0, sizeof ei);
        hr = IActiveScript_InterruptScriptThread(as, SCRIPTTHREADID_BASE, &ei, 0);
        CHECK(hr == E_INVALIDARG, "%s: a script still runs: %#lx", what[i], hr);
        g_enters = 0; g_n = 0;
        run_script(L"t.m()");
        CHECK(g_enters == 1 && g_n == 1, "%s: the next script: %d OnEnterScript, %ld calls", what[i], g_enters, g_n);
    }
}
/* ---- metafiles ---- */
static int CALLBACK on_record(HDC d, HANDLETABLE *t, METARECORD *r, int n, LPARAM l) { (void)d; (void)t; (void)r; (void)n; (void)l; boom(); return 1; }
static int CALLBACK on_erecord(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { (void)d; (void)t; (void)r; (void)n; (void)l; boom(); return 1; }
static HDC g_dc;
static void enum_mf(void *m) { EnumMetaFile(g_dc, m, on_record, 0); }
static int g_played;
static int CALLBACK play_record(HDC d, HANDLETABLE *t, METARECORD *r, int n, LPARAM l) { (void)l; g_played++; PlayMetaFileRecord(d, t, r, n); return 1; }
static void enum_emf(void *m) { RECT r = { 0, 0, 10, 10 }; EnumEnhMetaFile(g_dc, m, on_erecord, NULL, &r); }
static void x_metafile(void)
{
    BOOL (WINAPI *playing)(HDC) = GET(L"gdi32", "GdiIsPlayMetafileDC");
    struct node n = { take, NULL, 0, 0, 0 };
    HDC w = CreateMetaFileW(NULL), e = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HMETAFILE m;
    int r = -1, k;
    g_dc = CreateCompatibleDC(NULL);
    SelectObject(w, CreatePen(PS_SOLID, 3, RGB(255, 0, 0)));
    Rectangle(w, 0, 0, 5, 5); Rectangle(e, 0, 0, 5, 5);
    g_raise = 1;
    CHECK(seh_call(enum_mf, m = CloseMetaFile(w), &n) == 1 && playing(g_dc) == 1, "EnumMetaFile: playing %d", playing(g_dc));   /* (it stays: recorded) */
    CHECK((r = SaveDC(g_dc)) == 1, "EnumMetaFile.exception: SaveDC %d", r);
    g_dc = CreateCompatibleDC(NULL);
    g_n = 0; enum_mf(m);
    CHECK(g_n > 1 && playing(g_dc) == 1 && (r = SaveDC(g_dc)) == 1, "EnumMetaFile.no_exception: %ld records, playing %d, SaveDC %d", g_n, playing(g_dc), r);
    g_dc = CreateCompatibleDC(NULL);
    SelectObject(g_dc, GetStockObject(WHITE_PEN));
    EnumMetaFile(g_dc, m, play_record, 0);
    CHECK(GetCurrentObject(g_dc, OBJ_PEN) == GetStockObject(WHITE_PEN) && DeleteMetaFile(m), "the program's pen is back");   /* (inferred: the record's own is deleted) */
    /* recorded on Windows 11 (run16 p10_sweep187, q1440.mark.*, x64 = x86) */
    for (k = 0; k < 24; k++) {
        static const char *const what[] = { "simple", "SaveDC_left_open", "RestoreDC_without_SaveDC", "empty" }, *const on[] = { "memory_DC", "metafile_DC", "enhanced_metafile_DC" };
        static const int once[] = { 1, 2, 1, 1 }, twice[] = { 2, 4, 1, 2 };
        int meta = k / 4 % 3 == 1, s1, s2, p1, p2, w0 = k % 4;
        HDC d = meta ? CreateMetaFileW(NULL) : k / 4 % 3 ? CreateEnhMetaFileW(NULL, NULL, NULL, NULL) : CreateCompatibleDC(NULL);
        w = CreateMetaFileW(NULL);
        if (w0 != 3) Rectangle(w, 0, 0, 5, 5);
        if (w0 == 1) SaveDC(w);
        if (w0 == 2) RestoreDC(w, -1);
        m = CloseMetaFile(w);
        RestoreDC(d, SaveDC(d));
        g_played = 0;
        CHECK(k < 12 ? PlayMetaFile(d, m) : EnumMetaFile(d, m, play_record, 0), "%s.%s: fails", on[k / 4 % 3], what[w0]);
        CHECK(k < 12 || g_played == (w0 != 3) + (w0 == 1 || w0 == 2), "EnumMetaFile.%s.%s: %d records", on[k / 4 % 3], what[w0], g_played);
        p1 = playing(d); s1 = SaveDC(d); PlayMetaFile(d, m); p2 = playing(d); s2 = SaveDC(d);
        CHECK(p1 == !meta && p2 == !meta && s1 == (meta ? 1 : once[w0]) && s2 == (meta ? 1 : twice[w0]), "%sMetaFile.%s.%s: mark %d %d, SaveDC %d %d", k < 12 ? "Play" : "Enum", on[k / 4 % 3], what[w0], p1, p2, s1, s2);
        DeleteMetaFile(m);
    }
    g_dc = CreateCompatibleDC(NULL);
    g_raise = 1;
    CHECK(seh_call(enum_emf, CloseEnhMetaFile(e), &n) == 1 && playing(g_dc) == 1 && SaveDC(g_dc) == 2, "EnumEnhMetaFile: playing %d", playing(g_dc));
}
/* jumps out of EnumEnhMetaFile until the list of what to put back is full, and an exception out of the next call: a record
 * played afterwards on its own does not belong to a call that is over (bug: a pointer into its frame came back) */
static HENHMETAFILE g_emf;
static void jump_enum(void) { volatile char *b = _alloca(0x20000); b[0] = 1; enum_emf(g_emf); }
static void x_metafile_jumps(void)
{
    struct { EMR r; XFORM x; } rec = { { 35 /* EMR_SETWORLDTRANSFORM */, sizeof rec }, { 1, 0, 0, 1, 3, 0 } };
    HDC e = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    int k, i;
    Rectangle(e, 0, 0, 5, 5);
    g_emf = CloseEnhMetaFile(e);
    for (k = 1; k < 40; k++) {
        struct node n = { take, NULL, 0, 0, 0 };
        XFORM one = { 1, 0, 0, 1, 0, 0 }, x = one;
        HDC other = CreateCompatibleDC(NULL);
        g_dc = CreateCompatibleDC(NULL);
        for (i = 0; i < k; i++) { g_raise = 2; CHECK(jump_out(jump_enum), "no jump"); }
        g_raise = 1;
        CHECK(seh_call(enum_emf, g_emf, &n) == 1, "handler");
        for (i = 0; i < 2; i++) {
            HDC d = i ? other : g_dc;
            SetGraphicsMode(d, GM_ADVANCED); SetWorldTransform(d, &one);
            CHECK(PlayEnhMetaFileRecord(d, NULL, (ENHMETARECORD *)&rec, 0) && GetWorldTransform(d, &x) && x.eDx == 3 && x.eM11 == 1, "%d jumps, %s DC: eM11 %g eDx %g", k, i ? "another" : "the same", x.eM11, x.eDx);
        }
        DeleteDC(g_dc); DeleteDC(other);
    }
}
/* what a jump left behind, older entries of calls in progress or not, is over for the next call that looks (bug: a call further
 * out ended the search, and a new call did not look at all) */
static struct { EMR r; XFORM x; } g_world = { { 35 /* EMR_SETWORLDTRANSFORM */, sizeof g_world }, { 1, 0, 0, 1, 3, 0 } };
static void play_world(HDC d, const char *where)
{
    XFORM x = { 1, 0, 0, 1, 0, 0 };
    SetGraphicsMode(d, GM_ADVANCED); SetWorldTransform(d, &x);
    CHECK(PlayEnhMetaFileRecord(d, NULL, (ENHMETARECORD *)&g_world, 0) && GetWorldTransform(d, &x) && x.eDx == 3 && x.eM11 == 1, "%s: eM11 %g eDx %g", where, x.eM11, x.eDx);
}
static void jump_enum_near(void) { enum_emf(g_emf); }
static int CALLBACK jump_inside(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { (void)d; (void)t; (void)r; (void)n; (void)l; g_raise = 2; CHECK(jump_out(jump_enum), "no jump"); play_world(g_dc, "in EnumEnhMetaFile"); return 0; }
static LRESULT CALLBACK io_jump_inside(LPSTR info, UINT m, LPARAM a, LPARAM b) { (void)info; (void)a; if (m == MMIOM_READ) { jump_inside(NULL, NULL, NULL, 0, 0); play_world(g_dc, "in mmioRead"); } return m == MMIOM_READ ? b : 0; }
static LRESULT CALLBACK dpi_jump_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) boom(); return DefWindowProcW(h, m, w, l); }
static HWND g_dpi_wnd;
static void send_dpi(void) { SendMessageW(g_dpi_wnd, WM_APP, 0, 0); }
static void x_jump_stale(void)
{
    HDC e = CreateEnhMetaFileW(NULL, NULL, NULL, NULL), other = CreateCompatibleDC(NULL);
    DPI_AWARENESS_CONTEXT before = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2), want;
    RECT r = { 0, 0, 10, 10 };
    MMIOINFO i;
    HMMIO io;
    char b[4];
    int k;
    Rectangle(e, 0, 0, 5, 5);
    g_emf = CloseEnhMetaFile(e);
    g_dc = CreateCompatibleDC(NULL);
    g_raise = 2; CHECK(jump_out(jump_enum), "no jump");
    play_world(g_dc, "after a jump");
    for (k = 0; k < 2; k++) {   /* the next call, further out and at the same place, returns */
        g_raise = 2; CHECK(jump_out(k ? jump_enum_near : jump_enum), "no jump");
        if (k) jump_out(jump_enum_near); else jump_enum_near();
        play_world(g_dc, k ? "after the same call" : "after a call further out");
    }
    EnumEnhMetaFile(other, g_emf, jump_inside, NULL, &r);
    memset(&i, 0, sizeof i); i.pIOProc = io_jump_inside;
    io = mmioOpenW(NULL, &i, MMIO_READ);
    CHECK(mmioRead(io, b, 4) == 4 && !mmioClose(io, 0), "mmio");
    g_dpi_wnd = window_of(dpi_jump_wnd, L"dpistale", NULL);
    for (k = 0; k < 3; k++) {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
        want = GetThreadDpiAwarenessContext();
        g_raise = 2; CHECK(jump_out(send_dpi), "no jump");
        if (k == 1) send_dpi(); else if (k == 2) jump_out(send_dpi);
        CHECK(AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), want), "%d: %p, not %p", k, GetThreadDpiAwarenessContext(), want);
    }
    SetThreadDpiAwarenessContext(before);
}
/* ---- combase: the call category of a call into a stub ---- */
static HRESULT (WINAPI *g_can_call)(DWORD, const GUID *);
static HRESULT g_can;
static HRESULT STDMETHODCALLTYPE stub_none(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE stub_invoke(void *t, void *m, void *c) { (void)t; (void)m; (void)c; g_can = g_can_call(1, &IID_IUnknown); boom(); return S_OK; }
static void *g_stub_vt[10] = { stub_none, stub_none, stub_none, stub_none, stub_none, stub_invoke, stub_none, stub_none, stub_none, stub_none }, *g_stub[2] = { g_stub_vt };
static void sta_invoke(void *f) { static char m[256]; DWORD fault = 0; ((HRESULT (WINAPI *)(void *, DWORD, void *, void *, void *, DWORD *))f)(m, 3 /* CALLCAT_INPUTSYNC */, g_stub, g_stub, NULL, &fault); }
static void stub_call(void *f) { static char m[256]; DWORD fault = 0; ((HRESULT (WINAPI *)(void *, void *, void *, void *, void *, DWORD *))f)(m, NULL, g_stub, g_stub, NULL, &fault); }
static void x_combase(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    void *sta = GET(L"combase", "InternalSTAInvoke"), *stub = GET(L"combase", "InternalStubInvoke");
    g_can_call = GET(L"combase", "InternalCanMakeOutCall");
    CoInitialize(NULL);
    g_raise = 1;
    CHECK(seh_call(sta_invoke, sta, &n) == 1 && g_can == RPC_E_CANTCALLOUT_ININPUTSYNCCALL, "InternalSTAInvoke: %#lx inside", g_can);
    CHECK(!g_can_call(1, &IID_IUnknown), "still inside the input-synchronous call: %#lx", g_can_call(1, &IID_IUnknown));
    g_raise = 1;
    CHECK(seh_call(stub_call, stub, &n) == 1 && !g_can && !g_can_call(1, &IID_IUnknown), "InternalStubInvoke: %#lx", g_can);
}
/* ---- mshtml: an event can be sent again ---- */
static IEventTarget *g_target;
static void dispatch_event(void *e) { VARIANT_BOOL b; IEventTarget_dispatchEvent(g_target, e, &b); }
static void *g_event;
static void jump_dispatch(void) { dispatch_event(g_event); }
static void x_mshtml(void)
{
    static const GUID html = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    static const GUID iid_target = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
    static const GUID iid_create = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
    static const char text[] = "<!DOCTYPE html><html><body>x</body></html>";
    struct node n = { take, NULL, 0, 0, 0 };
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *load = NULL;
    IDocumentEvent *create = NULL;
    IDOMEvent *ev = NULL;
    IStream *s = NULL;
    BSTR click = SysAllocString(L"click");
    LARGE_INTEGER zero = { { 0 } };
    int i;
    CoInitialize(NULL);
    CHECK(!CoCreateInstance(&html, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc), "HTMLDocument");
    CreateStreamOnHGlobal(NULL, TRUE, &s); IStream_Write(s, text, sizeof text - 1, NULL); IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&load); IPersistStreamInit_Load(load, s);
    CHECK(!IHTMLDocument2_QueryInterface(doc, &iid_target, (void **)&g_target) && !IHTMLDocument2_QueryInterface(doc, &iid_create, (void **)&create), "events");
    if (!g_target || !create) return;
    CHECK(!IDocumentEvent_createEvent(create, SysAllocString(L"Event"), &ev) && !IDOMEvent_initEvent(ev, click, VARIANT_TRUE, VARIANT_TRUE), "createEvent");
    CHECK(!IEventTarget_addEventListener(g_target, click, &g_item, VARIANT_FALSE), "addEventListener");
    g_raise = 1;
    CHECK(seh_call(dispatch_event, ev, &n) == 1, "handler");
    for (i = 0; i < 2; i++) { g_n = 0; dispatch_event(ev); CHECK(g_n == 1, "%d: the listener ran %ld times", i, g_n); }
    g_event = ev;
    for (i = 0; i < 70; i++) { g_raise = 2; g_n = 0; CHECK(jump_out(jump_dispatch) && g_n == 1, "jump %d: %ld", i, g_n); }
    g_n = 0; dispatch_event(ev); CHECK(g_n == 1, "after a jump the listener ran %ld times", g_n);
}
/* ... and the thread that jumped closes the handle itself (bug: it waited for its own call, which was over) */
static void jump_acm(void) { static ACMDRIVERDETAILSW d; d.cbStruct = sizeof d; acm_ask(&d); }
static void jump_ip(void) { ip_notify(NULL); }
static void jump_etw(void) { etw_enable((void *)&g_prov[0]); }
static MMRESULT g_self;
static LRESULT CALLBACK acm_self(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b) { (void)id; (void)a; (void)b; if (m == 0x600A) g_self = acmDriverRemove(h, 0); return m == 0x600A ? MMSYSERR_NOERROR : 1; }
static HANDLE g_note2;
static LONGLONG g_cancelled = -1;
static void WINAPI on_ip_nested(void *ctx, void *row, int type)
{
    DWORD (WINAPI *f)(USHORT, void *, void *, BOOLEAN, HANDLE *) = GET(L"iphlpapi", "NotifyIpInterfaceChange");
    (void)row;
    if (type != 3) return;
    if (ctx) g_cancelled = ip_cancel(); else f(AF_UNSPEC, (void *)on_ip_nested, &g_note2, TRUE, &g_note2);
}
static void *g_closer[2];
static MMRESULT g_fiber_closed;
static void jump_read_near(void) { static char b[4]; mmioRead(g_io, b, 4); }
static void CALLBACK close_fiber(void *p) { (void)p; g_fiber_closed = mmioClose(g_io, 0); SwitchToFiber(g_closer[0]); }
static LRESULT CALLBACK io_switch(LPSTR info, UINT m, LPARAM a, LPARAM b) { (void)info; (void)a; (void)b; if (m == MMIOM_READ) SwitchToFiber(g_closer[1]); return 0; }
static __attribute__((noinline)) MMRESULT close_deeper(void) { volatile char *a = _alloca(0x4000); MMRESULT r; a[0] = 1; r = mmioClose(g_io, 0); a[0] = 2; return r; }
/* a buffered read whose procedure closes the file: the read goes on without it, its buffer and its procedure */
static LONG g_io_closed, g_io_after;
static LRESULT CALLBACK io_self(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    if (g_io_closed) g_io_after++;
    if (m == MMIOM_CLOSE) g_io_closed++;
    if (m == MMIOM_SEEK && a == 100) { g_self = mmioClose(((MMIOINFO *)info)->hmmio, 0); return a; }
    if (m == MMIOM_READ) { memset((void *)a, 'x', (size_t)b); g_self = mmioClose(((MMIOINFO *)info)->hmmio, 0); return b; }
    return 0;
}
static DWORD WINAPI finish_fiber(void *p) { g_closer[0] = ConvertThreadToFiber(NULL); (void)p; SwitchToFiber(g_closer[1]); return 0; }
static void CALLBACK read_fiber(void *p) { char b[4]; (void)p; mmioRead(g_io, b, 4); SwitchToFiber(g_closer[0]); }
static LRESULT CALLBACK io_moves(LPSTR info, UINT m, LPARAM a, LPARAM b) { (void)info; (void)a; (void)b; if (m == MMIOM_READ) SwitchToFiber(g_closer[0]); return 0; }
static LRESULT CALLBACK io_ends(LPSTR info, UINT m, LPARAM a, LPARAM b) { (void)info; (void)a; (void)b; if (m == MMIOM_READ) ExitThread(3); return 0; }
static DWORD WINAPI io_thread(void *p) { char b[4]; (void)p; mmioRead(g_io, b, 4); return 0; }
/* recorded on Windows 11 (run16 p4_sweep165, q1440.mmio.*): an exception or longjmp (msvcrt's; Microsoft's static one) out of
 * READ, WRITE or CLOSE, then ... */
static int g_io_at, g_io_jump;
static jmp_buf g_io_jb;
static LONG g_io_msgs[2];               /* MMIOM_READ, MMIOM_CLOSE */
static LRESULT CALLBACK io_row(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    (void)info; (void)a;
    if (m == MMIOM_READ || m == MMIOM_CLOSE) g_io_msgs[m == MMIOM_CLOSE]++;
    if ((int)m == g_io_at) { g_io_at = -1; if (g_io_jump == 2) ms_jump(); if (g_io_jump) longjmp(g_io_jb, 1); do_raise(NULL); }
    return m == MMIOM_READ || m == MMIOM_WRITE ? b : 0;
}
static void io_first(void *p) { char b[8] = ""; int at = *(int *)p; if (at == MMIOM_READ) mmioRead(g_io, b, 8); else if (at == MMIOM_WRITE) mmioWrite(g_io, b, 8); else mmioClose(g_io, 0); }
static void io_first_at(void) { int at = g_io_at; io_first(&at); }
static LONGLONG io_read8(void) { char b[8]; return mmioRead(g_io, b, 8); }
static void x_mmio_rows(void)
{
    static const int at[] = { MMIOM_READ, MMIOM_WRITE, MMIOM_CLOSE };
    int k, then;
    for (k = 0; k < 9; k++)
        for (then = 0; then < 5; then++) {
            struct node n = { take, NULL, 0, 0, 0 };
            int first = at[k / 3], closes = first == MMIOM_CLOSE;
            volatile int left = 0;
            MMIOINFO i;
            LONG r = -1, want = then < 2 ? 0 : then < 4 ? 8 : 0;
            memset(&i, 0, sizeof i); i.pIOProc = io_row;
            g_io_at = -1;
            g_io = mmioOpenW(NULL, &i, MMIO_READWRITE);
            g_io_at = first; g_io_jump = k % 3; g_io_msgs[0] = g_io_msgs[1] = 0;
            if (!g_io_jump) left = seh_call(io_first, &first, &n);
            else if (g_io_jump == 2) left = ms_out(io_first_at);
            else if (!setjmp(g_io_jb)) io_first(&first); else left = 1;
            CHECK(left, "%d: it came back", k);
            switch (then) {
            case 0: r = (LONG)mmioClose(g_io, 0); CHECK(mmioClose(g_io, 0) == MMSYSERR_INVALHANDLE, "%d: closed twice", k); break;
            case 1: r = soon(io_close) ? (LONG)R->other_ret : -2; break;
            case 2: r = (LONG)io_read8(); break;
            case 3: r = soon(io_read8) ? (LONG)R->other_ret : -2; break;
            case 4: r = (LONG)mmioGetInfo(g_io, &i, 0); break;
            }
            CHECK(r == want && g_io_msgs[1] == closes + (then < 2), "%d, then %d: %ld, MMIOM_CLOSE %ld", k, then, r, g_io_msgs[1]);
        }
}
/* recorded on Windows 11 (run16 p5_sweep169, q1440.mmio2.*, x64 = x86): what happens during a call that is inside the procedure.
 * Nobody waits; each case has 3 s. */
static int g_during;
static HANDLE g_inside;
static LONGLONG g_mm_in, g_mm_first, g_mm_after;
static LONG g_mm_closes, g_mm_same;
static DWORD WINAPI mm_closer(void *p) { *(LONGLONG *)p = mmioClose(g_io, 0); return 0; }
static LONGLONG mm_op(int at) { char b[8] = ""; return at == MMIOM_READ ? mmioRead(g_io, b, 8) : at == MMIOM_WRITE ? mmioWrite(g_io, b, 8) : (LONGLONG)mmioClose(g_io, 0); }
static LRESULT CALLBACK mm_proc(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    (void)info; (void)a;
    if (m == MMIOM_CLOSE) g_mm_closes++;
    if ((int)m == g_io_at) {
        MMIOINFO i;
        int k;
        g_io_at = -1;
        switch (g_during) {
        case 0: g_mm_in = mmioClose(g_io, 0); break;
        case 1: SwitchToFiber(g_closer[1]); break;
        case 2: g_mm_in = -99; WaitForSingleObject(CreateThread(NULL, 0, mm_closer, &g_mm_in, 0, NULL), 1500); break;
        case 3: ExitThread(5);
        case 4: SetEvent(g_inside); Sleep(30000); break;
        case 5: SwitchToFiber(g_closer[0]); break;
        case 6: g_mm_in = mmioClose(g_io, 0) * 1000; g_mm_in += mmioClose(g_io, 0); break;
        }
        memset(&i, 0, sizeof i); i.pIOProc = mm_proc;   /* the handle of a file that a call is still in is not given out again */
        if (m != MMIOM_CLOSE) for (k = 0; k < 64; k++) { HMMIO h = mmioOpenW(NULL, &i, MMIO_READ); LONG c = g_mm_closes; g_mm_same += h == g_io; if (h != g_io) mmioClose(h, 0); g_mm_closes = c; }
    }
    return m == MMIOM_READ || m == MMIOM_WRITE ? b : 0;
}
static void CALLBACK mm_close_fiber(void *p) { (void)p; g_mm_in = mmioClose(g_io, 0); SwitchToFiber(g_closer[0]); }
static void CALLBACK mm_op_fiber(void *at) { g_mm_first = mm_op((int)(LONG_PTR)at); SwitchToFiber(g_closer[0]); }
static DWORD WINAPI mm_op_thread(void *at) { g_mm_first = mm_op((int)(LONG_PTR)at); return 0; }
static DWORD WINAPI mm_case(void *at)
{
    MMIOINFO i;
    memset(&i, 0, sizeof i); i.pIOProc = mm_proc;
    g_io_at = -1;
    g_io = mmioOpenW(NULL, &i, MMIO_READWRITE);
    g_closer[0] = ConvertThreadToFiber(NULL); g_closer[1] = CreateFiber(0, mm_close_fiber, NULL);
    g_mm_in = g_mm_first = -77; g_mm_closes = g_mm_same = 0; g_io_at = (int)(LONG_PTR)at;
    if (g_during == 3 || g_during == 4) {
        HANDLE t = CreateThread(NULL, 0, mm_op_thread, at, 0, NULL);
        if (g_during == 4) { WaitForSingleObject(g_inside, 1500); TerminateThread(t, 6); }
        WaitForSingleObject(t, 1500);
    } else if (g_during == 5) {
        void *f = CreateFiber(0, mm_op_fiber, at);
        SwitchToFiber(f); g_mm_in = mmioClose(g_io, 0); SwitchToFiber(f);
    } else g_mm_first = mm_op((int)(LONG_PTR)at);
    g_mm_after = mmioClose(g_io, 0);
    return 0;
}
static void x_mmio_during_rows(void)
{
    static const char *const how[] = { "mmioClose_inside", "mmioClose_in_another_fiber", "mmioClose_in_another_thread", "ExitThread", "TerminateThread", "fiber_left_in_the_procedure", "mmioClose_twice_inside" };
    static const char *const op[] = { "mmioRead", "mmioWrite", "mmioClose" };
    static const int at[] = { MMIOM_READ, MMIOM_WRITE, MMIOM_CLOSE };
    int k;
    g_inside = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (g_during = 0; g_during < 7; g_during++)
        for (k = 0; k < 3; k++) {
            int ends = g_during == 3 || g_during == 4, close = k == 2;
            LONGLONG in = ends ? -77 : g_during == 6 ? 5 : 0, first = ends ? -77 : close ? 0 : 8, after = ends ? 0 : 5;
            HANDLE t = CreateThread(NULL, 0, mm_case, (void *)(LONG_PTR)at[k], 0, NULL);
            if (WaitForSingleObject(t, 3000)) { CHECK(0, "%s.during_%s: hangs, MMIOM_CLOSE %ld", how[g_during], op[k], g_mm_closes); ExitProcess(R->fails); }
            CHECK(g_mm_in == in && g_mm_first == first && g_mm_after == after && g_mm_closes == 1 + close, "%s.during_%s: inside %ld, %ld, mmioClose afterwards %ld, MMIOM_CLOSE %ld", how[g_during], op[k], (long)g_mm_in, (long)g_mm_first, (long)g_mm_after, g_mm_closes);
            CHECK(!g_mm_same, "%s.during_%s: the handle was given out again", how[g_during], op[k]);
        }
}
/* six threads open, read, write, ask and close the same four files */
static HMMIO volatile g_st_io[4];
static LONG g_st_opened, g_st_closed, g_st_msgs, g_st_bad;
static LRESULT CALLBACK st_proc(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    (void)info; (void)a;
    if (m == MMIOM_CLOSE) { InterlockedIncrement(&g_st_msgs); SwitchToThread(); }
    if (m == MMIOM_READ && b == 3) { SwitchToThread(); }
    return m == MMIOM_READ || m == MMIOM_WRITE ? b : 0;
}
static void st_close(HMMIO h) { MMRESULT r = mmioClose(h, 0); if (!r) InterlockedIncrement(&g_st_closed); else if (r != MMSYSERR_INVALHANDLE) InterlockedIncrement(&g_st_bad); }
static DWORD WINAPI st_thread(void *seed)
{
    DWORD x = (DWORD)(ULONG_PTR)seed * 2654435761u + 1, end = GetTickCount() + 500;
    char b[8];
    while ((LONG)(GetTickCount() - end) < 0) {
        HMMIO volatile *s;
        HMMIO h;
        MMIOINFO i;
        LONG r = 0;
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        s = &g_st_io[x & 3]; h = *s;
        if (!h) {
            memset(&i, 0, sizeof i); i.pIOProc = st_proc;
            h = mmioOpenW(NULL, &i, MMIO_READWRITE | (x & 0x100 ? MMIO_ALLOCBUF : 0));
            InterlockedIncrement(&g_st_opened);
            if (InterlockedCompareExchangePointer((void *volatile *)s, h, NULL)) st_close(h);
        } else switch (x >> 4 & 7) {
        case 0: if ((h = InterlockedExchangePointer((void *volatile *)s, NULL)) != NULL) st_close(h); break;
        case 1: st_close(h); break;   /* it stays there: closed twice, the second time perhaps at the same moment */
        case 2: r = mmioWrite(h, "abc", 3); break;
        case 3: mmioGetInfo(h, &i, 0); break;
        default: r = mmioRead(h, b, 3); break;
        }
        if (r < -1 || r > 3) InterlockedIncrement(&g_st_bad);
    }
    return 0;
}
static void x_mmio_storm(void)
{
    HANDLE t[6];
    int i;
    for (i = 0; i < 6; i++) t[i] = CreateThread(NULL, 0, st_thread, (void *)(LONG_PTR)(i + 1), 0, NULL);
    CHECK(WaitForMultipleObjects(6, t, TRUE, 5000) == 0, "hangs");
    for (i = 0; i < 4; i++) if (g_st_io[i]) st_close(g_st_io[i]);
    CHECK(g_st_closed == g_st_msgs && g_st_closed >= g_st_opened && g_st_opened > 50 && !g_st_bad, "%ld opened, %ld closed, MMIOM_CLOSE %ld, %ld bad", g_st_opened, g_st_closed, g_st_msgs, g_st_bad);
}
static void x_close_mmio_end(void)      /* recorded on Windows 11: the thread ended inside the procedure, mmioClose gives 0 */
{
    MMIOINFO i;
    HANDLE t;
    DWORD c = 0;
    memset(&i, 0, sizeof i); i.pIOProc = io_ends;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    t = CreateThread(NULL, 0, io_thread, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(t, 3000) && GetExitCodeThread(t, &c) && c == 3, "%lu", c);
    CHECK(soon(io_close) && !R->other_ret, "mmioClose: back %ld, %ld", R->other_back, (long)R->other_ret);
}
static void x_close_mmio(void)
{
    MMIOINFO i;
    MMRESULT r = 0;
    char b[4], big[16];
    int k;
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    g_raise = 2;
    CHECK(jump_out(jump_read) && !(r = mmioClose(g_io, 0)), "mmioClose: %u", r);
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    g_raise = 2;
    CHECK(jump_out(jump_read_near) && !(r = close_deeper()), "mmioClose, deeper than the jump: %u", r);
    CHECK((r = mmioClose(g_io, 0)) == MMSYSERR_INVALHANDLE, "once more: %u", r);
    for (k = 0; k < 3; k++) {   /* no buffer; its own buffer; closed while the read seeks. What the read returns is not recorded */
        memset(&i, 0, sizeof i); i.pIOProc = io_self;
        g_io = mmioOpenW(NULL, &i, MMIO_READ | (k ? MMIO_ALLOCBUF : 0));
        if (k == 2) mmioSeek(g_io, 100, SEEK_SET);
        g_self = 99; g_io_closed = g_io_after = 0;
        mmioRead(g_io, big, sizeof big);
        CHECK(!g_self && g_io_closed == 1 && !g_io_after, "closed inside, %d: %u, MMIOM_CLOSE %ld, %ld calls after it", k, g_self, g_io_closed, g_io_after);
        CHECK((r = mmioClose(g_io, 0)) == MMSYSERR_INVALHANDLE, "closed inside, %d: %u", k, r);
    }
    /* a call of another fiber of the thread is in progress (recorded: q1440.mmio2.mmioClose_in_another_fiber.*) */
    g_closer[0] = ConvertThreadToFiber(NULL); g_closer[1] = CreateFiber(0, close_fiber, NULL);
    i.pIOProc = io_switch;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    io_read(b);
    CHECK(!g_fiber_closed && (r = mmioClose(g_io, 0)) == MMSYSERR_INVALHANDLE, "another fiber: %u, then %u", g_fiber_closed, r);
    /* a call that began on this thread and ended on another one (recorded: the close waits for nobody) */
    g_closer[1] = CreateFiber(0, read_fiber, NULL);
    i.pIOProc = io_moves;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    SwitchToFiber(g_closer[1]);
    CHECK(!WaitForSingleObject(CreateThread(NULL, 0, finish_fiber, NULL, 0, NULL), 3000), "the fiber on another thread");
    CHECK(!(r = mmioClose(g_io, 0)), "after a fiber that moved: %u", r);
}
static void x_close_acm(void)
{
    MMRESULT r = acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION);
    g_raise = 2;
    CHECK(!r && jump_out(jump_acm) && !(r = acmDriverRemove(g_acm, 0)), "acmDriverRemove: %u", r);
}
static void x_close_acm_inside(void)     /* (in a message after acmDriverAdd returned: inferred) */
{
    MMRESULT r = acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_self, 0, ACM_DRIVERADDF_FUNCTION);
    CHECK(!r, "acmDriverAdd: %u", r);
    jump_acm();
    if (g_self) CHECK(!(r = acmDriverRemove(g_acm, 0)), "acmDriverRemove: %u, %u", g_self, r);
}
/* recorded on Windows 11 (run16 p5_sweep169, q1440.acm.*, x64 = x86): acmDriverRemove during a message of the driver's procedure */
static UINT g_acm_at;
static int g_acm_other, g_acm_waits, g_acm_busy;
static LONGLONG g_acm_in;
static char g_acm_log[120];
static LRESULT CALLBACK acm_row(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b)
{
    (void)id; (void)a; (void)b;
    if (m == 0x6016 || m == 8 || m == 0x600B) return 0;   /* (Windows also asks for these when the driver is added) */
    sprintf(g_acm_log + strlen(g_acm_log), " %x", m);
    if (m == g_acm_at) {
        g_acm_at = 0; g_acm = h;
        if (!g_acm_other) g_acm_in = acmDriverRemove(h, 0);
        else g_acm_in = soon_ms(acm_remove, g_acm_waits ? 300 : 5000) ? R->other_ret : -99;
        strcat(g_acm_log, ")");
    }
    return m == 0x600A ? MMSYSERR_NOERROR : 1;
}
static void x_acm_remove_rows(void)
{
    static const struct { UINT at; int in[2]; int after[2]; const char *log; } w[] = {   /* in, after: from this thread, from another one */
        { 1, { 5, 5 }, { 0, 0 }, " 1) 2 3 600a 600a 3 4 4 5 6" }, { 2, { 5, 5 }, { 0, 0 }, " 1 2) 3 600a 600a 3 4 4 5 6" }, { 3, { 5, 5 }, { 0, 0 }, " 1 2 3) 600a 600a 3 4 4 5 6" },
        { 0x600A, { 5, 5 }, { 0, 0 }, " 1 2 3 600a) 600a 3 4 4 5 6" }, { 4, { 4, 4 }, { 0, 0 }, " 1 2 3 600a 600a 3 4) 4 5 6" },
        { 5, { 0, -99 }, { 5, 0 }, " 1 2 3 600a 600a 3 4 4 5) 6" }, { 6, { 0, -99 }, { 5, 0 }, " 1 2 3 600a 600a 3 4 4 5 6)" },
    };
    static ACMDRIVERDETAILSW d;
    int i;
    for (i = 0; i < 14; i++) {
        MMRESULT add, ask, open, busy, close, gone, again;
        HACMDRIVERID h = NULL, of = NULL;
        HACMDRIVER had = NULL;
        g_acm_other = i & 1; g_acm_waits = w[i / 2].in[1] == -99; g_acm_at = w[i / 2].at; g_acm_in = -77; g_acm_log[0] = 0;
        add = acmDriverAddW(&h, GetModuleHandleW(NULL), (LPARAM)acm_row, 0, ACM_DRIVERADDF_FUNCTION);
        d.cbStruct = sizeof d;
        ask = acmDriverDetailsW(h, &d, 0);
        open = acmDriverOpen(&had, h, 0);
        CHECK(!acmDriverID((HACMOBJ)had, &of, 0) && of == h, "%x: acmDriverID %p, not %p", w[i / 2].at, of, h);
        busy = acmDriverRemove(h, 0);
        close = acmDriverClose(had, 0);
        gone = acmDriverRemove(h, 0);
        again = acmDriverRemove(h, 0);
        CHECK(!add && !ask && !open && busy == MMSYSERR_ALLOCATED && !close && g_acm_in == w[i / 2].in[i & 1] && (int)gone == w[i / 2].after[i & 1] && again == MMSYSERR_INVALHANDLE,
              "in %x, %d: %u %u %u, open: %u, %u, inside %ld, acmDriverRemove %u, again %u", w[i / 2].at, i & 1, add, ask, open, busy, close, (long)g_acm_in, gone, again);
        CHECK(!strcmp(g_acm_log, i == 10 ? " 1 2 3 600a 600a 3 4 4 5 4 5 6)" : i == 12 ? " 1 2 3 600a 600a 3 4 4 5 6 4 5 6)" : w[i / 2].log), "in %x, %d:%s", w[i / 2].at, i & 1, g_acm_log);
        if (g_acm_other && g_acm_in == -99) { CHECK(back_soon() && R->other_ret == MMSYSERR_INVALHANDLE, "the other thread: back %ld, %ld", R->other_back, (long)R->other_ret); }
    }
}
/* longjmp of Microsoft's static C runtime out of a callback: another thread's close goes on (bug, x86: nobody heard of the jump,
 * it waited for good), and so does the call around it, whose state stays */
static void (*g_ms_go)(void);
static int g_ms_left;
static LRESULT CALLBACK ms_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    DPI_AWARENESS_CONTEXT c = GetThreadDpiAwarenessContext();
    if (m != WM_APP) return DefWindowProcW(h, m, w, l);
    g_raise = 4;
    g_ms_left = ms_out(g_ms_go) && AreDpiAwarenessContextsEqual(c, GetThreadDpiAwarenessContext());
    return 0;
}
static void x_close_ms_jump(void)
{
    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } s;
    void (*const go[])(void) = { jump_acm, jump_ip, jump_etw };
    LONGLONG (*const end[])(void) = { acm_remove, ip_cancel, etw_unregister };
    DPI_AWARENESS_CONTEXT before = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    HWND h = window_of(ms_wnd, L"msjump", NULL);
    int i;
    for (i = 0; i < 6; i++) {
        if (i % 3 == 0) CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
        if (i % 3 == 2) {
            memset(&s, 0, sizeof s);
            s.p.Wnode.BufferSize = sizeof s; s.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID; s.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            CHECK(!StartTraceW(&g_sess, L"q98ms", &s.p) && !EventRegister(&g_prov[0], on_enable, NULL, &g_reg), "StartTrace, EventRegister");
        }
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
        g_ms_go = go[i % 3];
        if (i < 3) { g_raise = 4; g_ms_left = ms_out(g_ms_go); } else { g_ms_left = 0; SendMessageW(h, WM_APP, 0, 0); }
        CHECK(g_ms_left && AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), DPI_AWARENESS_CONTEXT_UNAWARE), "%d: left %d, %p", i, g_ms_left, GetThreadDpiAwarenessContext());
        CHECK(soon(end[i % 3]) && !R->other_ret, "%d: back %ld, %ld", i, R->other_back, (long)R->other_ret);
        if (i % 3 == 2) ControlTraceW(g_sess, NULL, &s.p, EVENT_TRACE_CONTROL_STOP);
    }
    SetThreadDpiAwarenessContext(before);
}
/* a jump that stays inside a callback, with a frame handler of the program between setjmp and longjmp: the API call around it goes on
 * and puts back its state once (bug, x86: the jump ended it; LdrEnumerateLoadedModules freed its list twice) */
static void boom_arg(void *p) { (void)p; boom(); }
static void boom_framed(void) { struct node n = { NULL, NULL, 0, 0, 0 }; seh_call(boom_arg, NULL, &n); }
static int g_within, g_no_jump;
static void jump_framed(void) { g_within++; g_raise = 4; g_ms_left = ms_out(boom_framed); CHECK(g_ms_left, "no jump"); }
static void WINAPI module_jumps(void *e, void *n, BOOLEAN *stop) { (void)e; (void)stop; ++*(int *)n; jump_framed(); }
static LRESULT CALLBACK wnd_jumps(HWND h, UINT m, WPARAM w, LPARAM l)
{
    DPI_AWARENESS_CONTEXT c = GetThreadDpiAwarenessContext();
    if (m != WM_APP) return DefWindowProcW(h, m, w, l);
    jump_framed();
    CHECK(AreDpiAwarenessContextsEqual(c, GetThreadDpiAwarenessContext()), "in the window procedure: %p, not %p", GetThreadDpiAwarenessContext(), c);
    return 0;
}
static int CALLBACK record_jumps(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l) { (void)l; if (!g_no_jump) jump_framed(); PlayEnhMetaFileRecord(d, t, r, n); return 1; }
static LRESULT CALLBACK io_jumps(LPSTR info, UINT m, LPARAM a, LPARAM b) { (void)info; (void)a; if (m == MMIOM_READ) jump_framed(); return m == MMIOM_READ ? b : 0; }
static void x_jump_within(void)
{
    LONG (NTAPI *modules)(ULONG, void *, void *) = GET(L"ntdll", "LdrEnumerateLoadedModules");
    DPI_AWARENESS_CONTEXT before = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2), want;
    HWND h = window_of(wnd_jumps, L"within", NULL);
    HDC e = CreateEnhMetaFileW(NULL, NULL, NULL, NULL), d = CreateCompatibleDC(NULL);
    HENHMETAFILE emf;
    RECT r = { 0, 0, 20, 20 };
    MSG m = { 0 };
    MMIOINFO i;
    HMMIO io;
    char b[4];
    int k, n = 0, x, y, black[2] = { 0, 0 };
    CHECK(!modules(0, (void *)module_jumps, &n) && n > 2 && g_within == n, "LdrEnumerateLoadedModules: %d modules, %d jumps", n, g_within);
    CHECK(soon(a_modules) && !R->other_ret, "LdrEnumerateLoadedModules on another thread: %ld", (long)R->other_ret);
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    want = GetThreadDpiAwarenessContext();
    m.hwnd = h; m.message = WM_APP;
    for (k = 0; k < 2; k++) {
        g_within = 0;
        if (k) DispatchMessageW(&m); else SendMessageW(h, WM_APP, 0, 0);
        CHECK(g_within == 1 && AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), want), "after %s: %p, not %p", k ? "DispatchMessage" : "SendMessage", GetThreadDpiAwarenessContext(), want);
    }
    SetThreadDpiAwarenessContext(before);
    SelectObject(e, GetStockObject(BLACK_BRUSH));
    Rectangle(e, 5, 5, 15, 15);
    emf = CloseEnhMetaFile(e);
    SelectObject(d, CreateBitmap(20, 20, 1, 32, NULL));
    for (k = 0; k < 2; k++) {
        g_no_jump = !k;
        PatBlt(d, 0, 0, 20, 20, WHITENESS);
        CHECK(EnumEnhMetaFile(d, emf, record_jumps, NULL, &r), "EnumEnhMetaFile");
        for (y = 0; y < 20; y++) for (x = 0; x < 20; x++) black[k] += !GetPixel(d, x, y);
    }
    CHECK(black[0] && black[1] == black[0], "EnumEnhMetaFile: %d black pixels, with a jump %d", black[0], black[1]);
    memset(&i, 0, sizeof i); i.pIOProc = io_jumps;
    io = mmioOpenW(NULL, &i, MMIO_READ);
    for (k = 0; k < 3; k++) CHECK(mmioRead(io, b, 4) == 4, "mmioRead %d", k);
    CHECK(!mmioClose(io, 0) && mmioClose(io, 0) == MMSYSERR_INVALHANDLE, "mmioClose");
}
/* a jump that nobody reports and that leaves fs:0 as it was in the callback (32-bit MinGW programs whose C++ exceptions are such
 * jumps): the next exceptions still find the program's handlers (bug, x86: they followed what was left of the ended call) */
static __attribute__((noinline)) int jump_bare(void (*f)(void)) { if (!__builtin_setjmp(g_jb)) { f(); return 0; } return 1; }
static HWND g_stale;
static LRESULT CALLBACK stale_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP || m == WM_WINDOWPOSCHANGING) boom();
    return DefWindowProcW(h, m, w, l);
}
static void stale_send(void) { SendMessageW(g_stale, WM_APP, 0, 0); }
static void stale_pos(void) { static int n; SetWindowPos(g_stale, NULL, 0, 0, 50 + ++n, 60, SWP_NOZORDER | SWP_NOACTIVATE); }
static void stale_pos_arg(void *p) { (void)p; stale_pos(); }
static DWORD WINAPI stale_sender(void *h) { DWORD_PTR r; SendMessageTimeoutW((HWND)h, WM_APP, 0, 0, SMTO_NORMAL, 3000, &r); return 0; }
static void sent_to(HWND h)
{
    HANDLE t = CreateThread(NULL, 0, stale_sender, h, 0, NULL);
    MSG m;
    while (MsgWaitForMultipleObjects(1, &t, FALSE, 3000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) PeekMessageW(&m, NULL, WM_USER, WM_USER, PM_REMOVE);
}
static void stale_sent(void) { sent_to(g_stale); }
static void stale_read(void) { char b[4]; mmioRead(g_io, b, 4); }
enum { AFTER_TRASH = 1, AFTER_CALLS = 2, AFTER_OWN = 4, AFTER_DEEP = 8, AFTER_JUMP = 16, AFTER_FRAMES = 32, AFTER_ALL = 64 };   /* what the program does between the jump and the exception */
enum { NEXT_FAR, NEXT_NEAR, NEXT_START, NEXT_END, NEXT_LIVE };   /* what lies where the gone record was (raise_framed) */
struct stale { void (*f)(void); int after, kind, odd; ULONG_PTR live, end[2]; };
static struct stale *g_stale_now;
static int g_met;
static void stale_own(struct node *n) { (void)n; g_within++; }
static __attribute__((noinline)) void raise_deep(void) { volatile char b[4000]; size_t i; for (i = 0; i < sizeof b; i++) b[i] = 0; do_raise(NULL); }
/* ... where the gone record was there are saved registers and return addresses now: a frame pointer 32 bytes on, or 8, which meets the
 * place of another gone record; the start of a function behind a pointer to what is no record; -1; the address of the program's own
 * record (bug, x86: these counted as a record of the program, and the return address was called. The first came to light by luck) */
__attribute__((used)) int __cdecl no_handler_c(void)
{
    CHECK(0, "a return address was called as a handler: arrangement %d, odd %d, after %d", g_stale_now->kind, g_stale_now->odd, g_stale_now->after);
    fflush(stdout);
    ExitProcess(0xBAD);
}
extern char no_handler[], no_handler_start[];   /* behind a call; not */
#ifdef __i386__
__asm__(".text\n\tcall _no_handler_c\n_no_handler:\n\tcall _no_handler_c\n\t.space 16, 0x90\n_no_handler_start:\n\tjmp _no_handler_c\n");
#else
__asm__(".text\n\tcall no_handler_c\nno_handler:\n\tcall no_handler_c\n\t.space 16, 0x90\nno_handler_start:\n\tjmp no_handler_c\n");
#endif
static __attribute__((noinline)) void raise_framed(struct stale *s)
{
    ULONG_PTR volatile b[1000];
    int i;
#ifdef __i386__
    ULONG_PTR at = __readfsdword(0);
    if (at - (ULONG_PTR)b >= sizeof b) at = *(ULONG_PTR *)at;   /* the record of the handler made after the jump: what follows it */
    if (at - (ULONG_PTR)b < sizeof b - 80 && ((at - (ULONG_PTR)b) / 4 & 1) == (ULONG_PTR)s->odd) g_met |= 1 << s->kind;
#endif
    for (i = 0; i < 1000; i++)
        if ((i ^ s->odd) & 1) b[i] = (ULONG_PTR)(s->kind == NEXT_START ? no_handler_start : no_handler);
        else b[i] = s->kind == NEXT_START ? (ULONG_PTR)s->end : s->kind == NEXT_END ? (ULONG_PTR)-1 : s->kind == NEXT_LIVE ? s->live : i < 990 ? (ULONG_PTR)&b[i + (s->kind == NEXT_NEAR ? 2 : 8)] : 0;
    do_raise(NULL);
}
static void stale_then(void *p)
{
    struct stale *s = p;
    if (s->after & AFTER_FRAMES) raise_framed(s);
    if (s->after & AFTER_DEEP) raise_deep();
    if (s->after & AFTER_CALLS) { s->f(); s->f(); }
    do_raise(NULL);
}
static void stale_raise(void *p)
{
    struct stale *s = p;
    struct node own = { NULL, stale_own, 0, 0, 0 }, mine = { take, NULL, 0, 0, 0 };
#ifdef __i386__
    s->live = __readfsdword(0);
#endif
    g_raise = 2;
    CHECK(jump_bare(s->f), "no jump");
    if (s->after & AFTER_JUMP) { g_raise = 2; CHECK(jump_bare(s->f), "no jump"); }
    if (s->after & AFTER_TRASH) old_stack_gone();
    if (s->after & AFTER_CALLS) { s->f(); s->f(); }
    g_within = 0;
    if (s->after & AFTER_OWN) {   /* a handler of its own that is made after the jump takes one, a second one lets it pass */
        CHECK(seh_call(stale_then, s, &mine) == 1 && mine.code == CODE, "own handler: %#lx", mine.code);
        seh_call(stale_then, s, &own);
    } else stale_then(s);
    CHECK(0, "went on");
}
static void stale_kinds(void (*f)(void), int first, int last)
{
    struct stale s = { f, 0, 0, 0, 0, { 0, 0 } };
#ifdef __i386__
    DWORD list = __readfsdword(0);
#endif
    g_stale_now = &s;
    for (; s.after < AFTER_ALL; s.after++)
        for (s.kind = first; s.kind <= last; s.kind++)
            for (s.odd = 0; s.odd < 2; s.odd++) {
                struct node n = { take, NULL, 0, 0, 0 };
                if (!(s.after & AFTER_FRAMES) && (s.kind || s.odd)) continue;
                CHECK(seh_call(stale_raise, &s, &n) == 1 && n.asked == 1 && n.code == CODE && g_within == !!(s.after & AFTER_OWN), "%d, %d, %d: asked %ld, %#lx, __finally %d", s.after, s.kind, s.odd, n.asked, n.code, g_within);
#ifdef __i386__
                CHECK(__readfsdword(0) == list, "%d: fs:0 %#lx, not %#lx", s.after, __readfsdword(0), list);
#endif
            }
}
static void stale_chain(void (*f)(void)) { stale_kinds(f, NEXT_FAR, NEXT_START); }
static void stale_window(void) { g_stale = window_of(stale_wnd, L"stale", NULL); }
static void stale_dpi(void) { stale_window(); SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); }
static void x_bare_mmio(void)
{
    MMIOINFO i;
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    stale_chain(stale_read);
}
/* recorded on Windows 11 x86 (sweep209, q1440.jump.mmio_procedure.*): the outer handler is reached, and right after the jump fs:0 is
 * the program's own record (bug: it was one of Titania's, of the ended mmioRead) */
static __attribute__((noinline)) void fault_now(void) { *g_bad = 1; }
static void jump_mmio(void *p)
{
    int k = (int)(LONG_PTR)p;
#ifdef __i386__
    DWORD own = __readfsdword(0), now;
#endif
    g_raise = 2;
    CHECK(jump_bare(stale_read), "no jump");
#ifdef __i386__
    now = __readfsdword(0);
    CHECK(now == own, "%d: fs:0 %#lx, the program's own record %#lx", k, now, own);
#endif
    if (k == 1) old_stack_gone();
    if (k == 2) { stale_read(); stale_read(); }
    if (k == 3) fault_now();
    do_raise(NULL);
}
static void x_jump_mmio_rows(void)
{
    MMIOINFO i;
    int k;
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    for (k = 0; k < 4; k++) {   /* raise_at_once, stack_overwritten_before, the_same_calls_again_before, access_violation */
        struct node n = { take, NULL, 0, 0, 0 };
        CHECK(seh_call(jump_mmio, (void *)(LONG_PTR)k, &n) == 1 && n.asked == 1 && n.code == (k == 3 ? STATUS_ACCESS_VIOLATION : CODE), "%d: asked %ld, %#lx", k, n.asked, n.code);
    }
}
/* ... where a gone record was there is { -1, an address on the stack } now, as in the frame of an MSVC C++ function: no record */
static __attribute__((noinline)) void raise_minus(int odd, ULONG_PTR at)
{
    ULONG_PTR volatile b[1000];
    int i;
    for (i = 0; i < 1000; i++) b[i] = (i ^ odd) & 1 ? at : (ULONG_PTR)-1;
    do_raise(NULL);
}
/* ... or { 0, 0 }, as a record that was cleared with its stack, which no handler is asked about (test_main_stack_1440): not this one */
static __attribute__((noinline)) void raise_zero(void)
{
    ULONG_PTR volatile b[1000];
    int i;
    for (i = 0; i < 1000; i++) b[i] = 0;
    do_raise(NULL);
}
static void place_raise(void *p)
{
    int k = (int)(LONG_PTR)p;
    g_raise = 2; CHECK(jump_bare(k & 2 ? stale_send : stale_read), "no jump");
    if (k & 4) raise_zero(); else raise_minus(k & 1, (ULONG_PTR)&k);
}
static void x_bare_place(void)
{
    MMIOINFO i;
    int k;
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    stale_dpi();
    for (k = 0; k < 8; k++) {
        struct node n = { take, NULL, 0, 0, 0 };
        CHECK(seh_call(place_raise, (void *)(LONG_PTR)(7 - k), &n) == 1 && n.asked == 1 && n.code == CODE, "%d: asked %ld, %#lx", 7 - k, n.asked, n.code);
    }
}
/* These four are not Windows' answer: it ENDS the program there, all 20 recorded rows (sweep209, q1440.jump.window_procedure.*,
 * hook_WH_CALLWNDPROC.*, message_sent_by_another_thread.*: exit code E0001234 or C0000005, no handler reached). Here the program
 * goes on, as on Windows with mmio; what they hold on to is that the chain leads to its handler and not into a gone call. */
static void x_bare_send(void) { stale_dpi(); stale_chain(stale_send); }
static void x_bare_pos(void) { stale_window(); stale_chain(stale_pos); }
static void x_bare_sent(void) { stale_window(); stale_chain(stale_sent); }
/* (the rows that lay something else there say so when they met no gone record, else they show nothing) */
static void stale_met(int kinds) { if (sizeof(void *) == 4 && hooked(GET(L"kernel32", "TitaniaSehGuardTest"))) CHECK((g_met & kinds) == kinds, "met %#x, not %#x", g_met, kinds); }
static void x_bare_sent_dpi(void) { stale_dpi(); stale_chain(stale_sent); stale_met(1 << NEXT_FAR | 1 << NEXT_NEAR | 1 << NEXT_START); }
static void x_bare_near(void) { stale_dpi(); stale_kinds(stale_sent, NEXT_NEAR, NEXT_NEAR); stale_met(1 << NEXT_NEAR); }
static void x_bare_end(void) { stale_dpi(); stale_kinds(stale_sent, NEXT_END, NEXT_END); stale_met(1 << NEXT_END); }
static void x_bare_live(void) { stale_dpi(); stale_kinds(stale_sent, NEXT_LIVE, NEXT_LIVE); stale_met(1 << NEXT_LIVE); }
/* ... and an exception in a later callback, of the kernel's kind or not, is judged by that call, not by the one that is gone */
static void x_bare_kinds(void)
{
    MMIOINFO i;
    int k;
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    stale_window();
    for (k = 0; k < 4; k++) {
        struct node n = { take, NULL, 0, 0, 0 };
        char b[4];
        g_raise = 2; CHECK(jump_bare(stale_pos), "no jump");
        if (k & 1) old_stack_gone();
        g_raise = 1;
        if (k & 2) CHECK(seh_call(send_app, g_stale, &n) == 1 && n.code == CODE, "SendMessage: %#lx", n.code);
        else CHECK(seh_call(io_read, b, &n) == 1 && n.code == CODE, "mmioRead: %#lx", n.code);
    }
    g_raise = 2; CHECK(jump_bare(stale_read), "no jump");
    SetUnhandledExceptionFilter(unhandled_ends);
    g_raise = 1;
    { struct node n = { take, NULL, 0, 0, 0 }; seh_call(stale_pos_arg, NULL, &n); }
    CHECK(0, "the program's handler was reached or SetWindowPos went on");
}
/* a jump that nobody reports out of a callback inside another one, which then returns: what the inner call held is put back all the
 * same (bug: the outer call threw it away: acmDriverRemove refused from then on, the window was never painted again, the thread
 * was left in the wrong DPI context, InSendMessage named a message that was gone) */
static void (*g_inner_go)(void);
static int g_inner_jumps;
static void jump_inner(void) { g_raise = 2; g_inner_jumps += jump_bare(g_inner_go); }
static LRESULT CALLBACK io_inner(LPSTR info, UINT m, LPARAM a, LPARAM b) { (void)info; (void)a; if (m == MMIOM_READ) jump_inner(); return m == MMIOM_READ ? b : 0; }
static LRESULT CALLBACK wnd_inner(HWND h, UINT m, WPARAM w, LPARAM l) { if (m != WM_APP) return DefWindowProcW(h, m, w, l); jump_inner(); return 5; }
static HWND g_inner_wnd, g_paint_wnd;
static void inner_paint(void) { MSG m = { 0 }; m.hwnd = g_paint_wnd; m.message = WM_PAINT; DispatchMessageW(&m); }
static void x_jump_inner(void)
{
    static void (*const inner[])(void) = { jump_acm, inner_paint, stale_send, stale_sent };
    DPI_AWARENESS_CONTEXT ctx;
    MMIOINFO i;
    MMRESULT r;
    MSG m;
    int k, o;
    memset(&i, 0, sizeof i); i.pIOProc = io_inner;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    stale_window();
    g_paint_wnd = window(NULL);
    ShowWindow(g_paint_wnd, SW_SHOWNA);
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    g_inner_wnd = window_of(wnd_inner, L"inner", NULL);
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    ctx = GetThreadDpiAwarenessContext();
    for (o = 0; o < 3; o++) for (k = 0; k < 4; k++) {   /* in mmioRead, in a sent message, in another thread's */
        CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
        g_inner_go = inner[k]; g_inner_jumps = 0; g_bm = WM_PAINT;
        InvalidateRect(g_paint_wnd, NULL, TRUE);
        if (o == 0) stale_read(); else if (o == 1) SendMessageW(g_inner_wnd, WM_APP, 0, 0); else sent_to(g_inner_wnd);
        g_bm = 0;
        CHECK(g_inner_jumps == 1, "%d in %d: %d jumps", k, o, g_inner_jumps);
        CHECK(!(r = acmDriverRemove(g_acm, 0)), "%d in %d: acmDriverRemove %u", k, o, r);
        CHECK(PeekMessageW(&m, g_paint_wnd, WM_PAINT, WM_PAINT, PM_NOREMOVE), "%d in %d: no WM_PAINT", k, o);
        CHECK(AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), ctx), "%d in %d: DPI context %p, not %p", k, o, GetThreadDpiAwarenessContext(), ctx);
        CHECK(!InSendMessageEx(NULL), "%d in %d: InSendMessageEx %#lx", k, o, InSendMessageEx(NULL));
        ValidateRect(g_paint_wnd, NULL);
    }
}
/* what a message has to put back, counted in the window procedure: nothing in the window's own DPI context, else one entry; a paint
 * one more, x86 two: its mark as a call of the kernel's (UpdateWindow.WM_PAINT) is an entry there */
static DWORD g_entries;
static LRESULT CALLBACK count_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m != WM_APP && m != WM_PAINT) return DefWindowProcW(h, m, w, l);
    g_entries = undo_entries(0);
    ValidateRect(h, NULL);
    return 0;
}
static void x_entries_built(void)
{
    static const UINT msg[] = { WM_APP, WM_APP, WM_PAINT };   /* sent, dispatched, dispatched */
    HWND h = window_of(count_wnd, L"entries", NULL);
    MSG m = { 0 };
    DWORD i;
    if (!hooked(GET(L"kernel32", "TitaniaSehGuardTest"))) return;
    m.hwnd = h;
    for (i = 0; i < 6; i++) {
        if (i == 3) SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        m.message = msg[i % 3]; g_entries = 99;
        if (i % 3) DispatchMessageW(&m); else SendMessageW(h, m.message, 0, 0);
        CHECK(g_entries == (i >= 3) + (i % 3 == 2 ? 1 + (sizeof(void *) == 4) : 0) && !undo_entries(0), "%lu: %lu entries, %lu afterwards", i, g_entries, undo_entries(0));
    }
}
/* acmDriverRemove waits for a driver's DRV_OPEN, and then the driver is open (bug: it was removed under the HACMDRIVER) */
static int g_acm_opens;
static LRESULT CALLBACK acm_slow_open(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b)
{
    (void)id; (void)a; (void)b;
    if (m == 3 && g_acm_opens) { g_acm_opens = 0; g_acm = h; CHECK(!soon_ms(acm_remove, 100), "acmDriverRemove during DRV_OPEN: %ld", (long)R->other_ret); }
    return m == 0x600A ? MMSYSERR_NOERROR : 1;
}
static void x_acm_remove_open(void)
{
    HACMDRIVERID h = NULL, of = NULL;
    HACMDRIVER had = NULL;
    MMRESULT open, id, close;
    int i;
    CHECK(!acmDriverAddW(&h, GetModuleHandleW(NULL), (LPARAM)acm_slow_open, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
    g_acm_opens = 1;
    open = acmDriverOpen(&had, h, 0);
    for (i = 0; i < 200 && !R->other_back; i++) Sleep(10);
    CHECK(!open && R->other_back && R->other_ret == MMSYSERR_ALLOCATED, "acmDriverOpen %u, acmDriverRemove: back %ld, %ld", open, R->other_back, (long)R->other_ret);
    id = acmDriverID((HACMOBJ)had, &of, 0);
    close = acmDriverClose(had, 0);
    CHECK(!id && of == h && !close && !acmDriverRemove(h, 0), "acmDriverID %u, acmDriverClose %u", id, close);
}
/* ... from the moment DRV_OPEN returned, also while another DRV_OPEN goes on; and inside the waited-for call the driver answers
 * (bug: MMSYSERR_INVALHANDLE until acmDriverRemove gave up, and the DRV_CLOSE of an acmDriverClose got lost) */
static HANDLE g_acm_inside, g_acm_go;
static __thread int t_acm_first, t_acm_second;
static LONG g_acm_closes;
static MMRESULT g_acm_nested;
static LRESULT CALLBACK acm_two_opens(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b)
{
    static ACMDRIVERDETAILSW d;
    (void)a; (void)b;
    if (m == 3 && t_acm_first) { SetEvent(g_acm_inside); WaitForSingleObject(g_acm_go, 5000); }
    if (m == 3 && t_acm_second) {
        CHECK(!soon_ms(acm_remove, 100), "acmDriverRemove during DRV_OPEN: %ld", (long)R->other_ret);
        d.cbStruct = sizeof d;
        g_acm_nested = acmDriverDetailsW(h, &d, 0);
    }
    if (m == 4 && id == 7) InterlockedIncrement(&g_acm_closes);
    return m == 0x600A ? MMSYSERR_NOERROR : m == 0x4001 ? 77 : m == 3 && t_acm_second ? 7 : 1;
}
static DWORD WINAPI acm_first_open(void *p) { HACMDRIVER d = NULL; MMRESULT r; (void)p; t_acm_first = 1; r = acmDriverOpen(&d, g_acm, 0); return r ? r : acmDriverClose(d, 0); }
static void x_acm_open_used(void)
{
    HACMDRIVER had = NULL;
    HANDLE t;
    MMRESULT open, close;
    LRESULT said;
    LONG closes;
    DWORD c = 99;
    int i;
    g_acm_inside = CreateEventW(NULL, FALSE, FALSE, NULL); g_acm_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_two_opens, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
    t = CreateThread(NULL, 0, acm_first_open, NULL, 0, NULL);
    CHECK(!WaitForSingleObject(g_acm_inside, 3000), "the first DRV_OPEN");
    t_acm_second = 1;
    open = acmDriverOpen(&had, g_acm, 0);
    said = acmDriverMessage(had, 0x4001, 0, 0);
    close = acmDriverClose(had, 0);
    closes = g_acm_closes;
    CHECK(!open && !g_acm_nested && said == 77 && !close && closes == 1, "acmDriverOpen %u, acmDriverDetails inside %u, acmDriverMessage %ld, acmDriverClose %u with %ld DRV_CLOSE", open, g_acm_nested, (long)said, close, closes);
    for (i = 0; i < 200 && !R->other_back; i++) Sleep(10);
    CHECK(R->other_back && R->other_ret == MMSYSERR_ALLOCATED, "acmDriverRemove while the first DRV_OPEN goes on: back %ld, %ld", R->other_back, (long)R->other_ret);
    SetEvent(g_acm_go);
    CHECK(!WaitForSingleObject(t, 3000) && GetExitCodeThread(t, &c) && !c && !acmDriverRemove(g_acm, 0), "the first acmDriverOpen: %lu", c);
}
/* two threads that wait for each other: acmDriverRemove inside the driver's message while another thread's waits for that message
 * (bug: both waited for good; that a removal in a call of the driver's gives MMSYSERR_ALLOCATED is recorded, q1440.acm.*) */
static UINT g_twice_at;
static MMRESULT g_twice;
static LRESULT CALLBACK acm_twice(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b)
{
    (void)id; (void)a; (void)b;
    if (m == g_twice_at) { g_twice_at = 0; g_acm = h; CHECK(!soon_ms(acm_remove, 100), "acmDriverRemove during %x: %ld", m, (long)R->other_ret); g_twice = acmDriverRemove(h, 0); }
    return m == 0x600A ? MMSYSERR_NOERROR : 1;
}
static DWORD WINAPI twice_open(void *p) { HACMDRIVER d; (void)p; return acmDriverOpen(&d, g_acm, 0); }
static DWORD WINAPI twice_ask(void *p) { static ACMDRIVERDETAILSW d; (void)p; d.cbStruct = sizeof d; return acmDriverDetailsW(g_acm, &d, 0); }
static void x_acm_remove_twice(void)
{
    int k, i;
    for (k = 0; k < 2; k++) {
        HANDLE t;
        DWORD c = 99;
        CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_twice, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
        g_twice = 99; g_twice_at = k ? 0x600A : 3;
        t = CreateThread(NULL, 0, k ? twice_ask : twice_open, NULL, 0, NULL);
        CHECK(!WaitForSingleObject(t, 2000) && GetExitCodeThread(t, &c) && !c && g_twice == MMSYSERR_ALLOCATED, "%d: the call %#lx, acmDriverRemove in it %u", k, c, g_twice);
        for (i = 0; i < 200 && !R->other_back; i++) Sleep(10);
        CHECK(R->other_back && R->other_ret == (k ? MMSYSERR_NOERROR : MMSYSERR_ALLOCATED), "%d: the other thread's acmDriverRemove: back %ld, %ld", k, R->other_back, (long)R->other_ret);
    }
}
/* the same as thread_ends for a thread that TerminateThread ends in the callback (bug: nothing was given back) */
static DWORD WINAPI stays_in(void *f) { g_raise = 5; ((void (*)(void))f)(); return 0; }
static HANDLE staying(void (*f)(void))
{
    HANDLE t;
    if (!g_in_cb) { g_in_cb = CreateEventW(NULL, FALSE, FALSE, NULL); g_go_cb = CreateEventW(NULL, FALSE, FALSE, NULL); }
    t = CreateThread(NULL, 0, stays_in, (void *)f, 0, NULL);
    CHECK(!WaitForSingleObject(g_in_cb, 3000), "no callback");
    return t;
}
static void end_it(HANDLE t) { CHECK(TerminateThread(t, 7) && !WaitForSingleObject(t, 3000), "TerminateThread"); CloseHandle(t); }
static void x_thread_killed(void)
{
    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } s;
    void (*const go[])(void) = { jump_acm, jump_ip, jump_etw };
    LONGLONG (*const end[])(void) = { acm_remove, ip_cancel, etw_unregister };
    int i;
    memset(&s, 0, sizeof s);
    s.p.Wnode.BufferSize = sizeof s; s.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID; s.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    CHECK(!StartTraceW(&g_sess, L"q98kill", &s.p) && !EventRegister(&g_prov[0], on_enable, NULL, &g_reg), "StartTrace, EventRegister");
    CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
    for (i = 0; i < 3; i++) {
        end_it(staying(go[i]));
        CHECK(soon(end[i]) && !R->other_ret, "%d: back %ld, %ld", i, R->other_back, (long)R->other_ret);
    }
    ControlTraceW(g_sess, NULL, &s.p, EVENT_TRACE_CONTROL_STOP);
}
/* ... at any place of the call: what it holds is given back once, not never and not twice */
static HACMDRIVER g_said;
static DWORD WINAPI says(void *p) { (void)p; for (;;) acmDriverMessage(g_said, 0x4001, 0, 0); }
static void x_kill_storm(void)
{
    DWORD t0 = GetTickCount();
    int n;
    for (n = 0; n < 300 && GetTickCount() - t0 < 2000; n++) {
        HANDLE t;
        CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION) && !acmDriverOpen(&g_said, g_acm, 0), "acmDriverOpen");
        t = CreateThread(NULL, 0, says, NULL, 0, NULL);
        Sleep(1);
        end_it(t);
        CHECK(!acmDriverClose(g_said, 0), "acmDriverClose");
        if (!soon(acm_remove) || R->other_ret) { CHECK(0, "round %d: acmDriverRemove: back %ld, %ld", n, R->other_back, (long)R->other_ret); break; }
    }
    CHECK(n >= 50, "only %d rounds", n);
}
/* the thread that ends is the one that waits in acmDriverRemove (bug: the driver could not be removed any more) */
static DWORD WINAPI removes(void *p) { (void)p; return acmDriverRemove(g_acm, 0); }
static void x_remover_killed(void)
{
    HANDLE in, t;
    CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
    in = staying(jump_acm);
    t = CreateThread(NULL, 0, removes, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT, "acmDriverRemove did not wait");
    end_it(t);
    SetEvent(g_go_cb);
    CHECK(!WaitForSingleObject(in, 3000), "acmDriverDetails");
    CHECK(soon(acm_remove) && !R->other_ret, "acmDriverRemove: back %ld, %ld", R->other_back, (long)R->other_ret);
}
/* ---- stacks that the program switches by hand (boost.context, libco): registers, x86 fs:0, and of the TEB's bounds all, none or
 * only StackBase and StackLimit. A call that returns or is left ends what is below it on its own stack, never what is in progress
 * on another one (bug: it ended that too: acmDriverRemove waited for good, x86: the program's handler was out of the chain) */
struct co { void *sp, *base, *limit, *alloc, *seh; };
static struct co g_co[2];
static int g_tib;
#define TEB_AT(o) (*(void *volatile *)((char *)NtCurrentTeb() + (o)))
#ifdef __i386__
enum { T_BASE = 4, T_LIMIT = 8, T_ALLOC = 0xE0C, CO_REGS = 4 };
__attribute__((naked, noinline)) static void co_switch(void **save, void *to) { __asm__("pushl %ebp\n\tpushl %ebx\n\tpushl %esi\n\tpushl %edi\n\tmovl 20(%esp), %eax\n\tmovl 24(%esp), %ecx\n\tmovl %esp, (%eax)\n\tmovl %ecx, %esp\n\tpopl %edi\n\tpopl %esi\n\tpopl %ebx\n\tpopl %ebp\n\tret"); }
#else
enum { T_BASE = 8, T_LIMIT = 16, T_ALLOC = 0x1478, CO_REGS = 28 };
__attribute__((naked, noinline)) static void co_switch(void **save, void *to) {
    __asm__(
        "pushq %rbp\n\tpushq %rbx\n\tpushq %rsi\n\tpushq %rdi\n\t"
        "pushq %r12\n\tpushq %r13\n\tpushq %r14\n\tpushq %r15\n\t"
        "subq $160, %rsp\n\t"
        "movups %xmm6, 0(%rsp)\n\tmovups %xmm7, 16(%rsp)\n\t"
        "movups %xmm8, 32(%rsp)\n\tmovups %xmm9, 48(%rsp)\n\t"
        "movups %xmm10, 64(%rsp)\n\tmovups %xmm11, 80(%rsp)\n\t"
        "movups %xmm12, 96(%rsp)\n\tmovups %xmm13, 112(%rsp)\n\t"
        "movups %xmm14, 128(%rsp)\n\tmovups %xmm15, 144(%rsp)\n\t"
        "movq %rsp, (%rcx)\n\t"
        "movq %rdx, %rsp\n\t"
        "movups 144(%rsp), %xmm15\n\tmovups 128(%rsp), %xmm14\n\t"
        "movups 112(%rsp), %xmm13\n\tmovups 96(%rsp), %xmm12\n\t"
        "movups 80(%rsp), %xmm11\n\tmovups 64(%rsp), %xmm10\n\t"
        "movups 48(%rsp), %xmm9\n\tmovups 32(%rsp), %xmm8\n\t"
        "movups 16(%rsp), %xmm7\n\tmovups 0(%rsp), %xmm6\n\t"
        "addq $160, %rsp\n\t"
        "popq %r15\n\tpopq %r14\n\tpopq %r13\n\tpopq %r12\n\t"
        "popq %rdi\n\tpopq %rsi\n\tpopq %rbx\n\tpopq %rbp\n\tret");
}
#endif
static __attribute__((noinline)) void co_go(int to)   /* 1: to the coroutine, 0: back */
{
    struct co *a = &g_co[!to], *b = &g_co[to];
    a->base = TEB_AT(T_BASE); a->limit = TEB_AT(T_LIMIT); a->alloc = TEB_AT(T_ALLOC);
    if (g_tib != 1) { TEB_AT(T_BASE) = b->base; TEB_AT(T_LIMIT) = b->limit; }
    if (!g_tib) TEB_AT(T_ALLOC) = b->alloc;
#ifdef __i386__
    a->seh = (void *)__readfsdword(0); __writefsdword(0, (DWORD)b->seh);
#endif
    co_switch(&a->sp, b->sp);
}
static void *co_make_on(char *s, void (*f)(void))
{
    void **t = (void **)(s + 0x3F000) - CO_REGS - (sizeof *t == 8 ? 4 : 2);   /* (the function starts at 16 n - 4 or - 8) */
    memset(t, 0, CO_REGS * sizeof *t);
    t[CO_REGS] = (void *)f;
    g_co[1].sp = t; g_co[1].base = s + 0x40000; g_co[1].limit = g_co[1].alloc = s; g_co[1].seh = (void *)-1;
    return s;
}
static void *co_make(void (*f)(void), int low)
{
    char *s = VirtualAlloc(low ? (void *)0x20000000 : NULL, 0x40000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(s != NULL, "VirtualAlloc");
    return co_make_on(s, f);
}
static LRESULT CALLBACK co_acm(DWORD_PTR id, HACMDRIVERID h, UINT m, LPARAM a, LPARAM b)
{
    (void)id; (void)h; (void)a; (void)b;
    if (m == 0x4001) co_go(0);
    if (m == 0x4002) co_go(1);
    if (m == 0x4003) do_raise(NULL);
    return m == 0x600A ? MMSYSERR_NOERROR : 1;
}
static HACMDRIVER g_co_drv[2];
static void co_say(void) { acmDriverMessage(g_co_drv[1], 0x4001, 0, 0); for (;;) co_go(0); }
static void co_say_raise(void *p) { (void)p; acmDriverMessage(g_co_drv[0], 0x4003, 0, 0); }
static void x_stacks(void)
{
    HACMDRIVERID id[2];
    int k, i;
    for (k = 0; k < 12; k++) {   /* bounds, where the stack is, how the outer call ends: it returns, an exception leaves it */
        struct node n = { take, NULL, 0, 0, 0 };
        void *stack;
        for (i = 0; i < 2; i++) CHECK(!acmDriverAddW(&id[i], GetModuleHandleW(NULL), (LPARAM)co_acm, 0, ACM_DRIVERADDF_FUNCTION) && !acmDriverOpen(&g_co_drv[i], id[i], 0), "acmDriverOpen");
        g_tib = k % 3;
        stack = co_make(co_say, k / 3 % 2);
        co_go(1);   /* the second driver's message is in progress there */
        if (k < 6) CHECK(acmDriverMessage(g_co_drv[0], 0x4002, 0, 0) == 1, "acmDriverMessage");
        else CHECK(seh_call(co_say_raise, NULL, &n) == 1 && n.code == CODE, "%#lx", n.code);
        for (i = 0; i < 2; i++) {
            CHECK(!acmDriverClose(g_co_drv[i], 0), "acmDriverClose");
            g_acm = id[i];
            if (i && k >= 6) {
                CHECK(!soon_ms(acm_remove, 50), "%d: acmDriverRemove did not wait for the other stack's call", k);
                co_go(1);
                CHECK(back_soon() && !R->other_ret, "%d: acmDriverRemove afterwards: back %ld, %ld", k, R->other_back, (long)R->other_ret);
            } else CHECK(soon(acm_remove) && !R->other_ret, "%d: acmDriverRemove %d: back %ld, %ld", k, i, R->other_back, (long)R->other_ret);
        }
        VirtualFree(stack, 0, MEM_RELEASE);
    }
}
static int g_co_caught;
static LRESULT CALLBACK co_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if (m != WM_APP) return DefWindowProcW(h, m, w, l); co_go((int)w); return 0; }
static void co_send(void *p) { (void)p; SendMessageW(g_stale, WM_APP, 0, 0); do_raise(NULL); }
static void co_catch(void) { struct node n = { take, NULL, 0, 0, 0 }; g_co_caught = seh_call(co_send, NULL, &n) && n.code == CODE; for (;;) co_go(0); }
static void x_stacks_seh(void)   /* (not without bounds in the TEB: an exception on such a stack finds no handler on Windows either) */
{
    int k;
    g_stale = window_of(co_wnd, L"costack", NULL);
    for (k = 0; k < 4; k++) {
        void *stack;
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        g_co_caught = 0; g_tib = k & 1 ? 2 : 0;
        stack = co_make(co_catch, k / 2);
        co_go(1);
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);   /* (the window procedure over there runs in the window's) */
        SendMessageW(g_stale, WM_APP, 1, 0);
        CHECK(g_co_caught, "%d: the coroutine's own handler was not reached", k);
        VirtualFree(stack, 0, MEM_RELEASE);
    }
}
/* ... and what the API does with an exception out of a callback holds for each stack by itself (bug, x64: the call that returned on
 * one stack ended it for the calls in progress on the other one: a TIMERPROC's exception killed the program) */
static MSG g_co_msg[2];
static int g_co_late;
static void CALLBACK co_timer(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)t;
    if (id == g_co_msg[0].wParam) { co_go(1); if (!g_co_late) do_raise(NULL); }
    else if (g_co_late) { co_go(0); do_raise(NULL); }
}
static void co_dispatch(void) { DispatchMessageW(&g_co_msg[1]); g_co_caught = 1; for (;;) co_go(0); }
static void x_stacks_timer(void)
{
    int k, i;
    for (i = 0; i < 2; i++) { UINT_PTR t = SetTimer(NULL, 0, 10, co_timer); do GetMessageW(&g_co_msg[i], NULL, WM_TIMER, WM_TIMER); while (g_co_msg[i].wParam != t); }
    for (k = 0; k < 8; k++) {   /* whose TIMERPROC raises after the other stack's returned, bounds, where the stack is */
        void *stack;
        g_co_late = k & 1; g_tib = k & 2; g_co_caught = 0;
        stack = co_make(co_dispatch, k / 4);
        DispatchMessageW(&g_co_msg[0]);
        CHECK(g_co_caught == !g_co_late, "%d: DispatchMessage there: %d", k, g_co_caught);
        co_go(1);
        CHECK(g_co_caught && R->veh.n == k + 1, "%d: %d, %ld exceptions", k, g_co_caught, R->veh.n);
        VirtualFree(stack, 0, MEM_RELEASE);
    }
}
/* ... also when coroutines were given up inside a callback, some with their stacks (bug, x64: the 65th call had no guard, its exception
 * ended the program); a call that waits on its own stack all the while is found as well */
static void x_stacks_given_up(void)
{
    struct co waits;
    void *stack, *gone[160];
    int i;
    for (i = 0; i < 2; i++) { UINT_PTR t = SetTimer(NULL, 0, 10, co_timer); do GetMessageW(&g_co_msg[i], NULL, WM_TIMER, WM_TIMER); while (g_co_msg[i].wParam != t); }
    g_co_late = 1; g_tib = 0; g_co_caught = 0;
    stack = co_make(co_dispatch, 0);
    co_go(1);
    waits = g_co[1];
    for (i = 0; i < 160; i++) {
        gone[i] = co_make(co_dispatch, 0);
        co_go(1);
        if (i > 60 && i & 1) { VirtualFree(gone[i - 60], 0, MEM_RELEASE); VirtualFree(gone[i - 61], 0, MEM_RELEASE); }
    }
    g_co_late = 0;
    co_make(co_dispatch, 0);
    DispatchMessageW(&g_co_msg[0]);
    CHECK(R->veh.n == 1 && g_co_caught, "%ld exceptions, %d", R->veh.n, g_co_caught);
    g_co_caught = 0; g_co[1] = waits;
    co_go(1);
    CHECK(R->veh.n == 2 && g_co_caught, "the one that waited: %ld exceptions, %d", R->veh.n, g_co_caught);
    /* stacks used again and again: the entries of the calls that were there before go (bug: the list grew for ever, and each exception
     * looked through all of it) */
    g_co_late = 1;
    for (i = 0; i < 1000; i++) { co_make_on(gone[158 + i % 2], co_dispatch); co_go(1); }
#ifdef __x86_64__
    {
        DWORD (WINAPI *test)(void *, void *, DWORD) = GET(L"kernel32", "TitaniaSehGuardTest");
        CHECK(!hooked(test) || test(NULL, (void *)4, 0x7E57000A) <= 256, "%lu entries", test(NULL, (void *)4, 0x7E57000A));
    }
#endif
    for (i = 100; i < 160; i++) VirtualFree(gone[i], 0, MEM_RELEASE);
    VirtualFree(stack, 0, MEM_RELEASE);
}
static HWND g_co_moved;
static LRESULT CALLBACK co_pos_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_WINDOWPOSCHANGING && h == g_co_moved && g_co_late) co_go(0);
    if (m == WM_WINDOWPOSCHANGING && h == g_stale) { co_go(1); do_raise(NULL); }   /* the call over there, older than this one, returned */
    return DefWindowProcW(h, m, w, l);
}
static void co_pos(void) { SetWindowPos(g_co_moved, NULL, 0, 0, 30, 30, SWP_NOZORDER); g_co_caught = 1; for (;;) co_go(0); }
static void x_stacks_kernel(void)
{
    struct node n = { take, NULL, 0, 0, 0 };
    HWND h = window_of(co_pos_wnd, L"copos", NULL);
    g_co_moved = window_of(co_pos_wnd, L"copos", NULL);
    g_stale = h;
    co_make(co_pos, 0);
    g_co_late = 1;
    co_go(1);
    SetUnhandledExceptionFilter(unhandled_ends);
    seh_call(stale_pos_arg, NULL, &n);
    CHECK(0, "the program's handler was reached: %ld", n.asked);
}
/* TEB.NtTib.ExceptionList, recorded (sweep223, q1440.chain): x64 0 everywhere; x86 the last record's next is -1, and a callback of
 * EnumWindows, a vectored handler get no record of the API's */
static void chain_at(const char *who)
{
#ifdef __i386__
    struct frame *f = (struct frame *)__readfsdword(0);
    int k;
    for (k = 0; k < 64 && f != (void *)-1; k++) f = f->prev;
    CHECK(f == (void *)-1, "%s", who);
#else
    CHECK(!((NT_TIB *)NtCurrentTeb())->ExceptionList, "%s: %p", who, ((NT_TIB *)NtCurrentTeb())->ExceptionList);
#endif
}
static void *g_chain;
static LRESULT CALLBACK chain_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP || m == WM_NCCREATE) chain_at("a window procedure"); return DefWindowProcW(h, m, w, l); }
static BOOL CALLBACK chain_enum(HWND h, LPARAM l) { (void)h; (void)l; CHECK(((NT_TIB *)NtCurrentTeb())->ExceptionList == g_chain, "EnumThreadWindows"); return FALSE; }
static LONG CALLBACK chain_veh(EXCEPTION_POINTERS *e) { (void)e; CHECK(((NT_TIB *)NtCurrentTeb())->ExceptionList == g_chain, "a vectored handler"); return EXCEPTION_CONTINUE_EXECUTION; }
static void CALLBACK chain_timer(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; chain_at("a TIMERPROC"); }
static LRESULT CALLBACK chain_hook(int c, WPARAM w, LPARAM l) { chain_at("a hook"); return CallNextHookEx(NULL, c, w, l); }
static LONGLONG chain_thread(void) { chain_at("a thread"); return 0; }
static void CALLBACK chain_fiber(void *back) { chain_at("a fiber"); SwitchToFiber(back); }
static void CALLBACK chain_apc(ULONG_PTR p) { (void)p; chain_at("an APC"); }
static void x_exception_list(void)
{
    HWND h;
    HHOOK k;
    MSG m;
    void *v;
    chain_at("the main thread");
    g_chain = ((NT_TIB *)NtCurrentTeb())->ExceptionList;
    h = window_of(chain_wnd, L"chain", NULL);
    SendMessageW(h, WM_APP, 0, 0);
    EnumThreadWindows(GetCurrentThreadId(), chain_enum, 0);
    v = AddVectoredExceptionHandler(1, chain_veh); do_raise(NULL); RemoveVectoredExceptionHandler(v);
    SetTimer(NULL, 0, 10, chain_timer); GetMessageW(&m, NULL, WM_TIMER, WM_TIMER); DispatchMessageW(&m);
    k = SetWindowsHookExW(WH_CALLWNDPROC, chain_hook, NULL, GetCurrentThreadId()); SendMessageW(h, WM_APP, 0, 0); UnhookWindowsHookEx(k);
    QueueUserAPC(chain_apc, GetCurrentThread(), 0); SleepEx(0, TRUE);
    CHECK(soon(chain_thread), "CreateThread");
    v = ConvertThreadToFiber(NULL);
    chain_at("the first fiber");
    SwitchToFiber(CreateFiber(0, chain_fiber, v));
    chain_at("the first fiber again");
}
static void x_close_ip(void)
{
    g_raise = 2;
    CHECK(jump_out(jump_ip) && !ip_cancel(), "CancelMibChangeNotify2");
}
static void x_close_ip_inside(void)
{
    DWORD (WINAPI *notify)(USHORT, void *, void *, BOOLEAN, HANDLE *) = GET(L"iphlpapi", "NotifyIpInterfaceChange");
    CHECK(!notify(AF_UNSPEC, (void *)on_ip_nested, NULL, TRUE, &g_note) && !g_cancelled, "%ld", (long)g_cancelled);
}
/* a thread ends inside the callback: who waits for the callback goes on (inferred from the recorded row of mmioClose; it hung) */
static DWORD WINAPI ends_in(void *f) { g_raise = 3; ((void (*)(void))f)(); return 0; }
static void CALLBACK ends_fiber(void *f) { ends_in(f); }
static DWORD WINAPI ends_in_fiber(void *f) { ConvertThreadToFiber(NULL); SwitchToFiber(CreateFiber(0, ends_fiber, f)); return 0; }
static LONGLONG (*const g_ends_wait[])(void) = { acm_remove, ip_cancel, etw_unregister };
static struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } g_ends_s;
static void ends_begin(void)
{
    memset(&g_ends_s, 0, sizeof g_ends_s);
    g_ends_s.p.Wnode.BufferSize = sizeof g_ends_s; g_ends_s.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID; g_ends_s.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    CHECK(!StartTraceW(&g_sess, L"q98ends", &g_ends_s.p) && !EventRegister(&g_prov[0], on_enable, NULL, &g_reg), "StartTrace, EventRegister");
    CHECK(!acmDriverAddW(&g_acm, GetModuleHandleW(NULL), (LPARAM)acm_proc, 0, ACM_DRIVERADDF_FUNCTION), "acmDriverAdd");
}
static void ends_thread(HANDLE t, int i)
{
    DWORD c = 0;
    CHECK(!WaitForSingleObject(t, 3000) && GetExitCodeThread(t, &c) && c == 3, "%d: %lu", i, c);
}
static void ends_wait(int i) { CHECK(soon(g_ends_wait[i % 3]) && !R->other_ret, "%d: back %ld, %ld", i, R->other_back, (long)R->other_ret); }
static void x_thread_ends(void)
{
    void (*const go[])(void) = { jump_acm, jump_ip, jump_etw };
    int i;
    for (i = 0; i < 6; i++) {   /* on the thread's own stack, on a fiber's (bug: that one's host thread stays, and with it what its end puts back) */
        if (i % 3 == 0) ends_begin();
        ends_thread(CreateThread(NULL, 0, i < 3 ? ends_in : ends_in_fiber, (void *)go[i % 3], 0, NULL), i);
        ends_wait(i);
        if (i % 3 == 2) ControlTraceW(g_sess, NULL, &g_ends_s.p, EVENT_TRACE_CONTROL_STOP);
    }
}
/* ... and the main thread, inside all three callbacks (bug, as on a fiber) */
static void ends_etw(void) { g_raise = 3; jump_etw(); }
static void ends_ip(void) { g_boom_in = ends_etw; g_raise = 6; jump_ip(); }
static DWORD WINAPI ends_look(void *main_thread)
{
    int i;
    ends_thread(main_thread, 9);
    for (i = 0; i < 3; i++) ends_wait(i);
    ControlTraceW(g_sess, NULL, &g_ends_s.p, EVENT_TRACE_CONTROL_STOP);
    R->stage = 4;
    fflush(stdout);
    ExitProcess(0);
}
static void x_main_ends(void)
{
    HANDLE me;
    ends_begin();
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CreateThread(NULL, 0, ends_look, me, 0, NULL);
    g_boom_in = ends_ip; g_raise = 6;
    jump_acm();
    CHECK(0, "the main thread goes on");
}
static void x_close_etw(void)
{
    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } s;
    memset(&s, 0, sizeof s);
    s.p.Wnode.BufferSize = sizeof s; s.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID; s.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    CHECK(!StartTraceW(&g_sess, L"q98jump", &s.p) && !EventRegister(&g_prov[0], on_enable, NULL, &g_reg), "StartTrace, EventRegister");
    g_raise = 2;
    CHECK(jump_out(jump_etw) && !etw_unregister(), "EventUnregister");
    ControlTraceW(g_sess, NULL, &s.p, EVENT_TRACE_CONTROL_STOP);
}
/* jump after jump: what they leave does not pile up, and putting it back touches nothing of the calls in progress */
static DPI_AWARENESS_CONTEXT g_want;
static HWND g_other;
static LRESULT CALLBACK dpi_wnd(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m != WM_APP) return DefWindowProcW(h, m, w, l);
    CHECK(AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), g_want), "call %ld: %p, not %p", g_n, GetThreadDpiAwarenessContext(), g_want);
    boom();
    return 0;
}
static void jump_dpi(void) { SendMessageW(g_other, WM_APP, 0, 0); }
static HMMIO g_outer;
static LRESULT CALLBACK io_outer(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    int i;
    (void)info; (void)a; (void)b;
    if (m != MMIOM_READ) return 0;
    for (i = 0; i < 100; i++) { g_raise = 2; CHECK(jump_out(jump_read), "no jump"); }
    do_raise(NULL);
    return 0;
}
static void read_outer(void *p) { mmioRead(g_outer, p, 4); }
static LONGLONG close_outer(void) { return mmioClose(g_outer, 0); }
static void x_jump_bounded(void)
{
    DWORD (WINAPI *test)(void *, void *, DWORD) = GET(L"kernel32", "TitaniaSehGuardTest");
    struct node n = { take, NULL, 0, 0, 0 };
    DPI_AWARENESS_CONTEXT before = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    MMIOINFO i;
    char b[4];
    int k;
    g_other = window_of(dpi_wnd, L"dpijump", NULL);
    g_want = GetThreadDpiAwarenessContext();
    for (k = 0; k < 1000; k++) {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
        g_raise = 2;
        CHECK(jump_out(jump_dpi), "no jump");
    }
    if (hooked(test)) CHECK(test(NULL, (void *)1, 0x7E57000A) <= 32, "%lu entries", test(NULL, (void *)1, 0x7E57000A));
    SetThreadDpiAwarenessContext(before);
    memset(&i, 0, sizeof i); i.pIOProc = io_proc;
    g_io = mmioOpenW(NULL, &i, MMIO_READ);
    i.pIOProc = io_outer;
    g_outer = mmioOpenW(NULL, &i, MMIO_READ);
    CHECK(seh_call(read_outer, b, &n) == 1 && n.code == CODE, "%#lx", n.code);
    CHECK(soon(io_close) && !R->other_ret && soon(close_outer) && !R->other_ret, "mmioClose: back %ld, %ld", R->other_back, (long)R->other_ret);
}
/* ---- with less and less stack left, each on a new thread: the call itself uses up the end of the stack ---- */
static __attribute__((noinline)) void with_left(size_t left, void (*fn)(void *), void *arg)
{
    char *end = *(char **)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)) /* DeallocationStack */ + left, here;
    volatile char *a = _alloca((size_t)(&here - end));
    a[0] = 1;
    fn(arg);
    a[0] = 2;
}
/* where the search meets the end: i386 stacks have it higher up, in a second range */
#ifdef __i386__
#define LAST_LEFT 0x11800
#define LAST_STUB_LEFT 0x11800
#define NEXT_LEFT(x) ((x) >= 0xA000 && (x) < 0x10000 ? 0x10000 : (x))
#else
#define LAST_LEFT 0xA000
#define LAST_STUB_LEFT 0x9000
#define NEXT_LEFT(x) (x)
#endif
static int g_reached, g_unhandled;
static BOOL CALLBACK raise_monitor(HMONITOR m, HDC dc, RECT *r, LPARAM l) { (void)m; (void)dc; (void)r; (void)l; do_raise(NULL); return TRUE; }
static void enum_monitors(void *p) { (void)p; EnumDisplayMonitors(NULL, NULL, raise_monitor, 0); }
static LONG WINAPI unhandled_monitor(EXCEPTION_POINTERS *ep) { (void)ep; g_unhandled++; ExitThread(0); }
static void call_monitors(void *left) { with_left((size_t)left, enum_monitors, NULL); }
static DWORD WINAPI kernel_end_thread(void *left)
{
    struct node n = { take, NULL, 0, 0, 0 };
    int r = seh_call(call_monitors, left, &n);
    if (r && n.code == STATUS_STACK_OVERFLOW) r = seh_call(call_monitors, left, &n);   /* the stack goes on now (x_stack_end) */
    if (r) { CHECK(0, "%#lx bytes left: the program's handler took %#lx", (long)(LONG_PTR)left, n.code); g_reached++; }
    return 0;
}
static void x_kernel_stack_end(void)
{
    int left;
    SetUnhandledExceptionFilter(unhandled_monitor);
    for (left = 0x7800; left < LAST_LEFT; left = NEXT_LEFT(left + 0x40)) {
        HANDLE t = CreateThread(NULL, 0x100000, kernel_end_thread, (void *)(LONG_PTR)left, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(!WaitForSingleObject(t, 3000), "%#x hangs", left);
        CloseHandle(t);
    }
    CHECK(g_unhandled > 0 && !g_reached, "%d ended, %d reached the handler", g_unhandled, g_reached);
}
static int __cdecl cmp_raise(const void *a, const void *b) { (void)a; (void)b; do_raise(NULL); return 0; }
static void end_sort(void *p) { int v[2] = { 2, 1 }; (void)p; qsort(v, 2, sizeof *v, cmp_raise); }
static void (NTAPI *g_rtl_raise)(EXCEPTION_RECORD *);
static void end_rtl(void *p) { EXCEPTION_RECORD r; (void)p; memset(&r, 0, sizeof r); r.ExceptionCode = CODE; g_rtl_raise(&r); }
static jmp_buf g_end_jb;
static int g_finally_ran;
static void count_finally(struct node *n) { (void)n; g_finally_ran++; }
static void end_jump(void *p) { (void)p; longjmp(g_end_jb, 1); }
struct end_case { size_t left; void (*fn)(void *); };
static void run_left(void *p) { struct end_case *e = p; with_left(e->left, e->fn, NULL); }
static void run_end(void *p) { struct node n = { NULL, count_finally, 0, 0, 0 }; seh_call(run_left, p, &n); }
static int run_end_once(struct end_case *e, struct node *n)   /* 1: its handler ran, 2: the jump landed */
{
    volatile int landed = 0;
    int r = 0;
    if (!setjmp(g_end_jb)) r = seh_call(run_end, e, n); else landed = 1;
    return landed ? 2 : r;
}
static DWORD WINAPI end_thread(void *p)
{
    struct end_case *e = p;
    struct node n = { take, NULL, 0, 0, 0 };
    int want = e->fn == end_jump ? 2 : 1, r;
    g_finally_ran = 0;
    r = run_end_once(e, &n);
    if (r == 1 && n.code == STATUS_STACK_OVERFLOW) { g_finally_ran = 0; r = run_end_once(e, &n); }   /* the stack goes on now (x_stack_end) */
    CHECK(r == want && g_finally_ran == 1 && (want == 2 || n.code == CODE), "%#lx bytes left, case %d: %d, %#lx, __finally %d", (long)e->left, want == 2 ? 2 : e->fn == end_rtl, r, n.code, g_finally_ran);
    return 0;
}
static void stub_stack_end(void (*fn)(void *))
{
    struct end_case e;
    g_rtl_raise = GET(L"ntdll", "RtlRaiseException");
    for (e.fn = fn, e.left = 0x7F00; e.left < LAST_STUB_LEFT; e.left = NEXT_LEFT(e.left + 0x10)) {
        HANDLE t = CreateThread(NULL, 0x100000, end_thread, &e, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(!WaitForSingleObject(t, 3000), "%#lx hangs", (long)e.left);
        CloseHandle(t);
    }
}
static void x_stub_stack_end(void) { stub_stack_end(end_sort); }
static void x_stub_stack_end_rtl(void) { stub_stack_end(end_rtl); }
static void x_stub_stack_end_jump(void) { stub_stack_end(end_jump); }
static NTSTATUS (WINAPI *g_nt_continue)(CONTEXT *, BOOLEAN);
static NTSTATUS (WINAPI *g_nt_set_ctx)(HANDLE, const CONTEXT *);
static CONTEXT g_cont_ctx;
static volatile int g_cont_landed;
static int g_cont_mode;
static void end_cont_call(void *p)
{
    (void)p;
    if (g_cont_mode == 0) g_nt_continue(&g_cont_ctx, FALSE);
    else if (g_cont_mode == 1) g_nt_set_ctx(GetCurrentThread(), &g_cont_ctx);
    else {
        CONTEXT dr;
        memset(&dr, 0, sizeof dr);
        dr.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        NTSTATUS st = g_nt_set_ctx(GetCurrentThread(), &dr);
        CHECK(!st, "NtSetContextThread(DR) failed: %#lx", (long)st);
        g_cont_landed = 2;
    }
}
#ifdef __i386__
static __attribute__((noinline, optimize("no-omit-frame-pointer"))) void cap_cont_ctx(void) { RtlCaptureContext(&g_cont_ctx); }
#else
#define cap_cont_ctx() RtlCaptureContext(&g_cont_ctx)
#endif
static __attribute__((noinline)) void run_cont_once(void *p)
{
    g_cont_landed = 0;
    cap_cont_ctx();
    if (!g_cont_landed) {
        g_cont_landed = 1;
        with_left((size_t)p, end_cont_call, NULL);
        if (g_cont_mode < 2) CHECK(0, "did not jump (mode %d)", g_cont_mode);
    }
}
static DWORD WINAPI cont_end_thread(void *p)
{
    struct node n = { take, NULL, 0, 0, 0 };
    int want = g_cont_mode == 2 ? 2 : 1;
    int r = seh_call(run_cont_once, p, &n);
    if (r && n.code == STATUS_STACK_OVERFLOW) r = seh_call(run_cont_once, p, &n);
    CHECK(!r && g_cont_landed == want, "%#lx bytes left, mode %d: exc %d (%#lx), landed %d", (long)(size_t)p, g_cont_mode, r, n.code, g_cont_landed);
    return 0;
}
static void x_stub_stack_end_continue(void)
{
    size_t left;
    g_nt_continue = GET(L"ntdll", "NtContinue");
    g_nt_set_ctx = GET(L"ntdll", "NtSetContextThread");
    CHECK(g_nt_continue && g_nt_set_ctx, "missing NtContinue/NtSetContextThread");
    if (!g_nt_continue || !g_nt_set_ctx) return;
    for (g_cont_mode = 0; g_cont_mode < 3; g_cont_mode++) {
        for (left = 0x7F00; left < LAST_STUB_LEFT; left = NEXT_LEFT(left + (left < 0x9000 ? 0x10 : 0x40))) {
            HANDLE t = CreateThread(NULL, 0x100000, cont_end_thread, (void *)left, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            CHECK(!WaitForSingleObject(t, 3000), "%#lx mode %d hangs", (long)left, g_cont_mode);
            CloseHandle(t);
        }
    }
}
/* ---- the function table of a module is found on the first look and on every later one, also once it was let go and loaded again ---- */
static void x_builtin_tables(void)
{
#ifdef __x86_64__
    static const struct { const WCHAR *dll; const char *fn; } d[] = { { L"avifil32", "AVIFileInit" }, { L"cabinet", "FDICreate" }, { L"hid", "HidD_GetHidGuid" }, { L"wtsapi32", "WTSFreeMemory" },
        { L"dsound", "DirectSoundCreate" }, { L"odbc32", "SQLAllocHandle" }, { L"mpr", "WNetOpenEnumW" }, { L"credui", "CredUIParseUserNameW" } };
    unsigned i, k;
    for (i = 0; i < sizeof d / sizeof *d; i++) {
        RUNTIME_FUNCTION first = { 0 };
        for (k = 0; k < 6; k++) {
            HMODULE m = LoadLibraryW(d[i].dll);
            char *pc = (char *)GetProcAddress(m, d[i].fn);
            DWORD64 base = 0;
            RUNTIME_FUNCTION *f = pc ? RtlLookupFunctionEntry((DWORD64)(pc + 1), &base, NULL) : NULL;
            CHECK(f && base == (DWORD64)m && f->BeginAddress <= (DWORD64)pc + 1 - base && f->EndAddress > (DWORD64)pc + 1 - base, "%ls, time %u: %p", d[i].dll, k, f);
            if (f && !k) first = *f;
            if (f && k) CHECK(!memcmp(f, &first, sizeof first), "%ls, time %u: another entry", d[i].dll, k);
            FreeLibrary(m);
        }
    }
#endif
}
/* What Windows 11 26100 answers to these (q1440.*, x64 = x86 but for sweep209, which is x86 alone):
 * recorded and the same: mmio, bare_mmio, bare_place, jump_mmio_rows, mmio_rows, close_mmio_end (sweep165, 209), close_mmio, mmio_during_rows
 *   (169: mmio2), winhttp, winhttp_jump, winhttp_rows (169: jump), acm_remove_rows, acm_remove_twice (169: acm), metafile,
 *   richedit (its EN_CHANGE) (143: cb2_state), iphlpapi (its handler: NotifyIpInterfaceChange), exception_list (223: chain).
 *   Of bare_place not the places that hold { 0, 0 }.
 * recorded for the calls they are made of, not for the whole: nested, unwind_raise, fiber, dpi, longjmp_lock (138: SendMessageW.same_thread,
 *   DispatchMessageW.posted, EnumThreadWindows, SwitchToFiber, LdrEnumerateLoadedModules), new_thread_depths (EnumSystemLocalesEx,
 *   InitOnceExecuteOnce), kernel_stack_end (EnumDisplayMonitors), stub_stack_end (qsort), stacks_timer, stacks_given_up (TIMERPROC),
 *   stacks_kernel (143: SetWindowPos.WM_WINDOWPOSCHANGING).
 * recorded, and not Windows' answer, by decision: a jump out of a window procedure, a hook or another thread's message and an exception
 *   later (209: Windows ends the program): bare_send, bare_pos, bare_sent, bare_sent_dpi, bare_near, bare_end, bare_live, bare_kinds, jump_sent, jump_create,
 *   jump_create_api, jump_bounded.
 * not recorded, but Windows probably ends the program: a longjmp out of WM_PAINT (paint, paint_again), as out of WM_CREATE (143:
 *   CreateWindowExW.WM_CREATE.longjmp: C000041D).
 * all others: not recorded. */
static const struct { const char *name; void (*fn)(void); } more[] = {
    { "stub_stack_end_rtl", x_stub_stack_end_rtl }, { "nested", x_nested }, { "longjmp", x_longjmp }, { "longjmp_lock", x_longjmp_lock }, { "unwind_raise", x_unwind_raise }, { "stack_overflow", x_stack_overflow },
    { "fiber", x_fiber }, { "continue", x_continue }, { "paint", x_paint }, { "paint_again", x_paint_again }, { "dpi", x_dpi }, { "mmio", x_mmio }, { "acm", x_acm }, { "iphlpapi", x_iphlpapi },
    { "malloc_spy", x_malloc_spy }, { "richedit", x_richedit }, { "theme", x_theme }, { "winhttp", x_winhttp },
    { "new_thread_depths", x_new_thread_depths }, { "no_walks", x_no_walks }, { "jump_create", x_jump_create }, { "jump_sent", x_jump_sent }, { "two_fibers", x_two_fibers },
    { "jump_create_api", x_jump_create_api }, { "jump_filter", x_jump_filter }, { "jump_finally", x_jump_finally }, { "jump_many", x_jump_many },
    { "stack_end", x_stack_end }, { "api_raises", x_api_raises }, { "wrapped_handler", x_wrapped_handler }, { "fiber_no_memory", x_fiber_no_memory },
    { "winhttp_jump", x_winhttp_jump }, { "close_mmio", x_close_mmio }, { "close_mmio_end", x_close_mmio_end }, { "mmio_rows", x_mmio_rows }, { "mmio_during_rows", x_mmio_during_rows }, { "mmio_storm", x_mmio_storm }, { "jump_stale", x_jump_stale }, { "winhttp_rows", x_winhttp_rows },
    { "acm_remove_rows", x_acm_remove_rows }, { "close_ms_jump", x_close_ms_jump }, { "jump_within", x_jump_within }, { "acm_remove_open", x_acm_remove_open }, { "acm_open_used", x_acm_open_used },
    { "stub_stack_end_jump", x_stub_stack_end_jump }, { "bare_mmio", x_bare_mmio }, { "jump_mmio_rows", x_jump_mmio_rows }, { "bare_place", x_bare_place }, { "bare_send", x_bare_send }, { "bare_pos", x_bare_pos }, { "bare_sent", x_bare_sent }, { "bare_sent_dpi", x_bare_sent_dpi }, { "bare_near", x_bare_near }, { "bare_end", x_bare_end }, { "bare_live", x_bare_live }, { "bare_kinds", x_bare_kinds }, { "entries_built", x_entries_built }, { "jump_inner", x_jump_inner },
    { "stacks", x_stacks }, { "stacks_seh", x_stacks_seh }, { "stacks_timer", x_stacks_timer }, { "stacks_given_up", x_stacks_given_up }, { "stacks_kernel", x_stacks_kernel }, { "exception_list", x_exception_list }, { "acm_remove_twice", x_acm_remove_twice }, { "thread_killed", x_thread_killed }, { "kill_storm", x_kill_storm }, { "remover_killed", x_remover_killed },
    { "thread_ends", x_thread_ends }, { "main_ends", x_main_ends }, { "jump_event", x_jump_event }, { "metafile_jumps", x_metafile_jumps }, { "close_acm", x_close_acm }, { "close_acm_inside", x_close_acm_inside },
    { "close_ip", x_close_ip }, { "close_ip_inside", x_close_ip_inside }, { "close_etw", x_close_etw }, { "jump_bounded", x_jump_bounded },
    { "kernel_stack_end", x_kernel_stack_end }, { "stub_stack_end", x_stub_stack_end }, { "stub_stack_end_continue", x_stub_stack_end_continue }, { "builtin_tables", x_builtin_tables },
    { "etw", x_etw }, { "script", x_script }, { "metafile", x_metafile }, { "combase", x_combase }, { "mshtml", x_mshtml },
};
enum { NMORE = sizeof more / sizeof *more };

/* ==== the parent ==== */
static int fails;
#define BAD(...) do { printf("FAIL %s: ", name); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)
static void check_row(const struct row *w, int kind, int with_try, const char *name, const char *end, const Res *r)
{
    DWORD code = kind ? 0xC0000005u : CODE;
    int dies = w->what == ENDS || w->what == OWN_STACK || (w->what != SWALLOWED && !with_try);
    char want[16];
    sprintf(want, "%08lX", !dies ? 0 : w->what == ENDS ? 0xC000041Du : code);
    if (strcmp(end, want)) BAD("exit code %s, not %s", end, want);
    if (r->calls != 1 || r->went_on) BAD("%ld callbacks, %ld went on", r->calls, r->went_on);
    if (r->veh.n != 1 || r->veh.code != code) BAD("the vectored handler ran %ld times (%08lX)", r->veh.n, r->veh.code);
    if (r->uef.n != dies || (dies && r->uef.code != code)) BAD("the unhandled filter ran %ld times (%08lX)", r->uef.n, r->uef.code);
    if (r->owner_handler) BAD("the handler of the window's thread was reached");
    if (r->handler != (!dies && w->what != SWALLOWED)) BAD("handler reached: %ld", r->handler);
    if (dies) { if (r->stage != 1) BAD("went on to step %ld", r->stage); return; }
    if (r->back != (w->what == SWALLOWED)) BAD("the call came back: %ld", r->back);
    if (w->what == SWALLOWED) {
        DWORD err = w->first_err == SAME ? kind ? ERROR_NOACCESS : CODE : (DWORD)w->first_err;
        if (r->ret != w->first_ret || r->err != err) BAD("returned %ld/%lu, not %d/%lu", (long)r->ret, r->err, w->first_ret, err);
    }
    if (w->what == NEVER_BACK) { if (r->other_back) BAD("the interrupted object works again"); return; }
    if (!r->other_back || !r->same_back) { BAD("again: other thread back %ld, same thread back %ld", r->other_back, r->same_back); return; }
    if ((int)r->other_ret != w->ret || (int)r->same_ret != w->ret) BAD("again: returned %ld and %ld, not %d", (long)r->other_ret, (long)r->same_ret, w->ret);
    if (w->calls == ANY ? r->other_calls < 1 || r->same_calls < 1 : r->other_calls != w->calls || r->same_calls != w->calls)
        BAD("again: %ld and %ld callbacks, not %d", r->other_calls, r->same_calls, w->calls);
}
/* a copy of this file as a DLL whose entry point is q98_dllmain */
static void make_dll(const WCHAR *exe)
{
    HANDLE h;
    DWORD off = 0, n, rva = (DWORD)((BYTE *)q98_dllmain - (BYTE *)GetModuleHandleW(NULL));
    WORD ch = 0;
    CopyFileW(exe, g_dll, FALSE);
    h = CreateFileW(g_dll, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL);
    SetFilePointer(h, (LONG)off + 22, NULL, FILE_BEGIN); ReadFile(h, &ch, 2, &n, NULL);
    ch |= IMAGE_FILE_DLL;
    SetFilePointer(h, (LONG)off + 22, NULL, FILE_BEGIN); WriteFile(h, &ch, 2, &n, NULL);
    SetFilePointer(h, (LONG)off + 40, NULL, FILE_BEGIN); WriteFile(h, &rva, 4, &n, NULL);
    CloseHandle(h);
}
int main(int argc, char **argv)
{
    const char *only = argc == 2 ? argv[1] : "";
    const char last = *only ? only[strlen(only) - 1] : 0;
    const int part = last >= '1' && last <= '3' ? last - '0' : 0;   /* rows1, rows2, rows_thread1, rows_thread2: a half; more1 to more3: a third */
    const size_t len = strlen(only) - !!part;
#define ALL_OF(s) (!*only || (len == sizeof s - 1 && !strncmp(only, s, len)))
    int do_rows = ALL_OF("rows"), do_threads = ALL_OF("rows_thread"), do_more = ALL_OF("more"), ran = 0, c = 0, n, i;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE map[BATCH], pr[BATCH];
    Res *res[BATCH];
    int id[BATCH];
    WCHAR exe[MAX_PATH], cmd[3 * MAX_PATH];
    GetTempPathW(MAX_PATH - 20, g_dll); lstrcatW(g_dll, L"q98_1440.dll");
    if (argc == 4) {   /* sub CASE MAPPING */
        i = atoi(argv[2]);
        R = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10), FILE_MAP_ALL_ACCESS, 0, 0, sizeof *R);
        AddVectoredExceptionHandler(1, on_veh);
        if (i < NROWS * 8 && i & 4) WaitForSingleObject(CreateThread(NULL, 0x40000, row_on_thread, (void *)(LONG_PTR)i, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL), INFINITE);
        else if (i < NROWS * 8) run_row(i / 8, i & 1, !(i & 2));
        else { more[i - NROWS * 8].fn(); R->stage = 4; }
        fflush(stdout);
        ExitProcess(0);
    }
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    make_dll(exe);
    for (i = 0; i < BATCH; i++) { map[i] = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(Res), NULL); res[i] = MapViewOfFile(map[i], FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Res)); }
    while (c < NROWS * 8 + NMORE) {
        DWORD t0 = GetTickCount();
        for (n = 0; n < BATCH && c < NROWS * 8 + NMORE; c++) {
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            if (!(c >= NROWS * 8 ? do_more && (!part || (c - NROWS * 8) * 3 / NMORE == part - 1) : (c & 4 ? do_threads : do_rows) && (!part || c / 8 * 2 / NROWS == part - 1)) && strcmp(only, c < NROWS * 8 ? rows[c / 8].name : more[c - NROWS * 8].name)) continue;
            memset(res[n], 0, sizeof(Res)); memset(&si, 0, sizeof si); si.cb = sizeof si;
            id[n] = c; pr[n] = NULL;
            _snwprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" sub %d %llu", exe, c, (unsigned long long)(ULONG_PTR)map[n]);
            if (CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CloseHandle(pi.hThread); pr[n] = pi.hProcess; }
            n++;
        }
        for (i = 0; i < n; i++) {
            char end[24], name[120];
            DWORD code = 0, gone = GetTickCount() - t0;
            ran++;
            if (id[i] < NROWS * 8) sprintf(name, "%s%s.%s.%s", id[i] & 4 ? "thread." : "", rows[id[i] / 8].name, id[i] & 1 ? "access_violation" : "raise", id[i] & 2 ? "no_try" : "try");
            else sprintf(name, "%s", more[id[i] - NROWS * 8].name);
            if (WaitForSingleObject(pr[i], gone < 15000 ? 15000 - gone : 0)) { TerminateProcess(pr[i], 0xDEAD); WaitForSingleObject(pr[i], 3000); strcpy(end, "TIMEOUT"); }
            else { GetExitCodeProcess(pr[i], &code); sprintf(end, "%08lX", code); }
            CloseHandle(pr[i]);
            if (id[i] < NROWS * 8) check_row(&rows[id[i] / 8], id[i] & 1, !(id[i] & 2), name, end, res[i]);
            else if (strcmp(end, "00000000") || res[i]->stage != 4 || res[i]->fails) BAD("exit code %s, step %ld, %ld failed checks", end, res[i]->stage, res[i]->fails);
        }
        fflush(stdout);
    }
    DeleteFileW(g_dll);
    if (!ran) { printf("no such case: %s\n", only); return 2; }
    printf("%d cases, %d failures\n", ran, fails);
    if (!fails) printf("CALLBACK_EXCEPTIONS_1440 OK\n");
    return fails != 0;
}
