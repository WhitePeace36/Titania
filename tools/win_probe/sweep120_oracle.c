/*
 * sweep120_oracle.c - Sweep 120 Win11 26100 implicit-behavior oracle (Round 2: 100 probes).
 *   S120-GSA-01..50: User32, GDI32, ComCtl32, ComDlg32, DwmApi, UxTheme, Shell32, Shlwapi,
 *                    OleAut32, Ole32, Propsys, Urlmon, DXGI, D3D11, D2D1, DWrite, WIC, WinMM, XAudio2, MMDevApi.
 *   S120-NSC-01..50: Winsock2, WinHTTP, WinINet, IPHelper, RPC, Kernel32/Ntdll LastError/Sync/VM/TLS/FLS/Loader/Reg/Path/File,
 *                    Handles/Pseudo-handles, Threads/Threadpool/TLS-detach, Crypto/CNG/Schannel/Advapi32 Tokens & Privileges.
 */
#define COBJMACROS
#include "q1440.h"
#include <ws2tcpip.h>
#include <mswsock.h>
#include <objbase.h>
#include <propidl.h>
#include <oleauto.h>
#include <shellapi.h>
#include <shlobj.h>
#include <commctrl.h>
#include <commdlg.h>
#include <wincrypt.h>
#include <mmsystem.h>
#ifdef _MSC_VER
#include <xmmintrin.h>
#endif

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "uuid.lib")
#endif

/* ==== Helpers ==== */
static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == SEED) return "kept";
    snprintf(buf, 16, "%lu", (unsigned long)e);
    return buf;
}

static int guid_eq(const GUID *a, const GUID *b) { return memcmp(a, b, sizeof(GUID)) == 0; }

/* Raw COM vtable dispatch helpers (C-only, identical on MSVC and MinGW, x64 and x86) */
static void **vtbl_of(void *obj) { return *(void ***)obj; }

static HRESULT com_qi(void *obj, const GUID *riid, void **out)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, const GUID *, void **);
    return ((fn_t)vtbl_of(obj)[0])(obj, riid, out);
}

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static HRESULT get_apt(int *at, int *aq)
{
    typedef HRESULT (WINAPI *fn_t)(int *, int *);
    HMODULE m = GetModuleHandleW(L"ole32.dll");
    fn_t f = m ? (fn_t)GET(m, "CoGetApartmentType") : NULL;
    if (!f) { m = LoadLibraryW(L"combase.dll"); f = m ? (fn_t)GET(m, "CoGetApartmentType") : NULL; }
    *at = -1; *aq = 0;
    return f ? f(at, aq) : (HRESULT)0x80004001;
}

static DWORD read_mxcsr(void)
{
#ifdef _MSC_VER
    return _mm_getcsr();
#else
    DWORD mx = 0;
    __asm__ __volatile__("stmxcsr %0" : "=m"(mx));
    return mx;
#endif
}

static void write_mxcsr(DWORD mx)
{
#ifdef _MSC_VER
    _mm_setcsr(mx);
#else
    __asm__ __volatile__("ldmxcsr %0" : : "m"(mx));
#endif
}

/* Portable x87 control word read/write (MSVC x64 has no inline asm) */
static uint16_t read_x87cw(void)
{
    uint16_t cw = 0;
#if !defined(_MSC_VER)
    __asm__ __volatile__("fnstcw %0" : "=m"(cw));
#elif !defined(_WIN64)
    __asm { fnstcw cw }
#else
    static void (WINAPI *thunk)(uint16_t *);
    if (!thunk) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) {
            p[0] = 0xD9; p[1] = 0x39; p[2] = 0xC3; /* fnstcw word ptr [rcx]; ret */
            thunk = (void (WINAPI *)(uint16_t *))p;
        }
    }
    if (thunk) thunk(&cw);
#endif
    return cw;
}

static void write_x87cw(uint16_t cw)
{
#if !defined(_MSC_VER)
    __asm__ __volatile__("fldcw %0" : : "m"(cw));
#elif !defined(_WIN64)
    __asm { fldcw cw }
#else
    static void (WINAPI *thunk)(const uint16_t *);
    if (!thunk) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) {
            p[0] = 0xD9; p[1] = 0x29; p[2] = 0xC3; /* fldcw word ptr [rcx]; ret */
            thunk = (void (WINAPI *)(const uint16_t *))p;
        }
    }
    if (thunk) thunk(&cw);
#endif
}

/* ==== Static PE TLS callback for S120-NSC-43 ==== */
static volatile LONG g_nsc43_tid = 0;
static volatile DWORD g_nsc43_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g_nsc43_len = 0;
static char g_nsc43_log[16];
static volatile int g_nsc43_tls_saw_fls = -1;

static void NTAPI s120_tls_cb(PVOID h, DWORD reason, PVOID r)
{
    (void)h; (void)r;
    if (reason == DLL_THREAD_DETACH) {
        LONG tid = InterlockedCompareExchange(&g_nsc43_tid, 0, 0);
        if (tid && (DWORD)tid == GetCurrentThreadId()) {
            LONG idx = InterlockedIncrement(&g_nsc43_len) - 1;
            if (idx >= 0 && idx < 14) g_nsc43_log[idx] = 'T';
            if (g_nsc43_slot != FLS_OUT_OF_INDEXES)
                g_nsc43_tls_saw_fls = (FlsGetValue(g_nsc43_slot) != NULL);
        }
    }
}
#if defined(_MSC_VER)
#pragma section(".CRT$XLB", read)
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:s120_tls_cb_ptr")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_s120_tls_cb_ptr")
#endif
__declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK s120_tls_cb_ptr = s120_tls_cb;
#else
__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK s120_tls_cb_ptr = s120_tls_cb;
#endif

/* ==== Shared GUIDs ==== */
static const GUID G_IUnknown         = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IClassFactory    = { 0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_CLSID_GlobalOpts = { 0x0000034b, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IID_IGlobalOpts  = { 0x0000015b, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_KF_Documents     = { 0xfdd39ad0, 0x238f, 0x46af, { 0xad,0xb4,0x6c,0x85,0x48,0x03,0x69,0xc7 } };
static const GUID G_IID_IPropDesc    = { 0x6f79d558, 0x3e96, 0x4549, { 0xa1,0xd1,0x7d,0x75,0xd2,0x28,0x88,0x14 } };
static const GUID G_IID_IPropSys     = { 0xca724e8a, 0xc3e6, 0x442b, { 0x88,0xa4,0x6f,0xb0,0xdb,0x80,0x35,0xa3 } };
static const GUID G_IID_IDXGIFactory  = { 0x7b7166ec, 0x21c7, 0x44ae, { 0xb2,0x1a,0xc9,0xae,0x32,0x1a,0xe3,0x69 } };
static const GUID G_IID_IDXGIFactory1 = { 0x770aae78, 0xf26f, 0x4dba, { 0xa8,0x29,0x25,0x3c,0x83,0xd1,0xb3,0x87 } };
static const GUID G_IID_IDXGIFactory2 = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87,0xb0,0x36,0x30,0xfa,0x36,0xa6,0xd0 } };
static const GUID G_IID_IDXGIFactory4 = { 0x1bc6ea02, 0xef36, 0x464f, { 0xbf,0x0c,0x21,0xca,0x39,0xe5,0x16,0x8a } };
static const GUID G_IID_IDXGIAdapter  = { 0x2411e7e1, 0x12ac, 0x4ccf, { 0xbd,0x14,0x97,0x98,0xe8,0x53,0x4d,0xc0 } };
static const GUID G_IID_IDXGIDevice   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c,0x32,0x88,0xfd,0x5f,0x44,0xc8,0x4c } };
static const GUID G_IID_ID2D1Factory  = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
static const GUID G_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
static const GUID G_CLSID_WIC1       = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID G_CLSID_WIC2       = { 0x317d06e8, 0x5f24, 0x433d, { 0xbd,0xf7,0x79,0xce,0x68,0xd8,0xab,0xc2 } };
static const GUID G_IID_IWICFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID G_WIC_32BGRA       = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };
static const GUID G_CLSID_MMDevEnum  = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e } };
static const GUID G_IID_IMMDevEnum   = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6 } };
static const GUID G_IID_IAudioClient = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1,0x78,0xc2,0xf5,0x68,0xa7,0x03,0xb2 } };
static const GUID G_IID_AAIComplete  = { 0x41d949ab, 0x9862, 0x444a, { 0x80,0xf6,0xc2,0x61,0x33,0x4d,0xa5,0xeb } };
static const GUID G_CLSID_AudioRev29 = { 0xc2633b16, 0x471b, 0x4498, { 0xb8,0xc5,0x4f,0x09,0x59,0xe2,0xec,0x09 } };
static const GUID G_CLSID_BogusS120  = { 0x12345678, 0x9abc, 0x4def, { 0x80,0x11,0x22,0x33,0x44,0x55,0x66,0x77 } };
static const GUID G_WSAID_CONNECTEX  = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e,0xe9,0x76,0xe5,0x8c,0x74,0x06,0x3e } };

/* ==========================================================================
 * GROUP 1: gsa_u32 (S120-GSA-01 .. S120-GSA-09)
 * ========================================================================== */
static char g_u1_seq[64];
static int g_u1_n;
static int g_u1_mode; /* 0 normal, 1 fail nccreate, 2 fail create */
static LRESULT CALLBACK u1_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    char c = 0;
    if (m == WM_GETMINMAXINFO) c = 'M';
    else if (m == WM_NCCREATE) c = 'N';
    else if (m == WM_NCCALCSIZE) c = 'C';
    else if (m == WM_CREATE) c = 'R';
    else if (m == WM_DESTROY) c = 'D';
    else if (m == WM_NCDESTROY) c = 'X';
    if (c && g_u1_n < 60) { g_u1_seq[g_u1_n++] = c; g_u1_seq[g_u1_n] = 0; }
    if (m == WM_NCCREATE && g_u1_mode == 1) return FALSE;
    if (m == WM_CREATE && g_u1_mode == 2) return -1;
    return DefWindowProcW(h, m, w, l);
}

static int g_u2_sc_ing, g_u2_sc_ed;
static LRESULT CALLBACK u2_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_STYLECHANGING) g_u2_sc_ing++;
    else if (m == WM_STYLECHANGED) g_u2_sc_ed++;
    return DefWindowProcW(h, m, w, l);
}

static char g_u3_seq[64];
static int g_u3_n;
static LRESULT CALLBACK u3_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    char c = 0;
    if (m == WM_SHOWWINDOW) c = 'S';
    else if (m == WM_WINDOWPOSCHANGING) c = 'P';
    else if (m == WM_WINDOWPOSCHANGED) c = 'Q';
    else if (m == WM_SIZE) c = 'Z';
    else if (m == WM_MOVE) c = 'V';
    else if (m == WM_ACTIVATE) c = 'A';
    if (c && g_u3_n < 60) { g_u3_seq[g_u3_n++] = c; g_u3_seq[g_u3_n] = 0; }
    return DefWindowProcW(h, m, w, l);
}

static char g_u4_ord[128];
static HWND g_u4_p, g_u4_c1, g_u4_c2;
static LRESULT CALLBACK u4_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY || m == WM_NCDESTROY) {
        const char *tag = (h == g_u4_p) ? "P" : (h == g_u4_c1) ? "C1" : (h == g_u4_c2) ? "C2" : NULL;
        if (tag) {
            size_t len = strlen(g_u4_ord);
            snprintf(g_u4_ord + len, sizeof g_u4_ord - len, "%s%s%c", len ? "," : "", tag, m == WM_DESTROY ? 'D' : 'N');
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static int g_u9_kf;
static HWND g_u9_c;
static LRESULT CALLBACK u9_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_KILLFOCUS && h == g_u9_c) g_u9_kf++;
    return DefWindowProcW(h, m, w, l);
}

static const char *norm_sc(LRESULT r)
{
    if (r == 0) return "0";
    if (r == 1) return "1";
    return ">1";
}

static void grp_gsa_u32(int arg)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    (void)arg;

    if (CASE("S120-GSA-01.u32.create.msg_order_and_styles")) {
        WNDCLASSEXW wc;
        HWND h1, h2, h3, h4, h5;
        DWORD ov_st = 0, ov_ex = 0, pop_st = 0, pop_ex = 0, ch_st = 0;
        char seq1[64] = "", seq4[64] = "", seq5[64] = "";
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        wc.lpfnWndProc = u1_proc; wc.hInstance = hi; wc.lpszClassName = L"S120_U1";
        RegisterClassExW(&wc);
        g_u1_n = 0; g_u1_seq[0] = 0; g_u1_mode = 0;
        h1 = CreateWindowExW(0, L"S120_U1", L"", 0, 0, 0, 100, 80, NULL, NULL, hi, NULL);
        strcpy(seq1, g_u1_seq);
        if (h1) { ov_st = (DWORD)GetWindowLongPtrW(h1, GWL_STYLE); ov_ex = (DWORD)GetWindowLongPtrW(h1, GWL_EXSTYLE); }
        h2 = CreateWindowExW(0, L"S120_U1", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, hi, NULL);
        if (h2) { pop_st = (DWORD)GetWindowLongPtrW(h2, GWL_STYLE); pop_ex = (DWORD)GetWindowLongPtrW(h2, GWL_EXSTYLE); }
        h3 = h1 ? CreateWindowExW(0, L"S120_U1", L"", WS_CHILD, 0, 0, 20, 20, h1, NULL, hi, NULL) : NULL;
        if (h3) ch_st = (DWORD)GetWindowLongPtrW(h3, GWL_STYLE);
        if (h3) DestroyWindow(h3);
        if (h2) DestroyWindow(h2);
        if (h1) DestroyWindow(h1);
        g_u1_n = 0; g_u1_seq[0] = 0; g_u1_mode = 1;
        h4 = CreateWindowExW(0, L"S120_U1", L"", 0, 0, 0, 100, 80, NULL, NULL, hi, NULL);
        strcpy(seq4, g_u1_seq);
        if (h4) DestroyWindow(h4);
        g_u1_n = 0; g_u1_seq[0] = 0; g_u1_mode = 2;
        h5 = CreateWindowExW(0, L"S120_U1", L"", 0, 0, 0, 100, 80, NULL, NULL, hi, NULL);
        strcpy(seq5, g_u1_seq);
        if (h5) DestroyWindow(h5);
        UnregisterClassW(L"S120_U1", hi);
        g_ret = 1; g_err = 0;
        ROW("seq=%s ov_st=0x%08lX ov_ex=0x%08lX pop_st=0x%08lX pop_ex=0x%08lX ch_clip=%d ncfail=%s/%d crfail=%s/%d",
            seq1, (unsigned long)ov_st, (unsigned long)ov_ex, (unsigned long)pop_st, (unsigned long)pop_ex,
            (ch_st & WS_CLIPSIBLINGS) != 0, seq4, h4 == NULL, seq5, h5 == NULL);
    }

    if (CASE("S120-GSA-02.u32.setwindowlong.style_exstyle")) {
        WNDCLASSEXW wc;
        HWND h;
        DWORD ex1, ex2, ex_dlg;
        int sc1_i, sc1_e;
        char eb[16];
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        wc.lpfnWndProc = u2_proc; wc.hInstance = hi; wc.lpszClassName = L"S120_U2";
        RegisterClassExW(&wc);
        g_u2_sc_ing = 0; g_u2_sc_ed = 0;
        h = CreateWindowExW(0, L"S120_U2", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, hi, NULL);
        SetLastError(SEED);
        SetWindowLongPtrW(h, GWL_EXSTYLE, WS_EX_TOPMOST | WS_EX_DLGMODALFRAME);
        g_err = GetLastError();
        sc1_i = g_u2_sc_ing; sc1_e = g_u2_sc_ed;
        ex1 = (DWORD)GetWindowLongPtrW(h, GWL_EXSTYLE);
        SetWindowLongPtrW(h, GWL_EXSTYLE, WS_EX_STATICEDGE);
        ex2 = (DWORD)GetWindowLongPtrW(h, GWL_EXSTYLE);
        SetWindowLongPtrW(h, GWL_STYLE, WS_POPUP | WS_DLGFRAME);
        ex_dlg = (DWORD)GetWindowLongPtrW(h, GWL_EXSTYLE);
        DestroyWindow(h);
        UnregisterClassW(L"S120_U2", hi);
        g_ret = 1;
        ROW("gle=%s sc=%d/%d sc_tot=%d/%d ex1=0x%08lX ex2=0x%08lX ex_after_dlg=0x%08lX",
            fmt_err(g_err, eb), sc1_i, sc1_e, g_u2_sc_ing, g_u2_sc_ed,
            (unsigned long)ex1, (unsigned long)ex2, (unsigned long)ex_dlg);
    }

    if (CASE("S120-GSA-03.u32.showwindow.msg_seq_and_ret")) {
        WNDCLASSEXW wc;
        HWND h;
        BOOL r1, r2, r3, r4;
        char seq1[64] = "", seq3[64] = "";
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        wc.lpfnWndProc = u3_proc; wc.hInstance = hi; wc.lpszClassName = L"S120_U3";
        RegisterClassExW(&wc);
        h = CreateWindowExW(0, L"S120_U3", L"", WS_OVERLAPPEDWINDOW, 10, 10, 120, 80, NULL, NULL, hi, NULL);
        g_u3_n = 0; g_u3_seq[0] = 0;
        r1 = ShowWindow(h, SW_SHOWNOACTIVATE);
        strcpy(seq1, g_u3_seq);
        r2 = ShowWindow(h, SW_SHOWNOACTIVATE);
        g_u3_n = 0; g_u3_seq[0] = 0;
        r3 = ShowWindow(h, SW_HIDE);
        strcpy(seq3, g_u3_seq);
        r4 = ShowWindow(h, SW_HIDE);
        DestroyWindow(h);
        UnregisterClassW(L"S120_U3", hi);
        g_ret = 1; g_err = 0;
        ROW("r1=%d r2=%d r3=%d r4=%d seq1=%s seq3=%s", r1, r2, r3, r4, seq1, seq3);
    }

    if (CASE("S120-GSA-04.u32.destroy.order_and_cleanup")) {
        WNDCLASSEXW wc;
        HWND c3, tmp;
        DWORD e_ch, e_top;
        BOOL hk1, re_hk = FALSE, prop_gone, viewer_gone, kill_after;
        char eb1[16], eb2[16];
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        wc.lpfnWndProc = u4_proc; wc.hInstance = hi; wc.lpszClassName = L"S120_U4";
        RegisterClassExW(&wc);
        g_u4_ord[0] = 0;
        g_u4_p = CreateWindowExW(0, L"S120_U4", L"", WS_OVERLAPPED, 0, 0, 100, 80, NULL, NULL, hi, NULL);
        g_u4_c1 = CreateWindowExW(0, L"S120_U4", L"", WS_CHILD, 0, 0, 20, 20, g_u4_p, NULL, hi, NULL);
        g_u4_c2 = CreateWindowExW(0, L"S120_U4", L"", WS_CHILD, 0, 0, 20, 20, g_u4_p, NULL, hi, NULL);
        c3 = CreateWindowExW(0, L"S120_U4", L"", WS_CHILD, 0, 0, 20, 20, g_u4_p, NULL, hi, NULL);
        SetLastError(SEED); DestroyWindow(c3); e_ch = GetLastError();
        SetPropW(g_u4_p, L"S120P", (HANDLE)(ULONG_PTR)7);
        SetTimer(g_u4_p, 99, 60000, NULL);
        hk1 = RegisterHotKey(g_u4_p, 77, MOD_CONTROL | MOD_ALT | MOD_SHIFT, 'Z');
        SetClipboardViewer(g_u4_p);
        SetLastError(SEED); DestroyWindow(g_u4_p); e_top = GetLastError();
        prop_gone = (GetPropW(g_u4_p, L"S120P") == NULL);
        viewer_gone = (GetClipboardViewer() != g_u4_p);
        kill_after = KillTimer(g_u4_p, 99);
        tmp = CreateWindowExW(0, L"S120_U4", L"", WS_OVERLAPPED, 0, 0, 20, 20, NULL, NULL, hi, NULL);
        if (hk1 && tmp) {
            re_hk = RegisterHotKey(tmp, 77, MOD_CONTROL | MOD_ALT | MOD_SHIFT, 'Z');
            if (re_hk) UnregisterHotKey(tmp, 77);
        }
        if (tmp) DestroyWindow(tmp);
        UnregisterClassW(L"S120_U4", hi);
        g_ret = 1; g_err = 0;
        ROW("gle_child=%s gle_top=%s order=%s prop_gone=%d viewer_gone=%d kill=%d hk1=%d re_hk=%d",
            fmt_err(e_ch, eb1), fmt_err(e_top, eb2), g_u4_ord, prop_gone != 0, viewer_gone != 0,
            kill_after != 0, hk1 != 0, re_hk != 0);
    }

    if (CASE("S120-GSA-05.u32.defwndproc.returns")) {
        WNDCLASSEXW wc0, wc1;
        HWND w0, w1;
        HDC mdc = CreateCompatibleDC(NULL);
        CREATESTRUCTW cs;
        LRESULT ncc, eb0, eb1, nca, sc_cl0, sc_cl1, sc_cap, sc_left, sc_err, cls;
        BOOL alive;
        memset(&cs, 0, sizeof cs);
        memset(&wc0, 0, sizeof wc0); wc0.cbSize = sizeof wc0;
        memset(&wc1, 0, sizeof wc1); wc1.cbSize = sizeof wc1;
        wc0.lpfnWndProc = DefWindowProcW; wc0.hInstance = hi; wc0.lpszClassName = L"S120_U5A";
        wc1.lpfnWndProc = DefWindowProcW; wc1.hInstance = hi; wc1.lpszClassName = L"S120_U5B";
        wc1.hbrBackground = (HBRUSH)(ULONG_PTR)(COLOR_WINDOW + 1);
        wc1.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
        RegisterClassExW(&wc0); RegisterClassExW(&wc1);
        w0 = CreateWindowExW(0, L"S120_U5A", L"", WS_OVERLAPPED, 0, 0, 60, 60, NULL, NULL, hi, NULL);
        w1 = CreateWindowExW(0, L"S120_U5B", L"", WS_OVERLAPPED, 0, 0, 60, 60, NULL, NULL, hi, NULL);
        ncc = DefWindowProcW(w0, WM_NCCREATE, 0, (LPARAM)&cs);
        eb0 = DefWindowProcW(w0, WM_ERASEBKGND, (WPARAM)mdc, 0);
        eb1 = DefWindowProcW(w1, WM_ERASEBKGND, (WPARAM)mdc, 0);
        nca = DefWindowProcW(w0, WM_NCACTIVATE, TRUE, 0);
        sc_cl0 = DefWindowProcW(w0, WM_SETCURSOR, (WPARAM)w0, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
        sc_cl1 = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
        sc_cap = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(HTCAPTION, WM_MOUSEMOVE));
        sc_left = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
        sc_err = DefWindowProcW(w1, WM_SETCURSOR, (WPARAM)w1, MAKELPARAM(HTERROR, 0));
        cls = DefWindowProcW(w0, WM_CLOSE, 0, 0);
        alive = IsWindow(w0);
        if (alive) DestroyWindow(w0);
        DestroyWindow(w1);
        DeleteDC(mdc);
        UnregisterClassW(L"S120_U5A", hi); UnregisterClassW(L"S120_U5B", hi);
        g_ret = 1; g_err = 0;
        ROW("ncc=%lld eb0=%lld eb1=%lld nca=%lld sc_cl0=%s sc_cl1=%s sc_cap=%s sc_left=%s sc_err=%s cls=%lld alive=%d",
            (long long)ncc, (long long)eb0, (long long)eb1, (long long)nca,
            norm_sc(sc_cl0), norm_sc(sc_cl1), norm_sc(sc_cap), norm_sc(sc_left), norm_sc(sc_err),
            (long long)cls, alive != 0);
    }

    if (CASE("S120-GSA-06.u32.registerclass.atom_and_errors")) {
        WNDCLASSEXW wc, out;
        ATOM a_bad, a1, a_dup;
        DWORD e_bad, e_ok, e_dup, e_gci, e_busy;
        BOOL gci, unr_busy, unr_ok;
        HWND h;
        char b_ok[16], b_gci[16];
        memset(&wc, 0, sizeof wc);
        memset(&out, 0, sizeof out); out.cbSize = sizeof out;
        wc.cbSize = 4; wc.lpfnWndProc = DefWindowProcW; wc.hInstance = hi; wc.lpszClassName = L"S120_U6";
        SetLastError(SEED); a_bad = RegisterClassExW(&wc); e_bad = GetLastError();
        wc.cbSize = sizeof wc;
        SetLastError(SEED); a1 = RegisterClassExW(&wc); e_ok = GetLastError();
        SetLastError(SEED); a_dup = RegisterClassExW(&wc); e_dup = GetLastError();
        SetLastError(SEED); gci = GetClassInfoExW(hi, L"S120_U6", &out); e_gci = GetLastError();
        h = CreateWindowExW(0, L"S120_U6", L"", WS_OVERLAPPED, 0, 0, 20, 20, NULL, NULL, hi, NULL);
        SetLastError(SEED); unr_busy = UnregisterClassW(L"S120_U6", hi); e_busy = GetLastError();
        DestroyWindow(h);
        unr_ok = UnregisterClassW(L"S120_U6", hi);
        g_ret = 1; g_err = 0;
        ROW("bad=%u/%lu atom_hi=%d e_ok=%s dup=%u/%lu gci_eq=%d/%s busy=%d/%lu unr=%d",
            (unsigned)a_bad, (unsigned long)e_bad, a1 >= 0xC000, fmt_err(e_ok, b_ok),
            (unsigned)a_dup, (unsigned long)e_dup, gci == (BOOL)a1, fmt_err(e_gci, b_gci),
            unr_busy != 0, (unsigned long)e_busy, unr_ok != 0);
    }

    if (CASE("S120-GSA-07.u32.msgq.paint_timer_priority_qs")) {
        WNDCLASSEXW wc;
        HWND h;
        MSG msg;
        DWORD qs1, qs2;
        UINT got[3] = { 0, 0, 0 };
        int i;
        const char *nm[3];
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        wc.lpfnWndProc = DefWindowProcW; wc.hInstance = hi; wc.lpszClassName = L"S120_U7";
        RegisterClassExW(&wc);
        h = CreateWindowExW(0, L"S120_U7", L"", WS_OVERLAPPED, 0, 0, 80, 60, NULL, NULL, hi, NULL);
        ShowWindow(h, SW_SHOWNOACTIVATE);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_PAINT) ValidateRect(h, NULL);
        }
        SetTimer(h, 1, 1, NULL);
        Sleep(30);
        InvalidateRect(h, NULL, FALSE);
        PostMessageW(h, WM_APP + 1, 0, 0);
        qs1 = GetQueueStatus(QS_POSTMESSAGE | QS_PAINT | QS_TIMER);
        qs2 = GetQueueStatus(QS_POSTMESSAGE | QS_PAINT | QS_TIMER);
        for (i = 0; i < 3; i++) {
            if (PeekMessageW(&msg, h, 0, 0, PM_REMOVE)) {
                got[i] = msg.message;
                if (msg.message == WM_PAINT) ValidateRect(h, NULL);
                if (msg.message == WM_TIMER) KillTimer(h, 1);
            }
            nm[i] = (got[i] == WM_APP + 1) ? "app" : (got[i] == WM_PAINT) ? "paint" : (got[i] == WM_TIMER) ? "timer" : "other";
        }
        KillTimer(h, 1);
        DestroyWindow(h);
        UnregisterClassW(L"S120_U7", hi);
        g_ret = 1; g_err = 0;
        ROW("qs1_lo=0x%04X qs2_lo=0x%04X qs2_hi=0x%04X order=%s,%s,%s",
            (unsigned)LOWORD(qs1), (unsigned)LOWORD(qs2), (unsigned)HIWORD(qs2), nm[0], nm[1], nm[2]);
    }

    if (CASE("S120-GSA-08.u32.send_post.lasterr_and_invalid")) {
        HWND h = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 20, 20, HWND_MESSAGE, NULL, hi, NULL);
        DWORD_PTR res = 0xDEAD;
        BOOL r_bad, r_ptr;
        LRESULT sr_bad, sr_flg, sr_big;
        DWORD e_bad, se_bad, se_flg, se_big, e_ptr;
        int res_z;
        char bf[16], bb[16];
        SetLastError(SEED); r_bad = PostMessageW((HWND)(ULONG_PTR)0x12345, WM_APP, 0, 0); e_bad = GetLastError();
        SetLastError(SEED); sr_bad = SendMessageTimeoutW((HWND)(ULONG_PTR)0x12345, WM_NULL, 0, 0, SMTO_NORMAL, 10, &res); se_bad = GetLastError();
        res_z = (res == 0);
        res = 0xDEAD;
        SetLastError(SEED); sr_flg = SendMessageTimeoutW(h, WM_NULL, 0, 0, 0xFFFF, 10, &res); se_flg = GetLastError();
        SetLastError(SEED); sr_big = SendMessageTimeoutW(h, 0x10000, 0, 0, SMTO_NORMAL, 10, &res); se_big = GetLastError();
        SetLastError(SEED); r_ptr = PostMessageW(h, WM_SETTEXT, 0, (LPARAM)L"x"); e_ptr = GetLastError();
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("pbad=%d/%lu sbad=%lld/%lu/%d sflg=%lld/%s sbig=%lld/%s pptr=%d/%lu",
            r_bad != 0, (unsigned long)e_bad, (long long)sr_bad, (unsigned long)se_bad, res_z,
            (long long)sr_flg, fmt_err(se_flg, bf), (long long)sr_big, fmt_err(se_big, bb),
            r_ptr != 0, (unsigned long)e_ptr);
    }

    if (CASE("S120-GSA-09.u32.focus_enable.self_and_disabled")) {
        WNDCLASSEXW wc;
        HWND p, c, d, p2, r_dis, r_anull, r_ach;
        int f0, dis_ok, f_self_null, anull_kept, ach_top;
        memset(&wc, 0, sizeof wc); wc.cbSize = sizeof wc;
        wc.lpfnWndProc = u9_proc; wc.hInstance = hi; wc.lpszClassName = L"S120_U9";
        RegisterClassExW(&wc);
        p = CreateWindowExW(0, L"S120_U9", L"", WS_OVERLAPPED | WS_VISIBLE, 0, 0, 100, 80, NULL, NULL, hi, NULL);
        c = CreateWindowExW(0, L"S120_U9", L"", WS_CHILD | WS_VISIBLE, 0, 0, 40, 30, p, NULL, hi, NULL);
        d = CreateWindowExW(0, L"S120_U9", L"", WS_OVERLAPPED | WS_VISIBLE | WS_DISABLED, 0, 0, 60, 60, NULL, NULL, hi, NULL);
        p2 = CreateWindowExW(0, L"S120_U9", L"", WS_OVERLAPPED | WS_VISIBLE, 0, 0, 100, 80, NULL, NULL, hi, NULL);
        g_u9_c = c; g_u9_kf = 0;
        SetActiveWindow(p); SetFocus(c);
        f0 = (GetFocus() == c);
        r_dis = SetFocus(d);
        dis_ok = (r_dis == NULL && GetFocus() == c);
        EnableWindow(c, FALSE);
        f_self_null = (GetFocus() == NULL);
        EnableWindow(c, TRUE);
        SetActiveWindow(p);
        r_anull = SetActiveWindow(NULL);
        anull_kept = (r_anull == NULL && GetActiveWindow() == p);
        SetActiveWindow(p2);
        r_ach = SetActiveWindow(c);
        ach_top = (r_ach == p2 && GetActiveWindow() == p);
        DestroyWindow(p2); DestroyWindow(d); DestroyWindow(p);
        UnregisterClassW(L"S120_U9", hi);
        g_ret = 1; g_err = 0;
        ROW("f0=%d dis_ok=%d kf=%d f_self_null=%d anull_kept=%d ach_top=%d",
            f0, dis_ok, g_u9_kf, f_self_null, anull_kept, ach_top);
    }
}

/* ==========================================================================
 * GROUP 2: gsa_gdi (S120-GSA-10 .. S120-GSA-18)
 * ========================================================================== */
static DWORD WINAPI u17_thr(void *arg)
{
    typedef DWORD (WINAPI *fn_t)(void);
    fn_t fn = (fn_t)arg;
    return fn ? fn() : 0xFFFF;
}

static void grp_gsa_gdi(int arg)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    (void)arg;

    if (CASE("S120-GSA-10.gdi.compatdc.initial_state")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = (HBITMAP)GetCurrentObject(dc, OBJ_BITMAP);
        BITMAP bm;
        SIZE ve = { 0, 0 }, we = { 0, 0 };
        int pen, br, fnt, pal;
        memset(&bm, 0, sizeof bm);
        GetObjectW(hb, sizeof bm, &bm);
        pen = (GetCurrentObject(dc, OBJ_PEN) == GetStockObject(BLACK_PEN));
        br  = (GetCurrentObject(dc, OBJ_BRUSH) == GetStockObject(WHITE_BRUSH));
        fnt = (GetCurrentObject(dc, OBJ_FONT) == GetStockObject(SYSTEM_FONT));
        pal = (GetCurrentObject(dc, OBJ_PAL) == GetStockObject(DEFAULT_PALETTE));
        GetViewportExtEx(dc, &ve);
        GetWindowExtEx(dc, &we);
        g_ret = 1; g_err = 0;
        ROW("bmp=%ldx%ldx%u pen=%d br=%d fnt=%d pal=%d bkm=%d bkc=%08lX txc=%08lX ta=%u mm=%d ve=%ldx%ld we=%ldx%ld",
            bm.bmWidth, bm.bmHeight, (unsigned)bm.bmBitsPixel, pen, br, fnt, pal,
            GetBkMode(dc), (unsigned long)GetBkColor(dc), (unsigned long)GetTextColor(dc),
            (unsigned)GetTextAlign(dc), GetMapMode(dc), ve.cx, ve.cy, we.cx, we.cy);
        DeleteDC(dc);
    }

    if (CASE("S120-GSA-11.gdi.selectobj.bitmap_busy_and_type")) {
        HDC dc1 = CreateCompatibleDC(NULL), dc2 = CreateCompatibleDC(NULL), sdc = GetDC(NULL);
        HBITMAP hb = CreateBitmap(4, 4, 1, 32, NULL);
        HGDIOBJ old1 = SelectObject(dc1, hb), r_busy, r_same, r_disp, r_pal;
        DWORD e_busy, e_disp, e_pal;
        char b1[16], b2[16], b3[16];
        SetLastError(SEED); r_busy = SelectObject(dc2, hb); e_busy = GetLastError();
        r_same = SelectObject(dc1, hb);
        SetLastError(SEED); r_disp = SelectObject(sdc, hb); e_disp = GetLastError();
        SetLastError(SEED); r_pal = SelectObject(dc1, GetStockObject(DEFAULT_PALETTE)); e_pal = GetLastError();
        SelectObject(dc1, old1);
        DeleteObject(hb); ReleaseDC(NULL, sdc); DeleteDC(dc2); DeleteDC(dc1);
        g_ret = 1; g_err = 0;
        ROW("busy=%d/%s same=%d disp=%d/%s pal=%d/%s",
            r_busy == NULL, fmt_err(e_busy, b1), r_same == hb,
            r_disp == NULL, fmt_err(e_disp, b2), r_pal == NULL, fmt_err(e_pal, b3));
    }

    if (CASE("S120-GSA-12.gdi.deleteobj.selected_object")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateBitmap(4, 4, 1, 32, NULL);
        HPEN hp = CreatePen(PS_SOLID, 1, 0);
        HBRUSH hbr = CreateSolidBrush(0x123456);
        HGDIOBJ ob = SelectObject(dc, hb), op = SelectObject(dc, hp), obr = SelectObject(dc, hbr);
        BOOL db = DeleteObject(hb); DWORD tb1 = GetObjectType(hb);
        BOOL dp = DeleteObject(hp); DWORD tp1 = GetObjectType(hp);
        BOOL dbr = DeleteObject(hbr); DWORD tbr1 = GetObjectType(hbr);
        BOOL dstk = DeleteObject(GetStockObject(WHITE_BRUSH));
        DWORD tb2, tp2, tbr2;
        SelectObject(dc, ob); SelectObject(dc, op); SelectObject(dc, obr);
        tb2 = GetObjectType(hb); tp2 = GetObjectType(hp); tbr2 = GetObjectType(hbr);
        if (tb2) DeleteObject(hb);
        if (tp2) DeleteObject(hp);
        if (tbr2) DeleteObject(hbr);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("bmp=%d/%lu/%lu pen=%d/%lu/%lu br=%d/%lu/%lu stk=%d",
            db != 0, (unsigned long)tb1, (unsigned long)tb2,
            dp != 0, (unsigned long)tp1, (unsigned long)tp2,
            dbr != 0, (unsigned long)tbr1, (unsigned long)tbr2, dstk != 0);
    }

    if (CASE("S120-GSA-13.gdi.savedc_restoredc.stack_and_bmp")) {
        HDC dc1 = CreateCompatibleDC(NULL), dc2 = CreateCompatibleDC(NULL);
        HBITMAP hb1 = CreateBitmap(4, 4, 1, 32, NULL), hb2 = CreateBitmap(4, 4, 1, 32, NULL);
        HGDIOBJ def1 = GetCurrentObject(dc1, OBJ_BITMAP), def2 = GetCurrentObject(dc2, OBJ_BITMAP), cur;
        BOOL r0, r_oob, r_p1, r_after, r_busy;
        DWORD e0, e_oob;
        int s1, s2;
        COLORREF tc1;
        const char *cname;
        char b0[16], bo[16];
        SetLastError(SEED); r0 = RestoreDC(dc1, 0); e0 = GetLastError();
        SetLastError(SEED); r_oob = RestoreDC(dc1, -1); e_oob = GetLastError();
        SetTextColor(dc1, 0x11); s1 = SaveDC(dc1);
        SetTextColor(dc1, 0x22); s2 = SaveDC(dc1);
        SetTextColor(dc1, 0x33);
        r_p1 = RestoreDC(dc1, 1); tc1 = GetTextColor(dc1);
        r_after = RestoreDC(dc1, -1);
        SelectObject(dc1, hb1); SaveDC(dc1);
        SelectObject(dc1, hb2); SelectObject(dc2, hb1);
        r_busy = RestoreDC(dc1, -1);
        cur = GetCurrentObject(dc1, OBJ_BITMAP);
        cname = (cur == hb2) ? "hb2" : (cur == hb1) ? "hb1" : (cur == def1) ? "def" : "other";
        SelectObject(dc1, def1); SelectObject(dc2, def2);
        DeleteObject(hb1); DeleteObject(hb2); DeleteDC(dc2); DeleteDC(dc1);
        g_ret = 1; g_err = 0;
        ROW("r0=%d/%s roob=%d/%s s12=%d/%d rp1=%d tc=0x%02lX rafter=%d rbusy=%d cur=%s",
            r0 != 0, fmt_err(e0, b0), r_oob != 0, fmt_err(e_oob, bo), s1, s2, r_p1 != 0,
            (unsigned long)tc1, r_after != 0, r_busy != 0, cname);
    }

    if (CASE("S120-GSA-14.gdi.releasedc_vs_deletedc")) {
        HWND h = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 20, 20, HWND_MESSAGE, NULL, hi, NULL);
        HDC memdc = CreateCompatibleDC(NULL), wdc = GetDC(h);
        int rel_mem = ReleaseDC(NULL, memdc);
        DWORD mem_t = GetObjectType(memdc);
        BOOL del_win = DeleteDC(wdc);
        DWORD win_t = GetObjectType(wdc);
        BOOL del_mem, del_bad;
        DWORD mem_t2, e_bad;
        char bb[16];
        if (win_t) ReleaseDC(h, wdc);
        del_mem = DeleteDC(memdc); mem_t2 = GetObjectType(memdc);
        SetLastError(SEED); del_bad = DeleteDC((HDC)(ULONG_PTR)0x12345); e_bad = GetLastError();
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("rel_mem=%d mem_t=%lu del_win=%d win_t=%lu del_mem=%d mem_t2=%lu del_bad=%d/%s",
            rel_mem, (unsigned long)mem_t, del_win != 0, (unsigned long)win_t,
            del_mem != 0, (unsigned long)mem_t2, del_bad != 0, fmt_err(e_bad, bb));
    }

    if (CASE("S120-GSA-15.gdi.pixel_blt.clip_and_lasterr")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateBitmap(4, 4, 1, 32, NULL);
        HGDIOBJ ob = SelectObject(dc, hb);
        COLORREF p_in, p_out;
        BOOL pv_out, pat_src, blt_w, blt_ns;
        DWORD e_po, e_pvo, e_pat, e_bns;
        char b1[16], b2[16], b3[16], b4[16];
        IntersectClipRect(dc, 0, 0, 2, 2);
        p_in = SetPixel(dc, 1, 1, 0x00112233);
        SetLastError(SEED); p_out = SetPixel(dc, 3, 3, 0x00112233); e_po = GetLastError();
        SetLastError(SEED); pv_out = SetPixelV(dc, 3, 3, 0x00112233); e_pvo = GetLastError();
        SetLastError(SEED); pat_src = PatBlt(dc, 0, 0, 2, 2, SRCCOPY); e_pat = GetLastError();
        blt_w = BitBlt(dc, 0, 0, 2, 2, NULL, 0, 0, WHITENESS);
        SetLastError(SEED); blt_ns = BitBlt(dc, 0, 0, 2, 2, NULL, 0, 0, SRCCOPY); e_bns = GetLastError();
        SelectObject(dc, ob); DeleteObject(hb); DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("pin=%08lX pout=%08lX/%s pvout=%d/%s patsrc=%d/%s bltw=%d bltns=%d/%s",
            (unsigned long)p_in, (unsigned long)p_out, fmt_err(e_po, b1),
            pv_out != 0, fmt_err(e_pvo, b2), pat_src != 0, fmt_err(e_pat, b3),
            blt_w != 0, blt_ns != 0, fmt_err(e_bns, b4));
    }

    if (CASE("S120-GSA-16.comctl.initex_and_statusbar")) {
        HMODULE m = LoadLibraryW(L"comctl32.dll");
        typedef BOOL (WINAPI *p_init)(const INITCOMMONCONTROLSEX *);
        typedef HWND (WINAPI *p_sb)(LONG, LPCWSTR, HWND, UINT);
        p_init fn_init = m ? (p_init)GET(m, "InitCommonControlsEx") : NULL;
        p_sb fn_sb = m ? (p_sb)GET(m, "CreateStatusWindowW") : NULL;
        INITCOMMONCONTROLSEX icc;
        BOOL r_null = 0, r_sz = 0, r_z = 0, r_hi = 0, r_ok = 0;
        DWORD e_null = 0, e_sz = 0, e_z = 0, e_hi = 0, st = 0;
        HWND p = NULL, sb = NULL;
        WCHAR txt[32] = L"";
        char b1[16], b2[16], b3[16], b4[16];
        if (fn_init) {
            SetLastError(SEED); r_null = fn_init(NULL); e_null = GetLastError();
            icc.dwSize = 4; icc.dwICC = ICC_BAR_CLASSES;
            SetLastError(SEED); r_sz = fn_init(&icc); e_sz = GetLastError();
            icc.dwSize = sizeof icc; icc.dwICC = 0;
            SetLastError(SEED); r_z = fn_init(&icc); e_z = GetLastError();
            icc.dwSize = sizeof icc; icc.dwICC = 0x80000000u;
            SetLastError(SEED); r_hi = fn_init(&icc); e_hi = GetLastError();
            icc.dwSize = sizeof icc; icc.dwICC = ICC_BAR_CLASSES;
            r_ok = fn_init(&icc);
        }
        if (fn_sb) {
            p = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPED, 0, 0, 200, 100, NULL, NULL, hi, NULL);
            sb = fn_sb(WS_CHILD, L"S120", p, 101);
            if (sb) { st = (DWORD)GetWindowLongPtrW(sb, GWL_STYLE); GetWindowTextW(sb, txt, 32); }
            if (p) DestroyWindow(p);
        }
        g_ret = 1; g_err = 0;
        ROW("null=%d/%s sz=%d/%s zero=%d/%s hi=%d/%s ok=%d sb=%d st=0x%08lX txt=%ls",
            r_null != 0, fmt_err(e_null, b1), r_sz != 0, fmt_err(e_sz, b2),
            r_z != 0, fmt_err(e_z, b3), r_hi != 0, fmt_err(e_hi, b4),
            r_ok != 0, sb != NULL, (unsigned long)st, txt);
    }

    if (CASE("S120-GSA-17.comdlg.ext_error_lifecycle")) {
        HMODULE m = LoadLibraryW(L"comdlg32.dll");
        typedef DWORD (WINAPI *p_err)(void);
        typedef BOOL (WINAPI *p_gofn)(LPOPENFILENAMEW);
        typedef short (WINAPI *p_gft)(LPCWSTR, LPWSTR, WORD);
        p_err fn_err = m ? (p_err)GET(m, "CommDlgExtendedError") : NULL;
        p_gofn fn_gofn = m ? (p_gofn)GET(m, "GetOpenFileNameW") : NULL;
        p_gft fn_gft = m ? (p_gft)GET(m, "GetFileTitleW") : NULL;
        DWORD e0 = 99, e1 = 99, e1b = 99, e_ft = 99, e_thr = 99, e_null = 99;
        BOOL r1 = 0, r_null = 0;
        if (fn_err && fn_gofn && fn_gft) {
            OPENFILENAMEW ofn;
            WCHAR t[64] = L"";
            HANDLE th;
            memset(&ofn, 0, sizeof ofn);
            e0 = fn_err();
            ofn.lStructSize = 1;
            r1 = fn_gofn(&ofn);
            e1 = fn_err(); e1b = fn_err();
            fn_gft(L"C:\\a\\b.txt", t, 64);
            e_ft = fn_err();
            th = CreateThread(NULL, 0, u17_thr, (void *)fn_err, 0, NULL);
            if (th) { WaitForSingleObject(th, 5000); GetExitCodeThread(th, &e_thr); CloseHandle(th); }
            r_null = fn_gofn(NULL);
            e_null = fn_err();
        }
        g_ret = 1; g_err = 0;
        ROW("e0=%lu r1=%d e1=%lu e1b=%lu e_ft=%lu e_thr=%lu rnull=%d enull=%lu",
            (unsigned long)e0, r1 != 0, (unsigned long)e1, (unsigned long)e1b,
            (unsigned long)e_ft, (unsigned long)e_thr, r_null != 0, (unsigned long)e_null);
    }

    if (CASE("S120-GSA-18.dwm_uxtheme.headless_contract")) {
        HMODULE dwm = LoadLibraryW(L"dwmapi.dll"), uxt = LoadLibraryW(L"uxtheme.dll");
        typedef HRESULT (WINAPI *p_ice)(BOOL *);
        typedef HRESULT (WINAPI *p_ec)(UINT);
        typedef HRESULT (WINAPI *p_gwa)(HWND, DWORD, PVOID, DWORD);
        typedef BOOL (WINAPI *p_ita)(void);
        typedef HANDLE (WINAPI *p_otd)(HWND, LPCWSTR);
        typedef HRESULT (WINAPI *p_ctd)(HANDLE);
        p_ice fn_ice = dwm ? (p_ice)GET(dwm, "DwmIsCompositionEnabled") : NULL;
        p_ec fn_ec = dwm ? (p_ec)GET(dwm, "DwmEnableComposition") : NULL;
        p_gwa fn_gwa = dwm ? (p_gwa)GET(dwm, "DwmGetWindowAttribute") : NULL;
        p_ita fn_ita = uxt ? (p_ita)GET(uxt, "IsThemeActive") : NULL;
        p_otd fn_otd = uxt ? (p_otd)GET(uxt, "OpenThemeData") : NULL;
        p_ctd fn_ctd = uxt ? (p_ctd)GET(uxt, "CloseThemeData") : NULL;
        HWND h = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, hi, NULL);
        BOOL comp = -1, ta = 0;
        HRESULT hr_c = E_FAIL, hr_cn = E_FAIL, hr_ec = E_FAIL, hr_ok = E_FAIL, hr_sz = E_FAIL, hr_badh = E_FAIL;
        HANDLE th1 = NULL, th2 = NULL;
        DWORD e_th2 = SEED;
        RECT rc;
        char b2[16];
        if (fn_ice) { hr_c = fn_ice(&comp); hr_cn = fn_ice(NULL); }
        if (fn_ec) hr_ec = fn_ec(0);
        if (fn_gwa) {
            hr_ok = fn_gwa(h, 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */, &rc, sizeof rc);
            hr_sz = fn_gwa(h, 9, &rc, 4);
            hr_badh = fn_gwa((HWND)(ULONG_PTR)0x12345, 9, &rc, sizeof rc);
        }
        if (fn_ita) ta = fn_ita();
        if (fn_otd) {
            th1 = fn_otd(h, L"Button");
            if (th1 && fn_ctd) fn_ctd(th1);
            SetLastError(SEED); th2 = fn_otd(h, L"NoSuchClass_S120"); e_th2 = GetLastError();
            if (th2 && fn_ctd) fn_ctd(th2);
        }
        DestroyWindow(h);
        g_ret = 1; g_err = 0;
        ROW("comp=%08lX/%d cn=%08lX ec=%08lX attr=%08lX/%08lX/%08lX ta=%d th1=%d th2=%d/%s",
            (unsigned long)hr_c, comp != 0, (unsigned long)hr_cn, (unsigned long)hr_ec,
            (unsigned long)hr_ok, (unsigned long)hr_sz, (unsigned long)hr_badh,
            ta != 0, th1 != NULL, th2 != NULL, fmt_err(e_th2, b2));
    }
}

/* ==========================================================================
 * GROUP 3: gsa_shl (S120-GSA-19..24, S120-GSA-36, S120-GSA-37)
 * ========================================================================== */
static int ends_with_ci(const WCHAR *s, const WCHAR *suf)
{
    size_t ls = wcslen(s), l2 = wcslen(suf);
    if (ls < l2) return 0;
    return _wcsicmp(s + ls - l2, suf) == 0;
}

typedef struct {
    HRESULT apt0, apt1, apt2;
    int r_attr, dn, tn, r_real, ico, r_cb0, r_cb4;
} S21Res;

static DWORD WINAPI s21_worker(void *arg)
{
    S21Res *r = (S21Res *)arg;
    SHFILEINFOW sfi;
    int at, aq;
    r->apt0 = get_apt(&at, &aq);
    memset(&sfi, 0, sizeof sfi);
    r->r_attr = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
        SHGFI_USEFILEATTRIBUTES | SHGFI_DISPLAYNAME | SHGFI_TYPENAME) != 0;
    r->dn = (sfi.szDisplayName[0] != 0);
    r->tn = (sfi.szTypeName[0] != 0);
    r->apt1 = get_apt(&at, &aq);
    memset(&sfi, 0, sizeof sfi);
    r->r_real = SHGetFileInfoW(L"C:\\Windows\\System32\\kernel32.dll", 0, &sfi, sizeof sfi,
        SHGFI_DISPLAYNAME | SHGFI_ICON) != 0;
    r->ico = (sfi.hIcon != NULL);
    if (sfi.hIcon) DestroyIcon(sfi.hIcon);
    r->apt2 = get_apt(&at, &aq);
    r->r_cb0 = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, 0, SHGFI_USEFILEATTRIBUTES | SHGFI_DISPLAYNAME) != 0;
    r->r_cb4 = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, 4, SHGFI_USEFILEATTRIBUTES | SHGFI_DISPLAYNAME) != 0;
    return 0;
}

static void grp_gsa_shl(int arg)
{
    static const WCHAR lm_sub[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\tt_s120_lm.exe";
    static const WCHAR cu_sub[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\tt_s120_cu.exe";
    WCHAR cmdpath[MAX_PATH] = L"";
    (void)arg;
    GetSystemDirectoryW(cmdpath, MAX_PATH - 16);
    wcscat(cmdpath, L"\\cmd.exe");

    if (CASE("S120-GSA-19.shell.app_paths.hklm_vs_hkcu_shellexec")) {
        HKEY hklm = NULL, hkcu = NULL;
        LONG rlm, rcu;
        const WCHAR *names[4] = { L"tt_s120_lm.exe", L"tt_s120_lm", L"tt_s120_cu.exe", L"tt_s120_cu" };
        int ok[4] = { 0, 0, 0, 0 };
        DWORD err[4] = { 0, 0, 0, 0 };
        int i;
        rlm = RegCreateKeyExW(HKEY_LOCAL_MACHINE, lm_sub, 0, NULL, 0, KEY_WRITE, NULL, &hklm, NULL);
        if (rlm == ERROR_SUCCESS) {
            RegSetValueExW(hklm, NULL, 0, REG_SZ, (const BYTE *)cmdpath, (DWORD)((wcslen(cmdpath) + 1) * sizeof(WCHAR)));
            RegCloseKey(hklm);
        }
        rcu = RegCreateKeyExW(HKEY_CURRENT_USER, cu_sub, 0, NULL, 0, KEY_WRITE, NULL, &hkcu, NULL);
        if (rcu == ERROR_SUCCESS) {
            RegSetValueExW(hkcu, NULL, 0, REG_SZ, (const BYTE *)cmdpath, (DWORD)((wcslen(cmdpath) + 1) * sizeof(WCHAR)));
            RegCloseKey(hkcu);
        }
        for (i = 0; i < 4; i++) {
            SHELLEXECUTEINFOW sei;
            memset(&sei, 0, sizeof sei);
            sei.cbSize = sizeof sei;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
            sei.lpFile = names[i];
            sei.lpParameters = L"/c exit 0";
            sei.nShow = SW_HIDE;
            SetLastError(SEED);
            ok[i] = ShellExecuteExW(&sei) != 0;
            err[i] = GetLastError();
            if (ok[i] && sei.hProcess) { WaitForSingleObject(sei.hProcess, 3000); CloseHandle(sei.hProcess); }
        }
        if (rlm == ERROR_SUCCESS) RegDeleteKeyW(HKEY_LOCAL_MACHINE, lm_sub);
        if (rcu == ERROR_SUCCESS) RegDeleteKeyW(HKEY_CURRENT_USER, cu_sub);
        g_ret = 1; g_err = 0;
        {
            char e0[16], e1[16], e2[16], e3[16];
            ROW("lm_reg=%ld cu_reg=%ld lm_ext=%d/%s lm_noext=%d/%s cu_ext=%d/%s cu_noext=%d/%s",
                (long)rlm, (long)rcu, ok[0], fmt_err(err[0], e0), ok[1], fmt_err(err[1], e1),
                ok[2], fmt_err(err[2], e2), ok[3], fmt_err(err[3], e3));
        }
    }

    if (CASE("S120-GSA-20.shell.app_paths.assoc_and_findexec")) {
        HMODULE shl = LoadLibraryW(L"shlwapi.dll");
        typedef HRESULT (WINAPI *p_aq)(DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
        p_aq fn_aq = shl ? (p_aq)GET(shl, "AssocQueryStringW") : NULL;
        HKEY hklm = NULL, hkcu = NULL;
        LONG rlm = RegCreateKeyExW(HKEY_LOCAL_MACHINE, lm_sub, 0, NULL, 0, KEY_WRITE, NULL, &hklm, NULL);
        LONG rcu = RegCreateKeyExW(HKEY_CURRENT_USER, cu_sub, 0, NULL, 0, KEY_WRITE, NULL, &hkcu, NULL);
        HRESULT hr_lm = E_FAIL, hr_lm0 = E_FAIL, hr_cu = E_FAIL;
        int m_lm = 0, m_lm0 = 0, m_cu = 0;
        WCHAR buf[MAX_PATH];
        DWORD n;
        ULONG_PTR fe_lm, fe_cmd, fe_miss;
        int cleared;
        if (rlm == ERROR_SUCCESS) {
            RegSetValueExW(hklm, NULL, 0, REG_SZ, (const BYTE *)cmdpath, (DWORD)((wcslen(cmdpath) + 1) * sizeof(WCHAR)));
            RegCloseKey(hklm);
        }
        if (rcu == ERROR_SUCCESS) {
            RegSetValueExW(hkcu, NULL, 0, REG_SZ, (const BYTE *)cmdpath, (DWORD)((wcslen(cmdpath) + 1) * sizeof(WCHAR)));
            RegCloseKey(hkcu);
        }
        if (fn_aq) {
            n = MAX_PATH; buf[0] = 0; hr_lm = fn_aq(0x2 /* ASSOCF_INIT_BYEXENAME */, 2 /* ASSOCSTR_EXECUTABLE */, L"tt_s120_lm.exe", NULL, buf, &n);
            m_lm = (hr_lm == S_OK && ends_with_ci(buf, L"cmd.exe"));
            n = MAX_PATH; buf[0] = 0; hr_lm0 = fn_aq(0x2, 2, L"tt_s120_lm", NULL, buf, &n);
            m_lm0 = (hr_lm0 == S_OK && ends_with_ci(buf, L"cmd.exe"));
            n = MAX_PATH; buf[0] = 0; hr_cu = fn_aq(0x2, 2, L"tt_s120_cu.exe", NULL, buf, &n);
            m_cu = (hr_cu == S_OK && ends_with_ci(buf, L"cmd.exe"));
        }
        buf[0] = 0; fe_lm = (ULONG_PTR)FindExecutableW(L"tt_s120_lm.exe", NULL, buf);
        buf[0] = 0; fe_cmd = (ULONG_PTR)FindExecutableW(L"cmd.exe", NULL, buf);
        buf[0] = L'X'; buf[1] = 0; fe_miss = (ULONG_PTR)FindExecutableW(L"no_such_s120.xyz", NULL, buf);
        cleared = (buf[0] == 0);
        if (rlm == ERROR_SUCCESS) RegDeleteKeyW(HKEY_LOCAL_MACHINE, lm_sub);
        if (rcu == ERROR_SUCCESS) RegDeleteKeyW(HKEY_CURRENT_USER, cu_sub);
        g_ret = 1; g_err = 0;
        ROW("lm_reg=%ld a_lm=%08lX/%d a_lm0=%08lX/%d a_cu=%08lX/%d fe_lm=%llu fe_cmd=%d fe_miss=%llu/%d",
            (long)rlm, (unsigned long)hr_lm, m_lm, (unsigned long)hr_lm0, m_lm0, (unsigned long)hr_cu, m_cu,
            (unsigned long long)(fe_lm > 32 ? 33 : fe_lm), fe_cmd > 32,
            (unsigned long long)(fe_miss > 32 ? 33 : fe_miss), cleared);
    }

    if (CASE("S120-GSA-21.shell.shgetfileinfo.com_and_cbsize")) {
        S21Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s21_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("apt=%08lX/%08lX/%08lX attr=%d/%d/%d real=%d/%d cb0=%d cb4=%d",
            (unsigned long)r.apt0, (unsigned long)r.apt1, (unsigned long)r.apt2,
            r.r_attr, r.dn, r.tn, r.r_real, r.ico, r.r_cb0, r.r_cb4);
    }

    if (CASE("S120-GSA-22.shell.knownfolder.create_vs_default_and_shgetfolderpath")) {
        HMODULE sh32 = GetModuleHandleW(L"shell32.dll");
        typedef HRESULT (WINAPI *p_kf)(const GUID *, DWORD, HANDLE, PWSTR *);
        p_kf fn_kf = sh32 ? (p_kf)GET(sh32, "SHGetKnownFolderPath") : NULL;
        WCHAR buf[MAX_PATH];
        HRESULT hr_badc, hr_badt, hr_kf = E_FAIL, hr_null = E_FAIL;
        DWORD e_badt;
        int kept, did = -2;
        PWSTR p = NULL;
        IMalloc *m = NULL;
        char bt[16];
        buf[0] = L'Z'; buf[1] = 0;
        hr_badc = SHGetFolderPathW(NULL, 0x3E, NULL, 0, buf);
        kept = (buf[0] == L'Z');
        SetLastError(SEED); hr_badt = SHGetFolderPathW(NULL, CSIDL_APPDATA, (HANDLE)(ULONG_PTR)0x1234, 0, buf); e_badt = GetLastError();
        if (fn_kf) {
            hr_kf = fn_kf(&G_KF_Documents, 0x00004000 /* KF_FLAG_DONT_VERIFY */, NULL, &p);
            if (hr_kf == S_OK && p) {
                if (CoGetMalloc(1, &m) == S_OK && m) { did = IMalloc_DidAlloc(m, p); IMalloc_Release(m); }
                CoTaskMemFree(p);
            }
            hr_null = fn_kf(&G_KF_Documents, 0, NULL, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("badc=%08lX/%d badt=%08lX/%s kf=%08lX/%d kfn=%08lX",
            (unsigned long)hr_badc, kept, (unsigned long)hr_badt, fmt_err(e_badt, bt),
            (unsigned long)hr_kf, did, (unsigned long)hr_null);
    }

    if (CASE("S120-GSA-23.shell.cmdline_to_argv.edge_cases")) {
        WCHAR mod[MAX_PATH] = L"";
        LPWSTR *av;
        int ac, ac_emp = 0, emp_eq = 0, c_lead = 0, c_dbl = 0, c_tri = 0;
        DWORD e_emp, e_np;
        WCHAR a0[32] = L"", bs2[32] = L"", bs3[32] = L"", d1[32] = L"", d2[32] = L"", t1[32] = L"";
        LPWSTR *np;
        char be[16];
        GetModuleFileNameW(NULL, mod, MAX_PATH);
        SetLastError(SEED); av = CommandLineToArgvW(L"", &ac_emp); e_emp = GetLastError();
        if (av && ac_emp == 1) emp_eq = (_wcsicmp(av[0], mod) == 0);
        if (av) LocalFree(av);
        av = CommandLineToArgvW(L"  a  b", &c_lead);
        if (av && c_lead >= 1) wcsncpy(a0, av[0], 31);
        if (av) LocalFree(av);
        av = CommandLineToArgvW(L"p \"a\\\\\" b", &ac);
        if (av && ac >= 2) wcsncpy(bs2, av[1], 31);
        if (av) LocalFree(av);
        av = CommandLineToArgvW(L"p \"a\\\\\\\"\" b", &ac);
        if (av && ac >= 2) wcsncpy(bs3, av[1], 31);
        if (av) LocalFree(av);
        av = CommandLineToArgvW(L"p \"a\"\"b c\"", &c_dbl);
        if (av && c_dbl >= 2) wcsncpy(d1, av[1], 31);
        if (av && c_dbl >= 3) wcsncpy(d2, av[2], 31);
        if (av) LocalFree(av);
        av = CommandLineToArgvW(L"p \"\"\"a\"", &c_tri);
        if (av && c_tri >= 2) wcsncpy(t1, av[1], 31);
        if (av) LocalFree(av);
        SetLastError(SEED); np = CommandLineToArgvW(L"x", NULL); e_np = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%d/%s lead=%d/[%ls] bs2=[%ls] bs3=[%ls] dblq=%d/[%ls]/[%ls] triq=%d/[%ls] nullp=%d/%lu",
            ac_emp, emp_eq, fmt_err(e_emp, be), c_lead, a0, bs2, bs3, c_dbl, d1, d2, c_tri, t1,
            np != NULL, (unsigned long)e_np);
    }

    if (CASE("S120-GSA-24.shlwapi.path_canonicalize.limits_and_flags")) {
        HMODULE shl = LoadLibraryW(L"shlwapi.dll");
        HMODULE kb = LoadLibraryW(L"api-ms-win-core-path-l1-1-0.dll");
        typedef BOOL (WINAPI *p_pc)(LPWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *p_cch)(LPWSTR, size_t, LPCWSTR, ULONG);
        p_pc fn_pc = shl ? (p_pc)GET(shl, "PathCanonicalizeW") : NULL;
        p_cch fn_cch = kb ? (p_cch)GET(kb, "PathCchCanonicalizeEx") : NULL;
        WCHAR o1[MAX_PATH] = L"", o2[MAX_PATH] = L"", o3[MAX_PATH] = L"", o4[MAX_PATH] = L"", o5[MAX_PATH] = L"";
        WCHAR longin[300], cchout[512];
        BOOL r_long = 0;
        HRESULT h0 = E_FAIL, hlp = E_FAIL, hext = E_FAIL;
        int has_ext = 0, i;
        if (!fn_cch) { kb = GetModuleHandleW(L"kernelbase.dll"); if (kb) fn_cch = (p_cch)GET(kb, "PathCchCanonicalizeEx"); }
        longin[0] = L'C'; longin[1] = L':'; longin[2] = L'\\';
        for (i = 3; i < 270; i++) longin[i] = (i % 20 == 0) ? L'\\' : L'a';
        longin[270] = 0;
        if (fn_pc) {
            fn_pc(o1, L"");
            fn_pc(o2, L"C:");
            fn_pc(o3, L"a\\..\\..\\b");
            fn_pc(o4, L"C:\\a\\b.");
            r_long = fn_pc(o5, longin);
        }
        if (fn_cch) {
            h0 = fn_cch(cchout, 512, longin, 0);
            hlp = fn_cch(cchout, 512, longin, 1 /* PATHCCH_ALLOW_LONG_PATHS */);
            cchout[0] = 0;
            hext = fn_cch(cchout, 512, longin, 0x10 /* PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH */);
            has_ext = (wcsncmp(cchout, L"\\\\?\\", 4) == 0);
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%ls drv=%ls climb=%ls dot=%ls pc_long=%d cch0=%08lX cch_lp=%08lX cch_ext=%08lX/%d",
            o1, o2, o3, o4, r_long != 0, (unsigned long)h0, (unsigned long)hlp, (unsigned long)hext, has_ext);
    }

    if (CASE("S120-GSA-36.shlwapi.assoc_query.size_and_trunc")) {
        HMODULE shl = LoadLibraryW(L"shlwapi.dll");
        typedef HRESULT (WINAPI *p_aq)(DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
        p_aq fn_aq = shl ? (p_aq)GET(shl, "AssocQueryStringW") : NULL;
        HKEY hk1 = NULL, hk2 = NULL;
        WCHAR buf[128];
        DWORD n = 0, n0 = 0, n3 = 3, n3b = 3;
        HRESULT hr_sz = E_FAIL, hr_z = E_FAIL, hr_tr = E_FAIL, hr_ntr = E_FAIL, hr_nl0 = E_FAIL, hr_nl1 = E_FAIL;
        int tr_len = -1, ntr_ch = -1;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\.s120t", 0, NULL, 0, KEY_WRITE, NULL, &hk1, NULL) == ERROR_SUCCESS) {
            const WCHAR pid[] = L"TitaniaS120";
            RegSetValueExW(hk1, NULL, 0, REG_SZ, (const BYTE *)pid, sizeof pid);
            RegCloseKey(hk1);
        }
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaS120\\shell\\open\\command", 0, NULL, 0, KEY_WRITE, NULL, &hk2, NULL) == ERROR_SUCCESS) {
            const WCHAR val[] = L"\"C:\\s120_target.exe\" \"%1\"";
            RegSetValueExW(hk2, NULL, 0, REG_SZ, (const BYTE *)val, sizeof val);
            RegCloseKey(hk2);
        }
        if (fn_aq) {
            hr_sz = fn_aq(0, 2, L".s120t", L"open", NULL, &n);
            hr_z = fn_aq(0, 2, L".s120t", L"open", buf, &n0);
            buf[0] = L'X'; buf[1] = 0;
            hr_tr = fn_aq(0, 2, L".s120t", L"open", buf, &n3);
            tr_len = (int)wcslen(buf);
            buf[0] = L'X'; buf[1] = 0;
            hr_ntr = fn_aq(0x40 /* ASSOCF_NOTRUNCATE */, 2, L".s120t", L"open", buf, &n3b);
            ntr_ch = (int)buf[0];
            hr_nl0 = fn_aq(0, 2, L".s120t", L"open", NULL, NULL);
            hr_nl1 = fn_aq(0, 2, L".s120t", L"open", buf, NULL);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaS120\\shell\\open\\command");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaS120\\shell\\open");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaS120\\shell");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaS120");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\.s120t");
        g_ret = 1; g_err = 0;
        ROW("sz=%08lX/%lu z=%08lX/%lu tr=%08lX/%d/%lu ntr=%08lX/%d/%lu nl=%08lX/%08lX",
            (unsigned long)hr_sz, (unsigned long)n, (unsigned long)hr_z, (unsigned long)n0,
            (unsigned long)hr_tr, tr_len, (unsigned long)n3,
            (unsigned long)hr_ntr, ntr_ch, (unsigned long)n3b,
            (unsigned long)hr_nl0, (unsigned long)hr_nl1);
    }

    if (CASE("S120-GSA-37.shell.ole_shcreate_stream.regstream")) {
        HMODULE shl = LoadLibraryW(L"shlwapi.dll");
        typedef IStream *(WINAPI *p_reg)(HKEY, LPCWSTR, LPCWSTR, DWORD);
        typedef IStream *(WINAPI *p_mem)(const BYTE *, UINT);
        p_reg fn_r2 = shl ? (p_reg)GET(shl, "SHOpenRegStream2W") : NULL;
        p_reg fn_r1 = shl ? (p_reg)GET(shl, "SHOpenRegStreamW") : NULL;
        p_mem fn_ms = shl ? (p_mem)GET(shl, "SHCreateMemStream") : NULL;
        IStream *s2 = fn_r2 ? fn_r2(HKEY_CURRENT_USER, L"Software\\Titania_S120_NoKey", L"Val", STGM_READ) : NULL;
        IStream *s1 = fn_r1 ? fn_r1(HKEY_CURRENT_USER, L"Software\\Titania_S120_NoKey", L"Val", STGM_READ) : NULL;
        IStream *ms = fn_ms ? fn_ms(NULL, 0) : NULL;
        HRESULT hr_rd = E_FAIL, hr_st = E_FAIL, hr_neg = E_FAIL;
        DWORD st_ty = 0;
        if (s1) {
            BYTE b[4]; ULONG got = 0; STATSTG st;
            memset(&st, 0, sizeof st);
            hr_rd = IStream_Read(s1, b, 4, &got);
            hr_st = IStream_Stat(s1, &st, STATFLAG_NONAME);
            st_ty = st.type;
            IStream_Release(s1);
        }
        if (s2) IStream_Release(s2);
        if (ms) {
            LARGE_INTEGER li; ULARGE_INTEGER pos;
            li.QuadPart = -1;
            hr_neg = IStream_Seek(ms, li, STREAM_SEEK_SET, &pos);
            IStream_Release(ms);
        }
        g_ret = 1; g_err = 0;
        ROW("s2=%d s1=%d rd=%08lX st=%08lX/%lu ms_neg=%08lX",
            s2 != NULL, s1 != NULL, (unsigned long)hr_rd, (unsigned long)hr_st, (unsigned long)st_ty, (unsigned long)hr_neg);
    }
}

/* ==========================================================================
 * GROUP 4: gsa_ole (S120-GSA-25 .. S120-GSA-35)
 * ========================================================================== */
typedef struct {
    HANDLE ev_go1, ev_done1, ev_go2, ev_done2;
    HRESULT ci0, cg0, ci1, cg1, ci2, cg2;
} S29Ctx;

static DWORD WINAPI s29_worker(void *arg)
{
    S29Ctx *c = (S29Ctx *)arg;
    void *p = NULL, *cf = NULL;
    c->ci0 = CoCreateInstance(&G_CLSID_GlobalOpts, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGlobalOpts, &p);
    if (p) { com_rel(p); p = NULL; }
    c->cg0 = CoGetClassObject(&G_CLSID_WIC1, CLSCTX_INPROC_SERVER, NULL, &G_IClassFactory, &cf);
    if (cf) { com_rel(cf); cf = NULL; }
    SetEvent(c->ev_done1);
    WaitForSingleObject(c->ev_go1, 5000);
    c->ci1 = CoCreateInstance(&G_CLSID_GlobalOpts, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGlobalOpts, &p);
    if (p) { com_rel(p); p = NULL; }
    c->cg1 = CoGetClassObject(&G_CLSID_WIC1, CLSCTX_INPROC_SERVER, NULL, &G_IClassFactory, &cf);
    if (cf) { com_rel(cf); cf = NULL; }
    SetEvent(c->ev_done2);
    WaitForSingleObject(c->ev_go2, 5000);
    c->ci2 = CoCreateInstance(&G_CLSID_GlobalOpts, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGlobalOpts, &p);
    if (p) { com_rel(p); p = NULL; }
    c->cg2 = CoGetClassObject(&G_CLSID_WIC1, CLSCTX_INPROC_SERVER, NULL, &G_IClassFactory, &cf);
    if (cf) { com_rel(cf); cf = NULL; }
    return 0;
}

typedef struct {
    HRESULT hr_cr, hr_sneg, hr_s64;
    DWORD e_cr, type, mode, locks;
    ULONGLONG sz0, pos64, sz1, sz2;
    int nm0, hg_ok;
    SIZE_T gs0;
    ULONG wr;
} S32Res;

static DWORD WINAPI s32_worker(void *arg)
{
    S32Res *r = (S32Res *)arg;
    IStream *stm = NULL;
    STATSTG st0, st1, st2;
    HGLOBAL hg = NULL;
    LARGE_INTEGER li;
    ULARGE_INTEGER p;
    SetLastError(SEED);
    r->hr_cr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    r->e_cr = GetLastError();
    if (stm) {
        memset(&st0, 0, sizeof st0); memset(&st1, 0, sizeof st1); memset(&st2, 0, sizeof st2);
        IStream_Stat(stm, &st0, STATFLAG_DEFAULT);
        r->type = st0.type; r->sz0 = st0.cbSize.QuadPart; r->nm0 = (st0.pwcsName != NULL);
        r->mode = st0.grfMode; r->locks = st0.grfLocksSupported;
        if (st0.pwcsName) CoTaskMemFree(st0.pwcsName);
        if (GetHGlobalFromStream(stm, &hg) == S_OK && hg) { r->hg_ok = 1; r->gs0 = GlobalSize(hg); }
        li.QuadPart = -1; r->hr_sneg = IStream_Seek(stm, li, STREAM_SEEK_SET, &p);
        li.QuadPart = 64; r->hr_s64 = IStream_Seek(stm, li, STREAM_SEEK_SET, &p); r->pos64 = p.QuadPart;
        IStream_Stat(stm, &st1, STATFLAG_NONAME); r->sz1 = st1.cbSize.QuadPart;
        IStream_Write(stm, "abc", 3, &r->wr);
        IStream_Stat(stm, &st2, STATFLAG_NONAME); r->sz2 = st2.cbSize.QuadPart;
        IStream_Release(stm);
    }
    return 0;
}

typedef struct {
    HRESULT pk0, pd0, ps0, apt, pd1, ps1, pv_u4, pv_emp;
    WCHAR u4s[32];
    int emp_len;
} S34Res;

static DWORD WINAPI s34_worker(void *arg)
{
    S34Res *r = (S34Res *)arg;
    HMODULE m = LoadLibraryW(L"propsys.dll");
    typedef struct { GUID fmtid; DWORD pid; } S120_PKEY;
    typedef HRESULT (WINAPI *p_pk)(LPCWSTR, S120_PKEY *);
    typedef HRESULT (WINAPI *p_pd)(LPCWSTR, const GUID *, void **);
    typedef HRESULT (WINAPI *p_ps)(const GUID *, void **);
    typedef HRESULT (WINAPI *p_pvs)(const PROPVARIANT *, PWSTR *);
    p_pk fn_pk = m ? (p_pk)GET(m, "PSGetPropertyKeyFromName") : NULL;
    p_pd fn_pd = m ? (p_pd)GET(m, "PSGetPropertyDescriptionByName") : NULL;
    p_ps fn_ps = m ? (p_ps)GET(m, "PSGetPropertySystem") : NULL;
    p_pvs fn_pvs = m ? (p_pvs)GET(m, "PropVariantToStringAlloc") : NULL;
    S120_PKEY pk;
    void *pd = NULL, *ps = NULL;
    int at, aq;
    r->pk0 = fn_pk ? fn_pk(L"System.Title", &pk) : E_FAIL;
    r->pd0 = fn_pd ? fn_pd(L"System.Title", &G_IID_IPropDesc, &pd) : E_FAIL;
    if (pd) { com_rel(pd); pd = NULL; }
    r->ps0 = fn_ps ? fn_ps(&G_IID_IPropSys, &ps) : E_FAIL;
    if (ps) { com_rel(ps); ps = NULL; }
    r->apt = get_apt(&at, &aq);
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        PROPVARIANT pv;
        PWSTR s = NULL;
        r->pd1 = fn_pd ? fn_pd(L"System.Title", &G_IID_IPropDesc, &pd) : E_FAIL;
        if (pd) { com_rel(pd); pd = NULL; }
        r->ps1 = fn_ps ? fn_ps(&G_IID_IPropSys, &ps) : E_FAIL;
        if (ps) { com_rel(ps); ps = NULL; }
        memset(&pv, 0, sizeof pv); pv.vt = VT_UI4; pv.ulVal = 42;
        r->pv_u4 = fn_pvs ? fn_pvs(&pv, &s) : E_FAIL;
        if (r->pv_u4 == S_OK && s) { wcsncpy(r->u4s, s, 31); CoTaskMemFree(s); s = NULL; }
        memset(&pv, 0, sizeof pv); pv.vt = VT_EMPTY;
        r->pv_emp = fn_pvs ? fn_pvs(&pv, &s) : E_FAIL;
        r->emp_len = (r->pv_emp == S_OK && s) ? (int)wcslen(s) : -1;
        if (s) CoTaskMemFree(s);
        CoUninitialize();
    }
    return 0;
}

typedef struct {
    HRESULT hr_u, hr_nc, hr_bad, apt;
    WCHAR dn1[128], dn2[128], sch[32], dom[64];
} S35Res;

static DWORD WINAPI s35_worker(void *arg)
{
    S35Res *r = (S35Res *)arg;
    HMODULE m = LoadLibraryW(L"urlmon.dll");
    typedef HRESULT (WINAPI *p_cume)(void *, LPCWSTR, void **, DWORD);
    typedef HRESULT (WINAPI *p_cipu)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *p_gdn)(void *, void *, void *, LPOLESTR *);
    p_cume fn_cume = m ? (p_cume)GET(m, "CreateURLMonikerEx") : NULL;
    p_cipu fn_cipu = m ? (p_cipu)GET(m, "CoInternetParseUrl") : NULL;
    void *mk1 = NULL, *mk2 = NULL, *mk3 = NULL;
    LPOLESTR s = NULL;
    DWORD out = 0;
    int at, aq;
    if (fn_cume) {
        r->hr_u = fn_cume(NULL, L"https://example.com/a/../b", &mk1, 1 /* URL_MK_UNIFORM */);
        if (mk1) {
            if (((p_gdn)vtbl_of(mk1)[20])(mk1, NULL, NULL, &s) == S_OK && s) { wcsncpy(r->dn1, s, 127); CoTaskMemFree(s); s = NULL; }
            com_rel(mk1);
        }
        r->hr_nc = fn_cume(NULL, L"https://example.com/a/../b", &mk2, 2 /* URL_MK_NO_CANONICALIZE */);
        if (mk2) {
            if (((p_gdn)vtbl_of(mk2)[20])(mk2, NULL, NULL, &s) == S_OK && s) { wcsncpy(r->dn2, s, 127); CoTaskMemFree(s); s = NULL; }
            com_rel(mk2);
        }
        r->hr_bad = fn_cume(NULL, L"https://example.com/", &mk3, 99);
        if (mk3) com_rel(mk3);
    }
    if (fn_cipu) {
        fn_cipu(L"https://Example.COM:443/a/../b", 13 /* PARSE_SCHEMA */, 0, r->sch, 32, &out, 0);
        fn_cipu(L"https://Example.COM:443/a/../b", 15 /* PARSE_DOMAIN */, 0, r->dom, 64, &out, 0);
    }
    r->apt = get_apt(&at, &aq);
    return 0;
}

static void grp_gsa_ole(int arg)
{
    (void)arg;

    if (CASE("S120-GSA-25.oleaut.bstr.null_empty_len_lasterr")) {
        BSTR b0, b1, b2;
        DWORD e0, e1, ef;
        UINT l1, bl1, l2, l0, bl0;
        char s0[16], s1[16], sf[16];
        SetLastError(SEED); b0 = SysAllocString(NULL); e0 = GetLastError();
        SetLastError(SEED); b1 = SysAllocString(L""); e1 = GetLastError();
        l1 = SysStringLen(b1); bl1 = SysStringByteLen(b1);
        b2 = SysAllocStringLen(NULL, 0); l2 = SysStringLen(b2);
        l0 = SysStringLen(NULL); bl0 = SysStringByteLen(NULL);
        SetLastError(SEED); SysFreeString(NULL); ef = GetLastError();
        SysFreeString(b1); SysFreeString(b2);
        g_ret = 1; g_err = 0;
        ROW("null=%d/%s emp=%d/%u/%u/%s len0=%d/%u sl_null=%u/%u free_null=%s",
            b0 != NULL, fmt_err(e0, s0), b1 != NULL, l1, bl1, fmt_err(e1, s1),
            b2 != NULL, l2, l0, bl0, fmt_err(ef, sf));
    }

    if (CASE("S120-GSA-26.oleaut.variant_init_clear.clobber_and_lasterr")) {
        VARIANT v;
        DWORD e_init, e_cl;
        VARTYPE vt_init, vt_cl;
        int r1_k, ll_k, lv_k;
        HRESULT hr_cl, hr_bad, hr_null;
        char bi[16], bc[16];
        memset(&v, 0xAA, sizeof v);
        SetLastError(SEED); VariantInit(&v); e_init = GetLastError();
        vt_init = v.vt;
        r1_k = (v.wReserved1 == 0xAAAA);
        ll_k = (v.ullVal == 0xAAAAAAAAAAAAAAAAULL);
        v.vt = VT_I4; v.lVal = 0x55555555;
        SetLastError(SEED); hr_cl = VariantClear(&v); e_cl = GetLastError();
        vt_cl = v.vt;
        lv_k = (v.lVal == 0x55555555);
        v.vt = 99; hr_bad = VariantClear(&v);
        hr_null = VariantClear(NULL);
        g_ret = 1; g_err = 0;
        ROW("init=%u/%d/%d/%s clr=%08lX/%u/%d/%s bad=%08lX null=%08lX",
            (unsigned)vt_init, r1_k, ll_k, fmt_err(e_init, bi),
            (unsigned long)hr_cl, (unsigned)vt_cl, lv_k, fmt_err(e_cl, bc),
            (unsigned long)hr_bad, (unsigned long)hr_null);
    }

    if (CASE("S120-GSA-27.oleaut.variant_changetype.coercions")) {
        VARIANT s, d;
        HRESULT h_i4u4, h_i8u8, h_hex, h_b2i8, h_db, h_di, h_b0, h_ba;
        ULONG v_u4 = 0; ULONGLONG v_u8 = 0; SHORT v_i2 = 0; LONGLONG v_i8 = 0;
        WCHAR sb0[32] = L"", sba[32] = L"";
        DWORD e_gle;
        char bg[16];
        VariantInit(&s); VariantInit(&d);
        s.vt = VT_I4; s.lVal = -1;
        memset(&d, 0, sizeof d); VariantInit(&d);
        h_i4u4 = VariantChangeType(&d, &s, 0, VT_UI4); v_u4 = (h_i4u4 == S_OK) ? d.ulVal : 0; VariantClear(&d);
        s.vt = VT_I8; s.llVal = -1;
        memset(&d, 0, sizeof d); VariantInit(&d);
        h_i8u8 = VariantChangeType(&d, &s, 0, VT_UI8); v_u8 = (h_i8u8 == S_OK) ? d.ullVal : 0; VariantClear(&d);
        s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"&HFFFF");
        memset(&d, 0, sizeof d); VariantInit(&d);
        h_hex = VariantChangeType(&d, &s, 0, VT_I2); v_i2 = (h_hex == S_OK) ? d.iVal : 0; VariantClear(&d); VariantClear(&s);
        s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"12345678901234");
        memset(&d, 0, sizeof d); VariantInit(&d);
        h_b2i8 = VariantChangeType(&d, &s, 0, VT_I8); v_i8 = (h_b2i8 == S_OK) ? d.llVal : 0; VariantClear(&d); VariantClear(&s);
        s.vt = VT_DISPATCH; s.pdispVal = NULL;
        h_db = VariantChangeType(&d, &s, 0, VT_BSTR); VariantClear(&d);
        h_di = VariantChangeType(&d, &s, 0, VT_I4); VariantClear(&d);
        s.vt = VT_BOOL; s.boolVal = VARIANT_TRUE;
        h_b0 = VariantChangeType(&d, &s, 0, VT_BSTR);
        if (h_b0 == S_OK && d.bstrVal) wcsncpy(sb0, d.bstrVal, 31);
        VariantClear(&d);
        h_ba = VariantChangeType(&d, &s, VARIANT_ALPHABOOL, VT_BSTR);
        if (h_ba == S_OK && d.bstrVal) wcsncpy(sba, d.bstrVal, 31);
        VariantClear(&d);
        s.vt = VT_I4; s.lVal = 7;
        SetLastError(SEED); VariantChangeType(&d, &s, 0, VT_I8); e_gle = GetLastError();
        VariantClear(&d);
        g_ret = 1; g_err = 0;
        ROW("i4u4=%08lX/%lX i8u8=%08lX/%llX hex=%08lX/%d b2i8=%08lX/%lld disp_b=%08lX disp_i=%08lX bool0=%08lX/%ls boola=%08lX/%ls gle=%s",
            (unsigned long)h_i4u4, (unsigned long)v_u4, (unsigned long)h_i8u8, (unsigned long long)v_u8,
            (unsigned long)h_hex, (int)v_i2, (unsigned long)h_b2i8, (long long)v_i8,
            (unsigned long)h_db, (unsigned long)h_di,
            (unsigned long)h_b0, sb0, (unsigned long)h_ba, sba, fmt_err(e_gle, bg));
    }

    if (CASE("S120-GSA-28.oleaut.safearray.lock_destroy_and_access")) {
        SAFEARRAYBOUND b = { 4, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
        void *pv = NULL;
        DWORD c1 = 0, c2 = 0, c3 = 0, c4 = 0;
        HRESULT hr_d1 = E_FAIL, hr_vc1 = E_FAIL, hr_over = E_FAIL, hr_vc2 = E_FAIL, hr_null;
        VARIANT v;
        int vt_kept = 0, vt_after = -1;
        VariantInit(&v);
        if (sa) {
            SafeArrayAccessData(sa, &pv); c1 = sa->cLocks;
            hr_d1 = SafeArrayDestroy(sa);
            SafeArrayLock(sa); c2 = sa->cLocks;
            SafeArrayUnaccessData(sa); c3 = sa->cLocks;
            v.vt = VT_ARRAY | VT_I4; v.parray = sa;
            hr_vc1 = VariantClear(&v); vt_kept = (v.vt == (VT_ARRAY | VT_I4));
            SafeArrayUnlock(sa); c4 = sa->cLocks;
            hr_over = SafeArrayUnlock(sa);
            hr_vc2 = VariantClear(&v); vt_after = v.vt;
        }
        hr_null = SafeArrayDestroy(NULL);
        g_ret = 1; g_err = 0;
        ROW("locks=%lu/%lu/%lu/%lu d1=%08lX vc1=%08lX/%d over=%08lX vc2=%08lX/%d null=%08lX",
            (unsigned long)c1, (unsigned long)c2, (unsigned long)c3, (unsigned long)c4,
            (unsigned long)hr_d1, (unsigned long)hr_vc1, vt_kept, (unsigned long)hr_over,
            (unsigned long)hr_vc2, vt_after, (unsigned long)hr_null);
    }

    if (CASE("S120-GSA-29.ole32.cocreate.before_coinit_vs_implicit_mta")) {
        S29Ctx c;
        HANDLE th;
        memset(&c, 0, sizeof c);
        c.ev_go1 = CreateEventW(NULL, FALSE, FALSE, NULL);
        c.ev_done1 = CreateEventW(NULL, FALSE, FALSE, NULL);
        c.ev_go2 = CreateEventW(NULL, FALSE, FALSE, NULL);
        c.ev_done2 = CreateEventW(NULL, FALSE, FALSE, NULL);
        th = CreateThread(NULL, 0, s29_worker, &c, 0, NULL);
        WaitForSingleObject(c.ev_done1, 5000);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        SetEvent(c.ev_go1);
        WaitForSingleObject(c.ev_done2, 5000);
        CoUninitialize();
        SetEvent(c.ev_go2);
        WaitForSingleObject(th, 5000);
        CloseHandle(th); CloseHandle(c.ev_go1); CloseHandle(c.ev_done1); CloseHandle(c.ev_go2); CloseHandle(c.ev_done2);
        g_ret = 1; g_err = 0;
        ROW("before=%08lX/%08lX during=%08lX/%08lX after=%08lX/%08lX",
            (unsigned long)c.ci0, (unsigned long)c.cg0,
            (unsigned long)c.ci1, (unsigned long)c.cg1,
            (unsigned long)c.ci2, (unsigned long)c.cg2);
    }

    if (CASE("S120-GSA-30.ole32.cotaskmem.zero_alloc_and_imalloc")) {
        IMalloc *m = NULL, *m2 = (IMalloc *)(ULONG_PTR)1;
        void *p, *p2, *p3;
        int did = -2;
        SIZE_T sz0 = (SIZE_T)-1, sz3 = 0;
        HRESULT hr_bad;
        CoGetMalloc(1, &m);
        p = CoTaskMemAlloc(0);
        if (m && p) { did = IMalloc_DidAlloc(m, p); sz0 = IMalloc_GetSize(m, p); }
        p2 = CoTaskMemRealloc(p, 0);
        if (p2) CoTaskMemFree(p2);
        p3 = CoTaskMemRealloc(NULL, 16);
        if (m && p3) sz3 = IMalloc_GetSize(m, p3);
        if (p3) CoTaskMemFree(p3);
        hr_bad = CoGetMalloc(2, &m2);
        if (m) IMalloc_Release(m);
        g_ret = 1; g_err = 0;
        ROW("p0=%d did=%d sz0=%llu r0=%d p3=%d sz3_ge16=%d bad=%08lX/%d",
            p != NULL, did, (unsigned long long)sz0, p2 != NULL, p3 != NULL, sz3 >= 16,
            (unsigned long)hr_bad, m2 == NULL);
    }

    if (CASE("S120-GSA-31.ole32.clsid_string.braces_case_progid_null")) {
        LPOLESTR s = NULL;
        HRESULT hr_sfc, hr_sn1, hr_sn2, hr_null, hr_emp, hr_low, hr_nobr, hr_part, hr_pid;
        GUID g;
        int slen = 0, sup = 0, sbr = 0, z = 0, d1w = 0, pid_eq = 0;
        HKEY hk = NULL;
        hr_sfc = StringFromCLSID(&G_CLSID_GlobalOpts, &s);
        if (hr_sfc == S_OK && s) {
            slen = (int)wcslen(s); sbr = (s[0] == L'{'); sup = (wcschr(s, L'B') != NULL);
            CoTaskMemFree(s); s = NULL;
        }
        hr_sn1 = StringFromCLSID(NULL, &s);
        hr_sn2 = StringFromCLSID(&G_CLSID_GlobalOpts, NULL);
        memset(&g, 0xFF, sizeof g); hr_null = CLSIDFromString(NULL, &g); z = (g.Data1 == 0 && g.Data2 == 0);
        hr_emp = CLSIDFromString(L"", &g);
        hr_low = CLSIDFromString(L"{0000034b-0000-0000-c000-000000000046}", &g);
        hr_nobr = CLSIDFromString(L"0000034b-0000-0000-c000-000000000046", &g);
        memset(&g, 0xAA, sizeof g); hr_part = CLSIDFromString(L"{12345678-1234-1234-1234-1234567890ZZ}", &g);
        d1w = (g.Data1 == 0x12345678u);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.S120Test\\CLSID", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            const WCHAR val[] = L"{0000034B-0000-0000-C000-000000000046}";
            RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, sizeof val);
            RegCloseKey(hk);
        }
        memset(&g, 0, sizeof g);
        hr_pid = CLSIDFromString(L"Titania.S120Test", &g);
        pid_eq = (hr_pid == S_OK && guid_eq(&g, &G_CLSID_GlobalOpts));
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.S120Test\\CLSID");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.S120Test");
        g_ret = 1; g_err = 0;
        ROW("sfc=%d/%d/%d sn=%08lX/%08lX null=%08lX/%d emp=%08lX low=%08lX nobr=%08lX part=%08lX/%d pid=%08lX/%d",
            sbr, slen, sup, (unsigned long)hr_sn1, (unsigned long)hr_sn2,
            (unsigned long)hr_null, z, (unsigned long)hr_emp, (unsigned long)hr_low,
            (unsigned long)hr_nobr, (unsigned long)hr_part, d1w, (unsigned long)hr_pid, pid_eq);
    }

    if (CASE("S120-GSA-32.ole32.hglobal_stream.init_seek_stat")) {
        S32Res r;
        HANDLE th;
        char bc[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s32_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = (LONGLONG)r.hr_cr; g_err = r.e_cr;
        ROW("cr=%08lX/%s type=%lu sz0=%llu nm0=%d mode=0x%lX locks=0x%lX hg=%d/%llu sneg=%08lX s64=%08lX/%llu/%llu wr=%lu/%llu",
            (unsigned long)r.hr_cr, fmt_err(r.e_cr, bc), (unsigned long)r.type, (unsigned long long)r.sz0, r.nm0,
            (unsigned long)r.mode, (unsigned long)r.locks, r.hg_ok, (unsigned long long)r.gs0,
            (unsigned long)r.hr_sneg, (unsigned long)r.hr_s64, (unsigned long long)r.pos64,
            (unsigned long long)r.sz1, (unsigned long)r.wr, (unsigned long long)r.sz2);
    }

    if (CASE("S120-GSA-33.ole32.hglobal_stream.existing_and_clone")) {
        HMODULE shl = LoadLibraryW(L"shlwapi.dll");
        typedef IStream *(WINAPI *p_mem)(const BYTE *, UINT);
        p_mem fn_ms = shl ? (p_mem)GET(shl, "SHCreateMemStream") : NULL;
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16), hg2 = NULL;
        IStream *s1 = NULL, *s2 = NULL, *ms;
        STATSTG st;
        LARGE_INTEGER li; ULARGE_INTEGER ul;
        char buf[8] = { 0 };
        ULONG rd = 0;
        int init16 = 0, clone_indep = 0, shrink8 = 0, kept_hg = 0;
        HRESULT hr_ms = E_FAIL;
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) { memcpy(p, "0123456789ABCDEF", 16); GlobalUnlock(hg); }
            if (CreateStreamOnHGlobal(hg, FALSE, &s1) == S_OK && s1) {
                memset(&st, 0, sizeof st); IStream_Stat(s1, &st, STATFLAG_NONAME);
                init16 = (st.cbSize.QuadPart == 16);
                if (IStream_Clone(s1, &s2) == S_OK && s2) {
                    li.QuadPart = 4; IStream_Seek(s1, li, STREAM_SEEK_SET, &ul);
                    IStream_Read(s2, buf, 4, &rd);
                    clone_indep = (rd == 4 && memcmp(buf, "0123", 4) == 0);
                    ul.QuadPart = 8; IStream_SetSize(s1, ul);
                    memset(&st, 0, sizeof st); IStream_Stat(s2, &st, STATFLAG_NONAME);
                    shrink8 = (st.cbSize.QuadPart == 8);
                    IStream_Release(s2);
                }
                IStream_Release(s1);
            }
            kept_hg = (GlobalSize(hg) >= 8 && GlobalFree(hg) == NULL);
        }
        if (fn_ms && (ms = fn_ms(NULL, 0)) != NULL) {
            hr_ms = GetHGlobalFromStream(ms, &hg2);
            IStream_Release(ms);
        }
        g_ret = 1; g_err = 0;
        ROW("init16=%d clone_indep=%d shrink8=%d kept_hg=%d memstm_hg=%08lX",
            init16, clone_indep, shrink8, kept_hg, (unsigned long)hr_ms);
    }

    if (CASE("S120-GSA-34.propsys.com_init_and_desc")) {
        S34Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s34_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("pk0=%08lX pd0=%08lX ps0=%08lX apt=%08lX pd1=%08lX ps1=%08lX pv_u4=%08lX/%ls pv_emp=%08lX/%d",
            (unsigned long)r.pk0, (unsigned long)r.pd0, (unsigned long)r.ps0, (unsigned long)r.apt,
            (unsigned long)r.pd1, (unsigned long)r.ps1, (unsigned long)r.pv_u4, r.u4s,
            (unsigned long)r.pv_emp, r.emp_len);
    }

    if (CASE("S120-GSA-35.urlmon.moniker_and_parse.com_and_canon")) {
        S35Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s35_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("u=%08lX/%ls nc=%08lX/%ls bad=%08lX sch=%ls dom=%ls apt=%08lX",
            (unsigned long)r.hr_u, r.dn1, (unsigned long)r.hr_nc, r.dn2,
            (unsigned long)r.hr_bad, r.sch, r.dom, (unsigned long)r.apt);
    }
}

/* ==========================================================================
 * GROUP 5: gsa_gfx (S120-GSA-38 .. S120-GSA-42, S120-GSA-49, S120-GSA-50)
 * ========================================================================== */
typedef struct { float left, top, right, bottom; } S120_RECT_F;
typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format;
    UINT SampleCount, SampleQuality;
    UINT Usage, BindFlags, CPUAccessFlags, MiscFlags;
} S120_TEX2D_DESC;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } S120_MAPPED;

typedef struct {
    HRESULT f0, f1, f2, bad, warp, apt;
    DWORD e2;
} S38Res;

static DWORD WINAPI s38_worker(void *arg)
{
    S38Res *r = (S38Res *)arg;
    HMODULE m = LoadLibraryW(L"dxgi.dll");
    typedef HRESULT (WINAPI *p_f0)(const GUID *, void **);
    typedef HRESULT (WINAPI *p_f2)(UINT, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_warp)(void *, const GUID *, void **);
    p_f0 fn0 = m ? (p_f0)GET(m, "CreateDXGIFactory") : NULL;
    p_f0 fn1 = m ? (p_f0)GET(m, "CreateDXGIFactory1") : NULL;
    p_f2 fn2 = m ? (p_f2)GET(m, "CreateDXGIFactory2") : NULL;
    void *o0 = NULL, *o1 = NULL, *o2 = NULL, *ob = NULL, *o4 = NULL, *w = NULL;
    int at, aq;
    r->f0 = fn0 ? fn0(&G_IID_IDXGIFactory, &o0) : E_FAIL;
    r->f1 = fn1 ? fn1(&G_IID_IDXGIFactory1, &o1) : E_FAIL;
    SetLastError(SEED);
    r->f2 = fn2 ? fn2(0, &G_IID_IDXGIFactory2, &o2) : E_FAIL;
    r->e2 = GetLastError();
    r->bad = fn2 ? fn2(0xDEAD, &G_IID_IDXGIFactory2, &ob) : E_FAIL;
    r->warp = E_FAIL;
    if (o2 && com_qi(o2, &G_IID_IDXGIFactory4, &o4) == S_OK && o4) {
        r->warp = ((p_warp)vtbl_of(o4)[27])(o4, &G_IID_IDXGIAdapter, &w);
        if (w) com_rel(w);
        com_rel(o4);
    }
    r->apt = get_apt(&at, &aq);
    if (ob) com_rel(ob);
    if (o2) com_rel(o2);
    if (o1) com_rel(o1);
    if (o0) com_rel(o0);
    return 0;
}

typedef struct {
    HRESULT hw, hprb, hnu, hahw, apt;
    UINT fl, fl2;
    DWORD ew;
} S39Res;

static DWORD WINAPI s39_worker(void *arg)
{
    S39Res *r = (S39Res *)arg;
    HMODULE m11 = LoadLibraryW(L"d3d11.dll"), mdx = LoadLibraryW(L"dxgi.dll");
    typedef HRESULT (WINAPI *p_cd)(void *, int, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
    typedef HRESULT (WINAPI *p_f1)(const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_ea)(void *, UINT, void **);
    p_cd fn_cd = m11 ? (p_cd)GET(m11, "D3D11CreateDevice") : NULL;
    p_f1 fn_f1 = mdx ? (p_f1)GET(mdx, "CreateDXGIFactory1") : NULL;
    void *dev = NULL, *ctx = NULL, *d2 = NULL, *fac = NULL, *ad = NULL;
    int at, aq;
    r->hw = r->hprb = r->hnu = r->hahw = E_FAIL;
    if (fn_cd) {
        SetLastError(SEED);
        r->hw = fn_cd(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7, &dev, &r->fl, &ctx);
        r->ew = GetLastError();
        if (ctx) com_rel(ctx);
        if (dev) com_rel(dev);
        r->hprb = fn_cd(NULL, 5, NULL, 0, NULL, 0, 7, NULL, &r->fl2, NULL);
        r->hnu = fn_cd(NULL, 0 /* UNKNOWN */, NULL, 0, NULL, 0, 7, &d2, NULL, NULL);
        if (d2) { com_rel(d2); d2 = NULL; }
        if (fn_f1 && fn_f1(&G_IID_IDXGIFactory1, &fac) == S_OK && fac) {
            if (((p_ea)vtbl_of(fac)[7])(fac, 0, &ad) == S_OK && ad) {
                r->hahw = fn_cd(ad, 1 /* HARDWARE */, NULL, 0, NULL, 0, 7, &d2, NULL, NULL);
                if (d2) com_rel(d2);
                com_rel(ad);
            }
            com_rel(fac);
        }
    }
    r->apt = get_apt(&at, &aq);
    return 0;
}

typedef struct {
    HRESULT h1, h2, hunk, ht2, hno, apt;
    DWORD e1;
    int same;
} S40Res;

static DWORD WINAPI s40_worker(void *arg)
{
    S40Res *r = (S40Res *)arg;
    HMODULE m = LoadLibraryW(L"d2d1.dll");
    typedef HRESULT (WINAPI *p_cf)(int, const GUID *, const void *, void **);
    p_cf fn = m ? (p_cf)GET(m, "D2D1CreateFactory") : NULL;
    void *f1 = NULL, *f2 = NULL, *fu = NULL, *fx = NULL;
    int at, aq;
    if (fn) {
        SetLastError(SEED); r->h1 = fn(0, &G_IID_ID2D1Factory, NULL, &f1); r->e1 = GetLastError();
        r->h2 = fn(0, &G_IID_ID2D1Factory, NULL, &f2);
        r->same = (f1 != NULL && f1 == f2);
        r->hunk = fn(0, &G_IUnknown, NULL, &fu);
        r->ht2 = fn(2, &G_IID_ID2D1Factory, NULL, &fx);
        r->hno = fn(0, &G_IID_ID2D1Factory, NULL, NULL);
        if (fx) com_rel(fx);
        if (fu) com_rel(fu);
        if (f2) com_rel(f2);
        if (f1) com_rel(f1);
    }
    r->apt = get_apt(&at, &aq);
    return 0;
}

typedef struct {
    HRESULT hs1, hunk, ht2, hno, apt;
    DWORD e1;
    int sh_eq, iso_diff;
} S41Res;

static DWORD WINAPI s41_worker(void *arg)
{
    S41Res *r = (S41Res *)arg;
    HMODULE m = LoadLibraryW(L"dwrite.dll");
    typedef HRESULT (WINAPI *p_cf)(int, const GUID *, void **);
    p_cf fn = m ? (p_cf)GET(m, "DWriteCreateFactory") : NULL;
    void *s1 = NULL, *s2 = NULL, *i1 = NULL, *i2 = NULL, *u = NULL, *x = NULL;
    int at, aq;
    if (fn) {
        SetLastError(SEED); r->hs1 = fn(0, &G_IID_IDWriteFactory, &s1); r->e1 = GetLastError();
        fn(0, &G_IID_IDWriteFactory, &s2);
        r->sh_eq = (s1 != NULL && s1 == s2);
        fn(1, &G_IID_IDWriteFactory, &i1);
        fn(1, &G_IID_IDWriteFactory, &i2);
        r->iso_diff = (i1 != NULL && i2 != NULL && i1 != i2 && i1 != s1);
        r->hunk = fn(0, &G_IUnknown, &u);
        r->ht2 = fn(2, &G_IID_IDWriteFactory, &x);
        r->hno = fn(0, &G_IID_IDWriteFactory, NULL);
        if (x) com_rel(x);
        if (u) com_rel(u);
        if (i2) com_rel(i2);
        if (i1) com_rel(i1);
        if (s2) com_rel(s2);
        if (s1) com_rel(s1);
    }
    r->apt = get_apt(&at, &aq);
    return 0;
}

typedef struct {
    HRESULT h0, h1, hf2, hbmp, hb0;
    int eq;
    UINT w, h;
} S42Res;

static DWORD WINAPI s42_worker(void *arg)
{
    S42Res *r = (S42Res *)arg;
    typedef HRESULT (STDMETHODCALLTYPE *p_cb)(void *, UINT, UINT, const GUID *, UINT, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_gs)(void *, UINT *, UINT *);
    void *f0 = NULL, *f1 = NULL, *f2 = NULL, *f2a = NULL, *bmp = NULL, *bmp0 = NULL;
    r->h0 = CoCreateInstance(&G_CLSID_WIC1, NULL, CLSCTX_INPROC_SERVER, &G_IID_IWICFactory, &f0);
    if (f0) com_rel(f0);
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        r->h1 = CoCreateInstance(&G_CLSID_WIC1, NULL, CLSCTX_INPROC_SERVER, &G_IID_IWICFactory, &f1);
        CoCreateInstance(&G_CLSID_WIC1, NULL, CLSCTX_INPROC_SERVER, &G_IID_IWICFactory, &f2);
        r->eq = (f1 != NULL && f1 == f2);
        r->hf2 = CoCreateInstance(&G_CLSID_WIC2, NULL, CLSCTX_INPROC_SERVER, &G_IID_IWICFactory, &f2a);
        if (f1) {
            r->hbmp = ((p_cb)vtbl_of(f1)[17])(f1, 4, 4, &G_WIC_32BGRA, 1, &bmp);
            if (bmp) { ((p_gs)vtbl_of(bmp)[3])(bmp, &r->w, &r->h); com_rel(bmp); }
            r->hb0 = ((p_cb)vtbl_of(f1)[17])(f1, 0, 4, &G_WIC_32BGRA, 1, &bmp0);
            if (bmp0) com_rel(bmp0);
        }
        if (f2a) com_rel(f2a);
        if (f2) com_rel(f2);
        if (f1) com_rel(f1);
        CoUninitialize();
    }
    return 0;
}

static void grp_gsa_gfx(int arg)
{
    (void)arg;

    if (CASE("S120-GSA-38.dxgi.factory_create.com_warp_lasterr")) {
        S38Res r;
        HANDLE th;
        char b2[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s38_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("f0=%08lX f1=%08lX f2=%08lX/%s bad=%08lX warp=%08lX apt=%08lX",
            (unsigned long)r.f0, (unsigned long)r.f1, (unsigned long)r.f2, fmt_err(r.e2, b2),
            (unsigned long)r.bad, (unsigned long)r.warp, (unsigned long)r.apt);
    }

    if (CASE("S120-GSA-39.d3d11.create_device.warp_bgra_errors")) {
        S39Res r;
        HANDLE th;
        char bw[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s39_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("warp=%08lX/%d/%s probe=%08lX/%d nu=%08lX ahw=%08lX apt=%08lX",
            (unsigned long)r.hw, r.fl >= 0x9100, fmt_err(r.ew, bw),
            (unsigned long)r.hprb, r.fl2 >= 0x9100,
            (unsigned long)r.hnu, (unsigned long)r.hahw, (unsigned long)r.apt);
    }

    if (CASE("S120-GSA-40.d2d1.factory.com_identity_errors")) {
        S40Res r;
        HANDLE th;
        char b1[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s40_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("f1=%08lX/%s same=%d unk=%08lX t2=%08lX no=%08lX apt=%08lX",
            (unsigned long)r.h1, fmt_err(r.e1, b1), r.same,
            (unsigned long)r.hunk, (unsigned long)r.ht2, (unsigned long)r.hno, (unsigned long)r.apt);
    }

    if (CASE("S120-GSA-41.dwrite.factory.shared_vs_isolated_errors")) {
        S41Res r;
        HANDLE th;
        char b1[16];
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s41_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("s1=%08lX/%s sh_eq=%d iso_diff=%d unk=%08lX t2=%08lX no=%08lX apt=%08lX",
            (unsigned long)r.hs1, fmt_err(r.e1, b1), r.sh_eq, r.iso_diff,
            (unsigned long)r.hunk, (unsigned long)r.ht2, (unsigned long)r.hno, (unsigned long)r.apt);
    }

    if (CASE("S120-GSA-42.wic.factory.com_and_formats")) {
        S42Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s42_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("pre=%08lX post=%08lX eq=%d f2=%08lX bmp=%08lX/%ux%u b0=%08lX",
            (unsigned long)r.h0, (unsigned long)r.h1, r.eq, (unsigned long)r.hf2,
            (unsigned long)r.hbmp, r.w, r.h, (unsigned long)r.hb0);
    }

    if (CASE("S120-GSA-49.d2d1_dwrite.text_format_and_geom")) {
        HMODULE mdw = LoadLibraryW(L"dwrite.dll"), md2 = LoadLibraryW(L"d2d1.dll");
        typedef HRESULT (WINAPI *p_dwf)(int, const GUID *, void **);
        typedef HRESULT (WINAPI *p_d2f)(int, const GUID *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ctf)(void *, LPCWSTR, void *, UINT32, UINT32, UINT32, FLOAT, LPCWSTR, void **);
        typedef FLOAT (STDMETHODCALLTYPE *p_gfs)(void *);
        typedef void (STDMETHODCALLTYPE *p_dpi)(void *, FLOAT *, FLOAT *);
        typedef HRESULT (STDMETHODCALLTYPE *p_crg)(void *, const S120_RECT_F *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gb)(void *, const void *, S120_RECT_F *);
        p_dwf fn_dw = mdw ? (p_dwf)GET(mdw, "DWriteCreateFactory") : NULL;
        p_d2f fn_d2 = md2 ? (p_d2f)GET(md2, "D2D1CreateFactory") : NULL;
        void *dwf = NULL, *d2df = NULL, *tf0 = NULL, *tf1 = NULL, *rg = NULL;
        HRESULT hz = E_FAIL, hneg = E_FAIL, hok = E_FAIL, hg = E_FAIL;
        int fsz = -1, dpi_ok = 0;
        S120_RECT_F r = { 1.0f, 2.0f, 11.0f, 22.0f }, b = { 0, 0, 0, 0 };
        if (fn_dw && fn_dw(0, &G_IID_IDWriteFactory, &dwf) == S_OK && dwf) {
            p_ctf ctf = (p_ctf)vtbl_of(dwf)[15];
            hz = ctf(dwf, L"Segoe UI", NULL, 400, 0, 5, 0.0f, L"en-us", &tf0);
            if (tf0) { com_rel(tf0); tf0 = NULL; }
            hneg = ctf(dwf, L"Segoe UI", NULL, 400, 0, 5, -1.0f, L"en-us", &tf0);
            if (tf0) { com_rel(tf0); tf0 = NULL; }
            hok = ctf(dwf, L"Segoe UI", NULL, 400, 0, 5, 12.0f, L"en-us", &tf1);
            if (tf1) { fsz = (int)((p_gfs)vtbl_of(tf1)[25])(tf1); com_rel(tf1); }
            com_rel(dwf);
        }
        if (fn_d2 && fn_d2(0, &G_IID_ID2D1Factory, NULL, &d2df) == S_OK && d2df) {
            FLOAT dx = 0, dy = 0;
            hg = ((p_crg)vtbl_of(d2df)[5])(d2df, &r, &rg);
            if (rg) { ((p_gb)vtbl_of(rg)[4])(rg, NULL, &b); com_rel(rg); }
            ((p_dpi)vtbl_of(d2df)[4])(d2df, &dx, &dy);
            dpi_ok = (dx > 0.0f && dx == dy);
            com_rel(d2df);
        }
        g_ret = 1; g_err = 0;
        ROW("tfz=%08lX tfneg=%08lX tfok=%08lX/%d geom=%08lX/%d,%d,%d,%d dpi_ok=%d",
            (unsigned long)hz, (unsigned long)hneg, (unsigned long)hok, fsz,
            (unsigned long)hg, (int)b.left, (int)b.top, (int)b.right, (int)b.bottom, dpi_ok);
    }

    if (CASE("S120-GSA-50.d3d11.warp_device_and_dxgi_query")) {
        HMODULE m11 = LoadLibraryW(L"d3d11.dll"), md2 = LoadLibraryW(L"d2d1.dll");
        typedef HRESULT (WINAPI *p_cd)(void *, int, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        typedef HRESULT (WINAPI *p_d2d)(void *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ga)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_gp)(void *, const GUID *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_ct2)(void *, const S120_TEX2D_DESC *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *p_map)(void *, void *, UINT, UINT, UINT, S120_MAPPED *);
        typedef void (STDMETHODCALLTYPE *p_umap)(void *, void *, UINT);
        p_cd fn_cd = m11 ? (p_cd)GET(m11, "D3D11CreateDevice") : NULL;
        p_d2d fn_d2d = md2 ? (p_d2d)GET(md2, "D2D1CreateDevice") : NULL;
        void *dev = NULL, *ctx = NULL, *dg = NULL, *ad = NULL, *fac = NULL, *tex = NULL, *d2dev = NULL, *d2n = NULL;
        HRESULT hqi = E_FAIL, had = E_FAIL, hfac = E_FAIL, hmap = E_FAIL, hd2d = E_FAIL, hd2dn = E_FAIL;
        UINT fl = 0;
        if (fn_cd && fn_cd(NULL, 5, NULL, 0x20, NULL, 0, 7, &dev, &fl, &ctx) == S_OK && dev && ctx) {
            S120_TEX2D_DESC td = { 4, 4, 1, 1, 28 /* R8G8B8A8_UNORM */, 1, 0, 3 /* STAGING */, 0, 0x30000 /* R|W */, 0 };
            hqi = com_qi(dev, &G_IID_IDXGIDevice, &dg);
            if (dg) {
                had = ((p_ga)vtbl_of(dg)[7])(dg, &ad);
                if (ad) { hfac = ((p_gp)vtbl_of(ad)[6])(ad, &G_IID_IDXGIFactory, &fac); if (fac) com_rel(fac); com_rel(ad); }
                if (fn_d2d) { hd2d = fn_d2d(dg, NULL, &d2dev); if (d2dev) com_rel(d2dev); }
                com_rel(dg);
            }
            if (((p_ct2)vtbl_of(dev)[5])(dev, &td, NULL, &tex) == S_OK && tex) {
                S120_MAPPED ms;
                memset(&ms, 0, sizeof ms);
                hmap = ((p_map)vtbl_of(ctx)[14])(ctx, tex, 0, 3 /* READ_WRITE */, 0, &ms);
                if (hmap == S_OK) { if (ms.pData) *(DWORD *)ms.pData = 0x11223344u; ((p_umap)vtbl_of(ctx)[15])(ctx, tex, 0); }
                com_rel(tex);
            }
            com_rel(ctx); com_rel(dev);
        }
        if (fn_d2d) { hd2dn = fn_d2d(NULL, NULL, &d2n); if (d2n) com_rel(d2n); }
        g_ret = 1; g_err = 0;
        ROW("qi=%08lX ad=%08lX fac=%08lX map=%08lX d2d=%08lX d2dn=%08lX",
            (unsigned long)hqi, (unsigned long)had, (unsigned long)hfac,
            (unsigned long)hmap, (unsigned long)hd2d, (unsigned long)hd2dn);
    }
}

/* ==========================================================================
 * GROUP 6: gsa_aud (S120-GSA-43 .. S120-GSA-48)
 * ========================================================================== */
typedef struct { const void *vtbl; } DummyAAI;
static HRESULT STDMETHODCALLTYPE daai_qi(void *t, const GUID *riid, void **out)
{
    if (guid_eq(riid, &G_IUnknown) || guid_eq(riid, &G_IID_AAIComplete)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE daai_ar(void *t) { (void)t; return 1; }
static HRESULT STDMETHODCALLTYPE daai_done(void *t, void *op) { (void)t; (void)op; return S_OK; }
static const void *const g_daai_vtbl[4] = { (const void *)daai_qi, (const void *)daai_ar, (const void *)daai_ar, (const void *)daai_done };
static DummyAAI g_daai = { g_daai_vtbl };

typedef struct {
    HRESULT vm, rv, vmn, fx, fxb, apt;
} S48Res;

static DWORD WINAPI s48_worker(void *arg)
{
    S48Res *r = (S48Res *)arg;
    HMODULE m = LoadLibraryW(L"xaudio2_9.dll");
    typedef HRESULT (WINAPI *p_c1)(void **);
    typedef HRESULT (__cdecl *p_cfx)(const GUID *, void **, const void *, UINT32);
    p_c1 fn_vm = m ? (p_c1)GET(m, "CreateAudioVolumeMeter") : NULL;
    p_c1 fn_rv = m ? (p_c1)GET(m, "CreateAudioReverb") : NULL;
    p_cfx fn_fx = m ? (p_cfx)GET(m, "CreateFX") : NULL;
    void *p1 = NULL, *p2 = NULL, *p3 = NULL, *p4 = NULL;
    int at, aq;
    r->vm = fn_vm ? fn_vm(&p1) : E_FAIL; if (p1) com_rel(p1);
    r->rv = fn_rv ? fn_rv(&p2) : E_FAIL; if (p2) com_rel(p2);
    r->vmn = fn_vm ? fn_vm(NULL) : E_FAIL;
    r->fx = fn_fx ? fn_fx(&G_CLSID_AudioRev29, &p3, NULL, 0) : E_FAIL; if (p3) com_rel(p3);
    r->fxb = fn_fx ? fn_fx(&G_CLSID_BogusS120, &p4, NULL, 0) : E_FAIL; if (p4) com_rel(p4);
    r->apt = get_apt(&at, &aq);
    return 0;
}

typedef struct {
    HRESULT pre, ok, ef, ep, eok, cnt, df, gd;
} S46Res;

static DWORD WINAPI s46_worker(void *arg)
{
    S46Res *r = (S46Res *)arg;
    typedef HRESULT (STDMETHODCALLTYPE *p_enum)(void *, int, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_def)(void *, int, int, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_get)(void *, LPCWSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *p_cnt)(void *, UINT *);
    void *en = NULL, *coll = NULL, *dev = NULL;
    UINT cnt = 0;
    r->pre = CoCreateInstance(&G_CLSID_MMDevEnum, NULL, CLSCTX_ALL, &G_IID_IMMDevEnum, &en);
    if (en) { com_rel(en); en = NULL; }
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        r->ok = CoCreateInstance(&G_CLSID_MMDevEnum, NULL, CLSCTX_ALL, &G_IID_IMMDevEnum, &en);
        if (en) {
            r->ef = ((p_enum)vtbl_of(en)[3])(en, 99, 1, &coll); if (coll) { com_rel(coll); coll = NULL; }
            r->ep = ((p_enum)vtbl_of(en)[3])(en, 0, 1, NULL);
            r->eok = ((p_enum)vtbl_of(en)[3])(en, 0, 1, &coll);
            if (coll) { r->cnt = ((p_cnt)vtbl_of(coll)[3])(coll, &cnt); com_rel(coll); coll = NULL; }
            r->df = ((p_def)vtbl_of(en)[4])(en, 99, 0, &dev); if (dev) { com_rel(dev); dev = NULL; }
            r->gd = ((p_get)vtbl_of(en)[5])(en, L"no_such_dev_s120", &dev); if (dev) { com_rel(dev); dev = NULL; }
            com_rel(en);
        }
        CoUninitialize();
    }
    return 0;
}

typedef struct {
    HANDLE ev_go, ev_done;
    HRESULT uninit, imta, np, nh;
} S47Ctx;

static DWORD WINAPI s47_worker(void *arg)
{
    S47Ctx *c = (S47Ctx *)arg;
    HMODULE m = LoadLibraryW(L"mmdevapi.dll");
    typedef HRESULT (WINAPI *p_aai)(LPCWSTR, const GUID *, void *, void *, void **);
    p_aai fn = m ? (p_aai)GET(m, "ActivateAudioInterfaceAsync") : NULL;
    void *op = NULL;
    c->uninit = fn ? fn(L"bad", &G_IID_IAudioClient, NULL, &g_daai, &op) : E_FAIL;
    if (op) { com_rel(op); op = NULL; }
    SetEvent(c->ev_done);
    WaitForSingleObject(c->ev_go, 5000);
    c->imta = fn ? fn(L"bad", &G_IID_IAudioClient, NULL, &g_daai, &op) : E_FAIL;
    if (op) { com_rel(op); op = NULL; }
    return 0;
}

static void grp_gsa_aud(int arg)
{
    (void)arg;

    if (CASE("S120-GSA-43.winmm.time_period.bounds_and_refcount")) {
        TIMECAPS tc;
        MMRESULT r_tc, r_tcn, r_tcs, r_b0, r_bmax, r_e1u, r_e20u, b1, b2, e1, e2, e3;
        DWORD e_gle;
        char bg[16];
        memset(&tc, 0, sizeof tc);
        r_tc = timeGetDevCaps(&tc, sizeof tc);
        r_tcn = timeGetDevCaps(NULL, 8);
        r_tcs = timeGetDevCaps(&tc, 4);
        r_b0 = timeBeginPeriod(0);
        r_bmax = timeBeginPeriod(tc.wPeriodMax + 1);
        if (r_bmax == 0) timeEndPeriod(tc.wPeriodMax + 1);
        r_e1u = timeEndPeriod(1);
        r_e20u = timeEndPeriod(20);
        SetLastError(SEED); b1 = timeBeginPeriod(1); e_gle = GetLastError();
        b2 = timeBeginPeriod(1);
        e1 = timeEndPeriod(1); e2 = timeEndPeriod(1); e3 = timeEndPeriod(1);
        g_ret = 1; g_err = 0;
        ROW("tc=%u/%u/%u tcn=%u tcs=%u b0=%u bmax=%u e1u=%u e20u=%u ref=%u/%u/%u/%u/%u gle=%s",
            r_tc, tc.wPeriodMin, tc.wPeriodMax, r_tcn, r_tcs, r_b0, r_bmax, r_e1u, r_e20u,
            b1, b2, e1, e2, e3, fmt_err(e_gle, bg));
    }

    if (CASE("S120-GSA-44.winmm.wave_midi_numdevs.headless_contract")) {
        UINT nw = waveOutGetNumDevs(), nm = midiOutGetNumDevs();
        WAVEOUTCAPSW wc; MIDIOUTCAPSW mc;
        WCHAR buf[64] = L"";
        MMRESULT wb = waveOutGetDevCapsW(nw + 10, &wc, sizeof wc);
        MMRESULT wn = waveOutGetDevCapsW(0, NULL, sizeof wc);
        MMRESULT wz = waveOutGetDevCapsW(nw + 10, NULL, 0);
        MMRESULT et0 = waveOutGetErrorTextW(0, NULL, 0);
        MMRESULT etb = waveOutGetErrorTextW(9999, buf, 64);
        MMRESULT mb = midiOutGetDevCapsW(nm + 10, &mc, sizeof mc);
        MMRESULT mn = midiOutGetDevCapsW(0, NULL, sizeof mc);
        MMRESULT mz = midiOutGetDevCapsW(nm + 10, NULL, 0);
        g_ret = 1; g_err = 0;
        ROW("wbad=%u wnull=%u wz=%u et0=%u etb=%u mbad=%u mnull=%u mz=%u",
            wb, wn, wz, et0, etb, mb, mn, mz);
    }

    if (CASE("S120-GSA-45.xaudio2.create_flags_and_null")) {
        HMODULE m = LoadLibraryW(L"xaudio2_9.dll");
        typedef HRESULT (WINAPI *p_xa)(void **, UINT32, UINT32);
        p_xa fn = m ? (p_xa)GET(m, "XAudio2Create") : NULL;
        void *x = NULL;
        HRESULT hnull = E_FAIL, h0 = E_FAIL, hidle = E_FAIL, h1024 = E_FAIL, hnov = E_FAIL, hbog = E_FAIL;
        if (fn) {
            hnull = fn(NULL, 0, 0);
            h0 = fn(&x, 0, 0); if (x) { com_rel(x); x = NULL; }
            hidle = fn(&x, 0x2000, 0); if (x) { com_rel(x); x = NULL; }
            h1024 = fn(&x, 0x8000, 0); if (x) { com_rel(x); x = NULL; }
            hnov = fn(&x, 0x10000, 0); if (x) { com_rel(x); x = NULL; }
            hbog = fn(&x, 0x00400000, 0); if (x) { com_rel(x); x = NULL; }
        }
        g_ret = 1; g_err = 0;
        ROW("null=%08lX f0=%08lX idle=%08lX q1024=%08lX novac=%08lX bogus=%08lX",
            (unsigned long)hnull, (unsigned long)h0, (unsigned long)hidle,
            (unsigned long)h1024, (unsigned long)hnov, (unsigned long)hbog);
    }

    if (CASE("S120-GSA-48.xaudio2.create_fx_and_reverb")) {
        S48Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s48_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("vm=%08lX rv=%08lX vmn=%08lX fx=%08lX fxb=%08lX apt=%08lX",
            (unsigned long)r.vm, (unsigned long)r.rv, (unsigned long)r.vmn,
            (unsigned long)r.fx, (unsigned long)r.fxb, (unsigned long)r.apt);
    }

    if (CASE("S120-GSA-46.mmdev.enumerator.com_and_invalid_args")) {
        S46Res r;
        HANDLE th;
        memset(&r, 0, sizeof r);
        th = CreateThread(NULL, 0, s46_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("pre=%08lX ok=%08lX ef=%08lX ep=%08lX eok=%08lX/%08lX df=%08lX gd=%08lX",
            (unsigned long)r.pre, (unsigned long)r.ok, (unsigned long)r.ef, (unsigned long)r.ep,
            (unsigned long)r.eok, (unsigned long)r.cnt, (unsigned long)r.df, (unsigned long)r.gd);
    }

    if (CASE("S120-GSA-47.mmdev.activate_async.apartment_and_args")) {
        S47Ctx c;
        HANDLE th;
        HMODULE m = LoadLibraryW(L"mmdevapi.dll");
        typedef HRESULT (WINAPI *p_aai)(LPCWSTR, const GUID *, void *, void *, void **);
        p_aai fn = m ? (p_aai)GET(m, "ActivateAudioInterfaceAsync") : NULL;
        void *op = NULL;
        memset(&c, 0, sizeof c);
        c.ev_go = CreateEventW(NULL, FALSE, FALSE, NULL);
        c.ev_done = CreateEventW(NULL, FALSE, FALSE, NULL);
        th = CreateThread(NULL, 0, s47_worker, &c, 0, NULL);
        WaitForSingleObject(c.ev_done, 5000);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        SetEvent(c.ev_go);
        WaitForSingleObject(th, 5000);
        CloseHandle(th); CloseHandle(c.ev_go); CloseHandle(c.ev_done);
        c.np = fn ? fn(NULL, &G_IID_IAudioClient, NULL, &g_daai, &op) : E_FAIL;
        if (op) { com_rel(op); op = NULL; }
        c.nh = fn ? fn(L"bad", &G_IID_IAudioClient, NULL, NULL, &op) : E_FAIL;
        if (op) { com_rel(op); op = NULL; }
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("uninit=%08lX imta=%08lX np=%08lX nh=%08lX",
            (unsigned long)c.uninit, (unsigned long)c.imta, (unsigned long)c.np, (unsigned long)c.nh);
    }
}

/* ==========================================================================
 * GROUP 7: nsc_wsa (S120-NSC-01..04, S120-NSC-07..14)
 * ========================================================================== */
static void grp_nsc_wsa(int arg)
{
    WSADATA wd;
    (void)arg;
    WSAStartup(0x0202, &wd);

    if (CASE("S120-NSC-01.tcp_connect_ipv4_port0")) {
        SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sin;
        u_long nb = 1;
        int r1, e1, r2, e2, so2 = -1, sol = sizeof so2;
        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_port = 0;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r1 = connect(s1, (struct sockaddr *)&sin, sizeof sin); e1 = WSAGetLastError();
        ioctlsocket(s2, FIONBIO, &nb);
        r2 = connect(s2, (struct sockaddr *)&sin, sizeof sin); e2 = WSAGetLastError();
        getsockopt(s2, SOL_SOCKET, SO_ERROR, (char *)&so2, &sol);
        closesocket(s1); closesocket(s2);
        g_ret = r1; g_err = (DWORD)e1;
        ROW("blk=%d/%d nb=%d/%d nb_soerr=%d", r1, e1, r2, e2, so2);
    }

    if (CASE("S120-NSC-02.tcp_connect_ipv6_port0")) {
        SOCKET s1 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        SOCKET s2 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in6 sin6;
        u_long nb = 1;
        int r1, e1, r2, e2, so2 = -1, sol = sizeof so2;
        memset(&sin6, 0, sizeof sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = 0;
        sin6.sin6_addr.s6_addr[15] = 1;
        r1 = connect(s1, (struct sockaddr *)&sin6, sizeof sin6); e1 = WSAGetLastError();
        ioctlsocket(s2, FIONBIO, &nb);
        r2 = connect(s2, (struct sockaddr *)&sin6, sizeof sin6); e2 = WSAGetLastError();
        getsockopt(s2, SOL_SOCKET, SO_ERROR, (char *)&so2, &sol);
        closesocket(s1); closesocket(s2);
        g_ret = r1; g_err = (DWORD)e1;
        ROW("blk=%d/%d nb=%d/%d nb_soerr=%d", r1, e1, r2, e2, so2);
    }

    if (CASE("S120-NSC-03.connectex_ipv4_port0")) {
        SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        struct sockaddr_in loc, dst;
        HANDLE cp = CreateIoCompletionPort((HANDLE)s, NULL, 1, 1);
        LPFN_CONNECTEX pce = NULL;
        DWORD br = 0, bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED ov, *pov = NULL;
        GUID gce = G_WSAID_CONNECTEX;
        BOOL ok = FALSE, gq = FALSE;
        int e = 0;
        DWORD intl = 0;
        memset(&loc, 0, sizeof loc); loc.sin_family = AF_INET; loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(s, (struct sockaddr *)&loc, sizeof loc);
        WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &gce, sizeof gce, &pce, sizeof pce, &br, NULL, NULL);
        memset(&dst, 0, sizeof dst); dst.sin_family = AF_INET; dst.sin_port = 0; dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        memset(&ov, 0, sizeof ov); ov.Internal = 0xDEAD;
        if (pce) {
            ok = pce(s, (struct sockaddr *)&dst, sizeof dst, NULL, 0, NULL, &ov);
            e = WSAGetLastError();
            intl = (DWORD)ov.Internal;
        }
        gq = GetQueuedCompletionStatus(cp, &bytes, &key, &pov, 20);
        closesocket(s); CloseHandle(cp);
        g_ret = ok != 0; g_err = (DWORD)e;
        ROW("intl=0x%lX iocp=%d", (unsigned long)intl, gq != 0);
    }

    if (CASE("S120-NSC-04.udp_connect_ipv4_port0")) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in dst, pa;
        int r, e, gp, gpe, pl = sizeof pa, pport;
        memset(&dst, 0, sizeof dst); dst.sin_family = AF_INET; dst.sin_port = 0; dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r = connect(s, (struct sockaddr *)&dst, sizeof dst); e = WSAGetLastError();
        memset(&pa, 0, sizeof pa);
        gp = getpeername(s, (struct sockaddr *)&pa, &pl); gpe = WSAGetLastError();
        pport = (gp == 0) ? (int)ntohs(pa.sin_port) : -1;
        closesocket(s);
        g_ret = r; g_err = (DWORD)e;
        ROW("gp=%d/%d port=%d", gp, gpe, pport);
    }

    if (CASE("S120-NSC-07.dns_empty_and_hostname_lasterr")) {
        typedef int (WINAPI *p_ghnw)(PWSTR, int);
        p_ghnw fn_ghnw = (p_ghnw)GET(GetModuleHandleW(L"ws2_32.dll"), "GetHostNameW");
        struct addrinfo hints, *ai = NULL;
        struct hostent *he;
        char b[256] = "";
        WCHAR wb[256] = L"";
        int r1, has1, has2, r3, r4 = -1;
        DWORD e1, e2, e3, e4 = SEED;
        char s1[16], s2[16], s3[16], s4[16];
        memset(&hints, 0, sizeof hints); hints.ai_family = AF_INET;
        SetLastError(SEED); r1 = getaddrinfo("", "80", &hints, &ai); e1 = (DWORD)WSAGetLastError();
        has1 = (ai != NULL); if (ai) freeaddrinfo(ai);
        SetLastError(SEED); he = gethostbyname(""); e2 = (DWORD)WSAGetLastError();
        has2 = (he && he->h_addr_list && he->h_addr_list[0]);
        SetLastError(SEED); r3 = gethostname(b, sizeof b); e3 = (DWORD)WSAGetLastError();
        if (fn_ghnw) { SetLastError(SEED); r4 = fn_ghnw(wb, 256); e4 = (DWORD)WSAGetLastError(); }
        g_ret = r4; g_err = e4;
        ROW("gai=%d/%s/%d ghbn=%d/%s ghn=%d/%s ghnw=%d/%s",
            r1, fmt_err(e1, s1), has1, has2, fmt_err(e2, s2),
            r3, fmt_err(e3, s3), r4, fmt_err(e4, s4));
    }

    if (CASE("S120-NSC-08.wsaeventselect_nonblock_and_cancel")) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in loc;
        DWORD to = 15;
        WSAEVENT ev = WSACreateEvent();
        char buf[4];
        u_long z = 0;
        int r1, er1, rf1, ef1, r2, er2, rf2, ef2, er3;
        DWORD e1, e2;
        char s1[16], s2[16];
        memset(&loc, 0, sizeof loc); loc.sin_family = AF_INET; loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(s, (struct sockaddr *)&loc, sizeof loc);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
        SetLastError(SEED); r1 = WSAEventSelect(s, ev, FD_READ); e1 = (DWORD)WSAGetLastError();
        recv(s, buf, 1, 0); er1 = WSAGetLastError();
        z = 0; rf1 = ioctlsocket(s, FIONBIO, &z); ef1 = WSAGetLastError();
        SetLastError(SEED); r2 = WSAEventSelect(s, NULL, 0); e2 = (DWORD)WSAGetLastError();
        recv(s, buf, 1, 0); er2 = WSAGetLastError();
        z = 0; rf2 = ioctlsocket(s, FIONBIO, &z); ef2 = WSAGetLastError();
        recv(s, buf, 1, 0); er3 = WSAGetLastError();
        closesocket(s); WSACloseEvent(ev);
        g_ret = r1; g_err = e1;
        ROW("e1=%s er1=%d f1=%d/%d c=%d/%s er2=%d f2=%d/%d er3=%d",
            fmt_err(e1, s1), er1, rf1, ef1, r2, fmt_err(e2, s2), er2, rf2, ef2, er3);
    }

    if (CASE("S120-NSC-09.wsaeventselect_zero_fresh_blocking")) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in loc;
        DWORD to = 15;
        char buf[4], se[16];
        int r, er;
        DWORD e;
        memset(&loc, 0, sizeof loc); loc.sin_family = AF_INET; loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(s, (struct sockaddr *)&loc, sizeof loc);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
        SetLastError(SEED); r = WSAEventSelect(s, NULL, 0); e = (DWORD)WSAGetLastError();
        recv(s, buf, 1, 0); er = WSAGetLastError();
        closesocket(s);
        g_ret = r; g_err = e;
        ROW("e=%s recv_err=%d", fmt_err(e, se), er);
    }

    if (CASE("S120-NSC-10.wsaasyncselect_nonblock_and_fresh")) {
        HWND hw = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
        SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in loc;
        DWORD to = 15, e1, e2;
        char buf[4], b1[16], b2[16];
        u_long z = 0;
        int r1, er1, rf1, ef1, r2, er2, rf2, ef2, er3, r3, er_fr;
        memset(&loc, 0, sizeof loc); loc.sin_family = AF_INET; loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(s1, (struct sockaddr *)&loc, sizeof loc); setsockopt(s1, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
        bind(s2, (struct sockaddr *)&loc, sizeof loc); setsockopt(s2, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
        SetLastError(SEED); r1 = WSAAsyncSelect(s1, hw, WM_USER + 1, FD_READ); e1 = (DWORD)WSAGetLastError();
        recv(s1, buf, 1, 0); er1 = WSAGetLastError();
        z = 0; rf1 = ioctlsocket(s1, FIONBIO, &z); ef1 = WSAGetLastError();
        SetLastError(SEED); r2 = WSAAsyncSelect(s1, hw, 0, 0); e2 = (DWORD)WSAGetLastError();
        recv(s1, buf, 1, 0); er2 = WSAGetLastError();
        z = 0; rf2 = ioctlsocket(s1, FIONBIO, &z); ef2 = WSAGetLastError();
        recv(s1, buf, 1, 0); er3 = WSAGetLastError();
        r3 = WSAAsyncSelect(s2, hw, 0, 0);
        recv(s2, buf, 1, 0); er_fr = WSAGetLastError();
        closesocket(s1); closesocket(s2); DestroyWindow(hw);
        g_ret = r1; g_err = e1;
        ROW("e1=%s er1=%d f1=%d/%d c=%d/%s er2=%d f2=%d/%d er3=%d fresh=%d/%d",
            fmt_err(e1, b1), er1, rf1, ef1, r2, fmt_err(e2, b2), er2, rf2, ef2, er3, r3, er_fr);
    }

    if (CASE("S120-NSC-11.select_empty_and_unconnected_tcp")) {
        fd_set emp, rs, ws, es;
        struct timeval tv = { 0, 0 };
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        int r0, e0, r1;
        DWORD e1;
        char b1[16];
        FD_ZERO(&emp);
        r0 = select(0, &emp, &emp, &emp, &tv); e0 = WSAGetLastError();
        FD_ZERO(&rs); FD_ZERO(&ws); FD_ZERO(&es);
        FD_SET(s, &rs); FD_SET(s, &ws); FD_SET(s, &es);
        SetLastError(SEED); r1 = select(0, &rs, &ws, &es, &tv); e1 = (DWORD)WSAGetLastError();
        closesocket(s);
        g_ret = r1; g_err = e1;
        ROW("e1=%s empty=%d/%d cnts=%u/%u/%u", fmt_err(e1, b1), r0, e0, rs.fd_count, ws.fd_count, es.fd_count);
    }

    if (CASE("S120-NSC-12.wsapoll_edges_and_lasterr")) {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in loc;
        WSAPOLLFD p0 = { INVALID_SOCKET, POLLIN, 0 };
        WSAPOLLFD pm[2], pt, pb;
        int r0, e0, rm, rt, rb, eb;
        DWORD em;
        char bm[16];
        memset(&loc, 0, sizeof loc); loc.sin_family = AF_INET; loc.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(u, (struct sockaddr *)&loc, sizeof loc);
        r0 = WSAPoll(&p0, 0, 0); e0 = WSAGetLastError();
        pm[0].fd = u; pm[0].events = POLLRDNORM; pm[0].revents = 0x55;
        pm[1].fd = INVALID_SOCKET; pm[1].events = POLLRDNORM; pm[1].revents = 0x55;
        SetLastError(SEED); rm = WSAPoll(pm, 2, 0); em = (DWORD)WSAGetLastError();
        pt.fd = t; pt.events = POLLRDNORM | POLLWRNORM; pt.revents = 0x55;
        rt = WSAPoll(&pt, 1, 0);
        pb.fd = u; pb.events = 0x0400 /* POLLPRI */; pb.revents = 0x55;
        rb = WSAPoll(&pb, 1, 0); eb = WSAGetLastError();
        closesocket(u); closesocket(t);
        g_ret = rm; g_err = em;
        ROW("em=%s z=%d/%d mix_rev=%d/%d tcp=%d/%d bad=%d/%d/%d",
            fmt_err(em, bm), r0, e0, (int)pm[0].revents, (int)pm[1].revents,
            rt, (int)pt.revents, rb, eb, (int)pb.revents);
    }

    if (CASE("S120-NSC-13.getsockopt_fresh_defaults")) {
        SOCKET t4 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET u4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET t6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        int ra = -1, ex = -1, nd = -1, dl = -1, ts = -1, trv = -1, ka = -1, ttl = -1, us = -1, ur = -1, bc = -1, v6 = -1;
        struct linger lg = { 99, 99 };
        int len;
        DWORD eg;
        char bg[16];
        SetLastError(SEED); len = sizeof ra; getsockopt(t4, SOL_SOCKET, SO_REUSEADDR, (char *)&ra, &len); eg = (DWORD)WSAGetLastError();
        len = sizeof ex;  getsockopt(t4, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&ex, &len);
        len = sizeof nd;  getsockopt(t4, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, &len);
        len = sizeof lg;  getsockopt(t4, SOL_SOCKET, SO_LINGER, (char *)&lg, &len);
        len = sizeof dl;  getsockopt(t4, SOL_SOCKET, SO_DONTLINGER, (char *)&dl, &len);
        len = sizeof ts;  getsockopt(t4, SOL_SOCKET, SO_SNDBUF, (char *)&ts, &len);
        len = sizeof trv; getsockopt(t4, SOL_SOCKET, SO_RCVBUF, (char *)&trv, &len);
        len = sizeof ka;  getsockopt(t4, SOL_SOCKET, SO_KEEPALIVE, (char *)&ka, &len);
        len = sizeof ttl; getsockopt(t4, IPPROTO_IP, IP_TTL, (char *)&ttl, &len);
        len = sizeof us;  getsockopt(u4, SOL_SOCKET, SO_SNDBUF, (char *)&us, &len);
        len = sizeof ur;  getsockopt(u4, SOL_SOCKET, SO_RCVBUF, (char *)&ur, &len);
        len = sizeof bc;  getsockopt(u4, SOL_SOCKET, SO_BROADCAST, (char *)&bc, &len);
        len = sizeof v6;  getsockopt(t6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v6, &len);
        closesocket(t4); closesocket(u4); closesocket(t6);
        g_ret = 0; g_err = eg;
        ROW("eg=%s reuse=%d excl=%d nodelay=%d linger=%u/%u dont=%d tsnd=%d trcv=%d ka=%d ttl=%d usnd=%d urcv=%d bc=%d v6only=%d",
            fmt_err(eg, bg), ra, ex, nd, lg.l_onoff, lg.l_linger, dl, ts, trv, ka, ttl, us, ur, bc, v6);
    }

    if (CASE("S120-NSC-14.setsockopt_linger_and_reuse_exclusivity")) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct linger lg = { 1, 5 }, l1 = { 99, 99 }, l2 = { 99, 99 };
        int d1 = -1, one = 1, zero = 0, len;
        int rx1, ex1, rx2, rx3, ex3;
        DWORD es;
        char bs[16];
        SetLastError(SEED); setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg); es = (DWORD)WSAGetLastError();
        len = sizeof d1; getsockopt(s, SOL_SOCKET, SO_DONTLINGER, (char *)&d1, &len);
        setsockopt(s, SOL_SOCKET, SO_DONTLINGER, (const char *)&one, sizeof one);
        len = sizeof l1; getsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l1, &len);
        setsockopt(s, SOL_SOCKET, SO_DONTLINGER, (const char *)&zero, sizeof zero);
        len = sizeof l2; getsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l2, &len);
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
        rx1 = setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one); ex1 = WSAGetLastError();
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&zero, sizeof zero);
        rx2 = setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
        rx3 = setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one); ex3 = WSAGetLastError();
        closesocket(s);
        g_ret = 0; g_err = es;
        ROW("es=%s d1=%d l1=%u/%u l2=%u/%u ex1=%d/%d ex2=%d ex3=%d/%d",
            fmt_err(es, bs), d1, l1.l_onoff, l1.l_linger, l2.l_onoff, l2.l_linger, rx1, ex1, rx2, rx3, ex3);
    }

    WSACleanup();
}

/* ==========================================================================
 * GROUP 8: nsc_fp — [FRESH-PROC] probes (each runs in its own fresh process!)
 *   S120-NSC-05, 06, 15, 16, 17, 18, 36, 48
 * ========================================================================== */
static void grp_nsc_fp(int arg)
{
    (void)arg;

    if (CASE("S120-NSC-05.wsastartup_cleanup_refcount_and_lasterr")) {
        WSADATA wd;
        int r_bad, r_up1, rc1, rc2, rc3, g1, g2, eg2, ty = 0, tl = sizeof ty;
        DWORD e_bad, e_up1, ec1, ec2, ec3;
        SOCKET s;
        char b0[16], b1[16], b2[16], b3[16];
        SetLastError(SEED); r_bad = WSAStartup(0x0000, &wd); e_bad = (DWORD)WSAGetLastError();
        SetLastError(SEED); r_up1 = WSAStartup(0x0202, &wd); e_up1 = (DWORD)WSAGetLastError();
        WSAStartup(0x0202, &wd);
        s = socket(AF_INET, SOCK_DGRAM, 0);
        SetLastError(SEED); rc1 = WSACleanup(); ec1 = (DWORD)WSAGetLastError();
        g1 = getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&ty, &tl);
        SetLastError(SEED); rc2 = WSACleanup(); ec2 = (DWORD)WSAGetLastError();
        rc3 = WSACleanup(); ec3 = (DWORD)WSAGetLastError();
        WSAStartup(0x0202, &wd);
        tl = sizeof ty; g2 = getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&ty, &tl); eg2 = WSAGetLastError();
        WSACleanup();
        g_ret = r_up1; g_err = e_up1;
        ROW("up1=%s bad=%d/%s c1=%d/%s g1=%d c2=%d/%s c3=%d/%lu g2=%d/%d",
            fmt_err(e_up1, b1), r_bad, fmt_err(e_bad, b0), rc1, fmt_err(ec1, b2), g1,
            rc2, fmt_err(ec2, b3), rc3, (unsigned long)ec3, g2, eg2);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-06.dns_before_wsastartup")) {
        typedef int (WINAPI *p_ghnw)(PWSTR, int);
        p_ghnw fn_ghnw = (p_ghnw)GET(GetModuleHandleW(L"ws2_32.dll"), "GetHostNameW");
        struct addrinfo *ai = NULL;
        struct hostent *he;
        char buf[64] = ""; WCHAR wbuf[64] = L"";
        int r1, r3, r4 = -1;
        DWORD e1, e2, e3, e4 = 0;
        SetLastError(SEED); r1 = getaddrinfo("127.0.0.1", "80", NULL, &ai); e1 = (DWORD)WSAGetLastError();
        if (ai) freeaddrinfo(ai);
        SetLastError(SEED); he = gethostbyname("localhost"); e2 = (DWORD)WSAGetLastError();
        SetLastError(SEED); r3 = gethostname(buf, sizeof buf); e3 = (DWORD)WSAGetLastError();
        if (fn_ghnw) { SetLastError(SEED); r4 = fn_ghnw(wbuf, 64); e4 = (DWORD)WSAGetLastError(); }
        g_ret = r1; g_err = e1;
        ROW("gai=%d/%lu ghbn=%d/%lu ghn=%d/%lu ghnw=%d/%lu",
            r1, (unsigned long)e1, he != NULL, (unsigned long)e2,
            r3, (unsigned long)e3, r4, (unsigned long)e4);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-15.winhttp_open_implicit_wsa_and_lasterr")) {
        HMODULE m = LoadLibraryW(L"winhttp.dll");
        typedef void *(WINAPI *p_open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *p_cl)(void *);
        p_open fn_open = m ? (p_open)GET(m, "WinHttpOpen") : NULL;
        p_cl fn_cl = m ? (p_cl)GET(m, "WinHttpCloseHandle") : NULL;
        SOCKET s0, s1, s2;
        int e0, e1, e2;
        void *h = NULL;
        DWORD eo = SEED, ecl = SEED;
        BOOL ok_cl = FALSE;
        char bo[16], bc[16];
        s0 = socket(AF_INET, SOCK_STREAM, 0); e0 = WSAGetLastError(); if (s0 != INVALID_SOCKET) closesocket(s0);
        SetLastError(SEED); h = fn_open ? fn_open(L"s120", 1 /* NO_PROXY */, NULL, NULL, 0) : NULL; eo = GetLastError();
        s1 = socket(AF_INET, SOCK_STREAM, 0); e1 = WSAGetLastError(); if (s1 != INVALID_SOCKET) closesocket(s1);
        SetLastError(SEED); ok_cl = (h && fn_cl) ? fn_cl(h) : FALSE; ecl = GetLastError();
        s2 = socket(AF_INET, SOCK_STREAM, 0); e2 = WSAGetLastError(); if (s2 != INVALID_SOCKET) closesocket(s2);
        g_ret = h != NULL; g_err = eo;
        ROW("eo=%s pre=%d/%d during=%d/%d cl=%d/%s after=%d/%d",
            fmt_err(eo, bo), s0 != INVALID_SOCKET, e0, s1 != INVALID_SOCKET, e1,
            ok_cl != 0, fmt_err(ecl, bc), s2 != INVALID_SOCKET, e2);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-16.wininet_open_connect_implicit_wsa")) {
        HMODULE m = LoadLibraryW(L"wininet.dll");
        typedef void *(WINAPI *p_io)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void *(WINAPI *p_ic)(void *, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *p_cl)(void *);
        p_io fn_io = m ? (p_io)GET(m, "InternetOpenW") : NULL;
        p_ic fn_ic = m ? (p_ic)GET(m, "InternetConnectW") : NULL;
        p_cl fn_cl = m ? (p_cl)GET(m, "InternetCloseHandle") : NULL;
        SOCKET s0, s1, s2, s3;
        int e0, e1, e2, e3;
        void *h1 = NULL, *h2 = NULL;
        DWORD eo = SEED, ec = SEED;
        char bo[16], bc[16];
        s0 = socket(AF_INET, SOCK_STREAM, 0); e0 = WSAGetLastError(); if (s0 != INVALID_SOCKET) closesocket(s0);
        SetLastError(SEED); h1 = fn_io ? fn_io(L"s120", 1 /* DIRECT */, NULL, NULL, 0) : NULL; eo = GetLastError();
        s1 = socket(AF_INET, SOCK_STREAM, 0); e1 = WSAGetLastError(); if (s1 != INVALID_SOCKET) closesocket(s1);
        SetLastError(SEED); h2 = (h1 && fn_ic) ? fn_ic(h1, L"127.0.0.1", 80, NULL, NULL, 3 /* HTTP */, 0, 0) : NULL; ec = GetLastError();
        s2 = socket(AF_INET, SOCK_STREAM, 0); e2 = WSAGetLastError(); if (s2 != INVALID_SOCKET) closesocket(s2);
        if (h2 && fn_cl) fn_cl(h2);
        if (h1 && fn_cl) fn_cl(h1);
        s3 = socket(AF_INET, SOCK_STREAM, 0); e3 = WSAGetLastError(); if (s3 != INVALID_SOCKET) closesocket(s3);
        g_ret = h1 != NULL; g_err = eo;
        ROW("eo=%s pre=%d/%d open_wsa=%d/%d conn=%d/%s conn_wsa=%d/%d after_wsa=%d/%d",
            fmt_err(eo, bo), s0 != INVALID_SOCKET, e0, s1 != INVALID_SOCKET, e1,
            h2 != NULL, fmt_err(ec, bc), s2 != INVALID_SOCKET, e2, s3 != INVALID_SOCKET, e3);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-17.iphlpapi_getadaptersaddresses_wsa_lasterr")) {
        HMODULE m = LoadLibraryW(L"iphlpapi.dll");
        typedef ULONG (WINAPI *p_gaa)(ULONG, ULONG, void *, void *, ULONG *);
        p_gaa fn = m ? (p_gaa)GET(m, "GetAdaptersAddresses") : NULL;
        SOCKET s0, s1;
        int e0, e1;
        ULONG sz = 0, r1 = 999, r2 = 999;
        DWORD le1 = SEED, le2 = SEED;
        char b1[16], b2[16];
        s0 = socket(AF_INET, SOCK_STREAM, 0); e0 = WSAGetLastError(); if (s0 != INVALID_SOCKET) closesocket(s0);
        if (fn) {
            void *buf;
            SetLastError(SEED); r1 = fn(AF_INET, 0, NULL, NULL, &sz); le1 = GetLastError();
            sz += 4096; buf = malloc(sz);
            if (buf) { SetLastError(SEED); r2 = fn(AF_INET, 0, NULL, buf, &sz); le2 = GetLastError(); free(buf); }
        }
        s1 = socket(AF_INET, SOCK_STREAM, 0); e1 = WSAGetLastError(); if (s1 != INVALID_SOCKET) closesocket(s1);
        g_ret = r2; g_err = le2;
        ROW("le2=%s q=%lu/%s pre=%d/%d post_wsa=%d/%d",
            fmt_err(le2, b2), (unsigned long)r1, fmt_err(le1, b1),
            s0 != INVALID_SOCKET, e0, s1 != INVALID_SOCKET, e1);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-18.rpc_string_binding_implicit_state")) {
        HMODULE m = LoadLibraryW(L"rpcrt4.dll");
        typedef LONG (WINAPI *p_comp)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
        typedef LONG (WINAPI *p_from)(WCHAR *, void **);
        typedef LONG (WINAPI *p_bfree)(void **);
        typedef LONG (WINAPI *p_sfree)(WCHAR **);
        p_comp fn_comp = m ? (p_comp)GET(m, "RpcStringBindingComposeW") : NULL;
        p_from fn_from = m ? (p_from)GET(m, "RpcBindingFromStringBindingW") : NULL;
        p_bfree fn_bf = m ? (p_bfree)GET(m, "RpcBindingFree") : NULL;
        p_sfree fn_sf = m ? (p_sfree)GET(m, "RpcStringFreeW") : NULL;
        WCHAR *sb = NULL;
        void *bh = NULL;
        LONG r1 = -1, r2 = -1, r3 = -1;
        DWORD e1 = SEED, e2 = SEED, e3 = SEED;
        SOCKET s1; int wse, at = -1, aq = 0, bh_null = 0;
        HRESULT hapt;
        char b1[16], b2[16], b3[16];
        if (fn_comp) { SetLastError(SEED); r1 = fn_comp(NULL, (WCHAR *)L"ncacn_ip_tcp", (WCHAR *)L"127.0.0.1", (WCHAR *)L"135", NULL, &sb); e1 = GetLastError(); }
        if (fn_from && sb) { SetLastError(SEED); r2 = fn_from(sb, &bh); e2 = GetLastError(); }
        s1 = socket(AF_INET, SOCK_STREAM, 0); wse = WSAGetLastError(); if (s1 != INVALID_SOCKET) closesocket(s1);
        hapt = get_apt(&at, &aq);
        if (fn_bf && bh) { SetLastError(SEED); r3 = fn_bf(&bh); e3 = GetLastError(); bh_null = (bh == NULL); }
        if (fn_sf && sb) fn_sf(&sb);
        g_ret = r2; g_err = e2;
        ROW("e2=%s comp=%ld/%s free=%ld/%s/%d wsa=%d/%d com=%08lX/%d",
            fmt_err(e2, b2), (long)r1, fmt_err(e1, b1), (long)r3, fmt_err(e3, b3), bh_null,
            s1 != INVALID_SOCKET, wse, (unsigned long)hapt, at);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-36.console_screen_buffer_handle_info")) {
        HANDLE hc;
        DWORD e_cr = 0, f0 = 99, f1 = 99, f2 = 99;
        BOOL rg0 = 0, rs1 = 0, rg1 = 0, rs2 = 0, rg2 = 0;
        if (!GetConsoleWindow()) AllocConsole();
        SetLastError(0);
        hc = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        e_cr = GetLastError();
        if (hc != INVALID_HANDLE_VALUE) {
            rg0 = GetHandleInformation(hc, &f0);
            rs1 = SetHandleInformation(hc, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            rg1 = GetHandleInformation(hc, &f1);
            rs2 = SetHandleInformation(hc, HANDLE_FLAG_INHERIT, 0);
            rg2 = GetHandleInformation(hc, &f2);
            CloseHandle(hc);
        }
        g_ret = (hc != INVALID_HANDLE_VALUE); g_err = e_cr;
        ROW("get0=%d/%lu set1=%d/%d/%lu set0=%d/%d/%lu",
            rg0 != 0, (unsigned long)f0, rs1 != 0, rg1 != 0, (unsigned long)f1,
            rs2 != 0, rg2 != 0, (unsigned long)f2);
        NEXT_PROCESS();
    }

    if (CASE("S120-NSC-48.schannel_clienthello_wsa_lasterr_flags")) {
        HMODULE m = LoadLibraryW(L"secur32.dll");
        typedef struct { ULONG_PTR dwLower, dwUpper; } S120_SH;
        typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } S120_SB;
        typedef struct { ULONG ulVersion, cBuffers; S120_SB *pBuffers; } S120_SBD;
        typedef struct {
            DWORD dwVersion, cCreds; void *paCred, *hRootStore; DWORD cMappers; void *aphMappers;
            DWORD cSupportedAlgs; void *palgSupportedAlgs;
            DWORD grbitEnabledProtocols, dwMinimumCipherStrength, dwMaximumCipherStrength;
            DWORD dwSessionLifespan, dwFlags, dwCredFormat;
        } S120_SC;
        typedef LONG (WINAPI *p_acq)(WCHAR *, WCHAR *, ULONG, void *, void *, void *, void *, S120_SH *, LARGE_INTEGER *);
        typedef LONG (WINAPI *p_isc)(S120_SH *, S120_SH *, WCHAR *, ULONG, ULONG, ULONG, S120_SBD *, ULONG, S120_SH *, S120_SBD *, ULONG *, LARGE_INTEGER *);
        typedef LONG (WINAPI *p_fcb)(void *);
        typedef LONG (WINAPI *p_dsc)(S120_SH *);
        typedef LONG (WINAPI *p_fch)(S120_SH *);
        p_acq fn_acq = m ? (p_acq)GET(m, "AcquireCredentialsHandleW") : NULL;
        p_isc fn_isc = m ? (p_isc)GET(m, "InitializeSecurityContextW") : NULL;
        p_fcb fn_fcb = m ? (p_fcb)GET(m, "FreeContextBuffer") : NULL;
        p_dsc fn_dsc = m ? (p_dsc)GET(m, "DeleteSecurityContext") : NULL;
        p_fch fn_fch = m ? (p_fch)GET(m, "FreeCredentialsHandle") : NULL;
        S120_SC sc; S120_SH cred, ctx; LARGE_INTEGER exp;
        LONG st1 = -1, st2 = -1;
        DWORD e1 = SEED, e2 = SEED;
        SOCKET s1; int wse;
        ULONG req = 0x0000811Cu /* SEQ|REPLAY|CONF|ALLOC|STREAM */, attr = 0xDEADBEEFu;
        S120_SB ob = { 0, 2 /* SECBUFFER_TOKEN */, NULL };
        S120_SBD od = { 0, 1, &ob };
        char b1[16], b2[16];
        memset(&sc, 0, sizeof sc); sc.dwVersion = 4;
        memset(&cred, 0, sizeof cred); memset(&ctx, 0, sizeof ctx);
        SetLastError(SEED);
        if (fn_acq) st1 = fn_acq(NULL, (WCHAR *)L"Microsoft Unified Security Protocol Provider", 2, NULL, &sc, NULL, NULL, &cred, &exp);
        e1 = GetLastError();
        s1 = socket(AF_INET, SOCK_STREAM, 0); wse = WSAGetLastError(); if (s1 != INVALID_SOCKET) closesocket(s1);
        SetLastError(SEED);
        if (fn_isc && st1 == 0) st2 = fn_isc(&cred, NULL, (WCHAR *)L"localhost", req, 0, 0, NULL, 0, &ctx, &od, &attr, &exp);
        e2 = GetLastError();
        if (ob.pvBuffer && fn_fcb) fn_fcb(ob.pvBuffer);
        if (st2 >= 0 && fn_dsc) fn_dsc(&ctx);
        if (st1 == 0 && fn_fch) fn_fch(&cred);
        g_ret = (LONGLONG)(DWORD)st2; g_err = e2;
        ROW("st2=0x%08lX e2=%s acq=0x%08lX/%s wsa=%d/%d attr=0x%08lX tok_len=%d",
            (unsigned long)(DWORD)st2, fmt_err(e2, b2), (unsigned long)(DWORD)st1, fmt_err(e1, b1),
            s1 != INVALID_SOCKET, wse, (unsigned long)attr, ob.cbBuffer > 0);
        NEXT_PROCESS();
    }
}

/* ==========================================================================
 * GROUP 9: nsc_core (S120-NSC-19 .. S120-NSC-31)
 * ========================================================================== */
typedef struct {
    DWORD slot;
    void *wv, *wv2;
    DWORD we, we2;
    int has_g2;
} Nsc24Ctx;

static DWORD WINAPI nsc24_worker(void *arg)
{
    Nsc24Ctx *c = (Nsc24Ctx *)arg;
    typedef void *(WINAPI *p_g2)(DWORD);
    p_g2 fn2 = (p_g2)GET(GetModuleHandleW(L"kernel32.dll"), "FlsGetValue2");
    SetLastError(SEED); c->wv = FlsGetValue(c->slot); c->we = GetLastError();
    if (fn2) {
        c->has_g2 = 1;
        SetLastError(SEED); c->wv2 = fn2(c->slot); c->we2 = GetLastError();
    }
    return 0;
}

static void CALLBACK noop_apc(ULONG_PTR p) { (void)p; }

static void grp_nsc_core(int arg)
{
    DWORD pid = GetCurrentProcessId();
    (void)arg;

    if (CASE("S120-NSC-19.unnamed_sync_and_mapping_lasterr")) {
        HANDLE h;
        DWORD e_ev, e_mtx, e_sem, e_map;
        char b1[16], b2[16], b3[16], b4[16];
        SetLastError(SEED); h = CreateEventW(NULL, 0, 0, NULL); e_ev = GetLastError(); CloseHandle(h);
        SetLastError(SEED); h = CreateMutexW(NULL, 0, NULL); e_mtx = GetLastError(); CloseHandle(h);
        SetLastError(SEED); h = CreateSemaphoreW(NULL, 1, 1, NULL); e_sem = GetLastError(); CloseHandle(h);
        SetLastError(SEED); h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL); e_map = GetLastError(); CloseHandle(h);
        g_ret = 1; g_err = e_ev;
        ROW("ev=%s mtx=%s sem=%s map=%s",
            fmt_err(e_ev, b1), fmt_err(e_mtx, b2), fmt_err(e_sem, b3), fmt_err(e_map, b4));
    }

    if (CASE("S120-NSC-20.named_sync_and_mapping_lasterr")) {
        WCHAR nm[64], ns[64], nf[64];
        HANDLE a, b;
        DWORD m1, m2, s1, s2, f1, f2;
        char bm[16], bs[16], bf[16];
        _snwprintf(nm, 64, L"Local\\S120_M_%lu", (unsigned long)pid);
        _snwprintf(ns, 64, L"Local\\S120_S_%lu", (unsigned long)pid);
        _snwprintf(nf, 64, L"Local\\S120_F_%lu", (unsigned long)pid);
        SetLastError(SEED); a = CreateMutexW(NULL, 0, nm); m1 = GetLastError();
        SetLastError(SEED); b = CreateMutexW(NULL, 0, nm); m2 = GetLastError();
        CloseHandle(b); CloseHandle(a);
        SetLastError(SEED); a = CreateSemaphoreW(NULL, 1, 1, ns); s1 = GetLastError();
        SetLastError(SEED); b = CreateSemaphoreW(NULL, 1, 1, ns); s2 = GetLastError();
        CloseHandle(b); CloseHandle(a);
        SetLastError(SEED); a = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, nf); f1 = GetLastError();
        SetLastError(SEED); b = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, nf); f2 = GetLastError();
        CloseHandle(b); CloseHandle(a);
        g_ret = 1; g_err = m2;
        ROW("mtx=%s/%lu sem=%s/%lu map=%s/%lu",
            fmt_err(m1, bm), (unsigned long)m2, fmt_err(s1, bs), (unsigned long)s2,
            fmt_err(f1, bf), (unsigned long)f2);
    }

    if (CASE("S120-NSC-21.open_sync_and_mapping_lasterr")) {
        WCHAR ne[64], nm[64], ns[64], nf[64];
        HANDLE o, h;
        DWORD ee, me, em, mm, es, ms, ef, mf;
        char b1[16], b2[16], b3[16], b4[16];
        _snwprintf(ne, 64, L"Local\\S120_OE_%lu", (unsigned long)pid);
        _snwprintf(nm, 64, L"Local\\S120_OM_%lu", (unsigned long)pid);
        _snwprintf(ns, 64, L"Local\\S120_OS_%lu", (unsigned long)pid);
        _snwprintf(nf, 64, L"Local\\S120_OF_%lu", (unsigned long)pid);
        o = CreateEventW(NULL, 0, 0, ne);
        SetLastError(SEED); h = OpenEventW(EVENT_ALL_ACCESS, FALSE, ne); ee = GetLastError(); if (h) CloseHandle(h);
        OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Local\\S120_NO_EV"); me = GetLastError(); CloseHandle(o);
        o = CreateMutexW(NULL, 0, nm);
        SetLastError(SEED); h = OpenMutexW(MUTEX_ALL_ACCESS, FALSE, nm); em = GetLastError(); if (h) CloseHandle(h);
        OpenMutexW(MUTEX_ALL_ACCESS, FALSE, L"Local\\S120_NO_MTX"); mm = GetLastError(); CloseHandle(o);
        o = CreateSemaphoreW(NULL, 1, 1, ns);
        SetLastError(SEED); h = OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, FALSE, ns); es = GetLastError(); if (h) CloseHandle(h);
        OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, FALSE, L"Local\\S120_NO_SEM"); ms = GetLastError(); CloseHandle(o);
        o = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, nf);
        SetLastError(SEED); h = OpenFileMappingW(FILE_MAP_READ, FALSE, nf); ef = GetLastError(); if (h) CloseHandle(h);
        OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\S120_NO_MAP"); mf = GetLastError(); CloseHandle(o);
        g_ret = 1; g_err = ee;
        ROW("ev=%s/%lu mtx=%s/%lu sem=%s/%lu map=%s/%lu",
            fmt_err(ee, b1), (unsigned long)me, fmt_err(em, b2), (unsigned long)mm,
            fmt_err(es, b3), (unsigned long)ms, fmt_err(ef, b4), (unsigned long)mf);
    }

    if (CASE("S120-NSC-22.virtualalloc_protect_free_lasterr")) {
        void *p, *p2;
        DWORD oldp = 0, e1, e2, e3, e4;
        BOOL ok3, ok4;
        char b1[16], b2[16], b3[16], b4[16];
        SetLastError(SEED); p = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE); e1 = GetLastError();
        SetLastError(SEED); p2 = VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE); e2 = GetLastError(); (void)p2;
        SetLastError(SEED); ok3 = VirtualProtect(p, 4096, PAGE_READONLY, &oldp); e3 = GetLastError();
        SetLastError(SEED); ok4 = VirtualFree(p, 0, MEM_RELEASE); e4 = GetLastError();
        g_ret = ok4 != 0; g_err = e4;
        ROW("res=%s com=%s prot=%d/%s free=%d/%s",
            fmt_err(e1, b1), fmt_err(e2, b2), ok3 != 0, fmt_err(e3, b3), ok4 != 0, fmt_err(e4, b4));
    }

    if (CASE("S120-NSC-23.tls_alloc_set_free_lasterr")) {
        DWORD idx, e1, e2, e3;
        BOOL ok2, ok3;
        char b1[16], b2[16], b3[16];
        SetLastError(SEED); idx = TlsAlloc(); e1 = GetLastError();
        SetLastError(SEED); ok2 = TlsSetValue(idx, (void *)(ULONG_PTR)0x42); e2 = GetLastError();
        SetLastError(SEED); ok3 = TlsFree(idx); e3 = GetLastError();
        g_ret = ok3 != 0; g_err = e3;
        ROW("alloc=%d/%s set=%d/%s free=%d/%s",
            idx != TLS_OUT_OF_INDEXES, fmt_err(e1, b1), ok2 != 0, fmt_err(e2, b2), ok3 != 0, fmt_err(e3, b3));
    }

    if (CASE("S120-NSC-24.fls_lasterr_and_fresh_thread_get")) {
        typedef void *(WINAPI *p_g2)(DWORD);
        p_g2 fn2 = (p_g2)GET(GetModuleHandleW(L"kernel32.dll"), "FlsGetValue2");
        Nsc24Ctx ctx;
        HANDLE th;
        DWORD slot, e_al, e_s, e_g, e_g2 = SEED, e_f;
        BOOL ok_s, ok_f;
        void *mv, *mv2 = NULL;
        char ba[16], bw[16], bs[16], bg[16], bg2[16], bf[16];
        memset(&ctx, 0, sizeof ctx);
        SetLastError(SEED); slot = FlsAlloc(NULL); e_al = GetLastError();
        ctx.slot = slot;
        th = CreateThread(NULL, 0, nsc24_worker, &ctx, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        SetLastError(SEED); ok_s = FlsSetValue(slot, (void *)(ULONG_PTR)0x77); e_s = GetLastError();
        SetLastError(SEED); mv = FlsGetValue(slot); e_g = GetLastError();
        if (fn2) { SetLastError(SEED); mv2 = fn2(slot); e_g2 = GetLastError(); }
        SetLastError(SEED); ok_f = FlsFree(slot); e_f = GetLastError();
        g_ret = 1; g_err = ctx.we;
        ROW("alloc=%s worker=%d/%s set=%d/%s get=%d/%s get2=%d/%s free=%d/%s",
            fmt_err(e_al, ba), ctx.wv == NULL, fmt_err(ctx.we, bw),
            ok_s != 0, fmt_err(e_s, bs), mv == (void *)(ULONG_PTR)0x77, fmt_err(e_g, bg),
            fn2 ? (mv2 == (void *)(ULONG_PTR)0x77) : -1, fn2 ? fmt_err(e_g2, bg2) : "na",
            ok_f != 0, fmt_err(e_f, bf));
    }

    if (CASE("S120-NSC-25.loadlibrary_and_datafile_lasterr")) {
        HMODULE h1, h2, h3;
        DWORD e1, e2, e3, ef;
        BOOL ok_f;
        char b1[16], b2[16], b3[16], bf[16];
        SetLastError(SEED); h1 = LoadLibraryW(L"kernel32.dll"); e1 = GetLastError();
        SetLastError(SEED); h2 = LoadLibraryW(L"msimg32.dll"); e2 = GetLastError();
        SetLastError(SEED); h3 = LoadLibraryExW(L"kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE); e3 = GetLastError();
        SetLastError(SEED); ok_f = h3 ? FreeLibrary(h3) : FALSE; ef = GetLastError();
        if (h2) FreeLibrary(h2);
        if (h1) FreeLibrary(h1);
        g_ret = (h1 && h2 && h3); g_err = e3;
        ROW("loaded=%s fresh=%s df=%s free=%d/%s",
            fmt_err(e1, b1), fmt_err(e2, b2), fmt_err(e3, b3), ok_f != 0, fmt_err(ef, bf));
    }

    if (CASE("S120-NSC-26.registry_return_vs_lasterr_preserved")) {
        WCHAR sub[64];
        HKEY hk = NULL, hk2 = NULL;
        DWORD d1 = 0, d2 = 0, val = 0x1234, ty = 0, cb = 1;
        BYTE buf[8];
        LONG r1, r2, r3, r4, r5, r6, r7;
        DWORD e1, e2, e3, e4, e5, e6, e7;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];
        _snwprintf(sub, 64, L"Software\\TitaniaSweep120_%lu", (unsigned long)pid);
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
        SetLastError(SEED); r1 = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &d1); e1 = GetLastError();
        SetLastError(SEED); r2 = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk2, &d2); e2 = GetLastError();
        SetLastError(SEED); r3 = RegSetValueExW(hk, L"v", 0, REG_DWORD, (const BYTE *)&val, 4); e3 = GetLastError();
        SetLastError(SEED); r4 = RegQueryValueExW(hk, L"v", NULL, &ty, buf, &cb); e4 = GetLastError();
        cb = sizeof buf;
        SetLastError(SEED); r5 = RegQueryValueExW(hk, L"missing", NULL, &ty, buf, &cb); e5 = GetLastError();
        if (hk2) RegCloseKey(hk2);
        SetLastError(SEED); r6 = RegCloseKey(hk); e6 = GetLastError();
        SetLastError(SEED); r7 = RegDeleteKeyW(HKEY_CURRENT_USER, sub); e7 = GetLastError();
        g_ret = r1; g_err = e1;
        ROW("cr1=%ld/%lu/%s cr2=%ld/%lu/%s set=%ld/%s qmore=%ld/%s qmiss=%ld/%s cl=%ld/%s del=%ld/%s",
            (long)r1, (unsigned long)d1, fmt_err(e1, b1),
            (long)r2, (unsigned long)d2, fmt_err(e2, b2),
            (long)r3, fmt_err(e3, b3), (long)r4, fmt_err(e4, b4),
            (long)r5, fmt_err(e5, b5), (long)r6, fmt_err(e6, b6), (long)r7, fmt_err(e7, b7));
    }

    if (CASE("S120-NSC-27.getfullpathname_lasterr_and_smallbuf")) {
        WCHAR buf[MAX_PATH], small[4] = L"ABC", *part = NULL;
        DWORD r1, r2, r3, e1, e2, e3;
        char b1[16], b2[16];
        SetLastError(SEED); r1 = GetFullPathNameW(L"s120_x.txt", MAX_PATH, buf, &part); e1 = GetLastError();
        SetLastError(SEED); r2 = GetFullPathNameW(L"s120_x.txt", 4, small, &part); e2 = GetLastError();
        SetLastError(SEED); r3 = GetFullPathNameW(L"", MAX_PATH, buf, &part); e3 = GetLastError();
        g_ret = r1 > 0; g_err = e1;
        ROW("ok_le=%s small=%d/%s/%u empty=%lu/%lu",
            fmt_err(e1, b1), r2 == r1 + 1, fmt_err(e2, b2), (unsigned)small[0],
            (unsigned long)r3, (unsigned long)e3);
    }

    if (CASE("S120-NSC-28.searchpath_dir1_miss_dir2_hit_lasterr")) {
        WCHAR d1[MAX_PATH], d2[MAX_PATH], f2[MAX_PATH], plist[2 * MAX_PATH + 4], out[MAX_PATH], *part = NULL;
        HANDLE hf;
        DWORD r1, r2, r3, e1, e2, e3;
        char b1[16], b2[16];
        path_in(d1, L"sp_d1"); path_in(d2, L"sp_d2");
        CreateDirectoryW(d1, NULL); CreateDirectoryW(d2, NULL);
        _snwprintf(f2, MAX_PATH, L"%ls\\s120_sp.tmp", d2);
        hf = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        _snwprintf(plist, 2 * MAX_PATH + 4, L"%ls;%ls", d1, d2);
        SetLastError(SEED); r1 = SearchPathW(d2, L"s120_sp.tmp", NULL, MAX_PATH, out, &part); e1 = GetLastError();
        SetLastError(SEED); r2 = SearchPathW(plist, L"s120_sp.tmp", NULL, MAX_PATH, out, &part); e2 = GetLastError();
        SetLastError(SEED); r3 = SearchPathW(d1, L"s120_sp.tmp", NULL, MAX_PATH, out, &part); e3 = GetLastError();
        DeleteFileW(f2); RemoveDirectoryW(d1); RemoveDirectoryW(d2);
        g_ret = r2 > 0; g_err = e2;
        ROW("hit1=%d/%s hit2=%d/%s miss=%lu/%lu",
            r1 > 0, fmt_err(e1, b1), r2 > 0, fmt_err(e2, b2), (unsigned long)r3, (unsigned long)e3);
    }

    if (CASE("S120-NSC-29.wfso_lasterr_obj_timeout_apc")) {
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        DWORD r1, e1, r2, e2, r3, e3;
        char b1[16], b2[16], b3[16];
        SetLastError(SEED); r1 = WaitForSingleObject(ev, 0); e1 = GetLastError();
        ResetEvent(ev);
        SetLastError(SEED); r2 = WaitForSingleObject(ev, 0); e2 = GetLastError();
        QueueUserAPC(noop_apc, GetCurrentThread(), 0);
        SetLastError(SEED); r3 = WaitForSingleObjectEx(ev, 0, TRUE); e3 = GetLastError();
        CloseHandle(ev);
        g_ret = r1; g_err = e1;
        ROW("obj=%lu/%s to=%lu/%s apc=%lu/%s",
            (unsigned long)r1, fmt_err(e1, b1), (unsigned long)r2, fmt_err(e2, b2),
            (unsigned long)r3, fmt_err(e3, b3));
    }

    if (CASE("S120-NSC-30.sleepex_and_switchtothread_lasterr")) {
        DWORD r1, e1, r2, e2, r3, e3, r4, e4, e5;
        char b1[16], b2[16], b3[16], b4[16], b5[16];
        SetLastError(SEED); r1 = SleepEx(0, FALSE); e1 = GetLastError();
        SetLastError(SEED); r2 = SleepEx(1, FALSE); e2 = GetLastError();
        SetLastError(SEED); r3 = SleepEx(0, TRUE); e3 = GetLastError();
        QueueUserAPC(noop_apc, GetCurrentThread(), 0);
        SetLastError(SEED); r4 = SleepEx(0, TRUE); e4 = GetLastError();
        SetLastError(SEED); SwitchToThread(); e5 = GetLastError();
        g_ret = r4; g_err = e4;
        ROW("s0=%lu/%s s1=%lu/%s sa0=%lu/%s sa_apc=%lu/%s stt=%s",
            (unsigned long)r1, fmt_err(e1, b1), (unsigned long)r2, fmt_err(e2, b2),
            (unsigned long)r3, fmt_err(e3, b3), (unsigned long)r4, fmt_err(e4, b4), fmt_err(e5, b5));
    }

    if (CASE("S120-NSC-31.createfile_dispositions_lasterr")) {
        WCHAR p[MAX_PATH];
        HANDLE h;
        DWORD e_cn, e_oe, e_ca_ex, e_oa_ex, e_ca_new, e_oa_new;
        char b1[16], b2[16], b3[16], b4[16];
        path_in(p, L"s120_cf.tmp");
        DeleteFileW(p);
        SetLastError(SEED); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); e_cn = GetLastError(); CloseHandle(h);
        SetLastError(SEED); h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); e_oe = GetLastError(); CloseHandle(h);
        SetLastError(SEED); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); e_ca_ex = GetLastError(); CloseHandle(h);
        SetLastError(SEED); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, 0, NULL); e_oa_ex = GetLastError(); CloseHandle(h);
        DeleteFileW(p);
        SetLastError(SEED); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); e_ca_new = GetLastError(); CloseHandle(h);
        DeleteFileW(p);
        SetLastError(SEED); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, 0, NULL); e_oa_new = GetLastError(); CloseHandle(h);
        DeleteFileW(p);
        g_ret = 1; g_err = e_oe;
        ROW("cn=%s oe=%s ca=%s/%lu oa=%s/%lu",
            fmt_err(e_cn, b1), fmt_err(e_oe, b2),
            fmt_err(e_ca_new, b3), (unsigned long)e_ca_ex,
            fmt_err(e_oa_new, b4), (unsigned long)e_oa_ex);
    }
}

/* ==========================================================================
 * GROUP 10: nsc_hdl (S120-NSC-32..35, S120-NSC-37, S120-NSC-38)
 * ========================================================================== */
static void grp_nsc_hdl(int arg)
{
    (void)arg;

    if (CASE("S120-NSC-32.proc_thread_pseudohandle_info_close")) {
        HANDLE hs[2] = { GetCurrentProcess(), GetCurrentThread() };
        DWORD f[2] = { 0xFF, 0xFF }, eg[2], es[2], ec[2];
        BOOL rg[2], rs[2], rc[2];
        char bg0[16], bc0[16], bg1[16], bc1[16];
        int i;
        for (i = 0; i < 2; i++) {
            SetLastError(SEED); rg[i] = GetHandleInformation(hs[i], &f[i]); eg[i] = GetLastError();
            SetLastError(SEED); rs[i] = SetHandleInformation(hs[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); es[i] = GetLastError();
            SetLastError(SEED); rc[i] = CloseHandle(hs[i]); ec[i] = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("p_get=%d/%lu/%s p_set=%d/%lu p_cl=%d/%s t_get=%d/%lu/%s t_set=%d/%lu t_cl=%d/%s",
            rg[0] != 0, (unsigned long)f[0], fmt_err(eg[0], bg0), rs[0] != 0, (unsigned long)es[0], rc[0] != 0, fmt_err(ec[0], bc0),
            rg[1] != 0, (unsigned long)f[1], fmt_err(eg[1], bg1), rs[1] != 0, (unsigned long)es[1], rc[1] != 0, fmt_err(ec[1], bc1));
    }

    if (CASE("S120-NSC-33.token_pseudohandles_m4_m5_m6")) {
        HANDLE hs[3] = { (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6 };
        BOOL rg[3], rs[3], rc[3];
        DWORD eg[3], es[3], w[3], ew[3], f;
        int i;
        for (i = 0; i < 3; i++) {
            f = 0; SetLastError(SEED); rg[i] = GetHandleInformation(hs[i], &f); eg[i] = GetLastError();
            SetLastError(SEED); rs[i] = SetHandleInformation(hs[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); es[i] = GetLastError();
            rc[i] = CloseHandle(hs[i]);
            SetLastError(SEED); w[i] = WaitForSingleObject(hs[i], 0); ew[i] = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("m4=%d/%lu/%d/%lu/%d/%lu/%lu m5=%d/%lu/%d/%lu/%d/%lu/%lu m6=%d/%lu/%d/%lu/%d/%lu/%lu",
            rg[0] != 0, (unsigned long)eg[0], rs[0] != 0, (unsigned long)es[0], rc[0] != 0, (unsigned long)w[0], (unsigned long)ew[0],
            rg[1] != 0, (unsigned long)eg[1], rs[1] != 0, (unsigned long)es[1], rc[1] != 0, (unsigned long)w[1], (unsigned long)ew[1],
            rg[2] != 0, (unsigned long)eg[2], rs[2] != 0, (unsigned long)es[2], rc[2] != 0, (unsigned long)w[2], (unsigned long)ew[2]);
    }

    if (CASE("S120-NSC-34.pseudohandle_wfso_and_dup_close_source")) {
        DWORD wp = WaitForSingleObject(GetCurrentProcess(), 0);
        DWORD wt = WaitForSingleObject(GetCurrentThread(), 0);
        HANDLE hp = NULL, ht = NULL;
        DWORD ep, et, fp = 99, ft = 99;
        BOOL dp, dt;
        char bp[16], bt[16];
        SetLastError(SEED);
        dp = DuplicateHandle((HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-1, &hp, 0, FALSE,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        ep = GetLastError();
        if (dp && hp) { GetHandleInformation(hp, &fp); CloseHandle(hp); }
        SetLastError(SEED);
        dt = DuplicateHandle((HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-1, &ht, 0, FALSE,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        et = GetLastError();
        if (dt && ht) { GetHandleInformation(ht, &ft); CloseHandle(ht); }
        g_ret = 1; g_err = 0;
        ROW("w=%lu/%lu dp=%d/%s/%d/%lu dt=%d/%s/%d/%lu",
            (unsigned long)wp, (unsigned long)wt,
            dp != 0, fmt_err(ep, bp), hp != (HANDLE)(LONG_PTR)-1, (unsigned long)fp,
            dt != 0, fmt_err(et, bt), ht != (HANDLE)(LONG_PTR)-2, (unsigned long)ft);
    }

    if (CASE("S120-NSC-35.handle_info_pipe_file_ev_sock_and_protect")) {
        WSADATA wd;
        HANDLE pr = NULL, pw = NULL, fh, eh;
        SOCKET sh;
        WCHAR fp[MAX_PATH];
        DWORD pf[3] = {9,9,9}, ff[3] = {9,9,9}, ef[3] = {9,9,9}, sf[3] = {9,9,9};
        volatile BOOL cl_ok = FALSE;
        volatile DWORD cl_err = 0, cl_exc = 0;
        WSAStartup(0x0202, &wd);
        CreatePipe(&pr, &pw, NULL, 0);
        path_in(fp, L"s120_h35.tmp");
        fh = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        eh = CreateEventW(NULL, FALSE, FALSE, NULL);
        sh = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        GetHandleInformation(pr, &pf[0]); SetHandleInformation(pr, 1, 1); GetHandleInformation(pr, &pf[1]); SetHandleInformation(pr, 1, 0); GetHandleInformation(pr, &pf[2]);
        GetHandleInformation(fh, &ff[0]); SetHandleInformation(fh, 1, 1); GetHandleInformation(fh, &ff[1]); SetHandleInformation(fh, 1, 0); GetHandleInformation(fh, &ff[2]);
        GetHandleInformation(eh, &ef[0]); SetHandleInformation(eh, 1, 1); GetHandleInformation(eh, &ef[1]); SetHandleInformation(eh, 1, 0); GetHandleInformation(eh, &ef[2]);
        GetHandleInformation((HANDLE)sh, &sf[0]); SetHandleInformation((HANDLE)sh, 1, 1); GetHandleInformation((HANDLE)sh, &sf[1]); SetHandleInformation((HANDLE)sh, 1, 0); GetHandleInformation((HANDLE)sh, &sf[2]);
        SetHandleInformation(eh, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
        g_exc = 0;
        TRY
            SetLastError(0);
            cl_ok = CloseHandle(eh);
            cl_err = GetLastError();
        CATCH
        cl_exc = g_exc;
        SetHandleInformation(eh, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CloseHandle(eh); closesocket(sh); CloseHandle(fh); DeleteFileW(fp); CloseHandle(pr); CloseHandle(pw);
        WSACleanup();
        g_ret = 1; g_err = 0;
        ROW("pipe=%lu/%lu/%lu file=%lu/%lu/%lu ev=%lu/%lu/%lu sock=%lu/%lu/%lu prot_cl=%d/%lu/0x%08lX",
            (unsigned long)pf[0], (unsigned long)pf[1], (unsigned long)pf[2],
            (unsigned long)ff[0], (unsigned long)ff[1], (unsigned long)ff[2],
            (unsigned long)ef[0], (unsigned long)ef[1], (unsigned long)ef[2],
            (unsigned long)sf[0], (unsigned long)sf[1], (unsigned long)sf[2],
            cl_ok != 0, (unsigned long)cl_err, (unsigned long)cl_exc);
    }

    if (CASE("S120-NSC-37.duplicatehandle_flag_inheritance")) {
        HANDLE s = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE d1 = NULL, d2 = NULL, d3 = NULL;
        DWORD f1 = 99, f2 = 99, f3 = 99;
        SetHandleInformation(s, 3, 3);
        DuplicateHandle(GetCurrentProcess(), s, GetCurrentProcess(), &d1, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DuplicateHandle(GetCurrentProcess(), s, GetCurrentProcess(), &d2, 0, TRUE,  DUPLICATE_SAME_ACCESS);
        DuplicateHandle(GetCurrentProcess(), s, GetCurrentProcess(), &d3, 0, FALSE, DUPLICATE_SAME_ACCESS | 0x4 /* DUPLICATE_SAME_ATTRIBUTES */);
        if (d1) { GetHandleInformation(d1, &f1); SetHandleInformation(d1, 2, 0); CloseHandle(d1); }
        if (d2) { GetHandleInformation(d2, &f2); SetHandleInformation(d2, 2, 0); CloseHandle(d2); }
        if (d3) { GetHandleInformation(d3, &f3); SetHandleInformation(d3, 2, 0); CloseHandle(d3); }
        SetHandleInformation(s, 2, 0); CloseHandle(s);
        g_ret = 1; g_err = 0;
        ROW("flags=%lu/%lu/%lu", (unsigned long)f1, (unsigned long)f2, (unsigned long)f3);
    }

    if (CASE("S120-NSC-38.closehandle_std_error_handle")) {
        HANDLE orig = GetStdHandle(STD_ERROR_HANDLE), pr = NULL, pw = NULL, after;
        BOOL rc, gi;
        DWORD ec, egi, f = 0;
        char bc[16];
        CreatePipe(&pr, &pw, NULL, 0);
        SetStdHandle(STD_ERROR_HANDLE, pw);
        SetLastError(SEED); rc = CloseHandle((HANDLE)(LONG_PTR)STD_ERROR_HANDLE); ec = GetLastError();
        after = GetStdHandle(STD_ERROR_HANDLE);
        SetLastError(0); gi = GetHandleInformation(pw, &f); egi = GetLastError();
        if (gi) CloseHandle(pw);
        SetStdHandle(STD_ERROR_HANDLE, orig);
        CloseHandle(pr);
        g_ret = rc != 0; g_err = ec;
        ROW("ec=%s std_null=%d closed=%d/%lu", fmt_err(ec, bc), after == NULL, gi == 0, (unsigned long)egi);
    }
}

/* ==========================================================================
 * GROUP 11: nsc_thr (S120-NSC-39 .. S120-NSC-44)
 * ========================================================================== */
typedef struct { DWORD le, mx; uint16_t cw; HRESULT hr; int at; } Nsc39Res;
static DWORD WINAPI nsc39_worker(void *arg)
{
    Nsc39Res *r = (Nsc39Res *)arg;
    int aq;
    r->le = GetLastError();
    r->mx = read_mxcsr() & 0xFFFFu;
    r->cw = read_x87cw();
    r->hr = get_apt(&r->at, &aq);
    return 0;
}

typedef struct { DWORD m; HANDLE ev; } Nsc40Ctx;
static DWORD WINAPI nsc40_ct(void *arg) { ((Nsc40Ctx *)arg)->m = GetThreadErrorMode(); return 0; }
static void CALLBACK nsc40_tp(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK w)
{ (void)inst; (void)w; ((Nsc40Ctx *)ctx)->m = GetThreadErrorMode(); }
static DWORD WINAPI nsc40_quwi(void *arg)
{ Nsc40Ctx *c = (Nsc40Ctx *)arg; c->m = GetThreadErrorMode(); SetEvent(c->ev); return 0; }

typedef struct {
    int phase;
    DWORD tid1, le1, em1, mx1;
    DWORD tid2, le2, em2, mx2;
} Nsc41Ctx;
static void CALLBACK nsc41_cb(PTP_CALLBACK_INSTANCE inst, void *arg, PTP_WORK w)
{
    Nsc41Ctx *c = (Nsc41Ctx *)arg;
    DWORD oldm = 0;
    (void)inst; (void)w;
    if (c->phase == 1) {
        c->tid1 = GetCurrentThreadId();
        c->le1 = GetLastError();
        c->em1 = GetThreadErrorMode();
        c->mx1 = read_mxcsr() & 0xFFFFu;
        SetLastError(0x4321);
        SetThreadErrorMode(SEM_FAILCRITICALERRORS, &oldm);
        write_mxcsr(0x7F80u);
    } else {
        c->tid2 = GetCurrentThreadId();
        c->le2 = GetLastError();
        c->em2 = GetThreadErrorMode();
        c->mx2 = read_mxcsr() & 0xFFFFu;
        SetThreadErrorMode(0, NULL);
        write_mxcsr(0x1F80u);
    }
}

static volatile LONG g_nsc42_saw710 = 0;
static LONG CALLBACK nsc42_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xC0000710u) InterlockedIncrement(&g_nsc42_saw710);
    return EXCEPTION_CONTINUE_SEARCH;
}
typedef struct { int phase; DWORD tid1, tid2; BOOL ok_imp, ok_ot; DWORD e_ot; } Nsc42Ctx;
static void CALLBACK nsc42_cb(PTP_CALLBACK_INSTANCE inst, void *arg, PTP_WORK w)
{
    Nsc42Ctx *c = (Nsc42Ctx *)arg;
    (void)inst; (void)w;
    if (c->phase == 1) {
        c->tid1 = GetCurrentThreadId();
        c->ok_imp = ImpersonateSelf(SecurityImpersonation);
    } else {
        HANDLE ht = NULL;
        c->tid2 = GetCurrentThreadId();
        SetLastError(0);
        c->ok_ot = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ht);
        c->e_ot = GetLastError();
        if (ht) CloseHandle(ht);
    }
}

static volatile int g_nsc43_arg_ok = 0, g_nsc43_fls_in_cb = -1;
static void WINAPI nsc43_fls_cb(void *val)
{
    LONG tid = InterlockedCompareExchange(&g_nsc43_tid, 0, 0);
    if (tid && (DWORD)tid == GetCurrentThreadId()) {
        LONG idx = InterlockedIncrement(&g_nsc43_len) - 1;
        if (idx >= 0 && idx < 14) g_nsc43_log[idx] = 'F';
        g_nsc43_arg_ok = (val == (void *)(ULONG_PTR)0xBEEF);
        g_nsc43_fls_in_cb = (FlsGetValue(g_nsc43_slot) != NULL);
    }
}
static DWORD WINAPI nsc43_worker(void *arg)
{
    (void)arg;
    InterlockedExchange(&g_nsc43_tid, (LONG)GetCurrentThreadId());
    FlsSetValue(g_nsc43_slot, (void *)(ULONG_PTR)0xBEEF);
    ExitThread(0);
    return 0;
}

static volatile int g_nsc44_mod_gone = -1;
static void WINAPI nsc44_cb1(void *val)
{ (void)val; g_nsc44_mod_gone = (GetModuleHandleW(L"avicap32.dll") == NULL); }
typedef struct { DWORD slot; HMODULE hm; } Nsc44A;
static DWORD WINAPI nsc44_w1(void *arg)
{
    Nsc44A *a = (Nsc44A *)arg;
    FlsSetValue(a->slot, (void *)(ULONG_PTR)1);
    FreeLibraryAndExitThread(a->hm, 77);
    return 0;
}
static volatile DWORD g_nsc44_cb2_tid = 0;
static void WINAPI nsc44_cb2(void *val)
{ (void)val; g_nsc44_cb2_tid = GetCurrentThreadId(); }
typedef struct { DWORD slot; HANDLE rdy, done; } Nsc44B;
static DWORD WINAPI nsc44_w2(void *arg)
{
    Nsc44B *b = (Nsc44B *)arg;
    FlsSetValue(b->slot, (void *)(ULONG_PTR)0x55);
    SetEvent(b->rdy);
    WaitForSingleObject(b->done, 5000);
    return 0;
}

static void grp_nsc_thr(int arg)
{
    (void)arg;

    if (CASE("S120-NSC-39.createthread_clean_init_state")) {
        Nsc39Res r;
        DWORD mx0 = read_mxcsr();
        uint16_t cw0 = read_x87cw();
        HANDLE th;
        memset(&r, 0, sizeof r);
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        write_mxcsr((mx0 & ~0x6000u) | 0x6000u);
        write_x87cw((uint16_t)((cw0 & ~0x0C00u) | 0x0C00u));
        SetLastError(0x1337);
        th = CreateThread(NULL, 0, nsc39_worker, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        write_mxcsr(mx0);
        write_x87cw(cw0);
        CoUninitialize();
        g_ret = 1; g_err = 0;
        ROW("le=%lu com=%08lX/%d mxcsr=0x%04lX x87cw=0x%04X",
            (unsigned long)r.le, (unsigned long)r.hr, r.at, (unsigned long)r.mx, (unsigned)r.cw);
    }

    if (CASE("S120-NSC-40.setthreaderrormode_inheritance")) {
        DWORD oldm = 0, want = SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX;
        Nsc40Ctx c_ct = { 99, NULL }, c_tp = { 99, NULL }, c_q = { 99, NULL };
        HANDLE th;
        PTP_WORK w;
        SetThreadErrorMode(want, &oldm);
        th = CreateThread(NULL, 0, nsc40_ct, &c_ct, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        w = CreateThreadpoolWork(nsc40_tp, &c_tp, NULL);
        if (w) { SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w); }
        c_q.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        QueueUserWorkItem(nsc40_quwi, &c_q, WT_EXECUTEDEFAULT);
        WaitForSingleObject(c_q.ev, 5000); CloseHandle(c_q.ev);
        SetThreadErrorMode(oldm, NULL);
        g_ret = 1; g_err = 0;
        ROW("parent=0x%lX ct=0x%lX tp=0x%lX quwi=0x%lX",
            (unsigned long)want, (unsigned long)c_ct.m, (unsigned long)c_tp.m, (unsigned long)c_q.m);
    }

    if (CASE("S120-NSC-41.threadpool_reuse_state_persistence")) {
        PTP_POOL pool = CreateThreadpool(NULL);
        TP_CALLBACK_ENVIRON env;
        Nsc41Ctx c;
        PTP_WORK w;
        memset(&c, 0, sizeof c);
        SetThreadpoolThreadMaximum(pool, 1);
        SetThreadpoolThreadMinimum(pool, 1);
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        w = CreateThreadpoolWork(nsc41_cb, &c, &env);
        c.phase = 1; SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        c.phase = 2; SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w); DestroyThreadpoolEnvironment(&env); CloseThreadpool(pool);
        g_ret = (c.tid1 == c.tid2); g_err = 0;
        ROW("init=%lu/0x%lX/0x%04lX next=0x%lX/0x%lX/0x%04lX",
            (unsigned long)c.le1, (unsigned long)c.em1, (unsigned long)c.mx1,
            (unsigned long)c.le2, (unsigned long)c.em2, (unsigned long)c.mx2);
    }

    if (CASE("S120-NSC-42.threadpool_impersonation_auto_revert")) {
        PTP_POOL pool = CreateThreadpool(NULL);
        TP_CALLBACK_ENVIRON env;
        Nsc42Ctx c;
        PTP_WORK w;
        void *vh;
        memset(&c, 0, sizeof c);
        g_nsc42_saw710 = 0;
        vh = AddVectoredExceptionHandler(1, nsc42_veh);
        SetThreadpoolThreadMaximum(pool, 1);
        SetThreadpoolThreadMinimum(pool, 1);
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        w = CreateThreadpoolWork(nsc42_cb, &c, &env);
        c.phase = 1; SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        c.phase = 2; SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w); DestroyThreadpoolEnvironment(&env); CloseThreadpool(pool);
        if (vh) RemoveVectoredExceptionHandler(vh);
        g_ret = c.ok_imp != 0; g_err = 0;
        ROW("same_tid=%d veh_710=%ld next_ot=%d/%lu",
            c.tid1 == c.tid2, (long)g_nsc42_saw710, c.ok_ot != 0, (unsigned long)c.e_ot);
    }

    if (CASE("S120-NSC-43.exitthread_fls_vs_pe_tls_detach_order")) {
        HANDLE th;
        memset(g_nsc43_log, 0, sizeof g_nsc43_log);
        g_nsc43_len = 0; g_nsc43_arg_ok = 0; g_nsc43_fls_in_cb = -1; g_nsc43_tls_saw_fls = -1;
        g_nsc43_slot = FlsAlloc(nsc43_fls_cb);
        th = CreateThread(NULL, 0, nsc43_worker, NULL, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        InterlockedExchange(&g_nsc43_tid, 0);
        FlsFree(g_nsc43_slot);
        g_nsc43_slot = FLS_OUT_OF_INDEXES;
        g_ret = 1; g_err = 0;
        ROW("order=%s fls_arg=%d fls_in_cb=%d tls_sees_fls=%d",
            g_nsc43_log, g_nsc43_arg_ok, g_nsc43_fls_in_cb, g_nsc43_tls_saw_fls);
    }

    if (CASE("S120-NSC-44.freelibraryandexitthread_and_flsfree_caller")) {
        Nsc44A a; Nsc44B b;
        HANDLE t1, t2;
        DWORD ec = 0;
        g_nsc44_mod_gone = -1;
        a.hm = LoadLibraryW(L"avicap32.dll");
        a.slot = FlsAlloc(nsc44_cb1);
        t1 = CreateThread(NULL, 0, nsc44_w1, &a, 0, NULL);
        if (t1) { WaitForSingleObject(t1, 5000); GetExitCodeThread(t1, &ec); CloseHandle(t1); }
        FlsFree(a.slot);
        g_nsc44_cb2_tid = 0;
        b.slot = FlsAlloc(nsc44_cb2);
        b.rdy = CreateEventW(NULL, FALSE, FALSE, NULL);
        b.done = CreateEventW(NULL, FALSE, FALSE, NULL);
        t2 = CreateThread(NULL, 0, nsc44_w2, &b, 0, NULL);
        WaitForSingleObject(b.rdy, 5000);
        FlsFree(b.slot);
        SetEvent(b.done);
        if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }
        CloseHandle(b.rdy); CloseHandle(b.done);
        g_ret = 1; g_err = 0;
        ROW("fl_mod_gone=%d fl_ec=%lu flsfree_on_caller=%d",
            g_nsc44_mod_gone, (unsigned long)ec, g_nsc44_cb2_tid == GetCurrentThreadId());
    }
}

/* ==========================================================================
 * GROUP 12: nsc_sec (S120-NSC-45..47, S120-NSC-49, S120-NSC-50)
 * ========================================================================== */
static const char *short_prov(const char *s)
{
    if (!s || !*s) return "-";
    if (strstr(s, "Base")) return "Base";
    if (strstr(s, "Enhanced")) return "Enhanced";
    if (strstr(s, "Strong")) return "Strong";
    return "Other";
}

static const char *short_prov_w(const WCHAR *s)
{
    if (!s || !*s) return "-";
    if (wcsstr(s, L"Base")) return "Base";
    if (wcsstr(s, L"Enhanced")) return "Enhanced";
    if (wcsstr(s, L"Strong")) return "Strong";
    return "Other";
}

static void grp_nsc_sec(int arg)
{
    DWORD pid = GetCurrentProcessId();
    (void)arg;

    if (CASE("S120-NSC-45.cryptsetproviderex_user_vs_machine")) {
        WCHAR u0[256] = L"", m0[256] = L"", gu[256] = L"", gm[256] = L"";
        DWORD u0sz = sizeof u0, m0sz = sizeof m0, sz;
        BOOL had_u = CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT, u0, &u0sz);
        BOOL had_m = CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, m0, &m0sz);
        BOOL su, du, sm;
        DWORD esu, edu, esm, n;
        char acq_u[128] = "", acq_m[128] = "", b1[16], b2[16];
        HCRYPTPROV h = 0;
        SetLastError(SEED);
        su = CryptSetProviderExW(MS_DEF_PROV_W, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT);
        esu = GetLastError();
        if (CryptAcquireContextW(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            n = sizeof acq_u; CryptGetProvParam(h, PP_NAME, (BYTE *)acq_u, &n, 0); CryptReleaseContext(h, 0);
        }
        sz = sizeof gu; CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT, gu, &sz);
        SetLastError(0);
        du = CryptSetProviderExW(NULL, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT);
        edu = GetLastError();
        if (had_u) CryptSetProviderExW(u0, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT);

        SetLastError(SEED);
        sm = CryptSetProviderExW(MS_DEF_PROV_W, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT);
        esm = GetLastError();
        if (sm) {
            if (CryptAcquireContextW(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                n = sizeof acq_m; CryptGetProvParam(h, PP_NAME, (BYTE *)acq_m, &n, 0); CryptReleaseContext(h, 0);
            }
            sz = sizeof gm; CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, gm, &sz);
            if (had_m) CryptSetProviderExW(m0, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT);
        }
        g_ret = 1; g_err = 0;
        ROW("set_u=%d/%s acq_u=%s gdp_u=%s del_u=%d/%lu set_m=%d/%s acq_m=%s gdp_m=%s",
            su != 0, fmt_err(esu, b1), short_prov(acq_u), short_prov_w(gu), du != 0, (unsigned long)edu,
            sm != 0, fmt_err(esm, b2), short_prov(acq_m), short_prov_w(gm));
    }

    if (CASE("S120-NSC-46.cryptacquirecontext_lasterr_and_container")) {
        HCRYPTPROV h1 = 0, h2 = 0, h3 = 0, h4 = 0;
        BOOL ok1, rc, ru, ok_r, ok2, ok3, ok4;
        DWORD e1, ec, e_r, e2, e3, e4, n;
        char cbuf[128] = "", ubuf[128] = "", c3[128] = "", cn_a[64];
        WCHAR cname[64];
        int ulen = -1, cmatch = 0;
        char b1[16], br[16], b3[16], b4[16];
        SetLastError(SEED);
        ok1 = CryptAcquireContextW(&h1, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        e1 = GetLastError();
        n = sizeof cbuf; SetLastError(0); rc = CryptGetProvParam(h1, PP_CONTAINER, (BYTE *)cbuf, &n, 0); ec = GetLastError();
        n = sizeof ubuf; ru = CryptGetProvParam(h1, PP_UNIQUE_CONTAINER, (BYTE *)ubuf, &n, 0);
        if (ru) ulen = (int)strlen(ubuf);
        SetLastError(SEED); ok_r = CryptReleaseContext(h1, 0); e_r = GetLastError();
        SetLastError(0); ok2 = CryptAcquireContextW(&h2, L"S120_NO_SUCH_CONT_XYZ", NULL, PROV_RSA_AES, 0); e2 = GetLastError();
        _snwprintf(cname, 64, L"S120_TMP_%lu", (unsigned long)pid);
        snprintf(cn_a, sizeof cn_a, "S120_TMP_%lu", (unsigned long)pid);
        CryptAcquireContextW(&h4, cname, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        SetLastError(SEED); ok3 = CryptAcquireContextW(&h3, cname, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET); e3 = GetLastError();
        if (ok3) {
            n = sizeof c3;
            if (CryptGetProvParam(h3, PP_CONTAINER, (BYTE *)c3, &n, 0)) cmatch = (_stricmp(c3, cn_a) == 0);
            CryptReleaseContext(h3, 0);
        }
        SetLastError(SEED); ok4 = CryptAcquireContextW(&h4, cname, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET); e4 = GetLastError();
        g_ret = ok1 != 0; g_err = e1;
        ROW("e1=%s vc_cont=%d/0x%08lX vc_uniq=%d/%d rel=%d/%s miss=%d/0x%08lX new=%d/%s/%d del=%d/%s",
            fmt_err(e1, b1), rc != 0, (unsigned long)ec, ru != 0, ulen,
            ok_r != 0, fmt_err(e_r, br), ok2 != 0, (unsigned long)e2,
            ok3 != 0, fmt_err(e3, b3), cmatch, ok4 != 0, fmt_err(e4, b4));
    }

    if (CASE("S120-NSC-47.bcrypt_lasterr_and_rng_pseudohandle")) {
        HMODULE m = LoadLibraryW(L"bcrypt.dll");
        typedef LONG (WINAPI *p_open)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef LONG (WINAPI *p_rng)(void *, BYTE *, ULONG, ULONG);
        typedef LONG (WINAPI *p_cl)(void *, ULONG);
        p_open fn_o = m ? (p_open)GET(m, "BCryptOpenAlgorithmProvider") : NULL;
        p_rng fn_r = m ? (p_rng)GET(m, "BCryptGenRandom") : NULL;
        p_cl fn_c = m ? (p_cl)GET(m, "BCryptCloseAlgorithmProvider") : NULL;
        void *ha = NULL, *hb = NULL;
        BYTE b[16];
        LONG st1 = -1, st2 = -1, st3 = -1, st4 = -1, st5 = -1;
        DWORD e1 = SEED, e2 = SEED, e3 = SEED, e4 = SEED, e5 = SEED;
        char s1[16], s2[16], s3[16], s4[16], s5[16];
        if (fn_o) { SetLastError(SEED); st1 = fn_o(&ha, L"SHA256", NULL, 0); e1 = GetLastError(); }
        if (fn_r) {
            SetLastError(SEED); st2 = fn_r(NULL, b, 16, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */); e2 = GetLastError();
            SetLastError(SEED); st3 = fn_r((void *)(ULONG_PTR)0x81, b, 16, 0); e3 = GetLastError();
        }
        if (fn_c && ha) { SetLastError(SEED); st4 = fn_c(ha, 0); e4 = GetLastError(); }
        if (fn_o) { SetLastError(SEED); st5 = fn_o(&hb, L"NO_SUCH_ALG_S120", NULL, 0); e5 = GetLastError(); }
        g_ret = (LONGLONG)(DWORD)st1; g_err = e1;
        ROW("e1=%s rng_sys=0x%08lX/%s rng_ph=0x%08lX/%s cl=0x%08lX/%s bad=0x%08lX/%s",
            fmt_err(e1, s1), (unsigned long)(DWORD)st2, fmt_err(e2, s2),
            (unsigned long)(DWORD)st3, fmt_err(e3, s3), (unsigned long)(DWORD)st4, fmt_err(e4, s4),
            (unsigned long)(DWORD)st5, fmt_err(e5, s5));
    }

    if (CASE("S120-NSC-49.advapi_token_open_impersonate_lasterr")) {
        HANDLE pt = NULL, tt = (HANDLE)(ULONG_PTR)0xCAFE;
        BOOL ok1, ok2, ok3, ok4, ok5, ok6, ok7;
        DWORD e1, e2, e3, e4, e5, e7;
        int kept_out;
        char b1[16], b3[16], b4[16], b5[16];
        SetLastError(SEED); ok1 = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &pt); e1 = GetLastError();
        if (pt) CloseHandle(pt);
        SetLastError(SEED); ok2 = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt); e2 = GetLastError();
        kept_out = (tt == (HANDLE)(ULONG_PTR)0xCAFE);
        SetLastError(SEED); ok3 = ImpersonateSelf(SecurityImpersonation); e3 = GetLastError();
        tt = NULL;
        SetLastError(SEED); ok4 = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt); e4 = GetLastError();
        if (ok4 && tt) CloseHandle(tt);
        SetLastError(SEED); ok5 = RevertToSelf(); e5 = GetLastError();
        ok6 = ImpersonateSelf(SecurityAnonymous);
        tt = NULL; SetLastError(0); ok7 = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt); e7 = GetLastError();
        if (ok7 && tt) CloseHandle(tt);
        RevertToSelf();
        g_ret = ok4 != 0; g_err = e4;
        ROW("e4=%s opt=%d/%s ott_no=%d/%lu/%d imp=%d/%s rev=%d/%s anon=%d/%d/%lu",
            fmt_err(e4, b4), ok1 != 0, fmt_err(e1, b1), ok2 != 0, (unsigned long)e2, kept_out,
            ok3 != 0, fmt_err(e3, b3), ok5 != 0, fmt_err(e5, b5), ok6 != 0, ok7 != 0, (unsigned long)e7);
    }

    if (CASE("S120-NSC-50.advapi_adjusttokenprivileges_and_privilegecheck")) {
        HANDLE pt = NULL, dt = NULL;
        LUID luid = { 0, 0 };
        TOKEN_PRIVILEGES tp_g, tp_b;
        PRIVILEGE_SET ps;
        BOOL ok1 = 0, ok2 = 0, ok3 = 0, res = 0;
        DWORD e1 = SEED, e2 = 0, e3 = SEED;
        int used = 0;
        char b1[16], b3[16];
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &pt) &&
            DuplicateTokenEx(pt, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &dt)) {
            LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &luid);
            tp_g.PrivilegeCount = 1; tp_g.Privileges[0].Luid = luid; tp_g.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            SetLastError(SEED); ok1 = AdjustTokenPrivileges(dt, FALSE, &tp_g, 0, NULL, NULL); e1 = GetLastError();
            tp_b.PrivilegeCount = 1; tp_b.Privileges[0].Luid.LowPart = 0x7FFF; tp_b.Privileges[0].Luid.HighPart = 0; tp_b.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            SetLastError(SEED); ok2 = AdjustTokenPrivileges(dt, FALSE, &tp_b, 0, NULL, NULL); e2 = GetLastError();
            ps.PrivilegeCount = 1; ps.Control = PRIVILEGE_SET_ALL_NECESSARY;
            ps.Privilege[0].Luid = luid; ps.Privilege[0].Attributes = 0;
            SetLastError(SEED); ok3 = PrivilegeCheck(dt, &ps, &res); e3 = GetLastError();
            used = (ps.Privilege[0].Attributes & SE_PRIVILEGE_USED_FOR_ACCESS) != 0;
            CloseHandle(dt);
        }
        if (pt) CloseHandle(pt);
        g_ret = (ok1 && ok2 && ok3); g_err = e2;
        ROW("good=%d/%s bad=%d/%lu pchk=%d/%d/%d/%s",
            ok1 != 0, fmt_err(e1, b1), ok2 != 0, (unsigned long)e2,
            ok3 != 0, res != 0, used, fmt_err(e3, b3));
    }
}

static const Group groups[] = {
    { "gsa_u32",  grp_gsa_u32,  0, 0, 15000 },
    { "gsa_gdi",  grp_gsa_gdi,  0, 0, 15000 },
    { "gsa_shl",  grp_gsa_shl,  0, 0, 20000 },
    { "gsa_ole",  grp_gsa_ole,  0, 0, 20000 },
    { "gsa_gfx",  grp_gsa_gfx,  0, 0, 20000 },
    { "gsa_aud",  grp_gsa_aud,  0, 0, 15000 },
    { "nsc_wsa",  grp_nsc_wsa,  0, 0, 15000 },
    { "nsc_fp",   grp_nsc_fp,   0, 0, 30000 },
    { "nsc_core", grp_nsc_core, 0, 0, 15000 },
    { "nsc_hdl",  grp_nsc_hdl,  0, 0, 15000 },
    { "nsc_thr",  grp_nsc_thr,  0, 0, 15000 },
    { "nsc_sec",  grp_nsc_sec,  0, 0, 15000 },
};

int main(int argc, char **argv)
{
    (void)ROWST;
    (void)SKIPROW;
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "s120");
}
