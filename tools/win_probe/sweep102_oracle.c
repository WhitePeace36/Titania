/*
 * sweep102_oracle.c - Wave #21 Sweep Pack 102:
 *                     WinRT Namespaces, Remaining COM/OLE/Proxy/TSF DLLs, & P1+P2 Remaining Tail
 *                     (5 domains x 200 steps = 1,000 stateful transitions)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   6.  fuzz.s102_winrt_foundation_sys (200 steps): combase WinRT/WR_HSTRING, wintypes,
 *                                      windows.globalization, windows.system.profile.systemid,
 *                                      windows.security.credentials.ui.userconsentverifier,
 *                                      Windows.Foundation.*, Windows.System.*, Windows.Globalization.*,
 *                                      Windows.Security.*, Windows.ApplicationModel.*, Windows.Data.Json.*.
 *   7.  fuzz.s102_winrt_storage_net    (200 steps): windows.storage, windows.networking.connectivity,
 *                                      windows.web, Buffer/DataWriter/DataReader/InMemoryRAS,
 *                                      HostName/EndpointPair/NetworkInformation, HttpClient/HttpMethod (offline!).
 *   8.  fuzz.s102_winrt_ui_media_input (200 steps): windows.ui, windows.gaming.input,
 *                                      windows.media.devices, windows.media.mediacontrol,
 *                                      ColorHelper/UISettings/Gamepad/ForceFeedback/Devices/Media/Graphics.
 *   9.  fuzz.s102_com_proxy_misc       (200 steps): msctf (ITfContextOwnerCompositionServices +
 *                                      ITextStoreACP::AdviseSink!), shdocvw, ieframe, mlang, actxprxy,
 *                                      olepro32, dxdiagn, uianimation, directmanipulation, wiaservc,
 *                                      portabledeviceapi, sensorsapi, locationapi.
 *   10. fuzz.s102_p1p2_remaining_tail  (200 steps): dinput, dxva2, synchronization, wsock32,
 *                                      xinput1_1/1_2/9_1_0/uap, vulkan-1, wuapi, cryptbase, cryptsp,
 *                                      devobj, profapi, riched32, twinapi.appcore, coremessaging.
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <oaidl.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
/* Keep frame pointers on x86 so any undocumented stdcall delta cannot corrupt caller ESP on return. */
#pragma optimize("y", off)
#endif

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))
#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

typedef void *WR_HSTR;

/* ---- Common GUIDs ---- */
static const GUID G_IUnknown    = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IClassFac   = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IDispatch   = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IInspect    = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID G_IActFac     = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IPersFile   = { 0x0000010B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_BOGUS       = { 0xCAFEBABE, 0x4321, 0x8765, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };

/* ---- Shared dynamic imports ---- */
static HMODULE g_user32;
static HMODULE g_ole32;
static HMODULE g_oleaut32;
static HMODULE g_combase;

static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static HWND    (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL    (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL    (WINAPI *p_GetClassInfoW)(HINSTANCE, LPCWSTR, LPWNDCLASSW);

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static BSTR    (WINAPI *p_SysAllocString)(const OLECHAR *);
static void    (WINAPI *p_SysFreeString)(BSTR);
static UINT    (WINAPI *p_SysStringLen)(BSTR);
static HRESULT (WINAPI *p_VariantClear)(VARIANTARG *);

static HRESULT (WINAPI *p_RoInitialize)(int);
static void    (WINAPI *p_RoUninitialize)(void);
static HRESULT (WINAPI *p_RoGetActivationFactory)(WR_HSTR, REFIID, void **);
static HRESULT (WINAPI *p_RoActivateInstance)(WR_HSTR, void **);
static HRESULT (WINAPI *p_WindowsCreateString)(LPCWSTR, UINT32, WR_HSTR *);
static HRESULT (WINAPI *p_WindowsDeleteString)(WR_HSTR);
static LPCWSTR (WINAPI *p_WindowsGetStringRawBuffer)(WR_HSTR, UINT32 *);
static UINT32  (WINAPI *p_WindowsGetStringLen)(WR_HSTR);
static HRESULT (WINAPI *p_WindowsDuplicateString)(WR_HSTR, WR_HSTR *);
static HRESULT (WINAPI *p_WindowsCompareStringOrdinal)(WR_HSTR, WR_HSTR, INT32 *);
static HRESULT (WINAPI *p_WindowsConcatString)(WR_HSTR, WR_HSTR, WR_HSTR *);
static HRESULT (WINAPI *p_WindowsSubstring)(WR_HSTR, UINT32, WR_HSTR *);
static HRESULT (WINAPI *p_WindowsTrimStringStart)(WR_HSTR, WR_HSTR, WR_HSTR *);
static HRESULT (WINAPI *p_WindowsTrimStringEnd)(WR_HSTR, WR_HSTR, WR_HSTR *);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw102_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw102_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void common_init(void)
{
    g_user32   = LoadLibraryA("user32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_oleaut32 = LoadLibraryA("oleaut32.dll");
    g_combase  = LoadLibraryA("combase.dll");

    LOAD(g_user32,   SetWindowsHookExW);
    LOAD(g_user32,   UnhookWindowsHookEx);
    LOAD(g_user32,   CallNextHookEx);
    LOAD(g_user32,   CreateWindowExW);
    LOAD(g_user32,   DestroyWindow);
    LOAD(g_user32,   SendMessageW);
    LOAD(g_user32,   GetClassInfoW);

    LOAD(g_ole32,    CoInitializeEx);
    LOAD(g_ole32,    CoUninitialize);
    LOAD(g_ole32,    CoCreateInstance);
    LOAD(g_ole32,    CoTaskMemFree);
    LOAD(g_oleaut32, SysAllocString);
    LOAD(g_oleaut32, SysFreeString);
    LOAD(g_oleaut32, SysStringLen);
    LOAD(g_oleaut32, VariantClear);

    LOAD(g_combase,  RoInitialize);
    LOAD(g_combase,  RoUninitialize);
    LOAD(g_combase,  RoGetActivationFactory);
    LOAD(g_combase,  RoActivateInstance);
    LOAD(g_combase,  WindowsCreateString);
    LOAD(g_combase,  WindowsDeleteString);
    LOAD(g_combase,  WindowsGetStringRawBuffer);
    LOAD(g_combase,  WindowsGetStringLen);
    LOAD(g_combase,  WindowsDuplicateString);
    LOAD(g_combase,  WindowsCompareStringOrdinal);
    LOAD(g_combase,  WindowsConcatString);
    LOAD(g_combase,  WindowsSubstring);
    LOAD(g_combase,  WindowsTrimStringStart);
    LOAD(g_combase,  WindowsTrimStringEnd);
}

static void common_cleanup(void)
{
    cbt_disarm();
}

/* ---- Reusable COM & WinRT helpers ---- */
typedef HRESULT (WINAPI *PFN_DllGetClassObject)(REFCLSID, REFIID, LPVOID *);
typedef HRESULT (WINAPI *PFN_DllGetActFactory)(WR_HSTR, void **);
typedef HRESULT (WINAPI *PFN_DllCanUnloadNow)(void);

static void com_release(void *p) { if (p) IUnknown_Release((IUnknown *)p); }

static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    *out = NULL;
    if (!p) return E_POINTER;
    return IUnknown_QueryInterface((IUnknown *)p, iid, out);
}

static unsigned com_qi_mask(void *p, const GUID *const *iids, int count)
{
    unsigned mask = 0;
    int i;
    if (!p) return 0;
    for (i = 0; i < count && i < 16; i++) {
        void *q = NULL;
        if (SUCCEEDED(com_qi(p, iids[i], &q)) && q) {
            mask |= (1u << i);
            com_release(q);
        }
    }
    return mask;
}

static WR_HSTR hstr_new(const WCHAR *s)
{
    WR_HSTR h = NULL;
    if (s && p_WindowsCreateString)
        p_WindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

static void hstr_free(WR_HSTR h) { if (h && p_WindowsDeleteString) p_WindowsDeleteString(h); }
static UINT32 hstr_len(WR_HSTR h) { return (h && p_WindowsGetStringLen) ? p_WindowsGetStringLen(h) : 0; }
static BSTR bstr_new(const WCHAR *s) { return p_SysAllocString ? p_SysAllocString(s) : NULL; }
static void bstr_free(BSTR b) { if (b && p_SysFreeString) p_SysFreeString(b); }

static HRESULT dll_can_unload(HMODULE m)
{
    PFN_DllCanUnloadNow fn = NULL;
    FARPROC fp;
    if (!m) return (HRESULT)0x8007007E;
    fp = GetProcAddress(m, "DllCanUnloadNow");
    if (!fp) return (HRESULT)0x8007007F;
    memcpy(&fn, &fp, sizeof(fp));
    return fn();
}

static HRESULT dll_gco(HMODULE m, const GUID *clsid, const GUID *iid, void **out)
{
    PFN_DllGetClassObject fn = NULL;
    FARPROC fp;
    *out = NULL;
    if (!m) return (HRESULT)0x8007007E;
    fp = GetProcAddress(m, "DllGetClassObject");
    if (!fp) return (HRESULT)0x8007007F;
    memcpy(&fn, &fp, sizeof(fp));
    return fn(clsid, iid, out);
}

static HRESULT dll_gaf(HMODULE m, const WCHAR *cls, void **out)
{
    PFN_DllGetActFactory fn = NULL;
    FARPROC fp;
    WR_HSTR h;
    HRESULT hr;
    *out = NULL;
    if (!m) return (HRESULT)0x8007007E;
    fp = GetProcAddress(m, "DllGetActivationFactory");
    if (!fp) return (HRESULT)0x8007007F;
    memcpy(&fn, &fp, sizeof(fp));
    h = hstr_new(cls);
    hr = fn(h, out);
    hstr_free(h);
    return hr;
}

/* Probe IInspectable metadata: GetTrustLevel + GetRuntimeClassName (non-empty) + GetIids (count>0) */
static unsigned inspect_probe(void *obj, int *tl_out)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetIids)(void *, ULONG *, GUID **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRCN)(void *, WR_HSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetTL)(void *, int *);
    unsigned flags = 0;
    ULONG niids = 0;
    GUID *iids = NULL;
    WR_HSTR rcn = NULL;
    int tl = -1;
    if (!obj) { if (tl_out) *tl_out = -1; return 0; }
    if (SUCCEEDED(((PFN_GetIids)VSLOT(obj, 3))(obj, &niids, &iids))) {
        flags |= 1;
        if (niids > 0) flags |= 2;
        if (iids && p_CoTaskMemFree) p_CoTaskMemFree(iids);
    }
    if (SUCCEEDED(((PFN_GetRCN)VSLOT(obj, 4))(obj, &rcn))) {
        flags |= 4;
        if (hstr_len(rcn) > 0) flags |= 8;
        hstr_free(rcn);
    }
    if (SUCCEEDED(((PFN_GetTL)VSLOT(obj, 5))(obj, &tl))) flags |= 16;
    if (tl_out) *tl_out = tl;
    return flags;
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* ============================================================================
 * DOMAIN 6: fuzz.s102_winrt_foundation_sys (200 steps)
 * ============================================================================ */

static const GUID IID_IUriFac       = { 0x44A9796F, 0x723E, 0x4FDF, { 0xA2,0x18,0x03,0x3E,0x75,0xB0,0xC0,0x84 } };
static const GUID IID_IPropValStat  = { 0x629BDBC8, 0xD932, 0x4FF4, { 0x96,0xB9,0x8D,0x96,0xC5,0xC1,0xE8,0x58 } };
static const GUID IID_IPropVal      = { 0x4BD682DD, 0x7554, 0x40E9, { 0x9A,0x9B,0x82,0x65,0x4E,0xDE,0x7E,0x62 } };
static const GUID IID_IApiInfoStat  = { 0x997439FE, 0xF681, 0x4A11, { 0xB4,0x16,0xC1,0x3A,0x47,0xE8,0xBA,0x36 } };
static const GUID IID_IJsonValStat  = { 0x5F6B544A, 0x2F53, 0x48E1, { 0x91,0xA3,0xF7,0x8B,0x50,0xA6,0x34,0x5C } };
static const GUID IID_ICryptoBufSt  = { 0x320B7E22, 0x3CB0, 0x4CDF, { 0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB } };

static struct {
    HMODULE m_wintypes, m_glob, m_sysid, m_ucv;
    void *uri_fac;
    void *pv_stat;
    void *api_stat;
    void *json_stat;
} D6;

static void d6_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* combase WR_HSTRING lifecycle: Create/Duplicate/Compare/Concat/Substring/Trim */
        WR_HSTR h1 = hstr_new(L"  alpha");
        WR_HSTR h2 = hstr_new(L"beta  ");
        WR_HSTR hdup = NULL, hcat = NULL, hsub = NULL, htr = NULL, hsp = hstr_new(L" ");
        INT32 cmp = 99;
        HRESULT h_d = p_WindowsDuplicateString ? p_WindowsDuplicateString(h1, &hdup) : E_FAIL;
        HRESULT h_c = p_WindowsCompareStringOrdinal ? p_WindowsCompareStringOrdinal(h1, hdup, &cmp) : E_FAIL;
        HRESULT h_k = p_WindowsConcatString ? p_WindowsConcatString(h1, h2, &hcat) : E_FAIL;
        HRESULT h_s = (p_WindowsSubstring && hcat) ? p_WindowsSubstring(hcat, 2, &hsub) : E_FAIL;
        HRESULT h_t = (p_WindowsTrimStringStart && hcat) ? p_WindowsTrimStringStart(hcat, hsp, &htr) : E_FAIL;
        UINT32 l_cat = hstr_len(hcat), l_sub = hstr_len(hsub), l_tr = hstr_len(htr);
        hstr_free(htr); hstr_free(hsub); hstr_free(hcat); hstr_free(hdup); hstr_free(hsp); hstr_free(h2); hstr_free(h1);
        snprintf(v, vn, "hstr:d=%08lX:c=%08lX:%ld:k=%08lX:%u:s=%08lX:%u:t=%08lX:%u",
                 H(h_d), H(h_c), (long)cmp, H(h_k), (unsigned)l_cat, H(h_s), (unsigned)l_sub, H(h_t), (unsigned)l_tr);
        break;
    }
    case 1: { /* Windows.Foundation.Uri CreateUri + Scheme/Host/Port/Path/Query/Fragment/CombineUri */
        if (!D6.uri_fac) { snprintf(v, vn, "uri_nofac"); break; }
        {
            static const WCHAR *const urls[4] = {
                L"https://example.invalid:8443/a/b?k=1#frag",
                L"http://localhost/index.html",
                L"file:///C:/temp/test.txt",
                L"not a valid uri"
            };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateUri)(void *, WR_HSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetHstr)(void *, WR_HSTR *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetI32)(void *, INT32 *);
            WR_HSTR hu = hstr_new(urls[a % 4]);
            void *uri = NULL;
            HRESULT hr = ((PFN_CreateUri)VSLOT(D6.uri_fac, 6))(D6.uri_fac, hu, &uri);
            INT32 port = -9;
            UINT32 slen = 0, hlen = 0, plen = 0;
            if (SUCCEEDED(hr) && uri) {
                WR_HSTR hs = NULL, hh = NULL, hp = NULL;
                /* IUriRuntimeClass slots: 11=Host, 13=Path, 17=SchemeName, 19=Port */
                ((PFN_GetHstr)VSLOT(uri, 17))(uri, &hs);
                ((PFN_GetHstr)VSLOT(uri, 11))(uri, &hh);
                ((PFN_GetHstr)VSLOT(uri, 13))(uri, &hp);
                ((PFN_GetI32)VSLOT(uri, 19))(uri, &port);
                slen = hstr_len(hs); hlen = hstr_len(hh); plen = hstr_len(hp);
                hstr_free(hp); hstr_free(hh); hstr_free(hs);
                com_release(uri);
            }
            hstr_free(hu);
            snprintf(v, vn, "winrt_uri:%u:hr=%08lX:p=%ld:l=%u/%u/%u",
                     a % 4, H(hr), (long)port, (unsigned)slen, (unsigned)hlen, (unsigned)plen);
        }
        break;
    }
    case 2: { /* Windows.Foundation.PropertyValue CreateUInt32/Double/Boolean/String/Empty round-trip */
        if (!D6.pv_stat) { snprintf(v, vn, "pv_nofac"); break; }
        {
            /* IPropertyValueStatics slots: 6=CreateEmpty, 11=CreateUInt32, 15=CreateDouble, 17=CreateBoolean, 18=CreateString */
            /* IPropertyValue slots: 6=get_Type, 7=get_IsNumericScalar, 12=GetUInt32, 18=GetBoolean, 19=GetString */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrU32)(void *, UINT32, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrBool)(void *, BYTE, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrStr)(void *, WR_HSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrEmpty)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetI32)(void *, INT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU32)(void *, UINT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetB)(void *, BYTE *);
            void *insp = NULL, *pv = NULL;
            HRESULT hr = E_FAIL, h_t = E_FAIL;
            INT32 pt = -1;
            UINT32 rv = 0;
            uint32_t kind = a % 4;
            if (kind == 0) hr = ((PFN_CrU32)VSLOT(D6.pv_stat, 11))(D6.pv_stat, 1000u + (b % 500u), &insp);
            else if (kind == 1) hr = ((PFN_CrBool)VSLOT(D6.pv_stat, 17))(D6.pv_stat, (BYTE)(b & 1), &insp);
            else if (kind == 2) { WR_HSTR hs = hstr_new(L"hello_w21"); hr = ((PFN_CrStr)VSLOT(D6.pv_stat, 18))(D6.pv_stat, hs, &insp); hstr_free(hs); }
            else hr = ((PFN_CrEmpty)VSLOT(D6.pv_stat, 6))(D6.pv_stat, &insp);
            if (SUCCEEDED(hr) && insp && SUCCEEDED(com_qi(insp, &IID_IPropVal, &pv)) && pv) {
                h_t = ((PFN_GetI32)VSLOT(pv, 6))(pv, &pt);
                if (kind == 0) ((PFN_GetU32)VSLOT(pv, 12))(pv, &rv);
                else if (kind == 1) { BYTE bb = 0; ((PFN_GetB)VSLOT(pv, 18))(pv, &bb); rv = bb; }
                com_release(pv);
            }
            com_release(insp);
            snprintf(v, vn, "winrt_pv:%u:hr=%08lX:t=%08lX:%ld:v=%lu", kind, H(hr), H(h_t), (long)pt, (unsigned long)rv);
        }
        break;
    }
    case 3: { /* Windows.Foundation.Metadata.ApiInformation IsTypePresent + IsApiContractPresent */
        if (!D6.api_stat) { snprintf(v, vn, "apiinfo_nofac"); break; }
        {
            static const WCHAR *const types[4] = {
                L"Windows.Foundation.Uri", L"Windows.Storage.Streams.Buffer",
                L"Windows.Gaming.Input.Gamepad", L"Windows.NoSuch.FakeTypeW21"
            };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_IsType)(void *, WR_HSTR, BYTE *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_IsContract)(void *, WR_HSTR, UINT16, BYTE *);
            WR_HSTR ht = hstr_new(types[a % 4]);
            WR_HSTR hc = hstr_new(L"Windows.Foundation.UniversalApiContract");
            BYTE r1 = 2, r2 = 2;
            HRESULT h1 = ((PFN_IsType)VSLOT(D6.api_stat, 6))(D6.api_stat, ht, &r1);
            HRESULT h2 = ((PFN_IsContract)VSLOT(D6.api_stat, 14))(D6.api_stat, hc, (UINT16)(1 + (b % 5)), &r2);
            hstr_free(hc); hstr_free(ht);
            snprintf(v, vn, "apiinfo:%u:t=%08lX:%u:c=%08lX:%u", a % 4, H(h1), (unsigned)r1, H(h2), (unsigned)r2);
        }
        break;
    }
    case 4: { /* Windows.Data.Json.JsonValue Parse / TryParse / ValueType / Stringify */
        if (!D6.json_stat) { snprintf(v, vn, "json_nofac"); break; }
        {
            static const WCHAR *const js[4] = { L"42", L"\"abc\"", L"true", L"{invalid" };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_TryParse)(void *, WR_HSTR, void **, BYTE *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetVT)(void *, INT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Str)(void *, WR_HSTR *);
            WR_HSTR hin = hstr_new(js[a % 4]);
            void *jv = NULL;
            BYTE ok = 0;
            HRESULT hr = ((PFN_TryParse)VSLOT(D6.json_stat, 7))(D6.json_stat, hin, &jv, &ok);
            INT32 vt = -1;
            UINT32 sl = 0;
            if (SUCCEEDED(hr) && ok && jv) {
                WR_HSTR sout = NULL;
                ((PFN_GetVT)VSLOT(jv, 6))(jv, &vt);
                ((PFN_Str)VSLOT(jv, 7))(jv, &sout);
                sl = hstr_len(sout);
                hstr_free(sout);
                com_release(jv);
            }
            hstr_free(hin);
            snprintf(v, vn, "winrt_json:%u:hr=%08lX:ok=%u:vt=%ld:sl=%u", a % 4, H(hr), (unsigned)ok, (long)vt, (unsigned)sl);
        }
        break;
    }
    case 5: { /* RoActivateInstance across Foundation/Collections/Globalization/Security classes */
        static const WCHAR *const cls[6] = {
            L"Windows.Foundation.Collections.PropertySet",
            L"Windows.Foundation.Collections.StringMap",
            L"Windows.Globalization.Calendar",
            L"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation",
            L"Windows.Data.Json.JsonObject",
            L"Windows.Data.Json.JsonArray"
        };
        uint32_t idx = a % 6;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *obj = NULL;
        HRESULT hr = p_RoActivateInstance ? p_RoActivateInstance(hc, &obj) : E_FAIL;
        int tl = -1;
        unsigned inf = inspect_probe(obj, &tl);
        com_release(obj);
        hstr_free(hc);
        snprintf(v, vn, "ro_act:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    case 6: { /* RoGetActivationFactory across System/Globalization/Security/AppModel */
        static const WCHAR *const cls[10] = {
            L"Windows.Globalization.CalendarIdentifiers",
            L"Windows.Globalization.ClockIdentifiers",
            L"Windows.System.DispatcherQueue",
            L"Windows.System.Launcher",
            L"Windows.System.Profile.AnalyticsInfo",
            L"Windows.System.Profile.SystemIdentification",
            L"Windows.Security.Cryptography.CryptographicBuffer",
            L"Windows.Security.Credentials.UI.UserConsentVerifier",
            L"Windows.ApplicationModel.Core.CoreApplication",
            L"Windows.ApplicationModel.DataTransfer.DataTransferManager"
        };
        uint32_t idx = a % 10;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *fac = NULL;
        HRESULT hr = p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &fac) : E_FAIL;
        int tl = -1;
        unsigned inf = inspect_probe(fac, &tl);
        com_release(fac);
        hstr_free(hc);
        snprintf(v, vn, "ro_fac6:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    case 7: { /* Windows.Security.Cryptography.CryptographicBuffer Hex/Base64 round-trip */
        WR_HSTR hc = hstr_new(L"Windows.Security.Cryptography.CryptographicBuffer");
        void *cb = NULL;
        HRESULT hr = p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &IID_ICryptoBufSt, &cb) : E_FAIL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL;
        int eq = 0;
        if (SUCCEEDED(hr) && cb) {
            /* ICryptographicBufferStatics: 11=DecodeFromHexString, 12=EncodeToHexString */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Dec)(void *, WR_HSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Enc)(void *, void *, WR_HSTR *);
            WR_HSTR hex_in = hstr_new(L"deadbeef0102");
            WR_HSTR hex_out = NULL;
            void *buf = NULL;
            h1 = ((PFN_Dec)VSLOT(cb, 11))(cb, hex_in, &buf);
            if (SUCCEEDED(h1) && buf) {
                h2 = ((PFN_Enc)VSLOT(cb, 12))(cb, buf, &hex_out);
                if (SUCCEEDED(h2) && hex_out && p_WindowsGetStringRawBuffer) {
                    LPCWSTR raw = p_WindowsGetStringRawBuffer(hex_out, NULL);
                    if (raw && _wcsicmp(raw, L"deadbeef0102") == 0) eq = 1;
                }
                hstr_free(hex_out);
                com_release(buf);
            }
            hstr_free(hex_in);
            com_release(cb);
        }
        hstr_free(hc);
        snprintf(v, vn, "cryptobuf:hr=%08lX:d=%08lX:e=%08lX:eq=%d", H(hr), H(h1), H(h2), eq);
        break;
    }
    case 8: { /* Negative WinRT RoGetActivationFactory / RoActivateInstance error paths */
        WR_HSTR bad = hstr_new((a & 1) ? L"Windows.NoSuch.MissingClassW21" : L"");
        void *out = NULL;
        HRESULT hr = (b & 1)
            ? (p_RoGetActivationFactory ? p_RoGetActivationFactory(bad, &G_IActFac, &out) : E_FAIL)
            : (p_RoActivateInstance ? p_RoActivateInstance(bad, &out) : E_FAIL);
        com_release(out);
        hstr_free(bad);
        snprintf(v, vn, "ro_bad:%u:%u:hr=%08lX", a & 1, b & 1, H(hr));
        break;
    }
    default: { /* Direct DllGetActivationFactory + DllCanUnloadNow on Domain 6 WinRT DLLs */
        HMODULE mods[4] = { D6.m_wintypes, D6.m_glob, D6.m_sysid, D6.m_ucv };
        static const WCHAR *const cls[4] = {
            L"Windows.Foundation.PropertyValue",
            L"Windows.Globalization.Calendar",
            L"Windows.System.Profile.SystemIdentification",
            L"Windows.Security.Credentials.UI.UserConsentVerifier"
        };
        uint32_t idx = a % 4;
        void *fac = NULL;
        HRESULT hg = dll_gaf(mods[idx], cls[idx], &fac);
        com_release(fac);
        {
            HRESULT hu = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d6_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hg), (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        }
        break;
    }
    }
}

static void fuzz_s102_winrt_foundation_sys(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D6, 0, sizeof(D6));
    D6.m_wintypes = LoadLibraryA("wintypes.dll");
    D6.m_glob     = LoadLibraryA("windows.globalization.dll");
    D6.m_sysid    = LoadLibraryA("windows.system.profile.systemid.dll");
    D6.m_ucv      = LoadLibraryA("windows.security.credentials.ui.userconsentverifier.dll");
    if (p_RoGetActivationFactory) {
        WR_HSTR h1 = hstr_new(L"Windows.Foundation.Uri");
        WR_HSTR h2 = hstr_new(L"Windows.Foundation.PropertyValue");
        WR_HSTR h3 = hstr_new(L"Windows.Foundation.Metadata.ApiInformation");
        WR_HSTR h4 = hstr_new(L"Windows.Data.Json.JsonValue");
        p_RoGetActivationFactory(h1, &IID_IUriFac, &D6.uri_fac);
        p_RoGetActivationFactory(h2, &IID_IPropValStat, &D6.pv_stat);
        p_RoGetActivationFactory(h3, &IID_IApiInfoStat, &D6.api_stat);
        p_RoGetActivationFactory(h4, &IID_IJsonValStat, &D6.json_stat);
        hstr_free(h4); hstr_free(h3); hstr_free(h2); hstr_free(h1);
    }
    GUARD_END

    ok = (g_combase != NULL && p_RoGetActivationFactory != NULL);
    run_domain("s102_winrt_foundation_sys", 0x1020606ULL, 10, ok, "noruntime", d6_step);

    GUARD_TRY
    com_release(D6.json_stat);
    com_release(D6.api_stat);
    com_release(D6.pv_stat);
    com_release(D6.uri_fac);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 7: fuzz.s102_winrt_storage_net (200 steps)
 * Strictly local/offline — ZERO live network calls!
 * ============================================================================ */

static const GUID IID_IBufFac       = { 0x71AF914D, 0xC10F, 0x484B, { 0xBC,0x50,0x14,0xBC,0x62,0x3B,0x3A,0x27 } };
static const GUID IID_IBufByteAcc   = { 0x905A0FEF, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID IID_IDataWriter   = { 0x64B89265, 0xD341, 0x4922, { 0xB3,0x8A,0xDD,0x4A,0xF8,0x80,0x8C,0x4E } };
static const GUID IID_IDataReaderSt = { 0x11FCBFC8, 0xF93A, 0x471B, { 0xB1,0x21,0xF3,0x79,0xE3,0x49,0x31,0x3C } };
static const GUID IID_IHostNameFac  = { 0x458C23ED, 0x712F, 0x4576, { 0xAD,0xF1,0xC2,0x0B,0x2C,0x64,0x35,0x58 } };
static const GUID IID_IHostNameSt   = { 0xF68CD4BF, 0xA388, 0x4E8B, { 0x91,0xEA,0x54,0xDD,0x6D,0xD9,0x01,0xC0 } };
static const GUID IID_INetInfoStat  = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };

static struct {
    HMODULE m_storage, m_netconn, m_web;
    void *buf_fac;
    void *dr_stat;
    void *hn_fac;
    void *hn_stat;
} D7;

static void d7_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* Windows.Storage.Streams.Buffer Create + Capacity/Length/put_Length + IBufferByteAccess */
        if (!D7.buf_fac) { snprintf(v, vn, "buf_nofac"); break; }
        {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateBuf)(void *, UINT32, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU32)(void *, UINT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_PutU32)(void *, UINT32);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_RawBuf)(void *, BYTE **);
            UINT32 cap = 32u + (a % 128u);
            void *buf = NULL, *ba = NULL;
            HRESULT hr = ((PFN_CreateBuf)VSLOT(D7.buf_fac, 6))(D7.buf_fac, cap, &buf);
            UINT32 got_cap = 0, got_len = 0;
            HRESULT h_p1 = E_FAIL, h_pbad = E_FAIL, h_ba = E_FAIL;
            int wrote_ok = 0;
            if (SUCCEEDED(hr) && buf) {
                ((PFN_GetU32)VSLOT(buf, 6))(buf, &got_cap);
                h_p1   = ((PFN_PutU32)VSLOT(buf, 8))(buf, 16u);
                h_pbad = ((PFN_PutU32)VSLOT(buf, 8))(buf, cap + 10u);
                ((PFN_GetU32)VSLOT(buf, 7))(buf, &got_len);
                if (SUCCEEDED(com_qi(buf, &IID_IBufByteAcc, &ba)) && ba) {
                    BYTE *ptr = NULL;
                    h_ba = ((PFN_RawBuf)VSLOT(ba, 3))(ba, &ptr);
                    if (SUCCEEDED(h_ba) && ptr) { ptr[0] = 0x5A; wrote_ok = (ptr[0] == 0x5A); }
                    com_release(ba);
                }
                com_release(buf);
            }
            snprintf(v, vn, "winrt_buf:hr=%08lX:c=%u:l=%u:p=%08lX/%08lX:ba=%08lX:%d",
                     H(hr), (unsigned)(got_cap == cap), (unsigned)got_len, H(h_p1), H(h_pbad), H(h_ba), wrote_ok);
        }
        break;
    }
    case 1: { /* DataWriter + DataReader binary round-trip */
        WR_HSTR hc = hstr_new(L"Windows.Storage.Streams.DataWriter");
        void *dw_insp = NULL, *dw = NULL;
        HRESULT hr = p_RoActivateInstance ? p_RoActivateInstance(hc, &dw_insp) : E_FAIL;
        HRESULT h_wb = E_FAIL, h_wu = E_FAIL, h_db = E_FAIL, h_fb = E_FAIL, h_rb = E_FAIL, h_ru = E_FAIL;
        BYTE rb = 0;
        UINT32 ru = 0;
        if (SUCCEEDED(hr) && dw_insp && SUCCEEDED(com_qi(dw_insp, &IID_IDataWriter, &dw)) && dw) {
            /* IDataWriter slots: 11=WriteByte, 21=WriteUInt32, 31=DetachBuffer */
            /* IDataReaderStatics: 6=FromBuffer; IDataReader: 13=ReadByte, 22=ReadUInt32 */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_WB)(void *, BYTE);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_WU)(void *, UINT32);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Det)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_FromB)(void *, void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_RB)(void *, BYTE *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_RU)(void *, UINT32 *);
            void *buf = NULL, *dr = NULL;
            h_wb = ((PFN_WB)VSLOT(dw, 11))(dw, (BYTE)(a & 0xFF));
            h_wu = ((PFN_WU)VSLOT(dw, 21))(dw, 0x12340000u | (b & 0xFFFFu));
            h_db = ((PFN_Det)VSLOT(dw, 31))(dw, &buf);
            if (SUCCEEDED(h_db) && buf && D7.dr_stat) {
                h_fb = ((PFN_FromB)VSLOT(D7.dr_stat, 6))(D7.dr_stat, buf, &dr);
                if (SUCCEEDED(h_fb) && dr) {
                    h_rb = ((PFN_RB)VSLOT(dr, 13))(dr, &rb);
                    h_ru = ((PFN_RU)VSLOT(dr, 22))(dr, &ru);
                    com_release(dr);
                }
            }
            com_release(buf);
            com_release(dw);
        }
        com_release(dw_insp);
        hstr_free(hc);
        snprintf(v, vn, "winrt_dwdr:hr=%08lX:w=%08lX/%08lX/%08lX:r=%08lX/%08lX/%08lX:eq=%d/%d",
                 H(hr), H(h_wb), H(h_wu), H(h_db), H(h_fb), H(h_rb), H(h_ru),
                 rb == (BYTE)(a & 0xFF), ru == (0x12340000u | (b & 0xFFFFu)));
        break;
    }
    case 2: { /* Windows.Storage.Streams.InMemoryRandomAccessStream + ApplicationData + StorageFile factories */
        static const WCHAR *const cls[5] = {
            L"Windows.Storage.Streams.InMemoryRandomAccessStream",
            L"Windows.Storage.Streams.RandomAccessStreamReference",
            L"Windows.Storage.ApplicationData",
            L"Windows.Storage.KnownFolders",
            L"Windows.Storage.PathIO"
        };
        uint32_t idx = a % 5;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *obj = NULL;
        HRESULT hr = (idx == 0)
            ? (p_RoActivateInstance ? p_RoActivateInstance(hc, &obj) : E_FAIL)
            : (p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &obj) : E_FAIL);
        int tl = -1;
        unsigned inf = inspect_probe(obj, &tl);
        com_release(obj);
        hstr_free(hc);
        snprintf(v, vn, "winrt_stor:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    case 3: { /* Windows.Networking.HostName CreateHostName + RawName/CanonicalName/Type/Compare */
        if (!D7.hn_fac) { snprintf(v, vn, "hn_nofac"); break; }
        {
            static const WCHAR *const hosts[5] = { L"localhost", L"127.0.0.1", L"::1", L"example.invalid", L"bad host!!" };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrHN)(void *, WR_HSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetH)(void *, WR_HSTR *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetT)(void *, INT32 *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Cmp)(void *, WR_HSTR, WR_HSTR, INT32 *);
            WR_HSTR hin = hstr_new(hosts[a % 5]);
            void *hn = NULL;
            HRESULT hr = ((PFN_CrHN)VSLOT(D7.hn_fac, 6))(D7.hn_fac, hin, &hn);
            INT32 htype = -1, cmp = 99;
            UINT32 rlen = 0, clen = 0;
            if (SUCCEEDED(hr) && hn) {
                WR_HSTR hraw = NULL, hcan = NULL;
                /* IHostName slots: 7=RawName, 9=CanonicalName, 10=Type */
                ((PFN_GetH)VSLOT(hn, 7))(hn, &hraw);
                ((PFN_GetH)VSLOT(hn, 9))(hn, &hcan);
                ((PFN_GetT)VSLOT(hn, 10))(hn, &htype);
                rlen = hstr_len(hraw); clen = hstr_len(hcan);
                hstr_free(hcan); hstr_free(hraw);
                com_release(hn);
            }
            if (D7.hn_stat) {
                WR_HSTR h1 = hstr_new(L"127.0.0.1"), h2 = hstr_new(L"127.0.0.1");
                ((PFN_Cmp)VSLOT(D7.hn_stat, 6))(D7.hn_stat, h1, h2, &cmp);
                hstr_free(h2); hstr_free(h1);
            }
            hstr_free(hin);
            snprintf(v, vn, "winrt_hn:%u:hr=%08lX:t=%ld:l=%u/%u:cmp=%ld",
                     a % 5, H(hr), (long)htype, (unsigned)rlen, (unsigned)clen, (long)cmp);
        }
        break;
    }
    case 4: { /* Windows.Networking.Connectivity.NetworkInformation + EndpointPair (strictly offline/normalized) */
        if (a & 1) {
            WR_HSTR hc = hstr_new(L"Windows.Networking.Connectivity.NetworkInformation");
            void *ni = NULL;
            HRESULT hr = p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &IID_INetInfoStat, &ni) : E_FAIL;
            HRESULT h_cp = E_FAIL, h_hn = E_FAIL;
            if (SUCCEEDED(hr) && ni) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_GetObj)(void *, void **);
                void *cp = NULL, *hns = NULL;
                /* INetworkInformationStatics: 6=GetConnectionProfiles, 7=GetInternetConnectionProfile, 9=GetHostNames */
                h_cp = ((PFN_GetObj)VSLOT(ni, 6))(ni, &cp);
                h_hn = ((PFN_GetObj)VSLOT(ni, 9))(ni, &hns);
                com_release(hns); com_release(cp);
                com_release(ni);
            }
            hstr_free(hc);
            snprintf(v, vn, "winrt_netinfo:hr=%08lX:cp=%08lX:hn=%08lX", H(hr), H(h_cp), H(h_hn));
        } else {
            WR_HSTR hc = hstr_new(L"Windows.Networking.EndpointPair");
            void *ep = NULL;
            HRESULT hr = p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &ep) : E_FAIL;
            int tl = -1;
            unsigned inf = inspect_probe(ep, &tl);
            com_release(ep);
            hstr_free(hc);
            snprintf(v, vn, "winrt_ep:hr=%08lX:if=%02X:tl=%d", H(hr), inf, tl);
        }
        break;
    }
    case 5: case 6: { /* Windows.Web.Http.* + Windows.Web.WebError strictly offline activation/factories */
        static const WCHAR *const cls[7] = {
            L"Windows.Web.Http.HttpClient",
            L"Windows.Web.Http.HttpMethod",
            L"Windows.Web.Http.HttpRequestMessage",
            L"Windows.Web.Http.HttpResponseMessage",
            L"Windows.Web.Http.HttpStringContent",
            L"Windows.Web.Http.Headers.HttpMediaTypeHeaderValue",
            L"Windows.Web.WebError"
        };
        uint32_t idx = (op * 4 + a) % 7;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *obj = NULL;
        HRESULT hr = (idx == 0 || idx == 2 || idx == 3)
            ? (p_RoActivateInstance ? p_RoActivateInstance(hc, &obj) : E_FAIL)
            : (p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &obj) : E_FAIL);
        int tl = -1;
        unsigned inf = inspect_probe(obj, &tl);
        com_release(obj);
        hstr_free(hc);
        snprintf(v, vn, "winrt_http:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    default: { /* Direct DllGetActivationFactory + DllCanUnloadNow on Domain 7 WinRT DLLs */
        HMODULE mods[3] = { D7.m_storage, D7.m_netconn, D7.m_web };
        static const WCHAR *const cls[3] = {
            L"Windows.Storage.ApplicationData",
            L"Windows.Networking.Connectivity.NetworkInformation",
            L"Windows.Web.WebError"
        };
        uint32_t idx = a % 3;
        void *fac = NULL;
        HRESULT hg = dll_gaf(mods[idx], cls[idx], &fac);
        com_release(fac);
        {
            HRESULT hu = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d7_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hg), (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        }
        break;
    }
    }
}

static void fuzz_s102_winrt_storage_net(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D7, 0, sizeof(D7));
    D7.m_storage = LoadLibraryA("windows.storage.dll");
    D7.m_netconn = LoadLibraryA("windows.networking.connectivity.dll");
    D7.m_web     = LoadLibraryA("windows.web.dll");
    if (p_RoGetActivationFactory) {
        WR_HSTR h1 = hstr_new(L"Windows.Storage.Streams.Buffer");
        WR_HSTR h2 = hstr_new(L"Windows.Storage.Streams.DataReader");
        WR_HSTR h3 = hstr_new(L"Windows.Networking.HostName");
        p_RoGetActivationFactory(h1, &IID_IBufFac, &D7.buf_fac);
        p_RoGetActivationFactory(h2, &IID_IDataReaderSt, &D7.dr_stat);
        p_RoGetActivationFactory(h3, &IID_IHostNameFac, &D7.hn_fac);
        p_RoGetActivationFactory(h3, &IID_IHostNameSt, &D7.hn_stat);
        hstr_free(h3); hstr_free(h2); hstr_free(h1);
    }
    GUARD_END

    ok = (g_combase != NULL && p_RoGetActivationFactory != NULL);
    run_domain("s102_winrt_storage_net", 0x1020707ULL, 8, ok, "noruntime", d7_step);

    GUARD_TRY
    com_release(D7.hn_stat);
    com_release(D7.hn_fac);
    com_release(D7.dr_stat);
    com_release(D7.buf_fac);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 8: fuzz.s102_winrt_ui_media_input (200 steps)
 * ============================================================================ */

static const GUID IID_IColorHelpSt  = { 0x8504DBEA, 0xFB6A, 0x4144, { 0xA6,0xC2,0x33,0x49,0x9C,0x92,0x84,0xF5 } };
static const GUID IID_IUISettings   = { 0x85361600, 0x1C63, 0x4627, { 0xBC,0xB1,0x3A,0x89,0xE0,0xBC,0x9C,0x55 } };
static const GUID IID_IUISettings3  = { 0x03021BE4, 0x5254, 0x4781, { 0x81,0x94,0x51,0x68,0xF7,0xD0,0x6D,0x7B } };
static const GUID IID_IGamepadStat  = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95,0x60,0xE4,0x7D,0xDE,0x96,0xB7,0xC8 } };
static const GUID IID_IMediaDevSt   = { 0xAA2D9A40, 0x909F, 0x4BBA, { 0xBF,0x8B,0x0C,0x0D,0x29,0x6F,0x14,0xF0 } };

static struct {
    HMODULE m_ui, m_wgi, m_mdev, m_mctrl;
    void *color_st;
    void *gp_st;
    void *mdev_st;
} D8;

static void d8_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* Windows.UI.ColorHelper::FromArgb + Windows.UI.ViewManagement.UISettings */
        if (a & 1) {
            typedef struct { BYTE A, R, G, B; } WRColor;
            typedef HRESULT (STDMETHODCALLTYPE *PFN_FromArgb)(void *, BYTE, BYTE, BYTE, BYTE, WRColor *);
            WRColor col = { 0, 0, 0, 0 };
            HRESULT hr = D8.color_st ? ((PFN_FromArgb)VSLOT(D8.color_st, 6))(D8.color_st, 0xFF, (BYTE)(b & 0xFF), 0x40, 0x80, &col) : E_FAIL;
            snprintf(v, vn, "winrt_col:hr=%08lX:%02X%02X%02X%02X", H(hr), col.A, col.R, col.G, col.B);
        } else {
            WR_HSTR hc = hstr_new(L"Windows.UI.ViewManagement.UISettings");
            void *u = NULL;
            HRESULT hr = p_RoActivateInstance ? p_RoActivateInstance(hc, &u) : E_FAIL;
            static const GUID *const qis[] = { &IID_IUISettings, &IID_IUISettings3, &G_IInspect };
            unsigned mask = com_qi_mask(u, qis, 3);
            com_release(u);
            hstr_free(hc);
            snprintf(v, vn, "winrt_uiset:hr=%08lX:m=%02X", H(hr), mask);
        }
        break;
    }
    case 1: { /* Windows.UI.* view/text/accessibility activation & factories */
        static const WCHAR *const cls[5] = {
            L"Windows.UI.ViewManagement.AccessibilitySettings",
            L"Windows.UI.ViewManagement.UIViewSettings",
            L"Windows.UI.ViewManagement.ApplicationView",
            L"Windows.UI.ViewManagement.InputPane",
            L"Windows.UI.Text.Core.CoreTextServicesManager"
        };
        uint32_t idx = a % 5;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *obj = NULL;
        HRESULT hr = (idx == 0)
            ? (p_RoActivateInstance ? p_RoActivateInstance(hc, &obj) : E_FAIL)
            : (p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &obj) : E_FAIL);
        int tl = -1;
        unsigned inf = inspect_probe(obj, &tl);
        com_release(obj);
        hstr_free(hc);
        snprintf(v, vn, "winrt_ui:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    case 2: case 3: { /* Windows.Gaming.Input.* (Gamepad/RawGameController/Wheel/Stick/ForceFeedback/GameBar) */
        static const WCHAR *const cls[10] = {
            L"Windows.Gaming.Input.Gamepad",
            L"Windows.Gaming.Input.RawGameController",
            L"Windows.Gaming.Input.RacingWheel",
            L"Windows.Gaming.Input.FlightStick",
            L"Windows.Gaming.Input.ArcadeStick",
            L"Windows.Gaming.Input.Custom.GameControllerFactoryManager",
            L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect",
            L"Windows.Gaming.Input.ForceFeedback.RampForceEffect",
            L"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect",
            L"Windows.Gaming.UI.GameBar"
        };
        uint32_t idx = (op * 5 + a) % 10;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *obj = NULL;
        HRESULT hr = (idx >= 6 && idx <= 8)
            ? (p_RoActivateInstance ? p_RoActivateInstance(hc, &obj) : E_FAIL)
            : (p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &obj) : E_FAIL);
        int tl = -1;
        unsigned inf = inspect_probe(obj, &tl);
        com_release(obj);
        hstr_free(hc);
        snprintf(v, vn, "winrt_wgi:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    case 4: { /* Windows.Gaming.Input.Gamepad::get_Gamepads (normalized structural check) */
        if (!D8.gp_st) { snprintf(v, vn, "gp_nofac"); break; }
        {
            /* IGamepadStatics slots: 6=add_GamepadAdded, 7=remove, 8=add_Removed, 9=remove, 10=get_Gamepads */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetGPs)(void *, void **);
            void *vec = NULL;
            HRESULT hr = ((PFN_GetGPs)VSLOT(D8.gp_st, 10))(D8.gp_st, &vec);
            int got = (vec != NULL);
            com_release(vec);
            snprintf(v, vn, "winrt_gps:hr=%08lX:got=%d", H(hr), got);
        }
        break;
    }
    case 5: { /* Windows.Media.Devices.MediaDevice selector queries */
        if (!D8.mdev_st) { snprintf(v, vn, "mdev_nofac"); break; }
        {
            /* IMediaDeviceStatics: 6=GetAudioCaptureSelector, 7=GetAudioRenderSelector, 8=GetVideoCaptureSelector */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSel)(void *, WR_HSTR *);
            WR_HSTR hs = NULL;
            HRESULT hr = ((PFN_GetSel)VSLOT(D8.mdev_st, 6 + (a % 3)))(D8.mdev_st, &hs);
            UINT32 len = hstr_len(hs);
            hstr_free(hs);
            snprintf(v, vn, "winrt_mdev:%u:hr=%08lX:ne=%d", a % 3, H(hr), len > 4);
        }
        break;
    }
    case 6: { /* Windows.Devices.*, Windows.Media.*, Windows.Graphics.* read-only factories */
        static const WCHAR *const cls[7] = {
            L"Windows.Devices.Enumeration.DeviceInformation",
            L"Windows.Devices.Radios.Radio",
            L"Windows.Media.SystemMediaTransportControls",
            L"Windows.Media.Playback.MediaPlayer",
            L"Windows.Media.SpeechSynthesis.SpeechSynthesizer",
            L"Windows.Graphics.Display.DisplayInformation",
            L"Windows.Graphics.Holographic.HolographicSpace"
        };
        uint32_t idx = a % 7;
        WR_HSTR hc = hstr_new(cls[idx]);
        void *fac = NULL;
        HRESULT hr = p_RoGetActivationFactory ? p_RoGetActivationFactory(hc, &G_IInspect, &fac) : E_FAIL;
        int tl = -1;
        unsigned inf = inspect_probe(fac, &tl);
        com_release(fac);
        hstr_free(hc);
        snprintf(v, vn, "winrt_dmg:%u:hr=%08lX:if=%02X:tl=%d", idx, H(hr), inf, tl);
        break;
    }
    default: { /* Direct DllGetActivationFactory + DllCanUnloadNow on Domain 8 WinRT DLLs */
        HMODULE mods[4] = { D8.m_ui, D8.m_wgi, D8.m_mdev, D8.m_mctrl };
        static const WCHAR *const cls[4] = {
            L"Windows.UI.ColorHelper",
            L"Windows.Gaming.Input.Gamepad",
            L"Windows.Media.Devices.MediaDevice",
            L"Windows.Media.MediaControl"
        };
        uint32_t idx = a % 4;
        void *fac = NULL;
        HRESULT hg = dll_gaf(mods[idx], cls[idx], &fac);
        com_release(fac);
        {
            HRESULT hu = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d8_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hg), (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        }
        break;
    }
    }
}

static void fuzz_s102_winrt_ui_media_input(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D8, 0, sizeof(D8));
    D8.m_ui    = LoadLibraryA("windows.ui.dll");
    D8.m_wgi   = LoadLibraryA("windows.gaming.input.dll");
    D8.m_mdev  = LoadLibraryA("windows.media.devices.dll");
    D8.m_mctrl = LoadLibraryA("windows.media.mediacontrol.dll");
    if (p_RoGetActivationFactory) {
        WR_HSTR h1 = hstr_new(L"Windows.UI.ColorHelper");
        WR_HSTR h2 = hstr_new(L"Windows.Gaming.Input.Gamepad");
        WR_HSTR h3 = hstr_new(L"Windows.Media.Devices.MediaDevice");
        p_RoGetActivationFactory(h1, &IID_IColorHelpSt, &D8.color_st);
        p_RoGetActivationFactory(h2, &IID_IGamepadStat, &D8.gp_st);
        p_RoGetActivationFactory(h3, &IID_IMediaDevSt, &D8.mdev_st);
        hstr_free(h3); hstr_free(h2); hstr_free(h1);
    }
    GUARD_END

    ok = (g_combase != NULL && p_RoGetActivationFactory != NULL);
    run_domain("s102_winrt_ui_media_input", 0x1020808ULL, 8, ok, "noruntime", d8_step);

    GUARD_TRY
    com_release(D8.mdev_st);
    com_release(D8.gp_st);
    com_release(D8.color_st);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 9: fuzz.s102_com_proxy_misc (200 steps)
 * msctf (ITfContextOwnerCompositionServices + ITextStoreACP::AdviseSink!),
 * shdocvw, ieframe, mlang, actxprxy, olepro32, dxdiagn, uianimation,
 * directmanipulation, wiaservc, portabledeviceapi, sensorsapi, locationapi
 * ============================================================================ */

static const GUID CLSID_TF_ThreadMgr     = { 0x529A9E6B, 0x6587, 0x4F23, { 0xAB,0x9E,0x9C,0x7D,0x68,0x3E,0x3C,0x50 } };
static const GUID IID_ITfThreadMgrEx     = { 0x3E90ADE3, 0x7594, 0x4CB0, { 0xBB,0x58,0x69,0x62,0x8F,0x5F,0x45,0x8C } };
static const GUID IID_ITfCtxComp         = { 0xD40C8AAE, 0xAC92, 0x4FC7, { 0x9A,0x11,0x0E,0xE0,0xE2,0x3A,0xA3,0x9B } };
static const GUID IID_ITfCtxOwnerCompSvc = { 0x86462810, 0x593B, 0x4916, { 0x97,0x64,0x19,0xC0,0x8E,0x9C,0xE1,0x10 } };
static const GUID IID_ITfCtxOwnerSvc     = { 0xB23EB630, 0x3E1C, 0x11D3, { 0xA7,0x45,0x00,0x50,0x04,0x0A,0xB4,0x07 } };
static const GUID IID_ITextStoreACP      = { 0x28888FE3, 0xC2A0, 0x483A, { 0xA3,0xEA,0x8C,0xB1,0xCE,0x51,0xFF,0x3D } };
static const GUID IID_ITextStoreACPSink  = { 0x22D44C94, 0xA419, 0x4542, { 0xA2,0x72,0xAE,0x26,0x09,0x3E,0xCE,0xCF } };

static const GUID CLSID_InternetShortcut = { 0xFBF23B40, 0xE3F0, 0x101B, { 0x84,0x88,0x00,0xAA,0x00,0x3E,0x56,0xF8 } };
static const GUID CLSID_TaskbarList      = { 0x56FDF344, 0xFD6D, 0x11D0, { 0x95,0x8A,0x00,0x60,0x97,0xC9,0xA0,0x90 } };
static const GUID CLSID_CUrlHistory      = { 0x3C374A40, 0xBAE4, 0x11CF, { 0xBF,0x7D,0x00,0xAA,0x00,0x69,0x46,0xEE } };
static const GUID CLSID_CMultiLanguage   = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46 } };
static const GUID IID_IMultiLanguage2    = { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };
static const GUID CLSID_DxDiagProvider   = { 0xA65B8071, 0x3BFE, 0x4213, { 0x9A,0x5B,0x49,0x1D,0xA4,0x46,0x1C,0xA7 } };
static const GUID IID_IDxDiagProvider    = { 0x9C6B4CB0, 0x23F8, 0x49CC, { 0xA3,0xED,0x45,0xA5,0x50,0x00,0xA6,0xD2 } };
static const GUID CLSID_UIAnimMgr        = { 0x4C1FC63A, 0x695C, 0x47E8, { 0xA3,0x39,0x1A,0x19,0x4B,0xE3,0xD0,0xB8 } };
static const GUID CLSID_UIAnimTimer      = { 0xBFCD4A0C, 0x06B6, 0x4384, { 0xB7,0x68,0x0D,0xAA,0x79,0x2C,0x38,0x0E } };
static const GUID CLSID_UIAnimLib        = { 0x1D6322AD, 0xAA85, 0x4EF5, { 0xA8,0x28,0x86,0xD7,0x10,0x67,0xD1,0x45 } };
static const GUID IID_IUIAnimMgr         = { 0x9169896C, 0xAC8D, 0x4E7D, { 0x94,0xE5,0x67,0xFA,0x4D,0xC2,0xF2,0xE8 } };
static const GUID CLSID_DManipMgr        = { 0x54E211B6, 0x3650, 0x4F75, { 0x83,0x34,0xFA,0x35,0x95,0x98,0xE1,0xC5 } };
static const GUID IID_IDManipMgr         = { 0xFBF5D3B4, 0x70C7, 0x4163, { 0x93,0x22,0x5A,0x6F,0x66,0x0D,0x6F,0xBC } };
static const GUID CLSID_PortableDevMgr   = { 0x0AF10CEC, 0x2ECD, 0x4B92, { 0x95,0x81,0x34,0xF6,0xAE,0x06,0x37,0xF3 } };
static const GUID IID_IPortableDevMgr    = { 0xA1567595, 0x4C2F, 0x4574, { 0xA6,0xFA,0xEC,0xEF,0x91,0x7B,0x9A,0x40 } };
static const GUID CLSID_SensorMgr        = { 0x77A1C827, 0xFCD2, 0x4689, { 0x89,0x15,0x9D,0x61,0x3C,0xC5,0xFA,0x3E } };
static const GUID IID_ISensorMgr         = { 0xBD77DB67, 0x45A8, 0x42DC, { 0x8D,0x00,0x6D,0xCF,0x15,0xF8,0x37,0x7A } };
static const GUID CLSID_Location         = { 0xE5B8E079, 0xEE6D, 0x4E33, { 0xA4,0x38,0xC8,0x7F,0x2E,0x95,0x92,0x54 } };
static const GUID IID_ILocation          = { 0xAB2ECE69, 0x56D9, 0x4F28, { 0xB5,0x25,0xDE,0x1B,0x0E,0xE4,0x42,0x37 } };

/* Minimal C ITextStoreACP implementation to exercise msctf AdviseSink/UnadviseSink + composition services */
typedef struct MiniTS {
    const void *vtbl;
    LONG ref;
    IUnknown *sink;
    int advise_cnt;
    int unadvise_cnt;
} MiniTS;

static HRESULT STDMETHODCALLTYPE ts_qi(void *self, REFIID riid, void **out)
{
    MiniTS *t = (MiniTS *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &G_IUnknown) || IsEqualGUID(riid, &IID_ITextStoreACP)) {
        *out = t;
        InterlockedIncrement(&t->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ts_addref(void *self) { return (ULONG)InterlockedIncrement(&((MiniTS *)self)->ref); }
static ULONG STDMETHODCALLTYPE ts_rel(void *self) { return (ULONG)InterlockedDecrement(&((MiniTS *)self)->ref); }
static HRESULT STDMETHODCALLTYPE ts_advise(void *self, REFIID riid, IUnknown *punk, DWORD mask)
{
    MiniTS *t = (MiniTS *)self;
    (void)mask;
    if (!punk || !IsEqualGUID(riid, &IID_ITextStoreACPSink)) return E_INVALIDARG;
    if (t->sink) com_release(t->sink);
    IUnknown_AddRef(punk);
    t->sink = punk;
    t->advise_cnt++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_unadvise(void *self, IUnknown *punk)
{
    MiniTS *t = (MiniTS *)self;
    if (t->sink && (!punk || punk == t->sink)) {
        com_release(t->sink);
        t->sink = NULL;
        t->unadvise_cnt++;
        return S_OK;
    }
    return (HRESULT)0x80040200; /* CONNECT_E_NOCONNECTION */
}
static HRESULT STDMETHODCALLTYPE ts_reqlock(void *self, DWORD fl, HRESULT *phr)
{ (void)self; (void)fl; if (phr) *phr = S_OK; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_status(void *self, DWORD *pdcs)
{ (void)self; if (!pdcs) return E_INVALIDARG; pdcs[0] = 0; pdcs[1] = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_qins(void *s, LONG a, LONG b, ULONG c, LONG *ra, LONG *rb)
{ (void)s; (void)c; if (ra) *ra = a; if (rb) *rb = b; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_getsel(void *s, ULONG i, ULONG c, void *sel, ULONG *pf)
{ (void)s; (void)i; (void)c; (void)sel; if (pf) *pf = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_setsel(void *s, ULONG c, const void *sel) { (void)s; (void)c; (void)sel; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_gettext(void *s, LONG a, LONG b, WCHAR *p, ULONG cr, ULONG *pc, void *ri, ULONG rr, ULONG *pr, LONG *pn)
{ (void)s; (void)b; (void)p; (void)cr; (void)ri; (void)rr; if (pc) *pc = 0; if (pr) *pr = 0; if (pn) *pn = a; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_settext(void *s, DWORD f, LONG a, LONG b, const WCHAR *p, ULONG c, void *ch)
{ (void)s; (void)f; (void)a; (void)b; (void)p; (void)c; (void)ch; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_getfmt(void *s, LONG a, LONG b, void **o) { (void)s; (void)a; (void)b; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_getemb(void *s, LONG p, REFGUID g, REFIID r, IUnknown **o) { (void)s; (void)p; (void)g; (void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_qinsemb(void *s, const GUID *g, const void *fe, BOOL *pf) { (void)s; (void)g; (void)fe; if (pf) *pf = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_insemb(void *s, DWORD f, LONG a, LONG b, void *d, void *c) { (void)s; (void)f; (void)a; (void)b; (void)d; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_instxt(void *s, DWORD f, const WCHAR *p, ULONG c, LONG *a, LONG *b, void *ch) { (void)s; (void)f; (void)p; (void)c; (void)a; (void)b; (void)ch; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_insembs(void *s, DWORD f, void *d, LONG *a, LONG *b, void *ch) { (void)s; (void)f; (void)d; (void)a; (void)b; (void)ch; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_reqsup(void *s, DWORD f, ULONG c, const GUID *g) { (void)s; (void)f; (void)c; (void)g; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_reqpos(void *s, LONG p, ULONG c, const GUID *g, DWORD f) { (void)s; (void)p; (void)c; (void)g; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_reqtrn(void *s, LONG p, ULONG c, const GUID *g, DWORD f) { (void)s; (void)p; (void)c; (void)g; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_fndtrn(void *s, LONG a, LONG h, ULONG c, const GUID *g, DWORD f, LONG *n, BOOL *pf, LONG *po)
{ (void)s; (void)a; (void)h; (void)c; (void)g; (void)f; if (n) *n = a; if (pf) *pf = FALSE; if (po) *po = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_retatt(void *s, ULONG c, void *av, ULONG *pf) { (void)s; (void)c; (void)av; if (pf) *pf = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_endacp(void *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_actview(void *s, DWORD *v) { (void)s; if (v) *v = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_acpfrompt(void *s, DWORD v, const POINT *pt, DWORD f, LONG *p) { (void)s; (void)v; (void)pt; (void)f; if (p) *p = 0; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ts_textext(void *s, DWORD v, LONG a, LONG b, RECT *r, BOOL *c) { (void)s; (void)v; (void)a; (void)b; if (r) memset(r, 0, sizeof(*r)); if (c) *c = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_scrnext(void *s, DWORD v, RECT *r) { (void)s; (void)v; if (r) memset(r, 0, sizeof(*r)); return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_getwnd(void *s, DWORD v, HWND *h) { (void)s; (void)v; if (h) *h = NULL; return S_OK; }

static const void *const g_mini_ts_vtbl[29] = {
    (const void *)ts_qi, (const void *)ts_addref, (const void *)ts_rel,
    (const void *)ts_advise, (const void *)ts_unadvise, (const void *)ts_reqlock,
    (const void *)ts_status, (const void *)ts_qins, (const void *)ts_getsel,
    (const void *)ts_setsel, (const void *)ts_gettext, (const void *)ts_settext,
    (const void *)ts_getfmt, (const void *)ts_getemb, (const void *)ts_qinsemb,
    (const void *)ts_insemb, (const void *)ts_instxt, (const void *)ts_insembs,
    (const void *)ts_reqsup, (const void *)ts_reqpos, (const void *)ts_reqtrn,
    (const void *)ts_fndtrn, (const void *)ts_retatt, (const void *)ts_endacp,
    (const void *)ts_actview, (const void *)ts_acpfrompt, (const void *)ts_textext,
    (const void *)ts_scrnext, (const void *)ts_getwnd
};

static HRESULT (WINAPI *p_TF_CreateThreadMgr)(void **);
static HRESULT (WINAPI *p_TF_GetThreadMgr)(void **);
static HRESULT (WINAPI *p_TF_CreateInputProcessorProfiles)(void **);
static HRESULT (WINAPI *p_TF_CreateCategoryMgr)(void **);
static HRESULT (WINAPI *p_OleTranslateColor)(DWORD, HPALETTE, COLORREF *);
static HRESULT (WINAPI *p_IEIsProtectedModeProcess)(BOOL *);

static struct {
    HMODULE m_msctf, m_shdocvw, m_ieframe, m_mlang, m_actx, m_olepro;
    HMODULE m_dxdiag, m_uianim, m_dmanip, m_wia, m_pda, m_sens, m_loc;
    IUnknown *mlang2;
    IUnknown *dxdiag;
    HRESULT hr_dxdiag_init;
    IUnknown *uianim;
} D9;

static void d9_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* msctf: ITfThreadMgr -> Activate -> CreateDocMgr -> CreateContext(MiniTS) -> ITfContextOwnerCompositionServices! */
        if (!p_TF_CreateThreadMgr) { snprintf(v, vn, "msctf_none"); break; }
        {
            void *tm = NULL, *dm = NULL, *ctx = NULL, *comp = NULL, *en = NULL;
            DWORD tid = 0, ec = 0;
            MiniTS ts;
            HRESULT hr_tm, hr_act = E_FAIL, hr_dm = E_FAIL, hr_ctx = E_FAIL, hr_push = E_FAIL, hr_comp = E_FAIL, hr_en = E_FAIL, hr_term = E_FAIL;
            memset(&ts, 0, sizeof(ts));
            ts.vtbl = g_mini_ts_vtbl;
            ts.ref = 1;
            hr_tm = p_TF_CreateThreadMgr(&tm);
            if (SUCCEEDED(hr_tm) && tm) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Act)(void *, DWORD *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Deact)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_CrDM)(void *, void **);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_CrCtx)(void *, DWORD, DWORD, IUnknown *, void **, DWORD *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Push)(void *, void *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Pop)(void *, DWORD);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_EnumC)(void *, void **);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_TermC)(void *, void *);
                hr_act = ((PFN_Act)VSLOT(tm, 3))(tm, &tid);
                hr_dm  = ((PFN_CrDM)VSLOT(tm, 5))(tm, &dm);
                if (SUCCEEDED(hr_dm) && dm) {
                    hr_ctx = ((PFN_CrCtx)VSLOT(dm, 3))(dm, tid, 0, (IUnknown *)&ts, &ctx, &ec);
                    if (SUCCEEDED(hr_ctx) && ctx) {
                        hr_push = ((PFN_Push)VSLOT(dm, 4))(dm, ctx);
                        {
                            static const GUID *const cqi[] = { &IID_ITfCtxComp, &IID_ITfCtxOwnerCompSvc, &IID_ITfCtxOwnerSvc };
                            (void)com_qi_mask(ctx, cqi, 3);
                        }
                        hr_comp = com_qi(ctx, &IID_ITfCtxOwnerCompSvc, &comp);
                        if (SUCCEEDED(hr_comp) && comp) {
                            hr_en   = ((PFN_EnumC)VSLOT(comp, 4))(comp, &en);
                            hr_term = ((PFN_TermC)VSLOT(comp, 7))(comp, NULL); /* NULL composition error path */
                            com_release(en);
                            com_release(comp);
                        }
                        ((PFN_Pop)VSLOT(dm, 5))(dm, 1 /* TF_POPF_ALL */);
                        com_release(ctx);
                    }
                    com_release(dm);
                }
                if (SUCCEEDED(hr_act)) ((PFN_Deact)VSLOT(tm, 4))(tm);
                com_release(tm);
            }
            if (ts.sink) { com_release(ts.sink); ts.sink = NULL; }
            snprintf(v, vn, "msctf_ts:tm=%08lX:a=%08lX:dm=%08lX:cx=%08lX:pu=%08lX:cs=%08lX:en=%08lX:tr=%08lX:adv=%d/%d",
                     H(hr_tm), H(hr_act), H(hr_dm), H(hr_ctx), H(hr_push), H(hr_comp), H(hr_en), H(hr_term),
                     ts.advise_cnt > 0 ? 1 : 0, ts.unadvise_cnt > 0 ? 1 : 0);
        }
        break;
    }
    case 1: { /* msctf: TF_CreateInputProcessorProfiles + TF_CreateCategoryMgr + CoCreateInstance */
        void *o1 = NULL, *o2 = NULL, *o3 = NULL;
        HRESULT h1 = p_TF_CreateInputProcessorProfiles ? p_TF_CreateInputProcessorProfiles(&o1) : E_FAIL;
        HRESULT h2 = p_TF_CreateCategoryMgr ? p_TF_CreateCategoryMgr(&o2) : E_FAIL;
        HRESULT h3 = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgrEx, &o3) : E_FAIL;
        com_release(o3); com_release(o2); com_release(o1);
        snprintf(v, vn, "msctf_aux:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3));
        break;
    }
    case 2: { /* mlang.dll: IMultiLanguage2 codepage, charset, RFC1766, UTF-8 <-> UTF-16 round-trip */
        if (!D9.mlang2) { snprintf(v, vn, "mlang_none"); break; }
        {
            /* Verified IMultiLanguage2 slots: 3=GetNumberOfCodePageInfo, 5=GetFamilyCodePage,
             * 8=IsConvertible, 10=ConvertStringToUnicode, 11=ConvertStringFromUnicode,
             * 13=GetRfc1766FromLcid, 14=GetLcidFromRfc1766 */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetNumCP)(void *, UINT *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetFamCP)(void *, UINT, UINT *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_IsConv)(void *, DWORD, DWORD);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_ToU)(void *, DWORD *, DWORD, CHAR *, UINT *, WCHAR *, UINT *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_FromU)(void *, DWORD *, DWORD, WCHAR *, UINT *, CHAR *, UINT *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRfc)(void *, LCID, BSTR *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLcid)(void *, LCID *, BSTR);
            UINT ncp = 0, fam = 0;
            HRESULT h1 = ((PFN_GetNumCP)VSLOT(D9.mlang2, 3))(D9.mlang2, &ncp);
            HRESULT h2 = ((PFN_GetFamCP)VSLOT(D9.mlang2, 5))(D9.mlang2, 1252, &fam);
            HRESULT h3 = ((PFN_IsConv)VSLOT(D9.mlang2, 8))(D9.mlang2, 65001, 1252);
            DWORD mode = 0;
            CHAR src[] = "TitaniaW21";
            UINT slen = 10, wlen = 32;
            WCHAR wbuf[32];
            HRESULT h4 = ((PFN_ToU)VSLOT(D9.mlang2, 10))(D9.mlang2, &mode, 65001, src, &slen, wbuf, &wlen);
            CHAR abuf[32];
            UINT alen = 32;
            mode = 0;
            HRESULT h5 = ((PFN_FromU)VSLOT(D9.mlang2, 11))(D9.mlang2, &mode, 65001, wbuf, &wlen, abuf, &alen);
            BSTR rfc = NULL;
            LCID lcid = 0;
            HRESULT h6 = ((PFN_GetRfc)VSLOT(D9.mlang2, 13))(D9.mlang2, 0x0409, &rfc);
            HRESULT h7 = rfc ? ((PFN_GetLcid)VSLOT(D9.mlang2, 14))(D9.mlang2, &lcid, rfc) : E_FAIL;
            int rt = (SUCCEEDED(h5) && alen == 10 && memcmp(abuf, src, 10) == 0);
            bstr_free(rfc);
            snprintf(v, vn, "mlang:n=%08lX:%d:f=%08lX:%u:ic=%08lX:rt=%08lX/%08lX:%d:rfc=%08lX/%08lX:%04lX",
                     H(h1), ncp > 10, H(h2), fam, H(h3), H(h4), H(h5), rt, H(h6), H(h7), (unsigned long)lcid);
        }
        break;
    }
    case 3: { /* shdocvw + ieframe + actxprxy + olepro32 (strictly headless/non-navigating) */
        uint32_t sub = a % 4;
        if (sub == 0) {
            static const GUID *const cls[3] = { &CLSID_InternetShortcut, &CLSID_TaskbarList, &CLSID_CUrlHistory };
            cbt_arm();
            IUnknown *u = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(cls[b % 3], NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u) : E_FAIL;
            static const GUID *const qis[] = { &G_IPersFile, &G_IDispatch, &G_BOGUS };
            unsigned mask = com_qi_mask(u, qis, 3);
            com_release(u);
            cbt_disarm();
            snprintf(v, vn, "shdocvw:%u:hr=%08lX:m=%02X", b % 3, H(hr), mask);
        } else if (sub == 1) {
            BOOL pm = FALSE;
            HRESULT hr = p_IEIsProtectedModeProcess ? p_IEIsProtectedModeProcess(&pm) : E_NOTIMPL;
            HRESULT hu = dll_can_unload(D9.m_ieframe);
            snprintf(v, vn, "ieframe:m=%d:pm=%08lX:%d:u=%d", D9.m_ieframe != NULL, H(hr), pm ? 1 : 0,
                     (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        } else if (sub == 2) {
            void *cf = NULL;
            HRESULT hb = dll_gco(D9.m_actx, &G_BOGUS, &G_IClassFac, &cf);
            HRESULT hu = dll_can_unload(D9.m_actx);
            com_release(cf);
            snprintf(v, vn, "actxprxy:m=%d:b=%08lX:u=%d", D9.m_actx != NULL, H(hb),
                     (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        } else {
            COLORREF cr = 0;
            HRESULT hr = p_OleTranslateColor ? p_OleTranslateColor(0x00112233u | ((b & 1) ? 0x80000000u : 0u), NULL, &cr) : E_FAIL;
            snprintf(v, vn, "olepro:%u:hr=%08lX:nz=%d", b & 1, H(hr), (b & 1) ? 1 : (cr == 0x00112233u));
        }
        break;
    }
    case 4: { /* dxdiagn.dll: IDxDiagProvider root container + DxDiag_SystemInfo child container */
        if (!D9.dxdiag || FAILED(D9.hr_dxdiag_init)) {
            snprintf(v, vn, "dxdiag_none:m=%d:i=%08lX", D9.m_dxdiag != NULL, H(D9.hr_dxdiag_init));
            break;
        }
        {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRoot)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCnt)(void *, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetChild)(void *, LPCWSTR, void **);
            void *root = NULL, *sysi = NULL;
            DWORD nchild = 0, nprops = 0;
            HRESULT hr = ((PFN_GetRoot)VSLOT(D9.dxdiag, 4))(D9.dxdiag, &root);
            HRESULT h_nc = E_FAIL, h_ch = E_FAIL, h_np = E_FAIL;
            if (SUCCEEDED(hr) && root) {
                h_nc = ((PFN_GetCnt)VSLOT(root, 3))(root, &nchild);
                h_ch = ((PFN_GetChild)VSLOT(root, 5))(root, (a & 1) ? L"DxDiag_SystemInfo" : L"NoSuchContainer_W21", &sysi);
                if (SUCCEEDED(h_ch) && sysi) {
                    h_np = ((PFN_GetCnt)VSLOT(sysi, 6))(sysi, &nprops);
                    com_release(sysi);
                }
                com_release(root);
            }
            snprintf(v, vn, "dxdiag:%u:r=%08lX:nc=%08lX:%d:ch=%08lX:np=%08lX:%d",
                     a & 1, H(hr), H(h_nc), nchild > 0, H(h_ch), H(h_np), nprops > 0);
        }
        break;
    }
    case 5: { /* uianimation.dll: IUIAnimationManager + Timer + TransitionLibrary */
        if (!D9.uianim) { snprintf(v, vn, "uianim_none"); break; }
        {
            /* IUIAnimationManager slots: 3=CreateAnimationVariable, 11=GetStatus, 13=Pause, 14=Resume */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrVar)(void *, double, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSt)(void *, int *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Void)(void *);
            void *var = NULL, *tim = NULL, *lib = NULL;
            int st = -1;
            HRESULT h_v = ((PFN_CrVar)VSLOT(D9.uianim, 3))(D9.uianim, (double)(a % 100), &var);
            HRESULT h_s = ((PFN_GetSt)VSLOT(D9.uianim, 11))(D9.uianim, &st);
            HRESULT h_p = ((PFN_Void)VSLOT(D9.uianim, 13))(D9.uianim);
            HRESULT h_r = ((PFN_Void)VSLOT(D9.uianim, 14))(D9.uianim);
            HRESULT h_t = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_UIAnimTimer, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, &tim) : E_FAIL;
            HRESULT h_l = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_UIAnimLib, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, &lib) : E_FAIL;
            com_release(lib); com_release(tim); com_release(var);
            snprintf(v, vn, "uianim:v=%08lX:s=%08lX:%d:pr=%08lX/%08lX:tl=%08lX/%08lX",
                     H(h_v), H(h_s), st, H(h_p), H(h_r), H(h_t), H(h_l));
        }
        break;
    }
    case 6: { /* directmanipulation.dll: IDirectManipulationManager GetUpdateManager + CreateViewport(NULL) */
        IUnknown *dm = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_DManipMgr, NULL, CLSCTX_INPROC_SERVER, &IID_IDManipMgr, (void **)&dm) : E_FAIL;
        HRESULT h_um = E_FAIL;
        if (SUCCEEDED(hr) && dm) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetUM)(void *, REFIID, void **);
            void *um = NULL;
            h_um = ((PFN_GetUM)VSLOT(dm, 7))(dm, &G_IUnknown, &um);
            com_release(um);
            com_release(dm);
        }
        snprintf(v, vn, "dmanip:hr=%08lX:um=%08lX", H(hr), H(h_um));
        break;
    }
    case 7: { /* portabledeviceapi + sensorsapi + locationapi + wiaservc read-only activation/QI */
        uint32_t sub = a % 4;
        if (sub == 0) {
            IUnknown *p = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_PortableDevMgr, NULL, CLSCTX_INPROC_SERVER, &IID_IPortableDevMgr, (void **)&p) : E_FAIL;
            com_release(p);
            snprintf(v, vn, "pda:m=%d:hr=%08lX", D9.m_pda != NULL, H(hr));
        } else if (sub == 1) {
            IUnknown *p = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_SensorMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ISensorMgr, (void **)&p) : E_FAIL;
            com_release(p);
            snprintf(v, vn, "sens:m=%d:hr=%08lX", D9.m_sens != NULL, H(hr));
        } else if (sub == 2) {
            IUnknown *p = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_Location, NULL, CLSCTX_INPROC_SERVER, &IID_ILocation, (void **)&p) : E_FAIL;
            com_release(p);
            snprintf(v, vn, "loc:m=%d:hr=%08lX", D9.m_loc != NULL, H(hr));
        } else {
            HRESULT hu = dll_can_unload(D9.m_wia);
            snprintf(v, vn, "wia:m=%d:u=%d", D9.m_wia != NULL, (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        }
        break;
    }
    default: { /* Direct DllGetClassObject + DllCanUnloadNow across Domain 9 COM DLLs */
        HMODULE mods[7] = { D9.m_msctf, D9.m_mlang, D9.m_dxdiag, D9.m_uianim, D9.m_dmanip, D9.m_shdocvw, D9.m_olepro };
        static const GUID *const cls[7] = {
            &CLSID_TF_ThreadMgr, &CLSID_CMultiLanguage, &CLSID_DxDiagProvider, &CLSID_UIAnimMgr,
            &CLSID_DManipMgr, &CLSID_InternetShortcut, &G_BOGUS
        };
        uint32_t idx = a % 7;
        void *cf = NULL;
        HRESULT hg = dll_gco(mods[idx], cls[idx], &G_IClassFac, &cf);
        com_release(cf);
        {
            HRESULT hu = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d9_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hg), (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        }
        break;
    }
    }
}

static void fuzz_s102_com_proxy_misc(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D9, 0, sizeof(D9));
    D9.m_msctf   = LoadLibraryA("msctf.dll");
    D9.m_shdocvw = LoadLibraryA("shdocvw.dll");
    D9.m_ieframe = LoadLibraryA("ieframe.dll");
    D9.m_mlang   = LoadLibraryA("mlang.dll");
    D9.m_actx    = LoadLibraryA("actxprxy.dll");
    D9.m_olepro  = LoadLibraryA("olepro32.dll");
    D9.m_dxdiag  = LoadLibraryA("dxdiagn.dll");
    D9.m_uianim  = LoadLibraryA("uianimation.dll");
    D9.m_dmanip  = LoadLibraryA("directmanipulation.dll");
    D9.m_wia     = LoadLibraryA("wiaservc.dll");
    D9.m_pda     = LoadLibraryA("portabledeviceapi.dll");
    D9.m_sens    = LoadLibraryA("sensorsapi.dll");
    D9.m_loc     = LoadLibraryA("locationapi.dll");

    LOAD(D9.m_msctf,   TF_CreateThreadMgr);
    LOAD(D9.m_msctf,   TF_GetThreadMgr);
    LOAD(D9.m_msctf,   TF_CreateInputProcessorProfiles);
    LOAD(D9.m_msctf,   TF_CreateCategoryMgr);
    LOAD(D9.m_olepro,  OleTranslateColor);
    LOAD(D9.m_ieframe, IEIsProtectedModeProcess);

    D9.hr_dxdiag_init = E_FAIL;
    if (p_CoCreateInstance) {
        p_CoCreateInstance(&CLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &IID_IMultiLanguage2, (void **)&D9.mlang2);
        p_CoCreateInstance(&CLSID_UIAnimMgr, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAnimMgr, (void **)&D9.uianim);
        if (SUCCEEDED(p_CoCreateInstance(&CLSID_DxDiagProvider, NULL, CLSCTX_INPROC_SERVER, &IID_IDxDiagProvider, (void **)&D9.dxdiag)) && D9.dxdiag) {
            typedef struct { DWORD dwSize; DWORD dwDxDiagHeaderVersion; BOOL bAllowWHQLChecks; void *pReserved; } DXD_INIT;
            typedef HRESULT (STDMETHODCALLTYPE *PFN_DxInit)(void *, DXD_INIT *);
            DXD_INIT ip = { sizeof(DXD_INIT), 111, FALSE, NULL };
            D9.hr_dxdiag_init = ((PFN_DxInit)VSLOT(D9.dxdiag, 3))(D9.dxdiag, &ip);
        }
    }
    GUARD_END

    ok = (D9.m_msctf || D9.m_mlang || D9.m_dxdiag || D9.m_uianim || D9.m_shdocvw);
    run_domain("s102_com_proxy_misc", 0x1020909ULL, 9, ok, "nodll", d9_step);

    GUARD_TRY
    if (D9.uianim) {
        typedef HRESULT (STDMETHODCALLTYPE *PFN_Shut)(void *);
        ((PFN_Shut)VSLOT(D9.uianim, 21))(D9.uianim);
        com_release(D9.uianim);
    }
    if (D9.dxdiag) {
        com_release(D9.dxdiag);
    }
    com_release(D9.mlang2);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 10: fuzz.s102_p1p2_remaining_tail (200 steps)
 * Remaining Win11-present P1+P2 DLLs: dinput, dxva2, synchronization, wsock32,
 * xinput1_1/1_2/9_1_0/uap, vulkan-1, wuapi, cryptbase, cryptsp, devobj,
 * profapi, riched32, twinapi.appcore, coremessaging
 * ============================================================================ */

static const GUID CLSID_UpdateSession  = { 0x4CB43D7F, 0x7EEE, 0x4906, { 0x86,0x98,0x60,0xDA,0x1C,0x38,0xF2,0xFE } };
static const GUID CLSID_SystemInfo     = { 0xC01B9BA0, 0xBEA7, 0x41BA, { 0xB6,0x04,0xD0,0xA3,0x6F,0x46,0x91,0x33 } };
static const GUID CLSID_StringColl     = { 0x72C97D74, 0x7C3B, 0x40AE, { 0xB7,0x7D,0xAB,0xDB,0x22,0xEB,0xA6,0xFB } };
static const GUID IID_IUpdateSession   = { 0x816858A4, 0x260D, 0x4260, { 0x93,0x3A,0x25,0x85,0xF1,0xAB,0xC7,0x6B } };
static const GUID IID_IStringColl      = { 0xEFF90582, 0x2DDC, 0x480F, { 0xA0,0x6D,0x60,0xF3,0xFB,0xC3,0x62,0xC3 } };
static const GUID IID_ISystemInfo      = { 0xADE87BF7, 0x7B56, 0x4275, { 0x8F,0xAB,0xB9,0xB0,0xE5,0x91,0x84,0x4B } };
static const GUID IID_IDirectInputA    = { 0x89521360, 0xAA8A, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };

static HRESULT (WINAPI *p_DirectInputCreateA)(HINSTANCE, DWORD, void **, IUnknown *);
static HRESULT (WINAPI *p_DirectInputCreateW)(HINSTANCE, DWORD, void **, IUnknown *);
static HRESULT (WINAPI *p_DirectInputCreateEx)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
static HRESULT (WINAPI *p_DXVA2CreateDirect3DDeviceManager9)(UINT *, void **);
static HRESULT (WINAPI *p_DXVA2CreateVideoService)(void *, REFIID, void **);
static BOOL    (WINAPI *p_WaitOnAddress)(volatile VOID *, PVOID, SIZE_T, DWORD);
static VOID    (WINAPI *p_WakeByAddressSingle)(PVOID);
static VOID    (WINAPI *p_WakeByAddressAll)(PVOID);
static int     (WINAPI *p_WSAStartup)(WORD, void *);
static int     (WINAPI *p_WSACleanup)(void);
static uint16_t (WINAPI *p_htons)(uint16_t);
static uint32_t (WINAPI *p_htonl)(uint32_t);
static uint32_t (WINAPI *p_inet_addr)(const char *);
static int     (WINAPI *p_WSAGetLastError)(void);
static void    (WINAPI *p_WSASetLastError)(int);
static BOOLEAN (WINAPI *p_SystemFunction036)(PVOID, ULONG);
static LONG    (WINAPI *p_SystemFunction040)(PVOID, ULONG, ULONG);
static LONG    (WINAPI *p_SystemFunction041)(PVOID, ULONG, ULONG);
static BOOL    (WINAPI *p_CryptAcquireContextW)(ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
static BOOL    (WINAPI *p_CryptReleaseContext)(ULONG_PTR, DWORD);
static BOOL    (WINAPI *p_CryptGenRandom)(ULONG_PTR, DWORD, BYTE *);
static HANDLE  (WINAPI *p_DevObjCreateDeviceInfoList)(const GUID *, HWND, PCWSTR, PCWSTR, PVOID);
static BOOL    (WINAPI *p_DevObjDestroyDeviceInfoList)(HANDLE);
typedef struct DQC_OPT {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQC_OPT;
static HRESULT (WINAPI *p_CreateDispatcherQueueController)(DQC_OPT, void **);

static struct {
    HMODULE m_dinput, m_dxva2, m_sync, m_wsock, m_wuapi, m_cbase, m_csp;
    HMODULE m_devobj, m_profapi, m_riched32, m_twinapi, m_coremsg, m_vk;
    HMODULE m_xinp[4]; /* xinput1_1, xinput1_2, xinput9_1_0, xinputuap */
    int wsa_ok;
} D10;

static void d10_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* dinput.dll DirectInputCreateA/W/Ex */
        void *di = NULL;
        HRESULT hr = E_FAIL;
        HINSTANCE hi = GetModuleHandleW(NULL);
        if ((a % 3) == 0 && p_DirectInputCreateA) hr = p_DirectInputCreateA(hi, 0x0700, &di, NULL);
        else if ((a % 3) == 1 && p_DirectInputCreateW) hr = p_DirectInputCreateW(hi, 0x0700, &di, NULL);
        else if (p_DirectInputCreateEx) hr = p_DirectInputCreateEx(hi, 0x0700, &IID_IDirectInputA, &di, NULL);
        com_release(di);
        snprintf(v, vn, "dinput:%u:m=%d:hr=%08lX", a % 3, D10.m_dinput != NULL, H(hr));
        break;
    }
    case 1: { /* dxva2.dll DXVA2CreateDirect3DDeviceManager9 + invalid DXVA2CreateVideoService */
        UINT tok = 0;
        void *mgr = NULL, *vs = NULL;
        HRESULT h1 = p_DXVA2CreateDirect3DDeviceManager9 ? p_DXVA2CreateDirect3DDeviceManager9(&tok, &mgr) : E_FAIL;
        HRESULT h2 = p_DXVA2CreateVideoService ? p_DXVA2CreateVideoService(NULL, &G_IUnknown, &vs) : E_FAIL;
        com_release(vs); com_release(mgr);
        snprintf(v, vn, "dxva2:m=%d:m9=%08lX:vs=%08lX", D10.m_dxva2 != NULL, H(h1), H(h2));
        break;
    }
    case 2: { /* synchronization.dll WaitOnAddress (mismatch returns immediately / match times out 0ms) + Wake */
        volatile DWORD val = 0x11223344u;
        DWORD cmp_same = 0x11223344u, cmp_diff = 0x55667788u;
        BOOL b1 = FALSE, b2 = FALSE;
        DWORD e1 = 0, e2 = 0;
        if (p_WaitOnAddress) {
            SetLastError(0);
            b1 = p_WaitOnAddress(&val, &cmp_diff, sizeof(val), 0);
            e1 = GetLastError();
            SetLastError(0);
            b2 = p_WaitOnAddress(&val, &cmp_same, sizeof(val), 0);
            e2 = GetLastError();
        }
        if (p_WakeByAddressSingle) p_WakeByAddressSingle((PVOID)&val);
        if (p_WakeByAddressAll)    p_WakeByAddressAll((PVOID)&val);
        snprintf(v, vn, "sync:m=%d:diff=%d:%lu:same=%d:%lu",
                 D10.m_sync != NULL, b1 ? 1 : 0, (unsigned long)e1, b2 ? 1 : 0, (unsigned long)e2);
        break;
    }
    case 3: { /* wsock32.dll htons/htonl/inet_addr/WSASetLastError/WSAGetLastError */
        uint16_t hs = p_htons ? p_htons((uint16_t)(0x1234u + (a & 0xFFu))) : 0;
        uint32_t hl = p_htonl ? p_htonl(0x01020304u) : 0;
        uint32_t ia = p_inet_addr ? p_inet_addr((b & 1) ? "127.0.0.1" : "999.999.999.999") : 0;
        int le = -1;
        if (p_WSASetLastError && p_WSAGetLastError) {
            p_WSASetLastError(10022);
            le = p_WSAGetLastError();
        }
        snprintf(v, vn, "wsock32:%u:hs=%04X:hl=%08lX:ia=%08lX:le=%d",
                 b & 1, (unsigned)hs, (unsigned long)hl, (unsigned long)ia, le);
        break;
    }
    case 4: { /* xinput1_1, xinput1_2, xinput9_1_0, xinputuap XInputGetState(0 & invalid 4) + vulkan-1 */
        uint32_t idx = a % 5;
        if (idx < 4) {
            HMODULE xm = D10.m_xinp[idx];
            DWORD rc0 = 0xFFFFFFFFu, rc4 = 0xFFFFFFFFu;
            if (xm) {
                typedef DWORD (WINAPI *PFN_XIGetState)(DWORD, void *);
                PFN_XIGetState fn = NULL;
                FARPROC fp = GetProcAddress(xm, "XInputGetState");
                if (fp) {
                    BYTE st[16];
                    memcpy(&fn, &fp, sizeof(fp));
                    memset(st, 0, sizeof(st));
                    rc0 = fn(0, st);
                    rc4 = fn(4, st);
                }
            }
            snprintf(v, vn, "xinput:%u:m=%d:r0=%lu:r4=%lu", idx, xm != NULL, (unsigned long)rc0, (unsigned long)rc4);
        } else {
            uint32_t ver = 0;
            int r_vk = -99;
            if (D10.m_vk) {
                typedef int (WINAPI *PFN_VkVer)(uint32_t *);
                PFN_VkVer fn = NULL;
                FARPROC fp = GetProcAddress(D10.m_vk, "vkEnumerateInstanceVersion");
                if (fp) { memcpy(&fn, &fp, sizeof(fp)); r_vk = fn(&ver); }
            }
            snprintf(v, vn, "vulkan:m=%d:r=%d:v=%d", D10.m_vk != NULL, r_vk, ver > 0);
        }
        break;
    }
    case 5: { /* wuapi.dll: IUpdateSession (read-only AppID/ReadOnly) + IStringCollection + ISystemInformation */
        uint32_t sub = a % 3;
        if (sub == 0) {
            IUnknown *us = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_UpdateSession, NULL, CLSCTX_INPROC_SERVER, &IID_IUpdateSession, (void **)&us) : E_FAIL;
            HRESULT hp = E_FAIL, hg = E_FAIL, hro = E_FAIL;
            VARIANT_BOOL ro = 0;
            int eq = 0;
            if (SUCCEEDED(hr) && us) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_GetB)(void *, BSTR *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_PutB)(void *, BSTR);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRO)(void *, VARIANT_BOOL *);
                BSTR set = bstr_new(L"W21Probe"), got = NULL;
                hp  = ((PFN_PutB)VSLOT(us, 8))(us, set);
                hg  = ((PFN_GetB)VSLOT(us, 7))(us, &got);
                hro = ((PFN_GetRO)VSLOT(us, 9))(us, &ro);
                if (SUCCEEDED(hg) && got && wcscmp(got, L"W21Probe") == 0) eq = 1;
                bstr_free(got); bstr_free(set);
                com_release(us);
            }
            snprintf(v, vn, "wu_sess:hr=%08lX:pg=%08lX/%08lX:%d:ro=%08lX", H(hr), H(hp), H(hg), eq, H(hro));
        } else if (sub == 1) {
            IUnknown *sc = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_StringColl, NULL, CLSCTX_INPROC_SERVER, &IID_IStringColl, (void **)&sc) : E_FAIL;
            HRESULT ha = E_FAIL, hc = E_FAIL;
            LONG cnt = -1, idx_o = -1;
            if (SUCCEEDED(hr) && sc) {
                /* IStringCollection: 7=get_Item, 9=get__NewEnum, 10=get_Count, 11=get_ReadOnly, 12=Add */
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Add)(void *, BSTR, LONG *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Cnt)(void *, LONG *);
                BSTR s = bstr_new(L"item0");
                ha = ((PFN_Add)VSLOT(sc, 12))(sc, s, &idx_o);
                hc = ((PFN_Cnt)VSLOT(sc, 10))(sc, &cnt);
                bstr_free(s);
                com_release(sc);
            }
            snprintf(v, vn, "wu_strc:hr=%08lX:a=%08lX:%ld:c=%08lX:%ld", H(hr), H(ha), (long)idx_o, H(hc), (long)cnt);
        } else {
            IUnknown *si = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_SystemInfo, NULL, CLSCTX_INPROC_SERVER, &IID_ISystemInfo, (void **)&si) : E_FAIL;
            com_release(si);
            snprintf(v, vn, "wu_sysi:hr=%08lX", H(hr));
        }
        break;
    }
    case 6: { /* cryptbase.dll (RtlGenRandom + RtlEncryptMemory/DecryptMemory) + cryptsp.dll (CRYPT_VERIFYCONTEXT) */
        if (a & 1) {
            BYTE buf[16], orig[16];
            BOOLEAN br = FALSE;
            LONG st_e = (LONG)0xC0000001u, st_d = (LONG)0xC0000001u;
            int eq = 0;
            memset(buf, 0x42, sizeof(buf));
            if (p_SystemFunction036) br = p_SystemFunction036(buf, sizeof(buf));
            memcpy(orig, buf, sizeof(buf));
            if (p_SystemFunction040) st_e = p_SystemFunction040(buf, sizeof(buf), 0 /* RTL_ENCRYPT_OPTION_SAME_PROCESS */);
            if (p_SystemFunction041) st_d = p_SystemFunction041(buf, sizeof(buf), 0);
            eq = (memcmp(buf, orig, sizeof(buf)) == 0);
            snprintf(v, vn, "cryptbase:r=%d:e=%08lX:d=%08lX:eq=%d", br ? 1 : 0, H(st_e), H(st_d), eq);
        } else {
            ULONG_PTR prov = 0;
            BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE;
            BYTE rnd[8] = { 0 };
            if (p_CryptAcquireContextW) ok1 = p_CryptAcquireContextW(&prov, NULL, NULL, 1 /* PROV_RSA_FULL */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */);
            if (ok1 && p_CryptGenRandom) ok2 = p_CryptGenRandom(prov, sizeof(rnd), rnd);
            if (ok1 && p_CryptReleaseContext) ok3 = p_CryptReleaseContext(prov, 0);
            snprintf(v, vn, "cryptsp:m=%d:a=%d:g=%d:r=%d", D10.m_csp != NULL, ok1 ? 1 : 0, ok2 ? 1 : 0, ok3 ? 1 : 0);
        }
        break;
    }
    case 7: { /* devobj.dll + profapi.dll + riched32.dll (hidden RichEdit window text round-trip!) */
        uint32_t sub = a % 3;
        if (sub == 0) {
            HANDLE h = p_DevObjCreateDeviceInfoList ? p_DevObjCreateDeviceInfoList(NULL, NULL, NULL, NULL, NULL) : INVALID_HANDLE_VALUE;
            BOOL ok_d = (h != INVALID_HANDLE_VALUE && h != NULL && p_DevObjDestroyDeviceInfoList) ? p_DevObjDestroyDeviceInfoList(h) : FALSE;
            snprintf(v, vn, "devobj:m=%d:h=%d:d=%d", D10.m_devobj != NULL, (h != INVALID_HANDLE_VALUE && h != NULL), ok_d ? 1 : 0);
        } else if (sub == 1) {
            int has_p = (D10.m_profapi && GetProcAddress(D10.m_profapi, (LPCSTR)(ULONG_PTR)104) != NULL);
            snprintf(v, vn, "profapi:m=%d:ord=%d", D10.m_profapi != NULL, has_p);
        } else {
            WNDCLASSW wc;
            BOOL reg = (D10.m_riched32 && p_GetClassInfoW) ? p_GetClassInfoW(NULL, L"RichEdit", &wc) : FALSE;
            int tlen = -1;
            if (reg && p_CreateWindowExW && p_SendMessageW && p_DestroyWindow) {
                HWND hw = p_CreateWindowExW(0, L"RichEdit", L"", 0, 0, 0, 100, 30, NULL, NULL, GetModuleHandleW(NULL), NULL);
                if (hw) {
                    p_SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"W21RichEdit");
                    tlen = (int)p_SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0);
                    p_DestroyWindow(hw);
                }
            }
            snprintf(v, vn, "riched32:m=%d:reg=%d:len=%d", D10.m_riched32 != NULL, reg ? 1 : 0, tlen);
        }
        break;
    }
    default: { /* coremessaging.dll (DispatcherQueueController) + twinapi.appcore.dll */
        if (a & 1) {
            DQC_OPT opt = { sizeof(DQC_OPT), 2 /* DQTYPE_THREAD_CURRENT */, 0 /* DQTAT_COM_NONE */ };
            void *dqc = NULL;
            HRESULT hr = p_CreateDispatcherQueueController ? p_CreateDispatcherQueueController(opt, &dqc) : E_FAIL;
            if (SUCCEEDED(hr) && dqc) {
                /* IDispatcherQueueController::ShutdownQueueAsync is slot 7 */
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Shut)(void *, void **);
                void *act = NULL;
                ((PFN_Shut)VSLOT(dqc, 7))(dqc, &act);
                com_release(act);
                com_release(dqc);
            }
            snprintf(v, vn, "coremsg:m=%d:hr=%08lX", D10.m_coremsg != NULL, H(hr));
        } else {
            HRESULT hu = dll_can_unload(D10.m_twinapi);
            snprintf(v, vn, "twinapi:m=%d:u=%d", D10.m_twinapi != NULL, (hu == S_OK || hu == S_FALSE) ? 1 : (int)H(hu));
        }
        break;
    }
    }
}

static void fuzz_s102_p1p2_remaining_tail(void)
{
    static const char *const xinps[4] = { "xinput1_1.dll", "xinput1_2.dll", "xinput9_1_0.dll", "xinputuap.dll" };
    int i;
    volatile int ok = 0;
    GUARD_TRY
    memset(&D10, 0, sizeof(D10));
    D10.m_dinput   = LoadLibraryA("dinput.dll");
    D10.m_dxva2    = LoadLibraryA("dxva2.dll");
    D10.m_sync     = LoadLibraryA("synchronization.dll");
    D10.m_wsock    = LoadLibraryA("wsock32.dll");
    D10.m_wuapi    = LoadLibraryA("wuapi.dll");
    D10.m_cbase    = LoadLibraryA("cryptbase.dll");
    D10.m_csp      = LoadLibraryA("cryptsp.dll");
    D10.m_devobj   = LoadLibraryA("devobj.dll");
    D10.m_profapi  = LoadLibraryA("profapi.dll");
    D10.m_riched32 = LoadLibraryA("riched32.dll");
    D10.m_twinapi  = LoadLibraryA("twinapi.appcore.dll");
    D10.m_coremsg  = LoadLibraryA("coremessaging.dll");
    D10.m_vk       = LoadLibraryA("vulkan-1.dll");
    for (i = 0; i < 4; i++) D10.m_xinp[i] = LoadLibraryA(xinps[i]);

    LOAD(D10.m_dinput,  DirectInputCreateA);
    LOAD(D10.m_dinput,  DirectInputCreateW);
    LOAD(D10.m_dinput,  DirectInputCreateEx);
    LOAD(D10.m_dxva2,   DXVA2CreateDirect3DDeviceManager9);
    LOAD(D10.m_dxva2,   DXVA2CreateVideoService);
    LOAD(D10.m_sync,    WaitOnAddress);
    LOAD(D10.m_sync,    WakeByAddressSingle);
    LOAD(D10.m_sync,    WakeByAddressAll);
    LOAD(D10.m_wsock,   WSAStartup);
    LOAD(D10.m_wsock,   WSACleanup);
    LOAD(D10.m_wsock,   htons);
    LOAD(D10.m_wsock,   htonl);
    LOAD(D10.m_wsock,   inet_addr);
    LOAD(D10.m_wsock,   WSAGetLastError);
    LOAD(D10.m_wsock,   WSASetLastError);
    LOAD(D10.m_cbase,   SystemFunction036);
    LOAD(D10.m_cbase,   SystemFunction040);
    LOAD(D10.m_cbase,   SystemFunction041);
    LOAD(D10.m_csp,     CryptAcquireContextW);
    LOAD(D10.m_csp,     CryptReleaseContext);
    LOAD(D10.m_csp,     CryptGenRandom);
    LOAD(D10.m_devobj,  DevObjCreateDeviceInfoList);
    LOAD(D10.m_devobj,  DevObjDestroyDeviceInfoList);
    LOAD(D10.m_coremsg, CreateDispatcherQueueController);

    if (p_WSAStartup) {
        BYTE wsad[512];
        memset(wsad, 0, sizeof(wsad));
        if (p_WSAStartup(0x0101, wsad) == 0) D10.wsa_ok = 1;
    }
    GUARD_END

    ok = (D10.m_dinput || D10.m_dxva2 || D10.m_sync || D10.m_wsock || D10.m_wuapi || D10.m_cbase || D10.m_riched32);
    run_domain("s102_p1p2_remaining_tail", 0x1021010ULL, 9, ok, "nodll", d10_step);

    GUARD_TRY
    if (D10.wsa_ok && p_WSACleanup) p_WSACleanup();
    GUARD_END
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep102_oracle: 5 stateful Wave #21 WinRT/COM/Tail domains x 200 steps = 1000 transitions\n");

    /* Domains 6-8: WinRT MTA */
    if (p_RoInitialize) p_RoInitialize(1 /* RO_INIT_MULTITHREADED */);
    fuzz_s102_winrt_foundation_sys();
    fuzz_s102_winrt_storage_net();
    fuzz_s102_winrt_ui_media_input();
    if (p_RoUninitialize) p_RoUninitialize();

    /* Domains 9-10: Classic COM / TSF / OLE / RichEdit STA */
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    fuzz_s102_com_proxy_misc();
    fuzz_s102_p1p2_remaining_tail();
    if (p_CoUninitialize) p_CoUninitialize();

    common_cleanup();
    fflush(stdout);
    return 0;
}
