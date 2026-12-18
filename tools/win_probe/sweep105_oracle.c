/*
 * sweep105_oracle.c - Wave #23 Sweep Pack 105:
 *                     P3 COM & Satellites (mapi32-free) + Top Wineism Hotspots
 *                     (5 domains x 200 steps = 1,000 stateful Win11 26100 probes)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s105_p3_com_sat      (200 steps): urlmon, winhttp, wininet, shlwapi, propsys,
 *                                             combase, ole32, oleaut32, rpcrt4, xmllite,
 *                                             inetcomm, msdrm, rtutils, feclient, winbrand,
 *                                             cryptext, acledit, mscat32, connect, winmm.
 *                                             (STRICTLY NO mapi32!)
 *   2. fuzz.s105_ntdll_wineism   (200 steps): ntdll RtlFormatMessage, path/string/int Rtl*,
 *                                             NtQueryInformationProcess/Thread/Object/System,
 *                                             Rtl*Environment*, SRWLock/CondVar, Ldr*.
 *   3. fuzz.s105_secur32_dbghelp (200 steps): secur32/sspicli/kerberos/schannel/msv1_0 +
 *                                             dbghelp Sym / UnDecorate / Image APIs.
 *   4. fuzz.s105_kernel32_fs_proc(200 steps): kernel32/kernelbase disk/vol/path/search/temp,
 *                                             CreateFile sharing/disp/attr, LockFileEx,
 *                                             DuplicateHandle, JobObject, times, env, file IO.
 *   5. fuzz.s105_user32_gdi_shell(200 steps): user32 wnd/class/prop/msg/menu/scroll/caret/dpi,
 *                                             gdi32 rgn/path/clip/xform/DIB/palette/font,
 *                                             shell32 folder/argv/cleanup/mkdir/icon/pidl.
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
#define SECURITY_WIN32
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <oaidl.h>
#include <sspi.h>
#include <wincrypt.h>
#include <schannel.h>
#include <dbghelp.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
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

static const GUID G_BOGUS          = { 0xDEADBEEF, 0x4242, 0x1050, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID G_IID_PropStore  = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID G_IID_XmlReader  = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID G_IID_XmlWriter  = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID G_FOLDER_System  = { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7,0x44,0x2E,0xB1,0xAE,0x51,0x98,0xB7 } };

/* ---- Shared state and dynamic imports ---- */
static WCHAR   g_tmp[MAX_PATH];
static WCHAR   g_scratch[MAX_PATH];
static HMODULE g_user32;
static HMODULE g_gdi32;
static HMODULE g_ole32;
static HMODULE g_oleaut32;
static HMODULE g_ntdll;

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static LPVOID  (WINAPI *p_CoTaskMemAlloc)(SIZE_T);
static LPVOID  (WINAPI *p_CoTaskMemRealloc)(LPVOID, SIZE_T);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_CreateBindCtx)(DWORD, IBindCtx **);
static BSTR    (WINAPI *p_SysAllocStringLen)(const OLECHAR *, UINT);
static INT     (WINAPI *p_SysReAllocStringLen)(BSTR *, const OLECHAR *, UINT);
static UINT    (WINAPI *p_SysStringLen)(BSTR);
static UINT    (WINAPI *p_SysStringByteLen)(BSTR);
static void    (WINAPI *p_SysFreeString)(BSTR);

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) {
        g_tmp[0] = 0;
        g_scratch[0] = 0;
    } else {
        if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
        _snwprintf(g_scratch, MAX_PATH, L"%ssw105_%lu\\", g_tmp, (unsigned long)GetCurrentProcessId());
        g_scratch[MAX_PATH - 1] = 0;
        CreateDirectoryW(g_scratch, NULL);
    }

    g_user32   = LoadLibraryA("user32.dll");
    g_gdi32    = LoadLibraryA("gdi32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_oleaut32 = LoadLibraryA("oleaut32.dll");
    g_ntdll    = GetModuleHandleA("ntdll.dll");

    LOAD(g_ole32,    CoInitializeEx);
    LOAD(g_ole32,    CoUninitialize);
    LOAD(g_ole32,    CoTaskMemAlloc);
    LOAD(g_ole32,    CoTaskMemRealloc);
    LOAD(g_ole32,    CoTaskMemFree);
    LOAD(g_ole32,    CreateBindCtx);
    LOAD(g_oleaut32, SysAllocStringLen);
    LOAD(g_oleaut32, SysReAllocStringLen);
    LOAD(g_oleaut32, SysStringLen);
    LOAD(g_oleaut32, SysStringByteLen);
    LOAD(g_oleaut32, SysFreeString);

    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    if (g_scratch[0]) RemoveDirectoryW(g_scratch);
    if (p_CoUninitialize) p_CoUninitialize();
}

typedef void (*SW_STEPFN)(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap);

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
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s105_p3_com_sat (200 steps)
 * urlmon, winhttp, wininet, shlwapi, propsys, combase, ole32, oleaut32,
 * rpcrt4, xmllite, inetcomm, msdrm, rtutils, feclient, winbrand, cryptext,
 * acledit, mscat32, connect, winmm. (STRICTLY NO mapi32!)
 * ============================================================================ */

typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} S105_URLCOMPW;

typedef struct {
    GUID  fmtid;
    DWORD pid;
} S105_PROPKEY;

typedef struct {
    WORD  vt;
    WORD  r1, r2, r3;
    union {
        int32_t  lVal;
        LPWSTR   pwszVal;
        uint64_t u64;
    } u;
    void *pad_ptr;
} S105_PROPVAR;

typedef struct {
    UINT wPeriodMin;
    UINT wPeriodMax;
} S105_TIMECAPS;

_Static_assert(sizeof(S105_URLCOMPW) == (sizeof(void *) == 8 ? 104 : 60), "URLCOMPW size");
_Static_assert(sizeof(S105_PROPKEY) == 20, "PROPKEY size");
_Static_assert(sizeof(S105_TIMECAPS) == 8, "TIMECAPS size");

static struct {
    HMODULE m_url;
    HMODULE m_wh;
    HMODULE m_wi;
    HMODULE m_shlw;
    HMODULE m_prop;
    HMODULE m_combase;
    HMODULE m_rpc;
    HMODULE m_xml;
    HMODULE m_inetc;
    HMODULE m_drm;
    HMODULE m_rtu;
    HMODULE m_fe;
    HMODULE m_brand;
    HMODULE m_cext;
    HMODULE m_acl;
    HMODULE m_cat;
    HMODULE m_conn;
    HMODULE m_winmm;
} D1;

/* urlmon */
static HRESULT (WINAPI *p_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_CoInternetParseUrl)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
static HRESULT (WINAPI *p_CoInternetCombineUrl)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
static HRESULT (WINAPI *p_FindMimeFromData)(void *, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
static HRESULT (WINAPI *p_IsValidURL)(void *, LPCWSTR, DWORD);

/* winhttp */
static BOOL   (WINAPI *p_WinHttpCheckPlatform)(void);
static HANDLE (WINAPI *p_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
static BOOL   (WINAPI *p_WinHttpCloseHandle)(HANDLE);
static BOOL   (WINAPI *p_WinHttpCrackUrl)(LPCWSTR, DWORD, DWORD, S105_URLCOMPW *);
static BOOL   (WINAPI *p_WinHttpCreateUrl)(S105_URLCOMPW *, DWORD, LPWSTR, LPDWORD);
static BOOL   (WINAPI *p_WinHttpTimeFromSystemTime)(const SYSTEMTIME *, LPWSTR);
static BOOL   (WINAPI *p_WinHttpTimeToSystemTime)(LPCWSTR, SYSTEMTIME *);

/* wininet */
static HANDLE (WINAPI *p_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
static BOOL   (WINAPI *p_InternetCloseHandle)(HANDLE);
static BOOL   (WINAPI *p_InternetCrackUrlW)(LPCWSTR, DWORD, DWORD, S105_URLCOMPW *);
static BOOL   (WINAPI *p_InternetCanonicalizeUrlW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static BOOL   (WINAPI *p_InternetTimeFromSystemTimeW)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD);
static BOOL   (WINAPI *p_InternetTimeToSystemTimeW)(LPCWSTR, SYSTEMTIME *, DWORD);

/* shlwapi */
static BOOL     (WINAPI *p_PathCanonicalizeW)(LPWSTR, LPCWSTR);
static LPWSTR   (WINAPI *p_PathCombineW)(LPWSTR, LPCWSTR, LPCWSTR);
static BOOL     (WINAPI *p_PathMatchSpecW)(LPCWSTR, LPCWSTR);
static HRESULT  (WINAPI *p_UrlCanonicalizeW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static HRESULT  (WINAPI *p_UrlEscapeW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static HRESULT  (WINAPI *p_UrlUnescapeW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
static HRESULT  (WINAPI *p_HashData)(const BYTE *, DWORD, BYTE *, DWORD);
static IStream *(WINAPI *p_SHCreateMemStream)(const BYTE *, UINT);

/* propsys */
static HRESULT (WINAPI *p_PSPropertyKeyFromString)(LPCWSTR, S105_PROPKEY *);
static HRESULT (WINAPI *p_PSStringFromPropertyKey)(const S105_PROPKEY *, LPWSTR, UINT);
static HRESULT (WINAPI *p_PSGetPropertyKeyFromName)(LPCWSTR, S105_PROPKEY *);
static HRESULT (WINAPI *p_PSGetNameFromPropertyKey)(const S105_PROPKEY *, LPWSTR *);
static HRESULT (WINAPI *p_PropVariantToInt32)(const void *, LONG *);
static HRESULT (WINAPI *p_PropVariantToStringAlloc)(const void *, LPWSTR *);
static HRESULT (WINAPI *p_PSCreateMemoryPropertyStore)(REFIID, void **);

/* combase */
static HRESULT (WINAPI *p_WindowsCreateString)(LPCWSTR, UINT32, void **);
static LPCWSTR (WINAPI *p_WindowsGetStringRawBuffer)(void *, UINT32 *);
static UINT32  (WINAPI *p_WindowsGetStringLen)(void *);
static HRESULT (WINAPI *p_WindowsCompareStringOrdinal)(void *, void *, INT32 *);
static HRESULT (WINAPI *p_WindowsDuplicateString)(void *, void **);
static HRESULT (WINAPI *p_WindowsDeleteString)(void *);

/* rpcrt4 */
static LONG (WINAPI *p_UuidFromStringW)(LPCWSTR, GUID *);
static LONG (WINAPI *p_UuidToStringW)(const GUID *, LPWSTR *);
static LONG (WINAPI *p_RpcStringFreeW)(LPWSTR *);
static int  (WINAPI *p_UuidCompare)(GUID *, GUID *, LONG *);
static LONG (WINAPI *p_RpcStringBindingComposeW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR *);
static LONG (WINAPI *p_RpcStringBindingParseW)(LPCWSTR, LPWSTR *, LPWSTR *, LPWSTR *, LPWSTR *, LPWSTR *);
static LONG (WINAPI *p_RpcNetworkIsProtseqValidW)(LPCWSTR);

/* xmllite */
static HRESULT (WINAPI *p_CreateXmlReader)(REFIID, void **, void *);
static HRESULT (WINAPI *p_CreateXmlWriter)(REFIID, void **, void *);

/* P3 satellites (no mapi32!) */
static HRESULT (WINAPI *p_DRMGetClientVersion)(void *);
static DWORD   (WINAPI *p_TraceRegisterExW)(LPCWSTR, DWORD);
static DWORD   (WINAPI *p_TracePutsExW)(DWORD, DWORD, LPCWSTR);
static DWORD   (WINAPI *p_TraceDeregisterW)(DWORD);
static DWORD   (WINAPI *p_RouterGetErrorStringW)(DWORD, LPWSTR *);
static LPWSTR  (WINAPI *p_BrandingFormatString)(LPCWSTR);
static BOOL    (WINAPI *p_IsCatalogFile)(HANDLE, LPCWSTR);
static BOOL    (WINAPI *p_CryptCATAdminAcquireContext)(HANDLE *, const GUID *, DWORD);
static BOOL    (WINAPI *p_CryptCATAdminReleaseContext)(HANDLE, DWORD);
static DWORD   (WINAPI *p_mmioStringToFOURCCA)(LPCSTR, UINT);
static DWORD   (WINAPI *p_mmioStringToFOURCCW)(LPCWSTR, UINT);
static UINT    (WINAPI *p_timeGetDevCaps)(S105_TIMECAPS *, UINT);
static UINT    (WINAPI *p_timeBeginPeriod)(UINT);
static UINT    (WINAPI *p_timeEndPeriod)(UINT);
static UINT    (WINAPI *p_waveOutGetNumDevs)(void);
static UINT    (WINAPI *p_waveInGetNumDevs)(void);

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* urlmon: CreateUri + IUri + CoInternetParse/CombineUrl + FindMimeFromData + IsValidURL */
        static const WCHAR *uris[] = {
            L"https://example.com:8443/a/b?k=1#f",
            L"http://[::1]:8080/dir/",
            L"file:///C:/test.txt",
            L"not a uri"
        };
        void *uri = NULL;
        HRESULT h1 = p_CreateUri ? p_CreateUri(uris[a % 4], 0, 0, &uri) : E_NOTIMPL;
        DWORD port = 0, scheme = 0;
        if (uri) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDw)(void *, DWORD *);
            ((PFN_GetDw)VSLOT(uri, 23))(uri, &port);
            ((PFN_GetDw)VSLOT(uri, 24))(uri, &scheme);
            com_release(uri);
        }
        WCHAR pbuf[128] = L"", cbuf[128] = L"";
        DWORD pc = 0, cc = 0;
        HRESULT h2 = p_CoInternetParseUrl ? p_CoInternetParseUrl(uris[a % 3], (b & 1) ? 1 : 8, 0, pbuf, 128, &pc, 0) : E_NOTIMPL;
        HRESULT h3 = p_CoInternetCombineUrl ? p_CoInternetCombineUrl(L"https://example.com/a/b/", L"../c.txt", 0, cbuf, 128, &cc, 0) : E_NOTIMPL;
        static const BYTE html[] = "<html><body>hi</body></html>";
        static const BYTE png[]  = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
        LPWSTR mime = NULL;
        HRESULT h4 = p_FindMimeFromData ? p_FindMimeFromData(NULL, NULL, (c & 1) ? (LPVOID)html : (LPVOID)png, (c & 1) ? 28 : 8, NULL, 0, &mime, 0) : E_NOTIMPL;
        int mok = (mime != NULL && mime[0] != 0);
        if (mime && p_CoTaskMemFree) p_CoTaskMemFree(mime);
        HRESULT h5 = p_IsValidURL ? p_IsValidURL(NULL, uris[a % 4], 0) : E_NOTIMPL;
        snprintf(out, cap, "urlm:%08lX:%lu:%lu:%08lX:%08lX:%08lX:%d:%08lX", H(h1), H(scheme), H(port), H(h2), H(h3), H(h4), mok, H(h5));
        return;
    }
    case 1: { /* winhttp: Open/Close + CrackUrl/CreateUrl + TimeFrom/ToSystemTime */
        BOOL plat = p_WinHttpCheckPlatform ? p_WinHttpCheckPlatform() : -1;
        HANDLE h = p_WinHttpOpen ? p_WinHttpOpen(L"Titania/1.0", 1 /* NO_PROXY */, NULL, NULL, 0) : NULL;
        if (h && p_WinHttpCloseHandle) p_WinHttpCloseHandle(h);
        S105_URLCOMPW uc;
        WCHAR sch[16] = L"", hst[64] = L"", pth[64] = L"", ext[64] = L"";
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszScheme = sch; uc.dwSchemeLength = 16;
        uc.lpszHostName = hst; uc.dwHostNameLength = 64;
        uc.lpszUrlPath = pth; uc.dwUrlPathLength = 64;
        uc.lpszExtraInfo = ext; uc.dwExtraInfoLength = 64;
        BOOL r1 = p_WinHttpCrackUrl ? p_WinHttpCrackUrl((a & 1) ? L"https://example.com:8443/p?q=1" : L"bad://", 0, 0, &uc) : -1;
        WCHAR rebuilt[160] = L""; DWORD rlen = 160;
        BOOL r2 = (r1 && p_WinHttpCreateUrl) ? p_WinHttpCreateUrl(&uc, 0, rebuilt, &rlen) : FALSE;
        SYSTEMTIME st = { 2025, 1, 3, 15, 12, 30, 0, 0 }, st2;
        memset(&st2, 0, sizeof(st2));
        WCHAR tbuf[64] = L"";
        BOOL r3 = p_WinHttpTimeFromSystemTime ? p_WinHttpTimeFromSystemTime(&st, tbuf) : -1;
        BOOL r4 = (r3 && p_WinHttpTimeToSystemTime) ? p_WinHttpTimeToSystemTime(tbuf, &st2) : FALSE;
        snprintf(out, cap, "whttp:%d:%d:%d:%u:%d:%d:%d:%u", plat ? 1 : 0, h != NULL, r1 ? 1 : 0, (unsigned)uc.nPort, r2 ? 1 : 0, r3 ? 1 : 0, r4 ? 1 : 0, (unsigned)st2.wYear);
        return;
    }
    case 2: { /* wininet: Open/Close + CrackUrl + CanonicalizeUrl + Time round-trip */
        HANDLE h = p_InternetOpenW ? p_InternetOpenW(L"Titania/1.0", 1 /* DIRECT */, NULL, NULL, 0) : NULL;
        if (h && p_InternetCloseHandle) p_InternetCloseHandle(h);
        S105_URLCOMPW uc;
        WCHAR hst[64] = L"", pth[64] = L"";
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszHostName = hst; uc.dwHostNameLength = 64;
        uc.lpszUrlPath = pth; uc.dwUrlPathLength = 64;
        BOOL r1 = p_InternetCrackUrlW ? p_InternetCrackUrlW((a & 1) ? L"http://example.org:8080/a/b" : L"ftp://127.0.0.1/x", 0, 0, &uc) : -1;
        WCHAR cb[128] = L""; DWORD cl = 128;
        BOOL r2 = p_InternetCanonicalizeUrlW ? p_InternetCanonicalizeUrlW(L"http://example.org/a b/c/../d", cb, &cl, 0) : -1;
        SYSTEMTIME st = { 2025, 6, 0, 1, 8, 0, 0, 0 }, st2;
        memset(&st2, 0, sizeof(st2));
        WCHAR tb[64] = L"";
        BOOL r3 = p_InternetTimeFromSystemTimeW ? p_InternetTimeFromSystemTimeW(&st, 0, tb, sizeof(tb)) : -1;
        BOOL r4 = (r3 && p_InternetTimeToSystemTimeW) ? p_InternetTimeToSystemTimeW(tb, &st2, 0) : FALSE;
        snprintf(out, cap, "winet:%d:%d:%u:%d:%lu:%d:%d:%u", h != NULL, r1 ? 1 : 0, (unsigned)uc.nPort, r2 ? 1 : 0, H(cl), r3 ? 1 : 0, r4 ? 1 : 0, (unsigned)st2.wYear);
        return;
    }
    case 3: { /* shlwapi: Path* + Url* + HashData + SHCreateMemStream */
        WCHAR p1[MAX_PATH] = L"", p2[MAX_PATH] = L"";
        BOOL r1 = p_PathCanonicalizeW ? p_PathCanonicalizeW(p1, L"C:\\a\\b\\..\\c\\file.txt") : -1;
        LPWSTR r2 = p_PathCombineW ? p_PathCombineW(p2, L"C:\\dir", L"sub\\x.dat") : NULL;
        BOOL r3 = p_PathMatchSpecW ? p_PathMatchSpecW(L"test.cpp", (a & 1) ? L"*.cpp;*.h" : L"*.rs") : -1;
        WCHAR u0[128] = L"", u1[128] = L"", u2[128] = L"";
        DWORD l0 = 128, l1 = 128, l2 = 128;
        HRESULT h0 = p_UrlCanonicalizeW ? p_UrlCanonicalizeW(L"http://e.com/a/../b/c", u0, &l0, 0) : E_NOTIMPL;
        HRESULT h1 = p_UrlEscapeW ? p_UrlEscapeW(L"http://e.com/a b?x=1", u1, &l1, 0) : E_NOTIMPL;
        HRESULT h2 = (SUCCEEDED(h1) && p_UrlUnescapeW) ? p_UrlUnescapeW(u1, u2, &l2, 0) : E_NOTIMPL;
        BYTE dig[8] = { 0 };
        HRESULT h3 = p_HashData ? p_HashData((const BYTE *)"titania", 7, dig, 8) : E_NOTIMPL;
        IStream *stm = p_SHCreateMemStream ? p_SHCreateMemStream((const BYTE *)"hello", 5) : NULL;
        BYTE rb[8] = { 0 }; ULONG nr = 0;
        if (stm) { IStream_Read(stm, rb, 5, &nr); IStream_Release(stm); }
        snprintf(out, cap, "shlw:%d:%d:%d:%08lX:%08lX:%08lX:%08lX:%02X:%lu", r1 ? 1 : 0, r2 != NULL, r3 ? 1 : 0, H(h0), H(h1), H(h2), H(h3), dig[0], H(nr));
        return;
    }
    case 4: { /* propsys: PropertyKey + MemoryPropertyStore + PropVariantToInt32/StringAlloc */
        S105_PROPKEY pk, pk2;
        memset(&pk, 0, sizeof(pk)); memset(&pk2, 0, sizeof(pk2));
        HRESULT h1 = p_PSGetPropertyKeyFromName ? p_PSGetPropertyKeyFromName((a & 1) ? L"System.Title" : L"System.NoSuchProp105", &pk) : E_NOTIMPL;
        WCHAR kstr[64] = L"";
        HRESULT h2 = (SUCCEEDED(h1) && p_PSStringFromPropertyKey) ? p_PSStringFromPropertyKey(&pk, kstr, 64) : E_NOTIMPL;
        HRESULT h2b = (SUCCEEDED(h2) && p_PSPropertyKeyFromString) ? p_PSPropertyKeyFromString(kstr, &pk2) : E_NOTIMPL;
        LPWSTR nm = NULL;
        HRESULT h3 = (SUCCEEDED(h1) && p_PSGetNameFromPropertyKey) ? p_PSGetNameFromPropertyKey(&pk, &nm) : E_NOTIMPL;
        if (nm && p_CoTaskMemFree) p_CoTaskMemFree(nm);
        void *store = NULL;
        HRESULT h4 = p_PSCreateMemoryPropertyStore ? p_PSCreateMemoryPropertyStore(&G_IID_PropStore, &store) : E_NOTIMPL;
        DWORD cnt = 0;
        LONG outi = 0;
        int stok = 0;
        if (store) {
            S105_PROPVAR pv, pv2;
            memset(&pv, 0, sizeof(pv)); memset(&pv2, 0, sizeof(pv2));
            pv.vt = VT_I4; pv.u.lVal = (int32_t)(b % 1000);
            S105_PROPKEY k2 = { { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } }, 2 };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetVal)(void *, const S105_PROPKEY *, const void *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetVal)(void *, const S105_PROPKEY *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCnt)(void *, DWORD *);
            ((PFN_SetVal)VSLOT(store, 6))(store, &k2, &pv);
            ((PFN_GetCnt)VSLOT(store, 3))(store, &cnt);
            ((PFN_GetVal)VSLOT(store, 5))(store, &k2, &pv2);
            if (p_PropVariantToInt32) p_PropVariantToInt32(&pv2, &outi);
            LPWSTR sval = NULL;
            if (p_PropVariantToStringAlloc && SUCCEEDED(p_PropVariantToStringAlloc(&pv2, &sval)) && sval) {
                stok = (sval[0] != 0);
                if (p_CoTaskMemFree) p_CoTaskMemFree(sval);
            }
            com_release(store);
        }
        snprintf(out, cap, "prop:%08lX:%08lX:%08lX:%08lX:%08lX:%lu:%ld:%d", H(h1), H(h2), H(h2b), H(h3), H(h4), H(cnt), (long)outi, stok);
        return;
    }
    case 5: { /* combase + ole32 + oleaut32: HSTRING + CoTaskMem + CreateBindCtx + BSTR */
        void *hs1 = NULL, *hs2 = NULL;
        HRESULT h1 = p_WindowsCreateString ? p_WindowsCreateString((a & 1) ? L"titania" : L"", (a & 1) ? 7u : 0u, &hs1) : E_NOTIMPL;
        UINT32 hlen = (SUCCEEDED(h1) && p_WindowsGetStringLen) ? p_WindowsGetStringLen(hs1) : 99u;
        UINT32 rlen = 0;
        LPCWSTR rbuf = (SUCCEEDED(h1) && p_WindowsGetStringRawBuffer) ? p_WindowsGetStringRawBuffer(hs1, &rlen) : NULL;
        HRESULT h2 = (SUCCEEDED(h1) && p_WindowsDuplicateString) ? p_WindowsDuplicateString(hs1, &hs2) : E_NOTIMPL;
        INT32 cmp = 99;
        if (SUCCEEDED(h1) && SUCCEEDED(h2) && p_WindowsCompareStringOrdinal) p_WindowsCompareStringOrdinal(hs1, hs2, &cmp);
        if (hs2 && p_WindowsDeleteString) p_WindowsDeleteString(hs2);
        if (hs1 && p_WindowsDeleteString) p_WindowsDeleteString(hs1);
        void *cm = p_CoTaskMemAlloc ? p_CoTaskMemAlloc(64) : NULL;
        if (cm && p_CoTaskMemRealloc) cm = p_CoTaskMemRealloc(cm, 128);
        int cmok = (cm != NULL);
        if (cm && p_CoTaskMemFree) p_CoTaskMemFree(cm);
        IBindCtx *bc = NULL;
        HRESULT h3 = p_CreateBindCtx ? p_CreateBindCtx((b & 1) ? 0u : 1u, &bc) : E_NOTIMPL;
        if (bc) IBindCtx_Release(bc);
        BSTR bs = p_SysAllocStringLen ? p_SysAllocStringLen(L"abc\0def", 7) : NULL;
        UINT bl1 = (bs && p_SysStringLen) ? p_SysStringLen(bs) : 0;
        if (bs && p_SysReAllocStringLen) p_SysReAllocStringLen(&bs, L"xy", 2);
        UINT bl2 = (bs && p_SysStringByteLen) ? p_SysStringByteLen(bs) : 0;
        if (bs && p_SysFreeString) p_SysFreeString(bs);
        snprintf(out, cap, "comb:%08lX:%u:%u:%d:%ld:%d:%08lX:%u:%u", H(h1), hlen, rlen, rbuf != NULL, (long)cmp, cmok, H(h3), bl1, bl2);
        return;
    }
    case 6: { /* rpcrt4: Uuid + StringBindingCompose/Parse + ProtseqValid */
        GUID g1, g2;
        memset(&g1, 0, sizeof(g1)); memset(&g2, 0, sizeof(g2));
        static WCHAR ustr[] = L"12345678-1234-5678-9abc-def012345678";
        LONG r1 = p_UuidFromStringW ? p_UuidFromStringW((a & 1) ? ustr : L"not-a-uuid", &g1) : -1;
        LPWSTR s1 = NULL;
        LONG r2 = (r1 == 0 && p_UuidToStringW) ? p_UuidToStringW(&g1, &s1) : -1;
        int eq = (s1 && _wcsicmp(s1, ustr) == 0);
        if (s1 && p_RpcStringFreeW) p_RpcStringFreeW(&s1);
        LONG stc = 0;
        int ucmp = p_UuidCompare ? p_UuidCompare(&g1, &g2, &stc) : 99;
        LPWSTR sb = NULL, ps = NULL, na = NULL, ep = NULL;
        LONG r3 = p_RpcStringBindingComposeW ? p_RpcStringBindingComposeW(NULL, L"ncalrpc", NULL, L"ep105", NULL, &sb) : -1;
        LONG r4 = (r3 == 0 && sb && p_RpcStringBindingParseW) ? p_RpcStringBindingParseW(sb, NULL, &ps, &na, &ep, NULL) : -1;
        if (ps && p_RpcStringFreeW) p_RpcStringFreeW(&ps);
        if (na && p_RpcStringFreeW) p_RpcStringFreeW(&na);
        if (ep && p_RpcStringFreeW) p_RpcStringFreeW(&ep);
        if (sb && p_RpcStringFreeW) p_RpcStringFreeW(&sb);
        static WCHAR seq0[] = L"ncalrpc", seq1[] = L"ncacn_ip_tcp", seq2[] = L"bogus_seq";
        LONG r5 = p_RpcNetworkIsProtseqValidW ? p_RpcNetworkIsProtseqValidW((b % 3 == 0) ? seq0 : ((b % 3 == 1) ? seq1 : seq2)) : -1;
        snprintf(out, cap, "rpc:%ld:%ld:%d:%d:%ld:%ld:%ld", (long)r1, (long)r2, eq, ucmp, (long)r3, (long)r4, (long)r5);
        return;
    }
    case 7: { /* xmllite: Writer + Reader round-trip via SHCreateMemStream */
        if (!p_CreateXmlReader || !p_CreateXmlWriter || !p_SHCreateMemStream) { snprintf(out, cap, "noxml"); return; }
        void *wtr = NULL, *rdr = NULL;
        HRESULT h1 = p_CreateXmlWriter(&G_IID_XmlWriter, &wtr, NULL);
        IStream *stm = p_SHCreateMemStream(NULL, 0);
        HRESULT h2 = E_FAIL;
        int nodes = 0, maxd = 0;
        if (SUCCEEDED(h1) && wtr && stm) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetIO)(void *, IUnknown *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_StartDoc)(void *, int);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_StartEl)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Attr)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Str)(void *, LPCWSTR);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Void)(void *);
            ((PFN_SetIO)VSLOT(wtr, 3))(wtr, (IUnknown *)stm);
            ((PFN_StartDoc)VSLOT(wtr, 26))(wtr, 0);
            ((PFN_StartEl)VSLOT(wtr, 27))(wtr, NULL, L"root", NULL);
            ((PFN_Attr)VSLOT(wtr, 7))(wtr, NULL, L"k", NULL, L"1");
            if (a & 1) ((PFN_Str)VSLOT(wtr, 11))(wtr, L"cmt"); /* WriteComment */
            if (b & 1) ((PFN_Str)VSLOT(wtr, 8))(wtr, L"<raw>"); /* WriteCData */
            ((PFN_Str)VSLOT(wtr, 28))(wtr, L"hello");
            ((PFN_Void)VSLOT(wtr, 15))(wtr); /* WriteEndElement */
            ((PFN_Void)VSLOT(wtr, 14))(wtr); /* WriteEndDocument */
            ((PFN_Void)VSLOT(wtr, 31))(wtr); /* Flush */
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            h2 = p_CreateXmlReader(&G_IID_XmlReader, &rdr, NULL);
            if (SUCCEEDED(h2) && rdr) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Read)(void *, int *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Depth)(void *, UINT *);
                ((PFN_SetIO)VSLOT(rdr, 3))(rdr, (IUnknown *)stm);
                int nt = 0;
                while (((PFN_Read)VSLOT(rdr, 6))(rdr, &nt) == S_OK && nodes < 32) {
                    UINT dep = 0;
                    ((PFN_Depth)VSLOT(rdr, 24))(rdr, &dep);
                    if ((int)dep > maxd) maxd = (int)dep;
                    nodes++;
                }
                com_release(rdr);
            }
        }
        if (wtr) com_release(wtr);
        if (stm) IStream_Release(stm);
        snprintf(out, cap, "xml:%08lX:%08lX:%d:%d", H(h1), H(h2), nodes, maxd);
        return;
    }
    case 8: { /* Satellites (NO mapi32!): rtutils + winbrand + mscat32 + msdrm + DLL presence */
        DWORD tid = p_TraceRegisterExW ? p_TraceRegisterExW(L"Titania105", 0) : 0xFFFFFFFFu;
        if (tid != 0xFFFFFFFFu && p_TracePutsExW) p_TracePutsExW(tid, 0, L"probe");
        DWORD td = (tid != 0xFFFFFFFFu && p_TraceDeregisterW) ? p_TraceDeregisterW(tid) : 999;
        LPWSTR rerr = NULL;
        DWORD r4 = p_RouterGetErrorStringW ? p_RouterGetErrorStringW((a & 1) ? 600u : 99999u, &rerr) : 999;
        int rel = (r4 == NO_ERROR && rerr && rerr[0] != 0);
        if (r4 == NO_ERROR && rerr) LocalFree(rerr);
        LPWSTR br = p_BrandingFormatString ? p_BrandingFormatString((b & 1) ? L"%WINDOWS_SHORT%" : L"PlainText") : NULL;
        int brok = (br != NULL && br[0] != 0);
        if (br) GlobalFree(br);
        BOOL icf = p_IsCatalogFile ? p_IsCatalogFile(NULL, L"C:\\Windows\\System32\\kernel32.dll") : -1;
        HANDLE cat = NULL;
        BOOL c1 = p_CryptCATAdminAcquireContext ? p_CryptCATAdminAcquireContext(&cat, NULL, 0) : -1;
        if (cat && p_CryptCATAdminReleaseContext) p_CryptCATAdminReleaseContext(cat, 0);
        BYTE dver[1556];
        memset(dver, 0, sizeof(dver));
        *(UINT *)dver = 1; /* DRM_CLIENT_VERSION_INFO.uStructVersion */
        HRESULT hdrm = p_DRMGetClientVersion ? p_DRMGetClientVersion(dver) : E_NOTIMPL;
        int m = (D1.m_inetc != NULL) | ((D1.m_fe != NULL) << 1) | ((D1.m_cext != NULL) << 2) |
                ((D1.m_acl != NULL) << 3) | ((D1.m_conn != NULL) << 4);
        snprintf(out, cap, "sat:%d:%lu:%lu:%d:%d:%d:%d:%08lX:%x",
                 tid != 0xFFFFFFFFu, H(td), H(r4), rel, brok, icf ? 1 : 0, c1 ? 1 : 0, H(hdrm), m);
        return;
    }
    case 9: { /* winmm: mmioStringToFOURCCA/W + timeGetDevCaps + timeBegin/EndPeriod + wave devs */
        DWORD f1 = p_mmioStringToFOURCCA ? p_mmioStringToFOURCCA((a & 1) ? "wave" : "RIFF", (b & 1) ? 0x10 : 0) : 0;
        DWORD f2 = p_mmioStringToFOURCCW ? p_mmioStringToFOURCCW((a & 1) ? L"fmt " : L"data", (b & 1) ? 0x10 : 0) : 0;
        S105_TIMECAPS tc = { 0, 0 };
        UINT r1 = p_timeGetDevCaps ? p_timeGetDevCaps(&tc, (c % 3 == 0) ? 2u : (UINT)sizeof(tc)) : 999;
        UINT per = (a % 3 == 0) ? 1u : ((a % 3 == 1) ? 0u : 99999u);
        UINT r2 = p_timeBeginPeriod ? p_timeBeginPeriod(per) : 999;
        UINT r3 = (r2 == 0 && p_timeEndPeriod) ? p_timeEndPeriod(per) : (p_timeEndPeriod ? p_timeEndPeriod(per) : 999);
        UINT ndo = p_waveOutGetNumDevs ? p_waveOutGetNumDevs() : 0;
        UINT ndi = p_waveInGetNumDevs ? p_waveInGetNumDevs() : 0;
        snprintf(out, cap, "mm:%08lX:%08lX:%u:%d:%u:%u:%d:%d", H(f1), H(f2), r1, tc.wPeriodMin > 0, r2, r3, ndo > 0, ndi > 0);
        return;
    }
    }
}

static void fuzz_s105_p3_com_sat(void)
{
    int ok;
    memset(&D1, 0, sizeof(D1));
    GUARD_TRY
    D1.m_url     = LoadLibraryA("urlmon.dll");
    D1.m_wh      = LoadLibraryA("winhttp.dll");
    D1.m_wi      = LoadLibraryA("wininet.dll");
    D1.m_shlw    = LoadLibraryA("shlwapi.dll");
    D1.m_prop    = LoadLibraryA("propsys.dll");
    D1.m_combase = LoadLibraryA("combase.dll");
    D1.m_rpc     = LoadLibraryA("rpcrt4.dll");
    D1.m_xml     = LoadLibraryA("xmllite.dll");
    D1.m_inetc   = LoadLibraryA("inetcomm.dll");
    D1.m_drm     = LoadLibraryA("msdrm.dll");
    D1.m_rtu     = LoadLibraryA("rtutils.dll");
    D1.m_fe      = LoadLibraryA("feclient.dll");
    D1.m_brand   = LoadLibraryA("winbrand.dll");
    D1.m_cext    = LoadLibraryA("cryptext.dll");
    D1.m_acl     = LoadLibraryA("acledit.dll");
    D1.m_cat     = LoadLibraryA("mscat32.dll");
    D1.m_conn    = LoadLibraryA("connect.dll");
    D1.m_winmm   = LoadLibraryA("winmm.dll");

    LOAD(D1.m_url, CreateUri);
    LOAD(D1.m_url, CoInternetParseUrl);
    LOAD(D1.m_url, CoInternetCombineUrl);
    LOAD(D1.m_url, FindMimeFromData);
    LOAD(D1.m_url, IsValidURL);

    LOAD(D1.m_wh, WinHttpCheckPlatform);
    LOAD(D1.m_wh, WinHttpOpen);
    LOAD(D1.m_wh, WinHttpCloseHandle);
    LOAD(D1.m_wh, WinHttpCrackUrl);
    LOAD(D1.m_wh, WinHttpCreateUrl);
    LOAD(D1.m_wh, WinHttpTimeFromSystemTime);
    LOAD(D1.m_wh, WinHttpTimeToSystemTime);

    LOAD(D1.m_wi, InternetOpenW);
    LOAD(D1.m_wi, InternetCloseHandle);
    LOAD(D1.m_wi, InternetCrackUrlW);
    LOAD(D1.m_wi, InternetCanonicalizeUrlW);
    LOAD(D1.m_wi, InternetTimeFromSystemTimeW);
    LOAD(D1.m_wi, InternetTimeToSystemTimeW);

    LOAD(D1.m_shlw, PathCanonicalizeW);
    LOAD(D1.m_shlw, PathCombineW);
    LOAD(D1.m_shlw, PathMatchSpecW);
    LOAD(D1.m_shlw, UrlCanonicalizeW);
    LOAD(D1.m_shlw, UrlEscapeW);
    LOAD(D1.m_shlw, UrlUnescapeW);
    LOAD(D1.m_shlw, HashData);
    LOAD(D1.m_shlw, SHCreateMemStream);

    LOAD(D1.m_prop, PSPropertyKeyFromString);
    LOAD(D1.m_prop, PSStringFromPropertyKey);
    LOAD(D1.m_prop, PSGetPropertyKeyFromName);
    LOAD(D1.m_prop, PSGetNameFromPropertyKey);
    LOAD(D1.m_prop, PropVariantToInt32);
    LOAD(D1.m_prop, PropVariantToStringAlloc);
    LOAD(D1.m_prop, PSCreateMemoryPropertyStore);

    LOAD(D1.m_combase, WindowsCreateString);
    LOAD(D1.m_combase, WindowsGetStringRawBuffer);
    LOAD(D1.m_combase, WindowsGetStringLen);
    LOAD(D1.m_combase, WindowsCompareStringOrdinal);
    LOAD(D1.m_combase, WindowsDuplicateString);
    LOAD(D1.m_combase, WindowsDeleteString);

    LOAD(D1.m_rpc, UuidFromStringW);
    LOAD(D1.m_rpc, UuidToStringW);
    LOAD(D1.m_rpc, RpcStringFreeW);
    LOAD(D1.m_rpc, UuidCompare);
    LOAD(D1.m_rpc, RpcStringBindingComposeW);
    LOAD(D1.m_rpc, RpcStringBindingParseW);
    LOAD(D1.m_rpc, RpcNetworkIsProtseqValidW);

    LOAD(D1.m_xml, CreateXmlReader);
    LOAD(D1.m_xml, CreateXmlWriter);

    LOAD(D1.m_drm,   DRMGetClientVersion);
    LOAD(D1.m_rtu,   TraceRegisterExW);
    LOAD(D1.m_rtu,   TracePutsExW);
    LOAD(D1.m_rtu,   TraceDeregisterW);
    LOAD(D1.m_rtu,   RouterGetErrorStringW);
    LOAD(D1.m_brand, BrandingFormatString);
    LOAD(D1.m_cat,   IsCatalogFile);
    LOAD(D1.m_cat,   CryptCATAdminAcquireContext);
    LOAD(D1.m_cat,   CryptCATAdminReleaseContext);
    LOAD(D1.m_winmm, mmioStringToFOURCCA);
    LOAD(D1.m_winmm, mmioStringToFOURCCW);
    LOAD(D1.m_winmm, timeGetDevCaps);
    LOAD(D1.m_winmm, timeBeginPeriod);
    LOAD(D1.m_winmm, timeEndPeriod);
    LOAD(D1.m_winmm, waveOutGetNumDevs);
    LOAD(D1.m_winmm, waveInGetNumDevs);
    GUARD_END

    ok = (D1.m_url || D1.m_wh || D1.m_shlw || D1.m_rpc || D1.m_xml);
    run_domain("s105_p3_com_sat", 0x1050101ULL, 10, ok, "nodll", d1_step);
}

/* ============================================================================
 * DOMAIN 2: fuzz.s105_ntdll_wineism (200 steps)
 * Deep Win11 26100 oracle targeting #1 Wineism hotspot (ntdll)
 * ============================================================================ */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} S105_USTR;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
} S105_ASTR;

_Static_assert(sizeof(S105_USTR) == (sizeof(void *) == 8 ? 16 : 8), "USTR size");
_Static_assert(sizeof(S105_ASTR) == (sizeof(void *) == 8 ? 16 : 8), "ASTR size");

static LONG    (WINAPI *p_RtlFormatMessage)(LPCWSTR, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, LPWSTR, ULONG, ULONG *);
static LONG    (WINAPI *p_RtlDosPathNameToNtPathName_U_WithStatus)(LPCWSTR, S105_USTR *, PWSTR *, void *);
static ULONG   (WINAPI *p_RtlDetermineDosPathNameType_U)(LPCWSTR);
static LONG    (WINAPI *p_RtlGetFullPathName_UEx)(LPCWSTR, ULONG, LPWSTR, LPWSTR *, ULONG *);
static ULONG   (WINAPI *p_RtlGetFullPathName_U)(LPCWSTR, ULONG, LPWSTR, LPWSTR *);
static LONG    (WINAPI *p_RtlInitUnicodeStringEx)(S105_USTR *, LPCWSTR);
static LONG    (WINAPI *p_RtlAppendUnicodeToString)(S105_USTR *, LPCWSTR);
static LONG    (WINAPI *p_RtlAppendUnicodeStringToString)(S105_USTR *, const S105_USTR *);
static LONG    (WINAPI *p_RtlCompareUnicodeString)(const S105_USTR *, const S105_USTR *, BOOLEAN);
static BOOLEAN (WINAPI *p_RtlEqualUnicodeString)(const S105_USTR *, const S105_USTR *, BOOLEAN);
static BOOLEAN (WINAPI *p_RtlPrefixUnicodeString)(const S105_USTR *, const S105_USTR *, BOOLEAN);
static void    (WINAPI *p_RtlFreeUnicodeString)(S105_USTR *);
static LONG    (WINAPI *p_RtlIntegerToUnicodeString)(ULONG, ULONG, S105_USTR *);
static LONG    (WINAPI *p_RtlUnicodeStringToInteger)(const S105_USTR *, ULONG, ULONG *);
static LONG    (WINAPI *p_RtlInt64ToUnicodeString)(ULONGLONG, ULONG, S105_USTR *);
static LONG    (WINAPI *p_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static LONG    (WINAPI *p_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static LONG    (WINAPI *p_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static LONG    (WINAPI *p_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
static LONG    (WINAPI *p_RtlCreateEnvironmentEx)(void *, void **, ULONG);
static LONG    (WINAPI *p_RtlSetEnvironmentVar)(void **, LPCWSTR, SIZE_T, LPCWSTR, SIZE_T);
static LONG    (WINAPI *p_RtlQueryEnvironmentVariable)(void *, LPCWSTR, SIZE_T, LPWSTR, SIZE_T, SIZE_T *);
static LONG    (WINAPI *p_RtlDestroyEnvironment)(void *);
static void    (WINAPI *p_RtlInitializeSRWLock)(void *);
static void    (WINAPI *p_RtlAcquireSRWLockExclusive)(void *);
static BOOLEAN (WINAPI *p_RtlTryAcquireSRWLockExclusive)(void *);
static void    (WINAPI *p_RtlReleaseSRWLockExclusive)(void *);
static void    (WINAPI *p_RtlAcquireSRWLockShared)(void *);
static BOOLEAN (WINAPI *p_RtlTryAcquireSRWLockShared)(void *);
static void    (WINAPI *p_RtlReleaseSRWLockShared)(void *);
static void    (WINAPI *p_RtlInitializeConditionVariable)(void *);
static void    (WINAPI *p_RtlWakeConditionVariable)(void *);
static void    (WINAPI *p_RtlWakeAllConditionVariable)(void *);
static LONG    (WINAPI *p_RtlSleepConditionVariableSRW)(void *, void *, const LARGE_INTEGER *, ULONG);
static LONG    (WINAPI *p_LdrGetDllHandleEx)(ULONG, LPCWSTR, PULONG, const S105_USTR *, HMODULE *);
static LONG    (WINAPI *p_LdrGetProcedureAddressEx)(HMODULE, const S105_ASTR *, ULONG, void **, ULONG);

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* RtlFormatMessage */
        static const WCHAR *fmts[] = {
            L"val=%1!s! num=%2!u! %% %nend",
            L"plain text %1",
            L"%2!u! then %1!s!",
            L""
        };
        ULONG_PTR args[2];
        args[0] = (ULONG_PTR)L"alpha";
        args[1] = (ULONG_PTR)42u;
        WCHAR buf[128];
        memset(buf, 0, sizeof(buf));
        ULONG retlen = 0;
        ULONG bufsz = (b % 4 == 0) ? 8u : 128u;
        BOOLEAN ign = (BOOLEAN)(c & 1);
        LONG st = p_RtlFormatMessage ? p_RtlFormatMessage(fmts[a % 4], 0, ign, FALSE, TRUE, args, buf, bufsz, &retlen) : -1;
        size_t wlen = (st == 0) ? wcsnlen(buf, 128) : 0;
        snprintf(out, cap, "rfm:%08lX:%lu:%zu:%04X", H(st), H(retlen), wlen, (unsigned)(wlen ? buf[0] : 0));
        return;
    }
    case 1: { /* RtlDosPathNameToNtPathName_U_WithStatus + RtlDetermineDosPathNameType_U */
        static const WCHAR *paths[] = {
            L"C:\\Windows\\System32\\..\\kernel32.dll",
            L"\\\\server\\share\\dir\\file.txt",
            L"\\\\.\\NUL",
            L"\\\\?\\C:\\foo\\..\\bar",
            L"C:\\a\\b\\...",
            L"C:rel.txt",
            L"\\rootrel\\x",
            L""
        };
        const WCHAR *p = paths[a % 8];
        ULONG ptype = p_RtlDetermineDosPathNameType_U ? p_RtlDetermineDosPathNameType_U(p) : 999u;
        S105_USTR nt;
        memset(&nt, 0, sizeof(nt));
        PWSTR part = NULL;
        LONG st = p_RtlDosPathNameToNtPathName_U_WithStatus ? p_RtlDosPathNameToNtPathName_U_WithStatus(p, &nt, &part, NULL) : -1;
        int has_prefix = (st == 0 && nt.Buffer && nt.Length >= 8 && wcsncmp(nt.Buffer, L"\\??\\", 4) == 0);
        int has_part = (st == 0 && part != NULL);
        /* For drive-rel/root-rel (idx 5,6), CWD length can vary by runner; normalize length to >0. */
        int norm_len = (a % 8 == 5 || a % 8 == 6) ? (nt.Length > 0) : (int)nt.Length;
        if (st == 0 && nt.Buffer && p_RtlFreeUnicodeString) p_RtlFreeUnicodeString(&nt);
        snprintf(out, cap, "d2nt:%lu:%08lX:%d:%d:%d", H(ptype), H(st), norm_len, has_prefix, has_part);
        return;
    }
    case 2: { /* RtlGetFullPathName_UEx + RtlGetFullPathName_U */
        static const WCHAR *paths[] = {
            L"C:\\a\\b\\..\\c\\file.txt",
            L"C:\\dir\\sub\\.",
            L"\\\\?\\C:\\a\\..\\b",
            L"\\\\srv\\shr\\x\\..\\y",
            L"C:\\trailing   ",
            L""
        };
        const WCHAR *p = paths[a % 6];
        WCHAR buf1[128], buf2[128];
        memset(buf1, 0, sizeof(buf1)); memset(buf2, 0, sizeof(buf2));
        LPWSTR fp1 = NULL, fp2 = NULL;
        ULONG req = 0;
        ULONG sz = (b % 3 == 0) ? 8u : (ULONG)sizeof(buf1);
        LONG st = p_RtlGetFullPathName_UEx ? p_RtlGetFullPathName_UEx(p, sz, buf1, &fp1, &req) : -1;
        ULONG r2 = p_RtlGetFullPathName_U ? p_RtlGetFullPathName_U(p, sz, buf2, &fp2) : 0xFFFFFFFFu;
        int fp_off = (st == 0 && fp1 && fp1 >= buf1 && fp1 < buf1 + 128) ? (int)(fp1 - buf1) : -1;
        snprintf(out, cap, "gfp:%08lX:%lu:%lu:%d:%d", H(st), H(req), H(r2), fp_off, fp2 != NULL);
        return;
    }
    case 3: { /* RtlInitUnicodeStringEx + RtlAppendUnicode* + RtlCompare/Equal/PrefixUnicodeString */
        WCHAR storage[12];
        memset(storage, 0, sizeof(storage));
        S105_USTR u1 = { 0, (USHORT)((b % 3 == 0) ? 10 : sizeof(storage)), storage };
        S105_USTR u2, u3;
        memset(&u2, 0, sizeof(u2)); memset(&u3, 0, sizeof(u3));
        LONG s1 = p_RtlInitUnicodeStringEx ? p_RtlInitUnicodeStringEx(&u2, (a & 1) ? L"Hello" : NULL) : -1;
        LONG s2 = p_RtlInitUnicodeStringEx ? p_RtlInitUnicodeStringEx(&u3, L"helloWorld") : -1;
        LONG s3 = p_RtlAppendUnicodeToString ? p_RtlAppendUnicodeToString(&u1, L"Hel") : -1;
        LONG s4 = p_RtlAppendUnicodeStringToString ? p_RtlAppendUnicodeStringToString(&u1, &u2) : -1;
        LONG cmp = p_RtlCompareUnicodeString ? p_RtlCompareUnicodeString(&u2, &u3, (BOOLEAN)(c & 1)) : 99;
        int cmp_sign = (cmp < 0) ? -1 : ((cmp > 0) ? 1 : 0);
        BOOLEAN eq = p_RtlEqualUnicodeString ? p_RtlEqualUnicodeString(&u2, &u2, TRUE) : 0;
        BOOLEAN pre = p_RtlPrefixUnicodeString ? p_RtlPrefixUnicodeString(&u2, &u3, (BOOLEAN)(c & 1)) : 0;
        snprintf(out, cap, "ustr:%08lX:%08lX:%08lX:%08lX:%u:%d:%d:%d",
                 H(s1), H(s2), H(s3), H(s4), (unsigned)u1.Length, cmp_sign, eq ? 1 : 0, pre ? 1 : 0);
        return;
    }
    case 4: { /* RtlIntegerToUnicodeString + RtlUnicodeStringToInteger + RtlInt64ToUnicodeString */
        static const ULONG bases[] = { 0, 2, 8, 10, 16, 1, 36 };
        static const WCHAR *strs[] = { L"12345", L"  0x1A", L"0b1011", L"0o77", L"-1", L"+42", L"xyz", L"" };
        WCHAR buf[40];
        memset(buf, 0, sizeof(buf));
        S105_USTR out_u = { 0, (USHORT)((c % 4 == 0) ? 4 : sizeof(buf)), buf };
        ULONG base = bases[a % 7];
        LONG s1 = p_RtlIntegerToUnicodeString ? p_RtlIntegerToUnicodeString(0x1234u + (b % 17u), base, &out_u) : -1;
        S105_USTR in_u;
        memset(&in_u, 0, sizeof(in_u));
        if (p_RtlInitUnicodeStringEx) p_RtlInitUnicodeStringEx(&in_u, strs[b % 8]);
        ULONG parsed = 0xDEADBEEFu;
        LONG s2 = p_RtlUnicodeStringToInteger ? p_RtlUnicodeStringToInteger(&in_u, bases[c % 5], &parsed) : -1;
        WCHAR b64[48];
        memset(b64, 0, sizeof(b64));
        S105_USTR u64 = { 0, (USHORT)sizeof(b64), b64 };
        LONG s3 = p_RtlInt64ToUnicodeString ? p_RtlInt64ToUnicodeString(0x123456789ABCDEF0ULL, (a & 1) ? 16u : 10u, &u64) : -1;
        snprintf(out, cap, "rint:%08lX:%u:%08lX:%08lX:%08lX:%u",
                 H(s1), (unsigned)out_u.Length, H(s2), H(parsed), H(s3), (unsigned)u64.Length);
        return;
    }
    case 5: { /* NtQueryInformationProcess */
        static const ULONG cls[] = { 0 /* Basic */, 7 /* DebugPort */, 20 /* HandleCount */, 26 /* Wow64 */, 27 /* ImageFileName */, 29 /* BreakOnTerm */, 31 /* DebugFlags */, 999 };
        ULONG ic = cls[a % 8];
        BYTE buf[512];
        memset(buf, 0, sizeof(buf));
        ULONG rlen = 0;
        ULONG sz = (b % 4 == 0) ? 2u : (ULONG)((ic == 0) ? (sizeof(void *) * 6) : ((ic == 7 || ic == 26) ? sizeof(void *) : ((ic == 27) ? sizeof(buf) : 4u)));
        HANDLE hp = (c % 7 == 0) ? (HANDLE)(uintptr_t)0xBAD0 : GetCurrentProcess();
        LONG st = p_NtQueryInformationProcess ? p_NtQueryInformationProcess(hp, ic, buf, sz, &rlen) : -1;
        /* Normalize variable sizes/lengths for ImageFileName (class 27) */
        ULONG norm_rl = (ic == 27) ? (rlen > 0 ? 1u : 0u) : rlen;
        snprintf(out, cap, "qip:%lu:%lu:%08lX:%lu", H(ic), H(sz), H(st), H(norm_rl));
        return;
    }
    case 6: { /* NtQueryInformationThread + NtQueryObject */
        static const ULONG tcls[] = { 0 /* Basic */, 1 /* Times */, 9 /* StartAddr */, 16 /* IsIoPending */, 999 };
        ULONG tc = tcls[a % 5];
        BYTE tbuf[64];
        memset(tbuf, 0, sizeof(tbuf));
        ULONG trl = 0;
        ULONG tsz = (b % 4 == 0) ? 2u : (ULONG)((tc == 0) ? (sizeof(void *) * 4 + 16) : ((tc == 1) ? 32u : ((tc == 9) ? sizeof(void *) : 4u)));
        LONG st1 = p_NtQueryInformationThread ? p_NtQueryInformationThread(GetCurrentThread(), tc, tbuf, tsz, &trl) : -1;

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        BYTE obuf[256];
        memset(obuf, 0, sizeof(obuf));
        ULONG orl = 0;
        ULONG oc = c % 4; /* 0=Basic, 1=Name, 2=Type, 3=Invalid */
        ULONG osz = (b % 3 == 0) ? 4u : (ULONG)((oc == 0) ? 56u : sizeof(obuf));
        LONG st2 = p_NtQueryObject ? p_NtQueryObject((a % 9 == 0) ? (HANDLE)(uintptr_t)0xBAD0 : ev, (oc == 3) ? 99u : oc, obuf, osz, &orl) : -1;
        if (ev) CloseHandle(ev);
        ULONG norm_orl = (oc == 2) ? (orl > 0 ? 1u : 0u) : orl;
        snprintf(out, cap, "qto:%lu:%08lX:%lu:%lu:%08lX:%lu", H(tc), H(st1), H(trl), H(oc), H(st2), H(norm_orl));
        return;
    }
    case 7: { /* NtQuerySystemInformation */
        static const ULONG scls[] = { 0 /* Basic */, 1 /* Proc */, 3 /* TimeOfDay */, 50 /* RangeStart */, 999 };
        ULONG sc = scls[a % 5];
        BYTE sbuf[256];
        memset(sbuf, 0, sizeof(sbuf));
        ULONG srl = 0;
        ULONG ssz = (b % 3 == 0) ? 4u : (ULONG)((sc == 0) ? (sizeof(void *) == 8 ? 64u : 44u) : ((sc == 1) ? 12u : ((sc == 3) ? 48u : sizeof(void *))));
        LONG st = p_NtQuerySystemInformation ? p_NtQuerySystemInformation(sc, sbuf, ssz, &srl) : -1;
        snprintf(out, cap, "qsi:%lu:%lu:%08lX:%lu", H(sc), H(ssz), H(st), H(srl));
        return;
    }
    case 8: { /* RtlCreateEnvironmentEx + RtlSetEnvironmentVar + RtlQueryEnvironmentVariable + RtlDestroyEnvironment */
        if (!p_RtlCreateEnvironmentEx || !p_RtlSetEnvironmentVar || !p_RtlQueryEnvironmentVariable || !p_RtlDestroyEnvironment) {
            snprintf(out, cap, "noenv");
            return;
        }
        void *env = NULL;
        LONG s1 = p_RtlCreateEnvironmentEx(NULL, &env, 0);
        LONG s2 = -1, s3 = -1, s4 = -1, s5 = -1;
        SIZE_T rl1 = 0, rl2 = 0;
        int match = 0;
        if (s1 == 0 && env) {
            s2 = p_RtlSetEnvironmentVar(&env, L"TITANIA_K", 9, L"Value105", 8);
            WCHAR vb[32];
            memset(vb, 0, sizeof(vb));
            SIZE_T qsz = (a % 3 == 0) ? 3u : 32u;
            s3 = p_RtlQueryEnvironmentVariable(env, (b & 1) ? L"titania_k" : L"TITANIA_K", 9, vb, qsz, &rl1);
            if (s3 == 0 && wcscmp(vb, L"Value105") == 0) match = 1;
            s4 = p_RtlSetEnvironmentVar(&env, L"TITANIA_K", 9, NULL, 0); /* delete */
            s5 = p_RtlQueryEnvironmentVariable(env, L"TITANIA_K", 9, vb, 32, &rl2);
            p_RtlDestroyEnvironment(env);
        }
        snprintf(out, cap, "renv:%08lX:%08lX:%08lX:%lu:%d:%08lX:%08lX", H(s1), H(s2), H(s3), H(rl1), match, H(s4), H(s5));
        return;
    }
    case 9: { /* Rtl SRWLock + CondVar (timeout=0) + LdrGetDllHandleEx + LdrGetProcedureAddressEx */
        void *srw = NULL, *cv = NULL;
        int try1 = -1, try2 = -1, try3 = -1;
        LONG slp = -1;
        if (p_RtlInitializeSRWLock && p_RtlAcquireSRWLockExclusive && p_RtlTryAcquireSRWLockExclusive &&
            p_RtlReleaseSRWLockExclusive && p_RtlAcquireSRWLockShared && p_RtlTryAcquireSRWLockShared &&
            p_RtlReleaseSRWLockShared) {
            p_RtlInitializeSRWLock(&srw);
            p_RtlAcquireSRWLockExclusive(&srw);
            try1 = p_RtlTryAcquireSRWLockExclusive(&srw) ? 1 : 0;
            try2 = p_RtlTryAcquireSRWLockShared(&srw) ? 1 : 0;
            if (p_RtlInitializeConditionVariable && p_RtlSleepConditionVariableSRW && p_RtlWakeConditionVariable) {
                LARGE_INTEGER z = { { 0, 0 } };
                p_RtlInitializeConditionVariable(&cv);
                p_RtlWakeConditionVariable(&cv);
                slp = p_RtlSleepConditionVariableSRW(&cv, &srw, &z, 0);
            }
            p_RtlReleaseSRWLockExclusive(&srw);
            p_RtlAcquireSRWLockShared(&srw);
            try3 = p_RtlTryAcquireSRWLockShared(&srw) ? 1 : 0;
            if (try3 == 1) p_RtlReleaseSRWLockShared(&srw);
            p_RtlReleaseSRWLockShared(&srw);
        }
        S105_USTR dn;
        memset(&dn, 0, sizeof(dn));
        if (p_RtlInitUnicodeStringEx) p_RtlInitUnicodeStringEx(&dn, (a & 1) ? L"kernel32.dll" : L"nosuch105.dll");
        HMODULE hm = NULL;
        LONG ls1 = p_LdrGetDllHandleEx ? p_LdrGetDllHandleEx(2 /* UNCHANGED_REFCOUNT */, NULL, NULL, &dn, &hm) : -1;
        S105_ASTR pn;
        const char *fn = (b & 1) ? "GetCurrentProcessId" : "NoSuchProc105";
        pn.Length = (USHORT)strlen(fn);
        pn.MaximumLength = (USHORT)(pn.Length + 1);
        pn.Buffer = (PCHAR)fn;
        void *proc = NULL;
        LONG ls2 = (hm && p_LdrGetProcedureAddressEx) ? p_LdrGetProcedureAddressEx(hm, &pn, 0, &proc, 0) : -1;
        snprintf(out, cap, "srwl:%d:%d:%d:%08lX:%08lX:%d:%08lX:%d", try1, try2, try3, H(slp), H(ls1), hm != NULL, H(ls2), proc != NULL);
        return;
    }
    }
}

static void fuzz_s105_ntdll_wineism(void)
{
    LOAD(g_ntdll, RtlFormatMessage);
    LOAD(g_ntdll, RtlDosPathNameToNtPathName_U_WithStatus);
    LOAD(g_ntdll, RtlDetermineDosPathNameType_U);
    LOAD(g_ntdll, RtlGetFullPathName_UEx);
    LOAD(g_ntdll, RtlGetFullPathName_U);
    LOAD(g_ntdll, RtlInitUnicodeStringEx);
    LOAD(g_ntdll, RtlAppendUnicodeToString);
    LOAD(g_ntdll, RtlAppendUnicodeStringToString);
    LOAD(g_ntdll, RtlCompareUnicodeString);
    LOAD(g_ntdll, RtlEqualUnicodeString);
    LOAD(g_ntdll, RtlPrefixUnicodeString);
    LOAD(g_ntdll, RtlFreeUnicodeString);
    LOAD(g_ntdll, RtlIntegerToUnicodeString);
    LOAD(g_ntdll, RtlUnicodeStringToInteger);
    LOAD(g_ntdll, RtlInt64ToUnicodeString);
    LOAD(g_ntdll, NtQueryInformationProcess);
    LOAD(g_ntdll, NtQueryInformationThread);
    LOAD(g_ntdll, NtQueryObject);
    LOAD(g_ntdll, NtQuerySystemInformation);
    LOAD(g_ntdll, RtlCreateEnvironmentEx);
    LOAD(g_ntdll, RtlSetEnvironmentVar);
    LOAD(g_ntdll, RtlQueryEnvironmentVariable);
    LOAD(g_ntdll, RtlDestroyEnvironment);
    LOAD(g_ntdll, RtlInitializeSRWLock);
    LOAD(g_ntdll, RtlAcquireSRWLockExclusive);
    LOAD(g_ntdll, RtlTryAcquireSRWLockExclusive);
    LOAD(g_ntdll, RtlReleaseSRWLockExclusive);
    LOAD(g_ntdll, RtlAcquireSRWLockShared);
    LOAD(g_ntdll, RtlTryAcquireSRWLockShared);
    LOAD(g_ntdll, RtlReleaseSRWLockShared);
    LOAD(g_ntdll, RtlInitializeConditionVariable);
    LOAD(g_ntdll, RtlWakeConditionVariable);
    LOAD(g_ntdll, RtlWakeAllConditionVariable);
    LOAD(g_ntdll, RtlSleepConditionVariableSRW);
    LOAD(g_ntdll, LdrGetDllHandleEx);
    LOAD(g_ntdll, LdrGetProcedureAddressEx);

    run_domain("s105_ntdll_wineism", 0x1050202ULL, 10, g_ntdll != NULL, "nontdll", d2_step);
}

/* ============================================================================
 * DOMAIN 3: fuzz.s105_secur32_dbghelp (200 steps)
 * secur32/sspicli/kerberos/schannel/msv1_0 + dbghelp
 * ============================================================================ */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
} S105_LSASTR;

static struct {
    HMODULE m_sec;
    HMODULE m_krb;
    HMODULE m_sch;
    HMODULE m_msv;
    HMODULE m_dbg;
} D3;

/* secur32 / sspicli */
static SECURITY_STATUS (SEC_ENTRY *p_EnumerateSecurityPackagesW)(unsigned long *, PSecPkgInfoW *);
static SECURITY_STATUS (SEC_ENTRY *p_QuerySecurityPackageInfoW)(LPCWSTR, PSecPkgInfoW *);
static SECURITY_STATUS (SEC_ENTRY *p_FreeContextBuffer)(PVOID);
static SECURITY_STATUS (SEC_ENTRY *p_AcquireCredentialsHandleW)(LPCWSTR, LPCWSTR, unsigned long, void *, void *, SEC_GET_KEY_FN, void *, PCredHandle, PTimeStamp);
static SECURITY_STATUS (SEC_ENTRY *p_QueryCredentialsAttributesW)(PCredHandle, unsigned long, void *);
static SECURITY_STATUS (SEC_ENTRY *p_FreeCredentialsHandle)(PCredHandle);
static SECURITY_STATUS (SEC_ENTRY *p_InitializeSecurityContextW)(PCredHandle, PCtxtHandle, LPCWSTR, unsigned long, unsigned long, unsigned long, PSecBufferDesc, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long *, PTimeStamp);
static SECURITY_STATUS (SEC_ENTRY *p_AcceptSecurityContext)(PCredHandle, PCtxtHandle, PSecBufferDesc, unsigned long, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long *, PTimeStamp);
static SECURITY_STATUS (SEC_ENTRY *p_QueryContextAttributesW)(PCtxtHandle, unsigned long, void *);
static SECURITY_STATUS (SEC_ENTRY *p_DeleteSecurityContext)(PCtxtHandle);
static SECURITY_STATUS (SEC_ENTRY *p_MakeSignature)(PCtxtHandle, unsigned long, PSecBufferDesc, unsigned long);
static SECURITY_STATUS (SEC_ENTRY *p_VerifySignature)(PCtxtHandle, PSecBufferDesc, unsigned long, unsigned long *);
static SECURITY_STATUS (SEC_ENTRY *p_EncryptMessage)(PCtxtHandle, unsigned long, PSecBufferDesc, unsigned long);
static SECURITY_STATUS (SEC_ENTRY *p_DecryptMessage)(PCtxtHandle, PSecBufferDesc, unsigned long, unsigned long *);
static BOOLEAN         (WINAPI *p_GetUserNameExW)(int, LPWSTR, PULONG);
static LONG            (WINAPI *p_LsaConnectUntrusted)(PHANDLE);
static LONG            (WINAPI *p_LsaLookupAuthenticationPackage)(HANDLE, S105_LSASTR *, PULONG);
static LONG            (WINAPI *p_LsaDeregisterLogonProcess)(HANDLE);

/* dbghelp */
static DWORD   (WINAPI *p_SymGetOptions)(void);
static DWORD   (WINAPI *p_SymSetOptions)(DWORD);
static BOOL    (WINAPI *p_SymInitializeW)(HANDLE, PCWSTR, BOOL);
static BOOL    (WINAPI *p_SymCleanup)(HANDLE);
static BOOL    (WINAPI *p_SymGetSearchPathW)(HANDLE, PWSTR, DWORD);
static BOOL    (WINAPI *p_SymSetSearchPathW)(HANDLE, PCWSTR);
static DWORD   (WINAPI *p_UnDecorateSymbolName)(PCSTR, PSTR, DWORD, DWORD);
static DWORD   (WINAPI *p_UnDecorateSymbolNameW)(PCWSTR, PWSTR, DWORD, DWORD);
static PIMAGE_NT_HEADERS (WINAPI *p_ImageNtHeader)(PVOID);
static PIMAGE_SECTION_HEADER (WINAPI *p_ImageRvaToSection)(PIMAGE_NT_HEADERS, PVOID, ULONG);
static PVOID   (WINAPI *p_ImageRvaToVa)(PIMAGE_NT_HEADERS, PVOID, ULONG, PIMAGE_SECTION_HEADER *);
static PVOID   (WINAPI *p_ImageDirectoryEntryToDataEx)(PVOID, BOOLEAN, USHORT, PULONG, PIMAGE_SECTION_HEADER *);
static BOOL    (WINAPI *p_SymMatchStringA)(PCSTR, PCSTR, BOOL);
static BOOL    (WINAPI *p_SymMatchStringW)(PCWSTR, PCWSTR, BOOL);
static BOOL    (WINAPI *p_SymMatchFileNameW)(PCWSTR, PCWSTR, PWSTR *, PWSTR *);
static DWORD64 (WINAPI *p_SymLoadModuleExW)(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64, DWORD, PMODLOAD_DATA, DWORD);
static BOOL    (WINAPI *p_SymAddSymbolW)(HANDLE, ULONG64, PCWSTR, DWORD64, DWORD, DWORD);
static BOOL    (WINAPI *p_SymFromAddrW)(HANDLE, DWORD64, PDWORD64, PSYMBOL_INFOW);
static BOOL    (WINAPI *p_SymFromNameW)(HANDLE, PCWSTR, PSYMBOL_INFOW);
static BOOL    (WINAPI *p_SymUnloadModule64)(HANDLE, DWORD64);
static BOOL    (WINAPI *p_SymGetModuleInfoW64)(HANDLE, DWORD64, PIMAGEHLP_MODULEW64);

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* EnumerateSecurityPackagesW + QuerySecurityPackageInfoW */
        unsigned long npkg = 0;
        PSecPkgInfoW pkgs = NULL;
        SECURITY_STATUS s1 = p_EnumerateSecurityPackagesW ? p_EnumerateSecurityPackagesW(&npkg, &pkgs) : SEC_E_UNSUPPORTED_FUNCTION;
        if (pkgs && p_FreeContextBuffer) p_FreeContextBuffer(pkgs);
        static WCHAR p0[] = L"NTLM", p1[] = L"Negotiate", p2[] = L"Kerberos", p3[] = L"Microsoft Unified Security Protocol Provider", p4[] = L"NoSuchPkg105";
        WCHAR *pn = (a % 5 == 0) ? p0 : ((a % 5 == 1) ? p1 : ((a % 5 == 2) ? p2 : ((a % 5 == 3) ? p3 : p4)));
        PSecPkgInfoW info = NULL;
        SECURITY_STATUS s2 = p_QuerySecurityPackageInfoW ? p_QuerySecurityPackageInfoW(pn, &info) : SEC_E_UNSUPPORTED_FUNCTION;
        ULONG ver = 0, rpc = 0;
        int tokok = 0;
        if (s2 == SEC_E_OK && info) {
            ver = info->wVersion;
            rpc = info->wRPCID;
            tokok = (info->cbMaxToken > 0);
            if (p_FreeContextBuffer) p_FreeContextBuffer(info);
        }
        snprintf(out, cap, "spkg:%08lX:%d:%08lX:%lu:%lu:%d", H(s1), npkg > 0, H(s2), H(ver), H(rpc), tokok);
        return;
    }
    case 1: { /* AcquireCredentialsHandleW + QueryCredentialsAttributesW + FreeCredentialsHandle */
        static WCHAR p0[] = L"NTLM", p1[] = L"Negotiate", p2[] = L"Microsoft Unified Security Protocol Provider", p3[] = L"NoSuchPkg105";
        WCHAR *pn = (a % 4 == 0) ? p0 : ((a % 4 == 1) ? p1 : ((a % 4 == 2) ? p2 : p3));
        unsigned long use = (b % 3 == 0) ? SECPKG_CRED_OUTBOUND : ((b % 3 == 1) ? SECPKG_CRED_INBOUND : SECPKG_CRED_BOTH);
        SCHANNEL_CRED sc;
        memset(&sc, 0, sizeof(sc));
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        void *auth = (a % 4 == 2) ? (void *)&sc : NULL;
        CredHandle cred;
        TimeStamp exp;
        SecInvalidateHandle(&cred);
        memset(&exp, 0, sizeof(exp));
        SECURITY_STATUS s1 = p_AcquireCredentialsHandleW ? p_AcquireCredentialsHandleW(NULL, pn, use, NULL, auth, NULL, NULL, &cred, &exp) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s2 = SEC_E_INVALID_HANDLE;
        int nmok = 0;
        if (s1 == SEC_E_OK) {
            SecPkgCredentials_NamesW names;
            memset(&names, 0, sizeof(names));
            s2 = p_QueryCredentialsAttributesW ? p_QueryCredentialsAttributesW(&cred, (c & 1) ? SECPKG_CRED_ATTR_NAMES : 999u, &names) : SEC_E_UNSUPPORTED_FUNCTION;
            if (s2 == SEC_E_OK && names.sUserName) {
                nmok = (names.sUserName[0] != 0);
                if (p_FreeContextBuffer) p_FreeContextBuffer(names.sUserName);
            }
            if (p_FreeCredentialsHandle) p_FreeCredentialsHandle(&cred);
        }
        snprintf(out, cap, "cred:%08lX:%08lX:%d", H(s1), H(s2), nmok);
        return;
    }
    case 2: { /* NTLM loopback Type-1 -> Type-2 handshake + QueryContextAttributesW */
        if (!p_AcquireCredentialsHandleW || !p_InitializeSecurityContextW || !p_AcceptSecurityContext) {
            snprintf(out, cap, "nossl");
            return;
        }
        WCHAR ntlm[] = L"NTLM";
        CredHandle cc, sc;
        TimeStamp exp;
        SecInvalidateHandle(&cc); SecInvalidateHandle(&sc);
        SECURITY_STATUS r1 = p_AcquireCredentialsHandleW(NULL, ntlm, SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &cc, &exp);
        SECURITY_STATUS r2 = p_AcquireCredentialsHandleW(NULL, ntlm, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &exp);
        CtxtHandle cctx, sctx;
        SecInvalidateHandle(&cctx); SecInvalidateHandle(&sctx);
        SecBuffer ob1 = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc obd1 = { SECBUFFER_VERSION, 1, &ob1 };
        unsigned long cattr = 0, sattr = 0;
        SECURITY_STATUS r3 = SEC_E_INVALID_HANDLE, r4 = SEC_E_INVALID_HANDLE, r5 = SEC_E_INVALID_HANDLE;
        int t1ok = 0, t2ok = 0, szok = 0;
        if (r1 == SEC_E_OK) {
            r3 = p_InitializeSecurityContextW(&cc, NULL, (a & 1) ? NULL : L"localhost",
                                              ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY,
                                              0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &obd1, &cattr, &exp);
            t1ok = (ob1.cbBuffer > 0 && ob1.pvBuffer != NULL);
        }
        SecBuffer ob2 = { 0, SECBUFFER_TOKEN, NULL };
        SecBufferDesc obd2 = { SECBUFFER_VERSION, 1, &ob2 };
        if (r2 == SEC_E_OK && t1ok) {
            r4 = p_AcceptSecurityContext(&sc, NULL, &obd1, ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY,
                                         SECURITY_NATIVE_DREP, &sctx, &obd2, &sattr, &exp);
            t2ok = (ob2.cbBuffer > 0 && ob2.pvBuffer != NULL);
            if (SecIsValidHandle(&sctx) && p_QueryContextAttributesW) {
                SecPkgContext_Sizes sz;
                memset(&sz, 0, sizeof(sz));
                r5 = p_QueryContextAttributesW(&sctx, SECPKG_ATTR_SIZES, &sz);
                szok = (r5 == SEC_E_OK && sz.cbMaxToken > 0);
            }
        }
        if (ob1.pvBuffer && p_FreeContextBuffer) p_FreeContextBuffer(ob1.pvBuffer);
        if (ob2.pvBuffer && p_FreeContextBuffer) p_FreeContextBuffer(ob2.pvBuffer);
        if (SecIsValidHandle(&cctx) && p_DeleteSecurityContext) p_DeleteSecurityContext(&cctx);
        if (SecIsValidHandle(&sctx) && p_DeleteSecurityContext) p_DeleteSecurityContext(&sctx);
        if (SecIsValidHandle(&cc) && p_FreeCredentialsHandle) p_FreeCredentialsHandle(&cc);
        if (SecIsValidHandle(&sc) && p_FreeCredentialsHandle) p_FreeCredentialsHandle(&sc);
        snprintf(out, cap, "ntlm:%08lX:%08lX:%08lX:%d:%08lX:%d:%08lX:%d", H(r1), H(r2), H(r3), t1ok, H(r4), t2ok, H(r5), szok);
        return;
    }
    case 3: { /* MakeSignature/VerifySignature/EncryptMessage/DecryptMessage invalid-handle & desc edge cases */
        CtxtHandle bad;
        SecInvalidateHandle(&bad);
        BYTE data[16] = "titania105data!";
        BYTE tok[32];
        memset(tok, 0, sizeof(tok));
        SecBuffer bufs[2];
        bufs[0].cbBuffer = 16; bufs[0].BufferType = SECBUFFER_DATA; bufs[0].pvBuffer = data;
        bufs[1].cbBuffer = 32; bufs[1].BufferType = (a & 1) ? SECBUFFER_TOKEN : SECBUFFER_EMPTY; bufs[1].pvBuffer = tok;
        SecBufferDesc desc = { (b & 1) ? SECBUFFER_VERSION : 99u, 2, bufs };
        ULONG qop = 0;
        SECURITY_STATUS s1 = p_MakeSignature ? p_MakeSignature(&bad, 0, &desc, 0) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s2 = p_VerifySignature ? p_VerifySignature(&bad, &desc, 0, &qop) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s3 = p_EncryptMessage ? p_EncryptMessage(&bad, 0, &desc, 0) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s4 = p_DecryptMessage ? p_DecryptMessage(&bad, &desc, 0, &qop) : SEC_E_UNSUPPORTED_FUNCTION;
        snprintf(out, cap, "sig:%08lX:%08lX:%08lX:%08lX", H(s1), H(s2), H(s3), H(s4));
        return;
    }
    case 4: { /* GetUserNameExW + LsaConnectUntrusted + LsaLookupAuthenticationPackage + provider DLLs */
        WCHAR un[128];
        memset(un, 0, sizeof(un));
        ULONG ulen = (a % 3 == 0) ? 0u : ((a % 3 == 1) ? 2u : 128u);
        int fmt = (b % 3 == 0) ? 2 /* NameSamCompatible */ : ((b % 3 == 1) ? 0 /* NameUnknown */ : 99);
        SetLastError(0);
        BOOLEAN ur = p_GetUserNameExW ? p_GetUserNameExW(fmt, (ulen == 0) ? NULL : un, &ulen) : 0;
        DWORD uerr = GetLastError();
        HANDLE lsa = NULL;
        LONG ls1 = p_LsaConnectUntrusted ? p_LsaConnectUntrusted(&lsa) : -1;
        static const char *ap[] = { "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", "Kerberos", "Negotiate", "NoSuchAuth105" };
        const char *an = ap[c % 4];
        S105_LSASTR lstr = { (USHORT)strlen(an), (USHORT)(strlen(an) + 1), (PCHAR)an };
        ULONG pkgid = 0;
        LONG ls2 = (ls1 == 0 && lsa && p_LsaLookupAuthenticationPackage) ? p_LsaLookupAuthenticationPackage(lsa, &lstr, &pkgid) : -1;
        if (lsa && p_LsaDeregisterLogonProcess) p_LsaDeregisterLogonProcess(lsa);
        int dlls = (D3.m_krb != NULL) | ((D3.m_sch != NULL) << 1) | ((D3.m_msv != NULL) << 2);
        snprintf(out, cap, "lsa:%d:%lu:%d:%08lX:%08lX:%d:%x", ur ? 1 : 0, H(uerr), ulen > 0, H(ls1), H(ls2), pkgid > 0, dlls);
        return;
    }
    case 5: { /* dbghelp: SymGetOptions/SymSetOptions + SymInitializeW/SymCleanup + SearchPathW */
        if (!p_SymGetOptions || !p_SymSetOptions || !p_SymInitializeW || !p_SymCleanup) {
            snprintf(out, cap, "nodbg");
            return;
        }
        DWORD orig = p_SymGetOptions();
        DWORD prev = p_SymSetOptions(orig | SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
        HANDLE hp = (HANDLE)(uintptr_t)(0x10500001u + (a % 7u));
        BOOL r1 = p_SymInitializeW(hp, L"C:\\Symbols105", FALSE);
        WCHAR sp[128] = L"";
        BOOL r2 = (r1 && p_SymGetSearchPathW) ? p_SymGetSearchPathW(hp, sp, (b % 3 == 0) ? 4u : 128u) : FALSE;
        BOOL r3 = (r1 && p_SymSetSearchPathW) ? p_SymSetSearchPathW(hp, L"C:\\SymA;C:\\SymB") : FALSE;
        BOOL r4 = r1 ? p_SymCleanup(hp) : FALSE;
        p_SymSetOptions(orig);
        snprintf(out, cap, "sinit:%d:%d:%d:%d:%d:%d", prev == orig, r1 ? 1 : 0, r2 ? 1 : 0, sp[0] != 0, r3 ? 1 : 0, r4 ? 1 : 0);
        return;
    }
    case 6: { /* dbghelp: UnDecorateSymbolName & UnDecorateSymbolNameW */
        static const char *ma[] = {
            "?foo@@YAHXZ",
            "?bar@Cls@@QEAAXHPEBD@Z",
            "??0?$Vec@H@@QEAA@_K@Z",
            "??_7Base@@6B@",
            "?x@@3HB",
            "not_mangled",
            ""
        };
        static const WCHAR *mw[] = {
            L"?foo@@YAHXZ",
            L"?bar@Cls@@QEAAXHPEBD@Z",
            L"??0?$Vec@H@@QEAA@_K@Z",
            L"??_7Base@@6B@",
            L"?x@@3HB",
            L"not_mangled",
            L""
        };
        static const DWORD flags[] = { 0u /* COMPLETE */, 0x1000u /* NAME_ONLY */, 0x0002u /* NO_MS_KEYWORDS */, 0x0080u /* NO_ACCESS */ };
        DWORD fl = flags[b % 4];
        DWORD cap1 = (c % 4 == 0) ? 6u : 128u;
        char ba[128];
        WCHAR bw[128];
        memset(ba, 0, sizeof(ba)); memset(bw, 0, sizeof(bw));
        DWORD r1 = p_UnDecorateSymbolName ? p_UnDecorateSymbolName(ma[a % 7], ba, cap1, fl) : 0xFFFFFFFFu;
        DWORD r2 = p_UnDecorateSymbolNameW ? p_UnDecorateSymbolNameW(mw[a % 7], bw, cap1, fl) : 0xFFFFFFFFu;
        snprintf(out, cap, "undec:%lu:%lu:%02X:%04X", H(r1), H(r2), (unsigned)(unsigned char)ba[0], (unsigned)bw[0]);
        return;
    }
    case 7: { /* dbghelp: ImageNtHeader + ImageRvaToSection + ImageRvaToVa + ImageDirectoryEntryToDataEx */
        HMODULE mod = (a & 1) ? GetModuleHandleW(NULL) : GetModuleHandleW(L"kernel32.dll");
        PIMAGE_NT_HEADERS nt = (mod && p_ImageNtHeader) ? p_ImageNtHeader(mod) : NULL;
        USHORT dir = (USHORT)((b % 4 == 0) ? IMAGE_DIRECTORY_ENTRY_EXPORT :
                              ((b % 4 == 1) ? IMAGE_DIRECTORY_ENTRY_IMPORT :
                              ((b % 4 == 2) ? IMAGE_DIRECTORY_ENTRY_RESOURCE : 99)));
        ULONG dsz = 0;
        PIMAGE_SECTION_HEADER sec = NULL;
        PVOID dp = (mod && p_ImageDirectoryEntryToDataEx) ? p_ImageDirectoryEntryToDataEx(mod, TRUE, dir, &dsz, &sec) : NULL;
        ULONG rva = (nt && (c & 1)) ? nt->OptionalHeader.AddressOfEntryPoint : 0x7FFFFFFFu;
        PIMAGE_SECTION_HEADER rs = (nt && p_ImageRvaToSection) ? p_ImageRvaToSection(nt, mod, rva) : NULL;
        PVOID va = (nt && p_ImageRvaToVa) ? p_ImageRvaToVa(nt, mod, rva, NULL) : NULL;
        snprintf(out, cap, "img:%d:%04X:%d:%d:%d:%d",
                 nt != NULL, nt ? (unsigned)nt->FileHeader.Machine : 0u, dp != NULL, dsz > 0, rs != NULL, va != NULL);
        return;
    }
    case 8: { /* dbghelp: SymMatchStringA/W + SymMatchFileNameW */
        static const char *sa[] = { "NtQuerySystemInformation", "RtlInitUnicodeString", "foo_123_bar", "" };
        static const char *pa[] = { "NtQuery*", "*unicode*", "foo_???_bar", "nomatch*" };
        static const WCHAR *sw[] = { L"C:\\Windows\\System32\\kernel32.dll", L"foo\\bar.pdb" };
        static const WCHAR *pw[] = { L"kernel32.dll", L"bar.pdb", L"other.dll" };
        BOOL m1 = p_SymMatchStringA ? p_SymMatchStringA(sa[a % 4], pa[b % 4], (c & 1) ? TRUE : FALSE) : -1;
        BOOL m2 = p_SymMatchStringW ? p_SymMatchStringW(L"NtQueryObject", (b & 1) ? L"ntquery*" : L"NtQuery*", (c & 1) ? TRUE : FALSE) : -1;
        PWSTR f1 = NULL, f2 = NULL;
        BOOL m3 = p_SymMatchFileNameW ? p_SymMatchFileNameW(sw[a % 2], pw[b % 3], &f1, &f2) : -1;
        snprintf(out, cap, "smatch:%d:%d:%d:%d:%d", m1 ? 1 : 0, m2 ? 1 : 0, m3 ? 1 : 0, f1 != NULL, f2 != NULL);
        return;
    }
    case 9: { /* dbghelp: virtual module SymLoadModuleExW + SymAddSymbolW + SymFromAddrW/NameW + SymGetModuleInfoW64 */
        if (!p_SymInitializeW || !p_SymCleanup || !p_SymLoadModuleExW || !p_SymAddSymbolW || !p_SymUnloadModule64) {
            snprintf(out, cap, "novirt");
            return;
        }
        HANDLE hp = (HANDLE)(uintptr_t)0x10500099u;
        BOOL r0 = p_SymInitializeW(hp, NULL, FALSE);
        DWORD64 base = 0;
        BOOL r1 = FALSE, r2 = FALSE, r3 = FALSE, r4 = FALSE, r5 = FALSE;
        DWORD64 disp = 0;
        ULONG64 addr_out = 0;
        if (r0) {
            base = p_SymLoadModuleExW(hp, NULL, L"virt105.dll", L"virt105", 0x10000000ULL, 0x10000u, NULL, 1u /* SLMFLAG_VIRTUAL */);
            if (base) {
                r1 = p_SymAddSymbolW(hp, base, L"TitaniaSym105", base + 0x120u, 0x40u, 0);
                struct { SYMBOL_INFOW si; WCHAR extra[64]; } sym;
                memset(&sym, 0, sizeof(sym));
                sym.si.SizeOfStruct = sizeof(SYMBOL_INFOW);
                sym.si.MaxNameLen = 64;
                if (p_SymFromAddrW) r2 = p_SymFromAddrW(hp, base + 0x120u + (a % 0x20u), &disp, &sym.si);
                memset(&sym, 0, sizeof(sym));
                sym.si.SizeOfStruct = sizeof(SYMBOL_INFOW);
                sym.si.MaxNameLen = 64;
                if (p_SymFromNameW) {
                    r3 = p_SymFromNameW(hp, (b & 1) ? L"TitaniaSym105" : L"NoSuchSym105", &sym.si);
                    if (r3) addr_out = sym.si.Address - base;
                }
                if (p_SymGetModuleInfoW64) {
                    IMAGEHLP_MODULEW64 mi;
                    memset(&mi, 0, sizeof(mi));
                    mi.SizeOfStruct = sizeof(mi);
                    r4 = p_SymGetModuleInfoW64(hp, base, &mi);
                }
                r5 = p_SymUnloadModule64(hp, base);
            }
            p_SymCleanup(hp);
        }
        snprintf(out, cap, "svirt:%d:%d:%d:%d:%lu:%d:%04lX:%d:%d",
                 r0 ? 1 : 0, base != 0, r1 ? 1 : 0, r2 ? 1 : 0, H(disp), r3 ? 1 : 0, H(addr_out), r4 ? 1 : 0, r5 ? 1 : 0);
        return;
    }
    }
}

static void fuzz_s105_secur32_dbghelp(void)
{
    int ok;
    memset(&D3, 0, sizeof(D3));
    GUARD_TRY
    D3.m_sec = LoadLibraryA("secur32.dll");
    D3.m_krb = LoadLibraryA("kerberos.dll");
    D3.m_sch = LoadLibraryA("schannel.dll");
    D3.m_msv = LoadLibraryA("msv1_0.dll");
    D3.m_dbg = LoadLibraryA("dbghelp.dll");

    LOAD(D3.m_sec, EnumerateSecurityPackagesW);
    LOAD(D3.m_sec, QuerySecurityPackageInfoW);
    LOAD(D3.m_sec, FreeContextBuffer);
    LOAD(D3.m_sec, AcquireCredentialsHandleW);
    LOAD(D3.m_sec, QueryCredentialsAttributesW);
    LOAD(D3.m_sec, FreeCredentialsHandle);
    LOAD(D3.m_sec, InitializeSecurityContextW);
    LOAD(D3.m_sec, AcceptSecurityContext);
    LOAD(D3.m_sec, QueryContextAttributesW);
    LOAD(D3.m_sec, DeleteSecurityContext);
    LOAD(D3.m_sec, MakeSignature);
    LOAD(D3.m_sec, VerifySignature);
    LOAD(D3.m_sec, EncryptMessage);
    LOAD(D3.m_sec, DecryptMessage);
    LOAD(D3.m_sec, GetUserNameExW);
    LOAD(D3.m_sec, LsaConnectUntrusted);
    LOAD(D3.m_sec, LsaLookupAuthenticationPackage);
    LOAD(D3.m_sec, LsaDeregisterLogonProcess);

    LOAD(D3.m_dbg, SymGetOptions);
    LOAD(D3.m_dbg, SymSetOptions);
    LOAD(D3.m_dbg, SymInitializeW);
    LOAD(D3.m_dbg, SymCleanup);
    LOAD(D3.m_dbg, SymGetSearchPathW);
    LOAD(D3.m_dbg, SymSetSearchPathW);
    LOAD(D3.m_dbg, UnDecorateSymbolName);
    LOAD(D3.m_dbg, UnDecorateSymbolNameW);
    LOAD(D3.m_dbg, ImageNtHeader);
    LOAD(D3.m_dbg, ImageRvaToSection);
    LOAD(D3.m_dbg, ImageRvaToVa);
    LOAD(D3.m_dbg, ImageDirectoryEntryToDataEx);
    LOAD(D3.m_dbg, SymMatchStringA);
    LOAD(D3.m_dbg, SymMatchStringW);
    LOAD(D3.m_dbg, SymMatchFileNameW);
    LOAD(D3.m_dbg, SymLoadModuleExW);
    LOAD(D3.m_dbg, SymAddSymbolW);
    LOAD(D3.m_dbg, SymFromAddrW);
    LOAD(D3.m_dbg, SymFromNameW);
    LOAD(D3.m_dbg, SymUnloadModule64);
    LOAD(D3.m_dbg, SymGetModuleInfoW64);
    GUARD_END

    ok = (D3.m_sec != NULL || D3.m_dbg != NULL);
    run_domain("s105_secur32_dbghelp", 0x1050303ULL, 10, ok, "nodll", d3_step);
}

/* ============================================================================
 * DOMAIN 4: fuzz.s105_kernel32_fs_proc (200 steps)
 * Top Wineism hotspot #3: kernel32/kernelbase FS, paths, locks, handles, jobs, env
 * ============================================================================ */

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* GetDiskFreeSpaceW/ExW + GetVolumeInformationW + GetDriveTypeW + GetLogicalDrives */
        static const WCHAR *roots[] = { L"C:\\", L"\\\\?\\NoSuchVol105\\", NULL };
        const WCHAR *rt = roots[a % 3];
        DWORD spc = 0, bps = 0, nfc = 0, tnc = 0;
        SetLastError(0);
        BOOL r1 = GetDiskFreeSpaceW(rt, &spc, &bps, &nfc, &tnc);
        DWORD e1 = r1 ? 0u : GetLastError();
        ULARGE_INTEGER avail = { { 0, 0 } }, tot = { { 0, 0 } }, tf = { { 0, 0 } };
        BOOL r2 = GetDiskFreeSpaceExW(rt, &avail, &tot, &tf);
        WCHAR vname[64] = L"", fsname[64] = L"";
        DWORD serial = 0, maxc = 0, fsf = 0;
        BOOL r3 = GetVolumeInformationW(rt, vname, 64, &serial, &maxc, &fsf, fsname, 64);
        UINT dt = GetDriveTypeW(rt);
        DWORD drives = GetLogicalDrives();
        snprintf(out, cap, "disk:%d:%lu:%d:%d:%d:%d:%lu:%u:%d",
                 r1 ? 1 : 0, H(e1), bps > 0, r2 ? 1 : 0, tot.QuadPart > 0, r3 ? 1 : 0, H(maxc), dt, (drives & 4u) != 0);
        return;
    }
    case 1: { /* GetFullPathNameW + GetLongPathNameW + GetShortPathNameW */
        WCHAR p[MAX_PATH], fb[MAX_PATH] = L"", lb[MAX_PATH] = L"", sb[MAX_PATH] = L"";
        _snwprintf(p, MAX_PATH, L"%sp105_%u.tmp", g_scratch, a % 4u);
        p[MAX_PATH - 1] = 0;
        int create = (b & 1);
        if (create) {
            HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        } else {
            DeleteFileW(p);
        }
        LPWSTR fp = NULL;
        DWORD blen = (c % 3 == 0) ? 0u : ((c % 3 == 1) ? 4u : MAX_PATH);
        DWORD r1 = GetFullPathNameW(L"C:\\a\\b\\..\\c\\file.txt", blen, (blen == 0) ? NULL : fb, &fp);
        SetLastError(0);
        DWORD r2 = GetLongPathNameW(p, lb, MAX_PATH);
        DWORD e2 = r2 ? 0u : GetLastError();
        SetLastError(0);
        DWORD r3 = GetShortPathNameW(p, sb, MAX_PATH);
        DWORD e3 = r3 ? 0u : GetLastError();
        if (create) DeleteFileW(p);
        snprintf(out, cap, "path:%lu:%d:%d:%lu:%d:%lu", H(r1), fp != NULL, r2 > 0, H(e2), r3 > 0, H(e3));
        return;
    }
    case 2: { /* SearchPathW + GetTempFileNameW */
        WCHAR sp[MAX_PATH] = L"";
        LPWSTR fp = NULL;
        SetLastError(0);
        DWORD r1 = SearchPathW(NULL, (a & 1) ? L"kernel32" : L"nosuch105_xyz", L".dll", MAX_PATH, sp, &fp);
        DWORD e1 = r1 ? 0u : GetLastError();
        WCHAR tf[MAX_PATH] = L"";
        UINT uniq = (b & 1) ? (0x1050u + (c % 16u)) : 0u;
        SetLastError(0);
        UINT r2 = GetTempFileNameW(g_scratch, L"t15", uniq, tf);
        DWORD e2 = r2 ? 0u : GetLastError();
        int existed = 0;
        if (r2 && uniq == 0) {
            DWORD att = GetFileAttributesW(tf);
            existed = (att != INVALID_FILE_ATTRIBUTES);
            DeleteFileW(tf);
        }
        snprintf(out, cap, "srch:%d:%lu:%d:%d:%lu:%d", r1 > 0, H(e1), fp != NULL, r2 != 0, H(e2), existed);
        return;
    }
    case 3: { /* CreateFileW sharing/disposition/attribute combos */
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%scf105_%u.dat", g_scratch, a % 4u);
        p[MAX_PATH - 1] = 0;
        SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(p);
        DWORD disps[5] = { CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS, TRUNCATE_EXISTING };
        DWORD d1 = disps[b % 5];
        SetLastError(0);
        HANDLE h1 = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, (c & 1) ? FILE_SHARE_READ : 0u, NULL, d1, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD e1 = GetLastError();
        /* Second open while h1 is open (or after missing) */
        SetLastError(0);
        HANDLE h2 = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD e2 = GetLastError();
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        /* Re-open after closing h1 with CREATE_ALWAYS to verify ERROR_ALREADY_EXISTS */
        SetLastError(0);
        HANDLE h3 = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD e3 = GetLastError();
        if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
        DeleteFileW(p);
        snprintf(out, cap, "cf:%d:%lu:%d:%lu:%d:%lu", h1 != INVALID_HANDLE_VALUE, H(e1), h2 != INVALID_HANDLE_VALUE, H(e2), h3 != INVALID_HANDLE_VALUE, H(e3));
        return;
    }
    case 4: { /* LockFileEx / UnlockFileEx */
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%slk105.dat", g_scratch);
        p[MAX_PATH - 1] = 0;
        HANDLE h1 = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        BOOL r1 = FALSE, r2 = FALSE, r3 = FALSE, r4 = FALSE;
        DWORD e2 = 0, e4 = 0;
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(h1, "0123456789abcdef", 16, &nw, NULL);
            OVERLAPPED ov1, ov2;
            memset(&ov1, 0, sizeof(ov1)); memset(&ov2, 0, sizeof(ov2));
            DWORD fl1 = (a & 1) ? (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY) : LOCKFILE_FAIL_IMMEDIATELY;
            DWORD fl2 = (b & 1) ? (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY) : LOCKFILE_FAIL_IMMEDIATELY;
            ov2.Offset = (c & 1) ? 0u : 8u; /* overlapping vs disjoint */
            r1 = LockFileEx(h1, fl1, 0, 8, 0, &ov1);
            SetLastError(0);
            r2 = LockFileEx(h2, fl2, 0, 8, 0, &ov2);
            e2 = r2 ? 0u : GetLastError();
            if (r2) UnlockFileEx(h2, 0, 8, 0, &ov2);
            r3 = UnlockFileEx(h1, 0, 8, 0, &ov1);
            SetLastError(0);
            r4 = UnlockFileEx(h1, 0, 8, 0, &ov1); /* double unlock -> ERROR_NOT_LOCKED */
            e4 = r4 ? 0u : GetLastError();
        }
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        DeleteFileW(p);
        snprintf(out, cap, "lk:%d:%d:%lu:%d:%d:%lu", r1 ? 1 : 0, r2 ? 1 : 0, H(e2), r3 ? 1 : 0, r4 ? 1 : 0, H(e4));
        return;
    }
    case 5: { /* DuplicateHandle + Get/SetHandleInformation */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE dup = NULL;
        DWORD acc = (a % 3 == 0) ? EVENT_MODIFY_STATE : ((a % 3 == 1) ? SYNCHRONIZE : 0u);
        DWORD opt = (a % 3 == 2) ? DUPLICATE_SAME_ACCESS : 0u;
        SetLastError(0);
        BOOL r1 = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, acc, (b & 1) ? TRUE : FALSE, opt);
        DWORD e1 = r1 ? 0u : GetLastError();
        DWORD hfl = 0;
        BOOL r2 = (r1 && dup) ? GetHandleInformation(dup, &hfl) : FALSE;
        BOOL r3 = (r1 && dup) ? SetHandleInformation(dup, HANDLE_FLAG_INHERIT, 0) : FALSE;
        SetLastError(0);
        BOOL r4 = (r1 && dup) ? SetEvent(dup) : FALSE;
        DWORD e4 = r4 ? 0u : GetLastError();
        HANDLE baddup = NULL;
        SetLastError(0);
        BOOL r5 = DuplicateHandle(GetCurrentProcess(), (HANDLE)(uintptr_t)0xBAD0, GetCurrentProcess(), &baddup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DWORD e5 = r5 ? 0u : GetLastError();
        if (dup) CloseHandle(dup);
        if (ev) CloseHandle(ev);
        snprintf(out, cap, "dup:%d:%lu:%d:%lu:%d:%d:%lu:%d:%lu",
                 r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(hfl), r3 ? 1 : 0, r4 ? 1 : 0, H(e4), r5 ? 1 : 0, H(e5));
        return;
    }
    case 6: { /* CreateJobObjectW + SetInformationJobObject + QueryInformationJobObject + IsProcessInJob */
        HANDLE job = CreateJobObjectW(NULL, NULL);
        BOOL r1 = FALSE, r2 = FALSE, r3 = FALSE, injob = TRUE;
        DWORD e1 = 0, e2 = 0;
        if (job) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION xli;
            memset(&xli, 0, sizeof(xli));
            xli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            DWORD ssz = (a % 4 == 0) ? 4u : (DWORD)sizeof(xli);
            SetLastError(0);
            r1 = SetInformationJobObject(job, (b % 4 == 0) ? (JOBOBJECTINFOCLASS)99 : JobObjectExtendedLimitInformation, &xli, ssz);
            e1 = r1 ? 0u : GetLastError();
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION qli;
            memset(&qli, 0, sizeof(qli));
            DWORD rl = 0;
            SetLastError(0);
            r2 = QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &qli, (c % 4 == 0) ? 4u : (DWORD)sizeof(qli), &rl);
            e2 = r2 ? 0u : GetLastError();
            r3 = IsProcessInJob(GetCurrentProcess(), job, &injob);
            CloseHandle(job);
        }
        snprintf(out, cap, "job:%d:%d:%lu:%d:%lu:%d:%d", job != NULL, r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2), r3 ? 1 : 0, injob ? 1 : 0);
        return;
    }
    case 7: { /* GetProcessTimes + GetThreadTimes + GetExitCodeProcess/Thread + GetProcessId/ThreadId */
        FILETIME ct, et, kt, ut;
        memset(&ct, 0, sizeof(ct)); memset(&et, 0, sizeof(et)); memset(&kt, 0, sizeof(kt)); memset(&ut, 0, sizeof(ut));
        HANDLE hp = (a % 5 == 0) ? (HANDLE)(uintptr_t)0xBAD0 : GetCurrentProcess();
        HANDLE ht = (b % 5 == 0) ? (HANDLE)(uintptr_t)0xBAD0 : GetCurrentThread();
        SetLastError(0);
        BOOL r1 = GetProcessTimes(hp, &ct, &et, &kt, &ut);
        DWORD e1 = r1 ? 0u : GetLastError();
        int ctok = (r1 && (ct.dwHighDateTime > 0 || ct.dwLowDateTime > 0));
        SetLastError(0);
        BOOL r2 = GetThreadTimes(ht, &ct, &et, &kt, &ut);
        DWORD e2 = r2 ? 0u : GetLastError();
        DWORD pec = 0, tec = 0;
        BOOL r3 = GetExitCodeProcess(hp, &pec);
        BOOL r4 = GetExitCodeThread(ht, &tec);
        int pid_eq = (GetProcessId(GetCurrentProcess()) == GetCurrentProcessId());
        int tid_eq = (GetThreadId(GetCurrentThread()) == GetCurrentThreadId());
        snprintf(out, cap, "tm:%d:%lu:%d:%d:%lu:%d:%lu:%d:%lu:%d:%d",
                 r1 ? 1 : 0, H(e1), ctok, r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(pec), r4 ? 1 : 0, H(tec), pid_eq, tid_eq);
        return;
    }
    case 8: { /* GetEnvironmentVariableW + SetEnvironmentVariableW + ExpandEnvironmentStringsW */
        const WCHAR *val = (a % 3 == 0) ? L"Val105" : ((a % 3 == 1) ? L"" : NULL);
        BOOL s1 = SetEnvironmentVariableW(L"TITANIA_S105_ENV", val);
        WCHAR vb[32] = L"";
        DWORD qsz = (b % 4 == 0) ? 0u : ((b % 4 == 1) ? 3u : 32u);
        SetLastError(0);
        DWORD r1 = GetEnvironmentVariableW(L"TITANIA_S105_ENV", (qsz == 0) ? NULL : vb, qsz);
        DWORD e1 = GetLastError();
        WCHAR eb[64] = L"";
        DWORD esz = (c % 3 == 0) ? 4u : 64u;
        DWORD r2 = ExpandEnvironmentStringsW(L"pre_%TITANIA_S105_ENV%_post", eb, esz);
        SetEnvironmentVariableW(L"TITANIA_S105_ENV", NULL);
        snprintf(out, cap, "env:%d:%lu:%lu:%lu:%d", s1 ? 1 : 0, H(r1), H(e1), H(r2), (r2 > 0 && r2 <= esz && wcsncmp(eb, L"pre_", 4) == 0));
        return;
    }
    case 9: { /* File pointer/size/EOF/info/MoveFileExW */
        WCHAR p1[MAX_PATH], p2[MAX_PATH];
        _snwprintf(p1, MAX_PATH, L"%sio105_a.dat", g_scratch);
        _snwprintf(p2, MAX_PATH, L"%sio105_b.dat", g_scratch);
        p1[MAX_PATH - 1] = 0; p2[MAX_PATH - 1] = 0;
        DeleteFileW(p1); DeleteFileW(p2);
        HANDLE h = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        LARGE_INTEGER np = { { 0, 0 } }, sz = { { 0, 0 } };
        DWORD ftype = 0;
        BOOL r1 = FALSE, r2 = FALSE, r3 = FALSE, r4 = FALSE;
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER off;
            off.QuadPart = 32 + (a % 64);
            r1 = SetFilePointerEx(h, off, &np, FILE_BEGIN);
            r2 = SetEndOfFile(h);
            r3 = GetFileSizeEx(h, &sz);
            ftype = GetFileType(h);
            CloseHandle(h);
        }
        r4 = MoveFileExW(p1, p2, (b & 1) ? MOVEFILE_REPLACE_EXISTING : 0u);
        WIN32_FILE_ATTRIBUTE_DATA fad;
        memset(&fad, 0, sizeof(fad));
        BOOL r5 = GetFileAttributesExW(p2, GetFileExInfoStandard, &fad);
        DeleteFileW(p1); DeleteFileW(p2);
        snprintf(out, cap, "fio:%d:%lld:%d:%d:%lld:%lu:%d:%d:%lu",
                 r1 ? 1 : 0, (long long)np.QuadPart, r2 ? 1 : 0, r3 ? 1 : 0, (long long)sz.QuadPart, H(ftype), r4 ? 1 : 0, r5 ? 1 : 0, H(fad.nFileSizeLow));
        return;
    }
    }
}

static void fuzz_s105_kernel32_fs_proc(void)
{
    run_domain("s105_kernel32_fs_proc", 0x1050404ULL, 10, g_scratch[0] != 0, "notmp", d4_step);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s105_user32_gdi_shell (200 steps)
 * user32 + gdi32 + shell32 (strictly headless, zero modal UIs)
 * ============================================================================ */

static HMODULE g_shell32;

/* user32 */
static ATOM     (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL     (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static LRESULT  (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static HWND     (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL     (WINAPI *p_DestroyWindow)(HWND);
static LONG_PTR (WINAPI *p_GetWindowLongPtrW)(HWND, int);
static LONG_PTR (WINAPI *p_SetWindowLongPtrW)(HWND, int, LONG_PTR);
static BOOL     (WINAPI *p_AdjustWindowRectEx)(LPRECT, DWORD, BOOL, DWORD);
static BOOL     (WINAPI *p_SetPropW)(HWND, LPCWSTR, HANDLE);
static HANDLE   (WINAPI *p_GetPropW)(HWND, LPCWSTR);
static HANDLE   (WINAPI *p_RemovePropW)(HWND, LPCWSTR);
static int      (WINAPI *p_GetClassNameW)(HWND, LPWSTR, int);
static BOOL     (WINAPI *p_IsWindow)(HWND);
static LRESULT  (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL     (WINAPI *p_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL     (WINAPI *p_PeekMessageW)(LPMSG, HWND, UINT, UINT, UINT);
static UINT     (WINAPI *p_RegisterWindowMessageW)(LPCWSTR);
static int      (WINAPI *p_SetScrollInfo)(HWND, int, LPCSCROLLINFO, BOOL);
static BOOL     (WINAPI *p_GetScrollInfo)(HWND, int, LPSCROLLINFO);
static BOOL     (WINAPI *p_CreateCaret)(HWND, HBITMAP, int, int);
static BOOL     (WINAPI *p_SetCaretPos)(int, int);
static BOOL     (WINAPI *p_GetCaretPos)(LPPOINT);
static BOOL     (WINAPI *p_DestroyCaret)(void);
static BOOL     (WINAPI *p_SetWindowPos)(HWND, HWND, int, int, int, int, UINT);
static BOOL     (WINAPI *p_GetWindowRect)(HWND, LPRECT);
static BOOL     (WINAPI *p_GetClientRect)(HWND, LPRECT);
static HMENU    (WINAPI *p_CreateMenu)(void);
static HMENU    (WINAPI *p_CreatePopupMenu)(void);
static BOOL     (WINAPI *p_AppendMenuW)(HMENU, UINT, UINT_PTR, LPCWSTR);
static int      (WINAPI *p_GetMenuItemCount)(HMENU);
static DWORD    (WINAPI *p_CheckMenuItem)(HMENU, UINT, UINT);
static BOOL     (WINAPI *p_EnableMenuItem)(HMENU, UINT, UINT);
static UINT     (WINAPI *p_GetMenuState)(HMENU, UINT, UINT);
static BOOL     (WINAPI *p_DestroyMenu)(HMENU);
static HACCEL   (WINAPI *p_CreateAcceleratorTableW)(LPACCEL, int);
static int      (WINAPI *p_CopyAcceleratorTableW)(HACCEL, LPACCEL, int);
static BOOL     (WINAPI *p_DestroyAcceleratorTable)(HACCEL);
static UINT     (WINAPI *p_GetDpiForSystem)(void);
static UINT     (WINAPI *p_GetDpiForWindow)(HWND);
static int      (WINAPI *p_GetSystemMetrics)(int);
static BOOL     (WINAPI *p_SetRect)(LPRECT, int, int, int, int);
static BOOL     (WINAPI *p_InflateRect)(LPRECT, int, int);
static BOOL     (WINAPI *p_IntersectRect)(LPRECT, const RECT *, const RECT *);
static BOOL     (WINAPI *p_UnionRect)(LPRECT, const RECT *, const RECT *);
static BOOL     (WINAPI *p_SubtractRect)(LPRECT, const RECT *, const RECT *);
static BOOL     (WINAPI *p_PtInRect)(const RECT *, POINT);
static DWORD    (WINAPI *p_CharUpperBuffW)(LPWSTR, DWORD);
static UINT     (WINAPI *p_RegisterClipboardFormatW)(LPCWSTR);
static int      (WINAPI *p_GetClipboardFormatNameW)(UINT, LPWSTR, int);
static BOOL     (WINAPI *p_DestroyIcon)(HICON);
static UINT     (WINAPI *p_MapVirtualKeyW)(UINT, UINT);

/* gdi32 */
static HDC     (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL    (WINAPI *p_DeleteDC)(HDC);
static HBITMAP (WINAPI *p_CreateCompatibleBitmap)(HDC, int, int);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL    (WINAPI *p_DeleteObject)(HGDIOBJ);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static HRGN    (WINAPI *p_CreateRectRgn)(int, int, int, int);
static HRGN    (WINAPI *p_CreateEllipticRgn)(int, int, int, int);
static int     (WINAPI *p_CombineRgn)(HRGN, HRGN, HRGN, int);
static int     (WINAPI *p_OffsetRgn)(HRGN, int, int);
static BOOL    (WINAPI *p_EqualRgn)(HRGN, HRGN);
static BOOL    (WINAPI *p_PtInRegion)(HRGN, int, int);
static BOOL    (WINAPI *p_RectInRegion)(HRGN, const RECT *);
static int     (WINAPI *p_GetRgnBox)(HRGN, LPRECT);
static DWORD   (WINAPI *p_GetRegionData)(HRGN, DWORD, LPRGNDATA);
static BOOL    (WINAPI *p_BeginPath)(HDC);
static BOOL    (WINAPI *p_MoveToEx)(HDC, int, int, LPPOINT);
static BOOL    (WINAPI *p_LineTo)(HDC, int, int);
static BOOL    (WINAPI *p_Rectangle)(HDC, int, int, int, int);
static BOOL    (WINAPI *p_CloseFigure)(HDC);
static BOOL    (WINAPI *p_EndPath)(HDC);
static BOOL    (WINAPI *p_FlattenPath)(HDC);
static int     (WINAPI *p_GetPath)(HDC, LPPOINT, LPBYTE, int);
static HRGN    (WINAPI *p_PathToRegion)(HDC);
static BOOL    (WINAPI *p_SelectClipPath)(HDC, int);
static int     (WINAPI *p_ExcludeClipRect)(HDC, int, int, int, int);
static int     (WINAPI *p_IntersectClipRect)(HDC, int, int, int, int);
static int     (WINAPI *p_GetClipBox)(HDC, LPRECT);
static int     (WINAPI *p_SaveDC)(HDC);
static BOOL    (WINAPI *p_RestoreDC)(HDC, int);
static int     (WINAPI *p_SetMapMode)(HDC, int);
static BOOL    (WINAPI *p_SetWindowExtEx)(HDC, int, int, LPSIZE);
static BOOL    (WINAPI *p_SetViewportExtEx)(HDC, int, int, LPSIZE);
static int     (WINAPI *p_SetGraphicsMode)(HDC, int);
static BOOL    (WINAPI *p_SetWorldTransform)(HDC, const XFORM *);
static BOOL    (WINAPI *p_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
static BOOL    (WINAPI *p_GetWorldTransform)(HDC, LPXFORM);
static BOOL    (WINAPI *p_CombineTransform)(LPXFORM, const XFORM *, const XFORM *);
static BOOL    (WINAPI *p_LPtoDP)(HDC, LPPOINT, int);
static BOOL    (WINAPI *p_DPtoLP)(HDC, LPPOINT, int);
static HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, VOID **, HANDLE, DWORD);
static int     (WINAPI *p_GetDIBits)(HDC, HBITMAP, UINT, UINT, LPVOID, LPBITMAPINFO, UINT);
static int     (WINAPI *p_GetObjectW)(HANDLE, int, LPVOID);
static HPALETTE(WINAPI *p_CreatePalette)(const LOGPALETTE *);
static UINT    (WINAPI *p_GetNearestPaletteIndex)(HPALETTE, COLORREF);
static BOOL    (WINAPI *p_GetTextMetricsW)(HDC, LPTEXTMETRICW);
static BOOL    (WINAPI *p_GetTextExtentPoint32W)(HDC, LPCWSTR, int, LPSIZE);
static int     (WINAPI *p_GetDeviceCaps)(HDC, int);

/* shell32 */
static LPWSTR *(WINAPI *p_CommandLineToArgvW)(LPCWSTR, int *);
static int     (WINAPI *p_PathCleanupSpec)(PCWSTR, PWSTR);
static HRESULT (WINAPI *p_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
static HRESULT (WINAPI *p_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, PWSTR *);
static int     (WINAPI *p_SHCreateDirectoryExW)(HWND, LPCWSTR, const SECURITY_ATTRIBUTES *);
static UINT    (WINAPI *p_ExtractIconExW)(LPCWSTR, int, HICON *, HICON *, UINT);
static HRESULT (WINAPI *p_SHParseDisplayName)(PCWSTR, IBindCtx *, void **, ULONG, ULONG *);
static void   *(WINAPI *p_ILClone)(const void *);
static UINT    (WINAPI *p_ILGetSize)(const void *);
static BOOL    (WINAPI *p_ILIsEqual)(const void *, const void *);
static void    (WINAPI *p_ILFree)(void *);
static DWORD_PTR (WINAPI *p_SHGetFileInfoW)(LPCWSTR, DWORD, void *, UINT, UINT);

static LRESULT CALLBACK s105_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    return p_DefWindowProcW ? p_DefWindowProcW(hw, msg, wp, lp) : 0;
}

static int g_cls_reg;

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* user32: window styles/exstyles/class/props */
        if (!p_CreateWindowExW || !p_DestroyWindow) { snprintf(out, cap, "nouser"); return; }
        DWORD sty = (a & 1) ? WS_POPUP : WS_OVERLAPPEDWINDOW;
        DWORD ex = (b & 1) ? WS_EX_TOOLWINDOW : 0u;
        HWND hw = p_CreateWindowExW(ex, L"TitaniaS105Cls", L"Win105", sty, 0, 0, 120, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        LONG_PTR s1 = 0, ud = 0;
        int prop_ok = 0, cnlen = 0, isw = 0;
        RECT rc = { 0, 0, 100, 100 };
        BOOL adj = p_AdjustWindowRectEx ? p_AdjustWindowRectEx(&rc, sty, FALSE, ex) : FALSE;
        if (hw) {
            if (p_GetWindowLongPtrW) s1 = p_GetWindowLongPtrW(hw, GWL_STYLE);
            if (p_SetWindowLongPtrW) p_SetWindowLongPtrW(hw, GWLP_USERDATA, (LONG_PTR)0x1055);
            if (p_GetWindowLongPtrW) ud = p_GetWindowLongPtrW(hw, GWLP_USERDATA);
            if (p_SetPropW && p_GetPropW && p_RemovePropW) {
                p_SetPropW(hw, L"P105", (HANDLE)(uintptr_t)0x42);
                prop_ok = (p_GetPropW(hw, L"P105") == (HANDLE)(uintptr_t)0x42);
                p_RemovePropW(hw, L"P105");
            }
            WCHAR cn[64] = L"";
            if (p_GetClassNameW) cnlen = p_GetClassNameW(hw, cn, 64);
            p_DestroyWindow(hw);
            isw = p_IsWindow ? (p_IsWindow(hw) ? 1 : 0) : -1;
        }
        snprintf(out, cap, "wnd:%d:%08lX:%ld:%d:%d:%d:%d:%ld",
                 hw != NULL, H(s1 & 0xFFFF0000u), (long)ud, prop_ok, cnlen, isw, adj ? 1 : 0, (long)(rc.right - rc.left));
        return;
    }
    case 1: { /* user32: Send/Post/PeekMessage + ScrollInfo + Caret + SetWindowPos */
        if (!p_CreateWindowExW || !p_DestroyWindow) { snprintf(out, cap, "nouser"); return; }
        HWND hw = p_CreateWindowExW(0, L"TitaniaS105Cls", L"Init", WS_OVERLAPPEDWINDOW | WS_VSCROLL, 0, 0, 160, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
        int tlen = 0, pgot = 0, sc_pos = -1, cok = 0;
        RECT wr = { 0, 0, 0, 0 }, cr = { 0, 0, 0, 0 };
        if (hw) {
            if (p_SendMessageW) {
                p_SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"Hello105");
                tlen = (int)p_SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0);
            }
            UINT rmsg = p_RegisterWindowMessageW ? p_RegisterWindowMessageW(L"TITANIA_S105_MSG") : 0;
            if (rmsg && p_PostMessageW && p_PeekMessageW) {
                p_PostMessageW(hw, rmsg, 7, 11);
                MSG m;
                memset(&m, 0, sizeof(m));
                if (p_PeekMessageW(&m, hw, rmsg, rmsg, PM_REMOVE)) pgot = (m.wParam == 7 && m.lParam == 11);
            }
            if (p_SetScrollInfo && p_GetScrollInfo) {
                SCROLLINFO si;
                memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si);
                si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
                si.nMin = 0; si.nMax = 100; si.nPage = 10; si.nPos = (int)(a % 90);
                p_SetScrollInfo(hw, SB_VERT, &si, FALSE);
                SCROLLINFO qi;
                memset(&qi, 0, sizeof(qi));
                qi.cbSize = sizeof(qi);
                qi.fMask = SIF_ALL;
                if (p_GetScrollInfo(hw, SB_VERT, &qi)) sc_pos = qi.nPos;
            }
            if (p_CreateCaret && p_SetCaretPos && p_GetCaretPos && p_DestroyCaret) {
                if (p_CreateCaret(hw, NULL, 2, 12)) {
                    p_SetCaretPos(10, 20);
                    POINT pt = { -1, -1 };
                    if (p_GetCaretPos(&pt)) cok = (pt.x == 10 && pt.y == 20);
                    p_DestroyCaret();
                }
            }
            if (p_SetWindowPos) p_SetWindowPos(hw, NULL, 0, 0, 200, 150, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
            if (p_GetWindowRect) p_GetWindowRect(hw, &wr);
            if (p_GetClientRect) p_GetClientRect(hw, &cr);
            p_DestroyWindow(hw);
        }
        snprintf(out, cap, "msg:%d:%d:%d:%d:%ld:%d", tlen, pgot, sc_pos, cok, (long)(wr.right - wr.left), (cr.right > 0));
        return;
    }
    case 2: { /* user32: menus + accelerators + DPI/metrics */
        HMENU hm = p_CreateMenu ? p_CreateMenu() : NULL;
        HMENU pop = p_CreatePopupMenu ? p_CreatePopupMenu() : NULL;
        int cnt = -1;
        UINT st = 0xFFFFFFFFu;
        if (hm && pop && p_AppendMenuW) {
            p_AppendMenuW(pop, MF_STRING, 101, L"Item1");
            p_AppendMenuW(pop, MF_STRING | MF_GRAYED, 102, L"Item2");
            p_AppendMenuW(hm, MF_POPUP, (UINT_PTR)pop, L"File");
            if (p_CheckMenuItem) p_CheckMenuItem(pop, 101, MF_BYCOMMAND | MF_CHECKED);
            if (p_EnableMenuItem) p_EnableMenuItem(pop, 102, MF_BYCOMMAND | MF_ENABLED);
            if (p_GetMenuItemCount) cnt = p_GetMenuItemCount(pop);
            if (p_GetMenuState) st = p_GetMenuState(pop, 101, MF_BYCOMMAND);
        }
        if (hm && p_DestroyMenu) p_DestroyMenu(hm);
        else if (pop && p_DestroyMenu) p_DestroyMenu(pop);
        ACCEL acc[2] = { { FVIRTKEY | FCONTROL, 'A', 201 }, { FVIRTKEY | FALT, 'B', 202 } };
        HACCEL ha = p_CreateAcceleratorTableW ? p_CreateAcceleratorTableW(acc, 2) : NULL;
        int acnt = (ha && p_CopyAcceleratorTableW) ? p_CopyAcceleratorTableW(ha, NULL, 0) : -1;
        if (ha && p_DestroyAcceleratorTable) p_DestroyAcceleratorTable(ha);
        UINT dpi = p_GetDpiForSystem ? p_GetDpiForSystem() : 0;
        int cx = p_GetSystemMetrics ? p_GetSystemMetrics(SM_CXBORDER) : -1;
        snprintf(out, cap, "mnu:%d:%04X:%d:%d:%d", cnt, (unsigned)(st & 0xFFFFu), acnt, dpi >= 96, cx > 0);
        return;
    }
    case 3: { /* user32: Rect ops + CharUpperBuffW + RegisterClipboardFormatW + GlobalAtom */
        RECT r1 = { 0, 0, 0, 0 }, r2 = { 0, 0, 0, 0 }, ri = { 0, 0, 0, 0 }, ru = { 0, 0, 0, 0 }, rs = { 0, 0, 0, 0 };
        int bi = 0, bu = 0, bs = 0, bpt = 0;
        if (p_SetRect && p_InflateRect && p_IntersectRect && p_UnionRect && p_SubtractRect && p_PtInRect) {
            p_SetRect(&r1, 10, 10, 50, 50);
            p_SetRect(&r2, 30, 30, 80, 80);
            p_InflateRect(&r1, (int)(a % 5), (int)(b % 5));
            bi = p_IntersectRect(&ri, &r1, &r2) ? 1 : 0;
            bu = p_UnionRect(&ru, &r1, &r2) ? 1 : 0;
            bs = p_SubtractRect(&rs, &r1, &r2) ? 1 : 0;
            POINT pt = { 35, 35 };
            bpt = p_PtInRect(&ri, pt) ? 1 : 0;
        }
        WCHAR buf[16] = L"aBc123z";
        DWORD cu = p_CharUpperBuffW ? p_CharUpperBuffW(buf, 7) : 0;
        UINT cf = p_RegisterClipboardFormatW ? p_RegisterClipboardFormatW(L"TitaniaS105ClipFmt") : 0;
        WCHAR cfn[64] = L"";
        int cfl = (cf && p_GetClipboardFormatNameW) ? p_GetClipboardFormatNameW(cf, cfn, 64) : 0;
        ATOM at = GlobalAddAtomW(L"TitaniaS105Atom");
        ATOM fnd = GlobalFindAtomW(L"TitaniaS105Atom");
        if (at) GlobalDeleteAtom(at);
        snprintf(out, cap, "rct:%d:%ld:%d:%ld:%d:%d:%lu:%04X:%d:%d",
                 bi, (long)(ri.right - ri.left), bu, (long)(ru.right - ru.left), bs, bpt, H(cu), (unsigned)buf[0], cfl, at != 0 && at == fnd);
        return;
    }
    case 4: { /* gdi32: Regions (CreateRect/Elliptic, CombineRgn AND/OR/XOR/DIFF/COPY, Offset, Equal, GetRegionData) */
        if (!p_CreateRectRgn || !p_CombineRgn || !p_DeleteObject) { snprintf(out, cap, "nogdi"); return; }
        HRGN r1 = p_CreateRectRgn(0, 0, 40, 40);
        HRGN r2 = p_CreateRectRgn(20, 20, 60, 60);
        HRGN dst = p_CreateRectRgn(0, 0, 1, 1);
        static const int modes[5] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY };
        int cr = p_CombineRgn(dst, r1, r2, modes[a % 5]);
        if (p_OffsetRgn) p_OffsetRgn(dst, (int)(b % 10), (int)(c % 10));
        RECT bx = { 0, 0, 0, 0 };
        int bt = p_GetRgnBox ? p_GetRgnBox(dst, &bx) : 0;
        int pt = p_PtInRegion ? (p_PtInRegion(dst, 25, 25) ? 1 : 0) : -1;
        RECT qr = { 10, 10, 30, 30 };
        int ri = p_RectInRegion ? (p_RectInRegion(dst, &qr) ? 1 : 0) : -1;
        int eq = p_EqualRgn ? (p_EqualRgn(r1, r2) ? 1 : 0) : -1;
        DWORD rds = p_GetRegionData ? p_GetRegionData(dst, 0, NULL) : 0;
        p_DeleteObject(r1); p_DeleteObject(r2); p_DeleteObject(dst);
        snprintf(out, cap, "rgn:%d:%d:%ld:%ld:%d:%d:%d:%lu", cr, bt, (long)(bx.right - bx.left), (long)(bx.bottom - bx.top), pt, ri, eq, H(rds));
        return;
    }
    case 5: { /* gdi32: Paths & Clipping + SaveDC/RestoreDC */
        if (!p_CreateCompatibleDC || !p_DeleteDC || !p_BeginPath || !p_EndPath) { snprintf(out, cap, "nogdi"); return; }
        HDC dc = p_CreateCompatibleDC(NULL);
        HBITMAP bm = (dc && p_CreateCompatibleBitmap) ? p_CreateCompatibleBitmap(dc, 64, 64) : NULL;
        HGDIOBJ old = (dc && bm && p_SelectObject) ? p_SelectObject(dc, bm) : NULL;
        int saved = (dc && p_SaveDC) ? p_SaveDC(dc) : 0;
        int npts = -1, cbt = 0, ex = 0, ix = 0;
        RECT cb = { 0, 0, 0, 0 };
        if (dc) {
            p_BeginPath(dc);
            if (p_MoveToEx) p_MoveToEx(dc, 5, 5, NULL);
            if (p_LineTo) { p_LineTo(dc, 50, 5); p_LineTo(dc, 50, 50); }
            if (p_CloseFigure) p_CloseFigure(dc);
            p_EndPath(dc);
            if (p_FlattenPath) p_FlattenPath(dc);
            if (p_GetPath) npts = p_GetPath(dc, NULL, NULL, 0);
            if (a & 1) {
                HRGN pr = p_PathToRegion ? p_PathToRegion(dc) : NULL;
                if (pr && p_DeleteObject) p_DeleteObject(pr);
            } else if (p_SelectClipPath) {
                p_SelectClipPath(dc, RGN_COPY);
            }
            if (p_ExcludeClipRect) ex = p_ExcludeClipRect(dc, 10, 10, 20, 20);
            if (p_IntersectClipRect) ix = p_IntersectClipRect(dc, 0, 0, 40, 40);
            if (p_GetClipBox) cbt = p_GetClipBox(dc, &cb);
            if (saved && p_RestoreDC) p_RestoreDC(dc, saved);
            if (old && p_SelectObject) p_SelectObject(dc, old);
            if (bm && p_DeleteObject) p_DeleteObject(bm);
            p_DeleteDC(dc);
        }
        snprintf(out, cap, "pth:%d:%d:%d:%d:%ld:%ld", npts, ex, ix, cbt, (long)(cb.right - cb.left), (long)(cb.bottom - cb.top));
        return;
    }
    case 6: { /* gdi32: Transforms & Mapping modes */
        if (!p_CreateCompatibleDC || !p_DeleteDC || !p_SetGraphicsMode || !p_SetWorldTransform) { snprintf(out, cap, "nogdi"); return; }
        HDC dc = p_CreateCompatibleDC(NULL);
        int gm = 0, mm = 0, ok1 = 0, ok2 = 0, ok3 = 0;
        POINT pt = { 10, 20 };
        XFORM outxf;
        memset(&outxf, 0, sizeof(outxf));
        if (dc) {
            gm = p_SetGraphicsMode(dc, GM_ADVANCED);
            if (p_SetMapMode) mm = p_SetMapMode(dc, (a & 1) ? MM_ANISOTROPIC : MM_TEXT);
            if ((a & 1) && p_SetWindowExtEx && p_SetViewportExtEx) {
                p_SetWindowExtEx(dc, 100, 100, NULL);
                p_SetViewportExtEx(dc, 200, 200, NULL);
            }
            XFORM x1 = { 2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f };
            XFORM x2 = { 1.0f, 0.0f, 0.0f, 1.0f, 10.0f, 20.0f };
            ok1 = p_SetWorldTransform(dc, &x1) ? 1 : 0;
            if (p_ModifyWorldTransform) ok2 = p_ModifyWorldTransform(dc, &x2, (b & 1) ? MWT_LEFTMULTIPLY : MWT_RIGHTMULTIPLY) ? 1 : 0;
            if (p_GetWorldTransform) p_GetWorldTransform(dc, &outxf);
            if (p_LPtoDP) ok3 = p_LPtoDP(dc, &pt, 1) ? 1 : 0;
            if (p_DPtoLP) p_DPtoLP(dc, &pt, 1);
            p_DeleteDC(dc);
        }
        snprintf(out, cap, "xfm:%d:%d:%d:%d:%d:%d:%ld:%ld", gm, mm, ok1, ok2, ok3, (int)outxf.eDx, (long)pt.x, (long)pt.y);
        return;
    }
    case 7: { /* gdi32: DIBSection + GetDIBits + Palette + TextMetrics/Extent */
        if (!p_CreateCompatibleDC || !p_DeleteDC || !p_CreateDIBSection) { snprintf(out, cap, "nogdi"); return; }
        HDC dc = p_CreateCompatibleDC(NULL);
        int dib_ok = 0, gdi_lines = 0, obj_sz = 0, pal_idx = -1, tm_ok = 0, ext_ok = 0;
        if (dc) {
            BITMAPINFO bi;
            memset(&bi, 0, sizeof(bi));
            bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bi.bmiHeader.biWidth = 16;
            bi.bmiHeader.biHeight = (a & 1) ? -16 : 16;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            void *bits = NULL;
            HBITMAP dib = p_CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
            if (dib && bits) {
                dib_ok = 1;
                ((DWORD *)bits)[0] = 0x00112233u;
                DIBSECTION ds;
                memset(&ds, 0, sizeof(ds));
                if (p_GetObjectW) obj_sz = p_GetObjectW(dib, (int)sizeof(ds), &ds);
                BYTE outb[16 * 16 * 4];
                if (p_GetDIBits) gdi_lines = p_GetDIBits(dc, dib, 0, 16, outb, &bi, DIB_RGB_COLORS);
                if (p_DeleteObject) p_DeleteObject(dib);
            }
            if (p_CreatePalette && p_GetNearestPaletteIndex) {
                struct { WORD ver; WORD cnt; PALETTEENTRY e[4]; } lp;
                lp.ver = 0x300; lp.cnt = 4;
                lp.e[0] = (PALETTEENTRY){ 0, 0, 0, 0 };
                lp.e[1] = (PALETTEENTRY){ 255, 0, 0, 0 };
                lp.e[2] = (PALETTEENTRY){ 0, 255, 0, 0 };
                lp.e[3] = (PALETTEENTRY){ 0, 0, 255, 0 };
                HPALETTE hp = p_CreatePalette((const LOGPALETTE *)&lp);
                if (hp) {
                    pal_idx = (int)p_GetNearestPaletteIndex(hp, RGB(10, 250, 10));
                    if (p_DeleteObject) p_DeleteObject(hp);
                }
            }
            if (p_GetStockObject && p_SelectObject) p_SelectObject(dc, p_GetStockObject(SYSTEM_FONT));
            TEXTMETRICW tm;
            memset(&tm, 0, sizeof(tm));
            if (p_GetTextMetricsW) tm_ok = p_GetTextMetricsW(dc, &tm) && tm.tmHeight > 0;
            SIZE sz = { 0, 0 };
            if (p_GetTextExtentPoint32W) ext_ok = p_GetTextExtentPoint32W(dc, L"Titania", 7, &sz) && sz.cx > 0;
            p_DeleteDC(dc);
        }
        snprintf(out, cap, "dib:%d:%d:%d:%d:%d:%d", dib_ok, obj_sz, gdi_lines, pal_idx, tm_ok, ext_ok);
        return;
    }
    case 8: { /* shell32: CommandLineToArgvW + PathCleanupSpec + SHGetFolderPathW + SHGetKnownFolderPath + SHCreateDirectoryExW + ExtractIconExW */
        static const WCHAR *cmds[] = {
            L"app.exe \"hello world\" a\\\"b c\\\\",
            L"\"C:\\Program Files\\x.exe\" --flag=1",
            L""
        };
        int argc = -1;
        LPWSTR *argv = p_CommandLineToArgvW ? p_CommandLineToArgvW(cmds[a % 3], &argc) : NULL;
        int a1len = (argv && argc > 1 && argv[1]) ? (int)wcslen(argv[1]) : 0;
        if (argv) LocalFree(argv);
        WCHAR spec[32] = L"a<b>c:d|e?.txt";
        int pcs = p_PathCleanupSpec ? p_PathCleanupSpec(L"C:\\Windows", spec) : -1;
        WCHAR fpath[MAX_PATH] = L"";
        HRESULT hf = p_SHGetFolderPathW ? p_SHGetFolderPathW(NULL, (b & 1) ? 0x0024 /* CSIDL_WINDOWS */ : 0x7FFF, NULL, 0, fpath) : E_NOTIMPL;
        PWSTR kf = NULL;
        HRESULT hkf = p_SHGetKnownFolderPath ? p_SHGetKnownFolderPath((c & 1) ? &G_FOLDER_System : &G_BOGUS, 0, NULL, &kf) : E_NOTIMPL;
        int kfok = (SUCCEEDED(hkf) && kf && kf[0] != 0);
        if (kf && p_CoTaskMemFree) p_CoTaskMemFree(kf);
        WCHAR ndir[MAX_PATH];
        _snwprintf(ndir, MAX_PATH, L"%sshdir_%u", g_scratch, a % 4u);
        ndir[MAX_PATH - 1] = 0;
        RemoveDirectoryW(ndir);
        int mk = p_SHCreateDirectoryExW ? p_SHCreateDirectoryExW(NULL, ndir, NULL) : -1;
        RemoveDirectoryW(ndir);
        UINT icnt = p_ExtractIconExW ? p_ExtractIconExW(L"shell32.dll", -1, NULL, NULL, 0) : 0;
        snprintf(out, cap, "shl:%d:%d:%d:%08lX:%d:%08lX:%d:%d:%d",
                 argc, a1len, pcs, H(hf), fpath[0] != 0, H(hkf), kfok, mk, icnt > 0);
        return;
    }
    case 9: { /* shell32 PIDL (SHParseDisplayName/ILClone/ILGetSize/ILIsEqual/ILFree) + SHGetFileInfoW + MapVirtualKeyW */
        void *pidl = NULL, *cl = NULL;
        HRESULT hr = p_SHParseDisplayName ? p_SHParseDisplayName((a & 1) ? L"C:\\Windows" : L"C:\\NoSuchDir105_xyz", NULL, &pidl, 0, NULL) : E_NOTIMPL;
        UINT psz = (pidl && p_ILGetSize) ? p_ILGetSize(pidl) : 0;
        int eq = -1;
        if (pidl && p_ILClone && p_ILIsEqual && p_ILFree) {
            cl = p_ILClone(pidl);
            if (cl) { eq = p_ILIsEqual(pidl, cl) ? 1 : 0; p_ILFree(cl); }
        }
        if (pidl && p_ILFree) p_ILFree(pidl);
        BYTE sfi[704];
        memset(sfi, 0, sizeof(sfi));
        /* SHFILEINFOW size is 692 on x64, 688 on x86 */
        UINT sfisz = (UINT)(sizeof(void *) == 8 ? 692u : 688u);
        DWORD_PTR fi = p_SHGetFileInfoW ? p_SHGetFileInfoW(L".txt", FILE_ATTRIBUTE_NORMAL, sfi, sfisz, 0x10 /* USEFILEATTRIBUTES */ | 0x400 /* TYPENAME */) : 0;
        UINT sc = p_MapVirtualKeyW ? p_MapVirtualKeyW(0x41u + (b % 26u), 0 /* MAPVK_VK_TO_VSC */) : 0;
        snprintf(out, cap, "pidl:%08lX:%d:%d:%d:%u", H(hr), psz > 0, eq, fi != 0, sc);
        return;
    }
    }
}

static void fuzz_s105_user32_gdi_shell(void)
{
    int ok;
    GUARD_TRY
    g_shell32 = LoadLibraryA("shell32.dll");

    LOAD(g_user32, RegisterClassExW);
    LOAD(g_user32, UnregisterClassW);
    LOAD(g_user32, DefWindowProcW);
    LOAD(g_user32, CreateWindowExW);
    LOAD(g_user32, DestroyWindow);
#ifdef _WIN64
    LOAD(g_user32, GetWindowLongPtrW);
    LOAD(g_user32, SetWindowLongPtrW);
#else
    {
        FARPROC fp1 = g_user32 ? GetProcAddress(g_user32, "GetWindowLongW") : NULL;
        FARPROC fp2 = g_user32 ? GetProcAddress(g_user32, "SetWindowLongW") : NULL;
        memcpy(&p_GetWindowLongPtrW, &fp1, sizeof(fp1));
        memcpy(&p_SetWindowLongPtrW, &fp2, sizeof(fp2));
    }
#endif
    LOAD(g_user32, AdjustWindowRectEx);
    LOAD(g_user32, SetPropW);
    LOAD(g_user32, GetPropW);
    LOAD(g_user32, RemovePropW);
    LOAD(g_user32, GetClassNameW);
    LOAD(g_user32, IsWindow);
    LOAD(g_user32, SendMessageW);
    LOAD(g_user32, PostMessageW);
    LOAD(g_user32, PeekMessageW);
    LOAD(g_user32, RegisterWindowMessageW);
    LOAD(g_user32, SetScrollInfo);
    LOAD(g_user32, GetScrollInfo);
    LOAD(g_user32, CreateCaret);
    LOAD(g_user32, SetCaretPos);
    LOAD(g_user32, GetCaretPos);
    LOAD(g_user32, DestroyCaret);
    LOAD(g_user32, SetWindowPos);
    LOAD(g_user32, GetWindowRect);
    LOAD(g_user32, GetClientRect);
    LOAD(g_user32, CreateMenu);
    LOAD(g_user32, CreatePopupMenu);
    LOAD(g_user32, AppendMenuW);
    LOAD(g_user32, GetMenuItemCount);
    LOAD(g_user32, CheckMenuItem);
    LOAD(g_user32, EnableMenuItem);
    LOAD(g_user32, GetMenuState);
    LOAD(g_user32, DestroyMenu);
    LOAD(g_user32, CreateAcceleratorTableW);
    LOAD(g_user32, CopyAcceleratorTableW);
    LOAD(g_user32, DestroyAcceleratorTable);
    LOAD(g_user32, GetDpiForSystem);
    LOAD(g_user32, GetDpiForWindow);
    LOAD(g_user32, GetSystemMetrics);
    LOAD(g_user32, SetRect);
    LOAD(g_user32, InflateRect);
    LOAD(g_user32, IntersectRect);
    LOAD(g_user32, UnionRect);
    LOAD(g_user32, SubtractRect);
    LOAD(g_user32, PtInRect);
    LOAD(g_user32, CharUpperBuffW);
    LOAD(g_user32, RegisterClipboardFormatW);
    LOAD(g_user32, GetClipboardFormatNameW);
    LOAD(g_user32, DestroyIcon);
    LOAD(g_user32, MapVirtualKeyW);

    LOAD(g_gdi32, CreateCompatibleDC);
    LOAD(g_gdi32, DeleteDC);
    LOAD(g_gdi32, CreateCompatibleBitmap);
    LOAD(g_gdi32, SelectObject);
    LOAD(g_gdi32, DeleteObject);
    LOAD(g_gdi32, GetStockObject);
    LOAD(g_gdi32, CreateRectRgn);
    LOAD(g_gdi32, CreateEllipticRgn);
    LOAD(g_gdi32, CombineRgn);
    LOAD(g_gdi32, OffsetRgn);
    LOAD(g_gdi32, EqualRgn);
    LOAD(g_gdi32, PtInRegion);
    LOAD(g_gdi32, RectInRegion);
    LOAD(g_gdi32, GetRgnBox);
    LOAD(g_gdi32, GetRegionData);
    LOAD(g_gdi32, BeginPath);
    LOAD(g_gdi32, MoveToEx);
    LOAD(g_gdi32, LineTo);
    LOAD(g_gdi32, Rectangle);
    LOAD(g_gdi32, CloseFigure);
    LOAD(g_gdi32, EndPath);
    LOAD(g_gdi32, FlattenPath);
    LOAD(g_gdi32, GetPath);
    LOAD(g_gdi32, PathToRegion);
    LOAD(g_gdi32, SelectClipPath);
    LOAD(g_gdi32, ExcludeClipRect);
    LOAD(g_gdi32, IntersectClipRect);
    LOAD(g_gdi32, GetClipBox);
    LOAD(g_gdi32, SaveDC);
    LOAD(g_gdi32, RestoreDC);
    LOAD(g_gdi32, SetMapMode);
    LOAD(g_gdi32, SetWindowExtEx);
    LOAD(g_gdi32, SetViewportExtEx);
    LOAD(g_gdi32, SetGraphicsMode);
    LOAD(g_gdi32, SetWorldTransform);
    LOAD(g_gdi32, ModifyWorldTransform);
    LOAD(g_gdi32, GetWorldTransform);
    LOAD(g_gdi32, CombineTransform);
    LOAD(g_gdi32, LPtoDP);
    LOAD(g_gdi32, DPtoLP);
    LOAD(g_gdi32, CreateDIBSection);
    LOAD(g_gdi32, GetDIBits);
    LOAD(g_gdi32, GetObjectW);
    LOAD(g_gdi32, CreatePalette);
    LOAD(g_gdi32, GetNearestPaletteIndex);
    LOAD(g_gdi32, GetTextMetricsW);
    LOAD(g_gdi32, GetTextExtentPoint32W);
    LOAD(g_gdi32, GetDeviceCaps);

    LOAD(g_shell32, CommandLineToArgvW);
    LOAD(g_shell32, PathCleanupSpec);
    LOAD(g_shell32, SHGetFolderPathW);
    LOAD(g_shell32, SHGetKnownFolderPath);
    LOAD(g_shell32, SHCreateDirectoryExW);
    LOAD(g_shell32, ExtractIconExW);
    LOAD(g_shell32, SHParseDisplayName);
    LOAD(g_shell32, ILClone);
    LOAD(g_shell32, ILGetSize);
    LOAD(g_shell32, ILIsEqual);
    LOAD(g_shell32, ILFree);
    LOAD(g_shell32, SHGetFileInfoW);

    if (p_RegisterClassExW) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = s105_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"TitaniaS105Cls";
        g_cls_reg = (p_RegisterClassExW(&wc) != 0);
    }
    GUARD_END

    ok = (g_user32 != NULL && g_gdi32 != NULL);
    run_domain("s105_user32_gdi_shell", 0x1050505ULL, 10, ok, "nodll", d5_step);

    if (g_cls_reg && p_UnregisterClassW) p_UnregisterClassW(L"TitaniaS105Cls", GetModuleHandleW(NULL));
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
    printf("# sweep105_oracle: 5 stateful Wave #23 domains x 200 steps = 1000 transitions\n");
    fuzz_s105_p3_com_sat();
    fuzz_s105_ntdll_wineism();
    fuzz_s105_secur32_dbghelp();
    fuzz_s105_kernel32_fs_proc();
    fuzz_s105_user32_gdi_shell();
    common_cleanup();
    fflush(stdout);
    return 0;
}
