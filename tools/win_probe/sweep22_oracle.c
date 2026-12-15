/*
 * sweep22_oracle.c - Sweep Pack 22: MSXML3/6, URLMon/IUri, HTTPAPI,
 *                    WebServices (WWSAPI), ActiveScript/Scrrun (JScript,
 *                    Dictionary, FSO), ESENT, ODBC32, and WinSQLite3
 *
 * Strictly OFFLINE, headless, and CI-safe (no network I/O, no UI prompts,
 * isolated temp directory cleaned up after JetTerm / teardown).
 *
 * Covers 6 deterministic Windows 11 10.0.26100 matrices (~530 probes):
 *   1. msxml6.dll & msxml3.dll: DOMDocument60, DOMDocument30 (loadXML valid/
 *      malformed, parseError, XPath selectNodes/selectSingleNode, DOM mutations,
 *      attributes, getElementsByTagName, text), XMLHTTP60 (open/readyState/
 *      setRequestHeader/abort — strictly offline, no send)
 *   2. urlmon.dll: CreateUri + IUri full property & IsEqual matrix,
 *      CoInternetParseUrl, CoInternetCombineUrl, FindMimeFromData,
 *      CreateURLMonikerEx + IMoniker, CreateAsyncBindCtx(Ex), IsValidURL
 *   3. httpapi.dll: HttpInitialize, HttpCreateServerSession, HttpCreateUrlGroup,
 *      HttpSet/QueryUrlGroupProperty, HttpAdd/RemoveUrlToUrlGroup,
 *      HttpCreateRequestQueue, HttpShutdown/Close/Terminate
 *   4. webservices.dll: WsCreate/GetProperty/Reset/FreeError, WsCreate/Alloc/
 *      Reset/FreeHeap, WsCreateXmlBuffer + Writer/Reader XML roundtrip,
 *      WsEncodeUrl/WsDecodeUrl, WsDateTimeToFileTime/WsFileTimeToDateTime
 *   5. scrrun.dll & jscript.dll: Scripting.Dictionary (Binary & Text compare),
 *      Scripting.FileSystemObject path/exists helpers, JScript IActiveScript +
 *      IActiveScriptParse (expressions, statements, syntax/runtime errors)
 *   6. esent.dll, odbc32.dll, winsqlite3.dll: full ESENT Jet instance/db/table/
 *      column/insert/move/retrieve/close/term; ODBC ENV/DBC/STMT/Attr/DiagRecW;
 *      WinSQLite3 :memory: CREATE/INSERT/SELECT/bind/step/error paths
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#define CNT(a)                  (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL            0x55AA1234u
#define COM_VT(obj)             (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Manual ABI types & _Static_assert checks (verified against x64 & x86 SDK)
 * ========================================================================= */
typedef WCHAR *SW_BSTR;
typedef SHORT  SW_VARIANT_BOOL;

typedef struct {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        LONG      lVal;
        ULONG     ulVal;
        LONGLONG  llVal;
        double    dblVal;
        SHORT     boolVal;
        SW_BSTR   bstrVal;
        void     *punkVal;
        BYTE      raw[sizeof(void *) == 8 ? 16 : 8];
    } u;
} SW_VARIANT;

typedef struct {
    SW_VARIANT *rgvarg;
    LONG       *rgdispidNamedArgs;
    UINT        cArgs;
    UINT        cNamedArgs;
} SW_DISPPARAMS;

typedef struct {
    WORD      wCode;
    WORD      wReserved;
    SW_BSTR   bstrSource;
    SW_BSTR   bstrDescription;
    SW_BSTR   bstrHelpFile;
    DWORD     dwHelpContext;
    void     *pvReserved;
    void     *pfnDeferredFillIn;
    HRESULT   scode;
} SW_EXCEPINFO;

/* HTTPAPI structs */
typedef struct {
    USHORT HttpApiMajorVersion;
    USHORT HttpApiMinorVersion;
} SW_HTTPAPI_VERSION;

typedef struct {
    ULONG Present;
} SW_HTTP_PROPERTY_FLAGS;

typedef struct {
    SW_HTTP_PROPERTY_FLAGS Flags;
    ULONG                  State;
} SW_HTTP_STATE_INFO;

typedef struct {
    SW_HTTP_PROPERTY_FLAGS Flags;
    USHORT                 EntityBody;
    USHORT                 DrainEntityBody;
    USHORT                 RequestQueue;
    USHORT                 IdleConnection;
    USHORT                 HeaderWait;
    ULONG                  MinSendRate;
} SW_HTTP_TIMEOUT_LIMIT_INFO;

/* WebServices structs */
typedef struct {
    ULONG  length;
    WCHAR *chars;
} SW_WS_STRING;

typedef struct {
    ULONG  length;
    BYTE  *bytes;
    void  *dictionary;
    ULONG  id;
} SW_WS_XML_STRING;

typedef struct {
    UINT64 ticks;
    ULONG  format;
} SW_WS_DATETIME;

typedef struct {
    ULONG scheme;
} SW_WS_URL;

typedef struct {
    SW_WS_URL    url;
    SW_WS_STRING host;
    USHORT       port;
    SW_WS_STRING portAsString;
    SW_WS_STRING path;
    SW_WS_STRING query;
    SW_WS_STRING fragment;
} SW_WS_HTTP_URL;

/* ESENT structs */
typedef ULONG_PTR SW_JET_INSTANCE;
typedef ULONG_PTR SW_JET_SESID;
typedef ULONG_PTR SW_JET_TABLEID;
typedef ULONG     SW_JET_DBID;
typedef ULONG     SW_JET_COLUMNID;
typedef LONG      SW_JET_ERR;

typedef struct {
    ULONG           cbStruct;
    SW_JET_COLUMNID columnid;
    ULONG           coltyp;
    USHORT          wCountry;
    USHORT          langid;
    USHORT          cp;
    USHORT          wCollate;
    ULONG           cbMax;
    ULONG           grbit;
} SW_JET_COLUMNDEF;

/* Compile-time ABI verification on both x64 and x86 */
_Static_assert(sizeof(SW_VARIANT) == (sizeof(void *) == 8 ? 24u : 16u), "VARIANT ABI");
_Static_assert(sizeof(SW_DISPPARAMS) == (sizeof(void *) == 8 ? 24u : 16u), "DISPPARAMS ABI");
_Static_assert(sizeof(SW_EXCEPINFO) == (sizeof(void *) == 8 ? 64u : 32u), "EXCEPINFO ABI");
_Static_assert(offsetof(SW_EXCEPINFO, scode) == (sizeof(void *) == 8 ? 56u : 28u), "EXCEPINFO.scode ABI");
_Static_assert(sizeof(SW_HTTPAPI_VERSION) == 4u, "HTTPAPI_VERSION ABI");
_Static_assert(sizeof(SW_HTTP_STATE_INFO) == 8u, "HTTP_STATE_INFO ABI");
_Static_assert(sizeof(SW_HTTP_TIMEOUT_LIMIT_INFO) == 20u, "HTTP_TIMEOUT_LIMIT_INFO ABI");
_Static_assert(sizeof(SW_WS_STRING) == (sizeof(void *) == 8 ? 16u : 8u), "WS_STRING ABI");
_Static_assert(sizeof(SW_WS_XML_STRING) == (sizeof(void *) == 8 ? 32u : 16u), "WS_XML_STRING ABI");
_Static_assert(sizeof(SW_WS_DATETIME) == 16u, "WS_DATETIME ABI");
_Static_assert(sizeof(SW_WS_URL) == 4u, "WS_URL ABI");
_Static_assert(sizeof(SW_WS_HTTP_URL) == (sizeof(void *) == 8 ? 96u : 48u), "WS_HTTP_URL ABI");
_Static_assert(sizeof(SW_JET_COLUMNDEF) == 28u, "JET_COLUMNDEF ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, OLEAUT helpers
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_hr(const char *key, HRESULT hr, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)(uint32_t)hr);
    emit(key, rb, "-", extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

#define TRY_HR(k_, expr_) do { volatile HRESULT _th = 0; \
    probe_try_begin(); _th = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_hr((k_), _th, "-"); probe_try_done(); } while (0)

#define TRY_U32(k_, expr_) do { volatile DWORD _tu = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tu = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_u32_fn((k_), _tu, _tg, "-"); probe_try_done(); } while (0)

#define TRY_INT(k_, expr_) do { volatile long long _ti = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _ti = (long long)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_int_fn((k_), _ti, _tg, "-"); probe_try_done(); } while (0)

static void esc_wstr(const WCHAR *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 7 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void esc_wstr_z(const WCHAR *s, char *dst, size_t cap)
{
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    esc_wstr(s, wcslen(s), dst, cap);
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

typedef SW_BSTR (WINAPI *fn_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *fn_SysFreeString)(SW_BSTR);
typedef UINT    (WINAPI *fn_SysStringLen)(SW_BSTR);
typedef HRESULT (WINAPI *fn_VariantClear)(SW_VARIANT *);
typedef void    (WINAPI *fn_CoTaskMemFree)(void *);
typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *fn_CLSIDFromProgID)(LPCWSTR, GUID *);

static fn_SysAllocString   g_pSysAlloc = NULL;
static fn_SysFreeString    g_pSysFree  = NULL;
static fn_SysStringLen     g_pSysLen   = NULL;
static fn_VariantClear     g_pVarClear = NULL;
static fn_CoTaskMemFree    g_pCoFree   = NULL;
static fn_CoCreateInstance g_pCoCreate = NULL;
static fn_CLSIDFromProgID  g_pProgId   = NULL;

static void init_ole_ptrs(void)
{
    g_pSysAlloc = (fn_SysAllocString)gpa(L"oleaut32.dll", "SysAllocString");
    g_pSysFree  = (fn_SysFreeString)gpa(L"oleaut32.dll", "SysFreeString");
    g_pSysLen   = (fn_SysStringLen)gpa(L"oleaut32.dll", "SysStringLen");
    g_pVarClear = (fn_VariantClear)gpa(L"oleaut32.dll", "VariantClear");
    g_pCoFree   = (fn_CoTaskMemFree)gpa(L"ole32.dll", "CoTaskMemFree");
    g_pCoCreate = (fn_CoCreateInstance)gpa(L"ole32.dll", "CoCreateInstance");
    g_pProgId   = (fn_CLSIDFromProgID)gpa(L"ole32.dll", "CLSIDFromProgID");
}

static SW_BSTR bstr_new(const WCHAR *s) { return (g_pSysAlloc && s) ? g_pSysAlloc(s) : NULL; }
static void    bstr_free(SW_BSTR b)     { if (g_pSysFree && b) g_pSysFree(b); }
static void    var_clear(SW_VARIANT *v) { if (g_pVarClear && v) g_pVarClear(v); }

static SW_VARIANT var_bstr(const WCHAR *s)
{
    SW_VARIANT v;
    memset(&v, 0, sizeof(v));
    v.vt = 8; /* VT_BSTR */
    v.u.bstrVal = bstr_new(s);
    return v;
}

static SW_VARIANT var_i4(LONG x)
{
    SW_VARIANT v;
    memset(&v, 0, sizeof(v));
    v.vt = 3; /* VT_I4 */
    v.u.lVal = x;
    return v;
}

static SW_VARIANT var_bool(BOOL b)
{
    SW_VARIANT v;
    memset(&v, 0, sizeof(v));
    v.vt = 11; /* VT_BOOL */
    v.u.boolVal = b ? -1 : 0;
    return v;
}

static WCHAR g_tmpdir_w[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(g_tmpdir_w, MAX_PATH, L"%stitania_sw22_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmpdir_w, NULL);
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else DeleteFileW(child);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static const GUID SW_GUID_NULL =
    { 0x00000000u, 0x0000u, 0x0000u, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };
static const GUID SW_IID_IUnknown =
    { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IDispatch =
    { 0x00020400u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* =========================================================================
 * Section 1: msxml6.dll & msxml3.dll (~135 probes)
 * ========================================================================= */
static const GUID SW_CLSID_DOMDocument60 =
    { 0x88D96A05u, 0xF192u, 0x11D4u, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID SW_CLSID_DOMDocument30 =
    { 0xF5078F32u, 0xC551u, 0x11D3u, { 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21 } };
static const GUID SW_CLSID_XMLHTTP60 =
    { 0x88D96A0Au, 0xF192u, 0x11D4u, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID SW_IID_IXMLDOMDocument3 =
    { 0x2933BF96u, 0x7B36u, 0x11D2u, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
static const GUID SW_IID_IXMLDOMDocument2 =
    { 0x2933BF95u, 0x7B36u, 0x11D2u, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
static const GUID SW_IID_IXMLHTTPRequest =
    { 0xED8C108Du, 0x4349u, 0x11D2u, { 0x91, 0xA4, 0x00, 0xC0, 0x4F, 0x79, 0x69, 0xE8 } };

static void probe_dom_doc(const char *pfx, const GUID *clsid, const GUID *iid, int is_v3)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_PutAsync)(void *, SW_VARIANT_BOOL);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetAsync)(void *, SW_VARIANT_BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_LoadXML)(void *, SW_BSTR, SW_VARIANT_BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetBstr)(void *, SW_BSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PutBstr)(void *, SW_BSTR);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetObj)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetLong)(void *, LONG *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SelStr)(void *, SW_BSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreateEl)(void *, SW_BSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Append)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Remove)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SetAttr)(void *, SW_BSTR, SW_VARIANT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetAttr)(void *, SW_BSTR, SW_VARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_RemAttr)(void *, SW_BSTR);
    typedef HRESULT (STDMETHODCALLTYPE *fn_ListItem)(void *, LONG, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_SetProp)(void *, SW_BSTR, SW_VARIANT);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Clone)(void *, SW_VARIANT_BOOL, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_HasChild)(void *, SW_VARIANT_BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_CreatePI)(void *, SW_BSTR, SW_BSTR, void **);

    char k[80], ex[192], sb[128];
    void *pDoc = NULL;
    HRESULT hr = g_pCoCreate(clsid, NULL, 1u, iid, &pDoc);
    snprintf(k, sizeof(k), "%s.cocreate", pfx);
    emit_hr(k, hr, pDoc ? "NONNULL" : "NULL");
    if (FAILED(hr) || !pDoc) return;

    snprintf(k, sizeof(k), "%s.put_async_F", pfx);
    emit_hr(k, COM_FN(fn_PutAsync, pDoc, 63)(pDoc, 0), "-");
    SW_VARIANT_BOOL asyncV = -1;
    hr = COM_FN(fn_GetAsync, pDoc, 62)(pDoc, &asyncV);
    snprintf(k, sizeof(k), "%s.get_async", pfx);
    snprintf(ex, sizeof(ex), "v=%d", (int)asyncV);
    emit_hr(k, hr, ex);

    if (is_v3) {
        SW_BSTR sp = bstr_new(L"SelectionLanguage");
        SW_VARIANT sv = var_bstr(L"XPath");
        snprintf(k, sizeof(k), "%s.setProp_xpath", pfx);
        emit_hr(k, COM_FN(fn_SetProp, pDoc, 80)(pDoc, sp, sv), "-");
        bstr_free(sp);
        var_clear(&sv);
    }

    static const WCHAR kXml[] =
        L"<root xmlns:ns=\"urn:t\"><item id=\"1\" cat=\"a\">Alpha &amp; Beta</item>"
        L"<item id=\"2\" cat=\"b\"><![CDATA[<raw>&]]></item><ns:tag>NSVal</ns:tag></root>";
    SW_BSTR bXml = bstr_new(kXml);
    SW_VARIANT_BOOL ok = 0;
    hr = COM_FN(fn_LoadXML, pDoc, 65)(pDoc, bXml, &ok);
    bstr_free(bXml);
    snprintf(k, sizeof(k), "%s.loadXML_valid", pfx);
    snprintf(ex, sizeof(ex), "ok=%d", (int)ok);
    emit_hr(k, hr, ex);

    /* parseError on valid XML */
    void *pErr = NULL;
    hr = COM_FN(fn_GetObj, pDoc, 60)(pDoc, &pErr);
    if (SUCCEEDED(hr) && pErr) {
        LONG ec = -1, ln = -1, lp = -1;
        COM_FN(fn_GetLong, pErr, 7)(pErr, &ec);
        COM_FN(fn_GetLong, pErr, 11)(pErr, &ln);
        COM_FN(fn_GetLong, pErr, 12)(pErr, &lp);
        snprintf(k, sizeof(k), "%s.parseErr_valid", pfx);
        snprintf(ex, sizeof(ex), "ec=0x%08lx,ln=%ld,lp=%ld", (unsigned long)(uint32_t)ec, ln, lp);
        emit_hr(k, hr, ex);
        com_release(pErr);
    }

    /* get_xml */
    SW_BSTR bOut = NULL;
    hr = COM_FN(fn_GetBstr, pDoc, 34)(pDoc, &bOut);
    snprintf(k, sizeof(k), "%s.get_xml", pfx);
    snprintf(ex, sizeof(ex), "len_gt40=%d,has_root=%d",
             (bOut && wcslen(bOut) > 40) ? 1 : 0, (bOut && wcsstr(bOut, L"<root")) ? 1 : 0);
    emit_hr(k, hr, ex);
    bstr_free(bOut);

    /* documentElement */
    void *pRoot = NULL;
    hr = COM_FN(fn_GetObj, pDoc, 45)(pDoc, &pRoot);
    snprintf(k, sizeof(k), "%s.docElement", pfx);
    emit_hr(k, hr, pRoot ? "NONNULL" : "NULL");
    if (SUCCEEDED(hr) && pRoot) {
        SW_BSTR bTag = NULL;
        hr = COM_FN(fn_GetBstr, pRoot, 43)(pRoot, &bTag);
        esc_wstr_z(bTag, sb, sizeof(sb));
        snprintf(k, sizeof(k), "%s.root.tagName", pfx);
        snprintf(ex, sizeof(ex), "tag=%s", sb);
        emit_hr(k, hr, ex);
        bstr_free(bTag);

        LONG nt = -1;
        hr = COM_FN(fn_GetLong, pRoot, 10)(pRoot, &nt);
        snprintf(k, sizeof(k), "%s.root.nodeType", pfx);
        snprintf(ex, sizeof(ex), "t=%ld", nt);
        emit_hr(k, hr, ex);

        SW_VARIANT_BOOL hc = 0;
        hr = COM_FN(fn_HasChild, pRoot, 22)(pRoot, &hc);
        snprintf(k, sizeof(k), "%s.root.hasChild", pfx);
        snprintf(ex, sizeof(ex), "v=%d", (int)hc);
        emit_hr(k, hr, ex);

        void *pChList = NULL;
        hr = COM_FN(fn_GetObj, pRoot, 12)(pRoot, &pChList);
        if (SUCCEEDED(hr) && pChList) {
            LONG clen = -1;
            COM_FN(fn_GetLong, pChList, 8)(pChList, &clen);
            snprintf(k, sizeof(k), "%s.root.childNodes_len", pfx);
            snprintf(ex, sizeof(ex), "len=%ld", clen);
            emit_hr(k, hr, ex);
            com_release(pChList);
        }

        void *pLast = NULL;
        hr = COM_FN(fn_GetObj, pRoot, 14)(pRoot, &pLast);
        if (SUCCEEDED(hr) && pLast) {
            SW_BSTR bNm = NULL, bPf = NULL, bNs = NULL, bBn = NULL;
            COM_FN(fn_GetBstr, pLast, 7)(pLast, &bNm);
            COM_FN(fn_GetBstr, pLast, 40)(pLast, &bPf);
            COM_FN(fn_GetBstr, pLast, 39)(pLast, &bNs);
            COM_FN(fn_GetBstr, pLast, 41)(pLast, &bBn);
            char s1[32], s2[16], s3[32], s4[32];
            esc_wstr_z(bNm, s1, sizeof(s1)); esc_wstr_z(bPf, s2, sizeof(s2));
            esc_wstr_z(bNs, s3, sizeof(s3)); esc_wstr_z(bBn, s4, sizeof(s4));
            snprintf(k, sizeof(k), "%s.lastChild.ns", pfx);
            snprintf(ex, sizeof(ex), "nm=%s,pf=%s,ns=%s,bn=%s", s1, s2, s3, s4);
            emit_hr(k, hr, ex);
            bstr_free(bNm); bstr_free(bPf); bstr_free(bNs); bstr_free(bBn);
            com_release(pLast);
        }

        void *pCloneD = NULL, *pCloneS = NULL;
        hr = COM_FN(fn_Clone, pRoot, 24)(pRoot, -1, &pCloneD);
        snprintf(k, sizeof(k), "%s.root.cloneDeep", pfx);
        emit_hr(k, hr, pCloneD ? "NONNULL" : "NULL");
        if (pCloneD) com_release(pCloneD);
        hr = COM_FN(fn_Clone, pRoot, 24)(pRoot, 0, &pCloneS);
        snprintf(k, sizeof(k), "%s.root.cloneShallow", pfx);
        emit_hr(k, hr, pCloneS ? "NONNULL" : "NULL");
        if (pCloneS) com_release(pCloneS);
    }

    /* Node factory methods */
    {
        void *pTmp = NULL;
        SW_BSTR bT = bstr_new(L"txt"), bC = bstr_new(L"cmt"), bCD = bstr_new(L"raw"), bPiT = bstr_new(L"xml-stylesheet"), bPiD = bstr_new(L"type=\"text/xsl\"");
        hr = COM_FN(fn_CreateEl, pDoc, 49)(pDoc, bT, &pTmp);
        snprintf(k, sizeof(k), "%s.createTextNode", pfx);
        emit_hr(k, hr, pTmp ? "NONNULL" : "NULL");
        if (pTmp) { com_release(pTmp); pTmp = NULL; }

        hr = COM_FN(fn_CreateEl, pDoc, 50)(pDoc, bC, &pTmp);
        snprintf(k, sizeof(k), "%s.createComment", pfx);
        emit_hr(k, hr, pTmp ? "NONNULL" : "NULL");
        if (pTmp) { com_release(pTmp); pTmp = NULL; }

        hr = COM_FN(fn_CreateEl, pDoc, 51)(pDoc, bCD, &pTmp);
        snprintf(k, sizeof(k), "%s.createCDATA", pfx);
        emit_hr(k, hr, pTmp ? "NONNULL" : "NULL");
        if (pTmp) { com_release(pTmp); pTmp = NULL; }

        hr = COM_FN(fn_GetObj, pDoc, 48)(pDoc, &pTmp);
        snprintf(k, sizeof(k), "%s.createDocFrag", pfx);
        emit_hr(k, hr, pTmp ? "NONNULL" : "NULL");
        if (pTmp) { com_release(pTmp); pTmp = NULL; }

        hr = COM_FN(fn_CreatePI, pDoc, 52)(pDoc, bPiT, bPiD, &pTmp);
        snprintf(k, sizeof(k), "%s.createPI", pfx);
        emit_hr(k, hr, pTmp ? "NONNULL" : "NULL");
        if (pTmp) { com_release(pTmp); pTmp = NULL; }

        bstr_free(bT); bstr_free(bC); bstr_free(bCD); bstr_free(bPiT); bstr_free(bPiD);
    }

    /* selectNodes //item */
    SW_BSTR qAll = bstr_new(L"//item");
    void *pList = NULL;
    hr = COM_FN(fn_SelStr, pDoc, 36)(pDoc, qAll, &pList);
    bstr_free(qAll);
    snprintf(k, sizeof(k), "%s.selectNodes_item", pfx);
    emit_hr(k, hr, pList ? "NONNULL" : "NULL");
    if (SUCCEEDED(hr) && pList) {
        LONG len = -1;
        hr = COM_FN(fn_GetLong, pList, 8)(pList, &len);
        snprintf(k, sizeof(k), "%s.selectNodes.len", pfx);
        snprintf(ex, sizeof(ex), "len=%ld", len);
        emit_hr(k, hr, ex);

        void *n0 = NULL, *n1 = NULL, *n99 = (void *)(uintptr_t)1;
        hr = COM_FN(fn_ListItem, pList, 7)(pList, 0, &n0);
        if (SUCCEEDED(hr) && n0) {
            SW_BSTR bt = NULL;
            COM_FN(fn_GetBstr, n0, 26)(n0, &bt);
            esc_wstr_z(bt, sb, sizeof(sb));
            snprintf(k, sizeof(k), "%s.item0.text", pfx);
            snprintf(ex, sizeof(ex), "txt=%s", sb);
            emit_hr(k, hr, ex);
            bstr_free(bt);
            com_release(n0);
        }
        hr = COM_FN(fn_ListItem, pList, 7)(pList, 1, &n1);
        if (SUCCEEDED(hr) && n1) {
            SW_BSTR bt = NULL;
            COM_FN(fn_GetBstr, n1, 26)(n1, &bt);
            esc_wstr_z(bt, sb, sizeof(sb));
            snprintf(k, sizeof(k), "%s.item1.cdata", pfx);
            snprintf(ex, sizeof(ex), "txt=%s", sb);
            emit_hr(k, hr, ex);
            bstr_free(bt);
            com_release(n1);
        }
        hr = COM_FN(fn_ListItem, pList, 7)(pList, 99, &n99);
        snprintf(k, sizeof(k), "%s.item99_oob", pfx);
        snprintf(ex, sizeof(ex), "node=%s", n99 ? "NONNULL" : "NULL");
        emit_hr(k, hr, ex);
        if (hr == S_OK && n99 && n99 != (void *)(uintptr_t)1) com_release(n99);
        com_release(pList);
    }

    /* selectSingleNode valid, missing, count(), invalid XPath */
    SW_BSTR q2 = bstr_new(L"//item[@id='2']");
    void *pOne = NULL;
    hr = COM_FN(fn_SelStr, pDoc, 37)(pDoc, q2, &pOne);
    bstr_free(q2);
    snprintf(k, sizeof(k), "%s.selSingle.id2", pfx);
    if (SUCCEEDED(hr) && pOne) {
        SW_BSTR bt = NULL;
        COM_FN(fn_GetBstr, pOne, 26)(pOne, &bt);
        esc_wstr_z(bt, sb, sizeof(sb));
        snprintf(ex, sizeof(ex), "txt=%s", sb);
        emit_hr(k, hr, ex);
        bstr_free(bt);
        com_release(pOne);
    } else {
        emit_hr(k, hr, "NULL");
    }

    SW_BSTR qMiss = bstr_new(L"//item[@id='99']");
    pOne = (void *)(uintptr_t)1;
    hr = COM_FN(fn_SelStr, pDoc, 37)(pDoc, qMiss, &pOne);
    bstr_free(qMiss);
    snprintf(k, sizeof(k), "%s.selSingle.miss", pfx);
    snprintf(ex, sizeof(ex), "node=%s", pOne ? "NONNULL" : "NULL");
    emit_hr(k, hr, ex);
    if (hr == S_OK && pOne && pOne != (void *)(uintptr_t)1) com_release(pOne);

    SW_BSTR qCnt = bstr_new(L"count(//item)");
    pOne = NULL;
    hr = COM_FN(fn_SelStr, pDoc, 37)(pDoc, qCnt, &pOne);
    bstr_free(qCnt);
    snprintf(k, sizeof(k), "%s.selSingle.count_err", pfx);
    emit_hr(k, hr, "-");
    if (pOne) com_release(pOne);

    SW_BSTR qBad = bstr_new(L"///bad[[[xpath");
    pOne = NULL;
    hr = COM_FN(fn_SelStr, pDoc, 37)(pDoc, qBad, &pOne);
    bstr_free(qBad);
    snprintf(k, sizeof(k), "%s.selSingle.bad_xpath", pfx);
    emit_hr(k, hr, "-");
    if (pOne) com_release(pOne);

    /* DOM creation + attributes + appendChild + getElementsByTagName + removeChild */
    SW_BSTR bElNm = bstr_new(L"added");
    void *pEl = NULL;
    hr = COM_FN(fn_CreateEl, pDoc, 47)(pDoc, bElNm, &pEl);
    snprintf(k, sizeof(k), "%s.createElement", pfx);
    emit_hr(k, hr, pEl ? "NONNULL" : "NULL");
    if (SUCCEEDED(hr) && pEl) {
        SW_BSTR bAK = bstr_new(L"k1");
        SW_VARIANT vAV = var_bstr(L"val1");
        snprintf(k, sizeof(k), "%s.el.setAttr", pfx);
        emit_hr(k, COM_FN(fn_SetAttr, pEl, 45)(pEl, bAK, vAV), "-");
        var_clear(&vAV);

        SW_VARIANT vGot; memset(&vGot, 0, sizeof(vGot));
        hr = COM_FN(fn_GetAttr, pEl, 44)(pEl, bAK, &vGot);
        esc_wstr_z(vGot.vt == 8 ? vGot.u.bstrVal : NULL, sb, sizeof(sb));
        snprintf(k, sizeof(k), "%s.el.getAttr_ok", pfx);
        snprintf(ex, sizeof(ex), "vt=%u,v=%s", vGot.vt, sb);
        emit_hr(k, hr, ex);
        var_clear(&vGot);

        SW_BSTR bMissA = bstr_new(L"no_attr");
        memset(&vGot, 0, sizeof(vGot));
        hr = COM_FN(fn_GetAttr, pEl, 44)(pEl, bMissA, &vGot);
        snprintf(k, sizeof(k), "%s.el.getAttr_miss", pfx);
        snprintf(ex, sizeof(ex), "vt=%u", vGot.vt);
        emit_hr(k, hr, ex);
        var_clear(&vGot);
        bstr_free(bMissA);

        snprintf(k, sizeof(k), "%s.el.remAttr", pfx);
        emit_hr(k, COM_FN(fn_RemAttr, pEl, 46)(pEl, bAK), "-");
        memset(&vGot, 0, sizeof(vGot));
        hr = COM_FN(fn_GetAttr, pEl, 44)(pEl, bAK, &vGot);
        snprintf(k, sizeof(k), "%s.el.getAttr_after_rem", pfx);
        snprintf(ex, sizeof(ex), "vt=%u", vGot.vt);
        emit_hr(k, hr, ex);
        var_clear(&vGot);
        bstr_free(bAK);

        SW_BSTR bTxt = bstr_new(L"HelloDOM");
        snprintf(k, sizeof(k), "%s.el.put_text", pfx);
        emit_hr(k, COM_FN(fn_PutBstr, pEl, 27)(pEl, bTxt), "-");
        bstr_free(bTxt);
        SW_BSTR bTxtGot = NULL;
        hr = COM_FN(fn_GetBstr, pEl, 26)(pEl, &bTxtGot);
        esc_wstr_z(bTxtGot, sb, sizeof(sb));
        snprintf(k, sizeof(k), "%s.el.get_text", pfx);
        snprintf(ex, sizeof(ex), "txt=%s", sb);
        emit_hr(k, hr, ex);
        bstr_free(bTxtGot);

        if (pRoot) {
            void *pApp = NULL;
            hr = COM_FN(fn_Append, pRoot, 21)(pRoot, pEl, &pApp);
            snprintf(k, sizeof(k), "%s.appendChild", pfx);
            emit_hr(k, hr, pApp ? "NONNULL" : "NULL");
            if (pApp) com_release(pApp);

            void *pByTag = NULL;
            hr = COM_FN(fn_SelStr, pDoc, 55)(pDoc, bElNm, &pByTag);
            LONG tlen = -1;
            if (SUCCEEDED(hr) && pByTag) {
                COM_FN(fn_GetLong, pByTag, 8)(pByTag, &tlen);
                com_release(pByTag);
            }
            snprintf(k, sizeof(k), "%s.getByTagName_added", pfx);
            snprintf(ex, sizeof(ex), "len=%ld", tlen);
            emit_hr(k, hr, ex);

            void *pRem = NULL;
            hr = COM_FN(fn_Remove, pRoot, 20)(pRoot, pEl, &pRem);
            snprintf(k, sizeof(k), "%s.removeChild", pfx);
            emit_hr(k, hr, pRem ? "NONNULL" : "NULL");
            if (pRem) com_release(pRem);
        }
        com_release(pEl);
    }
    bstr_free(bElNm);
    if (pRoot) com_release(pRoot);

    /* Malformed XML + parseError */
    SW_BSTR bBad = bstr_new(L"<root><unclosed></root>");
    ok = -1;
    hr = COM_FN(fn_LoadXML, pDoc, 65)(pDoc, bBad, &ok);
    bstr_free(bBad);
    snprintf(k, sizeof(k), "%s.loadXML_malformed", pfx);
    snprintf(ex, sizeof(ex), "ok=%d", (int)ok);
    emit_hr(k, hr, ex);

    pErr = NULL;
    hr = COM_FN(fn_GetObj, pDoc, 60)(pDoc, &pErr);
    if (SUCCEEDED(hr) && pErr) {
        LONG ec = 0, ln = -1, lp = -1;
        COM_FN(fn_GetLong, pErr, 7)(pErr, &ec);
        COM_FN(fn_GetLong, pErr, 11)(pErr, &ln);
        COM_FN(fn_GetLong, pErr, 12)(pErr, &lp);
        snprintf(k, sizeof(k), "%s.parseErr_malformed", pfx);
        snprintf(ex, sizeof(ex), "ec=0x%08lx,ln=%ld,lp=%ld", (unsigned long)(uint32_t)ec, ln, lp);
        emit_hr(k, hr, ex);
        com_release(pErr);
    }

    /* Empty XML */
    SW_BSTR bEmp = bstr_new(L"");
    ok = -1;
    hr = COM_FN(fn_LoadXML, pDoc, 65)(pDoc, bEmp, &ok);
    bstr_free(bEmp);
    snprintf(k, sizeof(k), "%s.loadXML_empty", pfx);
    snprintf(ex, sizeof(ex), "ok=%d", (int)ok);
    emit_hr(k, hr, ex);

    /* Null out probe at end */
    snprintf(k, sizeof(k), "%s.loadXML_null_out", pfx);
    SW_BSTR bSm = bstr_new(L"<a/>");
    TRY_HR(k, COM_FN(fn_LoadXML, pDoc, 65)(pDoc, bSm, NULL));
    bstr_free(bSm);

    com_release(pDoc);
}

static void probe_sec1_msxml(void)
{
    if (!g_pCoCreate || !g_pSysAlloc) return;
    probe_dom_doc("msxml6", &SW_CLSID_DOMDocument60, &SW_IID_IXMLDOMDocument3, 0);
    probe_dom_doc("msxml3", &SW_CLSID_DOMDocument30, &SW_IID_IXMLDOMDocument2, 1);

    /* XMLHTTP60 (strictly offline — NEVER call send()) */
    void *pHttp = NULL;
    HRESULT hr = g_pCoCreate(&SW_CLSID_XMLHTTP60, NULL, 1u, &SW_IID_IXMLHTTPRequest, &pHttp);
    emit_hr("msxml6.xhr.cocreate", hr, pHttp ? "NONNULL" : "NULL");
    if (SUCCEEDED(hr) && pHttp) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_Open)(void *, SW_BSTR, SW_BSTR, SW_VARIANT, SW_VARIANT, SW_VARIANT);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetHdr)(void *, SW_BSTR, SW_BSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetHdr)(void *, SW_BSTR, SW_BSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetBstr)(void *, SW_BSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Abort)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetRS)(void *, LONG *);

        char ex[96];
        LONG rs = -1;
        hr = COM_FN(fn_GetRS, pHttp, 19)(pHttp, &rs);
        snprintf(ex, sizeof(ex), "rs=%ld", rs);
        emit_hr("msxml6.xhr.readyState_init", hr, ex);

        SW_BSTR hk = bstr_new(L"X-Test"), hv = bstr_new(L"123");
        emit_hr("msxml6.xhr.setHdr_before_open", COM_FN(fn_SetHdr, pHttp, 8)(pHttp, hk, hv), "-");
        SW_BSTR bhOut = NULL;
        emit_hr("msxml6.xhr.getHdr_before_send", COM_FN(fn_GetHdr, pHttp, 9)(pHttp, hk, &bhOut), "-");
        bstr_free(bhOut); bhOut = NULL;
        emit_hr("msxml6.xhr.getAllHdrs_before_send", COM_FN(fn_GetBstr, pHttp, 10)(pHttp, &bhOut), "-");
        bstr_free(bhOut); bhOut = NULL;
        LONG stv = -1;
        emit_hr("msxml6.xhr.status_before_send", COM_FN(fn_GetRS, pHttp, 13)(pHttp, &stv), "-");
        emit_hr("msxml6.xhr.statusTxt_before_send", COM_FN(fn_GetBstr, pHttp, 14)(pHttp, &bhOut), "-");
        bstr_free(bhOut); bhOut = NULL;
        emit_hr("msxml6.xhr.respTxt_before_send", COM_FN(fn_GetBstr, pHttp, 16)(pHttp, &bhOut), "-");
        bstr_free(bhOut); bhOut = NULL;

        SW_BSTR bm = bstr_new(L"GET"), bmPost = bstr_new(L"POST"), bmHead = bstr_new(L"HEAD");
        SW_BSTR bu = bstr_new(L"http://127.0.0.1:1/probe");
        SW_VARIANT vAsync = var_bool(FALSE), vEmp;
        memset(&vEmp, 0, sizeof(vEmp));
        emit_hr("msxml6.xhr.open_ok", COM_FN(fn_Open, pHttp, 7)(pHttp, bm, bu, vAsync, vEmp, vEmp), "-");
        rs = -1;
        hr = COM_FN(fn_GetRS, pHttp, 19)(pHttp, &rs);
        snprintf(ex, sizeof(ex), "rs=%ld", rs);
        emit_hr("msxml6.xhr.readyState_opened", hr, ex);

        emit_hr("msxml6.xhr.setHdr_ok", COM_FN(fn_SetHdr, pHttp, 8)(pHttp, hk, hv), "-");
        SW_BSTR bEmp = bstr_new(L"");
        emit_hr("msxml6.xhr.setHdr_empty_k", COM_FN(fn_SetHdr, pHttp, 8)(pHttp, bEmp, hv), "-");
        emit_hr("msxml6.xhr.abort", COM_FN(fn_Abort, pHttp, 12)(pHttp), "-");
        rs = -1;
        hr = COM_FN(fn_GetRS, pHttp, 19)(pHttp, &rs);
        snprintf(ex, sizeof(ex), "rs=%ld", rs);
        emit_hr("msxml6.xhr.readyState_aborted", hr, ex);

        emit_hr("msxml6.xhr.open_post", COM_FN(fn_Open, pHttp, 7)(pHttp, bmPost, bu, vAsync, vEmp, vEmp), "-");
        emit_hr("msxml6.xhr.open_head", COM_FN(fn_Open, pHttp, 7)(pHttp, bmHead, bu, vAsync, vEmp, vEmp), "-");
        COM_FN(fn_Abort, pHttp, 12)(pHttp);

        SW_BSTR bBadU = bstr_new(L":::bad:::");
        emit_hr("msxml6.xhr.open_bad_url", COM_FN(fn_Open, pHttp, 7)(pHttp, bm, bBadU, vAsync, vEmp, vEmp), "-");
        emit_hr("msxml6.xhr.open_empty_url", COM_FN(fn_Open, pHttp, 7)(pHttp, bm, bEmp, vAsync, vEmp, vEmp), "-");
        emit_hr("msxml6.xhr.open_empty_meth", COM_FN(fn_Open, pHttp, 7)(pHttp, bEmp, bu, vAsync, vEmp, vEmp), "-");
        TRY_HR("msxml6.xhr.open_null_url", COM_FN(fn_Open, pHttp, 7)(pHttp, bm, NULL, vAsync, vEmp, vEmp));
        TRY_HR("msxml6.xhr.open_null_meth", COM_FN(fn_Open, pHttp, 7)(pHttp, NULL, bu, vAsync, vEmp, vEmp));

        bstr_free(hk); bstr_free(hv); bstr_free(bm); bstr_free(bmPost); bstr_free(bmHead);
        bstr_free(bu); bstr_free(bEmp); bstr_free(bBadU);
        com_release(pHttp);
    }
}

/* =========================================================================
 * Section 2: urlmon.dll (~120 probes)
 * ========================================================================= */
static void probe_sec2_urlmon(void)
{
    typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    typedef HRESULT (WINAPI *fn_ParseUrl)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_CombineUrl)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_FindMime)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
    typedef HRESULT (WINAPI *fn_CreateUrlMkEx)(void *, LPCWSTR, void **, DWORD);
    typedef HRESULT (WINAPI *fn_CreateAsyncBC)(DWORD, void *, void *, void **);
    typedef HRESULT (WINAPI *fn_CreateAsyncBCEx)(void *, DWORD, void *, void *, void **, DWORD);
    typedef HRESULT (WINAPI *fn_IsValidURL)(void *, LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_CompareUrl)(LPCWSTR, LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_ProtoFlags)(LPCWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_CreateBindCtx)(DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_UriBstr)(void *, SW_BSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_UriDword)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_UriHasProp)(void *, DWORD, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_UriPropLen)(void *, DWORD, DWORD *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_UriPropDw)(void *, DWORD, DWORD *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_UriEq)(void *, void *, BOOL *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MkDisp)(void *, void *, void *, LPWSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MkEq)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_MkSys)(void *, DWORD *);

    fn_CreateUri      pCrUri  = (fn_CreateUri)gpa(L"urlmon.dll", "CreateUri");
    fn_ParseUrl       pParse  = (fn_ParseUrl)gpa(L"urlmon.dll", "CoInternetParseUrl");
    fn_CombineUrl     pComb   = (fn_CombineUrl)gpa(L"urlmon.dll", "CoInternetCombineUrl");
    fn_FindMime       pMime   = (fn_FindMime)gpa(L"urlmon.dll", "FindMimeFromData");
    fn_CreateUrlMkEx  pMkEx   = (fn_CreateUrlMkEx)gpa(L"urlmon.dll", "CreateURLMonikerEx");
    fn_CreateAsyncBC  pAsBC   = (fn_CreateAsyncBC)gpa(L"urlmon.dll", "CreateAsyncBindCtx");
    fn_CreateAsyncBCEx pAsBCx = (fn_CreateAsyncBCEx)gpa(L"urlmon.dll", "CreateAsyncBindCtxEx");
    fn_IsValidURL     pValidU = (fn_IsValidURL)gpa(L"urlmon.dll", "IsValidURL");
    fn_CompareUrl     pCmpUrl = (fn_CompareUrl)gpa(L"urlmon.dll", "CoInternetCompareUrl");
    fn_ProtoFlags     pPFlags = (fn_ProtoFlags)gpa(L"urlmon.dll", "CoInternetGetProtocolFlags");
    fn_CreateBindCtx  pCrBC   = (fn_CreateBindCtx)gpa(L"ole32.dll", "CreateBindCtx");

    char ex[192], sb[128];

    /* 2a. CreateUri + IUri */
    if (pCrUri) {
        void *u1 = NULL, *u2 = NULL, *u3 = NULL;
        HRESULT hr = pCrUri(L"http://user:pass@example.com:8080/a/b/../c?k=1&m=2#frag", 0x100u /* CANONICALIZE */, 0, &u1);
        emit_hr("urlmon.uri.http_full", hr, u1 ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && u1) {
            DWORD dw = 0;
            SW_BSTR b = NULL;
            hr = COM_FN(fn_UriDword, u1, 24)(u1, &dw);
            snprintf(ex, sizeof(ex), "v=%lu", (unsigned long)dw);
            emit_hr("urlmon.uri.http.scheme", hr, ex);

            dw = 0; hr = COM_FN(fn_UriDword, u1, 23)(u1, &dw);
            snprintf(ex, sizeof(ex), "v=%lu", (unsigned long)dw);
            emit_hr("urlmon.uri.http.port", hr, ex);

            dw = 0; hr = COM_FN(fn_UriDword, u1, 26)(u1, &dw);
            snprintf(ex, sizeof(ex), "mask=0x%08lx", (unsigned long)dw);
            emit_hr("urlmon.uri.http.props", hr, ex);

            static const struct { const char *name; int slot; } bprops[] = {
                { "schemeName", 19 }, { "host", 13 }, { "path", 15 }, { "query", 17 },
                { "fragment", 12 }, { "absUri", 7 }, { "rawUri", 18 },
                { "userName", 21 }, { "password", 14 }, { "domain", 10 },
                { "authority", 8 }, { "displayUri", 9 }, { "extension", 11 },
                { "pathAndQuery", 16 }, { "userInfo", 20 }
            };
            for (size_t i = 0; i < CNT(bprops); i++) {
                b = NULL;
                hr = COM_FN(fn_UriBstr, u1, bprops[i].slot)(u1, &b);
                esc_wstr_z(b, sb, sizeof(sb));
                char k[64];
                snprintf(k, sizeof(k), "urlmon.uri.http.%s", bprops[i].name);
                snprintf(ex, sizeof(ex), "v=%s", sb);
                emit_hr(k, hr, ex);
                bstr_free(b);
            }

            dw = 0; hr = COM_FN(fn_UriDword, u1, 22)(u1, &dw);
            snprintf(ex, sizeof(ex), "ht=%lu", (unsigned long)dw);
            emit_hr("urlmon.uri.http.hostType", hr, ex);

            dw = 0; hr = COM_FN(fn_UriDword, u1, 25)(u1, &dw);
            snprintf(ex, sizeof(ex), "z=%lu", (unsigned long)dw);
            emit_hr("urlmon.uri.http.zone", hr, ex);

            BOOL hp = FALSE; DWORD plen = 0, pdw = 0;
            hr = COM_FN(fn_UriHasProp, u1, 6)(u1, 6u /* HOST */, &hp);
            snprintf(ex, sizeof(ex), "has=%d", hp ? 1 : 0);
            emit_hr("urlmon.uri.http.hasHost", hr, ex);

            hr = COM_FN(fn_UriPropLen, u1, 4)(u1, 6u, &plen, 0);
            snprintf(ex, sizeof(ex), "len=%lu", (unsigned long)plen);
            emit_hr("urlmon.uri.http.hostLen", hr, ex);

            hr = COM_FN(fn_UriPropDw, u1, 5)(u1, 16u /* PORT */, &pdw, 0);
            snprintf(ex, sizeof(ex), "port=%lu", (unsigned long)pdw);
            emit_hr("urlmon.uri.http.propDwPort", hr, ex);

            pCrUri(L"http://user:pass@example.com:8080/a/c?k=1&m=2#frag", 0x100u, 0, &u2);
            pCrUri(L"https://example.org/x", 0x100u, 0, &u3);
            BOOL eq = FALSE;
            if (u2) {
                hr = COM_FN(fn_UriEq, u1, 27)(u1, u2, &eq);
                snprintf(ex, sizeof(ex), "eq=%d", eq ? 1 : 0);
                emit_hr("urlmon.uri.isEqual_same", hr, ex);
                com_release(u2);
            }
            if (u3) {
                eq = TRUE;
                hr = COM_FN(fn_UriEq, u1, 27)(u1, u3, &eq);
                snprintf(ex, sizeof(ex), "eq=%d", eq ? 1 : 0);
                emit_hr("urlmon.uri.isEqual_diff", hr, ex);

                DWORD sc = 0, pt = 0;
                COM_FN(fn_UriDword, u3, 24)(u3, &sc);
                COM_FN(fn_UriDword, u3, 23)(u3, &pt);
                snprintf(ex, sizeof(ex), "sc=%lu,pt=%lu", (unsigned long)sc, (unsigned long)pt);
                emit_hr("urlmon.uri.https", 0, ex);
                com_release(u3);
            }
            eq = TRUE;
            emit_hr("urlmon.uri.isEqual_null", COM_FN(fn_UriEq, u1, 27)(u1, NULL, &eq), "-");
            com_release(u1);
        }

        /* file, mailto, ipv6, relative, flags */
        void *uf = NULL;
        hr = pCrUri(L"file:///C:/Windows/win.ini", 0x100u, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            DWORD sc = 0; SW_BSTR bp = NULL;
            COM_FN(fn_UriDword, uf, 24)(uf, &sc);
            COM_FN(fn_UriBstr, uf, 15)(uf, &bp);
            esc_wstr_z(bp, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "sc=%lu,path=%s", (unsigned long)sc, sb);
            emit_hr("urlmon.uri.file", hr, ex);
            bstr_free(bp); com_release(uf);
        } else emit_hr("urlmon.uri.file", hr, "-");

        uf = NULL;
        hr = pCrUri(L"mailto:alice@example.com", 0x100u, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            DWORD sc = 0; SW_BSTR ba = NULL;
            COM_FN(fn_UriDword, uf, 24)(uf, &sc);
            COM_FN(fn_UriBstr, uf, 7)(uf, &ba);
            esc_wstr_z(ba, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "sc=%lu,abs=%s", (unsigned long)sc, sb);
            emit_hr("urlmon.uri.mailto", hr, ex);
            bstr_free(ba); com_release(uf);
        } else emit_hr("urlmon.uri.mailto", hr, "-");

        uf = NULL;
        hr = pCrUri(L"http://[::1]:8081/v6", 0x100u, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            DWORD pt = 0; SW_BSTR bh = NULL;
            COM_FN(fn_UriDword, uf, 23)(uf, &pt);
            COM_FN(fn_UriBstr, uf, 13)(uf, &bh);
            esc_wstr_z(bh, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "host=%s,pt=%lu", sb, (unsigned long)pt);
            emit_hr("urlmon.uri.ipv6", hr, ex);
            bstr_free(bh); com_release(uf);
        } else emit_hr("urlmon.uri.ipv6", hr, "-");

        uf = NULL;
        emit_hr("urlmon.uri.rel_disallow", pCrUri(L"a/b/c?q=1", 0u, 0, &uf), "-");
        if (uf) { com_release(uf); uf = NULL; }
        hr = pCrUri(L"a/b/c?q=1", 0x1u /* ALLOW_RELATIVE */, 0, &uf);
        emit_hr("urlmon.uri.rel_allow", hr, uf ? "NONNULL" : "NULL");
        if (uf) { com_release(uf); uf = NULL; }

        hr = pCrUri(L"http://example.com/a/b/../c#drop", 0x108u /* CANON|NOFRAG */, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            SW_BSTR ba = NULL;
            COM_FN(fn_UriBstr, uf, 7)(uf, &ba);
            esc_wstr_z(ba, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "abs=%s", sb);
            emit_hr("urlmon.uri.nofrag", hr, ex);
            bstr_free(ba); com_release(uf);
        } else emit_hr("urlmon.uri.nofrag", hr, "-");

        uf = NULL;
        hr = pCrUri(L"http://example.com/a/b/../c", 0x10u /* NO_CANON */, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            SW_BSTR bp = NULL;
            COM_FN(fn_UriBstr, uf, 15)(uf, &bp);
            esc_wstr_z(bp, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "path=%s", sb);
            emit_hr("urlmon.uri.nocanon", hr, ex);
            bstr_free(bp); com_release(uf);
        } else emit_hr("urlmon.uri.nocanon", hr, "-");

        uf = NULL;
        hr = pCrUri(L"ftp://ftp.example.com:2121/pub/file.bin", 0x100u, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            DWORD sc = 0, pt = 0; SW_BSTR bp = NULL;
            COM_FN(fn_UriDword, uf, 24)(uf, &sc);
            COM_FN(fn_UriDword, uf, 23)(uf, &pt);
            COM_FN(fn_UriBstr, uf, 15)(uf, &bp);
            esc_wstr_z(bp, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "sc=%lu,pt=%lu,p=%s", (unsigned long)sc, (unsigned long)pt, sb);
            emit_hr("urlmon.uri.ftp", hr, ex);
            bstr_free(bp); com_release(uf);
        } else emit_hr("urlmon.uri.ftp", hr, "-");

        uf = NULL;
        hr = pCrUri(L"http://EXAMPLE.COM:80/A%20B", 0x100u, 0, &uf);
        if (SUCCEEDED(hr) && uf) {
            SW_BSTR ba = NULL;
            COM_FN(fn_UriBstr, uf, 7)(uf, &ba);
            esc_wstr_z(ba, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "abs=%s", sb);
            emit_hr("urlmon.uri.norm_defport", hr, ex);
            bstr_free(ba); com_release(uf);
        } else emit_hr("urlmon.uri.norm_defport", hr, "-");

        uf = NULL;
        emit_hr("urlmon.uri.empty", pCrUri(L"", 0, 0, &uf), "-");
        if (uf) { com_release(uf); uf = NULL; }
        emit_hr("urlmon.uri.bad_port", pCrUri(L"http://example.com:99999/", 0, 0, &uf), "-");
        if (uf) { com_release(uf); uf = NULL; }
        TRY_HR("urlmon.uri.null_url", pCrUri(NULL, 0, 0, &uf));
        TRY_HR("urlmon.uri.null_out", pCrUri(L"http://example.com/", 0, 0, NULL));
    }

    /* 2b. CoInternetParseUrl & CoInternetCombineUrl */
    if (pParse) {
        static const struct { const char *name; const WCHAR *url; int act; DWORD fl; } pcases[] = {
            { "canon",       L"http://example.com/a/b/../c", 1, 0 },
            { "friendly",    L"http://example.com/hello%20world", 2, 0 },
            { "sec_url",     L"http://example.com:80/a/b", 3, 1 },
            { "rootdoc",     L"http://example.com/a/b/c.html", 4, 0 },
            { "doc",         L"http://example.com/a/b#frag", 5, 0 },
            { "anchor",      L"http://example.com/a/b#frag", 6, 0 },
            { "path_from_u", L"file:///C:/temp/a%20b.txt", 9, 0 },
            { "u_from_path", L"C:\\temp\\a b.txt", 10, 0 },
            { "schema",      L"https://example.com/x", 13, 0 },
            { "domain",      L"https://sub.example.com:443/x", 15, 0 },
            { "escape",      L"a b#c", 18, 0 },
            { "unescape",    L"a%20b%23c", 19, 0 }
        };
        for (size_t i = 0; i < CNT(pcases); i++) {
            WCHAR out[256] = {0}; DWORD cch = 0;
            HRESULT hr = pParse(pcases[i].url, pcases[i].act, pcases[i].fl, out, (DWORD)CNT(out), &cch, 0);
            esc_wstr_z(out, sb, sizeof(sb));
            char k[64];
            snprintf(k, sizeof(k), "urlmon.parse.%s", pcases[i].name);
            snprintf(ex, sizeof(ex), "cch=%lu,v=%s", (unsigned long)cch, sb);
            emit_hr(k, hr, ex);
        }
        WCHAR sm[4] = {0}; DWORD cch = 0;
        emit_hr("urlmon.parse.small_buf", pParse(L"http://example.com/abcdef", 1, 0, sm, 4, &cch, 0), "-");
        emit_hr("urlmon.parse.bad_act", pParse(L"http://example.com/", 999, 0, sm, 4, &cch, 0), "-");
        TRY_HR("urlmon.parse.null_url", pParse(NULL, 1, 0, sm, 4, &cch, 0));
        TRY_HR("urlmon.parse.null_out", pParse(L"http://example.com/", 1, 0, NULL, 16, &cch, 0));
    }

    if (pComb) {
        static const struct { const char *name; const WCHAR *base; const WCHAR *rel; } ccases[] = {
            { "parent",  L"http://example.com/a/b/c.html", L"../d.html" },
            { "root",    L"http://example.com/a/b/",       L"/root.txt" },
            { "abs_ovr", L"http://example.com/a/",         L"https://other.org/z" },
            { "query",   L"http://example.com/a/p",        L"?q=1#f" }
        };
        for (size_t i = 0; i < CNT(ccases); i++) {
            WCHAR out[256] = {0}; DWORD cch = 0;
            HRESULT hr = pComb(ccases[i].base, ccases[i].rel, 0, out, (DWORD)CNT(out), &cch, 0);
            esc_wstr_z(out, sb, sizeof(sb));
            char k[64];
            snprintf(k, sizeof(k), "urlmon.combine.%s", ccases[i].name);
            snprintf(ex, sizeof(ex), "v=%s", sb);
            emit_hr(k, hr, ex);
        }
        WCHAR sm[4] = {0}; DWORD cch = 0;
        emit_hr("urlmon.combine.small_buf", pComb(L"http://example.com/a/", L"b.html", 0, sm, 4, &cch, 0), "-");
        TRY_HR("urlmon.combine.null_base", pComb(NULL, L"b.html", 0, sm, 4, &cch, 0));
        TRY_HR("urlmon.combine.null_out", pComb(L"http://example.com/", L"b", 0, NULL, 16, &cch, 0));
    }

    /* 2c. FindMimeFromData */
    if (pMime) {
        static const BYTE bHtml[] = "<html><body>Hello</body></html>";
        static const BYTE bPng[]  = { 0x89,'P','N','G',0x0D,0x0A,0x1A,0x0A,0,0,0,0x0D,'I','H','D','R' };
        static const BYTE bJpg[]  = { 0xFF,0xD8,0xFF,0xE0,0x00,0x10,'J','F','I','F',0x00,0x01 };
        static const BYTE bGif[]  = "GIF89a\x01\x00\x01\x00\x80\x00\x00";
        static const BYTE bBmp[]  = { 'B','M',0x36,0x00,0x00,0x00,0,0,0,0,0x36,0,0,0,0x28,0,0,0 };
        static const BYTE bPdf[]  = "%PDF-1.4\n1 0 obj\n<<>>\nendobj\n";
        static const BYTE bZip[]  = { 'P','K',0x03,0x04,0x14,0x00,0,0,0,0 };
        static const BYTE bXml[]  = "<?xml version=\"1.0\"?><root/>";
        static const BYTE bTxt[]  = "Hello plain ASCII text\r\n";
        static const BYTE bBin[]  = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x00,0xFF,0xFE };

        static const struct { const char *name; const WCHAR *url; const BYTE *buf; DWORD len; const WCHAR *prop; } mcases[] = {
            { "html",     NULL,          bHtml, sizeof(bHtml)-1, NULL },
            { "png",      NULL,          bPng,  sizeof(bPng),    NULL },
            { "jpeg",     NULL,          bJpg,  sizeof(bJpg),    NULL },
            { "gif",      NULL,          bGif,  sizeof(bGif)-1,  NULL },
            { "bmp",      NULL,          bBmp,  sizeof(bBmp),    NULL },
            { "pdf",      NULL,          bPdf,  sizeof(bPdf)-1,  NULL },
            { "zip",      NULL,          bZip,  sizeof(bZip),    NULL },
            { "xml",      NULL,          bXml,  sizeof(bXml)-1,  NULL },
            { "text",     NULL,          bTxt,  sizeof(bTxt)-1,  NULL },
            { "binary",   NULL,          bBin,  sizeof(bBin),    NULL },
            { "url_txt",  L"file.txt",   NULL,  0,               NULL },
            { "url_html", L"index.html", NULL,  0,               NULL },
            { "prop_json",NULL,          NULL,  0,               L"application/json" }
        };
        for (size_t i = 0; i < CNT(mcases); i++) {
            BYTE wbuf[512];
            void *pbuf = NULL;
            if (mcases[i].buf && mcases[i].len > 0 && mcases[i].len < sizeof(wbuf)) {
                memset(wbuf, 0, sizeof(wbuf));
                memcpy(wbuf, mcases[i].buf, mcases[i].len);
                pbuf = wbuf;
            }
            LPWSTR volatile mOut = NULL;
            volatile HRESULT hr = 0;
            char k[64];
            snprintf(k, sizeof(k), "urlmon.mime.%s", mcases[i].name);
            probe_try_begin();
            hr = pMime(NULL, mcases[i].url, pbuf, mcases[i].len, mcases[i].prop, 0, (LPWSTR *)&mOut, 0);
            probe_try_end();
            if (_exc) {
                emit_exc(k, _exc_code);
            } else {
                esc_wstr_z(mOut, sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "m=%s", sb);
                emit_hr(k, hr, ex);
                if (mOut && g_pCoFree) g_pCoFree(mOut);
            }
            probe_try_done();
        }
        LPWSTR mOut = NULL;
        TRY_HR("urlmon.mime.null_both", pMime(NULL, NULL, NULL, 0, NULL, 0, &mOut, 0));
        if (mOut && g_pCoFree) g_pCoFree(mOut);
        TRY_HR("urlmon.mime.null_out", pMime(NULL, L"a.txt", NULL, 0, NULL, 0, NULL, 0));
    }

    /* 2d. CreateURLMonikerEx, CreateAsyncBindCtx(Ex), IsValidURL */
    if (pMkEx) {
        void *mk1 = NULL, *mk2 = NULL, *mk3 = NULL;
        HRESULT hr = pMkEx(NULL, L"http://example.com/dir/page.html", &mk1, 1u /* URL_MK_UNIFORM */);
        emit_hr("urlmon.mk.create_abs", hr, mk1 ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && mk1) {
            void *pbc = NULL;
            if (pCrBC) pCrBC(0, &pbc);
            if (pbc) {
                LPWSTR dn = NULL;
                hr = COM_FN(fn_MkDisp, mk1, 20)(mk1, pbc, NULL, &dn);
                esc_wstr_z(dn, sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "dn=%s", sb);
                emit_hr("urlmon.mk.getDisplayName", hr, ex);
                if (dn && g_pCoFree) g_pCoFree(dn);
                com_release(pbc);
            }
            DWORD sys = 0;
            hr = COM_FN(fn_MkSys, mk1, 22)(mk1, &sys);
            snprintf(ex, sizeof(ex), "sys=%lu", (unsigned long)sys);
            emit_hr("urlmon.mk.isSys", hr, ex);

            hr = pMkEx(mk1, L"sub.html", &mk2, 1u);
            emit_hr("urlmon.mk.create_rel", hr, mk2 ? "NONNULL" : "NULL");
            pMkEx(NULL, L"http://example.com/dir/page.html", &mk3, 1u);
            if (mk3) {
                emit_hr("urlmon.mk.isEqual_same", COM_FN(fn_MkEq, mk1, 13)(mk1, mk3), "-");
                com_release(mk3);
            }
            if (mk2) {
                emit_hr("urlmon.mk.isEqual_diff", COM_FN(fn_MkEq, mk1, 13)(mk1, mk2), "-");
                com_release(mk2);
            }
            com_release(mk1);
        }
        TRY_HR("urlmon.mk.null_out", pMkEx(NULL, L"http://example.com/", NULL, 1u));
    }

    if (pAsBC) {
        void *pbc = NULL, *pbcBad = NULL;
        HRESULT hr = pAsBC(0, NULL, NULL, &pbc);
        emit_hr("urlmon.asyncBC.ok", hr, pbc ? "NONNULL" : "NULL");
        if (pbc) com_release(pbc);
        TRY_HR("urlmon.asyncBC.bad_res", pAsBC(1, NULL, NULL, &pbcBad));
        if (pbcBad) com_release(pbcBad);
        TRY_HR("urlmon.asyncBC.null_out", pAsBC(0, NULL, NULL, NULL));
    }
    if (pAsBCx) {
        void *pbc = NULL;
        HRESULT hr = pAsBCx(NULL, 0, NULL, NULL, &pbc, 0);
        emit_hr("urlmon.asyncBCEx.ok", hr, pbc ? "NONNULL" : "NULL");
        if (pbc) com_release(pbc);
        TRY_HR("urlmon.asyncBCEx.null_out", pAsBCx(NULL, 0, NULL, NULL, NULL, 0));
    }
    if (pValidU) {
        emit_hr("urlmon.isValid.http", pValidU(NULL, L"http://example.com/", 0), "-");
        emit_hr("urlmon.isValid.https", pValidU(NULL, L"https://example.com:443/a", 0), "-");
        emit_hr("urlmon.isValid.file", pValidU(NULL, L"file:///C:/a.txt", 0), "-");
        emit_hr("urlmon.isValid.bad", pValidU(NULL, L"not a url", 0), "-");
        emit_hr("urlmon.isValid.empty", pValidU(NULL, L"", 0), "-");
        TRY_HR("urlmon.isValid.null", pValidU(NULL, NULL, 0));
    }
    if (pCmpUrl) {
        emit_hr("urlmon.cmpUrl.eq_exact", pCmpUrl(L"http://example.com/a", L"http://example.com/a", 0), "-");
        emit_hr("urlmon.cmpUrl.eq_case", pCmpUrl(L"http://example.com/a", L"http://EXAMPLE.COM/a", 0), "-");
        emit_hr("urlmon.cmpUrl.diff", pCmpUrl(L"http://example.com/a", L"http://example.com/b", 0), "-");
        TRY_HR("urlmon.cmpUrl.null", pCmpUrl(NULL, L"http://example.com/", 0));
    }
    if (pPFlags) {
        DWORD fl = 0;
        HRESULT hr = pPFlags(L"http://example.com/", &fl, 0);
        snprintf(ex, sizeof(ex), "fl=0x%08lx", (unsigned long)fl);
        emit_hr("urlmon.protoFlags.http", hr, ex);
        fl = 0; hr = pPFlags(L"https://example.com/", &fl, 0);
        snprintf(ex, sizeof(ex), "fl=0x%08lx", (unsigned long)fl);
        emit_hr("urlmon.protoFlags.https", hr, ex);
        fl = 0; hr = pPFlags(L"file:///C:/a.txt", &fl, 0);
        snprintf(ex, sizeof(ex), "fl=0x%08lx", (unsigned long)fl);
        emit_hr("urlmon.protoFlags.file", hr, ex);
    }
}

/* =========================================================================
 * Section 3: httpapi.dll (~60 probes)
 * ========================================================================= */
static void probe_sec3_httpapi(void)
{
    typedef ULONG (WINAPI *fn_HttpInit)(SW_HTTPAPI_VERSION, ULONG, void *);
    typedef ULONG (WINAPI *fn_HttpTerm)(ULONG, void *);
    typedef ULONG (WINAPI *fn_HttpCrSess)(SW_HTTPAPI_VERSION, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *fn_HttpClSess)(ULONGLONG);
    typedef ULONG (WINAPI *fn_HttpCrGrp)(ULONGLONG, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *fn_HttpClGrp)(ULONGLONG);
    typedef ULONG (WINAPI *fn_HttpAddUrl)(ULONGLONG, LPCWSTR, ULONGLONG, ULONG);
    typedef ULONG (WINAPI *fn_HttpRemUrl)(ULONGLONG, LPCWSTR, ULONG);
    typedef ULONG (WINAPI *fn_HttpSetProp)(ULONGLONG, ULONG, void *, ULONG);
    typedef ULONG (WINAPI *fn_HttpQryProp)(ULONGLONG, ULONG, void *, ULONG, ULONG *);
    typedef ULONG (WINAPI *fn_HttpCrRQ)(SW_HTTPAPI_VERSION, LPCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *fn_HttpShutRQ)(HANDLE);
    typedef ULONG (WINAPI *fn_HttpClRQ)(HANDLE);

    fn_HttpInit    pInit   = (fn_HttpInit)gpa(L"httpapi.dll", "HttpInitialize");
    fn_HttpTerm    pTerm   = (fn_HttpTerm)gpa(L"httpapi.dll", "HttpTerminate");
    fn_HttpCrSess  pCrSess = (fn_HttpCrSess)gpa(L"httpapi.dll", "HttpCreateServerSession");
    fn_HttpClSess  pClSess = (fn_HttpClSess)gpa(L"httpapi.dll", "HttpCloseServerSession");
    fn_HttpCrGrp   pCrGrp  = (fn_HttpCrGrp)gpa(L"httpapi.dll", "HttpCreateUrlGroup");
    fn_HttpClGrp   pClGrp  = (fn_HttpClGrp)gpa(L"httpapi.dll", "HttpCloseUrlGroup");
    fn_HttpAddUrl  pAddUrl = (fn_HttpAddUrl)gpa(L"httpapi.dll", "HttpAddUrlToUrlGroup");
    fn_HttpRemUrl  pRemUrl = (fn_HttpRemUrl)gpa(L"httpapi.dll", "HttpRemoveUrlFromUrlGroup");
    fn_HttpSetProp pSetP   = (fn_HttpSetProp)gpa(L"httpapi.dll", "HttpSetUrlGroupProperty");
    fn_HttpQryProp pQryP   = (fn_HttpQryProp)gpa(L"httpapi.dll", "HttpQueryUrlGroupProperty");
    fn_HttpSetProp pSetSP  = (fn_HttpSetProp)gpa(L"httpapi.dll", "HttpSetServerSessionProperty");
    fn_HttpQryProp pQrySP  = (fn_HttpQryProp)gpa(L"httpapi.dll", "HttpQueryServerSessionProperty");
    fn_HttpCrRQ    pCrRQ   = (fn_HttpCrRQ)gpa(L"httpapi.dll", "HttpCreateRequestQueue");
    fn_HttpShutRQ  pShutRQ = (fn_HttpShutRQ)gpa(L"httpapi.dll", "HttpShutdownRequestQueue");
    fn_HttpClRQ    pClRQ   = (fn_HttpClRQ)gpa(L"httpapi.dll", "HttpCloseRequestQueue");

    if (!pInit || !pTerm) return;

    SW_HTTPAPI_VERSION v0 = { 0, 0 }, v1 = { 1, 0 }, v2 = { 2, 0 }, v3 = { 3, 0 };
    char ex[192];

    /* Init negative probes */
    emit_u32_fn("http.init.v3_bad", pInit(v3, 1u, NULL), GLE_SENTINEL, "-");
    emit_u32_fn("http.init.v0_bad", pInit(v0, 1u, NULL), GLE_SENTINEL, "-");
    emit_u32_fn("http.init.bad_flags", pInit(v2, 0xFFu, NULL), GLE_SENTINEL, "-");
    emit_u32_fn("http.init.flags0", pInit(v2, 0u, NULL), GLE_SENTINEL, "-");
    TRY_U32("http.init.nonnull_res", pInit(v2, 1u, (void *)(uintptr_t)1));

    /* v1 init + term */
    ULONG r1 = pInit(v1, 1u /* SERVER */, NULL);
    emit_u32_fn("http.init.v1_srv", r1, GLE_SENTINEL, "-");
    if (r1 == 0) emit_u32_fn("http.term.v1_srv", pTerm(1u, NULL), GLE_SENTINEL, "-");

    /* v2 init (SERVER | CONFIG) */
    ULONG r2 = pInit(v2, 3u, NULL);
    emit_u32_fn("http.init.v2_srv_cfg", r2, GLE_SENTINEL, "-");

    if (r2 == 0 && pCrSess && pClSess && pCrGrp && pClGrp) {
        ULONGLONG sid = 0, sidBad = 0, gid = 0, gidBad = 0;
        emit_u32_fn("http.sess.v1_bad", pCrSess(v1, &sidBad, 0), GLE_SENTINEL, "-");
        emit_u32_fn("http.sess.v3_bad", pCrSess(v3, &sidBad, 0), GLE_SENTINEL, "-");
        emit_u32_fn("http.sess.bad_res", pCrSess(v2, &sidBad, 1), GLE_SENTINEL, "-");
        TRY_U32("http.sess.null_out", pCrSess(v2, NULL, 0));

        ULONG rs = pCrSess(v2, &sid, 0);
        snprintf(ex, sizeof(ex), "nz=%d", sid ? 1 : 0);
        emit_u32_fn("http.sess.create_v2", rs, GLE_SENTINEL, ex);

        if (rs == 0 && sid && pSetSP && pQrySP) {
            SW_HTTP_STATE_INFO ss = { { 1u }, 1u };
            emit_u32_fn("http.sess.setState_inact", pSetSP(sid, 5u, &ss, (ULONG)sizeof(ss)), GLE_SENTINEL, "-");
            SW_HTTP_STATE_INFO qss = { { 0 }, 99 }; ULONG rl = 0;
            ULONG rsq = pQrySP(sid, 5u, &qss, (ULONG)sizeof(qss), &rl);
            snprintf(ex, sizeof(ex), "pres=%lu,st=%lu", (unsigned long)qss.Flags.Present, (unsigned long)qss.State);
            emit_u32_fn("http.sess.qryState", rsq, GLE_SENTINEL, ex);
            ss.State = 0u;
            emit_u32_fn("http.sess.setState_act", pSetSP(sid, 5u, &ss, (ULONG)sizeof(ss)), GLE_SENTINEL, "-");
            emit_u32_fn("http.sess.setProp_badid", pSetSP(sid, 99u, &ss, (ULONG)sizeof(ss)), GLE_SENTINEL, "-");
            TRY_U32("http.sess.setProp_badsess", pSetSP(0, 5u, &ss, (ULONG)sizeof(ss)));
            emit_u32_fn("http.sess.qryProp_small", pQrySP(sid, 5u, &qss, 2u, &rl), GLE_SENTINEL, "-");
        }

        TRY_U32("http.grp.bad_sess0", pCrGrp(0, &gidBad, 0));
        TRY_U32("http.grp.bad_sess_dead", pCrGrp(0xDEADULL, &gidBad, 0));
        if (rs == 0 && sid) {
            emit_u32_fn("http.grp.bad_res", pCrGrp(sid, &gidBad, 1), GLE_SENTINEL, "-");
            TRY_U32("http.grp.null_out", pCrGrp(sid, NULL, 0));

            ULONG rg = pCrGrp(sid, &gid, 0);
            snprintf(ex, sizeof(ex), "nz=%d", gid ? 1 : 0);
            emit_u32_fn("http.grp.create", rg, GLE_SENTINEL, ex);

            if (rg == 0 && gid) {
                /* UrlGroup properties: State (5) and Timeouts (3) */
                if (pSetP && pQryP) {
                    SW_HTTP_STATE_INFO st = { { 1u }, 1u /* Inactive */ };
                    emit_u32_fn("http.grp.setState_inact", pSetP(gid, 5u, &st, (ULONG)sizeof(st)), GLE_SENTINEL, "-");

                    SW_HTTP_STATE_INFO qst = { { 0 }, 99 }; ULONG retLen = 0;
                    ULONG rq = pQryP(gid, 5u, &qst, (ULONG)sizeof(qst), &retLen);
                    snprintf(ex, sizeof(ex), "pres=%lu,st=%lu,len=%lu",
                             (unsigned long)qst.Flags.Present, (unsigned long)qst.State, (unsigned long)retLen);
                    emit_u32_fn("http.grp.qryState_inact", rq, GLE_SENTINEL, ex);

                    st.State = 0u; /* Active */
                    emit_u32_fn("http.grp.setState_act", pSetP(gid, 5u, &st, (ULONG)sizeof(st)), GLE_SENTINEL, "-");

                    SW_HTTP_TIMEOUT_LIMIT_INFO to = {0};
                    to.Flags.Present = 1u;
                    to.EntityBody = 30;
                    to.HeaderWait = 15;
                    emit_u32_fn("http.grp.setTimeouts", pSetP(gid, 3u, &to, (ULONG)sizeof(to)), GLE_SENTINEL, "-");

                    SW_HTTP_TIMEOUT_LIMIT_INFO qto = {0}; retLen = 0;
                    rq = pQryP(gid, 3u, &qto, (ULONG)sizeof(qto), &retLen);
                    snprintf(ex, sizeof(ex), "eb=%u,hw=%u", qto.EntityBody, qto.HeaderWait);
                    emit_u32_fn("http.grp.qryTimeouts", rq, GLE_SENTINEL, ex);

                    emit_u32_fn("http.grp.setProp_badid", pSetP(gid, 99u, &st, (ULONG)sizeof(st)), GLE_SENTINEL, "-");
                    emit_u32_fn("http.grp.setProp_small", pSetP(gid, 5u, &st, 2u), GLE_SENTINEL, "-");
                    emit_u32_fn("http.grp.qryProp_small", pQryP(gid, 5u, &qst, 2u, &retLen), GLE_SENTINEL, "-");
                    TRY_U32("http.grp.setProp_badgrp", pSetP(0, 5u, &st, (ULONG)sizeof(st)));
                    TRY_U32("http.grp.setProp_null", pSetP(gid, 5u, NULL, (ULONG)sizeof(st)));
                }

                /* AddUrlToUrlGroup / RemoveUrlFromUrlGroup */
                if (pAddUrl && pRemUrl) {
                    static const WCHAR kUrl[] = L"http://127.0.0.1:58221/titania_sw22/";
                    ULONG ra = pAddUrl(gid, kUrl, 0x1234ULL, 0);
                    emit_u32_fn("http.url.add_valid", ra, GLE_SENTINEL, "-");
                    if (ra == 0) {
                        emit_u32_fn("http.url.add_dup", pAddUrl(gid, kUrl, 0x1234ULL, 0), GLE_SENTINEL, "-");
                        emit_u32_fn("http.url.rem_valid", pRemUrl(gid, kUrl, 0), GLE_SENTINEL, "-");
                        emit_u32_fn("http.url.rem_again", pRemUrl(gid, kUrl, 0), GLE_SENTINEL, "-");
                    }
                    emit_u32_fn("http.url.add_bad_syntax", pAddUrl(gid, L"not_a_url", 0, 0), GLE_SENTINEL, "-");
                    emit_u32_fn("http.url.add_no_slash", pAddUrl(gid, L"http://127.0.0.1:58221/noslash", 0, 0), GLE_SENTINEL, "-");
                    emit_u32_fn("http.url.add_ftp", pAddUrl(gid, L"ftp://127.0.0.1:58221/a/", 0, 0), GLE_SENTINEL, "-");
                    emit_u32_fn("http.url.add_empty", pAddUrl(gid, L"", 0, 0), GLE_SENTINEL, "-");
                    emit_u32_fn("http.url.add_bad_res", pAddUrl(gid, kUrl, 0, 1), GLE_SENTINEL, "-");
                    TRY_U32("http.url.add_bad_grp", pAddUrl(0, kUrl, 0, 0));
                    TRY_U32("http.url.add_null", pAddUrl(gid, NULL, 0, 0));
                }

                emit_u32_fn("http.grp.close", pClGrp(gid), GLE_SENTINEL, "-");
            }
            TRY_U32("http.grp.close_0", pClGrp(0));
            emit_u32_fn("http.sess.close", pClSess(sid), GLE_SENTINEL, "-");
        }
        TRY_U32("http.sess.close_0", pClSess(0));
    }

    if (r2 == 0 && pCrRQ && pClRQ) {
        HANDLE hq = NULL, hqBad = NULL;
        emit_u32_fn("http.rq.v1_bad", pCrRQ(v1, NULL, NULL, 0, &hqBad), GLE_SENTINEL, "-");
        emit_u32_fn("http.rq.bad_flags", pCrRQ(v2, NULL, NULL, 0xFFu, &hqBad), GLE_SENTINEL, "-");
        TRY_U32("http.rq.null_out", pCrRQ(v2, NULL, NULL, 0, NULL));

        ULONG rq = pCrRQ(v2, NULL, NULL, 0, &hq);
        snprintf(ex, sizeof(ex), "h=%s", hq ? "NONNULL" : "NULL");
        emit_u32_fn("http.rq.create_anon", rq, GLE_SENTINEL, ex);
        if (rq == 0 && hq) {
            if (pShutRQ) emit_u32_fn("http.rq.shutdown", pShutRQ(hq), GLE_SENTINEL, "-");
            emit_u32_fn("http.rq.close", pClRQ(hq), GLE_SENTINEL, "-");
        }
        TRY_U32("http.rq.close_null", pClRQ(NULL));
    }

    if (r2 == 0) {
        emit_u32_fn("http.term.bad_flags", pTerm(0xFFu, NULL), GLE_SENTINEL, "-");
        emit_u32_fn("http.term.v2_srv_cfg", pTerm(3u, NULL), GLE_SENTINEL, "-");
    }
}

/* =========================================================================
 * Section 4: webservices.dll (~70 probes)
 * ========================================================================= */
static void probe_sec4_webservices(void)
{
    typedef HRESULT (WINAPI *fn_WsCreateErr)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *fn_WsGetErrP)(void *, ULONG, void *, ULONG);
    typedef HRESULT (WINAPI *fn_WsResetErr)(void *);
    typedef void    (WINAPI *fn_WsFree)(void *);
    typedef HRESULT (WINAPI *fn_WsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsAlloc)(void *, SIZE_T, void **, void *);
    typedef HRESULT (WINAPI *fn_WsResetHeap)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsCreateBuf)(void *, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsCreateWR)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *fn_WsSetIOBuf)(void *, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsWriteStart)(void *, const SW_WS_XML_STRING *, const SW_WS_XML_STRING *, const SW_WS_XML_STRING *, void *);
    typedef HRESULT (WINAPI *fn_WsWriteChars)(void *, const WCHAR *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_WsWriteEnd)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsFlush)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *fn_WsReadStart)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsReadChars)(void *, WCHAR *, ULONG, ULONG *, void *);
    typedef HRESULT (WINAPI *fn_WsReadEnd)(void *, void *);
    typedef HRESULT (WINAPI *fn_WsEncUrl)(const SW_WS_URL *, ULONG, void *, SW_WS_STRING *, void *);
    typedef HRESULT (WINAPI *fn_WsDecUrl)(const SW_WS_STRING *, ULONG, void *, SW_WS_URL **, void *);
    typedef HRESULT (WINAPI *fn_WsDtToFt)(const SW_WS_DATETIME *, FILETIME *, void *);
    typedef HRESULT (WINAPI *fn_WsFtToDt)(const FILETIME *, SW_WS_DATETIME *, void *);

    fn_WsCreateErr  pCrErr  = (fn_WsCreateErr)gpa(L"webservices.dll", "WsCreateError");
    fn_WsGetErrP    pGetEP  = (fn_WsGetErrP)gpa(L"webservices.dll", "WsGetErrorProperty");
    fn_WsResetErr   pRstErr = (fn_WsResetErr)gpa(L"webservices.dll", "WsResetError");
    fn_WsFree       pFrErr  = (fn_WsFree)gpa(L"webservices.dll", "WsFreeError");
    fn_WsCreateHeap pCrHeap = (fn_WsCreateHeap)gpa(L"webservices.dll", "WsCreateHeap");
    fn_WsAlloc      pAlloc  = (fn_WsAlloc)gpa(L"webservices.dll", "WsAlloc");
    fn_WsResetHeap  pRstHp  = (fn_WsResetHeap)gpa(L"webservices.dll", "WsResetHeap");
    fn_WsFree       pFrHp   = (fn_WsFree)gpa(L"webservices.dll", "WsFreeHeap");
    fn_WsCreateBuf  pCrBuf  = (fn_WsCreateBuf)gpa(L"webservices.dll", "WsCreateXmlBuffer");
    fn_WsCreateWR   pCrWr   = (fn_WsCreateWR)gpa(L"webservices.dll", "WsCreateWriter");
    fn_WsFree       pFrWr   = (fn_WsFree)gpa(L"webservices.dll", "WsFreeWriter");
    fn_WsSetIOBuf   pSetOut = (fn_WsSetIOBuf)gpa(L"webservices.dll", "WsSetOutputToBuffer");
    fn_WsWriteStart pWrSt   = (fn_WsWriteStart)gpa(L"webservices.dll", "WsWriteStartElement");
    fn_WsWriteChars pWrCh   = (fn_WsWriteChars)gpa(L"webservices.dll", "WsWriteChars");
    fn_WsWriteEnd   pWrEnd  = (fn_WsWriteEnd)gpa(L"webservices.dll", "WsWriteEndElement");
    fn_WsFlush      pFlush  = (fn_WsFlush)gpa(L"webservices.dll", "WsFlushWriter");
    fn_WsCreateWR   pCrRd   = (fn_WsCreateWR)gpa(L"webservices.dll", "WsCreateReader");
    fn_WsFree       pFrRd   = (fn_WsFree)gpa(L"webservices.dll", "WsFreeReader");
    fn_WsSetIOBuf   pSetIn  = (fn_WsSetIOBuf)gpa(L"webservices.dll", "WsSetInputToBuffer");
    fn_WsReadStart  pRdSt   = (fn_WsReadStart)gpa(L"webservices.dll", "WsReadStartElement");
    fn_WsReadChars  pRdCh   = (fn_WsReadChars)gpa(L"webservices.dll", "WsReadChars");
    fn_WsReadEnd    pRdEnd  = (fn_WsReadEnd)gpa(L"webservices.dll", "WsReadEndElement");
    fn_WsEncUrl     pEncUrl = (fn_WsEncUrl)gpa(L"webservices.dll", "WsEncodeUrl");
    fn_WsDecUrl     pDecUrl = (fn_WsDecUrl)gpa(L"webservices.dll", "WsDecodeUrl");
    fn_WsDtToFt     pDtToFt = (fn_WsDtToFt)gpa(L"webservices.dll", "WsDateTimeToFileTime");
    fn_WsFtToDt     pFtToDt = (fn_WsFtToDt)gpa(L"webservices.dll", "WsFileTimeToDateTime");

    if (!pCrErr || !pCrHeap) return;
    char ex[192], sb[128];

    /* 4a. Error object */
    void *err = NULL, *errBad = NULL;
    HRESULT hr = pCrErr(NULL, 0, &err);
    emit_hr("ws.err.create", hr, err ? "NONNULL" : "NULL");
    TRY_HR("ws.err.create_badcnt", pCrErr(NULL, 1, &errBad));
    if (errBad && pFrErr) pFrErr(errBad);
    TRY_HR("ws.err.create_null_out", pCrErr(NULL, 0, NULL));
    if (err && pGetEP && pRstErr) {
        ULONG cnt = 99;
        hr = pGetEP(err, 0u /* STRING_COUNT */, &cnt, (ULONG)sizeof(cnt));
        snprintf(ex, sizeof(ex), "cnt=%lu", (unsigned long)cnt);
        emit_hr("ws.err.getProp_strCnt", hr, ex);

        emit_hr("ws.err.getProp_badId", pGetEP(err, 99u, &cnt, (ULONG)sizeof(cnt)), "-");
        emit_hr("ws.err.getProp_small", pGetEP(err, 0u, &cnt, 1u), "-");
        TRY_HR("ws.err.getProp_null_e", pGetEP(NULL, 0u, &cnt, (ULONG)sizeof(cnt)));
        emit_hr("ws.err.reset_ok", pRstErr(err), "-");
        TRY_HR("ws.err.reset_null", pRstErr(NULL));
    }

    /* 4b. Heap object */
    void *heap = NULL;
    hr = pCrHeap(65536, 4096, NULL, 0, &heap, err);
    emit_hr("ws.heap.create", hr, heap ? "NONNULL" : "NULL");
    void *h0 = NULL;
    emit_hr("ws.heap.create_max0", pCrHeap(0, 0, NULL, 0, &h0, err), "-");
    if (h0 && pFrHp) pFrHp(h0);
    TRY_HR("ws.heap.create_null_out", pCrHeap(4096, 0, NULL, 0, NULL, err));

    if (heap && pAlloc && pRstHp) {
        void *mem = NULL;
        hr = pAlloc(heap, 64, &mem, err);
        emit_hr("ws.heap.alloc64", hr, mem ? "NONNULL" : "NULL");
        mem = NULL;
        hr = pAlloc(heap, 0, &mem, err);
        emit_hr("ws.heap.alloc0", hr, mem ? "NONNULL" : "NULL");
        mem = NULL;
        emit_hr("ws.heap.alloc_over", pAlloc(heap, 1024 * 1024, &mem, err), "-");
        TRY_HR("ws.heap.alloc_null_h", pAlloc(NULL, 16, &mem, err));
        TRY_HR("ws.heap.alloc_null_out", pAlloc(heap, 16, NULL, err));
        emit_hr("ws.heap.reset_ok", pRstHp(heap, err), "-");
        TRY_HR("ws.heap.reset_null", pRstHp(NULL, err));
    }

    /* 4c. XML Buffer + Writer + Reader roundtrip */
    if (heap && pCrBuf && pCrWr && pSetOut && pWrSt && pWrCh && pWrEnd && pFlush &&
        pCrRd && pSetIn && pRdSt && pRdCh && pRdEnd) {
        void *xbuf = NULL, *xbufBad = NULL, *wr = NULL, *rd = NULL;
        hr = pCrBuf(heap, NULL, 0, &xbuf, err);
        emit_hr("ws.xml.createBuf", hr, xbuf ? "NONNULL" : "NULL");
        TRY_HR("ws.xml.createBuf_null_h", pCrBuf(NULL, NULL, 0, &xbufBad, err));
        TRY_HR("ws.xml.createBuf_null_out", pCrBuf(heap, NULL, 0, NULL, err));

        hr = pCrWr(NULL, 0, &wr, err);
        emit_hr("ws.xml.createWriter", hr, wr ? "NONNULL" : "NULL");
        hr = pCrRd(NULL, 0, &rd, err);
        emit_hr("ws.xml.createReader", hr, rd ? "NONNULL" : "NULL");

        if (xbuf && wr && rd) {
            emit_hr("ws.xml.setOutput", pSetOut(wr, xbuf, NULL, 0, err), "-");

            static const BYTE sRoot[] = "root";
            static const BYTE sItem[] = "item";
            SW_WS_XML_STRING xRoot = { 4, (BYTE *)(uintptr_t)sRoot, NULL, 0 };
            SW_WS_XML_STRING xItem = { 4, (BYTE *)(uintptr_t)sItem, NULL, 0 };
            SW_WS_XML_STRING xNs   = { 0, NULL, NULL, 0 };

            emit_hr("ws.xml.writeStart_root", pWrSt(wr, NULL, &xRoot, &xNs, err), "-");
            emit_hr("ws.xml.writeStart_item", pWrSt(wr, NULL, &xItem, &xNs, err), "-");
            emit_hr("ws.xml.writeChars", pWrCh(wr, L"HelloWS", 7, err), "-");
            emit_hr("ws.xml.writeEnd_item", pWrEnd(wr, err), "-");
            emit_hr("ws.xml.writeEnd_root", pWrEnd(wr, err), "-");
            emit_hr("ws.xml.writeEnd_extra", pWrEnd(wr, err), "-");
            emit_hr("ws.xml.flushWriter", pFlush(wr, 0, NULL, err), "-");

            emit_hr("ws.xml.setInput", pSetIn(rd, xbuf, NULL, 0, err), "-");
            emit_hr("ws.xml.readStart_root", pRdSt(rd, err), "-");
            emit_hr("ws.xml.readStart_item", pRdSt(rd, err), "-");

            WCHAR cbuf[32] = {0}; ULONG got = 0;
            hr = pRdCh(rd, cbuf, 31, &got, err);
            esc_wstr(cbuf, got, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "n=%lu,v=%s", (unsigned long)got, sb);
            emit_hr("ws.xml.readChars", hr, ex);
            emit_hr("ws.xml.readEnd_item", pRdEnd(rd, err), "-");
            emit_hr("ws.xml.readEnd_root", pRdEnd(rd, err), "-");
            emit_hr("ws.xml.readStart_eof", pRdSt(rd, err), "-");

            TRY_HR("ws.xml.setOutput_null_b", pSetOut(wr, NULL, NULL, 0, err));
            TRY_HR("ws.xml.setInput_null_b", pSetIn(rd, NULL, NULL, 0, err));
        }
        TRY_HR("ws.xml.writeChars_null_w", pWrCh(NULL, L"a", 1, err));
        if (wr && pFrWr) pFrWr(wr);
        if (rd && pFrRd) pFrRd(rd);
    }

    /* 4d. WsEncodeUrl / WsDecodeUrl */
    if (heap && pEncUrl && pDecUrl) {
        if (pRstHp) pRstHp(heap, err);
        SW_WS_HTTP_URL hu;
        memset(&hu, 0, sizeof(hu));
        hu.url.scheme = 0u; /* WS_URL_HTTP_SCHEME_TYPE */
        hu.host.chars = (WCHAR *)(uintptr_t)L"example.com"; hu.host.length = 11;
        hu.port = 8080;
        hu.path.chars = (WCHAR *)(uintptr_t)L"/api/v1"; hu.path.length = 7;
        hu.query.chars = (WCHAR *)(uintptr_t)L"a=1"; hu.query.length = 3;
        hu.fragment.chars = (WCHAR *)(uintptr_t)L"top"; hu.fragment.length = 3;

        SW_WS_STRING enc = {0};
        hr = pEncUrl(&hu.url, 4u /* ZERO_TERMINATE */, heap, &enc, err);
        esc_wstr(enc.chars, enc.length, sb, sizeof(sb));
        snprintf(ex, sizeof(ex), "len=%lu,v=%s", (unsigned long)enc.length, sb);
        emit_hr("ws.url.encode_http", hr, ex);

        /* HTTPS URL encode */
        SW_WS_HTTP_URL hsu;
        memset(&hsu, 0, sizeof(hsu));
        hsu.url.scheme = 1u; /* HTTPS */
        hsu.host.chars = (WCHAR *)(uintptr_t)L"secure.example.org"; hsu.host.length = 18;
        hsu.port = 443;
        hsu.path.chars = (WCHAR *)(uintptr_t)L"/v2"; hsu.path.length = 3;
        memset(&enc, 0, sizeof(enc));
        hr = pEncUrl(&hsu.url, 4u, heap, &enc, err);
        esc_wstr(enc.chars, enc.length, sb, sizeof(sb));
        snprintf(ex, sizeof(ex), "len=%lu,v=%s", (unsigned long)enc.length, sb);
        emit_hr("ws.url.encode_https", hr, ex);

        /* net.tcp URL decode */
        SW_WS_STRING decTcp = { 26, (WCHAR *)(uintptr_t)L"net.tcp://srv.local:9000/s" };
        SW_WS_URL *decOut = NULL;
        hr = pDecUrl(&decTcp, 4u, heap, &decOut, err);
        if (SUCCEEDED(hr) && decOut) {
            snprintf(ex, sizeof(ex), "sc=%lu", (unsigned long)decOut->scheme);
            emit_hr("ws.url.decode_nettcp", hr, ex);
        } else {
            emit_hr("ws.url.decode_nettcp", hr, "-");
        }

        SW_WS_STRING decIn = { 30, (WCHAR *)(uintptr_t)L"https://test.org:8443/p?q=2#f1" };
        decOut = NULL;
        hr = pDecUrl(&decIn, 4u, heap, &decOut, err);
        if (SUCCEEDED(hr) && decOut && decOut->scheme == 1u) {
            SW_WS_HTTP_URL *d = (SW_WS_HTTP_URL *)decOut;
            char hs[32], ps[32];
            esc_wstr(d->host.chars, d->host.length, hs, sizeof(hs));
            esc_wstr(d->path.chars, d->path.length, ps, sizeof(ps));
            snprintf(ex, sizeof(ex), "sc=%lu,pt=%u,h=%s,p=%s",
                     (unsigned long)d->url.scheme, d->port, hs, ps);
            emit_hr("ws.url.decode_https", hr, ex);
        } else {
            emit_hr("ws.url.decode_https", hr, "-");
        }

        SW_WS_STRING badU = { 9, (WCHAR *)(uintptr_t)L"not_a_url" };
        decOut = NULL;
        emit_hr("ws.url.decode_bad", pDecUrl(&badU, 0, heap, &decOut, err), "-");
        SW_WS_STRING empU = { 0, (WCHAR *)(uintptr_t)L"" };
        emit_hr("ws.url.decode_empty", pDecUrl(&empU, 0, heap, &decOut, err), "-");
        TRY_HR("ws.url.decode_null_h", pDecUrl(&decIn, 0, NULL, &decOut, err));
        TRY_HR("ws.url.decode_null_out", pDecUrl(&decIn, 0, heap, NULL, err));
        TRY_HR("ws.url.encode_null_url", pEncUrl(NULL, 0, heap, &enc, err));
    }

    /* 4e. WsFileTimeToDateTime / WsDateTimeToFileTime */
    if (pFtToDt && pDtToFt) {
        /* 2024-01-01T00:00:00Z = 133485408000000000 (0x01DA3C47_0B93A000) */
        FILETIME ftIn = { 0x0B93A000u, 0x01DA3C47u };
        SW_WS_DATETIME dt = {0};
        hr = pFtToDt(&ftIn, &dt, err);
        snprintf(ex, sizeof(ex), "ticks=%llu,fmt=%lu", (unsigned long long)dt.ticks, (unsigned long)dt.format);
        emit_hr("ws.dt.ft_to_dt", hr, ex);

        FILETIME ftOut = {0, 0};
        hr = pDtToFt(&dt, &ftOut, err);
        snprintf(ex, sizeof(ex), "match=%d", (ftOut.dwLowDateTime == ftIn.dwLowDateTime &&
                                              ftOut.dwHighDateTime == ftIn.dwHighDateTime) ? 1 : 0);
        emit_hr("ws.dt.dt_to_ft", hr, ex);

        FILETIME ft0 = {0, 0};
        memset(&dt, 0, sizeof(dt));
        hr = pFtToDt(&ft0, &dt, err);
        snprintf(ex, sizeof(ex), "ticks=%llu,fmt=%lu", (unsigned long long)dt.ticks, (unsigned long)dt.format);
        emit_hr("ws.dt.ft_zero", hr, ex);

        SW_WS_DATETIME badDt = { 1000ULL, 99u };
        emit_hr("ws.dt.bad_fmt", pDtToFt(&badDt, &ftOut, err), "-");
        TRY_HR("ws.dt.ft_null_in", pFtToDt(NULL, &dt, err));
        TRY_HR("ws.dt.ft_null_out", pFtToDt(&ftIn, NULL, err));
        TRY_HR("ws.dt.dt_null_in", pDtToFt(NULL, &ftOut, err));
        TRY_HR("ws.dt.dt_null_out", pDtToFt(&dt, NULL, err));
    }

    if (heap && pFrHp) pFrHp(heap);
    if (err && pFrErr) pFrErr(err);
}

/* =========================================================================
 * Section 5: scrrun.dll & jscript.dll (~75 probes)
 * ========================================================================= */
static HRESULT disp_invoke(void *pDisp, const WCHAR *name, WORD flags,
                           SW_VARIANT *args_ltr, UINT nargs, SW_VARIANT *pRes)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetIDs)(void *, const GUID *, LPWSTR *, UINT, LCID, LONG *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_Invoke)(void *, LONG, const GUID *, LCID, WORD,
                                                   SW_DISPPARAMS *, SW_VARIANT *, SW_EXCEPINFO *, UINT *);
    LPWSTR nm = (LPWSTR)(uintptr_t)name;
    LONG dispid = 0;
    HRESULT hr = COM_FN(fn_GetIDs, pDisp, 5)(pDisp, &SW_GUID_NULL, &nm, 1, 0x0409u, &dispid);
    if (FAILED(hr)) return hr;

    SW_VARIANT rev[4];
    for (UINT i = 0; i < nargs && i < 4; i++) rev[i] = args_ltr[nargs - 1u - i];
    LONG putId = -3; /* DISPID_PROPERTYPUT */
    SW_DISPPARAMS dp;
    dp.rgvarg = nargs ? rev : NULL;
    dp.cArgs = nargs;
    if (flags & 4u /* DISPATCH_PROPERTYPUT */) {
        dp.rgdispidNamedArgs = &putId;
        dp.cNamedArgs = 1;
    } else {
        dp.rgdispidNamedArgs = NULL;
        dp.cNamedArgs = 0;
    }
    SW_EXCEPINFO ei;
    memset(&ei, 0, sizeof(ei));
    UINT argErr = 0;
    if (pRes) memset(pRes, 0, sizeof(*pRes));
    hr = COM_FN(fn_Invoke, pDisp, 6)(pDisp, dispid, &SW_GUID_NULL, 0x0409u, flags, &dp, pRes, &ei, &argErr);
    if (hr == (HRESULT)0x80020009u /* DISP_E_EXCEPTION */ && ei.scode) hr = ei.scode;
    bstr_free(ei.bstrSource);
    bstr_free(ei.bstrDescription);
    bstr_free(ei.bstrHelpFile);
    return hr;
}

/* Minimal static C IActiveScriptSite for JScript */
static const GUID SW_IID_IActiveScript =
    { 0xBB1A2AE1u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID SW_IID_IActiveScriptSite =
    { 0xDB01A1E3u, 0xA42Bu, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID SW_IID_IActiveScriptParse =
    { 0xC7EF7658u, 0xE1EEu, 0x480Eu, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID SW_IID_IActiveScriptParse =
    { 0xBB1A2AE2u, 0xA4F9u, 0x11CFu, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

typedef struct {
    const void *lpVtbl;
    LONG        ref;
    LONG        errCount;
} SwScriptSite;

static HRESULT STDMETHODCALLTYPE site_QI(SwScriptSite *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &SW_IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &SW_IID_IActiveScriptSite, sizeof(GUID)) == 0) {
        *ppv = self;
        self->ref++;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE site_AddRef(SwScriptSite *self)  { return (ULONG)++self->ref; }
static ULONG STDMETHODCALLTYPE site_Release(SwScriptSite *self) { return (ULONG)--self->ref; }
static HRESULT STDMETHODCALLTYPE site_GetLCID(SwScriptSite *s, LCID *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE site_GetItemInfo(SwScriptSite *s, LPCWSTR n, DWORD m, void **pu, void **pt)
{ (void)s; (void)n; (void)m; if (pu) *pu = NULL; if (pt) *pt = NULL; return (HRESULT)0x8002802Bu; }
static HRESULT STDMETHODCALLTYPE site_GetDocVer(SwScriptSite *s, SW_BSTR *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE site_OnTerm(SwScriptSite *s, const SW_VARIANT *v, const SW_EXCEPINFO *e)
{ (void)s; (void)v; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_OnState(SwScriptSite *s, DWORD st) { (void)s; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_OnError(SwScriptSite *s, void *pe) { (void)pe; s->errCount++; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_OnEnter(SwScriptSite *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE site_OnLeave(SwScriptSite *s) { (void)s; return S_OK; }

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(SwScriptSite *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(SwScriptSite *);
    ULONG   (STDMETHODCALLTYPE *Release)(SwScriptSite *);
    HRESULT (STDMETHODCALLTYPE *GetLCID)(SwScriptSite *, LCID *);
    HRESULT (STDMETHODCALLTYPE *GetItemInfo)(SwScriptSite *, LPCWSTR, DWORD, void **, void **);
    HRESULT (STDMETHODCALLTYPE *GetDocVersionString)(SwScriptSite *, SW_BSTR *);
    HRESULT (STDMETHODCALLTYPE *OnScriptTerminate)(SwScriptSite *, const SW_VARIANT *, const SW_EXCEPINFO *);
    HRESULT (STDMETHODCALLTYPE *OnStateChange)(SwScriptSite *, DWORD);
    HRESULT (STDMETHODCALLTYPE *OnScriptError)(SwScriptSite *, void *);
    HRESULT (STDMETHODCALLTYPE *OnEnterScript)(SwScriptSite *);
    HRESULT (STDMETHODCALLTYPE *OnLeaveScript)(SwScriptSite *);
} SwScriptSiteVtbl;

static const SwScriptSiteVtbl g_site_vtbl = {
    site_QI, site_AddRef, site_Release,
    site_GetLCID, site_GetItemInfo, site_GetDocVer,
    site_OnTerm, site_OnState, site_OnError,
    site_OnEnter, site_OnLeave
};

static void probe_sec5_scrrun_jscript(void)
{
    if (!g_pCoCreate || !g_pProgId) return;
    char ex[192], sb[128];

    /* 5a. Scripting.Dictionary */
    GUID clsid = {0};
    HRESULT hr = g_pProgId(L"Scripting.Dictionary", &clsid);
    emit_hr("scrrun.dict.progid", hr, "-");
    if (SUCCEEDED(hr)) {
        void *pDict = NULL;
        hr = g_pCoCreate(&clsid, NULL, 1u, &SW_IID_IDispatch, &pDict);
        emit_hr("scrrun.dict.cocreate", hr, pDict ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pDict) {
            SW_VARIANT res, a[2];
            hr = disp_invoke(pDict, L"Count", 2u /* PROPGET */, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "v=%ld", res.u.lVal);
            emit_hr("scrrun.dict.count_init", hr, ex);
            var_clear(&res);

            hr = disp_invoke(pDict, L"CompareMode", 2u, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "v=%ld", res.u.lVal);
            emit_hr("scrrun.dict.cmpMode_init", hr, ex);
            var_clear(&res);

            a[0] = var_bstr(L"alpha"); a[1] = var_i4(10);
            emit_hr("scrrun.dict.add_alpha", disp_invoke(pDict, L"Add", 1u, a, 2, NULL), "-");
            var_clear(&a[0]);

            a[0] = var_bstr(L"beta"); a[1] = var_bstr(L"two");
            emit_hr("scrrun.dict.add_beta", disp_invoke(pDict, L"Add", 1u, a, 2, NULL), "-");
            var_clear(&a[0]); var_clear(&a[1]);

            hr = disp_invoke(pDict, L"Count", 2u, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "v=%ld", res.u.lVal);
            emit_hr("scrrun.dict.count_2", hr, ex);
            var_clear(&res);

            /* Duplicate key error */
            a[0] = var_bstr(L"alpha"); a[1] = var_i4(1);
            emit_hr("scrrun.dict.add_dup", disp_invoke(pDict, L"Add", 1u, a, 2, NULL), "-");
            var_clear(&a[0]);

            /* Exists in BinaryCompare (case-sensitive!) */
            a[0] = var_bstr(L"alpha");
            hr = disp_invoke(pDict, L"Exists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.dict.exists_alpha", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            a[0] = var_bstr(L"ALPHA");
            hr = disp_invoke(pDict, L"Exists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.dict.exists_ALPHA_bin", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            /* Item get / put / get */
            a[0] = var_bstr(L"alpha");
            hr = disp_invoke(pDict, L"Item", 2u, a, 1, &res);
            snprintf(ex, sizeof(ex), "vt=%u,v=%ld", res.vt, res.u.lVal);
            emit_hr("scrrun.dict.item_get", hr, ex);
            var_clear(&res);

            a[1] = var_i4(99);
            emit_hr("scrrun.dict.item_put", disp_invoke(pDict, L"Item", 4u, a, 2, NULL), "-");
            hr = disp_invoke(pDict, L"Item", 2u, a, 1, &res);
            snprintf(ex, sizeof(ex), "vt=%u,v=%ld", res.vt, res.u.lVal);
            emit_hr("scrrun.dict.item_get_after", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            /* CompareMode change while non-empty -> error */
            a[0] = var_i4(1);
            emit_hr("scrrun.dict.cmpMode_nonempty", disp_invoke(pDict, L"CompareMode", 4u, a, 1, NULL), "-");

            /* Key rename & auto-vivify on missing Item get */
            a[0] = var_bstr(L"beta"); a[1] = var_bstr(L"gamma");
            emit_hr("scrrun.dict.key_rename", disp_invoke(pDict, L"Key", 4u, a, 2, NULL), "-");
            var_clear(&a[0]); var_clear(&a[1]);

            a[0] = var_bstr(L"gamma");
            hr = disp_invoke(pDict, L"Exists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.dict.exists_gamma", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            a[0] = var_bstr(L"autok");
            hr = disp_invoke(pDict, L"Item", 2u, a, 1, &res);
            snprintf(ex, sizeof(ex), "vt=%u", res.vt);
            emit_hr("scrrun.dict.item_autovivify", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            hr = disp_invoke(pDict, L"Count", 2u, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "v=%ld", res.u.lVal);
            emit_hr("scrrun.dict.count_after_auto", hr, ex);
            var_clear(&res);

            hr = disp_invoke(pDict, L"Keys", 1u, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "vt=0x%x", res.vt);
            emit_hr("scrrun.dict.keys_arr", hr, ex);
            var_clear(&res);

            hr = disp_invoke(pDict, L"Items", 1u, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "vt=0x%x", res.vt);
            emit_hr("scrrun.dict.items_arr", hr, ex);
            var_clear(&res);

            /* Remove valid & missing */
            a[0] = var_bstr(L"alpha");
            emit_hr("scrrun.dict.remove_alpha", disp_invoke(pDict, L"Remove", 1u, a, 1, NULL), "-");
            emit_hr("scrrun.dict.remove_missing", disp_invoke(pDict, L"Remove", 1u, a, 1, NULL), "-");
            var_clear(&a[0]);

            emit_hr("scrrun.dict.removeAll", disp_invoke(pDict, L"RemoveAll", 1u, NULL, 0, NULL), "-");
            hr = disp_invoke(pDict, L"Count", 2u, NULL, 0, &res);
            snprintf(ex, sizeof(ex), "v=%ld", res.u.lVal);
            emit_hr("scrrun.dict.count_0", hr, ex);
            var_clear(&res);

            /* Switch to TextCompare (1) when empty */
            a[0] = var_i4(1);
            emit_hr("scrrun.dict.cmpMode_text", disp_invoke(pDict, L"CompareMode", 4u, a, 1, NULL), "-");
            a[0] = var_bstr(L"Key"); a[1] = var_i4(42);
            disp_invoke(pDict, L"Add", 1u, a, 2, NULL);
            var_clear(&a[0]);
            a[0] = var_bstr(L"KEY");
            hr = disp_invoke(pDict, L"Exists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.dict.exists_KEY_txt", hr, ex);
            var_clear(&res);
            hr = disp_invoke(pDict, L"Item", 2u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%ld", res.u.lVal);
            emit_hr("scrrun.dict.item_KEY_txt", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            com_release(pDict);
        }
    }

    /* 5b. Scripting.FileSystemObject */
    memset(&clsid, 0, sizeof(clsid));
    hr = g_pProgId(L"Scripting.FileSystemObject", &clsid);
    emit_hr("scrrun.fso.progid", hr, "-");
    if (SUCCEEDED(hr)) {
        void *pFso = NULL;
        hr = g_pCoCreate(&clsid, NULL, 1u, &SW_IID_IDispatch, &pFso);
        emit_hr("scrrun.fso.cocreate", hr, pFso ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pFso) {
            SW_VARIANT res, a[2];
            a[0] = var_bstr(L"C:\\foo"); a[1] = var_bstr(L"bar.txt");
            hr = disp_invoke(pFso, L"BuildPath", 1u, a, 2, &res);
            esc_wstr_z(res.vt == 8 ? res.u.bstrVal : NULL, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "v=%s", sb);
            emit_hr("scrrun.fso.buildPath1", hr, ex);
            var_clear(&a[0]); var_clear(&a[1]); var_clear(&res);

            a[0] = var_bstr(L"C:\\foo\\"); a[1] = var_bstr(L"bar.txt");
            hr = disp_invoke(pFso, L"BuildPath", 1u, a, 2, &res);
            esc_wstr_z(res.vt == 8 ? res.u.bstrVal : NULL, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "v=%s", sb);
            emit_hr("scrrun.fso.buildPath2", hr, ex);
            var_clear(&a[0]); var_clear(&a[1]); var_clear(&res);

            static const struct { const char *k; const WCHAR *m; const WCHAR *arg; } fcases[] = {
                { "ext_gz",    L"GetExtensionName",    L"C:\\a\\b\\file.tar.gz" },
                { "ext_none",  L"GetExtensionName",    L"C:\\a\\noext" },
                { "base",      L"GetBaseName",         L"C:\\a\\b\\file.tar.gz" },
                { "parent",    L"GetParentFolderName", L"C:\\a\\b\\file.txt" },
                { "parent_rt", L"GetParentFolderName", L"C:\\" },
                { "fname",     L"GetFileName",         L"C:\\a\\b\\file.txt" },
                { "drive",     L"GetDriveName",        L"C:\\a\\b" },
                { "drive_rel", L"GetDriveName",        L"rel\\path" }
            };
            for (size_t i = 0; i < CNT(fcases); i++) {
                a[0] = var_bstr(fcases[i].arg);
                hr = disp_invoke(pFso, fcases[i].m, 1u, a, 1, &res);
                esc_wstr_z(res.vt == 8 ? res.u.bstrVal : NULL, sb, sizeof(sb));
                char k[64];
                snprintf(k, sizeof(k), "scrrun.fso.%s", fcases[i].k);
                snprintf(ex, sizeof(ex), "v=%s", sb);
                emit_hr(k, hr, ex);
                var_clear(&a[0]); var_clear(&res);
            }

            /* FileExists & FolderExists on real temp file/dir */
            WCHAR tf[MAX_PATH], miss[MAX_PATH];
            swprintf(tf, MAX_PATH, L"%s\\fso_probe.txt", g_tmpdir_w);
            swprintf(miss, MAX_PATH, L"%s\\fso_missing.txt", g_tmpdir_w);
            HANDLE hf = CreateFileW(tf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

            a[0] = var_bstr(tf);
            hr = disp_invoke(pFso, L"FileExists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.fso.fileExists_yes", hr, ex);
            var_clear(&res);
            hr = disp_invoke(pFso, L"FolderExists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.fso.folderExists_onfile", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            a[0] = var_bstr(miss);
            hr = disp_invoke(pFso, L"FileExists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.fso.fileExists_no", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            a[0] = var_bstr(g_tmpdir_w);
            hr = disp_invoke(pFso, L"FolderExists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.fso.folderExists_yes", hr, ex);
            var_clear(&res);
            hr = disp_invoke(pFso, L"FileExists", 1u, a, 1, &res);
            snprintf(ex, sizeof(ex), "v=%d", (int)res.u.boolVal);
            emit_hr("scrrun.fso.fileExists_ondir", hr, ex);
            var_clear(&a[0]); var_clear(&res);

            DeleteFileW(tf);
            com_release(pFso);
        }
    }

    /* 5c. JScript (IActiveScript + IActiveScriptParse) */
    memset(&clsid, 0, sizeof(clsid));
    hr = g_pProgId(L"JScript", &clsid);
    emit_hr("jscript.progid", hr, "-");
    if (SUCCEEDED(hr)) {
        void *pAS = NULL;
        hr = g_pCoCreate(&clsid, NULL, 1u, &SW_IID_IActiveScript, &pAS);
        emit_hr("jscript.cocreate", hr, pAS ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pAS) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, const GUID *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *fn_SetSite)(void *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_SetState)(void *, DWORD);
            typedef HRESULT (STDMETHODCALLTYPE *fn_GetState)(void *, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Close)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_InitNew)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Parse)(void *, LPCWSTR, LPCWSTR, void *, LPCWSTR,
                                                          DWORD_PTR, ULONG, DWORD, SW_VARIANT *, SW_EXCEPINFO *);

            void *pParse = NULL;
            hr = COM_FN(fn_QI, pAS, 0)(pAS, &SW_IID_IActiveScriptParse, &pParse);
            emit_hr("jscript.qi_parse", hr, pParse ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && pParse) {
                SwScriptSite site = { &g_site_vtbl, 1, 0 };
                emit_hr("jscript.initNew", COM_FN(fn_InitNew, pParse, 3)(pParse), "-");
                emit_hr("jscript.setSite", COM_FN(fn_SetSite, pAS, 3)(pAS, &site), "-");

                DWORD st = 99;
                hr = COM_FN(fn_GetState, pAS, 6)(pAS, &st);
                snprintf(ex, sizeof(ex), "st=%lu", (unsigned long)st);
                emit_hr("jscript.getState_init", hr, ex);

                emit_hr("jscript.setState_started", COM_FN(fn_SetState, pAS, 5)(pAS, 1u /* STARTED */), "-");
                st = 99;
                hr = COM_FN(fn_GetState, pAS, 6)(pAS, &st);
                snprintf(ex, sizeof(ex), "st=%lu", (unsigned long)st);
                emit_hr("jscript.getState_started", hr, ex);

                SW_VARIANT res;
                SW_EXCEPINFO ei;
                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"1 + 2 * 3", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                snprintf(ex, sizeof(ex), "vt=%u,v=%ld", res.vt, res.u.lVal);
                emit_hr("jscript.eval_arith", hr, ex);
                var_clear(&res);

                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"\"hello\".toUpperCase()", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                esc_wstr_z(res.vt == 8 ? res.u.bstrVal : NULL, sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "vt=%u,v=%s", res.vt, sb);
                emit_hr("jscript.eval_upper", hr, ex);
                var_clear(&res);

                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"[10,20,30].join('-')", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                esc_wstr_z(res.vt == 8 ? res.u.bstrVal : NULL, sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "vt=%u,v=%s", res.vt, sb);
                emit_hr("jscript.eval_join", hr, ex);
                var_clear(&res);

                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"Math.max(3, 9, 4)", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                snprintf(ex, sizeof(ex), "vt=%u,v=%ld", res.vt, res.u.lVal);
                emit_hr("jscript.eval_math", hr, ex);
                var_clear(&res);

                /* JSON.stringify probe (classic JScript may throw ReferenceError -> deterministic!) */
                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"JSON.stringify({a:1})", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                esc_wstr_z(res.vt == 8 ? res.u.bstrVal : NULL, sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "vt=%u,v=%s", res.vt, sb);
                emit_hr("jscript.eval_json", hr, ex);
                var_clear(&res);

                /* Statement + function call */
                memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"var g_v = 40; function add2(x){ return x + 2; }",
                                                 NULL, NULL, NULL, 0, 0, 0u, NULL, &ei);
                emit_hr("jscript.stmt_def", hr, "-");
                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"add2(g_v)", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                snprintf(ex, sizeof(ex), "vt=%u,v=%ld", res.vt, res.u.lVal);
                emit_hr("jscript.eval_fn", hr, ex);
                var_clear(&res);

                /* Additional JS core semantics probes */
                static const struct { const char *k; const WCHAR *expr; } jcases[] = {
                    { "typeof_undef", L"typeof undefined" },
                    { "parseInt_hex", L"parseInt('0x2a', 16)" },
                    { "encodeUri",    L"encodeURIComponent('a b&c')" },
                    { "decodeUri",    L"decodeURIComponent('a%20b%26c')" },
                    { "regexp_test",  L"new RegExp('^ab+c$').test('abbbc') ? 1 : 0" },
                    { "obj_lit",      L"({x:10,y:20}).x + ({x:10,y:20}).y" },
                    { "nan_eq",       L"(NaN === NaN) ? 1 : 0" },
                    { "null_eq_und",  L"(null == undefined) ? 1 : 0" },
                    { "null_seq_und", L"(null === undefined) ? 1 : 0" },
                    { "str_slice",    L"'abcdef'.slice(1, 4)" }
                };
                for (size_t i = 0; i < CNT(jcases); i++) {
                    memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                    hr = COM_FN(fn_Parse, pParse, 5)(pParse, jcases[i].expr, NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei);
                    char k[64];
                    snprintf(k, sizeof(k), "jscript.%s", jcases[i].k);
                    if (res.vt == 8) {
                        esc_wstr_z(res.u.bstrVal, sb, sizeof(sb));
                        snprintf(ex, sizeof(ex), "vt=8,v=%s", sb);
                    } else if (res.vt == 3) {
                        snprintf(ex, sizeof(ex), "vt=3,v=%ld", res.u.lVal);
                    } else if (res.vt == 5) {
                        snprintf(ex, sizeof(ex), "vt=5,v=%.0f", res.u.dblVal);
                    } else {
                        snprintf(ex, sizeof(ex), "vt=%u", res.vt);
                    }
                    emit_hr(k, hr, ex);
                    var_clear(&res);
                }

                /* Syntax error & runtime error */
                LONG eBefore = site.errCount;
                memset(&res, 0, sizeof(res)); memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"function ( broken {{{", NULL, NULL, NULL, 0, 0, 0u, NULL, &ei);
                snprintf(ex, sizeof(ex), "err_inc=%d", site.errCount > eBefore ? 1 : 0);
                emit_hr("jscript.syntax_err", hr, ex);

                eBefore = site.errCount;
                memset(&ei, 0, sizeof(ei));
                hr = COM_FN(fn_Parse, pParse, 5)(pParse, L"throw new Error('boom');", NULL, NULL, NULL, 0, 0, 0u, NULL, &ei);
                snprintf(ex, sizeof(ex), "err_inc=%d", site.errCount > eBefore ? 1 : 0);
                emit_hr("jscript.runtime_err", hr, ex);

                emit_hr("jscript.close", COM_FN(fn_Close, pAS, 7)(pAS), "-");
                st = 99;
                hr = COM_FN(fn_GetState, pAS, 6)(pAS, &st);
                snprintf(ex, sizeof(ex), "st=%lu", (unsigned long)st);
                emit_hr("jscript.getState_closed", hr, ex);

                TRY_HR("jscript.eval_after_close",
                       COM_FN(fn_Parse, pParse, 5)(pParse, L"1+1", NULL, NULL, NULL, 0, 0, 0x20u, &res, &ei));
                bstr_free(ei.bstrSource); bstr_free(ei.bstrDescription); bstr_free(ei.bstrHelpFile);
                com_release(pParse);
            }
            com_release(pAS);
        }
    }
}

/* =========================================================================
 * Section 6: esent.dll, odbc32.dll, winsqlite3.dll (~95 probes)
 * ========================================================================= */
static void probe_sec6_db(void)
{
    char ex[192], sb[128];

    /* 6a. esent.dll */
    typedef SW_JET_ERR (WINAPI *fn_JetCrInstW)(SW_JET_INSTANCE *, LPCWSTR);
    typedef SW_JET_ERR (WINAPI *fn_JetSetParW)(SW_JET_INSTANCE *, SW_JET_SESID, ULONG, ULONG_PTR, LPCWSTR);
    typedef SW_JET_ERR (WINAPI *fn_JetInit)(SW_JET_INSTANCE *);
    typedef SW_JET_ERR (WINAPI *fn_JetBegSesW)(SW_JET_INSTANCE, SW_JET_SESID *, LPCWSTR, LPCWSTR);
    typedef SW_JET_ERR (WINAPI *fn_JetCrDbW)(SW_JET_SESID, LPCWSTR, LPCWSTR, SW_JET_DBID *, ULONG);
    typedef SW_JET_ERR (WINAPI *fn_JetCrTblW)(SW_JET_SESID, SW_JET_DBID, LPCWSTR, ULONG, ULONG, SW_JET_TABLEID *);
    typedef SW_JET_ERR (WINAPI *fn_JetAddColW)(SW_JET_SESID, SW_JET_TABLEID, LPCWSTR, const SW_JET_COLUMNDEF *, const void *, ULONG, SW_JET_COLUMNID *);
    typedef SW_JET_ERR (WINAPI *fn_JetPrep)(SW_JET_SESID, SW_JET_TABLEID, ULONG);
    typedef SW_JET_ERR (WINAPI *fn_JetSetCol)(SW_JET_SESID, SW_JET_TABLEID, SW_JET_COLUMNID, const void *, ULONG, ULONG, void *);
    typedef SW_JET_ERR (WINAPI *fn_JetUpd)(SW_JET_SESID, SW_JET_TABLEID, void *, ULONG, ULONG *);
    typedef SW_JET_ERR (WINAPI *fn_JetMove)(SW_JET_SESID, SW_JET_TABLEID, LONG, ULONG);
    typedef SW_JET_ERR (WINAPI *fn_JetRetCol)(SW_JET_SESID, SW_JET_TABLEID, SW_JET_COLUMNID, void *, ULONG, ULONG *, ULONG, void *);
    typedef SW_JET_ERR (WINAPI *fn_JetClTbl)(SW_JET_SESID, SW_JET_TABLEID);
    typedef SW_JET_ERR (WINAPI *fn_JetClDb)(SW_JET_SESID, SW_JET_DBID, ULONG);
    typedef SW_JET_ERR (WINAPI *fn_JetEndSes)(SW_JET_SESID, ULONG);
    typedef SW_JET_ERR (WINAPI *fn_JetTerm)(SW_JET_INSTANCE);
    typedef SW_JET_ERR (WINAPI *fn_JetTx0)(SW_JET_SESID);
    typedef SW_JET_ERR (WINAPI *fn_JetTx1)(SW_JET_SESID, ULONG);
    typedef SW_JET_ERR (WINAPI *fn_JetDel)(SW_JET_SESID, SW_JET_TABLEID);

    fn_JetCrInstW pCrInst = (fn_JetCrInstW)gpa(L"esent.dll", "JetCreateInstanceW");
    fn_JetSetParW pSetPar = (fn_JetSetParW)gpa(L"esent.dll", "JetSetSystemParameterW");
    fn_JetInit    pInit   = (fn_JetInit)gpa(L"esent.dll", "JetInit");
    fn_JetBegSesW pBegSes = (fn_JetBegSesW)gpa(L"esent.dll", "JetBeginSessionW");
    fn_JetCrDbW   pCrDb   = (fn_JetCrDbW)gpa(L"esent.dll", "JetCreateDatabaseW");
    fn_JetCrTblW  pCrTbl  = (fn_JetCrTblW)gpa(L"esent.dll", "JetCreateTableW");
    fn_JetAddColW pAddCol = (fn_JetAddColW)gpa(L"esent.dll", "JetAddColumnW");
    fn_JetPrep    pPrep   = (fn_JetPrep)gpa(L"esent.dll", "JetPrepareUpdate");
    fn_JetSetCol  pSetCol = (fn_JetSetCol)gpa(L"esent.dll", "JetSetColumn");
    fn_JetUpd     pUpd    = (fn_JetUpd)gpa(L"esent.dll", "JetUpdate");
    fn_JetMove    pMove   = (fn_JetMove)gpa(L"esent.dll", "JetMove");
    fn_JetRetCol  pRetCol = (fn_JetRetCol)gpa(L"esent.dll", "JetRetrieveColumn");
    fn_JetClTbl   pClTbl  = (fn_JetClTbl)gpa(L"esent.dll", "JetCloseTable");
    fn_JetClDb    pClDb   = (fn_JetClDb)gpa(L"esent.dll", "JetCloseDatabase");
    fn_JetEndSes  pEndSes = (fn_JetEndSes)gpa(L"esent.dll", "JetEndSession");
    fn_JetTerm    pTerm   = (fn_JetTerm)gpa(L"esent.dll", "JetTerm");
    fn_JetTx0     pBegTx  = (fn_JetTx0)gpa(L"esent.dll", "JetBeginTransaction");
    fn_JetTx1     pComTx  = (fn_JetTx1)gpa(L"esent.dll", "JetCommitTransaction");
    fn_JetTx1     pRbkTx  = (fn_JetTx1)gpa(L"esent.dll", "JetRollback");
    fn_JetDel     pDelRow = (fn_JetDel)gpa(L"esent.dll", "JetDelete");

    if (pCrInst && pSetPar && pInit && pBegSes && pCrDb && pCrTbl && pAddCol &&
        pPrep && pSetCol && pUpd && pMove && pRetCol && pClTbl && pClDb && pEndSes && pTerm) {
        WCHAR edir[MAX_PATH], edirSlash[MAX_PATH], dbpath[MAX_PATH];
        swprintf(edir, MAX_PATH, L"%s\\ese", g_tmpdir_w);
        CreateDirectoryW(edir, NULL);
        swprintf(edirSlash, MAX_PATH, L"%s\\", edir);
        swprintf(dbpath, MAX_PATH, L"%s\\sw22.edb", edir);

        SW_JET_INSTANCE inst = 0;
        SW_JET_SESID ses = 0;
        SW_JET_DBID dbid = 0;
        SW_JET_TABLEID tbl = 0;
        SW_JET_COLUMNID colId = 0, colNm = 0;

        TRY_INT("esent.createInst_null", pCrInst(NULL, L"sw22_null"));
        SW_JET_ERR e = pCrInst(&inst, L"sw22_inst");
        emit_int_fn("esent.createInst", e, GLE_SENTINEL, inst ? "NONNULL" : "NULL");
        if (e >= 0 && inst) {
            emit_int_fn("esent.setPar.sysPath", pSetPar(&inst, 0, 0u, 0, edirSlash), GLE_SENTINEL, "-");
            emit_int_fn("esent.setPar.tmpPath", pSetPar(&inst, 0, 1u, 0, edirSlash), GLE_SENTINEL, "-");
            emit_int_fn("esent.setPar.logPath", pSetPar(&inst, 0, 2u, 0, edirSlash), GLE_SENTINEL, "-");
            emit_int_fn("esent.setPar.baseName", pSetPar(&inst, 0, 3u, 0, L"s22"), GLE_SENTINEL, "-");
            emit_int_fn("esent.setPar.circLog", pSetPar(&inst, 0, 17u, 1u, NULL), GLE_SENTINEL, "-");
            emit_int_fn("esent.setPar.mkPath", pSetPar(&inst, 0, 100u, 1u, NULL), GLE_SENTINEL, "-");
            TRY_INT("esent.setPar.badId", pSetPar(&inst, 0, 999999u, 0, NULL));

            e = pInit(&inst);
            emit_int_fn("esent.init", e, GLE_SENTINEL, "-");
            if (e >= 0) {
                SW_JET_SESID sesBad = 0;
                TRY_INT("esent.begSes.badInst", pBegSes(0, &sesBad, NULL, NULL));
                e = pBegSes(inst, &ses, NULL, NULL);
                emit_int_fn("esent.begSes", e, GLE_SENTINEL, ses ? "NONNULL" : "NULL");
                if (e >= 0 && ses) {
                    e = pCrDb(ses, dbpath, NULL, &dbid, 0x00000200u /* OverwriteExisting */);
                    emit_int_fn("esent.createDb", e, GLE_SENTINEL, "-");
                    if (e >= 0) {
                        e = pCrTbl(ses, dbid, L"t_sw22", 1, 100, &tbl);
                        emit_int_fn("esent.createTbl", e, GLE_SENTINEL, tbl ? "NONNULL" : "NULL");
                        SW_JET_TABLEID tblDup = 0;
                        emit_int_fn("esent.createTbl_dup", pCrTbl(ses, dbid, L"t_sw22", 1, 100, &tblDup), GLE_SENTINEL, "-");

                        if (e >= 0 && tbl) {
                            SW_JET_COLUMNDEF cd;
                            memset(&cd, 0, sizeof(cd));
                            cd.cbStruct = (ULONG)sizeof(cd);
                            cd.coltyp = 4u; /* JET_coltypLong */
                            cd.cbMax = 4;
                            emit_int_fn("esent.addCol_id", pAddCol(ses, tbl, L"id", &cd, NULL, 0, &colId), GLE_SENTINEL, "-");

                            memset(&cd, 0, sizeof(cd));
                            cd.cbStruct = (ULONG)sizeof(cd);
                            cd.coltyp = 10u; /* JET_coltypText */
                            cd.cp = 1252;
                            cd.cbMax = 64;
                            emit_int_fn("esent.addCol_name", pAddCol(ses, tbl, L"name", &cd, NULL, 0, &colNm), GLE_SENTINEL, "-");

                            SW_JET_COLUMNDEF badCd = {0}; SW_JET_COLUMNID dummyC = 0;
                            TRY_INT("esent.addCol_cb0", pAddCol(ses, tbl, L"bad", &badCd, NULL, 0, &dummyC));
                            badCd.cbStruct = (ULONG)sizeof(badCd);
                            badCd.coltyp = 999u;
                            TRY_INT("esent.addCol_badtyp", pAddCol(ses, tbl, L"bad2", &badCd, NULL, 0, &dummyC));

                            /* Row 1: id=101, name="alpha" */
                            LONG v1 = 101;
                            emit_int_fn("esent.r1.prep", pPrep(ses, tbl, 0u /* Insert */), GLE_SENTINEL, "-");
                            emit_int_fn("esent.r1.setId", pSetCol(ses, tbl, colId, &v1, sizeof(v1), 0, NULL), GLE_SENTINEL, "-");
                            emit_int_fn("esent.r1.setNm", pSetCol(ses, tbl, colNm, "alpha", 5, 0, NULL), GLE_SENTINEL, "-");
                            emit_int_fn("esent.r1.update", pUpd(ses, tbl, NULL, 0, NULL), GLE_SENTINEL, "-");

                            /* Row 2: id=202, name="beta" */
                            LONG v2 = 202;
                            pPrep(ses, tbl, 0u);
                            pSetCol(ses, tbl, colId, &v2, sizeof(v2), 0, NULL);
                            pSetCol(ses, tbl, colNm, "beta", 4, 0, NULL);
                            emit_int_fn("esent.r2.update", pUpd(ses, tbl, NULL, 0, NULL), GLE_SENTINEL, "-");

                            /* Cancelled insert */
                            LONG v3 = 303;
                            pPrep(ses, tbl, 0u);
                            pSetCol(ses, tbl, colId, &v3, sizeof(v3), 0, NULL);
                            emit_int_fn("esent.r3.cancel", pPrep(ses, tbl, 3u /* Cancel */), GLE_SENTINEL, "-");

                            /* Cursor move & retrieve */
                            emit_int_fn("esent.move_first", pMove(ses, tbl, (LONG)0x80000000u, 0), GLE_SENTINEL, "-");
                            LONG rid = 0; ULONG act = 0; char rnm[32] = {0};
                            e = pRetCol(ses, tbl, colId, &rid, sizeof(rid), &act, 0, NULL);
                            snprintf(ex, sizeof(ex), "id=%ld,act=%lu", rid, (unsigned long)act);
                            emit_int_fn("esent.ret_r1_id", e, GLE_SENTINEL, ex);
                            act = 0;
                            e = pRetCol(ses, tbl, colNm, rnm, sizeof(rnm) - 1, &act, 0, NULL);
                            rnm[act < sizeof(rnm) ? act : sizeof(rnm) - 1] = '\0';
                            snprintf(ex, sizeof(ex), "nm=%s,act=%lu", rnm, (unsigned long)act);
                            emit_int_fn("esent.ret_r1_nm", e, GLE_SENTINEL, ex);

                            emit_int_fn("esent.move_next", pMove(ses, tbl, 1, 0), GLE_SENTINEL, "-");
                            rid = 0; act = 0; memset(rnm, 0, sizeof(rnm));
                            e = pRetCol(ses, tbl, colId, &rid, sizeof(rid), &act, 0, NULL);
                            snprintf(ex, sizeof(ex), "id=%ld", rid);
                            emit_int_fn("esent.ret_r2_id", e, GLE_SENTINEL, ex);
                            act = 0;
                            e = pRetCol(ses, tbl, colNm, rnm, sizeof(rnm) - 1, &act, 0, NULL);
                            rnm[act < sizeof(rnm) ? act : sizeof(rnm) - 1] = '\0';
                            snprintf(ex, sizeof(ex), "nm=%s", rnm);
                            emit_int_fn("esent.ret_r2_nm", e, GLE_SENTINEL, ex);

                            emit_int_fn("esent.move_past_end", pMove(ses, tbl, 1, 0), GLE_SENTINEL, "-");
                            emit_int_fn("esent.move_last", pMove(ses, tbl, 0x7FFFFFFF, 0), GLE_SENTINEL, "-");

                            /* Update in-place (Replace) on row 2 inside transaction */
                            if (pBegTx && pComTx && pRbkTx && pDelRow) {
                                emit_int_fn("esent.tx.begin", pBegTx(ses), GLE_SENTINEL, "-");
                                emit_int_fn("esent.r2.prep_replace", pPrep(ses, tbl, 2u /* Replace */), GLE_SENTINEL, "-");
                                emit_int_fn("esent.r2.set_beta2", pSetCol(ses, tbl, colNm, "beta2", 5, 0, NULL), GLE_SENTINEL, "-");
                                emit_int_fn("esent.r2.update_rep", pUpd(ses, tbl, NULL, 0, NULL), GLE_SENTINEL, "-");
                                emit_int_fn("esent.tx.commit", pComTx(ses, 0), GLE_SENTINEL, "-");

                                act = 0; memset(rnm, 0, sizeof(rnm));
                                e = pRetCol(ses, tbl, colNm, rnm, sizeof(rnm) - 1, &act, 0, NULL);
                                rnm[act < sizeof(rnm) ? act : sizeof(rnm) - 1] = '\0';
                                snprintf(ex, sizeof(ex), "nm=%s", rnm);
                                emit_int_fn("esent.ret_r2_after_rep", e, GLE_SENTINEL, ex);

                                /* Rollback test */
                                pBegTx(ses);
                                LONG v4 = 404;
                                pPrep(ses, tbl, 0u);
                                pSetCol(ses, tbl, colId, &v4, sizeof(v4), 0, NULL);
                                pUpd(ses, tbl, NULL, 0, NULL);
                                emit_int_fn("esent.tx.rollback", pRbkTx(ses, 0), GLE_SENTINEL, "-");

                                /* Delete row 2 */
                                pMove(ses, tbl, 0x7FFFFFFF, 0);
                                emit_int_fn("esent.del_r2", pDelRow(ses, tbl), GLE_SENTINEL, "-");
                            }

                            emit_int_fn("esent.closeTbl", pClTbl(ses, tbl), GLE_SENTINEL, "-");
                        }
                        emit_int_fn("esent.closeDb", pClDb(ses, dbid, 0), GLE_SENTINEL, "-");
                    }
                    emit_int_fn("esent.endSes", pEndSes(ses, 0), GLE_SENTINEL, "-");
                }
                emit_int_fn("esent.term", pTerm(inst), GLE_SENTINEL, "-");
            }
        }
    }

    /* 6b. odbc32.dll */
    typedef SHORT (WINAPI *fn_SQLAlloc)(SHORT, HANDLE, HANDLE *);
    typedef SHORT (WINAPI *fn_SQLFree)(SHORT, HANDLE);
    typedef SHORT (WINAPI *fn_SQLSetEnv)(HANDLE, LONG, void *, LONG);
    typedef SHORT (WINAPI *fn_SQLGetEnv)(HANDLE, LONG, void *, LONG, LONG *);
    typedef SHORT (WINAPI *fn_SQLDiagW)(SHORT, HANDLE, SHORT, WCHAR *, LONG *, WCHAR *, SHORT, SHORT *);

    fn_SQLAlloc  pSqlAlloc = (fn_SQLAlloc)gpa(L"odbc32.dll", "SQLAllocHandle");
    fn_SQLFree   pSqlFree  = (fn_SQLFree)gpa(L"odbc32.dll", "SQLFreeHandle");
    fn_SQLSetEnv pSqlSetE  = (fn_SQLSetEnv)gpa(L"odbc32.dll", "SQLSetEnvAttr");
    fn_SQLGetEnv pSqlGetE  = (fn_SQLGetEnv)gpa(L"odbc32.dll", "SQLGetEnvAttr");
    fn_SQLDiagW  pSqlDiag  = (fn_SQLDiagW)gpa(L"odbc32.dll", "SQLGetDiagRecW");

    if (pSqlAlloc && pSqlFree && pSqlSetE && pSqlGetE && pSqlDiag) {
        HANDLE henv = NULL, hdbc = NULL, hstmt = NULL, hBad = NULL;
        TRY_INT("odbc.alloc.bad_type", pSqlAlloc(99, NULL, &hBad));
        TRY_INT("odbc.alloc.dbc_null_in", pSqlAlloc(2, NULL, &hBad));
        TRY_INT("odbc.alloc.stmt_null_in", pSqlAlloc(3, NULL, &hBad));
        TRY_INT("odbc.alloc.env_null_out", pSqlAlloc(1, NULL, NULL));

        SHORT sr = pSqlAlloc(1 /* ENV */, NULL, &henv);
        emit_int_fn("odbc.alloc.env", sr, GLE_SENTINEL, henv ? "NONNULL" : "NULL");
        if (sr == 0 && henv) {
            emit_int_fn("odbc.setEnv.ver3", pSqlSetE(henv, 200 /* ODBC_VERSION */, (void *)(uintptr_t)3u, 0), GLE_SENTINEL, "-");
            TRY_INT("odbc.setEnv.null_h", pSqlSetE(NULL, 200, (void *)(uintptr_t)3u, 0));

            LONG ver = 0, slen = 0;
            sr = pSqlGetE(henv, 200, &ver, (LONG)sizeof(ver), &slen);
            snprintf(ex, sizeof(ex), "ver=%ld", ver);
            emit_int_fn("odbc.getEnv.ver", sr, GLE_SENTINEL, ex);

            LONG nts = -1;
            sr = pSqlGetE(henv, 10001 /* OUTPUT_NTS */, &nts, (LONG)sizeof(nts), &slen);
            snprintf(ex, sizeof(ex), "nts=%ld", nts);
            emit_int_fn("odbc.getEnv.nts", sr, GLE_SENTINEL, ex);

            emit_int_fn("odbc.setEnv.bad_attr", pSqlSetE(henv, 9999, (void *)(uintptr_t)1u, 0), GLE_SENTINEL, "-");
            WCHAR sqlst[8] = {0}, msg[128] = {0};
            LONG nat = 0; SHORT mlen = 0;
            sr = pSqlDiag(1, henv, 1, sqlst, &nat, msg, (SHORT)CNT(msg), &mlen);
            esc_wstr_z(sqlst, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "state=%s,mlen_gt0=%d", sb, mlen > 0 ? 1 : 0);
            emit_int_fn("odbc.diagW.rec1", sr, GLE_SENTINEL, ex);

            emit_int_fn("odbc.diagW.rec2_nodata", pSqlDiag(1, henv, 2, sqlst, &nat, msg, (SHORT)CNT(msg), &mlen), GLE_SENTINEL, "-");
            emit_int_fn("odbc.diagW.rec0_err", pSqlDiag(1, henv, 0, sqlst, &nat, msg, (SHORT)CNT(msg), &mlen), GLE_SENTINEL, "-");
            TRY_INT("odbc.diagW.null_h", pSqlDiag(1, NULL, 1, sqlst, &nat, msg, (SHORT)CNT(msg), &mlen));

            emit_int_fn("odbc.getEnv.bad_attr", pSqlGetE(henv, 9999, &ver, (LONG)sizeof(ver), &slen), GLE_SENTINEL, "-");

            sr = pSqlAlloc(2 /* DBC */, henv, &hdbc);
            emit_int_fn("odbc.alloc.dbc", sr, GLE_SENTINEL, hdbc ? "NONNULL" : "NULL");
            if (sr == 0 && hdbc) {
                SHORT srStmt = pSqlAlloc(3 /* STMT */, hdbc, &hstmt);
                emit_int_fn("odbc.alloc.stmt_unconn", srStmt, GLE_SENTINEL, "-");
                sqlst[0] = 0;
                sr = pSqlDiag(2, hdbc, 1, sqlst, &nat, msg, (SHORT)CNT(msg), &mlen);
                esc_wstr_z(sqlst, sb, sizeof(sb));
                snprintf(ex, sizeof(ex), "state=%s", sb);
                emit_int_fn("odbc.diagW.dbc_unconn", sr, GLE_SENTINEL, ex);
                if (srStmt == 0 && hstmt) pSqlFree(3, hstmt);

                emit_int_fn("odbc.free.dbc", pSqlFree(2, hdbc), GLE_SENTINEL, "-");
            }
            TRY_INT("odbc.free.bad_type", pSqlFree(99, henv));
            TRY_INT("odbc.free.null_h", pSqlFree(1, NULL));
            emit_int_fn("odbc.free.env", pSqlFree(1, henv), GLE_SENTINEL, "-");
        }
    }

    /* 6c. winsqlite3.dll (ALL exports are WINAPI / __stdcall on Windows!) */
    HMODULE hSq = LoadLibraryW(L"winsqlite3.dll");
    emit_int_fn("sqlite.load", hSq ? 1 : 0, GLE_SENTINEL, "-");
    if (hSq) {
        typedef int          (WINAPI *fn_sq_open)(const char *, void **);
        typedef int          (WINAPI *fn_sq_close)(void *);
        typedef int          (WINAPI *fn_sq_exec)(void *, const char *, void *, void *, char **);
        typedef void         (WINAPI *fn_sq_free)(void *);
        typedef int          (WINAPI *fn_sq_prep)(void *, const char *, int, void **, const char **);
        typedef int          (WINAPI *fn_sq_step)(void *);
        typedef int          (WINAPI *fn_sq_reset)(void *);
        typedef int          (WINAPI *fn_sq_fin)(void *);
        typedef int          (WINAPI *fn_sq_bindI)(void *, int, int);
        typedef int          (WINAPI *fn_sq_bindD)(void *, int, double);
        typedef int          (WINAPI *fn_sq_bindN)(void *, int);
        typedef int          (WINAPI *fn_sq_bindT)(void *, int, const char *, int, void *);
        typedef int          (WINAPI *fn_sq_colI)(void *, int);
        typedef double       (WINAPI *fn_sq_colD)(void *, int);
        typedef const unsigned char *(WINAPI *fn_sq_colT)(void *, int);
        typedef int          (WINAPI *fn_sq_colCnt)(void *);
        typedef int          (WINAPI *fn_sq_colTyp)(void *, int);
        typedef int          (WINAPI *fn_sq_colByt)(void *, int);
        typedef int          (WINAPI *fn_sq_chg)(void *);
        typedef int64_t      (WINAPI *fn_sq_rowid)(void *);
        typedef int          (WINAPI *fn_sq_err)(void *);
        typedef int          (WINAPI *fn_sq_ver)(void);

        fn_sq_open   pOpen  = (fn_sq_open)(uintptr_t)GetProcAddress(hSq, "sqlite3_open");
        fn_sq_close  pClose = (fn_sq_close)(uintptr_t)GetProcAddress(hSq, "sqlite3_close");
        fn_sq_exec   pExec  = (fn_sq_exec)(uintptr_t)GetProcAddress(hSq, "sqlite3_exec");
        fn_sq_free   pFree  = (fn_sq_free)(uintptr_t)GetProcAddress(hSq, "sqlite3_free");
        fn_sq_prep   pPrepS = (fn_sq_prep)(uintptr_t)GetProcAddress(hSq, "sqlite3_prepare_v2");
        fn_sq_step   pStep  = (fn_sq_step)(uintptr_t)GetProcAddress(hSq, "sqlite3_step");
        fn_sq_reset  pRst   = (fn_sq_reset)(uintptr_t)GetProcAddress(hSq, "sqlite3_reset");
        fn_sq_fin    pFin   = (fn_sq_fin)(uintptr_t)GetProcAddress(hSq, "sqlite3_finalize");
        fn_sq_bindI  pBindI = (fn_sq_bindI)(uintptr_t)GetProcAddress(hSq, "sqlite3_bind_int");
        fn_sq_bindD  pBindD = (fn_sq_bindD)(uintptr_t)GetProcAddress(hSq, "sqlite3_bind_double");
        fn_sq_bindN  pBindN = (fn_sq_bindN)(uintptr_t)GetProcAddress(hSq, "sqlite3_bind_null");
        fn_sq_bindT  pBindT = (fn_sq_bindT)(uintptr_t)GetProcAddress(hSq, "sqlite3_bind_text");
        fn_sq_colI   pColI  = (fn_sq_colI)(uintptr_t)GetProcAddress(hSq, "sqlite3_column_int");
        fn_sq_colD   pColD  = (fn_sq_colD)(uintptr_t)GetProcAddress(hSq, "sqlite3_column_double");
        fn_sq_colT   pColT  = (fn_sq_colT)(uintptr_t)GetProcAddress(hSq, "sqlite3_column_text");
        fn_sq_colCnt pColC  = (fn_sq_colCnt)(uintptr_t)GetProcAddress(hSq, "sqlite3_column_count");
        fn_sq_colTyp pColTy = (fn_sq_colTyp)(uintptr_t)GetProcAddress(hSq, "sqlite3_column_type");
        fn_sq_colByt pColB  = (fn_sq_colByt)(uintptr_t)GetProcAddress(hSq, "sqlite3_column_bytes");
        fn_sq_chg    pChg   = (fn_sq_chg)(uintptr_t)GetProcAddress(hSq, "sqlite3_changes");
        fn_sq_rowid  pRowId = (fn_sq_rowid)(uintptr_t)GetProcAddress(hSq, "sqlite3_last_insert_rowid");
        fn_sq_err    pErrc  = (fn_sq_err)(uintptr_t)GetProcAddress(hSq, "sqlite3_errcode");
        fn_sq_ver    pVer   = (fn_sq_ver)(uintptr_t)GetProcAddress(hSq, "sqlite3_libversion_number");

        if (pVer) {
            int vn = pVer();
            emit_int_fn("sqlite.ver_ge3000000", vn >= 3000000 ? 1 : 0, GLE_SENTINEL, "-");
        }
        if (pOpen && pClose && pExec && pPrepS && pStep && pFin && pColI && pColT) {
            void *db = NULL;
            int rc = pOpen(":memory:", &db);
            emit_int_fn("sqlite.open_mem", rc, GLE_SENTINEL, db ? "NONNULL" : "NULL");
            if (rc == 0 && db) {
                char *errmsg = NULL;
                rc = pExec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT NOT NULL);", NULL, NULL, &errmsg);
                emit_int_fn("sqlite.exec.create", rc, GLE_SENTINEL, "-");
                if (errmsg && pFree) pFree(errmsg);

                errmsg = NULL;
                rc = pExec(db, "INSERT INTO t VALUES (1, 'alpha'), (2, 'beta');", NULL, NULL, &errmsg);
                snprintf(ex, sizeof(ex), "chg=%d", pChg ? pChg(db) : -1);
                emit_int_fn("sqlite.exec.insert", rc, GLE_SENTINEL, ex);
                if (errmsg && pFree) pFree(errmsg);

                /* Duplicate PK constraint error */
                errmsg = NULL;
                rc = pExec(db, "INSERT INTO t VALUES (1, 'dup');", NULL, NULL, &errmsg);
                snprintf(ex, sizeof(ex), "has_msg=%d", errmsg ? 1 : 0);
                emit_int_fn("sqlite.exec.dup_pk", rc, GLE_SENTINEL, ex);
                if (errmsg && pFree) pFree(errmsg);

                /* Syntax error */
                errmsg = NULL;
                rc = pExec(db, "SELEC BAD SYNTAX;", NULL, NULL, &errmsg);
                snprintf(ex, sizeof(ex), "ec=%d,has_msg=%d", pErrc ? pErrc(db) : -1, errmsg ? 1 : 0);
                emit_int_fn("sqlite.exec.syntax_err", rc, GLE_SENTINEL, ex);
                if (errmsg && pFree) pFree(errmsg);

                /* Prepared INSERT with bind_int + bind_text */
                void *st = NULL;
                if (pBindI && pBindT && pRst) {
                    rc = pPrepS(db, "INSERT INTO t VALUES (?1, ?2);", -1, &st, NULL);
                    emit_int_fn("sqlite.prep.ins", rc, GLE_SENTINEL, st ? "NONNULL" : "NULL");
                    if (rc == 0 && st) {
                        emit_int_fn("sqlite.bind.int", pBindI(st, 1, 3), GLE_SENTINEL, "-");
                        emit_int_fn("sqlite.bind.text", pBindT(st, 2, "gamma", 5, NULL), GLE_SENTINEL, "-");
                        emit_int_fn("sqlite.step.ins", pStep(st), GLE_SENTINEL, "-");
                        emit_int_fn("sqlite.reset.ins", pRst(st), GLE_SENTINEL, "-");
                        emit_int_fn("sqlite.fin.ins", pFin(st), GLE_SENTINEL, "-");
                    }
                }

                /* Prepared SELECT + column_* */
                st = NULL;
                rc = pPrepS(db, "SELECT id, name FROM t ORDER BY id;", -1, &st, NULL);
                emit_int_fn("sqlite.prep.sel", rc, GLE_SENTINEL, st ? "NONNULL" : "NULL");
                if (rc == 0 && st) {
                    if (pColC) emit_int_fn("sqlite.col.count", pColC(st), GLE_SENTINEL, "-");
                    for (int row = 1; row <= 3; row++) {
                        rc = pStep(st);
                        int cid = pColI(st, 0);
                        const char *cnm = (const char *)pColT(st, 1);
                        int ct0 = pColTy ? pColTy(st, 0) : -1;
                        int ct1 = pColTy ? pColTy(st, 1) : -1;
                        int cb1 = pColB ? pColB(st, 1) : -1;
                        char k[48];
                        snprintf(k, sizeof(k), "sqlite.sel.row%d", row);
                        snprintf(ex, sizeof(ex), "id=%d,nm=%s,t0=%d,t1=%d,b1=%d",
                                 cid, cnm ? cnm : "<NULL>", ct0, ct1, cb1);
                        emit_int_fn(k, rc, GLE_SENTINEL, ex);
                    }
                    emit_int_fn("sqlite.sel.done", pStep(st), GLE_SENTINEL, "-");
                    emit_int_fn("sqlite.fin.sel", pFin(st), GLE_SENTINEL, "-");
                }

                /* Rowid, double/null bind, UPDATE/DELETE/ROLLBACK */
                if (pRowId) emit_int_fn("sqlite.last_rowid", (long long)pRowId(db), GLE_SENTINEL, "-");
                if (pBindD && pBindN && pColD && pColTy) {
                    st = NULL;
                    rc = pPrepS(db, "SELECT ?1 + 1.5, ?2;", -1, &st, NULL);
                    if (rc == 0 && st) {
                        emit_int_fn("sqlite.bind.double", pBindD(st, 1, 2.25), GLE_SENTINEL, "-");
                        emit_int_fn("sqlite.bind.null", pBindN(st, 2), GLE_SENTINEL, "-");
                        rc = pStep(st);
                        snprintf(ex, sizeof(ex), "d=%.2f,t1=%d", pColD(st, 0), pColTy(st, 1));
                        emit_int_fn("sqlite.sel.dbl_null", rc, GLE_SENTINEL, ex);
                        pFin(st);
                    }
                }
                emit_int_fn("sqlite.exec.upd", pExec(db, "UPDATE t SET name='BETA' WHERE id=2;", NULL, NULL, NULL), GLE_SENTINEL, "-");
                if (pChg) emit_int_fn("sqlite.chg.after_upd", pChg(db), GLE_SENTINEL, "-");
                emit_int_fn("sqlite.exec.tx_rbk", pExec(db, "BEGIN; DELETE FROM t; ROLLBACK;", NULL, NULL, NULL), GLE_SENTINEL, "-");
                st = NULL;
                if (pPrepS(db, "SELECT COUNT(*) FROM t;", -1, &st, NULL) == 0 && st) {
                    pStep(st);
                    emit_int_fn("sqlite.count_after_rbk", pColI(st, 0), GLE_SENTINEL, "-");
                    pFin(st);
                }

                /* Negative prepare + null finalize + close */
                st = NULL;
                emit_int_fn("sqlite.prep.bad_sql", pPrepS(db, "SELECT * FROM no_such_tbl;", -1, &st, NULL), GLE_SENTINEL, "-");
                TRY_INT("sqlite.fin.null", pFin(NULL));
                emit_int_fn("sqlite.close_ok", pClose(db), GLE_SENTINEL, "-");
            }
            TRY_INT("sqlite.close_null", pClose(NULL));
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_ole_ptrs();
    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa(L"ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa(L"ole32.dll", "CoUninitialize");
    HRESULT hrInit = pCoInit ? pCoInit(NULL, 2u /* COINIT_APARTMENTTHREADED */) : E_FAIL;
    emit_hr("com.coinit_sta", hrInit, "-");

    probe_sec1_msxml();
    probe_sec2_urlmon();
    probe_sec3_httpapi();
    probe_sec4_webservices();
    probe_sec5_scrrun_jscript();
    probe_sec6_db();

    if (SUCCEEDED(hrInit) && pCoUninit) pCoUninit();
    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
