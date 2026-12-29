/*
 * Hunt-13 Wave 11B-3 regression test:
 *   H13V-4  (src/shreg.cpp):        live HUSKEY table (bogus/double-close/UAF),
 *                                   SHRegWriteUSValueA len>INT_MAX & unreadable data,
 *                                   SHRegGetIntW unsigned wrap, SHRegGetCLSIDKeyW/A probes
 *   H13V-7  (src/msxml_http.cpp):   xhr_wndproc bogus WM_XHR_STATE lParam validation,
 *                                   SelfPin & sink SEH unwind refcount leaks,
 *                                   setProxyCredentials BSTR probe, setTimeouts int64
 *   H13V-9  (src/mshtml_activex.cpp, src/mshtml_script.cpp):
 *                                   off-lock *out_id write after guest GetDispID
 *                                   (VirtualProtect PAGE_READONLY during callback),
 *                                   SEH unwind in GetDispID (zero leak)
 *   H13V-14 (src/oledlg.cpp):       OleUIAddVerbMenuW COM slot probing, AppCall,
 *                                   SEH unwind releases IEnumOLEVERB & alloc_type
 *   H13V-16 (src/pathcch.cpp):      PathCchRemoveFileSpec tight guard-page no OOB read
 *                                   while preserving Win11 exact-cch NUL contract
 *   H13V-18 (src/oledrag.cpp):      DragHelper::QueryInterface probes,
 *                                   InitializeFromBitmap img->bmp TOCTOU across AddRef
 *   H13V-19 (src/cfb.cpp):          File::flush() SEH unwind in ILockBytes::WriteAt
 *                                   does not wedge in_flush permanently
 *   H13V-20 (src/mfav.cpp):         tt_av_output_type probes guest IMFMediaType slots
 *                                   (bogus CopyAllItems slot via IMFSinkWriter)
 *   H13V-22 (src/shfileinfo.cpp):   SHGetFileInfoW / ExtractIconA / ExtractIconExA probes
 *   H13V-27 (src/shobj.cpp):        nothrow OOM paths (smoke check named event + PNS)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <mshtml.h>
#include <dispex.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define CUSTOM_SEH_EXC 0xE011B301u

/* ================================================================== Dual-arch SEH helper */
struct seh_node {
    volatile DWORD code;
    volatile LONG asked;
};
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_run_land[];
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess = NULL;
static void *g_readonly = NULL;

static void init_guard_pages(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_readonly) {
        DWORD old = 0;
        memset(g_readonly, 0x11, 4096);
        VirtualProtect(g_readonly, 4096, PAGE_READONLY, &old);
    }
}

/* ================================================================== H13V-4: shreg.cpp */
static void test_h13v4_shreg(void)
{
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(shlw != NULL, "LoadLibrary shlwapi");
    if (!shlw) return;

    typedef LSTATUS (WINAPI *pfn_OpenUSW)(LPCWSTR, REGSAM, HUSKEY, PHUSKEY, BOOL);
    typedef LSTATUS (WINAPI *pfn_CreateUSW)(LPCWSTR, REGSAM, HUSKEY, PHUSKEY, DWORD);
    typedef LSTATUS (WINAPI *pfn_CloseUS)(HUSKEY);
    typedef LSTATUS (WINAPI *pfn_QueryUSW)(HUSKEY, LPCWSTR, DWORD *, void *, DWORD *, BOOL, void *, DWORD);
    typedef LSTATUS (WINAPI *pfn_WriteUSA)(HUSKEY, LPCSTR, DWORD, const void *, DWORD, DWORD);
    typedef int     (WINAPI *pfn_GetIntW)(HKEY, LPCWSTR, int);
    typedef LSTATUS (WINAPI *pfn_GetCLSIDW)(const GUID *, LPCWSTR, BOOL, BOOL, REGSAM, HKEY *);
    typedef LSTATUS (WINAPI *pfn_GetCLSIDA)(const GUID *, LPCSTR, BOOL, BOOL, HKEY *);

    pfn_CreateUSW pCreateUSW = (pfn_CreateUSW)GetProcAddress(shlw, "SHRegCreateUSKeyW");
    pfn_OpenUSW   pOpenUSW   = (pfn_OpenUSW)GetProcAddress(shlw, "SHRegOpenUSKeyW");
    pfn_CloseUS   pCloseUS   = (pfn_CloseUS)GetProcAddress(shlw, "SHRegCloseUSKey");
    pfn_QueryUSW  pQueryUSW  = (pfn_QueryUSW)GetProcAddress(shlw, "SHRegQueryUSValueW");
    pfn_WriteUSA  pWriteUSA  = (pfn_WriteUSA)GetProcAddress(shlw, "SHRegWriteUSValueA");
    pfn_GetIntW   pGetIntW   = (pfn_GetIntW)GetProcAddress(shlw, "SHRegGetIntW");
    pfn_GetCLSIDW pGetCLSIDW = (pfn_GetCLSIDW)GetProcAddress(shlw, "SHRegGetCLSIDKeyW");
    pfn_GetCLSIDA pGetCLSIDA = (pfn_GetCLSIDA)GetProcAddress(shlw, "SHRegGetCLSIDKeyA");
    CHECK(pCreateUSW && pOpenUSW && pCloseUS && pQueryUSW && pWriteUSA && pGetIntW && pGetCLSIDW && pGetCLSIDA,
          "shreg exports present");
    if (!pCreateUSW || !pCloseUS || !pQueryUSW || !pWriteUSA || !pGetIntW || !pGetCLSIDW || !pGetCLSIDA) return;

    /* 1. Bogus HUSKEY must not crash */
    DWORD ty = 0, cb = 16;
    BYTE buf[16];
    LSTATUS st = pQueryUSW((HUSKEY)(uintptr_t)0x1234, L"x", &ty, buf, &cb, FALSE, NULL, 0);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 bogus QueryUSValueW got %ld", (long)st);
    st = pCloseUS((HUSKEY)(uintptr_t)0x1234);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 bogus CloseUSKey got %ld", (long)st);
    st = pQueryUSW((HUSKEY)g_noaccess, L"x", &ty, buf, &cb, FALSE, NULL, 0);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 noaccess QueryUSValueW got %ld", (long)st);

    /* 2. Double-close & query-after-close */
    const WCHAR *sub = L"Software\\TitaniaTest_H13V4";
    HUSKEY hk = NULL;
    st = pCreateUSW(sub, KEY_ALL_ACCESS, NULL, &hk, SHREGSET_FORCE_HKCU);
    CHECK(st == ERROR_SUCCESS && hk != NULL, "H13V-4 CreateUSKeyW st=%ld", (long)st);
    if (hk) {
        /* 3. SHRegWriteUSValueA len=0xFFFFFFFF & unreadable data */
        st = pWriteUSA(hk, "v1", REG_SZ, "abc", 0xFFFFFFFFu, SHREGSET_FORCE_HKCU);
        CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 WriteUSValueA len=0xFFFFFFFF got %ld", (long)st);
        st = pWriteUSA(hk, "v1", REG_SZ, g_noaccess, 8, SHREGSET_FORCE_HKCU);
        CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 WriteUSValueA noaccess got %ld", (long)st);
        st = pWriteUSA(hk, "v_ok", REG_SZ, "hi", 3, SHREGSET_FORCE_HKCU);
        CHECK(st == ERROR_SUCCESS, "H13V-4 WriteUSValueA valid got %ld", (long)st);

        st = pCloseUS(hk);
        CHECK(st == ERROR_SUCCESS, "H13V-4 first CloseUSKey got %ld", (long)st);
        st = pCloseUS(hk);
        CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 double CloseUSKey got %ld", (long)st);
        st = pQueryUSW(hk, L"v_ok", &ty, buf, &cb, FALSE, NULL, 0);
        CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 closed QueryUSValueW got %ld", (long)st);
    }

    /* 4. SHRegGetIntW large digit string (unsigned wrap, no signed UB) */
    HKEY rk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &rk, NULL) == ERROR_SUCCESS) {
        const WCHAR *big = L"999999999999";
        RegSetValueExW(rk, L"big", 0, REG_SZ, (const BYTE *)big, (DWORD)((wcslen(big) + 1) * sizeof(WCHAR)));
        int iv = pGetIntW(rk, L"big", -1);
        CHECK((uint32_t)iv == (uint32_t)999999999999ULL, "H13V-4 SHRegGetIntW big got 0x%x", (unsigned)iv);
        RegCloseKey(rk);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);

    /* 5. SHRegGetCLSIDKeyW/A pointer probes */
    HKEY outk = NULL;
    static const GUID dummy_g = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    st = pGetCLSIDW((const GUID *)g_noaccess, NULL, TRUE, FALSE, KEY_READ, &outk);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 GetCLSIDKeyW bad g got %ld", (long)st);
    st = pGetCLSIDW(&dummy_g, NULL, TRUE, FALSE, KEY_READ, (HKEY *)g_readonly);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 GetCLSIDKeyW ro out got %ld", (long)st);
    st = pGetCLSIDW(&dummy_g, (LPCWSTR)g_noaccess, TRUE, FALSE, KEY_READ, &outk);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 GetCLSIDKeyW bad value got %ld", (long)st);
    st = pGetCLSIDA(&dummy_g, (LPCSTR)g_noaccess, TRUE, FALSE, &outk);
    CHECK(st == ERROR_INVALID_PARAMETER, "H13V-4 GetCLSIDKeyA bad value got %ld", (long)st);
}

/* ================================================================== H13V-7: msxml_http.cpp */
static const GUID kCLSID_ServerXMLHTTP60 = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kIID_IServerXMLHTTPRequest2 = { 0x2e01311b, 0xc322, 0x4b0a, { 0xbd,0x77,0xb9,0x0c,0xfd,0xc8,0xdc,0xe7 } };
static const GUID kIID_IObjectWithSite_t = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2,0x29,0x00,0xaa,0x00,0x3d,0x73,0x52 } };
static const GUID kIID_IServiceProvider_t = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80,0x34,0x00,0xaa,0x00,0x60,0x09,0xfa } };

typedef struct {
    IUnknown unk;
    LONG refs;
    int throw_on_qi_sp;
} MockXhrSite;

static HRESULT WINAPI mxs_qi(IUnknown *p, REFIID r, void **v)
{
    MockXhrSite *s = (MockXhrSite *)p;
    if (!v) return E_POINTER;
    if (s->throw_on_qi_sp && IsEqualIID(r, &kIID_IServiceProvider_t)) {
        s->throw_on_qi_sp = 0;
        RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    }
    if (IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *v = p;
        return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mxs_ar(IUnknown *p) { return (ULONG)InterlockedIncrement(&((MockXhrSite *)p)->refs); }
static ULONG WINAPI mxs_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((MockXhrSite *)p)->refs); }
static IUnknownVtbl g_mxs_vtbl = { mxs_qi, mxs_ar, mxs_rl };

typedef struct IObjectWithSite_t IObjectWithSite_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjectWithSite_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjectWithSite_t *);
    ULONG   (WINAPI *Release)(IObjectWithSite_t *);
    HRESULT (WINAPI *SetSite)(IObjectWithSite_t *, IUnknown *);
    HRESULT (WINAPI *GetSite)(IObjectWithSite_t *, REFIID, void **);
} IObjectWithSiteVtbl_t;
struct IObjectWithSite_t { IObjectWithSiteVtbl_t *lpVtbl; };

struct xhr_setsite_ctx { IObjectWithSite_t *ows; IUnknown *site; };
static void xhr_setsite_tramp(void *arg)
{
    struct xhr_setsite_ctx *c = (struct xhr_setsite_ctx *)arg;
    c->ows->lpVtbl->SetSite(c->ows, c->site);
}

typedef struct IServerXMLHTTPRequest2_t IServerXMLHTTPRequest2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IServerXMLHTTPRequest2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IServerXMLHTTPRequest2_t *);
    ULONG   (WINAPI *Release)(IServerXMLHTTPRequest2_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IServerXMLHTTPRequest2_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IServerXMLHTTPRequest2_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IServerXMLHTTPRequest2_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IServerXMLHTTPRequest2_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    /* IXMLHTTPRequest */
    HRESULT (WINAPI *open)(IServerXMLHTTPRequest2_t *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(IServerXMLHTTPRequest2_t *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(IServerXMLHTTPRequest2_t *, BSTR, BSTR *);
    HRESULT (WINAPI *getAllResponseHeaders)(IServerXMLHTTPRequest2_t *, BSTR *);
    HRESULT (WINAPI *send)(IServerXMLHTTPRequest2_t *, VARIANT);
    HRESULT (WINAPI *abort)(IServerXMLHTTPRequest2_t *);
    HRESULT (WINAPI *get_status)(IServerXMLHTTPRequest2_t *, LONG *);
    HRESULT (WINAPI *get_statusText)(IServerXMLHTTPRequest2_t *, BSTR *);
    HRESULT (WINAPI *get_responseXML)(IServerXMLHTTPRequest2_t *, IDispatch **);
    HRESULT (WINAPI *get_responseText)(IServerXMLHTTPRequest2_t *, BSTR *);
    HRESULT (WINAPI *get_responseBody)(IServerXMLHTTPRequest2_t *, VARIANT *);
    HRESULT (WINAPI *get_responseStream)(IServerXMLHTTPRequest2_t *, VARIANT *);
    HRESULT (WINAPI *get_readyState)(IServerXMLHTTPRequest2_t *, LONG *);
    HRESULT (WINAPI *put_onreadystatechange)(IServerXMLHTTPRequest2_t *, IDispatch *);
    /* IServerXMLHTTPRequest */
    HRESULT (WINAPI *setTimeouts)(IServerXMLHTTPRequest2_t *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *waitForResponse)(IServerXMLHTTPRequest2_t *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *getOption)(IServerXMLHTTPRequest2_t *, int, VARIANT *);
    HRESULT (WINAPI *setOption)(IServerXMLHTTPRequest2_t *, int, VARIANT);
    /* IServerXMLHTTPRequest2 */
    HRESULT (WINAPI *setProxy)(IServerXMLHTTPRequest2_t *, int, VARIANT, VARIANT);
    HRESULT (WINAPI *setProxyCredentials)(IServerXMLHTTPRequest2_t *, BSTR, BSTR);
} IServerXMLHTTPRequest2Vtbl_t;
struct IServerXMLHTTPRequest2_t { IServerXMLHTTPRequest2Vtbl_t *lpVtbl; };

typedef struct {
    IDispatch disp;
    LONG refs;
    int throw_on_invoke;
    int invoke_count;
} XhrSink;

static HRESULT WINAPI xs_qi(IDispatch *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((XhrSink *)p)->refs);
        *v = p;
        return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI xs_ar(IDispatch *p) { return (ULONG)InterlockedIncrement(&((XhrSink *)p)->refs); }
static ULONG WINAPI xs_rl(IDispatch *p) { return (ULONG)InterlockedDecrement(&((XhrSink *)p)->refs); }
static HRESULT WINAPI xs_gtc(IDispatch *p, UINT *c) { (void)p; *c = 0; return S_OK; }
static HRESULT WINAPI xs_gti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI xs_gid(IDispatch *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI xs_inv(IDispatch *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    XhrSink *s = (XhrSink *)p;
    (void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae;
    s->invoke_count++;
    if (s->throw_on_invoke) RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    return S_OK;
}
static IDispatchVtbl g_xs_vtbl = { xs_qi, xs_ar, xs_rl, xs_gtc, xs_gti, xs_gid, xs_inv };

struct xhr_open_ctx { IServerXMLHTTPRequest2_t *xhr; BSTR m, u; };
static void xhr_open_tramp(void *arg)
{
    struct xhr_open_ctx *c = (struct xhr_open_ctx *)arg;
    VARIANT va, empty;
    VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_TRUE;
    VariantInit(&empty); empty.vt = VT_ERROR; empty.scode = DISP_E_PARAMNOTFOUND;
    c->xhr->lpVtbl->open(c->xhr, c->m, c->u, va, empty, empty);
}

static void test_h13v7_msxml_http(void)
{
    IServerXMLHTTPRequest2_t *xhr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IServerXMLHTTPRequest2, (void **)&xhr);
    CHECK(SUCCEEDED(hr) && xhr != NULL, "H13V-7 CoCreateInstance ServerXMLHTTP60 hr=%#lx", (unsigned long)hr);
    if (!xhr) return;

    /* 1. setTimeouts overflow check */
    hr = xhr->lpVtbl->setTimeouts(xhr, 0x70000000, 0x70000000, 1000, 1000);
    CHECK(hr == S_OK, "H13V-7 setTimeouts huge got %#lx", (unsigned long)hr);

    /* 2. setProxyCredentials unprobed BSTR */
    BSTR ok_s = SysAllocString(L"ok");
    hr = xhr->lpVtbl->setProxyCredentials(xhr, (BSTR)g_noaccess, ok_s);
    CHECK(hr == E_INVALIDARG, "H13V-7 setProxyCredentials bad user got %#lx", (unsigned long)hr);
    hr = xhr->lpVtbl->setProxyCredentials(xhr, ok_s, (BSTR)g_noaccess);
    CHECK(hr == E_INVALIDARG, "H13V-7 setProxyCredentials bad pass got %#lx", (unsigned long)hr);
    SysFreeString(ok_s);

    /* 3. SEH unwind inside onreadystatechange: verify SelfPin & sink refs do NOT leak */
    XhrSink sink;
    memset(&sink, 0, sizeof(sink));
    sink.disp.lpVtbl = &g_xs_vtbl;
    sink.refs = 1;
    sink.throw_on_invoke = 1;

    hr = xhr->lpVtbl->put_onreadystatechange(xhr, &sink.disp);
    CHECK(hr == S_OK && sink.refs == 2, "H13V-7 put_onreadystatechange hr=%#lx refs=%ld", (unsigned long)hr, (long)sink.refs);

    BSTR bm = SysAllocString(L"GET");
    BSTR bu = SysAllocString(L"http://127.0.0.1:1/test");
    struct xhr_open_ctx ctx = { xhr, bm, bu };
    struct seh_node sn = { 0, 0 };
    int caught = seh_run(xhr_open_tramp, &ctx, &sn);
    CHECK(caught == 1 && sn.code == CUSTOM_SEH_EXC, "H13V-7 SEH in onreadystatechange caught=%d code=%#lx", caught, (unsigned long)sn.code);
    /* After unwind, sink must have been released back to 2 (caller + xhr->sink), NOT leaked to 3! */
    CHECK(sink.refs == 2, "H13V-7 sink refs after SEH unwind = %ld (want 2)", (long)sink.refs);

    sink.throw_on_invoke = 0;
    xhr->lpVtbl->put_onreadystatechange(xhr, NULL);
    CHECK(sink.refs == 1, "H13V-7 sink refs after clear = %ld (want 1)", (long)sink.refs);

    /* Verify SelfPin did NOT leak a reference during the SEH unwind above! */
    xhr->lpVtbl->AddRef(xhr);
    ULONG refs_after_seh = xhr->lpVtbl->Release(xhr);
    CHECK(refs_after_seh == 1, "H13V-7 xhr refs after SEH unwind = %lu (want 1; >1 means SelfPin leaked)", (unsigned long)refs_after_seh);

    /* Trigger thread_window creation via async send + immediate abort, then test xhr_wndproc bogus lParam */
    VARIANT empty; VariantInit(&empty); empty.vt = VT_ERROR; empty.scode = DISP_E_PARAMNOTFOUND;
    VARIANT va; VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_TRUE;
    xhr->lpVtbl->open(xhr, bm, bu, va, empty, empty);
    xhr->lpVtbl->setTimeouts(xhr, 200, 200, 200, 200);
    xhr->lpVtbl->send(xhr, empty);
    xhr->lpVtbl->abort(xhr);
    SysFreeString(bm);
    SysFreeString(bu);

    HWND hw = FindWindowExW(HWND_MESSAGE, NULL, L"TTXMLHTTP", NULL);
    CHECK(hw != NULL, "H13V-7 TTXMLHTTP message window found");
    if (hw) {
        LRESULT lr = SendMessageW(hw, WM_USER + 0x58, 0, (LPARAM)(uintptr_t)0xdeadbeef);
        CHECK(lr == 0, "H13V-7 bogus WM_XHR_STATE lParam returned %ld", (long)lr);
        /* Drain the worker's legitimate posted WM_XHR_STATE ref via xhr_wndproc */
        DWORD t0 = GetTickCount();
        for (;;) {
            MSG m;
            while (PeekMessageW(&m, hw, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
            xhr->lpVtbl->AddRef(xhr);
            ULONG cur = xhr->lpVtbl->Release(xhr);
            if (cur == 1 || GetTickCount() - t0 > 1000) break;
            Sleep(5);
        }
    }

    /* 4. IObjectWithSite::SetSite -> GetSite -> SetSite(NULL) + SEH unwind in QueryInterface */
    IObjectWithSite_t *ows = NULL;
    hr = xhr->lpVtbl->QueryInterface(xhr, &kIID_IObjectWithSite_t, (void **)&ows);
    CHECK(SUCCEEDED(hr) && ows != NULL, "H13V-7 QI IObjectWithSite hr=%#lx", (unsigned long)hr);
    if (ows) {
        MockXhrSite site1 = { { &g_mxs_vtbl }, 1, 0 };
        hr = ows->lpVtbl->SetSite(ows, &site1.unk);
        CHECK(hr == S_OK && site1.refs == 2, "H13V-7 SetSite(site1) hr=%#lx refs=%ld", (unsigned long)hr, (long)site1.refs);
        IUnknown *got_site = NULL;
        hr = ows->lpVtbl->GetSite(ows, &IID_IUnknown, (void **)&got_site);
        CHECK(hr == S_OK && got_site == &site1.unk && site1.refs == 3,
              "H13V-7 GetSite hr=%#lx refs=%ld", (unsigned long)hr, (long)site1.refs);
        if (got_site) IUnknown_Release(got_site);
        CHECK(site1.refs == 2, "H13V-7 site1 refs after GetSite release=%ld", (long)site1.refs);
        hr = ows->lpVtbl->SetSite(ows, NULL);
        CHECK(hr == S_OK && site1.refs == 1, "H13V-7 SetSite(NULL) hr=%#lx refs=%ld", (unsigned long)hr, (long)site1.refs);

        /* SEH thrown inside site->QueryInterface(IID_IServiceProvider) during SetSite */
        MockXhrSite site2 = { { &g_mxs_vtbl }, 1, 1 };
        struct xhr_setsite_ctx sctx = { ows, &site2.unk };
        struct seh_node sn_site = { 0, 0 };
        int caught_s = seh_run(xhr_setsite_tramp, &sctx, &sn_site);
        CHECK(caught_s == 1 && sn_site.code == CUSTOM_SEH_EXC,
              "H13V-7 SetSite SEH caught=%d code=%#lx", caught_s, (unsigned long)sn_site.code);
        CHECK(site2.refs == 2, "H13V-7 site2 refs after SetSite SEH=%ld (want 2)", (long)site2.refs);
        got_site = NULL;
        hr = ows->lpVtbl->GetSite(ows, &IID_IUnknown, (void **)&got_site);
        CHECK(hr == S_OK && got_site == &site2.unk, "H13V-7 GetSite after SEH hr=%#lx", (unsigned long)hr);
        if (got_site) IUnknown_Release(got_site);
        hr = ows->lpVtbl->SetSite(ows, NULL);
        CHECK(hr == S_OK && site2.refs == 1, "H13V-7 SetSite(NULL) after SEH hr=%#lx refs=%ld", (unsigned long)hr, (long)site2.refs);
        ows->lpVtbl->Release(ows);
    }

    /* Final Release must reach 0 */
    ULONG rem = xhr->lpVtbl->Release(xhr);
    CHECK(rem == 0, "H13V-7 xhr final Release=%lu (want 0)", (unsigned long)rem);
}

/* ================================================================== H13V-9: mshtml_activex.cpp */
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_H13V9_Ax     = { 0xA13011B3, 0x1440, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x09 } };
static const GUID kIID_H13V9_Wrap     = { 0xA13011B3, 0x1440, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x99 } };

typedef struct {
    IDispatchEx dex;
    LONG refs;
    int mode; /* 0=normal GetDispID, 1=raise SEH in GetDispID */
    int throw_wrap_addref;
} MockAx9;

static HRESULT WINAPI ax9_qi(IDispatchEx *p, REFIID r, void **v)
{
    MockAx9 *o = (MockAx9 *)p;
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IDispatchEx) ||
        IsEqualIID(r, &kIID_H13V9_Wrap)) {
        InterlockedIncrement(&o->refs);
        *v = o;
        return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ax9_ar(IDispatchEx *p)
{
    MockAx9 *o = (MockAx9 *)p;
    if (o->throw_wrap_addref) {
        o->throw_wrap_addref = 0;
        RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI ax9_rl(IDispatchEx *p) { return (ULONG)InterlockedDecrement(&((MockAx9 *)p)->refs); }
static HRESULT WINAPI ax9_gtc(IDispatchEx *p, UINT *c) { (void)p; *c = 0; return S_OK; }
static HRESULT WINAPI ax9_gti(IDispatchEx *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax9_gid(IDispatchEx *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI ax9_inv(IDispatchEx *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) { (void)p;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI ax9_getdispid(IDispatchEx *p, BSTR name, DWORD flags, DISPID *pid)
{
    MockAx9 *o = (MockAx9 *)p;
    (void)name; (void)flags;
    if (o->mode == 0) {
        *pid = 77;
        return S_OK;
    }
    if (o->mode == 1) {
        RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI ax9_invex(IDispatchEx *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp) { (void)p;(void)id;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)sp; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI ax9_deln(IDispatchEx *p, BSTR n, DWORD f) { (void)p;(void)n;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ax9_delid(IDispatchEx *p, DISPID id) { (void)p;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI ax9_gprop(IDispatchEx *p, DISPID id, DWORD grfdex, DWORD *pf) { (void)p;(void)id;(void)grfdex;(void)pf; return E_NOTIMPL; }
static HRESULT WINAPI ax9_gmname(IDispatchEx *p, DISPID id, BSTR *pn) { (void)p;(void)id;(void)pn; return E_NOTIMPL; }
static HRESULT WINAPI ax9_gnext(IDispatchEx *p, DWORD f, DISPID id, DISPID *pn) { (void)p;(void)f;(void)id;(void)pn; return S_FALSE; }
static HRESULT WINAPI ax9_gns(IDispatchEx *p, IUnknown **pp) { (void)p;(void)pp; return E_NOTIMPL; }

static IDispatchExVtbl g_ax9_vtbl = {
    ax9_qi, ax9_ar, ax9_rl, ax9_gtc, ax9_gti, ax9_gid, ax9_inv,
    ax9_getdispid, ax9_invex, ax9_deln, ax9_delid, ax9_gprop, ax9_gmname, ax9_gnext, ax9_gns
};

static MockAx9 g_ax9;
typedef struct { IClassFactory cf; } Ax9CF;
static HRESULT WINAPI ax9cf_qi(IClassFactory *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *v = p; return S_OK; }
    *v = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ax9cf_ar(IClassFactory *p) { (void)p; return 2; }
static ULONG WINAPI ax9cf_rl(IClassFactory *p) { (void)p; return 1; }
static HRESULT WINAPI ax9cf_ci(IClassFactory *p, IUnknown *outer, REFIID r, void **v)
{
    (void)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    return ax9_qi(&g_ax9.dex, r, v);
}
static HRESULT WINAPI ax9cf_ls(IClassFactory *p, BOOL f) { (void)p;(void)f; return S_OK; }
static IClassFactoryVtbl g_ax9cf_vtbl = { ax9cf_qi, ax9cf_ar, ax9cf_rl, ax9cf_ci, ax9cf_ls };

struct ax9_seh_ctx { IDispatchEx *edex; BSTR prop; DISPID *out; };
static void ax9_seh_tramp(void *arg)
{
    struct ax9_seh_ctx *c = (struct ax9_seh_ctx *)arg;
    IDispatchEx_GetDispID(c->edex, c->prop, 0, c->out);
}
static void ax9_wrap_tramp(void *arg)
{
    void *pv = NULL;
    IHTMLElement_QueryInterface((IHTMLElement *)arg, &kIID_H13V9_Wrap, &pv);
}

static void test_h13v9_mshtml_activex(void)
{
    memset(&g_ax9, 0, sizeof(g_ax9));
    g_ax9.dex.lpVtbl = &g_ax9_vtbl;
    g_ax9.refs = 1;
    Ax9CF cf = { { &g_ax9cf_vtbl } };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H13V9_Ax, (IUnknown *)&cf.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(hr), "H13V-9 CoRegisterClassObject hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "H13V-9 HTMLDocument hr=%#lx", (unsigned long)hr);
    if (doc) {
        const char *html = "<html><body><object id='ax' classid='clsid:A13011B3-1440-4E8A-9215-3C6F4A81D209'></object></body></html>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(html));
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, html, strlen(html));
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                IPersistStreamInit *psi = NULL;
                if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
                    IPersistStreamInit_Load(psi, stm);
                    IPersistStreamInit_Release(psi);
                }
                IStream_Release(stm);
            }
        }
        IHTMLDocument3 *doc3 = NULL;
        hr = IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
        if (SUCCEEDED(hr) && doc3) {
            BSTR bid = SysAllocString(L"ax");
            IHTMLElement *elem = NULL;
            hr = IHTMLDocument3_getElementById(doc3, bid, &elem);
            SysFreeString(bid);
            CHECK(SUCCEEDED(hr) && elem != NULL, "H13V-9 getElementById(ax) hr=%#lx", (unsigned long)hr);
            if (elem) {
                IDispatchEx *edex = NULL;
                hr = IHTMLElement_QueryInterface(elem, &IID_IDispatchEx, (void **)&edex);
                CHECK(SUCCEEDED(hr) && edex != NULL, "H13V-9 elem QI IDispatchEx hr=%#lx", (unsigned long)hr);
                if (edex) {
                    /* Mode 1: guest GetDispID raises SEH -> must unwind cleanly without leaking bnm or wedging mu_ */
                    g_ax9.mode = 1;
                    DISPID tmp_id = -1;
                    BSTR prop2 = SysAllocString(L"testPropSEH");
                    struct ax9_seh_ctx sctx = { edex, prop2, &tmp_id };
                    struct seh_node sn = { 0, 0 };
                    int caught = seh_run(ax9_seh_tramp, &sctx, &sn);
                    CHECK(caught == 1 && sn.code == CUSTOM_SEH_EXC, "H13V-9 SEH in GetDispID caught=%d code=%#lx", caught, (unsigned long)sn.code);
                    SysFreeString(prop2);

                    /* Mode 0: subsequent GetDispID works cleanly */
                    g_ax9.mode = 0;
                    DISPID ok_id = -1;
                    BSTR prop1 = SysAllocString(L"testPropOK");
                    hr = IDispatchEx_GetDispID(edex, prop1, 0, &ok_id);
                    CHECK(hr == S_OK && ok_id != -1, "H13V-9 forward_get_dispid after SEH hr=%#lx id=%ld", (unsigned long)hr, (long)ok_id);
                    SysFreeString(prop1);
                    IDispatchEx_Release(edex);
                }
                /* Query wrapped custom interface with SEH in inner->AddRef(): verify inner ref does NOT leak! */
                LONG refs_before = g_ax9.refs;
                g_ax9.throw_wrap_addref = 1;
                struct seh_node snw = { 0, 0 };
                int cw = seh_run(ax9_wrap_tramp, elem, &snw);
                CHECK(cw == 1 && snw.code == CUSTOM_SEH_EXC, "H13V-9 SEH in query_wrapped_iface caught=%d code=%#lx", cw, (unsigned long)snw.code);
                CHECK(g_ax9.refs == refs_before, "H13V-9 query_wrapped_iface inner refs %ld -> %ld (want equal; > means leak)",
                      (long)refs_before, (long)g_ax9.refs);
                IHTMLElement_Release(elem);
            }
            IHTMLDocument3_Release(doc3);
        }
    IHTMLDocument2_Release(doc);
    }
    CoRevokeClassObject(reg);
}

/* ================================================================== H13V-9b: mshtml_script.cpp */
static const GUID kCLSID_H13V9_Script = { 0xA13011B3, 0x1440, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x9B } };
static const GUID kIID_IActiveScript_t      = { 0xbb1a2ae1, 0xa4f9, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
static const GUID kIID_IActiveScriptParse32 = { 0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
static const GUID kIID_IActiveScriptParse64 = { 0xc7ef7658, 0xe1ee, 0x480e, { 0x97,0xea,0xd5,0x2c,0xb4,0xd7,0x6d,0x17 } };

typedef struct {
    IDispatchEx dex;
    LONG refs;
    int mode; /* 0=protect page RO, 1=raise SEH */
    void *page_to_ro;
} MockScrDisp;

static HRESULT WINAPI msd_qi(IDispatchEx *p, REFIID r, void **v)
{
    MockScrDisp *d = (MockScrDisp *)p;
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IDispatchEx)) {
        InterlockedIncrement(&d->refs);
        *v = d;
        return S_OK;
    }
    *v = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msd_ar(IDispatchEx *p) { return (ULONG)InterlockedIncrement(&((MockScrDisp *)p)->refs); }
static ULONG WINAPI msd_rl(IDispatchEx *p) { return (ULONG)InterlockedDecrement(&((MockScrDisp *)p)->refs); }
static HRESULT WINAPI msd_gtc(IDispatchEx *p, UINT *c) { (void)p; *c = 0; return S_OK; }
static HRESULT WINAPI msd_gti(IDispatchEx *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msd_gid(IDispatchEx *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI msd_inv(IDispatchEx *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) { (void)p;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI msd_getdispid(IDispatchEx *p, BSTR name, DWORD flags, DISPID *pid)
{
    MockScrDisp *d = (MockScrDisp *)p;
    (void)name; (void)flags;
    if (d->mode == 0) {
        DWORD old = 0;
        if (d->page_to_ro) VirtualProtect(d->page_to_ro, 4096, PAGE_READONLY, &old);
        *pid = 88;
        return S_OK;
    }
    if (d->mode == 1) {
        RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI msd_invex(IDispatchEx *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp) { (void)p;(void)id;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)sp; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI msd_deln(IDispatchEx *p, BSTR n, DWORD f) { (void)p;(void)n;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI msd_delid(IDispatchEx *p, DISPID id) { (void)p;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI msd_gprop(IDispatchEx *p, DISPID id, DWORD g, DWORD *pf) { (void)p;(void)id;(void)g;(void)pf; return E_NOTIMPL; }
static HRESULT WINAPI msd_gmname(IDispatchEx *p, DISPID id, BSTR *pn) { (void)p;(void)id; *pn = SysAllocString(L"scrProp"); return S_OK; }
static HRESULT WINAPI msd_gnext(IDispatchEx *p, DWORD f, DISPID id, DISPID *pn) { (void)p;(void)f;(void)id;(void)pn; return S_FALSE; }
static HRESULT WINAPI msd_gns(IDispatchEx *p, IUnknown **pp) { (void)p;(void)pp; return E_NOTIMPL; }
static IDispatchExVtbl g_msd_vtbl = {
    msd_qi, msd_ar, msd_rl, msd_gtc, msd_gti, msd_gid, msd_inv,
    msd_getdispid, msd_invex, msd_deln, msd_delid, msd_gprop, msd_gmname, msd_gnext, msd_gns
};

typedef struct {
    void *as_vtbl;
    void *asp_vtbl;
    LONG refs;
    MockScrDisp disp;
} MockScriptEng;

static MockScriptEng g_seng;
static HRESULT WINAPI mse_qi(void *p, REFIID r, void **v)
{
    MockScriptEng *e = &g_seng;
    (void)p;
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IActiveScript_t)) {
        InterlockedIncrement(&e->refs); *v = &e->as_vtbl; return S_OK;
    }
    if (IsEqualIID(r, &kIID_IActiveScriptParse32) || IsEqualIID(r, &kIID_IActiveScriptParse64)) {
        InterlockedIncrement(&e->refs); *v = &e->asp_vtbl; return S_OK;
    }
    *v = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mse_ar(void *p) { (void)p; return (ULONG)InterlockedIncrement(&g_seng.refs); }
static ULONG WINAPI mse_rl(void *p) { (void)p; return (ULONG)InterlockedDecrement(&g_seng.refs); }
static HRESULT WINAPI mse_ok0(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI mse_ok1(void *p, void *a) { (void)p;(void)a; return S_OK; }
static HRESULT WINAPI mse_ok2(void *p, void *a, void *b) { (void)p;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mse_get_sd(void *p, LPCOLESTR item, IDispatch **pp)
{
    (void)p; (void)item;
    InterlockedIncrement(&g_seng.disp.refs);
    *pp = (IDispatch *)&g_seng.disp.dex;
    return S_OK;
}
static HRESULT WINAPI mse_parse_text(void *p, LPCOLESTR a, LPCOLESTR b, IUnknown *c, LPCOLESTR d, DWORD_PTR e, ULONG f, DWORD g, VARIANT *h, EXCEPINFO *i)
{ (void)p;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; return S_OK; }

static void *g_mse_as_vtbl[16] = {
    (void *)mse_qi, (void *)mse_ar, (void *)mse_rl,
    (void *)mse_ok1, /* SetScriptSite */
    (void *)mse_ok2, /* GetScriptSite */
    (void *)mse_ok1, /* SetScriptState */
    (void *)mse_ok1, /* GetScriptState */
    (void *)mse_ok0, /* Close */
    (void *)mse_ok2, /* AddNamedItem */
    (void *)mse_ok2, /* AddTypeLib */
    (void *)mse_get_sd, /* GetScriptDispatch */
    (void *)mse_ok1, (void *)mse_ok1, (void *)mse_ok1, (void *)mse_ok1, (void *)mse_ok1
};
static void *g_mse_asp_vtbl[8] = {
    (void *)mse_qi, (void *)mse_ar, (void *)mse_rl,
    (void *)mse_ok0, /* InitNew */
    (void *)mse_ok1, /* AddScriptlet */
    (void *)mse_parse_text, /* ParseScriptText */
    (void *)mse_ok0, (void *)mse_ok0
};

typedef struct { IClassFactory cf; } ScrCF;
static HRESULT WINAPI scrcf_ci(IClassFactory *p, IUnknown *outer, REFIID r, void **v)
{ (void)p; if (outer) return CLASS_E_NOAGGREGATION; return mse_qi(&g_seng, r, v); }
static IClassFactoryVtbl g_scrcf_vtbl = { ax9cf_qi, ax9cf_ar, ax9cf_rl, scrcf_ci, ax9cf_ls };

static void test_h13v9_mshtml_script(void)
{
    memset(&g_seng, 0, sizeof(g_seng));
    g_seng.as_vtbl = g_mse_as_vtbl;
    g_seng.asp_vtbl = g_mse_asp_vtbl;
    g_seng.refs = 1;
    g_seng.disp.dex.lpVtbl = &g_msd_vtbl;
    g_seng.disp.refs = 1;

    /* Register custom ProgID under HKCU\Software\Classes so CLSIDFromProgID resolves it */
    HKEY hk = NULL;
    const WCHAR *prog_sub = L"Software\\Classes\\TitaniaH13V9Script\\CLSID";
    const WCHAR *clsid_w = L"{A13011B3-1440-4E8A-9215-3C6F4A81D29B}";
    if (RegCreateKeyExW(HKEY_CURRENT_USER, prog_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_w, (DWORD)((wcslen(clsid_w) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    ScrCF cf = { { &g_scrcf_vtbl } };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H13V9_Script, (IUnknown *)&cf.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(hr), "H13V-9b CoRegisterClassObject script hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IHTMLDocument2 *doc = NULL;
        hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
        if (SUCCEEDED(hr) && doc) {
            IHTMLWindow2 *win = NULL;
            hr = IHTMLDocument2_get_parentWindow(doc, &win);
            CHECK(SUCCEEDED(hr) && win != NULL, "H13V-9b get_parentWindow hr=%#lx", (unsigned long)hr);
            if (win) {
                BSTR code = SysAllocString(L"x");
                BSTR lang = SysAllocString(L"TitaniaH13V9Script");
                VARIANT ret; VariantInit(&ret);
                hr = IHTMLWindow2_execScript(win, code, lang, &ret);
                VariantClear(&ret);
                SysFreeString(code);
                SysFreeString(lang);
                CHECK(SUCCEEDED(hr), "H13V-9b execScript custom engine hr=%#lx", (unsigned long)hr);

                IDispatchEx *wdex = NULL;
                hr = IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&wdex);
                CHECK(SUCCEEDED(hr) && wdex != NULL, "H13V-9b win QI IDispatchEx hr=%#lx", (unsigned long)hr);
                if (wdex) {
                    /* Mode 0: guest GetDispID protects out_id PAGE_READONLY -> must NOT trigger tt_host_fault_fatal
                     * (either returns E_POINTER off-lock or raises clean guest AV off-lock, never wedging mu_) */
                    DISPID *out_page = (DISPID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    CHECK(out_page != NULL, "H13V-9b alloc out_page");
                    if (out_page) {
                        LONG refs_ro = g_seng.disp.refs;
                        g_seng.disp.mode = 0;
                        g_seng.disp.page_to_ro = out_page;
                        BSTR p1 = SysAllocString(L"scrPropRO");
                        struct ax9_seh_ctx rctx = { wdex, p1, out_page };
                        struct seh_node sn_ro = { 0, 0 };
                        int caught_ro = seh_run(ax9_seh_tramp, &rctx, &sn_ro);
                        CHECK(caught_ro == 0 || sn_ro.code == EXCEPTION_ACCESS_VIOLATION,
                              "H13V-9b RO out_id after script GetDispID caught=%d code=%#lx", caught_ro, (unsigned long)sn_ro.code);
                        CHECK(g_seng.disp.refs == refs_ro, "H13V-9b script disp refs after RO %ld -> %ld",
                              (long)refs_ro, (long)g_seng.disp.refs);
                        SysFreeString(p1);
                        VirtualFree(out_page, 0, MEM_RELEASE);
                    }
                    /* Verify mu_ was NOT wedged: subsequent normal GetDispID succeeds */
                    g_seng.disp.mode = 0;
                    g_seng.disp.page_to_ro = NULL;
                    DISPID ok_sid = -1;
                    BSTR p_ok = SysAllocString(L"scrPropOK");
                    hr = IDispatchEx_GetDispID(wdex, p_ok, 0, &ok_sid);
                    CHECK(hr == S_OK && ok_sid != -1, "H13V-9b script GetDispID after RO hr=%#lx id=%ld",
                          (unsigned long)hr, (long)ok_sid);
                    SysFreeString(p_ok);

                    /* Mode 1: SEH in script GetDispID -> CallRefs releases sd & sdx with zero ref leak */
                    LONG refs_before = g_seng.disp.refs;
                    g_seng.disp.mode = 1;
                    g_seng.disp.page_to_ro = NULL;
                    DISPID tmp_id = -1;
                    BSTR p2 = SysAllocString(L"scrPropSEH");
                    struct ax9_seh_ctx sctx = { wdex, p2, &tmp_id };
                    struct seh_node sn = { 0, 0 };
                    int caught = seh_run(ax9_seh_tramp, &sctx, &sn);
                    CHECK(caught == 1 && sn.code == CUSTOM_SEH_EXC, "H13V-9b SEH in script GetDispID caught=%d", caught);
                    CHECK(g_seng.disp.refs == refs_before, "H13V-9b script disp refs %ld -> %ld (want equal)",
                          (long)refs_before, (long)g_seng.disp.refs);
                    SysFreeString(p2);
                    IDispatchEx_Release(wdex);
                }
                IHTMLWindow2_Release(win);
            }
            IHTMLDocument2_Release(doc);
        }
        CoRevokeClassObject(reg);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, prog_sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaH13V9Script");
}

/* ================================================================== H13V-14: oledlg.cpp */
typedef struct {
    void *lpVtbl;
    LONG refs;
    int throw_next;
} MockEnumVerb;

static HRESULT WINAPI mev_qi(void *p, REFIID r, void **v) { (void)p;(void)r; if (v) *v = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mev_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockEnumVerb *)p)->refs); }
static ULONG WINAPI mev_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockEnumVerb *)p)->refs); }
static HRESULT WINAPI mev_next(void *p, ULONG celt, void *rgelt, ULONG *fetched)
{
    MockEnumVerb *e = (MockEnumVerb *)p;
    (void)celt;(void)rgelt;(void)fetched;
    if (e->throw_next) RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    return S_FALSE;
}
static void *g_mev_vtbl[6] = { (void *)mev_qi, (void *)mev_ar, (void *)mev_rl, (void *)mev_next, NULL, NULL };

typedef struct {
    void *lpVtbl;
    MockEnumVerb *ev;
    int fail_enum_verbs;
} MockOleObj;

static HRESULT WINAPI moo_qi(void *p, REFIID r, void **v) { (void)p;(void)r; if (v) *v = NULL; return E_NOINTERFACE; }
static ULONG WINAPI moo_ar(void *p) { (void)p; return 2; }
static ULONG WINAPI moo_rl(void *p) { (void)p; return 1; }
static HRESULT WINAPI moo_enum_verbs(void *p, void **out)
{
    MockOleObj *o = (MockOleObj *)p;
    if (o->fail_enum_verbs) {
        *out = o->ev; /* non-owned pointer left in *out on error */
        return E_FAIL;
    }
    InterlockedIncrement(&o->ev->refs);
    *out = o->ev;
    return S_OK;
}
static HRESULT WINAPI moo_get_ut(void *p, DWORD form, WCHAR **out)
{
    (void)p;(void)form;
    WCHAR *s = (WCHAR *)CoTaskMemAlloc(12);
    if (s) wcscpy(s, L"Short");
    *out = s;
    return S_OK;
}
static void *g_moo_vtbl[20];

typedef BOOL (WINAPI *pfn_OleUIAddVerbMenuW)(void *, LPCWSTR, HMENU, UINT, UINT, UINT, BOOL, UINT, HMENU *);
struct oledlg_ctx { pfn_OleUIAddVerbMenuW fn; void *obj; HMENU hm; HMENU *out; };
static void oledlg_tramp(void *arg)
{
    struct oledlg_ctx *c = (struct oledlg_ctx *)arg;
    c->fn(c->obj, NULL, c->hm, 0, 100, 200, FALSE, 0, c->out);
}

static void test_h13v14_oledlg(void)
{
    HMODULE m = LoadLibraryA("oledlg.dll");
    CHECK(m != NULL, "H13V-14 LoadLibrary oledlg");
    if (!m) return;
    pfn_OleUIAddVerbMenuW pAdd = (pfn_OleUIAddVerbMenuW)GetProcAddress(m, "OleUIAddVerbMenuW");
    CHECK(pAdd != NULL, "H13V-14 OleUIAddVerbMenuW export");
    if (!pAdd) return;

    HMENU hm = CreatePopupMenu();
    HMENU vm = NULL;

    /* 1. Bogus vtable slot pointer (unmapped code ptr) must not crash */
    static void *bad_vtbl[20];
    memset(bad_vtbl, 0, sizeof(bad_vtbl));
    bad_vtbl[0] = (void *)moo_qi; bad_vtbl[1] = (void *)moo_ar; bad_vtbl[2] = (void *)moo_rl;
    bad_vtbl[12] = (void *)(uintptr_t)0x1234;
    bad_vtbl[16] = (void *)(uintptr_t)0x1234;
    struct { void *vtbl; } bad_obj = { bad_vtbl };
    BOOL ok = pAdd(&bad_obj, NULL, hm, 0, 100, 200, FALSE, 0, &vm);
    CHECK(ok == FALSE, "H13V-14 bad vtable slot returned %d", ok);

    /* 2. SEH in IEnumOLEVERB::Next must release enum_v via UnwindUndo/CallRefs */
    memset(g_moo_vtbl, 0, sizeof(g_moo_vtbl));
    g_moo_vtbl[0] = (void *)moo_qi;
    g_moo_vtbl[1] = (void *)moo_ar;
    g_moo_vtbl[2] = (void *)moo_rl;
    g_moo_vtbl[12] = (void *)moo_enum_verbs;
    g_moo_vtbl[16] = (void *)moo_get_ut;
    MockEnumVerb ev = { g_mev_vtbl, 1, 1 };
    MockOleObj obj = { g_moo_vtbl, &ev, 0 };
    struct oledlg_ctx ctx = { pAdd, &obj, hm, &vm };
    struct seh_node sn = { 0, 0 };
    int caught = seh_run(oledlg_tramp, &ctx, &sn);
    CHECK(caught == 1 && sn.code == CUSTOM_SEH_EXC, "H13V-14 SEH in Next caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(ev.refs == 1, "H13V-14 IEnumOLEVERB refs after SEH = %ld (want 1; >1 means leak)", (long)ev.refs);

    /* 3. EnumVerbs returns E_FAIL while leaving non-owned pointer in *out: must NOT call Release */
    ev.refs = 1;
    ev.throw_next = 0;
    obj.fail_enum_verbs = 1;
    ok = pAdd(&obj, NULL, hm, 0, 100, 200, FALSE, 0, &vm);
    CHECK(ok == FALSE && ev.refs == 1, "H13V-14 failed EnumVerbs must not Release *out (ok=%d refs=%ld)", ok, (long)ev.refs);

    DestroyMenu(hm);
}

/* ================================================================== H13V-16: pathcch.cpp */
static void test_h13v16_pathcch(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    typedef HRESULT (WINAPI *pfn_RFS)(WCHAR *, size_t);
    pfn_RFS pRFS = kb ? (pfn_RFS)GetProcAddress(kb, "PathCchRemoveFileSpec") : NULL;
    if (!pRFS) pRFS = (pfn_RFS)GetProcAddress(GetModuleHandleA("kernel32.dll"), "PathCchRemoveFileSpec");
    CHECK(pRFS != NULL, "H13V-16 PathCchRemoveFileSpec export");
    if (!pRFS) return;

    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "H13V-16 alloc 2 pages");
    if (mem) {
        DWORD old = 0;
        VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &old);

        /* Non-NUL-terminated L"\\\\" flush against PAGE_NOACCESS guard page */
        WCHAR *p = (WCHAR *)(mem + 4096 - 2 * sizeof(WCHAR));
        p[0] = L'\\'; p[1] = L'\\';
        HRESULT hr = pRFS(p, 2);
        CHECK(hr == E_INVALIDARG, "H13V-16 tight \"\\\\\\\\\" cch=2 got %#lx", (unsigned long)hr);

        /* Non-NUL-terminated L"ab" flush against guard page */
        p[0] = L'a'; p[1] = L'b';
        hr = pRFS(p, 2);
        CHECK(hr == E_INVALIDARG, "H13V-16 tight \"ab\" cch=2 got %#lx", (unsigned long)hr);

        /* NUL-terminated L"a\\\\\0" (4 WCHARs) flush against guard page with cch=3 (tests both cch-NUL & i+1==n) */
        WCHAR *p4 = (WCHAR *)(mem + 4096 - 4 * sizeof(WCHAR));
        p4[0] = L'a'; p4[1] = L'\\'; p4[2] = L'\\'; p4[3] = 0;
        hr = pRFS(p4, 3);
        CHECK(hr == S_OK && wcscmp(p4, L"a") == 0, "H13V-16 exact-cch NUL \"a\\\\\\\\\" hr=%#lx p4[0]=%u p4[1]=%u",
              (unsigned long)hr, (unsigned)p4[0], (unsigned)p4[1]);

        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* Preserve Win11 wave_1027 contract */
    WCHAR b[8];
    wcscpy(b, L"ab");
    CHECK(SUCCEEDED(pRFS(b, 2)) && b[0] == 0, "H13V-16 preserve \"ab\" cch=2");
    wcscpy(b, L"abc");
    CHECK(pRFS(b, 2) == E_INVALIDARG, "H13V-16 preserve \"abc\" cch=2");
}

/* ================================================================== H13V-18: oledrag.cpp */
static const GUID kCLSID_DragDropHelper = { 0x4657278A, 0x411B, 0x11D2, { 0x83,0x9A,0x00,0xC0,0x4F,0xD9,0x18,0xD0 } };
static const GUID kIID_IDragSourceHelper = { 0xDE5BF786, 0x477A, 0x11D2, { 0x83,0x9D,0x00,0xC0,0x4F,0xD9,0x18,0xD0 } };

typedef struct {
    IDataObject dobj;
    LONG refs;
    void *page_to_unmap;
} MockDragData;

static HRESULT WINAPI mdd_qi(IDataObject *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((MockDragData *)p)->refs);
        *v = p;
        return S_OK;
    }
    *v = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdd_ar(IDataObject *p)
{
    MockDragData *d = (MockDragData *)p;
    if (d->page_to_unmap) {
        DWORD old = 0;
        VirtualProtect(d->page_to_unmap, 4096, PAGE_NOACCESS, &old);
    }
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI mdd_rl(IDataObject *p) { return (ULONG)InterlockedDecrement(&((MockDragData *)p)->refs); }
static HRESULT WINAPI mdd_gd(IDataObject *p, FORMATETC *f, STGMEDIUM *m) { (void)p;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdd_gdh(IDataObject *p, FORMATETC *f, STGMEDIUM *m) { (void)p;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdd_qgd(IDataObject *p, FORMATETC *f) { (void)p;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mdd_gcf(IDataObject *p, FORMATETC *i, FORMATETC *o) { (void)p;(void)i;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdd_sd(IDataObject *p, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)p;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI mdd_ef(IDataObject *p, DWORD d, IEnumFORMATETC **e) { (void)p;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mdd_da(IDataObject *p, FORMATETC *f, DWORD fl, IAdviseSink *a, DWORD *c) { (void)p;(void)f;(void)fl;(void)a;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdd_du(IDataObject *p, DWORD c) { (void)p;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mdd_eda(IDataObject *p, IEnumSTATDATA **e) { (void)p;(void)e; return E_NOTIMPL; }
static IDataObjectVtbl g_mdd_vtbl = { mdd_qi, mdd_ar, mdd_rl, mdd_gd, mdd_gdh, mdd_qgd, mdd_gcf, mdd_sd, mdd_ef, mdd_da, mdd_du, mdd_eda };

static void test_h13v18_oledrag(void)
{
    IDragSourceHelper *dsh = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DragDropHelper, NULL, CLSCTX_INPROC_SERVER, &kIID_IDragSourceHelper, (void **)&dsh);
    CHECK(SUCCEEDED(hr) && dsh != NULL, "H13V-18 CoCreateInstance DragDropHelper hr=%#lx", (unsigned long)hr);
    if (!dsh) return;

    /* 1. QueryInterface with read-only out & unreadable riid */
    hr = IDragSourceHelper_QueryInterface(dsh, &IID_IUnknown, (void **)g_readonly);
    CHECK(hr == E_POINTER, "H13V-18 QI ro out got %#lx", (unsigned long)hr);
    void *outp = NULL;
    hr = IDragSourceHelper_QueryInterface(dsh, (const GUID *)g_noaccess, &outp);
    CHECK(hr == E_POINTER && outp == NULL, "H13V-18 QI noaccess riid got %#lx", (unsigned long)hr);

    /* 2. InitializeFromBitmap img->bmp TOCTOU across data->AddRef() */
    SHDRAGIMAGE *img = (SHDRAGIMAGE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HBITMAP hbm = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(img != NULL && hbm != NULL, "H13V-18 alloc img & bitmap");
    if (img && hbm) {
        memset(img, 0, sizeof(*img));
        img->sizeDragImage.cx = 4;
        img->sizeDragImage.cy = 4;
        img->hbmpDragImage = hbm;
        MockDragData dobj;
        memset(&dobj, 0, sizeof(dobj));
        dobj.dobj.lpVtbl = &g_mdd_vtbl;
        dobj.refs = 1;
        dobj.page_to_unmap = img;
        hr = IDragSourceHelper_InitializeFromBitmap(dsh, img, &dobj.dobj);
        CHECK(hr == S_OK, "H13V-18 InitializeFromBitmap TOCTOU hr=%#lx", (unsigned long)hr);
        VirtualFree(img, 0, MEM_RELEASE);
    } else {
        if (hbm) DeleteObject(hbm);
        if (img) VirtualFree(img, 0, MEM_RELEASE);
    }
    IDragSourceHelper_Release(dsh);
}

/* ================================================================== H13V-19: cfb.cpp */
typedef struct {
    ILockBytes lb;
    LONG refs;
    BYTE *data;
    size_t size;
    size_t cap;
    int throw_next_write;
    int throw_next_read;
    int write_calls;
} MockLockBytes;

static HRESULT WINAPI mlb_qi(ILockBytes *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ILockBytes)) {
        InterlockedIncrement(&((MockLockBytes *)p)->refs);
        *v = p;
        return S_OK;
    }
    *v = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mlb_ar(ILockBytes *p) { return (ULONG)InterlockedIncrement(&((MockLockBytes *)p)->refs); }
static ULONG WINAPI mlb_rl(ILockBytes *p) { return (ULONG)InterlockedDecrement(&((MockLockBytes *)p)->refs); }
static HRESULT WINAPI mlb_read(ILockBytes *p, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *got)
{
    MockLockBytes *m = (MockLockBytes *)p;
    if (m->throw_next_read) {
        m->throw_next_read = 0;
        RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    }
    ULONG n = 0;
    if (off.QuadPart < m->size) {
        size_t avail = m->size - (size_t)off.QuadPart;
        n = cb < avail ? cb : (ULONG)avail;
        memcpy(pv, m->data + off.QuadPart, n);
    }
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI mlb_write(ILockBytes *p, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *put)
{
    MockLockBytes *m = (MockLockBytes *)p;
    m->write_calls++;
    if (m->throw_next_write) {
        m->throw_next_write = 0;
        RaiseException(CUSTOM_SEH_EXC, 0, 0, NULL);
    }
    size_t end = (size_t)off.QuadPart + cb;
    if (end > m->cap) {
        size_t ncap = end + 4096;
        BYTE *nd = (BYTE *)realloc(m->data, ncap);
        if (!nd) return STG_E_MEDIUMFULL;
        memset(nd + m->cap, 0, ncap - m->cap);
        m->data = nd; m->cap = ncap;
    }
    memcpy(m->data + off.QuadPart, pv, cb);
    if (end > m->size) m->size = end;
    if (put) *put = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(ILockBytes *p) { (void)p; return S_OK; }
static HRESULT WINAPI mlb_setsize(ILockBytes *p, ULARGE_INTEGER sz)
{
    MockLockBytes *m = (MockLockBytes *)p;
    if (sz.QuadPart > m->cap) {
        size_t ncap = (size_t)sz.QuadPart + 4096;
        BYTE *nd = (BYTE *)realloc(m->data, ncap);
        if (!nd) return STG_E_MEDIUMFULL;
        memset(nd + m->cap, 0, ncap - m->cap);
        m->data = nd; m->cap = ncap;
    }
    m->size = (size_t)sz.QuadPart;
    return S_OK;
}
static HRESULT WINAPI mlb_lock(ILockBytes *p, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)p;(void)a;(void)b;(void)t; return S_OK; }
static HRESULT WINAPI mlb_unlock(ILockBytes *p, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD t) { (void)p;(void)a;(void)b;(void)t; return S_OK; }
static HRESULT WINAPI mlb_stat(ILockBytes *p, STATSTG *st, DWORD f)
{
    MockLockBytes *m = (MockLockBytes *)p;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = m->size;
    return S_OK;
}
static ILockBytesVtbl g_mlb_vtbl = { mlb_qi, mlb_ar, mlb_rl, mlb_read, mlb_write, mlb_flush, mlb_setsize, mlb_lock, mlb_unlock, mlb_stat };

static void cfb_commit_tramp(void *arg) { IStorage_Commit((IStorage *)arg, STGC_DEFAULT); }
static void cfb_read_tramp(void *arg)
{
    BYTE tmp[64];
    ULONG got = 0;
    LARGE_INTEGER z; z.QuadPart = 0;
    IStream_Seek((IStream *)arg, z, STREAM_SEEK_SET, NULL);
    IStream_Read((IStream *)arg, tmp, sizeof(tmp), &got);
}

static void test_h13v19_cfb(void)
{
    MockLockBytes mlb;
    memset(&mlb, 0, sizeof(mlb));
    mlb.lb.lpVtbl = &g_mlb_vtbl;
    mlb.refs = 1;

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(&mlb.lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "H13V-19 StgCreateDocfileOnILockBytes hr=%#lx", (unsigned long)hr);
    if (stg) {
        IStream *stm = NULL;
        hr = IStorage_CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        if (SUCCEEDED(hr) && stm) {
            BYTE big[5120];
            memset(big, 0x5A, sizeof(big));
            ULONG w = 0;
            IStream_Write(stm, big, sizeof(big), &w);
            hr = IStorage_Commit(stg, STGC_DEFAULT);
            CHECK(hr == S_OK, "H13V-19 initial Commit hr=%#lx", (unsigned long)hr);
            /* Second write dirties metadata with shadow==false */
            IStream_Write(stm, big, 512, &w);
        }
        /* Arm SEH on next WriteAt, trigger Commit -> unwinds File::flush() */
        mlb.throw_next_write = 1;
        struct seh_node sn = { 0, 0 };
        int caught = seh_run(cfb_commit_tramp, stg, &sn);
        CHECK(caught == 1 && sn.code == CUSTOM_SEH_EXC, "H13V-19 SEH in WriteAt caught=%d code=%#lx", caught, (unsigned long)sn.code);

        /* Retry Commit MUST actually invoke WriteAt again */
        int before = mlb.write_calls;
        hr = IStorage_Commit(stg, STGC_DEFAULT);
        CHECK(hr == S_OK && mlb.write_calls > before, "H13V-19 retry Commit hr=%#lx writes %d->%d",
              (unsigned long)hr, before, mlb.write_calls);

        /* Now storage is clean; a ReadAt SEH must NOT trigger mark_all_dirty via wedged in_flush */
        if (stm) {
            mlb.throw_next_read = 1;
            struct seh_node sn2 = { 0, 0 };
            int c2 = seh_run(cfb_read_tramp, stm, &sn2);
            CHECK(c2 == 1 && sn2.code == CUSTOM_SEH_EXC, "H13V-19 SEH in ReadAt caught=%d", c2);
            int before_clean = mlb.write_calls;
            hr = IStorage_Commit(stg, STGC_DEFAULT);
            CHECK(hr == S_OK && mlb.write_calls == before_clean,
                  "H13V-19 clean Commit after ReadAt SEH must not rewrite (in_flush wedged? writes %d->%d)",
                  before_clean, mlb.write_calls);
            IStream_Release(stm);
        }
        IStorage_Release(stg);
    }
    free(mlb.data);
}

/* ================================================================== H13V-20: mfav.cpp */
static const GUID kMF_MT_MAJOR_TYPE       = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID kMF_MT_SUBTYPE          = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID kMF_MT_FRAME_SIZE       = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d } };
static const GUID kMFMediaType_Video      = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFVideoFormat_RGB32    = { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kMFVideoFormat_NV12     = { 0x3231564e, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

/* Minimal custom IMFMediaType with bogus slot 32 (CopyAllItems) to hit tt_av_output_type via mfwriter */
typedef struct { void *lpVtbl; LONG refs; GUID sub; } FakeMT;
static HRESULT WINAPI fmt_qi(void *p, REFIID r, void **v) { (void)r; InterlockedIncrement(&((FakeMT *)p)->refs); *v = p; return S_OK; }
static ULONG   WINAPI fmt_ar(void *p) { return (ULONG)InterlockedIncrement(&((FakeMT *)p)->refs); }
static ULONG   WINAPI fmt_rl(void *p) { return (ULONG)InterlockedDecrement(&((FakeMT *)p)->refs); }
static HRESULT WINAPI fmt_notimpl(void *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fmt_getu32(void *p, REFGUID k, UINT32 *v) { (void)p;(void)k;(void)v; return (HRESULT)0xC00D36E6u; }
static HRESULT WINAPI fmt_getu64(void *p, REFGUID k, UINT64 *v)
{
    (void)p;
    if (IsEqualGUID(k, &kMF_MT_FRAME_SIZE)) { *v = ((UINT64)64 << 32) | 64; return S_OK; }
    return (HRESULT)0xC00D36E6u;
}
static HRESULT WINAPI fmt_getguid(void *p, REFGUID k, GUID *v)
{
    FakeMT *m = (FakeMT *)p;
    if (IsEqualGUID(k, &kMF_MT_MAJOR_TYPE)) { *v = kMFMediaType_Video; return S_OK; }
    if (IsEqualGUID(k, &kMF_MT_SUBTYPE)) { *v = m->sub; return S_OK; }
    return (HRESULT)0xC00D36E6u;
}
static void *g_fmt_bad_vtbl[38];

/* Minimal custom IMFMediaSink + IMFStreamSink + IMFMediaTypeHandler for MFCreateSinkWriterFromMediaSink */
typedef struct { void *lpVtbl; LONG refs; } FakeMTH;
static HRESULT WINAPI fmth_qi(void *p, REFIID r, void **v) { (void)r; InterlockedIncrement(&((FakeMTH *)p)->refs); *v = p; return S_OK; }
static ULONG   WINAPI fmth_ar(void *p) { return (ULONG)InterlockedIncrement(&((FakeMTH *)p)->refs); }
static ULONG   WINAPI fmth_rl(void *p) { return (ULONG)InterlockedDecrement(&((FakeMTH *)p)->refs); }
static HRESULT WINAPI fmth_ok(void *p, void *a, void *b) { (void)p;(void)a;(void)b; return S_OK; }
static FakeMT g_target_mt;
static HRESULT WINAPI fmth_getcur(void *p, void **out) { (void)p; fmt_ar(&g_target_mt); *out = &g_target_mt; return S_OK; }
static void *g_fmth_vtbl[10] = {
    (void *)fmth_qi, (void *)fmth_ar, (void *)fmth_rl,
    (void *)fmth_ok, (void *)fmth_ok, (void *)fmth_ok, (void *)fmth_ok,
    (void *)fmth_getcur, (void *)fmth_ok, (void *)fmth_ok
};

typedef struct { void *lpVtbl; LONG refs; FakeMTH mth; } FakeStreamSink;
static HRESULT WINAPI fss_qi(void *p, REFIID r, void **v) { (void)r; InterlockedIncrement(&((FakeStreamSink *)p)->refs); *v = p; return S_OK; }
static ULONG   WINAPI fss_ar(void *p) { return (ULONG)InterlockedIncrement(&((FakeStreamSink *)p)->refs); }
static ULONG   WINAPI fss_rl(void *p) { return (ULONG)InterlockedDecrement(&((FakeStreamSink *)p)->refs); }
static HRESULT WINAPI fss_stub(void *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fss_getmth(void *p, void **out) { FakeStreamSink *s = (FakeStreamSink *)p; fmth_ar(&s->mth); *out = &s->mth; return S_OK; }
static HRESULT WINAPI fss_getid(void *p, DWORD *id) { (void)p; *id = 0; return S_OK; }
static void *g_fss_vtbl[16];

typedef struct { void *lpVtbl; LONG refs; FakeStreamSink ss; } FakeMediaSink;
static HRESULT WINAPI fms_qi(void *p, REFIID r, void **v) { (void)r; InterlockedIncrement(&((FakeMediaSink *)p)->refs); *v = p; return S_OK; }
static ULONG   WINAPI fms_ar(void *p) { return (ULONG)InterlockedIncrement(&((FakeMediaSink *)p)->refs); }
static ULONG   WINAPI fms_rl(void *p) { return (ULONG)InterlockedDecrement(&((FakeMediaSink *)p)->refs); }
static HRESULT WINAPI fms_chars(void *p, DWORD *c) { (void)p; *c = 0; return S_OK; }
static HRESULT WINAPI fms_add(void *p, DWORD id, void *mt, void **out) { (void)p;(void)id;(void)mt;(void)out; return E_NOTIMPL; }
static HRESULT WINAPI fms_rem(void *p, DWORD id) { (void)p;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI fms_cnt(void *p, DWORD *c) { (void)p; *c = 1; return S_OK; }
static HRESULT WINAPI fms_byidx(void *p, DWORD i, void **out) { FakeMediaSink *m = (FakeMediaSink *)p; if (i) return E_INVALIDARG; fss_ar(&m->ss); *out = &m->ss; return S_OK; }
static HRESULT WINAPI fms_byid(void *p, DWORD id, void **out) { return fms_byidx(p, id, out); }
static HRESULT WINAPI fms_setclk(void *p, void *c) { (void)p;(void)c; return S_OK; }
static HRESULT WINAPI fms_getclk(void *p, void **c) { (void)p; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fms_shut(void *p) { (void)p; return S_OK; }
static void *g_fms_vtbl[12] = {
    (void *)fms_qi, (void *)fms_ar, (void *)fms_rl,
    (void *)fms_chars, (void *)fms_add, (void *)fms_rem, (void *)fms_cnt,
    (void *)fms_byidx, (void *)fms_byid, (void *)fms_setclk, (void *)fms_getclk, (void *)fms_shut
};

typedef struct IMFSinkWriter_t IMFSinkWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFSinkWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSinkWriter_t *);
    ULONG   (WINAPI *Release)(IMFSinkWriter_t *);
    HRESULT (WINAPI *AddStream)(IMFSinkWriter_t *, void *, DWORD *);
    HRESULT (WINAPI *SetInputMediaType)(IMFSinkWriter_t *, DWORD, void *, void *);
} IMFSinkWriterVtbl_t;
struct IMFSinkWriter_t { IMFSinkWriterVtbl_t *lpVtbl; };

static void test_h13v20_mfav(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    if (!mfp || !mfrw) { CHECK(0, "H13V-20 load mfplat/mfreadwrite"); return; }
    typedef HRESULT (WINAPI *pfn_Startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_Shutdown)(void);
    typedef HRESULT (WINAPI *pfn_CreateMT)(void **);
    typedef HRESULT (WINAPI *pfn_CreateSW)(void *, void *, IMFSinkWriter_t **);
    pfn_Startup pStart = (pfn_Startup)GetProcAddress(mfp, "MFStartup");
    pfn_Shutdown pShut = (pfn_Shutdown)GetProcAddress(mfp, "MFShutdown");
    pfn_CreateMT pCreateMT = (pfn_CreateMT)GetProcAddress(mfp, "MFCreateMediaType");
    pfn_CreateSW pCreateSW = (pfn_CreateSW)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    CHECK(pStart && pShut && pCreateMT && pCreateSW, "H13V-20 MF exports");
    if (!pStart || !pShut || !pCreateMT || !pCreateSW) return;

    pStart(0x20070, 0);

    for (int i = 0; i < 38; i++) g_fmt_bad_vtbl[i] = (void *)fmt_notimpl;
    g_fmt_bad_vtbl[0] = (void *)fmt_qi;
    g_fmt_bad_vtbl[1] = (void *)fmt_ar;
    g_fmt_bad_vtbl[2] = (void *)fmt_rl;
    g_fmt_bad_vtbl[7] = (void *)fmt_getu32;
    g_fmt_bad_vtbl[8] = (void *)fmt_getu64;
    g_fmt_bad_vtbl[10] = (void *)fmt_getguid;
    /* Slot 32 = CopyAllItems -> invalid non-readable function pointer! */
    g_fmt_bad_vtbl[32] = (void *)(uintptr_t)0x1234;

    g_target_mt.lpVtbl = g_fmt_bad_vtbl;
    g_target_mt.refs = 1;
    g_target_mt.sub = kMFVideoFormat_RGB32;

    for (int i = 0; i < 16; i++) g_fss_vtbl[i] = (void *)fss_stub;
    g_fss_vtbl[0] = (void *)fss_qi; g_fss_vtbl[1] = (void *)fss_ar; g_fss_vtbl[2] = (void *)fss_rl;
    g_fss_vtbl[8] = (void *)fss_getid;
    g_fss_vtbl[9] = (void *)fss_getmth;

    FakeMediaSink ms;
    memset(&ms, 0, sizeof(ms));
    ms.lpVtbl = g_fms_vtbl; ms.refs = 1;
    ms.ss.lpVtbl = g_fss_vtbl; ms.ss.refs = 1;
    ms.ss.mth.lpVtbl = g_fmth_vtbl; ms.ss.mth.refs = 1;

    IMFSinkWriter_t *sw = NULL;
    HRESULT hr = pCreateSW(&ms, NULL, &sw);
    CHECK(SUCCEEDED(hr) && sw != NULL, "H13V-20 CreateSinkWriterFromMediaSink hr=%#lx", (unsigned long)hr);
    if (sw) {
        /* Build a valid NV12 input type; SetInputMediaType converts NV12 -> g_target_mt(RGB32) via tt_av_output_type */
        FakeMT in_mt = { g_fmt_bad_vtbl, 1, kMFVideoFormat_NV12 };
        hr = sw->lpVtbl->SetInputMediaType(sw, 0, &in_mt, NULL);
        CHECK(FAILED(hr), "H13V-20 SetInputMediaType with bad CopyAllItems slot got %#lx", (unsigned long)hr);
        sw->lpVtbl->Release(sw);
    }
    pShut();
}

/* ================================================================== H13V-22: shfileinfo.cpp */
static void test_h13v22_shfileinfo(void)
{
    SHFILEINFOW sfi;
    memset(&sfi, 0, sizeof(sfi));
    DWORD_PTR r = SHGetFileInfoW((LPCWSTR)g_noaccess, 0, &sfi, sizeof(sfi), SHGFI_DISPLAYNAME);
    CHECK(r == 0, "H13V-22 SHGetFileInfoW noaccess got %#lx", (unsigned long)r);

    HICON hi = ExtractIconA(NULL, (LPCSTR)g_noaccess, 0);
    CHECK(hi == NULL, "H13V-22 ExtractIconA noaccess got %p", (void *)hi);

    UINT ex = ExtractIconExA((LPCSTR)g_noaccess, 0, NULL, NULL, 0);
    CHECK(ex == 0xFFFFFFFFu, "H13V-22 ExtractIconExA noaccess got %#x", ex);
}

/* ================================================================== H13V-27: shobj.cpp smoke */
static void test_h13v27_shobj(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\TitaniaH13V27SmokeEvent");
    CHECK(ev != NULL, "H13V-27 named shared event");
    if (ev) {
        SetEvent(ev);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "H13V-27 event signaled");
        CloseHandle(ev);
    }
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    init_guard_pages();

    if (!only || !strcmp(only, "h13v4"))  test_h13v4_shreg();
    if (!only || !strcmp(only, "h13v7"))  test_h13v7_msxml_http();
    if (!only || !strcmp(only, "h13v9"))  { test_h13v9_mshtml_activex(); test_h13v9_mshtml_script(); }
    if (!only || !strcmp(only, "h13v14")) test_h13v14_oledlg();
    if (!only || !strcmp(only, "h13v16")) test_h13v16_pathcch();
    if (!only || !strcmp(only, "h13v18")) test_h13v18_oledrag();
    if (!only || !strcmp(only, "h13v19")) test_h13v19_cfb();
    if (!only || !strcmp(only, "h13v20")) test_h13v20_mfav();
    if (!only || !strcmp(only, "h13v22")) test_h13v22_shfileinfo();
    if (!only || !strcmp(only, "h13v27")) test_h13v27_shobj();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H13_W11B3_SH_OLE_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H13_W11B3_SH_OLE_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
