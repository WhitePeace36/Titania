/*
 * Hunt-16 regression test for urlmon, msi_package, shdocvw, and d3dkmt:
 *   - H16I-5:      UriObj PersistStreamTearOff::{Load,Save} & MarshalTearOff::{MarshalInterface,UnmarshalInterface}
 *                  (+ sibling BindProtocolObj::SinkTearOff) pin owner across guest COM callbacks.
 *   - SIB-H16SP-1: Non-throwing COM/SpillBody boxes & SEH-unwind-safe stack pins across guest COM callbacks
 *                  (UriBuilderObj, SecMgrObj, InternetSession, BindStatusCallbackHolder, BindProtocolObj).
 *   - H16I-9 / SIB-H16F-46/76/83:
 *                  <4 KiB stack frames in urlmon (URLDownloadToFileW), shdocvw (canonicalize_shortcut_url,
 *                  ShellLinkWTearoff::Resolve), and msi_package (under_drive_c, env, act_ini, app_search_one)
 *                  verified right above TEB->StackLimit 4 KiB PAGE_GUARD.
 *   - SIB-H16SA-2: D3DKMTShareObjects single-read SECURITY_DESCRIPTOR snapshot (no TOCTOU nobody-DACL).
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0001440u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node { volatile DWORD code; };

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static const GUID kIID_IUnknown               = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory          = { 0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMarshal               = { 0x00000003, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream                = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStream         = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IServiceProvider       = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80,0x34,0x00,0xaa,0x00,0x60,0x09,0xfa } };
static const GUID kIID_IUri                   = { 0xa39ee748, 0x6a27, 0x4817, { 0xa6,0xf2,0x13,0x91,0x4b,0xef,0x58,0x90 } };
static const GUID kIID_IBindStatusCallback    = { 0x79eac9c1, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocolRoot  = { 0x79eac9e3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocol      = { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocolSink  = { 0x79eac9e5, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetBindInfo      = { 0x79eac9e1, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kCLSID_InternetShortcut     = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84,0x88,0x00,0xaa,0x00,0x3e,0x56,0xf8 } };
static const GUID kIID_IUniformResourceLocW   = { 0xcabb0da0, 0xda57, 0x11cf, { 0x99,0x74,0x00,0x20,0xaf,0xd7,0x97,0x62 } };
static const GUID kIID_IShellLinkW            = { 0x000214f9, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistFile           = { 0x0000010b, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_CustomTest             = { 0x14401440, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa } };

/* =========================================================================
 * Dynamic urlmon/ole32/oleaut32/msi/gdi32 loaders
 * ========================================================================= */
typedef HRESULT (WINAPI *pCreateUri_t)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
typedef HRESULT (WINAPI *pCreateIUriBuilder_t)(IUri *, DWORD, DWORD_PTR, IUriBuilder **);
typedef HRESULT (WINAPI *pCoInternetCreateSecurityManager_t)(IServiceProvider *, IInternetSecurityManager **, DWORD);
typedef HRESULT (WINAPI *pCoInternetGetSession_t)(DWORD, IInternetSession **, DWORD);
typedef HRESULT (WINAPI *pCreateAsyncBindCtx_t)(DWORD, IBindStatusCallback *, IEnumFORMATETC *, IBindCtx **);
typedef HRESULT (WINAPI *pURLDownloadToFileW_t)(LPUNKNOWN, LPCWSTR, LPCWSTR, DWORD, LPBINDSTATUSCALLBACK);
typedef HRESULT (WINAPI *pCoInitializeEx_t)(LPVOID, DWORD);
typedef void    (WINAPI *pCoUninitialize_t)(void);
typedef HRESULT (WINAPI *pCoCreateInstance_t)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
typedef void    (WINAPI *pSysFreeString_t)(BSTR);
typedef BSTR    (WINAPI *pSysAllocString_t)(const OLECHAR *);

static pCreateUri_t pCreateUri;
static pCreateIUriBuilder_t pCreateIUriBuilder;
static pCoInternetCreateSecurityManager_t pCoInternetCreateSecurityManager;
static pCoInternetGetSession_t pCoInternetGetSession;
static pCreateAsyncBindCtx_t pCreateAsyncBindCtx;
static pURLDownloadToFileW_t pURLDownloadToFileW;
static pCoInitializeEx_t pCoInitializeEx;
static pCoUninitialize_t pCoUninitialize;
static pCoCreateInstance_t pCoCreateInstance;
static pSysFreeString_t pSysFreeString;
static pSysAllocString_t pSysAllocString;

static int load_com_apis(void)
{
    HMODULE u = LoadLibraryA("urlmon.dll");
    HMODULE o = LoadLibraryA("ole32.dll");
    HMODULE a = LoadLibraryA("oleaut32.dll");
    if (!u || !o || !a) return 0;
    pCreateUri = (pCreateUri_t)(void *)GetProcAddress(u, "CreateUri");
    pCreateIUriBuilder = (pCreateIUriBuilder_t)(void *)GetProcAddress(u, "CreateIUriBuilder");
    pCoInternetCreateSecurityManager = (pCoInternetCreateSecurityManager_t)(void *)GetProcAddress(u, "CoInternetCreateSecurityManager");
    pCoInternetGetSession = (pCoInternetGetSession_t)(void *)GetProcAddress(u, "CoInternetGetSession");
    pCreateAsyncBindCtx = (pCreateAsyncBindCtx_t)(void *)GetProcAddress(u, "CreateAsyncBindCtx");
    pURLDownloadToFileW = (pURLDownloadToFileW_t)(void *)GetProcAddress(u, "URLDownloadToFileW");
    pCoInitializeEx = (pCoInitializeEx_t)(void *)GetProcAddress(o, "CoInitializeEx");
    pCoUninitialize = (pCoUninitialize_t)(void *)GetProcAddress(o, "CoUninitialize");
    pCoCreateInstance = (pCoCreateInstance_t)(void *)GetProcAddress(o, "CoCreateInstance");
    pSysFreeString = (pSysFreeString_t)(void *)GetProcAddress(a, "SysFreeString");
    pSysAllocString = (pSysAllocString_t)(void *)GetProcAddress(a, "SysAllocString");
    return pCreateUri && pCreateIUriBuilder && pCoInternetCreateSecurityManager &&
           pCoInternetGetSession && pCreateAsyncBindCtx && pURLDownloadToFileW &&
           pCoInitializeEx && pCoUninitialize && pCoCreateInstance && pSysFreeString && pSysAllocString;
}

/* =========================================================================
 * Part 1: H16I-5 — UriObj tear-off owner_ pinning across guest IStream AppCalls
 * ========================================================================= */
typedef struct PinStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    IUnknown *target;
    int release_on_read;
    int release_on_write;
    int did_release;
    ULONG rel_ret;
} PinStream;

static HRESULT WINAPI ps_QI(IStream *s, REFIID riid, void **out)
{
    PinStream *ps = (PinStream *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IStream)) {
        InterlockedIncrement(&ps->refs);
        *out = ps;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((PinStream *)s)->refs); }
static ULONG WINAPI ps_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((PinStream *)s)->refs); }
static HRESULT WINAPI ps_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    PinStream *ps = (PinStream *)s;
    if (ps->release_on_read && !ps->did_release && ps->target) {
        ps->did_release = 1;
        ps->rel_ret = ps->target->lpVtbl->Release(ps->target);
    }
    ULONG avail = (ps->pos < ps->len) ? (ps->len - ps->pos) : 0;
    ULONG take = (cb < avail) ? cb : avail;
    if (take) memcpy(pv, ps->buf + ps->pos, take);
    ps->pos += take;
    if (pcbRead) *pcbRead = take;
    return (take == cb) ? S_OK : S_FALSE;
}
static HRESULT WINAPI ps_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PinStream *ps = (PinStream *)s;
    if (ps->release_on_write && !ps->did_release && ps->target) {
        ps->did_release = 1;
        ps->rel_ret = ps->target->lpVtbl->Release(ps->target);
    }
    if (ps->pos + cb > sizeof(ps->buf)) return STG_E_MEDIUMFULL;
    memcpy(ps->buf + ps->pos, pv, cb);
    ps->pos += cb;
    if (ps->pos > ps->len) ps->len = ps->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ps_Seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)s;(void)d;(void)o;(void)np; return E_NOTIMPL; }
static HRESULT WINAPI ps_SetSize(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI ps_CopyTo(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)d;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ps_Commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI ps_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ps_Lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s;(void)o;(void)cb;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI ps_Unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s;(void)o;(void)cb;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI ps_Stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ps_Clone(IStream *s, IStream **pp) { (void)s;(void)pp; return E_NOTIMPL; }

static IStreamVtbl g_ps_vtbl = {
    ps_QI, ps_AddRef, ps_Release, ps_Read, ps_Write,
    ps_Seek, ps_SetSize, ps_CopyTo, ps_Commit, ps_Revert,
    ps_Lock, ps_Unlock, ps_Stat, ps_Clone
};

static void test_h16i5_uri_tearoffs(void)
{
    const WCHAR *kUrl = L"http://example.com/a/b?q=1#frag";

    /* 1. PersistStreamTearOff::Save releases last external ref on first Write() */
    PinStream saved = { &g_ps_vtbl, 1, {0}, 0, 0, NULL, 0, 1, 0, 999 };
    IUri *uri = NULL;
    CHECK(pCreateUri(kUrl, Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri, "H16I-5: CreateUri for Save");
    if (uri) {
        IPersistStream *pstm = NULL;
        CHECK(uri->lpVtbl->QueryInterface(uri, &kIID_IPersistStream, (void **)&pstm) == S_OK && pstm, "H16I-5: QI IPersistStream");
        uri->lpVtbl->Release(uri); /* refcount is now 1 (held only by pstm) */
        saved.target = (IUnknown *)pstm;
        HRESULT hr = pstm->lpVtbl->Save(pstm, (IStream *)&saved, FALSE);
        CHECK(hr == S_OK, "H16I-5: PersistStream::Save hr=0x%lx", (unsigned long)hr);
        CHECK(saved.did_release == 1 && saved.rel_ret >= 1,
              "H16I-5: PersistStream::Save must pin owner_ (rel_ret=%lu)", (unsigned long)saved.rel_ret);
        CHECK(saved.len > 32, "H16I-5: PersistStream::Save wrote %lu bytes", (unsigned long)saved.len);
        /* pstm was released inside Write; owner_ unpin destroyed it cleanly on return */
    }

    /* 2. PersistStreamTearOff::Load releases last external ref on first Read() */
    if (saved.len > 32) {
        PinStream load_stm = saved;
        load_stm.pos = 0;
        load_stm.release_on_write = 0;
        load_stm.release_on_read = 1;
        load_stm.did_release = 0;
        load_stm.rel_ret = 999;

        IUri *u2 = NULL;
        CHECK(pCreateUri(L"http://placeholder.test/", Uri_CREATE_CANONICALIZE, 0, &u2) == S_OK && u2, "H16I-5: CreateUri for Load");
        if (u2) {
            IPersistStream *pstm = NULL;
            u2->lpVtbl->QueryInterface(u2, &kIID_IPersistStream, (void **)&pstm);
            u2->lpVtbl->Release(u2); /* refcount == 1 */
            load_stm.target = (IUnknown *)pstm;
            HRESULT hr = pstm->lpVtbl->Load(pstm, (IStream *)&load_stm);
            CHECK(hr == S_OK, "H16I-5: PersistStream::Load hr=0x%lx", (unsigned long)hr);
            CHECK(load_stm.did_release == 1 && load_stm.rel_ret >= 1,
                  "H16I-5: PersistStream::Load must pin owner_ (rel_ret=%lu)", (unsigned long)load_stm.rel_ret);
        }
    }

    /* 3. MarshalTearOff::MarshalInterface releases last external ref on first Write() */
    PinStream mstm = { &g_ps_vtbl, 1, {0}, 0, 0, NULL, 0, 1, 0, 999 };
    IUri *u3 = NULL;
    CHECK(pCreateUri(kUrl, Uri_CREATE_CANONICALIZE, 0, &u3) == S_OK && u3, "H16I-5: CreateUri for Marshal");
    if (u3) {
        IMarshal *mr = NULL;
        CHECK(u3->lpVtbl->QueryInterface(u3, &kIID_IMarshal, (void **)&mr) == S_OK && mr, "H16I-5: QI IMarshal");
        u3->lpVtbl->Release(u3); /* refcount == 1 */
        mstm.target = (IUnknown *)mr;
        HRESULT hr = mr->lpVtbl->MarshalInterface(mr, (IStream *)&mstm, &kIID_IUri, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK, "H16I-5: MarshalInterface hr=0x%lx", (unsigned long)hr);
        CHECK(mstm.did_release == 1 && mstm.rel_ret >= 1,
              "H16I-5: MarshalInterface must pin owner_ (rel_ret=%lu)", (unsigned long)mstm.rel_ret);
        CHECK(mstm.len > 40, "H16I-5: MarshalInterface wrote %lu bytes", (unsigned long)mstm.len);
    }

    /* 4. MarshalTearOff::UnmarshalInterface releases last external ref on first Read() */
    if (mstm.len > 40) {
        PinStream ustm = mstm;
        ustm.pos = 0;
        ustm.release_on_write = 0;
        ustm.release_on_read = 1;
        ustm.did_release = 0;
        ustm.rel_ret = 999;

        IUri *u4 = NULL;
        CHECK(pCreateUri(L"http://placeholder2.test/", Uri_CREATE_CANONICALIZE, 0, &u4) == S_OK && u4, "H16I-5: CreateUri for Unmarshal");
        if (u4) {
            IMarshal *mr = NULL;
            u4->lpVtbl->QueryInterface(u4, &kIID_IMarshal, (void **)&mr);
            u4->lpVtbl->Release(u4); /* refcount == 1 */
            ustm.target = (IUnknown *)mr;
            IUri *out_u = NULL;
            HRESULT hr = mr->lpVtbl->UnmarshalInterface(mr, (IStream *)&ustm, &kIID_IUri, (void **)&out_u);
            CHECK(hr == S_OK && out_u != NULL, "H16I-5: UnmarshalInterface hr=0x%lx out=%p", (unsigned long)hr, (void *)out_u);
            CHECK(ustm.did_release == 1 && ustm.rel_ret >= 1,
                  "H16I-5: UnmarshalInterface must pin owner_ (rel_ret=%lu)", (unsigned long)ustm.rel_ret);
            if (out_u) {
                BSTR raw = NULL;
                CHECK(out_u->lpVtbl->GetRawUri(out_u, &raw) == S_OK && raw && wcscmp(raw, kUrl) == 0,
                      "H16I-5: UnmarshalInterface restored URI");
                if (raw) pSysFreeString(raw);
                out_u->lpVtbl->Release(out_u);
            }
        }
    }
}

/* =========================================================================
 * Part 2: SIB-H16SP-1 — SEH-unwind stack-pin leak checks across guest COM calls
 * ========================================================================= */
typedef struct FakeUri {
    void **vtbl;
    LONG refs;
    int throw_on_addref;
    int throw_on_getbstr;
} FakeUri;

static HRESULT WINAPI fu_QI(void *s, REFIID riid, void **out)
{
    FakeUri *f = (FakeUri *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IUri)) {
        InterlockedIncrement(&f->refs);
        *out = f;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fu_AddRef(void *s)
{
    FakeUri *f = (FakeUri *)s;
    if (f->throw_on_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI fu_Release(void *s) { return (ULONG)InterlockedDecrement(&((FakeUri *)s)->refs); }
static HRESULT WINAPI fu_GetPropertyBSTR(void *s, DWORD prop, BSTR *pb, DWORD flags)
{
    FakeUri *f = (FakeUri *)s;
    (void)flags;
    if (f->throw_on_getbstr) RaiseException(TEST_EXC, 0, 0, NULL);
    if (prop == Uri_PROPERTY_RAW_URI || prop == Uri_PROPERTY_ABSOLUTE_URI || prop == Uri_PROPERTY_DISPLAY_URI) {
        *pb = pSysAllocString(L"http://h16sp.test/x");
        return S_OK;
    }
    if (prop == Uri_PROPERTY_SCHEME_NAME) { *pb = pSysAllocString(L"http"); return S_OK; }
    if (prop == Uri_PROPERTY_HOST) { *pb = pSysAllocString(L"h16sp.test"); return S_OK; }
    if (prop == Uri_PROPERTY_PATH) { *pb = pSysAllocString(L"/x"); return S_OK; }
    *pb = NULL;
    return S_FALSE;
}
static HRESULT WINAPI fu_GetPropertyLength(void *s, DWORD p, DWORD *l, DWORD f) { (void)s;(void)p;(void)f; *l = 0; return S_FALSE; }
static HRESULT WINAPI fu_GetPropertyDWORD(void *s, DWORD p, DWORD *v, DWORD f)
{
    (void)s;(void)f;
    if (p == Uri_PROPERTY_SCHEME) { *v = URL_SCHEME_HTTP; return S_OK; }
    if (p == Uri_PROPERTY_PORT) { *v = 80; return S_OK; }
    *v = 0; return S_FALSE;
}
static HRESULT WINAPI fu_HasProperty(void *s, DWORD p, BOOL *pf)
{
    (void)s;
    *pf = (p == Uri_PROPERTY_RAW_URI || p == Uri_PROPERTY_SCHEME_NAME || p == Uri_PROPERTY_HOST || p == Uri_PROPERTY_PATH || p == Uri_PROPERTY_SCHEME || p == Uri_PROPERTY_PORT);
    return S_OK;
}
static HRESULT WINAPI fu_StubBstr(void *s, BSTR *b) { (void)s; *b = NULL; return S_FALSE; }
static HRESULT WINAPI fu_StubDword(void *s, DWORD *d) { (void)s; *d = 0; return S_FALSE; }
static HRESULT WINAPI fu_IsEqual(void *s, void *o, BOOL *pf) { (void)s;(void)o; *pf = FALSE; return S_OK; }

static void *g_fu_vtbl[28] = {
    (void *)fu_QI, (void *)fu_AddRef, (void *)fu_Release,
    (void *)fu_GetPropertyBSTR, (void *)fu_GetPropertyLength, (void *)fu_GetPropertyDWORD, (void *)fu_HasProperty,
    (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr,
    (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr,
    (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr,
    (void *)fu_StubBstr, (void *)fu_StubBstr, (void *)fu_StubBstr,
    (void *)fu_StubDword, (void *)fu_StubDword, (void *)fu_StubDword, (void *)fu_StubDword,
    (void *)fu_StubDword, (void *)fu_IsEqual
};

static void call_create_uri_builder(void *arg)
{
    IUriBuilder *b = NULL;
    pCreateIUriBuilder((IUri *)arg, 0, 0, &b);
}

static void call_builder_get_iuri(void *arg)
{
    IUriBuilder *b = (IUriBuilder *)arg;
    IUri *out = NULL;
    b->lpVtbl->GetIUri(b, &out);
}
static void call_builder_create_uri(void *arg)
{
    IUriBuilder *b = (IUriBuilder *)arg;
    IUri *out = NULL;
    b->lpVtbl->CreateUriWithFlags(b, Uri_CREATE_CANONICALIZE, UriBuilder_USE_ORIGINAL_FLAGS, 0, 0, &out);
}

typedef struct FakeUnk {
    void **vtbl;
    LONG refs;
    int throw_on_addref;
    int throw_on_qi;
    int throw_on_slot4;
    IUnknown *release_target;
    ULONG rel_ret;
    int did_rel;
} FakeUnk;

static HRESULT WINAPI fk_QI(void *s, REFIID riid, void **out)
{
    FakeUnk *f = (FakeUnk *)s;
    *out = NULL;
    if (f->throw_on_qi && IsEqualIID(riid, &kIID_CustomTest)) RaiseException(TEST_EXC, 0, 0, NULL);
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IClassFactory) ||
        IsEqualIID(riid, &kIID_IBindStatusCallback) || IsEqualIID(riid, &kIID_IInternetBindInfo) ||
        IsEqualIID(riid, &kIID_IInternetProtocolSink) || IsEqualIID(riid, &kIID_IInternetProtocol) ||
        IsEqualIID(riid, &kIID_IInternetProtocolRoot)) {
        InterlockedIncrement(&f->refs);
        *out = f;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fk_AddRef(void *s)
{
    FakeUnk *f = (FakeUnk *)s;
    if (f->throw_on_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI fk_Release(void *s) { return (ULONG)InterlockedDecrement(&((FakeUnk *)s)->refs); }
static HRESULT WINAPI fk_Slot3(void *s, void *a, void *b, void *c)
{
    (void)s; (void)a; (void)b; (void)c;
    return E_NOTIMPL;
}
static HRESULT WINAPI fk_Slot4(void *s, ULONG a, void *b, ULONG c, ULONG *d)
{
    FakeUnk *f = (FakeUnk *)s;
    (void)a; (void)b; (void)c; (void)d;
    if (f->throw_on_slot4) RaiseException(TEST_EXC, 0, 0, NULL);
    return E_NOTIMPL;
}
static HRESULT WINAPI fk_Stub5(void *s, void *a, void *b, void *c, void *d, void *e)
{
    (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;
    return S_OK;
}
static void *g_fk_vtbl[14] = {
    (void *)fk_QI, (void *)fk_AddRef, (void *)fk_Release,
    (void *)fk_Slot3, (void *)fk_Slot4, (void *)fk_Stub5, (void *)fk_Stub5,
    (void *)fk_Stub5, (void *)fk_Stub5, (void *)fk_Stub5, (void *)fk_Stub5,
    (void *)fk_Stub5, (void *)fk_Stub5, (void *)fk_Stub5
};

/* Fake protocol + sink for BindProtocolObj tests (H16I-5 sibling + SIB-H16SP-1) */
typedef struct FakeProto {
    void **vtbl;
    LONG refs;
    IInternetProtocolSink *saved_sink;
    IInternetBindInfo *saved_bi;
} FakeProto;

static HRESULT WINAPI fp_QI(void *s, REFIID riid, void **out)
{
    FakeProto *fp = (FakeProto *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IInternetProtocol) ||
        IsEqualIID(riid, &kIID_IInternetProtocolRoot)) {
        InterlockedIncrement(&fp->refs);
        *out = fp;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fp_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((FakeProto *)s)->refs); }
static ULONG WINAPI fp_Release(void *s) { return (ULONG)InterlockedDecrement(&((FakeProto *)s)->refs); }
static HRESULT WINAPI fp_Start(void *s, LPCWSTR url, IInternetProtocolSink *sink, IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    FakeProto *fp = (FakeProto *)s;
    (void)url; (void)grf; (void)res;
    fp->saved_sink = sink;
    fp->saved_bi = bi;
    return S_OK;
}
static HRESULT WINAPI fp_Ok1(void *s, void *a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI fp_Ok2(void *s, HRESULT a, DWORD b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fp_Ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_Read(void *s, void *pv, ULONG cb, ULONG *pcb) { (void)s;(void)pv;(void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI fp_Seek(void *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)s;(void)m;(void)o;(void)np; return E_NOTIMPL; }

static void *g_fp_vtbl[13] = {
    (void *)fp_QI, (void *)fp_AddRef, (void *)fp_Release,
    (void *)fp_Start, (void *)fp_Ok1, (void *)fp_Ok2, (void *)fp_Ok1,
    (void *)fp_Ok0, (void *)fp_Ok0, (void *)fp_Read, (void *)fp_Seek,
    (void *)fp_Ok1, (void *)fp_Ok0
};

typedef struct FakeCF {
    void **vtbl;
    LONG refs;
    int throw_on_addref;
    FakeProto *proto;
} FakeCF;

static HRESULT WINAPI fcf_QI(void *s, REFIID riid, void **out)
{
    FakeCF *c = (FakeCF *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IClassFactory)) {
        InterlockedIncrement(&c->refs);
        *out = c;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fcf_AddRef(void *s)
{
    FakeCF *c = (FakeCF *)s;
    if (c->throw_on_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI fcf_Release(void *s) { return (ULONG)InterlockedDecrement(&((FakeCF *)s)->refs); }
static HRESULT WINAPI fcf_CreateInstance(void *s, IUnknown *outer, REFIID riid, void **out)
{
    FakeCF *c = (FakeCF *)s;
    *out = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (c->proto && (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IInternetProtocol))) {
        InterlockedIncrement(&c->proto->refs);
        *out = c->proto;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI fcf_LockServer(void *s, BOOL l) { (void)s;(void)l; return S_OK; }
static void *g_fcf_vtbl[5] = {
    (void *)fcf_QI, (void *)fcf_AddRef, (void *)fcf_Release,
    (void *)fcf_CreateInstance, (void *)fcf_LockServer
};

typedef struct FakeOuterSink {
    void **vtbl;
    LONG refs;
    IUnknown *release_bp;
    ULONG rel_ret;
    int did_rel;
} FakeOuterSink;

static HRESULT WINAPI fos_QI(void *s, REFIID riid, void **out)
{
    FakeOuterSink *f = (FakeOuterSink *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IInternetProtocolSink)) {
        InterlockedIncrement(&f->refs);
        *out = f;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fos_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((FakeOuterSink *)s)->refs); }
static ULONG WINAPI fos_Release(void *s) { return (ULONG)InterlockedDecrement(&((FakeOuterSink *)s)->refs); }
static HRESULT WINAPI fos_Switch(void *s, PROTOCOLDATA *pd) { (void)s;(void)pd; return S_OK; }
static HRESULT WINAPI fos_ReportProgress(void *s, ULONG code, LPCWSTR txt)
{
    FakeOuterSink *f = (FakeOuterSink *)s;
    (void)txt;
    if (code == 13 /* BINDSTATUS_MIMETYPEAVAILABLE */ && f->release_bp && !f->did_rel) {
        f->did_rel = 1;
        f->rel_ret = f->release_bp->lpVtbl->Release(f->release_bp);
    }
    return S_OK;
}
static HRESULT WINAPI fos_ReportData(void *s, DWORD b, ULONG p, ULONG m) { (void)s;(void)b;(void)p;(void)m; return S_OK; }
static HRESULT WINAPI fos_ReportResult(void *s, HRESULT hr, DWORD e, LPCWSTR r) { (void)s;(void)hr;(void)e;(void)r; return S_OK; }
static void *g_fos_vtbl[7] = {
    (void *)fos_QI, (void *)fos_AddRef, (void *)fos_Release,
    (void *)fos_Switch, (void *)fos_ReportProgress, (void *)fos_ReportData, (void *)fos_ReportResult
};

struct secmgr_arg { IInternetSecurityManager *sm; };
static void call_secmgr_get_site(void *arg)
{
    struct secmgr_arg *a = (struct secmgr_arg *)arg;
    IInternetSecurityMgrSite *site = NULL;
    a->sm->lpVtbl->GetSecuritySite(a->sm, &site);
}

struct ns_arg { IInternetProtocol *bp; FakeOuterSink *os; FakeUnk *bi; };
static void call_bp_start(void *arg)
{
    struct ns_arg *a = (struct ns_arg *)arg;
    a->bp->lpVtbl->Start(a->bp, L"t1440ns://host/p", (IInternetProtocolSink *)a->os, (IInternetBindInfo *)a->bi, 0, 0);
}

struct bsc_arg { IServiceProvider *sp; };
static void call_bsc_qs(void *arg)
{
    struct bsc_arg *a = (struct bsc_arg *)arg;
    void *out = NULL;
    a->sp->lpVtbl->QueryService(a->sp, &kIID_CustomTest, &kIID_CustomTest, &out);
}

struct bi_arg { IInternetBindInfo *bi; };
static void call_bi_get_str(void *arg)
{
    struct bi_arg *a = (struct bi_arg *)arg;
    LPWSTR s = NULL;
    ULONG got = 0;
    a->bi->lpVtbl->GetBindString(a->bi, 1, &s, 1, &got);
}

/* MIME filter implementing both IInternetProtocol and IInternetProtocolSink for Review #1 regression test */
typedef struct FakeFilter {
    void **proto_vtbl;
    void **sink_vtbl;
    LONG refs;
    IUnknown *release_bp;
    ULONG rel_ret;
    int did_rel;
    int terminate_in_rr;
} FakeFilter;

static FakeFilter *ff_from_sink(void *s)
{
    return (FakeFilter *)((char *)s - offsetof(FakeFilter, sink_vtbl));
}
static HRESULT WINAPI ff_QI(void *s, REFIID riid, void **out)
{
    FakeFilter *f = (FakeFilter *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IInternetProtocol) ||
        IsEqualIID(riid, &kIID_IInternetProtocolRoot)) {
        InterlockedIncrement(&f->refs); *out = f; return S_OK;
    }
    if (IsEqualIID(riid, &kIID_IInternetProtocolSink)) {
        InterlockedIncrement(&f->refs); *out = &f->sink_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ff_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((FakeFilter *)s)->refs); }
static ULONG WINAPI ff_Release(void *s)
{
    FakeFilter *f = (FakeFilter *)s;
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 1 && f->release_bp && !f->did_rel) {
        f->did_rel = 1;
        f->rel_ret = f->release_bp->lpVtbl->Release(f->release_bp);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ffs_QI(void *s, REFIID riid, void **out) { return ff_QI(ff_from_sink(s), riid, out); }
static ULONG WINAPI ffs_AddRef(void *s) { return ff_AddRef(ff_from_sink(s)); }
static ULONG WINAPI ffs_Release(void *s) { return ff_Release(ff_from_sink(s)); }
static HRESULT WINAPI ffs_Switch(void *s, PROTOCOLDATA *pd) { (void)s;(void)pd; return S_OK; }
static HRESULT WINAPI ffs_ReportProgress(void *s, ULONG c, LPCWSTR t) { (void)s;(void)c;(void)t; return S_OK; }
static HRESULT WINAPI ffs_ReportData(void *s, DWORD b, ULONG p, ULONG m) { (void)s;(void)b;(void)p;(void)m; return S_OK; }
static HRESULT WINAPI ffs_ReportResult(void *s, HRESULT hr, DWORD e, LPCWSTR r)
{
    FakeFilter *f = ff_from_sink(s);
    (void)hr;(void)e;(void)r;
    if (f->terminate_in_rr && f->release_bp) {
        IInternetProtocol *bp = (IInternetProtocol *)f->release_bp;
        bp->lpVtbl->Abort(bp, E_ABORT, 0);
        bp->lpVtbl->Terminate(bp, 0);
        if (!f->did_rel) {
            f->did_rel = 1;
            f->rel_ret = bp->lpVtbl->Release(bp);
        }
    }
    return S_OK;
}
static void *g_ff_proto_vtbl[13] = {
    (void *)ff_QI, (void *)ff_AddRef, (void *)ff_Release,
    (void *)fp_Ok1, (void *)fp_Ok1, (void *)fp_Ok2, (void *)fp_Ok1,
    (void *)fp_Ok0, (void *)fp_Ok0, (void *)fp_Read, (void *)fp_Seek,
    (void *)fp_Ok1, (void *)fp_Ok0
};
static HRESULT WINAPI ff_Start(void *s, LPCWSTR u, IInternetProtocolSink *sk, IInternetBindInfo *bi, DWORD g, HANDLE_PTR r)
{ (void)s;(void)u;(void)sk;(void)bi;(void)g;(void)r; return S_OK; }
static void *g_ff_sink_vtbl[7] = {
    (void *)ffs_QI, (void *)ffs_AddRef, (void *)ffs_Release,
    (void *)ffs_Switch, (void *)ffs_ReportProgress, (void *)ffs_ReportData, (void *)ffs_ReportResult
};

typedef struct FakeFilterCF {
    void **vtbl;
    LONG refs;
    FakeFilter *flt;
} FakeFilterCF;
static HRESULT WINAPI ffcf_QI(void *s, REFIID riid, void **out)
{
    FakeFilterCF *c = (FakeFilterCF *)s;
    *out = NULL;
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IClassFactory)) {
        InterlockedIncrement(&c->refs); *out = c; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ffcf_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((FakeFilterCF *)s)->refs); }
static ULONG WINAPI ffcf_Release(void *s) { return (ULONG)InterlockedDecrement(&((FakeFilterCF *)s)->refs); }
static HRESULT WINAPI ffcf_CreateInstance(void *s, IUnknown *outer, REFIID riid, void **out)
{
    FakeFilterCF *c = (FakeFilterCF *)s;
    *out = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (c->flt) return ff_QI(c->flt, riid, out);
    return E_NOINTERFACE;
}
static HRESULT WINAPI ffcf_LockServer(void *s, BOOL l) { (void)s;(void)l; return S_OK; }
static void *g_ffcf_vtbl[5] = {
    (void *)ffcf_QI, (void *)ffcf_AddRef, (void *)ffcf_Release,
    (void *)ffcf_CreateInstance, (void *)ffcf_LockServer
};

static void test_sib_h16sp1_seh_leaks(void)
{
    struct seh_node sn = {0};

    /* 1a. Review #3: UriBuilderObj::create SEH unwind during extract_fields must not leak base IUri ref */
    FakeUri fu_ctor = { g_fu_vtbl, 1, 0, 1 };
    sn.code = 0;
    CHECK(seh_call(call_create_uri_builder, &fu_ctor, &sn) == 1 && sn.code == TEST_EXC,
          "SIB-H16SP-1 (rev3): CreateIUriBuilder extract_fields SEH caught");
    CHECK(fu_ctor.refs == 1,
          "SIB-H16SP-1 (rev3): CreateIUriBuilder did not leak base IUri on extract_fields SEH (refs=%ld)", fu_ctor.refs);

    /* 1b. UriBuilderObj::GetIUri & CreateUriWithFlags SEH unwind */
    FakeUri fu = { g_fu_vtbl, 1, 0, 0 };
    IUriBuilder *ub = NULL;
    CHECK(pCreateIUriBuilder((IUri *)&fu, 0, 0, &ub) == S_OK && ub, "SIB-H16SP-1: CreateIUriBuilder");
    if (ub) {
        CHECK(fu.refs == 2, "SIB-H16SP-1: builder retains base IUri (refs=%ld)", fu.refs);
        fu.throw_on_addref = 1;
        sn.code = 0;
        CHECK(seh_call(call_builder_get_iuri, ub, &sn) == 1 && sn.code == TEST_EXC,
              "SIB-H16SP-1: GetIUri SEH caught");
        sn.code = 0;
        CHECK(seh_call(call_builder_create_uri, ub, &sn) == 1 && sn.code == TEST_EXC,
              "SIB-H16SP-1: CreateUriWithFlags SEH caught");
        fu.throw_on_addref = 0;
        ub->lpVtbl->Release(ub);
        CHECK(fu.refs == 1, "SIB-H16SP-1: UriBuilderObj did not leak base IUri ref (refs=%ld)", fu.refs);
    }

    /* 2. SecMgrObj::GetSecuritySite SEH unwind */
    FakeUnk site = { g_fk_vtbl, 1, 0, 0, 0, NULL, 0, 0 };
    IInternetSecurityManager *sm = NULL;
    CHECK(pCoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK && sm, "SIB-H16SP-1: CreateSecurityManager");
    if (sm) {
        CHECK(sm->lpVtbl->SetSecuritySite(sm, (IInternetSecurityMgrSite *)&site) == S_OK, "SIB-H16SP-1: SetSecuritySite");
        CHECK(site.refs == 2, "SIB-H16SP-1: secmgr retains site (refs=%ld)", site.refs);
        site.throw_on_addref = 1;
        struct secmgr_arg sa = { sm };
        sn.code = 0;
        CHECK(seh_call(call_secmgr_get_site, &sa, &sn) == 1 && sn.code == TEST_EXC,
              "SIB-H16SP-1: GetSecuritySite SEH caught");
        site.throw_on_addref = 0;
        sm->lpVtbl->SetSecuritySite(sm, NULL);
        sm->lpVtbl->Release(sm);
        CHECK(site.refs == 1, "SIB-H16SP-1: SecMgrObj did not leak site ref (refs=%ld)", site.refs);
    }

    /* 3. InternetSession::find_namespace SEH unwind + BindProtocolObj GetBindString SEH + SinkTearOff pin */
    IInternetSession *sess = NULL;
    CHECK(pCoInternetGetSession(0, &sess, 0) == S_OK && sess, "SIB-H16SP-1: CoInternetGetSession");
    if (sess) {
        FakeProto proto = { g_fp_vtbl, 1, NULL, NULL };
        FakeCF cf = { g_fcf_vtbl, 1, 0, &proto };
        GUID clsid = { 0x1440abcd, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
        CHECK(sess->lpVtbl->RegisterNameSpace(sess, (IClassFactory *)&cf, &clsid, L"t1440ns", 0, NULL, 0) == S_OK,
              "SIB-H16SP-1: RegisterNameSpace");
        CHECK(cf.refs == 2, "SIB-H16SP-1: session retains CF (refs=%ld)", cf.refs);

        IInternetProtocol *bp = NULL;
        CHECK(sess->lpVtbl->CreateBinding(sess, NULL, L"t1440ns://host/p", NULL, NULL, &bp, 0) == S_OK && bp,
              "SIB-H16SP-1: CreateBinding");
        if (bp) {
            FakeOuterSink os = { g_fos_vtbl, 1, NULL, 999, 0 };
            FakeUnk bi = { g_fk_vtbl, 1, 0, 0, 0, NULL, 0, 0 };

            /* 3a: find_namespace SEH unwind */
            cf.throw_on_addref = 1;
            struct ns_arg na = { bp, &os, &bi };
            sn.code = 0;
            CHECK(seh_call(call_bp_start, &na, &sn) == 1 && sn.code == TEST_EXC,
                  "SIB-H16SP-1: find_namespace SEH caught");
            cf.throw_on_addref = 0;

            /* 3b: Start cleanly, then test BindInfoTearOff::GetBindString SEH unwind */
            CHECK(bp->lpVtbl->Start(bp, L"t1440ns://host/p", (IInternetProtocolSink *)&os, (IInternetBindInfo *)&bi, 0, 0) == S_OK,
                  "SIB-H16SP-1: BindProtocolObj::Start");
            CHECK(proto.saved_bi != NULL && proto.saved_sink != NULL, "SIB-H16SP-1: saved sink & bi");
            if (proto.saved_bi) {
                bi.throw_on_slot4 = 1;
                struct bi_arg ba = { proto.saved_bi };
                sn.code = 0;
                CHECK(seh_call(call_bi_get_str, &ba, &sn) == 1 && sn.code == TEST_EXC,
                      "SIB-H16SP-1: GetBindString SEH caught");
                bi.throw_on_slot4 = 0;
            }
            /* 3c: H16I-5 sibling — SinkTearOff::ReportProgress pins BindProtocolObj across guest callback */
            if (proto.saved_sink) {
                os.release_bp = (IUnknown *)bp;
                os.did_rel = 0;
                os.rel_ret = 999;
                /* AddRef so bp stays alive after ReportProgress returns if pinned */
                bp->lpVtbl->AddRef(bp);
                bp->lpVtbl->Release(bp); /* back to refcount 1 */
                proto.saved_sink->lpVtbl->ReportProgress(proto.saved_sink, 13 /* MIMETYPEAVAILABLE */, L"text/plain");
                CHECK(os.did_rel == 1 && os.rel_ret >= 1,
                      "H16I-5 sibling: SinkTearOff::ReportProgress pinned BindProtocolObj (rel_ret=%lu)",
                      (unsigned long)os.rel_ret);
                /* bp was released inside ReportProgress; unpin destroyed it cleanly */
                bp = NULL;
            }
            if (bp) {
                bp->lpVtbl->Abort(bp, E_ABORT, 0);
                bp->lpVtbl->Terminate(bp, 0);
                bp->lpVtbl->Release(bp);
            }
            CHECK(bi.refs == 1, "SIB-H16SP-1: BindProtocolObj did not leak outer_bi (refs=%ld)", bi.refs);
            CHECK(os.refs == 1, "SIB-H16SP-1: BindProtocolObj did not leak outer_sink (refs=%ld)", os.refs);
            CHECK(proto.refs == 1, "SIB-H16SP-1: BindProtocolObj did not leak inner proto (refs=%ld)", proto.refs);
        }
        /* 3d. Review #1: SinkTearOff::ReportResult(INET_E_REDIRECT_FAILED_) & ReportResult(S_OK)
         * with installed MIME filter whose Release/ReportResult drops last external ref to BindProtocolObj */
        g_ff_proto_vtbl[3] = (void *)ff_Start;
        FakeFilter flt = { g_ff_proto_vtbl, g_ff_sink_vtbl, 1, NULL, 999, 0, 0 };
        FakeFilterCF flt_cf = { g_ffcf_vtbl, 1, &flt };
        GUID flt_clsid = { 0x1440beef, 0x1234, 0x5678, { 9,8,7,6,5,4,3,2 } };
        CHECK(sess->lpVtbl->RegisterMimeFilter(sess, (IClassFactory *)&flt_cf, &flt_clsid, L"application/x-h16rev1") == S_OK,
              "H16I-5 (rev1): RegisterMimeFilter");
        IInternetProtocol *bp2 = NULL;
        CHECK(sess->lpVtbl->CreateBinding(sess, NULL, L"t1440ns://host/p2", NULL, NULL, &bp2, 0) == S_OK && bp2,
              "H16I-5 (rev1): CreateBinding for filter redirect");
        if (bp2) {
            FakeOuterSink os2 = { g_fos_vtbl, 1, NULL, 999, 0 };
            FakeUnk bi2 = { g_fk_vtbl, 1, 0, 0, 0, NULL, 0, 0 };
            proto.saved_sink = NULL;
            CHECK(bp2->lpVtbl->Start(bp2, L"t1440ns://host/p2", (IInternetProtocolSink *)&os2, (IInternetBindInfo *)&bi2, 0, 0) == S_OK,
                  "H16I-5 (rev1): Start bp2");
            if (proto.saved_sink) {
                /* Install MIME filter */
                proto.saved_sink->lpVtbl->ReportProgress(proto.saved_sink, 22 /* VERIFIEDMIMETYPEAVAILABLE */, L"application/x-h16rev1");
                CHECK(flt.refs >= 2, "H16I-5 (rev1): MIME filter installed (refs=%ld)", flt.refs);
                /* ReportResult(INET_E_REDIRECT_FAILED_) resets filter_sink_ & calls Filter::Release(), which drops last ref on bp2 */
                flt.release_bp = (IUnknown *)bp2;
                flt.did_rel = 0;
                flt.rel_ret = 999;
                flt.terminate_in_rr = 0;
                proto.saved_sink->lpVtbl->ReportResult(proto.saved_sink, (HRESULT)0x800C0014u /* INET_E_REDIRECT_FAILED */, 0, L"t1440ns://host/redir");
                CHECK(flt.did_rel == 1 && flt.rel_ret >= 1,
                      "H16I-5 (rev1): SinkTearOff::ReportResult(REDIRECT_FAILED) pinned BindProtocolObj across filter release (rel_ret=%lu)",
                      (unsigned long)flt.rel_ret);
                bp2 = NULL;
            }
            if (bp2) { bp2->lpVtbl->Abort(bp2, E_ABORT, 0); bp2->lpVtbl->Terminate(bp2, 0); bp2->lpVtbl->Release(bp2); }
            CHECK(flt.refs == 1, "H16I-5 (rev1): MIME filter released cleanly (refs=%ld)", flt.refs);
            CHECK(os2.refs == 1 && bi2.refs == 1, "H16I-5 (rev1): bp2 released outer_sink/outer_bi cleanly (%ld,%ld)", os2.refs, bi2.refs);
        }
        /* Also test normal ReportResult(S_OK) where filter ReportResult calls Terminate + Release */
        IInternetProtocol *bp3 = NULL;
        CHECK(sess->lpVtbl->CreateBinding(sess, NULL, L"t1440ns://host/p3", NULL, NULL, &bp3, 0) == S_OK && bp3,
              "H16I-5 (rev1): CreateBinding for filter ReportResult");
        if (bp3) {
            FakeOuterSink os3 = { g_fos_vtbl, 1, NULL, 999, 0 };
            FakeUnk bi3 = { g_fk_vtbl, 1, 0, 0, 0, NULL, 0, 0 };
            proto.saved_sink = NULL;
            CHECK(bp3->lpVtbl->Start(bp3, L"t1440ns://host/p3", (IInternetProtocolSink *)&os3, (IInternetBindInfo *)&bi3, 0, 0) == S_OK,
                  "H16I-5 (rev1): Start bp3");
            if (proto.saved_sink) {
                proto.saved_sink->lpVtbl->ReportProgress(proto.saved_sink, 22 /* VERIFIEDMIMETYPEAVAILABLE */, L"application/x-h16rev1");
                flt.release_bp = (IUnknown *)bp3;
                flt.did_rel = 0;
                flt.rel_ret = 999;
                flt.terminate_in_rr = 1;
                proto.saved_sink->lpVtbl->ReportResult(proto.saved_sink, S_OK, 0, NULL);
                CHECK(flt.did_rel == 1 && flt.rel_ret >= 1,
                      "H16I-5 (rev1): SinkTearOff::ReportResult(S_OK) pinned BindProtocolObj across filter Terminate+Release (rel_ret=%lu)",
                      (unsigned long)flt.rel_ret);
                bp3 = NULL;
            }
            if (bp3) { bp3->lpVtbl->Abort(bp3, E_ABORT, 0); bp3->lpVtbl->Terminate(bp3, 0); bp3->lpVtbl->Release(bp3); }
            CHECK(flt.refs == 1, "H16I-5 (rev1): MIME filter released cleanly after bp3 (refs=%ld)", flt.refs);
        }
        sess->lpVtbl->UnregisterMimeFilter(sess, (IClassFactory *)&flt_cf, L"application/x-h16rev1");
        CHECK(flt_cf.refs == 1, "H16I-5 (rev1): InternetSession released MIME filter CF (refs=%ld)", flt_cf.refs);

        sess->lpVtbl->UnregisterNameSpace(sess, (IClassFactory *)&cf, L"t1440ns");
        CHECK(cf.refs == 1, "SIB-H16SP-1: InternetSession did not leak CF ref (refs=%ld)", cf.refs);
        sess->lpVtbl->Release(sess);
    }

    /* 4. BindStatusCallbackHolder::query_target SEH unwind */
    FakeUnk bsc = { g_fk_vtbl, 1, 0, 0, 0, NULL, 0, 0 };
    IBindCtx *pbc = NULL;
    CHECK(pCreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc, NULL, &pbc) == S_OK && pbc, "SIB-H16SP-1: CreateAsyncBindCtx");
    if (pbc) {
        IUnknown *holder = NULL;
        WCHAR key[] = L"_BSCB_Holder_";
        CHECK(pbc->lpVtbl->GetObjectParam(pbc, key, &holder) == S_OK && holder, "SIB-H16SP-1: GetObjectParam _BSCB_Holder_");
        if (holder) {
            IServiceProvider *sp = NULL;
            CHECK(holder->lpVtbl->QueryInterface(holder, &kIID_IServiceProvider, (void **)&sp) == S_OK && sp,
                  "SIB-H16SP-1: QI IServiceProvider on holder");
            if (sp) {
                bsc.throw_on_qi = 1;
                struct bsc_arg ba = { sp };
                sn.code = 0;
                CHECK(seh_call(call_bsc_qs, &ba, &sn) == 1 && sn.code == TEST_EXC,
                      "SIB-H16SP-1: BindStatusCallbackHolder::query_target SEH caught");
                bsc.throw_on_qi = 0;
                sp->lpVtbl->Release(sp);
            }
            holder->lpVtbl->Release(holder);
        }
        pbc->lpVtbl->Release(pbc);
        CHECK(bsc.refs == 1, "SIB-H16SP-1: BindStatusCallbackHolder did not leak bsc ref (refs=%ld)", bsc.refs);
    }
}

/* =========================================================================
 * Part 3: H16I-9 / SIB-H16F-46/76/83 — <4 KiB frames right above 4 KiB PAGE_GUARD
 * ========================================================================= */
static __attribute__((noinline)) void run_near_guard(void (*fn)(void *), void *arg, int depth)
{
    volatile char pad[512];
    pad[0] = (char)depth;
    pad[sizeof(pad) - 1] = (char)depth;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t sp = (uintptr_t)&pad[0];
    uintptr_t lim = (uintptr_t)tib->StackLimit;
    if (sp > lim + 1500u && depth < 1024) {
        run_near_guard(fn, arg, depth + 1);
        return;
    }
    fn(arg);
}

struct guard_arg {
    int ok;
    WCHAR path1[MAX_PATH];
    WCHAR path2[MAX_PATH];
    WCHAR url[MAX_PATH + 32];
};

static void guard_urlmon_fn(void *arg)
{
    struct guard_arg *a = (struct guard_arg *)arg;
    HRESULT hr = pURLDownloadToFileW(NULL, a->url, a->path2, 0, NULL);
    a->ok = (hr == S_OK);
}

static void guard_shdocvw_fn(void *arg)
{
    struct guard_arg *a = (struct guard_arg *)arg;
    IUnknown *unk = NULL;
    if (pCoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown, (void **)&unk) != S_OK || !unk)
        return;
    void *urlw = NULL;
    IShellLinkW *slw = NULL;
    IPersistFile *pf = NULL;
    int ok = 1;
    if (unk->lpVtbl->QueryInterface(unk, &kIID_IUniformResourceLocW, &urlw) == S_OK && urlw) {
        typedef HRESULT (WINAPI *seturl_fn)(void *, LPCWSTR, DWORD);
        void **vt = *(void ***)urlw;
        HRESULT hr = ((seturl_fn)vt[3])(urlw, L"www.example.com", 1 /* IURL_SETURL_FL_GUESS_PROTOCOL */);
        if (hr != S_OK) ok = 0;
        /* Also test Resolve via IShellLinkW on a file URL pointing to missing target + relative fallback */
        hr = ((seturl_fn)vt[3])(urlw, a->url, 0);
        if (hr != S_OK) ok = 0;
        ((IUnknown *)urlw)->lpVtbl->Release((IUnknown *)urlw);
    } else ok = 0;
    if (unk->lpVtbl->QueryInterface(unk, &kIID_IPersistFile, (void **)&pf) == S_OK && pf) {
        pf->lpVtbl->Save(pf, a->path2, TRUE);
        pf->lpVtbl->Release(pf);
    }
    if (unk->lpVtbl->QueryInterface(unk, &kIID_IShellLinkW, (void **)&slw) == S_OK && slw) {
        /* Resolve with missing primary path triggers GetFullPathNameW path in Resolve() */
        slw->lpVtbl->Resolve(slw, NULL, 0);
        slw->lpVtbl->Release(slw);
    } else ok = 0;
    unk->lpVtbl->Release(unk);
    a->ok = ok;
}

typedef UINT (WINAPI *pMsiOpenDatabaseW_t)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW_t)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiViewExecute_t)(DWORD, DWORD);
typedef UINT (WINAPI *pMsiDatabaseCommit_t)(DWORD);
typedef UINT (WINAPI *pMsiCloseHandle_t)(DWORD);
typedef UINT (WINAPI *pMsiOpenPackageW_t)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDoActionW_t)(DWORD, LPCWSTR);
typedef UINT (WINAPI *pMsiGetPropertyW_t)(DWORD, LPCWSTR, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiSetPropertyW_t)(DWORD, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pMsiFormatRecordW_t)(DWORD, DWORD, LPWSTR, DWORD *);
typedef DWORD (WINAPI *pMsiCreateRecord_t)(UINT);
typedef UINT (WINAPI *pMsiRecordSetStringW_t)(DWORD, UINT, LPCWSTR);

static void guard_msi_fn(void *arg)
{
    struct guard_arg *a = (struct guard_arg *)arg;
    HMODULE msi = LoadLibraryA("msi.dll");
    if (!msi) return;
    pMsiOpenDatabaseW_t pOpenDb = (pMsiOpenDatabaseW_t)(void *)GetProcAddress(msi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW_t pOpenView = (pMsiDatabaseOpenViewW_t)(void *)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pMsiViewExecute_t pExec = (pMsiViewExecute_t)(void *)GetProcAddress(msi, "MsiViewExecute");
    pMsiDatabaseCommit_t pCommit = (pMsiDatabaseCommit_t)(void *)GetProcAddress(msi, "MsiDatabaseCommit");
    pMsiCloseHandle_t pClose = (pMsiCloseHandle_t)(void *)GetProcAddress(msi, "MsiCloseHandle");
    pMsiOpenPackageW_t pOpenPkg = (pMsiOpenPackageW_t)(void *)GetProcAddress(msi, "MsiOpenPackageW");
    pMsiDoActionW_t pDoAct = (pMsiDoActionW_t)(void *)GetProcAddress(msi, "MsiDoActionW");
    pMsiGetPropertyW_t pGetProp = (pMsiGetPropertyW_t)(void *)GetProcAddress(msi, "MsiGetPropertyW");
    pMsiSetPropertyW_t pSetProp = (pMsiSetPropertyW_t)(void *)GetProcAddress(msi, "MsiSetPropertyW");
    pMsiFormatRecordW_t pFmt = (pMsiFormatRecordW_t)(void *)GetProcAddress(msi, "MsiFormatRecordW");
    pMsiCreateRecord_t pCrRec = (pMsiCreateRecord_t)(void *)GetProcAddress(msi, "MsiCreateRecord");
    pMsiRecordSetStringW_t pSetStr = (pMsiRecordSetStringW_t)(void *)GetProcAddress(msi, "MsiRecordSetStringW");
    if (!pOpenDb || !pOpenView || !pExec || !pCommit || !pClose || !pOpenPkg || !pDoAct || !pGetProp || !pSetProp || !pFmt || !pCrRec || !pSetStr)
        return;

    DWORD pkg = 0;
    if (pOpenPkg(a->path1, &pkg) != ERROR_SUCCESS || !pkg) return;

    int ok = 1;
    /* Trigger msi::env() via [%H16_ENV_TEST] formatting */
    DWORD rec = pCrRec(1);
    if (rec) {
        pSetStr(rec, 0, L"[%H16_ENV_TEST]");
        WCHAR out[64] = {0};
        DWORD cch = 64;
        if (pFmt(pkg, rec, out, &cch) != ERROR_SUCCESS || wcscmp(out, L"env_ok_1440") != 0) ok = 0;
        pClose(rec);
    } else ok = 0;

    /* Trigger msi::app_search_one -> reg_raw_value (REG_EXPAND_SZ) */
    if (pDoAct(pkg, L"AppSearch") != ERROR_SUCCESS) ok = 0;
    WCHAR propv[128] = {0};
    DWORD pcch = 128;
    if (pGetProp(pkg, L"FOUND_VAL", propv, &pcch) != ERROR_SUCCESS || wcslen(propv) == 0) ok = 0;

    /* Trigger under_drive_c + act_ini lambda #2 (WriteIniValues, add tag) & lambda #1 (RemoveIniValues) */
    if (pDoAct(pkg, L"CostInitialize") != ERROR_SUCCESS) ok = 0;
    if (pDoAct(pkg, L"FileCost") != ERROR_SUCCESS) ok = 0;
    if (pDoAct(pkg, L"CostFinalize") != ERROR_SUCCESS) ok = 0;
    if (pDoAct(pkg, L"InstallInitialize") != ERROR_SUCCESS) ok = 0;
    if (pDoAct(pkg, L"WriteIniValues") != ERROR_SUCCESS) ok = 0;
    if (pDoAct(pkg, L"RemoveIniValues") != ERROR_SUCCESS) ok = 0;
    if (pDoAct(pkg, L"InstallFinalize") != ERROR_SUCCESS) ok = 0;

    pClose(pkg);
    a->ok = ok;
}

typedef struct { void (*fn)(void *); struct guard_arg *arg; } guard_thread_ctx;

static DWORD WINAPI guard_thread_proc(void *p)
{
    guard_thread_ctx *c = (guard_thread_ctx *)p;
    pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    run_near_guard(c->fn, c->arg, 0);
    pCoUninitialize();
    return c->arg->ok ? 0 : 1;
}

static int run_guard_child(const char *which)
{
    if (!load_com_apis()) return 2;
    struct guard_arg a;
    memset(&a, 0, sizeof a);
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();

    void (*fn)(void *) = NULL;
    if (strcmp(which, "urlmon") == 0) {
        swprintf(a.path1, MAX_PATH, L"%lsh16_dl_src_%lu.txt", tmp, (unsigned long)pid);
        swprintf(a.path2, MAX_PATH, L"%lsh16_dl_dst_%lu.txt", tmp, (unsigned long)pid);
        HANDLE hf = CreateFileW(a.path1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) return 3;
        DWORD wr = 0;
        const char msg[] = "h16-guard-urlmon-payload-1440";
        WriteFile(hf, msg, sizeof(msg) - 1, &wr, NULL);
        CloseHandle(hf);
        WCHAR norm[MAX_PATH];
        wcscpy(norm, a.path1);
        for (WCHAR *q = norm; *q; q++) if (*q == L'\\') *q = L'/';
        swprintf(a.url, MAX_PATH + 32, L"file:///%ls", norm);
        fn = guard_urlmon_fn;
    } else if (strcmp(which, "shdocvw") == 0) {
        swprintf(a.path2, MAX_PATH, L"%lsh16_sc_%lu.url", tmp, (unsigned long)pid);
        swprintf(a.url, MAX_PATH + 32, L"file:///C:/h16_nonexistent_%lu/target.txt", (unsigned long)pid);
        fn = guard_shdocvw_fn;
    } else if (strcmp(which, "msi") == 0) {
        HMODULE msi = LoadLibraryA("msi.dll");
        if (!msi) return 4;
        pMsiOpenDatabaseW_t pOpenDb = (pMsiOpenDatabaseW_t)(void *)GetProcAddress(msi, "MsiOpenDatabaseW");
        pMsiDatabaseOpenViewW_t pOpenView = (pMsiDatabaseOpenViewW_t)(void *)GetProcAddress(msi, "MsiDatabaseOpenViewW");
        pMsiViewExecute_t pExec = (pMsiViewExecute_t)(void *)GetProcAddress(msi, "MsiViewExecute");
        pMsiDatabaseCommit_t pCommit = (pMsiDatabaseCommit_t)(void *)GetProcAddress(msi, "MsiDatabaseCommit");
        pMsiCloseHandle_t pClose = (pMsiCloseHandle_t)(void *)GetProcAddress(msi, "MsiCloseHandle");
        if (!pOpenDb || !pOpenView || !pExec || !pCommit || !pClose) return 4;

        SetEnvironmentVariableW(L"H16_ENV_TEST", L"env_ok_1440");
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH16GuardTest", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            const WCHAR ev[] = L"%H16_ENV_TEST%\\sub";
            RegSetValueExW(hk, L"ExpVal", 0, REG_EXPAND_SZ, (const BYTE *)ev, sizeof(ev));
            RegCloseKey(hk);
        }

        swprintf(a.path1, MAX_PATH, L"%lsh16_pkg_%lu.msi", tmp, (unsigned long)pid);
        DeleteFileW(a.path1);
        DWORD db = 0, view = 0;
        if (pOpenDb(a.path1, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db) != ERROR_SUCCESS || !db) return 5;
        const WCHAR *sqls[] = {
            L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
            L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
            L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
            L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
            L"CREATE TABLE `AppSearch` (`Property` CHAR(72) NOT NULL, `Signature_` CHAR(72) NOT NULL PRIMARY KEY `Property`, `Signature_`)",
            L"CREATE TABLE `RegLocator` (`Signature_` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Type` SHORT PRIMARY KEY `Signature_`)",
            L"CREATE TABLE `IniFile` (`IniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255) NOT NULL, `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `IniFile`)",
            L"CREATE TABLE `RemoveIniFile` (`RemoveIniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255), `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveIniFile`)",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14401440-1111-2222-3333-444455556666}')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H16GuardMsi')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Test')",
            L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
            L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('AppDir', 'TARGETDIR', 'H16MsiIni')",
            L"INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
            L"INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'AppDir', 0)",
            L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
            L"INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('FOUND_VAL', 'SigReg1')",
            L"INSERT INTO `RegLocator` (`Signature_`, `Root`, `Key`, `Name`, `Type`) VALUES ('SigReg1', 1, 'Software\\TitaniaH16GuardTest', 'ExpVal', 2)",
            L"INSERT INTO `IniFile` (`IniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('I1', 'h16test.ini', 'AppDir', 'Sec', 'Tags', 'a', 0, 'C1')",
            L"INSERT INTO `IniFile` (`IniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('I2', 'h16test.ini', 'AppDir', 'Sec', 'Tags', 'b', 3, 'C1')",
            L"INSERT INTO `RemoveIniFile` (`RemoveIniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('R1', 'h16test.ini', 'AppDir', 'Sec', 'Tags', 'a', 4, 'C1')"
        };
        for (size_t i = 0; i < sizeof(sqls) / sizeof(sqls[0]); i++) {
            if (pOpenView(db, sqls[i], &view) == ERROR_SUCCESS) {
                pExec(view, 0);
                pClose(view);
            }
        }
        {
            typedef UINT (WINAPI *fnGetSiW)(DWORD, LPCWSTR, UINT, DWORD *);
            typedef UINT (WINAPI *fnSetSiW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
            typedef UINT (WINAPI *fnPersSi)(DWORD);
            fnGetSiW pGetSi = (fnGetSiW)(void *)GetProcAddress(msi, "MsiGetSummaryInformationW");
            fnSetSiW pSetSi = (fnSetSiW)(void *)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
            fnPersSi pPersSi = (fnPersSi)(void *)GetProcAddress(msi, "MsiSummaryInfoPersist");
            DWORD si = 0;
            if (pGetSi && pSetSi && pPersSi && pGetSi(db, NULL, 4, &si) == 0 && si) {
                pSetSi(si, 9, 30, 0, NULL, L"{14401440-1111-2222-3333-444455551609}");
                pSetSi(si, 14, 3, 200, NULL, NULL);
                pPersSi(si);
                pClose(si);
            }
        }
        pCommit(db);
        pClose(db);
        fn = guard_msi_fn;
    } else return 6;

    guard_thread_ctx ctx = { fn, &a };
    HANDLE th = CreateThread(NULL, 4096, guard_thread_proc, &ctx, 0, NULL);
    if (!th) return 7;
    DWORD w = WaitForSingleObject(th, 8000);
    DWORD ec = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CloseHandle(th);

    if (strcmp(which, "urlmon") == 0) {
        if (ec == 0) {
            HANDLE hf = CreateFileW(a.path2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hf == INVALID_HANDLE_VALUE) ec = 10;
            else {
                char buf[64] = {0};
                DWORD rd = 0;
                ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL);
                CloseHandle(hf);
                if (strcmp(buf, "h16-guard-urlmon-payload-1440") != 0) ec = 11;
            }
        }
        DeleteFileW(a.path1);
        DeleteFileW(a.path2);
    } else if (strcmp(which, "shdocvw") == 0) {
        DeleteFileW(a.path2);
    } else if (strcmp(which, "msi") == 0) {
        DeleteFileW(a.path1);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH16GuardTest");
    }
    return (w == WAIT_OBJECT_0 && ec == 0 && a.ok) ? 0 : (ec ? (int)ec : 8);
}

static int run_self_sub(const char *arg, DWORD timeout_ms)
{
    char self[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --guard %s", self, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD ec = 999;
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 2000);
        ec = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static void test_h16i9_stack_guards(void)
{
    int rc_url = run_self_sub("urlmon", 10000);
    CHECK(rc_url == 0, "H16I-9/SIB-H16F-83: urlmon URLDownloadToFileW near 4KiB guard (rc=%d)", rc_url);
    int rc_shd = run_self_sub("shdocvw", 10000);
    CHECK(rc_shd == 0, "H16I-9/SIB-H16F-76: shdocvw canonicalize/Resolve near 4KiB guard (rc=%d)", rc_shd);
    int rc_msi = run_self_sub("msi", 10000);
    CHECK(rc_msi == 0, "H16I-9/SIB-H16F-46: msi_package env/AppSearch/Ini near 4KiB guard (rc=%d)", rc_msi);
}

/* =========================================================================
 * Part 4: SIB-H16SA-2 — D3DKMTShareObjects SECURITY_DESCRIPTOR TOCTOU
 * ========================================================================= */
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPEN_GDI;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCmd; UINT CmdSz;
    void *pAlloc; UINT AllocSz;
    void *pPatch; UINT PatchSz;
} KMT_CREATE_DEV;
typedef struct {
    UINT hDevice;
    UINT pad0;
    UINT Type;
    UINT Flags; /* bit 0 = Shared, bit 5 = NtSecuritySharing */
    UINT64 Data[8];
    UINT SharedHandle;
    UINT pad1;
    UINT hSyncObject;
    UINT pad2;
} KMT_CREATE_SYNC2;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OA;

typedef LONG (WINAPI *pKmt1_t)(void *);
typedef LONG (WINAPI *pKmtShare_t)(UINT, const UINT *, void *, DWORD, HANDLE *);

struct sd_race_ctx {
    volatile BYTE *rev_byte;
    volatile LONG stop;
};

static DWORD WINAPI sd_flipper_thread(void *p)
{
    struct sd_race_ctx *c = (struct sd_race_ctx *)p;
    while (!c->stop) {
        *c->rev_byte = 99;
        *c->rev_byte = 1;
    }
    return 0;
}

static void test_sib_h16sa2_d3dkmt_sa_toctou(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) { CHECK(0, "SIB-H16SA-2: load gdi32"); return; }
    pKmt1_t pOpenAd = (pKmt1_t)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromGdiDisplayName");
    pKmt1_t pCreateDev = (pKmt1_t)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    pKmt1_t pCreateSync2 = (pKmt1_t)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    pKmt1_t pDestroySync = (pKmt1_t)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    pKmt1_t pDestroyDev = (pKmt1_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    pKmt1_t pCloseAd = (pKmt1_t)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pKmtShare_t pShare = (pKmtShare_t)(void *)GetProcAddress(gdi, "D3DKMTShareObjects");
    CHECK(pOpenAd && pCreateDev && pCreateSync2 && pDestroySync && pShare, "SIB-H16SA-2: resolve D3DKMT exports");
    if (!pOpenAd || !pCreateDev || !pCreateSync2 || !pDestroySync || !pShare) return;

    KMT_OPEN_GDI oa_ad;
    memset(&oa_ad, 0, sizeof oa_ad);
    wcscpy(oa_ad.DeviceName, L"\\\\.\\DISPLAY1");
    CHECK(pOpenAd(&oa_ad) == 0 && oa_ad.hAdapter != 0, "SIB-H16SA-2: D3DKMTOpenAdapterFromGdiDisplayName");
    if (!oa_ad.hAdapter) return;

    KMT_CREATE_DEV cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = oa_ad.hAdapter;
    CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "SIB-H16SA-2: D3DKMTCreateDevice");
    if (!cd.hDevice) { if (pCloseAd) pCloseAd(&oa_ad.hAdapter); return; }

    /* Build a valid self-relative SD with a 1-ACE DACL (Everyone -> GENERIC_ALL) */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &world_sid),
          "SIB-H16SA-2: AllocateAndInitializeSid");
    BYTE acl_buf[128];
    memset(acl_buf, 0, sizeof acl_buf);
    InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
    AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, GENERIC_ALL, world_sid);

    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)acl_buf, FALSE);

    BYTE sr_sd[256];
    DWORD sr_len = sizeof(sr_sd);
    CHECK(MakeSelfRelativeSD(&abs_sd, (PSECURITY_DESCRIPTOR)sr_sd, &sr_len), "SIB-H16SA-2: MakeSelfRelativeSD");

    /* Baseline single-threaded check */
    KMT_CREATE_SYNC2 cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = cd.hDevice;
    cs.Type = 1; /* D3DDDI_SYNCHRONIZATION_MUTEX */
    cs.Flags = (1u << 0) | (1u << 1); /* Shared | NtSecuritySharing */
    CHECK(pCreateSync2(&cs) == 0 && cs.hSyncObject != 0, "SIB-H16SA-2: baseline CreateSync2");
    if (cs.hSyncObject) {
        KMT_OA attr;
        memset(&attr, 0, sizeof attr);
        attr.Length = sizeof(attr);
        attr.SecurityDescriptor = sr_sd;
        HANDLE sh = NULL;
        LONG st = pShare(1, &cs.hSyncObject, &attr, GENERIC_ALL, &sh);
        CHECK(st == 0 && sh != NULL, "SIB-H16SA-2: baseline D3DKMTShareObjects st=0x%lx", (unsigned long)st);
        if (sh) {
            BYTE qbuf[512];
            DWORD need = 0;
            BOOL qok = GetKernelObjectSecurity(sh, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)qbuf, sizeof(qbuf), &need);
            BOOL present = FALSE, def = FALSE;
            PACL qdacl = NULL;
            CHECK(qok && GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)qbuf, &present, &qdacl, &def) &&
                  present && qdacl && qdacl->AceCount >= 1,
                  "SIB-H16SA-2: baseline DACL has >=1 ACE (qok=%d pres=%d aces=%u)",
                  (int)qok, (int)present, qdacl ? (unsigned)qdacl->AceCount : 0u);
            CloseHandle(sh);
        }
        pDestroySync(&cs.hSyncObject);
    }

    /* TOCTOU race: flip sr_sd[0] between valid (1) and invalid (99) while sharing objects.
     * With tt_sa_copy single-read snapshot, EVERY succeeded handle MUST retain AceCount >= 1 (never 0 nobody-DACL). */
    struct sd_race_ctx rc = { &sr_sd[0], 0 };
    HANDLE flipper = CreateThread(NULL, 0, sd_flipper_thread, &rc, 0, NULL);
    int succeeded = 0, failed = 0, nobody_dacl = 0;
    for (int i = 0; i < 600 && nobody_dacl == 0; i++) {
        KMT_CREATE_SYNC2 s2;
        memset(&s2, 0, sizeof s2);
        s2.hDevice = cd.hDevice;
        s2.Type = 1;
        s2.Flags = (1u << 0) | (1u << 1);
        if (pCreateSync2(&s2) != 0 || !s2.hSyncObject) break;
        KMT_OA attr;
        memset(&attr, 0, sizeof attr);
        attr.Length = sizeof(attr);
        attr.SecurityDescriptor = sr_sd;
        HANDLE sh = NULL;
        LONG st = pShare(1, &s2.hSyncObject, &attr, GENERIC_ALL, &sh);
        if (st == 0 && sh) {
            succeeded++;
            BYTE qbuf[512];
            DWORD need = 0;
            BOOL present = FALSE, def = FALSE;
            PACL qdacl = NULL;
            if (GetKernelObjectSecurity(sh, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)qbuf, sizeof(qbuf), &need) &&
                GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)qbuf, &present, &qdacl, &def)) {
                if (!present || !qdacl || qdacl->AceCount == 0) nobody_dacl++;
            } else {
                nobody_dacl++;
            }
            CloseHandle(sh);
        } else {
            failed++;
        }
        pDestroySync(&s2.hSyncObject);
    }
    rc.stop = 1;
    if (flipper) { WaitForSingleObject(flipper, 3000); CloseHandle(flipper); }
    sr_sd[0] = 1;

    CHECK(nobody_dacl == 0, "SIB-H16SA-2: D3DKMTShareObjects TOCTOU produced %d nobody-DACLs (ok=%d fail=%d)",
          nobody_dacl, succeeded, failed);
    CHECK(succeeded > 0, "SIB-H16SA-2: race loop exercised successes (ok=%d fail=%d)", succeeded, failed);

    if (world_sid) FreeSid(world_sid);
    if (pDestroyDev) pDestroyDev(&cd.hDevice);
    if (pCloseAd) pCloseAd(&oa_ad.hAdapter);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--guard") == 0)
        return run_guard_child(argv[2]);

    if (!load_com_apis()) {
        fprintf(stderr, "FAIL: could not load COM/urlmon APIs\n");
        return 1;
    }
    pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h16i5_uri_tearoffs();
    test_sib_h16sp1_seh_leaks();
    test_h16i9_stack_guards();
    test_sib_h16sa2_d3dkmt_sa_toctou();

    pCoUninitialize();
    printf("test_h16_urlmon_sh_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H16_URLMON_SH_1440 OK\n");
    return g_fail ? 1 : 0;
}
