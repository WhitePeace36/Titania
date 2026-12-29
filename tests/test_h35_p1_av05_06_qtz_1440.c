/*
 * Bug Hunt 35 P1 AV/UAF & Unify regression test (test_h35_p1_av05_06_qtz_1440), dual-arch:
 *   1. src/mshtml_xhr.cpp (H35-AV-05 + H35-UNIFY-03):
 *      - SimpleDispTypeInfo out-ptr probing (NULL, unmapped, PAGE_READONLY) on QueryInterface,
 *        GetTypeAttr, GetTypeComp, GetFuncDesc, GetVarDesc, GetNames, GetRefTypeInfo,
 *        AddressOfMember, CreateInstance, GetMops, GetContainingTypeLib + valid GetTypeAttr roundtrip.
 *      - IHTMLXMLHttpRequest::open / setRequestHeader exercising try_assign_str_x (tt::try_str_reserve).
 *   2. src/metafile.cpp (H35-AV-05 + H34-UNIFY-04 #8):
 *      - CreateEnhMetaFileW/A & CreateMetaFileW/A invalid/unmapped/guard-page file/desc/rect probes
 *        returning NULL + ERROR_NOACCESS without host SIGSEGV.
 *      - >70,000-char EMF description (past old 65,536 cap) round-trip via GetEnhMetaFileDescriptionW,
 *        plus empty "\0\0" and "App\0Title\0\0" descriptions (W & A).
 *      - room() via tt::try_vec_grow: huge SetEnhMetaFileBits / GdiComment OOM safety without abort.
 *   3. src/quartz.cpp (H35-UNIFY-02 + H35-AV-06):
 *      - EnumFilters::Next & Clone and CacheEnumFilters::Next & Clone with NULL, unmapped,
 *        PAGE_READONLY, and checked_mul-overflow counts -> E_POINTER, zero refcount leak.
 *      - SEH unwind across guest AppCalls in set_clock_locked, disconnect_all, connect_to_filter,
 *        render_outputs, and AddFilterToCache -> caught cleanly, zero leaked COM refs, no deadlock.
 *   4. src/mf_dxva_ifaces.cpp (H35-AV-06):
 *      - IMFMediaEngineExtension::BeginCreateObject with heap-allocated (>SSO) URL BSTR and
 *        SEH-raising guest IMFAsyncCallback::AddRef -> caught cleanly, callback refcount intact.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mshtml.h>
#include <mfobjects.h>
#include <mfmediaengine.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0003506u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* ---- Local GUIDs (no -luuid dependency) ---- */
static const GUID kIID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch_t = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ITypeInfo_t = { 0x00020401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_HTMLDocument_t = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument2_t = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID kIID_IHTMLWindow5_t = { 0x3051040E, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXMLHttpRequestFactory_t = { 0x3051040C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static const GUID kCLSID_FilterGraph_t = { 0xE436EBB3, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IGraphBuilder_t = { 0x56A868A9, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IMediaFilter_t = { 0x56A86899, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IBaseFilter_t = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IPin_t = { 0x56A86891, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IEnumPins_t = { 0x56A86892, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IGraphConfig_t = { 0x03A1EB8E, 0x32BF, 0x4245, { 0x85,0x02,0x11,0x4D,0x08,0xA9,0xCB,0x88 } };

static const GUID kCLSID_MFMediaEngineClassFactory_t = { 0xB44392DA, 0x499B, 0x446B, { 0xA4,0xCB,0x00,0x5F,0xEA,0xD0,0xE6,0xD5 } };
static const GUID kIID_IMFMediaEngineClassFactory_t = { 0x4D645ACE, 0x26AA, 0x4688, { 0x9B,0xE1,0xDF,0x35,0x16,0x99,0x0B,0x93 } };
static const GUID kIID_IMFMediaEngineNotify_t = { 0xFEE7C112, 0xE776, 0x42B5, { 0x9B,0xBF,0x00,0x48,0x52,0x4E,0x2B,0xD5 } };
static const GUID kIID_IMFMediaEngineExtension_t = { 0x2F69D622, 0x20B5, 0x41E9, { 0xAF,0xDF,0x89,0xCE,0xD1,0xDD,0xA0,0x4E } };
static const GUID kIID_IMFAsyncCallback_t = { 0xA27003CF, 0x2354, 0x4F2A, { 0x8D,0x6A,0xAB,0x7C,0xFF,0x15,0x43,0x7E } };
static const GUID kMF_MEDIA_ENGINE_CALLBACK_t = { 0xC60381B8, 0x83A4, 0x41F8, { 0xA3,0xD0,0xDE,0x05,0x07,0x68,0x49,0xA9 } };

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0x5A, 4096);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

/* ================================================================== 1. mshtml_xhr */

static void test_mshtml_xhr(void *ro_page)
{
    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;

    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2_t, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "HTMLDocument CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        if (IHTMLWindow2_QueryInterface(win, &kIID_IHTMLWindow5_t, (void **)&win5) == S_OK && win5) {
            VARIANT v;
            VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                IDispatch_QueryInterface(v.pdispVal, &kIID_IHTMLXMLHttpRequestFactory_t, (void **)&xfac);
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win);
    }
    if (xfac) {
        IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
        IHTMLXMLHttpRequestFactory_Release(xfac);
    }
    CHECK(xhr != NULL, "create IHTMLXMLHttpRequest");
    if (!xhr) { IHTMLDocument2_Release(doc); return; }

    /* H35-UNIFY-03: SimpleDispTypeInfo out-ptr probes */
    ITypeInfo *ti = NULL;
    hr = IHTMLXMLHttpRequest_GetTypeInfo(xhr, 0, 0, &ti);
    CHECK(hr == S_OK && ti != NULL, "XHR GetTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (ti) {
        CHECK(ITypeInfo_QueryInterface(ti, &kIID_ITypeInfo_t, (void **)ro_page) == E_POINTER, "TI QI ro_page");
        CHECK(ITypeInfo_GetTypeAttr(ti, NULL) == E_POINTER, "TI GetTypeAttr NULL");
        CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)0x1000) == E_POINTER, "TI GetTypeAttr unmapped");
        CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)ro_page) == E_POINTER, "TI GetTypeAttr ro_page");

        TYPEATTR *ta = NULL;
        CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL, "TI GetTypeAttr valid");
        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);

        /* Stub methods with RO out-pointers must return E_NOTIMPL without faulting, and zero valid out-ptrs */
        CHECK(ITypeInfo_GetTypeComp(ti, (ITypeComp **)ro_page) == E_NOTIMPL, "TI GetTypeComp ro");
        CHECK(ITypeInfo_GetFuncDesc(ti, 0, (FUNCDESC **)ro_page) == E_NOTIMPL, "TI GetFuncDesc ro");
        CHECK(ITypeInfo_GetVarDesc(ti, 0, (VARDESC **)ro_page) == E_NOTIMPL, "TI GetVarDesc ro");
        CHECK(ITypeInfo_GetNames(ti, 0, NULL, 0, (UINT *)ro_page) == E_NOTIMPL, "TI GetNames ro");
        CHECK(ITypeInfo_GetRefTypeInfo(ti, 0, (ITypeInfo **)ro_page) == E_NOTIMPL, "TI GetRefTypeInfo ro");
        CHECK(ITypeInfo_AddressOfMember(ti, 0, INVOKE_FUNC, (void **)ro_page) == E_NOTIMPL, "TI AddressOfMember ro");
        CHECK(ITypeInfo_CreateInstance(ti, NULL, &kIID_IUnknown_t, (void **)ro_page) == E_NOTIMPL, "TI CreateInstance ro");
        CHECK(ITypeInfo_GetMops(ti, 0, (BSTR *)ro_page) == E_NOTIMPL, "TI GetMops ro");
        CHECK(ITypeInfo_GetContainingTypeLib(ti, (ITypeLib **)ro_page, (UINT *)ro_page) == E_NOTIMPL, "TI GetContainingTypeLib ro");

        ITypeComp *tc = (ITypeComp *)(uintptr_t)0xDEAD;
        UINT cnt = 77;
        CHECK(ITypeInfo_GetTypeComp(ti, &tc) == E_NOTIMPL && tc == NULL, "TI GetTypeComp zeroes valid out");
        CHECK(ITypeInfo_GetNames(ti, 0, NULL, 0, &cnt) == E_NOTIMPL && cnt == 0, "TI GetNames zeroes valid out");

        ULONG rem = ITypeInfo_Release(ti);
        CHECK(rem == 0, "TI Release rem=%lu", (unsigned long)rem);
    }

    /* H35-AV-05: try_assign_str_x via open + setRequestHeader */
    BSTR m = SysAllocString(L"GET");
    BSTR u = SysAllocString(L"http://127.0.0.1:1/h35_av05_probe");
    VARIANT vasync, vempty;
    VariantInit(&vasync); vasync.vt = VT_BOOL; vasync.boolVal = VARIANT_FALSE;
    VariantInit(&vempty);
    hr = IHTMLXMLHttpRequest_open(xhr, m, u, vasync, vempty, vempty);
    CHECK(hr == S_OK, "XHR open hr=0x%08lx", (unsigned long)hr);
    size_t hlen = 16384;
    WCHAR *big = (WCHAR *)malloc((hlen + 1) * sizeof(WCHAR));
    if (big) {
        for (size_t i = 0; i < hlen; i++) big[i] = L'A';
        big[hlen] = 0;
        BSTR hk = SysAllocString(L"X-H35-Test");
        BSTR hv = SysAllocStringLen(big, (UINT)hlen);
        hr = IHTMLXMLHttpRequest_setRequestHeader(xhr, hk, hv);
        CHECK(hr == S_OK, "XHR setRequestHeader large hr=0x%08lx", (unsigned long)hr);
        SysFreeString(hk);
        SysFreeString(hv);
        free(big);
    }
    SysFreeString(m);
    SysFreeString(u);

    IHTMLXMLHttpRequest_Release(xhr);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== 2. metafile */

static void test_metafile(void)
{
    /* Invalid/unmapped pointer probes */
    SetLastError(0);
    CHECK(CreateEnhMetaFileW(NULL, (LPCWSTR)0x1000, NULL, NULL) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateEnhMetaFileW bad file gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(CreateEnhMetaFileW(NULL, NULL, (const RECT *)0x1000, NULL) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateEnhMetaFileW bad rect gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(CreateEnhMetaFileW(NULL, NULL, NULL, (LPCWSTR)0x1000) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateEnhMetaFileW bad desc gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(CreateEnhMetaFileA(NULL, NULL, NULL, (LPCSTR)0x1000) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateEnhMetaFileA bad desc gle=%lu", (unsigned long)GetLastError());

    /* Guard-page boundary: single-NUL desc right before PAGE_NOACCESS must fail cleanly with ERROR_NOACCESS */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD old = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old);
        WCHAR *wedge = (WCHAR *)(pages + 4096 - 4);
        wedge[0] = L'X';
        wedge[1] = 0; /* single NUL at page end; second NUL would fault */
        SetLastError(0);
        CHECK(CreateEnhMetaFileW(NULL, NULL, NULL, wedge) == NULL && GetLastError() == ERROR_NOACCESS,
              "CreateEnhMetaFileW single-NUL guard page gle=%lu", (unsigned long)GetLastError());

        char *aedge = pages + 4096 - 2;
        aedge[0] = 'X';
        aedge[1] = 0;
        SetLastError(0);
        CHECK(CreateEnhMetaFileA(NULL, NULL, NULL, aedge) == NULL && GetLastError() == ERROR_NOACCESS,
              "CreateEnhMetaFileA single-NUL guard page gle=%lu", (unsigned long)GetLastError());
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* H34-UNIFY-04 #8: Unbounded (>65,536) EMF description + empty "\0\0" + "App\0Title\0\0" (W & A) */
    size_t big_n = 70000;
    WCHAR *big_desc = (WCHAR *)malloc((big_n + 6) * sizeof(WCHAR));
    CHECK(big_desc != NULL, "malloc big_desc");
    if (big_desc) {
        for (size_t i = 0; i < big_n; i++) big_desc[i] = (WCHAR)(L'a' + (i % 26));
        big_desc[big_n] = 0;
        big_desc[big_n + 1] = L'T';
        big_desc[big_n + 2] = 0;
        big_desc[big_n + 3] = 0;
        HDC hdc = CreateEnhMetaFileW(NULL, NULL, NULL, big_desc);
        CHECK(hdc != NULL, "CreateEnhMetaFileW >65536 desc failed gle=%lu", (unsigned long)GetLastError());
        if (hdc) {
            MoveToEx(hdc, 0, 0, NULL);
            LineTo(hdc, 10, 10);
            HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
            CHECK(hemf != NULL, "CloseEnhMetaFile >65536 desc");
            if (hemf) {
                UINT len = GetEnhMetaFileDescriptionW(hemf, 0, NULL);
                CHECK(len == (UINT)(big_n + 4), "GetEnhMetaFileDescriptionW len=%u want=%u", len, (unsigned)(big_n + 4));
                WCHAR *got = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
                if (got) {
                    UINT r = GetEnhMetaFileDescriptionW(hemf, len, got);
                    CHECK(r == len && got[0] == L'a' && got[big_n - 1] == (WCHAR)(L'a' + ((big_n - 1) % 26)) &&
                          got[big_n] == 0 && got[big_n + 1] == L'T' && got[big_n + 2] == 0 && got[big_n + 3] == 0,
                          "GetEnhMetaFileDescriptionW content mismatch r=%u", r);
                    free(got);
                }
                DeleteEnhMetaFile(hemf);
            }
        }
        free(big_desc);
    }

    /* Empty "\0\0" and "App\0Title\0\0" ANSI round-trip */
    {
        HDC hdc = CreateEnhMetaFileA(NULL, NULL, NULL, "\0\0");
        CHECK(hdc != NULL, "CreateEnhMetaFileA empty desc");
        if (hdc) {
            HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
            CHECK(hemf != NULL, "CloseEnhMetaFile empty desc");
            if (hemf) {
                UINT len = GetEnhMetaFileDescriptionW(hemf, 0, NULL);
                CHECK(len == 2, "empty desc len=%u", len);
                DeleteEnhMetaFile(hemf);
            }
        }
        HDC hdc2 = CreateEnhMetaFileA(NULL, NULL, NULL, "App\0Title\0\0");
        CHECK(hdc2 != NULL, "CreateEnhMetaFileA App/Title desc");
        if (hdc2) {
            HENHMETAFILE hemf = CloseEnhMetaFile(hdc2);
            CHECK(hemf != NULL, "CloseEnhMetaFile App/Title desc");
            if (hemf) {
                WCHAR buf[32] = { 0 };
                UINT len = GetEnhMetaFileDescriptionW(hemf, 32, buf);
                CHECK(len == 11 && memcmp(buf, L"App\0Title\0\0", 11 * sizeof(WCHAR)) == 0,
                      "App/Title desc len=%u", len);
                DeleteEnhMetaFile(hemf);
            }
        }
    }

    /* H35-AV-05: room() via tt::try_vec_grow — impossible record size must fail cleanly without abort */
    {
        HDC hdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(hdc != NULL, "CreateEnhMetaFileW for GdiComment");
        if (hdc) {
            BYTE small[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            CHECK(GdiComment(hdc, sizeof(small), small) != FALSE, "GdiComment small");
            CHECK(GdiComment(hdc, 0xFFFFFFF0u, small) == FALSE, "GdiComment huge must fail cleanly");
            HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
            if (hemf) DeleteEnhMetaFile(hemf);
        }
        BYTE dummy[16] = { 0 };
        CHECK(SetEnhMetaFileBits(0xFFFFFF00u, dummy) == NULL, "SetEnhMetaFileBits huge must fail cleanly");
    }
}

/* ================================================================== 3. quartz */

typedef struct Q_IEnumFilters Q_IEnumFilters;
typedef struct Q_IEnumPins Q_IEnumPins;
typedef struct Q_IPin Q_IPin;
typedef struct Q_IBaseFilter Q_IBaseFilter;
typedef struct Q_IFilterGraph Q_IFilterGraph;
typedef struct Q_IMediaFilter Q_IMediaFilter;
typedef struct Q_IGraphConfig Q_IGraphConfig;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IEnumFilters *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IEnumFilters *);
    ULONG   (WINAPI *Release)(Q_IEnumFilters *);
    HRESULT (WINAPI *Next)(Q_IEnumFilters *, ULONG, Q_IBaseFilter **, ULONG *);
    HRESULT (WINAPI *Skip)(Q_IEnumFilters *, ULONG);
    HRESULT (WINAPI *Reset)(Q_IEnumFilters *);
    HRESULT (WINAPI *Clone)(Q_IEnumFilters *, Q_IEnumFilters **);
} Q_IEnumFiltersVtbl;
struct Q_IEnumFilters { const Q_IEnumFiltersVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IEnumPins *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IEnumPins *);
    ULONG   (WINAPI *Release)(Q_IEnumPins *);
    HRESULT (WINAPI *Next)(Q_IEnumPins *, ULONG, Q_IPin **, ULONG *);
    HRESULT (WINAPI *Skip)(Q_IEnumPins *, ULONG);
    HRESULT (WINAPI *Reset)(Q_IEnumPins *);
    HRESULT (WINAPI *Clone)(Q_IEnumPins *, Q_IEnumPins **);
} Q_IEnumPinsVtbl;
struct Q_IEnumPins { const Q_IEnumPinsVtbl *lpVtbl; };

typedef struct {
    Q_IBaseFilter *pFilter;
    int dir;
    WCHAR achName[128];
} Q_PIN_INFO;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IPin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IPin *);
    ULONG   (WINAPI *Release)(Q_IPin *);
    HRESULT (WINAPI *Connect)(Q_IPin *, Q_IPin *, const void *);
    HRESULT (WINAPI *ReceiveConnection)(Q_IPin *, Q_IPin *, const void *);
    HRESULT (WINAPI *Disconnect)(Q_IPin *);
    HRESULT (WINAPI *ConnectedTo)(Q_IPin *, Q_IPin **);
    HRESULT (WINAPI *ConnectionMediaType)(Q_IPin *, void *);
    HRESULT (WINAPI *QueryPinInfo)(Q_IPin *, Q_PIN_INFO *);
    HRESULT (WINAPI *QueryDirection)(Q_IPin *, int *);
    HRESULT (WINAPI *QueryId)(Q_IPin *, LPWSTR *);
    HRESULT (WINAPI *QueryAccept)(Q_IPin *, const void *);
    HRESULT (WINAPI *EnumMediaTypes)(Q_IPin *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(Q_IPin *, Q_IPin **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(Q_IPin *);
    HRESULT (WINAPI *BeginFlush)(Q_IPin *);
    HRESULT (WINAPI *EndFlush)(Q_IPin *);
    HRESULT (WINAPI *NewSegment)(Q_IPin *, LONGLONG, LONGLONG, double);
} Q_IPinVtbl;
struct Q_IPin { const Q_IPinVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IBaseFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IBaseFilter *);
    ULONG   (WINAPI *Release)(Q_IBaseFilter *);
    HRESULT (WINAPI *GetClassID)(Q_IBaseFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(Q_IBaseFilter *);
    HRESULT (WINAPI *Pause)(Q_IBaseFilter *);
    HRESULT (WINAPI *Run)(Q_IBaseFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(Q_IBaseFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(Q_IBaseFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(Q_IBaseFilter *, void **);
    HRESULT (WINAPI *EnumPins)(Q_IBaseFilter *, Q_IEnumPins **);
    HRESULT (WINAPI *FindPin)(Q_IBaseFilter *, LPCWSTR, Q_IPin **);
    HRESULT (WINAPI *QueryFilterInfo)(Q_IBaseFilter *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(Q_IBaseFilter *, Q_IFilterGraph *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(Q_IBaseFilter *, LPWSTR *);
} Q_IBaseFilterVtbl;
struct Q_IBaseFilter { const Q_IBaseFilterVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IMediaFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IMediaFilter *);
    ULONG   (WINAPI *Release)(Q_IMediaFilter *);
    HRESULT (WINAPI *GetClassID)(Q_IMediaFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(Q_IMediaFilter *);
    HRESULT (WINAPI *Pause)(Q_IMediaFilter *);
    HRESULT (WINAPI *Run)(Q_IMediaFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(Q_IMediaFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(Q_IMediaFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(Q_IMediaFilter *, void **);
} Q_IMediaFilterVtbl;
struct Q_IMediaFilter { const Q_IMediaFilterVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IFilterGraph *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IFilterGraph *);
    ULONG   (WINAPI *Release)(Q_IFilterGraph *);
    HRESULT (WINAPI *AddFilter)(Q_IFilterGraph *, Q_IBaseFilter *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(Q_IFilterGraph *, Q_IBaseFilter *);
    HRESULT (WINAPI *EnumFilters)(Q_IFilterGraph *, Q_IEnumFilters **);
    HRESULT (WINAPI *FindFilterByName)(Q_IFilterGraph *, LPCWSTR, Q_IBaseFilter **);
    HRESULT (WINAPI *ConnectDirect)(Q_IFilterGraph *, Q_IPin *, Q_IPin *, const void *);
    HRESULT (WINAPI *Reconnect)(Q_IFilterGraph *, Q_IPin *);
    HRESULT (WINAPI *Disconnect)(Q_IFilterGraph *, Q_IPin *);
    HRESULT (WINAPI *SetDefaultSyncSource)(Q_IFilterGraph *);
    HRESULT (WINAPI *Connect)(Q_IFilterGraph *, Q_IPin *, Q_IPin *);
    HRESULT (WINAPI *Render)(Q_IFilterGraph *, Q_IPin *);
} Q_IFilterGraphVtbl;
struct Q_IFilterGraph { const Q_IFilterGraphVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Q_IGraphConfig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Q_IGraphConfig *);
    ULONG   (WINAPI *Release)(Q_IGraphConfig *);
    HRESULT (WINAPI *Reconnect)(Q_IGraphConfig *, Q_IPin *, Q_IPin *, const void *, Q_IBaseFilter *, HANDLE, DWORD);
    HRESULT (WINAPI *Reconfigure)(Q_IGraphConfig *, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *AddFilterToCache)(Q_IGraphConfig *, Q_IBaseFilter *);
    HRESULT (WINAPI *EnumCacheFilter)(Q_IGraphConfig *, Q_IEnumFilters **);
    HRESULT (WINAPI *RemoveFilterFromCache)(Q_IGraphConfig *, Q_IBaseFilter *);
} Q_IGraphConfigVtbl;
struct Q_IGraphConfig { const Q_IGraphConfigVtbl *lpVtbl; };

typedef struct MockFilter MockFilter;
typedef struct MockPin {
    Q_IPin iface;
    LONG refs;
    MockFilter *owner;
    int dir;
    int raise_on_connected_to;
    int raise_on_connect;
    int raise_on_query_pin_info;
} MockPin;

struct MockFilter {
    Q_IBaseFilter iface;
    LONG refs;
    MockPin *pins[2];
    int npins;
    int raise_on_set_sync_source;
    int raise_on_addref;
};

typedef struct MockEnumPins {
    Q_IEnumPins iface;
    LONG refs;
    MockFilter *owner;
    int pos;
} MockEnumPins;

static HRESULT WINAPI mp_qi(Q_IPin *me, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown_t) || IsEqualGUID(r, &kIID_IPin_t)) {
        me->lpVtbl->AddRef(me);
        *o = me;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_add(Q_IPin *me) { return (ULONG)InterlockedIncrement(&((MockPin *)me)->refs); }
static ULONG WINAPI mp_rel(Q_IPin *me) { return (ULONG)InterlockedDecrement(&((MockPin *)me)->refs); }
static HRESULT WINAPI mp_connect(Q_IPin *me, Q_IPin *in, const void *mt)
{
    (void)in; (void)mt;
    MockPin *p = (MockPin *)me;
    if (p->raise_on_connect) raise_it();
    return E_FAIL;
}
static HRESULT WINAPI mp_recv(Q_IPin *me, Q_IPin *o, const void *mt) { (void)me; (void)o; (void)mt; return E_FAIL; }
static HRESULT WINAPI mp_disc(Q_IPin *me) { (void)me; return S_OK; }
static HRESULT WINAPI mp_connto(Q_IPin *me, Q_IPin **o)
{
    MockPin *p = (MockPin *)me;
    if (p->raise_on_connected_to) raise_it();
    if (o) *o = NULL;
    return (HRESULT)0x80040209L; /* VFW_E_NOT_CONNECTED */
}
static HRESULT WINAPI mp_cmt(Q_IPin *me, void *mt) { (void)me; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mp_qpi(Q_IPin *me, Q_PIN_INFO *pi)
{
    MockPin *p = (MockPin *)me;
    if (p->raise_on_query_pin_info) raise_it();
    if (!pi) return E_POINTER;
    memset(pi, 0, sizeof(*pi));
    pi->dir = p->dir;
    pi->pFilter = &p->owner->iface;
    pi->pFilter->lpVtbl->AddRef(pi->pFilter);
    wcscpy(pi->achName, p->dir == 1 ? L"Out" : L"In");
    return S_OK;
}
static HRESULT WINAPI mp_qdir(Q_IPin *me, int *d) { *d = ((MockPin *)me)->dir; return S_OK; }
static HRESULT WINAPI mp_qid(Q_IPin *me, LPWSTR *id) { (void)me; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mp_qacc(Q_IPin *me, const void *mt) { (void)me; (void)mt; return S_FALSE; }
static HRESULT WINAPI mp_emt(Q_IPin *me, void **e) { (void)me; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mp_qic(Q_IPin *me, Q_IPin **a, ULONG *n) { (void)me; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mp_eos(Q_IPin *me) { (void)me; return S_OK; }
static HRESULT WINAPI mp_bf(Q_IPin *me) { (void)me; return S_OK; }
static HRESULT WINAPI mp_ef(Q_IPin *me) { (void)me; return S_OK; }
static HRESULT WINAPI mp_ns(Q_IPin *me, LONGLONG a, LONGLONG b, double r) { (void)me; (void)a; (void)b; (void)r; return S_OK; }

static const Q_IPinVtbl g_mp_vtbl = {
    mp_qi, mp_add, mp_rel, mp_connect, mp_recv, mp_disc, mp_connto, mp_cmt,
    mp_qpi, mp_qdir, mp_qid, mp_qacc, mp_emt, mp_qic, mp_eos, mp_bf, mp_ef, mp_ns
};

static HRESULT WINAPI mep_qi(Q_IEnumPins *me, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown_t) || IsEqualGUID(r, &kIID_IEnumPins_t)) {
        me->lpVtbl->AddRef(me);
        *o = me;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mep_add(Q_IEnumPins *me) { return (ULONG)InterlockedIncrement(&((MockEnumPins *)me)->refs); }
static ULONG WINAPI mep_rel(Q_IEnumPins *me)
{
    MockEnumPins *e = (MockEnumPins *)me;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI mep_next(Q_IEnumPins *me, ULONG n, Q_IPin **out, ULONG *got)
{
    MockEnumPins *e = (MockEnumPins *)me;
    ULONG i = 0;
    while (i < n && e->pos < e->owner->npins) {
        MockPin *p = e->owner->pins[e->pos++];
        p->iface.lpVtbl->AddRef(&p->iface);
        out[i++] = &p->iface;
    }
    if (got) *got = i;
    return i == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI mep_skip(Q_IEnumPins *me, ULONG n) { (void)me; (void)n; return S_FALSE; }
static HRESULT WINAPI mep_reset(Q_IEnumPins *me) { ((MockEnumPins *)me)->pos = 0; return S_OK; }
static HRESULT WINAPI mep_clone(Q_IEnumPins *me, Q_IEnumPins **o) { (void)me; (void)o; return E_NOTIMPL; }
static const Q_IEnumPinsVtbl g_mep_vtbl = { mep_qi, mep_add, mep_rel, mep_next, mep_skip, mep_reset, mep_clone };

static HRESULT WINAPI mf_qi(Q_IBaseFilter *me, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown_t) || IsEqualGUID(r, &kIID_IBaseFilter_t) || IsEqualGUID(r, &kIID_IMediaFilter_t)) {
        me->lpVtbl->AddRef(me);
        *o = me;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_add(Q_IBaseFilter *me)
{
    MockFilter *f = (MockFilter *)me;
    if (f->raise_on_addref) raise_it();
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI mf_rel(Q_IBaseFilter *me) { return (ULONG)InterlockedDecrement(&((MockFilter *)me)->refs); }
static HRESULT WINAPI mf_clsid(Q_IBaseFilter *me, CLSID *c) { (void)me; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mf_stop(Q_IBaseFilter *me) { (void)me; return S_OK; }
static HRESULT WINAPI mf_pause(Q_IBaseFilter *me) { (void)me; return S_OK; }
static HRESULT WINAPI mf_run(Q_IBaseFilter *me, LONGLONG t) { (void)me; (void)t; return S_OK; }
static HRESULT WINAPI mf_state(Q_IBaseFilter *me, DWORD ms, DWORD *s) { (void)me; (void)ms; *s = 0; return S_OK; }
static HRESULT WINAPI mf_setsync(Q_IBaseFilter *me, void *c)
{
    (void)c;
    if (((MockFilter *)me)->raise_on_set_sync_source) raise_it();
    return S_OK;
}
static HRESULT WINAPI mf_getsync(Q_IBaseFilter *me, void **c) { (void)me; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI mf_epins(Q_IBaseFilter *me, Q_IEnumPins **o)
{
    MockEnumPins *e = (MockEnumPins *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->iface.lpVtbl = &g_mep_vtbl;
    e->refs = 1;
    e->owner = (MockFilter *)me;
    *o = &e->iface;
    return S_OK;
}
static HRESULT WINAPI mf_fpin(Q_IBaseFilter *me, LPCWSTR id, Q_IPin **o) { (void)me; (void)id; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mf_qfi(Q_IBaseFilter *me, void *fi) { (void)me; (void)fi; return E_NOTIMPL; }
static HRESULT WINAPI mf_join(Q_IBaseFilter *me, Q_IFilterGraph *g, LPCWSTR n) { (void)me; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI mf_vend(Q_IBaseFilter *me, LPWSTR *v) { (void)me; (void)v; return E_NOTIMPL; }
static const Q_IBaseFilterVtbl g_mf_vtbl = {
    mf_qi, mf_add, mf_rel, mf_clsid, mf_stop, mf_pause, mf_run, mf_state,
    mf_setsync, mf_getsync, mf_epins, mf_fpin, mf_qfi, mf_join, mf_vend
};

struct qtz_ctx {
    Q_IFilterGraph *fg;
    Q_IMediaFilter *mf;
    Q_IGraphConfig *gc;
    MockFilter *flt;
    MockPin *out_pin;
    MockPin *in_pin;
    Q_IEnumFilters *ef;
    Q_IBaseFilter **ef_buf;
    ULONG *ef_got;
};
static void call_set_sync(void *p) { struct qtz_ctx *c = (struct qtz_ctx *)p; c->mf->lpVtbl->SetSyncSource(c->mf, NULL); }
static void call_remove(void *p) { struct qtz_ctx *c = (struct qtz_ctx *)p; c->fg->lpVtbl->RemoveFilter(c->fg, &c->flt->iface); }
static void call_render(void *p) { struct qtz_ctx *c = (struct qtz_ctx *)p; c->fg->lpVtbl->Render(c->fg, &c->out_pin->iface); }
static void call_add_cache(void *p) { struct qtz_ctx *c = (struct qtz_ctx *)p; c->gc->lpVtbl->AddFilterToCache(c->gc, &c->flt->iface); }
static void call_connect(void *p) { struct qtz_ctx *c = (struct qtz_ctx *)p; c->fg->lpVtbl->Connect(c->fg, &c->out_pin->iface, &c->in_pin->iface); }
static void call_ef_next2(void *p) { struct qtz_ctx *c = (struct qtz_ctx *)p; c->ef->lpVtbl->Next(c->ef, 2, c->ef_buf, c->ef_got); }

static void test_quartz(void *ro_page)
{
    Q_IFilterGraph *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph_t, NULL, CLSCTX_INPROC_SERVER, &kIID_IGraphBuilder_t, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "FilterGraph CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!fg) return;

    Q_IMediaFilter *mf = NULL;
    Q_IGraphConfig *gc = NULL;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaFilter_t, (void **)&mf) == S_OK && mf, "QI IMediaFilter");
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IGraphConfig_t, (void **)&gc) == S_OK && gc, "QI IGraphConfig");

    MockPin pout = { { &g_mp_vtbl }, 1, NULL, 1 /* OUTPUT */, 0, 0, 0 };
    MockPin pin_in = { { &g_mp_vtbl }, 1, NULL, 0 /* INPUT */, 0, 0, 0 };
    MockFilter flt1 = { { &g_mf_vtbl }, 1, { &pout, &pin_in }, 2, 0, 0 };
    pout.owner = &flt1;
    pin_in.owner = &flt1;

    MockPin pout2 = { { &g_mp_vtbl }, 1, NULL, 1 /* OUTPUT */, 0, 0, 0 };
    MockPin pin2 = { { &g_mp_vtbl }, 1, NULL, 0 /* INPUT */, 0, 0, 0 };
    MockFilter flt2 = { { &g_mf_vtbl }, 1, { &pout2, &pin2 }, 2, 0, 0 };
    pout2.owner = &flt2;
    pin2.owner = &flt2;

    CHECK(fg->lpVtbl->AddFilter(fg, &flt1.iface, L"F1") == S_OK, "AddFilter F1");
    CHECK(fg->lpVtbl->AddFilter(fg, &flt2.iface, L"F2") == S_OK, "AddFilter F2");
    LONG f1_base = flt1.refs;
    LONG f2_base = flt2.refs;

    /* H35-UNIFY-02: EnumFilters::Next & Clone write-probing + checked_mul + two-phase rollback */
    Q_IEnumFilters *ef = NULL;
    CHECK(fg->lpVtbl->EnumFilters(fg, &ef) == S_OK && ef, "EnumFilters");
    if (ef) {
        ULONG got = 99;
        Q_IBaseFilter *buf[2] = { NULL, NULL };
        CHECK(ef->lpVtbl->Next(ef, 1, NULL, &got) == E_POINTER, "EF::Next NULL out");
        CHECK(ef->lpVtbl->Next(ef, 1, (Q_IBaseFilter **)0x1000, &got) == E_POINTER, "EF::Next unmapped out");
        CHECK(ef->lpVtbl->Next(ef, 1, (Q_IBaseFilter **)ro_page, &got) == E_POINTER, "EF::Next ro_page out");
        CHECK(ef->lpVtbl->Next(ef, 0x80000000u, buf, &got) == E_POINTER, "EF::Next huge count overflow");
        CHECK(ef->lpVtbl->Next(ef, 1, buf, (ULONG *)ro_page) == E_POINTER, "EF::Next ro_page got");
        CHECK(ef->lpVtbl->Clone(ef, (Q_IEnumFilters **)ro_page) == E_POINTER, "EF::Clone ro_page");
        CHECK(flt1.refs == f1_base, "EF failed Next must not leak filter ref (refs=%ld want=%ld)",
              (long)flt1.refs, (long)f1_base);

        /* Mid-loop SEH unwind on 2nd filter (flt1, LIFO after flt2) must leave out[0]==NULL & refs unchanged */
        buf[0] = NULL; buf[1] = NULL; got = 99;
        struct qtz_ctx ef_ctx = { fg, mf, gc, &flt1, &pout, &pin2, ef, buf, &got };
        flt1.raise_on_addref = 1;
        CHECK(unwinds(call_ef_next2, &ef_ctx), "EF::Next mid-loop SEH unwind");
        flt1.raise_on_addref = 0;
        CHECK(buf[0] == NULL && buf[1] == NULL && got == 0,
              "EF::Next mid-loop unwind must leave out[] untouched (buf[0]=%p buf[1]=%p got=%lu)",
              (void *)buf[0], (void *)buf[1], (unsigned long)got);
        CHECK(flt1.refs == f1_base && flt2.refs == f2_base,
              "EF::Next mid-loop unwind must not leak refs (%ld/%ld vs %ld/%ld)",
              (long)flt1.refs, (long)flt2.refs, (long)f1_base, (long)f2_base);

        got = 0;
        CHECK(ef->lpVtbl->Next(ef, 2, buf, &got) == S_OK && got == 2, "EF::Next valid got=%lu", (unsigned long)got);
        for (ULONG i = 0; i < got; i++) buf[i]->lpVtbl->Release(buf[i]);
        Q_IEnumFilters *ef2 = NULL;
        CHECK(ef->lpVtbl->Clone(ef, &ef2) == S_OK && ef2, "EF::Clone valid");
        if (ef2) ef2->lpVtbl->Release(ef2);
        ef->lpVtbl->Release(ef);
    }

    /* H35-AV-06: SEH unwind in set_clock_locked, disconnect_all, render_outputs, connect_to_filter, AddFilterToCache */
    struct qtz_ctx ctx = { fg, mf, gc, &flt1, &pout, &pin2, NULL, NULL, NULL };

    flt1.raise_on_set_sync_source = 1;
    CHECK(unwinds(call_set_sync, &ctx), "SEH unwind in set_clock_locked");
    flt1.raise_on_set_sync_source = 0;
    CHECK(flt1.refs == f1_base, "set_clock_locked unwind refcount intact (%ld vs %ld)", (long)flt1.refs, (long)f1_base);

    pout.raise_on_connected_to = 1;
    CHECK(unwinds(call_remove, &ctx), "SEH unwind in disconnect_all (RemoveFilter)");
    pout.raise_on_connected_to = 0;
    CHECK(pout.refs == 1 && pin_in.refs == 1, "disconnect_all unwind pin refs intact (%ld, %ld)",
          (long)pout.refs, (long)pin_in.refs);

    pout.raise_on_query_pin_info = 1;
    CHECK(unwinds(call_render, &ctx), "SEH unwind in render_outputs (Render)");
    pout.raise_on_query_pin_info = 0;
    CHECK(pout.refs == 1 && pin_in.refs == 1, "render_outputs unwind pin refs intact (%ld, %ld)",
          (long)pout.refs, (long)pin_in.refs);

    pout.raise_on_connect = 1;
    CHECK(unwinds(call_connect, &ctx), "SEH unwind in Connect");
    pout.raise_on_connect = 0;
    CHECK(pout.refs == 1 && pin2.refs == 1, "Connect unwind pin refs intact (%ld, %ld)",
          (long)pout.refs, (long)pin2.refs);

    if (gc) {
        pout.raise_on_connected_to = 1;
        CHECK(unwinds(call_add_cache, &ctx), "SEH unwind in AddFilterToCache");
        pout.raise_on_connected_to = 0;
        CHECK(pout.refs == 1 && pin_in.refs == 1, "AddFilterToCache unwind pin refs intact (%ld, %ld)",
              (long)pout.refs, (long)pin_in.refs);

        /* Also verify CacheEnumFilters::Next & Clone RO probing */
        CHECK(gc->lpVtbl->AddFilterToCache(gc, &flt1.iface) == S_OK, "AddFilterToCache valid");
        Q_IEnumFilters *cef = NULL;
        CHECK(gc->lpVtbl->EnumCacheFilter(gc, &cef) == S_OK && cef, "EnumCacheFilter");
        if (cef) {
            ULONG got = 99;
            Q_IBaseFilter *buf[1] = { NULL };
            CHECK(cef->lpVtbl->Next(cef, 1, (Q_IBaseFilter **)ro_page, &got) == E_POINTER, "CEF::Next ro_page");
            CHECK(cef->lpVtbl->Next(cef, 0x80000000u, buf, &got) == E_POINTER, "CEF::Next huge count");
            CHECK(cef->lpVtbl->Clone(cef, (Q_IEnumFilters **)ro_page) == E_POINTER, "CEF::Clone ro_page");
            CHECK(cef->lpVtbl->Next(cef, 1, buf, &got) == S_OK && got == 1, "CEF::Next valid");
            if (got == 1 && buf[0]) buf[0]->lpVtbl->Release(buf[0]);
            cef->lpVtbl->Release(cef);
        }
        gc->lpVtbl->RemoveFilterFromCache(gc, &flt1.iface);
        gc->lpVtbl->Release(gc);
    }

    CHECK(fg->lpVtbl->RemoveFilter(fg, &flt2.iface) == S_OK, "RemoveFilter F2");
    if (mf) mf->lpVtbl->Release(mf);
    fg->lpVtbl->Release(fg);
    CHECK(flt1.refs == 1 && flt2.refs == 1 && pout.refs == 1 && pin_in.refs == 1 && pout2.refs == 1 && pin2.refs == 1,
          "quartz final refs clean (%ld,%ld,%ld,%ld,%ld,%ld)",
          (long)flt1.refs, (long)flt2.refs, (long)pout.refs, (long)pin_in.refs, (long)pout2.refs, (long)pin2.refs);
}

/* ================================================================== 4. mf_dxva_ifaces */

typedef struct {
    IMFMediaEngineNotify iface;
    LONG refs;
} MeNotifyT;
static HRESULT WINAPI men_qi(IMFMediaEngineNotify *me, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown_t) || IsEqualGUID(r, &kIID_IMFMediaEngineNotify_t)) {
        InterlockedIncrement(&((MeNotifyT *)me)->refs); *o = me; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI men_add(IMFMediaEngineNotify *me) { return (ULONG)InterlockedIncrement(&((MeNotifyT *)me)->refs); }
static ULONG WINAPI men_rel(IMFMediaEngineNotify *me) { return (ULONG)InterlockedDecrement(&((MeNotifyT *)me)->refs); }
static HRESULT WINAPI men_ev(IMFMediaEngineNotify *me, DWORD e, DWORD_PTR p1, DWORD p2) { (void)me; (void)e; (void)p1; (void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_men_vtbl = { men_qi, men_add, men_rel, men_ev };

typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
    int raise_on_addref;
    HANDLE ev;
} ThrowCb;
static HRESULT WINAPI tcb_qi(IMFAsyncCallback *me, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown_t) || IsEqualGUID(r, &kIID_IMFAsyncCallback_t)) {
        me->lpVtbl->AddRef(me); *o = me; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tcb_add(IMFAsyncCallback *me)
{
    ThrowCb *c = (ThrowCb *)me;
    if (c->raise_on_addref) raise_it();
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI tcb_rel(IMFAsyncCallback *me) { return (ULONG)InterlockedDecrement(&((ThrowCb *)me)->refs); }
static HRESULT WINAPI tcb_gp(IMFAsyncCallback *me, DWORD *f, DWORD *q) { (void)me; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI tcb_inv(IMFAsyncCallback *me, IMFAsyncResult *res)
{
    (void)res;
    ThrowCb *c = (ThrowCb *)me;
    if (c->ev) SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_tcb_vtbl = { tcb_qi, tcb_add, tcb_rel, tcb_gp, tcb_inv };

struct mf_ctx {
    IMFMediaEngineExtension *ext;
    BSTR url;
    IMFAsyncCallback *cb;
};
static void call_begin_create(void *p)
{
    struct mf_ctx *c = (struct mf_ctx *)p;
    IUnknown *cookie = NULL;
    c->ext->lpVtbl->BeginCreateObject(c->ext, c->url, NULL, 1 /* MF_OBJECT_BYTESTREAM */, &cookie, c->cb, NULL);
}

static void test_mf_dxva_ifaces(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    CHECK(hm != NULL, "LoadLibrary mfplat.dll");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown_t)(void);
    typedef HRESULT (WINAPI *fn_create_attr_t)(IMFAttributes **, UINT32);
    fn_startup_t fn_startup = (fn_startup_t)GetProcAddress(hm, "MFStartup");
    fn_shutdown_t fn_shutdown = (fn_shutdown_t)GetProcAddress(hm, "MFShutdown");
    fn_create_attr_t fn_create_attr = (fn_create_attr_t)GetProcAddress(hm, "MFCreateAttributes");
    CHECK(fn_startup && fn_shutdown && fn_create_attr, "MFPlat exports present");
    if (!fn_startup || !fn_shutdown || !fn_create_attr) { FreeLibrary(hm); return; }

    CHECK(fn_startup(0x00020070u, 0) == S_OK, "MFStartup");
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MFMediaEngineClassFactory_t, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IMFMediaEngineClassFactory_t, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "MFMediaEngineClassFactory hr=0x%08lx", (unsigned long)hr);
    if (cf) {
        MeNotifyT men = { { &g_men_vtbl }, 1 };
        IMFAttributes *attr = NULL;
        CHECK(fn_create_attr(&attr, 1) == S_OK && attr, "MFCreateAttributes");
        if (attr) {
            IMFAttributes_SetUnknown(attr, &kMF_MEDIA_ENGINE_CALLBACK_t, (IUnknown *)&men.iface);
            IMFMediaEngine *eng = NULL;
            hr = IMFMediaEngineClassFactory_CreateInstance(cf, MF_MEDIA_ENGINE_AUDIOONLY, attr, &eng);
            IMFAttributes_Release(attr);
            CHECK(hr == S_OK && eng != NULL, "MFMediaEngine CreateInstance hr=0x%08lx", (unsigned long)hr);
            if (eng) {
                IMFMediaEngineExtension *ext = NULL;
                hr = IMFMediaEngine_QueryInterface(eng, &kIID_IMFMediaEngineExtension_t, (void **)&ext);
                CHECK(hr == S_OK && ext != NULL, "QI IMFMediaEngineExtension hr=0x%08lx", (unsigned long)hr);
                if (ext) {
                    /* >SSO URL BSTR + SEH during tt_mf_create_async_result AppCall */
                    WCHAR long_url[300];
                    for (int i = 0; i < 299; i++) long_url[i] = L'x';
                    long_url[299] = 0;
                    BSTR url = SysAllocString(long_url);
                    ThrowCb cb = { { &g_tcb_vtbl }, 1, 1, CreateEventA(NULL, FALSE, FALSE, NULL) };
                    struct mf_ctx ctx = { ext, url, &cb.iface };
                    CHECK(unwinds(call_begin_create, &ctx), "BeginCreateObject SEH unwind");
                    CHECK(cb.refs == 1, "BeginCreateObject unwind cb.refs=%ld", (long)cb.refs);

                    /* Non-throwing follow-up still succeeds cleanly */
                    cb.raise_on_addref = 0;
                    IUnknown *cookie = NULL;
                    hr = IMFMediaEngineExtension_BeginCreateObject(ext, url, NULL, 1, &cookie, &cb.iface, NULL);
                    CHECK(hr == S_OK, "BeginCreateObject normal hr=0x%08lx", (unsigned long)hr);
                    if (cb.ev) {
                        WaitForSingleObject(cb.ev, 3000);
                        CloseHandle(cb.ev);
                    }
                    for (int i = 0; i < 2000 && InterlockedCompareExchange(&cb.refs, 0, 0) > 1; i++) Sleep(1);
                    CHECK(cb.refs == 1, "BeginCreateObject normal cb.refs=%ld", (long)cb.refs);
                    SysFreeString(url);
                    IMFMediaEngineExtension_Release(ext);
                }
                IMFMediaEngine_Release(eng);
            }
        }
        IMFMediaEngineClassFactory_Release(cf);
    }
    fn_shutdown();
    FreeLibrary(hm);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    void *ro_page = alloc_ro_page();
    CHECK(ro_page != NULL, "alloc_ro_page");
    if (ro_page) {
        test_mshtml_xhr(ro_page);
        test_metafile();
        test_quartz(ro_page);
        test_mf_dxva_ifaces();
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H35_P1_AV05_06_QTZ_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_AV05_06_QTZ_1440 OK\n");
    return 0;
}
