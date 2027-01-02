/*
 * Regression tests for Hunt 44 P0 CSI WMI + WinRT fixes:
 *   1. H44-CSI-01: WMI ClassObject::CompareTo
 *      - detach snap->ov / snap->mv before tt_VariantClear so SEH unwind inside
 *        SafeArrayDestroy/Release does not double-destroy (rel_count == 1).
 *      - probe ov.bstrVal in bstr_eq and __CLASS without SIGSEGV.
 *   2. H44-CSI-02: tt_winrt_iter_get_many & tt_winrt_vec_get_many
 *      - SelfPin across guest AddRef() dropping last ref on view/iterator.
 *      - RW->RO flip of out/actual during AddRef() -> E_POINTER, zero ref leak, cursor rollback.
 *      - SEH unwind during AddRef() -> zero ref leak, cursor rollback.
 *      - validation of out before clobbering *actual; start <= size check before touching out (E_BOUNDS).
 *   3. H44-CSI-03: ObservableStringMapImpl::{Insert, Remove} & MediaTranscoderImpl::ClearEffects
 *      - PropertySet::{Insert, Remove} SelfPin across guest AddRef()/Release() dropping last ref,
 *        no *replaced clobber on invalid key/value, wr_poke *replaced after callbacks (RW->RO -> E_POINTER),
 *        SEH unwind without leaks.
 *      - MediaTranscoder::ClearEffects SEH unwind inside cfg->Release() drains all remaining audio+video effects.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0441440u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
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

/* ---- Dynamic WinRT / OLE helpers ---- */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pRoInitialize)(int);
typedef HRESULT (WINAPI *pRoActivateInstance)(HSTRING_t, void **);
typedef HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_t, REFIID, void **);
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_t);

typedef HRESULT (WINAPI *pCoInitializeEx)(void *, DWORD);
typedef HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, void **);
typedef BSTR (WINAPI *pSysAllocString)(const OLECHAR *);
typedef void (WINAPI *pSysFreeString)(BSTR);
typedef SAFEARRAY *(WINAPI *pSafeArrayCreateVector)(VARTYPE, LONG, ULONG);
typedef HRESULT (WINAPI *pSafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
typedef HRESULT (WINAPI *pSafeArrayDestroy)(SAFEARRAY *);

static pRoInitialize fnRoInitialize;
static pRoActivateInstance fnRoActivateInstance;
static pRoGetActivationFactory fnRoGetActivationFactory;
static pWindowsCreateString fnWindowsCreateString;
static pWindowsDeleteString fnWindowsDeleteString;

static pCoInitializeEx fnCoInitializeEx;
static pCoCreateInstance fnCoCreateInstance;
static pSysAllocString fnSysAllocString;
static pSysFreeString fnSysFreeString;
static pSafeArrayCreateVector fnSafeArrayCreateVector;
static pSafeArrayPutElement fnSafeArrayPutElement;
static pSafeArrayDestroy fnSafeArrayDestroy;

static HSTRING_t mk_hstr(const WCHAR *s)
{
    HSTRING_t h = NULL;
    fnWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

/* =========================================================================
 * 1. H44-CSI-01: WMI ClassObject::CompareTo
 * ========================================================================= */
static const CLSID CLSID_WbemClassObject_t = { 0x9a653086, 0x174f, 0x11d2, { 0xb5, 0xf9, 0x00, 0x10, 0x4b, 0x70, 0x3e, 0xfd } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int throw_on_release;
} TrapUnk;

static HRESULT WINAPI trap_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        InterlockedIncrement(&((TrapUnk *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI trap_addref(IUnknown *This)
{
    return (ULONG)InterlockedIncrement(&((TrapUnk *)This)->refs);
}
static ULONG WINAPI trap_release(IUnknown *This)
{
    TrapUnk *t = (TrapUnk *)This;
    LONG c = InterlockedIncrement(&t->release_calls);
    LONG r = InterlockedDecrement(&t->refs);
    if (t->throw_on_release && c == 1) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_trap_vtbl = { trap_qi, trap_addref, trap_release };

typedef struct {
    IWbemClassObjectVtbl *lpVtbl;
    volatile LONG refs;
    int mode; /* 0 = throw in __CLASS SA, 1 = throw in Caption SA, 2 = bad BSTR in Caption, 3 = match */
    TrapUnk *trap;
    BSTR bad_bstr;
    LONG prop_count;
    LONG genus;
    const WCHAR *cls_name;
} FakeWbemObj;

static HRESULT WINAPI fw_qi(IWbemClassObject *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemClassObject)) {
        *ppv = This;
        InterlockedIncrement(&((FakeWbemObj *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fw_addref(IWbemClassObject *This) { return (ULONG)InterlockedIncrement(&((FakeWbemObj *)This)->refs); }
static ULONG WINAPI fw_release(IWbemClassObject *This) { return (ULONG)InterlockedDecrement(&((FakeWbemObj *)This)->refs); }
static HRESULT WINAPI fw_stub0(IWbemClassObject *This) { (void)This; return E_NOTIMPL; }

static HRESULT WINAPI fw_get(IWbemClassObject *This, LPCWSTR wszName, LONG lFlags, VARIANT *pVal, CIMTYPE *pType, LONG *plFlavor)
{
    FakeWbemObj *f = (FakeWbemObj *)This;
    (void)lFlags; (void)pType; (void)plFlavor;
    if (!pVal || !wszName) return WBEM_E_INVALID_PARAMETER;
    memset(pVal, 0, sizeof(*pVal));

    if (wcscmp(wszName, L"__CLASS") == 0) {
        if (f->mode == 0) {
            SAFEARRAY *sa = fnSafeArrayCreateVector(VT_UNKNOWN, 0, 1);
            LONG idx = 0;
            fnSafeArrayPutElement(sa, &idx, (IUnknown *)f->trap);
            pVal->vt = VT_ARRAY | VT_UNKNOWN;
            pVal->parray = sa;
            return S_OK;
        }
        pVal->vt = VT_BSTR;
        pVal->bstrVal = fnSysAllocString(f->cls_name);
        return S_OK;
    }
    if (wcscmp(wszName, L"__GENUS") == 0) {
        pVal->vt = VT_I4;
        pVal->lVal = f->genus;
        return S_OK;
    }
    if (wcscmp(wszName, L"__PROPERTY_COUNT") == 0) {
        pVal->vt = VT_I4;
        pVal->lVal = f->prop_count;
        return S_OK;
    }
    if (wcscmp(wszName, L"Caption") == 0) {
        if (f->mode == 1) {
            SAFEARRAY *sa = fnSafeArrayCreateVector(VT_UNKNOWN, 0, 1);
            LONG idx = 0;
            fnSafeArrayPutElement(sa, &idx, (IUnknown *)f->trap);
            pVal->vt = VT_ARRAY | VT_UNKNOWN;
            pVal->parray = sa;
            return S_OK;
        }
        if (f->mode == 2) {
            pVal->vt = VT_BSTR;
            pVal->bstrVal = f->bad_bstr;
            return S_OK;
        }
        pVal->vt = VT_BSTR;
        pVal->bstrVal = fnSysAllocString(L"TestOS");
        return S_OK;
    }
    return WBEM_E_NOT_FOUND;
}

static IWbemClassObjectVtbl g_fw_vtbl = {
    fw_qi, fw_addref, fw_release,
    (void *)fw_stub0, /* GetQualifierSet */
    fw_get,
    (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0,
    (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0,
    (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0,
    (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0,
    (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0, (void *)fw_stub0,
    (void *)fw_stub0, (void *)fw_stub0
};

struct cmp_ctx {
    IWbemClassObject *co;
    IWbemClassObject *other;
    HRESULT hr;
};
static void call_compare_to(void *arg)
{
    struct cmp_ctx *c = (struct cmp_ctx *)arg;
    c->hr = IWbemClassObject_CompareTo(c->co, 0, c->other);
}

static void test_h44_csi_01_wmi_compareto(void)
{
    IWbemClassObject *co = NULL;
    HRESULT hr = fnCoCreateInstance(&CLSID_WbemClassObject_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemClassObject, (void **)&co);
    CHECK(SUCCEEDED(hr) && co != NULL, "CoCreateInstance(WbemClassObject) hr=0x%lx", (unsigned long)hr);
    if (!co) return;

    VARIANT v;
    memset(&v, 0, sizeof(v));
    v.vt = VT_BSTR;
    v.bstrVal = fnSysAllocString(L"TestOS");
    hr = IWbemClassObject_Put(co, L"Caption", 0, &v, CIM_STRING);
    fnSysFreeString(v.bstrVal);
    CHECK(SUCCEEDED(hr), "Put(Caption) hr=0x%lx", (unsigned long)hr);

    VARIANT vcls, vgen, vcnt;
    memset(&vcls, 0, sizeof(vcls));
    memset(&vgen, 0, sizeof(vgen));
    memset(&vcnt, 0, sizeof(vcnt));
    IWbemClassObject_Get(co, L"__CLASS", 0, &vcls, NULL, NULL);
    IWbemClassObject_Get(co, L"__GENUS", 0, &vgen, NULL, NULL);
    IWbemClassObject_Get(co, L"__PROPERTY_COUNT", 0, &vcnt, NULL, NULL);
    const WCHAR *cls_w = (vcls.vt == VT_BSTR && vcls.bstrVal) ? vcls.bstrVal : L"";
    LONG genus = (vgen.vt == VT_I4) ? vgen.lVal : 1;
    LONG pcnt = (vcnt.vt == VT_I4) ? vcnt.lVal : 1;

    /* 1a: SEH unwind in CompareTo __CLASS VariantClear(SafeArrayDestroy) -> must NOT double-destroy */
    TrapUnk trap = { &g_trap_vtbl, 10, 0, 1 };
    FakeWbemObj fake = { &g_fw_vtbl, 1, 0, &trap, NULL, pcnt, genus, cls_w };
    struct cmp_ctx ctx = { co, (IWbemClassObject *)&fake, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_compare_to, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "1a: expected SEH caught=1 code=0x%x got=%d 0x%lx",
          TEST_SEH_CODE, caught, (unsigned long)sn.code);
    CHECK(trap.release_calls == 1, "1a: expected single Release (no double-destroy), got %ld", (long)trap.release_calls);

    /* 1b: SEH unwind in CompareTo property-loop VariantClear (:4132) -> must NOT double-destroy */
    trap.refs = 10;
    trap.release_calls = 0;
    trap.throw_on_release = 1;
    fake.mode = 1;
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_compare_to, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "1b: expected SEH caught=1 got=%d 0x%lx", caught, (unsigned long)sn.code);
    CHECK(trap.release_calls == 1, "1b: expected single Release (no double-destroy), got %ld", (long)trap.release_calls);

    /* 1c: bstr_eq probes ov.bstrVal (page-straddling bogus BSTR whose payload is PAGE_NOACCESS) */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        /* Match length of L"TestOS" (6 chars = 12 bytes) in readable header before PAGE_NOACCESS payload */
        *(DWORD *)(pages + 4096 - 4) = 12;
        fake.mode = 2;
        fake.bad_bstr = (BSTR)(pages + 4096);
        hr = IWbemClassObject_CompareTo(co, 0, (IWbemClassObject *)&fake);
        CHECK(hr == WBEM_S_DIFFERENT, "1c: unmapped BSTR payload must return WBEM_S_DIFFERENT, got 0x%lx", (unsigned long)hr);

        /* Also test bstrVal whose (b - 4) header is unmapped (address 0x1000) */
        fake.bad_bstr = (BSTR)(uintptr_t)0x1000;
        hr = IWbemClassObject_CompareTo(co, 0, (IWbemClassObject *)&fake);
        CHECK(hr == WBEM_S_DIFFERENT, "1c2: unmapped BSTR ptr must return WBEM_S_DIFFERENT, got 0x%lx", (unsigned long)hr);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* 1d: Normal matching CompareTo returns WBEM_S_SAME */
    fake.mode = 3;
    hr = IWbemClassObject_CompareTo(co, 0, (IWbemClassObject *)&fake);
    CHECK(hr == WBEM_S_SAME, "1d: matching CompareTo expected WBEM_S_SAME, got 0x%lx", (unsigned long)hr);

    if (vcls.vt == VT_BSTR && vcls.bstrVal) fnSysFreeString(vcls.bstrVal);
    IWbemClassObject_Release(co);
}

/* =========================================================================
 * 2. H44-CSI-02: tt_winrt_iter_get_many & tt_winrt_vec_get_many
 * ========================================================================= */
static const GUID IID_ISpeechRecognizer_t =            { 0x0bc3c9cb, 0xc26a, 0x40f2, { 0xae,0xb5, 0x80,0x96,0xb2,0xe4,0x80,0x73 } };
static const GUID IID_IVector_SpeechRecConstraint_t =  { 0x2691d763, 0x561e, 0x5060, { 0xbb,0xc9, 0x7b,0x07,0x36,0x1a,0xcc,0x95 } };
static const GUID IID_IIterable_SpeechRecConstraint_t= { 0x88e6436c, 0x3253, 0x520b, { 0x9e,0xd8, 0xa6,0x3b,0x17,0x8c,0x44,0xa2 } };
static const GUID IID_IStorageFolderStatics_t =        { 0x08f327ff, 0x85d5, 0x48b9, { 0xae,0xe9, 0x28,0x51,0x1e,0x33,0x9f,0x9f } };
static const GUID IID_IStorageFolder_t =               { 0x72d1cb78, 0xb3ef, 0x4f75, { 0xa8,0x0b, 0x6f,0xd9,0xda,0xe2,0x94,0x4b } };

typedef struct IInsp_ IInsp_;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtbl;
struct IInsp_ { IInspVtbl *lpVtbl; };

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *get_CurrentLanguage)(void *, void **);
    HRESULT (WINAPI *get_Constraints)(void *, void **);
} ISpeechRecVtbl;
typedef struct { ISpeechRecVtbl *lpVtbl; } ISpeechRec;

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *SetAt)(void *, uint32_t, void *);
    HRESULT (WINAPI *InsertAt)(void *, uint32_t, void *);
    HRESULT (WINAPI *RemoveAt)(void *, uint32_t);
    HRESULT (WINAPI *Append)(void *, void *);
} IVecVtbl;
typedef struct { IVecVtbl *lpVtbl; } IVec;

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, void **, uint32_t *);
} IVecViewVtbl;
typedef struct { IVecViewVtbl *lpVtbl; } IVecView;

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *First)(void *, void **);
} IIterableVtbl;
typedef struct { IIterableVtbl *lpVtbl; } IIterable;

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *get_Current)(void *, void **);
    HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(void *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, void **, uint32_t *);
} IIterVtbl;
typedef struct { IIterVtbl *lpVtbl; } IIter;

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *GetFolderFromPathAsync)(void *, HSTRING_t, void **);
} IStorageFolderStaticsVtbl;
typedef struct { IStorageFolderStaticsVtbl *lpVtbl; } IStorageFolderStatics;

typedef struct {
    IInspVtbl base;
    void *pad[7];
    HRESULT (WINAPI *GetFilesAsync)(void *, void **);
} IStorageFolderVtbl;
typedef struct { IStorageFolderVtbl *lpVtbl; } IStorageFolder;

typedef struct {
    IInspVtbl base;
    void *put_Completed;
    void *get_Completed;
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpVtbl;
typedef struct { IAsyncOpVtbl *lpVtbl; } IAsyncOp;

typedef struct {
    IInspVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
    volatile LONG release_calls;
    /* Actions on AddRef */
    IInsp_ *release_target_on_addref;
    void *ro_page_on_addref;
    int throw_on_addref;
    /* Actions on Release */
    IInsp_ *release_target_on_release;
    void *ro_page_on_release;
    int throw_on_release;
} EvilInsp;

static HRESULT WINAPI evil_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    (void)riid;
    *ppv = This;
    InterlockedIncrement(&((EvilInsp *)This)->refs);
    return S_OK;
}
static ULONG WINAPI evil_addref(void *This)
{
    EvilInsp *e = (EvilInsp *)This;
    InterlockedIncrement(&e->addref_calls);
    LONG r = InterlockedIncrement(&e->refs);
    if (e->release_target_on_addref) {
        IInsp_ *t = e->release_target_on_addref;
        e->release_target_on_addref = NULL;
        t->lpVtbl->Release(t);
    }
    if (e->ro_page_on_addref) {
        DWORD oldp = 0;
        void *p = e->ro_page_on_addref;
        e->ro_page_on_addref = NULL;
        VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
    }
    if (e->throw_on_addref) {
        e->throw_on_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static ULONG WINAPI evil_release(void *This)
{
    EvilInsp *e = (EvilInsp *)This;
    InterlockedIncrement(&e->release_calls);
    LONG r = InterlockedDecrement(&e->refs);
    if (e->release_target_on_release) {
        IInsp_ *t = e->release_target_on_release;
        e->release_target_on_release = NULL;
        t->lpVtbl->Release(t);
    }
    if (e->ro_page_on_release) {
        DWORD oldp = 0;
        void *p = e->ro_page_on_release;
        e->ro_page_on_release = NULL;
        VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
    }
    if (e->throw_on_release) {
        e->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI evil_getiids(void *This, ULONG *c, GUID **g) { (void)This; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI evil_getrcn(void *This, HSTRING_t *s) { (void)This; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI evil_gettl(void *This, int *l) { (void)This; if (l) *l = 0; return S_OK; }
static IInspVtbl g_evil_vtbl = { evil_qi, evil_addref, evil_release, evil_getiids, evil_getrcn, evil_gettl };

struct iter_gm_ctx {
    IIter *it;
    uint32_t cap;
    void **out;
    uint32_t *actual;
    HRESULT hr;
};
static void call_iter_getmany(void *arg)
{
    struct iter_gm_ctx *c = (struct iter_gm_ctx *)arg;
    c->hr = c->it->lpVtbl->GetMany(c->it, c->cap, c->out, c->actual);
}

struct vec_gm_ctx {
    IVecView *vv;
    uint32_t start;
    uint32_t cap;
    void **out;
    uint32_t *actual;
    HRESULT hr;
};
static void call_vec_getmany(void *arg)
{
    struct vec_gm_ctx *c = (struct vec_gm_ctx *)arg;
    c->hr = c->vv->lpVtbl->GetMany(c->vv, c->start, c->cap, c->out, c->actual);
}

static void test_h44_csi_02_getmany(void)
{
    HSTRING_t cls = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
    IInsp_ *raw = NULL;
    HRESULT hr = fnRoActivateInstance(cls, (void **)&raw);
    fnWindowsDeleteString(cls);
    CHECK(SUCCEEDED(hr) && raw != NULL, "RoActivateInstance(SpeechRecognizer) hr=0x%lx", (unsigned long)hr);
    if (!raw) return;

    ISpeechRec *rec = NULL;
    hr = raw->lpVtbl->QI(raw, &IID_ISpeechRecognizer_t, (void **)&rec);
    raw->lpVtbl->Release(raw);
    CHECK(SUCCEEDED(hr) && rec != NULL, "QI(ISpeechRecognizer) hr=0x%lx", (unsigned long)hr);
    if (!rec) return;

    IInsp_ *c_raw = NULL;
    hr = rec->lpVtbl->get_Constraints(rec, (void **)&c_raw);
    CHECK(SUCCEEDED(hr) && c_raw != NULL, "get_Constraints hr=0x%lx", (unsigned long)hr);
    IVec *vec = NULL;
    if (c_raw) {
        hr = c_raw->lpVtbl->QI(c_raw, &IID_IVector_SpeechRecConstraint_t, (void **)&vec);
        c_raw->lpVtbl->Release(c_raw);
    }
    CHECK(SUCCEEDED(hr) && vec != NULL, "QI(IVector_SpeechRecConstraint) hr=0x%lx", (unsigned long)hr);
    if (!vec) { rec->lpVtbl->base.Release(rec); return; }

    EvilInsp item0 = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
    EvilInsp item1 = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
    CHECK(SUCCEEDED(vec->lpVtbl->Append(vec, &item0)), "Append item0");
    CHECK(SUCCEEDED(vec->lpVtbl->Append(vec, &item1)), "Append item1");

    /* 2a: Invalid out returns E_POINTER and zeroes *actual per WinRT GetMany ABI */
    IVecView *vv = NULL;
    CHECK(SUCCEEDED(vec->lpVtbl->GetView(vec, (void **)&vv)) && vv, "GetView 2a");
    IIterable *itable = NULL;
    CHECK(SUCCEEDED(vv->lpVtbl->base.QI(vv, &IID_IIterable_SpeechRecConstraint_t, (void **)&itable)) && itable, "QI IIterable");
    IIter *it = NULL;
    CHECK(SUCCEEDED(itable->lpVtbl->First(itable, (void **)&it)) && it, "First 2a");

    uint32_t actual = 0xDEADBEEFu;
    hr = vv->lpVtbl->GetMany(vv, 0, 2, NULL, &actual);
    CHECK(hr == E_POINTER && actual == 0u, "2a vec: hr=0x%lx actual=0x%x", (unsigned long)hr, actual);
    actual = 0xDEADBEEFu;
    hr = it->lpVtbl->GetMany(it, 2, NULL, &actual);
    CHECK(hr == E_POINTER && actual == 0u, "2a iter: hr=0x%lx actual=0x%x", (unsigned long)hr, actual);

    /* 2b: Re-entrant Release() inside AddRef() dropping LAST ref on iter & view (SelfPin) */
    void *out_buf[4] = { NULL, NULL, NULL, NULL };
    item0.release_target_on_addref = (IInsp_ *)it;
    hr = it->lpVtbl->GetMany(it, 2, out_buf, &actual);
    CHECK(hr == S_OK && actual == 2 && out_buf[0] == &item0 && out_buf[1] == &item1,
          "2b iter SelfPin: hr=0x%lx actual=%u", (unsigned long)hr, actual);
    ((IInsp_ *)out_buf[0])->lpVtbl->Release(out_buf[0]);
    ((IInsp_ *)out_buf[1])->lpVtbl->Release(out_buf[1]);
    /* it was already released inside AddRef! */

    itable->lpVtbl->base.Release(itable); /* vv now has refcount 1 */
    item0.release_target_on_addref = (IInsp_ *)vv;
    actual = 0;
    hr = vv->lpVtbl->GetMany(vv, 0, 2, out_buf, &actual);
    CHECK(hr == S_OK && actual == 2 && out_buf[0] == &item0 && out_buf[1] == &item1,
          "2b vec SelfPin: hr=0x%lx actual=%u", (unsigned long)hr, actual);
    ((IInsp_ *)out_buf[0])->lpVtbl->Release(out_buf[0]);
    ((IInsp_ *)out_buf[1])->lpVtbl->Release(out_buf[1]);
    /* vv was already released inside AddRef! */

    /* 2c: RW->RO flip of out during AddRef() -> E_POINTER, zero ref leak, cursor rollback */
    void *page_out = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *page_act = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page_out && page_act, "VirtualAlloc pages");
    CHECK(SUCCEEDED(vec->lpVtbl->GetView(vec, (void **)&vv)) && vv, "GetView 2c");
    CHECK(SUCCEEDED(vv->lpVtbl->base.QI(vv, &IID_IIterable_SpeechRecConstraint_t, (void **)&itable)) && itable, "QI IIterable 2c");
    CHECK(SUCCEEDED(itable->lpVtbl->First(itable, (void **)&it)) && it, "First 2c");

    LONG r0_before = item0.refs, r1_before = item1.refs;
    item1.ro_page_on_addref = page_out;
    *(uint32_t *)page_act = 0x11223344u;
    hr = it->lpVtbl->GetMany(it, 2, (void **)page_out, (uint32_t *)page_act);
    CHECK(hr == E_POINTER, "2c iter RW->RO out: expected E_POINTER, got 0x%lx", (unsigned long)hr);
    CHECK(item0.refs == r0_before && item1.refs == r1_before,
          "2c iter RW->RO ref leak: r0 %ld->%ld, r1 %ld->%ld", (long)r0_before, (long)item0.refs, (long)r1_before, (long)item1.refs);
    /* Verify cursor rolled back */
    actual = 0;
    hr = it->lpVtbl->GetMany(it, 2, out_buf, &actual);
    CHECK(hr == S_OK && actual == 2 && out_buf[0] == &item0 && out_buf[1] == &item1,
          "2c iter cursor rollback failed: hr=0x%lx actual=%u", (unsigned long)hr, actual);
    if (hr == S_OK && actual == 2) {
        ((IInsp_ *)out_buf[0])->lpVtbl->Release(out_buf[0]);
        ((IInsp_ *)out_buf[1])->lpVtbl->Release(out_buf[1]);
    }
    it->lpVtbl->base.Release(it);

    /* Same RW->RO test on vec view flipping actual page */
    DWORD oldp = 0;
    VirtualProtect(page_out, 4096, PAGE_READWRITE, &oldp);
    r0_before = item0.refs; r1_before = item1.refs;
    item1.ro_page_on_addref = page_act;
    hr = vv->lpVtbl->GetMany(vv, 0, 2, (void **)page_out, (uint32_t *)page_act);
    CHECK(hr == E_POINTER, "2c vec RW->RO actual: expected E_POINTER, got 0x%lx", (unsigned long)hr);
    CHECK(item0.refs == r0_before && item1.refs == r1_before,
          "2c vec RW->RO ref leak: r0 %ld->%ld, r1 %ld->%ld", (long)r0_before, (long)item0.refs, (long)r1_before, (long)item1.refs);
    VirtualProtect(page_act, 4096, PAGE_READWRITE, &oldp);

    /* 2d: SEH unwind during item1->AddRef() -> zero ref leak + cursor rollback */
    CHECK(SUCCEEDED(itable->lpVtbl->First(itable, (void **)&it)) && it, "First 2d");
    r0_before = item0.refs; r1_before = item1.refs;
    item1.throw_on_addref = 1;
    struct iter_gm_ctx ictx = { it, 2, out_buf, &actual, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_iter_getmany, &ictx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "2d iter SEH: caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    /* item1 incremented its own ref before raising, so item1.refs == r1_before + 1; item0 must be released back to r0_before! */
    CHECK(item0.refs == r0_before, "2d iter SEH leaked item0 ref: %ld != %ld", (long)item0.refs, (long)r0_before);
    actual = 0;
    hr = it->lpVtbl->GetMany(it, 2, out_buf, &actual);
    CHECK(hr == S_OK && actual == 2, "2d iter SEH cursor rollback failed: hr=0x%lx actual=%u", (unsigned long)hr, actual);
    if (hr == S_OK && actual == 2) {
        ((IInsp_ *)out_buf[0])->lpVtbl->Release(out_buf[0]);
        ((IInsp_ *)out_buf[1])->lpVtbl->Release(out_buf[1]);
    }
    it->lpVtbl->base.Release(it);

    r0_before = item0.refs;
    item1.throw_on_addref = 1;
    struct vec_gm_ctx vctx = { vv, 0, 2, out_buf, &actual, S_OK };
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(call_vec_getmany, &vctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "2d vec SEH: caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(item0.refs == r0_before, "2d vec SEH leaked item0 ref: %ld != %ld", (long)item0.refs, (long)r0_before);

    itable->lpVtbl->base.Release(itable);
    vv->lpVtbl->base.Release(vv);
    VirtualFree(page_out, 0, MEM_RELEASE);
    VirtualFree(page_act, 0, MEM_RELEASE);
    vec->lpVtbl->base.Release(vec);
    rec->lpVtbl->base.Release(rec);

    /* 2e: WsInspectableVecViewObj (windows_storage.cpp, bounds_err=true): E_BOUNDS must NOT memset out */
    HSTRING_t sf_cls = mk_hstr(L"Windows.Storage.StorageFolder");
    IStorageFolderStatics *sfs = NULL;
    hr = fnRoGetActivationFactory(sf_cls, &IID_IStorageFolderStatics_t, (void **)&sfs);
    fnWindowsDeleteString(sf_cls);
    CHECK(SUCCEEDED(hr) && sfs != NULL, "RoGetActivationFactory(StorageFolder) hr=0x%lx", (unsigned long)hr);
    if (sfs) {
        WCHAR tmpdir[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        size_t tlen = wcslen(tmpdir);
        if (tlen > 3 && tmpdir[tlen - 1] == L'\\') tmpdir[tlen - 1] = 0;
        HSTRING_t path_h = mk_hstr(tmpdir);
        IAsyncOp *op1 = NULL;
        hr = sfs->lpVtbl->GetFolderFromPathAsync(sfs, path_h, (void **)&op1);
        fnWindowsDeleteString(path_h);
        CHECK(SUCCEEDED(hr) && op1 != NULL, "GetFolderFromPathAsync hr=0x%lx", (unsigned long)hr);
        if (op1) {
            IInsp_ *f_raw = NULL;
            hr = op1->lpVtbl->GetResults(op1, (void **)&f_raw);
            op1->lpVtbl->base.Release(op1);
            IStorageFolder *folder = NULL;
            if (SUCCEEDED(hr) && f_raw) {
                hr = f_raw->lpVtbl->QI(f_raw, &IID_IStorageFolder_t, (void **)&folder);
                f_raw->lpVtbl->Release(f_raw);
            }
            CHECK(SUCCEEDED(hr) && folder != NULL, "QI(IStorageFolder) hr=0x%lx", (unsigned long)hr);
            if (folder) {
                IAsyncOp *op2 = NULL;
                hr = folder->lpVtbl->GetFilesAsync(folder, (void **)&op2);
                CHECK(SUCCEEDED(hr) && op2 != NULL, "GetFilesAsync hr=0x%lx", (unsigned long)hr);
                if (op2) {
                    IVecView *ws_vv = NULL;
                    hr = op2->lpVtbl->GetResults(op2, (void **)&ws_vv);
                    op2->lpVtbl->base.Release(op2);
                    CHECK(SUCCEEDED(hr) && ws_vv != NULL, "GetFilesAsync GetResults hr=0x%lx", (unsigned long)hr);
                    if (ws_vv) {
                        uint32_t sz = 0;
                        ws_vv->lpVtbl->get_Size(ws_vv, &sz);
                        void *sentinel = (void *)(uintptr_t)0x12345678u;
                        uint32_t ws_act = 0xCAFEBABEu;
                        hr = ws_vv->lpVtbl->GetMany(ws_vv, sz + 5, 1, &sentinel, &ws_act);
                        CHECK(hr == (HRESULT)0x8000000Bu && ws_act == 0 && sentinel == (void *)(uintptr_t)0x12345678u,
                              "2e ws E_BOUNDS must not memset out: hr=0x%lx act=%u sentinel=%p",
                              (unsigned long)hr, ws_act, sentinel);
                        ws_act = 0xABCD1234u;
                        hr = ws_vv->lpVtbl->GetMany(ws_vv, 0, 1, NULL, &ws_act);
                        CHECK(hr == E_POINTER && ws_act == 0u,
                              "2e ws NULL out must zero actual: hr=0x%lx act=0x%x", (unsigned long)hr, ws_act);
                        ws_vv->lpVtbl->base.Release(ws_vv);
                    }
                }
                folder->lpVtbl->base.Release(folder);
            }
        }
        sfs->lpVtbl->base.Release(sfs);
    }
}

/* =========================================================================
 * 3. H44-CSI-03: ObservableStringMapImpl::{Insert, Remove} & MediaTranscoder::ClearEffects
 * ========================================================================= */
static const GUID IID_IMap_HSTRING_IInspectable_t = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a,0x2c, 0x3b,0x95,0x39,0x50,0x6a,0xca } };
static const GUID IID_IMediaTranscoder_t =          { 0x190c99d2, 0xa0aa, 0x4d34, { 0x86,0xbc, 0xee,0xd1,0xb1,0x2c,0x2f,0x5b } };

typedef struct {
    IInspVtbl base;
    HRESULT (WINAPI *Lookup)(void *, HSTRING_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *HasKey)(void *, HSTRING_t, uint8_t *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *Insert)(void *, HSTRING_t, void *, uint8_t *);
    HRESULT (WINAPI *Remove)(void *, HSTRING_t);
    HRESULT (WINAPI *Clear)(void *);
} IMapVtbl;
typedef struct { IMapVtbl *lpVtbl; } IMap;

typedef struct {
    IInspVtbl base;
    void *pad[8]; /* TrimStartTime/StopTime/AlwaysReencode/HwAccel get/put */
    HRESULT (WINAPI *AddAudioEffect)(void *, HSTRING_t);
    HRESULT (WINAPI *AddAudioEffectWithSettings)(void *, HSTRING_t, uint8_t, void *);
    HRESULT (WINAPI *AddVideoEffect)(void *, HSTRING_t);
    HRESULT (WINAPI *AddVideoEffectWithSettings)(void *, HSTRING_t, uint8_t, void *);
    HRESULT (WINAPI *ClearEffects)(void *);
} IMediaTranscoderVtbl;
typedef struct { IMediaTranscoderVtbl *lpVtbl; } IMediaTranscoder;

static IMap *make_property_set(void)
{
    HSTRING_t cls = mk_hstr(L"Windows.Foundation.Collections.PropertySet");
    IInsp_ *raw = NULL;
    HRESULT hr = fnRoActivateInstance(cls, (void **)&raw);
    fnWindowsDeleteString(cls);
    if (FAILED(hr) || !raw) return NULL;
    IMap *m = NULL;
    hr = raw->lpVtbl->QI(raw, &IID_IMap_HSTRING_IInspectable_t, (void **)&m);
    raw->lpVtbl->Release(raw);
    return SUCCEEDED(hr) ? m : NULL;
}

static void call_clear_effects(void *arg)
{
    IMediaTranscoder *mt = (IMediaTranscoder *)arg;
    mt->lpVtbl->ClearEffects(mt);
}

static void test_h44_csi_03_map_and_transcoder(void)
{
    HSTRING_t k = mk_hstr(L"key1");

    /* 3a: PropertySet::Insert must NOT clobber *replaced on invalid value */
    IMap *m = make_property_set();
    CHECK(m != NULL, "make_property_set 3a");
    if (m) {
        uint8_t rep = 0x77;
        HRESULT hr = m->lpVtbl->Insert(m, k, (void *)(uintptr_t)0x1234, &rep);
        CHECK(hr == E_INVALIDARG && rep == 0x77, "3a invalid value clobbered replaced: hr=0x%lx rep=0x%x", (unsigned long)hr, rep);
        m->lpVtbl->base.Release(m);
    }

    /* 3b: PropertySet::Insert re-entrant Release() inside value->AddRef() dropping LAST ref on map (SelfPin) */
    m = make_property_set();
    CHECK(m != NULL, "make_property_set 3b");
    if (m) {
        EvilInsp val1 = { &g_evil_vtbl, 100, 0, 0, (IInsp_ *)m, NULL, 0, NULL, NULL, 0 };
        uint8_t rep = 0x55;
        HRESULT hr = m->lpVtbl->Insert(m, k, &val1, &rep);
        CHECK(hr == S_OK && rep == 0, "3b Insert SelfPin on AddRef: hr=0x%lx rep=%u", (unsigned long)hr, rep);
        /* m was released inside AddRef and destroyed cleanly at end of Insert -> val1 was also released! */
        CHECK(val1.refs == 100, "3b val1 refs after map destruction: %ld (expected 100)", (long)val1.refs);
    }

    /* 3c: PropertySet::Insert replace: old->Release() drops LAST ref on map AND flips replaced RW->RO */
    void *rep_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rep_page != NULL, "VirtualAlloc rep_page");
    m = make_property_set();
    CHECK(m != NULL, "make_property_set 3c");
    if (m && rep_page) {
        EvilInsp old_v = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
        EvilInsp new_v = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
        uint8_t rep = 0;
        CHECK(SUCCEEDED(m->lpVtbl->Insert(m, k, &old_v, &rep)) && rep == 0, "3c initial insert");
        old_v.release_target_on_release = (IInsp_ *)m;
        old_v.ro_page_on_release = rep_page;
        *(uint8_t *)rep_page = 0x33;
        HRESULT hr = m->lpVtbl->Insert(m, k, &new_v, (uint8_t *)rep_page);
        CHECK(hr == E_POINTER, "3c Insert RW->RO replaced: expected E_POINTER, got 0x%lx", (unsigned long)hr);
        /* m was destroyed on exit of Insert -> both old_v and new_v back to 100 */
        CHECK(old_v.refs == 100 && new_v.refs == 100, "3c refs old=%ld new=%ld", (long)old_v.refs, (long)new_v.refs);
    }

    /* 3c2: PropertySet::Insert: value->AddRef() flips replaced RW->RO -> E_POINTER, items_ unchanged, value released */
    if (rep_page) {
        DWORD oldp = 0;
        VirtualProtect(rep_page, 4096, PAGE_READWRITE, &oldp);
        m = make_property_set();
        CHECK(m != NULL, "make_property_set 3c2");
        if (m) {
            EvilInsp old_v = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
            EvilInsp new_v = { &g_evil_vtbl, 100, 0, 0, NULL, rep_page, 0, NULL, NULL, 0 };
            uint8_t rep = 0;
            CHECK(SUCCEEDED(m->lpVtbl->Insert(m, k, &old_v, &rep)) && rep == 0, "3c2 initial insert");
            HRESULT hr = m->lpVtbl->Insert(m, k, &new_v, (uint8_t *)rep_page);
            CHECK(hr == E_POINTER, "3c2 Insert AddRef RW->RO replaced: expected E_POINTER, got 0x%lx", (unsigned long)hr);
            CHECK(new_v.refs == 100 && old_v.refs == 101, "3c2 refs after rejected insert: new=%ld old=%ld",
                  (long)new_v.refs, (long)old_v.refs);
            void *got = NULL;
            CHECK(SUCCEEDED(m->lpVtbl->Lookup(m, k, &got)) && got == &old_v, "3c2 items_ must remain unchanged");
            if (got) ((IInsp_ *)got)->lpVtbl->Release(got);
            m->lpVtbl->base.Release(m);
            CHECK(old_v.refs == 100, "3c2 old_v refs after map release=%ld", (long)old_v.refs);
        }
        VirtualFree(rep_page, 0, MEM_RELEASE);
    }

    /* 3d: PropertySet::Remove re-entrant Release() inside old->Release() dropping LAST ref on map (SelfPin) */
    m = make_property_set();
    CHECK(m != NULL, "make_property_set 3d");
    if (m) {
        EvilInsp old_v = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
        uint8_t rep = 0;
        CHECK(SUCCEEDED(m->lpVtbl->Insert(m, k, &old_v, &rep)), "3d initial insert");
        old_v.release_target_on_release = (IInsp_ *)m;
        HRESULT hr = m->lpVtbl->Remove(m, k);
        CHECK(hr == S_OK, "3d Remove SelfPin: hr=0x%lx", (unsigned long)hr);
        CHECK(old_v.refs == 100, "3d old_v refs=%ld", (long)old_v.refs);
    }

    fnWindowsDeleteString(k);

    /* 3e: MediaTranscoder::ClearEffects SEH unwind drains remaining audio + video effects back-to-front */
    HSTRING_t mt_cls = mk_hstr(L"Windows.Media.Transcoding.MediaTranscoder");
    IInsp_ *mt_raw = NULL;
    HRESULT hr = fnRoActivateInstance(mt_cls, (void **)&mt_raw);
    fnWindowsDeleteString(mt_cls);
    CHECK(SUCCEEDED(hr) && mt_raw != NULL, "RoActivateInstance(MediaTranscoder) hr=0x%lx", (unsigned long)hr);
    if (mt_raw) {
        IMediaTranscoder *mt = NULL;
        hr = mt_raw->lpVtbl->QI(mt_raw, &IID_IMediaTranscoder_t, (void **)&mt);
        mt_raw->lpVtbl->Release(mt_raw);
        CHECK(SUCCEEDED(hr) && mt != NULL, "QI(IMediaTranscoder) hr=0x%lx", (unsigned long)hr);
        if (mt) {
            HSTRING_t eid = mk_hstr(L"TestEffect");
            EvilInsp cfg_a1 = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
            EvilInsp cfg_a2 = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
            EvilInsp cfg_v1 = { &g_evil_vtbl, 100, 0, 0, NULL, NULL, 0, NULL, NULL, 0 };
            CHECK(SUCCEEDED(mt->lpVtbl->AddAudioEffectWithSettings(mt, eid, 1, &cfg_a1)), "AddAudioEffect 1");
            CHECK(SUCCEEDED(mt->lpVtbl->AddAudioEffectWithSettings(mt, eid, 1, &cfg_a2)), "AddAudioEffect 2");
            CHECK(SUCCEEDED(mt->lpVtbl->AddVideoEffectWithSettings(mt, eid, 1, &cfg_v1)), "AddVideoEffect 1");
            fnWindowsDeleteString(eid);

            /* Drained back-to-front: cfg_a2 is popped first and throws SEH -> unwind must still release cfg_a1 and cfg_v1! */
            cfg_a2.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_clear_effects, mt, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "3e ClearEffects SEH: caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(cfg_a2.release_calls == 1 && cfg_a2.refs == 100, "3e cfg_a2 rels=%ld refs=%ld", (long)cfg_a2.release_calls, (long)cfg_a2.refs);
            CHECK(cfg_a1.release_calls == 1 && cfg_a1.refs == 100, "3e cfg_a1 must be drained on SEH unwind: rels=%ld refs=%ld", (long)cfg_a1.release_calls, (long)cfg_a1.refs);
            CHECK(cfg_v1.release_calls == 1 && cfg_v1.refs == 100, "3e cfg_v1 must be drained on SEH unwind: rels=%ld refs=%ld", (long)cfg_v1.release_calls, (long)cfg_v1.refs);

            mt->lpVtbl->base.Release(mt);
        }
    }
}

int main(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE oleaut = LoadLibraryA("oleaut32.dll");
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(ole32 && oleaut && combase, "LoadLibrary ole32/oleaut32/combase");
    if (!ole32 || !oleaut || !combase) return 1;

    fnCoInitializeEx = (pCoInitializeEx)GetProcAddress(ole32, "CoInitializeEx");
    fnCoCreateInstance = (pCoCreateInstance)GetProcAddress(ole32, "CoCreateInstance");
    fnSysAllocString = (pSysAllocString)GetProcAddress(oleaut, "SysAllocString");
    fnSysFreeString = (pSysFreeString)GetProcAddress(oleaut, "SysFreeString");
    fnSafeArrayCreateVector = (pSafeArrayCreateVector)GetProcAddress(oleaut, "SafeArrayCreateVector");
    fnSafeArrayPutElement = (pSafeArrayPutElement)GetProcAddress(oleaut, "SafeArrayPutElement");
    fnSafeArrayDestroy = (pSafeArrayDestroy)GetProcAddress(oleaut, "SafeArrayDestroy");

    fnRoInitialize = (pRoInitialize)GetProcAddress(combase, "RoInitialize");
    fnRoActivateInstance = (pRoActivateInstance)GetProcAddress(combase, "RoActivateInstance");
    fnRoGetActivationFactory = (pRoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    fnWindowsCreateString = (pWindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    fnWindowsDeleteString = (pWindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");

    fnCoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (fnRoInitialize) fnRoInitialize(1 /* RO_INIT_MULTITHREADED */);

    test_h44_csi_01_wmi_compareto();
    test_h44_csi_02_getmany();
    test_h44_csi_03_map_and_transcoder();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H44_P0_CSI_WMI_WINRT_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H44_P0_CSI_WMI_WINRT_1440 OK\n");
    return 0;
}
