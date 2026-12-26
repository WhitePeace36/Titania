/*
 * Hunt-14 Priority #5A — OLEAUT32 & PROPSYS regression tests:
 *   H14J-1  [P0] src/oleaut32.cpp:         tt_VarBstrCat unsigned underflow -> 4 GiB heap OOB
 *   H14J-3  [P1] src/propsys.cpp:          PropertyChangeArrayImpl unpinned this UAF & has_key/GetAt SEH leak
 *   H14J-6  [P1] src/oleaut32_record.cpp:  RecordInfo::RecordCopy raw memcpy aliasing on SEH unwind
 *   H14J-8  [P1] src/propsys.cpp:          MemoryPropertyStore lock-held pv_copy + register/unregister_schema_impl unprobed pszPath
 *   H14J-10 [P1] oleaut32*.cpp (#9-#13):   Dirty *out released/cleared/invoked on FAILED(hr)
 *   H14J-13 [P1] src/oleaut32_typelib.cpp: tt_DispCallFunc NX target + tt::AppCall + SEH vector leak
 *   H14J-15 [P1] src/oleaut32_ext.cpp:     FontPoint::SinkBox::unpin & OleCreatePropertyFrameIndirect bare Release
 *   H14J-32 [P2] src/oleaut32_typelib.cpp: BaseCall::base_depth SEH wedge + base ITypeInfo/ITypeComp ref leak
 *   H14J-33 [P2] src/oleaut32_typelib.cpp: each_oa_interface / register_typelib cap, probes, SEH cleanup
 *   H14J-34 [P2] src/propsys.cpp:          PSPropertyBag_ReadStr / ReadStrAlloc unprobed v.pwszVal
 *   H14J-37 [P2] oleaut32*.cpp & propsys:  Residual SEH unwind leaks across AppCall
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oaidl.h>
#include <ocidl.h>
#include <olectl.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE01440A1u

/* ---- Dual-arch true SEH helper (Phase-2 RtlUnwindEx / RtlUnwind) ---- */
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

static void *g_noaccess = NULL;
static unsigned char *g_rw_data = NULL;

/* ---- Local GUIDs & minimal propsys COM layouts ---- */
static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDispatch = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ITypeInfo = { 0x00020401, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ITypeLib = { 0x00020402, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPropertyBag = { 0x55272A00, 0x42CB, 0x11CE, { 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51 } };
static const GUID kIID_IPersistPropertyBag = { 0x37D84F60, 0x42CB, 0x11CE, { 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51 } };
static const GUID kIID_IFont = { 0xBEF6E002, 0xA874, 0x101A, { 0x8B, 0xBA, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB } };
static const GUID kIID_IPicture = { 0x7BF80980, 0xBF32, 0x101A, { 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB } };
static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IConnectionPointContainer = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID kIID_IPropertyNotifySink = { 0x9BFBBC02, 0xEFF1, 0x101A, { 0x84, 0xED, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID kIID_IFontEventsDisp = { 0x4EF6100A, 0xAF88, 0x11D0, { 0x98, 0x46, 0x00, 0xC0, 0x4F, 0xC2, 0x99, 0x93 } };
static const GUID kIID_IPropertyPage = { 0xB196B28D, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID kIID_IPropertyStore = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
static const GUID kIID_IPropertyStoreCache = { 0x3017056D, 0x9A91, 0x4E90, { 0x93, 0x7D, 0x74, 0x6C, 0x72, 0xAB, 0xBF, 0x4F } };
static const GUID kIID_INamedPropertyStore = { 0x71604B0F, 0x97B0, 0x4764, { 0x85, 0x77, 0x2F, 0x13, 0xE9, 0x8A, 0x14, 0x22 } };
static const GUID kIID_IPropertySystem = { 0xCA724E8A, 0xC3E6, 0x442B, { 0x88, 0xA4, 0x6F, 0xB0, 0xDB, 0x80, 0x35, 0xA3 } };
static const GUID kIID_IPropertyStoreFactory = { 0xBC110B6D, 0x57E8, 0x4148, { 0xA9, 0xC6, 0x91, 0x01, 0x5A, 0xB2, 0xF3, 0xA5 } };
static const GUID kIID_ICreateObject = { 0x75121952, 0xE0D0, 0x43E5, { 0x93, 0x80, 0x1D, 0x80, 0x48, 0x3A, 0xCF, 0x72 } };
static const GUID kIID_IPropertyChange = { 0xF917BC8A, 0x1BBA, 0x4478, { 0xA2, 0x45, 0x1B, 0xDE, 0x03, 0xEB, 0x94, 0x31 } };
static const GUID kIID_IPropertyChangeArray = { 0x380F5CAD, 0x1B5E, 0x42F2, { 0x80, 0x5D, 0x63, 0x7F, 0xD3, 0x92, 0xD3, 0x1E } };
static const GUID kIID_IPropertySetStorage = { 0x0000013A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPropertyDescription = { 0x6F79D558, 0x3E96, 0x4549, { 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14 } };

typedef struct PKEY_t { GUID fmtid; DWORD pid; } PKEY_t;

typedef struct IPropStore_t IPropStore_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropStore_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPropStore_t *);
    ULONG (WINAPI *Release)(IPropStore_t *);
    HRESULT (WINAPI *GetCount)(IPropStore_t *, DWORD *);
    HRESULT (WINAPI *GetAt)(IPropStore_t *, DWORD, PKEY_t *);
    HRESULT (WINAPI *GetValue)(IPropStore_t *, const PKEY_t *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(IPropStore_t *, const PKEY_t *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(IPropStore_t *);
    /* IPropertyStoreCache methods */
    HRESULT (WINAPI *GetState)(IPropStore_t *, const PKEY_t *, DWORD *);
    HRESULT (WINAPI *GetValueAndState)(IPropStore_t *, const PKEY_t *, PROPVARIANT *, DWORD *);
    HRESULT (WINAPI *SetState)(IPropStore_t *, const PKEY_t *, DWORD);
    HRESULT (WINAPI *SetValueAndState)(IPropStore_t *, const PKEY_t *, const PROPVARIANT *, DWORD);
} IPropStoreVtbl_t;
struct IPropStore_t { const IPropStoreVtbl_t *vt; };

typedef struct INamedPropStore_t INamedPropStore_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INamedPropStore_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(INamedPropStore_t *);
    ULONG (WINAPI *Release)(INamedPropStore_t *);
    HRESULT (WINAPI *GetNamedValue)(INamedPropStore_t *, LPCWSTR, PROPVARIANT *);
    HRESULT (WINAPI *SetNamedValue)(INamedPropStore_t *, LPCWSTR, const PROPVARIANT *);
    HRESULT (WINAPI *GetNameCount)(INamedPropStore_t *, DWORD *);
    HRESULT (WINAPI *GetNameAt)(INamedPropStore_t *, DWORD, BSTR *);
} INamedPropStoreVtbl_t;
struct INamedPropStore_t { const INamedPropStoreVtbl_t *vt; };

typedef struct IPropChange_t IPropChange_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropChange_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPropChange_t *);
    ULONG (WINAPI *Release)(IPropChange_t *);
    HRESULT (WINAPI *SetPropertyKey)(IPropChange_t *, const PKEY_t *);
    HRESULT (WINAPI *GetPropertyKey)(IPropChange_t *, PKEY_t *);
    HRESULT (WINAPI *ApplyToPropVariant)(IPropChange_t *, const PROPVARIANT *, PROPVARIANT *);
} IPropChangeVtbl_t;
struct IPropChange_t { const IPropChangeVtbl_t *vt; };

typedef struct IPropChangeArr_t IPropChangeArr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropChangeArr_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPropChangeArr_t *);
    ULONG (WINAPI *Release)(IPropChangeArr_t *);
    HRESULT (WINAPI *GetCount)(IPropChangeArr_t *, UINT *);
    HRESULT (WINAPI *GetAt)(IPropChangeArr_t *, UINT, REFIID, void **);
    HRESULT (WINAPI *InsertAt)(IPropChangeArr_t *, UINT, IPropChange_t *);
    HRESULT (WINAPI *Append)(IPropChangeArr_t *, IPropChange_t *);
    HRESULT (WINAPI *AppendOrReplace)(IPropChangeArr_t *, IPropChange_t *);
    HRESULT (WINAPI *RemoveAt)(IPropChangeArr_t *, UINT);
    HRESULT (WINAPI *IsKeyInArray)(IPropChangeArr_t *, const PKEY_t *);
} IPropChangeArrVtbl_t;
struct IPropChangeArr_t { const IPropChangeArrVtbl_t *vt; };

typedef struct IPropStoreFactory_t IPropStoreFactory_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropStoreFactory_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPropStoreFactory_t *);
    ULONG (WINAPI *Release)(IPropStoreFactory_t *);
    HRESULT (WINAPI *GetPropertyStore)(IPropStoreFactory_t *, DWORD, IUnknown *, REFIID, void **);
} IPropStoreFactoryVtbl_t;
struct IPropStoreFactory_t { const IPropStoreFactoryVtbl_t *vt; };

typedef struct ICreateObject_t ICreateObject_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICreateObject_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ICreateObject_t *);
    ULONG (WINAPI *Release)(ICreateObject_t *);
    HRESULT (WINAPI *CreateObject)(ICreateObject_t *, REFCLSID, IUnknown *, REFIID, void **);
} ICreateObjectVtbl_t;
struct ICreateObject_t { const ICreateObjectVtbl_t *vt; };

typedef struct IPropDesc_t IPropDesc_t;
typedef struct {
    void *slots[23];
} IPropDescVtbl_t;
struct IPropDesc_t { const IPropDescVtbl_t *vt; };

/* Propsys dynamic exports */
typedef HRESULT (WINAPI *pfn_PSCreateMemoryPropertyStore)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSCreatePropertyChangeArray)(const PKEY_t *, const DWORD *, const PROPVARIANT *, UINT, REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSRegisterPropertySchema)(LPCWSTR);
typedef HRESULT (WINAPI *pfn_PSUnregisterPropertySchema)(LPCWSTR);
typedef HRESULT (WINAPI *pfn_PSGetPropertySystem)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSCreatePropertyStoreFromObject)(IUnknown *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSFormatPropertyValue)(IPropStore_t *, IPropDesc_t *, DWORD, LPWSTR *);
typedef HRESULT (WINAPI *pfn_PSPropertyBag_ReadStr)(IPropertyBag *, LPCWSTR, LPWSTR, int);
typedef HRESULT (WINAPI *pfn_PSPropertyBag_ReadStrAlloc)(IPropertyBag *, LPCWSTR, LPWSTR *);
typedef HRESULT (WINAPI *pfn_OleCreatePropertyFrameIndirect)(LPOCPFIPARAMS);
typedef HRESULT (WINAPI *pfn_RegisterTypeLibForUser)(ITypeLib *, LPCOLESTR, LPCOLESTR);
typedef HRESULT (WINAPI *pfn_UnRegisterTypeLibForUser)(REFGUID, WORD, WORD, LCID, SYSKIND);

static pfn_PSCreateMemoryPropertyStore f_PSCreateMemoryPropertyStore;
static pfn_PSCreatePropertyChangeArray f_PSCreatePropertyChangeArray;
static pfn_PSRegisterPropertySchema f_PSRegisterPropertySchema;
static pfn_PSUnregisterPropertySchema f_PSUnregisterPropertySchema;
static pfn_PSGetPropertySystem f_PSGetPropertySystem;
static pfn_PSCreatePropertyStoreFromObject f_PSCreatePropertyStoreFromObject;
static pfn_PSFormatPropertyValue f_PSFormatPropertyValue;
static pfn_PSPropertyBag_ReadStr f_PSPropertyBag_ReadStr;
static pfn_PSPropertyBag_ReadStrAlloc f_PSPropertyBag_ReadStrAlloc;
static pfn_OleCreatePropertyFrameIndirect f_OleCreatePropertyFrameIndirect;
static pfn_RegisterTypeLibForUser f_RegisterTypeLibForUser;
static pfn_UnRegisterTypeLibForUser f_UnRegisterTypeLibForUser;

/* ---- Generic sentinel IUnknown ---- */
typedef struct SentinelUnk SentinelUnk;
struct SentinelUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    int seh_on_addref_nth;
    int seh_on_release_nth;
    void (*on_addref)(SentinelUnk *);
    void *ctx;
};
static HRESULT WINAPI sent_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &kIID_IUnknown)) {
        InterlockedIncrement(&((SentinelUnk *)This)->addrefs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sent_addref(IUnknown *This)
{
    SentinelUnk *s = (SentinelUnk *)This;
    LONG n = InterlockedIncrement(&s->addrefs);
    if (s->seh_on_addref_nth && n == s->seh_on_addref_nth) {
        InterlockedDecrement(&s->addrefs);
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (s->on_addref) s->on_addref(s);
    return (ULONG)n;
}
static ULONG WINAPI sent_release(IUnknown *This)
{
    SentinelUnk *s = (SentinelUnk *)This;
    LONG n = InterlockedIncrement(&s->releases);
    if (s->seh_on_release_nth && n == s->seh_on_release_nth)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 1;
}
static const IUnknownVtbl g_sent_vt = { sent_qi, sent_addref, sent_release };

/* ================================================================== 1. H14J-1 */
struct h14j1_ctx { BSTR a; BSTR b; BSTR out; HRESULT hr; };
static void h14j1_call(void *p)
{
    struct h14j1_ctx *c = (struct h14j1_ctx *)p;
    c->hr = VarBstrCat(c->a, c->b, &c->out);
}
static void test_h14j1_varbstrcat(void)
{
    unsigned char fake[32];
    memset(fake, 0, sizeof fake);
    DWORD len = 0xFFFFFFF2u;
    memcpy(fake, &len, 4);
    BSTR a = (BSTR)(fake + 4);
    BSTR b = SysAllocString(L"12345678"); /* 16 bytes -> 0xFFFFFFF0 - 0xFFFFFFF2 wraps to 0xFFFFFFFE */
    struct h14j1_ctx ctx = { a, b, (BSTR)0x1, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(h14j1_call, &ctx, &sn);
    CHECK(!caught && ctx.hr == E_OUTOFMEMORY, "H14J-1: ba=0xFFFFFFF2 caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);

    len = 0xFFFFFFFFu;
    memcpy(fake, &len, 4);
    ctx.hr = S_OK;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(h14j1_call, &ctx, &sn);
    CHECK(!caught && ctx.hr == E_OUTOFMEMORY, "H14J-1: ba=0xFFFFFFFF caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);

    BSTR n1 = SysAllocString(L"foo");
    BSTR n2 = SysAllocString(L"bar");
    BSTR out = NULL;
    HRESULT hr = VarBstrCat(n1, n2, &out);
    CHECK(hr == S_OK && out && wcscmp(out, L"foobar") == 0, "H14J-1: normal concat hr=0x%08lx", (unsigned long)hr);
    SysFreeString(out); SysFreeString(n1); SysFreeString(n2); SysFreeString(b);
}

/* ================================================================== 2. H14J-3 */
typedef struct FakePropChange {
    const IPropChangeVtbl_t *vt;
    volatile LONG addrefs;
    volatile LONG releases;
    PKEY_t key;
    IPropChangeArr_t *drop_arr;
    int drop_on_addref;
    int drop_on_getkey;
    int seh_on_qi;
    int seh_on_getkey;
} FakePropChange;
static HRESULT WINAPI fpc_qi(IPropChange_t *This, REFIID riid, void **ppv)
{
    FakePropChange *f = (FakePropChange *)This;
    if (f->seh_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IPropertyChange)) {
        InterlockedIncrement(&f->addrefs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fpc_addref(IPropChange_t *This)
{
    FakePropChange *f = (FakePropChange *)This;
    LONG n = InterlockedIncrement(&f->addrefs);
    if (f->drop_on_addref && f->drop_arr) {
        IPropChangeArr_t *a = f->drop_arr;
        f->drop_arr = NULL;
        a->vt->Release(a);
    }
    return (ULONG)n;
}
static ULONG WINAPI fpc_release(IPropChange_t *This)
{
    FakePropChange *f = (FakePropChange *)This;
    InterlockedIncrement(&f->releases);
    return 1;
}
static HRESULT WINAPI fpc_setkey(IPropChange_t *This, const PKEY_t *k) { ((FakePropChange *)This)->key = *k; return S_OK; }
static HRESULT WINAPI fpc_getkey(IPropChange_t *This, PKEY_t *k)
{
    FakePropChange *f = (FakePropChange *)This;
    if (f->seh_on_getkey) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (f->drop_on_getkey && f->drop_arr) {
        IPropChangeArr_t *a = f->drop_arr;
        f->drop_arr = NULL;
        a->vt->Release(a);
    }
    *k = f->key;
    return S_OK;
}
static HRESULT WINAPI fpc_apply(IPropChange_t *This, const PROPVARIANT *in, PROPVARIANT *out)
{
    (void)This; (void)in; memset(out, 0, sizeof *out); return S_OK;
}
static const IPropChangeVtbl_t g_fpc_vt = { fpc_qi, fpc_addref, fpc_release, fpc_setkey, fpc_getkey, fpc_apply };

struct h14j3_ctx { IPropChangeArr_t *arr; PKEY_t key; };
static void h14j3_getat(void *p)
{
    struct h14j3_ctx *c = (struct h14j3_ctx *)p;
    void *o = NULL;
    c->arr->vt->GetAt(c->arr, 0, &kIID_IUnknown, &o);
}
static void h14j3_iskey(void *p)
{
    struct h14j3_ctx *c = (struct h14j3_ctx *)p;
    c->arr->vt->IsKeyInArray(c->arr, &c->key);
}
static void test_h14j3_propchange_array(void)
{
    if (!f_PSCreatePropertyChangeArray) { CHECK(0, "PSCreatePropertyChangeArray missing"); return; }
    PKEY_t k1 = { { 0x11111111, 0, 0, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 10 };

    /* Self-destruction UAF during Append */
    IPropChangeArr_t *arr = NULL;
    HRESULT hr = f_PSCreatePropertyChangeArray(NULL, NULL, NULL, 0, &kIID_IPropertyChangeArray, (void **)&arr);
    CHECK(hr == S_OK && arr, "H14J-3: create arr1");
    if (arr) {
        FakePropChange pc = { &g_fpc_vt, 0, 0, k1, arr, 1, 0, 0, 0 };
        hr = arr->vt->Append(arr, (IPropChange_t *)&pc);
        CHECK(hr == S_OK && pc.addrefs == 1 && pc.releases == 1,
              "H14J-3: Append self-destruct hr=0x%08lx a=%ld r=%ld", (unsigned long)hr, pc.addrefs, pc.releases);
    }

    /* Self-destruction UAF during AppendOrReplace */
    arr = NULL;
    hr = f_PSCreatePropertyChangeArray(NULL, NULL, NULL, 0, &kIID_IPropertyChangeArray, (void **)&arr);
    CHECK(hr == S_OK && arr, "H14J-3: create arr2");
    if (arr) {
        FakePropChange pc = { &g_fpc_vt, 0, 0, k1, arr, 0, 1, 0, 0 };
        hr = arr->vt->AppendOrReplace(arr, (IPropChange_t *)&pc);
        CHECK(hr == S_OK && pc.addrefs == 1 && pc.releases == 1,
              "H14J-3: AppendOrReplace self-destruct hr=0x%08lx a=%ld r=%ld", (unsigned long)hr, pc.addrefs, pc.releases);
    }

    /* SEH unwind ref leaks in GetAt & has_key (IsKeyInArray) */
    arr = NULL;
    hr = f_PSCreatePropertyChangeArray(NULL, NULL, NULL, 0, &kIID_IPropertyChangeArray, (void **)&arr);
    CHECK(hr == S_OK && arr, "H14J-3: create arr3");
    if (arr) {
        FakePropChange pc = { &g_fpc_vt, 0, 0, k1, NULL, 0, 0, 0, 0 };
        hr = arr->vt->Append(arr, (IPropChange_t *)&pc);
        CHECK(hr == S_OK && pc.addrefs == 1 && pc.releases == 0, "H14J-3: append baseline");

        pc.seh_on_qi = 1;
        struct h14j3_ctx ctx = { arr, k1 };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(h14j3_getat, &ctx, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-3: GetAt SEH caught=%d", caught);
        CHECK(pc.addrefs - pc.releases == 1, "H14J-3: GetAt SEH leaked ref (a=%ld r=%ld)", pc.addrefs, pc.releases);

        pc.seh_on_qi = 0;
        pc.seh_on_getkey = 1;
        sn.asked = 0; sn.code = 0;
        caught = seh_call(h14j3_iskey, &ctx, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-3: IsKeyInArray SEH caught=%d", caught);
        CHECK(pc.addrefs - pc.releases == 1, "H14J-3: has_key SEH leaked ref (a=%ld r=%ld)", pc.addrefs, pc.releases);

        pc.seh_on_getkey = 0;
        arr->vt->Release(arr);
        CHECK(pc.addrefs == pc.releases, "H14J-3: final balanced refs a=%ld r=%ld", pc.addrefs, pc.releases);
    }
}

/* ================================================================== 3. H14J-6 */
typedef struct MyRec {
    IUnknown *u;
    BSTR s;
} MyRec;

struct h14j6_ctx { IRecordInfo *ri; MyRec *src; MyRec *dst; };
static void h14j6_copy(void *p)
{
    struct h14j6_ctx *c = (struct h14j6_ctx *)p;
    IRecordInfo_RecordCopy(c->ri, c->src, c->dst);
}
static void test_h14j6_recordcopy_seh(void)
{
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%s\\h14j6_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl);
    CHECK(hr == S_OK && ctl, "H14J-6: CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;
    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyRec", TKIND_RECORD, &cti);
    CHECK(hr == S_OK && cti, "H14J-6: CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        static const GUID kRecGuid = { 0x66141440, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        ICreateTypeInfo_SetGuid(cti, &kRecGuid);
        VARDESC v0, v1;
        memset(&v0, 0, sizeof v0);
        v0.memid = 0; v0.varkind = VAR_PERINSTANCE; v0.oInst = offsetof(MyRec, u);
        v0.elemdescVar.tdesc.vt = VT_UNKNOWN;
        ICreateTypeInfo_AddVarDesc(cti, 0, &v0);
        ICreateTypeInfo_SetVarName(cti, 0, (LPOLESTR)L"u");
        memset(&v1, 0, sizeof v1);
        v1.memid = 1; v1.varkind = VAR_PERINSTANCE; v1.oInst = offsetof(MyRec, s);
        v1.elemdescVar.tdesc.vt = VT_BSTR;
        ICreateTypeInfo_AddVarDesc(cti, 1, &v1);
        ICreateTypeInfo_SetVarName(cti, 1, (LPOLESTR)L"s");
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }
    hr = ICreateTypeLib2_SaveAllChanges(ctl);
    ICreateTypeLib2_Release(ctl);
    CHECK(hr == S_OK, "H14J-6: SaveAllChanges hr=0x%08lx", (unsigned long)hr);

    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlbpath, REGKIND_NONE, &tl);
    CHECK(hr == S_OK && tl, "H14J-6: LoadTypeLibEx hr=0x%08lx", (unsigned long)hr);
    if (tl) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(hr == S_OK && ti, "H14J-6: GetTypeInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            IRecordInfo *ri = NULL;
            hr = GetRecordInfoFromTypeInfo(ti, &ri);
            CHECK(hr == S_OK && ri, "H14J-6: GetRecordInfoFromTypeInfo hr=0x%08lx", (unsigned long)hr);
            if (ri) {
                SentinelUnk unk = { &g_sent_vt, 1, 0, 2, 0, NULL, NULL }; /* raise SEH on AddRef #2 */
                MyRec src = { (IUnknown *)&unk, SysAllocString(L"owned_bstr") };
                MyRec dst = { NULL, NULL };
                struct h14j6_ctx ctx = { ri, &src, &dst };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(h14j6_copy, &ctx, &sn);
                CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-6: RecordCopy SEH caught=%d", caught);
                CHECK(dst.u == NULL && dst.s == NULL, "H14J-6: dst aliased src after SEH (u=%p s=%p)", (void *)dst.u, (void *)dst.s);
                /* Clearing dst must NOT touch src's live IUnknown or BSTR */
                IRecordInfo_RecordClear(ri, &dst);
                CHECK(unk.releases == 0, "H14J-6: RecordClear(dst) released src's unk (releases=%ld)", unk.releases);
                CHECK(wcscmp(src.s, L"owned_bstr") == 0, "H14J-6: src BSTR corrupted");
                IRecordInfo_RecordClear(ri, &src);
                CHECK(unk.releases == 1, "H14J-6: RecordClear(src) releases=%ld", unk.releases);
                IRecordInfo_Release(ri);
            }
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlbpath);
}

/* ================================================================== 4. H14J-8 */
struct h14j8_ctx {
    IPropStore_t *ps;
    INamedPropStore_t *nps;
    PKEY_t key;
    int mode; /* 0=GetValue, 1=GetValueAndState, 2=GetNamedValue */
};
static void h14j8_call(void *p)
{
    struct h14j8_ctx *c = (struct h14j8_ctx *)p;
    PROPVARIANT out;
    memset(&out, 0, sizeof out);
    DWORD st = 0;
    if (c->mode == 0) c->ps->vt->GetValue(c->ps, &c->key, &out);
    else if (c->mode == 1) c->ps->vt->GetValueAndState(c->ps, &c->key, &out, &st);
    else c->nps->vt->GetNamedValue(c->nps, L"k", &out);
}
static DWORD WINAPI h14j8_probe_lock_thread(LPVOID p)
{
    IPropStore_t *ps = (IPropStore_t *)p;
    DWORD cnt = 0;
    ps->vt->GetCount(ps, &cnt);
    return cnt;
}
struct h14j8_reent_ctx { IPropStore_t *ps; PKEY_t key; volatile LONG done; };
static void h14j8_reent_cb(SentinelUnk *s)
{
    struct h14j8_reent_ctx *rc = (struct h14j8_reent_ctx *)s->ctx;
    if (s->addrefs == 2) {
        PROPVARIANT v2; memset(&v2, 0, sizeof v2);
        v2.vt = VT_UI4; v2.ulVal = 99;
        if (rc->ps->vt->SetValue(rc->ps, &rc->key, &v2) == S_OK)
            InterlockedIncrement(&rc->done);
    }
}
static DWORD WINAPI h14j8_reent_thread(LPVOID p)
{
    struct h14j8_reent_ctx *rc = (struct h14j8_reent_ctx *)p;
    PROPVARIANT out; memset(&out, 0, sizeof out);
    HRESULT hr = rc->ps->vt->GetValue(rc->ps, &rc->key, &out);
    if (hr == S_OK) PropVariantClear(&out);
    return (DWORD)hr;
}
static void test_h14j8_propsys_locks(void)
{
    if (!f_PSCreateMemoryPropertyStore || !f_PSRegisterPropertySchema || !f_PSUnregisterPropertySchema) {
        CHECK(0, "H14J-8: propsys fns missing"); return;
    }
    PKEY_t key = { { 0x88141440, 0, 0, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 2 };

    /* A1: SEH during pv_copy in GetValue, GetValueAndState, GetNamedValue must NOT leave lock_ deadlocked */
    for (int mode = 0; mode < 3; mode++) {
        IPropStore_t *ps = NULL;
        HRESULT hr = f_PSCreateMemoryPropertyStore(&kIID_IPropertyStoreCache, (void **)&ps);
        CHECK(hr == S_OK && ps, "H14J-8: create store mode=%d", mode);
        if (!ps) continue;
        INamedPropStore_t *nps = NULL;
        ps->vt->QueryInterface(ps, &kIID_INamedPropertyStore, (void **)&nps);

        SentinelUnk u = { &g_sent_vt, 0, 0, 2, 0, NULL, NULL }; /* AddRef #1 succeeds (SetValue), #2 raises SEH (Get*) */
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)&u;
        if (mode < 2) hr = ps->vt->SetValue(ps, &key, &pv);
        else hr = nps->vt->SetNamedValue(nps, L"k", &pv);
        CHECK(hr == S_OK, "H14J-8: Set* mode=%d hr=0x%08lx", mode, (unsigned long)hr);

        struct h14j8_ctx ctx = { ps, nps, key, mode };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(h14j8_call, &ctx, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-8: mode=%d SEH caught=%d", mode, caught);

        HANDLE th = CreateThread(NULL, 0, h14j8_probe_lock_thread, ps, 0, NULL);
        DWORD wr = WaitForSingleObject(th, 500);
        CHECK(wr == WAIT_OBJECT_0, "H14J-8: mode=%d lock_ wedged after SEH (wr=%lu)", mode, (unsigned long)wr);
        if (wr == WAIT_OBJECT_0) {
            CloseHandle(th);
            if (nps) nps->vt->Release(nps);
            ps->vt->Release(ps);
        } else {
            TerminateThread(th, 1);
            CloseHandle(th);
        }
    }

    /* A2: Re-entrant SetValue inside GetValue's AddRef must NOT deadlock or UAF */
    IPropStore_t *ps2 = NULL;
    if (f_PSCreateMemoryPropertyStore(&kIID_IPropertyStoreCache, (void **)&ps2) == S_OK && ps2) {
        struct h14j8_reent_ctx rc = { ps2, key, 0 };
        SentinelUnk u = { &g_sent_vt, 0, 0, 0, 0, h14j8_reent_cb, &rc };
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)&u;
        ps2->vt->SetValue(ps2, &key, &pv);
        HANDLE th = CreateThread(NULL, 0, h14j8_reent_thread, &rc, 0, NULL);
        DWORD wr = WaitForSingleObject(th, 500);
        CHECK(wr == WAIT_OBJECT_0 && rc.done == 1, "H14J-8: re-entrant GetValue wr=%lu done=%ld", (unsigned long)wr, rc.done);
        if (wr == WAIT_OBJECT_0) { CloseHandle(th); ps2->vt->Release(ps2); }
        else { TerminateThread(th, 1); CloseHandle(th); }
    }

    /* B: register_schema_impl / unregister_schema_impl with unprobed g_noaccess */
    HRESULT hr = f_PSRegisterPropertySchema((LPCWSTR)g_noaccess);
    CHECK(hr == E_INVALIDARG, "H14J-8: PSRegisterPropertySchema(noaccess) hr=0x%08lx", (unsigned long)hr);
    hr = f_PSUnregisterPropertySchema((LPCWSTR)g_noaccess);
    CHECK(hr == E_INVALIDARG, "H14J-8: PSUnregisterPropertySchema(noaccess) hr=0x%08lx", (unsigned long)hr);
    hr = f_PSRegisterPropertySchema(L"C:\\h14j8_test.propdesc");
    CHECK(hr == S_OK, "H14J-8: follow-up PSRegisterPropertySchema hr=0x%08lx", (unsigned long)hr);
    hr = f_PSUnregisterPropertySchema(L"C:\\h14j8_test.propdesc");
    CHECK(hr == S_OK, "H14J-8: follow-up PSUnregisterPropertySchema hr=0x%08lx", (unsigned long)hr);
}

/* ================================================================== 5. H14J-10 (#9..#13) + H14J-37 (VariantChangeTypeEx, RecordInfo) */
typedef struct DirtyDisp {
    const IDispatchVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    volatile LONG invokes;
    SentinelUnk *dirty_unk;
    int seh_on_invoke;
} DirtyDisp;
static HRESULT WINAPI dd_qi(IDispatch *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &kIID_IUnknown) || IsEqualIID(riid, &kIID_IDispatch)) {
        InterlockedIncrement(&((DirtyDisp *)This)->addrefs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dd_addref(IDispatch *This) { return (ULONG)InterlockedIncrement(&((DirtyDisp *)This)->addrefs); }
static ULONG WINAPI dd_release(IDispatch *This) { InterlockedIncrement(&((DirtyDisp *)This)->releases); return 1; }
static HRESULT WINAPI dd_gtic(IDispatch *T, UINT *c) { (void)T; *c = 0; return S_OK; }
static HRESULT WINAPI dd_gti(IDispatch *T, UINT i, LCID l, ITypeInfo **o) { (void)T; (void)i; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dd_gid(IDispatch *T, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)T; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI dd_invoke(IDispatch *This, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    DirtyDisp *d = (DirtyDisp *)This;
    InterlockedIncrement(&d->invokes);
    if (d->seh_on_invoke) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (res && d->dirty_unk) {
        res->vt = VT_UNKNOWN;
        res->punkVal = (IUnknown *)d->dirty_unk;
    }
    return E_FAIL;
}
static const IDispatchVtbl g_dd_vt = { dd_qi, dd_addref, dd_release, dd_gtic, dd_gti, dd_gid, dd_invoke };

/* Dirty IPropertyBag for OleFontPropBagTearOff::Load (#11) and PSPropertyBag_ReadStr* (H14J-34) */
typedef struct DirtyBag {
    const IPropertyBagVtbl *lpVtbl;
    int mode; /* 0 = dirty VT_UNKNOWN + E_FAIL, 1 = VT_BSTR g_noaccess + S_OK, 2 = valid VT_BSTR "HelloWorld" + S_OK */
    SentinelUnk *dirty_unk;
} DirtyBag;
static HRESULT WINAPI db_qi(IPropertyBag *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &kIID_IPropertyBag)) { *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI db_ar(IPropertyBag *T) { (void)T; return 2; }
static ULONG WINAPI db_rel(IPropertyBag *T) { (void)T; return 1; }
static HRESULT WINAPI db_read(IPropertyBag *This, LPCOLESTR name, VARIANT *v, IErrorLog *el)
{
    (void)name; (void)el;
    DirtyBag *b = (DirtyBag *)This;
    if (b->mode == 0) {
        v->vt = VT_UNKNOWN;
        v->punkVal = (IUnknown *)b->dirty_unk;
        return E_FAIL;
    }
    if (b->mode == 1) {
        v->vt = VT_BSTR;
        v->bstrVal = (BSTR)g_noaccess;
        return S_OK;
    }
    v->vt = VT_BSTR;
    v->bstrVal = SysAllocString(L"HelloWorld");
    return S_OK;
}
static HRESULT WINAPI db_write(IPropertyBag *T, LPCOLESTR n, VARIANT *v) { (void)T; (void)n; (void)v; return S_OK; }
static const IPropertyBagVtbl g_db_vt = { db_qi, db_ar, db_rel, db_read, db_write };

/* Dirty IUnknown returning dirty IDispatch on FAILED QI (#9) */
typedef struct DirtyQiUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    DirtyDisp *dirty_disp;
} DirtyQiUnk;
static HRESULT WINAPI dqu_qi(IUnknown *This, REFIID r, void **o)
{
    DirtyQiUnk *d = (DirtyQiUnk *)This;
    if (IsEqualIID(r, &kIID_IDispatch)) {
        *o = d->dirty_disp; /* dirty *out on failure! */
        return E_NOINTERFACE;
    }
    if (IsEqualIID(r, &kIID_IUnknown)) { InterlockedIncrement(&d->addrefs); *o = This; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dqu_ar(IUnknown *T) { return (ULONG)InterlockedIncrement(&((DirtyQiUnk *)T)->addrefs); }
static ULONG WINAPI dqu_rel(IUnknown *T) { InterlockedIncrement(&((DirtyQiUnk *)T)->releases); return 1; }
static const IUnknownVtbl g_dqu_vt = { dqu_qi, dqu_ar, dqu_rel };

/* Fake host object with 0-arg propget returning IUnknown* for H14J-10 #9 */
typedef struct IdxObj {
    void **vt;
    IUnknown *ret_unk;
} IdxObj;
static HRESULT WINAPI idx_qi(IdxObj *T, REFIID r, void **o) { (void)T; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI idx_ar(IdxObj *T) { (void)T; return 2; }
static ULONG WINAPI idx_rel(IdxObj *T) { (void)T; return 1; }
static HRESULT WINAPI idx_get_item(IdxObj *T, IUnknown **out)
{
    IUnknown_AddRef(T->ret_unk);
    *out = T->ret_unk;
    return S_OK;
}
static void *g_idx_vt[4] = { (void *)idx_qi, (void *)idx_ar, (void *)idx_rel, (void *)idx_get_item };

struct vct_seh_ctx { VARIANT *dst; VARIANT *src; };
static void vct_seh_call(void *p)
{
    struct vct_seh_ctx *c = (struct vct_seh_ctx *)p;
    VariantChangeTypeEx(c->dst, c->src, 0x409, 0, VT_I4);
}

static void test_h14j10_dirty_out_and_h14j34(void)
{
    /* #10: VariantChangeTypeEx dirty *out on failed Invoke + H14J-37 SEH leak on s */
    SentinelUnk dirty_u = { &g_sent_vt, 0, 0, 0, 0, NULL, NULL };
    DirtyDisp dd = { &g_dd_vt, 1, 0, 0, &dirty_u, 0 };
    VARIANT src, dst;
    VariantInit(&src); VariantInit(&dst);
    src.vt = VT_DISPATCH; src.pdispVal = (IDispatch *)&dd;
    HRESULT hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I4);
    CHECK(hr == DISP_E_TYPEMISMATCH && dirty_u.releases == 0,
          "H14J-10 #10: hr=0x%08lx dirty_u.releases=%ld", (unsigned long)hr, dirty_u.releases);

    dd.seh_on_invoke = 1;
    LONG ar0 = dd.addrefs, rel0 = dd.releases;
    struct vct_seh_ctx vc = { &dst, &src };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(vct_seh_call, &vc, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-37 VariantChangeTypeEx SEH caught=%d", caught);
    CHECK((dd.addrefs - ar0) == (dd.releases - rel0),
          "H14J-37 VariantChangeTypeEx leaked s.pdispVal (da=%ld dr=%ld)", dd.addrefs - ar0, dd.releases - rel0);

    /* #11: OleFontPropBagTearOff::Load dirty *out on failed Read (!= E_INVALIDARG) */
    FONTDESC fd; memset(&fd, 0, sizeof fd);
    fd.cbSizeofstruct = sizeof fd;
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 100000;
    IFont *font = NULL;
    hr = OleCreateFontIndirect(&fd, &kIID_IFont, (void **)&font);
    CHECK(hr == S_OK && font, "H14J-10 #11: OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
    if (font) {
        IPersistPropertyBag *ppb = NULL;
        hr = IFont_QueryInterface(font, &kIID_IPersistPropertyBag, (void **)&ppb);
        CHECK(hr == S_OK && ppb, "H14J-10 #11: QI IPersistPropertyBag");
        if (ppb) {
            SentinelUnk dirty_bag_u = { &g_sent_vt, 0, 0, 0, 0, NULL, NULL };
            DirtyBag bag = { &g_db_vt, 0, &dirty_bag_u };
            hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
            CHECK(hr == E_FAIL && dirty_bag_u.releases == 0,
                  "H14J-10 #11: Font Load hr=0x%08lx dirty releases=%ld", (unsigned long)hr, dirty_bag_u.releases);
            IPersistPropertyBag_Release(ppb);
        }
        IFont_Release(font);
    }

    /* #9: TypeInfoImpl::invoke indexed propget dirty QI(IID_IDispatch) */
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%s\\h14j10_9_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
    hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl);
    if (hr == S_OK && ctl) {
        ICreateTypeInfo *cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IIdxTest", TKIND_INTERFACE, &cti) == S_OK && cti) {
            static const GUID kIIdx = { 0x10914400, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 9 } };
            ICreateTypeInfo_SetGuid(cti, &kIIdx);
            ELEMDESC par; memset(&par, 0, sizeof par);
            TYPEDESC inner_td; memset(&inner_td, 0, sizeof inner_td);
            inner_td.vt = VT_UNKNOWN;
            par.tdesc.vt = VT_PTR; par.tdesc.lptdesc = &inner_td;
            par.paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
            FUNCDESC fdesc; memset(&fdesc, 0, sizeof fdesc);
            fdesc.memid = 1;
            fdesc.funckind = FUNC_PUREVIRTUAL;
            fdesc.invkind = INVOKE_PROPERTYGET;
            fdesc.callconv = CC_STDCALL;
            fdesc.cParams = 1;
            fdesc.oVft = 3 * (SHORT)sizeof(void *);
            fdesc.lprgelemdescParam = &par;
            fdesc.elemdescFunc.tdesc.vt = VT_HRESULT;
            ICreateTypeInfo_AddFuncDesc(cti, 0, &fdesc);
            LPOLESTR fnames[2] = { (LPOLESTR)L"Item", (LPOLESTR)L"out" };
            ICreateTypeInfo_SetFuncAndParamNames(cti, 0, fnames, 2);
            ICreateTypeInfo_LayOut(cti);
            ICreateTypeInfo_Release(cti);
        }
        ICreateTypeLib2_SaveAllChanges(ctl);
        ICreateTypeLib2_Release(ctl);
    }
    ITypeLib *tl = NULL;
    if (LoadTypeLibEx(tlbpath, REGKIND_NONE, &tl) == S_OK && tl) {
        ITypeInfo *ti = NULL;
        if (ITypeLib_GetTypeInfo(tl, 0, &ti) == S_OK && ti) {
            DirtyDisp dirty_sub = { &g_dd_vt, 0, 0, 0, NULL, 0 };
            DirtyQiUnk dqu = { &g_dqu_vt, 1, 0, &dirty_sub };
            IdxObj host = { g_idx_vt, (IUnknown *)&dqu };
            VARIANT arg; VariantInit(&arg); arg.vt = VT_I4; arg.lVal = 0;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            hr = ITypeInfo_Invoke(ti, &host, 1, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(hr == DISP_E_NOTACOLLECTION && dirty_sub.invokes == 0 && dirty_sub.releases == 0,
                  "H14J-10 #9: hr=0x%08lx sub.invokes=%ld sub.releases=%ld",
                  (unsigned long)hr, dirty_sub.invokes, dirty_sub.releases);
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlbpath);

    /* H14J-34: PSPropertyBag_ReadStr / ReadStrAlloc unprobed v.pwszVal + valid string */
    if (f_PSPropertyBag_ReadStr && f_PSPropertyBag_ReadStrAlloc) {
        DirtyBag badbag = { &g_db_vt, 1, NULL };
        WCHAR buf[16] = { 0 };
        hr = f_PSPropertyBag_ReadStr((IPropertyBag *)&badbag, L"k", buf, 16);
        CHECK(hr == E_POINTER, "H14J-34: ReadStr(noaccess) hr=0x%08lx", (unsigned long)hr);
        LPWSTR alloc_s = (LPWSTR)0x1;
        hr = f_PSPropertyBag_ReadStrAlloc((IPropertyBag *)&badbag, L"k", &alloc_s);
        CHECK(hr == E_POINTER && alloc_s == NULL, "H14J-34: ReadStrAlloc(noaccess) hr=0x%08lx", (unsigned long)hr);

        DirtyBag goodbag = { &g_db_vt, 2, NULL };
        hr = f_PSPropertyBag_ReadStr((IPropertyBag *)&goodbag, L"k", buf, 5);
        CHECK(hr == S_OK && wcscmp(buf, L"Hell") == 0, "H14J-34: ReadStr valid trunc hr=0x%08lx", (unsigned long)hr);
        hr = f_PSPropertyBag_ReadStrAlloc((IPropertyBag *)&goodbag, L"k", &alloc_s);
        CHECK(hr == S_OK && alloc_s && wcscmp(alloc_s, L"HelloWorld") == 0, "H14J-34: ReadStrAlloc valid hr=0x%08lx", (unsigned long)hr);
        if (alloc_s) CoTaskMemFree(alloc_s);
    }
}

/* ================================================================== 6. H14J-13 */
static int WINAPI seh_target_fn(int a0, int a1, int a2, int a3)
{
    (void)a0; (void)a1; (void)a2; (void)a3;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
struct dispcall_ctx { int use_nx; int many_args; HRESULT hr; };
static void dispcall_run(void *p)
{
    struct dispcall_ctx *c = (struct dispcall_ctx *)p;
    VARIANT res; VariantInit(&res);
    if (c->use_nx) {
        c->hr = DispCallFunc(NULL, (ULONG_PTR)g_rw_data, CC_STDCALL, VT_I4, 0, NULL, NULL, &res);
        return;
    }
    VARTYPE vts[70];
    VARIANT vals[70];
    VARIANT *ptrs[70];
    for (int i = 0; i < 70; i++) {
        vts[i] = VT_I4;
        VariantInit(&vals[i]);
        vals[i].vt = VT_I4;
        vals[i].lVal = i;
        ptrs[i] = &vals[i];
    }
    c->hr = DispCallFunc(NULL, (ULONG_PTR)(void *)seh_target_fn, CC_CDECL, VT_I4, c->many_args ? 70 : 4, vts, ptrs, &res);
}
static void test_h14j13_dispcallfunc(void)
{
    /* NX target must be rejected with E_INVALIDARG, not jumped to! */
    struct dispcall_ctx c1 = { 1, 0, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(dispcall_run, &c1, &sn);
    CHECK(!caught && c1.hr == E_INVALIDARG, "H14J-13: NX direct target caught=%d hr=0x%08lx", caught, (unsigned long)c1.hr);

    void *fake_vt[1] = { g_rw_data };
    void **fake_inst = fake_vt;
    VARIANT res; VariantInit(&res);
    HRESULT hr = DispCallFunc(&fake_inst, 0, CC_STDCALL, VT_I4, 0, NULL, NULL, &res);
    CHECK(hr == E_INVALIDARG, "H14J-13: NX vtable target hr=0x%08lx", (unsigned long)hr);

    /* SEH unwind out of DispCallFunc with >64 args (heap buffer path) + tt::AppCall */
    struct dispcall_ctx c2 = { 0, 1, S_OK };
    sn.asked = 0; sn.code = 0;
    caught = seh_call(dispcall_run, &c2, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-13: SEH unwind >64 args caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
}

/* ================================================================== 7. H14J-15 & H14J-37 (FontPoint/changed/PropFrame) */
typedef struct FakeNotifySink {
    const IPropertyNotifySinkVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    int seh_on_changed;
    int seh_on_release;
    IFont *drop_font;
    IConnectionPoint *unadv_cp;
    DWORD unadv_ck;
    int unadv_on_addref_nth;
} FakeNotifySink;
static HRESULT WINAPI fns_qi(IPropertyNotifySink *This, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &kIID_IPropertyNotifySink)) {
        InterlockedIncrement(&((FakeNotifySink *)This)->addrefs);
        *o = This; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fns_ar(IPropertyNotifySink *T)
{
    FakeNotifySink *s = (FakeNotifySink *)T;
    LONG n = InterlockedIncrement(&s->addrefs);
    if (s->unadv_on_addref_nth && n == s->unadv_on_addref_nth && s->unadv_cp) {
        IConnectionPoint *cp = s->unadv_cp;
        DWORD ck = s->unadv_ck;
        s->unadv_cp = NULL;
        s->seh_on_release = 1;
        IConnectionPoint_Unadvise(cp, ck);
    }
    return (ULONG)n;
}
static ULONG WINAPI fns_rel(IPropertyNotifySink *T)
{
    FakeNotifySink *s = (FakeNotifySink *)T;
    InterlockedIncrement(&s->releases);
    if (s->seh_on_release) { s->seh_on_release = 0; RaiseException(TEST_SEH_CODE, 0, 0, NULL); }
    return 1;
}
static HRESULT WINAPI fns_onchanged(IPropertyNotifySink *T, DISPID id)
{
    (void)id;
    FakeNotifySink *s = (FakeNotifySink *)T;
    if (s->seh_on_changed) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fns_onreq(IPropertyNotifySink *T, DISPID id) { (void)T; (void)id; return S_OK; }
static const IPropertyNotifySinkVtbl g_fns_vt = { fns_qi, fns_ar, fns_rel, fns_onchanged, fns_onreq };

static void font_put_bold_call(void *p) { IFont_put_Bold((IFont *)p, TRUE); }
struct unadv_ctx { IConnectionPoint *cp; DWORD ck; };
static void cp_unadv_call(void *p) { struct unadv_ctx *c = (struct unadv_ctx *)p; IConnectionPoint_Unadvise(c->cp, c->ck); }

/* Fake ClassFactory for OleCreatePropertyFrameIndirect (H14J-15) */
typedef struct FakePPFactory {
    const IClassFactoryVtbl *lpVtbl;
    IUnknown *page;
} FakePPFactory;
static HRESULT WINAPI fpf_qi(IClassFactory *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fpf_ar(IClassFactory *T) { (void)T; return 2; }
static ULONG WINAPI fpf_rel(IClassFactory *T) { (void)T; return 1; }
static HRESULT WINAPI fpf_ci(IClassFactory *T, IUnknown *outer, REFIID r, void **o)
{
    (void)outer; (void)r;
    FakePPFactory *f = (FakePPFactory *)T;
    *o = f->page;
    return S_OK;
}
static HRESULT WINAPI fpf_ls(IClassFactory *T, BOOL b) { (void)T; (void)b; return S_OK; }
static const IClassFactoryVtbl g_fpf_vt = { fpf_qi, fpf_ar, fpf_rel, fpf_ci, fpf_ls };

static void propframe_call(void *p)
{
    f_OleCreatePropertyFrameIndirect((LPOCPFIPARAMS)p);
}

static void test_h14j15_and_h14j37_font_propframe(void)
{
    FONTDESC fd; memset(&fd, 0, sizeof fd);
    fd.cbSizeofstruct = sizeof fd;
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 100000;
    IFont *font = NULL;
    HRESULT hr = OleCreateFontIndirect(&fd, &kIID_IFont, (void **)&font);
    CHECK(hr == S_OK && font, "H14J-15/37: OleCreateFontIndirect");
    if (font) {
        IConnectionPointContainer *cpc = NULL;
        IConnectionPoint *cp = NULL;
        IFont_QueryInterface(font, &kIID_IConnectionPointContainer, (void **)&cpc);
        if (cpc) {
            IConnectionPointContainer_FindConnectionPoint(cpc, &kIID_IPropertyNotifySink, &cp);
            IConnectionPointContainer_Release(cpc);
        }
        CHECK(cp != NULL, "H14J-15/37: FindConnectionPoint");
        if (cp) {
            FakeNotifySink s1 = { &g_fns_vt, 0, 0, 1, 0, NULL, NULL, 0, 0 };
            FakeNotifySink s2 = { &g_fns_vt, 0, 0, 0, 0, NULL, NULL, 0, 0 };
            DWORD ck1 = 0, ck2 = 0;
            IConnectionPoint_Advise(cp, (IUnknown *)&s1, &ck1);
            IConnectionPoint_Advise(cp, (IUnknown *)&s2, &ck2);
            /* H14J-37: OleFontImpl::changed SEH unwind must release font's self-pin & s2's snapshot ref */
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(font_put_bold_call, font, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-37: OleFontImpl::changed SEH caught=%d", caught);
            CHECK(s1.addrefs - s1.releases == 1 && s2.addrefs - s2.releases == 1,
                  "H14J-37: changed SEH leaked sink ref s1(%ld/%ld) s2(%ld/%ld)",
                  s1.addrefs, s1.releases, s2.addrefs, s2.releases);

            /* R1-#3: FontPoint::snapshot re-entrant Unadvise in AddRef + SEH in SinkBox::unpin Release must NOT leak s2 */
            FakeNotifySink s3 = { &g_fns_vt, 0, 0, 0, 0, NULL, NULL, 0, 0 };
            DWORD ck3 = 0;
            IConnectionPoint_Advise(cp, (IUnknown *)&s3, &ck3);
            s1.seh_on_changed = 0;
            s3.unadv_cp = cp;
            s3.unadv_ck = ck3;
            s3.unadv_on_addref_nth = s3.addrefs + 1;
            sn.asked = 0; sn.code = 0;
            caught = seh_call(font_put_bold_call, font, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "R1-#3: snapshot unpin SEH caught=%d", caught);
            CHECK(s1.addrefs - s1.releases == 1 && s2.addrefs - s2.releases == 1 && s3.addrefs == s3.releases,
                  "R1-#3: snapshot unpin SEH leaked sink refs s1(%ld/%ld) s2(%ld/%ld) s3(%ld/%ld)",
                  s1.addrefs, s1.releases, s2.addrefs, s2.releases, s3.addrefs, s3.releases);

            /* H14J-15: FontPoint::SinkBox::unpin SEH + NX vtable */
            s1.seh_on_release = 1;
            struct unadv_ctx uc = { cp, ck1 };
            sn.asked = 0; sn.code = 0;
            caught = seh_call(cp_unadv_call, &uc, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-15: SinkBox::unpin SEH caught=%d", caught);

            /* Overwrite s2's vtable with NX Release slot -> com_release_safe must NOT jump into NX! */
            IPropertyNotifySinkVtbl bad_vt = g_fns_vt;
            bad_vt.Release = (ULONG (WINAPI *)(IPropertyNotifySink *))(void *)g_rw_data;
            s2.lpVtbl = &bad_vt;
            hr = IConnectionPoint_Unadvise(cp, ck2);
            CHECK(hr == S_OK, "H14J-15: SinkBox::unpin NX vtable hr=0x%08lx", (unsigned long)hr);

            IConnectionPoint_Release(cp);
        }
        /* Final Release on font MUST return 0 (no leaked self-pin from OleFontImpl::changed!) */
        ULONG r = IFont_Release(font);
        CHECK(r == 0, "H14J-37: OleFontImpl leaked self-pin (final ref=%lu)", (unsigned long)r);
    }

    /* H14J-15: OleCreatePropertyFrameIndirect with NX Release vtable & SEH Release */
    if (f_OleCreatePropertyFrameIndirect) {
        static const GUID kPageClsid = { 0x15144099, 0xAAAA, 0xBBBB, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        IUnknownVtbl nx_vt = g_sent_vt;
        nx_vt.Release = (ULONG (WINAPI *)(IUnknown *))(void *)g_rw_data;
        SentinelUnk nx_page = { &nx_vt, 1, 0, 0, 0, NULL, NULL };
        FakePPFactory fac = { &g_fpf_vt, (IUnknown *)&nx_page };
        DWORD reg = 0;
        hr = CoRegisterClassObject(&kPageClsid, (IUnknown *)&fac, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
        if (hr == S_OK) {
            GUID pages[1] = { kPageClsid };
            OCPFIPARAMS p; memset(&p, 0, sizeof p);
            p.cbStructSize = sizeof p;
            p.cPages = 1;
            p.lpPages = pages;
            hr = f_OleCreatePropertyFrameIndirect(&p);
            CHECK(hr == S_OK, "H14J-15: OleCreatePropertyFrameIndirect NX Release hr=0x%08lx", (unsigned long)hr);

            SentinelUnk seh_page = { &g_sent_vt, 1, 0, 0, 1, NULL, NULL };
            fac.page = (IUnknown *)&seh_page;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(propframe_call, &p, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-15: OleCreatePropertyFrameIndirect SEH Release caught=%d", caught);
            CoRevokeClassObject(reg);
        }
    }
}

/* ================================================================== 8. H14J-32 (BaseCall::base_depth SEH wedge) */
typedef struct BaseThrowObj {
    void **vt;
    int do_seh;
    int calls;
} BaseThrowObj;
static HRESULT WINAPI bto_qi(BaseThrowObj *T, REFIID r, void **o) { (void)T; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI bto_ar(BaseThrowObj *T) { (void)T; return 2; }
static ULONG WINAPI bto_rel(BaseThrowObj *T) { (void)T; return 1; }
static HRESULT WINAPI bto_ping(BaseThrowObj *T, int *out)
{
    T->calls++;
    if (T->do_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *out = 42;
    return S_OK;
}
static void *g_bto_vt[4] = { (void *)bto_qi, (void *)bto_ar, (void *)bto_rel, (void *)bto_ping };

struct h14j32_ctx { ITypeInfo *ti; BaseThrowObj *obj; HRESULT hr; VARIANT res; };
static void h14j32_invoke(void *p)
{
    struct h14j32_ctx *c = (struct h14j32_ctx *)p;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(&c->res);
    c->hr = ITypeInfo_Invoke(c->ti, c->obj, 100, DISPATCH_METHOD, &dp, &c->res, NULL, NULL);
}
static void test_h14j32_base_depth_seh(void)
{
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%s\\h14j32_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl);
    if (hr != S_OK || !ctl) { CHECK(0, "H14J-32: CreateTypeLib2"); return; }

    ICreateTypeInfo *cbase = NULL, *cder = NULL;
    ITypeInfo *tibase = NULL;
    static const GUID kBase = { 0x32144001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 1 } };
    static const GUID kDer  = { 0x32144002, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 2 } };
    ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IBase32", TKIND_INTERFACE, &cbase);
    if (cbase) {
        ICreateTypeInfo_SetGuid(cbase, &kBase);
        ELEMDESC par; memset(&par, 0, sizeof par);
        TYPEDESC td_i4; memset(&td_i4, 0, sizeof td_i4); td_i4.vt = VT_I4;
        par.tdesc.vt = VT_PTR; par.tdesc.lptdesc = &td_i4;
        par.paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
        FUNCDESC fd; memset(&fd, 0, sizeof fd);
        fd.memid = 100; fd.funckind = FUNC_PUREVIRTUAL; fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL; fd.cParams = 1; fd.oVft = 3 * (SHORT)sizeof(void *);
        fd.lprgelemdescParam = &par; fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        ICreateTypeInfo_AddFuncDesc(cbase, 0, &fd);
        LPOLESTR fnm[2] = { (LPOLESTR)L"Ping", (LPOLESTR)L"out" };
        ICreateTypeInfo_SetFuncAndParamNames(cbase, 0, fnm, 2);
        ICreateTypeInfo_LayOut(cbase);
        ICreateTypeInfo_QueryInterface(cbase, &kIID_ITypeInfo, (void **)&tibase);
        ICreateTypeInfo_Release(cbase);
    }
    ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IDerived32", TKIND_INTERFACE, &cder);
    if (cder && tibase) {
        ICreateTypeInfo_SetGuid(cder, &kDer);
        HREFTYPE href = 0;
        ICreateTypeInfo_AddRefTypeInfo(cder, tibase, &href);
        ICreateTypeInfo_AddImplType(cder, 0, href);
        ICreateTypeInfo_LayOut(cder);
        ICreateTypeInfo_Release(cder);
    }
    if (tibase) ITypeInfo_Release(tibase);
    ICreateTypeLib2_SaveAllChanges(ctl);
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tl = NULL;
    if (LoadTypeLibEx(tlbpath, REGKIND_NONE, &tl) == S_OK && tl) {
        ITypeInfo *tder = NULL;
        if (ITypeLib_GetTypeInfo(tl, 1, &tder) == S_OK && tder) {
            BaseThrowObj obj = { g_bto_vt, 1, 0 };
            /* Trigger 20 SEH unwinds through BaseCall (> MAX_DEPTH == 16) */
            for (int i = 0; i < 20; i++) {
                struct h14j32_ctx ctx = { tder, &obj, E_FAIL, { { { 0 } } } };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(h14j32_invoke, &ctx, &sn);
                CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-32: iter %d caught=%d", i, caught);
                if (!caught) break;
            }
            /* Now normal call MUST succeed (if base_depth wedged, this returns DISP_E_MEMBERNOTFOUND!) */
            obj.do_seh = 0;
            struct h14j32_ctx okctx = { tder, &obj, E_FAIL, { { { 0 } } } };
            h14j32_invoke(&okctx);
            CHECK(okctx.hr == S_OK && okctx.res.vt == VT_I4 && okctx.res.lVal == 42,
                  "H14J-32: base_depth wedged! hr=0x%08lx val=%ld", (unsigned long)okctx.hr, (long)okctx.res.lVal);
            /* R1-#2: exercise TypeCompImpl::Bind inherited lookup (b_undo + c_undo) */
            ITypeComp *tc = NULL;
            if (ITypeInfo_GetTypeComp(tder, &tc) == S_OK && tc) {
                ITypeInfo *bti = NULL;
                DESCKIND dk = DESCKIND_NONE;
                BINDPTR bp; memset(&bp, 0, sizeof bp);
                ULONG h = LHashValOfNameSys(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, 0, L"Ping");
                hr = ITypeComp_Bind(tc, (LPOLESTR)L"Ping", h, INVOKE_FUNC, &bti, &dk, &bp);
                CHECK(hr == S_OK && dk == DESCKIND_FUNCDESC && bti != NULL && bp.lpfuncdesc != NULL,
                      "R1-#2: TypeCompImpl::Bind inherited hr=0x%08lx dk=%d", (unsigned long)hr, (int)dk);
                if (bti && bp.lpfuncdesc) ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc);
                if (bti) ITypeInfo_Release(bti);
                ITypeComp_Release(tc);
            }
            ITypeInfo_Release(tder);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlbpath);
}

/* ================================================================== 9. H14J-33 + H14J-10 (#12, #13) + H14J-37 (RecordInfo, SaveAllChanges) */
typedef struct FakeTI FakeTI;
struct FakeTI {
    const ITypeInfoVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    volatile LONG ta_gets;
    volatile LONG ta_rels;
    volatile LONG vd_gets;
    volatile LONG vd_rels;
    TYPEATTR ta;
    VARDESC vd;
    int bad_ta;
    int dirty_doc;
    int seh_on_doc;
    int seh_on_getta;
    int seh_on_getnames;
    int seh_on_rta_nth;
    FakeTI *ref_ti;
};
static HRESULT WINAPI fti_qi(ITypeInfo *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &kIID_ITypeInfo)) {
        InterlockedIncrement(&((FakeTI *)T)->addrefs);
        *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fti_ar(ITypeInfo *T) { return (ULONG)InterlockedIncrement(&((FakeTI *)T)->addrefs); }
static ULONG WINAPI fti_rel(ITypeInfo *T) { InterlockedIncrement(&((FakeTI *)T)->releases); return 1; }
static HRESULT WINAPI fti_gta(ITypeInfo *T, TYPEATTR **o)
{
    FakeTI *f = (FakeTI *)T;
    if (f->seh_on_getta) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    InterlockedIncrement(&f->ta_gets);
    *o = f->bad_ta ? (TYPEATTR *)g_noaccess : &f->ta;
    return S_OK;
}
static HRESULT WINAPI fti_gtc(ITypeInfo *T, ITypeComp **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fti_gfd(ITypeInfo *T, UINT i, FUNCDESC **o) { (void)T; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fti_gvd(ITypeInfo *T, UINT i, VARDESC **o)
{
    (void)i;
    FakeTI *f = (FakeTI *)T;
    InterlockedIncrement(&f->vd_gets);
    *o = &f->vd;
    return S_OK;
}
static HRESULT WINAPI fti_gn(ITypeInfo *T, MEMBERID m, BSTR *n, UINT mx, UINT *got)
{
    (void)m; (void)n; (void)mx; (void)got;
    FakeTI *f = (FakeTI *)T;
    if (f->seh_on_getnames) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *got = 0; return S_OK;
}
static HRESULT WINAPI fti_grtoi(ITypeInfo *T, UINT i, HREFTYPE *h) { (void)T; (void)i; *h = 0; return E_NOTIMPL; }
static HRESULT WINAPI fti_gitf(ITypeInfo *T, UINT i, INT *fl) { (void)T; (void)i; *fl = 0; return E_NOTIMPL; }
static HRESULT WINAPI fti_gid(ITypeInfo *T, LPOLESTR *n, UINT c, MEMBERID *m) { (void)T; (void)n; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fti_inv(ITypeInfo *T, PVOID p, MEMBERID m, WORD w, DISPPARAMS *d, VARIANT *r, EXCEPINFO *e, UINT *a)
{ (void)T; (void)p; (void)m; (void)w; (void)d; (void)r; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fti_gdoc(ITypeInfo *T, MEMBERID m, BSTR *nm, BSTR *dc, DWORD *hc, BSTR *hf)
{
    (void)m; (void)dc; (void)hc; (void)hf;
    FakeTI *f = (FakeTI *)T;
    if (f->seh_on_doc) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (f->dirty_doc) {
        if (nm) *nm = (BSTR)(ULONG_PTR)0x12345u; /* invalid non-heap pointer! */
        return E_FAIL;
    }
    if (nm) *nm = SysAllocString(L"FakeIface");
    return S_OK;
}
static HRESULT WINAPI fti_gdle(ITypeInfo *T, MEMBERID m, INVOKEKIND ik, BSTR *d, BSTR *n, WORD *o)
{ (void)T; (void)m; (void)ik; (void)d; (void)n; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fti_grti(ITypeInfo *T, HREFTYPE h, ITypeInfo **o)
{
    (void)h;
    FakeTI *f = (FakeTI *)T;
    if (f->ref_ti) {
        InterlockedIncrement(&f->ref_ti->addrefs);
        *o = (ITypeInfo *)f->ref_ti;
        return S_OK;
    }
    *o = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI fti_ao(ITypeInfo *T, MEMBERID m, INVOKEKIND ik, PVOID *p) { (void)T; (void)m; (void)ik; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fti_ci(ITypeInfo *T, IUnknown *u, REFIID r, PVOID *o) { (void)T; (void)u; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fti_gm(ITypeInfo *T, MEMBERID m, BSTR *o) { (void)T; (void)m; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fti_gctl(ITypeInfo *T, ITypeLib **tl, UINT *i) { (void)T; *tl = NULL; *i = 0; return E_NOTIMPL; }
static void WINAPI fti_rta(ITypeInfo *T, TYPEATTR *a)
{
    (void)a;
    FakeTI *f = (FakeTI *)T;
    LONG n = InterlockedIncrement(&f->ta_rels);
    if (f->seh_on_rta_nth && n == f->seh_on_rta_nth) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}
static void WINAPI fti_rfd(ITypeInfo *T, FUNCDESC *f) { (void)T; (void)f; }
static void WINAPI fti_rvd(ITypeInfo *T, VARDESC *v) { (void)v; InterlockedIncrement(&((FakeTI *)T)->vd_rels); }
static const ITypeInfoVtbl g_fti_vt = {
    fti_qi, fti_ar, fti_rel, fti_gta, fti_gtc, fti_gfd, fti_gvd, fti_gn, fti_grtoi, fti_gitf,
    fti_gid, fti_inv, fti_gdoc, fti_gdle, fti_grti, fti_ao, fti_ci, fti_gm, fti_gctl, fti_rta, fti_rfd, fti_rvd
};

typedef struct FakeTL {
    const ITypeLibVtbl *lpVtbl;
    TLIBATTR tla;
    UINT count;
    UINT max_idx_seen;
    FakeTI *ti;
    int bad_tla;
    int dirty_doc;
    volatile LONG tla_gets;
    volatile LONG tla_rels;
} FakeTL;
static HRESULT WINAPI ftl_qi(ITypeLib *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &kIID_ITypeLib)) { *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ftl_ar(ITypeLib *T) { (void)T; return 2; }
static ULONG WINAPI ftl_rel(ITypeLib *T) { (void)T; return 1; }
static UINT WINAPI ftl_gtic(ITypeLib *T) { return ((FakeTL *)T)->count; }
static HRESULT WINAPI ftl_gti(ITypeLib *T, UINT i, ITypeInfo **o)
{
    FakeTL *f = (FakeTL *)T;
    if (i > f->max_idx_seen) f->max_idx_seen = i;
    if (i >= 70000u) RaiseException(TEST_SEH_CODE, 0, 0, NULL); /* fail fast on uncapped loop! */
    if (i == 0 && f->ti) {
        InterlockedIncrement(&f->ti->addrefs);
        *o = (ITypeInfo *)f->ti;
        return S_OK;
    }
    *o = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI ftl_gtit(ITypeLib *T, UINT i, TYPEKIND *k) { (void)T; (void)i; *k = TKIND_INTERFACE; return S_OK; }
static HRESULT WINAPI ftl_gtig(ITypeLib *T, REFGUID g, ITypeInfo **o) { (void)T; (void)g; *o = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ftl_gla(ITypeLib *T, TLIBATTR **o)
{
    FakeTL *f = (FakeTL *)T;
    InterlockedIncrement(&f->tla_gets);
    *o = f->bad_tla ? (TLIBATTR *)g_noaccess : &f->tla;
    return S_OK;
}
static HRESULT WINAPI ftl_gtc(ITypeLib *T, ITypeComp **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ftl_gdoc(ITypeLib *T, INT i, BSTR *nm, BSTR *dc, DWORD *hc, BSTR *hf)
{
    (void)i; (void)hc; (void)hf;
    FakeTL *f = (FakeTL *)T;
    if (f->dirty_doc) {
        if (nm) *nm = (BSTR)(ULONG_PTR)0x12345u;
        if (dc) *dc = (BSTR)(ULONG_PTR)0x12347u;
        return E_FAIL;
    }
    if (nm) *nm = SysAllocString(L"FakeLib");
    if (dc) *dc = NULL;
    return S_OK;
}
static HRESULT WINAPI ftl_in(ITypeLib *T, LPOLESTR n, ULONG h, BOOL *b) { (void)T; (void)n; (void)h; *b = FALSE; return S_OK; }
static HRESULT WINAPI ftl_fn(ITypeLib *T, LPOLESTR n, ULONG h, ITypeInfo **t, MEMBERID *m, USHORT *c)
{ (void)T; (void)n; (void)h; (void)t; (void)m; *c = 0; return S_OK; }
static void WINAPI ftl_rla(ITypeLib *T, TLIBATTR *a) { (void)a; InterlockedIncrement(&((FakeTL *)T)->tla_rels); }
static const ITypeLibVtbl g_ftl_vt = {
    ftl_qi, ftl_ar, ftl_rel, ftl_gtic, ftl_gti, ftl_gtit, ftl_gtig, ftl_gla, ftl_gtc, ftl_gdoc, ftl_in, ftl_fn, ftl_rla
};

static void reg_tlb_call(void *p)
{
    f_RegisterTypeLibForUser((ITypeLib *)p, (LPOLESTR)L"C:\\fake_h14j33.tlb", NULL);
}
static void get_rec_call(void *p)
{
    IRecordInfo *ri = NULL;
    GetRecordInfoFromTypeInfo((ITypeInfo *)p, &ri);
}
static void save_ctl_call(void *p)
{
    ICreateTypeLib2_SaveAllChanges((ICreateTypeLib2 *)p);
}

static void test_h14j33_and_record_and_savectl(void)
{
    static const GUID kLibG = { 0x33144001, 1, 2, { 9, 8, 7, 6, 5, 4, 3, 1 } };
    static const GUID kItfG = { 0x33144002, 1, 2, { 9, 8, 7, 6, 5, 4, 3, 2 } };

    /* H14J-33a: Unprobed TLIBATTR */
    FakeTL ftl; memset(&ftl, 0, sizeof ftl);
    ftl.lpVtbl = &g_ftl_vt;
    ftl.tla.guid = kLibG; ftl.tla.syskind = SYS_WIN32; ftl.tla.wMajorVerNum = 1;
    ftl.bad_tla = 1;
    HRESULT hr = f_RegisterTypeLibForUser((ITypeLib *)&ftl, (LPOLESTR)L"C:\\fake_h14j33.tlb", NULL);
    CHECK(FAILED(hr) && ftl.tla_gets == ftl.tla_rels, "H14J-33: bad TLIBATTR hr=0x%08lx gets=%ld rels=%ld",
          (unsigned long)hr, ftl.tla_gets, ftl.tla_rels);

    /* H14J-33b + H14J-10 #12: Uncapped GetTypeInfoCount (0xFFFFFFFF) + dirty GetDocumentation + bad TYPEATTR */
    FakeTI fti; memset(&fti, 0, sizeof fti);
    fti.lpVtbl = &g_fti_vt;
    fti.ta.guid = kItfG; fti.ta.typekind = TKIND_DISPATCH;
    fti.bad_ta = 1;
    ftl.bad_tla = 0; ftl.dirty_doc = 1; ftl.count = 0xFFFFFFFFu; ftl.ti = &fti; ftl.max_idx_seen = 0;
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(reg_tlb_call, &ftl, &sn);
    CHECK(!caught && ftl.max_idx_seen < 65536u && fti.addrefs == fti.releases && fti.ta_gets == fti.ta_rels,
          "H14J-33: cap+bad_ta+dirty_doc caught=%d max=%u ar=%ld rel=%ld",
          caught, ftl.max_idx_seen, fti.addrefs, fti.releases);

    /* H14J-33c + H14J-10 #12: dirty ITypeInfo::GetDocumentation + SEH in GetDocumentation releases ti & TLIBATTR */
    fti.bad_ta = 0; fti.dirty_doc = 1; fti.seh_on_doc = 0;
    ftl.count = 1; ftl.dirty_doc = 0;
    hr = f_RegisterTypeLibForUser((ITypeLib *)&ftl, (LPOLESTR)L"C:\\fake_h14j33.tlb", NULL);
    CHECK(hr == S_OK && fti.addrefs == fti.releases && ftl.tla_gets == ftl.tla_rels,
          "H14J-10 #12: dirty ti doc hr=0x%08lx", (unsigned long)hr);

    fti.dirty_doc = 0; fti.seh_on_doc = 1;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(reg_tlb_call, &ftl, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE && fti.addrefs == fti.releases && fti.ta_gets == fti.ta_rels && ftl.tla_gets == ftl.tla_rels,
          "H14J-33: SEH in GetDocumentation caught=%d ti(%ld/%ld) ta(%ld/%ld) tla(%ld/%ld)",
          caught, fti.addrefs, fti.releases, fti.ta_gets, fti.ta_rels, ftl.tla_gets, ftl.tla_rels);
    f_UnRegisterTypeLibForUser(&kLibG, 1, 0, 0, SYS_WIN32);

    /* H14J-10 #13: RecordInfo::make dirty GetDocumentation */
    FakeTI rec_ti; memset(&rec_ti, 0, sizeof rec_ti);
    rec_ti.lpVtbl = &g_fti_vt;
    rec_ti.ta.guid = kItfG; rec_ti.ta.typekind = TKIND_RECORD; rec_ti.ta.cbSizeInstance = 4; rec_ti.ta.cVars = 0;
    rec_ti.dirty_doc = 1;
    IRecordInfo *ri = NULL;
    hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&rec_ti, &ri);
    CHECK(hr == S_OK && ri != NULL, "H14J-10 #13: GetRecordInfoFromTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (ri) {
        BSTR nm = (BSTR)0x1;
        hr = IRecordInfo_GetName(ri, &nm);
        CHECK(hr == S_OK && nm == NULL, "H14J-10 #13: GetName=%p", (void *)nm);
        IRecordInfo_Release(ri);
    }

    /* H14J-37: RecordInfo::make SEH in GetNames must release vd and r (which releases rec_ti) */
    rec_ti.dirty_doc = 0; rec_ti.ta.cVars = 1;
    rec_ti.vd.varkind = VAR_PERINSTANCE; rec_ti.vd.oInst = 0; rec_ti.vd.elemdescVar.tdesc.vt = VT_I4;
    rec_ti.seh_on_getnames = 1;
    LONG a0 = rec_ti.addrefs, r0 = rec_ti.releases, vg0 = rec_ti.vd_gets, vr0 = rec_ti.vd_rels;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(get_rec_call, &rec_ti, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-37 RecordInfo::make SEH caught=%d", caught);
    CHECK((rec_ti.addrefs - a0) == (rec_ti.releases - r0) && (rec_ti.vd_gets - vg0) == (rec_ti.vd_rels - vr0),
          "H14J-37 RecordInfo::make SEH leaked ti(%ld/%ld) or vd(%ld/%ld)",
          rec_ti.addrefs - a0, rec_ti.releases - r0, rec_ti.vd_gets - vg0, rec_ti.vd_rels - vr0);

    /* R1-#1: field_vt nested TKIND_RECORD *sub must be released on SEH in ref->ReleaseTypeAttr */
    FakeTI inner_ti, outer_ti;
    memset(&inner_ti, 0, sizeof inner_ti);
    memset(&outer_ti, 0, sizeof outer_ti);
    inner_ti.lpVtbl = &g_fti_vt;
    inner_ti.ta.guid = kLibG; inner_ti.ta.typekind = TKIND_RECORD; inner_ti.ta.cbSizeInstance = 4; inner_ti.ta.cVars = 0;
    inner_ti.seh_on_rta_nth = 2; /* 1st ReleaseTypeAttr is inside make(inner); 2nd is inside field_vt after make() returns *sub */
    outer_ti.lpVtbl = &g_fti_vt;
    outer_ti.ta.guid = kItfG; outer_ti.ta.typekind = TKIND_RECORD; outer_ti.ta.cbSizeInstance = 4; outer_ti.ta.cVars = 1;
    outer_ti.vd.varkind = VAR_PERINSTANCE; outer_ti.vd.oInst = 0;
    outer_ti.vd.elemdescVar.tdesc.vt = VT_USERDEFINED; outer_ti.vd.elemdescVar.tdesc.hreftype = 1;
    outer_ti.ref_ti = &inner_ti;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(get_rec_call, &outer_ti, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "R1-#1: field_vt nested sub SEH caught=%d", caught);
    CHECK(inner_ti.addrefs == inner_ti.releases && outer_ti.addrefs == outer_ti.releases && outer_ti.vd_gets == outer_ti.vd_rels,
          "R1-#1: field_vt nested sub leaked inner(%ld/%ld) outer(%ld/%ld) vd(%ld/%ld)",
          inner_ti.addrefs, inner_ti.releases, outer_ti.addrefs, outer_ti.releases, outer_ti.vd_gets, outer_ti.vd_rels);

    /* H14J-37: CreateTypeLib2Impl::SaveAllChanges SnapGuard pin leak on SEH */
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tlbpath, L"%s\\h14j37_ctl_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    ICreateTypeLib2 *ctl = NULL;
    hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl);
    if (hr == S_OK && ctl) {
        ICreateTypeInfo *cti = NULL;
        if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ISehDer", TKIND_INTERFACE, &cti) == S_OK && cti) {
            FakeTI base_ti; memset(&base_ti, 0, sizeof base_ti);
            base_ti.lpVtbl = &g_fti_vt;
            base_ti.ta.typekind = TKIND_INTERFACE;
            base_ti.seh_on_getta = 0;
            HREFTYPE href = 0;
            ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&base_ti, &href);
            ICreateTypeInfo_AddImplType(cti, 0, href);
            base_ti.seh_on_getta = 1;
            sn.asked = 0; sn.code = 0;
            caught = seh_call(save_ctl_call, ctl, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-37 SaveAllChanges SEH caught=%d", caught);
            ICreateTypeInfo_Release(cti);
            ULONG rem = ICreateTypeLib2_Release(ctl);
            CHECK(rem == 0, "H14J-37 SaveAllChanges leaked SnapGuard pin (rem=%lu)", (unsigned long)rem);
        } else {
            ICreateTypeLib2_Release(ctl);
        }
    }
    DeleteFileW(tlbpath);
}

/* ================================================================== 10. H14J-37 (SafeArrayPutElement + Picture + PropSys) */
typedef struct FakeRI {
    const IRecordInfoVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
} FakeRI;
static HRESULT WINAPI fri_qi(IRecordInfo *T, REFIID r, void **o) { (void)T; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fri_ar(IRecordInfo *T) { return (ULONG)InterlockedIncrement(&((FakeRI *)T)->addrefs); }
static ULONG WINAPI fri_rel(IRecordInfo *T) { InterlockedIncrement(&((FakeRI *)T)->releases); return 1; }
static HRESULT WINAPI fri_init(IRecordInfo *T, PVOID p) { (void)T; memset(p, 0, 4); return S_OK; }
static HRESULT WINAPI fri_clr(IRecordInfo *T, PVOID p) { (void)T; (void)p; return S_OK; }
static HRESULT WINAPI fri_cpy(IRecordInfo *T, PVOID s, PVOID d) { (void)T; (void)s; (void)d; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static HRESULT WINAPI fri_gg(IRecordInfo *T, GUID *g) { (void)T; memset(g, 0, sizeof *g); return S_OK; }
static HRESULT WINAPI fri_gn(IRecordInfo *T, BSTR *n) { (void)T; *n = NULL; return S_OK; }
static HRESULT WINAPI fri_gs(IRecordInfo *T, ULONG *s) { (void)T; *s = 4; return S_OK; }
static HRESULT WINAPI fri_gti(IRecordInfo *T, ITypeInfo **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fri_gf(IRecordInfo *T, PVOID d, LPCOLESTR n, VARIANT *v) { (void)T; (void)d; (void)n; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fri_gfn(IRecordInfo *T, PVOID d, LPCOLESTR n, VARIANT *v, PVOID *p) { (void)T; (void)d; (void)n; (void)v; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fri_pf(IRecordInfo *T, ULONG f, PVOID d, LPCOLESTR n, VARIANT *v) { (void)T; (void)f; (void)d; (void)n; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fri_pfn(IRecordInfo *T, ULONG f, PVOID d, LPCOLESTR n, VARIANT *v) { (void)T; (void)f; (void)d; (void)n; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fri_gfnm(IRecordInfo *T, ULONG *c, BSTR *n) { (void)T; *c = 0; (void)n; return S_OK; }
static BOOL WINAPI fri_imt(IRecordInfo *T, IRecordInfo *o) { return T == o; }
static PVOID WINAPI fri_rc(IRecordInfo *T) { (void)T; return CoTaskMemAlloc(4); }
static HRESULT WINAPI fri_rcc(IRecordInfo *T, PVOID s, PVOID *o) { (void)T; (void)s; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fri_rd(IRecordInfo *T, PVOID p) { (void)T; CoTaskMemFree(p); return S_OK; }
static const IRecordInfoVtbl g_fri_vt = {
    fri_qi, fri_ar, fri_rel, fri_init, fri_clr, fri_cpy, fri_gg, fri_gn, fri_gs,
    fri_gti, fri_gf, fri_gfn, fri_pf, fri_pfn, fri_gfnm, fri_imt, fri_rc, fri_rcc, fri_rd
};

struct sa_put_ctx { SAFEARRAY *sa; LONG idx; int val; };
static void sa_put_call(void *p) { struct sa_put_ctx *c = (struct sa_put_ctx *)p; SafeArrayPutElement(c->sa, &c->idx, &c->val); }

/* Fake ICreateObject & IPropertyStore / IPropertyDescription for propsys H14J-37 */
typedef struct FakeCO {
    const ICreateObjectVtbl_t *vt;
    volatile LONG addrefs;
    volatile LONG releases;
} FakeCO;
static HRESULT WINAPI fco_qi(ICreateObject_t *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &kIID_ICreateObject)) {
        InterlockedIncrement(&((FakeCO *)T)->addrefs);
        *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fco_ar(ICreateObject_t *T) { return (ULONG)InterlockedIncrement(&((FakeCO *)T)->addrefs); }
static ULONG WINAPI fco_rel(ICreateObject_t *T) { InterlockedIncrement(&((FakeCO *)T)->releases); return 1; }
static HRESULT WINAPI fco_co(ICreateObject_t *T, REFCLSID c, IUnknown *u, REFIID r, void **o)
{ (void)T; (void)c; (void)u; (void)r; (void)o; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return E_FAIL; }
static const ICreateObjectVtbl_t g_fco_vt = { fco_qi, fco_ar, fco_rel, fco_co };

typedef struct FakeObjPS {
    const IPropStoreVtbl_t *vt;
    volatile LONG addrefs;
    volatile LONG releases;
    int seh_on_second_qi;
    int qi_count;
    SentinelUnk *val_unk;
} FakeObjPS;
static HRESULT WINAPI fops_qi(IPropStore_t *T, REFIID r, void **o)
{
    FakeObjPS *f = (FakeObjPS *)T;
    f->qi_count++;
    if (f->seh_on_second_qi && f->qi_count == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (IsEqualIID(r, &kIID_IUnknown) || IsEqualIID(r, &kIID_IPropertyStore)) {
        InterlockedIncrement(&f->addrefs);
        *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fops_ar(IPropStore_t *T) { return (ULONG)InterlockedIncrement(&((FakeObjPS *)T)->addrefs); }
static ULONG WINAPI fops_rel(IPropStore_t *T) { InterlockedIncrement(&((FakeObjPS *)T)->releases); return 1; }
static HRESULT WINAPI fops_gc(IPropStore_t *T, DWORD *c) { (void)T; *c = 0; return S_OK; }
static HRESULT WINAPI fops_ga(IPropStore_t *T, DWORD i, PKEY_t *k) { (void)T; (void)i; (void)k; return E_INVALIDARG; }
static HRESULT WINAPI fops_gv(IPropStore_t *T, const PKEY_t *k, PROPVARIANT *pv)
{
    (void)k;
    FakeObjPS *f = (FakeObjPS *)T;
    memset(pv, 0, sizeof *pv);
    pv->vt = VT_UNKNOWN;
    pv->punkVal = (IUnknown *)f->val_unk;
    InterlockedIncrement(&f->val_unk->addrefs);
    return S_OK;
}
static HRESULT WINAPI fops_sv(IPropStore_t *T, const PKEY_t *k, const PROPVARIANT *pv) { (void)T; (void)k; (void)pv; return E_NOTIMPL; }
static HRESULT WINAPI fops_cm(IPropStore_t *T) { (void)T; return S_OK; }
static const IPropStoreVtbl_t g_fops_vt = { fops_qi, fops_ar, fops_rel, fops_gc, fops_ga, fops_gv, fops_sv, fops_cm, NULL, NULL, NULL, NULL };

static HRESULT WINAPI fpd_qi(IPropDesc_t *T, REFIID r, void **o) { (void)T; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fpd_ar(IPropDesc_t *T) { (void)T; return 2; }
static ULONG WINAPI fpd_rel(IPropDesc_t *T) { (void)T; return 1; }
static HRESULT WINAPI fpd_gpk(IPropDesc_t *T, PKEY_t *k) { (void)T; memset(k, 0, sizeof *k); k->pid = 2; return S_OK; }
static HRESULT WINAPI fpd_fmt(IPropDesc_t *T, const PROPVARIANT *pv, DWORD f, LPWSTR *out)
{ (void)T; (void)pv; (void)f; (void)out; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return E_FAIL; }
static IPropDescVtbl_t g_fpd_vt;

struct ps_fac_ctx { IPropStoreFactory_t *fac; IUnknown *co; };
static void ps_fac_call(void *p)
{
    struct ps_fac_ctx *c = (struct ps_fac_ctx *)p;
    void *out = NULL;
    c->fac->vt->GetPropertyStore(c->fac, 0, c->co, &kIID_IPropertyStore, &out);
}
static void ps_from_obj_call(void *p)
{
    void *out = NULL;
    f_PSCreatePropertyStoreFromObject((IUnknown *)p, 0, &kIID_IUnknown, &out);
}
struct ps_fmt_ctx { IPropStore_t *ps; IPropDesc_t *pd; };
static void ps_fmt_call(void *p)
{
    struct ps_fmt_ctx *c = (struct ps_fmt_ctx *)p;
    LPWSTR s = NULL;
    f_PSFormatPropertyValue(c->ps, c->pd, 0, &s);
}

static void test_h14j37_sa_and_propsys(void)
{
    /* SafeArrayPutElement sa_record_copy_held SEH leak on ri */
    FakeRI fri = { &g_fri_vt, 1, 0 };
    SAFEARRAY *sa = SafeArrayCreateVectorEx(VT_RECORD, 0, 1, (PVOID)&fri);
    CHECK(sa != NULL, "H14J-37: SafeArrayCreateVectorEx");
    if (sa) {
        LONG a0 = fri.addrefs, r0 = fri.releases;
        struct sa_put_ctx spc = { sa, 0, 123 };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(sa_put_call, &spc, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE, "H14J-37: SafeArrayPutElement SEH caught=%d", caught);
        CHECK((fri.addrefs - a0) == (fri.releases - r0),
              "H14J-37: sa_record_copy_held leaked ri (da=%ld dr=%ld)", fri.addrefs - a0, fri.releases - r0);
        SafeArrayUnlock(sa);
        SafeArrayDestroy(sa);
    }

    /* PropSysStoreFactoryTearOff::GetPropertyStore SEH leak on co */
    if (f_PSGetPropertySystem) {
        IPropStoreFactory_t *fac = NULL;
        HRESULT hr = f_PSGetPropertySystem(&kIID_IPropertyStoreFactory, (void **)&fac);
        CHECK(hr == S_OK && fac, "H14J-37: PSGetPropertySystem(IPropertyStoreFactory)");
        if (fac) {
            FakeCO co = { &g_fco_vt, 0, 0 };
            struct ps_fac_ctx fc = { fac, (IUnknown *)&co };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(ps_fac_call, &fc, &sn);
            CHECK(caught && sn.code == TEST_SEH_CODE && co.addrefs == co.releases,
                  "H14J-37: GetPropertyStore SEH co(%ld/%ld) caught=%d", co.addrefs, co.releases, caught);
            fac->vt->Release(fac);
        }
    }

    /* PSCreatePropertyStoreFromObject SEH leak on ps */
    if (f_PSCreatePropertyStoreFromObject) {
        FakeObjPS fops = { &g_fops_vt, 0, 0, 1, 0, NULL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(ps_from_obj_call, &fops, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE && fops.addrefs == fops.releases,
              "H14J-37: PSCreatePropertyStoreFromObject SEH ps(%ld/%ld) caught=%d",
              fops.addrefs, fops.releases, caught);
    }

    /* PSFormatPropertyValue SEH leak on pv (VT_UNKNOWN inside pv must be released!) */
    if (f_PSFormatPropertyValue) {
        memset(&g_fpd_vt, 0, sizeof g_fpd_vt);
        g_fpd_vt.slots[0] = (void *)fpd_qi;
        g_fpd_vt.slots[1] = (void *)fpd_ar;
        g_fpd_vt.slots[2] = (void *)fpd_rel;
        g_fpd_vt.slots[3] = (void *)fpd_gpk;
        g_fpd_vt.slots[22] = (void *)fpd_fmt;
        SentinelUnk val_u = { &g_sent_vt, 0, 0, 0, 0, NULL, NULL };
        FakeObjPS fops = { &g_fops_vt, 0, 0, 0, 0, &val_u };
        IPropDesc_t pd = { &g_fpd_vt };
        struct ps_fmt_ctx fc = { (IPropStore_t *)&fops, &pd };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(ps_fmt_call, &fc, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE && val_u.addrefs == 1 && val_u.releases == 1,
              "H14J-37: PSFormatPropertyValue SEH pv unk(%ld/%ld) caught=%d",
              val_u.addrefs, val_u.releases, caught);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_rw_data = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_noaccess || !g_rw_data) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }
    memset(g_rw_data, 0xC3, 64); /* ret in NX memory */

    HMODULE hps = LoadLibraryA("propsys.dll");
    if (hps) {
        f_PSCreateMemoryPropertyStore = (pfn_PSCreateMemoryPropertyStore)GetProcAddress(hps, "PSCreateMemoryPropertyStore");
        f_PSCreatePropertyChangeArray = (pfn_PSCreatePropertyChangeArray)GetProcAddress(hps, "PSCreatePropertyChangeArray");
        f_PSRegisterPropertySchema = (pfn_PSRegisterPropertySchema)GetProcAddress(hps, "PSRegisterPropertySchema");
        f_PSUnregisterPropertySchema = (pfn_PSUnregisterPropertySchema)GetProcAddress(hps, "PSUnregisterPropertySchema");
        f_PSGetPropertySystem = (pfn_PSGetPropertySystem)GetProcAddress(hps, "PSGetPropertySystem");
        f_PSCreatePropertyStoreFromObject = (pfn_PSCreatePropertyStoreFromObject)GetProcAddress(hps, "PSCreatePropertyStoreFromObject");
        f_PSFormatPropertyValue = (pfn_PSFormatPropertyValue)GetProcAddress(hps, "PSFormatPropertyValue");
        f_PSPropertyBag_ReadStr = (pfn_PSPropertyBag_ReadStr)GetProcAddress(hps, "PSPropertyBag_ReadStr");
        f_PSPropertyBag_ReadStrAlloc = (pfn_PSPropertyBag_ReadStrAlloc)GetProcAddress(hps, "PSPropertyBag_ReadStrAlloc");
    }
    HMODULE hoa = GetModuleHandleA("oleaut32.dll");
    if (hoa) {
        f_OleCreatePropertyFrameIndirect = (pfn_OleCreatePropertyFrameIndirect)GetProcAddress(hoa, "OleCreatePropertyFrameIndirect");
        f_RegisterTypeLibForUser = (pfn_RegisterTypeLibForUser)GetProcAddress(hoa, "RegisterTypeLibForUser");
        f_UnRegisterTypeLibForUser = (pfn_UnRegisterTypeLibForUser)GetProcAddress(hoa, "UnRegisterTypeLibForUser");
    }

    test_h14j1_varbstrcat();
    test_h14j3_propchange_array();
    test_h14j6_recordcopy_seh();
    test_h14j8_propsys_locks();
    test_h14j10_dirty_out_and_h14j34();
    test_h14j13_dispcallfunc();
    test_h14j15_and_h14j37_font_propframe();
    test_h14j32_base_depth_seh();
    test_h14j33_and_record_and_savectl();
    test_h14j37_sa_and_propsys();

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_rw_data, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H14J_OLEAUT_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H14J_OLEAUT_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
