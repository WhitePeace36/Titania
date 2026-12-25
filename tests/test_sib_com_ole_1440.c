/*
 * Regression test for SIB-COM-2,3,6,12,13 (Clear-Before-Release UAF & Dirty-*out Release After FAILED(hr))
 * across the 8 owned OLE/Shell/URLMon/ORPC files:
 *   1. src/ole32_propset.cpp: tt_PropVariantClear (VT_UNKNOWN SEH, VT_DISPATCH re-entry,
 *      VT_VECTOR|VT_VARIANT re-entry/SEH + cyclic STG_E_INVALIDPARAMETER, VT_ARRAY|VT_UNKNOWN locked+re-entry)
 *   2. src/shell_ext.cpp: tt_ReleaseStgMedium (pUnkForRelease + TYMED_ISTREAM SEH/re-entry) &
 *      WindowFromAccessibleObject (dirty get_accParent *out on FAILED(hr))
 *   3. src/ole32_ext.cpp: tt_STGMEDIUM_UserFree (TYMED_NULL + TYMED_ISTREAM SEH),
 *      tt_STGMEDIUM_UserUnmarshal (old pUnkForRelease SEH), CoGetInstanceFromFile (dirty QI *out),
 *      MonikerCommonPrefixWith (dirty Enum *out), DataCache::Load (dirty EnumElements *out)
 *   4. src/ole32_moniker.cpp: CompositeMoniker::GetTimeOfLastChange & IsRunning (dirty ComposeWith *out),
 *      CompositeMoniker::CommonPrefixWith (dirty Enum *out), MkParseDisplayName (dirty GetRunningObjectTable *out)
 *   5. src/ole32_ole1.cpp: MonikerRelativePathTo (dirty RelativePathTo *out on FAILED(hr) + MK_S_HIM release)
 *   6. src/oleaut32_ext.cpp: OleSavePictureFile (dirty QI(IPicture) *out on E_NOINTERFACE)
 *   7. src/urlmon.cpp: try_install_mime_filter (dirty CreateInstance & QI(IInternetProtocolSink) *out),
 *      BindInfoTearOff::GetBindInfo (dirty QueryService(IBindCallbackRedirect) *out), ProxyUrlBsc lifecycle
 *   8. src/orpc.cpp: ndr_proxy (dirty CreateProxy *ppProxy on E_NOINTERFACE + unprobed *ppProxy on S_OK with NULL *ppv)
 */
#define _WIN32_WINNT 0x0602
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <urlmon.h>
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

#define TEST_SEH_CODE 0xE01440C0u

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

/* ---- Generic sentinel COM object (tracks AddRef/Release, optional re-entry / SEH) ---- */
typedef struct SentinelUnk SentinelUnk;
typedef void (*sentinel_cb_t)(SentinelUnk *self);

struct SentinelUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG addrefs;
    volatile LONG releases;
    int raise_on_first;
    sentinel_cb_t on_release;
    void *ctx;
};

static HRESULT WINAPI sentinel_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) {
        if (ppv) *ppv = This;
        InterlockedIncrement(&((SentinelUnk *)This)->addrefs);
        return S_OK;
    }
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sentinel_addref(IUnknown *This)
{
    SentinelUnk *s = (SentinelUnk *)This;
    return (ULONG)InterlockedIncrement(&s->addrefs);
}
static ULONG WINAPI sentinel_release(IUnknown *This)
{
    SentinelUnk *s = (SentinelUnk *)This;
    LONG n = InterlockedIncrement(&s->releases);
    if (s->on_release && n == 1) s->on_release(s);
    if (s->raise_on_first && n == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
static const IUnknownVtbl g_sentinel_vtbl = { sentinel_qi, sentinel_addref, sentinel_release };

static void sentinel_init(SentinelUnk *s, int raise_first, sentinel_cb_t cb, void *ctx)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_sentinel_vtbl;
    s->raise_on_first = raise_first;
    s->on_release = cb;
    s->ctx = ctx;
}

/* ============================================================================
 * 1. SIB-COM-2: src/ole32_propset.cpp (PropVariantClear)
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_PropVariantClear)(PROPVARIANT *);
static pfn_PropVariantClear g_PropVariantClear = NULL;

static void call_pv_clear(void *arg) { g_PropVariantClear((PROPVARIANT *)arg); }

static void pv_reenter_cb(SentinelUnk *s)
{
    PROPVARIANT *pv = (PROPVARIANT *)s->ctx;
    CHECK(pv->vt == VT_EMPTY, "PropVariantClear must set vt=VT_EMPTY before Release (got %u)", (unsigned)pv->vt);
    g_PropVariantClear(pv);
}

static void test_propvariant_clear_uaf(void)
{
    if (!g_PropVariantClear) { CHECK(0, "PropVariantClear missing"); return; }

    /* 1a. VT_UNKNOWN SEH unwind -> must not double-Release on subsequent PropVariantClear */
    {
        SentinelUnk u;
        sentinel_init(&u, 1, NULL, NULL);
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&u;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_pv_clear, &pv, &n);
        CHECK(caught && n.code == TEST_SEH_CODE, "1a: expected SEH unwind (caught=%d code=%#lx)", caught, (unsigned long)n.code);
        CHECK(pv.vt == VT_EMPTY && pv.punkVal == NULL, "1a: pv not cleared before Release (vt=%u punk=%p)", (unsigned)pv.vt, pv.punkVal);
        CHECK(u.releases == 1, "1a: expected 1 release after unwind, got %ld", (long)u.releases);
        CHECK(g_PropVariantClear(&pv) == S_OK, "1a: second PropVariantClear failed");
        CHECK(u.releases == 1, "1a: double-Release UAF on second PropVariantClear (releases=%ld)", (long)u.releases);
    }

    /* 1b. VT_DISPATCH re-entrant PropVariantClear inside Release */
    {
        PROPVARIANT pv;
        SentinelUnk u;
        sentinel_init(&u, 0, pv_reenter_cb, &pv);
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_DISPATCH;
        pv.pdispVal = (IDispatch *)&u;
        CHECK(g_PropVariantClear(&pv) == S_OK, "1b: PropVariantClear failed");
        CHECK(u.releases == 1, "1b: re-entrant double-Release (releases=%ld)", (long)u.releases);
        CHECK(pv.vt == VT_EMPTY && pv.pdispVal == NULL, "1b: pv not empty");
    }

    /* 1c. VT_VECTOR | VT_VARIANT containing VT_UNKNOWN (re-entry + SEH unwind) */
    {
        PROPVARIANT outer;
        SentinelUnk u;
        sentinel_init(&u, 1, pv_reenter_cb, &outer);
        PROPVARIANT *elems = (PROPVARIANT *)CoTaskMemAlloc(sizeof(PROPVARIANT));
        CHECK(elems != NULL, "1c: CoTaskMemAlloc failed");
        if (elems) {
            memset(elems, 0, sizeof(PROPVARIANT));
            elems[0].vt = VT_UNKNOWN;
            elems[0].punkVal = (IUnknown *)&u;
            memset(&outer, 0, sizeof(outer));
            outer.vt = VT_VECTOR | VT_VARIANT;
            outer.capropvar.cElems = 1;
            outer.capropvar.pElems = elems;
            struct seh_node n = { 0, 0 };
            int caught = seh_call(call_pv_clear, &outer, &n);
            CHECK(caught && n.code == TEST_SEH_CODE, "1c: expected SEH unwind");
            CHECK(outer.vt == VT_EMPTY && outer.capropvar.pElems == NULL, "1c: outer not cleared before Release");
            CHECK(u.releases == 1, "1c: vector double-Release (releases=%ld)", (long)u.releases);
            CHECK(g_PropVariantClear(&outer) == S_OK, "1c: second clear failed");
            CHECK(u.releases == 1, "1c: second clear double-Released (releases=%ld)", (long)u.releases);
            CoTaskMemFree(elems);
        }
    }

    /* 1d. Cyclic VT_VECTOR | VT_VARIANT on stack must return STG_E_INVALIDPARAMETER without freeing stack */
    {
        PROPVARIANT cyc;
        memset(&cyc, 0, sizeof(cyc));
        cyc.vt = VT_VECTOR | VT_VARIANT;
        cyc.capropvar.cElems = 1;
        cyc.capropvar.pElems = &cyc;
        HRESULT hr = g_PropVariantClear(&cyc);
        CHECK(hr == STG_E_INVALIDPARAMETER, "1d: cyclic vector hr=%#lx", (unsigned long)hr);
        CHECK(cyc.vt == (VT_VECTOR | VT_VARIANT) && cyc.capropvar.pElems == &cyc, "1d: cyclic vector corrupted");
    }

    /* 1e. VT_ARRAY | VT_UNKNOWN: locked preserves *pv; unlocked clears before Release */
    {
        SAFEARRAYBOUND b = { 1, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UNKNOWN, 1, &b);
        CHECK(sa != NULL, "1e: SafeArrayCreate failed");
        if (sa) {
            PROPVARIANT pv;
            SentinelUnk u;
            sentinel_init(&u, 0, pv_reenter_cb, &pv);
            LONG idx = 0;
            IUnknown *put = (IUnknown *)&u;
            CHECK(SafeArrayPutElement(sa, &idx, put) == S_OK, "1e: SafeArrayPutElement failed");
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_ARRAY | VT_UNKNOWN;
            pv.parray = sa;
            CHECK(SafeArrayLock(sa) == S_OK, "1e: SafeArrayLock failed");
            HRESULT hr = g_PropVariantClear(&pv);
            CHECK(hr == DISP_E_ARRAYISLOCKED, "1e: locked array hr=%#lx", (unsigned long)hr);
            CHECK(pv.vt == (VT_ARRAY | VT_UNKNOWN) && pv.parray == sa, "1e: locked array modified pv");
            CHECK(u.releases == 0, "1e: locked array released element (%ld)", (long)u.releases);
            CHECK(SafeArrayUnlock(sa) == S_OK, "1e: SafeArrayUnlock failed");
            hr = g_PropVariantClear(&pv);
            CHECK(hr == S_OK, "1e: unlocked array clear hr=%#lx", (unsigned long)hr);
            CHECK(pv.vt == VT_EMPTY && pv.parray == NULL, "1e: unlocked array pv not cleared");
            CHECK(u.releases == 1, "1e: unlocked array element releases=%ld", (long)u.releases);
        }
    }
}

/* ============================================================================
 * 2. SIB-COM-3: ReleaseStgMedium (shell_ext.cpp) & STGMEDIUM_UserFree/Unmarshal (ole32_ext.cpp)
 * ============================================================================ */
typedef void (WINAPI *pfn_ReleaseStgMedium)(STGMEDIUM *);
typedef ULONG (WINAPI *pfn_STGMEDIUM_UserSize)(ULONG *, ULONG, STGMEDIUM *);
typedef unsigned char *(WINAPI *pfn_STGMEDIUM_UserMarshal)(ULONG *, unsigned char *, STGMEDIUM *);
typedef unsigned char *(WINAPI *pfn_STGMEDIUM_UserUnmarshal)(ULONG *, unsigned char *, STGMEDIUM *);
typedef void (WINAPI *pfn_STGMEDIUM_UserFree)(ULONG *, STGMEDIUM *);

static pfn_ReleaseStgMedium g_ReleaseStgMedium = NULL;
static pfn_STGMEDIUM_UserSize g_STGMEDIUM_UserSize = NULL;
static pfn_STGMEDIUM_UserMarshal g_STGMEDIUM_UserMarshal = NULL;
static pfn_STGMEDIUM_UserUnmarshal g_STGMEDIUM_UserUnmarshal = NULL;
static pfn_STGMEDIUM_UserFree g_STGMEDIUM_UserFree = NULL;

static void call_rel_stg(void *arg) { g_ReleaseStgMedium((STGMEDIUM *)arg); }

struct userfree_arg { ULONG flags; STGMEDIUM *m; };
static void call_stg_userfree(void *arg)
{
    struct userfree_arg *a = (struct userfree_arg *)arg;
    g_STGMEDIUM_UserFree(&a->flags, a->m);
}

struct userunmarshal_arg { ULONG flags; unsigned char *buf; STGMEDIUM *m; };
static void call_stg_userunmarshal(void *arg)
{
    struct userunmarshal_arg *a = (struct userunmarshal_arg *)arg;
    g_STGMEDIUM_UserUnmarshal(&a->flags, a->buf, a->m);
}

static void stg_reenter_cb(SentinelUnk *s)
{
    STGMEDIUM *m = (STGMEDIUM *)s->ctx;
    CHECK(m->tymed == TYMED_NULL && m->pUnkForRelease == NULL,
          "ReleaseStgMedium must clear m before Release (tymed=%lu unk=%p)", (unsigned long)m->tymed, m->pUnkForRelease);
    g_ReleaseStgMedium(m);
}

static void test_stgmedium_clear_uaf(void)
{
    if (!g_ReleaseStgMedium || !g_STGMEDIUM_UserFree || !g_STGMEDIUM_UserMarshal || !g_STGMEDIUM_UserUnmarshal || !g_STGMEDIUM_UserSize) {
        CHECK(0, "STGMEDIUM exports missing");
        return;
    }

    /* 2a. ReleaseStgMedium with pUnkForRelease (re-entry + SEH) */
    {
        STGMEDIUM m;
        SentinelUnk u;
        sentinel_init(&u, 1, stg_reenter_cb, &m);
        memset(&m, 0, sizeof(m));
        m.tymed = TYMED_HGLOBAL;
        m.hGlobal = NULL;
        m.pUnkForRelease = (IUnknown *)&u;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_rel_stg, &m, &n);
        CHECK(caught && n.code == TEST_SEH_CODE, "2a: expected SEH");
        CHECK(m.tymed == TYMED_NULL && m.pUnkForRelease == NULL, "2a: m not cleared before Release");
        CHECK(u.releases == 1, "2a: releases=%ld", (long)u.releases);
        g_ReleaseStgMedium(&m);
        CHECK(u.releases == 1, "2a: double-Release on second ReleaseStgMedium (releases=%ld)", (long)u.releases);
    }

    /* 2b. ReleaseStgMedium with TYMED_ISTREAM (pUnkForRelease==NULL) SEH */
    {
        STGMEDIUM m;
        SentinelUnk stm;
        sentinel_init(&stm, 1, NULL, NULL);
        memset(&m, 0, sizeof(m));
        m.tymed = TYMED_ISTREAM;
        m.pstm = (IStream *)&stm;
        m.pUnkForRelease = NULL;
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_rel_stg, &m, &n);
        CHECK(caught && n.code == TEST_SEH_CODE, "2b: expected SEH");
        CHECK(m.tymed == TYMED_NULL && m.pstm == NULL, "2b: m not cleared before Release");
        CHECK(stm.releases == 1, "2b: releases=%ld", (long)stm.releases);
        g_ReleaseStgMedium(&m);
        CHECK(stm.releases == 1, "2b: double-Release on second ReleaseStgMedium (releases=%ld)", (long)stm.releases);
    }

    /* 2c. STGMEDIUM_UserFree with TYMED_NULL + pUnkForRelease SEH */
    {
        STGMEDIUM m;
        SentinelUnk u;
        sentinel_init(&u, 1, NULL, NULL);
        memset(&m, 0, sizeof(m));
        m.tymed = TYMED_NULL;
        m.pUnkForRelease = (IUnknown *)&u;
        struct userfree_arg a = { (MSHCTX_INPROC << 16) | 0, &m };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_stg_userfree, &a, &n);
        CHECK(caught && n.code == TEST_SEH_CODE, "2c: expected SEH");
        CHECK(m.pUnkForRelease == NULL, "2c: pUnkForRelease not cleared before Release");
        g_STGMEDIUM_UserFree(&a.flags, &m);
        CHECK(u.releases == 1, "2c: double-Release in STGMEDIUM_UserFree TYMED_NULL (releases=%ld)", (long)u.releases);
    }

    /* 2d. STGMEDIUM_UserFree with TYMED_ISTREAM + pUnkForRelease SEH on pstm */
    {
        STGMEDIUM m;
        SentinelUnk stm, unk;
        sentinel_init(&stm, 1, NULL, NULL);
        sentinel_init(&unk, 0, NULL, NULL);
        memset(&m, 0, sizeof(m));
        m.tymed = TYMED_ISTREAM;
        m.pstm = (IStream *)&stm;
        m.pUnkForRelease = (IUnknown *)&unk;
        struct userfree_arg a = { (MSHCTX_INPROC << 16) | 0, &m };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_stg_userfree, &a, &n);
        CHECK(caught && n.code == TEST_SEH_CODE, "2d: expected SEH");
        CHECK(m.pstm == NULL, "2d: pstm not cleared before Release");
        g_STGMEDIUM_UserFree(&a.flags, &m);
        CHECK(stm.releases == 1, "2d: pstm double-Released (releases=%ld)", (long)stm.releases);
        CHECK(unk.releases == 1, "2d: pUnkForRelease should be released once (releases=%ld)", (long)unk.releases);
    }

    /* 2e. STGMEDIUM_UserUnmarshal replacing old pUnkForRelease that raises SEH */
    {
        SentinelUnk src_u, old_u;
        sentinel_init(&src_u, 0, NULL, NULL);
        sentinel_init(&old_u, 1, NULL, NULL);
        STGMEDIUM src, dst;
        memset(&src, 0, sizeof(src));
        src.tymed = TYMED_NULL;
        src.pUnkForRelease = (IUnknown *)&src_u;
        ULONG flags = MSHCTX_INPROC;
        unsigned char wire[512];
        memset(wire, 0, sizeof(wire));
        ULONG sz = g_STGMEDIUM_UserSize(&flags, 0, &src);
        CHECK(sz > 8 && sz <= sizeof(wire), "2e: UserSize=%lu", (unsigned long)sz);
        if (sz > 8 && sz <= sizeof(wire)) {
            unsigned char *end = g_STGMEDIUM_UserMarshal(&flags, wire, &src);
            CHECK(end > wire + 8 && end <= wire + sz, "2e: UserMarshal failed");
            memset(&dst, 0, sizeof(dst));
            dst.tymed = TYMED_NULL;
            dst.pUnkForRelease = (IUnknown *)&old_u;
            struct userunmarshal_arg a = { flags, wire, &dst };
            struct seh_node n = { 0, 0 };
            int caught = seh_call(call_stg_userunmarshal, &a, &n);
            CHECK(caught && n.code == TEST_SEH_CODE, "2e: expected SEH");
            CHECK(dst.pUnkForRelease == NULL, "2e: old pUnkForRelease not cleared before Release");
            g_STGMEDIUM_UserFree(&flags, &dst);
            CHECK(old_u.releases == 1, "2e: old pUnkForRelease double-Released (releases=%ld)", (long)old_u.releases);
        }
    }
}

/* ============================================================================
 * 3. SIB-COM-12: ole32_ext.cpp (CoGetInstanceFromFile, MonikerCommonPrefixWith, DataCache::Load)
 * ============================================================================ */
static const GUID CLSID_SibTestFileObj = { 0x1440c001, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };

typedef struct DirtyQIObj {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *dirty_out;
    const GUID *fail_iid;
} DirtyQIObj;

static HRESULT WINAPI dqi_qi(IUnknown *This, REFIID riid, void **ppv)
{
    DirtyQIObj *o = (DirtyQIObj *)This;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = This; InterlockedIncrement(&o->refs); return S_OK; }
    if (IsEqualIID(riid, o->fail_iid)) {
        *ppv = o->dirty_out; /* dirty *out on E_NOINTERFACE! */
        return E_NOINTERFACE;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dqi_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((DirtyQIObj *)This)->refs); }
static ULONG WINAPI dqi_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((DirtyQIObj *)This)->refs); }
static const IUnknownVtbl g_dqi_vtbl = { dqi_qi, dqi_addref, dqi_release };

typedef struct SimpleCF {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *obj;
    HRESULT fail_hr;
} SimpleCF;

static HRESULT WINAPI scf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = This;
        InterlockedIncrement(&((SimpleCF *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI scf_addref(IClassFactory *This) { return (ULONG)InterlockedIncrement(&((SimpleCF *)This)->refs); }
static ULONG WINAPI scf_release(IClassFactory *This) { return (ULONG)InterlockedDecrement(&((SimpleCF *)This)->refs); }
static HRESULT WINAPI scf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    SimpleCF *cf = (SimpleCF *)This;
    (void)outer;
    if (FAILED(cf->fail_hr)) {
        *ppv = cf->obj; /* dirty *out on FAILED(hr)! */
        return cf->fail_hr;
    }
    if (!cf->obj) { *ppv = NULL; return E_FAIL; }
    return IUnknown_QueryInterface(cf->obj, riid, ppv);
}
static HRESULT WINAPI scf_lock(IClassFactory *This, BOOL f) { (void)This; (void)f; return S_OK; }
static const IClassFactoryVtbl g_scf_vtbl = { scf_qi, scf_addref, scf_release, scf_create, scf_lock };

/* Minimal custom IMoniker for ole32_ext / ole32_moniker / ole32_ole1 dirty-*out tests */
typedef struct DirtyMoniker {
    const IMonikerVtbl *lpVtbl;
    volatile LONG refs;
    DWORD sys_mk;
    IUnknown *dirty_compose;
    IUnknown *dirty_enum;
    IUnknown *dirty_rel;
    HRESULT rel_hr;
} DirtyMoniker;

static HRESULT WINAPI dmk_qi(IMoniker *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        *ppv = This;
        InterlockedIncrement(&((DirtyMoniker *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmk_addref(IMoniker *This) { return (ULONG)InterlockedIncrement(&((DirtyMoniker *)This)->refs); }
static ULONG WINAPI dmk_release(IMoniker *This) { return (ULONG)InterlockedDecrement(&((DirtyMoniker *)This)->refs); }
static HRESULT WINAPI dmk_getclsid(IMoniker *This, CLSID *c) { (void)This; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI dmk_isdirty(IMoniker *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI dmk_load(IMoniker *This, IStream *s) { (void)This; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dmk_save(IMoniker *This, IStream *s, BOOL d) { (void)This; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI dmk_getsizemax(IMoniker *This, ULARGE_INTEGER *u) { (void)This; u->QuadPart = 0; return S_OK; }
static HRESULT WINAPI dmk_bindtoobj(IMoniker *This, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)This; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_bindtostg(IMoniker *This, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)This; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_reduce(IMoniker *This, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **r) { (void)This; (void)b; (void)h; (void)l; *r = NULL; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI dmk_compose(IMoniker *This, IMoniker *right, BOOL only_not_gen, IMoniker **out)
{
    DirtyMoniker *m = (DirtyMoniker *)This;
    (void)right; (void)only_not_gen;
    *out = (IMoniker *)m->dirty_compose;
    return MK_E_NOOBJECT;
}
static HRESULT WINAPI dmk_enum(IMoniker *This, BOOL fwd, IEnumMoniker **out)
{
    DirtyMoniker *m = (DirtyMoniker *)This;
    (void)fwd;
    *out = (IEnumMoniker *)m->dirty_enum;
    return E_FAIL;
}
static HRESULT WINAPI dmk_isequal(IMoniker *This, IMoniker *other) { (void)This; (void)other; return S_FALSE; }
static HRESULT WINAPI dmk_hash(IMoniker *This, DWORD *h) { (void)This; *h = 1; return S_OK; }
static HRESULT WINAPI dmk_isrunning(IMoniker *This, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)This; (void)b; (void)l; (void)n; return S_FALSE; }
static HRESULT WINAPI dmk_gettime(IMoniker *This, IBindCtx *b, IMoniker *l, FILETIME *t) { (void)This; (void)b; (void)l; (void)t; return MK_E_UNAVAILABLE; }
static HRESULT WINAPI dmk_inverse(IMoniker *This, IMoniker **o) { (void)This; *o = NULL; return MK_E_NOINVERSE; }
static HRESULT WINAPI dmk_commonprefix(IMoniker *This, IMoniker *other, IMoniker **o) { (void)This; (void)other; *o = NULL; return MK_E_NOPREFIX; }
static HRESULT WINAPI dmk_relpath(IMoniker *This, IMoniker *other, IMoniker **o)
{
    DirtyMoniker *m = (DirtyMoniker *)This;
    (void)other;
    *o = (IMoniker *)m->dirty_rel;
    if (SUCCEEDED(m->rel_hr) && m->dirty_rel) IUnknown_AddRef(m->dirty_rel);
    return m->rel_hr;
}
static HRESULT WINAPI dmk_getdisplay(IMoniker *This, IBindCtx *b, IMoniker *l, LPOLESTR *o) { (void)This; (void)b; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmk_parse(IMoniker *This, IBindCtx *b, IMoniker *l, LPOLESTR s, ULONG *e, IMoniker **o) { (void)This; (void)b; (void)l; (void)s; *e = 0; *o = NULL; return MK_E_SYNTAX; }
static HRESULT WINAPI dmk_issys(IMoniker *This, DWORD *s) { *s = ((DirtyMoniker *)This)->sys_mk; return S_OK; }

static const IMonikerVtbl g_dmk_vtbl = {
    dmk_qi, dmk_addref, dmk_release,
    dmk_getclsid, dmk_isdirty, dmk_load, dmk_save, dmk_getsizemax,
    dmk_bindtoobj, dmk_bindtostg, dmk_reduce, dmk_compose, dmk_enum,
    dmk_isequal, dmk_hash, dmk_isrunning, dmk_gettime, dmk_inverse,
    dmk_commonprefix, dmk_relpath, dmk_getdisplay, dmk_parse, dmk_issys
};

/* Minimal custom IStorage whose EnumElements writes dirty *out on E_FAIL */
typedef struct DirtyStg {
    const IStorageVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *dirty_enum;
} DirtyStg;

static HRESULT WINAPI dstg_qi(IStorage *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStorage)) {
        *ppv = This;
        InterlockedIncrement(&((DirtyStg *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dstg_addref(IStorage *This) { return (ULONG)InterlockedIncrement(&((DirtyStg *)This)->refs); }
static ULONG WINAPI dstg_release(IStorage *This) { return (ULONG)InterlockedDecrement(&((DirtyStg *)This)->refs); }
static HRESULT WINAPI dstg_cstm(IStorage *T, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { (void)T;(void)n;(void)m;(void)r1;(void)r2;*o=NULL;return E_NOTIMPL; }
static HRESULT WINAPI dstg_ostm(IStorage *T, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o) { (void)T;(void)n;(void)r1;(void)m;(void)r2;*o=NULL;return STG_E_FILENOTFOUND; }
static HRESULT WINAPI dstg_cstg(IStorage *T, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)T;(void)n;(void)m;(void)r1;(void)r2;*o=NULL;return E_NOTIMPL; }
static HRESULT WINAPI dstg_ostg(IStorage *T, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **o) { (void)T;(void)n;(void)p;(void)m;(void)s;(void)r;*o=NULL;return E_NOTIMPL; }
static HRESULT WINAPI dstg_copyto(IStorage *T, DWORD c, const IID *r, SNB s, IStorage *d) { (void)T;(void)c;(void)r;(void)s;(void)d;return E_NOTIMPL; }
static HRESULT WINAPI dstg_move(IStorage *T, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)T;(void)n;(void)d;(void)nn;(void)f;return E_NOTIMPL; }
static HRESULT WINAPI dstg_commit(IStorage *T, DWORD f) { (void)T;(void)f;return S_OK; }
static HRESULT WINAPI dstg_revert(IStorage *T) { (void)T;return S_OK; }
static HRESULT WINAPI dstg_enum(IStorage *This, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **out)
{
    (void)r1; (void)r2; (void)r3;
    *out = (IEnumSTATSTG *)((DirtyStg *)This)->dirty_enum;
    return E_FAIL;
}
static HRESULT WINAPI dstg_destroy(IStorage *T, const OLECHAR *n) { (void)T;(void)n;return E_NOTIMPL; }
static HRESULT WINAPI dstg_rename(IStorage *T, const OLECHAR *o, const OLECHAR *n) { (void)T;(void)o;(void)n;return E_NOTIMPL; }
static HRESULT WINAPI dstg_settimes(IStorage *T, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)T;(void)n;(void)c;(void)a;(void)m;return E_NOTIMPL; }
static HRESULT WINAPI dstg_setclass(IStorage *T, REFCLSID c) { (void)T;(void)c;return S_OK; }
static HRESULT WINAPI dstg_setbits(IStorage *T, DWORD s, DWORD m) { (void)T;(void)s;(void)m;return S_OK; }
static HRESULT WINAPI dstg_stat(IStorage *T, STATSTG *s, DWORD f)
{
    (void)T; (void)f;
    memset(s, 0, sizeof(*s));
    s->type = STGTY_STORAGE;
    return S_OK;
}
static const IStorageVtbl g_dstg_vtbl = {
    dstg_qi, dstg_addref, dstg_release,
    dstg_cstm, dstg_ostm, dstg_cstg, dstg_ostg, dstg_copyto, dstg_move,
    dstg_commit, dstg_revert, dstg_enum, dstg_destroy, dstg_rename,
    dstg_settimes, dstg_setclass, dstg_setbits, dstg_stat
};

static void test_ole32_ext_dirty_out(void)
{
    /* 3a. CoGetInstanceFromFile: dirty *pf on QI(IID_IPersistFile) E_NOINTERFACE */
    {
        SentinelUnk dirty;
        sentinel_init(&dirty, 0, NULL, NULL);
        DirtyQIObj obj = { &g_dqi_vtbl, 1, (IUnknown *)&dirty, &IID_IPersistFile };
        SimpleCF cf = { &g_scf_vtbl, 1, (IUnknown *)&obj, S_OK };
        DWORD cookie = 0;
        HRESULT hr = CoRegisterClassObject(&CLSID_SibTestFileObj, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        CHECK(hr == S_OK, "3a: CoRegisterClassObject hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            MULTI_QI mqi = { &IID_IUnknown, NULL, S_OK };
            CLSID cid = CLSID_SibTestFileObj;
            hr = CoGetInstanceFromFile(NULL, &cid, NULL, CLSCTX_INPROC_SERVER, STGM_READ, L"C:\\sib1440_dummy.txt", 1, &mqi);
            CHECK(hr == E_NOINTERFACE, "3a: CoGetInstanceFromFile hr=%#lx", (unsigned long)hr);
            CHECK(dirty.releases == 0, "3a: CoGetInstanceFromFile released dirty *pf on E_NOINTERFACE (releases=%ld)", (long)dirty.releases);
            CoRevokeClassObject(cookie);
        }
    }

    /* 3b. MonikerCommonPrefixWith (ole32_ext.cpp:4116): dirty *e on Enum E_FAIL */
    {
        SentinelUnk dirty;
        sentinel_init(&dirty, 0, NULL, NULL);
        DirtyMoniker a = { &g_dmk_vtbl, 1, MKSYS_NONE, NULL, (IUnknown *)&dirty, NULL, E_NOTIMPL };
        IMoniker *b = NULL, *pref = NULL;
        CHECK(CreateItemMoniker(L"!", L"itemB", &b) == S_OK && b, "3b: CreateItemMoniker failed");
        if (b) {
            MonikerCommonPrefixWith((IMoniker *)&a, b, &pref);
            if (pref) IMoniker_Release(pref);
            CHECK(dirty.releases == 0, "3b: MonikerCommonPrefixWith released dirty *e on E_FAIL (releases=%ld)", (long)dirty.releases);
            IMoniker_Release(b);
        }
    }

    /* 3c. DataCache::Load (ole32_ext.cpp:2505): dirty *en on EnumElements E_FAIL */
    {
        SentinelUnk dirty;
        sentinel_init(&dirty, 0, NULL, NULL);
        DirtyStg stg = { &g_dstg_vtbl, 1, (IUnknown *)&dirty };
        IPersistStorage *ps = NULL;
        HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
        CHECK(hr == S_OK && ps, "3c: CreateDataCache hr=%#lx", (unsigned long)hr);
        if (ps) {
            hr = IPersistStorage_Load(ps, (IStorage *)&stg);
            CHECK(SUCCEEDED(hr), "3c: DataCache::Load hr=%#lx", (unsigned long)hr);
            CHECK(dirty.releases == 0, "3c: DataCache::Load released dirty *en on E_FAIL (releases=%ld)", (long)dirty.releases);
            IPersistStorage_Release(ps);
        }
    }
}

/* ============================================================================
 * 4. SIB-COM-12: ole32_moniker.cpp (CompositeMoniker + MkParseDisplayName)
 * ============================================================================ */
typedef struct DirtyBindCtx {
    const IBindCtxVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *dirty_rot;
} DirtyBindCtx;

static HRESULT WINAPI dbc_qi(IBindCtx *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindCtx)) { *o = T; InterlockedIncrement(&((DirtyBindCtx *)T)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dbc_addref(IBindCtx *T) { return (ULONG)InterlockedIncrement(&((DirtyBindCtx *)T)->refs); }
static ULONG WINAPI dbc_release(IBindCtx *T) { return (ULONG)InterlockedDecrement(&((DirtyBindCtx *)T)->refs); }
static HRESULT WINAPI dbc_reg(IBindCtx *T, IUnknown *u) { (void)T;(void)u;return S_OK; }
static HRESULT WINAPI dbc_rev(IBindCtx *T, IUnknown *u) { (void)T;(void)u;return S_OK; }
static HRESULT WINAPI dbc_relbound(IBindCtx *T) { (void)T;return S_OK; }
static HRESULT WINAPI dbc_setopts(IBindCtx *T, BIND_OPTS *o) { (void)T;(void)o;return S_OK; }
static HRESULT WINAPI dbc_getopts(IBindCtx *T, BIND_OPTS *o) { (void)T;(void)o;return S_OK; }
static HRESULT WINAPI dbc_getrot(IBindCtx *This, IRunningObjectTable **out)
{
    *out = (IRunningObjectTable *)((DirtyBindCtx *)This)->dirty_rot;
    return E_FAIL;
}
static HRESULT WINAPI dbc_regparam(IBindCtx *T, LPOLESTR k, IUnknown *u) { (void)T;(void)k;(void)u;return S_OK; }
static HRESULT WINAPI dbc_getparam(IBindCtx *T, LPOLESTR k, IUnknown **o) { (void)T;(void)k;*o=NULL;return E_FAIL; }
static HRESULT WINAPI dbc_enumparam(IBindCtx *T, IEnumString **o) { (void)T;*o=NULL;return E_NOTIMPL; }
static HRESULT WINAPI dbc_revparam(IBindCtx *T, LPOLESTR k) { (void)T;(void)k;return S_OK; }
static const IBindCtxVtbl g_dbc_vtbl = {
    dbc_qi, dbc_addref, dbc_release,
    dbc_reg, dbc_rev, dbc_relbound, dbc_setopts, dbc_getopts,
    dbc_getrot, dbc_regparam, dbc_getparam, dbc_enumparam, dbc_revparam
};

static void test_ole32_moniker_dirty_out(void)
{
    IMoniker *m1 = NULL, *m2 = NULL, *comp = NULL;
    IBindCtx *bc = NULL;
    CHECK(CreateItemMoniker(L"!", L"a", &m1) == S_OK && m1, "4: m1");
    CHECK(CreateItemMoniker(L"!", L"b", &m2) == S_OK && m2, "4: m2");
    CHECK(CreateGenericComposite(m1, m2, &comp) == S_OK && comp, "4: comp");
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "4: bc");
    if (comp && bc) {
        /* 4a. CompositeMoniker::GetTimeOfLastChange & IsRunning: dirty *full on ComposeWith MK_E_NOOBJECT */
        SentinelUnk dirty_c;
        sentinel_init(&dirty_c, 0, NULL, NULL);
        DirtyMoniker left = { &g_dmk_vtbl, 1, MKSYS_ITEMMONIKER, (IUnknown *)&dirty_c, NULL, NULL, E_NOTIMPL };
        FILETIME ft = { 0, 0 };
        HRESULT hr = IMoniker_GetTimeOfLastChange(comp, bc, (IMoniker *)&left, &ft);
        CHECK(hr == MK_E_NOTBINDABLE, "4a: GetTimeOfLastChange hr=%#lx", (unsigned long)hr);
        CHECK(dirty_c.releases == 0, "4a: GetTimeOfLastChange released dirty *full (releases=%ld)", (long)dirty_c.releases);

        hr = IMoniker_IsRunning(comp, bc, (IMoniker *)&left, NULL);
        CHECK(hr == S_FALSE, "4a: IsRunning hr=%#lx", (unsigned long)hr);
        CHECK(dirty_c.releases == 0, "4a: IsRunning released dirty *full (releases=%ld)", (long)dirty_c.releases);

        /* 4b. CompositeMoniker::CommonPrefixWith: dirty *em on other->Enum E_FAIL */
        SentinelUnk dirty_e;
        sentinel_init(&dirty_e, 0, NULL, NULL);
        DirtyMoniker other = { &g_dmk_vtbl, 1, MKSYS_GENERICCOMPOSITE, NULL, (IUnknown *)&dirty_e, NULL, E_NOTIMPL };
        IMoniker *pref = NULL;
        IMoniker_CommonPrefixWith(comp, (IMoniker *)&other, &pref);
        if (pref) IMoniker_Release(pref);
        CHECK(dirty_e.releases == 0, "4b: CompositeMoniker::CommonPrefixWith released dirty *em (releases=%ld)", (long)dirty_e.releases);
    }
    if (bc) IBindCtx_Release(bc);
    if (comp) IMoniker_Release(comp);
    if (m2) IMoniker_Release(m2);
    if (m1) IMoniker_Release(m1);

    /* 4c. MkParseDisplayName: dirty *r on GetRunningObjectTable E_FAIL */
    {
        SentinelUnk dirty_r;
        sentinel_init(&dirty_r, 0, NULL, NULL);
        DirtyBindCtx dbc = { &g_dbc_vtbl, 1, (IUnknown *)&dirty_r };
        ULONG eaten = 0;
        IMoniker *out = NULL;
        MkParseDisplayName((IBindCtx *)&dbc, L"C:\\nonexistent_sib1440_file.xyz", &eaten, &out);
        if (out) IMoniker_Release(out);
        CHECK(dirty_r.releases == 0, "4c: MkParseDisplayName released dirty *r on E_FAIL (releases=%ld)", (long)dirty_r.releases);
    }
}

/* ============================================================================
 * 5. SIB-COM-12: ole32_ole1.cpp (MonikerRelativePathTo)
 * ============================================================================ */
static void test_ole32_ole1_dirty_out(void)
{
    IMoniker *m1 = NULL, *m2 = NULL, *dst = NULL;
    CHECK(CreateItemMoniker(L"!", L"p1", &m1) == S_OK && m1, "5: m1");
    CHECK(CreateItemMoniker(L"!", L"p2", &m2) == S_OK && m2, "5: m2");
    CHECK(CreateGenericComposite(m1, m2, &dst) == S_OK && dst, "5: dst");
    if (dst) {
        /* 5a. FAILED(hr) with dirty *rel -> MUST NOT release dirty_rel */
        SentinelUnk dirty;
        sentinel_init(&dirty, 0, NULL, NULL);
        DirtyMoniker src = { &g_dmk_vtbl, 1, MKSYS_ITEMMONIKER, NULL, NULL, (IUnknown *)&dirty, MK_E_NOTBINDABLE };
        IMoniker *out = NULL;
        HRESULT hr = MonikerRelativePathTo((IMoniker *)&src, dst, &out, TRUE);
        CHECK(hr == MK_S_HIM && out == dst, "5a: MonikerRelativePathTo hr=%#lx", (unsigned long)hr);
        if (out) IMoniker_Release(out);
        CHECK(dirty.releases == 0, "5a: MonikerRelativePathTo released dirty *rel on MK_E_NOTBINDABLE (releases=%ld)", (long)dirty.releases);

        /* 5b. MK_S_HIM (SUCCEEDED, != S_OK) with valid AddRef'd *rel -> MUST still release once (no leak) */
        SentinelUnk owned;
        sentinel_init(&owned, 0, NULL, NULL);
        DirtyMoniker src2 = { &g_dmk_vtbl, 1, MKSYS_ITEMMONIKER, NULL, NULL, (IUnknown *)&owned, MK_S_HIM };
        out = NULL;
        hr = MonikerRelativePathTo((IMoniker *)&src2, dst, &out, TRUE);
        CHECK(hr == MK_S_HIM && out == dst, "5b: MonikerRelativePathTo MK_S_HIM hr=%#lx", (unsigned long)hr);
        if (out) IMoniker_Release(out);
        CHECK(owned.addrefs == 1 && owned.releases == 1, "5b: MK_S_HIM rel leak (addrefs=%ld releases=%ld)", (long)owned.addrefs, (long)owned.releases);
    }
    if (dst) IMoniker_Release(dst);
    if (m2) IMoniker_Release(m2);
    if (m1) IMoniker_Release(m1);
}

/* ============================================================================
 * 6. SIB-COM-12: oleaut32_ext.cpp (OleSavePictureFile)
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_OleSavePictureFile)(IDispatch *, BSTR);

static void test_oleaut32_ext_dirty_out(void)
{
    HMODULE h = LoadLibraryA("oleaut32.dll");
    pfn_OleSavePictureFile pSave = h ? (pfn_OleSavePictureFile)GetProcAddress(h, "OleSavePictureFile") : NULL;
    CHECK(pSave != NULL, "6: OleSavePictureFile missing");
    if (!pSave) return;

    SentinelUnk dirty;
    sentinel_init(&dirty, 0, NULL, NULL);
    DirtyQIObj disp = { &g_dqi_vtbl, 1, (IUnknown *)&dirty, &IID_IPicture };
    BSTR path = SysAllocString(L"C:\\sib1440_unused.bmp");
    HRESULT hr = pSave((IDispatch *)&disp, path);
    SysFreeString(path);
    CHECK(hr == E_NOINTERFACE, "6: OleSavePictureFile hr=%#lx", (unsigned long)hr);
    CHECK(dirty.releases == 0, "6: OleSavePictureFile released dirty *pic on E_NOINTERFACE (releases=%ld)", (long)dirty.releases);
}

/* ============================================================================
 * 7. SIB-COM-13: shell_ext.cpp (WindowFromAccessibleObject)
 * ============================================================================ */
typedef struct FakeAcc FakeAcc;
typedef struct FakeAccVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeAcc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeAcc *);
    ULONG   (WINAPI *Release)(FakeAcc *);
    HRESULT (WINAPI *GetTypeInfoCount)(FakeAcc *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(FakeAcc *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(FakeAcc *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(FakeAcc *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_accParent)(FakeAcc *, IDispatch **);
    void *pad[15]; /* slots 8..22 */
    HRESULT (WINAPI *accNavigate)(FakeAcc *, long, VARIANT, VARIANT *);
} FakeAccVtbl;

struct FakeAcc {
    const FakeAccVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *dirty_parent;
};

static const GUID kIID_IAccessible = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81,0x0c,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

static HRESULT WINAPI facc_qi(FakeAcc *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &kIID_IAccessible)) {
        *o = T; InterlockedIncrement(&T->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI facc_addref(FakeAcc *T) { return (ULONG)InterlockedIncrement(&T->refs); }
static ULONG WINAPI facc_release(FakeAcc *T) { return (ULONG)InterlockedDecrement(&T->refs); }
static HRESULT WINAPI facc_gtic(FakeAcc *T, UINT *c) { (void)T; *c = 0; return E_NOTIMPL; }
static HRESULT WINAPI facc_gti(FakeAcc *T, UINT i, LCID l, void **o) { (void)T;(void)i;(void)l;*o=NULL;return E_NOTIMPL; }
static HRESULT WINAPI facc_gids(FakeAcc *T, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)T;(void)r;(void)n;(void)c;(void)l;(void)d;return E_NOTIMPL; }
static HRESULT WINAPI facc_inv(FakeAcc *T, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *u) { (void)T;(void)d;(void)r;(void)l;(void)w;(void)p;(void)v;(void)e;(void)u;return E_NOTIMPL; }
static HRESULT WINAPI facc_getparent(FakeAcc *T, IDispatch **out)
{
    *out = (IDispatch *)T->dirty_parent; /* dirty *out on E_FAIL! */
    return E_FAIL;
}
static HRESULT WINAPI facc_nav(FakeAcc *T, long dir, VARIANT start, VARIANT *end)
{
    (void)T; (void)dir; (void)start;
    if (end) VariantInit(end);
    return E_FAIL;
}

typedef HRESULT (WINAPI *pfn_WindowFromAccessibleObject)(void *, HWND *);

static void test_shell_ext_dirty_out(void)
{
    HMODULE h = LoadLibraryA("oleacc.dll");
    pfn_WindowFromAccessibleObject pWfao = h ? (pfn_WindowFromAccessibleObject)GetProcAddress(h, "WindowFromAccessibleObject") : NULL;
    CHECK(pWfao != NULL, "7: WindowFromAccessibleObject missing");
    if (!pWfao) return;

    static FakeAccVtbl vtbl;
    memset(&vtbl, 0, sizeof(vtbl));
    vtbl.QueryInterface = facc_qi;
    vtbl.AddRef = facc_addref;
    vtbl.Release = facc_release;
    vtbl.GetTypeInfoCount = facc_gtic;
    vtbl.GetTypeInfo = facc_gti;
    vtbl.GetIDsOfNames = facc_gids;
    vtbl.Invoke = facc_inv;
    vtbl.get_accParent = facc_getparent;
    vtbl.accNavigate = facc_nav;

    SentinelUnk dirty;
    sentinel_init(&dirty, 0, NULL, NULL);
    FakeAcc acc = { &vtbl, 1, (IUnknown *)&dirty };
    HWND hwnd = (HWND)(uintptr_t)0xdead;
    HRESULT hr = pWfao(&acc, &hwnd);
    CHECK(hr == E_FAIL && hwnd == NULL, "7: WindowFromAccessibleObject hr=%#lx hwnd=%p", (unsigned long)hr, hwnd);
    CHECK(dirty.releases == 0, "7: WindowFromAccessibleObject released dirty *parent_disp on E_FAIL (releases=%ld)", (long)dirty.releases);
}

/* ============================================================================
 * 8. SIB-COM-6 + SIB-COM-13: urlmon.cpp
 *    - try_install_mime_filter (:5615 dirty fp on FAILED(hr), :5626 dirty fs on FAILED(qhr))
 *    - BindInfoTearOff::GetBindInfo (:5219 dirty rcb on FAILED(shr))
 *    - ProxyUrlBsc OnStartBinding / OnStopBinding lifecycle
 * ============================================================================ */
static const GUID CLSID_SibProto   = { 0x1440c010, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };
static const GUID CLSID_SibMimeA   = { 0x1440c011, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };
static const GUID CLSID_SibMimeB   = { 0x1440c012, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };
static const GUID kIID_IBindCallbackRedirect = { 0x11c81bc2, 0x121e, 0x4ed5, { 0xb9,0xc4,0xb4,0x30,0xbd,0x54,0xf2,0xc0 } };
static const GUID kIID_IInternetProtocol     = { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocolRoot = { 0x79eac9e3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_IInternetProtocolSink = { 0x79eac9e5, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };

typedef struct SibProto {
    const IInternetProtocolVtbl *lpVtbl;
    volatile LONG refs;
    int is_filter;
    IUnknown *dirty_sink;
    int started;
} SibProto;

static HRESULT WINAPI sp_qi(IInternetProtocol *This, REFIID r, void **ppv)
{
    SibProto *p = (SibProto *)This;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IInternetProtocolRoot) || IsEqualIID(r, &kIID_IInternetProtocol)) {
        *ppv = This; InterlockedIncrement(&p->refs); return S_OK;
    }
    if (p->is_filter && IsEqualIID(r, &kIID_IInternetProtocolSink)) {
        *ppv = p->dirty_sink; /* dirty *fs on E_NOINTERFACE! */
        return E_NOINTERFACE;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(IInternetProtocol *T) { return (ULONG)InterlockedIncrement(&((SibProto *)T)->refs); }
static ULONG WINAPI sp_release(IInternetProtocol *T) { return (ULONG)InterlockedDecrement(&((SibProto *)T)->refs); }
static HRESULT WINAPI sp_start(IInternetProtocol *This, LPCWSTR szUrl, IInternetProtocolSink *sink, IInternetBindInfo *bi, DWORD grfPI, HANDLE_PTR dwRes)
{
    SibProto *p = (SibProto *)This;
    (void)szUrl; (void)grfPI; (void)dwRes;
    p->started++;
    if (p->is_filter) return E_FAIL;

    /* 1. Trigger BindInfoTearOff::GetBindInfo -> QueryService(IBindCallbackRedirect) */
    if (bi) {
        DWORD grf = 0;
        BINDINFO b;
        memset(&b, 0, sizeof(b));
        b.cbSize = sizeof(b);
        IInternetBindInfo_GetBindInfo(bi, &grf, &b);
    }
    /* 2. Trigger try_install_mime_filter for MIME A (dirty fp on CreateInstance E_FAIL) */
    if (sink) {
        IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_MIMETYPEAVAILABLE, L"text/x-sib1440-a");
        /* 3. Trigger try_install_mime_filter for MIME B (dirty fs on QI(IInternetProtocolSink) E_NOINTERFACE) */
        IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_MIMETYPEAVAILABLE, L"text/x-sib1440-b");
        IInternetProtocolSink_ReportResult(sink, E_ABORT, 0, NULL);
    }
    return E_ABORT;
}
static HRESULT WINAPI sp_continue(IInternetProtocol *T, PROTOCOLDATA *d) { (void)T;(void)d;return S_OK; }
static HRESULT WINAPI sp_abort(IInternetProtocol *T, HRESULT hr, DWORD o) { (void)T;(void)hr;(void)o;return S_OK; }
static HRESULT WINAPI sp_terminate(IInternetProtocol *T, DWORD o) { (void)T;(void)o;return S_OK; }
static HRESULT WINAPI sp_suspend(IInternetProtocol *T) { (void)T;return E_NOTIMPL; }
static HRESULT WINAPI sp_resume(IInternetProtocol *T) { (void)T;return E_NOTIMPL; }
static HRESULT WINAPI sp_read(IInternetProtocol *T, void *pv, ULONG cb, ULONG *r) { (void)T;(void)pv;(void)cb;if(r)*r=0;return S_FALSE; }
static HRESULT WINAPI sp_seek(IInternetProtocol *T, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *p) { (void)T;(void)m;(void)o;(void)p;return E_NOTIMPL; }
static HRESULT WINAPI sp_lockreq(IInternetProtocol *T, DWORD o) { (void)T;(void)o;return S_OK; }
static HRESULT WINAPI sp_unlockreq(IInternetProtocol *T) { (void)T;return S_OK; }

static const IInternetProtocolVtbl g_sp_vtbl = {
    sp_qi, sp_addref, sp_release,
    sp_start, sp_continue, sp_abort, sp_terminate, sp_suspend, sp_resume,
    sp_read, sp_seek, sp_lockreq, sp_unlockreq
};

/* Custom IBindStatusCallback + IServiceProvider to hit BindInfoTearOff::GetBindInfo (:5219) and ProxyUrlBsc */
typedef struct SibBsc SibBsc;
typedef struct SibBscSp {
    const IServiceProviderVtbl *lpVtbl;
    SibBsc *owner;
} SibBscSp;

struct SibBsc {
    const IBindStatusCallbackVtbl *lpVtbl;
    SibBscSp sp;
    volatile LONG refs;
    IUnknown *dirty_rcb;
    int got_start;
    int got_stop;
    int got_qs;
};

static HRESULT WINAPI sbsc_qi(IBindStatusCallback *This, REFIID r, void **ppv)
{
    SibBsc *b = (SibBsc *)This;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback)) {
        *ppv = This; InterlockedIncrement(&b->refs); return S_OK;
    }
    if (IsEqualIID(r, &IID_IServiceProvider)) {
        *ppv = &b->sp; InterlockedIncrement(&b->refs); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sbsc_addref(IBindStatusCallback *T) { return (ULONG)InterlockedIncrement(&((SibBsc *)T)->refs); }
static ULONG WINAPI sbsc_release(IBindStatusCallback *T) { return (ULONG)InterlockedDecrement(&((SibBsc *)T)->refs); }
static HRESULT WINAPI sbsc_onstart(IBindStatusCallback *T, DWORD r, IBinding *p) { (void)r;(void)p;((SibBsc *)T)->got_start++; return S_OK; }
static HRESULT WINAPI sbsc_getprio(IBindStatusCallback *T, LONG *p) { (void)T;if(p)*p=0;return S_OK; }
static HRESULT WINAPI sbsc_onlow(IBindStatusCallback *T, DWORD r) { (void)T;(void)r;return S_OK; }
static HRESULT WINAPI sbsc_onprog(IBindStatusCallback *T, ULONG a, ULONG b, ULONG c, LPCWSTR s) { (void)T;(void)a;(void)b;(void)c;(void)s;return S_OK; }
static HRESULT WINAPI sbsc_onstop(IBindStatusCallback *T, HRESULT hr, LPCWSTR e) { (void)hr;(void)e;((SibBsc *)T)->got_stop++; return S_OK; }
static HRESULT WINAPI sbsc_getbi(IBindStatusCallback *T, DWORD *f, BINDINFO *bi)
{
    (void)T;
    if (f) *f = 0;
    if (bi && bi->cbSize >= sizeof(BINDINFO)) {
        ULONG sz = bi->cbSize;
        memset(bi, 0, sz);
        bi->cbSize = sz;
        bi->dwOptions = 0x40000000u; /* BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS */
    }
    return S_OK;
}
static HRESULT WINAPI sbsc_ondata(IBindStatusCallback *T, DWORD f, DWORD s, FORMATETC *fe, STGMEDIUM *m) { (void)T;(void)f;(void)s;(void)fe;(void)m;return S_OK; }
static HRESULT WINAPI sbsc_onobj(IBindStatusCallback *T, REFIID r, IUnknown *u) { (void)T;(void)r;(void)u;return S_OK; }
static const IBindStatusCallbackVtbl g_sbsc_vtbl = {
    sbsc_qi, sbsc_addref, sbsc_release,
    sbsc_onstart, sbsc_getprio, sbsc_onlow, sbsc_onprog, sbsc_onstop,
    sbsc_getbi, sbsc_ondata, sbsc_onobj
};

static HRESULT WINAPI sbsp_qi(IServiceProvider *This, REFIID r, void **ppv) { return sbsc_qi((IBindStatusCallback *)((SibBscSp *)This)->owner, r, ppv); }
static ULONG WINAPI sbsp_addref(IServiceProvider *This) { return sbsc_addref((IBindStatusCallback *)((SibBscSp *)This)->owner); }
static ULONG WINAPI sbsp_release(IServiceProvider *This) { return sbsc_release((IBindStatusCallback *)((SibBscSp *)This)->owner); }
static HRESULT WINAPI sbsp_qs(IServiceProvider *This, REFGUID s, REFIID r, void **ppv)
{
    SibBsc *b = ((SibBscSp *)This)->owner;
    (void)r;
    if (IsEqualGUID(s, &kIID_IBindCallbackRedirect)) {
        b->got_qs++;
        *ppv = b->dirty_rcb; /* dirty *rcb on E_NOINTERFACE! */
        return E_NOINTERFACE;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static const IServiceProviderVtbl g_sbsp_vtbl = { sbsp_qi, sbsp_addref, sbsp_release, sbsp_qs };

typedef struct OuterSink {
    const IInternetProtocolSinkVtbl *lpVtbl;
    SibBsc *bsc;
    volatile LONG refs;
} OuterSink;

static HRESULT WINAPI osink_qi(IInternetProtocolSink *This, REFIID r, void **ppv)
{
    OuterSink *s = (OuterSink *)This;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IInternetProtocolSink)) {
        *ppv = This; InterlockedIncrement(&s->refs); return S_OK;
    }
    if (IsEqualIID(r, &IID_IServiceProvider)) {
        *ppv = &s->bsc->sp; InterlockedIncrement(&s->bsc->refs); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI osink_addref(IInternetProtocolSink *T) { return (ULONG)InterlockedIncrement(&((OuterSink *)T)->refs); }
static ULONG WINAPI osink_release(IInternetProtocolSink *T) { return (ULONG)InterlockedDecrement(&((OuterSink *)T)->refs); }
static HRESULT WINAPI osink_switch(IInternetProtocolSink *T, PROTOCOLDATA *d) { (void)T;(void)d;return S_OK; }
static HRESULT WINAPI osink_prog(IInternetProtocolSink *T, ULONG c, LPCWSTR t) { (void)T;(void)c;(void)t;return S_OK; }
static HRESULT WINAPI osink_data(IInternetProtocolSink *T, DWORD f, ULONG p, ULONG m) { (void)T;(void)f;(void)p;(void)m;return S_OK; }
static HRESULT WINAPI osink_res(IInternetProtocolSink *T, HRESULT hr, DWORD e, LPCWSTR r) { (void)T;(void)hr;(void)e;(void)r;return S_OK; }
static const IInternetProtocolSinkVtbl g_osink_vtbl = { osink_qi, osink_addref, osink_release, osink_switch, osink_prog, osink_data, osink_res };

typedef struct OuterBindInfo {
    const IInternetBindInfoVtbl *lpVtbl;
    volatile LONG refs;
} OuterBindInfo;

static HRESULT WINAPI obi_qi(IInternetBindInfo *This, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) {
        *ppv = This; InterlockedIncrement(&((OuterBindInfo *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI obi_addref(IInternetBindInfo *T) { return (ULONG)InterlockedIncrement(&((OuterBindInfo *)T)->refs); }
static ULONG WINAPI obi_release(IInternetBindInfo *T) { return (ULONG)InterlockedDecrement(&((OuterBindInfo *)T)->refs); }
static HRESULT WINAPI obi_getbi(IInternetBindInfo *T, DWORD *f, BINDINFO *bi)
{
    (void)T;
    if (f) *f = 0;
    if (bi && bi->cbSize >= sizeof(BINDINFO)) {
        ULONG sz = bi->cbSize;
        memset(bi, 0, sz);
        bi->cbSize = sz;
        bi->dwOptions = 0x40000000u; /* BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS */
    }
    return S_OK;
}
static HRESULT WINAPI obi_getbs(IInternetBindInfo *T, ULONG t, LPOLESTR *s, ULONG c, ULONG *f) { (void)T;(void)t;(void)s;(void)c;if(f)*f=0;return S_FALSE; }
static const IInternetBindInfoVtbl g_obi_vtbl = { obi_qi, obi_addref, obi_release, obi_getbi, obi_getbs };

typedef HRESULT (WINAPI *pfn_CoInternetGetSession)(DWORD, IInternetSession **, DWORD);
typedef HRESULT (WINAPI *pfn_URLOpenBlockingStreamW)(IUnknown *, LPCWSTR, IStream **, DWORD, IBindStatusCallback *);

static void test_urlmon_sibs(void)
{
    HMODULE h = LoadLibraryA("urlmon.dll");
    pfn_CoInternetGetSession pGetSess = h ? (pfn_CoInternetGetSession)GetProcAddress(h, "CoInternetGetSession") : NULL;
    pfn_URLOpenBlockingStreamW pOpenBlk = h ? (pfn_URLOpenBlockingStreamW)GetProcAddress(h, "URLOpenBlockingStreamW") : NULL;
    CHECK(pGetSess && pOpenBlk, "8: urlmon exports missing");
    if (!pGetSess || !pOpenBlk) return;

    IInternetSession *sess = NULL;
    HRESULT hr = pGetSess(0, &sess, 0);
    CHECK(hr == S_OK && sess, "8: CoInternetGetSession hr=%#lx", (unsigned long)hr);
    if (!sess) return;

    SentinelUnk dirty_fp, dirty_fs, dirty_rcb;
    sentinel_init(&dirty_fp, 0, NULL, NULL);
    sentinel_init(&dirty_fs, 0, NULL, NULL);
    sentinel_init(&dirty_rcb, 0, NULL, NULL);

    SibProto main_proto = { &g_sp_vtbl, 1, 0, NULL, 0 };
    SibProto filter_b   = { &g_sp_vtbl, 1, 1, (IUnknown *)&dirty_fs, 0 };

    SimpleCF cf_proto = { &g_scf_vtbl, 1, (IUnknown *)&main_proto, S_OK };
    SimpleCF cf_mimea = { &g_scf_vtbl, 1, (IUnknown *)&dirty_fp, E_FAIL }; /* dirty fp on E_FAIL */
    SimpleCF cf_mimeb = { &g_scf_vtbl, 1, (IUnknown *)&filter_b, S_OK };   /* valid fp whose QI(Sink) writes dirty fs on E_NOINTERFACE */

    CHECK(IInternetSession_RegisterNameSpace(sess, (IClassFactory *)&cf_proto, &CLSID_SibProto, L"sib1440", 0, NULL, 0) == S_OK, "8: RegisterNameSpace");
    CHECK(IInternetSession_RegisterMimeFilter(sess, (IClassFactory *)&cf_mimea, &CLSID_SibMimeA, L"text/x-sib1440-a") == S_OK, "8: RegisterMimeFilter A");
    CHECK(IInternetSession_RegisterMimeFilter(sess, (IClassFactory *)&cf_mimeb, &CLSID_SibMimeB, L"text/x-sib1440-b") == S_OK, "8: RegisterMimeFilter B");

    SibBsc bsc;
    memset(&bsc, 0, sizeof(bsc));
    bsc.lpVtbl = &g_sbsc_vtbl;
    bsc.sp.lpVtbl = &g_sbsp_vtbl;
    bsc.sp.owner = &bsc;
    bsc.refs = 1;
    bsc.dirty_rcb = (IUnknown *)&dirty_rcb;

    /* 8a. Drive BindProtocolObj directly via IInternetSession::CreateBinding -> Start */
    IInternetProtocol *bp = NULL;
    hr = IInternetSession_CreateBinding(sess, NULL, L"sib1440://test", NULL, NULL, &bp, 0);
    CHECK(hr == S_OK && bp, "8a: CreateBinding hr=%#lx", (unsigned long)hr);
    if (bp) {
        OuterSink osink = { &g_osink_vtbl, &bsc, 1 };
        OuterBindInfo obi = { &g_obi_vtbl, 1 };
        IInternetProtocol_Start(bp, L"sib1440://test", (IInternetProtocolSink *)&osink, (IInternetBindInfo *)&obi, 0, 0);
        IInternetProtocol_Terminate(bp, 0);
        IInternetProtocol_Release(bp);
    }

    /* 8b. Exercise ProxyUrlBsc OnStartBinding/OnStopBinding via URLOpenBlockingStreamW */
    IStream *stm = NULL;
    pOpenBlk(NULL, L"sib1440://test", &stm, 0, (IBindStatusCallback *)&bsc);
    if (stm) IStream_Release(stm);

    CHECK(main_proto.started >= 2, "8: custom protocol Start calls=%d", main_proto.started);
    CHECK(bsc.got_start >= 1 && bsc.got_stop >= 1, "8: ProxyUrlBsc OnStartBinding/OnStopBinding not exercised (%d/%d)", bsc.got_start, bsc.got_stop);
    CHECK(bsc.got_qs >= 1, "8: QueryService(IBindCallbackRedirect) not called");
    CHECK(dirty_rcb.releases == 0, "8: BindInfoTearOff::GetBindInfo released dirty *rcb on E_NOINTERFACE (releases=%ld)", (long)dirty_rcb.releases);
    CHECK(dirty_fp.releases == 0, "8: try_install_mime_filter released dirty *fp on E_FAIL (releases=%ld)", (long)dirty_fp.releases);
    CHECK(dirty_fs.releases == 0, "8: try_install_mime_filter released dirty *fs on E_NOINTERFACE (releases=%ld)", (long)dirty_fs.releases);

    IInternetSession_UnregisterMimeFilter(sess, (IClassFactory *)&cf_mimeb, L"text/x-sib1440-b");
    IInternetSession_UnregisterMimeFilter(sess, (IClassFactory *)&cf_mimea, L"text/x-sib1440-a");
    IInternetSession_UnregisterNameSpace(sess, (IClassFactory *)&cf_proto, L"sib1440");
    IInternetSession_Release(sess);
}

/* ============================================================================
 * 9. SIB-COM-13: orpc.cpp (ndr_proxy dirty *buf on FAILED(hr) + unprobed *buf on S_OK with NULL itf)
 * ============================================================================ */
static const GUID IID_SibOrpcA   = { 0x1440c020, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };
static const GUID IID_SibOrpcB   = { 0x1440c021, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };
static const GUID CLSID_SibOrpcPS = { 0x1440c022, 0x2201, 0x4000, { 0x80,0x01,0x00,0x11,0x22,0x33,0x44,0x55 } };

typedef struct OrpcSrvObj {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} OrpcSrvObj;

static HRESULT WINAPI osrv_qi(IUnknown *This, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_SibOrpcA) || IsEqualIID(r, &IID_SibOrpcB)) {
        *ppv = This; InterlockedIncrement(&((OrpcSrvObj *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI osrv_addref(IUnknown *T) { return (ULONG)InterlockedIncrement(&((OrpcSrvObj *)T)->refs); }
static ULONG WINAPI osrv_release(IUnknown *T) { return (ULONG)InterlockedDecrement(&((OrpcSrvObj *)T)->refs); }
static const IUnknownVtbl g_osrv_vtbl = { osrv_qi, osrv_addref, osrv_release };

typedef struct BadPSFactory {
    const IPSFactoryBufferVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *dirty_buf;
    int calls_a;
    int calls_b;
} BadPSFactory;

static HRESULT WINAPI bps_qi(IPSFactoryBuffer *This, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPSFactoryBuffer)) {
        *ppv = This; InterlockedIncrement(&((BadPSFactory *)This)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bps_addref(IPSFactoryBuffer *T) { return (ULONG)InterlockedIncrement(&((BadPSFactory *)T)->refs); }
static ULONG WINAPI bps_release(IPSFactoryBuffer *T) { return (ULONG)InterlockedDecrement(&((BadPSFactory *)T)->refs); }
static HRESULT WINAPI bps_create_proxy(IPSFactoryBuffer *This, IUnknown *outer, REFIID riid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    BadPSFactory *f = (BadPSFactory *)This;
    (void)outer;
    if (IsEqualIID(riid, &IID_SibOrpcA)) {
        f->calls_a++;
        *ppProxy = (IRpcProxyBuffer *)f->dirty_buf; /* dirty *buf on E_FAIL! */
        *ppv = NULL;
        return E_FAIL;
    }
    if (IsEqualIID(riid, &IID_SibOrpcB)) {
        f->calls_b++;
        *ppProxy = (IRpcProxyBuffer *)(uintptr_t)0x1234; /* invalid unmapped *buf on S_OK with NULL *ppv */
        *ppv = NULL;
        return S_OK;
    }
    *ppProxy = NULL; *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI bps_create_stub(IPSFactoryBuffer *T, REFIID r, IUnknown *s, IRpcStubBuffer **o)
{
    (void)T; (void)r; (void)s; *o = NULL; return E_NOTIMPL;
}
static const IPSFactoryBufferVtbl g_bps_vtbl = { bps_qi, bps_addref, bps_release, bps_create_proxy, bps_create_stub };

struct orpc_qi_arg { IUnknown *u; const GUID *iid; void *out; HRESULT hr; };
static void call_orpc_qi(void *arg)
{
    struct orpc_qi_arg *a = (struct orpc_qi_arg *)arg;
    a->hr = IUnknown_QueryInterface(a->u, a->iid, &a->out);
}

struct orpc_thread_ctx {
    IStream *stm;
    BadPSFactory *psf;
    SentinelUnk *dirty_buf;
};

static DWORD WINAPI orpc_client_thread(void *arg)
{
    struct orpc_thread_ctx *c = (struct orpc_thread_ctx *)arg;
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "9: child CoInitializeEx");
    DWORD cookie = 0;
    CHECK(CoRegisterClassObject(&CLSID_SibOrpcPS, (IUnknown *)c->psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) == S_OK, "9: CoRegisterClassObject PS");
    IUnknown *u = NULL;
    HRESULT hr = CoUnmarshalInterface(c->stm, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u != NULL, "9: CoUnmarshalInterface hr=%#lx", (unsigned long)hr);
    if (u) {
        /* 9a. CreateProxy returns E_FAIL with dirty *ppProxy */
        void *itf = NULL;
        hr = IUnknown_QueryInterface(u, &IID_SibOrpcA, &itf);
        CHECK(hr == E_FAIL && itf == NULL, "9a: QI(SibOrpcA) hr=%#lx", (unsigned long)hr);
        CHECK(c->psf->calls_a == 1, "9a: CreateProxy(SibOrpcA) calls=%d", c->psf->calls_a);
        CHECK(c->dirty_buf->releases == 0, "9a: ndr_proxy released dirty *buf on E_FAIL (releases=%ld)", (long)c->dirty_buf->releases);

        /* 9b. CreateProxy returns S_OK with unmapped *ppProxy and NULL *ppv -> must NOT crash */
        struct orpc_qi_arg qa = { u, &IID_SibOrpcB, NULL, E_UNEXPECTED };
        struct seh_node n = { 0, 0 };
        int caught = seh_call(call_orpc_qi, &qa, &n);
        CHECK(!caught, "9b: ndr_proxy crashed (code=%#lx) releasing unprobed *buf", (unsigned long)n.code);
        CHECK(c->psf->calls_b == 1, "9b: CreateProxy(SibOrpcB) calls=%d", c->psf->calls_b);
        if (qa.out) IUnknown_Release((IUnknown *)qa.out);

        IUnknown_Release(u);
    }
    if (cookie) CoRevokeClassObject(cookie);
    CoUninitialize();
    return 0;
}

static void test_orpc_dirty_out(void)
{
    CHECK(CoRegisterPSClsid(&IID_SibOrpcA, &CLSID_SibOrpcPS) == S_OK, "9: CoRegisterPSClsid A");
    CHECK(CoRegisterPSClsid(&IID_SibOrpcB, &CLSID_SibOrpcPS) == S_OK, "9: CoRegisterPSClsid B");

    OrpcSrvObj srv = { &g_osrv_vtbl, 1 };
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "9: CreateStreamOnHGlobal");
    if (!stm) return;

    HRESULT hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&srv, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == S_OK, "9: CoMarshalInterface hr=%#lx", (unsigned long)hr);
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    SentinelUnk dirty_buf;
    sentinel_init(&dirty_buf, 0, NULL, NULL);
    BadPSFactory psf = { &g_bps_vtbl, 1, (IUnknown *)&dirty_buf, 0, 0 };
    struct orpc_thread_ctx ctx = { stm, &psf, &dirty_buf };

    HANDLE th = CreateThread(NULL, 0, orpc_client_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "9: CreateThread failed");
    if (th) {
        /* Pump STA messages so incoming M_QI RPC from child apartment completes */
        DWORD deadline = GetTickCount() + 4000;
        for (;;) {
            DWORD now = GetTickCount();
            DWORD rem = (now < deadline) ? (deadline - now) : 0;
            DWORD w = MsgWaitForMultipleObjects(1, &th, FALSE, rem, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) break;
            if (w == WAIT_OBJECT_0 + 1) {
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            } else {
                CHECK(0, "9: orpc client thread timed out (w=%lu)", (unsigned long)w);
                break;
            }
        }
        CloseHandle(th);
    }
    IStream_Release(stm);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    HMODULE hole32 = LoadLibraryA("ole32.dll");
    if (hole32) {
        g_PropVariantClear = (pfn_PropVariantClear)GetProcAddress(hole32, "PropVariantClear");
        g_ReleaseStgMedium = (pfn_ReleaseStgMedium)GetProcAddress(hole32, "ReleaseStgMedium");
        g_STGMEDIUM_UserSize = (pfn_STGMEDIUM_UserSize)GetProcAddress(hole32, "STGMEDIUM_UserSize");
        g_STGMEDIUM_UserMarshal = (pfn_STGMEDIUM_UserMarshal)GetProcAddress(hole32, "STGMEDIUM_UserMarshal");
        g_STGMEDIUM_UserUnmarshal = (pfn_STGMEDIUM_UserUnmarshal)GetProcAddress(hole32, "STGMEDIUM_UserUnmarshal");
        g_STGMEDIUM_UserFree = (pfn_STGMEDIUM_UserFree)GetProcAddress(hole32, "STGMEDIUM_UserFree");
    }

    test_propvariant_clear_uaf();
    test_stgmedium_clear_uaf();
    test_ole32_ext_dirty_out();
    test_ole32_moniker_dirty_out();
    test_ole32_ole1_dirty_out();
    test_oleaut32_ext_dirty_out();
    test_shell_ext_dirty_out();
    test_urlmon_sibs();
    test_orpc_dirty_out();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_SIB_COM_OLE_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_SIB_COM_OLE_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
