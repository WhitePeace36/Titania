/*
 * Bug Hunt 48 P1/P2 regression test:
 *   - H48-COM-05 (src/uiautomation.cpp):
 *       Chained SEH unwind ref-leak protection for freshly acquired guest COM outputs
 *       and VARIANTs across UiaNodeFromProvider (host + VARIANT hhv), UiaGetPropertyValue
 *       (host + VARIANT), UiaGetPatternProvider (prov + pat_unk), GetCurrentPattern
 *       (prov + prov_pat), and UiaProviderFromIAccessible Navigate/GetFocus (ch, ca, v).
 *   - H48-AV-07 + H48-UNI-04 (src/msctf.cpp):
 *       Guest-accessible stack StackGuid (<2 GiB on non-LAA i386) passed to guest
 *       ITfRange::QueryInterface(IID_ITfRangeACP) in range_bounds_of + RequestEditSession.
 *   - H48-COM-08 (src/advapi32_lsa_efs_safer.cpp):
 *       SaferCreateLevel / SaferComputeTokenFromLevel / SaferCloseLevel basic sanity.
 *   - H48-UNI-07 (src/shdocvw.cpp):
 *       CLSID_FolderShortcut IPersistFolder3::Initialize/GetCurFolder with >256-item
 *       and >64 KiB multi-segment PIDLs, malformed cb==1 rejection, and fault-safe
 *       unmapped-tail rejection.
 *   - H48-UNI-09 (src/gdiplus_region.cpp, src/avicap32.cpp):
 *       GDI+ large region data roundtrip + avicap32 capGetDriverDescriptionW dynamic scan.
 *   - H48-UNI-10 (src/snmp_net_ext.cpp, src/fusion.cpp, src/imagehlp.cpp, src/avifil32.cpp):
 *       WSDCreateDiscoveryPublisher, CreateAssemblyCache, MapFileAndCheckSumW, AVIFileInit/Exit.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <msctf.h>
#include <textstor.h>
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

#define TEST_EXC_UIA 0xE0004805u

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

/* =========================================================================
 * Part 1: H48-COM-05 (src/uiautomation.cpp)
 * ========================================================================= */

static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID kIID_IRawElementProviderFragment =
    { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };
static const GUID kIID_IRawElementProviderFragmentRoot =
    { 0x620ce2a5, 0xab8f, 0x40a9, { 0x86, 0xcb, 0xde, 0x3c, 0x75, 0x59, 0x9b, 0x58 } };
static const GUID kIID_IAccessible =
    { 0x618736e0, 0x3c3d, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kIID_IDispatch =
    { 0x00020400, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef HRESULT (WINAPI *fn_UiaNodeFromProvider)(void *prov, void **hnode);
typedef BOOL    (WINAPI *fn_UiaNodeRelease)(void *hnode);
typedef HRESULT (WINAPI *fn_UiaGetPropertyValue)(void *hnode, int prop_id, VARIANT *out);
typedef HRESULT (WINAPI *fn_UiaGetPatternProvider)(void *hnode, int pat_id, void **phobj);
typedef BOOL    (WINAPI *fn_UiaPatternRelease)(void *hobj);
typedef HRESULT (WINAPI *fn_UiaProviderFromIAccessible)(void *acc, LONG cid, DWORD flags, void **out);

/* Trackable dummy IUnknown */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_on_release;
} TrackUnk;

static HRESULT WINAPI TrackUnk_QI(void *self, REFIID riid, void **ppv)
{
    TrackUnk *o = (TrackUnk *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI TrackUnk_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((TrackUnk *)self)->refs); }
static ULONG WINAPI TrackUnk_Release(void *self)
{
    TrackUnk *o = (TrackUnk *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->throw_on_release) {
        o->throw_on_release = 0;
        RaiseException(TEST_EXC_UIA, 0, 0, NULL);
    }
    return r;
}
static const void *g_TrackUnk_vtbl[] = { (void *)TrackUnk_QI, (void *)TrackUnk_AddRef, (void *)TrackUnk_Release };

/* Mock IRawElementProviderSimple */
typedef struct MockProv MockProv;
struct MockProv {
    const void *lpVtbl;
    LONG refs;
    MockProv *host;
    TrackUnk *pat_ret;
    TrackUnk *prop_unk;
    int throw_in_get_prop;
    int throw_in_get_pat;
    int throw_on_release_once;
};

static HRESULT WINAPI MockProv_QI(void *self, REFIID riid, void **ppv)
{
    MockProv *o = (MockProv *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockProv_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockProv *)self)->refs); }
static ULONG WINAPI MockProv_Release(void *self)
{
    MockProv *o = (MockProv *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (o->throw_on_release_once) {
        o->throw_on_release_once = 0;
        RaiseException(TEST_EXC_UIA, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI MockProv_get_ProviderOptions(void *self, int *opts)
{
    (void)self;
    if (!opts) return E_POINTER;
    *opts = 1; /* ProviderOptions_ClientSideProvider */
    return S_OK;
}
static HRESULT WINAPI MockProv_GetPatternProvider(void *self, int pid, IUnknown **out)
{
    MockProv *o = (MockProv *)self;
    (void)pid;
    if (!out) return E_POINTER;
    *out = NULL;
    if (o->throw_in_get_pat) RaiseException(TEST_EXC_UIA, 0, 0, NULL);
    if (o->pat_ret) {
        InterlockedIncrement(&o->pat_ret->refs);
        *out = (IUnknown *)o->pat_ret;
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI MockProv_GetPropertyValue(void *self, int prop_id, VARIANT *out)
{
    MockProv *o = (MockProv *)self;
    (void)prop_id;
#ifndef __x86_64__
    CHECK((uintptr_t)out > 0 && (uintptr_t)out < 0x80000000u,
          "i386 non-LAA GetPropertyValue VARIANT*=0x%lx must be < 2 GiB", (unsigned long)(uintptr_t)out);
#endif
    VariantInit(out);
    if (o->throw_in_get_prop) RaiseException(TEST_EXC_UIA, 0, 0, NULL);
    if (o->prop_unk) {
        InterlockedIncrement(&o->prop_unk->refs);
        out->vt = VT_UNKNOWN;
        out->punkVal = (IUnknown *)o->prop_unk;
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI MockProv_get_HostRawElementProvider(void *self, void **out)
{
    MockProv *o = (MockProv *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (o->host) {
        InterlockedIncrement(&o->host->refs);
        *out = o->host;
        return S_OK;
    }
    return S_OK;
}
static const void *g_MockProv_vtbl[] = {
    (void *)MockProv_QI,
    (void *)MockProv_AddRef,
    (void *)MockProv_Release,
    (void *)MockProv_get_ProviderOptions,
    (void *)MockProv_GetPatternProvider,
    (void *)MockProv_GetPropertyValue,
    (void *)MockProv_get_HostRawElementProvider,
};

/* Mock IAccessible for Navigate (find_visible_acc_child) and GetFocus */
typedef struct MockAcc MockAcc;
struct MockAcc {
    const void *lpVtbl;
    LONG refs;
    MockAcc *child_disp;
    MockAcc *child_acc;
    int throw_in_state;
    int throw_in_qi_acc;
    int focus_mode; /* 1 = VT_DISPATCH(child_disp), 2 = VT_I4(1) */
};

static HRESULT WINAPI MockAcc_QI(void *self, REFIID riid, void **ppv)
{
    MockAcc *o = (MockAcc *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &kIID_IAccessible) && o->throw_in_qi_acc)
        RaiseException(TEST_EXC_UIA, 0, 0, NULL);
    if (IsEqualGUID(riid, &kIID_IAccessible) && o->child_acc) {
        InterlockedIncrement(&o->child_acc->refs);
        *ppv = o->child_acc;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IDispatch) || IsEqualGUID(riid, &kIID_IAccessible)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI MockAcc_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockAcc *)self)->refs); }
static ULONG WINAPI MockAcc_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockAcc *)self)->refs); }
static HRESULT WINAPI MockAcc_Stub0(void *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI MockAcc_GetTypeInfo(void *s, UINT a, LCID b, void **c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI MockAcc_GetIDs(void *s, REFIID a, LPOLESTR *b, UINT c, LCID d, DISPID *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI MockAcc_Invoke(void *s, DISPID a, REFIID b, LCID c, WORD d, DISPPARAMS *e, VARIANT *f, EXCEPINFO *g, UINT *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI MockAcc_get_accParent(void *s, IDispatch **p) { (void)s; *p = NULL; return S_FALSE; }
static HRESULT WINAPI MockAcc_get_accChildCount(void *s, LONG *cnt) { (void)s; *cnt = 1; return S_OK; }
static HRESULT WINAPI MockAcc_get_accChild(void *self, VARIANT cid, IDispatch **out)
{
    MockAcc *o = (MockAcc *)self;
    (void)cid;
    *out = NULL;
    if (o->child_disp) {
        InterlockedIncrement(&o->child_disp->refs);
        *out = (IDispatch *)o->child_disp;
        return S_OK;
    }
    return S_FALSE;
}
static HRESULT WINAPI MockAcc_get_accStr(void *s, VARIANT cid, BSTR *b) { (void)s; (void)cid; *b = NULL; return S_FALSE; }
static HRESULT WINAPI MockAcc_get_accRole(void *s, VARIANT cid, VARIANT *v) { (void)s; (void)cid; VariantInit(v); return S_FALSE; }
static HRESULT WINAPI MockAcc_get_accState(void *self, VARIANT cid, VARIANT *v)
{
    MockAcc *o = (MockAcc *)self;
    (void)cid;
    VariantInit(v);
    if (o->throw_in_state) RaiseException(TEST_EXC_UIA, 0, 0, NULL);
    v->vt = VT_I4;
    v->lVal = 0;
    return S_OK;
}
static HRESULT WINAPI MockAcc_get_accHelpTopic(void *s, BSTR *a, VARIANT b, LONG *c) { (void)s;(void)a;(void)b;(void)c; return S_FALSE; }
static HRESULT WINAPI MockAcc_get_accFocus(void *self, VARIANT *v)
{
    MockAcc *o = (MockAcc *)self;
#ifndef __x86_64__
    CHECK((uintptr_t)v > 0 && (uintptr_t)v < 0x80000000u,
          "i386 non-LAA get_accFocus VARIANT*=0x%lx must be < 2 GiB", (unsigned long)(uintptr_t)v);
#endif
    VariantInit(v);
    if (o->focus_mode == 1 && o->child_disp) {
        InterlockedIncrement(&o->child_disp->refs);
        v->vt = VT_DISPATCH;
        v->pdispVal = (IDispatch *)o->child_disp;
        return S_OK;
    }
    if (o->focus_mode == 2) {
        v->vt = VT_I4;
        v->lVal = 1;
        return S_OK;
    }
    return S_FALSE;
}
static HRESULT WINAPI MockAcc_get_accSelection(void *s, VARIANT *v) { (void)s; VariantInit(v); return S_FALSE; }
static HRESULT WINAPI MockAcc_accSelect(void *s, LONG f, VARIANT c) { (void)s; (void)f; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI MockAcc_accLocation(void *s, LONG *a, LONG *b, LONG *c, LONG *d, VARIANT e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return S_FALSE; }
static HRESULT WINAPI MockAcc_accNavigate(void *s, LONG d, VARIANT a, VARIANT *b) { (void)s;(void)d;(void)a; VariantInit(b); return S_FALSE; }
static HRESULT WINAPI MockAcc_accHitTest(void *s, LONG x, LONG y, VARIANT *v) { (void)s;(void)x;(void)y; VariantInit(v); return S_FALSE; }
static HRESULT WINAPI MockAcc_accDoDefaultAction(void *s, VARIANT c) { (void)s; (void)c; return E_NOTIMPL; }

static HRESULT WINAPI MockAcc_put_accStr(void *s, VARIANT c, BSTR v) { (void)s; (void)c; (void)v; return E_NOTIMPL; }

static const void *g_MockAcc_vtbl[] = {
    (void *)MockAcc_QI,                   /* 0 */
    (void *)MockAcc_AddRef,               /* 1 */
    (void *)MockAcc_Release,              /* 2 */
    (void *)MockAcc_Stub0,                /* 3 GetTypeInfoCount */
    (void *)MockAcc_GetTypeInfo,          /* 4 GetTypeInfo */
    (void *)MockAcc_GetIDs,               /* 5 GetIDsOfNames */
    (void *)MockAcc_Invoke,               /* 6 Invoke */
    (void *)MockAcc_get_accParent,        /* 7 */
    (void *)MockAcc_get_accChildCount,    /* 8 */
    (void *)MockAcc_get_accChild,         /* 9 */
    (void *)MockAcc_get_accStr,           /* 10 get_accName */
    (void *)MockAcc_get_accStr,           /* 11 get_accValue */
    (void *)MockAcc_get_accStr,           /* 12 get_accDescription */
    (void *)MockAcc_get_accRole,          /* 13 */
    (void *)MockAcc_get_accState,         /* 14 */
    (void *)MockAcc_get_accStr,           /* 15 get_accHelp */
    (void *)MockAcc_get_accHelpTopic,     /* 16 */
    (void *)MockAcc_get_accStr,           /* 17 get_accKeyboardShortcut */
    (void *)MockAcc_get_accFocus,         /* 18 */
    (void *)MockAcc_get_accSelection,     /* 19 */
    (void *)MockAcc_get_accStr,           /* 20 get_accDefaultAction */
    (void *)MockAcc_accSelect,            /* 21 */
    (void *)MockAcc_accLocation,          /* 22 */
    (void *)MockAcc_accNavigate,          /* 23 */
    (void *)MockAcc_accHitTest,           /* 24 */
    (void *)MockAcc_accDoDefaultAction,   /* 25 */
    (void *)MockAcc_put_accStr,           /* 26 put_accName */
    (void *)MockAcc_put_accStr,           /* 27 put_accValue */
};

typedef struct {
    fn_UiaNodeFromProvider pNodeFromProv;
    fn_UiaGetPropertyValue pGetProp;
    fn_UiaGetPatternProvider pGetPat;
    void *prov;
    void *hnode;
    int prop_id;
    int pat_id;
    void *out_ptr;
    VARIANT out_var;
    HRESULT hr;
} UiaCallCtx;

static void call_node_from_prov(void *arg)
{
    UiaCallCtx *c = (UiaCallCtx *)arg;
    c->hr = c->pNodeFromProv(c->prov, &c->out_ptr);
}
static void call_get_prop(void *arg)
{
    UiaCallCtx *c = (UiaCallCtx *)arg;
    VariantInit(&c->out_var);
    c->hr = c->pGetProp(c->hnode, c->prop_id, &c->out_var);
}
static void call_get_pat(void *arg)
{
    UiaCallCtx *c = (UiaCallCtx *)arg;
    c->hr = c->pGetPat(c->hnode, c->pat_id, &c->out_ptr);
}

typedef HRESULT (WINAPI *fn_FragNavigate)(void *self, int dir, void **out);
typedef HRESULT (WINAPI *fn_FragRootGetFocus)(void *self, void **out);
typedef struct { void *iface; int dir; void *out; HRESULT hr; } FragCallCtx;
static void call_frag_nav(void *arg)
{
    FragCallCtx *c = (FragCallCtx *)arg;
    void **vt = *(void ***)c->iface;
    c->hr = ((fn_FragNavigate)vt[3])(c->iface, c->dir, &c->out);
}
static void call_frag_focus(void *arg)
{
    FragCallCtx *c = (FragCallCtx *)arg;
    void **vt = *(void ***)c->iface;
    c->hr = ((fn_FragRootGetFocus)vt[4])(c->iface, &c->out);
}

static void test_uia_seh_unwind(void)
{
    HMODULE uia = LoadLibraryA("uiautomationcore.dll");
    CHECK(uia != NULL, "LoadLibrary uiautomationcore.dll");
    if (!uia) return;

    fn_UiaNodeFromProvider pNodeFromProv = (fn_UiaNodeFromProvider)GetProcAddress(uia, "UiaNodeFromProvider");
    fn_UiaNodeRelease pNodeRel = (fn_UiaNodeRelease)GetProcAddress(uia, "UiaNodeRelease");
    fn_UiaGetPropertyValue pGetProp = (fn_UiaGetPropertyValue)GetProcAddress(uia, "UiaGetPropertyValue");
    fn_UiaGetPatternProvider pGetPat = (fn_UiaGetPatternProvider)GetProcAddress(uia, "UiaGetPatternProvider");
    fn_UiaProviderFromIAccessible pProvFromAcc = (fn_UiaProviderFromIAccessible)GetProcAddress(uia, "UiaProviderFromIAccessible");
    CHECK(pNodeFromProv && pNodeRel && pGetProp && pGetPat && pProvFromAcc, "resolve UIA exports");
    if (!pNodeFromProv || !pNodeRel || !pGetProp || !pGetPat || !pProvFromAcc) return;

    /* 1. UiaNodeFromProvider: host->GetPropertyValue raises SEH -> host must be released (no leak) */
    MockProv host = { g_MockProv_vtbl, 1, NULL, NULL, NULL, 1, 0, 0 };
    MockProv main_p = { g_MockProv_vtbl, 1, &host, NULL, NULL, 0, 0, 0 };
    UiaCallCtx ctx = { pNodeFromProv, pGetProp, pGetPat, &main_p, NULL, 0, 0, NULL, {}, S_OK };
    struct seh_node sn = {0};
    int caught = seh_call(call_node_from_prov, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "UiaNodeFromProvider SEH caught (got %d, 0x%lx)", caught, (unsigned long)sn.code);
    CHECK(host.refs == 1, "UiaNodeFromProvider host refs=%ld (expected 1)", (long)host.refs);

    /* 2. UiaNodeFromProvider: host returns VT_UNKNOWN(hhv) and host->Release raises SEH -> hhv must still be cleared */
    TrackUnk hhv_unk = { g_TrackUnk_vtbl, 1, 0 };
    host.throw_in_get_prop = 0;
    host.prop_unk = &hhv_unk;
    host.throw_on_release_once = 1;
    sn.code = 0;
    caught = seh_call(call_node_from_prov, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "UiaNodeFromProvider host Release SEH caught");
    CHECK(host.refs == 1, "UiaNodeFromProvider host refs=%ld after Release SEH", (long)host.refs);
    CHECK(hhv_unk.refs == 1, "UiaNodeFromProvider hhv_unk refs=%ld (expected 1)", (long)hhv_unk.refs);

    /* 3. UiaGetPropertyValue -> get_provider_property: host->GetPropertyValue raises SEH -> host released;
     *    then host returns VT_UNKNOWN and host->Release raises SEH -> prop_unk released */
    host.prop_unk = NULL;
    host.throw_on_release_once = 0;
    host.throw_in_get_prop = 0;
    void *hnode = NULL;
    HRESULT hr = pNodeFromProv(&main_p, &hnode);
    CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider create hr=0x%lx", (unsigned long)hr);
    if (hnode) {
        host.throw_in_get_prop = 1;
        ctx.hnode = hnode;
        ctx.prop_id = 30005; /* PROP_Name */
        sn.code = 0;
        caught = seh_call(call_get_prop, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "UiaGetPropertyValue host SEH caught");
        CHECK(host.refs == 1, "get_provider_property host refs=%ld (expected 1)", (long)host.refs);

        TrackUnk prop_unk = { g_TrackUnk_vtbl, 1, 0 };
        host.throw_in_get_prop = 0;
        host.prop_unk = &prop_unk;
        host.throw_on_release_once = 1;
        sn.code = 0;
        caught = seh_call(call_get_prop, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "get_provider_property host Release SEH caught");
        CHECK(host.refs == 1 && prop_unk.refs == 1, "get_provider_property host=%ld prop_unk=%ld", (long)host.refs, (long)prop_unk.refs);

        /* 4. UiaGetPatternProvider: GetPatternProvider returns pat_unk, then prov->Release raises SEH -> pat_unk must be released */
        TrackUnk pat_unk = { g_TrackUnk_vtbl, 1, 0 };
        main_p.pat_ret = &pat_unk;
        main_p.throw_on_release_once = 1;
        ctx.pat_id = 10000; /* Invoke */
        ctx.out_ptr = NULL;
        sn.code = 0;
        caught = seh_call(call_get_pat, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "UiaGetPatternProvider prov Release SEH caught");
        CHECK(pat_unk.refs == 1, "UiaGetPatternProvider pat_unk refs=%ld (expected 1)", (long)pat_unk.refs);
        CHECK(main_p.refs == 2, "UiaGetPatternProvider main_p refs=%ld (expected 2: test+node)", (long)main_p.refs);

        main_p.pat_ret = NULL;
        pNodeRel(hnode);
        CHECK(main_p.refs == 1, "after UiaNodeRelease main_p refs=%ld (expected 1)", (long)main_p.refs);
    }

    /* 5. UiaProviderFromIAccessible -> Navigate(FirstChild) & GetFocus:
     *    get_accChild returns ch (IDispatch) -> QI returns ca (IAccessible) -> get_accState throws SEH -> both ch and ca released! */
    MockAcc ca = { g_MockAcc_vtbl, 1, NULL, NULL, 1, 0, 0 };
    MockAcc ch = { g_MockAcc_vtbl, 1, NULL, &ca, 0, 0, 0 };
    MockAcc parent = { g_MockAcc_vtbl, 1, &ch, NULL, 0, 0, 1 };
    IUnknown *prov_acc = NULL;
    hr = pProvFromAcc(&parent, 0, 0, (void **)&prov_acc);
    CHECK(hr == S_OK && prov_acc != NULL, "UiaProviderFromIAccessible hr=0x%lx", (unsigned long)hr);
    if (prov_acc) {
        IUnknown *frag = NULL;
        hr = IUnknown_QueryInterface(prov_acc, &kIID_IRawElementProviderFragment, (void **)&frag);
        CHECK(hr == S_OK && frag != NULL, "QI IRawElementProviderFragment hr=0x%lx", (unsigned long)hr);
        if (frag) {
            FragCallCtx fc = { frag, 3 /* Nav_FirstChild */, NULL, S_OK };
            sn.code = 0;
            caught = seh_call(call_frag_nav, &fc, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "AccFragment Navigate SEH caught");
            CHECK(ca.refs == 1 && ch.refs == 1, "find_visible_acc_child ca=%ld ch=%ld (expected 1,1)", (long)ca.refs, (long)ch.refs);
            IUnknown_Release(frag);
        }
        IUnknown *froot = NULL;
        hr = IUnknown_QueryInterface(prov_acc, &kIID_IRawElementProviderFragmentRoot, (void **)&froot);
        CHECK(hr == S_OK && froot != NULL, "QI IRawElementProviderFragmentRoot hr=0x%lx", (unsigned long)hr);
        if (froot) {
            /* GetFocus returning VT_DISPATCH(ch) whose QI(IAccessible) raises SEH -> VARIANT v must clear ch! */
            ch.throw_in_qi_acc = 1;
            FragCallCtx fc = { froot, 0, NULL, S_OK };
            sn.code = 0;
            caught = seh_call(call_frag_focus, &fc, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "AccFragmentRoot GetFocus VT_DISPATCH SEH caught");
            CHECK(ch.refs == 1, "GetFocus VT_DISPATCH ch refs=%ld (expected 1)", (long)ch.refs);

            /* GetFocus returning VT_I4(1) -> get_accChild(ch) -> QI(IAccessible) raises SEH -> ch released! */
            parent.focus_mode = 2;
            sn.code = 0;
            caught = seh_call(call_frag_focus, &fc, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC_UIA, "AccFragmentRoot GetFocus VT_I4 SEH caught");
            CHECK(ch.refs == 1, "GetFocus VT_I4 ch refs=%ld (expected 1)", (long)ch.refs);
            IUnknown_Release(froot);
        }
        IUnknown_Release(prov_acc);
        CHECK(parent.refs == 1, "AccProvider released parent refs=%ld (expected 1)", (long)parent.refs);
    }
}

/* =========================================================================
 * Part 2: H48-UNI-04 + H48-AV-07 (src/msctf.cpp)
 * ========================================================================= */

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int qi_calls;
    uintptr_t last_riid_addr;
    LONG start;
    LONG len;
} MockRangeAcp;

static HRESULT WINAPI MockRange_QI(void *self, REFIID riid, void **ppv)
{
    MockRangeAcp *o = (MockRangeAcp *)self;
    o->qi_calls++;
    o->last_riid_addr = (uintptr_t)riid;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ITfRange) || IsEqualGUID(riid, &IID_ITfRangeACP)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockRange_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockRangeAcp *)self)->refs); }
static ULONG WINAPI MockRange_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockRangeAcp *)self)->refs); }
static HRESULT WINAPI MockRange_Stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI MockRange_GetExtent(void *self, LONG *pStart, LONG *pLen)
{
    MockRangeAcp *o = (MockRangeAcp *)self;
    if (pStart) *pStart = o->start;
    if (pLen) *pLen = o->len;
    return S_OK;
}
static HRESULT WINAPI MockRange_SetExtent(void *self, LONG s, LONG l) { (void)self; (void)s; (void)l; return S_OK; }

static const void *g_MockRange_vtbl[27] = {
    (void *)MockRange_QI,        /* 0 */
    (void *)MockRange_AddRef,    /* 1 */
    (void *)MockRange_Release,   /* 2 */
    (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub,
    (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub,
    (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub,
    (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub, (void *)MockRange_Stub,
    (void *)MockRange_Stub, (void *)MockRange_Stub,
    (void *)MockRange_GetExtent, /* 25 */
    (void *)MockRange_SetExtent, /* 26 */
};

typedef struct {
    ITfEditSession iface;
    LONG refs;
    ITfContext *ctx;
    MockRangeAcp *mr;
    int ran;
} MockRangeSession;

static HRESULT WINAPI mrs_QI(ITfEditSession *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        ITfEditSession_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mrs_AddRef(ITfEditSession *s) { return (ULONG)InterlockedIncrement(&((MockRangeSession *)s)->refs); }
static ULONG WINAPI mrs_Release(ITfEditSession *s) { return (ULONG)InterlockedDecrement(&((MockRangeSession *)s)->refs); }
static HRESULT WINAPI mrs_DoEditSession(ITfEditSession *self, TfEditCookie ec)
{
    MockRangeSession *s = (MockRangeSession *)self;
    s->ran++;
    ITfRange *r = NULL;
    HRESULT hr = ITfContext_GetStart(s->ctx, ec, &r);
    CHECK(hr == S_OK && r != NULL, "GetStart in edit session hr=0x%lx", (unsigned long)hr);
    if (r) {
        LONG res = 99;
        hr = ITfRange_CompareStart(r, ec, (ITfRange *)s->mr, TF_ANCHOR_START, &res);
        CHECK(hr == S_OK && res == 0, "CompareStart with guest ITfRangeACP hr=0x%lx res=%ld", (unsigned long)hr, (long)res);
        ITfRange_Release(r);
    }
    return S_OK;
}
static const ITfEditSessionVtbl g_mrs_vtbl = { mrs_QI, mrs_AddRef, mrs_Release, mrs_DoEditSession };

static void test_msctf_stack_guid(void)
{
    HMODULE msctf = LoadLibraryA("msctf.dll");
    CHECK(msctf != NULL, "LoadLibrary msctf.dll");
    if (!msctf) return;

    typedef HRESULT (WINAPI *fn_TF_CreateThreadMgr)(ITfThreadMgr **);
    fn_TF_CreateThreadMgr pCreateTM = (fn_TF_CreateThreadMgr)GetProcAddress(msctf, "TF_CreateThreadMgr");
    CHECK(pCreateTM != NULL, "resolve TF_CreateThreadMgr");
    if (!pCreateTM) return;

    ITfThreadMgr *tm = NULL;
    HRESULT hr = pCreateTM(&tm);
    CHECK(hr == S_OK && tm != NULL, "TF_CreateThreadMgr hr=0x%lx", (unsigned long)hr);
    if (!tm) return;

    TfClientId tid = 0;
    ITfThreadMgr_Activate(tm, &tid);
    ITfDocumentMgr *dm = NULL;
    hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm);
    CHECK(hr == S_OK && dm != NULL, "CreateDocumentMgr hr=0x%lx", (unsigned long)hr);
    if (dm) {
        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        hr = ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &ctx, &ec);
        CHECK(hr == S_OK && ctx != NULL, "CreateContext hr=0x%lx", (unsigned long)hr);
        if (ctx) {
            MockRangeAcp mr = { g_MockRange_vtbl, 1, 0, 0, 0, 0 };
            MockRangeSession sess = { { (ITfEditSessionVtbl *)&g_mrs_vtbl }, 1, ctx, &mr, 0 };
            HRESULT hr_sess = E_FAIL;
            hr = ITfContext_RequestEditSession(ctx, tid, &sess.iface, TF_ES_SYNC | TF_ES_READ, &hr_sess);
            CHECK(hr == S_OK && hr_sess == S_OK && sess.ran == 1, "RequestEditSession hr=0x%lx sess=0x%lx ran=%d",
                  (unsigned long)hr, (unsigned long)hr_sess, sess.ran);
            CHECK(mr.qi_calls >= 1, "guest ITfRange::QueryInterface invoked (%d)", mr.qi_calls);
#ifndef __x86_64__
            CHECK(mr.last_riid_addr > 0 && mr.last_riid_addr < 0x80000000u,
                  "i386 non-LAA StackGuid riid=0x%lx must be < 2 GiB", (unsigned long)mr.last_riid_addr);
#endif
            CHECK(mr.refs == 1, "guest ITfRangeACP refs=%ld (expected 1)", (long)mr.refs);
            ITfContext_Release(ctx);
        }
        ITfDocumentMgr_Release(dm);
    }
    ITfThreadMgr_Deactivate(tm);
    ITfThreadMgr_Release(tm);
}

/* =========================================================================
 * Part 3: H48-UNI-07 (src/shdocvw.cpp) — >256 items & >64 KiB PIDL walk
 * ========================================================================= */

static const GUID kCLSID_FolderShortcut =
    { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } };
static const GUID kIID_IPersistFolder3 =
    { 0xcef04fdf, 0xfe72, 0x11d2, { 0x87, 0xa5, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xcf } };

static void test_shdocvw_large_pidl(void)
{
    IPersistFolder3 *pf3 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FolderShortcut, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistFolder3, (void **)&pf3);
    CHECK(hr == S_OK && pf3 != NULL, "CoCreateInstance(CLSID_FolderShortcut) hr=0x%lx", (unsigned long)hr);
    if (!pf3) return;

    /* 1. Multi-segment PIDL with 320 segments (>256 old cap) and >70 KiB (>64 KiB old cap) */
    const size_t seg_count = 320;
    const WORD seg_cb = 240; /* 320 * 240 + 2 = 76,802 bytes (>64 KiB and >256 items) */
    const size_t total_sz = seg_count * seg_cb + 2;
    BYTE *big_pidl = (BYTE *)calloc(1, total_sz);
    CHECK(big_pidl != NULL, "alloc big_pidl");
    if (big_pidl) {
        for (size_t i = 0; i < seg_count; ++i) {
            BYTE *seg = big_pidl + i * seg_cb;
            memcpy(seg, &seg_cb, 2);
            seg[2] = (BYTE)(i & 0xFFu);
            seg[3] = (BYTE)((i >> 8) & 0xFFu);
            seg[seg_cb - 1] = (BYTE)(0xA5u ^ (i & 0xFFu));
        }
        /* Final 2 bytes are 0x0000 terminator */
        hr = IPersistFolder3_Initialize(pf3, (LPCITEMIDLIST)big_pidl);
        CHECK(hr == S_OK, "FolderShortcut Initialize(320 segs, 76802B) hr=0x%lx", (unsigned long)hr);

        LPITEMIDLIST got = NULL;
        hr = IPersistFolder3_GetCurFolder(pf3, &got);
        CHECK(hr == S_OK && got != NULL, "FolderShortcut GetCurFolder hr=0x%lx", (unsigned long)hr);
        if (got) {
            CHECK(memcmp(got, big_pidl, total_sz) == 0, "FolderShortcut 76802B PIDL exact roundtrip");
            CoTaskMemFree(got);
        }
        free(big_pidl);
    }

    /* 2. Malformed PIDL (cb == 1) must fail with E_INVALIDARG */
    BYTE bad_pidl[4] = { 1, 0, 0, 0 };
    hr = IPersistFolder3_Initialize(pf3, (LPCITEMIDLIST)bad_pidl);
    CHECK(hr == E_INVALIDARG, "FolderShortcut malformed cb==1 returns E_INVALIDARG (got 0x%lx)", (unsigned long)hr);

    /* 3. Fault-safe unmapped tail: segment extends into PAGE_NOACCESS page -> E_INVALIDARG without crash */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        BYTE *tail = pages + 4096 - 4;
        WORD over_cb = 16; /* spans 12 bytes into PAGE_NOACCESS */
        memcpy(tail, &over_cb, 2);
        hr = IPersistFolder3_Initialize(pf3, (LPCITEMIDLIST)tail);
        CHECK(hr == E_INVALIDARG, "FolderShortcut unmapped-tail PIDL returns E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    IPersistFolder3_Release(pf3);
}

/* =========================================================================
 * Part 4: H48-UNI-09 (gdiplus_region.cpp, avicap32.cpp)
 * ========================================================================= */

typedef struct { UINT32 ver; void *dbg; BOOL no_bg; BOOL no_ext; } GdiplusStartupInput_;
typedef struct { float X, Y, Width, Height; } GpRectF_;

static void test_gdiplus_and_avicap(void)
{
    HMODULE gdipl = LoadLibraryA("gdiplus.dll");
    CHECK(gdipl != NULL, "LoadLibrary gdiplus.dll");
    if (gdipl) {
        typedef int (WINAPI *fn_Start)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
        typedef void (WINAPI *fn_Stop)(ULONG_PTR);
        typedef int (WINAPI *fn_CreateRgn)(void **);
        typedef int (WINAPI *fn_DelRgn)(void *);
        typedef int (WINAPI *fn_CombRect)(void *, const GpRectF_ *, int);
        typedef int (WINAPI *fn_GetSz)(void *, UINT *);
        typedef int (WINAPI *fn_GetData)(void *, BYTE *, UINT, UINT *);
        typedef int (WINAPI *fn_FromData)(const BYTE *, INT, void **);
        fn_Start pStart = (fn_Start)GetProcAddress(gdipl, "GdiplusStartup");
        fn_Stop pStop = (fn_Stop)GetProcAddress(gdipl, "GdiplusShutdown");
        fn_CreateRgn pCreate = (fn_CreateRgn)GetProcAddress(gdipl, "GdipCreateRegion");
        fn_DelRgn pDel = (fn_DelRgn)GetProcAddress(gdipl, "GdipDeleteRegion");
        fn_CombRect pComb = (fn_CombRect)GetProcAddress(gdipl, "GdipCombineRegionRect");
        fn_GetSz pGetSz = (fn_GetSz)GetProcAddress(gdipl, "GdipGetRegionDataSize");
        fn_GetData pGetData = (fn_GetData)GetProcAddress(gdipl, "GdipGetRegionData");
        fn_FromData pFromData = (fn_FromData)GetProcAddress(gdipl, "GdipCreateRegionRgnData");
        if (pStart && pStop && pCreate && pDel && pComb && pGetSz && pGetData && pFromData) {
            ULONG_PTR tok = 0;
            GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
            CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup");
            void *rgn = NULL;
            CHECK(pCreate(&rgn) == 0 && rgn != NULL, "GdipCreateRegion");
            if (rgn) {
                for (int i = 0; i < 400; ++i) {
                    GpRectF_ rc = { (float)(i * 3), (float)(i * 2), 2.0f, 2.0f };
                    pComb(rgn, &rc, i == 0 ? 0 /* Replace */ : 2 /* Union */);
                }
                UINT sz = 0;
                CHECK(pGetSz(rgn, &sz) == 0 && sz > 16, "GdipGetRegionDataSize sz=%u", sz);
                BYTE *buf = (BYTE *)malloc(sz);
                UINT got = 0;
                CHECK(buf && pGetData(rgn, buf, sz, &got) == 0 && got == sz, "GdipGetRegionData got=%u", got);
                void *rgn2 = NULL;
                CHECK(buf && pFromData(buf, (INT)sz, &rgn2) == 0 && rgn2 != NULL, "GdipCreateRegionRgnData roundtrip");
                if (rgn2) pDel(rgn2);
                free(buf);
                pDel(rgn);
            }
            pStop(tok);
        }
    }

    HMODULE avicap = LoadLibraryA("avicap32.dll");
    CHECK(avicap != NULL, "LoadLibrary avicap32.dll");
    if (avicap) {
        typedef BOOL (WINAPI *fn_CapGetDescW)(WORD, LPWSTR, INT, LPWSTR, INT);
        fn_CapGetDescW pDesc = (fn_CapGetDescW)GetProcAddress(avicap, "capGetDriverDescriptionW");
        CHECK(pDesc != NULL, "resolve capGetDriverDescriptionW");
        if (pDesc) {
            WCHAR name[128] = {0}, ver[128] = {0};
            (void)pDesc(0, name, 128, ver, 128);
            CHECK(pDesc(10, name, 128, ver, 128) == FALSE, "capGetDriverDescriptionW(10) returns FALSE");
        }
    }
}

/* =========================================================================
 * Part 5: H48-COM-08 + H48-UNI-10 smoke checks
 * ========================================================================= */

static void test_safer_wsd_fusion_imagehlp_avifil(void)
{
    /* SaferCreateLevel / SaferCloseLevel (advapi32_lsa_efs_safer.cpp) */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        typedef BOOL (WINAPI *fn_SaferCreate)(DWORD, DWORD, DWORD, HANDLE *, LPVOID);
        typedef BOOL (WINAPI *fn_SaferClose)(HANDLE);
        fn_SaferCreate pCreate = (fn_SaferCreate)GetProcAddress(adv, "SaferCreateLevel");
        fn_SaferClose pClose = (fn_SaferClose)GetProcAddress(adv, "SaferCloseLevel");
        if (pCreate && pClose) {
            HANDLE hLvl = NULL;
            BOOL ok = pCreate(1 /* SAFER_SCOPEID_MACHINE */, 0x20000 /* NORMALUSER */, 1 /* OPEN */, &hLvl, NULL);
            CHECK(ok && hLvl != NULL, "SaferCreateLevel ok=%d", ok);
            if (hLvl) CHECK(pClose(hLvl), "SaferCloseLevel");
        }
    }

    /* WSDCreateDiscoveryPublisher (snmp_net_ext.cpp) */
    HMODULE wsd = LoadLibraryA("wsdapi.dll");
    CHECK(wsd != NULL, "LoadLibrary wsdapi.dll");
    if (wsd) {
        typedef HRESULT (WINAPI *fn_WsdPub)(void *, IUnknown **);
        fn_WsdPub pPub = (fn_WsdPub)GetProcAddress(wsd, "WSDCreateDiscoveryPublisher");
        CHECK(pPub != NULL, "resolve WSDCreateDiscoveryPublisher");
        if (pPub) {
            IUnknown *pub = NULL;
            HRESULT hr = pPub(NULL, &pub);
            CHECK(hr == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher hr=0x%lx", (unsigned long)hr);
            if (pub) IUnknown_Release(pub);
        }
    }

    /* CreateAssemblyCache (fusion.cpp) */
    HMODULE fus = LoadLibraryA("fusion.dll");
    CHECK(fus != NULL, "LoadLibrary fusion.dll");
    if (fus) {
        typedef HRESULT (WINAPI *fn_CreateCache)(IUnknown **, DWORD);
        fn_CreateCache pCache = (fn_CreateCache)GetProcAddress(fus, "CreateAssemblyCache");
        if (pCache) {
            IUnknown *ac = NULL;
            HRESULT hr = pCache(&ac, 0);
            CHECK(hr == S_OK && ac != NULL, "CreateAssemblyCache hr=0x%lx", (unsigned long)hr);
            if (ac) IUnknown_Release(ac);
        }
    }

    /* MapFileAndCheckSumW (imagehlp.cpp) on own executable */
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(ih != NULL, "LoadLibrary imagehlp.dll");
    if (ih) {
        typedef DWORD (WINAPI *fn_MapCkW)(PCWSTR, PDWORD, PDWORD);
        fn_MapCkW pCk = (fn_MapCkW)GetProcAddress(ih, "MapFileAndCheckSumW");
        if (pCk) {
            WCHAR self_path[MAX_PATH] = {0};
            if (GetModuleFileNameW(NULL, self_path, MAX_PATH) > 0) {
                DWORD hsum = 0, csum = 0;
                DWORD rc = pCk(self_path, &hsum, &csum);
                CHECK(rc == 0, "MapFileAndCheckSumW(self) rc=%lu", (unsigned long)rc);
            }
        }
    }

    /* AVIFileInit / AVIFileExit (avifil32.cpp) */
    HMODULE avi = LoadLibraryA("avifil32.dll");
    CHECK(avi != NULL, "LoadLibrary avifil32.dll");
    if (avi) {
        typedef void (WINAPI *fn_Void)(void);
        fn_Void pInit = (fn_Void)GetProcAddress(avi, "AVIFileInit");
        fn_Void pExit = (fn_Void)GetProcAddress(avi, "AVIFileExit");
        CHECK(pInit && pExit, "resolve AVIFileInit/AVIFileExit");
        if (pInit && pExit) { pInit(); pExit(); g_pass++; }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_uia_seh_unwind();
    test_msctf_stack_guid();
    test_shdocvw_large_pidl();
    test_gdiplus_and_avicap();
    test_safer_wsd_fusion_imagehlp_avifil();

    CoUninitialize();
    if (g_fail == 0) {
        printf("TEST_H48_P1_COM5_UNI7_10_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H48_P1_COM5_UNI7_10_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
    return 1;
}
