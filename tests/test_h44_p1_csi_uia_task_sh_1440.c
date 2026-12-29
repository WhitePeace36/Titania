/*
 * Bug Hunt 44 P1 regression test (H44-CSI-06, H44-CSI-07, H44-CSI-08):
 *   - H44-CSI-06 (uiautomation.cpp):
 *       1) eval_com_condition: AND/OR custom condition array mutation across
 *          AppCall + SEH unwind release of nc/ch/ac/oc/arr/children/expected.
 *       2) create_cond_from_array: SAFEARRAY mutation during guest QI AppCall
 *          + SEH unwind release without leaving SAFEARRAY locked.
 *       3) UiaFind: input validation before zeroing outputs, bad huianode /
 *          cr.pProperties preserve sentinels, post-AppCall RW->RO pre-probe
 *          prevents partial output clobber.
 *   - H44-CSI-07 (taskschd.cpp):
 *       EnumVariant::Next mutex synchronization, staged AddRef + pre-probe +
 *       rollback on RO v/got without ref leaks or cursor corruption,
 *       Win11 taskschd:scheduler Next(1, NULL, &got) parity, concurrent stress.
 *   - H44-CSI-08 (shell32_pidl.cpp):
 *       1) ShellItem2Impl::BindToHandler (BHID_SFUIObject / BHID_DataObject /
 *          BHID_EnumItems) stages PIDL in guest-low heap (<2GiB on i386).
 *       2) SHBindToFolderIDListParent: validates ppv/ppidlLast/riid before
 *          zeroing outputs, Win11 pidl==NULL zeroing parity, binds into local
 *          bound (never re-reads guest *ppv on ppidlLast RW->RO flip).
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

#define TEST_EXC 0xE0004406u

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
 * Part 1: H44-CSI-06 (uiautomation.cpp)
 * ========================================================================= */

static const GUID kCLSID_CUIAutomation =
    { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID kIID_IUIAutomation =
    { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const GUID kIID_IUIAutomationCondition =
    { 0x352ffba8, 0x0973, 0x437c, { 0xa6, 0x1f, 0xf6, 0x4c, 0xaf, 0xd8, 0x1d, 0xf9 } };
static const GUID kIID_IUIAutomationBoolCondition =
    { 0x1b4e1f2e, 0x75eb, 0x4d0b, { 0x89, 0x52, 0x5a, 0x69, 0x98, 0x8e, 0x23, 0x07 } };
static const GUID kIID_IUIAutomationPropertyCondition =
    { 0x99ebf2cb, 0x5578, 0x4267, { 0x9a, 0xd4, 0xaf, 0xd6, 0xea, 0x77, 0xe9, 0x4b } };
static const GUID kIID_IUIAutomationAndCondition =
    { 0xa7d0af36, 0xb912, 0x45fe, { 0x98, 0x55, 0x09, 0x1d, 0xdc, 0x17, 0x4a, 0xec } };
static const GUID kIID_IUIAutomationNotCondition =
    { 0xf528b657, 0x847b, 0x498c, { 0x88, 0x96, 0xd5, 0x2b, 0x56, 0x54, 0x07, 0xa1 } };
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };

/* Minimal UIA C API structs matching src/uiautomation.cpp */
typedef struct {
    int MaxDepth;
    BOOL FindFirst;
    BOOL ExcludeRoot;
    void *pFindCondition;
} UiaFindParams_t;

typedef struct {
    void *pViewCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
} UiaCacheRequest_t;

typedef HRESULT (WINAPI *fn_UiaGetRootNode)(void **pNode);
typedef HRESULT (WINAPI *fn_UiaNodeFromProvider)(void *pProvider, void **pNode);
typedef BOOL    (WINAPI *fn_UiaNodeRelease)(void *hnode);
typedef HRESULT (WINAPI *fn_UiaFind)(void *hnode, UiaFindParams_t *fp, UiaCacheRequest_t *cr,
                                     SAFEARRAY **out_req, SAFEARRAY **out_off, SAFEARRAY **out_ts);

/* Trackable dummy IUnknown for expected VARIANT / QI checks */
typedef struct {
    const void *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI DummyUnk_QI(void *self, REFIID riid, void **ppv)
{
    DummyUnk *o = (DummyUnk *)self;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI DummyUnk_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI DummyUnk_Release(void *self) { return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs); }
static const void *g_DummyUnk_vtbl[] = { (void *)DummyUnk_QI, (void *)DummyUnk_AddRef, (void *)DummyUnk_Release };

/* Custom BoolCondition that can raise SEH or mutate a SAFEARRAY on QI/get_BooleanValue */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    BOOL val;
    int throw_in_get;
    int throw_in_qi;
    SAFEARRAY *sa_to_poison;
    int calls;
} MockBoolCond;

static HRESULT WINAPI MockBool_QI(void *self, REFIID riid, void **ppv)
{
    MockBoolCond *o = (MockBoolCond *)self;
    if (o->sa_to_poison && IsEqualGUID(riid, &kIID_IUIAutomationCondition)) {
        /* Poison pvData[1] with invalid pointer while CreateAndConditionFromArray is iterating */
        IUnknown **p = (IUnknown **)o->sa_to_poison->pvData;
        if (p) p[1] = (IUnknown *)(uintptr_t)0x1234;
    }
    if (o->throw_in_qi && IsEqualGUID(riid, &kIID_IUIAutomationCondition)) {
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    if (IsEqualGUID(riid, &IID_IUnknown) ||
        IsEqualGUID(riid, &kIID_IUIAutomationCondition) ||
        IsEqualGUID(riid, &kIID_IUIAutomationBoolCondition)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockBool_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockBoolCond *)self)->refs); }
static ULONG WINAPI MockBool_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockBoolCond *)self)->refs); }
static HRESULT WINAPI MockBool_GetVal(void *self, BOOL *out)
{
    MockBoolCond *o = (MockBoolCond *)self;
    o->calls++;
    if (o->throw_in_get) RaiseException(TEST_EXC, 0, 0, NULL);
    *out = o->val;
    return S_OK;
}
static const void *g_MockBool_vtbl[] = {
    (void *)MockBool_QI, (void *)MockBool_AddRef, (void *)MockBool_Release, (void *)MockBool_GetVal
};

/* Custom AndCondition returning a CoTaskMemAlloc native array of 2 MockBoolConds */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    MockBoolCond *c0;
    MockBoolCond *c1;
} MockAndCond;

static HRESULT WINAPI MockAnd_QI(void *self, REFIID riid, void **ppv)
{
    MockAndCond *o = (MockAndCond *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) ||
        IsEqualGUID(riid, &kIID_IUIAutomationCondition) ||
        IsEqualGUID(riid, &kIID_IUIAutomationAndCondition)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockAnd_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockAndCond *)self)->refs); }
static ULONG WINAPI MockAnd_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockAndCond *)self)->refs); }
static HRESULT WINAPI MockAnd_GetCount(void *self, int *out) { (void)self; *out = 2; return S_OK; }
static HRESULT WINAPI MockAnd_GetNative(void *self, void ***arr, int *cnt)
{
    MockAndCond *o = (MockAndCond *)self;
    void **a = (void **)CoTaskMemAlloc(2 * sizeof(void *));
    if (!a) return E_OUTOFMEMORY;
    MockBool_AddRef(o->c0);
    MockBool_AddRef(o->c1);
    a[0] = o->c0;
    a[1] = o->c1;
    *arr = a;
    *cnt = 2;
    return S_OK;
}
static HRESULT WINAPI MockAnd_GetSA(void *self, SAFEARRAY **out) { (void)self; *out = NULL; return E_NOTIMPL; }
static const void *g_MockAnd_vtbl[] = {
    (void *)MockAnd_QI, (void *)MockAnd_AddRef, (void *)MockAnd_Release,
    (void *)MockAnd_GetCount, (void *)MockAnd_GetNative, (void *)MockAnd_GetSA
};

/* Custom NotCondition */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    MockBoolCond *ch;
} MockNotCond;

static HRESULT WINAPI MockNot_QI(void *self, REFIID riid, void **ppv)
{
    MockNotCond *o = (MockNotCond *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) ||
        IsEqualGUID(riid, &kIID_IUIAutomationCondition) ||
        IsEqualGUID(riid, &kIID_IUIAutomationNotCondition)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockNot_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockNotCond *)self)->refs); }
static ULONG WINAPI MockNot_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockNotCond *)self)->refs); }
static HRESULT WINAPI MockNot_GetChild(void *self, void **out)
{
    MockNotCond *o = (MockNotCond *)self;
    MockBool_AddRef(o->ch);
    *out = o->ch;
    return S_OK;
}
static const void *g_MockNot_vtbl[] = {
    (void *)MockNot_QI, (void *)MockNot_AddRef, (void *)MockNot_Release, (void *)MockNot_GetChild
};

/* Custom PropertyCondition that throws in get_PropertyConditionFlags after returning VT_UNKNOWN */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    DummyUnk *expected_unk;
} MockPropCond;

static HRESULT WINAPI MockProp_QI(void *self, REFIID riid, void **ppv)
{
    MockPropCond *o = (MockPropCond *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) ||
        IsEqualGUID(riid, &kIID_IUIAutomationCondition) ||
        IsEqualGUID(riid, &kIID_IUIAutomationPropertyCondition)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockProp_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockPropCond *)self)->refs); }
static ULONG WINAPI MockProp_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockPropCond *)self)->refs); }
static HRESULT WINAPI MockProp_GetId(void *self, int *pid) { (void)self; *pid = 30005; return S_OK; }
static HRESULT WINAPI MockProp_GetVal(void *self, VARIANT *v)
{
    MockPropCond *o = (MockPropCond *)self;
    VariantInit(v);
    v->vt = VT_UNKNOWN;
    DummyUnk_AddRef(o->expected_unk);
    v->punkVal = (IUnknown *)o->expected_unk;
    return S_OK;
}
static HRESULT WINAPI MockProp_GetFlags(void *self, int *fl)
{
    (void)self; (void)fl;
    RaiseException(TEST_EXC, 0, 0, NULL);
    return S_OK;
}
static const void *g_MockProp_vtbl[] = {
    (void *)MockProp_QI, (void *)MockProp_AddRef, (void *)MockProp_Release,
    (void *)MockProp_GetId, (void *)MockProp_GetVal, (void *)MockProp_GetFlags
};

/* Custom IRawElementProviderSimple whose GetPropertyValue flips out_off page RW->RO */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    void *page_to_ro;
} MockUiaProv;

static HRESULT WINAPI MockProv_QI(void *self, REFIID riid, void **ppv)
{
    MockUiaProv *o = (MockUiaProv *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockProv_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockUiaProv *)self)->refs); }
static ULONG WINAPI MockProv_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockUiaProv *)self)->refs); }
static HRESULT WINAPI MockProv_GetOpts(void *self, int *opts) { (void)self; *opts = 2; return S_OK; }
static HRESULT WINAPI MockProv_GetPat(void *self, int pat, IUnknown **out) { (void)self; (void)pat; *out = NULL; return S_OK; }
static HRESULT WINAPI MockProv_GetProp(void *self, int pid, VARIANT *out)
{
    MockUiaProv *o = (MockUiaProv *)self;
    (void)pid;
    VariantInit(out);
    if (o->page_to_ro) {
        DWORD old = 0;
        VirtualProtect(o->page_to_ro, 4096, PAGE_READONLY, &old);
    }
    out->vt = VT_I4;
    out->lVal = 42;
    return S_OK;
}
static HRESULT WINAPI MockProv_GetHost(void *self, void **out) { (void)self; *out = NULL; return S_OK; }
static const void *g_MockProv_vtbl[] = {
    (void *)MockProv_QI, (void *)MockProv_AddRef, (void *)MockProv_Release,
    (void *)MockProv_GetOpts, (void *)MockProv_GetPat, (void *)MockProv_GetProp, (void *)MockProv_GetHost
};

typedef HRESULT (WINAPI *fn_Elem_FindFirst)(void *self, int scope, void *cond, void **found);
typedef HRESULT (WINAPI *fn_Uia_GetRoot)(void *self, void **root);
typedef HRESULT (WINAPI *fn_Uia_CreateAndFromArr)(void *self, SAFEARRAY *sa, void **out);

struct uia_find_ctx { void *elem; void *cond; void *found; HRESULT hr; };
static void call_find_first(void *p)
{
    struct uia_find_ctx *c = (struct uia_find_ctx *)p;
    void **vt = *(void ***)c->elem;
    c->hr = ((fn_Elem_FindFirst)vt[5])(c->elem, 1 /* TreeScope_Element */, c->cond, &c->found);
}

struct uia_arr_ctx { void *uia; SAFEARRAY *sa; void *out; HRESULT hr; };
static void call_create_and_arr(void *p)
{
    struct uia_arr_ctx *c = (struct uia_arr_ctx *)p;
    void **vt = *(void ***)c->uia;
    c->hr = ((fn_Uia_CreateAndFromArr)vt[26])(c->uia, c->sa, &c->out);
}

static void test_h44_csi_06_uia(void)
{
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!hUia) return;

    fn_UiaGetRootNode pGetRoot = (fn_UiaGetRootNode)GetProcAddress(hUia, "UiaGetRootNode");
    fn_UiaNodeFromProvider pFromProv = (fn_UiaNodeFromProvider)GetProcAddress(hUia, "UiaNodeFromProvider");
    fn_UiaNodeRelease pRelNode = (fn_UiaNodeRelease)GetProcAddress(hUia, "UiaNodeRelease");
    fn_UiaFind pUiaFind = (fn_UiaFind)GetProcAddress(hUia, "UiaFind");
    CHECK(pGetRoot && pFromProv && pRelNode && pUiaFind, "Uia C exports resolved");

    void *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance(CUIAutomation) hr=%#lx", hr);
    if (hr == S_OK && uia) {
        void **uia_vt = *(void ***)uia;
        void *root_el = NULL;
        hr = ((fn_Uia_GetRoot)uia_vt[5])(uia, &root_el);
        CHECK(hr == S_OK && root_el != NULL, "IUIAutomation::GetRootElement hr=%#lx", hr);
        if (root_el) {
            /* 1a-i: MockAndCond where c0 raises SEH -> ac, c0, c1 all released (no leak) */
            MockBoolCond c0 = { g_MockBool_vtbl, 1, TRUE, 1, 0, NULL, 0 };
            MockBoolCond c1 = { g_MockBool_vtbl, 1, TRUE, 0, 0, NULL, 0 };
            MockAndCond ac = { g_MockAnd_vtbl, 1, &c0, &c1 };
            struct uia_find_ctx fctx = { root_el, &ac, NULL, S_OK };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_find_first, &fctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC, "UIA AndCond SEH caught=%d code=%#lx", caught, sn.code);
            CHECK(ac.refs == 1, "UIA AndCond refcount unwound (%ld)", ac.refs);
            CHECK(c0.refs == 1, "UIA AndCond c0 refcount unwound (%ld)", c0.refs);
            CHECK(c1.refs == 1, "UIA AndCond c1 refcount unwound (%ld)", c1.refs);

            /* 1a-ii: MockNotCond where ch raises SEH -> nc & ch released */
            MockBoolCond ch = { g_MockBool_vtbl, 1, TRUE, 1, 0, NULL, 0 };
            MockNotCond nc = { g_MockNot_vtbl, 1, &ch };
            fctx.cond = &nc; fctx.found = NULL; sn.code = 0;
            caught = seh_call(call_find_first, &fctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC, "UIA NotCond SEH caught=%d", caught);
            CHECK(nc.refs == 1 && ch.refs == 1, "UIA NotCond nc/ch refs unwound (%ld/%ld)", nc.refs, ch.refs);

            /* 1a-iii: MockPropCond where get_PropertyConditionFlags raises SEH after returning VT_UNKNOWN */
            DummyUnk exp_unk = { g_DummyUnk_vtbl, 1 };
            MockPropCond pc = { g_MockProp_vtbl, 1, &exp_unk };
            fctx.cond = &pc; fctx.found = NULL; sn.code = 0;
            caught = seh_call(call_find_first, &fctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC, "UIA PropCond SEH caught=%d", caught);
            CHECK(pc.refs == 1, "UIA PropCond pc ref unwound (%ld)", pc.refs);
            CHECK(exp_unk.refs == 1, "UIA PropCond expected VT_UNKNOWN unwound (%ld)", exp_unk.refs);

            IUnknown_Release((IUnknown *)root_el);
        }

        /* 1b-i: CreateAndConditionFromArray where elem0::QI poisons sa->pvData[1] */
        SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 2);
        CHECK(sa != NULL, "SafeArrayCreateVector(VT_UNKNOWN, 2)");
        if (sa) {
            MockBoolCond e0 = { g_MockBool_vtbl, 1, TRUE, 0, 0, sa, 0 };
            MockBoolCond e1 = { g_MockBool_vtbl, 1, TRUE, 0, 0, NULL, 0 };
            IUnknown **p = (IUnknown **)sa->pvData;
            p[0] = (IUnknown *)&e0; e0.refs++;
            p[1] = (IUnknown *)&e1; e1.refs++;
            void *out_cond = NULL;
            hr = ((fn_Uia_CreateAndFromArr)uia_vt[26])(uia, sa, &out_cond);
            CHECK(hr == S_OK && out_cond != NULL, "CreateAndConditionFromArray survived pvData poison hr=%#lx", hr);
            /* Restore valid p[1] before destroying SAFEARRAY so SafeArrayDestroy doesn't release 0x1234 */
            p[1] = (IUnknown *)&e1;
            if (out_cond) IUnknown_Release((IUnknown *)out_cond);
            CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy unlocked after CreateAndConditionFromArray");
            CHECK(e0.refs == 1 && e1.refs == 1, "CreateAndConditionFromArray refs clean (%ld/%ld)", e0.refs, e1.refs);
        }

        /* 1b-ii: CreateAndConditionFromArray where elem1::QI throws SEH -> elem0 released & sa unlocked */
        sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 2);
        if (sa) {
            MockBoolCond e0 = { g_MockBool_vtbl, 1, TRUE, 0, 0, NULL, 0 };
            MockBoolCond e1 = { g_MockBool_vtbl, 1, TRUE, 0, 1, NULL, 0 };
            IUnknown **p = (IUnknown **)sa->pvData;
            p[0] = (IUnknown *)&e0; e0.refs++;
            p[1] = (IUnknown *)&e1; e1.refs++;
            struct uia_arr_ctx actx = { uia, sa, NULL, S_OK };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_create_and_arr, &actx, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC, "CreateAndConditionFromArray SEH caught=%d", caught);
            CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy succeeds (not stuck locked after SEH)");
            CHECK(e0.refs == 1 && e1.refs == 1, "CreateAndConditionFromArray SEH refs unwound (%ld/%ld)", e0.refs, e1.refs);
        }

        /* 1b-iii: CreateAndConditionFromArray with pvData == NULL & cElements == 1 must unlock sa (no cLocks leak) */
        SAFEARRAY sa_null;
        memset(&sa_null, 0, sizeof sa_null);
        sa_null.cDims = 1;
        sa_null.fFeatures = FADF_UNKNOWN;
        sa_null.cbElements = sizeof(IUnknown *);
        sa_null.pvData = NULL;
        sa_null.rgsabound[0].cElements = 1;
        sa_null.rgsabound[0].lLbound = 0;
        void *out_null = NULL;
        hr = ((fn_Uia_CreateAndFromArr)uia_vt[26])(uia, &sa_null, &out_null);
        CHECK(hr == E_INVALIDARG && out_null == NULL, "CreateAndConditionFromArray(pvData=NULL) -> E_INVALIDARG (hr=%#lx)", hr);
        CHECK(sa_null.cLocks == 0, "CreateAndConditionFromArray(pvData=NULL) did not leak cLocks (%lu)", (unsigned long)sa_null.cLocks);

        IUnknown_Release((IUnknown *)uia);
    }

    /* 1c: UiaFind input validation before zeroing outputs + post-AppCall RW->RO pre-probe */
    if (pUiaFind && pGetRoot && pFromProv && pRelNode) {
        UiaFindParams_t fp; memset(&fp, 0, sizeof fp);
        fp.MaxDepth = 0; fp.FindFirst = TRUE;
        UiaCacheRequest_t cr; memset(&cr, 0, sizeof cr);
        cr.Scope = 1;

        SAFEARRAY *sentinel = (SAFEARRAY *)(uintptr_t)0xdeadbeef;
        SAFEARRAY *r1 = sentinel, *r2 = sentinel, *r3 = sentinel;
        hr = pUiaFind((void *)(uintptr_t)0x1234, &fp, &cr, &r1, &r2, &r3);
        CHECK(hr == E_INVALIDARG, "UiaFind bad huianode -> E_INVALIDARG (got %#lx)", hr);
        CHECK(r1 == sentinel && r2 == sentinel && r3 == sentinel, "UiaFind bad huianode preserves outputs");

        void *hroot = NULL;
        if (pGetRoot(&hroot) == S_OK && hroot) {
            cr.cProperties = 1;
            cr.pProperties = (int *)(uintptr_t)0x10;
            r1 = sentinel; r2 = sentinel; r3 = sentinel;
            hr = pUiaFind(hroot, &fp, &cr, &r1, &r2, &r3);
            CHECK(hr == E_INVALIDARG, "UiaFind bad pProperties -> E_INVALIDARG (got %#lx)", hr);
            CHECK(r1 == sentinel && r2 == sentinel && r3 == sentinel, "UiaFind bad pProperties preserves outputs");
            pRelNode(hroot);
        }

        /* Post-AppCall RW->RO on out_offsets must NOT clobber out_req */
        void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_page != NULL, "VirtualAlloc out_offsets page");
        if (ro_page) {
            MockUiaProv prov = { g_MockProv_vtbl, 1, NULL };
            void *hnode = NULL;
            hr = pFromProv(&prov, &hnode);
            CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider hr=%#lx", hr);
            if (hnode) {
                int pid = 30005;
                memset(&cr, 0, sizeof cr);
                cr.Scope = 1;
                cr.pProperties = &pid;
                cr.cProperties = 1;
                SAFEARRAY *out_req = NULL, *out_ts = NULL;
                SAFEARRAY **out_off_ptr = (SAFEARRAY **)ro_page;
                *out_off_ptr = NULL;
                prov.page_to_ro = ro_page;
                hr = pUiaFind(hnode, &fp, &cr, &out_req, out_off_ptr, &out_ts);
                CHECK(hr == E_POINTER, "UiaFind RW->RO out_offsets -> E_POINTER (got %#lx)", hr);
                CHECK(out_req == NULL && out_ts == NULL, "UiaFind RW->RO does not clobber out_req/out_ts");
                pRelNode(hnode);
                CHECK(prov.refs == 1, "UiaFind RW->RO releases provider cleanly (%ld)", prov.refs);
            }
            VirtualFree(ro_page, 0, MEM_RELEASE);
        }
    }
}

/* =========================================================================
 * Part 2: H44-CSI-07 (taskschd.cpp EnumVariant::Next)
 * ========================================================================= */

static const GUID kCLSID_TaskScheduler =
    { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID kIID_ITaskService =
    { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

typedef HRESULT (WINAPI *fn_TS_NewTask)(void *self, DWORD flags, void **out);
typedef HRESULT (WINAPI *fn_TD_GetActions)(void *self, void **out);
typedef HRESULT (WINAPI *fn_AC_GetNewEnum)(void *self, IUnknown **out);
typedef HRESULT (WINAPI *fn_AC_Create)(void *self, int type, IDispatch **out);

static IEnumVARIANT *g_stress_ev = NULL;
static volatile LONG g_stress_err = 0;

static DWORD WINAPI enum_stress_thread(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 60; ++i) {
        if ((i + id) % 7 == 0) {
            IEnumVARIANT_Reset(g_stress_ev);
        } else if ((i + id) % 5 == 0) {
            IEnumVARIANT_Skip(g_stress_ev, 1);
        } else if ((i + id) % 11 == 0) {
            IEnumVARIANT *cl = NULL;
            if (IEnumVARIANT_Clone(g_stress_ev, &cl) == S_OK && cl) IEnumVARIANT_Release(cl);
        } else {
            VARIANT vars[3];
            ULONG got = 0;
            memset(vars, 0, sizeof vars);
            HRESULT hr = IEnumVARIANT_Next(g_stress_ev, 2, vars, &got);
            if (hr != S_OK && hr != S_FALSE) InterlockedIncrement(&g_stress_err);
            if (got > 2) InterlockedIncrement(&g_stress_err);
            for (ULONG k = 0; k < got; ++k) {
                if (vars[k].vt != VT_DISPATCH || !vars[k].pdispVal) InterlockedIncrement(&g_stress_err);
                VariantClear(&vars[k]);
            }
        }
    }
    return 0;
}

static void test_h44_csi_07_taskschd(void)
{
    void *svc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, &svc);
    CHECK(hr == S_OK && svc != NULL, "CoCreateInstance(TaskScheduler) hr=%#lx", hr);
    if (hr != S_OK || !svc) return;

    void **svc_vt = *(void ***)svc;
    void *tdef = NULL;
    hr = ((fn_TS_NewTask)svc_vt[9])(svc, 0, &tdef);
    CHECK(hr == S_OK && tdef != NULL, "ITaskService::NewTask hr=%#lx", hr);
    if (tdef) {
        void **td_vt = *(void ***)tdef;
        void *acts = NULL;
        hr = ((fn_TD_GetActions)td_vt[17])(tdef, &acts);
        CHECK(hr == S_OK && acts != NULL, "ITaskDefinition::get_Actions hr=%#lx", hr);
        if (acts) {
            void **ac_vt = *(void ***)acts;
            for (int i = 0; i < 3; ++i) {
                IDispatch *a = NULL;
                hr = ((fn_AC_Create)ac_vt[12])(acts, 0 /* TASK_ACTION_EXEC */, &a);
                CHECK(hr == S_OK && a != NULL, "IActionCollection::Create(%d) hr=%#lx", i, hr);
                if (a) IDispatch_Release(a);
            }
            IUnknown *eu = NULL;
            hr = ((fn_AC_GetNewEnum)ac_vt[9])(acts, &eu);
            CHECK(hr == S_OK && eu != NULL, "IActionCollection::get__NewEnum hr=%#lx", hr);
            if (eu) {
                IEnumVARIANT *ev = NULL;
                hr = IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev);
                IUnknown_Release(eu);
                CHECK(hr == S_OK && ev != NULL, "QI IEnumVARIANT hr=%#lx", hr);
                if (ev) {
                    /* Allocate 2 adjacent pages: page 0 RW, page 1 RO; straddle v[0] in RW and v[1] in RO */
                    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    CHECK(mem != NULL, "VirtualAlloc 2 pages for straddling VARIANT");
                    if (mem) {
                        DWORD old = 0;
                        VirtualProtect(mem + 4096, 4096, PAGE_READONLY, &old);
                        VARIANT *straddle = (VARIANT *)(mem + 4096 - sizeof(VARIANT));
                        memset(straddle, 0, sizeof(VARIANT));
                        ULONG got = 99;
                        hr = IEnumVARIANT_Next(ev, 2, straddle, &got);
                        CHECK(hr == E_POINTER, "EnumVariant::Next straddling RO v[1] -> E_POINTER (got %#lx)", hr);
                        CHECK(straddle[0].vt == VT_EMPTY, "EnumVariant::Next straddling RO did not write v[0]");

                        /* Cursor must NOT have been advanced by failed straddling Next */
                        VARIANT out[3];
                        memset(out, 0, sizeof out);
                        got = 0;
                        hr = IEnumVARIANT_Next(ev, 3, out, &got);
                        CHECK(hr == S_OK && got == 3, "EnumVariant::Next after RO fail still yields all 3 (hr=%#lx got=%lu)", hr, got);
                        for (ULONG k = 0; k < got; ++k) VariantClear(&out[k]);

                        /* RO got pointer must fail without advancing cursor */
                        IEnumVARIANT_Reset(ev);
                        memset(out, 0, sizeof out);
                        hr = IEnumVARIANT_Next(ev, 2, out, (ULONG *)(mem + 4096));
                        CHECK(hr == E_POINTER, "EnumVariant::Next RO got -> E_POINTER (got %#lx)", hr);
                        CHECK(out[0].vt == VT_EMPTY, "EnumVariant::Next RO got did not write v[0]");
                        got = 0;
                        hr = IEnumVARIANT_Next(ev, 3, out, &got);
                        CHECK(hr == S_OK && got == 3, "EnumVariant::Next after RO got still yields all 3 (got=%lu)", got);
                        for (ULONG k = 0; k < got; ++k) VariantClear(&out[k]);

                        /* Win11 taskschd:scheduler parity: Next(1, NULL, &got) zeroes *got, advances 1, returns E_POINTER */
                        IEnumVARIANT_Reset(ev);
                        got = 77;
                        hr = IEnumVARIANT_Next(ev, 1, NULL, &got);
                        CHECK(hr == E_POINTER && got == 0, "EnumVariant::Next(1, NULL, &got) -> E_POINTER got=0 (hr=%#lx got=%lu)", hr, got);
                        got = 0;
                        hr = IEnumVARIANT_Next(ev, 3, out, &got);
                        CHECK(hr == S_FALSE && got == 2, "EnumVariant::Next after NULL yields remaining 2 (hr=%#lx got=%lu)", hr, got);
                        for (ULONG k = 0; k < got; ++k) VariantClear(&out[k]);

                        VirtualFree(mem, 0, MEM_RELEASE);
                    }

                    /* Concurrent Next/Skip/Reset/Clone stress across 4 threads */
                    IEnumVARIANT_Reset(ev);
                    g_stress_ev = ev;
                    g_stress_err = 0;
                    HANDLE th[4];
                    for (int t = 0; t < 4; ++t) th[t] = CreateThread(NULL, 0, enum_stress_thread, (LPVOID)(intptr_t)t, 0, NULL);
                    WaitForMultipleObjects(4, th, TRUE, 10000);
                    for (int t = 0; t < 4; ++t) if (th[t]) CloseHandle(th[t]);
                    CHECK(g_stress_err == 0, "EnumVariant concurrent 4-thread stress errors=%ld", g_stress_err);

                    IEnumVARIANT_Release(ev);
                }
            }
            IUnknown_Release((IUnknown *)acts);
        }
        IUnknown_Release((IUnknown *)tdef);
    }
    IUnknown_Release((IUnknown *)svc);
}

/* =========================================================================
 * Part 3: H44-CSI-08 (shell32_pidl.cpp)
 * ========================================================================= */

static const GUID kBHID_SFUIObject =
    { 0x3981e225, 0xf559, 0x11d3, { 0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5 } };
static const GUID kBHID_DataObject =
    { 0xb8c0bd9f, 0xed24, 0x455c, { 0x83, 0xe6, 0xd5, 0x39, 0x0c, 0x4f, 0xe8, 0xc4 } };
static const GUID kBHID_EnumItems =
    { 0x94f60519, 0x2850, 0x4924, { 0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39 } };
static const GUID kIID_IShellItem =
    { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
static const GUID kIID_IEnumShellItems =
    { 0x70629033, 0xe363, 0x4a28, { 0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7 } };

typedef HRESULT (WINAPI *fn_SHBindToFolderIDListParent)(IShellFolder *, LPCITEMIDLIST, REFIID, void **, LPCITEMIDLIST *);
typedef HRESULT (WINAPI *fn_SHCreateItemFromParsingName)(PCWSTR, IBindCtx *, REFIID, void **);
typedef HRESULT (WINAPI *fn_ShellItem_BindToHandler)(void *self, IBindCtx *pbc, REFGUID bhid, REFIID riid, void **ppv);

/* Custom IShellFolder whose BindToObject flips ppidlLast page RW->RO and poisons *ppv_alias */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    DummyUnk *bound_obj;
    void *last_page;
    void **ppv_alias;
} MockShellFolder;

static HRESULT WINAPI MockSF_QI(void *self, REFIID riid, void **ppv)
{
    MockShellFolder *o = (MockShellFolder *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IShellFolder)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MockSF_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((MockShellFolder *)self)->refs); }
static ULONG WINAPI MockSF_Release(void *self) { return (ULONG)InterlockedDecrement(&((MockShellFolder *)self)->refs); }
static HRESULT WINAPI MockSF_Stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI MockSF_BindToObject(void *self, LPCITEMIDLIST pidl, IBindCtx *pbc, REFIID riid, void **ppv)
{
    MockShellFolder *o = (MockShellFolder *)self;
    (void)pidl; (void)pbc; (void)riid;
    /* Flip guest ppidlLast page RW->RO and poison guest *ppv_alias to prove host never re-reads *ppv */
    if (o->last_page) {
        DWORD old = 0;
        VirtualProtect(o->last_page, 4096, PAGE_READONLY, &old);
    }
    if (o->ppv_alias) {
        *o->ppv_alias = (void *)(uintptr_t)0xdeadbeef;
    }
    DummyUnk_AddRef(o->bound_obj);
    *ppv = o->bound_obj;
    return S_OK;
}
static const void *g_MockSF_vtbl[] = {
    (void *)MockSF_QI, (void *)MockSF_AddRef, (void *)MockSF_Release,
    (void *)MockSF_Stub, (void *)MockSF_Stub, (void *)MockSF_BindToObject
};

static void test_h44_csi_08_shell32(void)
{
    HMODULE hSh = LoadLibraryA("shell32.dll");
    CHECK(hSh != NULL, "LoadLibrary(shell32.dll)");
    if (!hSh) return;

    fn_SHBindToFolderIDListParent pBindParent =
        (fn_SHBindToFolderIDListParent)GetProcAddress(hSh, "SHBindToFolderIDListParent");
    fn_SHCreateItemFromParsingName pCreateItem =
        (fn_SHCreateItemFromParsingName)GetProcAddress(hSh, "SHCreateItemFromParsingName");
    CHECK(pBindParent && pCreateItem, "shell32 exports resolved");

    /* Build a valid 2-element synthetic PIDL: [cb=4, 0,0][cb=4, 0,0][0,0] */
    static const BYTE pidl2[10] = { 4,0, 1,2,  4,0, 3,4,  0,0 };

    if (pBindParent) {
        /* 3a-i: invalid ppv must NOT clobber *ppidlLast */
        LPCITEMIDLIST sentinel = (LPCITEMIDLIST)(uintptr_t)0xdeadbeef;
        LPCITEMIDLIST last = sentinel;
        HRESULT hr = pBindParent(NULL, (LPCITEMIDLIST)pidl2, &IID_IShellFolder, NULL, &last);
        CHECK(hr == E_INVALIDARG, "SHBindToFolderIDListParent(ppv=NULL) -> E_INVALIDARG (got %#lx)", hr);
        CHECK(last == sentinel, "SHBindToFolderIDListParent(ppv=NULL) preserves *ppidlLast");

        /* 3a-ii: invalid riid must NOT clobber *ppv or *ppidlLast */
        void *out_v = (void *)(uintptr_t)0xcafebabe;
        last = sentinel;
        hr = pBindParent(NULL, (LPCITEMIDLIST)pidl2, NULL, &out_v, &last);
        CHECK(hr == E_INVALIDARG, "SHBindToFolderIDListParent(riid=NULL) -> E_INVALIDARG (got %#lx)", hr);
        CHECK(out_v == (void *)(uintptr_t)0xcafebabe && last == sentinel, "SHBindToFolderIDListParent(riid=NULL) preserves outputs");

        /* 3a-iii: Win11 shell32:shlfolder parity: pidl=NULL with valid ppv/ppidlLast zeroes both */
        out_v = (void *)(uintptr_t)0xcafebabe;
        last = sentinel;
        hr = pBindParent(NULL, NULL, &IID_IShellFolder, &out_v, &last);
        CHECK(hr == E_INVALIDARG && out_v == NULL && last == NULL,
              "SHBindToFolderIDListParent(pidl=NULL) zeroes outputs (hr=%#lx v=%p last=%p)", hr, out_v, last);

        /* 3a-iv: custom psf flips ppidlLast RW->RO and poisons *ppv -> must release real bound_obj, not 0xdeadbeef */
        void *last_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(last_page != NULL, "VirtualAlloc last_page");
        if (last_page) {
            DummyUnk bound = { g_DummyUnk_vtbl, 1 };
            void *guest_ppv = NULL;
            MockShellFolder msf = { g_MockSF_vtbl, 1, &bound, last_page, &guest_ppv };
            hr = pBindParent((IShellFolder *)&msf, (LPCITEMIDLIST)pidl2, &IID_IShellFolder,
                             &guest_ppv, (LPCITEMIDLIST *)last_page);
            CHECK(hr == E_POINTER, "SHBindToFolderIDListParent RW->RO ppidlLast -> E_POINTER (got %#lx)", hr);
            CHECK(bound.refs == 1, "SHBindToFolderIDListParent released real bound_obj (refs=%ld)", bound.refs);
            VirtualFree(last_page, 0, MEM_RELEASE);
        }
    }

    /* 3b: ShellItem2Impl::BindToHandler(BHID_SFUIObject / BHID_DataObject / BHID_EnumItems) */
    if (pCreateItem) {
        WCHAR tmp[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmp);
        CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
        if (n > 0) {
            void *item = NULL;
            HRESULT hr = pCreateItem(tmp, NULL, &kIID_IShellItem, &item);
            CHECK(hr == S_OK && item != NULL, "SHCreateItemFromParsingName(temp) hr=%#lx", hr);
            if (item) {
                void **vt = *(void ***)item;
                void *pdo = NULL;
                hr = ((fn_ShellItem_BindToHandler)vt[3])(item, NULL, &kBHID_SFUIObject, &IID_IDataObject, &pdo);
                CHECK(hr == S_OK && pdo != NULL, "BindToHandler(BHID_SFUIObject, IDataObject) hr=%#lx", hr);
                if (pdo) IUnknown_Release((IUnknown *)pdo);

                pdo = NULL;
                hr = ((fn_ShellItem_BindToHandler)vt[3])(item, NULL, &kBHID_DataObject, &IID_IDataObject, &pdo);
                CHECK(hr == S_OK && pdo != NULL, "BindToHandler(BHID_DataObject, IDataObject) hr=%#lx", hr);
                if (pdo) IUnknown_Release((IUnknown *)pdo);

                void *en = NULL;
                hr = ((fn_ShellItem_BindToHandler)vt[3])(item, NULL, &kBHID_EnumItems, &kIID_IEnumShellItems, &en);
                CHECK(hr == S_OK && en != NULL, "BindToHandler(BHID_EnumItems) hr=%#lx", hr);
                if (en) IUnknown_Release((IUnknown *)en);

                IUnknown_Release((IUnknown *)item);
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", hr);

    test_h44_csi_06_uia();
    test_h44_csi_07_taskschd();
    test_h44_csi_08_shell32();

    CoUninitialize();
    printf("test_h44_p1_csi_uia_task_sh_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H44_P1_CSI_UIA_TASK_SH_1440 OK\n");
    fflush(stdout);
    return g_fail ? 1 : 0;
}
