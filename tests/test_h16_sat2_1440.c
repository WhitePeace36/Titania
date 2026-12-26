/*
 * Focused regression test for Hunt-16 Satellite / Sibling Wave 2 (w1440-h16-sib-sat2):
 *   1. src/atl.cpp          (H16O-3, H16O-4, SIB-H16IO-16)
 *   2. src/qmgr.cpp         (H16O-7)
 *   3. src/fusion.cpp       (H16N-4, SIB-H16CB-19, SIB-H16CB2-17)
 *   4. src/activeds.cpp     (H16N-9)
 *   5. src/snmp_net_ext.cpp (H16N-8)
 *   6. src/wbemdisp.cpp     (SIB-H16CB-16, SIB-H16CB-32)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stddef.h>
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

#define H16_SEH_CODE 0xE0001441u

/* ==== Dual-arch SEH helper ==== */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h16_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h16_seh_land[];
__asm__(
    ".text\n.globl h16_seh_call\n.def h16_seh_call; .scl 2; .type 32; .endef\n.seh_proc h16_seh_call\nh16_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h16_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h16_seh_land\nh16_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h16_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h16_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h16_seh_frame {
    struct h16_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h16_seh_handler(
    EXCEPTION_RECORD *r, struct h16_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h16_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h16_seh_frame f;
    f.prev = (struct h16_seh_frame *)__readfsdword(0);
    f.handler = h16_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noaccess = NULL;

static int ptr_is_guest_committed(const void *p)
{
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ==== Generic re-entrant / fault-injecting COM mock ==== */
typedef struct PinMock PinMock;
typedef struct PinMockVtbl {
    HRESULT (WINAPI *QueryInterface)(PinMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(PinMock *);
    ULONG   (WINAPI *Release)(PinMock *);
    HRESULT (WINAPI *Slot3)(PinMock *, void *);
    HRESULT (WINAPI *Slot4)(PinMock *, void *, void *);
    HRESULT (WINAPI *Slot5)(PinMock *, void *, void *, void *);
    HRESULT (WINAPI *Slot6)(PinMock *, void *, void *, void *, void *);
    HRESULT (WINAPI *Slot7)(PinMock *);
    HRESULT (WINAPI *Slot8)(PinMock *);
    HRESULT (WINAPI *Slot9)(PinMock *);
    HRESULT (WINAPI *Slot10)(PinMock *);
    HRESULT (WINAPI *Slot11)(PinMock *, void *);
} PinMockVtbl;

struct PinMock {
    const PinMockVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addrefs;
    volatile LONG releases;
    IUnknown *release_on_addref;   /* drops caller's last ref on target COM object */
    void *noaccess_on_addref;      /* VirtualProtect(..., PAGE_NOACCESS) during AddRef */
    void *noaccess_on_qi;          /* VirtualProtect(..., PAGE_NOACCESS) during QI */
    int throw_on_qi;
    int throw_on_addref;
    int throw_on_slot11;
    int corrupt_vtbl_on_addref;
};

static HRESULT WINAPI pm_qi(PinMock *s, REFIID riid, void **ppv)
{
    if (s->noaccess_on_qi) {
        DWORD old = 0;
        VirtualProtect(s->noaccess_on_qi, 4096, PAGE_NOACCESS, &old);
        s->noaccess_on_qi = NULL;
        return E_NOINTERFACE;
    }
    if (s->throw_on_qi)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&s->refs);
        InterlockedIncrement(&s->addrefs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pm_addref(PinMock *s)
{
    InterlockedIncrement(&s->addrefs);
    LONG r = InterlockedIncrement(&s->refs);
    if (s->release_on_addref) {
        IUnknown *t = s->release_on_addref;
        s->release_on_addref = NULL;
        IUnknown_Release(t);
    }
    if (s->noaccess_on_addref) {
        DWORD old = 0;
        VirtualProtect(s->noaccess_on_addref, 4096, PAGE_NOACCESS, &old);
        s->noaccess_on_addref = NULL;
    }
    if (s->throw_on_addref)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    if (s->corrupt_vtbl_on_addref) {
        s->corrupt_vtbl_on_addref = 0;
        s->lpVtbl = (const PinMockVtbl *)g_noaccess;
    }
    return (ULONG)r;
}
static ULONG WINAPI pm_release(PinMock *s)
{
    InterlockedIncrement(&s->releases);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI pm_s3(PinMock *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI pm_s4(PinMock *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI pm_s5(PinMock *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI pm_s6(PinMock *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI pm_s7(PinMock *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI pm_s8(PinMock *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI pm_s9(PinMock *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI pm_s10(PinMock *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI pm_s11(PinMock *s, void *a)
{
    (void)a;
    if (s->throw_on_slot11)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static const PinMockVtbl g_pm_vtbl = {
    pm_qi, pm_addref, pm_release, pm_s3, pm_s4, pm_s5, pm_s6, pm_s7, pm_s8, pm_s9, pm_s10, pm_s11
};

static void pm_init(PinMock *m)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_pm_vtbl;
    m->refs = 1;
}

/* ==================================================================
 * 1. src/atl.cpp (H16O-3, H16O-4, SIB-H16IO-16)
 * ================================================================== */
static const GUID kCLSID_Registrar = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
static const GUID kIID_IAxWinHostWindow = { 0xB6EA2050, 0x048A, 0x11D1, { 0x82, 0xB9, 0x00, 0xC0, 0x4F, 0xB9, 0x94, 0x2E } };
static const GUID kIID_IRegistrar = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };

typedef struct IAxHost_T IAxHost_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAxHost_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAxHost_T *);
    ULONG   (WINAPI *Release)(IAxHost_T *);
    HRESULT (WINAPI *CreateControl)(IAxHost_T *, LPCOLESTR, HWND, IStream *);
    HRESULT (WINAPI *CreateControlEx)(IAxHost_T *, LPCOLESTR, HWND, IStream *, IUnknown **, REFIID, IUnknown *);
    HRESULT (WINAPI *AttachControl)(IAxHost_T *, IUnknown *, HWND);
    HRESULT (WINAPI *QueryControl)(IAxHost_T *, REFIID, void **);
    HRESULT (WINAPI *SetExternalDispatch)(IAxHost_T *, IDispatch *);
    HRESULT (WINAPI *SetExternalUIHandler)(IAxHost_T *, void *);
} IAxHost_Vtbl;
struct IAxHost_T { const IAxHost_Vtbl *lpVtbl; };

/* Minimal ATL_MODULEW_ matching src/atl.cpp */
typedef void (WINAPI *ATL_TERMFUNC_T)(DWORD_PTR);
typedef struct ATL_TERMFUNC_ELEM_T {
    ATL_TERMFUNC_T pFunc;
    DWORD_PTR dw;
    struct ATL_TERMFUNC_ELEM_T *pNext;
} ATL_TERMFUNC_ELEM_T;

typedef struct ATL_MODULEW_T {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    void *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    CRITICAL_SECTION m_csTypeInfoHolder;
    CRITICAL_SECTION m_csWindowCreate;
    CRITICAL_SECTION m_csObjMap;
    DWORD dwAtlBuildVer;
    void *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    ATL_TERMFUNC_ELEM_T *m_pTermFuncs;
} ATL_MODULEW_T;

typedef struct MockReg MockReg;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockReg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockReg *);
    ULONG   (WINAPI *Release)(MockReg *);
    HRESULT (WINAPI *AddReplacement)(MockReg *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ClearReplacements)(MockReg *);
    HRESULT (WINAPI *ResourceRegisterSz)(MockReg *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ResourceUnregisterSz)(MockReg *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *FileRegister)(MockReg *, LPCOLESTR);
    HRESULT (WINAPI *FileUnregister)(MockReg *, LPCOLESTR);
    HRESULT (WINAPI *StringRegister)(MockReg *, LPCOLESTR);
    HRESULT (WINAPI *StringUnregister)(MockReg *, LPCOLESTR);
    HRESULT (WINAPI *ResourceRegister)(MockReg *, LPCOLESTR, UINT, LPCOLESTR);
    HRESULT (WINAPI *ResourceUnregister)(MockReg *, LPCOLESTR, UINT, LPCOLESTR);
} MockRegVtbl;
struct MockReg {
    const MockRegVtbl *lpVtbl;
    LONG refs;
    int saw_module_repl;
    int saw_res_reg;
    int bad_ptr_count;
};
static HRESULT WINAPI mr_qi(MockReg *s, REFIID r, void **p) { (void)r; if (!p) return E_POINTER; *p = s; s->refs++; return S_OK; }
static ULONG WINAPI mr_ar(MockReg *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mr_rel(MockReg *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mr_add(MockReg *s, LPCOLESTR k, LPCOLESTR d)
{
    if (!ptr_is_guest_committed(k) || !ptr_is_guest_committed(d)) s->bad_ptr_count++;
    else if (wcscmp(k, L"MODULE") == 0) s->saw_module_repl++;
    return S_OK;
}
static HRESULT WINAPI mr_clr(MockReg *s) { (void)s; return S_OK; }
static HRESULT WINAPI mr_rrsz(MockReg *s, LPCOLESTR f, LPCOLESTR n, LPCOLESTR t)
{
    if (!ptr_is_guest_committed(f) || !ptr_is_guest_committed(t)) s->bad_ptr_count++;
    (void)n;
    s->saw_res_reg++;
    return S_OK;
}
static HRESULT WINAPI mr_fr(MockReg *s, LPCOLESTR f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mr_rr(MockReg *s, LPCOLESTR f, UINT id, LPCOLESTR t)
{
    (void)id;
    if (!ptr_is_guest_committed(f) || !ptr_is_guest_committed(t)) s->bad_ptr_count++;
    else if (wcscmp(t, L"REGISTRY") == 0) s->saw_res_reg++;
    return S_OK;
}
static const MockRegVtbl g_mr_vtbl = {
    mr_qi, mr_ar, mr_rel, mr_add, mr_clr, mr_rrsz, mr_rrsz, mr_fr, mr_fr, mr_fr, mr_fr, mr_rr, mr_rr
};

/* Mock IProvideClassInfo2 / ITypeInfo / ITypeLib for AtlGetObjectSourceInterface */
typedef struct MockSrcObj MockSrcObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockSrcObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockSrcObj *);
    ULONG   (WINAPI *Release)(MockSrcObj *);
    /* slot 3: IProvideClassInfo::GetClassInfo / ITypeLib::GetTypeInfoCount */
    HRESULT (WINAPI *S3)(MockSrcObj *, void **);
    /* slot 4: IProvideClassInfo2::GetGUID */
    HRESULT (WINAPI *S4)(MockSrcObj *, DWORD, GUID *);
    /* slot 5..18 */
    HRESULT (WINAPI *S5)(MockSrcObj *);
    HRESULT (WINAPI *S6)(MockSrcObj *);
    /* slot 7: ITypeLib::GetLibAttr */
    HRESULT (WINAPI *S7)(MockSrcObj *, void **);
    HRESULT (WINAPI *S8)(MockSrcObj *);
    HRESULT (WINAPI *S9)(MockSrcObj *);
    HRESULT (WINAPI *S10)(MockSrcObj *);
    HRESULT (WINAPI *S11)(MockSrcObj *);
    /* slot 12: ITypeLib::ReleaseTLibAttr */
    void    (WINAPI *S12)(MockSrcObj *, void *);
    HRESULT (WINAPI *S13)(MockSrcObj *);
    HRESULT (WINAPI *S14)(MockSrcObj *);
    HRESULT (WINAPI *S15)(MockSrcObj *);
    HRESULT (WINAPI *S16)(MockSrcObj *);
    HRESULT (WINAPI *S17)(MockSrcObj *);
    /* slot 18: ITypeInfo::GetContainingTypeLib */
    HRESULT (WINAPI *S18)(MockSrcObj *, void **, UINT *);
} MockSrcVtbl;
struct MockSrcObj {
    const MockSrcVtbl *lpVtbl;
    LONG refs;
    void *noaccess_on_getlibattr;
    int release_tlibattr_calls;
    TLIBATTR attr;
};
static HRESULT WINAPI ms_qi(MockSrcObj *s, REFIID r, void **p)
{
    (void)r;
    *p = s;
    s->refs++;
    return S_OK;
}
static ULONG WINAPI ms_ar(MockSrcObj *s) { return (ULONG)++s->refs; }
static ULONG WINAPI ms_rel(MockSrcObj *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI ms_s3(MockSrcObj *s, void **p) { *p = s; s->refs++; return S_OK; }
static HRESULT WINAPI ms_s4(MockSrcObj *s, DWORD k, GUID *g) { (void)s; (void)k; *g = IID_IDispatch; return S_OK; }
static HRESULT WINAPI ms_nop(MockSrcObj *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_s7(MockSrcObj *s, void **pp)
{
    if (s->noaccess_on_getlibattr) {
        DWORD old = 0;
        VirtualProtect(s->noaccess_on_getlibattr, 4096, PAGE_NOACCESS, &old);
        s->noaccess_on_getlibattr = NULL;
    }
    *pp = &s->attr;
    return S_OK;
}
static void WINAPI ms_s12(MockSrcObj *s, void *a) { (void)a; s->release_tlibattr_calls++; }
static HRESULT WINAPI ms_s18(MockSrcObj *s, void **tl, UINT *idx) { *tl = s; s->refs++; *idx = 0; return S_OK; }
static const MockSrcVtbl g_ms_vtbl = {
    ms_qi, ms_ar, ms_rel, ms_s3, ms_s4, ms_nop, ms_nop, ms_s7,
    ms_nop, ms_nop, ms_nop, ms_nop, ms_s12, ms_nop, ms_nop, ms_nop, ms_nop, ms_nop, ms_s18
};

/* Mock CPC/CP for AtlAdvise */
typedef struct MockCPC MockCPC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockCPC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockCPC *);
    ULONG   (WINAPI *Release)(MockCPC *);
    HRESULT (WINAPI *S3)(MockCPC *, void **);
    HRESULT (WINAPI *FindCP)(MockCPC *, REFIID, void **);
    HRESULT (WINAPI *Advise)(MockCPC *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(MockCPC *, DWORD);
} MockCPCVtbl;
struct MockCPC {
    const MockCPCVtbl *lpVtbl;
    LONG refs;
    void *noaccess_on_qi;
    int throw_on_findcp;
    GUID seen_iid;
};
static HRESULT WINAPI mcpc_qi(MockCPC *s, REFIID r, void **p)
{
    (void)r;
    if (s->noaccess_on_qi) {
        DWORD old = 0;
        VirtualProtect(s->noaccess_on_qi, 4096, PAGE_NOACCESS, &old);
        s->noaccess_on_qi = NULL;
    }
    *p = s;
    s->refs++;
    return S_OK;
}
static ULONG WINAPI mcpc_ar(MockCPC *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mcpc_rel(MockCPC *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mcpc_s3(MockCPC *s, void **p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mcpc_findcp(MockCPC *s, REFIID r, void **p)
{
    if (s->throw_on_findcp)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    s->seen_iid = *r;
    *p = s;
    s->refs++;
    return S_OK;
}
static HRESULT WINAPI mcpc_adv(MockCPC *s, IUnknown *u, DWORD *c) { (void)s; (void)u; *c = 77; return S_OK; }
static HRESULT WINAPI mcpc_unadv(MockCPC *s, DWORD c) { (void)s; (void)c; return S_OK; }
static const MockCPCVtbl g_mcpc_vtbl = { mcpc_qi, mcpc_ar, mcpc_rel, mcpc_s3, mcpc_findcp, mcpc_adv, mcpc_unadv };

struct qi_assign_ctx {
    IUnknown *(WINAPI *fn)(IUnknown **, IUnknown *, const GUID *);
    IUnknown **pp;
    IUnknown *lp;
    const GUID *riid;
};
static void call_qi_assign(void *p)
{
    struct qi_assign_ctx *c = (struct qi_assign_ctx *)p;
    c->fn(c->pp, c->lp, c->riid);
}

struct advise_ctx {
    HRESULT (WINAPI *fn)(IUnknown *, IUnknown *, const GUID *, DWORD *);
    IUnknown *cp;
    IUnknown *sink;
    const GUID *iid;
    DWORD *cookie;
};
static void call_advise(void *p)
{
    struct advise_ctx *c = (struct advise_ctx *)p;
    c->fn(c->cp, c->sink, c->iid, c->cookie);
}

static void *g_term_noaccess_page = NULL;
static void WINAPI term_cb_noaccess(DWORD_PTR dw)
{
    (void)dw;
    if (g_term_noaccess_page) {
        DWORD old = 0;
        VirtualProtect(g_term_noaccess_page, 4096, PAGE_NOACCESS, &old);
    }
}
static void WINAPI term_cb_throw(DWORD_PTR dw)
{
    (void)dw;
    RaiseException(H16_SEH_CODE, 0, 0, NULL);
}
struct modterm_ctx {
    HRESULT (WINAPI *fn)(ATL_MODULEW_T *);
    ATL_MODULEW_T *m;
};
static void call_modterm(void *p)
{
    struct modterm_ctx *c = (struct modterm_ctx *)p;
    c->fn(c->m);
}

static void test_atl(void)
{
    HMODULE m = LoadLibraryA("atl.dll");
    CHECK(m != NULL, "LoadLibrary atl.dll");
    if (!m) return;

    typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *attach_t)(IUnknown *, HWND, IUnknown **);
    typedef HRESULT (WINAPI *cce_t)(LPCOLESTR, HWND, IStream *, IUnknown **, IUnknown **, const GUID *, IUnknown *);
    typedef IUnknown *(WINAPI *ptr_asg_t)(IUnknown **, IUnknown *);
    typedef IUnknown *(WINAPI *qi_asg_t)(IUnknown **, IUnknown *, const GUID *);
    typedef HRESULT (WINAPI *adv_t)(IUnknown *, IUnknown *, const GUID *, DWORD *);
    typedef HRESULT (WINAPI *gosi_t)(IUnknown *, GUID *, GUID *, USHORT *, USHORT *);
    typedef HRESULT (WINAPI *minit_t)(ATL_MODULEW_T *, void *, HINSTANCE);
    typedef HRESULT (WINAPI *mterm_t)(ATL_MODULEW_T *);
    typedef HRESULT (WINAPI *maddt_t)(ATL_MODULEW_T *, ATL_TERMFUNC_T, DWORD_PTR);
    typedef HRESULT (WINAPI *mupd_t)(ATL_MODULEW_T *, LPCOLESTR, BOOL, void *, void *);

    dgco_t    pDGCO    = (dgco_t)(void *)GetProcAddress(m, "DllGetClassObject");
    attach_t  pAttach  = (attach_t)(void *)GetProcAddress(m, "AtlAxAttachControl");
    cce_t     pCCE     = (cce_t)(void *)GetProcAddress(m, "AtlAxCreateControlEx");
    ptr_asg_t pPtrAsg  = (ptr_asg_t)(void *)GetProcAddress(m, "AtlComPtrAssign");
    qi_asg_t  pQiAsg   = (qi_asg_t)(void *)GetProcAddress(m, "AtlComQIPtrAssign");
    adv_t     pAdv     = (adv_t)(void *)GetProcAddress(m, "AtlAdvise");
    gosi_t    pGOSI    = (gosi_t)(void *)GetProcAddress(m, "AtlGetObjectSourceInterface");
    minit_t   pMInit   = (minit_t)(void *)GetProcAddress(m, "AtlModuleInit");
    mterm_t   pMTerm   = (mterm_t)(void *)GetProcAddress(m, "AtlModuleTerm");
    maddt_t   pMAddT   = (maddt_t)(void *)GetProcAddress(m, "AtlModuleAddTermFunc");
    mupd_t    pMUpd    = (mupd_t)(void *)GetProcAddress(m, "AtlModuleUpdateRegistryFromResourceD");
    CHECK(pDGCO && pAttach && pCCE && pPtrAsg && pQiAsg && pAdv && pGOSI && pMInit && pMTerm && pMAddT && pMUpd,
          "atl.dll exports");
    if (!pDGCO || !pAttach || !pCCE || !pPtrAsg || !pQiAsg || !pAdv || !pGOSI || !pMInit || !pMTerm || !pMAddT || !pMUpd)
        return;

    /* 1a. H16O-3: DllGetClassObject & RegistrarFactory::CreateInstance unprobed pointers */
    void *out = NULL;
    CHECK(pDGCO((const GUID *)g_noaccess, &IID_IClassFactory, &out) == E_INVALIDARG, "atl DGCO bad rclsid");
    CHECK(pDGCO(&kCLSID_Registrar, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "atl DGCO bad riid");
    IClassFactory *cf = NULL;
    CHECK(pDGCO(&kCLSID_Registrar, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "atl DGCO RegistrarFactory");
    if (cf) {
        CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_IRegistrar, (void **)g_noaccess) == E_POINTER,
              "RegistrarFactory::CreateInstance bad ppv");
        CHECK(IClassFactory_CreateInstance(cf, NULL, (const GUID *)g_noaccess, &out) == E_INVALIDARG,
              "RegistrarFactory::CreateInstance bad riid");
        IClassFactory_Release(cf);
    }

    /* 1b. H16O-3: AxHostWindow QueryControl probes & SelfPin across SetExternalDispatch/UIHandler/AttachControl */
    {
        PinMock init_ctrl;
        pm_init(&init_ctrl);
        IUnknown *host_unk = NULL;
        HRESULT hr = pAttach((IUnknown *)&init_ctrl, NULL, &host_unk);
        CHECK(hr == S_FALSE && host_unk != NULL, "AtlAxAttachControl(NULL) hr=%#lx", (unsigned long)hr);
        if (host_unk) {
            IAxHost_T *host = NULL;
            CHECK(IUnknown_QueryInterface(host_unk, &kIID_IAxWinHostWindow, (void **)&host) == S_OK && host, "QI IAxWinHostWindow");
            IUnknown_Release(host_unk);
            if (host) {
                CHECK(host->lpVtbl->QueryControl(host, &IID_IUnknown, (void **)g_noaccess) == E_POINTER, "QueryControl bad ppv");
                CHECK(host->lpVtbl->QueryControl(host, (const GUID *)g_noaccess, &out) == E_INVALIDARG, "QueryControl bad riid");

                /* Re-entrant last-ref Release of host inside SetExternalDispatch -> AddRef */
                PinMock disp;
                pm_init(&disp);
                disp.release_on_addref = (IUnknown *)host;
                CHECK(host->lpVtbl->SetExternalDispatch(host, (IDispatch *)&disp) == S_OK, "SetExternalDispatch self-pin");
                CHECK(disp.refs == 1 && disp.addrefs == 1 && disp.releases == 1,
                      "SetExternalDispatch ref balance (refs=%ld ar=%ld rel=%ld)", (long)disp.refs, (long)disp.addrefs, (long)disp.releases);
                CHECK(init_ctrl.refs == 1, "init_ctrl released with host (refs=%ld)", (long)init_ctrl.refs);
            }
        }
    }
    {
        PinMock init_ctrl, ui;
        pm_init(&init_ctrl); pm_init(&ui);
        IUnknown *host_unk = NULL;
        CHECK(pAttach((IUnknown *)&init_ctrl, NULL, &host_unk) == S_FALSE && host_unk, "attach for SetExternalUIHandler");
        if (host_unk) {
            IAxHost_T *host = NULL;
            CHECK(IUnknown_QueryInterface(host_unk, &kIID_IAxWinHostWindow, (void **)&host) == S_OK && host, "QI host2");
            IUnknown_Release(host_unk);
            if (host) {
                ui.release_on_addref = (IUnknown *)host;
                CHECK(host->lpVtbl->SetExternalUIHandler(host, &ui) == S_OK, "SetExternalUIHandler self-pin");
                CHECK(ui.refs == 1 && ui.addrefs == 1 && ui.releases == 1,
                      "SetExternalUIHandler ref balance (refs=%ld)", (long)ui.refs);
            }
        }
    }
    {
        PinMock c1, c2;
        pm_init(&c1); pm_init(&c2);
        IUnknown *host_unk = NULL;
        CHECK(pAttach((IUnknown *)&c1, NULL, &host_unk) == S_FALSE && host_unk, "attach for AttachControl self-pin");
        if (host_unk) {
            IAxHost_T *host = NULL;
            CHECK(IUnknown_QueryInterface(host_unk, &kIID_IAxWinHostWindow, (void **)&host) == S_OK && host, "QI host3");
            IUnknown_Release(host_unk);
            if (host) {
                c2.release_on_addref = (IUnknown *)host;
                CHECK(host->lpVtbl->AttachControl(host, (IUnknown *)&c2, NULL) == S_FALSE, "AttachControl self-pin");
                CHECK(c1.refs == 1 && c2.refs == 1, "AttachControl self-pin balances refs (c1=%ld c2=%ld)", (long)c1.refs, (long)c2.refs);
            }
        }
    }
    /* AtlAxCreateControlEx unprobed iidSink */
    {
        HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindow STATIC");
        if (hw) {
            CHECK(pCCE(L"{44EC053A-400F-11D0-9DCD-00A0C90391D3}", hw, NULL, NULL, NULL, (const GUID *)g_noaccess, NULL) == E_INVALIDARG,
                  "AtlAxCreateControlEx bad iidSink");
            DestroyWindow(hw);
        }
    }

    /* R1-2: AtlAxWin WM_NCDESTROY & post-AppCall AttachControl corrupted control vtable */
    {
        typedef BOOL (WINAPI *axinit_t)(void);
        axinit_t pAxInit = (axinit_t)(void *)GetProcAddress(m, "AtlAxWinInit");
        CHECK(pAxInit != NULL && pAxInit() != FALSE, "AtlAxWinInit");
        HWND hw = CreateWindowExW(0, L"AtlAxWin", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindow AtlAxWin");
        if (hw) {
            PinMock ctrl;
            pm_init(&ctrl);
            CHECK(pAttach((IUnknown *)&ctrl, hw, NULL) == S_OK, "AttachControl AtlAxWin");
            ctrl.lpVtbl = (const PinMockVtbl *)g_noaccess;
            CHECK(DestroyWindow(hw) != FALSE, "DestroyWindow with corrupted control vtable");

            HWND hw2 = CreateWindowExW(0, L"AtlAxWin", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
            CHECK(hw2 != NULL, "CreateWindow AtlAxWin 2");
            if (hw2) {
                PinMock ctrl2;
                pm_init(&ctrl2);
                ctrl2.corrupt_vtbl_on_addref = 1;
                HRESULT hr = pAttach((IUnknown *)&ctrl2, hw2, NULL);
                CHECK(hr == E_OUTOFMEMORY || hr == S_OK, "AttachControl self-corrupting vtable hr=%#lx", (unsigned long)hr);
                DestroyWindow(hw2);
            }
        }
    }

    /* 1c. H16O-4 + SIB-H16IO-16: AtlComPtrAssign & AtlComQIPtrAssign post-AppCall raw I/O + SEH leak */
    {
        IUnknown **pp = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pp != NULL, "VirtualAlloc pp");
        if (pp) {
            PinMock lp;
            pm_init(&lp);
            *pp = NULL;
            lp.noaccess_on_addref = pp;
            IUnknown *r = pPtrAsg(pp, (IUnknown *)&lp);
            CHECK(r == NULL && lp.refs == 1, "AtlComPtrAssign post-AppCall noaccess (r=%p refs=%ld)", r, (long)lp.refs);
            DWORD old = 0;
            VirtualProtect(pp, 4096, PAGE_READWRITE, &old);

            PinMock old_obj, qi_obj;
            pm_init(&old_obj); pm_init(&qi_obj);
            *pp = (IUnknown *)&old_obj;
            old_obj.refs = 2;
            qi_obj.noaccess_on_qi = pp;
            r = pQiAsg(pp, (IUnknown *)&qi_obj, &IID_IUnknown);
            CHECK(r == NULL && old_obj.refs == 1, "AtlComQIPtrAssign post-AppCall noaccess (r=%p old_refs=%ld)", r, (long)old_obj.refs);
            VirtualProtect(pp, 4096, PAGE_READWRITE, &old);

            *pp = (IUnknown *)&old_obj;
            old_obj.refs = 2;
            qi_obj.throw_on_qi = 1;
            struct qi_assign_ctx qctx = { pQiAsg, pp, (IUnknown *)&qi_obj, &IID_IUnknown };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_qi_assign, &qctx, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE && old_obj.refs == 1,
                  "AtlComQIPtrAssign SEH releases old (caught=%d old_refs=%ld)", caught, (long)old_obj.refs);
            VirtualFree(pp, 0, MEM_RELEASE);
        }
    }

    /* 1d. H16O-4: AtlAdvise iid snapshot + SEH cpc leak */
    {
        GUID *pg = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc pg");
        if (pg) {
            *pg = IID_IDispatch;
            MockCPC cpc = { &g_mcpc_vtbl, 1, pg, 0, { 0 } };
            PinMock sink;
            pm_init(&sink);
            DWORD cookie = 0;
            HRESULT hr = pAdv((IUnknown *)&cpc, (IUnknown *)&sink, pg, &cookie);
            CHECK(hr == S_OK && cookie == 77 && IsEqualGUID(&cpc.seen_iid, &IID_IDispatch) && cpc.refs == 1,
                  "AtlAdvise snapshot iid hr=%#lx cookie=%lu refs=%ld", (unsigned long)hr, (unsigned long)cookie, (long)cpc.refs);
            DWORD old = 0;
            VirtualProtect(pg, 4096, PAGE_READWRITE, &old);

            cpc.throw_on_findcp = 1;
            struct advise_ctx actx = { pAdv, (IUnknown *)&cpc, (IUnknown *)&sink, pg, &cookie };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_advise, &actx, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE && cpc.refs == 1,
                  "AtlAdvise SEH releases cpc (caught=%d refs=%ld)", caught, (long)cpc.refs);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* 1e. H16O-4 + SIB-H16IO-16: AtlGetObjectSourceInterface post-AppCall raw write + attr release */
    {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc gosi");
        if (page) {
            GUID *plibid = (GUID *)page;
            GUID piid = { 0 };
            USHORT maj = 0, min = 0;
            MockSrcObj src = { &g_ms_vtbl, 1, page, 0, { { 0 }, 0, 0, 1, 2, 0 } };
            HRESULT hr = pGOSI((IUnknown *)&src, plibid, &piid, &maj, &min);
            CHECK(hr == E_POINTER && src.release_tlibattr_calls == 1 && src.refs == 1,
                  "AtlGetObjectSourceInterface post-AppCall noaccess hr=%#lx rel_attr=%d refs=%ld",
                  (unsigned long)hr, src.release_tlibattr_calls, (long)src.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    /* 1f. H16O-4 + SIB-H16IO-16: AtlModuleTerm post-AppCall pM noaccess + SEH unwind + UpdateRegistryFromResourceD .rodata */
    {
        ATL_MODULEW_T *pm = (ATL_MODULEW_T *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pm != NULL, "VirtualAlloc pM");
        if (pm) {
            memset(pm, 0, sizeof(*pm));
            pm->cbSize = sizeof(*pm);
            CHECK(pMInit(pm, NULL, GetModuleHandleW(NULL)) == S_OK, "AtlModuleInit");
            CHECK(pMAddT(pm, term_cb_noaccess, 0) == S_OK, "AtlModuleAddTermFunc");
            g_term_noaccess_page = pm;
            CHECK(pMTerm(pm) == S_OK, "AtlModuleTerm with pM unmapped in callback");
            g_term_noaccess_page = NULL;
            DWORD old = 0;
            VirtualProtect(pm, 4096, PAGE_READWRITE, &old);

            memset(pm, 0, sizeof(*pm));
            pm->cbSize = sizeof(*pm);
            CHECK(pMInit(pm, NULL, GetModuleHandleW(NULL)) == S_OK, "AtlModuleInit 2");
            CHECK(pMAddT(pm, term_cb_noaccess, 0) == S_OK, "AtlModuleAddTermFunc 2a");
            CHECK(pMAddT(pm, term_cb_throw, 0) == S_OK, "AtlModuleAddTermFunc 2b");
            struct modterm_ctx mtc = { pMTerm, pm };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_modterm, &mtc, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "AtlModuleTerm SEH unwind caught=%d", caught);

            /* UpdateRegistryFromResourceD: bad pM + host .rodata check */
            CHECK(pMUpd((ATL_MODULEW_T *)g_noaccess, (LPCOLESTR)(uintptr_t)1, TRUE, NULL, NULL) == E_INVALIDARG,
                  "AtlModuleUpdateRegistryFromResourceD bad pM");
            MockReg reg = { &g_mr_vtbl, 1, 0, 0, 0 };
            CHECK(pMUpd(pm, (LPCOLESTR)(uintptr_t)1, TRUE, NULL, &reg) == S_OK, "AtlModuleUpdateRegistryFromResourceD mock");
            CHECK(reg.saw_module_repl == 1 && reg.saw_res_reg == 1 && reg.bad_ptr_count == 0,
                  "AtlModuleUpdateRegistryFromResourceD guest ptrs (mod=%d res=%d bad=%d)",
                  reg.saw_module_repl, reg.saw_res_reg, reg.bad_ptr_count);
            VirtualFree(pm, 0, MEM_RELEASE);
        }
    }
}

/* ==================================================================
 * 2. src/qmgr.cpp (H16O-7)
 * ================================================================== */
static const GUID kCLSID_BCM = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID kIID_IBCM  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };

typedef struct H16_IBCJ H16_IBCJ;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_IBCJ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_IBCJ *);
    ULONG   (WINAPI *Release)(H16_IBCJ *);
    void *AddFileSet, *AddFile, *EnumFiles, *Suspend, *Resume;
    HRESULT (WINAPI *Cancel)(H16_IBCJ *);
    void *Complete, *GetId, *GetType, *GetProgress, *GetTimes, *GetState, *GetError, *GetOwner;
    void *SetDisplayName, *GetDisplayName, *SetDescription, *GetDescription, *SetPriority, *GetPriority;
    void *SetNotifyFlags, *GetNotifyFlags;
    HRESULT (WINAPI *SetNotifyInterface)(H16_IBCJ *, IUnknown *);
    HRESULT (WINAPI *GetNotifyInterface)(H16_IBCJ *, IUnknown **);
} H16_IBCJVtbl;
struct H16_IBCJ { const H16_IBCJVtbl *lpVtbl; };

typedef struct H16_IBCM H16_IBCM;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_IBCM *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_IBCM *);
    ULONG   (WINAPI *Release)(H16_IBCM *);
    HRESULT (WINAPI *CreateJob)(H16_IBCM *, LPCWSTR, DWORD, GUID *, H16_IBCJ **);
    HRESULT (WINAPI *GetJob)(H16_IBCM *, const GUID *, H16_IBCJ **);
} H16_IBCMVtbl;
struct H16_IBCM { const H16_IBCMVtbl *lpVtbl; };

static void test_qmgr(void)
{
    H16_IBCM *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BCM, NULL, CLSCTX_ALL, &kIID_IBCM, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance BCM hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !mgr) return;

    GUID jid = { 0 };
    H16_IBCJ *job = NULL;
    hr = mgr->lpVtbl->CreateJob(mgr, L"h16_sat2_job", 0, &jid, &job);
    CHECK(hr == S_OK && job != NULL, "BCM CreateJob hr=%#lx", (unsigned long)hr);
    if (job) {
        /* Re-entrant last-ref Release on BackgroundCopyJobImpl inside Val->AddRef() */
        PinMock ni;
        pm_init(&ni);
        ni.release_on_addref = (IUnknown *)job;
        hr = job->lpVtbl->SetNotifyInterface(job, (IUnknown *)&ni);
        CHECK(hr == S_OK, "SetNotifyInterface self-pin hr=%#lx", (unsigned long)hr);

        /* Re-fetch job handle by GUID to test GetNotifyInterface with corrupted vtable & clean up */
        H16_IBCJ *job2 = NULL;
        hr = mgr->lpVtbl->GetJob(mgr, &jid, &job2);
        CHECK(hr == S_OK && job2 != NULL, "BCM GetJob hr=%#lx", (unsigned long)hr);
        if (job2) {
            const PinMockVtbl *saved = ni.lpVtbl;
            ni.lpVtbl = (const PinMockVtbl *)g_noaccess;
            IUnknown *out_ni = (IUnknown *)(uintptr_t)1;
            hr = job2->lpVtbl->GetNotifyInterface(job2, &out_ni);
            CHECK(FAILED(hr) && out_ni == NULL, "GetNotifyInterface corrupted vtable hr=%#lx out=%p", (unsigned long)hr, out_ni);
            ni.lpVtbl = saved;
            CHECK(job2->lpVtbl->SetNotifyInterface(job2, NULL) == S_OK, "SetNotifyInterface(NULL)");
            CHECK(job2->lpVtbl->Cancel(job2) == S_OK, "Cancel job");
            job2->lpVtbl->Release(job2);
            CHECK(ni.refs == 1, "qmgr notify ref balanced (refs=%ld)", (long)ni.refs);
        }
    }
    mgr->lpVtbl->Release(mgr);
}

/* ==================================================================
 * 3. src/fusion.cpp (H16N-4, SIB-H16CB-19, SIB-H16CB2-17)
 * ================================================================== */
typedef struct FAsmName FAsmName;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FAsmName *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FAsmName *);
    ULONG   (WINAPI *Release)(FAsmName *);
    HRESULT (WINAPI *SetProperty)(FAsmName *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetProperty)(FAsmName *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(FAsmName *);
    HRESULT (WINAPI *GetDisplayName)(FAsmName *, LPWSTR, DWORD *, DWORD);
    HRESULT (WINAPI *BindToObject)(FAsmName *, REFIID, void *, void *, LPCOLESTR, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(FAsmName *, DWORD *, LPWSTR);
    HRESULT (WINAPI *GetVersion)(FAsmName *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(FAsmName *, FAsmName *, DWORD);
    HRESULT (WINAPI *Clone)(FAsmName *, FAsmName **);
} FAsmNameVtbl;
struct FAsmName { const FAsmNameVtbl *lpVtbl; };

typedef struct FAppCtx FAppCtx;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FAppCtx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FAppCtx *);
    ULONG   (WINAPI *Release)(FAppCtx *);
    HRESULT (WINAPI *SetContextNameObject)(FAppCtx *, FAsmName *);
    HRESULT (WINAPI *GetContextNameObject)(FAppCtx *, FAsmName **);
    HRESULT (WINAPI *Set)(FAppCtx *, LPCWSTR, void *, DWORD, DWORD);
    HRESULT (WINAPI *Get)(FAppCtx *, LPCWSTR, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetDynamicDirectory)(FAppCtx *, DWORD *, LPWSTR);
    HRESULT (WINAPI *GetAppCacheDirectory)(FAppCtx *, DWORD *, LPWSTR);
    HRESULT (WINAPI *RegisterKnownAssembly)(FAppCtx *, FAsmName *, LPCWSTR, void **);
    HRESULT (WINAPI *PrefetchAppConfigFile)(FAppCtx *);
    HRESULT (WINAPI *SxsActivateContext)(FAppCtx *, ULONG_PTR *);
    HRESULT (WINAPI *SxsDeactivateContext)(FAppCtx *, ULONG_PTR);
} FAppCtxVtbl;
struct FAppCtx { const FAppCtxVtbl *lpVtbl; };

typedef struct MockFAsmName {
    const FAsmNameVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *release_on_addref;
    void *noaccess_on_addref;
    void *noaccess_on_getprop;
} MockFAsmName;
static HRESULT WINAPI mfan_qi(FAsmName *s, REFIID r, void **p) { (void)r; *p = s; ((MockFAsmName *)s)->refs++; return S_OK; }
static ULONG WINAPI mfan_ar(FAsmName *s)
{
    MockFAsmName *m = (MockFAsmName *)s;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->release_on_addref) {
        IUnknown *t = m->release_on_addref;
        m->release_on_addref = NULL;
        IUnknown_Release(t);
    }
    if (m->noaccess_on_addref) {
        DWORD old = 0;
        VirtualProtect(m->noaccess_on_addref, 4096, PAGE_NOACCESS, &old);
        m->noaccess_on_addref = NULL;
    }
    return (ULONG)r;
}
static ULONG WINAPI mfan_rel(FAsmName *s) { return (ULONG)InterlockedDecrement(&((MockFAsmName *)s)->refs); }
static HRESULT WINAPI mfan_setprop(FAsmName *s, DWORD id, const void *pv, DWORD cb) { (void)s;(void)id;(void)pv;(void)cb; return S_OK; }
static HRESULT WINAPI mfan_getprop(FAsmName *s, DWORD id, void *pv, DWORD *pcb)
{
    MockFAsmName *m = (MockFAsmName *)s;
    if (m->noaccess_on_getprop) {
        DWORD old = 0;
        VirtualProtect(m->noaccess_on_getprop, 4096, PAGE_NOACCESS, &old);
        m->noaccess_on_getprop = NULL;
    }
    if (id == 3 /* ASM_NAME_NAME */) {
        static const WCHAR nm[] = L"H16TestAsm";
        DWORD need = sizeof(nm);
        if (!pv || *pcb < need) { *pcb = need; return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); }
        memcpy(pv, nm, need);
        *pcb = need;
        return S_OK;
    }
    *pcb = 0;
    return S_OK;
}
static HRESULT WINAPI mfan_fin(FAsmName *s) { (void)s; return S_OK; }
static HRESULT WINAPI mfan_gdn(FAsmName *s, LPWSTR b, DWORD *c, DWORD f) { (void)s;(void)b;(void)c;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mfan_bto(FAsmName *s, REFIID r, void *a, void *b, LPCOLESTR c, LONGLONG d, void *e, DWORD f, void **g) { (void)s;(void)r;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mfan_gn(FAsmName *s, DWORD *c, LPWSTR b) { (void)s;(void)c;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mfan_gv(FAsmName *s, DWORD *h, DWORD *l) { (void)s;(void)h;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI mfan_ie(FAsmName *s, FAsmName *o, DWORD f) { (void)s;(void)o;(void)f; return S_FALSE; }
static HRESULT WINAPI mfan_cl(FAsmName *s, FAsmName **o) { (void)s;(void)o; return E_NOTIMPL; }
static const FAsmNameVtbl g_mfan_vtbl = {
    mfan_qi, mfan_ar, mfan_rel, mfan_setprop, mfan_getprop, mfan_fin, mfan_gdn, mfan_bto, mfan_gn, mfan_gv, mfan_ie, mfan_cl
};

typedef struct MockFAppCtx {
    const FAppCtxVtbl *lpVtbl;
    LONG refs;
    int get_calls;
    int bad_ptr_count;
    int corrupt_vtbl_on_first_get;
} MockFAppCtx;
static HRESULT WINAPI mfac_qi(FAppCtx *s, REFIID r, void **p) { (void)r; *p = s; ((MockFAppCtx *)s)->refs++; return S_OK; }
static ULONG WINAPI mfac_ar(FAppCtx *s) { return (ULONG)++((MockFAppCtx *)s)->refs; }
static ULONG WINAPI mfac_rel(FAppCtx *s) { return (ULONG)--((MockFAppCtx *)s)->refs; }
static HRESULT WINAPI mfac_setn(FAppCtx *s, FAsmName *n) { (void)s;(void)n; return S_OK; }
static HRESULT WINAPI mfac_getn(FAppCtx *s, FAsmName **n) { (void)s; *n = NULL; return S_OK; }
static HRESULT WINAPI mfac_set(FAppCtx *s, LPCWSTR k, void *v, DWORD c, DWORD f) { (void)s;(void)k;(void)v;(void)c;(void)f; return S_OK; }
static HRESULT WINAPI mfac_get(FAppCtx *s, LPCWSTR k, void *v, DWORD *pcb, DWORD f)
{
    (void)f;
    MockFAppCtx *m = (MockFAppCtx *)s;
    m->get_calls++;
    if (!ptr_is_guest_committed(k) || !ptr_is_guest_committed(pcb)) m->bad_ptr_count++;
    if (v && !ptr_is_guest_committed(v)) m->bad_ptr_count++;
    if (m->corrupt_vtbl_on_first_get && m->get_calls == 1) {
        m->lpVtbl = (const FAppCtxVtbl *)g_noaccess;
        *pcb = 32;
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    }
    static const WCHAR base[] = L"C:\\NonExistentH16Base";
    DWORD need = sizeof(base);
    if (!v || *pcb < need) { *pcb = need; return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); }
    memcpy(v, base, need);
    *pcb = need;
    return S_OK;
}
static HRESULT WINAPI mfac_gd(FAppCtx *s, DWORD *c, LPWSTR b) { (void)s;(void)c;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mfac_rk(FAppCtx *s, FAsmName *n, LPCWSTR p, void **o) { (void)s;(void)n;(void)p;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mfac_pa(FAppCtx *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mfac_sa(FAppCtx *s, ULONG_PTR *c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mfac_sd(FAppCtx *s, ULONG_PTR c) { (void)s;(void)c; return E_NOTIMPL; }
static const FAppCtxVtbl g_mfac_vtbl = {
    mfac_qi, mfac_ar, mfac_rel, mfac_setn, mfac_getn, mfac_set, mfac_get, mfac_gd, mfac_gd, mfac_rk, mfac_pa, mfac_sa, mfac_sd
};

static void test_fusion(void)
{
    HMODULE m = LoadLibraryA("fusion.dll");
    CHECK(m != NULL, "LoadLibrary fusion.dll");
    if (!m) return;

    typedef HRESULT (WINAPI *cac_t)(FAsmName *, FAppCtx **);
    typedef HRESULT (WINAPI *cae_t)(IUnknown **, IUnknown *, FAsmName *, DWORD, void *);
    typedef HRESULT (WINAPI *pbae_t)(FAppCtx *, FAsmName *, void *, LPCWSTR, FAsmName **, void *);

    cac_t  pCAC  = (cac_t)(void *)GetProcAddress(m, "CreateApplicationContext");
    cae_t  pCAE  = (cae_t)(void *)GetProcAddress(m, "CreateAssemblyEnum");
    pbae_t pPBAE = (pbae_t)(void *)GetProcAddress(m, "PreBindAssemblyEx");
    CHECK(pCAC && pCAE && pPBAE, "fusion.dll exports");
    if (!pCAC || !pCAE || !pPBAE) return;

    /* 3a. SIB-H16CB-19 / H16N-4: SetContextNameObject SelfPin */
    {
        FAppCtx *ctx = NULL;
        CHECK(pCAC(NULL, &ctx) == S_OK && ctx != NULL, "CreateApplicationContext(NULL)");
        if (ctx) {
            MockFAsmName nm = { &g_mfan_vtbl, 1, (IUnknown *)ctx, NULL, NULL };
            CHECK(ctx->lpVtbl->SetContextNameObject(ctx, (FAsmName *)&nm) == S_OK, "SetContextNameObject self-pin");
            CHECK(nm.refs == 1, "SetContextNameObject self-pin ref balance (refs=%ld)", (long)nm.refs);
        }
    }

    /* 3b. H16N-4: GetContextNameObject post-AppCall raw write */
    {
        FAppCtx *ctx = NULL;
        CHECK(pCAC(NULL, &ctx) == S_OK && ctx != NULL, "CreateApplicationContext 2");
        FAsmName **pp = (FAsmName **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ctx && pp) {
            MockFAsmName nm = { &g_mfan_vtbl, 1, NULL, NULL, NULL };
            CHECK(ctx->lpVtbl->SetContextNameObject(ctx, (FAsmName *)&nm) == S_OK, "SetContextNameObject");
            CHECK(nm.refs == 2, "stored refs=2");
            nm.noaccess_on_addref = pp;
            HRESULT hr = ctx->lpVtbl->GetContextNameObject(ctx, pp);
            CHECK(hr == E_POINTER && nm.refs == 2, "GetContextNameObject post-AppCall noaccess hr=%#lx refs=%ld",
                  (unsigned long)hr, (long)nm.refs);
            ctx->lpVtbl->Release(ctx);
            CHECK(nm.refs == 1, "GetContextNameObject final refs=%ld", (long)nm.refs);
        }
        if (pp) VirtualFree(pp, 0, MEM_RELEASE);
    }

    /* 3c. H16N-4: CreateAssemblyEnum post-AppCall raw write */
    {
        IUnknown **pp = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pp) {
            MockFAsmName nm = { &g_mfan_vtbl, 1, NULL, NULL, pp };
            HRESULT hr = pCAE(pp, NULL, (FAsmName *)&nm, 2 /* ASM_CACHE_GAC */, NULL);
            CHECK(hr == E_POINTER, "CreateAssemblyEnum post-AppCall noaccess hr=%#lx", (unsigned long)hr);
            VirtualFree(pp, 0, MEM_RELEASE);
        }
    }

    /* 3d. H16N-4 + SIB-H16CB2-17: PreBindAssemblyEx guest-heap APPBASE query buffers */
    {
        MockFAppCtx actx = { &g_mfac_vtbl, 1, 0, 0, 0 };
        MockFAsmName nm = { &g_mfan_vtbl, 1, NULL, NULL, NULL };
        FAsmName *post = NULL;
        HRESULT hr = pPBAE((FAppCtx *)&actx, (FAsmName *)&nm, NULL, NULL, &post, NULL);
        CHECK(FAILED(hr) && post == NULL, "PreBindAssemblyEx nonexistent assembly");
        CHECK(actx.get_calls == 2 && actx.bad_ptr_count == 0,
              "PreBindAssemblyEx guest ptrs (calls=%d bad=%d)", actx.get_calls, actx.bad_ptr_count);

        /* R1-3: post-AppCall vtable corruption on pAppCtx before second Get() must not fault */
        MockFAppCtx actx2 = { &g_mfac_vtbl, 1, 0, 0, 1 };
        post = NULL;
        hr = pPBAE((FAppCtx *)&actx2, (FAsmName *)&nm, NULL, NULL, &post, NULL);
        CHECK(FAILED(hr) && post == NULL && actx2.get_calls == 1,
              "PreBindAssemblyEx post-AppCall corrupted pAppCtx (hr=%#lx calls=%d)", (unsigned long)hr, actx2.get_calls);
    }
}

/* ==================================================================
 * 4. src/activeds.cpp (H16N-9)
 * ================================================================== */
static const GUID kIID_IADsSD = { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };

typedef struct H16_IADsSD H16_IADsSD;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_IADsSD *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_IADsSD *);
    ULONG   (WINAPI *Release)(H16_IADsSD *);
    void *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    void *get_Rev, *put_Rev, *get_Ctrl, *put_Ctrl;
    void *get_Owner, *put_Owner, *get_OD, *put_OD;
    void *get_Group, *put_Group, *get_GD, *put_GD;
    HRESULT (WINAPI *get_DiscretionaryAcl)(H16_IADsSD *, IDispatch **);
    HRESULT (WINAPI *put_DiscretionaryAcl)(H16_IADsSD *, IDispatch *);
    void *get_DD, *put_DD;
    HRESULT (WINAPI *get_SystemAcl)(H16_IADsSD *, IDispatch **);
    HRESULT (WINAPI *put_SystemAcl)(H16_IADsSD *, IDispatch *);
} H16_IADsSDVtbl;
struct H16_IADsSD { const H16_IADsSDVtbl *lpVtbl; };

static void test_activeds(void)
{
    HMODULE m = LoadLibraryA("activeds.dll");
    CHECK(m != NULL, "LoadLibrary activeds.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *conv_t)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);
    conv_t pConv = (conv_t)(void *)GetProcAddress(m, "ConvertSecDescriptorToVariant");
    CHECK(pConv != NULL, "ConvertSecDescriptorToVariant");
    if (!pConv) return;

    SECURITY_DESCRIPTOR abs_sd;
    BYTE sr_sd[128] = { 0 };
    DWORD sr_len = sizeof(sr_sd);
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_len), "MakeSRSD");

    for (int is_sacl = 0; is_sacl <= 1; is_sacl++) {
        VARIANT v;
        VariantInit(&v);
        CHECK(pConv(NULL, NULL, 0, sr_sd, sr_len, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal, "ConvSD %d", is_sacl);
        if (v.vt == VT_DISPATCH && v.pdispVal) {
            H16_IADsSD *sd = NULL;
            CHECK(IDispatch_QueryInterface(v.pdispVal, &kIID_IADsSD, (void **)&sd) == S_OK && sd, "QI IADsSD %d", is_sacl);
            IDispatch_Release(v.pdispVal);
            v.vt = VT_EMPTY;
            if (sd) {
                PinMock acl;
                pm_init(&acl);
                acl.release_on_addref = (IUnknown *)sd;
                HRESULT hr = is_sacl ? sd->lpVtbl->put_SystemAcl(sd, (IDispatch *)&acl)
                                     : sd->lpVtbl->put_DiscretionaryAcl(sd, (IDispatch *)&acl);
                CHECK(hr == S_OK && acl.refs == 1 && acl.addrefs == 1 && acl.releases == 1,
                      "activeds put_%sAcl self-pin (hr=%#lx refs=%ld ar=%ld rel=%ld)",
                      is_sacl ? "System" : "Discretionary", (unsigned long)hr,
                      (long)acl.refs, (long)acl.addrefs, (long)acl.releases);
            }
        }
    }
}

/* ==================================================================
 * 5. src/snmp_net_ext.cpp (H16N-8)
 * ================================================================== */
typedef struct WsdUdpMP WsdUdpMP;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WsdUdpMP *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WsdUdpMP *);
    ULONG   (WINAPI *Release)(WsdUdpMP *);
    HRESULT (WINAPI *GetLocalAddress)(WsdUdpMP *, void **);
    HRESULT (WINAPI *SetLocalAddress)(WsdUdpMP *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(WsdUdpMP *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(WsdUdpMP *, void *);
} WsdUdpMPVtbl;
struct WsdUdpMP { const WsdUdpMPVtbl *lpVtbl; };

typedef struct WsdHttpMP WsdHttpMP;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WsdHttpMP *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WsdHttpMP *);
    ULONG   (WINAPI *Release)(WsdHttpMP *);
    HRESULT (WINAPI *GetLocalAddress)(WsdHttpMP *, void **);
    HRESULT (WINAPI *SetLocalAddress)(WsdHttpMP *, void *);
    HRESULT (WINAPI *GetRemoteAddress)(WsdHttpMP *, void **);
    HRESULT (WINAPI *SetRemoteAddress)(WsdHttpMP *, void *);
    void *GetLower, *SetInHdr, *GetInHdr, *SetOutHdr, *GetOutHdr, *SetId, *GetId;
    HRESULT (WINAPI *SetContext)(WsdHttpMP *, void *);
} WsdHttpMPVtbl;
struct WsdHttpMP { const WsdHttpMPVtbl *lpVtbl; };

typedef struct WsdPub WsdPub;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WsdPub *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WsdPub *);
    ULONG   (WINAPI *Release)(WsdPub *);
    void *SetAF, *RegSink, *UnRegSink, *Publish, *UnPublish, *MatchProbe, *MatchResolve, *PublishEx;
    HRESULT (WINAPI *MatchProbeEx)(WsdPub *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG,
                                   LPCWSTR, const void *, const void *, const void *,
                                   const void *, const void *, const void *, const void *, const void *);
} WsdPubVtbl;
struct WsdPub { const WsdPubVtbl *lpVtbl; };

typedef struct MockWsdParams {
    const WsdUdpMPVtbl *lpVtbl;
    LONG refs;
    PinMock *remote_addr;
} MockWsdParams;
static HRESULT WINAPI mwp_qi(WsdUdpMP *s, REFIID r, void **p) { (void)r; *p = s; ((MockWsdParams *)s)->refs++; return S_OK; }
static ULONG WINAPI mwp_ar(WsdUdpMP *s) { return (ULONG)++((MockWsdParams *)s)->refs; }
static ULONG WINAPI mwp_rel(WsdUdpMP *s) { return (ULONG)--((MockWsdParams *)s)->refs; }
static HRESULT WINAPI mwp_getloc(WsdUdpMP *s, void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mwp_setloc(WsdUdpMP *s, void *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI mwp_getrem(WsdUdpMP *s, void **p)
{
    MockWsdParams *m = (MockWsdParams *)s;
    InterlockedIncrement(&m->remote_addr->refs);
    InterlockedIncrement(&m->remote_addr->addrefs);
    *p = m->remote_addr;
    return S_OK;
}
static const WsdUdpMPVtbl g_mwp_vtbl = { mwp_qi, mwp_ar, mwp_rel, mwp_getloc, mwp_setloc, mwp_getrem, mwp_setloc };

struct mpe_ctx { WsdPub *pub; MockWsdParams *mp; };
static void call_match_probe_ex(void *p)
{
    struct mpe_ctx *c = (struct mpe_ctx *)p;
    c->pub->lpVtbl->MatchProbeEx(c->pub, NULL, c->mp, L"urn:uuid:1234", 1, 1, 1, NULL, NULL, NULL, NULL,
                                 NULL, NULL, NULL, NULL, NULL);
}

static void test_wsd(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "LoadLibrary wsdapi.dll");
    if (!m) return;

    typedef void *(WINAPI *alloc_t)(void *, SIZE_T);
    typedef void  (WINAPI *free_t)(void *);
    typedef HRESULT (WINAPI *cudp_t)(WsdUdpMP **);
    typedef HRESULT (WINAPI *chttp_t)(WsdHttpMP **);
    typedef HRESULT (WINAPI *cpub_t)(void *, WsdPub **);

    alloc_t pAlloc = (alloc_t)(void *)GetProcAddress(m, "WSDAllocateLinkedMemory");
    free_t  pFree  = (free_t)(void *)GetProcAddress(m, "WSDFreeLinkedMemory");
    cudp_t  pCUdp  = (cudp_t)(void *)GetProcAddress(m, "WSDCreateUdpMessageParameters");
    chttp_t pCHttp = (chttp_t)(void *)GetProcAddress(m, "WSDCreateHttpMessageParameters");
    cpub_t  pCPub  = (cpub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pAlloc && pFree && pCUdp && pCHttp && pCPub, "wsdapi.dll exports");
    if (!pAlloc || !pFree || !pCUdp || !pCHttp || !pCPub) return;

    /* 5a. H16N-8: WSDAllocateLinkedMemory must come from guest heap (VirtualQuery MEM_COMMIT & pipe I/O) */
    void *parent = pAlloc(NULL, 64);
    void *child  = pAlloc(parent, 32);
    CHECK(parent != NULL && child != NULL, "WSDAllocateLinkedMemory");
    if (parent && child) {
        CHECK(ptr_is_guest_committed(parent) && ptr_is_guest_committed(child),
              "WSDAllocateLinkedMemory guest heap (parent=%p child=%p)", parent, child);
        HANDLE hr_pipe = NULL, hw_pipe = NULL;
        CHECK(CreatePipe(&hr_pipe, &hw_pipe, NULL, 256), "CreatePipe");
        if (hr_pipe && hw_pipe) {
            memcpy(parent, "WSD_OK", 7);
            DWORD wr = 0, rd = 0;
            CHECK(WriteFile(hw_pipe, parent, 7, &wr, NULL) && wr == 7, "WriteFile from WSD linked mem");
            CHECK(ReadFile(hr_pipe, child, 7, &rd, NULL) && rd == 7 && memcmp(child, "WSD_OK", 7) == 0,
                  "ReadFile into WSD linked mem");
            CloseHandle(hr_pipe);
            CloseHandle(hw_pipe);
        }
        pFree(parent);
    }

    /* 5b. H16N-8: WsdUdpMsgParamsImpl SetLocalAddress/SetRemoteAddress SelfPin */
    for (int rem = 0; rem <= 1; rem++) {
        WsdUdpMP *mp = NULL;
        CHECK(pCUdp(&mp) == S_OK && mp != NULL, "WSDCreateUdpMessageParameters %d", rem);
        if (mp) {
            PinMock addr;
            pm_init(&addr);
            addr.release_on_addref = (IUnknown *)mp;
            HRESULT hr = rem ? mp->lpVtbl->SetRemoteAddress(mp, &addr) : mp->lpVtbl->SetLocalAddress(mp, &addr);
            CHECK(hr == S_OK && addr.refs == 1 && addr.addrefs == 1 && addr.releases == 1,
                  "WsdUdpMsgParamsImpl Set%sAddress self-pin (hr=%#lx refs=%ld)",
                  rem ? "Remote" : "Local", (unsigned long)hr, (long)addr.refs);
        }
    }

    /* 5c. Sibling: WsdHttpMsgParamsImpl SetLocalAddress/SetRemoteAddress/SetContext SelfPin */
    for (int op = 0; op < 3; op++) {
        WsdHttpMP *mp = NULL;
        CHECK(pCHttp(&mp) == S_OK && mp != NULL, "WSDCreateHttpMessageParameters %d", op);
        if (mp) {
            PinMock obj;
            pm_init(&obj);
            obj.release_on_addref = (IUnknown *)mp;
            HRESULT hr = op == 0 ? mp->lpVtbl->SetLocalAddress(mp, &obj)
                       : op == 1 ? mp->lpVtbl->SetRemoteAddress(mp, &obj)
                                 : mp->lpVtbl->SetContext(mp, &obj);
            CHECK(hr == S_OK && obj.refs == 1 && obj.addrefs == 1 && obj.releases == 1,
                  "WsdHttpMsgParamsImpl op=%d self-pin (hr=%#lx refs=%ld)", op, (unsigned long)hr, (long)obj.refs);
        }
    }

    /* 5d. H16N-8: WsdDiscoveryPublisherImpl::MatchProbeEx SEH leak of ra */
    {
        WsdPub *pub = NULL;
        CHECK(pCPub(NULL, &pub) == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher");
        if (pub) {
            PinMock ra;
            pm_init(&ra);
            ra.throw_on_slot11 = 1;
            MockWsdParams mp = { &g_mwp_vtbl, 1, &ra };
            struct mpe_ctx ctx = { pub, &mp };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_match_probe_ex, &ctx, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE && ra.refs == 1,
                  "MatchProbeEx SEH releases ra (caught=%d refs=%ld ar=%ld rel=%ld)",
                  caught, (long)ra.refs, (long)ra.addrefs, (long)ra.releases);
            pub->lpVtbl->Release(pub);
        }
    }
}

/* ==================================================================
 * 6. src/wbemdisp.cpp (SIB-H16CB-16, SIB-H16CB-32)
 * ================================================================== */
static const GUID kCLSID_SWbemNVS     = { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemNVS      = { 0xcf2376ea, 0xce8c, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kCLSID_SWbemLocator = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemLocator  = { 0x76a6415b, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_IWbemContext   = { 0x44aca674, 0xe8fc, 0x11d0, { 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };

typedef struct H16_ISWbemNVS H16_ISWbemNVS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_ISWbemNVS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_ISWbemNVS *);
    ULONG   (WINAPI *Release)(H16_ISWbemNVS *);
    void *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    HRESULT (WINAPI *get__NewEnum)(H16_ISWbemNVS *, IUnknown **);
    void *Item, *get_Count;
    HRESULT (WINAPI *Add)(H16_ISWbemNVS *, BSTR, VARIANT *, LONG, IDispatch **);
} H16_ISWbemNVSVtbl;
struct H16_ISWbemNVS { const H16_ISWbemNVSVtbl *lpVtbl; };

typedef struct H16_ISWbemLocator H16_ISWbemLocator;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_ISWbemLocator *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_ISWbemLocator *);
    ULONG   (WINAPI *Release)(H16_ISWbemLocator *);
    void *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    HRESULT (WINAPI *ConnectServer)(H16_ISWbemLocator *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, IDispatch **);
} H16_ISWbemLocatorVtbl;
struct H16_ISWbemLocator { const H16_ISWbemLocatorVtbl *lpVtbl; };

typedef struct ThrowDisp {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
} ThrowDisp;
static HRESULT WINAPI td_qi(IDispatch *s, REFIID r, void **p) { (void)r; *p = s; ((ThrowDisp *)s)->refs++; return S_OK; }
static ULONG WINAPI td_ar(IDispatch *s) { return (ULONG)++((ThrowDisp *)s)->refs; }
static ULONG WINAPI td_rel(IDispatch *s) { return (ULONG)--((ThrowDisp *)s)->refs; }
static HRESULT WINAPI td_gtic(IDispatch *s, UINT *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s;(void)i;(void)l;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI td_gid(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI td_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae;
    RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static const IDispatchVtbl g_td_vtbl = { td_qi, td_ar, td_rel, td_gtic, td_gti, td_gid, td_inv };

struct svc_inv_ctx {
    IDispatch *svc;
    DISPID id;
    DISPPARAMS *dp;
};
static void call_svc_invoke(void *p)
{
    struct svc_inv_ctx *c = (struct svc_inv_ctx *)p;
    VARIANT res;
    VariantInit(&res);
    IDispatch_Invoke(c->svc, c->id, &IID_NULL, 0, DISPATCH_METHOD, c->dp, &res, NULL, NULL);
    VariantClear(&res);
}

/* Odd-aligned foreign IWbemContext mock (10 vtable slots; slot 9 = GetValue) */
typedef struct OddCtxVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetNames)(void *, LONG, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(void *, LONG);
    HRESULT (WINAPI *Next)(void *, LONG, BSTR *, VARIANT *);
    HRESULT (WINAPI *EndEnumeration)(void *);
    HRESULT (WINAPI *SetValue)(void *, LPCWSTR, LONG, VARIANT *);
    HRESULT (WINAPI *GetValue)(void *, LPCWSTR, LONG, VARIANT *);
} OddCtxVtbl;
typedef struct OddCtxState {
    volatile LONG refs;
    volatile LONG releases;
    volatile LONG getval_calls;
    int throw_on_getval;
    void *expected_self;
    int bad_self_seen;
} OddCtxState;
static OddCtxState *g_odd_ctx_st = NULL;
static HRESULT WINAPI oct_qi(void *s, REFIID r, void **p)
{
    if (s != g_odd_ctx_st->expected_self) g_odd_ctx_st->bad_self_seen++;
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IWbemContext)) {
        InterlockedIncrement(&g_odd_ctx_st->refs);
        *p = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI oct_ar(void *s)
{
    if (s != g_odd_ctx_st->expected_self) g_odd_ctx_st->bad_self_seen++;
    return (ULONG)InterlockedIncrement(&g_odd_ctx_st->refs);
}
static ULONG WINAPI oct_rel(void *s)
{
    if (s != g_odd_ctx_st->expected_self) g_odd_ctx_st->bad_self_seen++;
    InterlockedIncrement(&g_odd_ctx_st->releases);
    return (ULONG)InterlockedDecrement(&g_odd_ctx_st->refs);
}
static HRESULT WINAPI oct_clone(void *s, void **p) { (void)s;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI oct_gn(void *s, LONG f, SAFEARRAY **n) { (void)s;(void)f;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI oct_be(void *s, LONG f) { (void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI oct_nx(void *s, LONG f, BSTR *n, VARIANT *v) { (void)s;(void)f;(void)n;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI oct_ee(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI oct_sv(void *s, LPCWSTR n, LONG f, VARIANT *v) { (void)s;(void)n;(void)f;(void)v; return E_NOTIMPL; }
static HRESULT WINAPI oct_gv(void *s, LPCWSTR n, LONG f, VARIANT *v)
{
    (void)n; (void)f; (void)v;
    if (s != g_odd_ctx_st->expected_self) g_odd_ctx_st->bad_self_seen++;
    InterlockedIncrement(&g_odd_ctx_st->getval_calls);
    if (g_odd_ctx_st->throw_on_getval)
        RaiseException(H16_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static const OddCtxVtbl g_oct_vtbl = {
    oct_qi, oct_ar, oct_rel, oct_clone, oct_gn, oct_be, oct_nx, oct_ee, oct_sv, oct_gv
};

typedef struct OddNvsDisp {
    const IDispatchVtbl *lpVtbl;
    void *odd_ctx;
} OddNvsDisp;
static HRESULT WINAPI onv_qi(IDispatch *s, REFIID r, void **p)
{
    OddNvsDisp *m = (OddNvsDisp *)s;
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &kIID_IWbemContext)) {
        InterlockedIncrement(&g_odd_ctx_st->refs);
        *p = m->odd_ctx;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI onv_ar(IDispatch *s) { (void)s; return 2; }
static ULONG WINAPI onv_rel(IDispatch *s) { (void)s; return 1; }
static const IDispatchVtbl g_onv_vtbl = { onv_qi, onv_ar, onv_rel, td_gtic, td_gti, td_gid, td_inv };

static void test_wbemdisp(void)
{
    /* 6a. SIB-H16CB-16: VariantEnum::Clone unprobed out + Next/Clone normal roundtrip */
    H16_ISWbemNVS *nvs = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemNVS, NULL, CLSCTX_ALL, &kIID_ISWbemNVS, (void **)&nvs);
    CHECK(hr == S_OK && nvs != NULL, "CoCreateInstance SWbemNamedValueSet hr=%#lx", (unsigned long)hr);
    if (nvs) {
        VARIANT val;
        VariantInit(&val);
        val.vt = VT_I4;
        val.lVal = 42;
        BSTR k = SysAllocString(L"k1");
        IDispatch *nv = NULL;
        CHECK(nvs->lpVtbl->Add(nvs, k, &val, 0, &nv) == S_OK, "NVS Add");
        if (nv) IDispatch_Release(nv);
        SysFreeString(k);

        IUnknown *eunk = NULL;
        CHECK(nvs->lpVtbl->get__NewEnum(nvs, &eunk) == S_OK && eunk != NULL, "NVS get__NewEnum");
        if (eunk) {
            IEnumVARIANT *en = NULL;
            CHECK(IUnknown_QueryInterface(eunk, &IID_IEnumVARIANT, (void **)&en) == S_OK && en != NULL, "QI IEnumVARIANT");
            IUnknown_Release(eunk);
            if (en) {
                CHECK(IEnumVARIANT_Clone(en, (IEnumVARIANT **)g_noaccess) == E_POINTER, "VariantEnum::Clone bad out");
                IEnumVARIANT *cl = NULL;
                CHECK(IEnumVARIANT_Clone(en, &cl) == S_OK && cl != NULL, "VariantEnum::Clone ok");
                if (cl) {
                    VARIANT got;
                    VariantInit(&got);
                    ULONG f = 0;
                    CHECK(IEnumVARIANT_Next(cl, 1, &got, &f) == S_OK && f == 1 && got.vt == VT_DISPATCH, "VariantEnum::Next");
                    VariantClear(&got);
                    IEnumVARIANT_Release(cl);
                }
                IEnumVARIANT_Release(en);
            }
        }
        nvs->lpVtbl->Release(nvs);
    }

    /* 6b. SIB-H16CB-32: DispBstr SEH unwind inside SWbemServices::Invoke */
    H16_ISWbemLocator *loc = NULL;
    hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_ALL, &kIID_ISWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance SWbemLocator hr=%#lx", (unsigned long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"root\\cimv2");
        IDispatch *svc = NULL;
        hr = loc->lpVtbl->ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
        SysFreeString(ns);
        CHECK(hr == S_OK && svc != NULL, "SWbemLocator ConnectServer hr=%#lx", (unsigned long)hr);
        if (svc) {
            /* ExecQuery(q, lang): arg0 is BSTR (DispBstr q owns copy), arg1 is ThrowDisp (coercion raises SEH) */
            ThrowDisp td = { &g_td_vtbl, 1 };
            VARIANT args[2];
            VariantInit(&args[0]); VariantInit(&args[1]);
            args[0].vt = VT_DISPATCH; args[0].pdispVal = (IDispatch *)&td;  /* pos 1 = lang */
            args[1].vt = VT_BSTR;     args[1].bstrVal = SysAllocString(L"SELECT * FROM Win32_OperatingSystem"); /* pos 0 = q */
            DISPPARAMS dp = { args, NULL, 2, 0 };
            struct svc_inv_ctx ctx = { svc, 9 /* ExecQuery */, &dp };
            struct seh_node sn = { 0 };
            int caught = h16_seh_call(call_svc_invoke, &ctx, &sn);
            CHECK(caught == 1 && sn.code == H16_SEH_CODE, "DispBstr SEH unwind caught=%d code=%#lx", caught, (unsigned long)sn.code);
            SysFreeString(args[1].bstrVal);

            /* R1-1: CtxGuard with odd-aligned foreign IWbemContext* (normal + SEH unwind) */
            unsigned char raw_odd[64] = { 0 };
            void *odd_ptr = raw_odd + 1;
            const OddCtxVtbl *vt = &g_oct_vtbl;
            memcpy(odd_ptr, &vt, sizeof(vt));
            CHECK(((uintptr_t)odd_ptr & 1u) == 1u, "odd_ptr is odd-aligned");
            OddCtxState ost = { 1, 0, 0, 0, odd_ptr, 0 };
            g_odd_ctx_st = &ost;
            OddNvsDisp nvs_disp = { &g_onv_vtbl, odd_ptr };

            /* ExecMethod(path, method, inParams, flags, nvs): pos 0..4 -> rgvarg[4..0] */
            VARIANT em_args[5];
            for (int i = 0; i < 5; i++) VariantInit(&em_args[i]);
            em_args[4].vt = VT_BSTR;     em_args[4].bstrVal = SysAllocString(L"StdRegProv");
            em_args[3].vt = VT_BSTR;     em_args[3].bstrVal = SysAllocString(L"GetStringValue");
            em_args[2].vt = VT_EMPTY;
            em_args[1].vt = VT_I4;       em_args[1].lVal = 0;
            em_args[0].vt = VT_DISPATCH; em_args[0].pdispVal = (IDispatch *)&nvs_disp;
            DISPPARAMS em_dp = { em_args, NULL, 5, 0 };
            VARIANT em_res;
            VariantInit(&em_res);
            hr = IDispatch_Invoke(svc, 17 /* ExecMethod */, &IID_NULL, 0, DISPATCH_METHOD, &em_dp, &em_res, NULL, NULL);
            VariantClear(&em_res);
            CHECK(ost.getval_calls == 1 && ost.refs == 1 && ost.releases == 1 && ost.bad_self_seen == 0,
                  "CtxGuard odd-aligned normal (hr=%#lx gv=%ld refs=%ld rel=%ld bad=%d)",
                  (unsigned long)hr, (long)ost.getval_calls, (long)ost.refs, (long)ost.releases, ost.bad_self_seen);

            ost.throw_on_getval = 1;
            struct svc_inv_ctx em_ctx = { svc, 17 /* ExecMethod */, &em_dp };
            struct seh_node sn2 = { 0 };
            int caught2 = h16_seh_call(call_svc_invoke, &em_ctx, &sn2);
            CHECK(caught2 == 1 && sn2.code == H16_SEH_CODE &&
                  ost.getval_calls == 2 && ost.refs == 1 && ost.releases == 2 && ost.bad_self_seen == 0,
                  "CtxGuard odd-aligned SEH unwind (caught=%d code=%#lx gv=%ld refs=%ld rel=%ld bad=%d)",
                  caught2, (unsigned long)sn2.code, (long)ost.getval_calls, (long)ost.refs, (long)ost.releases, ost.bad_self_seen);

            SysFreeString(em_args[4].bstrVal);
            SysFreeString(em_args[3].bstrVal);
            g_odd_ctx_st = NULL;
            IDispatch_Release(svc);
        }
        loc->lpVtbl->Release(loc);
    }
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    if (!only || strcmp(only, "atl") == 0)      test_atl();
    if (!only || strcmp(only, "qmgr") == 0)     test_qmgr();
    if (!only || strcmp(only, "fusion") == 0)   test_fusion();
    if (!only || strcmp(only, "activeds") == 0) test_activeds();
    if (!only || strcmp(only, "wsd") == 0)      test_wsd();
    if (!only || strcmp(only, "wbemdisp") == 0) test_wbemdisp();

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H16_SAT2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_SAT2_1440 OK\n");
    return 0;
}
