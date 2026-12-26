/*
 * Hunt-15 Sibling Cleanup Worker A regression test (test_h15_cln_a_1440):
 *   - SIB-H15P4-6  (oleaut32_ext.cpp):         CreateTypeInfoView::Release{TypeAttr,FuncDesc,VarDesc} unvalidated/forged/double-free
 *   - SIB-H15P4-7  (oleaut32_typelib.cpp):     TypeInfoImpl::Release{FuncDesc,VarDesc} unvalidated/forged/double-free
 *   - SIB-H15P4-8  (p2_web_ifaces.cpp):        SimpleSaxTypeInfo::ReleaseFuncDesc unvalidated/forged pointer
 *   - SIB-H15P5-5  (oleaut32_typelib, urlmon): PSOAStubBuffer::Connect & UrlMoniker::Load SelfPin across guest AppCalls
 *   - SIB-H15P5-6  (p2_web_ifaces.cpp):        DSOControlObj::{put,get}_XMLDocument SelfPin & post-AppCall out-ptr
 *   - SIB-H15P5-8  (oleaut32_ext, typelib):    DispTypeInfo::Invoke & TypeInfoImpl::Invoke unprobed VT_BYREF
 *   - SIB-H15P5-9  (p2_web_script_classes):    VBScript Filter unprobed VT_BYREF
 *   - SIB-H15P5-11 (urlmon.cpp):               Post-AppCall raw guest out-ptr writes (RelativePathTo, CanonicalizeIUri, RegisterBSC, CreateAsyncBindCtxEx)
 *   - SIB-H15P5-14 (oleaut32_typelib, urlmon): CreateStdDispatch & AsyncBindCtxObj ctor AddRef SEH unwind
 *   - SIB-H15P6-10 (oleaut32_ext, shlwapi_stream, urlmon): Picture::SaveAsFile, IStream_Size, SHReadDataBlockList, CopyStgMedium, FindMediaTypeClass post-AppCall writes
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <activscp.h>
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

#define H15_EXC 0xE0001440u

struct seh_node {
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
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != H15_EXC) return ExceptionContinueSearch;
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
    if (r->ExceptionCode != H15_EXC) return ExceptionContinueSearch;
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

/* =========================================================================
 * Helper: allocate a 1-page buffer we can flip to PAGE_READONLY during AppCall
 * ========================================================================= */
static void *alloc_prot_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
static void make_ro(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
}
static void make_rw(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &old);
}

/* =========================================================================
 * 1 & 2. SIB-H15P4-6 (oleaut32_ext) & SIB-H15P4-7 (oleaut32_typelib) &
 *        SIB-H15P5-8 (oleaut32_typelib TypeInfoImpl::Invoke VT_BYREF)
 * ========================================================================= */
static const GUID kLibGuid  = { 0x1440A001, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x01 } };
static const GUID kIfGuid   = { 0x1440A002, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x02 } };
static const GUID kModGuid  = { 0x1440A003, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x03 } };
static const GUID kAliasGuid= { 0x1440A004, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x04 } };

typedef struct DummyInvokeObj {
    void **vtbl;
} DummyInvokeObj;

static HRESULT WINAPI dummy_m_i4(DummyInvokeObj *self, LONG x) { (void)self; (void)x; return S_OK; }
static HRESULT WINAPI dummy_m_unk(DummyInvokeObj *self, IUnknown *u) { (void)self; (void)u; return S_OK; }
static HRESULT WINAPI dummy_m_sa(DummyInvokeObj *self, SAFEARRAY *sa) { (void)self; (void)sa; return S_OK; }
static HRESULT WINAPI dummy_m_var(DummyInvokeObj *self, VARIANT v) { (void)self; (void)v; return S_OK; }

static void *g_dummy_vtbl[8] = {
    (void *)dummy_m_i4, (void *)dummy_m_unk, (void *)dummy_m_sa, (void *)dummy_m_var,
    (void *)dummy_m_i4, (void *)dummy_m_unk, (void *)dummy_m_sa, (void *)dummy_m_var
};

static void test_typelib_release_and_byref(void)
{
    WCHAR tlb_path[MAX_PATH];
    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%sh15_cln_a_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlb_path);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ctl) return;

    ICreateTypeLib2_SetGuid(ctl, &kLibGuid);
    ICreateTypeLib2_SetName(ctl, L"H15ClnALib");

    /* Interface with 4 methods (I4, IUnknown*, SAFEARRAY(I4), VARIANT) */
    ICreateTypeInfo *cti_if = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IH15Test", TKIND_INTERFACE, &cti_if);
    CHECK(SUCCEEDED(hr) && cti_if != NULL, "CreateTypeInfo(IF) hr=0x%08lx", (unsigned long)hr);
    if (cti_if) {
        ICreateTypeInfo_SetGuid(cti_if, &kIfGuid);

        /* Method 0: HRESULT M0(LONG x) */
        ELEMDESC p0;
        memset(&p0, 0, sizeof(p0));
        p0.tdesc.vt = VT_I4;
        p0.paramdesc.wParamFlags = PARAMFLAG_FIN;
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 100;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 1;
        fd.lprgelemdescParam = &p0;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        hr = ICreateTypeInfo_AddFuncDesc(cti_if, 0, &fd);
        CHECK(SUCCEEDED(hr), "AddFuncDesc(0) hr=0x%08lx", (unsigned long)hr);
        WCHAR *n0[] = { L"M0", L"x" };
        ICreateTypeInfo_SetFuncAndParamNames(cti_if, 0, n0, 2);

        /* Method 1: HRESULT M1(IUnknown *u) */
        ELEMDESC p1;
        memset(&p1, 0, sizeof(p1));
        p1.tdesc.vt = VT_UNKNOWN;
        p1.paramdesc.wParamFlags = PARAMFLAG_FIN;
        fd.memid = 101;
        fd.lprgelemdescParam = &p1;
        hr = ICreateTypeInfo_AddFuncDesc(cti_if, 1, &fd);
        CHECK(SUCCEEDED(hr), "AddFuncDesc(1) hr=0x%08lx", (unsigned long)hr);
        WCHAR *n1[] = { L"M1", L"u" };
        ICreateTypeInfo_SetFuncAndParamNames(cti_if, 1, n1, 2);

        /* Method 2: HRESULT M2(SAFEARRAY(LONG) a) */
        TYPEDESC sa_elem;
        memset(&sa_elem, 0, sizeof(sa_elem));
        sa_elem.vt = VT_I4;
        ELEMDESC p2;
        memset(&p2, 0, sizeof(p2));
        p2.tdesc.vt = VT_SAFEARRAY;
        p2.tdesc.lptdesc = &sa_elem;
        p2.paramdesc.wParamFlags = PARAMFLAG_FIN;
        fd.memid = 102;
        fd.lprgelemdescParam = &p2;
        hr = ICreateTypeInfo_AddFuncDesc(cti_if, 2, &fd);
        CHECK(SUCCEEDED(hr), "AddFuncDesc(2) hr=0x%08lx", (unsigned long)hr);
        WCHAR *n2[] = { L"M2", L"a" };
        ICreateTypeInfo_SetFuncAndParamNames(cti_if, 2, n2, 2);

        /* Method 3: HRESULT M3(VARIANT v) */
        ELEMDESC p3;
        memset(&p3, 0, sizeof(p3));
        p3.tdesc.vt = VT_VARIANT;
        p3.paramdesc.wParamFlags = PARAMFLAG_FIN;
        fd.memid = 103;
        fd.lprgelemdescParam = &p3;
        hr = ICreateTypeInfo_AddFuncDesc(cti_if, 3, &fd);
        CHECK(SUCCEEDED(hr), "AddFuncDesc(3) hr=0x%08lx", (unsigned long)hr);
        WCHAR *n3[] = { L"M3", L"v" };
        ICreateTypeInfo_SetFuncAndParamNames(cti_if, 3, n3, 2);

        ICreateTypeInfo_LayOut(cti_if);
    }

    /* Module with a VAR_CONST var */
    ICreateTypeInfo *cti_mod = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"H15Mod", TKIND_MODULE, &cti_mod);
    CHECK(SUCCEEDED(hr) && cti_mod != NULL, "CreateTypeInfo(MOD) hr=0x%08lx", (unsigned long)hr);
    if (cti_mod) {
        ICreateTypeInfo_SetGuid(cti_mod, &kModGuid);
        VARIANT cv;
        VariantInit(&cv);
        cv.vt = VT_I4;
        cv.lVal = 42;
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 200;
        vd.varkind = VAR_CONST;
        vd.elemdescVar.tdesc.vt = VT_I4;
        vd.lpvarValue = &cv;
        hr = ICreateTypeInfo_AddVarDesc(cti_mod, 0, &vd);
        CHECK(SUCCEEDED(hr), "AddVarDesc hr=0x%08lx", (unsigned long)hr);
        ICreateTypeInfo_SetVarName(cti_mod, 0, L"C0");
        ICreateTypeInfo_LayOut(cti_mod);
    }

    /* Alias type */
    ICreateTypeInfo *cti_al = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"H15Alias", TKIND_ALIAS, &cti_al);
    if (cti_al) {
        ICreateTypeInfo_SetGuid(cti_al, &kAliasGuid);
        TYPEDESC td;
        memset(&td, 0, sizeof(td));
        td.vt = VT_I4;
        ICreateTypeInfo_SetTypeDescAlias(cti_al, &td);
        ICreateTypeInfo_LayOut(cti_al);
    }

    /* SIB-H15P4-6: CreateTypeInfoView::Release{TypeAttr,FuncDesc,VarDesc} on unmapped/forged/double-free */
    if (cti_if) {
        ITypeInfo *ti = NULL;
        hr = ICreateTypeInfo_QueryInterface(cti_if, &IID_ITypeInfo, (void **)&ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "CreateTypeInfo QI ITypeInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            TYPEATTR *ta = NULL;
            hr = ITypeInfo_GetTypeAttr(ti, &ta);
            CHECK(SUCCEEDED(hr) && ta != NULL, "CTL GetTypeAttr hr=0x%08lx", (unsigned long)hr);
            if (ta) {
                ITypeInfo_ReleaseTypeAttr(ti, ta);
                ITypeInfo_ReleaseTypeAttr(ti, ta); /* double-free must be ignored */
            }
            FUNCDESC *fd = NULL;
            hr = ITypeInfo_GetFuncDesc(ti, 0, &fd);
            CHECK(SUCCEEDED(hr) && fd != NULL, "CTL GetFuncDesc hr=0x%08lx", (unsigned long)hr);
            if (fd) {
                ITypeInfo_ReleaseFuncDesc(ti, fd);
                ITypeInfo_ReleaseFuncDesc(ti, fd); /* double-free must be ignored */
            }
            /* Unmapped & forged pointers must NOT crash */
            ITypeInfo_ReleaseTypeAttr(ti, (TYPEATTR *)g_noaccess);
            ITypeInfo_ReleaseFuncDesc(ti, (FUNCDESC *)g_noaccess);
            ITypeInfo_ReleaseVarDesc(ti, (VARDESC *)g_noaccess);

            FUNCDESC forged_fd;
            memset(&forged_fd, 0, sizeof(forged_fd));
            forged_fd.cParams = 1;
            forged_fd.lprgelemdescParam = (ELEMDESC *)g_noaccess;
            ITypeInfo_ReleaseFuncDesc(ti, &forged_fd);

            VARDESC forged_vd;
            memset(&forged_vd, 0, sizeof(forged_vd));
            forged_vd.varkind = VAR_CONST;
            forged_vd.lpvarValue = (VARIANT *)g_noaccess;
            ITypeInfo_ReleaseVarDesc(ti, &forged_vd);

            TYPEATTR forged_ta;
            memset(&forged_ta, 0, sizeof(forged_ta));
            forged_ta.tdescAlias.vt = VT_PTR;
            forged_ta.tdescAlias.lptdesc = (TYPEDESC *)g_noaccess;
            ITypeInfo_ReleaseTypeAttr(ti, &forged_ta);

            CHECK(1, "SIB-H15P4-6 CreateTypeInfoView Release* survived bad/forged/double pointers");
            ITypeInfo_Release(ti);
        }
    }
    if (cti_mod) {
        ITypeInfo *ti = NULL;
        if (SUCCEEDED(ICreateTypeInfo_QueryInterface(cti_mod, &IID_ITypeInfo, (void **)&ti)) && ti) {
            VARDESC *vd = NULL;
            hr = ITypeInfo_GetVarDesc(ti, 0, &vd);
            CHECK(SUCCEEDED(hr) && vd != NULL, "CTL GetVarDesc hr=0x%08lx", (unsigned long)hr);
            if (vd) {
                ITypeInfo_ReleaseVarDesc(ti, vd);
                ITypeInfo_ReleaseVarDesc(ti, vd);
            }
            ITypeInfo_Release(ti);
        }
    }

    hr = ICreateTypeLib2_SaveAllChanges(ctl);
    CHECK(SUCCEEDED(hr), "SaveAllChanges hr=0x%08lx", (unsigned long)hr);
    if (cti_al) ICreateTypeInfo_Release(cti_al);
    if (cti_mod) ICreateTypeInfo_Release(cti_mod);
    if (cti_if) ICreateTypeInfo_Release(cti_if);
    ICreateTypeLib2_Release(ctl);

    /* Load saved TLB -> exercises TypeInfoImpl in oleaut32_typelib.cpp */
    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && tl) {
        ITypeInfo *ti_if = NULL;
        hr = ITypeLib_GetTypeInfoOfGuid(tl, &kIfGuid, &ti_if);
        CHECK(SUCCEEDED(hr) && ti_if != NULL, "GetTypeInfoOfGuid(IF) hr=0x%08lx", (unsigned long)hr);
        if (ti_if) {
            /* SIB-H15P4-7: TypeInfoImpl::ReleaseFuncDesc / ReleaseVarDesc */
            FUNCDESC *fd = NULL;
            hr = ITypeInfo_GetFuncDesc(ti_if, 0, &fd);
            CHECK(SUCCEEDED(hr) && fd != NULL, "TLB GetFuncDesc hr=0x%08lx", (unsigned long)hr);
            if (fd) {
                ITypeInfo_ReleaseFuncDesc(ti_if, fd);
                ITypeInfo_ReleaseFuncDesc(ti_if, fd);
            }
            ITypeInfo_ReleaseFuncDesc(ti_if, (FUNCDESC *)g_noaccess);
            ITypeInfo_ReleaseVarDesc(ti_if, (VARDESC *)g_noaccess);

            FUNCDESC forged_fd;
            memset(&forged_fd, 0, sizeof(forged_fd));
            forged_fd.cParams = 1;
            forged_fd.lprgelemdescParam = (ELEMDESC *)g_noaccess;
            ITypeInfo_ReleaseFuncDesc(ti_if, &forged_fd);

            VARDESC forged_vd;
            memset(&forged_vd, 0, sizeof(forged_vd));
            forged_vd.varkind = VAR_CONST;
            forged_vd.lpvarValue = (VARIANT *)g_noaccess;
            ITypeInfo_ReleaseVarDesc(ti_if, &forged_vd);
            CHECK(1, "SIB-H15P4-7 TypeInfoImpl Release* survived bad/forged/double pointers");

            /* SIB-H15P5-8 (oleaut32_typelib.cpp): unprobed VT_BYREF in Invoke/coerce/unk_of/change */
            DummyInvokeObj obj = { g_dummy_vtbl };
            VARIANT arg;
            DISPPARAMS dp;
            memset(&dp, 0, sizeof(dp));
            dp.cArgs = 1;
            dp.rgvarg = &arg;

            /* 1) VT_VARIANT|VT_BYREF -> g_noaccess into M0 (VT_I4) */
            VariantInit(&arg);
            arg.vt = VT_VARIANT | VT_BYREF;
            arg.pvarVal = (VARIANT *)g_noaccess;
            hr = ITypeInfo_Invoke(ti_if, &obj, 100, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(FAILED(hr), "TLB Invoke M0 bad VT_VARIANT|VT_BYREF hr=0x%08lx", (unsigned long)hr);

            /* 2) VT_UNKNOWN|VT_BYREF -> g_noaccess into M1 (IUnknown*) -> unk_of */
            VariantInit(&arg);
            arg.vt = VT_UNKNOWN | VT_BYREF;
            arg.byref = g_noaccess;
            hr = ITypeInfo_Invoke(ti_if, &obj, 101, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(FAILED(hr), "TLB Invoke M1 bad VT_UNKNOWN|VT_BYREF hr=0x%08lx", (unsigned long)hr);

            /* 3) VT_ARRAY|VT_I4|VT_BYREF -> g_noaccess into M2 (SAFEARRAY(I4)) -> coerce */
            VariantInit(&arg);
            arg.vt = VT_ARRAY | VT_I4 | VT_BYREF;
            arg.byref = g_noaccess;
            hr = ITypeInfo_Invoke(ti_if, &obj, 102, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(FAILED(hr), "TLB Invoke M2 bad VT_ARRAY|VT_BYREF hr=0x%08lx", (unsigned long)hr);

            /* 4) VT_VARIANT|VT_BYREF -> g_noaccess into M3 (VARIANT) -> coerce */
            VariantInit(&arg);
            arg.vt = VT_VARIANT | VT_BYREF;
            arg.pvarVal = (VARIANT *)g_noaccess;
            hr = ITypeInfo_Invoke(ti_if, &obj, 103, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(FAILED(hr), "TLB Invoke M3 bad VT_VARIANT|VT_BYREF hr=0x%08lx", (unsigned long)hr);

            ITypeInfo_Release(ti_if);
        }

        ITypeInfo *ti_mod = NULL;
        if (SUCCEEDED(ITypeLib_GetTypeInfoOfGuid(tl, &kModGuid, &ti_mod)) && ti_mod) {
            VARDESC *vd = NULL;
            hr = ITypeInfo_GetVarDesc(ti_mod, 0, &vd);
            CHECK(SUCCEEDED(hr) && vd != NULL, "TLB GetVarDesc hr=0x%08lx", (unsigned long)hr);
            if (vd) {
                ITypeInfo_ReleaseVarDesc(ti_mod, vd);
                ITypeInfo_ReleaseVarDesc(ti_mod, vd);
            }
            ITypeInfo_Release(ti_mod);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlb_path);
}

/* =========================================================================
 * 3. SIB-H15P5-8 (oleaut32_ext.cpp): CreateDispTypeInfo Invoke VT_BYREF
 * ========================================================================= */
static void test_disp_typeinfo_byref(void)
{
    PARAMDATA p_i4 = { L"x", VT_I4 };
    PARAMDATA p_sa = { L"a", VT_ARRAY | VT_I4 };
    METHODDATA mds[2] = {
        { L"M0", &p_i4, 1, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_HRESULT },
        { L"M2", &p_sa, 2, 2, CC_STDCALL, 1, DISPATCH_METHOD, VT_HRESULT },
    };
    INTERFACEDATA idata = { mds, 2 };
    ITypeInfo *dti = NULL;
    HRESULT hr = CreateDispTypeInfo(&idata, LOCALE_USER_DEFAULT, &dti);
    CHECK(SUCCEEDED(hr) && dti != NULL, "CreateDispTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (!dti) return;

    DummyInvokeObj obj = { g_dummy_vtbl };
    VARIANT arg;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    dp.cArgs = 1;
    dp.rgvarg = &arg;

    VariantInit(&arg);
    arg.vt = VT_VARIANT | VT_BYREF;
    arg.pvarVal = (VARIANT *)g_noaccess;
    hr = ITypeInfo_Invoke(dti, &obj, 1, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "DispTypeInfo bad VT_VARIANT|VT_BYREF hr=0x%08lx", (unsigned long)hr);

    VariantInit(&arg);
    arg.vt = VT_ARRAY | VT_I4 | VT_BYREF;
    arg.byref = g_noaccess;
    hr = ITypeInfo_Invoke(dti, &obj, 2, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "DispTypeInfo bad VT_ARRAY|VT_BYREF hr=0x%08lx", (unsigned long)hr);

    ITypeInfo_Release(dti);
}

/* =========================================================================
 * 4. SIB-H15P4-8 (p2_web_ifaces.cpp): SimpleSaxTypeInfo::ReleaseFuncDesc
 * ========================================================================= */
static const GUID kCLSID_SAXXMLReader60 = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_IVBSAXXMLReader  = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };

static void test_sax_typeinfo_release(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_IVBSAXXMLReader, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreate SAXXMLReader60 hr=0x%08lx", (unsigned long)hr);
    if (!disp) return;

    ITypeInfo *ti = NULL;
    hr = IDispatch_GetTypeInfo(disp, 0, 0, &ti);
    CHECK(SUCCEEDED(hr) && ti != NULL, "SAXXMLReader GetTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (ti) {
        FUNCDESC *fd = NULL;
        hr = ITypeInfo_GetFuncDesc(ti, 0, &fd);
        CHECK(SUCCEEDED(hr) && fd != NULL, "SimpleSaxTypeInfo GetFuncDesc hr=0x%08lx", (unsigned long)hr);
        if (fd) ITypeInfo_ReleaseFuncDesc(ti, fd);

        ITypeInfo_ReleaseFuncDesc(ti, (FUNCDESC *)g_noaccess);
        FUNCDESC forged;
        memset(&forged, 0, sizeof(forged));
        forged.cParams = 1;
        forged.lprgelemdescParam = (ELEMDESC *)g_noaccess;
        ITypeInfo_ReleaseFuncDesc(ti, &forged);
        CHECK(1, "SIB-H15P4-8 SimpleSaxTypeInfo::ReleaseFuncDesc survived bad/forged pointers");
        ITypeInfo_Release(ti);
    }
    IDispatch_Release(disp);
}

/* =========================================================================
 * 5. SIB-H15P5-9 (p2_web_script_classes.cpp): VBScript Filter VT_BYREF
 * ========================================================================= */
static const GUID kCLSID_VBScript = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };

typedef struct MinScriptSite {
    IActiveScriptSiteVtbl *lpVtbl;
    LONG refs;
} MinScriptSite;

static HRESULT WINAPI site_qi(IActiveScriptSite *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite)) {
        IActiveScriptSite_AddRef(iface); *ppv = iface; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(IActiveScriptSite *iface) { return (ULONG)InterlockedIncrement(&((MinScriptSite *)iface)->refs); }
static ULONG WINAPI site_release(IActiveScriptSite *iface) { return (ULONG)InterlockedDecrement(&((MinScriptSite *)iface)->refs); }
static HRESULT WINAPI site_lcid(IActiveScriptSite *iface, LCID *p) { (void)iface; *p = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI site_item(IActiveScriptSite *iface, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)iface; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI site_ver(IActiveScriptSite *iface, BSTR *s) { (void)iface; *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_term(IActiveScriptSite *iface, const VARIANT *r, const EXCEPINFO *e) { (void)iface; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI site_state(IActiveScriptSite *iface, SCRIPTSTATE s) { (void)iface; (void)s; return S_OK; }
static HRESULT WINAPI site_err(IActiveScriptSite *iface, IActiveScriptError *e) { (void)iface; (void)e; return S_OK; }
static HRESULT WINAPI site_enter(IActiveScriptSite *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI site_leave(IActiveScriptSite *iface) { (void)iface; return S_OK; }

static IActiveScriptSiteVtbl g_site_vtbl = {
    site_qi, site_addref, site_release,
    site_lcid, site_item, site_ver, site_term, site_state, site_err, site_enter, site_leave
};

static void test_vbscript_filter_byref(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(SUCCEEDED(hr) && as != NULL, "CoCreate VBScript hr=0x%08lx", (unsigned long)hr);
    if (!as) return;

    IActiveScriptParse *asp = NULL;
    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp);
    CHECK(SUCCEEDED(hr) && asp != NULL, "VBScript QI Parse hr=0x%08lx", (unsigned long)hr);
    if (!asp) { IActiveScript_Release(as); return; }

    MinScriptSite site = { &g_site_vtbl, 1 };
    IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site);
    asp->lpVtbl->InitNew(asp);

    EXCEPINFO ei;
    memset(&ei, 0, sizeof(ei));
    hr = asp->lpVtbl->ParseScriptText(asp,
        L"Function DoFilter(x)\r\n"
        L"  On Error Resume Next\r\n"
        L"  Err.Clear\r\n"
        L"  Dim r\r\n"
        L"  r = Filter(x, \"a\")\r\n"
        L"  DoFilter = Err.Number\r\n"
        L"End Function\r\n",
        NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
    CHECK(SUCCEEDED(hr), "VBScript ParseScriptText hr=0x%08lx", (unsigned long)hr);
    IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);

    IDispatch *disp = NULL;
    hr = IActiveScript_GetScriptDispatch(as, NULL, &disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "VBScript GetScriptDispatch hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        static const GUID kNullGuid = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
        LPOLESTR fn_name = L"DoFilter";
        DISPID id = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(disp, &kNullGuid, &fn_name, 1, 0, &id);
        CHECK(SUCCEEDED(hr), "VBScript GetIDsOfNames(DoFilter) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            VARIANT arg, res;
            DISPPARAMS dp;
            memset(&dp, 0, sizeof(dp));
            dp.cArgs = 1;
            dp.rgvarg = &arg;

            VariantInit(&arg);
            VariantInit(&res);
            arg.vt = VT_VARIANT | VT_BYREF;
            arg.pvarVal = (VARIANT *)g_noaccess;
            hr = IDispatch_Invoke(disp, id, &kNullGuid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(FAILED(hr) || (res.vt == VT_I4 && res.lVal == 13),
                  "VBScript Filter bad VT_VARIANT|VT_BYREF hr=0x%08lx vt=%u val=%ld",
                  (unsigned long)hr, (unsigned)res.vt, (long)res.lVal);
            VariantClear(&res);

            VariantInit(&arg);
            VariantInit(&res);
            arg.vt = VT_ARRAY | VT_VARIANT | VT_BYREF;
            arg.byref = g_noaccess;
            hr = IDispatch_Invoke(disp, id, &kNullGuid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(FAILED(hr) || (res.vt == VT_I4 && res.lVal == 13),
                  "VBScript Filter bad VT_ARRAY|VT_BYREF hr=0x%08lx vt=%u val=%ld",
                  (unsigned long)hr, (unsigned)res.vt, (long)res.lVal);
            VariantClear(&res);
        }
        IDispatch_Release(disp);
    }

    IActiveScript_Close(as);
    asp->lpVtbl->Release(asp);
    IActiveScript_Release(as);
}

/* =========================================================================
 * 6. SIB-H15P5-5 & SIB-H15P5-14 (oleaut32_typelib.cpp):
 *    CreateStdDispatch ctor AddRef SEH unwind & PSOAStubBuffer::Connect SelfPin
 * ========================================================================= */
static const GUID kCLSID_PSOAInterface = { 0x00020424, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };

typedef struct ThrowTi {
    void **vtbl;
    LONG refs;
    int throw_on_addref;
    IDispatch *drop_disp;
    void *prot_page;
} ThrowTi;

static HRESULT WINAPI thti_qi(void *self, REFIID r, void **out) { (void)self; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI thti_addref(void *self)
{
    ThrowTi *t = (ThrowTi *)self;
    if (t->throw_on_addref) RaiseException(H15_EXC, 0, 0, NULL);
    if (t->drop_disp) {
        IDispatch *d = t->drop_disp;
        t->drop_disp = NULL;
        IDispatch_Release(d);
    }
    if (t->prot_page) make_ro(t->prot_page);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI thti_release(void *self) { return (ULONG)InterlockedDecrement(&((ThrowTi *)self)->refs); }
static HRESULT WINAPI thti_stub(void *self) { (void)self; return E_NOTIMPL; }

static void *g_throw_ti_vtbl[22] = {
    (void *)thti_qi, (void *)thti_addref, (void *)thti_release,
    (void *)thti_stub, (void *)thti_stub, (void *)thti_stub, (void *)thti_stub,
    (void *)thti_stub, (void *)thti_stub, (void *)thti_stub, (void *)thti_stub,
    (void *)thti_stub, (void *)thti_stub, (void *)thti_stub, (void *)thti_stub,
    (void *)thti_stub, (void *)thti_stub, (void *)thti_stub, (void *)thti_stub,
    (void *)thti_stub, (void *)thti_stub, (void *)thti_stub
};

typedef struct StdDispCtx { ThrowTi *ti; IUnknown *out; } StdDispCtx;
static void call_create_std_dispatch(void *arg)
{
    StdDispCtx *c = (StdDispCtx *)arg;
    int dummy = 0;
    CreateStdDispatch(NULL, &dummy, (ITypeInfo *)c->ti, &c->out);
}

typedef struct DropStubSrv {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IRpcStubBuffer *drop_target;
    int throw_on_addref;
} DropStubSrv;

static HRESULT WINAPI dss_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    DropStubSrv *s = (DropStubSrv *)iface;
    (void)riid;
    if (s->drop_target) {
        IRpcStubBuffer *t = s->drop_target;
        s->drop_target = NULL;
        IRpcStubBuffer_Release(t);
    }
    InterlockedIncrement(&s->refs);
    *ppv = iface;
    return S_OK;
}
static ULONG WINAPI dss_addref(IUnknown *iface)
{
    DropStubSrv *s = (DropStubSrv *)iface;
    if (s->throw_on_addref) RaiseException(H15_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI dss_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((DropStubSrv *)iface)->refs); }
static IUnknownVtbl g_dss_vtbl = { dss_qi, dss_addref, dss_release };

typedef struct DbgQiCtx { IRpcStubBuffer *sb; void *out; } DbgQiCtx;
static void call_dbg_qi(void *arg)
{
    DbgQiCtx *c = (DbgQiCtx *)arg;
    IRpcStubBuffer_DebugServerQueryInterface(c->sb, &c->out);
}

static void test_typelib_std_and_psoa(void)
{
    /* SIB-H15P5-14: CreateStdDispatch SEH unwind in AddRef */
    ThrowTi ti = { g_throw_ti_vtbl, 1, 1, NULL, NULL };
    StdDispCtx ctx = { &ti, NULL };
    struct seh_node sn = { 0 };
    int caught = seh_call(call_create_std_dispatch, &ctx, &sn);
    CHECK(caught == 1 && sn.code == H15_EXC && ctx.out == NULL,
          "CreateStdDispatch SEH unwind caught=%d code=0x%08lx out=%p", caught, (unsigned long)sn.code, (void *)ctx.out);

    /* Review #3: StdDispatch::GetTypeInfo re-entrant Release UAF + RO out-ptr */
    ThrowTi ti2 = { g_throw_ti_vtbl, 1, 0, NULL, NULL };
    IUnknown *inner_u = NULL;
    int dummy = 0;
    HRESULT hr = CreateStdDispatch(NULL, &dummy, (ITypeInfo *)&ti2, &inner_u);
    CHECK(SUCCEEDED(hr) && inner_u != NULL && ti2.refs == 2,
          "CreateStdDispatch #2 hr=0x%08lx refs=%ld", (unsigned long)hr, (long)ti2.refs);
    if (inner_u) {
        IDispatch *disp = NULL;
        hr = IUnknown_QueryInterface(inner_u, &IID_IDispatch, (void **)&disp);
        IUnknown_Release(inner_u);
        CHECK(SUCCEEDED(hr) && disp != NULL, "StdDispatch QI IDispatch hr=0x%08lx", (unsigned long)hr);
        if (disp) {
            ITypeInfo **out_page = (ITypeInfo **)alloc_prot_page();
            ti2.drop_disp = disp;
            ti2.prot_page = out_page;
            hr = IDispatch_GetTypeInfo(disp, 0, 0, out_page);
            CHECK(hr == E_POINTER && ti2.drop_disp == NULL && ti2.refs == 1,
                  "StdDispatch::GetTypeInfo reentrant Release + RO out hr=0x%08lx refs=%ld",
                  (unsigned long)hr, (long)ti2.refs);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
    }

    /* SIB-H15P5-5: PSOAStubBuffer::Connect SelfPin */
    IPSFactoryBuffer *fb = NULL;
    hr = CoCreateInstance(&kCLSID_PSOAInterface, NULL, CLSCTX_INPROC_SERVER, &IID_IPSFactoryBuffer, (void **)&fb);
    CHECK(SUCCEEDED(hr) && fb != NULL, "CoCreate PSOAInterface hr=0x%08lx", (unsigned long)hr);
    if (fb) {
        IRpcStubBuffer *sb = NULL;
        hr = IPSFactoryBuffer_CreateStub(fb, &IID_IDispatch, NULL, &sb);
        CHECK(SUCCEEDED(hr) && sb != NULL, "PSOA CreateStub hr=0x%08lx", (unsigned long)hr);
        if (sb) {
            DropStubSrv srv = { &g_dss_vtbl, 1, sb, 0 };
            hr = IRpcStubBuffer_Connect(sb, (IUnknown *)&srv);
            CHECK(SUCCEEDED(hr) && srv.drop_target == NULL && srv.refs == 1,
                  "PSOA Connect SelfPin hr=0x%08lx refs=%ld", (unsigned long)hr, (long)srv.refs);
        }
        /* Review #2: PSOAStubBuffer::DebugServerQueryInterface SEH unwind must not leak ComBoxNode pin */
        sb = NULL;
        hr = IPSFactoryBuffer_CreateStub(fb, &IID_IDispatch, NULL, &sb);
        if (SUCCEEDED(hr) && sb) {
            DropStubSrv srv2 = { &g_dss_vtbl, 1, NULL, 0 };
            hr = IRpcStubBuffer_Connect(sb, (IUnknown *)&srv2);
            CHECK(SUCCEEDED(hr) && srv2.refs == 2, "PSOA Connect #2 hr=0x%08lx refs=%ld", (unsigned long)hr, (long)srv2.refs);
            srv2.throw_on_addref = 1;
            DbgQiCtx dctx = { sb, NULL };
            struct seh_node sn2 = { 0 };
            int c2 = seh_call(call_dbg_qi, &dctx, &sn2);
            IRpcStubBuffer_Disconnect(sb);
            IRpcStubBuffer_Release(sb);
            CHECK(c2 == 1 && sn2.code == H15_EXC && srv2.refs == 1,
                  "PSOA DebugServerQueryInterface SEH unwind c=%d code=0x%08lx refs=%ld",
                  c2, (unsigned long)sn2.code, (long)srv2.refs);
        }
        IPSFactoryBuffer_Release(fb);
    }
}

/* =========================================================================
 * 7. SIB-H15P5-6 & SIB-H15P6-12 (p2_web_ifaces.cpp): DSOControlObj
 * ========================================================================= */
static const GUID kCLSID_XMLDSOControl = { 0x550DDA30, 0x0541, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
static const GUID kIID_IDSOControl     = { 0x310AFA62, 0x0575, 0x11D2, { 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };

typedef struct IDSOControl_t IDSOControl_t;
typedef struct IDSOControlVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IDSOControl_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDSOControl_t *);
    ULONG   (WINAPI *Release)(IDSOControl_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDSOControl_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDSOControl_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDSOControl_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDSOControl_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_XMLDocument)(IDSOControl_t *, IUnknown **);
    HRESULT (WINAPI *put_XMLDocument)(IDSOControl_t *, IUnknown *);
} IDSOControlVtbl_t;
struct IDSOControl_t { IDSOControlVtbl_t *lpVtbl; };

typedef struct HostileDsoDoc {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IDSOControl_t *drop_dso;
    void *prot_page;
    IDSOControl_t *clear_dso;
    IUnknown *qi_ret_obj;
    int throw_on_release;
} HostileDsoDoc;

static HRESULT WINAPI hdd_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    HostileDsoDoc *d = (HostileDsoDoc *)iface;
    (void)riid;
    if (d->clear_dso) {
        IDSOControl_t *c = d->clear_dso;
        d->clear_dso = NULL;
        c->lpVtbl->put_XMLDocument(c, NULL);
    }
    if (d->drop_dso) {
        IDSOControl_t *t = d->drop_dso;
        d->drop_dso = NULL;
        t->lpVtbl->Release(t);
    }
    if (d->prot_page) {
        make_ro(d->prot_page);
    }
    if (d->qi_ret_obj) {
        IUnknown_AddRef(d->qi_ret_obj);
        *ppv = d->qi_ret_obj;
        return S_OK;
    }
    InterlockedIncrement(&d->refs);
    *ppv = iface;
    return S_OK;
}
static ULONG WINAPI hdd_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((HostileDsoDoc *)iface)->refs); }
static ULONG WINAPI hdd_release(IUnknown *iface)
{
    HostileDsoDoc *d = (HostileDsoDoc *)iface;
    LONG r = InterlockedDecrement(&d->refs);
    if (d->throw_on_release) {
        d->throw_on_release = 0;
        RaiseException(H15_EXC, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_hdd_vtbl = { hdd_qi, hdd_addref, hdd_release };

typedef struct DsoGetCtx { IDSOControl_t *dso; IUnknown *out; } DsoGetCtx;
static void call_dso_get(void *arg)
{
    DsoGetCtx *c = (DsoGetCtx *)arg;
    c->dso->lpVtbl->get_XMLDocument(c->dso, &c->out);
}

static void test_dso_control_selfpin_and_outptr(void)
{
    /* put_XMLDocument drops last ref on IDSOControl during QI */
    IDSOControl_t *dso = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XMLDSOControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IDSOControl, (void **)&dso);
    CHECK(SUCCEEDED(hr) && dso != NULL, "CoCreate XMLDSOControl #1 hr=0x%08lx", (unsigned long)hr);
    if (dso) {
        HostileDsoDoc doc = { &g_hdd_vtbl, 1, dso, NULL, NULL, NULL, 0 };
        hr = dso->lpVtbl->put_XMLDocument(dso, (IUnknown *)&doc);
        CHECK(SUCCEEDED(hr) && doc.drop_dso == NULL && doc.refs == 1,
              "DSO put_XMLDocument SelfPin hr=0x%08lx refs=%ld", (unsigned long)hr, (long)doc.refs);
    }

    /* get_XMLDocument protects ppDoc read-only AND drops last ref on IDSOControl */
    dso = NULL;
    hr = CoCreateInstance(&kCLSID_XMLDSOControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IDSOControl, (void **)&dso);
    CHECK(SUCCEEDED(hr) && dso != NULL, "CoCreate XMLDSOControl #2 hr=0x%08lx", (unsigned long)hr);
    if (dso) {
        HostileDsoDoc doc = { &g_hdd_vtbl, 1, NULL, NULL, NULL, NULL, 0 };
        hr = dso->lpVtbl->put_XMLDocument(dso, (IUnknown *)&doc);
        CHECK(SUCCEEDED(hr) && doc.refs == 2, "DSO put_XMLDocument #2 hr=0x%08lx refs=%ld", (unsigned long)hr, (long)doc.refs);

        IUnknown **out_page = (IUnknown **)alloc_prot_page();
        doc.drop_dso = dso;
        doc.prot_page = out_page;
        hr = dso->lpVtbl->get_XMLDocument(dso, out_page);
        CHECK(hr == E_POINTER && doc.drop_dso == NULL && doc.refs == 1,
              "DSO get_XMLDocument RO-out + SelfPin hr=0x%08lx refs=%ld", (unsigned long)hr, (long)doc.refs);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    /* Review #4: get_XMLDocument SEH unwind in keep->release() must release res */
    dso = NULL;
    hr = CoCreateInstance(&kCLSID_XMLDSOControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IDSOControl, (void **)&dso);
    if (SUCCEEDED(hr) && dso) {
        HostileDsoDoc res_obj = { &g_hdd_vtbl, 1, NULL, NULL, NULL, NULL, 0 };
        HostileDsoDoc doc = { &g_hdd_vtbl, 1, NULL, NULL, NULL, NULL, 0 };
        hr = dso->lpVtbl->put_XMLDocument(dso, (IUnknown *)&doc);
        CHECK(SUCCEEDED(hr) && doc.refs == 2, "DSO put_XMLDocument #3 hr=0x%08lx", (unsigned long)hr);
        doc.clear_dso = dso;
        doc.qi_ret_obj = (IUnknown *)&res_obj;
        doc.throw_on_release = 1;
        DsoGetCtx gctx = { dso, NULL };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_dso_get, &gctx, &sn);
        dso->lpVtbl->Release(dso);
        CHECK(caught == 1 && sn.code == H15_EXC && doc.refs == 1 && res_obj.refs == 1,
              "DSO get_XMLDocument keep->release SEH unwind caught=%d doc.refs=%ld res.refs=%ld",
              caught, (long)doc.refs, (long)res_obj.refs);
    }
}

/* =========================================================================
 * 8. SIB-H15P6-10: Picture::SaveAsFile, IStream_Size, SHReadDataBlockList
 * ========================================================================= */
typedef struct ProtStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    void *prot_page;
    int read_step;
    IUnknown *drop_obj;
    const WCHAR *moniker_url;
} ProtStream;

static HRESULT WINAPI ps_qi(IStream *iface, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) { IStream_AddRef(iface); *ppv = iface; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((ProtStream *)iface)->refs); }
static ULONG WINAPI ps_release(IStream *iface) { return (ULONG)InterlockedDecrement(&((ProtStream *)iface)->refs); }
static HRESULT WINAPI ps_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    ProtStream *s = (ProtStream *)iface;
    if (s->moniker_url) {
        if (s->drop_obj) { IUnknown *t = s->drop_obj; s->drop_obj = NULL; IUnknown_Release(t); }
        DWORD url_cb = (DWORD)((lstrlenW(s->moniker_url) + 1) * sizeof(WCHAR));
        if (s->read_step == 0 && cb == sizeof(DWORD)) {
            memcpy(pv, &url_cb, sizeof(DWORD));
            if (pcbRead) *pcbRead = sizeof(DWORD);
            s->read_step = 1;
            return S_OK;
        }
        if (s->read_step == 1 && cb >= url_cb) {
            memcpy(pv, s->moniker_url, url_cb);
            if (pcbRead) *pcbRead = url_cb;
            s->read_step = 2;
            return S_OK;
        }
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    /* SHReadDataBlockList: step 0 = size(8), step 1 = sig(0x12345678), step 2 = size(0) + protect out page */
    if (s->read_step == 0 && cb == 4) {
        DWORD sz = 8;
        memcpy(pv, &sz, 4);
        if (pcbRead) *pcbRead = 4;
        s->read_step = 1;
        return S_OK;
    }
    if (s->read_step == 1 && cb == 4) {
        DWORD sig = 0x12345678u;
        memcpy(pv, &sig, 4);
        if (pcbRead) *pcbRead = 4;
        s->read_step = 2;
        return S_OK;
    }
    if (s->prot_page) make_ro(s->prot_page);
    if (cb >= 4) { DWORD z = 0; memcpy(pv, &z, 4); if (pcbRead) *pcbRead = 4; }
    else if (pcbRead) *pcbRead = 0;
    return S_OK;
}
static HRESULT WINAPI ps_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ProtStream *s = (ProtStream *)iface;
    (void)pv;
    if (s->prot_page) make_ro(s->prot_page);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ps_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)i; (void)d; (void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ps_setsize(IStream *i, ULARGE_INTEGER n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI ps_copyto(IStream *i, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ps_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI ps_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI ps_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ps_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ps_stat(IStream *iface, STATSTG *pstat, DWORD fl)
{
    ProtStream *s = (ProtStream *)iface;
    (void)fl;
    if (s->prot_page) make_ro(s->prot_page);
    memset(pstat, 0, sizeof(*pstat));
    pstat->cbSize.QuadPart = 1234;
    return S_OK;
}
static HRESULT WINAPI ps_clone(IStream *i, IStream **o) { (void)i; *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ps_vtbl = {
    ps_qi, ps_addref, ps_release, ps_read, ps_write, ps_seek, ps_setsize,
    ps_copyto, ps_commit, ps_revert, ps_lock, ps_unlock, ps_stat, ps_clone
};

static void test_oleaut_and_shlwapi_postcb(void)
{
    /* Picture::SaveAsFile */
    HBITMAP hbm = CreateBitmap(2, 2, 1, 32, NULL);
    CHECK(hbm != NULL, "CreateBitmap");
    if (hbm) {
        PICTDESC pd;
        memset(&pd, 0, sizeof(pd));
        pd.cbSizeofstruct = sizeof(pd);
        pd.picType = PICTYPE_BITMAP;
        pd.bmp.hbitmap = hbm;
        IPicture *pic = NULL;
        HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic);
        CHECK(SUCCEEDED(hr) && pic != NULL, "OleCreatePictureIndirect hr=0x%08lx", (unsigned long)hr);
        if (pic) {
            LONG *cb_page = (LONG *)alloc_prot_page();
            ProtStream stm = { &g_ps_vtbl, 1, cb_page, 0, NULL, NULL };
            hr = IPicture_SaveAsFile(pic, (IStream *)&stm, TRUE, cb_page);
            CHECK(hr == E_POINTER, "Picture::SaveAsFile RO pCbSize hr=0x%08lx", (unsigned long)hr);
            VirtualFree(cb_page, 0, MEM_RELEASE);
            IPicture_Release(pic);
        } else {
            DeleteObject(hbm);
        }
    }

    /* shlwapi!IStream_Size & SHReadDataBlockList */
    HMODULE hshl = LoadLibraryW(L"shlwapi.dll");
    CHECK(hshl != NULL, "LoadLibrary shlwapi");
    if (hshl) {
        typedef HRESULT (WINAPI *IStream_Size_t)(IStream *, ULARGE_INTEGER *);
        typedef HRESULT (WINAPI *SHReadDataBlockList_t)(IStream *, void **);
        IStream_Size_t pSize = (IStream_Size_t)GetProcAddress(hshl, "IStream_Size");
        SHReadDataBlockList_t pReadDbl = (SHReadDataBlockList_t)GetProcAddress(hshl, (LPCSTR)(ULONG_PTR)18);
        if (!pReadDbl) pReadDbl = (SHReadDataBlockList_t)GetProcAddress(hshl, "SHReadDataBlockList");

        if (pSize) {
            ULARGE_INTEGER *sz_page = (ULARGE_INTEGER *)alloc_prot_page();
            ProtStream stm = { &g_ps_vtbl, 1, sz_page, 0, NULL, NULL };
            HRESULT hr = pSize((IStream *)&stm, sz_page);
            CHECK(hr == E_POINTER, "IStream_Size RO size hr=0x%08lx", (unsigned long)hr);
            VirtualFree(sz_page, 0, MEM_RELEASE);
        }
        if (pReadDbl) {
            void **list_page = (void **)alloc_prot_page();
            *list_page = NULL;
            ProtStream stm = { &g_ps_vtbl, 1, list_page, 0, NULL, NULL };
            HRESULT hr = pReadDbl((IStream *)&stm, list_page);
            CHECK(hr == E_POINTER, "SHReadDataBlockList RO list hr=0x%08lx", (unsigned long)hr);
            VirtualFree(list_page, 0, MEM_RELEASE);
        }
        FreeLibrary(hshl);
    }
}

/* =========================================================================
 * 9. urlmon.cpp: SIB-H15P5-5 (UrlMoniker::Load SelfPin),
 *                SIB-H15P5-14 (AsyncBindCtxObj ctor AddRef SEH),
 *                SIB-H15P6-10 (CopyStgMedium, FindMediaTypeClass),
 *                SIB-H15P5-11 (RelativePathTo, CanonicalizeIUri, CreateAsyncBindCtxEx, RegisterBSC)
 * ========================================================================= */
typedef struct ProtUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    void *prot_page;
    int throw_on_addref;
} ProtUnk;

static HRESULT WINAPI pu_qi(IUnknown *iface, REFIID r, void **ppv)
{
    if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(iface); *ppv = iface; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pu_addref(IUnknown *iface)
{
    ProtUnk *u = (ProtUnk *)iface;
    if (u->throw_on_addref) RaiseException(H15_EXC, 0, 0, NULL);
    if (u->prot_page) make_ro(u->prot_page);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI pu_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((ProtUnk *)iface)->refs); }
static IUnknownVtbl g_pu_vtbl = { pu_qi, pu_addref, pu_release };

typedef struct ProtBindCtx {
    IBindCtxVtbl *lpVtbl;
    LONG refs;
    void *prot_page;
    int throw_on_addref;
    int prot_on_getparam;
    int prot_on_regparam;
} ProtBindCtx;

static HRESULT WINAPI pbc_qi(IBindCtx *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindCtx)) { IBindCtx_AddRef(i); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pbc_addref(IBindCtx *i)
{
    ProtBindCtx *b = (ProtBindCtx *)i;
    if (b->throw_on_addref) RaiseException(H15_EXC, 0, 0, NULL);
    if (b->prot_page && !b->prot_on_getparam && !b->prot_on_regparam) make_ro(b->prot_page);
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG WINAPI pbc_release(IBindCtx *i) { return (ULONG)InterlockedDecrement(&((ProtBindCtx *)i)->refs); }
static HRESULT WINAPI pbc_regobj(IBindCtx *i, IUnknown *u) { (void)i; (void)u; return S_OK; }
static HRESULT WINAPI pbc_revobj(IBindCtx *i, IUnknown *u) { (void)i; (void)u; return S_OK; }
static HRESULT WINAPI pbc_relobjs(IBindCtx *i) { (void)i; return S_OK; }
static HRESULT WINAPI pbc_setopts(IBindCtx *i, BIND_OPTS *o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI pbc_getopts(IBindCtx *i, BIND_OPTS *o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI pbc_rot(IBindCtx *i, IRunningObjectTable **r) { (void)i; *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pbc_regparam(IBindCtx *i, LPOLESTR k, IUnknown *u)
{
    ProtBindCtx *b = (ProtBindCtx *)i;
    (void)k; (void)u;
    if (b->prot_on_regparam && b->prot_page) make_ro(b->prot_page);
    return S_OK;
}
static HRESULT WINAPI pbc_getparam(IBindCtx *i, LPOLESTR k, IUnknown **u)
{
    ProtBindCtx *b = (ProtBindCtx *)i;
    (void)k;
    if (b->prot_on_getparam && b->prot_page) make_ro(b->prot_page);
    *u = NULL;
    return E_FAIL;
}
static HRESULT WINAPI pbc_enumparam(IBindCtx *i, IEnumString **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pbc_revparam(IBindCtx *i, LPOLESTR k) { (void)i; (void)k; return S_OK; }

static IBindCtxVtbl g_pbc_vtbl = {
    pbc_qi, pbc_addref, pbc_release,
    pbc_regobj, pbc_revobj, pbc_relobjs, pbc_setopts, pbc_getopts, pbc_rot,
    pbc_regparam, pbc_getparam, pbc_enumparam, pbc_revparam
};

typedef HRESULT (WINAPI *CreateAsyncBindCtxEx_t)(IBindCtx *, DWORD, IBindStatusCallback *, IEnumFORMATETC *, IBindCtx **, DWORD);
typedef struct AsyncBcCtx { CreateAsyncBindCtxEx_t fn; IBindCtx *in; IBindCtx *out; } AsyncBcCtx;
static void call_create_async_bc(void *arg)
{
    AsyncBcCtx *c = (AsyncBcCtx *)arg;
    c->fn(c->in, 0, NULL, NULL, &c->out, 0);
}

typedef struct MinBsc {
    IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
    int got_bindinfo;
    int got_stop;
} MinBsc;

static HRESULT WINAPI mb_qi(IBindStatusCallback *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback)) {
        IBindStatusCallback_AddRef(i); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(IBindStatusCallback *i) { return (ULONG)InterlockedIncrement(&((MinBsc *)i)->refs); }
static ULONG WINAPI mb_release(IBindStatusCallback *i) { return (ULONG)InterlockedDecrement(&((MinBsc *)i)->refs); }
static HRESULT WINAPI mb_onstart(IBindStatusCallback *i, DWORD r, IBinding *b) { (void)i; (void)r; (void)b; return S_OK; }
static HRESULT WINAPI mb_getprio(IBindStatusCallback *i, LONG *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mb_onlow(IBindStatusCallback *i, DWORD r) { (void)i; (void)r; return S_OK; }
static HRESULT WINAPI mb_onprog(IBindStatusCallback *i, ULONG p, ULONG pm, ULONG sc, LPCWSTR st) { (void)i; (void)p; (void)pm; (void)sc; (void)st; return S_OK; }
static HRESULT WINAPI mb_onstop(IBindStatusCallback *i, HRESULT hr, LPCWSTR e) { (void)hr; (void)e; ((MinBsc *)i)->got_stop++; return S_OK; }
static HRESULT WINAPI mb_getbi(IBindStatusCallback *i, DWORD *f, BINDINFO *bi) { (void)bi; ((MinBsc *)i)->got_bindinfo++; if (f) *f = 0; return S_OK; }
static HRESULT WINAPI mb_ondata(IBindStatusCallback *i, DWORD b, DWORD s, FORMATETC *fe, STGMEDIUM *sm) { (void)i; (void)b; (void)s; (void)fe; (void)sm; return S_OK; }
static HRESULT WINAPI mb_onobj(IBindStatusCallback *i, REFIID r, IUnknown *u) { (void)i; (void)r; (void)u; return S_OK; }

static IBindStatusCallbackVtbl g_mb_vtbl = {
    mb_qi, mb_addref, mb_release,
    mb_onstart, mb_getprio, mb_onlow, mb_onprog, mb_onstop, mb_getbi, mb_ondata, mb_onobj
};

static void test_urlmon_all(void)
{
    HMODULE hum = LoadLibraryW(L"urlmon.dll");
    CHECK(hum != NULL, "LoadLibrary urlmon");
    if (!hum) return;

    typedef HRESULT (WINAPI *CreateURLMonikerEx_t)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    typedef HRESULT (WINAPI *CopyStgMedium_t)(const STGMEDIUM *, STGMEDIUM *);
    typedef HRESULT (WINAPI *FindMediaTypeClass_t)(IBindCtx *, LPCSTR, CLSID *, DWORD);
    typedef HRESULT (WINAPI *RegisterMediaTypeClass_t)(IBindCtx *, UINT, const LPCSTR *, CLSID *, DWORD);
    typedef HRESULT (WINAPI *CoInternetCanonicalizeIUri_t)(void *, DWORD, void **);
    typedef HRESULT (WINAPI *RegisterBindStatusCallback_t)(IBindCtx *, IBindStatusCallback *, IBindStatusCallback **, DWORD);
    typedef HRESULT (WINAPI *CopyBindInfo_t)(const BINDINFO *, BINDINFO *);
    typedef HRESULT (WINAPI *URLOpenBlockingStreamW_t)(IUnknown *, LPCWSTR, IStream **, DWORD, IBindStatusCallback *);

    CreateURLMonikerEx_t pCreateMk = (CreateURLMonikerEx_t)GetProcAddress(hum, "CreateURLMonikerEx");
    CopyStgMedium_t pCopyStg = (CopyStgMedium_t)GetProcAddress(hum, "CopyStgMedium");
    FindMediaTypeClass_t pFindMt = (FindMediaTypeClass_t)GetProcAddress(hum, "FindMediaTypeClass");
    RegisterMediaTypeClass_t pRegMt = (RegisterMediaTypeClass_t)GetProcAddress(hum, "RegisterMediaTypeClass");
    CreateAsyncBindCtxEx_t pCreateAsyncBc = (CreateAsyncBindCtxEx_t)GetProcAddress(hum, "CreateAsyncBindCtxEx");
    CoInternetCanonicalizeIUri_t pCanonUri = (CoInternetCanonicalizeIUri_t)GetProcAddress(hum, "CoInternetCanonicalizeIUri");
    RegisterBindStatusCallback_t pRegBsc = (RegisterBindStatusCallback_t)GetProcAddress(hum, "RegisterBindStatusCallback");
    CopyBindInfo_t pCopyBi = (CopyBindInfo_t)GetProcAddress(hum, "CopyBindInfo");
    URLOpenBlockingStreamW_t pUrlOpen = (URLOpenBlockingStreamW_t)GetProcAddress(hum, "URLOpenBlockingStreamW");

    /* 1. SIB-H15P5-5: UrlMoniker::Load SelfPin (stream drops last ref on moniker) */
    if (pCreateMk) {
        IMoniker *mk = NULL;
        HRESULT hr = pCreateMk(NULL, L"http://example.com/a", &mk, 0);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateURLMonikerEx #1 hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            ProtStream stm = { &g_ps_vtbl, 1, NULL, 0, (IUnknown *)mk, L"http://example.com/b" };
            hr = IMoniker_Load(mk, (IStream *)&stm);
            CHECK(SUCCEEDED(hr) && stm.drop_obj == NULL, "UrlMoniker::Load SelfPin hr=0x%08lx", (unsigned long)hr);
        }

        /* 2. SIB-H15P5-11: UrlMoniker::RelativePathTo RO out-ptr + refcount rollback */
        mk = NULL;
        hr = pCreateMk(NULL, L"http://example.com/a", &mk, 0);
        if (SUCCEEDED(hr) && mk) {
            IMoniker **out_page = (IMoniker **)alloc_prot_page();
            ProtUnk other = { &g_pu_vtbl, 1, out_page, 0 };
            hr = IMoniker_RelativePathTo(mk, (IMoniker *)&other, out_page);
            CHECK(hr == E_POINTER && other.refs == 1,
                  "UrlMoniker::RelativePathTo RO out hr=0x%08lx refs=%ld", (unsigned long)hr, (long)other.refs);
            VirtualFree(out_page, 0, MEM_RELEASE);
            IMoniker_Release(mk);
        }
    }

    /* 3. SIB-H15P6-10: CopyStgMedium RO pstgmedDest + pUnkForRelease ref rollback */
    if (pCopyStg) {
        STGMEDIUM *dst_page = (STGMEDIUM *)alloc_prot_page();
        ProtUnk unk = { &g_pu_vtbl, 1, dst_page, 0 };
        STGMEDIUM src;
        memset(&src, 0, sizeof(src));
        src.tymed = TYMED_ISTREAM;
        src.pstm = NULL;
        src.pUnkForRelease = (IUnknown *)&unk;
        HRESULT hr = pCopyStg(&src, dst_page);
        CHECK(hr == E_POINTER && unk.refs == 1,
              "CopyStgMedium RO dst (pUnkForRelease) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)unk.refs);

        make_rw(dst_page);
        unk.refs = 1;
        memset(&src, 0, sizeof(src));
        src.tymed = TYMED_ISTREAM;
        src.pstm = (IStream *)&unk;
        src.pUnkForRelease = NULL;
        hr = pCopyStg(&src, dst_page);
        CHECK(hr == E_POINTER && unk.refs == 1,
              "CopyStgMedium RO dst (TYMED_ISTREAM) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)unk.refs);
        VirtualFree(dst_page, 0, MEM_RELEASE);
    }

    /* 4. SIB-H15P6-10: FindMediaTypeClass RO pclsID after pBC->GetObjectParam */
    if (pFindMt && pRegMt) {
        LPCSTR mt = "application/x-h15clna-test";
        CLSID clsid = kLibGuid;
        HRESULT hr = pRegMt(NULL, 1, &mt, &clsid, 0);
        CHECK(SUCCEEDED(hr), "RegisterMediaTypeClass hr=0x%08lx", (unsigned long)hr);

        CLSID *clsid_page = (CLSID *)alloc_prot_page();
        ProtBindCtx pbc = { &g_pbc_vtbl, 1, clsid_page, 0, 1, 0 };
        hr = pFindMt((IBindCtx *)&pbc, mt, clsid_page, 0);
        CHECK(hr == E_POINTER, "FindMediaTypeClass RO pclsID hr=0x%08lx", (unsigned long)hr);
        VirtualFree(clsid_page, 0, MEM_RELEASE);
    }

    /* 5. SIB-H15P5-14 & SIB-H15P5-11: CreateAsyncBindCtxEx SEH unwind + RO ppBC */
    if (pCreateAsyncBc) {
        ProtBindCtx pbc = { &g_pbc_vtbl, 1, NULL, 1, 0, 0 };
        AsyncBcCtx ctx = { pCreateAsyncBc, (IBindCtx *)&pbc, NULL };
        struct seh_node sn = { 0 };
        int caught = seh_call(call_create_async_bc, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H15_EXC && pbc.refs == 1 && ctx.out == NULL,
              "CreateAsyncBindCtxEx SEH unwind caught=%d code=0x%08lx refs=%ld", caught, (unsigned long)sn.code, (long)pbc.refs);

        IBindCtx **out_page = (IBindCtx **)alloc_prot_page();
        ProtBindCtx pbc2 = { &g_pbc_vtbl, 1, out_page, 0, 0, 0 };
        HRESULT hr = pCreateAsyncBc((IBindCtx *)&pbc2, 0, NULL, NULL, out_page, 0);
        CHECK(hr == E_POINTER && pbc2.refs == 1,
              "CreateAsyncBindCtxEx RO ppBC hr=0x%08lx refs=%ld", (unsigned long)hr, (long)pbc2.refs);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    /* 6. SIB-H15P5-11: CoInternetCanonicalizeIUri RO out + ref rollback */
    if (pCanonUri) {
        void **out_page = (void **)alloc_prot_page();
        ProtUnk fake_uri = { &g_pu_vtbl, 1, out_page, 0 };
        HRESULT hr = pCanonUri(&fake_uri, 0, out_page);
        CHECK(hr == E_POINTER && fake_uri.refs == 1,
              "CoInternetCanonicalizeIUri RO out hr=0x%08lx refs=%ld", (unsigned long)hr, (long)fake_uri.refs);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    /* 7. SIB-H15P5-11: RegisterBindStatusCallback RO ppBSCBPrev after RegisterObjectParam */
    if (pRegBsc) {
        IBindStatusCallback **prev_page = (IBindStatusCallback **)alloc_prot_page();
        ProtBindCtx pbc = { &g_pbc_vtbl, 1, prev_page, 0, 0, 1 };
        ProtUnk bsc = { &g_pu_vtbl, 1, NULL, 0 };
        HRESULT hr = pRegBsc((IBindCtx *)&pbc, (IBindStatusCallback *)&bsc, prev_page, 0);
        CHECK(hr == E_POINTER, "RegisterBindStatusCallback RO ppBSCBPrev hr=0x%08lx", (unsigned long)hr);
        VirtualFree(prev_page, 0, MEM_RELEASE);
    }

    /* 8. Review #1: CopyBindInfo RO pbiDest after pUnk->AddRef must roll back stgmedData + pUnk */
    if (pCopyBi) {
        BINDINFO *dst_bi = (BINDINFO *)alloc_prot_page();
        memset(dst_bi, 0, sizeof(*dst_bi));
        dst_bi->cbSize = sizeof(*dst_bi);

        ProtUnk med_rel = { &g_pu_vtbl, 1, NULL, 0 };
        ProtUnk bi_unk = { &g_pu_vtbl, 1, dst_bi, 0 };
        BINDINFO src_bi;
        memset(&src_bi, 0, sizeof(src_bi));
        src_bi.cbSize = sizeof(src_bi);
        src_bi.szExtraInfo = L"extra=1";
        src_bi.szCustomVerb = L"PATCH";
        src_bi.stgmedData.tymed = TYMED_ISTREAM;
        src_bi.stgmedData.pstm = NULL;
        src_bi.stgmedData.pUnkForRelease = (IUnknown *)&med_rel;
        src_bi.pUnk = (IUnknown *)&bi_unk;

        HRESULT hr = pCopyBi(&src_bi, dst_bi);
        CHECK(hr == E_POINTER && med_rel.refs == 1 && bi_unk.refs == 1,
              "CopyBindInfo RO pbiDest rollback hr=0x%08lx med_rel=%ld bi_unk=%ld",
              (unsigned long)hr, (long)med_rel.refs, (long)bi_unk.refs);
        VirtualFree(dst_bi, 0, MEM_RELEASE);
    }

    /* 9. Review #5: URLOpenBlockingStreamW with inner IBindStatusCallback exercises ProxyUrlBsc
     *    GetBindInfo/OnStartBinding/OnProgress/OnStopBinding SelfPin + tt_poke_copy */
    if (pUrlOpen) {
        MinBsc bsc = { &g_mb_vtbl, 1, 0, 0 };
        IStream *stm = NULL;
        HRESULT hr = pUrlOpen(NULL, L"about:blank", &stm, 0, (IBindStatusCallback *)&bsc);
        CHECK(SUCCEEDED(hr) && stm != NULL && bsc.got_bindinfo > 0 && bsc.got_stop > 0 && bsc.refs == 1,
              "URLOpenBlockingStreamW with BSC hr=0x%08lx bi=%d stop=%d refs=%ld",
              (unsigned long)hr, bsc.got_bindinfo, bsc.got_stop, (long)bsc.refs);
        if (stm) IStream_Release(stm);
    }

    FreeLibrary(hum);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_noaccess) {
        fprintf(stderr, "VirtualAlloc PAGE_NOACCESS failed\n");
        return 1;
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_typelib_release_and_byref();
    test_disp_typeinfo_byref();
    test_sax_typeinfo_release();
    test_vbscript_filter_byref();
    test_typelib_std_and_psoa();
    test_dso_control_selfpin_and_outptr();
    test_oleaut_and_shlwapi_postcb();
    test_urlmon_all();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H15_CLN_A_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H15_CLN_A_1440 OK (%d checks)\n", g_pass);
    return 0;
}
