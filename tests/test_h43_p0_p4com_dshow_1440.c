/*
 * Regression test for Bug Hunt 42+43 P0/P1 fixes across p4_com_classes.cpp, dshow_classes.cpp, mf_ext.cpp:
 *   - H43-UCS-03 [P0] (p4_com_classes.cpp): ADORecordset::GetRows detaches ctx->cell before
 *     tt_VariantClear so SEH inside VT_ARRAY|VT_UNKNOWN element Release() does not double-SafeArrayDestroy
 *     via ctx_undo, and drains ctx->snap back-to-front before disarming ctx_undo.
 *   - H43-UCS-02 [P1] (p4_com_classes.cpp): ADOParameters::_NewEnum drains snap/vars back-to-front
 *     before disarming undo (no SEH refcount leak), and SimpleEnumVariantObj::Next commits pCeltFetched
 *     before rgVar without RW->RO partial clobber.
 *   - H42-COM-07 [P0] (dshow_classes.cpp): WmpEnumConnectionPointsImpl::Next, WmpEnumConnectionsImpl::Next,
 *     and WmpEnumOleVerb::Next stage outputs locally, AddRef under UnwindUndo with back-to-front drain,
 *     pre-probe rgelt+pceltFetched, and roll back cleanly on RO/SEH failures.
 *   - H42-COM-13 [P1] (dshow_classes.cpp): MediaDetImpl::get_Filter boxes shared_ptr under UnwindUndo,
 *     calls com_addref_safe before writing *pVal via ds_poke with Release rollback, and checks failure.
 *   - H42-COM-12 [P1] (dshow_classes.cpp, mf_ext.cpp): DeviceMonikerImpl::Save, FileWriterPersistStream
 *     Save/Load, MediaDetImpl::scan_filter_streams (IAsyncReader::SyncRead), and
 *     MFStreamDescriptorProtectMediaType pass guest-low (< 2 GiB on i386) pointers into guest COM AppCalls.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <strmif.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stddef.h>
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

static int ptr_is_guest_low(const void *p)
{
#ifdef __x86_64__
    return p != NULL;
#else
    return p != NULL && ((uintptr_t)p < 0x80000000u);
#endif
}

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
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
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
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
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

/* ================================================================== GUIDs */
static const GUID kCLSID_ADORecordset  = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID kCLSID_ADOCommand    = { 0x00000507, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID kIID_ADOParameters   = { 0x0000050d, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID kIID_ADOParameter    = { 0x0000050c, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID kCLSID_DeviceMoniker = { 0x4315d437, 0x5b8c, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_FileWriter    = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd,0x21,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_MediaDet      = { 0x65bd0711, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID kIID_IMediaDet       = { 0x65bd0710, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID kCLSID_WMP           = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID kIID_IPersistStream  = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IParseDisplayName = { 0x0000011a, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISeqStream      = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };
static const GUID kIID_IFileSinkFilter = { 0xa2104830, 0x7c70, 0x11cf, { 0x8b,0xce,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID kIID_IBaseFilter     = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IPin            = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IEnumPins       = { 0x56a86892, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IAsyncReader    = { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IOleObject      = { 0x00000112, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kMF_SD_PROTECTED     = { 0x00af2181, 0xbdc2, 0x423c, { 0xab,0xca,0xf5,0x03,0x59,0x3b,0xc1,0x21 } };

/* ================================================================== IDispatch helper */
static HRESULT disp_invoke(IDispatch *d, const WCHAR *name, WORD flags,
                           VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    dp.rgvarg = args;
    dp.cArgs = nargs;
    DISPID put_id = DISPID_PROPERTYPUT;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        dp.cNamedArgs = 1;
        dp.rgdispidNamedArgs = &put_id;
    }
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, flags, &dp, res, NULL, NULL);
}

/* ================================================================== 1. H43-UCS-03: ADORecordset::GetRows */
typedef struct BombUnk {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    LONG raise_on_rel;
} BombUnk;

static HRESULT WINAPI bomb_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((BombUnk *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bomb_addref(void *self) { return InterlockedIncrement(&((BombUnk *)self)->refs); }
static ULONG WINAPI bomb_release(void *self)
{
    BombUnk *b = (BombUnk *)self;
    LONG c = InterlockedIncrement(&b->rel_calls);
    LONG r = InterlockedDecrement(&b->refs);
    if (b->raise_on_rel && c == b->raise_on_rel)
        RaiseException(0xE0430003u, 0, 0, NULL);
    return (ULONG)r;
}
static void *g_bomb_vtbl[3] = { (void *)bomb_qi, (void *)bomb_addref, (void *)bomb_release };

struct getrows_seh_arg {
    IDispatch *rs;
    VARIANT res;
    HRESULT hr;
};
static void getrows_seh_fn(void *arg)
{
    struct getrows_seh_arg *a = (struct getrows_seh_arg *)arg;
    a->hr = disp_invoke(a->rs, L"GetRows", DISPATCH_METHOD, NULL, 0, &a->res);
}

static void test_h43_ucs_03_getrows(void)
{
    IDispatch *rs = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&rs);
    CHECK(SUCCEEDED(hr) && rs != NULL, "CoCreateInstance ADORecordset hr=0x%lx", (unsigned long)hr);
    if (!rs) return;

    VARIANT flds_v; VariantInit(&flds_v);
    hr = disp_invoke(rs, L"Fields", DISPATCH_PROPERTYGET, NULL, 0, &flds_v);
    CHECK(SUCCEEDED(hr) && flds_v.vt == VT_DISPATCH && flds_v.pdispVal != NULL,
          "ADORecordset.Fields hr=0x%lx vt=%u", (unsigned long)hr, flds_v.vt);
    if (flds_v.vt != VT_DISPATCH || !flds_v.pdispVal) { IDispatch_Release(rs); return; }
    IDispatch *flds = flds_v.pdispVal;

    /* Fields.Append("col0", adVariant=12) — IDispatch args are in reverse order */
    VARIANT app_args[2];
    VariantInit(&app_args[0]); app_args[0].vt = VT_I4; app_args[0].lVal = 12; /* adVariant */
    VariantInit(&app_args[1]); app_args[1].vt = VT_BSTR; app_args[1].bstrVal = SysAllocString(L"col0");
    hr = disp_invoke(flds, L"Append", DISPATCH_METHOD, app_args, 2, NULL);
    VariantClear(&app_args[1]);
    CHECK(SUCCEEDED(hr), "Fields.Append hr=0x%lx", (unsigned long)hr);

    hr = disp_invoke(rs, L"Open", DISPATCH_METHOD, NULL, 0, NULL);
    CHECK(SUCCEEDED(hr), "Recordset.Open hr=0x%lx", (unsigned long)hr);

    hr = disp_invoke(rs, L"AddNew", DISPATCH_METHOD, NULL, 0, NULL);
    CHECK(SUCCEEDED(hr), "Recordset.AddNew hr=0x%lx", (unsigned long)hr);

    /* Get Field(0) */
    VARIANT idx_arg; VariantInit(&idx_arg); idx_arg.vt = VT_I4; idx_arg.lVal = 0;
    VARIANT fld_v; VariantInit(&fld_v);
    hr = disp_invoke(flds, L"Item", DISPATCH_PROPERTYGET, &idx_arg, 1, &fld_v);
    CHECK(SUCCEEDED(hr) && fld_v.vt == VT_DISPATCH && fld_v.pdispVal != NULL,
          "Fields.Item(0) hr=0x%lx", (unsigned long)hr);
    IDispatch *fld = (fld_v.vt == VT_DISPATCH) ? fld_v.pdispVal : NULL;

    /* Store VT_UNKNOWN objects in 2 rows (bomb0 in row 0, bomb1 in row 1) */
    BombUnk bomb0 = { g_bomb_vtbl, 1, 0, 0 };
    BombUnk bomb1 = { g_bomb_vtbl, 1, 0, 0 };
    VARIANT cell_v; VariantInit(&cell_v);
    cell_v.vt = VT_UNKNOWN;
    cell_v.punkVal = (IUnknown *)&bomb0;
    if (fld) {
        hr = disp_invoke(fld, L"Value", DISPATCH_PROPERTYPUT, &cell_v, 1, NULL);
        CHECK(SUCCEEDED(hr), "Field.Value row0 put VT_UNKNOWN hr=0x%lx", (unsigned long)hr);
    }
    hr = disp_invoke(rs, L"AddNew", DISPATCH_METHOD, NULL, 0, NULL);
    CHECK(SUCCEEDED(hr), "Recordset.AddNew row1 hr=0x%lx", (unsigned long)hr);
    cell_v.punkVal = (IUnknown *)&bomb1;
    if (fld) {
        hr = disp_invoke(fld, L"Value", DISPATCH_PROPERTYPUT, &cell_v, 1, NULL);
        CHECK(SUCCEEDED(hr), "Field.Value row1 put VT_UNKNOWN hr=0x%lx", (unsigned long)hr);
    }
    hr = disp_invoke(rs, L"MoveFirst", DISPATCH_METHOD, NULL, 0, NULL);
    CHECK(SUCCEEDED(hr), "Recordset.MoveFirst hr=0x%lx", (unsigned long)hr);

    LONG refs0_before = bomb0.refs;
    LONG refs1_before = bomb1.refs;
    CHECK(refs0_before >= 2 && refs1_before >= 2,
          "bomb refs after store b0=%ld b1=%ld (expected >=2)", refs0_before, refs1_before);

    /* Arm bomb1 to raise SEH on the VERY NEXT Release() (inside GetRows's tt_VariantClear(&tmp_cell)
     * after sa_put copies ctx->cell into the output SAFEARRAY).
     * With H43-UCS-03 fixed, ctx->cell is detached before tt_VariantClear so ctx_undo cannot
     * double-clear ctx->cell, and both sa_u and ctx_undo cleanly release row0 & row1 with 0 leaks! */
    bomb1.rel_calls = 0;
    bomb1.raise_on_rel = 1;

    struct getrows_seh_arg ga;
    ga.rs = rs;
    VariantInit(&ga.res);
    ga.hr = S_OK;
    struct seh_node sn = { 0, 0 };
    int caught = seh_run(getrows_seh_fn, &ga, &sn);
    CHECK(caught == 1 && sn.code == 0xE0430003u,
          "H43-UCS-03 GetRows SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(bomb0.refs == refs0_before && bomb1.refs == refs1_before,
          "H43-UCS-03 bomb refs after SEH unwind b0=%ld(%ld) b1=%ld(%ld)",
          bomb0.refs, refs0_before, bomb1.refs, refs1_before);

    /* Disarm bomb1, rewind, and verify normal GetRows succeeds and returns 2 rows cleanly */
    bomb1.raise_on_rel = 0;
    hr = disp_invoke(rs, L"MoveFirst", DISPATCH_METHOD, NULL, 0, NULL);
    CHECK(SUCCEEDED(hr), "Recordset.MoveFirst hr=0x%lx", (unsigned long)hr);
    VARIANT out_rows; VariantInit(&out_rows);
    hr = disp_invoke(rs, L"GetRows", DISPATCH_METHOD, NULL, 0, &out_rows);
    CHECK(SUCCEEDED(hr) && out_rows.vt == (VT_ARRAY | VT_VARIANT) && out_rows.parray != NULL,
          "H43-UCS-03 normal GetRows hr=0x%lx vt=0x%x", (unsigned long)hr, out_rows.vt);
    VariantClear(&out_rows);
    CHECK(bomb0.refs == refs0_before && bomb1.refs == refs1_before,
          "H43-UCS-03 bomb refs after normal GetRows+Clear b0=%ld(%ld) b1=%ld(%ld)",
          bomb0.refs, refs0_before, bomb1.refs, refs1_before);

    if (fld) IDispatch_Release(fld);
    IDispatch_Release(flds);
    IDispatch_Release(rs);
    /* Drop our own initial refs: both must reach exactly 0! */
    LONG final0 = (LONG)bomb_release(&bomb0);
    LONG final1 = (LONG)bomb_release(&bomb1);
    CHECK(final0 == 0 && final1 == 0,
          "H43-UCS-03 final bomb refs b0=%ld b1=%ld (expected 0, 0)", final0, final1);
}

/* ================================================================== 2. H43-UCS-02: ADOParameters::_NewEnum */
typedef struct ParametersVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *_NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Refresh)(void *);
    HRESULT (WINAPI *Append)(void *, IDispatch *);
    HRESULT (WINAPI *Delete)(void *, VARIANT);
    HRESULT (WINAPI *get_Item)(void *, VARIANT, void **);
} ParametersVtbl;
typedef struct ParametersIface { ParametersVtbl *lpVtbl; } ParametersIface;

typedef struct FakeParam {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    LONG raise_on_rel;
    ParametersIface *delete_from;
    LONG delete_idx;
} FakeParam;

static HRESULT WINAPI fp_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) || IsEqualGUID(riid, &kIID_ADOParameter)) {
        InterlockedIncrement(&((FakeParam *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fp_addref(void *self)
{
    FakeParam *p = (FakeParam *)self;
    ULONG r = (ULONG)InterlockedIncrement(&p->refs);
    if (p->delete_from) {
        ParametersIface *pf = p->delete_from;
        p->delete_from = NULL;
        VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = p->delete_idx;
        pf->lpVtbl->Delete(pf, idx);
        /* Now snap holds the last ComBoxNode ref on p; arm SEH on its drain Release()! */
        p->rel_calls = 0;
        p->raise_on_rel = 1;
    }
    return r;
}
static ULONG WINAPI fp_release(void *self)
{
    FakeParam *p = (FakeParam *)self;
    LONG c = InterlockedIncrement(&p->rel_calls);
    LONG r = InterlockedDecrement(&p->refs);
    if (p->raise_on_rel && c == p->raise_on_rel)
        RaiseException(0xE0430002u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fp_stub(void *self) { (void)self; return E_NOTIMPL; }
static void *g_fp_vtbl[7] = {
    (void *)fp_qi, (void *)fp_addref, (void *)fp_release,
    (void *)fp_stub, (void *)fp_stub, (void *)fp_stub, (void *)fp_stub
};

struct newenum_seh_arg {
    ParametersIface *params;
    IUnknown *out_u;
    HRESULT hr;
};
static void newenum_seh_fn(void *arg)
{
    struct newenum_seh_arg *a = (struct newenum_seh_arg *)arg;
    a->hr = a->params->lpVtbl->_NewEnum(a->params, &a->out_u);
}

static void test_h43_ucs_02_parameters_newenum(void)
{
    IDispatch *cmd = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ADOCommand, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&cmd);
    CHECK(SUCCEEDED(hr) && cmd != NULL, "CoCreateInstance ADOCommand hr=0x%lx", (unsigned long)hr);
    if (!cmd) return;

    VARIANT pv; VariantInit(&pv);
    hr = disp_invoke(cmd, L"Parameters", DISPATCH_PROPERTYGET, NULL, 0, &pv);
    CHECK(SUCCEEDED(hr) && pv.vt == VT_DISPATCH && pv.pdispVal != NULL,
          "ADOCommand.Parameters hr=0x%lx", (unsigned long)hr);
    ParametersIface *params = NULL;
    if (pv.vt == VT_DISPATCH && pv.pdispVal)
        hr = IDispatch_QueryInterface(pv.pdispVal, &kIID_ADOParameters, (void **)&params);
    VariantClear(&pv);
    CHECK(SUCCEEDED(hr) && params != NULL, "QI Parameters_ hr=0x%lx", (unsigned long)hr);
    if (!params) { IDispatch_Release(cmd); return; }

    FakeParam p0 = { g_fp_vtbl, 1, 0, 0, NULL, 0 };
    FakeParam p1 = { g_fp_vtbl, 1, 0, 0, NULL, 0 };
    hr = params->lpVtbl->Append(params, (IDispatch *)&p0);
    CHECK(SUCCEEDED(hr), "Parameters.Append(p0) hr=0x%lx", (unsigned long)hr);
    hr = params->lpVtbl->Append(params, (IDispatch *)&p1);
    CHECK(SUCCEEDED(hr), "Parameters.Append(p1) hr=0x%lx", (unsigned long)hr);

    /* Normal _NewEnum + IEnumVARIANT RO probe / rollback check */
    IUnknown *eu = NULL;
    hr = params->lpVtbl->_NewEnum(params, &eu);
    CHECK(SUCCEEDED(hr) && eu != NULL, "Parameters._NewEnum normal hr=0x%lx", (unsigned long)hr);
    if (eu) {
        IEnumVARIANT *ev = NULL;
        hr = IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev);
        CHECK(SUCCEEDED(hr) && ev != NULL, "QI IEnumVARIANT hr=0x%lx", (unsigned long)hr);
        if (ev) {
            BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD oldp = 0;
            VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
            VARIANT out_v[2]; VariantInit(&out_v[0]); VariantInit(&out_v[1]);
            ULONG got = 99;
            /* RO pCeltFetched: must fail E_POINTER without clobbering out_v or advancing cursor */
            hr = IEnumVARIANT_Next(ev, 2, out_v, (ULONG *)ro_page);
            CHECK(hr == E_POINTER && out_v[0].vt == VT_EMPTY && out_v[1].vt == VT_EMPTY,
                  "SimpleEnumVariantObj::Next RO fetched hr=0x%lx vt0=%u", (unsigned long)hr, out_v[0].vt);
            /* RO rgVar: must fail E_POINTER without leaving got != 0 or advancing cursor */
            hr = IEnumVARIANT_Next(ev, 2, (VARIANT *)ro_page, &got);
            CHECK(hr == E_POINTER, "SimpleEnumVariantObj::Next RO rgVar hr=0x%lx", (unsigned long)hr);
            /* Cursor must still be at 0: normal Next(2) fetches both items! */
            got = 0;
            hr = IEnumVARIANT_Next(ev, 2, out_v, &got);
            CHECK(hr == S_OK && got == 2 && out_v[0].vt == VT_DISPATCH && out_v[1].vt == VT_DISPATCH,
                  "SimpleEnumVariantObj::Next normal hr=0x%lx got=%lu", (unsigned long)hr, got);
            VariantClear(&out_v[0]);
            VariantClear(&out_v[1]);
            VirtualFree(ro_page, 0, MEM_RELEASE);
            IEnumVARIANT_Release(ev);
        }
        IUnknown_Release(eu);
    }

    /* Now test H43-UCS-02 SEH unwind during snap drain:
     * Delete p0 and p1 from items_ after _NewEnum snapshots them? No — during _NewEnum's drain_snap(),
     * snap holds a ref to each ComBoxNode, and if we instead trigger SEH inside p1's Release() when
     * snap is drained back-to-front (p1 first, then p0): if snap_undo had already been disarmed before
     * delete snap, en and p0's snap ref would LEAK!
     * To make p1's ComBoxNode hit refcount 0 during drain_snap(), we only need p1's Release() to be
     * called — wait: ComBoxNode::release() decrements the ComBoxNode refcount (shared with items_),
     * so we trigger SEH on the very first Release() of p1 by also testing Delete() OR by raising in
     * SimpleEnumVariantObj's Release when en_undo runs? Even better: raise on p1's AddRef() inside
     * _NewEnum's loop — wait: that tests unwind while vars holds p0!
     * Better yet: let's test BOTH!
     *  (a) p1 raises SEH inside _NewEnum's Release when o is PAGE_READONLY (en->Release() runs while
     *      everything else is cleaned up), AND
     *  (b) p0's refcount stays exact when p1 raises SEH inside _NewEnum's AddRef loop! */
    LONG p0_before = p0.refs;
    LONG p1_before = p1.refs;

    /* (a) Trigger SEH during en->Release() on PAGE_READONLY *o: p1.rel_calls=0, raise on 1st Release!
     * Inside _NewEnum, en->Release() destroys vars[1] (p1) -> raises SEH! */
    BYTE *ro_o = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_o, 4096, PAGE_READONLY, &oldp);
    hr = params->lpVtbl->_NewEnum(params, (IUnknown **)ro_o);
    CHECK(hr == E_POINTER && p0.refs == p0_before && p1.refs == p1_before,
          "ADOParameters::_NewEnum RO *o hr=0x%lx p0=%ld(%ld) p1=%ld(%ld)",
          (unsigned long)hr, p0.refs, p0_before, p1.refs, p1_before);
    VirtualFree(ro_o, 0, MEM_RELEASE);

    /* (b) H43-UCS-02 exact repro: during _NewEnum, p1::AddRef removes p1 from items_ so snap
     * holds the last ComBoxNode ref on p1, and arms p1::Release to raise SEH during drain_snap().
     * With H43-UCS-02 fixed (drain_snap under armed snap_undo + en_undo guarding SimpleEnumVariantObj),
     * SEH unwind releases en (dropping vars refs on p0 & p1) and snap[0] (p0) with ZERO leaks! */
    p1.delete_from = params;
    p1.delete_idx = 1;
    struct newenum_seh_arg na = { params, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_run(newenum_seh_fn, &na, &sn);
    CHECK(caught == 1 && sn.code == 0xE0430002u && na.out_u == NULL,
          "H43-UCS-02 _NewEnum drain_snap SEH caught=%d code=0x%lx out=%p",
          caught, (unsigned long)sn.code, (void *)na.out_u);
    /* p1 was deleted from items_ and en was unwound -> p1.refs must be 1 (only our local ref),
     * and p0.refs must equal p0_before (our local ref + items_[0], ZERO leaked en/snap refs)! */
    CHECK(p0.refs == p0_before && p1.refs == 1,
          "H43-UCS-02 post-SEH refs p0=%ld(exp %ld) p1=%ld(exp 1)", p0.refs, p0_before, p1.refs);
    p1.raise_on_rel = 0;

    params->lpVtbl->Release(params);
    IDispatch_Release(cmd);
    CHECK(p0.refs == 1 && p1.refs == 1,
          "H43-UCS-02 final p0.refs=%ld p1.refs=%ld (expected 1, 1)", p0.refs, p1.refs);
}

/* ================================================================== 3. H42-COM-07: WMP Enumerators */
typedef struct WmpSink {
    void **vtbl;
    LONG refs;
    LONG addref_calls;
    LONG raise_on_addref;
} WmpSink;

static HRESULT WINAPI ws_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    (void)riid;
    InterlockedIncrement(&((WmpSink *)self)->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI ws_addref(void *self)
{
    WmpSink *s = (WmpSink *)self;
    LONG c = InterlockedIncrement(&s->addref_calls);
    if (s->raise_on_addref && c == s->raise_on_addref)
        RaiseException(0xE0420007u, 0, 0, NULL);
    return InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ws_release(void *self) { return InterlockedDecrement(&((WmpSink *)self)->refs); }
static void *g_ws_vtbl[3] = { (void *)ws_qi, (void *)ws_addref, (void *)ws_release };

struct ec_next_arg {
    IEnumConnections *ec;
    CONNECTDATA out[2];
    ULONG got;
    HRESULT hr;
};
static void ec_next_fn(void *arg)
{
    struct ec_next_arg *a = (struct ec_next_arg *)arg;
    a->hr = IEnumConnections_Next(a->ec, 2, a->out, &a->got);
}

static void test_h42_com_07_wmp_enums(void)
{
    IConnectionPointContainer *cpc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WMP, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "CoCreateInstance WMP CPC hr=0x%lx", (unsigned long)hr);
    if (!cpc) return;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    /* 3a. WmpEnumConnectionPointsImpl::Next */
    IEnumConnectionPoints *ecp = NULL;
    hr = IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp);
    CHECK(SUCCEEDED(hr) && ecp != NULL, "WMP EnumConnectionPoints hr=0x%lx", (unsigned long)hr);
    if (ecp) {
        IConnectionPoint *cp = (IConnectionPoint *)(uintptr_t)0xdeadbeef;
        ULONG got = 77;
        /* RO rgelt: E_POINTER, got must NOT be clobbered before validation or stays 0, cursor untouched */
        hr = IEnumConnectionPoints_Next(ecp, 1, (IConnectionPoint **)ro_page, &got);
        CHECK(hr == E_POINTER, "WmpEnumConnectionPoints::Next RO rgelt hr=0x%lx", (unsigned long)hr);
        /* RO pcFetched: E_POINTER, cp untouched (no RW->RO clobber), cursor untouched */
        cp = NULL;
        hr = IEnumConnectionPoints_Next(ecp, 1, &cp, (ULONG *)ro_page);
        CHECK(hr == E_POINTER && cp == NULL,
              "WmpEnumConnectionPoints::Next RO pcFetched hr=0x%lx cp=%p", (unsigned long)hr, (void *)cp);
        /* Valid Next(1): cursor still at 0, succeeds */
        got = 0;
        hr = IEnumConnectionPoints_Next(ecp, 1, &cp, &got);
        CHECK(hr == S_OK && got == 1 && cp != NULL,
              "WmpEnumConnectionPoints::Next valid hr=0x%lx got=%lu cp=%p", (unsigned long)hr, got, (void *)cp);

        /* 3b. WmpEnumConnectionsImpl::Next — Advise 2 guest sinks, test RO pcFetched + SEH rollback */
        if (cp) {
            WmpSink s0 = { g_ws_vtbl, 1, 0, 0 };
            WmpSink s1 = { g_ws_vtbl, 1, 0, 0 };
            DWORD ck0 = 0, ck1 = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&s0, &ck0);
            CHECK(SUCCEEDED(hr) && ck0 != 0, "WmpCP Advise s0 hr=0x%lx", (unsigned long)hr);
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&s1, &ck1);
            CHECK(SUCCEEDED(hr) && ck1 != 0, "WmpCP Advise s1 hr=0x%lx", (unsigned long)hr);

            IEnumConnections *ec = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &ec);
            CHECK(SUCCEEDED(hr) && ec != NULL, "WmpCP EnumConnections hr=0x%lx", (unsigned long)hr);
            if (ec) {
                LONG s0_base = s0.refs, s1_base = s1.refs;
                CONNECTDATA cds[2];
                memset(cds, 0, sizeof(cds));
                /* RO pcFetched: E_POINTER, cds untouched, zero leaked refs, cursor untouched */
                hr = IEnumConnections_Next(ec, 2, cds, (ULONG *)ro_page);
                CHECK(hr == E_POINTER && cds[0].pUnk == NULL && cds[1].pUnk == NULL &&
                      s0.refs == s0_base && s1.refs == s1_base,
                      "WmpEnumConnections::Next RO pcFetched hr=0x%lx s0=%ld(%ld) s1=%ld(%ld)",
                      (unsigned long)hr, s0.refs, s0_base, s1.refs, s1_base);

                /* SEH inside s1::AddRef after s0::AddRef succeeded -> s0 MUST be released by UnwindUndo! */
                s1.addref_calls = 0;
                s1.raise_on_addref = 1;
                struct ec_next_arg ea;
                ea.ec = ec;
                memset(ea.out, 0, sizeof(ea.out));
                ea.got = 99;
                ea.hr = S_OK;
                struct seh_node sn = { 0, 0 };
                int caught = seh_run(ec_next_fn, &ea, &sn);
                CHECK(caught == 1 && sn.code == 0xE0420007u,
                      "WmpEnumConnections::Next SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(s0.refs == s0_base && s1.refs == s1_base && ea.out[0].pUnk == NULL,
                      "WmpEnumConnections::Next SEH rollback s0=%ld(%ld) s1=%ld(%ld) out0=%p",
                      s0.refs, s0_base, s1.refs, s1_base, (void *)ea.out[0].pUnk);

                /* Disarm SEH, Reset, and verify normal Next(2) succeeds */
                s1.raise_on_addref = 0;
                IEnumConnections_Reset(ec);
                ULONG ngot = 0;
                hr = IEnumConnections_Next(ec, 2, cds, &ngot);
                CHECK(hr == S_OK && ngot == 2 && cds[0].pUnk != NULL && cds[1].pUnk != NULL,
                      "WmpEnumConnections::Next valid hr=0x%lx got=%lu", (unsigned long)hr, ngot);
                for (ULONG i = 0; i < ngot; ++i)
                    if (cds[i].pUnk) IUnknown_Release(cds[i].pUnk);
                CHECK(s0.refs == s0_base && s1.refs == s1_base,
                      "WmpEnumConnections::Next refs balanced s0=%ld(%ld) s1=%ld(%ld)",
                      s0.refs, s0_base, s1.refs, s1_base);
                IEnumConnections_Release(ec);
            }
            if (ck0) IConnectionPoint_Unadvise(cp, ck0);
            if (ck1) IConnectionPoint_Unadvise(cp, ck1);
            CHECK(s0.refs == 1 && s1.refs == 1, "WmpSink final refs s0=%ld s1=%ld", s0.refs, s1.refs);
            IConnectionPoint_Release(cp);
        }
        IEnumConnectionPoints_Release(ecp);
    }

    /* 3c. WmpEnumOleVerb::Next */
    IOleObject *oo = NULL;
    hr = IConnectionPointContainer_QueryInterface(cpc, &kIID_IOleObject, (void **)&oo);
    CHECK(SUCCEEDED(hr) && oo != NULL, "WMP QI IOleObject hr=0x%lx", (unsigned long)hr);
    if (oo) {
        IEnumOLEVERB *eov = NULL;
        hr = IOleObject_EnumVerbs(oo, &eov);
        CHECK(SUCCEEDED(hr) && eov != NULL, "WMP EnumVerbs hr=0x%lx", (unsigned long)hr);
        if (eov) {
            OLEVERB ov[2]; memset(ov, 0, sizeof(ov));
            hr = IEnumOLEVERB_Next(eov, 2, ov, (ULONG *)ro_page);
            CHECK(hr == E_POINTER && ov[0].lpszVerbName == NULL,
                  "WmpEnumOleVerb::Next RO pcFetched hr=0x%lx", (unsigned long)hr);
            ULONG got = 0;
            hr = IEnumOLEVERB_Next(eov, 2, ov, &got);
            CHECK(hr == S_OK && got == 2 && ov[0].lpszVerbName != NULL && ov[1].lpszVerbName != NULL,
                  "WmpEnumOleVerb::Next valid hr=0x%lx got=%lu", (unsigned long)hr, got);
            for (ULONG i = 0; i < got; ++i) CoTaskMemFree(ov[i].lpszVerbName);
            IEnumOLEVERB_Release(eov);
        }
        IOleObject_Release(oo);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    IConnectionPointContainer_Release(cpc);
}

/* ================================================================== 4. H42-COM-13 + H42-COM-12: MediaDetImpl */
typedef struct IMediaDetVtbl_t {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *get_Filter)(void *, IUnknown **);
    HRESULT (WINAPI *put_Filter)(void *, IUnknown *);
} IMediaDetVtbl_t;
typedef struct IMediaDetIface_t { IMediaDetVtbl_t *lpVtbl; } IMediaDetIface_t;

typedef struct MockReaderPin MockReaderPin;
typedef struct MockFilter MockFilter;

struct MockReaderPin {
    void **pin_vtbl;
    void **rdr_vtbl;
    MockFilter *owner;
    int sync_read_called;
    int sync_read_ptr_low;
};
typedef struct MockEnumPins {
    void **vtbl;
    LONG refs;
    MockReaderPin *pin;
    int pos;
} MockEnumPins;
struct MockFilter {
    void **vtbl;
    LONG refs;
    LONG addref_calls;
    LONG raise_on_addref;
    MockReaderPin pin;
    MockEnumPins ep;
};

static HRESULT WINAPI mp_qi(void *self, REFIID riid, void **out)
{
    MockReaderPin *p = (MockReaderPin *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IPin)) {
        InterlockedIncrement(&p->owner->refs);
        *out = &p->pin_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IAsyncReader)) {
        InterlockedIncrement(&p->owner->refs);
        *out = &p->rdr_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(void *self) { return InterlockedIncrement(&((MockReaderPin *)self)->owner->refs); }
static ULONG WINAPI mp_release(void *self) { return InterlockedDecrement(&((MockReaderPin *)self)->owner->refs); }
static HRESULT WINAPI mp_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mp_qdir(void *self, PIN_DIRECTION *dir) { (void)self; if (!dir) return E_POINTER; *dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mp_enummt(void *self, IEnumMediaTypes **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }

static HRESULT WINAPI mr_qi(void *self, REFIID riid, void **out)
{
    MockReaderPin *p = (MockReaderPin *)((char *)self - offsetof(MockReaderPin, rdr_vtbl));
    return mp_qi(p, riid, out);
}
static ULONG WINAPI mr_addref(void *self)
{
    MockReaderPin *p = (MockReaderPin *)((char *)self - offsetof(MockReaderPin, rdr_vtbl));
    return InterlockedIncrement(&p->owner->refs);
}
static ULONG WINAPI mr_release(void *self)
{
    MockReaderPin *p = (MockReaderPin *)((char *)self - offsetof(MockReaderPin, rdr_vtbl));
    return InterlockedDecrement(&p->owner->refs);
}
static HRESULT WINAPI mr_sync_read(void *self, LONGLONG pos, LONG len, BYTE *buf)
{
    MockReaderPin *p = (MockReaderPin *)((char *)self - offsetof(MockReaderPin, rdr_vtbl));
    (void)pos;
    p->sync_read_called++;
    p->sync_read_ptr_low = ptr_is_guest_low(buf);
    if (buf && len > 0) memset(buf, 0, (size_t)len);
    return S_OK;
}
static HRESULT WINAPI mr_length(void *self, LONGLONG *total, LONGLONG *avail)
{
    (void)self;
    if (total) *total = 64;
    if (avail) *avail = 64;
    return S_OK;
}

static void *g_mp_vtbl[18] = {
    (void *)mp_qi, (void *)mp_addref, (void *)mp_release,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_qdir, (void *)mp_stub, (void *)mp_stub, (void *)mp_enummt,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub
};
static void *g_mr_vtbl[10] = {
    (void *)mr_qi, (void *)mr_addref, (void *)mr_release,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub,
    (void *)mr_sync_read, (void *)mr_length, (void *)mp_stub
};

static HRESULT WINAPI mep_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IEnumPins)) {
        InterlockedIncrement(&((MockEnumPins *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mep_addref(void *self) { return InterlockedIncrement(&((MockEnumPins *)self)->refs); }
static ULONG WINAPI mep_release(void *self) { return InterlockedDecrement(&((MockEnumPins *)self)->refs); }
static HRESULT WINAPI mep_next(void *self, ULONG c, IPin **out, ULONG *got)
{
    MockEnumPins *e = (MockEnumPins *)self;
    if (got) *got = 0;
    if (!out || c == 0) return E_POINTER;
    if (e->pos > 0) return S_FALSE;
    e->pos = 1;
    InterlockedIncrement(&e->pin->owner->refs);
    out[0] = (IPin *)&e->pin->pin_vtbl;
    if (got) *got = 1;
    return c == 1 ? S_OK : S_FALSE;
}
static void *g_mep_vtbl[7] = {
    (void *)mep_qi, (void *)mep_addref, (void *)mep_release,
    (void *)mep_next, (void *)mp_stub, (void *)mp_stub, (void *)mp_stub
};

static HRESULT WINAPI mf_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IBaseFilter)) {
        InterlockedIncrement(&((MockFilter *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(void *self)
{
    MockFilter *f = (MockFilter *)self;
    LONG c = InterlockedIncrement(&f->addref_calls);
    if (f->raise_on_addref && c == f->raise_on_addref)
        RaiseException(0xE0420013u, 0, 0, NULL);
    return InterlockedIncrement(&f->refs);
}
static ULONG WINAPI mf_release(void *self) { return InterlockedDecrement(&((MockFilter *)self)->refs); }
static HRESULT WINAPI mf_ok(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI mf_get_clsid(void *self, CLSID *clsid) { (void)self; if (clsid) memset(clsid, 0, sizeof(*clsid)); return S_OK; }
static HRESULT WINAPI mf_enum_pins(void *self, IEnumPins **pp)
{
    MockFilter *f = (MockFilter *)self;
    if (!pp) return E_POINTER;
    f->ep.pos = 0;
    InterlockedIncrement(&f->ep.refs);
    *pp = (IEnumPins *)&f->ep;
    return S_OK;
}
static HRESULT WINAPI mf_join(void *self, IFilterGraph *g, LPCWSTR name) { (void)self; (void)g; (void)name; return S_OK; }
static HRESULT WINAPI mf_qinfo(void *self, FILTER_INFO *info) { (void)self; if (info) memset(info, 0, sizeof(*info)); return S_OK; }
static void *g_mf_vtbl[14] = {
    (void *)mf_qi, (void *)mf_addref, (void *)mf_release,
    (void *)mf_get_clsid, (void *)mf_ok, (void *)mf_ok, (void *)mf_ok,
    (void *)mf_ok, (void *)mf_ok, (void *)mf_ok,
    (void *)mf_enum_pins, (void *)mp_stub, (void *)mf_qinfo, (void *)mf_join
};

struct getflt_seh_arg {
    IMediaDetIface_t *md;
    IUnknown *out;
    HRESULT hr;
};
static void getflt_seh_fn(void *arg)
{
    struct getflt_seh_arg *a = (struct getflt_seh_arg *)arg;
    a->hr = a->md->lpVtbl->get_Filter(a->md, &a->out);
}

static void test_h42_com_13_and_12_mediadet(void)
{
    IMediaDetIface_t *md = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaDet, (void **)&md);
    CHECK(SUCCEEDED(hr) && md != NULL, "CoCreateInstance MediaDet hr=0x%lx", (unsigned long)hr);
    if (!md) return;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    /* Empty filter: S_FALSE + NULL, RO -> E_POINTER */
    IUnknown *u = (IUnknown *)(uintptr_t)0xdeadbeef;
    hr = md->lpVtbl->get_Filter(md, &u);
    CHECK(hr == S_FALSE && u == NULL, "MediaDet empty get_Filter hr=0x%lx u=%p", (unsigned long)hr, (void *)u);
    hr = md->lpVtbl->get_Filter(md, (IUnknown **)ro_page);
    CHECK(hr == E_POINTER, "MediaDet empty get_Filter RO hr=0x%lx", (unsigned long)hr);

    MockFilter flt;
    memset(&flt, 0, sizeof(flt));
    flt.vtbl = g_mf_vtbl;
    flt.refs = 1;
    flt.pin.pin_vtbl = g_mp_vtbl;
    flt.pin.rdr_vtbl = g_mr_vtbl;
    flt.pin.owner = &flt;
    flt.ep.vtbl = g_mep_vtbl;
    flt.ep.refs = 1;
    flt.ep.pin = &flt.pin;

    hr = md->lpVtbl->put_Filter(md, (IUnknown *)&flt);
    CHECK(SUCCEEDED(hr), "MediaDet put_Filter hr=0x%lx", (unsigned long)hr);
    /* H42-COM-12: scan_filter_streams must pass guest-low (<2 GiB on i386) buffer into SyncRead */
    CHECK(flt.pin.sync_read_called >= 1 && flt.pin.sync_read_ptr_low == 1,
          "H42-COM-12 MediaDet SyncRead called=%d ptr_low=%d",
          flt.pin.sync_read_called, flt.pin.sync_read_ptr_low);

    /* H42-COM-13a: RO pVal returns E_POINTER without leaking refcount */
    LONG refs_base = flt.refs;
    hr = md->lpVtbl->get_Filter(md, (IUnknown **)ro_page);
    CHECK(hr == E_POINTER && flt.refs == refs_base,
          "H42-COM-13 get_Filter RO hr=0x%lx refs=%ld(%ld)", (unsigned long)hr, flt.refs, refs_base);

    /* H42-COM-13b: SEH in AddRef must NOT write *pVal and must NOT leak boxed shared_ptr! */
    flt.addref_calls = 0;
    flt.raise_on_addref = 1;
    struct getflt_seh_arg ga = { md, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_run(getflt_seh_fn, &ga, &sn);
    CHECK(caught == 1 && sn.code == 0xE0420013u && ga.out == NULL,
          "H42-COM-13 get_Filter SEH caught=%d code=0x%lx out=%p", caught, (unsigned long)sn.code, (void *)ga.out);
    flt.raise_on_addref = 0;

    /* H42-COM-13c: Normal get_Filter succeeds and balances refcount */
    u = NULL;
    hr = md->lpVtbl->get_Filter(md, &u);
    CHECK(hr == S_OK && u == (IUnknown *)&flt && flt.refs == refs_base + 1,
          "H42-COM-13 get_Filter normal hr=0x%lx u=%p refs=%ld(%ld)",
          (unsigned long)hr, (void *)u, flt.refs, refs_base + 1);
    if (u) IUnknown_Release(u);
    CHECK(flt.refs == refs_base, "H42-COM-13 refs after Release=%ld(%ld)", flt.refs, refs_base);

    md->lpVtbl->Release(md);
    /* If shared_ptr leaked during SEH unwind above, flt.refs would still be > 1 here! */
    CHECK(flt.refs == 1, "H42-COM-13 final flt.refs=%ld (expected 1, zero shared_ptr leak)", flt.refs);
    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== 5. H42-COM-12: DeviceMoniker, FileWriter, mf_ext */
typedef struct LowCheckStream {
    void **vtbl;
    LONG refs;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    int write_calls;
    int read_calls;
    int all_write_low;
    int all_read_low;
} LowCheckStream;

static HRESULT WINAPI lcs_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISeqStream)) {
        InterlockedIncrement(&((LowCheckStream *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lcs_addref(void *self) { return InterlockedIncrement(&((LowCheckStream *)self)->refs); }
static ULONG WINAPI lcs_release(void *self) { return InterlockedDecrement(&((LowCheckStream *)self)->refs); }
static HRESULT WINAPI lcs_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    LowCheckStream *s = (LowCheckStream *)self;
    s->read_calls++;
    if (!ptr_is_guest_low(pv)) s->all_read_low = 0;
    ULONG rem = s->pos < s->len ? s->len - s->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take > 0) { memcpy(pv, s->buf + s->pos, take); s->pos += take; }
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI lcs_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    LowCheckStream *s = (LowCheckStream *)self;
    s->write_calls++;
    if (!ptr_is_guest_low(pv)) s->all_write_low = 0;
    ULONG space = (ULONG)sizeof(s->buf) - s->len;
    ULONG take = cb < space ? cb : space;
    if (take > 0) { memcpy(s->buf + s->len, pv, take); s->len += take; }
    if (pcbWritten) *pcbWritten = take;
    return take == cb ? S_OK : E_FAIL;
}
static void *g_lcs_vtbl[5] = {
    (void *)lcs_qi, (void *)lcs_addref, (void *)lcs_release, (void *)lcs_read, (void *)lcs_write
};

typedef struct MockSD {
    void **vtbl;
    LONG refs;
    int set_u32_called;
    int guid_low;
    int guid_match;
    UINT32 val_got;
} MockSD;

static HRESULT WINAPI msd_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) { InterlockedIncrement(&((MockSD *)self)->refs); *out = self; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msd_addref(void *self) { return InterlockedIncrement(&((MockSD *)self)->refs); }
static ULONG WINAPI msd_release(void *self) { return InterlockedDecrement(&((MockSD *)self)->refs); }
static HRESULT WINAPI msd_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI msd_set_u32(void *self, REFGUID key, UINT32 val)
{
    MockSD *m = (MockSD *)self;
    m->set_u32_called++;
    m->guid_low = ptr_is_guest_low(key);
    m->guid_match = (key != NULL && IsEqualGUID(key, &kMF_SD_PROTECTED)) ? 1 : 0;
    m->val_got = val;
    return S_OK;
}
static void *g_msd_vtbl[28];

typedef HRESULT (WINAPI *pfn_MFStreamDescriptorProtectMediaType)(void *, BOOL);

static void test_h42_com_12_guest_low_ptrs(void)
{
    /* 5a. DeviceMonikerImpl::Save */
    IParseDisplayName *pdn = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IParseDisplayName, (void **)&pdn);
    CHECK(SUCCEEDED(hr) && pdn != NULL, "CoCreateInstance DeviceMoniker hr=0x%lx", (unsigned long)hr);
    if (pdn) {
        IMoniker *mk = NULL;
        ULONG eaten = 0;
        const WCHAR *disp = L"@device:sw:{083863F1-70DE-11D0-BD40-00A0C911CE86}\\h42_com12_test";
        hr = IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)disp, &eaten, &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "DeviceMoniker ParseDisplayName hr=0x%lx", (unsigned long)hr);
        if (mk) {
            IPersistStream *ps = NULL;
            hr = IMoniker_QueryInterface(mk, &kIID_IPersistStream, (void **)&ps);
            CHECK(SUCCEEDED(hr) && ps != NULL, "DeviceMoniker QI IPersistStream hr=0x%lx", (unsigned long)hr);
            if (ps) {
                LowCheckStream lcs;
                memset(&lcs, 0, sizeof(lcs));
                lcs.vtbl = g_lcs_vtbl;
                lcs.refs = 1;
                lcs.all_write_low = 1;
                lcs.all_read_low = 1;
                hr = IPersistStream_Save(ps, (IStream *)&lcs, TRUE);
                CHECK(SUCCEEDED(hr) && lcs.write_calls >= 1 && lcs.all_write_low == 1,
                      "H42-COM-12 DeviceMoniker::Save hr=0x%lx calls=%d low=%d",
                      (unsigned long)hr, lcs.write_calls, lcs.all_write_low);
                CHECK(lcs.len == (wcslen(disp) + 1) * sizeof(WCHAR) &&
                      memcmp(lcs.buf, disp, lcs.len) == 0,
                      "H42-COM-12 DeviceMoniker::Save bytes len=%lu", lcs.len);
                IPersistStream_Release(ps);
            }
            IMoniker_Release(mk);
        }
        IParseDisplayName_Release(pdn);
    }

    /* 5b. FileWriterPersistStream::Save & Load */
    IFileSinkFilter *fsf = NULL;
    hr = CoCreateInstance(&kCLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSinkFilter, (void **)&fsf);
    CHECK(SUCCEEDED(hr) && fsf != NULL, "CoCreateInstance FileWriter hr=0x%lx", (unsigned long)hr);
    if (fsf) {
        const WCHAR *fname = L"C:\\h42_com12_filewriter_roundtrip.avi";
        hr = IFileSinkFilter_SetFileName(fsf, fname, NULL);
        CHECK(SUCCEEDED(hr), "FileWriter SetFileName hr=0x%lx", (unsigned long)hr);
        IPersistStream *ps = NULL;
        hr = IFileSinkFilter_QueryInterface(fsf, &kIID_IPersistStream, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "FileWriter QI IPersistStream hr=0x%lx", (unsigned long)hr);
        if (ps) {
            LowCheckStream lcs;
            memset(&lcs, 0, sizeof(lcs));
            lcs.vtbl = g_lcs_vtbl;
            lcs.refs = 1;
            lcs.all_write_low = 1;
            lcs.all_read_low = 1;
            hr = IPersistStream_Save(ps, (IStream *)&lcs, TRUE);
            CHECK(SUCCEEDED(hr) && lcs.write_calls >= 2 && lcs.all_write_low == 1,
                  "H42-COM-12 FileWriter::Save hr=0x%lx calls=%d low=%d",
                  (unsigned long)hr, lcs.write_calls, lcs.all_write_low);

            IFileSinkFilter *fsf2 = NULL;
            hr = CoCreateInstance(&kCLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSinkFilter, (void **)&fsf2);
            if (SUCCEEDED(hr) && fsf2) {
                IPersistStream *ps2 = NULL;
                hr = IFileSinkFilter_QueryInterface(fsf2, &kIID_IPersistStream, (void **)&ps2);
                if (SUCCEEDED(hr) && ps2) {
                    lcs.pos = 0;
                    hr = IPersistStream_Load(ps2, (IStream *)&lcs);
                    CHECK(SUCCEEDED(hr) && lcs.read_calls >= 2 && lcs.all_read_low == 1,
                          "H42-COM-12 FileWriter::Load hr=0x%lx calls=%d low=%d",
                          (unsigned long)hr, lcs.read_calls, lcs.all_read_low);
                    LPOLESTR got_name = NULL;
                    hr = IFileSinkFilter_GetCurFile(fsf2, &got_name, NULL);
                    CHECK(SUCCEEDED(hr) && got_name != NULL && wcscmp(got_name, fname) == 0,
                          "H42-COM-12 FileWriter round-trip name hr=0x%lx", (unsigned long)hr);
                    if (got_name) CoTaskMemFree(got_name);
                    IPersistStream_Release(ps2);
                }
                IFileSinkFilter_Release(fsf2);
            }
            IPersistStream_Release(ps);
        }
        IFileSinkFilter_Release(fsf);
    }

    /* 5c. mf_ext: MFStreamDescriptorProtectMediaType passes StackGuid(MF_SD_PROTECTED) */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll)");
    if (hmf) {
        pfn_MFStreamDescriptorProtectMediaType fn =
            (pfn_MFStreamDescriptorProtectMediaType)GetProcAddress(hmf, "MFStreamDescriptorProtectMediaType");
        CHECK(fn != NULL, "GetProcAddress(MFStreamDescriptorProtectMediaType)");
        if (fn) {
            for (int i = 0; i < 28; ++i) g_msd_vtbl[i] = (void *)msd_stub;
            g_msd_vtbl[0] = (void *)msd_qi;
            g_msd_vtbl[1] = (void *)msd_addref;
            g_msd_vtbl[2] = (void *)msd_release;
            g_msd_vtbl[21] = (void *)msd_set_u32; /* IMFAttributes::SetUINT32 is vtable slot 21 */
            MockSD msd;
            memset(&msd, 0, sizeof(msd));
            msd.vtbl = g_msd_vtbl;
            msd.refs = 1;
            hr = fn(&msd, TRUE);
            CHECK(hr == S_OK && msd.set_u32_called == 1 && msd.guid_low == 1 &&
                  msd.guid_match == 1 && msd.val_got == 1,
                  "H42-COM-12 MFStreamDescriptorProtectMediaType hr=0x%lx called=%d low=%d match=%d val=%u",
                  (unsigned long)hr, msd.set_u32_called, msd.guid_low, msd.guid_match, msd.val_got);
        }
        FreeLibrary(hmf);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_h43_ucs_03_getrows();
    test_h43_ucs_02_parameters_newenum();
    test_h42_com_07_wmp_enums();
    test_h42_com_13_and_12_mediadet();
    test_h42_com_12_guest_low_ptrs();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H43_P0_P4COM_DSHOW_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H43_P0_P4COM_DSHOW_1440 OK (%d checks)\n", g_checks);
    return 0;
}
