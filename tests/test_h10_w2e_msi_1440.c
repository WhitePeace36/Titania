/*
 * Hunt-10 Wave 2E regression tests (H10S-4 [oleaut32/msi], H10S-6, H10S-8 [msi_product]):
 *   - H10S-4 (oleaut32_ext.cpp):
 *       * Sparse-vtable guest ITypeInfo registered via AddRefTypeInfo -> AddImplType /
 *         GetRefTypeInfo / CtlScaledTypeInfo::GetTypeAttr & GetFuncDesc.
 *       * Read-only PAGE_READONLY TYPEATTR / FUNCDESC and unmapped TYPEATTR* returned through
 *         CtlScaledTypeInfo::GetTypeAttr / GetFuncDesc never fault.
 *       * Corrupt vtable on external ITypeInfo after AddRefTypeInfo never faults in
 *         AddImplType, GetRefTypeInfo, CtlScaledTypeInfo, or Release.
 *       * ctl_td_layout unwind safety: 20 SEH/longjmp unwinds out of guest GetTypeAttr do not
 *         permanently leak thread-local alias_depth.
 *   - H10S-6 (oleaut32_ext.cpp):
 *       * Unprobed PAGE_NOACCESS string/GUID pointers in CreateTypeLib2 / CreateTypeInfo /
 *         SetName / SetDocString / SetHelpFileName / SetHelpStringDll / DeleteTypeInfo /
 *         SetGuid / ICreateTypeInfo2 setters return COM error cleanly (no fault under lock).
 *       * SaveAllChanges round-trips cleanly after dropping lib lock before disk I/O.
 *   - H10S-4 (oleaut32_record.cpp):
 *       * GetRecordInfoFromTypeInfo, IRecordInfo::IsMatchingType, and tt_record_fits (via
 *         PutField on a nested VT_RECORD) reject PAGE_NOACCESS and corrupt vtables cleanly,
 *         while accepting a sparse-vtable mock IRecordInfo (slots 0..2, 6, 8 only).
 *   - H10S-4 (oleaut32_typelib.cpp):
 *       * DispGetIDsOfNames / DispInvoke / CreateStdDispatch reject PAGE_NOACCESS and accept
 *         a sparse-vtable ITypeInfo (slots 0..2, 10, 11 only).
 *       * ITypeInfo::Invoke (IFont::IsEqual) rejects PAGE_NOACCESS VT_UNKNOWN in coerce().
 *   - H10S-4 (msi_package.cpp):
 *       * run_script_ca handles corrupt IActiveScript, corrupt IActiveScriptParse, and corrupt
 *         IDispatch cleanly without crashing, and succeeds with sparse-vtable mocks.
 *   - H10S-8 (msi_product.cpp, mode "icon_enospc"):
 *       * register_product icon extraction onto a full tmpfs (ENOSPC) never truncates an
 *         existing icon, never leaves behind a partial new icon or .tt-tmp.* file, and still
 *         writes icons that fit.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <oleauto.h>
#include <msi.h>
#include <msiquery.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *g_noaccess = NULL;

/* =========================================================================
 * Helper: sparse mock ITypeInfo for oleaut32_ext & oleaut32_typelib
 * ========================================================================= */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int mode; /* 0=normal iface, 1=readonly TYPEATTR, 2=unmapped TYPEATTR, 3=longjmp, 4=alias value */
    TYPEATTR ta;
    TYPEATTR *ro_ta;
    FUNCDESC *ro_fd;
    int invoke_calls;
} SparseTypeInfo;

static jmp_buf g_alias_jb;
static const GUID GUID_SPARSE_IFACE = { 0x14401001, 0x2e00, 0x4a01, { 0x81, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14, 0x40 } };
static const GUID GUID_INNER_REC    = { 0x14401002, 0x2e00, 0x4a02, { 0x81, 0x02, 0x00, 0x00, 0x00, 0x00, 0x14, 0x40 } };
static const GUID GUID_OUTER_REC    = { 0x14401003, 0x2e00, 0x4a03, { 0x81, 0x03, 0x00, 0x00, 0x00, 0x00, 0x14, 0x40 } };
static const GUID GUID_TEST_LIB     = { 0x14401004, 0x2e00, 0x4a04, { 0x81, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14, 0x40 } };

static HRESULT WINAPI sti_qi(ITypeInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITypeInfo)) {
        *out = self;
        InterlockedIncrement(&((SparseTypeInfo *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sti_addref(ITypeInfo *self)
{
    return (ULONG)InterlockedIncrement(&((SparseTypeInfo *)self)->refs);
}
static ULONG WINAPI sti_release(ITypeInfo *self)
{
    return (ULONG)InterlockedDecrement(&((SparseTypeInfo *)self)->refs);
}
static HRESULT WINAPI sti_get_type_attr(ITypeInfo *self, TYPEATTR **out)
{
    SparseTypeInfo *s = (SparseTypeInfo *)self;
    if (!out) return E_INVALIDARG;
    if (s->mode == 1) { *out = s->ro_ta; return S_OK; }
    if (s->mode == 2) { *out = (TYPEATTR *)g_noaccess; return S_OK; }
    if (s->mode == 3) { longjmp(g_alias_jb, 1); }
    *out = &s->ta;
    return S_OK;
}
static HRESULT WINAPI sti_get_func_desc(ITypeInfo *self, UINT idx, FUNCDESC **out)
{
    SparseTypeInfo *s = (SparseTypeInfo *)self;
    (void)idx;
    if (!out) return E_INVALIDARG;
    *out = s->ro_fd;
    return S_OK;
}
static HRESULT WINAPI sti_get_ids(ITypeInfo *self, LPOLESTR *names, UINT c, MEMBERID *ids)
{
    (void)self; (void)names;
    for (UINT i = 0; i < c; i++) ids[i] = (MEMBERID)(100 + i);
    return S_OK;
}
static HRESULT WINAPI sti_invoke(ITypeInfo *self, PVOID inst, MEMBERID id, WORD flags,
                                 DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    SparseTypeInfo *s = (SparseTypeInfo *)self;
    (void)inst; (void)id; (void)flags; (void)dp; (void)ei; (void)argerr;
    s->invoke_calls++;
    if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = 777; }
    return S_OK;
}
static HRESULT WINAPI sti_get_containing_tl(ITypeInfo *self, ITypeLib **tl, UINT *idx)
{
    (void)self;
    if (tl) *tl = NULL;
    if (idx) *idx = 0;
    return E_NOTIMPL;
}
static void WINAPI sti_release_type_attr(ITypeInfo *self, TYPEATTR *a) { (void)self; (void)a; }
static void WINAPI sti_release_func_desc(ITypeInfo *self, FUNCDESC *f) { (void)self; (void)f; }

static void *g_sti_sparse_vtbl[22];
static void *g_sti_disp_vtbl[22];

static void init_sti_vtbls(void)
{
    memset(g_sti_sparse_vtbl, 0, sizeof g_sti_sparse_vtbl);
    g_sti_sparse_vtbl[0]  = (void *)sti_qi;
    g_sti_sparse_vtbl[1]  = (void *)sti_addref;
    g_sti_sparse_vtbl[2]  = (void *)sti_release;
    g_sti_sparse_vtbl[3]  = (void *)sti_get_type_attr;
    g_sti_sparse_vtbl[5]  = (void *)sti_get_func_desc;
    g_sti_sparse_vtbl[18] = (void *)sti_get_containing_tl;
    g_sti_sparse_vtbl[19] = (void *)sti_release_type_attr;
    g_sti_sparse_vtbl[20] = (void *)sti_release_func_desc;

    memset(g_sti_disp_vtbl, 0, sizeof g_sti_disp_vtbl);
    g_sti_disp_vtbl[0]  = (void *)sti_qi;
    g_sti_disp_vtbl[1]  = (void *)sti_addref;
    g_sti_disp_vtbl[2]  = (void *)sti_release;
    g_sti_disp_vtbl[10] = (void *)sti_get_ids;
    g_sti_disp_vtbl[11] = (void *)sti_invoke;
}

static void test_h10s4_oleaut_ext(void)
{
    /* Prepare read-only TYPEATTR and FUNCDESC pages */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return;
    TYPEATTR *ro_ta = (TYPEATTR *)ro_page;
    memset(ro_ta, 0, sizeof *ro_ta);
    ro_ta->guid = GUID_SPARSE_IFACE;
    ro_ta->typekind = TKIND_INTERFACE;
    ro_ta->cbSizeInstance = sizeof(void *);
    ro_ta->cbSizeVft = (WORD)(3 * sizeof(void *));
    ro_ta->cbAlignment = 4;

    FUNCDESC *ro_fd = (FUNCDESC *)((BYTE *)ro_page + 512);
    memset(ro_fd, 0, sizeof *ro_fd);
    ro_fd->oVft = (SHORT)(3 * sizeof(void *));

    DWORD old_prot = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect ro_page");

    SparseTypeInfo mock;
    memset(&mock, 0, sizeof mock);
    mock.lpVtbl = g_sti_sparse_vtbl;
    mock.refs = 1;
    mock.mode = 0;
    mock.ta = *ro_ta;
    mock.ro_ta = ro_ta;
    mock.ro_fd = ro_fd;

    /* Use cross-bitness SYSKIND so CreateTypeInfoView::GetRefTypeInfo wraps in CtlScaledTypeInfo */
    SYSKIND cross_sk = (sizeof(void *) == 8) ? SYS_WIN32 : SYS_WIN64;
    WCHAR tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tlb_path);
    wcscat(tlb_path, L"h10_w2e_ext_cross.tlb");
    DeleteFileW(tlb_path);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(cross_sk, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl, "CreateTypeLib2 cross_sk: %#lx", hr);
    if (!ctl) { VirtualFree(ro_page, 0, MEM_RELEASE); return; }

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IDerived", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti, "CreateTypeInfo IDerived: %#lx", hr);

    /* 1. Sparse mock ITypeInfo works with AddRefTypeInfo & AddImplType */
    HREFTYPE href = 0;
    hr = ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&mock, &href);
    CHECK(hr == S_OK, "AddRefTypeInfo(sparse mock): %#lx", hr);
    hr = ICreateTypeInfo_AddImplType(cti, 0, href);
    CHECK(hr == S_OK, "AddImplType(sparse mock): %#lx", hr);

    /* 2. CtlScaledTypeInfo::GetTypeAttr & GetFuncDesc with PAGE_READONLY / unmapped outputs */
    ITypeInfo *view = NULL;
    hr = ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&view);
    CHECK(hr == S_OK && view, "QI ITypeInfo view: %#lx", hr);

    ITypeInfo *scaled = NULL;
    hr = ITypeInfo_GetRefTypeInfo(view, href, &scaled);
    CHECK(hr == S_OK && scaled, "GetRefTypeInfo(scaled): %#lx", hr);
    if (scaled) {
        /* Read-only TYPEATTR must not SIGSEGV when CtlScaledTypeInfo tries to scale it */
        mock.mode = 1;
        TYPEATTR *ta = NULL;
        hr = ITypeInfo_GetTypeAttr(scaled, &ta);
        CHECK(hr == S_OK && ta == ro_ta, "CtlScaledTypeInfo::GetTypeAttr(ro_ta): hr=%#lx ta=%p", hr, ta);
        if (ta) ITypeInfo_ReleaseTypeAttr(scaled, ta);

        /* Unmapped TYPEATTR* must return error, not SIGSEGV */
        mock.mode = 2;
        ta = NULL;
        hr = ITypeInfo_GetTypeAttr(scaled, &ta);
        CHECK(FAILED(hr), "CtlScaledTypeInfo::GetTypeAttr(unmapped): hr=%#lx", hr);

        /* Read-only FUNCDESC must not SIGSEGV */
        mock.mode = 0;
        FUNCDESC *fd = NULL;
        hr = ITypeInfo_GetFuncDesc(scaled, 0, &fd);
        CHECK(hr == S_OK && fd == ro_fd, "CtlScaledTypeInfo::GetFuncDesc(ro_fd): hr=%#lx fd=%p", hr, fd);
        if (fd) ITypeInfo_ReleaseFuncDesc(scaled, fd);

        /* Corrupt inner vtable after creation: unpopulated slot (GetTypeComp = slot 4 is NULL) must fail cleanly */
        ITypeComp *tc = NULL;
        hr = ITypeInfo_GetTypeComp(scaled, &tc);
        CHECK(FAILED(hr), "CtlScaledTypeInfo::GetTypeComp(NULL slot): hr=%#lx", hr);

        /* Corrupt vtable pointer to PAGE_NOACCESS: must fail cleanly, not crash */
        mock.lpVtbl = (void **)g_noaccess;
        ta = NULL;
        hr = ITypeInfo_GetTypeAttr(scaled, &ta);
        CHECK(FAILED(hr), "CtlScaledTypeInfo::GetTypeAttr(corrupt vtbl): hr=%#lx", hr);

        ITypeInfo *scaled2 = NULL;
        hr = ITypeInfo_GetRefTypeInfo(view, href, &scaled2);
        CHECK(FAILED(hr) && !scaled2, "GetRefTypeInfo(corrupt ext): hr=%#lx", hr);

        /* Restore vtable so Release runs cleanly */
        mock.lpVtbl = g_sti_sparse_vtbl;
        ITypeInfo_Release(scaled);
    }

    /* 3. ctl_td_layout SEH/longjmp unwind safety (alias_depth leak) */
    ICreateTypeInfo *alias_cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyAlias", TKIND_ALIAS, &alias_cti);
    CHECK(hr == S_OK && alias_cti, "CreateTypeInfo MyAlias: %#lx", hr);
    if (alias_cti) {
        HREFTYPE ahref = 0;
        mock.mode = 0;
        hr = ICreateTypeInfo_AddRefTypeInfo(alias_cti, (ITypeInfo *)&mock, &ahref);
        CHECK(hr == S_OK, "AddRefTypeInfo(alias target): %#lx", hr);
        TYPEDESC td;
        memset(&td, 0, sizeof td);
        td.vt = VT_USERDEFINED;
        td.hreftype = ahref;
        hr = ICreateTypeInfo_SetTypeDescAlias(alias_cti, &td);
        CHECK(hr == S_OK, "SetTypeDescAlias: %#lx", hr);

        ITypeInfo *alias_view = NULL;
        hr = ICreateTypeInfo_QueryInterface(alias_cti, &IID_ITypeInfo, (void **)&alias_view);
        CHECK(hr == S_OK && alias_view, "QI alias_view: %#lx", hr);
        if (alias_view) {
            mock.mode = 3; /* longjmp out of GetTypeAttr */
            volatile int jumps = 0;
            for (volatile int i = 0; i < 20; i++) {
                if (setjmp(g_alias_jb) == 0) {
                    TYPEATTR *ta = NULL;
                    (void)ITypeInfo_GetTypeAttr(alias_view, &ta);
                } else {
                    jumps++;
                }
            }
            CHECK(jumps == 20, "alias unwind jumps=%d (expected 20)", (int)jumps);

            /* Now return a real TKIND_RECORD TYPEATTR with cbSizeInstance=42, cbAlignment=4 */
            mock.mode = 4;
            mock.ta.typekind = TKIND_RECORD;
            mock.ta.cbSizeInstance = 42;
            mock.ta.cbAlignment = 4;
            TYPEATTR *ata = NULL;
            hr = ITypeInfo_GetTypeAttr(alias_view, &ata);
            CHECK(hr == S_OK && ata != NULL, "alias GetTypeAttr after 20 unwinds: %#lx", hr);
            if (ata) {
                CHECK(ata->cbSizeInstance == 42 && ata->cbAlignment == 4,
                      "alias_depth leaked! cbSizeInstance=%lu cbAlignment=%u (expected 42, 4)",
                      ata->cbSizeInstance, ata->cbAlignment);
                ITypeInfo_ReleaseTypeAttr(alias_view, ata);
            }
            ITypeInfo_Release(alias_view);
        }
        ICreateTypeInfo_Release(alias_cti);
    }

    if (view) ITypeInfo_Release(view);
    if (cti) ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
    VirtualFree(ro_page, 0, MEM_RELEASE);
}

static void test_h10s6_oleaut_ext(void)
{
    WCHAR tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tlb_path);
    wcscat(tlb_path, L"h10_w2e_h10s6.tlb");
    DeleteFileW(tlb_path);

    /* Unprobed szFile / ppctlib in CreateTypeLib2 */
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, (const WCHAR *)g_noaccess, &ctl);
    CHECK(FAILED(hr) && !ctl, "CreateTypeLib2(noaccess path): %#lx", hr);
    hr = CreateTypeLib2(SYS_WIN32, tlb_path, (ICreateTypeLib2 **)g_noaccess);
    CHECK(FAILED(hr), "CreateTypeLib2(noaccess out): %#lx", hr);

    hr = CreateTypeLib2(SYS_WIN32, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl, "CreateTypeLib2 valid: %#lx", hr);
    if (!ctl) return;

    /* Unprobed guest string / GUID pointers on ICreateTypeLib2 */
    ICreateTypeInfo *cti = NULL;
    CHECK(FAILED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)g_noaccess, TKIND_INTERFACE, &cti)), "CreateTypeInfo(noaccess name)");
    CHECK(FAILED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"Good", TKIND_INTERFACE, (ICreateTypeInfo **)g_noaccess)), "CreateTypeInfo(noaccess out)");
    CHECK(FAILED(ICreateTypeLib2_SetName(ctl, (LPOLESTR)g_noaccess)), "CTL::SetName(noaccess)");
    CHECK(FAILED(ICreateTypeLib2_SetDocString(ctl, (LPOLESTR)g_noaccess)), "CTL::SetDocString(noaccess)");
    CHECK(FAILED(ICreateTypeLib2_SetHelpFileName(ctl, (LPOLESTR)g_noaccess)), "CTL::SetHelpFileName(noaccess)");
    CHECK(FAILED(ICreateTypeLib2_SetHelpStringDll(ctl, (LPOLESTR)g_noaccess)), "CTL::SetHelpStringDll(noaccess)");
    CHECK(FAILED(ICreateTypeLib2_DeleteTypeInfo(ctl, (LPOLESTR)g_noaccess)), "CTL::DeleteTypeInfo(noaccess)");
    CHECK(FAILED(ICreateTypeLib2_SetGuid(ctl, (REFGUID)g_noaccess)), "CTL::SetGuid(noaccess)");

    /* Unprobed guest string / GUID pointers on ICreateTypeInfo2 (including SetName under lock!) */
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"T1", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti, "CreateTypeInfo T1: %#lx", hr);
    if (cti) {
        ICreateTypeInfo2 *cti2 = NULL;
        hr = ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2);
        CHECK(hr == S_OK && cti2, "QI ICreateTypeInfo2: %#lx", hr);
        if (cti2) {
            CHECK(FAILED(ICreateTypeInfo2_SetName(cti2, (LPOLESTR)g_noaccess)), "CTI2::SetName(noaccess)");
            CHECK(FAILED(ICreateTypeInfo2_SetDocString(cti2, (LPOLESTR)g_noaccess)), "CTI2::SetDocString(noaccess)");
            CHECK(FAILED(ICreateTypeInfo2_SetFuncDocString(cti2, 0, (LPOLESTR)g_noaccess)), "CTI2::SetFuncDocString(noaccess)");
            CHECK(FAILED(ICreateTypeInfo2_SetVarDocString(cti2, 0, (LPOLESTR)g_noaccess)), "CTI2::SetVarDocString(noaccess)");
            CHECK(FAILED(ICreateTypeInfo2_SetGuid(cti2, (REFGUID)g_noaccess)), "CTI2::SetGuid(noaccess)");
            ICreateTypeInfo2_Release(cti2);
        }
        /* Duplicate check must use local copy, not guest pointer */
        ICreateTypeInfo *dup = NULL;
        hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"t1", TKIND_INTERFACE, &dup);
        CHECK(hr == (HRESULT)0x8002802D, "duplicate type name: %#lx", hr);
        ICreateTypeInfo_Release(cti);
    }

    CHECK(ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H10S6Lib") == S_OK, "SetName valid");
    CHECK(ICreateTypeLib2_SetGuid(ctl, &GUID_TEST_LIB) == S_OK, "SetGuid valid");
    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    ITypeLib *loaded = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &loaded);
    CHECK(hr == S_OK && loaded, "LoadTypeLibEx round-trip: %#lx", hr);
    if (loaded) ITypeLib_Release(loaded);
    DeleteFileW(tlb_path);
}

/* =========================================================================
 * H10S-4 (oleaut32_record.cpp): sparse & corrupt IRecordInfo / ITypeInfo
 * ========================================================================= */
typedef struct {
    void **lpVtbl;
    LONG refs;
    GUID guid;
    ULONG size;
} SparseRecInfo;

static HRESULT WINAPI sri_qi(IRecordInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRecordInfo)) {
        *out = self;
        InterlockedIncrement(&((SparseRecInfo *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sri_addref(IRecordInfo *self) { return (ULONG)InterlockedIncrement(&((SparseRecInfo *)self)->refs); }
static ULONG WINAPI sri_release(IRecordInfo *self) { return (ULONG)InterlockedDecrement(&((SparseRecInfo *)self)->refs); }
static HRESULT WINAPI sri_get_guid(IRecordInfo *self, GUID *g)
{
    if (!g) return E_INVALIDARG;
    *g = ((SparseRecInfo *)self)->guid;
    return S_OK;
}
static HRESULT WINAPI sri_get_size(IRecordInfo *self, ULONG *sz)
{
    if (!sz) return E_INVALIDARG;
    *sz = ((SparseRecInfo *)self)->size;
    return S_OK;
}

static void *g_sri_sparse_vtbl[19];
static void *g_sri_bad_vtbl[19];

typedef struct {
    void **lpVtbl;
    LONG refs;
    int is_outer;
    TYPEATTR ta;
    VARDESC vd;
    ITypeInfo *inner_ti;
} RecTypeInfoMock;

static HRESULT WINAPI rti_qi(ITypeInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITypeInfo)) {
        *out = self;
        InterlockedIncrement(&((RecTypeInfoMock *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rti_addref(ITypeInfo *self) { return (ULONG)InterlockedIncrement(&((RecTypeInfoMock *)self)->refs); }
static ULONG WINAPI rti_release(ITypeInfo *self) { return (ULONG)InterlockedDecrement(&((RecTypeInfoMock *)self)->refs); }
static HRESULT WINAPI rti_get_type_attr(ITypeInfo *self, TYPEATTR **out)
{
    *out = &((RecTypeInfoMock *)self)->ta;
    return S_OK;
}
static HRESULT WINAPI rti_get_var_desc(ITypeInfo *self, UINT idx, VARDESC **out)
{
    if (idx != 0) return TYPE_E_ELEMENTNOTFOUND;
    *out = &((RecTypeInfoMock *)self)->vd;
    return S_OK;
}
static HRESULT WINAPI rti_get_names(ITypeInfo *self, MEMBERID id, BSTR *nms, UINT max, UINT *got)
{
    (void)id;
    if (!nms || !got || max == 0) return E_INVALIDARG;
    nms[0] = SysAllocString(((RecTypeInfoMock *)self)->is_outer ? L"sub" : L"x");
    *got = 1;
    return S_OK;
}
static HRESULT WINAPI rti_get_ref_ti(ITypeInfo *self, HREFTYPE h, ITypeInfo **out)
{
    (void)h;
    RecTypeInfoMock *m = (RecTypeInfoMock *)self;
    if (!m->inner_ti) return TYPE_E_ELEMENTNOTFOUND;
    *out = m->inner_ti;
    ITypeInfo_AddRef(m->inner_ti);
    return S_OK;
}
static void WINAPI rti_rel_ta(ITypeInfo *self, TYPEATTR *a) { (void)self; (void)a; }
static void WINAPI rti_rel_vd(ITypeInfo *self, VARDESC *v) { (void)self; (void)v; }

static void *g_rti_sparse_vtbl[22];

static void test_h10s4_record(void)
{
    /* Invalid ITypeInfo* to GetRecordInfoFromTypeInfo must fail cleanly */
    IRecordInfo *ri = (IRecordInfo *)(ULONG_PTR)1;
    HRESULT hr = GetRecordInfoFromTypeInfo((ITypeInfo *)g_noaccess, &ri);
    CHECK(hr == E_INVALIDARG && ri == NULL, "GetRecordInfoFromTypeInfo(noaccess): %#lx ri=%p", hr, ri);

    /* Sparse guest ITypeInfo mocks for Inner (LONG x) and Outer (Inner sub) */
    memset(g_rti_sparse_vtbl, 0, sizeof g_rti_sparse_vtbl);
    g_rti_sparse_vtbl[0]  = (void *)rti_qi;
    g_rti_sparse_vtbl[1]  = (void *)rti_addref;
    g_rti_sparse_vtbl[2]  = (void *)rti_release;
    g_rti_sparse_vtbl[3]  = (void *)rti_get_type_attr;
    g_rti_sparse_vtbl[6]  = (void *)rti_get_var_desc;
    g_rti_sparse_vtbl[7]  = (void *)rti_get_names;
    g_rti_sparse_vtbl[14] = (void *)rti_get_ref_ti;
    g_rti_sparse_vtbl[19] = (void *)rti_rel_ta;
    g_rti_sparse_vtbl[21] = (void *)rti_rel_vd;

    RecTypeInfoMock inner_ti, outer_ti;
    memset(&inner_ti, 0, sizeof inner_ti);
    inner_ti.lpVtbl = g_rti_sparse_vtbl;
    inner_ti.refs = 1;
    inner_ti.is_outer = 0;
    inner_ti.ta.guid = GUID_INNER_REC;
    inner_ti.ta.typekind = TKIND_RECORD;
    inner_ti.ta.cbSizeInstance = sizeof(LONG);
    inner_ti.ta.cbAlignment = 4;
    inner_ti.ta.cVars = 1;
    inner_ti.vd.memid = 1;
    inner_ti.vd.varkind = VAR_PERINSTANCE;
    inner_ti.vd.oInst = 0;
    inner_ti.vd.elemdescVar.tdesc.vt = VT_I4;

    memset(&outer_ti, 0, sizeof outer_ti);
    outer_ti.lpVtbl = g_rti_sparse_vtbl;
    outer_ti.refs = 1;
    outer_ti.is_outer = 1;
    outer_ti.ta.guid = GUID_OUTER_REC;
    outer_ti.ta.typekind = TKIND_RECORD;
    outer_ti.ta.cbSizeInstance = sizeof(LONG);
    outer_ti.ta.cbAlignment = 4;
    outer_ti.ta.cVars = 1;
    outer_ti.vd.memid = 1;
    outer_ti.vd.varkind = VAR_PERINSTANCE;
    outer_ti.vd.oInst = 0;
    outer_ti.vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
    outer_ti.vd.elemdescVar.tdesc.hreftype = 1;
    outer_ti.inner_ti = (ITypeInfo *)&inner_ti;

    IRecordInfo *ori = NULL;
    hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&outer_ti, &ori);
    CHECK(hr == S_OK && ori, "GetRecordInfoFromTypeInfo(sparse Outer): %#lx", hr);
    if (ori) {
        /* IsMatchingType with PAGE_NOACCESS must return FALSE, not crash */
        CHECK(IRecordInfo_IsMatchingType(ori, (IRecordInfo *)g_noaccess) == FALSE,
              "IsMatchingType(noaccess) must be FALSE");

        void *outer_data = IRecordInfo_RecordCreate(ori);
        CHECK(outer_data != NULL, "RecordCreate Outer");
        LONG inner_val = 12345;
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_RECORD;
        v.pvRecord = &inner_val;

        /* 1. PAGE_NOACCESS pRecInfo -> DISP_E_TYPEMISMATCH (not SIGSEGV in tt_record_fits) */
        v.pRecInfo = (IRecordInfo *)g_noaccess;
        hr = IRecordInfo_PutField(ori, INVOKE_PROPERTYPUT, outer_data, L"sub", &v);
        CHECK(hr == DISP_E_TYPEMISMATCH, "PutField(noaccess pRecInfo): %#lx", hr);

        /* 2. Corrupt vtable (GetSize slot = NULL) -> DISP_E_TYPEMISMATCH */
        memset(g_sri_bad_vtbl, 0, sizeof g_sri_bad_vtbl);
        g_sri_bad_vtbl[0] = (void *)sri_qi;
        g_sri_bad_vtbl[1] = (void *)sri_addref;
        g_sri_bad_vtbl[2] = (void *)sri_release;
        SparseRecInfo bad_sri = { g_sri_bad_vtbl, 1, GUID_INNER_REC, sizeof(LONG) };
        v.pRecInfo = (IRecordInfo *)&bad_sri;
        hr = IRecordInfo_PutField(ori, INVOKE_PROPERTYPUT, outer_data, L"sub", &v);
        CHECK(hr == DISP_E_TYPEMISMATCH, "PutField(NULL GetSize slot): %#lx", hr);

        /* 3. Sparse mock IRecordInfo (ONLY slots 0..2, 6, 8 populated!) -> S_OK */
        memset(g_sri_sparse_vtbl, 0, sizeof g_sri_sparse_vtbl);
        g_sri_sparse_vtbl[0] = (void *)sri_qi;
        g_sri_sparse_vtbl[1] = (void *)sri_addref;
        g_sri_sparse_vtbl[2] = (void *)sri_release;
        g_sri_sparse_vtbl[6] = (void *)sri_get_guid;
        g_sri_sparse_vtbl[8] = (void *)sri_get_size;
        SparseRecInfo good_sri = { g_sri_sparse_vtbl, 1, GUID_INNER_REC, sizeof(LONG) };
        v.pRecInfo = (IRecordInfo *)&good_sri;
        hr = IRecordInfo_PutField(ori, INVOKE_PROPERTYPUT, outer_data, L"sub", &v);
        CHECK(hr == S_OK && *(LONG *)outer_data == 12345,
              "PutField(sparse IRecordInfo): hr=%#lx val=%ld", hr, *(LONG *)outer_data);

        /* 4. NULL-GUID inner record with NULL GetTypeInfo slot (slot 9) -> DISP_E_TYPEMISMATCH */
        memset(&inner_ti.ta.guid, 0, sizeof inner_ti.ta.guid);
        v.pRecInfo = (IRecordInfo *)&good_sri;
        hr = IRecordInfo_PutField(ori, INVOKE_PROPERTYPUT, outer_data, L"sub", &v);
        CHECK(hr == DISP_E_TYPEMISMATCH, "PutField(NULL-GUID missing GetTypeInfo slot): %#lx", hr);

        /* 5. RecordInfo::GetTypeInfo with corrupt ti vtable -> E_FAIL (no crash in ti->AddRef) */
        outer_ti.lpVtbl = (void **)g_noaccess;
        ITypeInfo *got_ti = (ITypeInfo *)(ULONG_PTR)1;
        hr = IRecordInfo_GetTypeInfo(ori, &got_ti);
        CHECK(hr == E_FAIL && got_ti == NULL, "RecordInfo::GetTypeInfo(corrupt ti): hr=%#lx got=%p", hr, got_ti);
        outer_ti.lpVtbl = g_rti_sparse_vtbl;

        IRecordInfo_RecordDestroy(ori, outer_data);
        IRecordInfo_Release(ori);
    }

    /* 6. field_vt probes for VT_SAFEARRAY (lptdesc NULL/noaccess) & VT_CARRAY (lpadesc NULL/noaccess/cDims/overflow) */
    RecTypeInfoMock bad_td_ti;
    memset(&bad_td_ti, 0, sizeof bad_td_ti);
    bad_td_ti.lpVtbl = g_rti_sparse_vtbl;
    bad_td_ti.refs = 1;
    bad_td_ti.ta.typekind = TKIND_RECORD;
    bad_td_ti.ta.cbSizeInstance = 16;
    bad_td_ti.ta.cbAlignment = 4;
    bad_td_ti.ta.cVars = 1;
    bad_td_ti.vd.memid = 1;
    bad_td_ti.vd.varkind = VAR_PERINSTANCE;
    bad_td_ti.vd.oInst = 0;

    IRecordInfo *bad_ri = NULL;
    bad_td_ti.vd.elemdescVar.tdesc.vt = VT_SAFEARRAY;
    bad_td_ti.vd.elemdescVar.tdesc.lptdesc = NULL;
    CHECK(GetRecordInfoFromTypeInfo((ITypeInfo *)&bad_td_ti, &bad_ri) == TYPE_E_CANTLOADLIBRARY && !bad_ri,
          "VT_SAFEARRAY NULL lptdesc");
    bad_td_ti.vd.elemdescVar.tdesc.lptdesc = (TYPEDESC *)g_noaccess;
    CHECK(GetRecordInfoFromTypeInfo((ITypeInfo *)&bad_td_ti, &bad_ri) == TYPE_E_CANTLOADLIBRARY && !bad_ri,
          "VT_SAFEARRAY noaccess lptdesc");

    bad_td_ti.vd.elemdescVar.tdesc.vt = VT_CARRAY;
    bad_td_ti.vd.elemdescVar.tdesc.lpadesc = NULL;
    CHECK(GetRecordInfoFromTypeInfo((ITypeInfo *)&bad_td_ti, &bad_ri) == TYPE_E_CANTLOADLIBRARY && !bad_ri,
          "VT_CARRAY NULL lpadesc");
    bad_td_ti.vd.elemdescVar.tdesc.lpadesc = (ARRAYDESC *)g_noaccess;
    CHECK(GetRecordInfoFromTypeInfo((ITypeInfo *)&bad_td_ti, &bad_ri) == TYPE_E_CANTLOADLIBRARY && !bad_ri,
          "VT_CARRAY noaccess lpadesc");

    struct { TYPEDESC tdescElem; USHORT cDims; SAFEARRAYBOUND rgbounds[2]; } bad_ad;
    memset(&bad_ad, 0, sizeof bad_ad);
    bad_ad.tdescElem.vt = VT_I4;
    bad_ad.cDims = 65; /* > 64 cap */
    bad_td_ti.vd.elemdescVar.tdesc.lpadesc = (ARRAYDESC *)&bad_ad;
    CHECK(GetRecordInfoFromTypeInfo((ITypeInfo *)&bad_td_ti, &bad_ri) == TYPE_E_CANTLOADLIBRARY && !bad_ri,
          "VT_CARRAY cDims > 64");

    bad_ad.cDims = 2;
    bad_ad.rgbounds[0].cElements = 0x40000000u;
    bad_ad.rgbounds[1].cElements = 0x40000000u; /* uint64 overflow check */
    CHECK(GetRecordInfoFromTypeInfo((ITypeInfo *)&bad_td_ti, &bad_ri) == TYPE_E_CANTLOADLIBRARY && !bad_ri,
          "VT_CARRAY cElements overflow");
}

/* Mock IUnknown whose QI returns g_noaccess (tests invoke() s.qi com_release_safe cleanup) */
typedef struct { void **lpVtbl; LONG refs; } BogusQiUnk;
static HRESULT WINAPI bqu_qi(IUnknown *self, REFIID iid, void **out)
{
    (void)self; (void)iid;
    *out = g_noaccess;
    return S_OK;
}
static ULONG WINAPI bqu_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((BogusQiUnk *)self)->refs); }
static ULONG WINAPI bqu_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((BogusQiUnk *)self)->refs); }
static void *g_bqu_vtbl[3] = { (void *)bqu_qi, (void *)bqu_addref, (void *)bqu_release };

/* Mock IFont whose Clone([out] IFont**) writes g_noaccess (tests invoke() s.iface_cell writeback probe) */
static HRESULT WINAPI mfont_clone(void *self, void **out)
{
    (void)self;
    *out = g_noaccess;
    return S_OK;
}
static void *g_mfont_vtbl[22];

/* =========================================================================
 * H10S-4 (oleaut32_typelib.cpp): DispInvoke/DispGetIDsOfNames/CreateStdDispatch + coerce()
 * ========================================================================= */
static void test_h10s4_typelib(void)
{
    WCHAR nm[] = L"Foo";
    LPOLESTR nms[1] = { nm };
    DISPID did = -1;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT res;
    VariantInit(&res);

    /* Corrupt ITypeInfo* rejected cleanly */
    CHECK(DispGetIDsOfNames((ITypeInfo *)g_noaccess, nms, 1, &did) == E_INVALIDARG, "DispGetIDsOfNames(noaccess)");
    CHECK(DispInvoke((void *)1, (ITypeInfo *)g_noaccess, 1, DISPATCH_METHOD, &dp, &res, NULL, NULL) == E_INVALIDARG, "DispInvoke(noaccess)");

    /* Sparse mock ITypeInfo (only slots 0..2, 10, 11 populated) works with DispGetIDsOfNames, DispInvoke, CreateStdDispatch */
    SparseTypeInfo dmock;
    memset(&dmock, 0, sizeof dmock);
    dmock.lpVtbl = g_sti_disp_vtbl;
    dmock.refs = 1;
    CHECK(DispGetIDsOfNames((ITypeInfo *)&dmock, nms, 1, &did) == S_OK && did == 100,
          "DispGetIDsOfNames(sparse): did=%ld", did);
    CHECK(DispInvoke((void *)1, (ITypeInfo *)&dmock, 100, DISPATCH_METHOD, &dp, &res, NULL, NULL) == S_OK && V_I4(&res) == 777,
          "DispInvoke(sparse): res=%ld", V_I4(&res));

    IUnknown *std_unk = NULL;
    HRESULT hr = CreateStdDispatch(NULL, (void *)1, (ITypeInfo *)&dmock, &std_unk);
    CHECK(hr == S_OK && std_unk != NULL, "CreateStdDispatch(sparse): %#lx", hr);
    if (std_unk) {
        IDispatch *disp = NULL;
        hr = IUnknown_QueryInterface(std_unk, &IID_IDispatch, (void **)&disp);
        CHECK(hr == S_OK && disp, "QI IDispatch on StdDispatch: %#lx", hr);
        if (disp) {
            VariantInit(&res);
            hr = IDispatch_Invoke(disp, 100, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && V_I4(&res) == 777 && dmock.invoke_calls == 2,
                  "StdDispatch::Invoke(sparse): hr=%#lx calls=%d", hr, dmock.invoke_calls);
            IDispatch_Release(disp);
        }
        IUnknown_Release(std_unk);
    }

    /* coerce() with unprobed VT_UNKNOWN pointing to PAGE_NOACCESS -> DISP_E_TYPEMISMATCH (not crash!) */
    ITypeLib *stdole = NULL;
    hr = LoadTypeLibEx(L"stdole2.tlb", REGKIND_NONE, &stdole);
    CHECK(hr == S_OK && stdole, "LoadTypeLibEx(stdole2): %#lx", hr);
    if (stdole) {
        ITypeInfo *fti = NULL;
        IFont *font = NULL;
        if (ITypeLib_GetTypeInfoOfGuid(stdole, &IID_IFont, &fti) == S_OK &&
            OleCreateFontIndirect(NULL, &IID_IFont, (void **)&font) == S_OK) {
            WCHAR eq_nm[] = L"IsEqual";
            LPOLESTR eq_nms[1] = { eq_nm };
            MEMBERID eq_id = MEMBERID_NIL;
            CHECK(ITypeInfo_GetIDsOfNames(fti, eq_nms, 1, &eq_id) == S_OK, "IFont::IsEqual memid");
            VARIANT arg;
            VariantInit(&arg);
            V_VT(&arg) = VT_UNKNOWN;
            V_UNKNOWN(&arg) = (IUnknown *)g_noaccess;
            DISPPARAMS fdp = { &arg, NULL, 1, 0 };
            UINT argerr = 0;
            VariantInit(&res);
            hr = ITypeInfo_Invoke(fti, font, eq_id, DISPATCH_METHOD, &fdp, &res, NULL, &argerr);
            CHECK(hr == DISP_E_TYPEMISMATCH, "IFont::IsEqual(noaccess VT_UNKNOWN): %#lx", hr);

            /* Bogus QI returning g_noaccess in s.qi -> invoke() cleanup must use com_release_safe (no crash!) */
            BogusQiUnk bqu = { g_bqu_vtbl, 1 };
            V_VT(&arg) = VT_UNKNOWN;
            V_UNKNOWN(&arg) = (IUnknown *)&bqu;
            VariantInit(&res);
            hr = ITypeInfo_Invoke(fti, font, eq_id, DISPATCH_METHOD, &fdp, &res, NULL, &argerr);
            CHECK(FAILED(hr), "IFont::IsEqual(bogus QI -> noaccess s.qi): %#lx", hr);

            /* IFont::Clone([out] IFont**) writing g_noaccess into s.iface_cell -> writeback must probe before QI! */
            WCHAR cl_nm[] = L"Clone";
            LPOLESTR cl_nms[1] = { cl_nm };
            MEMBERID cl_id = MEMBERID_NIL;
            if (ITypeInfo_GetIDsOfNames(fti, cl_nms, 1, &cl_id) == S_OK) {
                memset(g_mfont_vtbl, 0, sizeof g_mfont_vtbl);
                g_mfont_vtbl[0] = (void *)bqu_qi;
                g_mfont_vtbl[1] = (void *)bqu_addref;
                g_mfont_vtbl[2] = (void *)bqu_release;
                /* Populate all IFont method slots 3..21 with mfont_clone so whichever vft slot Clone uses hits it */
                for (int si = 3; si < 22; si++) g_mfont_vtbl[si] = (void *)mfont_clone;
                BogusQiUnk mfont = { g_mfont_vtbl, 1 };
                IUnknown *out_unk = NULL;
                VARIANT cl_arg;
                VariantInit(&cl_arg);
                V_VT(&cl_arg) = VT_BYREF | VT_UNKNOWN;
                V_UNKNOWNREF(&cl_arg) = &out_unk;
                DISPPARAMS cl_dp = { &cl_arg, NULL, 1, 0 };
                VariantInit(&res);
                hr = ITypeInfo_Invoke(fti, &mfont, cl_id, DISPATCH_METHOD, &cl_dp, &res, NULL, &argerr);
                CHECK(hr == S_OK && out_unk == (IUnknown *)g_noaccess,
                      "IFont::Clone(noaccess [out] iface_cell writeback): hr=%#lx out=%p", hr, out_unk);
            }
        }
        if (font) IFont_Release(font);
        if (fti) ITypeInfo_Release(fti);
        ITypeLib_Release(stdole);
    }
}

/* =========================================================================
 * H10S-4 (msi_package.cpp): run_script_ca with corrupt & sparse script engines
 * ========================================================================= */
static const CLSID CLSID_VBS_TEST = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const IID   IID_AS_TEST    = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const IID   IID_ASP_TEST   = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const IID   IID_ASP_TEST   = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static int g_vbs_mode = 0; /* 1=corrupt AS, 2=corrupt ASP, 3=corrupt IDispatch, 4=sparse valid, 5=longjmp unwind */
static jmp_buf g_ca_jb;
static int g_vbs_parsed = 0, g_vbs_invoked = 0, g_vbs_closed = 0;

typedef struct { void **lpVtbl; LONG refs; } MockCom;
static void *g_bad_as_vtbl[16];
static void *g_sparse_as_vtbl[16];
static void *g_bad_asp_vtbl[8];
static void *g_sparse_asp_vtbl[8];
static void *g_sparse_disp_vtbl[7];

static MockCom g_mock_as, g_mock_asp, g_mock_disp;

static HRESULT WINAPI mas_qi(void *self, REFIID iid, void **out)
{
    (void)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_AS_TEST)) { *out = &g_mock_as; g_mock_as.refs++; return S_OK; }
    if (IsEqualIID(iid, &IID_ASP_TEST)) { *out = &g_mock_asp; g_mock_asp.refs++; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcom_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockCom *)self)->refs); }
static ULONG WINAPI mcom_release(void *self) { return (ULONG)InterlockedDecrement(&((MockCom *)self)->refs); }
static HRESULT WINAPI mas_set_site(void *self, void *site) { (void)self; (void)site; return S_OK; }
static HRESULT WINAPI mas_set_state(void *self, LONG st) { (void)self; (void)st; return S_OK; }
static HRESULT WINAPI mas_close(void *self) { (void)self; g_vbs_closed++; return S_OK; }
static HRESULT WINAPI mas_add_named(void *self, const WCHAR *n, DWORD f) { (void)self; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI mas_get_disp(void *self, const WCHAR *n, IDispatch **out)
{
    (void)self; (void)n;
    if (g_vbs_mode == 3) { *out = (IDispatch *)g_noaccess; return S_OK; }
    *out = (IDispatch *)&g_mock_disp;
    g_mock_disp.refs++;
    return S_OK;
}
static HRESULT WINAPI masp_init_new(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI masp_parse(void *self, const WCHAR *code, const WCHAR *item, IUnknown *ctx,
                                 const WCHAR *delim, DWORD_PTR cookie, ULONG line, DWORD flags,
                                 VARIANT *res, EXCEPINFO *ei)
{
    (void)self; (void)code; (void)item; (void)ctx; (void)delim; (void)cookie; (void)line; (void)flags; (void)res; (void)ei;
    if (g_vbs_mode == 5) longjmp(g_ca_jb, 1);
    g_vbs_parsed++;
    return S_OK;
}
static HRESULT WINAPI mdisp_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) { *out = self; mcom_addref(self); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mdisp_get_ids(void *self, REFIID iid, LPOLESTR *nms, UINT c, LCID lcid, DISPID *ids)
{
    (void)self; (void)iid; (void)nms; (void)lcid;
    for (UINT i = 0; i < c; i++) ids[i] = 42;
    return S_OK;
}
static HRESULT WINAPI mdisp_invoke(void *self, DISPID id, REFIID iid, LCID lcid, WORD flags,
                                   DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)self; (void)id; (void)iid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)ae;
    g_vbs_invoked++;
    if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = 1; /* IDOK -> ERROR_SUCCESS */ }
    return S_OK;
}

static HRESULT WINAPI vbs_cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI vbs_cf_addref(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI vbs_cf_release(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI vbs_cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out)
{
    (void)i; (void)outer; (void)iid;
    if (g_vbs_mode == 1) {
        *out = g_noaccess;
        return S_OK;
    }
    g_mock_as.lpVtbl = g_sparse_as_vtbl;
    g_mock_as.refs = 1;
    g_mock_asp.lpVtbl = (g_vbs_mode == 2) ? g_bad_asp_vtbl : g_sparse_asp_vtbl;
    g_mock_asp.refs = 1;
    g_mock_disp.lpVtbl = g_sparse_disp_vtbl;
    g_mock_disp.refs = 1;
    *out = &g_mock_as;
    return S_OK;
}
static HRESULT WINAPI vbs_cf_lock(IClassFactory *i, BOOL l) { (void)i; (void)l; return S_OK; }
static IClassFactoryVtbl g_vbs_cf_vtbl = { vbs_cf_qi, vbs_cf_addref, vbs_cf_release, vbs_cf_create, vbs_cf_lock };
static IClassFactory g_vbs_cf = { &g_vbs_cf_vtbl };

static UINT msi_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE view = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &view);
    if (r) return r;
    r = MsiViewExecute(view, 0);
    MsiCloseHandle(view);
    return r;
}

static void build_script_ca_msi(const WCHAR *path)
{
    MSIHANDLE db = 0;
    DeleteFileW(path);
    CHECK(MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS, "MsiOpenDatabaseW script");
    if (!db) return;
    msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    msi_sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
    msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14402E01-1440-4000-8000-000000000001}')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H10W2E ScriptCA')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('SCRIPT_SRC', 'Sub Main()\nEnd Sub')");
    msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    /* Type 54 = VBScript stored in Property Source, entry function in Target */
    msi_sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunVbs', 54, 'SCRIPT_SRC', 'Main')");
    msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RunVbs', '', 100)");
    CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit script");
    MsiCloseHandle(db);
}

static void test_h10s4_msi_script_ca(void)
{
    memset(g_bad_as_vtbl, 0, sizeof g_bad_as_vtbl);
    memset(g_sparse_as_vtbl, 0, sizeof g_sparse_as_vtbl);
    g_sparse_as_vtbl[0]  = (void *)mas_qi;
    g_sparse_as_vtbl[1]  = (void *)mcom_addref;
    g_sparse_as_vtbl[2]  = (void *)mcom_release;
    g_sparse_as_vtbl[3]  = (void *)mas_set_site;
    g_sparse_as_vtbl[5]  = (void *)mas_set_state;
    g_sparse_as_vtbl[7]  = (void *)mas_close;
    g_sparse_as_vtbl[8]  = (void *)mas_add_named;
    g_sparse_as_vtbl[10] = (void *)mas_get_disp;

    memset(g_bad_asp_vtbl, 0, sizeof g_bad_asp_vtbl);
    g_bad_asp_vtbl[0] = (void *)mas_qi;
    g_bad_asp_vtbl[1] = (void *)mcom_addref;
    g_bad_asp_vtbl[2] = (void *)mcom_release;
    g_bad_asp_vtbl[3] = (void *)masp_init_new;
    /* slot 5 (ParseScriptText) intentionally NULL */

    memset(g_sparse_asp_vtbl, 0, sizeof g_sparse_asp_vtbl);
    g_sparse_asp_vtbl[0] = (void *)mas_qi;
    g_sparse_asp_vtbl[1] = (void *)mcom_addref;
    g_sparse_asp_vtbl[2] = (void *)mcom_release;
    g_sparse_asp_vtbl[3] = (void *)masp_init_new;
    g_sparse_asp_vtbl[5] = (void *)masp_parse;

    memset(g_sparse_disp_vtbl, 0, sizeof g_sparse_disp_vtbl);
    g_sparse_disp_vtbl[0] = (void *)mdisp_qi;
    g_sparse_disp_vtbl[1] = (void *)mcom_addref;
    g_sparse_disp_vtbl[2] = (void *)mcom_release;
    g_sparse_disp_vtbl[5] = (void *)mdisp_get_ids;
    g_sparse_disp_vtbl[6] = (void *)mdisp_invoke;

    WCHAR msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, msi_path);
    wcscat(msi_path, L"h10_w2e_script_ca.msi");
    build_script_ca_msi(msi_path);

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_VBS_TEST, (IUnknown *)&g_vbs_cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(CLSID_VBScript): %#lx", hr);
    if (hr != S_OK) { DeleteFileW(msi_path); return; }

    g_vbs_mode = 1;
    CHECK(MsiInstallProductW(msi_path, L"") == ERROR_INSTALL_FAILURE, "script CA corrupt IActiveScript");

    g_vbs_mode = 2;
    CHECK(MsiInstallProductW(msi_path, L"") == ERROR_INSTALL_FAILURE, "script CA corrupt IActiveScriptParse");

    g_vbs_mode = 3;
    CHECK(MsiInstallProductW(msi_path, L"") == ERROR_INSTALL_FAILURE, "script CA corrupt IDispatch");

    g_vbs_mode = 4;
    g_vbs_parsed = g_vbs_invoked = g_vbs_closed = 0;
    UINT r = MsiInstallProductW(msi_path, L"");
    CHECK(r == ERROR_SUCCESS && g_vbs_parsed == 1 && g_vbs_invoked == 1 && g_vbs_closed == 1,
          "script CA sparse valid: r=%u parsed=%d invoked=%d closed=%d", r, g_vbs_parsed, g_vbs_invoked, g_vbs_closed);

    /* Mode 5: longjmp unwind out of ParseScriptText must restore thread-local ca_depth via UnwindUndo */
    CHECK(MsiSetComponentStateW(0, NULL, INSTALLSTATE_LOCAL) == ERROR_INVALID_PARAMETER,
          "pre-unwind ca_depth == 0");
    g_vbs_mode = 5;
    volatile int ca_jumped = 0;
    if (setjmp(g_ca_jb) == 0) {
        (void)MsiInstallProductW(msi_path, L"");
    } else {
        ca_jumped = 1;
    }
    CHECK(ca_jumped == 1, "script CA longjmp unwind triggered");
    CHECK(MsiSetComponentStateW(0, NULL, INSTALLSTATE_LOCAL) == ERROR_INVALID_PARAMETER,
          "post-unwind ca_depth must be restored to 0 (not leaked -> ERROR_UNKNOWN_COMPONENT)");
    g_vbs_mode = 4;
    g_vbs_parsed = g_vbs_invoked = g_vbs_closed = 0;
    r = MsiInstallProductW(msi_path, L"");
    CHECK(r == ERROR_SUCCESS && g_vbs_parsed == 1 && g_vbs_invoked == 1 && g_vbs_closed == 1,
          "script CA after unwind: r=%u parsed=%d invoked=%d closed=%d", r, g_vbs_parsed, g_vbs_invoked, g_vbs_closed);

    CoRevokeClassObject(cookie);
    DeleteFileW(msi_path);
}

/* =========================================================================
 * H10S-8 (msi_product.cpp): register_product icon extraction under ENOSPC
 * ========================================================================= */
#define ICON_PROD_CODE "{14402E08-1440-4000-8000-000000000008}"
#define ICON_PROD_CODE_W L"{14402E08-1440-4000-8000-000000000008}"

static void write_file_bytes(const WCHAR *path, const BYTE *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW write %ls err=%lu", path, GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    CHECK(WriteFile(h, data, len, &w, NULL) && w == len, "WriteFile %ls", path);
    CloseHandle(h);
}

static void insert_icon_row(MSIHANDLE db, const char *name, const WCHAR *src_file)
{
    MSIHANDLE view = 0, rec = 0;
    CHECK(MsiDatabaseOpenViewA(db, "INSERT INTO `Icon` (`Name`, `Data`) VALUES (?, ?)", &view) == ERROR_SUCCESS, "open Icon insert");
    rec = MsiCreateRecord(2);
    CHECK(MsiRecordSetStringA(rec, 1, name) == ERROR_SUCCESS, "set Icon name");
    CHECK(MsiRecordSetStreamW(rec, 2, src_file) == ERROR_SUCCESS, "set Icon stream");
    CHECK(MsiViewExecute(view, rec) == ERROR_SUCCESS, "exec Icon insert");
    MsiCloseHandle(rec);
    MsiCloseHandle(view);
}

static int run_icon_enospc_test(void)
{
    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);

    /* Icon directory is mounted as a tiny 8 KiB tmpfs by the test harness! */
    WCHAR icon_dir[MAX_PATH];
    swprintf(icon_dir, MAX_PATH, L"C:\\windows\\Installer\\%ls", ICON_PROD_CODE_W);
    CreateDirectoryW(L"C:\\windows\\Installer", NULL);
    CreateDirectoryW(icon_dir, NULL);

    /* Pre-populate keep.ico with 4096 bytes of known sentinel data */
    BYTE old_keep[4096];
    for (DWORD i = 0; i < sizeof old_keep; i++) old_keep[i] = (BYTE)('K' + (i & 7));
    WCHAR keep_dst[MAX_PATH], toobig_dst[MAX_PATH], small_dst[MAX_PATH];
    swprintf(keep_dst, MAX_PATH, L"%ls\\keep.ico", icon_dir);
    swprintf(toobig_dst, MAX_PATH, L"%ls\\toobig.ico", icon_dir);
    swprintf(small_dst, MAX_PATH, L"%ls\\small.ico", icon_dir);
    write_file_bytes(keep_dst, old_keep, sizeof old_keep);
    DeleteFileW(toobig_dst);
    DeleteFileW(small_dst);

    /* Create payload source files in temp dir (on normal spacious FS) */
    WCHAR big_src[MAX_PATH], small_src[MAX_PATH], msi_path[MAX_PATH];
    swprintf(big_src, MAX_PATH, L"%ls\\h10_big.ico", tmp_dir);
    swprintf(small_src, MAX_PATH, L"%ls\\h10_small.ico", tmp_dir);
    swprintf(msi_path, MAX_PATH, L"%ls\\h10_icon_enospc.msi", tmp_dir);

    BYTE big_buf[16384];
    memset(big_buf, 'N', sizeof big_buf);
    write_file_bytes(big_src, big_buf, sizeof big_buf);

    BYTE small_buf[64];
    memset(small_buf, 'S', sizeof small_buf);
    write_file_bytes(small_src, small_buf, sizeof small_buf);

    /* Build MSI with Icon table + RegisterProduct */
    MSIHANDLE db = 0;
    DeleteFileW(msi_path);
    CHECK(MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS, "MsiOpenDatabaseW icon");
    if (db) {
        msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
        msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
        msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
        msi_sql(db, "CREATE TABLE `Icon` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)");
        msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" ICON_PROD_CODE "')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H10W2E IconEnospc')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
        msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)");

        insert_icon_row(db, "keep.ico", big_src);
        insert_icon_row(db, "toobig.ico", big_src);
        insert_icon_row(db, "small.ico", small_src);

        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 800)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 900)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 1000)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 1400)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 1500)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('RegisterProduct', '', 6100)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('PublishProduct', '', 6400)");
        msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 6600)");

        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit icon");
        MsiCloseHandle(db);
    }

    UINT r = MsiInstallProductW(msi_path, L"ALLUSERS=1");
    CHECK(r == ERROR_SUCCESS, "MsiInstallProductW icon_enospc: %u", r);

    /* 1. keep.ico MUST stay 100% intact with its original 4096 bytes (not truncated/corrupted!) */
    HANDLE h = CreateFileW(keep_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "keep.ico must still exist");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE got[8192];
        DWORD n = 0;
        CHECK(ReadFile(h, got, sizeof got, &n, NULL), "ReadFile keep.ico");
        CloseHandle(h);
        CHECK(n == sizeof old_keep && memcmp(got, old_keep, sizeof old_keep) == 0,
              "keep.ico corrupted/truncated on ENOSPC! got len=%lu first=0x%02x (expected 4096, 0x%02x)",
              n, n ? got[0] : 0, old_keep[0]);
    }

    /* 2. toobig.ico MUST NOT exist (no truncated partial icon left behind!) */
    CHECK(GetFileAttributesW(toobig_dst) == INVALID_FILE_ATTRIBUTES,
          "toobig.ico must not be left behind as truncated file on ENOSPC");

    /* 3. small.ico MUST exist with exact 64 bytes */
    h = CreateFileW(small_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "small.ico must exist");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE got[128];
        DWORD n = 0;
        CHECK(ReadFile(h, got, sizeof got, &n, NULL), "ReadFile small.ico");
        CloseHandle(h);
        CHECK(n == sizeof small_buf && memcmp(got, small_buf, sizeof small_buf) == 0,
              "small.ico mismatch: len=%lu", n);
    }

    /* 4. Zero leftover .tt-tmp.* files in icon_dir */
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%ls\\*.tt-tmp.*", icon_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    CHECK(hf == INVALID_HANDLE_VALUE, "leftover .tt-tmp.* file found in icon_dir");
    if (hf != INVALID_HANDLE_VALUE) FindClose(hf);

    DeleteFileW(big_src);
    DeleteFileW(small_src);
    DeleteFileW(msi_path);

    if (g_fail == 0) printf("TEST_H10_W2E_MSI_1440 ICON_ENOSPC OK\n");
    return g_fail ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "icon_enospc") == 0) {
        return run_icon_enospc_test();
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc g_noaccess");
    init_sti_vtbls();

    test_h10s4_oleaut_ext();
    test_h10s6_oleaut_ext();
    test_h10s4_record();
    test_h10s4_typelib();
    test_h10s4_msi_script_ca();

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) printf("TEST_H10_W2E_MSI_1440 OK\n");
    return g_fail ? 1 : 0;
}
