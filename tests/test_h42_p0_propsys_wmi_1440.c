/* Regression test for H42 P0+P1 propsys + wmi batch:
 * - H38-COM-04: PropDesc::GetRelativeDescription staging (no guest *d1 re-read into CoTaskMemFree)
 *               + 18+ PropDesc / PropDescList / PropSystem out-pointer & *riid probing + zero RW->RO clobbers
 * - H39-TOC-01: PropVariantToStringVector staging (no guest prgsz[] re-read into CoTaskMemFree)
 * - H41-COR-08: PSFormatPropertyValue guest-low PROPVARIANT* (<2 GiB on non-LAA i386)
 * - H39-TOC-02 + H40-GCA-06: Enumerator::Next, NotifEnumerator::Next, HiPerfEnum::GetObjects staging & rollback
 * - H41-MEM-05 + H41-COR-01: ClassObject::Put & QualifierSet::Put SelfPin against re-entrant Release UAF
 * - H41-MEM-08: WbemContext::GetValue / DeleteValue probe bad name/val
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <propsys.h>
#include <propvarutil.h>
#include <propkey.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); g_fail++; } } while (0)

static const CLSID CLSID_WbemContext_t = { 0x674b6698, 0xee92, 0x11d0, { 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const CLSID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };

/* Two adjacent pages: page 0 = PAGE_READWRITE, page 1 = PAGE_READONLY (plus page 2 = PAGE_NOACCESS). */
static BYTE *alloc_rw_ro_na(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_READONLY, &old)) return NULL;
    if (!VirtualProtect(p + 8192, 4096, PAGE_NOACCESS, &old)) return NULL;
    return p;
}

/* ---------- H38-COM-04 + H39-TOC-01: PropSys ---------- */

static void test_propsys_probes_and_staging(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL);
    if (!hps) return;

    HRESULT (WINAPI *pPSGetPropertySystem)(REFIID, void **) =
        (void *)GetProcAddress(hps, "PSGetPropertySystem");
    HRESULT (WINAPI *pPropVariantToStringVector)(REFPROPVARIANT, PWSTR *, ULONG, ULONG *) =
        (void *)GetProcAddress(hps, "PropVariantToStringVector");
    CHECK(pPSGetPropertySystem != NULL);
    CHECK(pPropVariantToStringVector != NULL);
    if (!pPSGetPropertySystem || !pPropVariantToStringVector) return;

    BYTE *pg = alloc_rw_ro_na();
    CHECK(pg != NULL);
    if (!pg) return;
    BYTE *rw = pg;
    BYTE *ro = pg + 4096;
    BYTE *na = pg + 8192;

    IPropertySystem *ps = NULL;
    CHECK(pPSGetPropertySystem(&IID_IPropertySystem, (void **)&ps) == S_OK && ps != NULL);
    if (!ps) { VirtualFree(pg, 0, MEM_RELEASE); return; }

    /* PropertySystem out-pointer & *riid probes */
    CHECK(IPropertySystem_GetPropertyDescription(ps, &PKEY_Title, &IID_IPropertyDescription, (void **)ro) == E_POINTER);
    CHECK(IPropertySystem_GetPropertyDescription(ps, &PKEY_Title, (const GUID *)na, (void **)&rw[0]) == E_INVALIDARG);
    CHECK(IPropertySystem_GetPropertyDescription(ps, (const PROPERTYKEY *)na, &IID_IPropertyDescription, (void **)&rw[0]) == E_INVALIDARG);
    CHECK(IPropertySystem_GetPropertyDescriptionByName(ps, L"System.Title", &IID_IPropertyDescription, (void **)ro) == E_POINTER);
    CHECK(IPropertySystem_GetPropertyDescriptionByName(ps, (LPCWSTR)na, &IID_IPropertyDescription, (void **)&rw[0]) == E_INVALIDARG);
    CHECK(IPropertySystem_EnumeratePropertyDescriptions(ps, PDEF_ALL, &IID_IPropertyDescriptionList, (void **)ro) == E_POINTER);
    CHECK(IPropertySystem_EnumeratePropertyDescriptions(ps, PDEF_ALL, (const GUID *)na, (void **)&rw[0]) == E_INVALIDARG);

    PROPVARIANT pv_ok;
    memset(&pv_ok, 0, sizeof pv_ok);
    pv_ok.vt = VT_LPWSTR;
    pv_ok.pwszVal = (LPWSTR)L"hello";
    CHECK(IPropertySystem_FormatForDisplay(ps, &PKEY_Title, &pv_ok, PDFF_DEFAULT, (LPWSTR)ro, 16) == E_POINTER);
    CHECK(IPropertySystem_FormatForDisplay(ps, (const PROPERTYKEY *)na, &pv_ok, PDFF_DEFAULT, (LPWSTR)rw, 16) == E_POINTER);
    CHECK(IPropertySystem_FormatForDisplayAlloc(ps, &PKEY_Title, &pv_ok, PDFF_DEFAULT, (LPWSTR *)ro) == E_POINTER);
    CHECK(IPropertySystem_FormatForDisplayAlloc(ps, (const PROPERTYKEY *)na, &pv_ok, PDFF_DEFAULT, (LPWSTR *)rw) == E_POINTER);

    /* PropertyDescriptionList probes */
    IPropertyDescriptionList *plist = NULL;
    CHECK(IPropertySystem_EnumeratePropertyDescriptions(ps, PDEF_ALL, &IID_IPropertyDescriptionList, (void **)&plist) == S_OK && plist != NULL);
    if (plist) {
        CHECK(IPropertyDescriptionList_GetCount(plist, (UINT *)ro) == E_POINTER);
        CHECK(IPropertyDescriptionList_GetCount(plist, (UINT *)na) == E_POINTER);
        CHECK(IPropertyDescriptionList_GetAt(plist, 0, &IID_IPropertyDescription, (void **)ro) == E_POINTER);
        CHECK(IPropertyDescriptionList_GetAt(plist, 0, (const GUID *)na, (void **)&rw[0]) == E_INVALIDARG);
        IPropertyDescriptionList_Release(plist);
    }

    /* PropertyDescription probes & GetRelativeDescription */
    IPropertyDescription *pd = NULL;
    CHECK(IPropertySystem_GetPropertyDescriptionByName(ps, L"System.Title", &IID_IPropertyDescription, (void **)&pd) == S_OK && pd != NULL);
    if (pd) {
        /* RW->RO straddling PROPERTYKEY must NOT clobber leading RW bytes */
        memset(rw + 4088, 0x5A, 8);
        CHECK(IPropertyDescription_GetPropertyKey(pd, (PROPERTYKEY *)(rw + 4088)) == E_POINTER);
        CHECK(rw[4088] == 0x5A && rw[4095] == 0x5A);

        CHECK(IPropertyDescription_GetCanonicalName(pd, (LPWSTR *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetPropertyType(pd, (VARTYPE *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetDisplayName(pd, (LPWSTR *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetEditInvitation(pd, (LPWSTR *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetTypeFlags(pd, PDTF_MASK_ALL, (PROPDESC_TYPE_FLAGS *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetViewFlags(pd, (PROPDESC_VIEW_FLAGS *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetDefaultColumnWidth(pd, (UINT *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetDisplayType(pd, (PROPDESC_DISPLAYTYPE *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetColumnState(pd, (SHCOLSTATEF *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetGroupingRange(pd, (PROPDESC_GROUPING_RANGE *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetRelativeDescriptionType(pd, (PROPDESC_RELATIVEDESCRIPTION_TYPE *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetSortDescription(pd, (PROPDESC_SORTDESCRIPTION *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetSortDescriptionLabel(pd, FALSE, (LPWSTR *)ro) == E_POINTER);
        CHECK(IPropertyDescription_GetAggregationType(pd, (PROPDESC_AGGREGATION_TYPE *)ro) == E_POINTER);

        /* Multi-output GetConditionType: RW first arg + RO second arg => E_POINTER & zero clobber */
        *(int *)rw = 0x12345678;
        CHECK(IPropertyDescription_GetConditionType(pd, (PROPDESC_CONDITION_TYPE *)rw, (CONDITION_OPERATION *)ro) == E_POINTER);
        CHECK(*(int *)rw == 0x12345678);

        /* GetRelativeDescription: RW d1 + RO d2 => E_POINTER & d1 untouched */
        *(uintptr_t *)rw = (uintptr_t)0xDEADBEEFu;
        CHECK(IPropertyDescription_GetRelativeDescription(pd, &pv_ok, &pv_ok, (LPWSTR *)rw, (LPWSTR *)ro) == E_POINTER);
        CHECK(*(uintptr_t *)rw == (uintptr_t)0xDEADBEEFu);

        /* GetRelativeDescription: valid pv1 + unmapped pv2 => E_POINTER, d1/d2 NULL (staged, never wrote+freed guest *d1) */
        LPWSTR d1 = (LPWSTR)(uintptr_t)0x1111u, d2 = (LPWSTR)(uintptr_t)0x2222u;
        CHECK(IPropertyDescription_GetRelativeDescription(pd, &pv_ok, (const PROPVARIANT *)na, &d1, &d2) == E_POINTER);
        CHECK(d1 == NULL && d2 == NULL);

        /* GetRelativeDescription: happy path */
        CHECK(IPropertyDescription_GetRelativeDescription(pd, &pv_ok, &pv_ok, &d1, &d2) == S_OK);
        CHECK(d1 != NULL && d2 != NULL && wcscmp(d1, L"hello") == 0 && wcscmp(d2, L"hello") == 0);
        CoTaskMemFree(d1);
        CoTaskMemFree(d2);
        IPropertyDescription_Release(pd);
    }

    /* H39-TOC-01: PropVariantToStringVector staging (bad element 1 must NOT touch prgsz[0]!) */
    {
        LPWSTR vec_elems[2] = { (LPWSTR)L"first", (LPWSTR)na };
        PROPVARIANT pv_vec;
        memset(&pv_vec, 0, sizeof pv_vec);
        pv_vec.vt = VT_VECTOR | VT_LPWSTR;
        pv_vec.calpwstr.cElems = 2;
        pv_vec.calpwstr.pElems = vec_elems;

        LPWSTR out[2] = { (LPWSTR)(uintptr_t)0xCAFEBABEu, (LPWSTR)(uintptr_t)0xFEEDFACEu };
        ULONG got = 99;
        CHECK(pPropVariantToStringVector(&pv_vec, out, 2, &got) == E_POINTER);
        CHECK(got == 0);
        CHECK(out[0] == (LPWSTR)(uintptr_t)0xCAFEBABEu && out[1] == (LPWSTR)(uintptr_t)0xFEEDFACEu);

        /* RW->RO page-straddling prgsz must leave leading RW slot untouched */
        vec_elems[1] = (LPWSTR)L"second";
        LPWSTR *straddle = (LPWSTR *)(rw + 4096 - sizeof(LPWSTR));
        straddle[0] = (LPWSTR)(uintptr_t)0xA5A5A5A5u;
        got = 77;
        CHECK(pPropVariantToStringVector(&pv_vec, straddle, 2, &got) == E_POINTER);
        CHECK(got == 0);
        CHECK(straddle[0] == (LPWSTR)(uintptr_t)0xA5A5A5A5u);

        /* Happy path */
        CHECK(pPropVariantToStringVector(&pv_vec, out, 2, &got) == S_OK);
        CHECK(got == 2 && wcscmp(out[0], L"first") == 0 && wcscmp(out[1], L"second") == 0);
        CoTaskMemFree(out[0]);
        CoTaskMemFree(out[1]);
    }

    IPropertySystem_Release(ps);
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ---------- H41-COR-08: PSFormatPropertyValue guest-low PROPVARIANT *pv ---------- */

typedef struct {
    IPropertyStore iface;
    LONG refs;
    uintptr_t seen_key;
    uintptr_t seen_pv;
} LowAddrStore;

static HRESULT WINAPI las_qi(IPropertyStore *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPropertyStore)) {
        *ppv = This; IPropertyStore_AddRef(This); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI las_addref(IPropertyStore *This) { return (ULONG)InterlockedIncrement(&((LowAddrStore *)This)->refs); }
static ULONG WINAPI las_release(IPropertyStore *This) { return (ULONG)InterlockedDecrement(&((LowAddrStore *)This)->refs); }
static HRESULT WINAPI las_getcount(IPropertyStore *This, DWORD *c) { (void)This; *c = 1; return S_OK; }
static HRESULT WINAPI las_getat(IPropertyStore *This, DWORD i, PROPERTYKEY *k) { (void)This; (void)i; *k = PKEY_Title; return S_OK; }
static HRESULT (WINAPI *g_pPropVariantToStringAlloc)(REFPROPVARIANT, PWSTR *);

static HRESULT WINAPI las_getvalue(IPropertyStore *This, REFPROPERTYKEY key, PROPVARIANT *pv)
{
    LowAddrStore *s = (LowAddrStore *)This;
    s->seen_key = (uintptr_t)key;
    s->seen_pv = (uintptr_t)pv;
    const WCHAR *src = L"LowAddrOK";
    size_t bytes = (wcslen(src) + 1) * sizeof(WCHAR);
    LPWSTR dup = (LPWSTR)CoTaskMemAlloc(bytes);
    if (!dup) return E_OUTOFMEMORY;
    memcpy(dup, src, bytes);
    pv->vt = VT_LPWSTR;
    pv->pwszVal = dup;
    /* Forward pv to propsys export: fails on non-LAA i386 if pv >= 2 GiB! */
    LPWSTR check_s = NULL;
    HRESULT hr = g_pPropVariantToStringAlloc ? g_pPropVariantToStringAlloc(pv, &check_s) : E_FAIL;
    if (check_s) CoTaskMemFree(check_s);
    return hr;
}
static HRESULT WINAPI las_setvalue(IPropertyStore *This, REFPROPERTYKEY key, REFPROPVARIANT pv) { (void)This; (void)key; (void)pv; return E_NOTIMPL; }
static HRESULT WINAPI las_commit(IPropertyStore *This) { (void)This; return S_OK; }

static IPropertyStoreVtbl g_las_vtbl = {
    las_qi, las_addref, las_release, las_getcount, las_getat, las_getvalue, las_setvalue, las_commit
};

static void test_psformatpropertyvalue_low_addr(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    if (!hps) return;
    HRESULT (WINAPI *pPSGetPropertyDescription)(REFPROPERTYKEY, REFIID, void **) =
        (void *)GetProcAddress(hps, "PSGetPropertyDescription");
    HRESULT (WINAPI *pPSFormatPropertyValue)(IPropertyStore *, IPropertyDescription *, PROPDESC_FORMAT_FLAGS, LPWSTR *) =
        (void *)GetProcAddress(hps, "PSFormatPropertyValue");
    g_pPropVariantToStringAlloc = (void *)GetProcAddress(hps, "PropVariantToStringAlloc");
    CHECK(pPSGetPropertyDescription && pPSFormatPropertyValue && g_pPropVariantToStringAlloc);
    if (!pPSGetPropertyDescription || !pPSFormatPropertyValue || !g_pPropVariantToStringAlloc) return;

    IPropertyDescription *pd = NULL;
    CHECK(pPSGetPropertyDescription(&PKEY_Title, &IID_IPropertyDescription, (void **)&pd) == S_OK && pd != NULL);
    if (!pd) return;

    LowAddrStore store;
    memset(&store, 0, sizeof store);
    store.iface.lpVtbl = &g_las_vtbl;
    store.refs = 1;

    LPWSTR disp = NULL;
    HRESULT hr = pPSFormatPropertyValue(&store.iface, pd, PDFF_DEFAULT, &disp);
    CHECK(hr == S_OK);
    CHECK(disp != NULL && wcscmp(disp, L"LowAddrOK") == 0);
    CHECK(store.seen_pv != 0 && store.seen_key != 0);
#if !defined(_WIN64)
    CHECK(store.seen_pv < (uintptr_t)0x80000000u);
    CHECK(store.seen_key < (uintptr_t)0x80000000u);
#endif
    CoTaskMemFree(disp);
    IPropertyDescription_Release(pd);
}

/* ---------- H41-MEM-05 + H41-COR-01: WMI SelfPin re-entrant Release UAF ---------- */

typedef struct {
    IUnknown iface;
    LONG refs;
    IUnknown *target_to_release;
    int triggered;
} DropSelfUnk;

static HRESULT WINAPI dsu_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = This; IUnknown_AddRef(This); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dsu_addref(IUnknown *This)
{
    DropSelfUnk *d = (DropSelfUnk *)This;
    ULONG r = (ULONG)InterlockedIncrement(&d->refs);
    if (d->target_to_release) {
        IUnknown *t = d->target_to_release;
        d->target_to_release = NULL;
        d->triggered++;
        /* Drop caller's last external reference while ClassObject::Put / QualifierSet::Put is inside VariantCopyInd! */
        IUnknown_Release(t);
    }
    return r;
}
static ULONG WINAPI dsu_release(IUnknown *This)
{
    DropSelfUnk *d = (DropSelfUnk *)This;
    return (ULONG)InterlockedDecrement(&d->refs);
}
static IUnknownVtbl g_dsu_vtbl = { dsu_qi, dsu_addref, dsu_release };

/* ---------- H39-TOC-02 + H40-GCA-06: HiPerfEnum::GetObjects post-AddRef RO flip ---------- */

typedef struct {
    IWbemObjectAccess iface;
    LONG refs;
    void *page_to_ro;
} FlipObjAccess;

static HRESULT WINAPI foa_qi(IWbemObjectAccess *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemClassObject) || IsEqualIID(riid, &IID_IWbemObjectAccess)) {
        *ppv = This; IWbemObjectAccess_AddRef(This); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI foa_addref(IWbemObjectAccess *This)
{
    FlipObjAccess *f = (FlipObjAccess *)This;
    ULONG r = (ULONG)InterlockedIncrement(&f->refs);
    if (f->page_to_ro) {
        void *p = f->page_to_ro;
        f->page_to_ro = NULL;
        DWORD old = 0;
        VirtualProtect(p, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static ULONG WINAPI foa_release(IWbemObjectAccess *This)
{
    FlipObjAccess *f = (FlipObjAccess *)This;
    return (ULONG)InterlockedDecrement(&f->refs);
}

static IWbemObjectAccessVtbl g_foa_vtbl;

static void test_wmi_fixes(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL);
    if (!svc) { IWbemLocator_Release(loc); return; }

    /* 1) H41-MEM-05: ClassObject::Put with re-entrant Release inside VariantCopyInd */
    {
        IWbemClassObject *blank = NULL;
        hr = IWbemServices_GetObject(svc, NULL, 0, NULL, &blank, NULL);
        CHECK(hr == S_OK && blank != NULL);
        if (blank) {
            DropSelfUnk dsu;
            dsu.iface.lpVtbl = &g_dsu_vtbl;
            dsu.refs = 1;
            dsu.target_to_release = (IUnknown *)blank;
            dsu.triggered = 0;

            VARIANT v;
            VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = &dsu.iface;
            /* ClassObject::Put rejects VT_UNKNOWN (WBEM_E_TYPE_MISMATCH) AFTER variant_copy_ind runs dsu_addref!
             * Without SelfPin, blank is freed inside dsu_addref -> UAF in Put & __CLASS Put! */
            hr = IWbemClassObject_Put(blank, L"PropA", 0, &v, 0);
            CHECK(dsu.triggered == 1);
            CHECK(hr == WBEM_E_TYPE_MISMATCH);
            CHECK(dsu.refs == 1);
        }

        /* Also test ClassObject::Put("__CLASS", ...) path */
        blank = NULL;
        hr = IWbemServices_GetObject(svc, NULL, 0, NULL, &blank, NULL);
        CHECK(hr == S_OK && blank != NULL);
        if (blank) {
            DropSelfUnk dsu;
            dsu.iface.lpVtbl = &g_dsu_vtbl;
            dsu.refs = 1;
            dsu.target_to_release = (IUnknown *)blank;
            dsu.triggered = 0;

            VARIANT v;
            VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = &dsu.iface;
            hr = IWbemClassObject_Put(blank, L"__CLASS", 0, &v, 0);
            CHECK(dsu.triggered == 1);
            CHECK(hr == WBEM_E_SYSTEM_PROPERTY);
            CHECK(dsu.refs == 1);
        }
    }

    /* 2) H41-COR-01: QualifierSet::Put with re-entrant Release inside VariantCopyInd */
    {
        IWbemClassObject *blank = NULL;
        hr = IWbemServices_GetObject(svc, NULL, 0, NULL, &blank, NULL);
        CHECK(hr == S_OK && blank != NULL);
        if (blank) {
            IWbemQualifierSet *qs = NULL;
            hr = IWbemClassObject_GetQualifierSet(blank, &qs);
            CHECK(hr == S_OK && qs != NULL);
            if (qs) {
                DropSelfUnk dsu;
                dsu.iface.lpVtbl = &g_dsu_vtbl;
                dsu.refs = 1;
                dsu.target_to_release = (IUnknown *)qs;
                dsu.triggered = 0;

                VARIANT v;
                VariantInit(&v);
                v.vt = VT_UNKNOWN;
                v.punkVal = &dsu.iface;
                /* Drop qs's last external ref inside VariantCopyInd -> QualifierSet::Put must survive,
                 * lock owner_->lock_, store qualifier, return S_OK, and release qs cleanly on return! */
                hr = IWbemQualifierSet_Put(qs, L"MyQual", &v, 0);
                CHECK(dsu.triggered == 1);
                CHECK(hr == S_OK);
                /* Stored qualifier still lives on blank -> dsu.refs == 2 until blank is released */
                CHECK(dsu.refs == 2);
                IWbemClassObject_Release(blank);
                CHECK(dsu.refs == 1);
                blank = NULL;
            }
            if (blank) IWbemClassObject_Release(blank);
        }
    }

    /* 3) H39-TOC-02: Enumerator::Next RW->RO straddle + position rollback */
    {
        BYTE *pg = alloc_rw_ro_na();
        CHECK(pg != NULL);
        if (pg) {
            BYTE *rw = pg;
            BYTE *ro = pg + 4096;
            BSTR lang = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"SELECT Name FROM Win32_OperatingSystem");
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
            SysFreeString(lang);
            SysFreeString(q);
            CHECK(hr == S_OK && en != NULL);
            if (en) {
                /* RO returned => WBEM_E_INVALID_PARAMETER */
                IWbemClassObject *obj = (IWbemClassObject *)(uintptr_t)0x55AA55AAu;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, (ULONG *)ro) == WBEM_E_INVALID_PARAMETER);
                CHECK(obj == (IWbemClassObject *)(uintptr_t)0x55AA55AAu);

                /* RW->RO straddling objs => WBEM_E_INVALID_PARAMETER, zero clobber, pos rolled back */
                size_t half = sizeof(IWbemClassObject *) / 2;
                memset(rw + 4096 - half, 0xCC, half);
                ULONG ret = 42;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, (IWbemClassObject **)(rw + 4096 - half), &ret) == WBEM_E_INVALID_PARAMETER);
                CHECK(ret == 42);
                CHECK(rw[4096 - half] == 0xCC && rw[4095] == 0xCC);

                /* Position rolled back: valid Next still fetches the row! */
                obj = NULL;
                ret = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret) == S_OK);
                CHECK(ret == 1 && obj != NULL);
                if (obj) IWbemClassObject_Release(obj);
                IEnumWbemClassObject_Release(en);
            }

            /* 4) H40-GCA-06: NotifEnumerator::Next bad/straddling outputs */
            {
                BSTR nlang = SysAllocString(L"WQL");
                BSTR nq = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
                IEnumWbemClassObject *nen = NULL;
                hr = IWbemServices_ExecNotificationQuery(svc, nlang, nq,
                    WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &nen);
                SysFreeString(nlang);
                SysFreeString(nq);
                CHECK(hr == S_OK && nen != NULL);
                if (nen) {
                    ULONG ret = 99;
                    size_t half = sizeof(IWbemClassObject *) / 2;
                    memset(rw + 4096 - half, 0xDD, half);
                    CHECK(IEnumWbemClassObject_Next(nen, 0, 1, (IWbemClassObject **)(rw + 4096 - half), &ret) == WBEM_E_INVALID_PARAMETER);
                    CHECK(rw[4096 - half] == 0xDD && rw[4095] == 0xDD);
                    IWbemClassObject *o = NULL;
                    CHECK(IEnumWbemClassObject_Next(nen, 0, 1, &o, (ULONG *)ro) == WBEM_E_INVALID_PARAMETER);
                    ret = 55;
                    CHECK(IEnumWbemClassObject_Next(nen, 0, 1, &o, &ret) == WBEM_S_TIMEDOUT);
                    CHECK(ret == 0);
                    IEnumWbemClassObject_Release(nen);
                }
            }

            /* 5) H39-TOC-02 / H41-COR-10: HiPerfEnum::GetObjects post-AddRef RO flip & rollback */
            {
                IWbemRefresher *refr = NULL;
                IWbemConfigureRefresher *cfg = NULL;
                hr = CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&refr);
                CHECK(hr == S_OK && refr != NULL);
                if (refr) {
                    hr = IWbemRefresher_QueryInterface(refr, &IID_IWbemConfigureRefresher, (void **)&cfg);
                    CHECK(hr == S_OK && cfg != NULL);
                }
                IWbemHiPerfEnum *hpe = NULL;
                LONG eid = 0;
                if (cfg) {
                    hr = IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_PerfFormattedData_PerfOS_Processor", 0, NULL, &hpe, &eid);
                    CHECK(hr == S_OK && hpe != NULL);
                }
                if (hpe) {
                    IWbemHiPerfEnum_RemoveAll(hpe, 0);
                    memset(&g_foa_vtbl, 0, sizeof g_foa_vtbl);
                    g_foa_vtbl.QueryInterface = foa_qi;
                    g_foa_vtbl.AddRef = foa_addref;
                    g_foa_vtbl.Release = foa_release;

                    FlipObjAccess a1, a2;
                    memset(&a1, 0, sizeof a1);
                    memset(&a2, 0, sizeof a2);
                    a1.iface.lpVtbl = &g_foa_vtbl; a1.refs = 1;
                    a2.iface.lpVtbl = &g_foa_vtbl; a2.refs = 1;

                    LONG ids[2] = { 101, 102 };
                    IWbemObjectAccess *in_arr[2] = { &a1.iface, &a2.iface };
                    CHECK(IWbemHiPerfEnum_AddObjects(hpe, 0, 2, ids, in_arr) == S_OK);
                    CHECK(a1.refs == 2 && a2.refs == 2);

                    /* Allocate a fresh RW page for objs; a2->AddRef() flips it to PAGE_READONLY mid-GetObjects! */
                    BYTE *flip_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    CHECK(flip_pg != NULL);
                    if (flip_pg) {
                        a2.page_to_ro = flip_pg;
                        ULONG ret = 77;
                        hr = IWbemHiPerfEnum_GetObjects(hpe, 0, 2, (IWbemObjectAccess **)flip_pg, &ret);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER);
                        CHECK(ret == 0);
                        /* BOTH a1 and a2 AddRefs must have been rolled back! */
                        CHECK(a1.refs == 2 && a2.refs == 2);
                        VirtualFree(flip_pg, 0, MEM_RELEASE);
                    }
                    IWbemHiPerfEnum_RemoveAll(hpe, 0);
                    CHECK(a1.refs == 1 && a2.refs == 1);
                    IWbemHiPerfEnum_Release(hpe);
                }
                if (cfg) IWbemConfigureRefresher_Release(cfg);
                if (refr) IWbemRefresher_Release(refr);
            }

            /* 6) H41-MEM-08: WbemContext::GetValue / DeleteValue bad pointers */
            {
                IWbemContext *ctx = NULL;
                hr = CoCreateInstance(&CLSID_WbemContext_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx);
                CHECK(hr == S_OK && ctx != NULL);
                if (ctx) {
                    VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 42;
                    CHECK(IWbemContext_SetValue(ctx, L"K", 0, &v) == S_OK);
                    CHECK(IWbemContext_GetValue(ctx, (LPCWSTR)pg + 8192, 0, &v) == WBEM_E_INVALID_PARAMETER);
                    CHECK(IWbemContext_GetValue(ctx, L"K", 0, (VARIANT *)ro) == WBEM_E_INVALID_PARAMETER);
                    CHECK(IWbemContext_DeleteValue(ctx, (LPCWSTR)pg + 8192, 0) == WBEM_E_INVALID_PARAMETER);
                    CHECK(IWbemContext_Clone(ctx, (IWbemContext **)ro) == WBEM_E_INVALID_PARAMETER);
                    CHECK(IWbemContext_GetNames(ctx, 0, (SAFEARRAY **)ro) == WBEM_E_INVALID_PARAMETER);
                    IWbemContext_Release(ctx);
                }
            }

            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    test_propsys_probes_and_staging();
    test_psformatpropertyvalue_low_addr();
    test_wmi_fixes();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H42_P0_PROPSYS_WMI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H42_P0_PROPSYS_WMI_1440 OK\n");
    return 0;
}
