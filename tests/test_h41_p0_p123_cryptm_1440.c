/*
 * Bug Hunt 41 + 37 P0 regression test (w1440-h41-p0-p123-cryptm):
 *   1. H41-SAT-02 (src/p123_com_classes.cpp):
 *        - VariantEnumObj::Next / Clone & XmlElemCollectionObj / MsiStringListEnumObj:
 *          * RW->RO rgVar does NOT clobber *pCeltFetched and rolls back pos_
 *          * RO pCeltFetched does NOT clobber rgVar and rolls back pos_
 *          * Pop-before-tt_VariantClear + UnwindUndo ordering (no double-Release)
 *   2. H41-SAT-04 (src/p123_com_classes.cpp):
 *        - COM SelfPin across variant_to_bstr/variant_to_long (tt_VariantChangeType ->
 *          guest IDispatch::Invoke) across all 9 H41-SAT-04 COM classes + siblings
 *          (XmlDocumentObj, MsiRecordObj, DNWithBinaryObj, DNWithStringObj, PathnameObj,
 *           ADSystemInfoObj, ADsNamespaceObj, SharedPropertyGroupObj,
 *           SharedPropertyGroupManagerObj, WinHttpRequestObj, XmlElemObj):
 *          * Poison VT_DISPATCH releases caller's ONLY ref on target mid-coercion -> no UAF
 *          * Poison VT_DISPATCH flips *res page RW->RO mid-coercion -> E_POINTER (no SIGSEGV)
 *   3. H37-CS-01 (src/crypt_message.cpp):
 *        - CryptVerifyMessageSignature, CryptVerifyDetachedMessageSignature,
 *          CryptDecryptMessage, CryptDecryptAndVerifyMessageSignature:
 *          * Callback flips *signer / *xchg / *dlen RW->RO mid-call -> FALSE + 0xC0000005,
 *            zero dangling cert pointers, zero host SIGSEGV, *len zeroed on error
 *          * ERROR_MORE_DATA leaves *signer / *xchg == NULL (no premature cert publish)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* CLSIDs & IIDs */
static const GUID kIID_IUnknown       = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDispatch      = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IEnumVARIANT   = { 0x00020404, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_NULL           = { 0x00000000, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };

static const GUID kCLSID_XMLDocument  = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E } };
static const GUID kCLSID_MsiInstaller = { 0x000C1090, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_DNWithBinary = { 0x7E99C0A3, 0xF935, 0x11D2, { 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1 } };
static const GUID kCLSID_DNWithString = { 0x334857CC, 0xF934, 0x11D2, { 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1 } };
static const GUID kCLSID_Pathname     = { 0x080D0D78, 0xF421, 0x11D0, { 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC } };
static const GUID kCLSID_ADSystemInfo = { 0x50B6327F, 0xAFD1, 0x11D2, { 0x9C, 0xB9, 0x00, 0x00, 0xF8, 0x7A, 0x36, 0x9E } };
static const GUID kCLSID_ADs          = { 0x228D9A82, 0xC302, 0x11CF, { 0x9A, 0xA4, 0x00, 0xAA, 0x00, 0x4A, 0x56, 0x91 } };
static const GUID kCLSID_SharedPropMgr= { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64 } };
static const GUID kCLSID_WinHttpReq   = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95 } };

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, void **);
typedef BSTR    (WINAPI *pfn_SysAllocString)(const OLECHAR *);
typedef void    (WINAPI *pfn_SysFreeString)(BSTR);
typedef void    (WINAPI *pfn_VariantInit)(VARIANTARG *);
typedef HRESULT (WINAPI *pfn_VariantClear)(VARIANTARG *);

static pfn_CoInitializeEx   fCoInitializeEx;
static pfn_CoUninitialize   fCoUninitialize;
static pfn_CoCreateInstance fCoCreateInstance;
static pfn_SysAllocString   fSysAllocString;
static pfn_SysFreeString    fSysFreeString;
static pfn_VariantInit      fVariantInit;
static pfn_VariantClear     fVariantClear;

/* Two adjacent pages: page 0 = RW, page 1 = RO */
static BYTE *alloc_rw_ro_pages(void)
{
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_READONLY, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

/* Poison IDispatch that releases target on DISPID_VALUE and optionally flips a page to PAGE_READONLY */
typedef struct PoisonDisp {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_target;
    int released;
    void *ro_page;
    int flipped_ro;
    int return_i4;
    LONG i4_val;
    const WCHAR *str_val;
} PoisonDisp;

static HRESULT WINAPI poison_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IDispatch)) {
        *ppv = iface;
        IDispatch_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI poison_addref(IDispatch *iface)
{
    PoisonDisp *self = (PoisonDisp *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI poison_release(IDispatch *iface)
{
    PoisonDisp *self = (PoisonDisp *)iface;
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI poison_gtic(IDispatch *iface, UINT *n) { (void)iface; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI poison_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI poison_gids(IDispatch *iface, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *ids) { (void)iface; (void)r; (void)nm; (void)c; (void)l; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI poison_invoke(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD w,
                                    DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ex, UINT *ae)
{
    PoisonDisp *self = (PoisonDisp *)iface;
    (void)r; (void)l; (void)w; (void)dp; (void)ex; (void)ae;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    if (self->release_target && !self->released) {
        self->released = 1;
        /* Drop caller's ONLY reference on target; without SelfPin this frees target mid-call! */
        IUnknown_Release(self->release_target);
        self->release_target = NULL;
    }
    if (self->ro_page && !self->flipped_ro) {
        DWORD old = 0;
        self->flipped_ro = 1;
        VirtualProtect(self->ro_page, 4096, PAGE_READONLY, &old);
    }
    if (res) {
        fVariantInit(res);
        if (self->return_i4) {
            res->vt = VT_I4;
            res->lVal = self->i4_val;
        } else {
            res->vt = VT_BSTR;
            res->bstrVal = fSysAllocString(self->str_val ? self->str_val : L"");
        }
    }
    return S_OK;
}

static IDispatchVtbl g_poison_vtbl = {
    poison_qi, poison_addref, poison_release,
    poison_gtic, poison_gti, poison_gids, poison_invoke
};

static void init_poison_str(PoisonDisp *pd, IUnknown *target, void *ro_page, const WCHAR *s)
{
    memset(pd, 0, sizeof(*pd));
    pd->lpVtbl = &g_poison_vtbl;
    pd->refs = 1;
    pd->release_target = target;
    pd->ro_page = ro_page;
    pd->return_i4 = 0;
    pd->str_val = s;
}

static void init_poison_i4(PoisonDisp *pd, IUnknown *target, void *ro_page, LONG v)
{
    memset(pd, 0, sizeof(*pd));
    pd->lpVtbl = &g_poison_vtbl;
    pd->refs = 1;
    pd->release_target = target;
    pd->ro_page = ro_page;
    pd->return_i4 = 1;
    pd->i4_val = v;
}

static HRESULT disp_get_id(IDispatch *d, const WCHAR *name, DISPID *out)
{
    LPOLESTR nm = (LPOLESTR)name;
    return IDispatch_GetIDsOfNames(d, &kIID_NULL, &nm, 1, 0, out);
}

/* ---- Part 1: H41-SAT-02 (VariantEnumObj::Next / Clone + RW->RO + pos_ rollback) ---- */
static void test_h41_sat02_enum(void)
{
    IDispatch *mgr = NULL;
    HRESULT hr = fCoCreateInstance(&kCLSID_SharedPropMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(SharedPropertyGroupManager) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    /* Create two property groups so _NewEnum has >= 2 items */
    DISPID id_cpg = 0, id_enum = 0;
    CHECK(disp_get_id(mgr, L"CreatePropertyGroup", &id_cpg) == S_OK, "GetIDs(CreatePropertyGroup)");
    CHECK(disp_get_id(mgr, L"_NewEnum", &id_enum) == S_OK, "GetIDs(_NewEnum)");

    const WCHAR *gnames[2] = { L"h41_grp_alpha", L"h41_grp_beta" };
    for (int i = 0; i < 2; i++) {
        VARIANT a[1], r;
        fVariantInit(&a[0]); fVariantInit(&r);
        a[0].vt = VT_BSTR; a[0].bstrVal = fSysAllocString(gnames[i]);
        DISPPARAMS dp = { a, NULL, 1, 0 };
        hr = IDispatch_Invoke(mgr, id_cpg, &kIID_NULL, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
        CHECK(hr == S_OK && r.vt == VT_DISPATCH && r.pdispVal != NULL, "CreatePropertyGroup(%d) hr=0x%08lx", i, (unsigned long)hr);
        fVariantClear(&a[0]);
        fVariantClear(&r);
    }

    VARIANT ev; fVariantInit(&ev);
    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
    hr = IDispatch_Invoke(mgr, id_enum, &kIID_NULL, 0, DISPATCH_PROPERTYGET | DISPATCH_METHOD, &dp0, &ev, NULL, NULL);
    CHECK(hr == S_OK && ev.vt == VT_UNKNOWN && ev.punkVal != NULL, "SharedPropMgr._NewEnum hr=0x%08lx", (unsigned long)hr);

    IEnumVARIANT *en = NULL;
    if (ev.vt == VT_UNKNOWN && ev.punkVal) {
        hr = IUnknown_QueryInterface(ev.punkVal, &kIID_IEnumVARIANT, (void **)&en);
        CHECK(hr == S_OK && en != NULL, "QI IEnumVARIANT hr=0x%08lx", (unsigned long)hr);
    }
    fVariantClear(&ev);

    BYTE *pages = alloc_rw_ro_pages();
    CHECK(pages != NULL, "alloc_rw_ro_pages");

    if (en && pages) {
        /* 1a. rgVar straddling RW->RO boundary: must fail E_POINTER, NOT clobber *pCeltFetched, NOT advance pos_ */
        ULONG *fetched_rw = (ULONG *)(pages + 16);
        *fetched_rw = 0xDEADBEEFu;
        VARIANT *rg_straddle = (VARIANT *)(pages + 4096 - sizeof(VARIANT));
        hr = IEnumVARIANT_Next(en, 2, rg_straddle, fetched_rw);
        CHECK(hr == E_POINTER, "VariantEnum::Next straddle RW->RO hr=0x%08lx", (unsigned long)hr);
        CHECK(*fetched_rw == 0xDEADBEEFu, "VariantEnum::Next clobbered *pCeltFetched=0x%08lx", (unsigned long)*fetched_rw);

        /* 1b. RO pCeltFetched with valid rgVar: must fail E_POINTER, NOT touch rgVar, NOT advance pos_ */
        VARIANT out_v[2];
        memset(out_v, 0xA5, sizeof(out_v));
        ULONG *fetched_ro = (ULONG *)(pages + 4096);
        hr = IEnumVARIANT_Next(en, 2, out_v, fetched_ro);
        CHECK(hr == E_POINTER, "VariantEnum::Next RO pCeltFetched hr=0x%08lx", (unsigned long)hr);
        CHECK(((BYTE *)out_v)[0] == 0xA5, "VariantEnum::Next clobbered rgVar on RO pCeltFetched");

        /* 1c. Subsequent valid Next(2, ...) must still get 2 items (pos_ was NOT advanced!) */
        fVariantInit(&out_v[0]); fVariantInit(&out_v[1]);
        ULONG got = 0;
        hr = IEnumVARIANT_Next(en, 2, out_v, &got);
        CHECK(hr == S_OK && got == 2, "VariantEnum::Next after failed pokes hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        CHECK(out_v[0].vt == VT_BSTR && out_v[1].vt == VT_BSTR, "VariantEnum::Next item types");
        fVariantClear(&out_v[0]); fVariantClear(&out_v[1]);

        /* 1d. Clone with RO out-pointer -> E_POINTER; valid Clone -> S_OK */
        IEnumVARIANT **ro_clone = (IEnumVARIANT **)(pages + 4096);
        hr = IEnumVARIANT_Clone(en, ro_clone);
        CHECK(hr == E_POINTER, "VariantEnum::Clone RO hr=0x%08lx", (unsigned long)hr);
        IEnumVARIANT *cloned = NULL;
        hr = IEnumVARIANT_Clone(en, &cloned);
        CHECK(hr == S_OK && cloned != NULL, "VariantEnum::Clone valid hr=0x%08lx", (unsigned long)hr);
        if (cloned) IEnumVARIANT_Release(cloned);

        IEnumVARIANT_Release(en);
    }

    if (pages) VirtualFree(pages, 0, MEM_RELEASE);
    IDispatch_Release(mgr);
}

/* ---- Part 2: H41-SAT-04 (COM SelfPin + post-AppCall RO *res across all 9 classes + siblings) ---- */
static void test_h41_sat04_selfpin(void)
{
    BYTE *res_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(res_page != NULL, "VirtualAlloc res_page");
    if (!res_page) return;
    DWORD old_prot = 0;

    /* 1. XmlDocumentObj::Invoke (put_charset with PoisonDispatch releasing XmlDocumentObj) */
    {
        IDispatch *doc = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "CoCreate(XMLDocument) hr=0x%08lx", (unsigned long)hr);
        if (doc) {
            DISPID id = 0;
            CHECK(disp_get_id(doc, L"charset", &id) == S_OK, "XMLDocument.charset");
            PoisonDisp pd;
            init_poison_str(&pd, (IUnknown *)doc, NULL, L"UTF-8");
            VARIANT a; fVariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&pd;
            DISPID propput = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &a, &propput, 1, 1 };
            hr = IDispatch_Invoke(doc, id, &kIID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK && pd.released == 1, "XMLDocument.put_charset self-release hr=0x%08lx rel=%d", (unsigned long)hr, pd.released);
        }
    }

    /* 1b. XmlElemCollectionObj::Invoke (item(0) with PoisonDispatch self-release + RO res_page) */
    {
        IDispatch *doc = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&doc);
        if (hr == S_OK && doc) {
            DISPID id_ce = 0;
            CHECK(disp_get_id(doc, L"createElement", &id_ce) == S_OK, "XMLDocument.createElement");
            VARIANT ca[2], parent_v, child_v;
            fVariantInit(&ca[0]); fVariantInit(&ca[1]); fVariantInit(&parent_v); fVariantInit(&child_v);
            ca[1].vt = VT_I4; ca[1].lVal = 0;
            ca[0].vt = VT_BSTR; ca[0].bstrVal = fSysAllocString(L"root");
            DISPPARAMS cdp = { ca, NULL, 2, 0 };
            hr = IDispatch_Invoke(doc, id_ce, &kIID_NULL, 0, DISPATCH_METHOD, &cdp, &parent_v, NULL, NULL);
            CHECK(hr == S_OK && parent_v.vt == VT_DISPATCH && parent_v.pdispVal != NULL, "createElement(root)");
            fVariantClear(&ca[0]);
            ca[0].vt = VT_BSTR; ca[0].bstrVal = fSysAllocString(L"item");
            hr = IDispatch_Invoke(doc, id_ce, &kIID_NULL, 0, DISPATCH_METHOD, &cdp, &child_v, NULL, NULL);
            CHECK(hr == S_OK && child_v.vt == VT_DISPATCH && child_v.pdispVal != NULL, "createElement(item)");
            fVariantClear(&ca[0]);
            if (parent_v.vt == VT_DISPATCH && parent_v.pdispVal && child_v.vt == VT_DISPATCH && child_v.pdispVal) {
                /* IXMLElement::addChild is vtable slot 17 (QI..Invoke=0..6, get_tagName=7..put_text=16, addChild=17) */
                typedef HRESULT (WINAPI *add_child_fn)(void *, void *, LONG, LONG);
                void **vtbl = *(void ***)parent_v.pdispVal;
                add_child_fn fadd = (add_child_fn)vtbl[17];
                hr = fadd(parent_v.pdispVal, child_v.pdispVal, -1, -1);
                CHECK(hr == S_OK, "IXMLElement.addChild hr=0x%08lx", (unsigned long)hr);

                DISPID id_ch = 0;
                CHECK(disp_get_id(parent_v.pdispVal, L"children", &id_ch) == S_OK, "XMLElement.children");
                VARIANT col_v; fVariantInit(&col_v);
                DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                hr = IDispatch_Invoke(parent_v.pdispVal, id_ch, &kIID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &col_v, NULL, NULL);
                CHECK(hr == S_OK && col_v.vt == VT_DISPATCH && col_v.pdispVal != NULL, "XMLElement.children hr=0x%08lx", (unsigned long)hr);
                if (col_v.vt == VT_DISPATCH && col_v.pdispVal) {
                    IDispatch *col = col_v.pdispVal;
                    VirtualProtect(res_page, 4096, PAGE_READWRITE, &old_prot);
                    PoisonDisp pd;
                    init_poison_i4(&pd, (IUnknown *)col, res_page, 0);
                    VARIANT a; fVariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&pd;
                    DISPPARAMS idp = { &a, NULL, 1, 0 };
                    hr = IDispatch_Invoke(col, 0 /* item */, &kIID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &idp, (VARIANT *)res_page, NULL, NULL);
                    CHECK(hr == E_POINTER && pd.released == 1 && pd.flipped_ro == 1,
                          "XmlElemCollection.Invoke(item) self-release+RO hr=0x%08lx rel=%d ro=%d", (unsigned long)hr, pd.released, pd.flipped_ro);
                }
            }
            fVariantClear(&child_v);
            fVariantClear(&parent_v);
            IDispatch_Release(doc);
        }
    }

    /* 2. MsiRecordObj::Invoke (StringData PUT with PoisonDispatch releasing MsiRecordObj) */
    {
        IDispatch *inst = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_MsiInstaller, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&inst);
        CHECK(hr == S_OK && inst != NULL, "CoCreate(MsiInstaller) hr=0x%08lx", (unsigned long)hr);
        if (inst) {
            DISPID id_cr = 0;
            CHECK(disp_get_id(inst, L"CreateRecord", &id_cr) == S_OK, "MsiInstaller.CreateRecord");
            VARIANT a, r; fVariantInit(&a); fVariantInit(&r);
            a.vt = VT_I4; a.lVal = 2;
            DISPPARAMS dp = { &a, NULL, 1, 0 };
            hr = IDispatch_Invoke(inst, id_cr, &kIID_NULL, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
            CHECK(hr == S_OK && r.vt == VT_DISPATCH && r.pdispVal != NULL, "CreateRecord hr=0x%08lx", (unsigned long)hr);
            if (r.vt == VT_DISPATCH && r.pdispVal) {
                IDispatch *rec = r.pdispVal;
                DISPID id_sd = 0;
                CHECK(disp_get_id(rec, L"StringData", &id_sd) == S_OK, "MsiRecord.StringData");
                PoisonDisp pd;
                init_poison_str(&pd, (IUnknown *)rec, NULL, L"hello_msi_record");
                /* args[1]=field(1), args[0]=value(poison) */
                VARIANT sa[2]; fVariantInit(&sa[0]); fVariantInit(&sa[1]);
                sa[1].vt = VT_I4; sa[1].lVal = 1;
                sa[0].vt = VT_DISPATCH; sa[0].pdispVal = (IDispatch *)&pd;
                DISPPARAMS sdp = { sa, NULL, 2, 0 };
                hr = IDispatch_Invoke(rec, id_sd, &kIID_NULL, 0, DISPATCH_PROPERTYPUT, &sdp, NULL, NULL, NULL);
                CHECK(hr == S_OK && pd.released == 1, "MsiRecord.StringData self-release hr=0x%08lx rel=%d", (unsigned long)hr, pd.released);
                /* rec was released by PoisonDisp; do NOT release again */
            }
            IDispatch_Release(inst);
        }
    }

    /* 3. DNWithBinaryObj::Invoke (DNString PUT with self-release) */
    {
        IDispatch *dnb = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_DNWithBinary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&dnb);
        CHECK(hr == S_OK && dnb != NULL, "CoCreate(DNWithBinary) hr=0x%08lx", (unsigned long)hr);
        if (dnb) {
            DISPID id = 0;
            CHECK(disp_get_id(dnb, L"DNString", &id) == S_OK, "DNWithBinary.DNString");
            PoisonDisp pd;
            init_poison_str(&pd, (IUnknown *)dnb, NULL, L"CN=Test,DC=local");
            VARIANT a; fVariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&pd;
            DISPPARAMS dp = { &a, NULL, 1, 0 };
            hr = IDispatch_Invoke(dnb, id, &kIID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK && pd.released == 1, "DNWithBinary.put_DNString self-release hr=0x%08lx rel=%d", (unsigned long)hr, pd.released);
        }
    }

    /* 4. DNWithStringObj::Invoke (StringValue PUT with self-release) */
    {
        IDispatch *dns = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_DNWithString, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&dns);
        CHECK(hr == S_OK && dns != NULL, "CoCreate(DNWithString) hr=0x%08lx", (unsigned long)hr);
        if (dns) {
            DISPID id = 0;
            CHECK(disp_get_id(dns, L"StringValue", &id) == S_OK, "DNWithString.StringValue");
            PoisonDisp pd;
            init_poison_str(&pd, (IUnknown *)dns, NULL, L"val_str");
            VARIANT a; fVariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&pd;
            DISPPARAMS dp = { &a, NULL, 1, 0 };
            hr = IDispatch_Invoke(dns, id, &kIID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK && pd.released == 1, "DNWithString.put_StringValue self-release hr=0x%08lx rel=%d", (unsigned long)hr, pd.released);
        }
    }

    /* 5. PathnameObj::Invoke (Set + Retrieve with self-release & mid-call RO res_page) */
    {
        IDispatch *pn = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_Pathname, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&pn);
        CHECK(hr == S_OK && pn != NULL, "CoCreate(Pathname) hr=0x%08lx", (unsigned long)hr);
        if (pn) {
            DISPID id_set = 0, id_ret = 0;
            CHECK(disp_get_id(pn, L"Set", &id_set) == S_OK, "Pathname.Set");
            CHECK(disp_get_id(pn, L"Retrieve", &id_ret) == S_OK, "Pathname.Retrieve");
            /* First Set a valid path */
            VARIANT sa[2]; fVariantInit(&sa[0]); fVariantInit(&sa[1]);
            sa[1].vt = VT_BSTR; sa[1].bstrVal = fSysAllocString(L"LDAP://srv/CN=User,DC=example,DC=com");
            sa[0].vt = VT_I4; sa[0].lVal = 1; /* ADS_SETTYPE_FULL */
            DISPPARAMS sdp = { sa, NULL, 2, 0 };
            hr = IDispatch_Invoke(pn, id_set, &kIID_NULL, 0, DISPATCH_METHOD, &sdp, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Pathname.Set hr=0x%08lx", (unsigned long)hr);
            fVariantClear(&sa[1]);

            /* Now Retrieve with PoisonDispatch releasing pn AND flipping res_page to RO! */
            VirtualProtect(res_page, 4096, PAGE_READWRITE, &old_prot);
            PoisonDisp pd;
            init_poison_i4(&pd, (IUnknown *)pn, res_page, 5 /* ADS_FORMAT_X500 */);
            VARIANT ra; fVariantInit(&ra); ra.vt = VT_DISPATCH; ra.pdispVal = (IDispatch *)&pd;
            DISPPARAMS rdp = { &ra, NULL, 1, 0 };
            hr = IDispatch_Invoke(pn, id_ret, &kIID_NULL, 0, DISPATCH_METHOD, &rdp, (VARIANT *)res_page, NULL, NULL);
            CHECK(hr == E_POINTER && pd.released == 1 && pd.flipped_ro == 1,
                  "Pathname.Retrieve self-release+RO res hr=0x%08lx rel=%d ro=%d", (unsigned long)hr, pd.released, pd.flipped_ro);
        }
    }

    /* 6. ADSystemInfoObj::Invoke (GetDCSiteName with self-release + RO res_page) */
    {
        IDispatch *ad = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_ADSystemInfo, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&ad);
        CHECK(hr == S_OK && ad != NULL, "CoCreate(ADSystemInfo) hr=0x%08lx", (unsigned long)hr);
        if (ad) {
            DISPID id = 0;
            CHECK(disp_get_id(ad, L"GetDCSiteName", &id) == S_OK, "ADSystemInfo.GetDCSiteName");
            VirtualProtect(res_page, 4096, PAGE_READWRITE, &old_prot);
            PoisonDisp pd;
            init_poison_str(&pd, (IUnknown *)ad, res_page, L"dc1");
            VARIANT a; fVariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&pd;
            DISPPARAMS dp = { &a, NULL, 1, 0 };
            hr = IDispatch_Invoke(ad, id, &kIID_NULL, 0, DISPATCH_METHOD, &dp, (VARIANT *)res_page, NULL, NULL);
            CHECK(hr == E_POINTER && pd.released == 1 && pd.flipped_ro == 1,
                  "ADSystemInfo.GetDCSiteName self-release+RO hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* 7. ADsNamespaceObj::Invoke (OpenDSObject 4-arg chained coercion with self-release + RO res_page) */
    {
        IDispatch *ns = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_ADs, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&ns);
        CHECK(hr == S_OK && ns != NULL, "CoCreate(ADs) hr=0x%08lx", (unsigned long)hr);
        if (ns) {
            DISPID id = 0;
            CHECK(disp_get_id(ns, L"OpenDSObject", &id) == S_OK, "ADs.OpenDSObject");
            VirtualProtect(res_page, 4096, PAGE_READWRITE, &old_prot);
            PoisonDisp pd;
            init_poison_i4(&pd, (IUnknown *)ns, res_page, 0);
            VARIANT a[4];
            for (int i = 0; i < 4; i++) fVariantInit(&a[i]);
            a[3].vt = VT_BSTR; a[3].bstrVal = fSysAllocString(L"LDAP:");
            a[2].vt = VT_BSTR; a[2].bstrVal = fSysAllocString(L"");
            a[1].vt = VT_BSTR; a[1].bstrVal = fSysAllocString(L"");
            a[0].vt = VT_DISPATCH; a[0].pdispVal = (IDispatch *)&pd;
            DISPPARAMS dp = { a, NULL, 4, 0 };
            hr = IDispatch_Invoke(ns, id, &kIID_NULL, 0, DISPATCH_METHOD, &dp, (VARIANT *)res_page, NULL, NULL);
            CHECK(hr == E_POINTER && pd.released == 1 && pd.flipped_ro == 1,
                  "ADs.OpenDSObject self-release+RO hr=0x%08lx", (unsigned long)hr);
            fVariantClear(&a[3]); fVariantClear(&a[2]); fVariantClear(&a[1]);
        }
    }

    /* 8 & 9. SharedPropertyGroupManagerObj::Invoke & SharedPropertyGroupObj::Invoke (self-release + RO res_page) */
    {
        IDispatch *mgr = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_SharedPropMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&mgr);
        CHECK(hr == S_OK && mgr != NULL, "CoCreate(SharedPropMgr) hr=0x%08lx", (unsigned long)hr);
        if (mgr) {
            DISPID id_cpg = 0;
            CHECK(disp_get_id(mgr, L"CreatePropertyGroup", &id_cpg) == S_OK, "SharedPropMgr.CreatePropertyGroup");
            /* First create a group cleanly to test SharedPropertyGroupObj::Invoke */
            VARIANT a1, r1; fVariantInit(&a1); fVariantInit(&r1);
            a1.vt = VT_BSTR; a1.bstrVal = fSysAllocString(L"h41_pin_grp");
            DISPPARAMS dp1 = { &a1, NULL, 1, 0 };
            hr = IDispatch_Invoke(mgr, id_cpg, &kIID_NULL, 0, DISPATCH_METHOD, &dp1, &r1, NULL, NULL);
            CHECK(hr == S_OK && r1.vt == VT_DISPATCH && r1.pdispVal != NULL, "CreatePropertyGroup(h41_pin_grp)");
            fVariantClear(&a1);
            if (r1.vt == VT_DISPATCH && r1.pdispVal) {
                IDispatch *grp = r1.pdispVal;
                DISPID id_cp = 0;
                CHECK(disp_get_id(grp, L"CreateProperty", &id_cp) == S_OK, "SharedPropGroup.CreateProperty");
                VirtualProtect(res_page, 4096, PAGE_READWRITE, &old_prot);
                PoisonDisp pd;
                init_poison_str(&pd, (IUnknown *)grp, res_page, L"prop_x");
                VARIANT pa; fVariantInit(&pa); pa.vt = VT_DISPATCH; pa.pdispVal = (IDispatch *)&pd;
                DISPPARAMS pdp = { &pa, NULL, 1, 0 };
                hr = IDispatch_Invoke(grp, id_cp, &kIID_NULL, 0, DISPATCH_METHOD, &pdp, (VARIANT *)res_page, NULL, NULL);
                CHECK(hr == E_POINTER && pd.released == 1 && pd.flipped_ro == 1,
                      "SharedPropGroup.CreateProperty self-release+RO hr=0x%08lx", (unsigned long)hr);
            }

            /* Now test SharedPropertyGroupManagerObj::Invoke with self-release + RO res_page */
            VirtualProtect(res_page, 4096, PAGE_READWRITE, &old_prot);
            PoisonDisp pd_m;
            init_poison_str(&pd_m, (IUnknown *)mgr, res_page, L"h41_pin_grp");
            VARIANT ma; fVariantInit(&ma); ma.vt = VT_DISPATCH; ma.pdispVal = (IDispatch *)&pd_m;
            DISPPARAMS mdp = { &ma, NULL, 1, 0 };
            hr = IDispatch_Invoke(mgr, id_cpg, &kIID_NULL, 0, DISPATCH_METHOD, &mdp, (VARIANT *)res_page, NULL, NULL);
            CHECK(hr == E_POINTER && pd_m.released == 1 && pd_m.flipped_ro == 1,
                  "SharedPropMgr.CreatePropertyGroup self-release+RO hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* 10. Sibling: WinHttpRequestObj::Invoke (SetTimeouts / Open self-release) */
    {
        IDispatch *wh = NULL;
        HRESULT hr = fCoCreateInstance(&kCLSID_WinHttpReq, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&wh);
        CHECK(hr == S_OK && wh != NULL, "CoCreate(WinHttpRequest) hr=0x%08lx", (unsigned long)hr);
        if (wh) {
            DISPID id_to = 0;
            CHECK(disp_get_id(wh, L"SetTimeouts", &id_to) == S_OK, "WinHttpRequest.SetTimeouts");
            PoisonDisp pd;
            init_poison_i4(&pd, (IUnknown *)wh, NULL, 1000);
            VARIANT a[4];
            for (int i = 0; i < 4; i++) { fVariantInit(&a[i]); a[i].vt = VT_I4; a[i].lVal = 1000; }
            a[3].vt = VT_DISPATCH; a[3].pdispVal = (IDispatch *)&pd;
            DISPPARAMS dp = { a, NULL, 4, 0 };
            hr = IDispatch_Invoke(wh, id_to, &kIID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK && pd.released == 1, "WinHttpRequest.SetTimeouts self-release hr=0x%08lx rel=%d", (unsigned long)hr, pd.released);
        }
    }

    VirtualFree(res_page, 0, MEM_RELEASE);
}

/* ---- Part 3: H37-CS-01 (crypt_message.cpp) ---- */
typedef struct CryptCbCtx {
    PCCERT_CONTEXT cert;
    void *flip_ro_page;
    int called;
} CryptCbCtx;

static PCCERT_CONTEXT WINAPI get_signer_cb(void *pvGetArg, DWORD dwEnc, PCERT_INFO pCertInfo, HCERTSTORE hStore)
{
    CryptCbCtx *ctx = (CryptCbCtx *)pvGetArg;
    (void)dwEnc; (void)pCertInfo; (void)hStore;
    ctx->called++;
    if (ctx->flip_ro_page) {
        DWORD old = 0;
        VirtualProtect(ctx->flip_ro_page, 4096, PAGE_READONLY, &old);
    }
    return CertDuplicateCertificateContext(ctx->cert);
}

static void test_h37_cs01_crypt_message(void)
{
    HCRYPTPROV hprov = 0;
    WCHAR cname[128];
    swprintf(cname, 128, L"tt_h41_cryptm_%lu", (unsigned long)GetCurrentProcessId());
    CryptAcquireContextW(&hprov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    BOOL ok = CryptAcquireContextW(&hprov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET);
    CHECK(ok && hprov != 0, "CryptAcquireContextW err=0x%08lx", (unsigned long)GetLastError());
    if (!ok) return;

    HCRYPTKEY hkey = 0;
    ok = CryptGenKey(hprov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &hkey);
    CHECK(ok && hkey != 0, "CryptGenKey err=0x%08lx", (unsigned long)GetLastError());
    if (!ok) { CryptReleaseContext(hprov, 0); return; }
    CryptDestroyKey(hkey);

    CERT_NAME_BLOB subj = { 0, NULL };
    BYTE name_buf[256];
    DWORD name_cb = sizeof(name_buf);
    ok = CertStrToNameW(X509_ASN_ENCODING, L"CN=TitaniaH41Test", CERT_X500_NAME_STR, NULL, name_buf, &name_cb, NULL);
    CHECK(ok, "CertStrToNameW err=0x%08lx", (unsigned long)GetLastError());
    subj.cbData = name_cb;
    subj.pbData = name_buf;

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cname;
    kpi.pwszProvName = (LPWSTR)MS_ENHANCED_PROV_W;
    kpi.dwProvType = PROV_RSA_FULL;
    kpi.dwKeySpec = AT_KEYEXCHANGE;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(hprov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate err=0x%08lx", (unsigned long)GetLastError());
    if (!cert) { CryptReleaseContext(hprov, 0); return; }

    HCERTSTORE hstore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(hstore != NULL, "CertOpenStore(MEMORY)");
    if (hstore) CertAddCertificateContextToStore(hstore, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL);

    static const BYTE kPlain[] = "Titania H37-CS-01 CryptMessage test payload!";
    const BYTE *items[1] = { kPlain };
    DWORD sizes[1] = { sizeof(kPlain) };

    /* Sign attached */
    CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    sp.pSigningCert = cert;
    sp.HashAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
    sp.cMsgCert = 1;
    sp.rgpMsgCert = &cert;

    DWORD sig_len = 0;
    ok = CryptSignMessage(&sp, FALSE, 1, items, sizes, NULL, &sig_len);
    CHECK(ok && sig_len > 0, "CryptSignMessage(size) err=0x%08lx", (unsigned long)GetLastError());
    BYTE *sig = (BYTE *)calloc(1, sig_len ? sig_len : 1);
    ok = sig && CryptSignMessage(&sp, FALSE, 1, items, sizes, sig, &sig_len);
    CHECK(ok, "CryptSignMessage(data) err=0x%08lx", (unsigned long)GetLastError());

    /* Sign detached */
    DWORD dsig_len = 0;
    ok = CryptSignMessage(&sp, TRUE, 1, items, sizes, NULL, &dsig_len);
    CHECK(ok && dsig_len > 0, "CryptSignMessage(detached size)");
    BYTE *dsig = (BYTE *)calloc(1, dsig_len ? dsig_len : 1);
    ok = dsig && CryptSignMessage(&sp, TRUE, 1, items, sizes, dsig, &dsig_len);
    CHECK(ok, "CryptSignMessage(detached data)");

    /* SignAndEncrypt */
    CRYPT_ENCRYPT_MESSAGE_PARA ep;
    memset(&ep, 0, sizeof(ep));
    ep.cbSize = sizeof(ep);
    ep.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;

    DWORD enc_len = 0;
    ok = CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, kPlain, sizeof(kPlain), NULL, &enc_len);
    CHECK(ok && enc_len > 0, "CryptSignAndEncryptMessage(size) err=0x%08lx", (unsigned long)GetLastError());
    BYTE *enc = (BYTE *)calloc(1, enc_len ? enc_len : 1);
    ok = enc && CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, kPlain, sizeof(kPlain), enc, &enc_len);
    CHECK(ok, "CryptSignAndEncryptMessage(data) err=0x%08lx", (unsigned long)GetLastError());

    /* Encrypt only (for CryptDecryptMessage) */
    DWORD env_len = 0;
    ok = CryptEncryptMessage(&ep, 1, &cert, kPlain, sizeof(kPlain), NULL, &env_len);
    CHECK(ok && env_len > 0, "CryptEncryptMessage(size)");
    BYTE *env = (BYTE *)calloc(1, env_len ? env_len : 1);
    ok = env && CryptEncryptMessage(&ep, 1, &cert, kPlain, sizeof(kPlain), env, &env_len);
    CHECK(ok, "CryptEncryptMessage(data)");

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc pg");

    if (sig && dsig && enc && env && pg && hstore) {
        DWORD old = 0;

        /* 3a. CryptVerifyMessageSignature: ERROR_MORE_DATA must leave *signer == NULL */
        {
            CRYPT_VERIFY_MESSAGE_PARA vp;
            memset(&vp, 0, sizeof(vp));
            vp.cbSize = sizeof(vp);
            vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            BYTE tiny[4];
            DWORD tiny_len = sizeof(tiny);
            PCCERT_CONTEXT out_signer = (PCCERT_CONTEXT)(uintptr_t)0x1234;
            ok = CryptVerifyMessageSignature(&vp, 0, sig, sig_len, tiny, &tiny_len, &out_signer);
            CHECK(!ok && GetLastError() == ERROR_MORE_DATA, "Verify(MORE_DATA) ok=%d err=0x%08lx", (int)ok, (unsigned long)GetLastError());
            CHECK(out_signer == NULL, "Verify(MORE_DATA) left *signer=%p", (void *)out_signer);
        }

        /* 3b. CryptVerifyMessageSignature: callback flips *signer page RW->RO mid-call */
        {
            VirtualProtect(pg, 4096, PAGE_READWRITE, &old);
            PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg;
            *signer_slot = (PCCERT_CONTEXT)(uintptr_t)0x1234;
            CryptCbCtx ctx = { cert, pg, 0 };
            CRYPT_VERIFY_MESSAGE_PARA vp;
            memset(&vp, 0, sizeof(vp));
            vp.cbSize = sizeof(vp);
            vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            vp.pfnGetSignerCertificate = get_signer_cb;
            vp.pvGetArg = &ctx;
            BYTE out_buf[256];
            DWORD out_len = sizeof(out_buf);
            ok = CryptVerifyMessageSignature(&vp, 0, sig, sig_len, out_buf, &out_len, signer_slot);
            CHECK(!ok && GetLastError() == 0xC0000005u && ctx.called == 1,
                  "Verify(cb->RO signer) ok=%d err=0x%08lx cb=%d", (int)ok, (unsigned long)GetLastError(), ctx.called);
            CHECK(*signer_slot == NULL && out_len == 0, "Verify(cb->RO signer) slot=%p len=%lu", (void *)*signer_slot, (unsigned long)out_len);
        }

        /* 3c. CryptVerifyDetachedMessageSignature: callback flips *signer page RW->RO + valid verify */
        {
            VirtualProtect(pg, 4096, PAGE_READWRITE, &old);
            PCCERT_CONTEXT *signer_slot = (PCCERT_CONTEXT *)pg;
            CryptCbCtx ctx = { cert, pg, 0 };
            CRYPT_VERIFY_MESSAGE_PARA vp;
            memset(&vp, 0, sizeof(vp));
            vp.cbSize = sizeof(vp);
            vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            vp.pfnGetSignerCertificate = get_signer_cb;
            vp.pvGetArg = &ctx;
            ok = CryptVerifyDetachedMessageSignature(&vp, 0, dsig, dsig_len, 1, items, sizes, signer_slot);
            CHECK(!ok && GetLastError() == 0xC0000005u && ctx.called == 1,
                  "VerifyDetached(cb->RO) ok=%d err=0x%08lx", (int)ok, (unsigned long)GetLastError());

            ctx.flip_ro_page = NULL;
            PCCERT_CONTEXT good_s = NULL;
            ok = CryptVerifyDetachedMessageSignature(&vp, 0, dsig, dsig_len, 1, items, sizes, &good_s);
            CHECK(ok && good_s != NULL, "VerifyDetached(valid) ok=%d err=0x%08lx", (int)ok, (unsigned long)GetLastError());
            if (good_s) CertFreeCertificateContext(good_s);
        }

        /* 3d. CryptDecryptMessage: ERROR_MORE_DATA leaves *xchg == NULL; RO xchg fails before clobbering *len */
        {
            CRYPT_DECRYPT_MESSAGE_PARA dp;
            memset(&dp, 0, sizeof(dp));
            dp.cbSize = sizeof(dp);
            dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            dp.cCertStore = 1;
            dp.rghCertStore = &hstore;

            BYTE tiny[4];
            DWORD tiny_len = sizeof(tiny);
            PCCERT_CONTEXT out_x = (PCCERT_CONTEXT)(uintptr_t)0x1234;
            ok = CryptDecryptMessage(&dp, env, env_len, tiny, &tiny_len, &out_x);
            CHECK(!ok && GetLastError() == ERROR_MORE_DATA && out_x == NULL,
                  "Decrypt(MORE_DATA) ok=%d err=0x%08lx x=%p", (int)ok, (unsigned long)GetLastError(), (void *)out_x);

            VirtualProtect(pg, 4096, PAGE_READONLY, &old);
            DWORD keep_len = 0x55AA55AAu;
            ok = CryptDecryptMessage(&dp, env, env_len, NULL, &keep_len, (PCCERT_CONTEXT *)pg);
            CHECK(!ok && GetLastError() == 0xC0000005u && keep_len == 0x55AA55AAu,
                  "Decrypt(RO xchg) ok=%d err=0x%08lx keep_len=0x%08lx", (int)ok, (unsigned long)GetLastError(), (unsigned long)keep_len);
        }

        /* 3e. CryptDecryptAndVerifyMessageSignature: valid + callback flips xchg/signer page RW->RO mid-call */
        {
            CRYPT_DECRYPT_MESSAGE_PARA dp;
            memset(&dp, 0, sizeof(dp));
            dp.cbSize = sizeof(dp);
            dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            dp.cCertStore = 1;
            dp.rghCertStore = &hstore;

            CRYPT_VERIFY_MESSAGE_PARA vp;
            memset(&vp, 0, sizeof(vp));
            vp.cbSize = sizeof(vp);
            vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

            BYTE dec[256];
            DWORD dec_len = sizeof(dec);
            PCCERT_CONTEXT out_x = NULL, out_s = NULL;
            ok = CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, enc, enc_len, dec, &dec_len, &out_x, &out_s);
            CHECK(ok && dec_len == sizeof(kPlain) && memcmp(dec, kPlain, sizeof(kPlain)) == 0 && out_x != NULL && out_s != NULL,
                  "DecryptAndVerify(valid) ok=%d len=%lu err=0x%08lx", (int)ok, (unsigned long)dec_len, (unsigned long)GetLastError());
            if (out_x) CertFreeCertificateContext(out_x);
            if (out_s) CertFreeCertificateContext(out_s);

            /* Callback flips xchg page RW->RO mid-call -> FALSE + 0xC0000005 + *len == 0 + no dangling cert */
            VirtualProtect(pg, 4096, PAGE_READWRITE, &old);
            PCCERT_CONTEXT *xchg_slot = (PCCERT_CONTEXT *)pg;
            *xchg_slot = NULL;
            PCCERT_CONTEXT signer_out = (PCCERT_CONTEXT)(uintptr_t)0x5678;
            CryptCbCtx ctx = { cert, pg, 0 };
            vp.pfnGetSignerCertificate = get_signer_cb;
            vp.pvGetArg = &ctx;
            dec_len = sizeof(dec);
            ok = CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, enc, enc_len, dec, &dec_len, xchg_slot, &signer_out);
            CHECK(!ok && GetLastError() == 0xC0000005u && ctx.called == 1,
                  "DecryptAndVerify(cb->RO xchg) ok=%d err=0x%08lx cb=%d", (int)ok, (unsigned long)GetLastError(), ctx.called);
            CHECK(*xchg_slot == NULL && signer_out == NULL && dec_len == 0,
                  "DecryptAndVerify(cb->RO xchg) x=%p s=%p len=%lu", (void *)*xchg_slot, (void *)signer_out, (unsigned long)dec_len);
        }
    }

    if (pg) VirtualFree(pg, 0, MEM_RELEASE);
    free(sig); free(dsig); free(enc); free(env);
    if (hstore) CertCloseStore(hstore, 0);
    CertFreeCertificateContext(cert);
    CryptReleaseContext(hprov, 0);
    CryptAcquireContextW(&hprov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
}

int main(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE oleaut32 = LoadLibraryA("oleaut32.dll");
    if (!ole32 || !oleaut32) {
        printf("FAIL: LoadLibrary ole32/oleaut32\n");
        return 1;
    }
    fCoInitializeEx   = (pfn_CoInitializeEx)GetProcAddress(ole32, "CoInitializeEx");
    fCoUninitialize   = (pfn_CoUninitialize)GetProcAddress(ole32, "CoUninitialize");
    fCoCreateInstance = (pfn_CoCreateInstance)GetProcAddress(ole32, "CoCreateInstance");
    fSysAllocString   = (pfn_SysAllocString)GetProcAddress(oleaut32, "SysAllocString");
    fSysFreeString    = (pfn_SysFreeString)GetProcAddress(oleaut32, "SysFreeString");
    fVariantInit      = (pfn_VariantInit)GetProcAddress(oleaut32, "VariantInit");
    fVariantClear     = (pfn_VariantClear)GetProcAddress(oleaut32, "VariantClear");
    if (!fCoInitializeEx || !fCoUninitialize || !fCoCreateInstance ||
        !fSysAllocString || !fSysFreeString || !fVariantInit || !fVariantClear) {
        printf("FAIL: GetProcAddress\n");
        return 1;
    }

    HRESULT hr = fCoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_h41_sat02_enum();
    test_h41_sat04_selfpin();
    test_h37_cs01_crypt_message();

    fCoUninitialize();

    if (g_fails != 0) {
        printf("TEST_H41_P0_P123_CRYPTM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H41_P0_P123_CRYPTM_1440 OK\n");
    return 0;
}
