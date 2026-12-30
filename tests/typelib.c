/* Type libraries: LoadTypeLib(Ex) of stdole2, of a .tlb made from tests/typelib.idl and of TYPELIB resources;
 * walking ITypeLib/ITypeInfo/ITypeComp; RegisterTypeLib(ForUser)/UnRegisterTypeLib and the keys they write;
 * ITypeInfo::Invoke, DispInvoke, DispGetParam, DispCallFunc and CreateStdDispatch; damaged and hostile files
 * (every one either loads and can be walked, or fails with TYPE_E_CANTLOADLIBRARY). */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include "typelib_test.h"

/* in oleaut32's import library, not in mingw's oleauto.h */
HRESULT WINAPI RegisterTypeLibForUser(ITypeLib *, OLECHAR *, OLECHAR *);
HRESULT WINAPI UnRegisterTypeLibForUser(REFGUID, WORD, WORD, LCID, SYSKIND);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

static const GUID LIBID_stdole2 = { 0x00020430, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID CLSID_PSOA = { 0x00020424, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static WCHAR exe[MAX_PATH], tlb[MAX_PATH], dir[MAX_PATH];
static const SYSKIND SYS_THIS = sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32;

/* ------------------------------------------------------------------ the object the type library describes */
typedef struct { ITestDual ITestDual_iface; ITestOle ITestOle_iface; LONG ref; BSTR name; LONG last_io; } Thing;
static Thing *thing(ITestDual *i) { return (Thing *)i; }
static HRESULT WINAPI d_qi(ITestDual *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch) || IsEqualIID(iid, &IID_ITestDual)) *out = i;
    else if (IsEqualIID(iid, &IID_ITestOle)) *out = &thing(i)->ITestOle_iface;
    else { *out = NULL; return E_NOINTERFACE; }
    thing(i)->ref++;
    return S_OK;
}
static ULONG WINAPI d_addref(ITestDual *i) { return ++thing(i)->ref; }
static ULONG WINAPI d_release(ITestDual *i) { return --thing(i)->ref; }
static HRESULT WINAPI d_gtic(ITestDual *i, UINT *n) { *n = 0; return S_OK; }
static HRESULT WINAPI d_gti(ITestDual *i, UINT n, LCID l, ITypeInfo **t) { *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI d_gidon(ITestDual *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { return E_NOTIMPL; }
static HRESULT WINAPI d_invoke(ITestDual *i, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { return E_NOTIMPL; }
static HRESULT WINAPI d_add(ITestDual *i, LONG a, LONG b, LONG *sum) { *sum = a + b; return S_OK; }
static HRESULT WINAPI d_get_name(ITestDual *i, BSTR *n) { *n = SysAllocString(thing(i)->name ? thing(i)->name : L""); return S_OK; }
static HRESULT WINAPI d_put_name(ITestDual *i, BSTR n) { SysFreeString(thing(i)->name); thing(i)->name = SysAllocString(n); return S_OK; }
static HRESULT WINAPI d_opt(ITestDual *i, LONG d, VARIANT v, LONG *r)
{
    *r = d * 10 + (v.vt == VT_ERROR && v.scode == DISP_E_PARAMNOTFOUND ? 1 : v.vt == VT_I4 ? 2 : 9);
    return S_OK;
}
static HRESULT WINAPI d_mix(ITestDual *i, double x, float y, BSTR s, LONG *io, double *r)
{
    *r = x + y + (s ? SysStringLen(s) : 100);
    thing(i)->last_io = *io;
    *io += 1;
    return S_OK;
}
/* an error object with a description, as automation servers set before failing */
static HRESULT WINAPI ei_qi(IErrorInfo *e, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IErrorInfo)) { *out = e; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ei_addref(IErrorInfo *e) { return 2; }
static ULONG WINAPI ei_release(IErrorInfo *e) { return 1; }
static HRESULT WINAPI ei_guid(IErrorInfo *e, GUID *g) { *g = IID_ITestDual; return S_OK; }
static HRESULT WINAPI ei_source(IErrorInfo *e, BSTR *s) { *s = SysAllocString(L"TestThing"); return S_OK; }
static HRESULT WINAPI ei_desc(IErrorInfo *e, BSTR *s) { *s = SysAllocString(L"boom"); return S_OK; }
static HRESULT WINAPI ei_file(IErrorInfo *e, BSTR *s) { *s = NULL; return S_OK; }
static HRESULT WINAPI ei_ctx(IErrorInfo *e, DWORD *c) { *c = 42; return S_OK; }
static IErrorInfoVtbl ei_vtbl = { ei_qi, ei_addref, ei_release, ei_guid, ei_source, ei_desc, ei_file, ei_ctx };
static IErrorInfo err_obj = { &ei_vtbl };
static HRESULT WINAPI d_fail(ITestDual *i, LONG code) { SetErrorInfo(0, &err_obj); return (HRESULT)code; }
static HRESULT WINAPI d_shade(ITestDual *i, TestShade s, TestCount c, LONG *r) { *r = (LONG)s * 100 + c; return S_OK; }
static HRESULT WINAPI d_self(ITestDual *i, ITestDual **me) { *me = i; thing(i)->ref++; return S_OK; }
static HRESULT WINAPI d_echo(ITestDual *i, VARIANT v, VARIANT *r) { VariantInit(r); return VariantCopy(r, &v); }
static HRESULT WINAPI d_big(ITestDual *i, LONGLONG a, SHORT b, BYTE c, VARIANT_BOOL d, double e, LONG f, LONGLONG *r)
{
    *r = a + b * 1000 + c * 100000 + (d == VARIANT_TRUE ? 7 : 0) + (LONGLONG)(e * 10) + f * 1000000000LL;
    return S_OK;
}
static HRESULT WINAPI d_names(ITestDual *i, SAFEARRAY **r)
{
    *r = SafeArrayCreateVector(VT_BSTR, 0, 2);
    LONG k = 0; BSTR b = SysAllocString(L"one"); SafeArrayPutElement(*r, &k, b); SysFreeString(b);
    k = 1; b = SysAllocString(L"two"); SafeArrayPutElement(*r, &k, b); SysFreeString(b);
    return S_OK;
}
static HRESULT WINAPI d_sum(ITestDual *i, SAFEARRAY **a, LONG *r)   /* the sum; the array grows by one element (its sum) */
{
    LONG lo, hi, v, s = 0;
    if (!a || !*a || SafeArrayGetLBound(*a, 1, &lo) || SafeArrayGetUBound(*a, 1, &hi)) return E_INVALIDARG;
    for (LONG k = lo; k <= hi; k++) { SafeArrayGetElement(*a, &k, &v); s += v; }
    SAFEARRAYBOUND nb = { (ULONG)(hi - lo + 2), lo };
    SafeArrayRedim(*a, &nb);
    hi++; SafeArrayPutElement(*a, &hi, &s);
    *r = s;
    return S_OK;
}
static HRESULT WINAPI d_dec(ITestDual *i, LONG x, DECIMAL *r) { memset(r, 0xAB, sizeof *r); r->scale = 1; r->sign = 0; r->Hi32 = 0; r->Lo64 = (ULONGLONG)x; return S_OK; }
static int optref_calls;
static HRESULT WINAPI d_optref(ITestDual *i, VARIANT *v, LONG *r)   /* overwrites its argument */
{
    optref_calls++;
    *r = v->vt == VT_I4 ? v->lVal : v->vt == VT_ERROR ? -1 : -2;
    VariantClear(v);
    v->vt = VT_BSTR; v->bstrVal = SysAllocString(L"overwritten");
    return S_OK;
}
static HRESULT WINAPI d_rec(ITestDual *i, TestPair *r) { r->a = 1; r->b = 2; return S_OK; }
static HRESULT WINAPI d_recbig(ITestDual *i, LONG n, TestRec *r)   /* a record with every kind of owned field */
{
    r->n = n; r->s = SysAllocString(L"rec"); r->u = (IUnknown *)i; thing(i)->ref++;
    V_VT(&r->v) = VT_I4; V_I4(&r->v) = n * 2; r->p.a = n; r->p.b = -n;
    r->arr = SafeArrayCreateVector(VT_I4, 0, 3); r->e = ShadeDark; r->d = 1.5;
    r->m.scale = 2; r->m.sign = DECIMAL_NEG; r->m.Hi32 = 0; r->m.Lo64 = 12345;
    return n < 0 ? E_FAIL : S_OK;
}
static HRESULT WINAPI d_wstr(ITestDual *i, LPWSTR *r) { *r = CoTaskMemAlloc(10); memcpy(*r, L"wide", 10); return S_OK; }
static HRESULT WINAPI d_astr(ITestDual *i, LPSTR *r) { *r = CoTaskMemAlloc(7); memcpy(*r, "narrow", 7); return S_OK; }
static HRESULT WINAPI d_recin(ITestDual *i, TestRec *r, LONG *n) { *n = r->n + r->p.b; return S_OK; }
static ITestDualVtbl d_vtbl = { d_qi, d_addref, d_release, d_gtic, d_gti, d_gidon, d_invoke, d_add, d_get_name, d_put_name,
                                d_opt, d_mix, d_fail, d_shade, d_self, d_echo, d_big, d_names, d_sum, d_dec, d_optref, d_rec, d_recbig, d_wstr, d_astr, d_recin };
static HRESULT WINAPI o_qi(ITestOle *i, REFIID iid, void **out) { return d_qi((ITestDual *)((Thing *)((char *)i - sizeof(void *))), iid, out); }
static ULONG WINAPI o_addref(ITestOle *i) { return 2; }
static ULONG WINAPI o_release(ITestOle *i) { return 1; }
static HRESULT WINAPI o_ping(ITestOle *i, LONG *r) { *r = 99; return S_OK; }
static ITestOleVtbl o_vtbl = { o_qi, o_addref, o_release, o_ping };
/* ITestRaw: a string returned by value (its own buffer, not CoTaskMem's) */
static int raw_calls;
static WCHAR raw_buf[] = L"raw";
static HRESULT WINAPI r_qi(ITestRaw *i, REFIID iid, void **out) { *out = i; return S_OK; }
static ULONG WINAPI r_addref(ITestRaw *i) { return 2; }
static ULONG WINAPI r_release(ITestRaw *i) { return 1; }
static LPWSTR WINAPI r_wret(ITestRaw *i) { raw_calls++; return raw_buf; }
static ITestRawVtbl r_vtbl = { r_qi, r_addref, r_release, r_wret };

/* ------------------------------------------------------------------ helpers */
static ITypeInfo *info_of(ITypeLib *tl, const GUID *g)
{
    ITypeInfo *ti = NULL;
    CHECK_HR(ITypeLib_GetTypeInfoOfGuid(tl, g, &ti), S_OK);
    return ti;
}
static ITypeInfo *info_named(ITypeLib *tl, const WCHAR *n)
{
    ITypeComp *tc = NULL, *tc2 = NULL; ITypeInfo *ti = NULL;
    if (ITypeLib_GetTypeComp(tl, &tc) != S_OK) return NULL;
    CHECK_HR(ITypeComp_BindType(tc, (LPOLESTR)n, 0, &ti, &tc2), S_OK);
    if (tc2) ITypeComp_Release(tc2);
    ITypeComp_Release(tc);
    return ti;
}
static TYPEKIND kind_of(ITypeInfo *ti) { TYPEATTR *a; TYPEKIND k = TKIND_MAX; if (ITypeInfo_GetTypeAttr(ti, &a) == S_OK) { k = a->typekind; ITypeInfo_ReleaseTypeAttr(ti, a); } return k; }
static int reg_sz(HKEY root, const WCHAR *key, const WCHAR *name, WCHAR *out, DWORD bytes)
{
    out[0] = 0;
    return RegGetValueW(root, key, name, RRF_RT_REG_SZ, NULL, out, &bytes) == ERROR_SUCCESS;
}
static int key_exists(HKEY root, const WCHAR *key) { HKEY k; if (RegOpenKeyExW(root, key, 0, KEY_READ, &k)) return 0; RegCloseKey(k); return 1; }

/* every description of every type (and the types they refer to): what a hostile library must survive */
static int walk(ITypeLib *tl)
{
    int seen = 0;
    UINT n = ITypeLib_GetTypeInfoCount(tl);
    TLIBATTR *la;
    if (ITypeLib_GetLibAttr(tl, &la) == S_OK) ITypeLib_ReleaseTLibAttr(tl, la);
    for (UINT i = 0; i < n; i++) {
        ITypeInfo *ti = NULL; TYPEATTR *a = NULL;
        if (ITypeLib_GetTypeInfo(tl, i, &ti) != S_OK) continue;
        if (ITypeInfo_GetTypeAttr(ti, &a) == S_OK) {
            for (UINT f = 0; f < a->cFuncs; f++) {
                FUNCDESC *fd; BSTR names[16]; UINT got = 0;
                if (ITypeInfo_GetFuncDesc(ti, f, &fd) != S_OK) continue;
                seen++;
                if (ITypeInfo_GetNames(ti, fd->memid, names, 16, &got) == S_OK) for (UINT k = 0; k < got; k++) SysFreeString(names[k]);
                BSTR nm = NULL, doc = NULL;
                if (ITypeInfo_GetDocumentation(ti, fd->memid, &nm, &doc, NULL, NULL) == S_OK) { SysFreeString(nm); SysFreeString(doc); }
                for (SHORT p = 0; p < fd->cParams; p++) {
                    TYPEDESC *t = &fd->lprgelemdescParam[p].tdesc;
                    for (int d = 0; d < 8 && t && (t->vt == VT_PTR || t->vt == VT_SAFEARRAY); d++) t = t->lptdesc;
                    ITypeInfo *r = NULL;
                    if (t && t->vt == VT_USERDEFINED && ITypeInfo_GetRefTypeInfo(ti, t->hreftype, &r) == S_OK) { kind_of(r); ITypeInfo_Release(r); }
                }
                ITypeInfo_ReleaseFuncDesc(ti, fd);
            }
            for (UINT v = 0; v < a->cVars; v++) { VARDESC *vd; if (ITypeInfo_GetVarDesc(ti, v, &vd) == S_OK) { seen++; ITypeInfo_ReleaseVarDesc(ti, vd); } }
            for (UINT k = 0; k < a->cImplTypes; k++) {
                HREFTYPE h; ITypeInfo *r = NULL;
                if (ITypeInfo_GetRefTypeOfImplType(ti, k, &h) == S_OK && ITypeInfo_GetRefTypeInfo(ti, h, &r) == S_OK) { kind_of(r); ITypeInfo_Release(r); }
            }
            if (a->typekind == TKIND_ALIAS && a->tdescAlias.vt == VT_USERDEFINED) {
                ITypeInfo *r = NULL;
                if (ITypeInfo_GetRefTypeInfo(ti, a->tdescAlias.hreftype, &r) == S_OK) ITypeInfo_Release(r);
            }
            ITypeInfo_ReleaseTypeAttr(ti, a);
        }
        ITypeInfo_Release(ti);
    }
    return seen;
}

/* ------------------------------------------------------------------ stdole2 */
static void test_stdole2(void)
{
    ITypeLib *tl = NULL, *tl2 = NULL;
    /* found along the search path (system directory); REGKIND_NONE: LoadTypeLib would register the path it found over
     * the prefix's own registration (system32 for SysWOW64 in a 32-bit process; tests/oleaut32.c checks that one) */
    CHECK_HR(LoadTypeLibEx(L"stdole2.tlb", REGKIND_NONE, &tl), S_OK);
    if (!tl) return;
    TLIBATTR *la = NULL;
    CHECK_HR(ITypeLib_GetLibAttr(tl, &la), S_OK);
    if (la) {
        CHECK(IsEqualGUID(&la->guid, &LIBID_stdole2) && la->wMajorVerNum == 2 && la->wMinorVerNum == 0 && la->lcid == 0 && la->syskind == SYS_THIS);
        ITypeLib_ReleaseTLibAttr(tl, la);
    }
    /* loaded again: the same object (Windows keeps one per file) */
    CHECK_HR(LoadTypeLibEx(L"stdole2.tlb", REGKIND_NONE, &tl2), S_OK);
    CHECK(tl2 == tl);
    if (tl2) ITypeLib_Release(tl2);
    tl2 = NULL;
    CHECK_HR(LoadRegTypeLib(&LIBID_stdole2, 2, 0, 0, &tl2), S_OK);
    CHECK(tl2 == tl || sizeof(void *) == 4);   /* i386: the registered path is SysWOW64, the searched one system32: another file name */
    if (tl2) ITypeLib_Release(tl2);
    ITypeInfo *ti = info_of(tl, &IID_IDispatch);
    if (ti) {
        TYPEATTR *a;
        CHECK_HR(ITypeInfo_GetTypeAttr(ti, &a), S_OK);
        CHECK(a->typekind == TKIND_INTERFACE && a->cFuncs == 4 && a->cbSizeVft == 7 * sizeof(void *) && a->cImplTypes == 1);
        ITypeInfo_ReleaseTypeAttr(ti, a);
        FUNCDESC *fd;
        CHECK_HR(ITypeInfo_GetFuncDesc(ti, 3, &fd), S_OK);
        CHECK(fd->cParams == 8 && fd->oVft == 6 * sizeof(void *) && fd->funckind == FUNC_PUREVIRTUAL && fd->elemdescFunc.tdesc.vt == VT_HRESULT);
        BSTR names[3]; UINT got = 0;
        CHECK_HR(ITypeInfo_GetNames(ti, fd->memid, names, 3, &got), S_OK);
        CHECK(got == 3 && !wcscmp(names[0], L"Invoke") && !wcscmp(names[1], L"dispidMember"));
        for (UINT k = 0; k < got; k++) SysFreeString(names[k]);
        ITypeInfo_ReleaseFuncDesc(ti, fd);
        HREFTYPE h; ITypeInfo *base = NULL; BSTR bn = NULL;
        CHECK_HR(ITypeInfo_GetRefTypeOfImplType(ti, 0, &h), S_OK);
        CHECK_HR(ITypeInfo_GetRefTypeInfo(ti, h, &base), S_OK);
        if (base) { CHECK_HR(ITypeInfo_GetDocumentation(base, MEMBERID_NIL, &bn, NULL, NULL, NULL), S_OK); CHECK(bn && !wcscmp(bn, L"IUnknown")); SysFreeString(bn); ITypeInfo_Release(base); }
        CHECK_HR(ITypeInfo_GetRefTypeOfImplType(ti, 1, &h), TYPE_E_ELEMENTNOTFOUND);
        ITypeInfo_Release(ti);
    }
    CHECK(walk(tl) > 40);
    ITypeLib_Release(tl);
}

/* ------------------------------------------------------------------ the test library */
static void test_walk(ITypeLib *tl)
{
    TLIBATTR *la;
    CHECK_HR(ITypeLib_GetLibAttr(tl, &la), S_OK);
    CHECK(IsEqualGUID(&la->guid, &LIBID_TitaniaTlbTest) && la->wMajorVerNum == 1 && la->wMinorVerNum == 2 && la->syskind == SYS_THIS);
    ITypeLib_ReleaseTLibAttr(tl, la);
    BSTR name = NULL, doc = NULL, file = NULL; DWORD ctx = 0;
    CHECK_HR(ITypeLib_GetDocumentation(tl, -1, &name, &doc, &ctx, &file), S_OK);
    CHECK(name && !wcscmp(name, L"TitaniaTlbTest") && doc && !wcscmp(doc, L"Titania type library test") && ctx == 77 && file && !wcscmp(file, L"tlbtest.hlp"));
    SysFreeString(name); SysFreeString(doc); SysFreeString(file);
    UINT n = ITypeLib_GetTypeInfoCount(tl);
    CHECK(n == 24);
    ITypeInfo *ti = (ITypeInfo *)1;
    CHECK_HR(ITypeLib_GetTypeInfo(tl, n, &ti), TYPE_E_ELEMENTNOTFOUND); CHECK(!ti);
    CHECK_HR(ITypeLib_GetTypeInfo(tl, 0, NULL), E_INVALIDARG);
    CHECK_HR(ITypeLib_GetTypeInfoOfGuid(tl, &IID_IUnknown, &ti), TYPE_E_ELEMENTNOTFOUND);
    CHECK_HR(ITypeLib_GetDocumentation(tl, (INT)n, &name, NULL, NULL, NULL), TYPE_E_ELEMENTNOTFOUND);
    TYPEKIND k;
    CHECK_HR(ITypeLib_GetTypeInfoType(tl, 0, &k), S_OK); CHECK(k == TKIND_ENUM);
    CHECK_HR(ITypeLib_GetTypeInfoType(tl, n, &k), TYPE_E_ELEMENTNOTFOUND);

    /* the enum: constants (one too wide for the inline form) */
    CHECK_HR(ITypeLib_GetTypeInfo(tl, 0, &ti), S_OK);
    VARDESC *vd;
    CHECK_HR(ITypeInfo_GetVarDesc(ti, 2, &vd), S_OK);
    CHECK(vd->varkind == VAR_CONST && V_VT(vd->lpvarValue) == VT_I4 && V_I4(vd->lpvarValue) == -5);
    ITypeInfo_ReleaseVarDesc(ti, vd);
    CHECK_HR(ITypeInfo_GetVarDesc(ti, 1, &vd), S_OK);
    CHECK(vd->varkind == VAR_CONST && V_I4(vd->lpvarValue) == 2);
    ITypeInfo_ReleaseVarDesc(ti, vd);
    CHECK_HR(ITypeInfo_GetVarDesc(ti, 3, &vd), TYPE_E_ELEMENTNOTFOUND);
    ITypeInfo_Release(ti);
    /* the record and the alias */
    CHECK_HR(ITypeLib_GetTypeInfo(tl, 1, &ti), S_OK);
    TYPEATTR *a;
    CHECK_HR(ITypeInfo_GetTypeAttr(ti, &a), S_OK);
    CHECK(a->typekind == TKIND_RECORD && a->cbSizeInstance == 8 && a->cVars == 2);
    ITypeInfo_ReleaseTypeAttr(ti, a);
    CHECK_HR(ITypeInfo_GetVarDesc(ti, 1, &vd), S_OK);
    CHECK(vd->varkind == VAR_PERINSTANCE && vd->oInst == 4 && vd->elemdescVar.tdesc.vt == VT_I4);
    ITypeInfo_ReleaseVarDesc(ti, vd);
    ITypeInfo_Release(ti);
    CHECK_HR(ITypeLib_GetTypeInfo(tl, 2, &ti), S_OK);
    CHECK_HR(ITypeInfo_GetTypeAttr(ti, &a), S_OK);
    CHECK(a->typekind == TKIND_ALIAS && a->tdescAlias.vt == VT_I4);
    ITypeInfo_ReleaseTypeAttr(ti, a);
    ITypeInfo_Release(ti);

    /* a dual interface: the dispatch view (IUnknown's and IDispatch's functions first), and its interface view */
    ITypeInfo *disp = info_of(tl, &IID_ITestDual), *itf = NULL;
    if (!disp) return;
    CHECK_HR(ITypeInfo_GetTypeAttr(disp, &a), S_OK);
    CHECK(a->typekind == TKIND_DISPATCH && (a->wTypeFlags & TYPEFLAG_FDUAL) && a->cFuncs == 7 + 19 && a->cbSizeVft == 7 * sizeof(void *) && a->cImplTypes == 1);
    CHECK(!(a->wTypeFlags & TYPEFLAG_FOLEAUTOMATION));   /* only the interface side is [oleautomation] (Windows) */
    ITypeInfo_ReleaseTypeAttr(disp, a);
    FUNCDESC *fd;
    CHECK_HR(ITypeInfo_GetFuncDesc(disp, 0, &fd), S_OK);
    CHECK(fd->funckind == FUNC_DISPATCH);
    BSTR nm = NULL;
    CHECK_HR(ITypeInfo_GetDocumentation(disp, fd->memid, &nm, NULL, NULL, NULL), S_OK);
    CHECK(nm && !wcscmp(nm, L"QueryInterface"));
    SysFreeString(nm);
    ITypeInfo_ReleaseFuncDesc(disp, fd);
    /* the dispatch view shows Add(a, b, [retval] sum) as IDispatch callers see it: LONG Add(a, b); an HRESULT
     * without [retval] returns nothing (Windows) */
    CHECK_HR(ITypeInfo_GetFuncDesc(disp, 7, &fd), S_OK);
    CHECK(fd->memid == 1 && fd->funckind == FUNC_DISPATCH && fd->invkind == INVOKE_FUNC && fd->cParams == 2 && fd->elemdescFunc.tdesc.vt == VT_I4);
    ITypeInfo_ReleaseFuncDesc(disp, fd);
    {
        BSTR dn[8] = { 0 }; UINT dgot = 0;
        CHECK_HR(ITypeInfo_GetNames(disp, 1, dn, 8, &dgot), S_OK);
        CHECK(dgot == 3 && dn[0] && !wcscmp(dn[0], L"Add"));
        for (UINT k = 0; k < dgot; k++) SysFreeString(dn[k]);
    }
    CHECK_HR(ITypeInfo_GetFuncDesc(disp, 0, &fd), S_OK);   /* QueryInterface's HRESULT */
    CHECK(fd->elemdescFunc.tdesc.vt == VT_VOID && fd->cParams == 2);
    ITypeInfo_ReleaseFuncDesc(disp, fd);
    fd = (FUNCDESC *)1;
    CHECK_HR(ITypeInfo_GetFuncDesc(disp, 26, &fd), TYPE_E_ELEMENTNOTFOUND); CHECK(!fd);
    HREFTYPE h;
    CHECK_HR(ITypeInfo_GetRefTypeOfImplType(disp, 0, &h), S_OK);
    CHECK_HR(ITypeInfo_GetRefTypeInfo(disp, h, &ti), S_OK);
    if (ti) { CHECK_HR(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &nm, NULL, NULL, NULL), S_OK); CHECK(nm && !wcscmp(nm, L"IDispatch")); SysFreeString(nm); ITypeInfo_Release(ti); }
    CHECK_HR(ITypeInfo_GetRefTypeOfImplType(disp, (UINT)-1, &h), S_OK);
    CHECK_HR(ITypeInfo_GetRefTypeInfo(disp, h, &itf), S_OK);
    CHECK_HR(ITypeInfo_GetRefTypeOfImplType(disp, 1, &h), TYPE_E_ELEMENTNOTFOUND);
    CHECK_HR(ITypeInfo_GetRefTypeInfo(disp, 0x7FFFFFF0, &ti), TYPE_E_ELEMENTNOTFOUND);   /* no such type */
    if (itf) {
        CHECK_HR(ITypeInfo_GetTypeAttr(itf, &a), S_OK);
        CHECK(a->typekind == TKIND_INTERFACE && a->cFuncs == 19 && a->cbSizeVft == 26 * sizeof(void *) && a->cImplTypes == 1);
        ITypeInfo_ReleaseTypeAttr(itf, a);
        CHECK_HR(ITypeInfo_GetFuncDesc(itf, 0, &fd), S_OK);
        CHECK(fd->memid == 1 && fd->funckind == FUNC_PUREVIRTUAL && fd->oVft == 7 * sizeof(void *) && fd->cParams == 3 &&
              fd->lprgelemdescParam[2].paramdesc.wParamFlags == (PARAMFLAG_FOUT | PARAMFLAG_FRETVAL) && fd->lprgelemdescParam[2].tdesc.vt == VT_PTR &&
              fd->lprgelemdescParam[2].tdesc.lptdesc->vt == VT_I4);
        ITypeInfo_ReleaseFuncDesc(itf, fd);
        /* a default value */
        CHECK_HR(ITypeInfo_GetFuncDesc(itf, 3, &fd), S_OK);
        PARAMDESC *pd = &fd->lprgelemdescParam[0].paramdesc;
        CHECK(fd->cParamsOpt == 1 && (pd->wParamFlags & PARAMFLAG_FHASDEFAULT) && pd->pparamdescex && V_VT(&pd->pparamdescex->varDefaultValue) == VT_I4 &&
              V_I4(&pd->pparamdescex->varDefaultValue) == 7);
        ITypeInfo_ReleaseFuncDesc(itf, fd);
        /* names: the function and its parameters; a property put's value has none */
        BSTR names[8]; UINT got = 0;
        CHECK_HR(ITypeInfo_GetNames(itf, 1, names, 8, &got), S_OK);
        CHECK(got == 4 && !wcscmp(names[0], L"Add") && !wcscmp(names[3], L"sum"));
        for (UINT i = 0; i < got; i++) SysFreeString(names[i]);
        CHECK_HR(ITypeInfo_GetNames(itf, 1, names, 2, &got), S_OK); CHECK(got == 2);
        for (UINT i = 0; i < got; i++) SysFreeString(names[i]);
        CHECK_HR(ITypeInfo_GetNames(itf, 1234, names, 8, &got), TYPE_E_ELEMENTNOTFOUND);
        CHECK_HR(ITypeInfo_GetNames(itf, 1, NULL, 8, &got), E_INVALIDARG);
        LPOLESTR q[3] = { L"aDD", L"B", L"nope" }; MEMBERID ids[3];
        CHECK_HR(ITypeInfo_GetIDsOfNames(itf, q, 2, ids), S_OK);
        CHECK(ids[0] == 1 && ids[1] == 1);
        CHECK_HR(ITypeInfo_GetIDsOfNames(itf, q, 3, ids), DISP_E_UNKNOWNNAME);
        CHECK(ids[0] == 1 && ids[2] == -1);
        CHECK_HR(ITypeInfo_GetIDsOfNames(itf, q + 2, 1, ids), DISP_E_UNKNOWNNAME); CHECK(ids[0] == -1);
        LPOLESTR qi_name = L"QueryInterface";   /* inherited */
        CHECK_HR(ITypeInfo_GetIDsOfNames(itf, &qi_name, 1, ids), S_OK); CHECK(ids[0] == 0x60000000);
        CHECK_HR(ITypeInfo_GetIDsOfNames(itf, q, 0, ids), E_INVALIDARG);
        CHECK_HR(ITypeInfo_GetDocumentation(itf, 1, &nm, &doc, NULL, NULL), S_OK);
        CHECK(nm && !wcscmp(nm, L"Add") && doc && !wcscmp(doc, L"adds"));
        SysFreeString(nm); SysFreeString(doc);
        CHECK_HR(ITypeInfo_GetDocumentation(itf, 4321, &nm, NULL, NULL, NULL), TYPE_E_ELEMENTNOTFOUND);
        UINT idx = 0;
        ITypeInfo2 *t2 = NULL;
        CHECK_HR(ITypeInfo_QueryInterface(itf, &IID_ITypeInfo2, (void **)&t2), S_OK);
        if (t2) {
            CHECK_HR(ITypeInfo2_GetFuncIndexOfMemId(t2, 2, INVOKE_PROPERTYPUT, &idx), S_OK); CHECK(idx == 2);
            CHECK_HR(ITypeInfo2_GetFuncIndexOfMemId(t2, 2, INVOKE_FUNC, &idx), TYPE_E_ELEMENTNOTFOUND);
            VARIANT cv; VariantInit(&cv); cv.vt = VT_I4;
            CHECK_HR(ITypeInfo2_GetCustData(t2, &IID_IUnknown, &cv), S_OK); CHECK(cv.vt == VT_EMPTY);   /* none */
            ITypeInfo2_Release(t2);
        }
        ITypeLib *owner = NULL;
        CHECK_HR(ITypeInfo_GetContainingTypeLib(itf, &owner, &idx), S_OK);
        CHECK(owner == tl && idx == 4);
        if (owner) ITypeLib_Release(owner);
        /* ITypeComp of a type: a member by name and invoke kind */
        ITypeComp *tc = NULL; DESCKIND dk; BINDPTR bp; ITypeInfo *bti = NULL;
        CHECK_HR(ITypeInfo_GetTypeComp(itf, &tc), S_OK);
        if (tc) {
            CHECK_HR(ITypeComp_Bind(tc, L"name", 0, INVOKE_PROPERTYPUT, &bti, &dk, &bp), S_OK);
            CHECK(dk == DESCKIND_FUNCDESC && bti && bp.lpfuncdesc->invkind == INVOKE_PROPERTYPUT);
            if (bti) { ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc); ITypeInfo_Release(bti); }
            CHECK_HR(ITypeComp_Bind(tc, L"Add", 0, INVOKE_PROPERTYGET, &bti, &dk, &bp), TYPE_E_TYPEMISMATCH);
            CHECK_HR(ITypeComp_Bind(tc, L"Nothing", 0, INVOKE_FUNC, &bti, &dk, &bp), S_OK); CHECK(dk == DESCKIND_NONE && !bti);
            ITypeComp_Release(tc);
        }
        ITypeInfo_Release(itf);
    }
    ITypeInfo_Release(disp);
    /* the other kinds */
    ti = info_of(tl, &IID_ITestOle);
    if (ti) { CHECK(kind_of(ti) == TKIND_INTERFACE); ITypeInfo_Release(ti); }
    ti = info_of(tl, &DIID_DTestEvents);
    if (ti) {
        CHECK_HR(ITypeInfo_GetTypeAttr(ti, &a), S_OK);
        CHECK(a->typekind == TKIND_DISPATCH && !(a->wTypeFlags & TYPEFLAG_FDUAL) && a->cFuncs == 1 && a->cVars == 1 && a->cImplTypes == 1 && a->cbSizeVft == 7 * sizeof(void *));
        ITypeInfo_ReleaseTypeAttr(ti, a);
        CHECK_HR(ITypeInfo_GetVarDesc(ti, 0, &vd), S_OK); CHECK(vd->varkind == VAR_DISPATCH && vd->memid == 1); ITypeInfo_ReleaseVarDesc(ti, vd);
        CHECK_HR(ITypeInfo_GetFuncDesc(ti, 0, &fd), S_OK); CHECK(fd->funckind == FUNC_DISPATCH && fd->elemdescFunc.tdesc.vt == VT_VOID); ITypeInfo_ReleaseFuncDesc(ti, fd);
        ITypeInfo_Release(ti);
    }
    ti = info_of(tl, &CLSID_TestThing);
    if (ti) {
        INT fl = -1; ITypeInfo *r = NULL;
        CHECK_HR(ITypeInfo_GetTypeAttr(ti, &a), S_OK); CHECK(a->typekind == TKIND_COCLASS && a->cImplTypes == 3); ITypeInfo_ReleaseTypeAttr(ti, a);
        CHECK_HR(ITypeInfo_GetImplTypeFlags(ti, 0, &fl), S_OK); CHECK(fl == IMPLTYPEFLAG_FDEFAULT);
        CHECK_HR(ITypeInfo_GetImplTypeFlags(ti, 2, &fl), S_OK); CHECK(fl == (IMPLTYPEFLAG_FDEFAULT | IMPLTYPEFLAG_FSOURCE));
        CHECK_HR(ITypeInfo_GetImplTypeFlags(ti, 3, &fl), TYPE_E_ELEMENTNOTFOUND);
        CHECK_HR(ITypeInfo_GetRefTypeOfImplType(ti, 1, &h), S_OK);
        CHECK_HR(ITypeInfo_GetRefTypeInfo(ti, h, &r), S_OK);
        if (r) { CHECK_HR(ITypeInfo_GetTypeAttr(r, &a), S_OK); CHECK(IsEqualGUID(&a->guid, &IID_ITestOle)); ITypeInfo_ReleaseTypeAttr(r, a); ITypeInfo_Release(r); }
        void *obj = (void *)1;
        CHECK_HR(ITypeInfo_CreateInstance(ti, NULL, &IID_IUnknown, &obj), REGDB_E_CLASSNOTREG); CHECK(!obj);
        ITypeInfo_Release(ti);
    }
    /* library-wide names */
    WCHAR buf[32] = L"itestdual"; BOOL found = FALSE;
    CHECK_HR(ITypeLib_IsName(tl, buf, 0, &found), S_OK); CHECK(found && !wcscmp(buf, L"ITestDual"));
    wcscpy(buf, L"zzz");
    CHECK_HR(ITypeLib_IsName(tl, buf, 0, &found), S_OK); CHECK(!found);
    ITypeInfo *tis[4]; MEMBERID mids[4]; USHORT cnt = 4;
    wcscpy(buf, L"Ping");
    CHECK_HR(ITypeLib_FindName(tl, buf, 0, tis, mids, &cnt), S_OK);
    CHECK(cnt == 1 && mids[0] == 0x60010000);
    for (USHORT i = 0; i < cnt; i++) ITypeInfo_Release(tis[i]);
    /* with the name's hash: found; with another hash of the same table: not (names are looked up by hash);
     * a hash of another table (another LCID's) falls back to the name */
    LCID llcid = 0x409;
    if (ITypeLib_GetLibAttr(tl, &la) >= 0) { llcid = la->lcid; ITypeLib_ReleaseTLibAttr(tl, la); }
    ULONG ph = LHashValOfNameSys(SYS_WIN32, llcid, L"Ping");
    cnt = 4; CHECK_HR(ITypeLib_FindName(tl, buf, ph, tis, mids, &cnt), S_OK); CHECK(cnt == 1);
    for (USHORT i = 0; i < cnt; i++) ITypeInfo_Release(tis[i]);
    cnt = 4; CHECK_HR(ITypeLib_FindName(tl, buf, ph ^ 1, tis, mids, &cnt), S_OK); CHECK(cnt == 0);
    cnt = 4; CHECK_HR(ITypeLib_FindName(tl, buf, LHashValOfNameSys(SYS_WIN32, 0x419, L"Ping"), tis, mids, &cnt), S_OK); CHECK(cnt == 1);
    for (USHORT i = 0; i < cnt; i++) ITypeInfo_Release(tis[i]);
    wcscpy(buf, L"itestdual");
    CHECK_HR(ITypeLib_IsName(tl, buf, LHashValOfNameSys(SYS_WIN32, llcid, buf), &found), S_OK); CHECK(found);
    CHECK_HR(ITypeLib_IsName(tl, buf, LHashValOfNameSys(SYS_WIN32, llcid, L"zzz"), &found), S_OK); CHECK(!found);
    wcscpy(buf, L"Ping");
    ITypeComp *lc = NULL; DESCKIND dk; BINDPTR bp; ITypeInfo *bti = NULL;
    CHECK_HR(ITypeLib_GetTypeComp(tl, &lc), S_OK);
    if (lc) {
        CHECK_HR(ITypeComp_Bind(lc, L"shadedark", 0, 0, &bti, &dk, &bp), S_OK);
        CHECK(dk == DESCKIND_VARDESC && bti && V_I4(bp.lpvardesc->lpvarValue) == 2);
        if (bti) { ITypeInfo_ReleaseVarDesc(bti, bp.lpvardesc); ITypeInfo_Release(bti); }
        CHECK_HR(ITypeComp_Bind(lc, L"shadedark", LHashValOfNameSys(SYS_WIN32, llcid, L"ShadeDark"), 0, &bti, &dk, &bp), S_OK);
        CHECK(dk == DESCKIND_VARDESC && bti);
        if (bti) { ITypeInfo_ReleaseVarDesc(bti, bp.lpvardesc); ITypeInfo_Release(bti); }
        bti = NULL;
        CHECK_HR(ITypeComp_Bind(lc, L"shadedark", LHashValOfNameSys(SYS_WIN32, llcid, L"shadelight"), 0, &bti, &dk, &bp), S_OK);
        CHECK(dk == DESCKIND_NONE && !bti);
        ITypeComp *tc2 = NULL;
        CHECK_HR(ITypeComp_BindType(lc, L"TestPair", 0, &bti, &tc2), S_OK);
        CHECK(bti && kind_of(bti) == TKIND_RECORD);
        if (bti) ITypeInfo_Release(bti);
        ITypeComp_Release(lc);
    }
    CHECK(walk(tl) >= 20);
}

static void test_load(void)
{
    ITypeLib *tl = NULL, *tl2 = NULL, *tl3 = NULL;
    CHECK_HR(LoadTypeLibEx(tlb, REGKIND_NONE, &tl), S_OK);
    if (tl) { test_walk(tl); }
    /* the same library from the program's TYPELIB resources (1 by default, "file\2" for another) */
    CHECK_HR(LoadTypeLibEx(exe, REGKIND_NONE, &tl2), S_OK);
    if (tl2) { TLIBATTR *la; ITypeLib_GetLibAttr(tl2, &la); CHECK(IsEqualGUID(&la->guid, &LIBID_TitaniaTlbTest)); ITypeLib_ReleaseTLibAttr(tl2, la); CHECK(tl2 != tl); }
    WCHAR res[MAX_PATH + 8];
    swprintf(res, MAX_PATH + 8, L"%ls\\2", exe);
    CHECK_HR(LoadTypeLibEx(res, REGKIND_NONE, &tl3), S_OK);
    CHECK(tl3 && tl3 != tl2);
    if (tl3) { CHECK(walk(tl3) >= 20); ITypeLib_Release(tl3); }
    ITypeLib *bad = (ITypeLib *)1;
    swprintf(res, MAX_PATH + 8, L"%ls\\3", exe);
    CHECK_HR(LoadTypeLibEx(res, REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY); CHECK(!bad);
    swprintf(res, MAX_PATH + 8, L"%ls\\0", exe);
    CHECK_HR(LoadTypeLibEx(res, REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY);
    swprintf(res, MAX_PATH + 8, L"%ls\\2", tlb);   /* a .tlb has no resources */
    CHECK_HR(LoadTypeLibEx(res, REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY);
    if (tl2) ITypeLib_Release(tl2);
    /* failing loads */
    CHECK_HR(LoadTypeLibEx(L"C:\\no\\such\\file.tlb", REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY);
    CHECK_HR(LoadTypeLibEx(dir, REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY);   /* a directory (review 110-2 F10: fstat) */
    CHECK_HR(LoadTypeLib(L"no_such_library.tlb", &bad), TYPE_E_CANTLOADLIBRARY);
    CHECK_HR(LoadTypeLib(L"", &bad), STG_E_FILENOTFOUND);   /* Windows 11, typelib:496 */
    CHECK_HR(LoadTypeLib(NULL, &bad), E_INVALIDARG);
    CHECK_HR(LoadTypeLib(tlb, NULL), E_INVALIDARG);
    CHECK_HR(LoadTypeLibEx(tlb, (REGKIND)3, &bad), E_INVALIDARG);
    CHECK_HR(LoadTypeLibEx(dir, REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY);   /* a directory */
    WCHAR sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH); wcscat(sys, L"\\kernel32.dll");
    CHECK_HR(LoadTypeLibEx(sys, REGKIND_NONE, &bad), TYPE_E_CANTLOADLIBRARY);   /* a PE file without a type library */
    if (tl) ITypeLib_Release(tl);
}

/* ------------------------------------------------------------------ registration */
static void test_register(void)
{
    ITypeLib *tl = NULL, *tl2 = NULL;
    WCHAR lib[40], key[200], v[MAX_PATH], want[MAX_PATH];
    StringFromGUID2(&LIBID_TitaniaTlbTest, lib, 40);
    const WCHAR *plat = sizeof(void *) == 8 ? L"win64" : L"win32";
    CHECK_HR(LoadTypeLibEx(tlb, REGKIND_NONE, &tl), S_OK);
    if (!tl) return;
    swprintf(key, 200, L"TypeLib\\%ls", lib);
    CHECK(!key_exists(HKEY_CLASSES_ROOT, key));   /* REGKIND_NONE: not registered */
    CHECK_HR(RegisterTypeLib(NULL, tlb, NULL), E_INVALIDARG);
    CHECK_HR(RegisterTypeLib(tl, NULL, NULL), E_INVALIDARG);
    CHECK_HR(RegisterTypeLib(tl, tlb, NULL), S_OK);
    swprintf(key, 200, L"TypeLib\\%ls\\1.2", lib);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, L"Titania type library test"));
    swprintf(key, 200, L"TypeLib\\%ls\\1.2\\FLAGS", lib);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, L"0"));
    swprintf(key, 200, L"TypeLib\\%ls\\1.2\\HELPDIR", lib);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !_wcsicmp(v, dir));
    /* review 110-2 N2: registering again keeps an existing HELPDIR; a given help directory replaces it */
    swprintf(key, 200, L"TypeLib\\%ls\\1.2\\HELPDIR", lib);
    CHECK(!RegSetValueW(HKEY_CLASSES_ROOT, key, REG_SZ, L"C:\\kept", 0));
    CHECK_HR(RegisterTypeLib(tl, tlb, NULL), S_OK);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, L"C:\\kept"));
    CHECK_HR(RegisterTypeLib(tl, tlb, dir), S_OK);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !_wcsicmp(v, dir));
    swprintf(key, 200, L"TypeLib\\%ls\\1.2\\0\\%ls", lib, plat);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !_wcsicmp(v, tlb));
    /* the automation interfaces: the type library marshaller, the library */
    WCHAR iid[40], ps[40];
    StringFromGUID2(&CLSID_PSOA, ps, 40);
    StringFromGUID2(&IID_ITestDual, iid, 40);
    swprintf(key, 200, L"Interface\\%ls", iid);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, L"ITestDual"));
    swprintf(key, 200, L"Interface\\%ls\\ProxyStubClsid32", iid);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, ps));
    swprintf(key, 200, L"Interface\\%ls\\TypeLib", iid);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, lib));
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, L"Version", v, sizeof v) && !wcscmp(v, L"1.2"));
    StringFromGUID2(&IID_ITestOle, iid, 40);
    swprintf(key, 200, L"Interface\\%ls\\ProxyStubClsid32", iid);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, ps));
    /* Interface is redirected between the 32- and 64-bit views: registered in both, for the other architecture */
    DWORD other_view = sizeof(void *) == 8 ? RRF_SUBKEY_WOW6432KEY : RRF_SUBKEY_WOW6464KEY, n = sizeof v;
    swprintf(key, 200, L"Interface\\%ls\\TypeLib", iid);
    CHECK(!RegGetValueW(HKEY_CLASSES_ROOT, key, NULL, RRF_RT_REG_SZ | other_view, NULL, v, &n) && !wcscmp(v, lib));
    StringFromGUID2(&DIID_DTestEvents, iid, 40);
    swprintf(key, 200, L"Interface\\%ls\\ProxyStubClsid32", iid);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !wcscmp(v, L"{00020420-0000-0000-C000-000000000046}"));
    /* found through the registration */
    BSTR p = NULL;
    CHECK_HR(QueryPathOfRegTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, &p), S_OK); CHECK(p && !_wcsicmp(p, tlb)); SysFreeString(p); p = NULL;
    CHECK_HR(QueryPathOfRegTypeLib(&LIBID_TitaniaTlbTest, 1, 0, 0x409, &p), S_OK); CHECK(p && !_wcsicmp(p, tlb)); SysFreeString(p); p = NULL;
    CHECK_HR(LoadRegTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, &tl2), S_OK);
    CHECK(tl2 == tl);
    if (tl2) ITypeLib_Release(tl2);
    CHECK_HR(LoadRegTypeLib(&LIBID_TitaniaTlbTest, 2, 0, 0, &tl2), TYPE_E_LIBNOTREGISTERED);
    CHECK_HR(LoadRegTypeLib(NULL, 1, 2, 0, &tl2), E_INVALIDARG);
    /* unregistered: everything goes */
    CHECK_HR(UnRegisterTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, (SYSKIND)7), E_INVALIDARG);
    CHECK_HR(UnRegisterTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, SYS_THIS), S_OK);
    swprintf(key, 200, L"TypeLib\\%ls", lib);
    CHECK(!key_exists(HKEY_CLASSES_ROOT, key));
    StringFromGUID2(&IID_ITestDual, iid, 40);
    swprintf(key, 200, L"Interface\\%ls", iid);
    CHECK(!key_exists(HKEY_CLASSES_ROOT, key));
    { HKEY k; CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, key, 0, KEY_READ | (sizeof(void *) == 8 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY), &k) == ERROR_FILE_NOT_FOUND); }
    CHECK_HR(UnRegisterTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, SYS_THIS), TYPE_E_REGISTRYACCESS);
    CHECK_HR(QueryPathOfRegTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, &p), TYPE_E_LIBNOTREGISTERED);
    /* per user: HKCU\Software\Classes */
    CHECK_HR(RegisterTypeLibForUser(tl, tlb, NULL), S_OK);
    swprintf(key, 200, L"Software\\Classes\\TypeLib\\%ls\\1.2\\0\\%ls", lib, plat);
    CHECK(reg_sz(HKEY_CURRENT_USER, key, NULL, v, sizeof v) && !_wcsicmp(v, tlb));
    /* found by QueryPathOfRegTypeLib through HKCR (review 110-2 F6): HKCR shows HKCU\Software\Classes over
     * HKLM\Software\Classes on Windows; skipped while Titania's HKCR has no per-user view (topic 152) */
    HKEY probe;
    BOOL merged = FALSE;
    if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaTypelibProbe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &probe, NULL)) {
        RegCloseKey(probe);
        merged = key_exists(HKEY_CLASSES_ROOT, L"TitaniaTypelibProbe");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaTypelibProbe");
    }
    if (merged) {
        CHECK_HR(QueryPathOfRegTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, &p), S_OK); CHECK(p && !_wcsicmp(p, tlb)); SysFreeString(p); p = NULL;
    } else printf("SKIP: per-user type library lookup (HKCR does not show HKCU\\Software\\Classes yet: topic 152)\n");
    CHECK_HR(UnRegisterTypeLibForUser(&LIBID_TitaniaTlbTest, 1, 2, 0, SYS_THIS), S_OK);
    swprintf(key, 200, L"Software\\Classes\\TypeLib\\%ls", lib);
    CHECK(!key_exists(HKEY_CURRENT_USER, key));
    ITypeLib_Release(tl);
    /* LoadTypeLibEx(REGKIND_REGISTER) registers; LoadTypeLib registers only a library not named by a full path */
    CHECK_HR(LoadTypeLibEx(tlb, REGKIND_REGISTER, &tl), S_OK);
    swprintf(key, 200, L"TypeLib\\%ls\\1.2\\0\\%ls", lib, plat);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !_wcsicmp(v, tlb));
    CHECK_HR(UnRegisterTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, SYS_THIS), S_OK);
    if (tl) ITypeLib_Release(tl);
    tl = NULL;
    CHECK_HR(LoadTypeLib(tlb, &tl), S_OK);
    CHECK(!reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v));
    if (tl) ITypeLib_Release(tl);
    tl = NULL;
    SetCurrentDirectoryW(dir);
    CHECK_HR(LoadTypeLib(L"typelib_test.tlb", &tl), S_OK);
    swprintf(want, MAX_PATH, L"%ls\\typelib_test.tlb", dir);
    CHECK(reg_sz(HKEY_CLASSES_ROOT, key, NULL, v, sizeof v) && !_wcsicmp(v, want));   /* the full path it was found at */
    CHECK_HR(UnRegisterTypeLib(&LIBID_TitaniaTlbTest, 1, 2, 0, SYS_THIS), S_OK);
    if (tl) ITypeLib_Release(tl);
}

/* ------------------------------------------------------------------ records: IRecordInfo, VT_RECORD results */
static const GUID GUID_TestRec = { 0x5d9e2a16, 0x3c4b, 0x4f6e, { 0x8a, 0x71, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x01 } };
static HRESULT inv(ITypeInfo *ti, void *obj, DISPID id, WORD flags, VARIANT *args, UINT n, DISPID *named, UINT nn, VARIANT *res, EXCEPINFO *ei, UINT *argerr);
static void test_records(ITypeLib *tl, ITypeInfo *itf, Thing *t)
{
    ITestDual *obj = &t->ITestDual_iface;
    VARIANT a[2], r, c; UINT ae = 99; IRecordInfo *ri = NULL, *pri = NULL;
    LONG ref0 = t->ref;
    /* review 110-2 F3: [out, retval] UDTs come back as VT_RECORD (they were refused while no IRecordInfo existed) */
    VariantInit(&r);
    CHECK_HR(inv(itf, obj, 14, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_RECORD && V_RECORD(&r) && V_RECORDINFO(&r));
    if (V_VT(&r) == VT_RECORD) {
        ULONG sz = 0; pri = V_RECORDINFO(&r); IRecordInfo_AddRef(pri);
        CHECK(((TestPair *)V_RECORD(&r))->a == 1 && ((TestPair *)V_RECORD(&r))->b == 2);
        CHECK_HR(IRecordInfo_GetSize(pri, &sz), S_OK); CHECK(sz == sizeof(TestPair));
    }
    CHECK_HR(VariantClear(&r), S_OK);
    V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 7;
    CHECK_HR(inv(itf, obj, 15, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_RECORD && t->ref == ref0 + 1);
    if (V_VT(&r) == VT_RECORD) {
        TestRec *x = V_RECORD(&r); ri = V_RECORDINFO(&r);
        CHECK(x->n == 7 && !wcscmp(x->s, L"rec") && V_I4(&x->v) == 14 && x->p.b == -7 && x->arr && x->e == ShadeDark && x->d == 1.5);
        /* VariantCopy: a deep copy (its own memory, strings, references) */
        VariantInit(&c);
        CHECK_HR(VariantCopy(&c, &r), S_OK);
        CHECK(V_VT(&c) == VT_RECORD && V_RECORD(&c) != V_RECORD(&r) && V_RECORDINFO(&c) == ri);
        if (V_VT(&c) == VT_RECORD) { TestRec *y = V_RECORD(&c); CHECK(y->s != x->s && !wcscmp(y->s, L"rec") && y->arr != x->arr && y->u == x->u); }
        CHECK(t->ref == ref0 + 2);
        CHECK_HR(VariantClear(&c), S_OK); CHECK(t->ref == ref0 + 1);
        /* the record as an [in] argument (by reference to it) */
        a[0] = r;
        CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &c, NULL, &ae), S_OK); CHECK(V_VT(&c) == VT_I4 && V_I4(&c) == 0);
        V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 1;
        CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &c, NULL, &ae), DISP_E_TYPEMISMATCH);
        /* IRecordInfo */
        BSTR nm = NULL; GUID g; ULONG cnt = 0; BSTR names[8] = { 0 };
        CHECK_HR(IRecordInfo_GetName(ri, &nm), S_OK); CHECK(nm && !wcscmp(nm, L"TestRec")); SysFreeString(nm);
        CHECK_HR(IRecordInfo_GetGuid(ri, &g), S_OK); CHECK(IsEqualGUID(&g, &GUID_TestRec));
        CHECK_HR(IRecordInfo_GetFieldNames(ri, &cnt, NULL), S_OK); CHECK(cnt == 9);
        cnt = 2; CHECK_HR(IRecordInfo_GetFieldNames(ri, &cnt, names), S_OK);
        CHECK(cnt == 2 && names[0] && !wcscmp(names[0], L"n") && names[1] && !wcscmp(names[1], L"s"));
        SysFreeString(names[0]); SysFreeString(names[1]);
        CHECK_HR(IRecordInfo_GetFieldNames(ri, NULL, NULL), E_INVALIDARG);
        CHECK(IRecordInfo_IsMatchingType(ri, ri) && (!pri || !IRecordInfo_IsMatchingType(ri, pri)));
        VariantInit(&c);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"s", &c), S_OK); CHECK(V_VT(&c) == VT_BSTR && V_BSTR(&c) != x->s && !wcscmp(V_BSTR(&c), L"rec")); VariantClear(&c);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"v", &c), S_OK); CHECK(V_VT(&c) == VT_I4 && V_I4(&c) == 14);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"e", &c), S_OK); CHECK(V_VT(&c) == VT_I4 && V_I4(&c) == 2);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"d", &c), S_OK); CHECK(V_VT(&c) == VT_R8 && V_R8(&c) == 1.5);
        /* review 164 F1: a DECIMAL field is the whole VARIANT (copied to its union first, it overran i386's 16 bytes) */
        memset(&c, 0x55, sizeof c); V_VT(&c) = VT_EMPTY;
        CHECK_HR(IRecordInfo_GetField(ri, x, L"m", &c), S_OK);
        CHECK(V_VT(&c) == VT_DECIMAL && V_DECIMAL(&c).Lo64 == 12345 && V_DECIMAL(&c).Hi32 == 0 && V_DECIMAL(&c).scale == 2 && V_DECIMAL(&c).sign == DECIMAL_NEG);
        V_DECIMAL(&c).Lo64 = 777; V_VT(&c) = VT_DECIMAL;
        CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"m", &c), S_OK);
        CHECK(x->m.Lo64 == 777 && x->m.scale == 2 && x->m.sign == DECIMAL_NEG && x->m.wReserved == 0);
        { void *ca2 = (void *)1; CHECK_HR(IRecordInfo_GetFieldNoCopy(ri, x, L"m", &c, &ca2), S_OK);
          CHECK(V_VT(&c) == (VT_DECIMAL | VT_BYREF) && V_DECIMALREF(&c) == &x->m && !ca2); }
        VariantInit(&c);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"arr", &c), S_OK); CHECK(V_VT(&c) == (VT_ARRAY | VT_I4) && V_ARRAY(&c) != x->arr); VariantClear(&c);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"u", &c), S_OK); CHECK(V_VT(&c) == VT_UNKNOWN && t->ref == ref0 + 2); VariantClear(&c);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"p", &c), S_OK);
        CHECK(V_VT(&c) == VT_RECORD && V_RECORD(&c) != &x->p && ((TestPair *)V_RECORD(&c))->b == -7); VariantClear(&c);
        CHECK_HR(IRecordInfo_GetField(ri, x, L"nope", &c), DISP_E_UNKNOWNNAME);
        CHECK_HR(IRecordInfo_GetField(ri, NULL, L"n", &c), E_INVALIDARG);
        void *ca = (void *)1;
        CHECK_HR(IRecordInfo_GetFieldNoCopy(ri, x, L"s", &c, &ca), S_OK);
        CHECK(V_VT(&c) == (VT_BSTR | VT_BYREF) && V_BSTRREF(&c) == &x->s && !ca);
        V_VT(&c) = VT_BSTR; V_BSTR(&c) = SysAllocString(L"42");
        CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"n", &c), S_OK); CHECK(x->n == 42);
        CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"s", &c), S_OK); CHECK(x->s != V_BSTR(&c) && !wcscmp(x->s, L"42"));
        CHECK_HR(IRecordInfo_PutField(ri, 0, x, L"n", &c), E_INVALIDARG);
        CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"nope", &c), DISP_E_UNKNOWNNAME);
        CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"p", &c), DISP_E_TYPEMISMATCH);
        /* review 164 F4: IsMatchingType compares the GUIDs only (two GUID-less records match, as Windows), but
         * PutField and Invoke want a record of the type: a 4-byte TestWYTiny was read as an 8-byte TestPair */
        {
            ITypeInfo *tyti = info_named(tl, L"TestWYTiny"), *pti = info_named(tl, L"TestPair");
            IRecordInfo *tri = NULL, *pri2 = NULL; VARIANT w, rr; VariantInit(&rr);
            if (tyti) CHECK_HR(GetRecordInfoFromTypeInfo(tyti, &tri), S_OK);
            if (pti) CHECK_HR(GetRecordInfoFromTypeInfo(pti, &pri2), S_OK);
            if (tri && pri2) {
                V_VT(&w) = VT_RECORD; V_RECORDINFO(&w) = tri; V_RECORD(&w) = IRecordInfo_RecordCreate(tri);
                CHECK(IRecordInfo_IsMatchingType(pri2, tri));
                CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"p", &w), DISP_E_TYPEMISMATCH);
                CHECK(x->p.a == 7 && x->p.b == -7);
                a[0] = w;   /* a TestWYTiny for TestRec * */
                CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &rr, NULL, &ae), DISP_E_TYPEMISMATCH);
                V_VT(&a[0]) = VT_RECORD | VT_BYREF;   /* by reference: the same check */
                CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &rr, NULL, &ae), DISP_E_TYPEMISMATCH);
                IRecordInfo_RecordDestroy(tri, V_RECORD(&w));
                TestPair pp = { 5, 6 };
                V_RECORDINFO(&w) = pri2; V_RECORD(&w) = &pp;   /* the same type through another IRecordInfo: taken */
                CHECK_HR(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, x, L"p", &w), S_OK); CHECK(x->p.a == 5 && x->p.b == 6);
                a[0] = w;   /* a TestPair (GUID_NULL, 8 bytes) for TestRec * */
                CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &rr, NULL, &ae), DISP_E_TYPEMISMATCH);
                V_RECORDINFO(&w) = ri; V_RECORD(&w) = x; a[0] = w;   /* the record itself: taken */
                CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &rr, NULL, &ae), S_OK); CHECK(V_VT(&rr) == VT_I4 && V_I4(&rr) == 42 + 6);
                VARIANT in; in = w; V_VT(&a[0]) = VT_VARIANT | VT_BYREF; V_VARIANTREF(&a[0]) = &in;   /* in a VARIANT * */
                CHECK_HR(inv(itf, obj, 18, DISPATCH_METHOD, a, 1, NULL, 0, &rr, NULL, &ae), S_OK); CHECK(V_VT(&rr) == VT_I4 && V_I4(&rr) == 42 + 6);
            }
            if (tri) IRecordInfo_Release(tri);
            if (pri2) IRecordInfo_Release(pri2);
            if (tyti) ITypeInfo_Release(tyti);
            if (pti) ITypeInfo_Release(pti);
        }
        CHECK_HR(IRecordInfo_PutFieldNoCopy(ri, INVOKE_PROPERTYPUT, x, L"s", &c), S_OK);   /* the field owns the string now */
        CHECK(x->s && !wcscmp(x->s, L"42"));
        /* RecordCreateCopy / RecordDestroy / RecordInit / RecordClear / RecordCopy */
        void *cp = NULL;
        CHECK_HR(IRecordInfo_RecordCreateCopy(ri, x, &cp), S_OK);
        CHECK(cp && ((TestRec *)cp)->s != x->s && t->ref == ref0 + 2);
        CHECK_HR(IRecordInfo_RecordDestroy(ri, cp), S_OK); CHECK(t->ref == ref0 + 1);
        CHECK_HR(IRecordInfo_RecordCreateCopy(ri, NULL, &cp), E_INVALIDARG);
        TestRec loc; memset(&loc, 0x77, sizeof loc);
        CHECK_HR(IRecordInfo_RecordInit(ri, &loc), S_OK); CHECK(!loc.s && !loc.u && !loc.n && V_VT(&loc.v) == VT_EMPTY);
        CHECK_HR(IRecordInfo_RecordCopy(ri, x, &loc), S_OK); CHECK(loc.s != x->s && t->ref == ref0 + 2);
        CHECK_HR(IRecordInfo_RecordClear(ri, &loc), S_OK); CHECK(!loc.s && !loc.u && !loc.arr && t->ref == ref0 + 1);
        CHECK_HR(IRecordInfo_RecordInit(ri, NULL), E_INVALIDARG);
        /* SAFEARRAYs of records: element size, deep put/get/copy, cleared on destroy */
        SAFEARRAY *sa = SafeArrayCreateVectorEx(VT_RECORD, 0, 2, ri);
        CHECK(sa && sa->cbElements == sizeof(TestRec) && (sa->fFeatures & FADF_RECORD));
        CHECK(!SafeArrayCreateVectorEx(VT_RECORD, 0, 2, NULL));
        if (sa) {
            LONG k = 1; IRecordInfo *got = NULL; VARTYPE vt = 0; SAFEARRAY *sa2 = NULL;
            CHECK_HR(SafeArrayGetRecordInfo(sa, &got), S_OK); CHECK(got == ri); if (got) IRecordInfo_Release(got);
            CHECK_HR(SafeArrayGetVartype(sa, &vt), S_OK); CHECK(vt == VT_RECORD);
            CHECK_HR(SafeArrayPutElement(sa, &k, x), S_OK); CHECK(t->ref == ref0 + 2);
            CHECK(((TestRec *)sa->pvData)[1].s != x->s);
            CHECK_HR(SafeArrayCopy(sa, &sa2), S_OK); CHECK(t->ref == ref0 + 3);
            CHECK_HR(SafeArrayGetElement(sa2, &k, &loc), S_OK); CHECK(!wcscmp(loc.s, L"42") && t->ref == ref0 + 4);
            IRecordInfo_RecordClear(ri, &loc);
            CHECK_HR(SafeArrayDestroy(sa2), S_OK);
            CHECK_HR(SafeArrayDestroy(sa), S_OK); CHECK(t->ref == ref0 + 1);
        }
    }
    CHECK_HR(VariantClear(&r), S_OK); CHECK(t->ref == ref0);
    /* a failing method: no record handed out, nothing leaked into the result */
    V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = -1;
    CHECK_HR(inv(itf, obj, 15, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), DISP_E_EXCEPTION); CHECK(V_VT(&r) == VT_EMPTY);
    CHECK(t->ref == ref0);   /* review 164 F6: the record the failing callee filled is cleared (its reference released) */
    /* review 164 F5: a string returned by value has no known allocator (here the object's own buffer): refused (as
     * Wine), not called and freed with CoTaskMemFree */
    {
        ITestRaw raw = { &r_vtbl };
        ITypeInfo *rti0 = info_of(tl, &IID_ITestRaw);
        OLECHAR *nm = (OLECHAR *)L"WRet"; MEMBERID id = -1;
        if (rti0) {
            CHECK_HR(ITypeInfo_GetIDsOfNames(rti0, &nm, 1, &id), S_OK);
            CHECK_HR(inv(rti0, &raw, id, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), DISP_E_BADVARTYPE);
            CHECK(!raw_calls && V_VT(&r) == VT_EMPTY);
            ITypeInfo_Release(rti0);
        }
    }
    /* review 110 N10: LPWSTR / LPSTR results come back as BSTRs (VT_LPWSTR is no VARIANT type) */
    CHECK_HR(inv(itf, obj, 16, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_BSTR && !wcscmp(V_BSTR(&r), L"wide") && SysStringLen(V_BSTR(&r)) == 4);
    CHECK_HR(VariantClear(&r), S_OK);
    CHECK_HR(inv(itf, obj, 17, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_BSTR && !wcscmp(V_BSTR(&r), L"narrow") && SysStringLen(V_BSTR(&r)) == 6);
    CHECK_HR(VariantClear(&r), S_OK);
    /* GetRecordInfoFromTypeInfo / FromGuids */
    ITypeInfo *rti = info_of(tl, &GUID_TestRec);
    IRecordInfo *ri2 = (IRecordInfo *)1;
    CHECK_HR(GetRecordInfoFromTypeInfo(NULL, &ri2), E_INVALIDARG);
    CHECK_HR(GetRecordInfoFromTypeInfo(rti, NULL), E_INVALIDARG);
    CHECK_HR(GetRecordInfoFromTypeInfo(itf, &ri2), E_INVALIDARG);   /* not a record */
    if (rti) {
        ri2 = NULL;
        CHECK_HR(GetRecordInfoFromTypeInfo(rti, &ri2), S_OK);
        ITypeInfo *back = NULL;
        if (ri2) { CHECK_HR(IRecordInfo_GetTypeInfo(ri2, &back), S_OK); CHECK(back == rti); if (back) ITypeInfo_Release(back); IRecordInfo_Release(ri2); }
        ITypeInfo_Release(rti);
    }
    ri2 = (IRecordInfo *)1;
    static const GUID nolib = { 0x5d9e2aff, 0x3c4b, 0x4f6e, { 0x8a, 0x71, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x01 } };
    CHECK(GetRecordInfoFromGuids(&nolib, 1, 0, 0, &GUID_TestRec, &ri2) < 0);
    CHECK_HR(GetRecordInfoFromGuids(&nolib, 1, 0, 0, &GUID_TestRec, NULL), E_INVALIDARG);
    /* review 164 F3: records nested 12 deep with 4 fields of the next type each: one IRecordInfo per type (4^12 when
     * every field built its own) */
    static const GUID GUID_TestN12 = { 0x5d9e2a18, 0x3c4b, 0x4f6e, { 0x8a, 0x71, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x01 } };
    ITypeInfo *n12 = info_of(tl, &GUID_TestN12), *n1 = info_named(tl, L"TestN1");
    IRecordInfo *nri = NULL;
    DWORD t0 = GetTickCount();
    if (n12) {
        CHECK_HR(GetRecordInfoFromTypeInfo(n12, &nri), S_OK);
        if (nri) { ULONG sz = 0; CHECK_HR(IRecordInfo_GetSize(nri, &sz), S_OK); CHECK(sz == sizeof(TestN12)); IRecordInfo_Release(nri); nri = NULL; }
        ITypeInfo_Release(n12);
    }
    CHECK(GetTickCount() - t0 < 2000);
    if (n1) {
        CHECK_HR(GetRecordInfoFromTypeInfo(n1, &nri), S_OK);
        if (nri) {
            TestN1 v; VARIANT f1, f2; memset(&v, 0, sizeof v); VariantInit(&f1); VariantInit(&f2);
            v.d.x = 9;
            CHECK_HR(IRecordInfo_GetField(nri, &v, L"a", &f1), S_OK);
            CHECK_HR(IRecordInfo_GetField(nri, &v, L"d", &f2), S_OK);
            CHECK(V_VT(&f1) == VT_RECORD && V_VT(&f2) == VT_RECORD && V_RECORDINFO(&f1) == V_RECORDINFO(&f2) && ((TestN0 *)V_RECORD(&f2))->x == 9);
            VariantClear(&f1); VariantClear(&f2);
            IRecordInfo_Release(nri);
        }
        ITypeInfo_Release(n1);
    }
    if (pri) IRecordInfo_Release(pri);
}

/* ------------------------------------------------------------------ invoking */
static HRESULT inv(ITypeInfo *ti, void *obj, DISPID id, WORD flags, VARIANT *args, UINT n, DISPID *named, UINT nn, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    DISPPARAMS dp = { args, named, n, nn };
    return ITypeInfo_Invoke(ti, obj, id, flags, &dp, res, ei, argerr);
}
static void test_invoke(ITypeLib *tl)
{
    Thing t = { { &d_vtbl }, { &o_vtbl }, 1, NULL, 0 };
    ITestDual *obj = &t.ITestDual_iface;
    ITypeInfo *disp = info_of(tl, &IID_ITestDual), *itf = NULL;
    HREFTYPE h;
    if (!disp) return;
    ITypeInfo_GetRefTypeOfImplType(disp, (UINT)-1, &h);
    CHECK_HR(ITypeInfo_GetRefTypeInfo(disp, h, &itf), S_OK);
    VARIANT a[8], r; EXCEPINFO ei; UINT ae = 99;
    for (int pass = 0; pass < 2 && itf; pass++) {
        ITypeInfo *ti = pass ? disp : itf;   /* the dispatch view calls through the interface too */
        VariantInit(&r);
        V_VT(&a[1]) = VT_I4; V_I4(&a[1]) = 2; V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 3;   /* Add(2, 3): last argument first */
        CHECK_HR(inv(ti, obj, 1, DISPATCH_METHOD, a, 2, NULL, 0, &r, &ei, &ae), S_OK);
        CHECK(V_VT(&r) == VT_I4 && V_I4(&r) == 5);
    }
    if (!itf) { ITypeInfo_Release(disp); return; }
    /* coercion of the arguments; a value that does not convert: its index */
    V_VT(&a[1]) = VT_BSTR; V_BSTR(&a[1]) = SysAllocString(L"4"); V_VT(&a[0]) = VT_R8; V_R8(&a[0]) = 2.0;
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 2, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_I4 && V_I4(&r) == 6);
    SysFreeString(V_BSTR(&a[1]));
    V_VT(&a[1]) = VT_BSTR; V_BSTR(&a[1]) = SysAllocString(L"xyz");
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 2, NULL, 0, &r, NULL, &ae), DISP_E_TYPEMISMATCH);
    CHECK(ae == 1);
    SysFreeString(V_BSTR(&a[1]));
    /* parameter count and kind errors */
    V_VT(&a[0]) = VT_I4; V_VT(&a[1]) = VT_I4; V_VT(&a[2]) = VT_I4;
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 3, NULL, 0, &r, NULL, &ae), DISP_E_BADPARAMCOUNT);
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), DISP_E_BADPARAMCOUNT);
    V_VT(&a[0]) = VT_ERROR; V_ERROR(&a[0]) = DISP_E_PARAMNOTFOUND;
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 2, NULL, 0, &r, NULL, &ae), DISP_E_PARAMNOTOPTIONAL);
    V_VT(&a[0]) = VT_I4;
    CHECK_HR(inv(itf, obj, 77, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), DISP_E_MEMBERNOTFOUND);
    CHECK_HR(inv(itf, obj, 1, DISPATCH_PROPERTYGET, a, 2, NULL, 0, &r, NULL, &ae), DISP_E_MEMBERNOTFOUND);
    CHECK_HR(inv(itf, NULL, 1, DISPATCH_METHOD, a, 2, NULL, 0, &r, NULL, &ae), E_INVALIDARG);
    CHECK_HR(ITypeInfo_Invoke(itf, obj, 1, DISPATCH_METHOD, NULL, &r, NULL, &ae), E_INVALIDARG);
    DISPID named = 5;
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 2, &named, 1, &r, NULL, &ae), DISP_E_PARAMNOTFOUND);
    CHECK(ae == 0);
    /* named arguments by position: Add(b := 10, a := 1) */
    DISPID nm2[2] = { 1, 0 };
    V_I4(&a[0]) = 10; V_I4(&a[1]) = 1;
    CHECK_HR(inv(itf, obj, 1, DISPATCH_METHOD, a, 2, nm2, 2, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 11);
    /* properties: put with DISPID_PROPERTYPUT, then get */
    DISPID put = DISPID_PROPERTYPUT;
    V_VT(&a[0]) = VT_BSTR; V_BSTR(&a[0]) = SysAllocString(L"titania");
    CHECK_HR(inv(itf, obj, 2, DISPATCH_PROPERTYPUT, a, 1, &put, 1, NULL, NULL, &ae), S_OK);
    SysFreeString(V_BSTR(&a[0]));
    CHECK_HR(inv(itf, obj, 2, DISPATCH_PROPERTYGET, a, 0, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_BSTR && !wcscmp(V_BSTR(&r), L"titania"));
    VariantClear(&r);
    CHECK_HR(inv(itf, obj, 2, DISPATCH_METHOD | DISPATCH_PROPERTYGET, a, 0, NULL, 0, &r, NULL, &ae), S_OK);   /* VB's "x = o.Name" */
    VariantClear(&r);
    /* defaults and optional arguments */
    CHECK_HR(inv(itf, obj, 3, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 71);
    V_VT(&a[1]) = VT_I4; V_I4(&a[1]) = 3; V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 0;
    CHECK_HR(inv(itf, obj, 3, DISPATCH_METHOD, a, 2, NULL, 0, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 32);
    /* by-value doubles, a float and a BSTR; an [in, out] argument by reference */
    LONG io = 10;
    V_VT(&a[3]) = VT_R8; V_R8(&a[3]) = 1.5; V_VT(&a[2]) = VT_R4; V_R4(&a[2]) = 2.5f;
    V_VT(&a[1]) = VT_BSTR; V_BSTR(&a[1]) = SysAllocString(L"abc"); V_VT(&a[0]) = VT_I4 | VT_BYREF; V_I4REF(&a[0]) = &io;
    CHECK_HR(inv(itf, obj, 4, DISPATCH_METHOD, a, 4, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_R8 && V_R8(&r) == 7.0 && io == 11 && t.last_io == 10);
    SysFreeString(V_BSTR(&a[1]));
    /* a failing method: DISP_E_EXCEPTION with its HRESULT and error object */
    memset(&ei, 0xCC, sizeof ei);
    V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = (LONG)E_ACCESSDENIED;
    CHECK_HR(inv(itf, obj, 5, DISPATCH_METHOD, a, 1, NULL, 0, &r, &ei, &ae), DISP_E_EXCEPTION);
    CHECK(ei.scode == E_ACCESSDENIED && ei.bstrDescription && !wcscmp(ei.bstrDescription, L"boom") && ei.bstrSource && !wcscmp(ei.bstrSource, L"TestThing") && ei.dwHelpContext == 42);
    SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrSource); SysFreeString(ei.bstrHelpFile);
    CHECK_HR(inv(itf, obj, 5, DISPATCH_METHOD, a, 1, NULL, 0, NULL, NULL, &ae), DISP_E_EXCEPTION);
    IErrorInfo *left = NULL; GetErrorInfo(0, &left); if (left) IErrorInfo_Release(left);
    /* an enum and an alias; an interface result; a VARIANT in and out */
    V_VT(&a[1]) = VT_I4; V_I4(&a[1]) = ShadeDark; V_VT(&a[0]) = VT_I2; V_I2(&a[0]) = 5;
    CHECK_HR(inv(itf, obj, 6, DISPATCH_METHOD, a, 2, NULL, 0, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 205);
    LONG refs = t.ref;
    CHECK_HR(inv(itf, obj, 7, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_DISPATCH && V_DISPATCH(&r) == (IDispatch *)obj && t.ref == refs + 1);
    VariantClear(&r);
    CHECK(t.ref == refs);
    V_VT(&a[0]) = VT_BSTR; V_BSTR(&a[0]) = SysAllocString(L"echo");
    CHECK_HR(inv(itf, obj, 8, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_BSTR && !wcscmp(V_BSTR(&r), L"echo") && V_BSTR(&r) != V_BSTR(&a[0]));
    VariantClear(&r); SysFreeString(V_BSTR(&a[0]));
    /* more arguments than registers, of every size: LONGLONG, SHORT, BYTE, VARIANT_BOOL, double, LONG */
    V_VT(&a[5]) = VT_I8; V_I8(&a[5]) = 3; V_VT(&a[4]) = VT_I2; V_I2(&a[4]) = 4; V_VT(&a[3]) = VT_UI1; V_UI1(&a[3]) = 5;
    V_VT(&a[2]) = VT_BOOL; V_BOOL(&a[2]) = VARIANT_TRUE; V_VT(&a[1]) = VT_R8; V_R8(&a[1]) = 0.5; V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 2;
    CHECK_HR(inv(itf, obj, 9, DISPATCH_METHOD, a, 6, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_I8 && V_I8(&r) == 3 + 4000 + 500000 + 7 + 5 + 2000000000LL);
    /* review 110-2 F3: a SAFEARRAY(BSTR) retval is VT_ARRAY | VT_BSTR; an [in, out] SAFEARRAY(LONG) * by reference;
     * a DECIMAL retval fills the VARIANT (it was written 8 bytes in, past it on i386); a record retval is refused
     * before the call (it was written over the stack) */
    CHECK_HR(inv(itf, obj, 10, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == (VT_ARRAY | VT_BSTR) && V_ARRAY(&r) && V_ARRAY(&r)->rgsabound[0].cElements == 2);
    CHECK_HR(VariantClear(&r), S_OK);
    SAFEARRAY *arr = SafeArrayCreateVector(VT_I4, 0, 3);
    for (LONG k = 0; k < 3; k++) { LONG x = k + 1; SafeArrayPutElement(arr, &k, &x); }
    V_VT(&a[0]) = VT_ARRAY | VT_I4 | VT_BYREF; V_ARRAYREF(&a[0]) = &arr;
    CHECK_HR(inv(itf, obj, 11, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_VT(&r) == VT_I4 && V_I4(&r) == 6 && arr->rgsabound[0].cElements == 4);
    V_VT(&a[0]) = VT_ARRAY | VT_I4; V_ARRAY(&a[0]) = arr;   /* an array by value for SAFEARRAY(LONG) *: by reference to it */
    CHECK_HR(inv(itf, obj, 11, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_I4(&r) == 12);
    V_VT(&a[0]) = VT_ARRAY | VT_BSTR; V_ARRAY(&a[0]) = arr;   /* the wrong element type */
    CHECK_HR(inv(itf, obj, 11, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), DISP_E_TYPEMISMATCH);
    SafeArrayDestroy(arr);
    VARIANT guard[2]; memset(guard, 0x5A, sizeof guard);
    V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 123;
    CHECK_HR(inv(itf, obj, 12, DISPATCH_METHOD, a, 1, NULL, 0, &guard[0], NULL, &ae), S_OK);
    CHECK(V_VT(&guard[0]) == VT_DECIMAL && V_DECIMAL(&guard[0]).Lo64 == 123 && V_DECIMAL(&guard[0]).scale == 1);
    CHECK(((BYTE *)&guard[1])[0] == 0x5A && ((BYTE *)&guard[1])[sizeof(VARIANT) - 1] == 0x5A);
    test_records(tl, itf, &t);
    /* review 110-2 F4: a defaulted [in, out] VARIANT * is the callee's own copy: overwriting it leaves the library's
     * default (5) for the next call */
    optref_calls = 0;
    CHECK_HR(inv(itf, obj, 13, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 5);
    CHECK_HR(inv(itf, obj, 13, DISPATCH_METHOD, a, 0, NULL, 0, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 5);
    CHECK(optref_calls == 2);
    VARIANT mine; V_VT(&mine) = VT_I4; V_I4(&mine) = 8;
    V_VT(&a[0]) = VT_VARIANT | VT_BYREF; V_VARIANTREF(&a[0]) = &mine;   /* the caller's: written back */
    CHECK_HR(inv(itf, obj, 13, DISPATCH_METHOD, a, 1, NULL, 0, &r, NULL, &ae), S_OK);
    CHECK(V_I4(&r) == 8 && V_VT(&mine) == VT_BSTR && !wcscmp(V_BSTR(&mine), L"overwritten"));
    VariantClear(&mine);
    /* DispInvoke / DispGetIDsOfNames are the type info's */
    V_VT(&a[1]) = VT_I4; V_I4(&a[1]) = 20; V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 22;
    DISPPARAMS dp = { a, NULL, 2, 0 };
    CHECK_HR(DispInvoke(obj, itf, 1, DISPATCH_METHOD, &dp, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 42);
    CHECK_HR(DispInvoke(obj, NULL, 1, DISPATCH_METHOD, &dp, &r, NULL, &ae), E_INVALIDARG);
    LPOLESTR mix = L"Mix"; DISPID mid = 0;
    CHECK_HR(DispGetIDsOfNames(itf, &mix, 1, &mid), S_OK); CHECK(mid == 4);
    CHECK_HR(DispGetIDsOfNames(NULL, &mix, 1, &mid), E_INVALIDARG);
    /* CreateStdDispatch: IDispatch over the object and its type info */
    IUnknown *unk = NULL; IDispatch *d = NULL;
    CHECK_HR(CreateStdDispatch(NULL, obj, itf, &unk), S_OK);
    CHECK_HR(CreateStdDispatch(NULL, obj, NULL, &unk), E_INVALIDARG);
    CHECK_HR(CreateStdDispatch(NULL, NULL, itf, &unk), E_INVALIDARG);
    if (unk) {
        CHECK_HR(IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)&d), S_OK);
        UINT cnt = 0; ITypeInfo *got = NULL;
        CHECK_HR(IDispatch_GetTypeInfoCount(d, &cnt), S_OK); CHECK(cnt == 1);
        CHECK_HR(IDispatch_GetTypeInfo(d, 0, 0, &got), S_OK); CHECK(got == itf); if (got) ITypeInfo_Release(got);
        CHECK_HR(IDispatch_GetTypeInfo(d, 1, 0, &got), DISP_E_BADINDEX);
        LPOLESTR add = L"Add"; DISPID did = 0;
        CHECK_HR(IDispatch_GetIDsOfNames(d, &IID_NULL, &add, 1, 0, &did), S_OK); CHECK(did == 1);
        CHECK_HR(IDispatch_GetIDsOfNames(d, &IID_IUnknown, &add, 1, 0, &did), DISP_E_UNKNOWNINTERFACE);
        CHECK_HR(IDispatch_Invoke(d, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r, NULL, &ae), S_OK); CHECK(V_I4(&r) == 42);
        CHECK_HR(IDispatch_Invoke(d, 1, &IID_IUnknown, 0, DISPATCH_METHOD, &dp, &r, NULL, &ae), DISP_E_UNKNOWNINTERFACE);
        void *x = NULL;
        CHECK_HR(IUnknown_QueryInterface(unk, &IID_ITestDual, &x), E_NOINTERFACE);
        CHECK(IDispatch_Release(d) == 1);
        CHECK(IUnknown_Release(unk) == 0);
    }
    ITypeInfo_Release(itf);
    ITypeInfo_Release(disp);
    SysFreeString(t.name);
}

/* DispGetParam: a named argument first, else the positional one, converted */
static void test_dispgetparam(void)
{
    VARIANT a[3], r; UINT ae = 99;
    V_VT(&a[2]) = VT_BSTR; V_BSTR(&a[2]) = SysAllocString(L"12");   /* position 0 */
    V_VT(&a[1]) = VT_I4; V_I4(&a[1]) = 7;                           /* position 1 */
    V_VT(&a[0]) = VT_R8; V_R8(&a[0]) = 2.5;                         /* named 5 */
    DISPID named = 5;
    DISPPARAMS dp = { a, &named, 3, 1 };
    VariantInit(&r);
    CHECK_HR(DispGetParam(&dp, 0, VT_I4, &r, &ae), S_OK); CHECK(V_VT(&r) == VT_I4 && V_I4(&r) == 12);
    CHECK_HR(DispGetParam(&dp, 1, VT_BSTR, &r, &ae), S_OK); CHECK(V_VT(&r) == VT_BSTR && !wcscmp(V_BSTR(&r), L"7")); VariantClear(&r);
    CHECK_HR(DispGetParam(&dp, 5, VT_R8, &r, &ae), S_OK); CHECK(V_R8(&r) == 2.5);
    CHECK_HR(DispGetParam(&dp, 2, VT_I4, &r, &ae), DISP_E_PARAMNOTFOUND);
    V_BSTR(&a[2])[0] = 'x';
    CHECK_HR(DispGetParam(&dp, 0, VT_I4, &r, &ae), DISP_E_TYPEMISMATCH); CHECK(ae == 2);
    CHECK_HR(DispGetParam(NULL, 0, VT_I4, &r, &ae), E_INVALIDARG);
    SysFreeString(V_BSTR(&a[2]));
}

/* DispCallFunc on plain functions (no instance) and a vtable entry */
static double WINAPI f_mix(double a, float b, LONGLONG c, SHORT d, BYTE e, double f, LONG g) { return a + b + (double)c + d + e + f + g; }
static float __cdecl f_float(float a, float b) { return a * b; }
static LONGLONG WINAPI f_i8(LONG a, LONGLONG b) { return (LONGLONG)a * b; }
static void test_dispcallfunc(void)
{
    VARIANT a[7], *p[7], r; VARTYPE vt[7] = { VT_R8, VT_R4, VT_I8, VT_I2, VT_UI1, VT_R8, VT_I4 };
    for (int i = 0; i < 7; i++) { VariantInit(&a[i]); p[i] = &a[i]; }
    V_R8(&a[0]) = 1.25; V_R4(&a[1]) = 2.5f; V_I8(&a[2]) = 10000000000LL; V_I2(&a[3]) = -3; V_UI1(&a[4]) = 200; V_R8(&a[5]) = 0.25; V_I4(&a[6]) = 7;
    CHECK_HR(DispCallFunc(NULL, (ULONG_PTR)f_mix, CC_STDCALL, VT_R8, 7, vt, p, &r), S_OK);
    CHECK(V_VT(&r) == VT_R8 && V_R8(&r) == 1.25 + 2.5 + 10000000000.0 - 3 + 200 + 0.25 + 7);
    VARTYPE vf[2] = { VT_R4, VT_R4 };
    V_R4(&a[0]) = 1.5f; V_R4(&a[1]) = 4.0f;
    CHECK_HR(DispCallFunc(NULL, (ULONG_PTR)f_float, CC_CDECL, VT_R4, 2, vf, p, &r), S_OK);
    CHECK(V_VT(&r) == VT_R4 && V_R4(&r) == 6.0f);
    VARTYPE vi[2] = { VT_I4, VT_I8 };
    V_I4(&a[0]) = 3; V_I8(&a[1]) = 5000000000LL;
    CHECK_HR(DispCallFunc(NULL, (ULONG_PTR)f_i8, CC_STDCALL, VT_I8, 2, vi, p, &r), S_OK);
    CHECK(V_VT(&r) == VT_I8 && V_I8(&r) == 15000000000LL);
#ifdef _WIN64   /* one calling convention there (Windows 11, typelib:1027) */
    VariantInit(&r);
    CHECK_HR(DispCallFunc(NULL, (ULONG_PTR)f_i8, CC_PASCAL, VT_I8, 2, vi, p, &r), S_OK);
    CHECK(V_VT(&r) == VT_I8 && V_I8(&r) == 15000000000LL);
#else
    CHECK_HR(DispCallFunc(NULL, (ULONG_PTR)f_i8, CC_PASCAL, VT_I8, 2, vi, p, &r), E_INVALIDARG);
#endif
    CHECK_HR(DispCallFunc(NULL, (ULONG_PTR)f_i8, CC_STDCALL, VT_I8, 2, NULL, p, &r), E_INVALIDARG);
    /* a method by its vtable offset: Add on the object */
    Thing t = { { &d_vtbl }, { &o_vtbl }, 1, NULL, 0 };
    LONG sum = 0;
    VARTYPE va[3] = { VT_I4, VT_I4, VT_BYREF | VT_I4 };
    V_I4(&a[0]) = 40; V_I4(&a[1]) = 2; V_BYREF(&a[2]) = &sum;
    CHECK_HR(DispCallFunc(&t.ITestDual_iface, 7 * sizeof(void *), CC_STDCALL, VT_HRESULT, 3, va, p, &r), E_INVALIDARG);
    CHECK_HR(DispCallFunc(&t.ITestDual_iface, 7 * sizeof(void *), CC_STDCALL, VT_ERROR, 3, va, p, &r), S_OK);
    CHECK(V_VT(&r) == VT_ERROR && V_ERROR(&r) == S_OK && sum == 42);
}

/* ------------------------------------------------------------------ damaged and hostile files */
static BYTE *orig; static DWORD orig_len;
static int read_all(const WCHAR *path, BYTE **out, DWORD *len)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    *len = GetFileSize(f, NULL);
    *out = malloc(*len);
    DWORD got = 0;
    int ok = ReadFile(f, *out, *len, &got, NULL) && got == *len;
    CloseHandle(f);
    return ok;
}
static WCHAR bad_path[MAX_PATH];
/* the damaged library: loads and survives a walk, or is refused with TYPE_E_CANTLOADLIBRARY. 1: loaded */
static int try_bytes(const BYTE *b, DWORD len)
{
    HANDLE f = CreateFileW(bad_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    if (f == INVALID_HANDLE_VALUE) { CHECK(!"write the damaged copy"); return 0; }
    WriteFile(f, b, len, &put, NULL);
    CloseHandle(f);
    ITypeLib *tl = NULL;
    HRESULT hr = LoadTypeLibEx(bad_path, REGKIND_NONE, &tl);
    if (hr != S_OK) {
        if (hr != TYPE_E_CANTLOADLIBRARY && hr != (HRESULT)0x8003001E /* STG_E_READFAULT */ &&
            hr != (HRESULT)0x80030019 /* STG_E_SEEKERROR */) {
            printf("FAIL: a damaged library gave %#lx\n", (unsigned long)hr); fails++;
        }
        return 0;
    }
    walk(tl);
    ITypeLib_Release(tl);
    return 1;
}
static LONG rd32(const BYTE *b, DWORD o) { LONG v; memcpy(&v, b + o, 4); return v; }
static void wr32(BYTE *b, DWORD o, LONG v) { memcpy(b + o, &v, 4); }
static void test_hostile(void)
{
    if (!read_all(tlb, &orig, &orig_len) || orig_len < 0x200) { CHECK(!"read the test library"); return; }
    BYTE *b = malloc(orig_len);
    GetTempPathW(MAX_PATH, bad_path); wcscat(bad_path, L"tt_typelib_bad.tlb");
    memcpy(b, orig, orig_len);
    CHECK(try_bytes(b, orig_len) == 1);   /* the copy itself */
    LONG nt = rd32(orig, 0x20), vf = rd32(orig, 0x14);
    DWORD segdir = 0x54 + ((vf & 0x100) ? 4 : 0) + (DWORD)nt * 4;
    /* each of these must be refused */
    struct { const char *what; DWORD off; LONG val; } cases[] = {
        { "magic", 0, 0x12345678 },
        { "type count", 0x20, 0x7FFFFFFF },
        { "type count past the segment", 0x20, 0x4000 },
        { "type info segment past the end", segdir + 4, 0x7FFFFFF0 },
        { "type info segment offset", segdir, (LONG)orig_len - 8 },
        { "library name", 0x38, 0x7FFFFF00 },
        { "library GUID", 0x08, 0x7FFFFFF0 },
        { "type description segment negative length", segdir + 9 * 16 + 4, -16 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        memcpy(b, orig, orig_len);
        wr32(b, cases[i].off, cases[i].val);
        if (try_bytes(b, orig_len)) { printf("FAIL: damaged %s loaded\n", cases[i].what); fails++; }
    }
    /* truncated anywhere: refused (the type info table and the segments are checked against the size) */
    int loaded = 0;
    for (DWORD len = 0; len < orig_len; len += 61) loaded += try_bytes(orig, len);
    CHECK(loaded == 0);
    /* a pointer type description that points at itself: a cycle */
    DWORD td_off = (DWORD)rd32(orig, segdir + 9 * 16), td_len = (DWORD)rd32(orig, segdir + 9 * 16 + 4);
    int cyc = 0;
    for (DWORD e = 0; e + 8 <= td_len && td_off + td_len <= orig_len; e += 8) {
        if ((orig[td_off + e] | orig[td_off + e + 1] << 8) != VT_PTR) continue;
        memcpy(b, orig, orig_len);
        wr32(b, td_off + e + 4, (LONG)e);
        cyc++;
        if (try_bytes(b, orig_len)) { printf("FAIL: a type description cycle at %#lx loaded\n", (unsigned long)e); fails++; }
    }
    CHECK(cyc > 0);
    /* a function record longer than its type's records */
    DWORD ti_off = (DWORD)rd32(orig, segdir);
    LONG mo = rd32(orig, ti_off + 3 * 0x64 + 4);   /* ITestDual's records */
    if (mo > 0 && (DWORD)mo + 8 < orig_len) {
        memcpy(b, orig, orig_len);
        b[mo + 4] = 0xF0; b[mo + 5] = 0xFF;
        CHECK(!try_bytes(b, orig_len));
        memcpy(b, orig, orig_len);
        wr32(b, (DWORD)mo, 0x7FFFFFF0);   /* the records' size */
        CHECK(!try_bytes(b, orig_len));
    }
    /* review 110-2 F2: an inline default whose vt is a pointer type (VT_BSTR): its payload became a pointer, freed when
     * the library went. The I4 default 7 of ITestDual::Opt (0x8C000007) with vt 8 instead */
    int patched = 0;
    memcpy(b, orig, orig_len);
    for (DWORD o = 0; o + 4 <= orig_len; o++) if (rd32(b, o) == (LONG)0x8C000007) { wr32(b, o, (LONG)0xA0000007); patched++; }
    CHECK(patched == 1);
    CHECK(!try_bytes(b, orig_len));
    /* the same default with vt VT_I2: loads */
    memcpy(b, orig, orig_len);
    for (DWORD o = 0; o + 4 <= orig_len; o++) if (rd32(b, o) == (LONG)0x8C000007) wr32(b, o, (LONG)0x88000007);
    CHECK(try_bytes(b, orig_len) == 1);
    /* review 110-2 F1: a C array of 65 dimensions (65535 nested made descriptions of megabytes and GetFuncDesc's size
     * wrapped): the first pointer description becomes a CARRAY with a new array description segment at the end */
    DWORD ptr0 = (DWORD)-1, ptr1 = (DWORD)-1;
    for (DWORD e = 0; e + 8 <= td_len; e += 8)
        if ((orig[td_off + e] | orig[td_off + e + 1] << 8) == VT_PTR) { if (ptr0 == (DWORD)-1) ptr0 = e; else if (ptr1 == (DWORD)-1) ptr1 = e; }
    CHECK(ptr1 != (DWORD)-1);
    for (int dims = 64; dims <= 65 && ptr1 != (DWORD)-1; dims++) {
        DWORD extra = 8 + (DWORD)dims * 8, len = orig_len + extra;
        BYTE *g = calloc(1, len);
        memcpy(g, orig, orig_len);
        wr32(g, segdir + 10 * 16, (LONG)orig_len); wr32(g, segdir + 10 * 16 + 4, (LONG)extra);
        wr32(g, orig_len, (LONG)0x80030003);   /* elements: LONG */
        g[orig_len + 4] = (BYTE)dims; g[orig_len + 5] = 0;
        for (int k = 0; k < dims; k++) { wr32(g, orig_len + 8 + k * 8, 2); wr32(g, orig_len + 12 + k * 8, 0); }
        for (DWORD e = 0; e + 8 <= td_len; e += 8)   /* every pointer description: the array */
            if ((orig[td_off + e] | orig[td_off + e + 1] << 8) == VT_PTR) { g[td_off + e] = VT_CARRAY; g[td_off + e + 1] = 0; wr32(g, td_off + e + 4, 0); }
        int ok = try_bytes(g, len);
        if (ok != (dims <= 64)) { printf("FAIL: a %d-dimension array %s\n", dims, ok ? "loaded" : "was refused"); fails++; }
        free(g);
    }
    /* review 110-2 F7: a chain of 20 pointer descriptions, reached first in its middle and then from its head: the part
     * read before was reused below depth 16. Both orders, as the parser meets the two descriptions in file order */
    for (int order = 0; order < 2 && ptr1 != (DWORD)-1; order++) {
        DWORD chain = 20, len = orig_len + td_len + chain * 8;
        BYTE *g = calloc(1, len);
        memcpy(g, orig, orig_len);
        memcpy(g + orig_len, orig + td_off, td_len);   /* the description segment, moved to the end and grown */
        wr32(g, segdir + 9 * 16, (LONG)orig_len); wr32(g, segdir + 9 * 16 + 4, (LONG)(td_len + chain * 8));
        for (DWORD k = 0; k < chain; k++) {
            DWORD at = orig_len + td_len + k * 8;
            g[at] = VT_PTR; g[at + 1] = 0;
            wr32(g, at + 4, k + 1 < chain ? (LONG)(td_len + (k + 1) * 8) : (LONG)0x80030003);
        }
        wr32(g, orig_len + (order ? ptr1 : ptr0) + 4, (LONG)(td_len + 10 * 8));   /* the middle: 10 levels */
        wr32(g, orig_len + (order ? ptr0 : ptr1) + 4, (LONG)td_len);              /* the head: 20 */
        if (!try_bytes(g, len)) { printf("FAIL: a %u-level acyclic type description chain failed to load (order %d)\n", (unsigned)chain, order); fails++; }
        free(g);
    }
    /* review 164 F7: TestOvl { LONG n; LONG m; BSTR s; } with a field moved: two integers may share bytes, a BSTR over an
     * integer (RecordClear would free what the program stored there) makes no IRecordInfo */
    {
        static const GUID GUID_TestOvl = { 0x5d9e2a17, 0x3c4b, 0x4f6e, { 0x8a, 0x71, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x01 } };
        static const struct { int field; LONG off; HRESULT want; } mv[] = {
            { -1, 0, S_OK }, { 1, 0, S_OK }, { 2, 4, TYPE_E_CANTLOADLIBRARY }, { 2, 2, TYPE_E_CANTLOADLIBRARY }, { 0, 6, TYPE_E_CANTLOADLIBRARY },
        };
        ITypeLib *tl0 = NULL; ITypeInfo *oti = NULL; UINT idx = 0;
        CHECK_HR(LoadTypeLibEx(tlb, REGKIND_NONE, &tl0), S_OK);
        if (tl0 && ITypeLib_GetTypeInfoOfGuid(tl0, &GUID_TestOvl, &oti) == S_OK) { ITypeInfo_GetContainingTypeLib(oti, NULL, &idx); ITypeInfo_Release(oti); }
        if (tl0) ITypeLib_Release(tl0);
        LONG omo = rd32(orig, ti_off + idx * 0x64 + 4), olen = rd32(orig, omo);
        CHECK(idx > 0 && omo > 0);
        for (size_t i = 0; i < sizeof mv / sizeof *mv && idx > 0 && omo > 0; i++) {
            memcpy(b, orig, orig_len);
            if (mv[i].field >= 0) {   /* the offset table follows the records: memids, names, offsets of the 3 vars */
                LONG roff = rd32(orig, omo + 4 + olen + 8 * 3 + 4 * mv[i].field);
                wr32(b, omo + 4 + roff + 16, mv[i].off);
            }
            HANDLE f = CreateFileW(bad_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            DWORD put = 0;
            WriteFile(f, b, orig_len, &put, NULL); CloseHandle(f);
            ITypeLib *tl1 = NULL; ITypeInfo *ti1 = NULL; IRecordInfo *ri1 = (IRecordInfo *)1;
            CHECK_HR(LoadTypeLibEx(bad_path, REGKIND_NONE, &tl1), S_OK);
            if (tl1 && ITypeLib_GetTypeInfoOfGuid(tl1, &GUID_TestOvl, &ti1) == S_OK) {
                HRESULT hr = GetRecordInfoFromTypeInfo(ti1, &ri1);
                if (hr != mv[i].want) { printf("FAIL: TestOvl field %d at %ld: %#lx\n", mv[i].field, (long)mv[i].off, (unsigned long)hr); fails++; }
                if (hr == S_OK) IRecordInfo_Release(ri1); else CHECK(!ri1);
                ITypeInfo_Release(ti1);
            } else CHECK(!"TestOvl in the moved copy");
            if (tl1) ITypeLib_Release(tl1);
        }
    }
    /* random damage: bytes flipped (deterministic); every result loads and walks or is refused */
    unsigned seed = 0x7174;
    int ok = 0, refused = 0;
    for (int it = 0; it < 600; it++) {
        memcpy(b, orig, orig_len);
        int flips = 1 + (it % 6);
        for (int k = 0; k < flips; k++) {
            seed = seed * 1103515245u + 12345u;
            DWORD pos = (seed >> 8) % orig_len;
            seed = seed * 1103515245u + 12345u;
            b[pos] = (it & 1) ? (BYTE)(seed >> 16) : (BYTE)(b[pos] ^ (1u << ((seed >> 16) & 7)));
        }
        if (try_bytes(b, orig_len)) ok++; else refused++;
    }
    printf("hostile: %d damaged copies loaded and walked, %d refused\n", ok, refused);
    CHECK(ok > 0 && refused > 0);
    DeleteFileW(bad_path);
    free(b);
}

/* LHashValOfNameSys(A): the low words of the Microsoft-built rows are the hashes MIDL stored in Windows type libraries
 * (PenImc_cor3.dll, Chromium's elevation_service.exe); the high word is the folding table | 1 for SYS_MAC */
static void test_hash(void)
{
    static const struct { SYSKIND sk; LCID lcid; const char *name; ULONG want; } rows[] = {
        { SYS_WIN32, 0x409, "GetPlugAndPlayId", 0x0010fc1b }, { SYS_WIN64, 0x409, "piDisplayWidth", 0x0010fb65 },
        { SYS_WIN32, 0x409, "GetTabletAndDisplaySize", 0x0010932d }, { SYS_WIN32, 0x409, "browser_version", 0x00108290 },
        { SYS_WIN32, 0x409, "IElevator", 0x00106b95 }, { SYS_WIN32, 0x409, "ielevator", 0x00106b95 },
        { SYS_MAC, 0x409, "IElevator", 0x00116b95 }, { SYS_WIN16, 0x409, "GetKey", 0x00100804 },
        { SYS_WIN32, 0x409, "Window", 0x0010de36 },   /* the Western table hashes W as V and Y as U */
        { SYS_WIN32, 0x405, "Window", 0x0020f4ed },   /* Czech: its own table, W is W */
        { SYS_WIN32, 0x409, "a/b", 0x00106921 },      /* '/' hashes as 0 */
        { SYS_WIN32, 0x409, "caf\xe9", 0x00107366 }, { SYS_WIN32, 0x409, "CAFE", 0x00107366 },   /* diacritics fold */
        { SYS_MAC, 0x409, "caf\x8e", 0x00117366 },    /* Mac Roman e-acute */
        { SYS_WIN32, 0x411, "GetKey", 0x00400804 },   /* Japanese (Wine's table is shifted by 13 entries) */
        { SYS_WIN32, 0x419, "GetKey", 0x00300808 }, { SYS_WIN32, 0x408, "Name", 0x0080f2f0 },
        { SYS_WIN32, 0x814, "Name", 0x00b0f2f0 }, { SYS_WIN32, 0x414, "Name", 0x0010f2f0 },   /* Nynorsk, Bokmal */
    };
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        ULONG h = LHashValOfNameSysA(rows[i].sk, rows[i].lcid, rows[i].name);
        if (h != rows[i].want) { printf("FAIL hash row %u: %#lx, want %#lx\n", (unsigned)i, (unsigned long)h, (unsigned long)rows[i].want); fails++; }
        WCHAR w[64]; MultiByteToWideChar(1252, 0, rows[i].name, -1, w, 64);
        if (rows[i].sk != SYS_MAC && (rows[i].lcid == 0x409 || rows[i].lcid == 0x405 || rows[i].lcid == 0x414 || rows[i].lcid == 0x814))
            CHECK(LHashValOfNameSys(rows[i].sk, rows[i].lcid, w) == rows[i].want);
    }
    CHECK(LHashValOfNameSysA(SYS_WIN32, 0x409, NULL) == 0);
    CHECK(LHashValOfNameSys(SYS_WIN32, 0x409, NULL) == 0);
    CHECK(LHashValOfNameSysA(SYS_WIN32, 0x409, "") == 0x00100000 + (0x0deadbee % 65599));
    /* the wide form converts through the system's ANSI code page, whatever the LCID (win-26100-q1440 run16): "???" in 1252 */
    CHECK(LHashValOfNameSys(SYS_WIN32, 0x419, L"\x0418\x043c\x044f") == 0x00306787);
    CHECK(LHashValOfNameSysA(SYS_WIN32, 0x419, "???") == 0x00306787);
    CHECK(LHashValOfNameSys(SYS_WIN32, LOCALE_NEUTRAL, L"Ping") == LHashValOfNameSys(SYS_WIN32, GetUserDefaultLCID(), L"Ping"));
    CHECK(LHashValOfName(0x409, L"IElevator") == 0x00106b95);
}

/* review 164 F2: a library of LCID 0 (MIDL's default without lcid()) hashed its names with the build machine's table
 * (Western: W folds to V, Y to U); a Spanish or Russian user's hash of such a name has the library's table (both LCID
 * 0) but another low word: found by name. tests/run_tests.sh: TITANIA_LOCALE=ru-RU / es-ES typelib.exe lcid0 */
static void test_lcid0(void)
{
    BYTE *o = NULL; DWORD n = 0;
    if (!read_all(tlb, &o, &n) || n < 0x200) { CHECK(!"read the test library"); return; }
    wr32(o, 0x0C, 0);
    GetTempPathW(MAX_PATH, bad_path); wcscat(bad_path, L"tt_typelib_lcid0.tlb");
    HANDLE f = CreateFileW(bad_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    WriteFile(f, o, n, &put, NULL); CloseHandle(f);
    ITypeLib *tl = NULL; TLIBATTR *la = NULL;
    CHECK_HR(LoadTypeLibEx(bad_path, REGKIND_NONE, &tl), S_OK);
    if (!tl) return;
    SYSKIND sk = SYS_WIN32;
    if (ITypeLib_GetLibAttr(tl, &la) == S_OK) { sk = la->syskind; ITypeLib_ReleaseTLibAttr(tl, la); }
    ULONG h = LHashValOfNameSys(sk, 0, L"WStr"), ht = LHashValOfNameSys(sk, 0, L"TestWYTiny");
    /* the premise: the user's table hashes these names otherwise than the build machine's */
    CHECK((USHORT)h != (USHORT)LHashValOfNameSys(sk, 0x409, L"WStr") && (USHORT)ht != (USHORT)LHashValOfNameSys(sk, 0x409, L"TestWYTiny"));
    WCHAR buf[32]; BOOL found = FALSE; ITypeInfo *tis[4]; MEMBERID mids[4]; USHORT cnt = 4;
    wcscpy(buf, L"wstr");
    CHECK_HR(ITypeLib_IsName(tl, buf, h, &found), S_OK); CHECK(found && !wcscmp(buf, L"WStr"));
    wcscpy(buf, L"WStr");
    CHECK_HR(ITypeLib_FindName(tl, buf, h, tis, mids, &cnt), S_OK); CHECK(cnt == 1);
    for (USHORT i = 0; i < cnt; i++) ITypeInfo_Release(tis[i]);
    ITypeComp *lc = NULL, *tc2 = NULL; ITypeInfo *bti = NULL;
    CHECK_HR(ITypeLib_GetTypeComp(tl, &lc), S_OK);
    if (lc) {
        CHECK_HR(ITypeComp_BindType(lc, (LPOLESTR)L"TestWYTiny", ht, &bti, &tc2), S_OK); CHECK(bti != NULL);
        if (bti) ITypeInfo_Release(bti);
        if (tc2) ITypeComp_Release(tc2);
        ITypeComp_Release(lc);
    }
    ITypeInfo *d = NULL;
    if (ITypeLib_GetTypeInfoOfGuid(tl, &IID_ITestDual, &d) == S_OK) {
        ITypeComp *tc = NULL; DESCKIND dk = DESCKIND_NONE; BINDPTR bp;
        CHECK_HR(ITypeInfo_GetTypeComp(d, &tc), S_OK);
        if (tc) {
            bti = NULL;
            CHECK_HR(ITypeComp_Bind(tc, (LPOLESTR)L"WStr", h, INVOKE_FUNC, &bti, &dk, &bp), S_OK);
            CHECK(dk == DESCKIND_FUNCDESC && bti);
            if (bti) { ITypeInfo_ReleaseFuncDesc(bti, bp.lpfuncdesc); ITypeInfo_Release(bti); }
            ITypeComp_Release(tc);
        }
        ITypeInfo_Release(d);
    }
    ITypeLib_Release(tl);
    DeleteFileW(bad_path);
}

int main(int argc, char **argv)
{
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wcscpy(dir, exe); *wcsrchr(dir, '\\') = 0;
    swprintf(tlb, MAX_PATH, L"%ls\\typelib_test.tlb", dir);
    CoInitialize(NULL);
    if (argc > 1 && !strcmp(argv[1], "lcid0")) {
        test_lcid0();
        CoUninitialize();
        if (!fails) printf("TYPELIB LCID0 OK\n");
        return fails;
    }
    test_hash();
    test_stdole2();
    test_load();
    test_register();
    ITypeLib *tl = NULL;
    CHECK_HR(LoadTypeLibEx(tlb, REGKIND_NONE, &tl), S_OK);
    if (tl) { test_invoke(tl); ITypeLib_Release(tl); }
    test_dispgetparam();
    test_dispcallfunc();
    test_hostile();
    CoUninitialize();
    if (!fails) printf("TYPELIB OK\n");
    return fails;
}
