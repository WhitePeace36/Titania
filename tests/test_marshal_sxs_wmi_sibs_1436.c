/*
 * Wave 1436 regression test:
 *  1. sxs: WinSxS 64-bit 4-lane (0x1003F + 0x1FFFFFFF7) manifest key hash parity
 *  2. oleaut32/ole32: IExternalConnection repeated MSHLFLAGS_NORMAL reuse + CoLockObjectExternal
 *  3. oleacc: Win11 AccessibleChildren NULL-array rejection & AccessibleObjectFromEvent DA wrapper
 *  4. wbemprox/wmi: guest COM vtable probing + off-lock AppCall across sinks/class objects/refresher/apartment
 *  5. xmllite: hostile-QI downcast hardening in XmlReader::SetInput & XmlWriter::SetOutput
 *     (forged guest struct AND real live host object returned without AddRef())
 *  6. shlwapi/ole32: GetHGlobalFromStream live-set CAS (forged 'MSTR' magic & freed stream rejection)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <oleacc.h>
#include <servprov.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static void *alloc_unmapped_ptr(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x1000;
}

static ULONG refcount_of(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- Shared dummy / tracked COM mocks ---- */
static HRESULT WINAPI d_qi(void *t, REFIID iid, void **out) { (void)t; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI d_ar(void *t) { (void)t; return 2; }
static ULONG   WINAPI d_rl(void *t) { (void)t; return 1; }
static HRESULT WINAPI d_ok(void *t) { (void)t; return S_OK; }

typedef struct { void **vtbl; } FakeCom;

typedef struct {
    void **vtbl;
    LONG refs;
} TrackedShort3;

static ULONG WINAPI ts3_ar(void *t) { return (ULONG)InterlockedIncrement(&((TrackedShort3 *)t)->refs); }
static ULONG WINAPI ts3_rl(void *t) { return (ULONG)InterlockedDecrement(&((TrackedShort3 *)t)->refs); }
static void *g_ts3_vtbl[32] = { (void *)d_qi, (void *)ts3_ar, (void *)ts3_rl, NULL };

/* ---------------- 1. sxs manifest key hash ---------------- */
static void test_sxs_manifest_hash(void)
{
    HMODULE sxs = LoadLibraryA("sxs.dll");
    CHECK(sxs != NULL, "LoadLibraryA(sxs.dll)");
    if (!sxs) return;
    typedef BOOL (WINAPI *pGenPath)(const WCHAR *, WCHAR *, DWORD *, DWORD *);
    pGenPath fn = (pGenPath)GetProcAddress(sxs, "SxspGenerateManifestPathOnAssemblyIdentity");
    CHECK(fn != NULL, "GetProcAddress(SxspGenerateManifestPathOnAssemblyIdentity)");
    if (!fn) { FreeLibrary(sxs); return; }

    static const struct { const WCHAR *in; const WCHAR *exp; } vecs[] = {
        { L"wine,version=\"1.2.3.4\"",
          L"none_wine_none_1.2.3.4_none_84773ee2583267fe" },
        { L"wine,language=\"en-US\",processorArchitecture=\"amd64\",publicKeyToken=\"31bf3856ad364e35\",type=\"win32\",version=\"1.2.3.4\"",
          L"amd64_wine_31bf3856ad364e35_1.2.3.4_en-us_2bda3d954a55adbe" },
        { L"wine,language=\"neutral\",version=\"1.2.3.4\"",
          L"none_wine_none_1.2.3.4_neutral_f9ff6dcba258cd73" },
        { L"wine,language=\"*\",version=\"1.2.3.4\"",
          L"none_wine_none_1.2.3.4__16e8bafd97447162" },
        { L"WI !\"#$%'()*+-./:;<=>?@[\\]`{|}~\x00a0\x2014NE,language=\"\",processorArchitecture=\"\",version=\"1.2.3.4\"",
          L"wi-.ne_none_1.2.3.4_479b515b7cd6b072" },
        { L"wine,publicKeyToken=\"ABCDEFGHIJKLMNOPQRSTUVWXYZ!#$%'()*+-./:;<=>?@[\\]`{|}~\x00a0\x2014\",version=\"1.2.3.4\"",
          L"none_wine_ABCDEFGHIJKLMNOPQRSTUVWXYZ!#$%'()*+-./:;<=>?@[\\]`{|}~\x00a0\x2014_1.2.3.4_none_36e94b00900cd8e5" },
    };
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        WCHAR buf[512] = { 0 };
        DWORD len = 512;
        BOOL ok = fn(vecs[i].in, buf, &len, NULL);
        CHECK(ok && wcscmp(buf, vecs[i].exp) == 0,
              "sxs vec %u: ok=%d got=%ls exp=%ls", (unsigned)i, ok, buf, vecs[i].exp);
    }
    FreeLibrary(sxs);
}

/* ---------------- 2. marshal IExternalConnection ---------------- */
static LONG g_ec_count = 0;
static int g_ec_rel_calls = 0;
static BOOL g_ec_last_closes = FALSE;

typedef struct {
    IUnknown unk;
    IExternalConnection ec;
    LONG ref;
} EcObj;

static HRESULT WINAPI ec_qi(IUnknown *u, REFIID iid, void **out);
static ULONG   WINAPI ec_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((EcObj *)u)->ref); }
static ULONG   WINAPI ec_rl(IUnknown *u) { return (ULONG)InterlockedDecrement(&((EcObj *)u)->ref); }
static IUnknownVtbl g_ec_unk_vt = { ec_qi, ec_ar, ec_rl };

static HRESULT WINAPI ec_e_qi(IExternalConnection *e, REFIID iid, void **out)
{
    EcObj *o = (EcObj *)((char *)e - offsetof(EcObj, ec));
    return ec_qi(&o->unk, iid, out);
}
static ULONG WINAPI ec_e_ar(IExternalConnection *e) { return ec_ar(&((EcObj *)((char *)e - offsetof(EcObj, ec)))->unk); }
static ULONG WINAPI ec_e_rl(IExternalConnection *e) { return ec_rl(&((EcObj *)((char *)e - offsetof(EcObj, ec)))->unk); }
static DWORD WINAPI ec_add(IExternalConnection *e, DWORD extconn, DWORD res)
{
    (void)e; (void)extconn; (void)res;
    return (DWORD)InterlockedIncrement(&g_ec_count);
}
static DWORD WINAPI ec_rel(IExternalConnection *e, DWORD extconn, DWORD res, BOOL last_closes)
{
    (void)e; (void)extconn; (void)res;
    g_ec_rel_calls++;
    g_ec_last_closes = last_closes;
    return (DWORD)InterlockedDecrement(&g_ec_count);
}
static IExternalConnectionVtbl g_ec_vt = { ec_e_qi, ec_e_ar, ec_e_rl, ec_add, ec_rel };

static HRESULT WINAPI ec_qi(IUnknown *u, REFIID iid, void **out)
{
    EcObj *o = (EcObj *)u;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = &o->unk; ec_ar(u); return S_OK; }
    if (IsEqualIID(iid, &IID_IExternalConnection)) { *out = &o->ec; ec_ar(u); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}

static void test_marshal_extconn_parity(void)
{
    EcObj obj = { { &g_ec_unk_vt }, { &g_ec_vt }, 1 };
    g_ec_count = 0; g_ec_rel_calls = 0; g_ec_last_closes = FALSE;
    IStream *s1 = NULL, *s2 = NULL;
    LARGE_INTEGER zero = { { 0, 0 } };
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s1) == S_OK && CreateStreamOnHGlobal(NULL, TRUE, &s2) == S_OK, "marshal streams");
    CHECK(CoMarshalInterface(s1, &IID_IUnknown, &obj.unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "marshal 1");
    CHECK(CoMarshalInterface(s2, &IID_IUnknown, &obj.unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "marshal 2");
    CHECK(g_ec_count == 1, "repeated NORMAL marshal extconn=%ld expected 1", (long)g_ec_count);
    IStream_Seek(s1, zero, STREAM_SEEK_SET, NULL);
    CHECK(CoReleaseMarshalData(s1) == S_OK && g_ec_count == 1 && g_ec_rel_calls == 0, "release 1 leaves extconn=1");
    IStream_Seek(s2, zero, STREAM_SEEK_SET, NULL);
    CHECK(CoReleaseMarshalData(s2) == S_OK && g_ec_count == 0 && g_ec_rel_calls == 1 && g_ec_last_closes == TRUE,
          "release 2 drops extconn=0 with fLastReleaseCloses=TRUE");

    /* CoLockObjectExternal still invokes AddConnection/ReleaseConnection per lock/unlock (ole32:marshal parity). */
    g_ec_rel_calls = 0; g_ec_last_closes = FALSE;
    CHECK(CoLockObjectExternal(&obj.unk, TRUE, TRUE) == S_OK && g_ec_count == 1, "CoLockObjectExternal #1");
    CHECK(CoLockObjectExternal(&obj.unk, TRUE, TRUE) == S_OK && g_ec_count == 2, "CoLockObjectExternal #2");
    CHECK(CoLockObjectExternal(&obj.unk, FALSE, TRUE) == S_OK && g_ec_count == 1 && g_ec_last_closes == TRUE, "CoUnlock #1");
    CHECK(CoLockObjectExternal(&obj.unk, FALSE, TRUE) == S_OK && g_ec_count == 0 && g_ec_last_closes == TRUE, "CoUnlock #2");
    IStream_Release(s1);
    IStream_Release(s2);
}

/* ---------------- 3. oleacc Win11 parity ---------------- */
typedef struct {
    const IAccessibleVtbl *lpVtbl;
    LONG refs;
} MinAcc;

static HRESULT WINAPI ma_qi(IAccessible *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IAccessible)) {
        *o = s; IAccessible_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_ar(IAccessible *s) { return (ULONG)InterlockedIncrement(&((MinAcc *)s)->refs); }
static ULONG WINAPI ma_rl(IAccessible *s) { return (ULONG)InterlockedDecrement(&((MinAcc *)s)->refs); }
static HRESULT WINAPI ma_gtic(IAccessible *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI ma_gti(IAccessible *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ma_gion(IAccessible *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ma_inv(IAccessible *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI ma_parent(IAccessible *s, IDispatch **p) { (void)s; *p = NULL; return S_FALSE; }
static HRESULT WINAPI ma_ccnt(IAccessible *s, LONG *c) { (void)s; *c = 1; return S_OK; }
static HRESULT WINAPI ma_child(IAccessible *s, VARIANT id, IDispatch **c) { (void)s; (void)id; *c = NULL; return S_FALSE; }
static HRESULT WINAPI ma_name(IAccessible *s, VARIANT id, BSTR *n) { (void)s; (void)id; *n = SysAllocString(L"A"); return S_OK; }
static HRESULT WINAPI ma_str(IAccessible *s, VARIANT id, BSTR *v) { (void)s; (void)id; *v = NULL; return S_FALSE; }
static HRESULT WINAPI ma_var(IAccessible *s, VARIANT id, VARIANT *v) { (void)s; (void)id; v->vt = VT_EMPTY; return S_FALSE; }
static HRESULT WINAPI ma_htopic(IAccessible *s, BSTR *f, VARIANT id, LONG *t) { (void)s; (void)id; if (f) *f = NULL; if (t) *t = 0; return S_FALSE; }
static HRESULT WINAPI ma_focus(IAccessible *s, VARIANT *v) { (void)s; v->vt = VT_EMPTY; return S_FALSE; }
static HRESULT WINAPI ma_sel(IAccessible *s, LONG f, VARIANT id) { (void)s; (void)f; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI ma_loc(IAccessible *s, LONG *x, LONG *y, LONG *w, LONG *h, VARIANT id) { (void)s; (void)id; *x = *y = *w = *h = 0; return S_OK; }
static HRESULT WINAPI ma_nav(IAccessible *s, LONG d, VARIANT st, VARIANT *en) { (void)s; (void)d; (void)st; en->vt = VT_EMPTY; return S_FALSE; }
static HRESULT WINAPI ma_hit(IAccessible *s, LONG x, LONG y, VARIANT *v) { (void)s; (void)x; (void)y; v->vt = VT_I4; v->lVal = CHILDID_SELF; return S_OK; }
static HRESULT WINAPI ma_do(IAccessible *s, VARIANT id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI ma_put(IAccessible *s, VARIANT id, BSTR v) { (void)s; (void)id; (void)v; return E_NOTIMPL; }

static const IAccessibleVtbl g_min_acc_vt = {
    ma_qi, ma_ar, ma_rl, ma_gtic, ma_gti, ma_gion, ma_inv,
    ma_parent, ma_ccnt, ma_child, ma_name, ma_str, ma_str, ma_var, ma_var,
    ma_str, ma_htopic, ma_str, ma_focus, ma_focus, ma_str, ma_sel,
    ma_loc, ma_nav, ma_hit, ma_do, ma_put, ma_put
};
static MinAcc g_acc_obj = { &g_min_acc_vt, 1 };
static LRESULT (WINAPI *g_pLres)(REFIID, WPARAM, LPUNKNOWN);

static LRESULT CALLBACK acc_wndproc_1436(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_GETOBJECT && (DWORD)l == (DWORD)OBJID_CLIENT && g_pLres)
        return g_pLres(&IID_IAccessible, w, (IUnknown *)&g_acc_obj);
    return DefWindowProcW(h, m, w, l);
}

static void test_oleacc_win11_parity(void)
{
    HMODULE acc = LoadLibraryA("oleacc.dll");
    CHECK(acc != NULL, "load oleacc");
    if (!acc) return;
    typedef HRESULT (WINAPI *pAccCh)(IAccessible *, LONG, LONG, VARIANT *, LONG *);
    typedef HRESULT (WINAPI *pAccEv)(HWND, DWORD, DWORD, IAccessible **, VARIANT *);
    pAccCh fCh = (pAccCh)GetProcAddress(acc, "AccessibleChildren");
    pAccEv fEv = (pAccEv)GetProcAddress(acc, "AccessibleObjectFromEvent");
    g_pLres = (LRESULT (WINAPI *)(REFIID, WPARAM, LPUNKNOWN))GetProcAddress(acc, "LresultFromObject");
    CHECK(fCh && fEv && g_pLres, "oleacc exports");
    if (!fCh || !fEv || !g_pLres) { FreeLibrary(acc); return; }

    VARIANT kids[2];
    LONG got = -1;
    CHECK(fCh((IAccessible *)&g_acc_obj, 0, 0, NULL, &got) == E_INVALIDARG && got == -1,
          "AccessibleChildren NULL array -> E_INVALIDARG");
    got = 55;
    CHECK(fCh((IAccessible *)&g_acc_obj, 0, 0, kids, &got) == S_OK && got == 0,
          "AccessibleChildren valid array cChildren=0 -> S_OK");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = acc_wndproc_1436;
    wc.lpszClassName = L"Acc1436Cls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"Acc1436Cls", L"T", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowW oleacc");
    if (hw) {
        static const GUID k_IID_SP = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA } };
        static const GUID k_SID_DA = { 0x33F139EE, 0xE509, 0x47F7, { 0xBF, 0x39, 0x83, 0x76, 0x44, 0xF7, 0x45, 0x76 } };
        g_acc_obj.refs = 1;
        IAccessible *ev = NULL;
        VARIANT cv; VariantInit(&cv);
        CHECK(fEv(hw, OBJID_CLIENT, 1, &ev, &cv) == S_OK && ev && ev != (IAccessible *)&g_acc_obj && cv.vt == VT_I4 && cv.lVal == 1,
              "AccessibleObjectFromEvent wraps non-CHILDID_SELF in DA wrapper");
        if (ev) {
            IServiceProvider *sp = NULL;
            CHECK(IAccessible_QueryInterface(ev, &k_IID_SP, (void **)&sp) == S_OK && sp, "DA wrapper QI IServiceProvider");
            if (sp) {
                IAccessible *inner = NULL;
                CHECK(IServiceProvider_QueryService(sp, &k_SID_DA, &IID_IAccessible, (void **)&inner) == S_OK &&
                      inner == (IAccessible *)&g_acc_obj, "SID_AccFromDAWrapper unwraps original IAccessible");
                if (inner) IAccessible_Release(inner);
                IServiceProvider_Release(sp);
            }
            IAccessible_Release(ev);
        }
        CHECK(g_acc_obj.refs == 1, "oleacc DA wrapper refcount balanced");
        DestroyWindow(hw);
    }
    FreeLibrary(acc);
}

/* ---------------- 4. WMI COM hardening ---------------- */
static const CLSID CLSID_WbemLoc_   = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const CLSID CLSID_WbemRef_   = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const CLSID CLSID_UnsecApt_  = { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const IID IID_WbemLoc_       = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID IID_WbemSink_      = { 0x7c857801, 0x7381, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID IID_WbemCfgRef_    = { 0x49353c92, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const IID IID_WbemUnsecApt_  = { 0x31739d04, 0x3471, 0x4cf4, { 0x9a, 0x7c, 0x57, 0xa4, 0x4a, 0xe7, 0x19, 0x56 } };
static const IID IID_CliSec_        = { 0x0000013d, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
#define WBEM_E_INVALID_PARAM_ ((HRESULT)0x80041008)
#define WBEM_E_FAILED_        ((HRESULT)0x80041001)

typedef struct WmiLoc WmiLoc;
typedef struct WmiSvc WmiSvc;
typedef struct WmiEnum WmiEnum;
typedef struct WmiObj WmiObj;
typedef struct WmiUnsec WmiUnsec;
typedef struct WmiCfgRef WmiCfgRef;
typedef struct WmiHiPerf WmiHiPerf;
typedef struct WmiCliSec WmiCliSec;

typedef struct {
    HRESULT (WINAPI *QI)(WmiLoc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiLoc *);
    ULONG   (WINAPI *Release)(WmiLoc *);
    HRESULT (WINAPI *ConnectServer)(WmiLoc *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, WmiSvc **);
} WmiLocVtbl;
struct WmiLoc { const WmiLocVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiSvc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiSvc *);
    ULONG   (WINAPI *Release)(WmiSvc *);
    void *OpenNamespace;
    void *CancelAsyncCall;
    void *QueryObjectSink;
    HRESULT (WINAPI *GetObject)(WmiSvc *, BSTR, LONG, void *, WmiObj **, void **);
    HRESULT (WINAPI *GetObjectAsync)(WmiSvc *, BSTR, LONG, void *, void *);
    void *PutClass;
    HRESULT (WINAPI *PutClassAsync)(WmiSvc *, void *, LONG, void *, void *);
    void *DeleteClass;
    HRESULT (WINAPI *DeleteClassAsync)(WmiSvc *, BSTR, LONG, void *, void *);
    void *CreateClassEnum;
    HRESULT (WINAPI *CreateClassEnumAsync)(WmiSvc *, BSTR, LONG, void *, void *);
    void *PutInstance;
    HRESULT (WINAPI *PutInstanceAsync)(WmiSvc *, void *, LONG, void *, void *);
    void *DeleteInstance;
    HRESULT (WINAPI *DeleteInstanceAsync)(WmiSvc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *CreateInstanceEnum)(WmiSvc *, BSTR, LONG, void *, WmiEnum **);
    HRESULT (WINAPI *CreateInstanceEnumAsync)(WmiSvc *, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecQuery)(WmiSvc *, BSTR, BSTR, LONG, void *, WmiEnum **);
    HRESULT (WINAPI *ExecQueryAsync)(WmiSvc *, BSTR, BSTR, LONG, void *, void *);
    void *ExecNotificationQuery;
    HRESULT (WINAPI *ExecNotificationQueryAsync)(WmiSvc *, BSTR, BSTR, LONG, void *, void *);
    HRESULT (WINAPI *ExecMethod)(WmiSvc *, BSTR, BSTR, LONG, void *, void *, WmiObj **, void **);
    HRESULT (WINAPI *ExecMethodAsync)(WmiSvc *, BSTR, BSTR, LONG, void *, void *, void *);
} WmiSvcVtbl;
struct WmiSvc { const WmiSvcVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiEnum *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiEnum *);
    ULONG   (WINAPI *Release)(WmiEnum *);
    void *Reset;
    void *Next;
    HRESULT (WINAPI *NextAsync)(WmiEnum *, ULONG, void *);
} WmiEnumVtbl;
struct WmiEnum { const WmiEnumVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiObj *);
    ULONG   (WINAPI *Release)(WmiObj *);
    void *pad[13];
    HRESULT (WINAPI *CompareTo)(WmiObj *, LONG, void *);
} WmiObjVtbl;
struct WmiObj { const WmiObjVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiCliSec *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiCliSec *);
    ULONG   (WINAPI *Release)(WmiCliSec *);
    void *QueryBlanket;
    void *SetBlanket;
    HRESULT (WINAPI *CopyProxy)(WmiCliSec *, IUnknown *, IUnknown **);
} WmiCliSecVtbl;
struct WmiCliSec { const WmiCliSecVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiUnsec *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiUnsec *);
    ULONG   (WINAPI *Release)(WmiUnsec *);
    HRESULT (WINAPI *CreateObjectStub)(WmiUnsec *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *CreateSinkStub)(WmiUnsec *, void *, DWORD, LPCWSTR, void **);
} WmiUnsecVtbl;
struct WmiUnsec { const WmiUnsecVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiHiPerf *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiHiPerf *);
    ULONG   (WINAPI *Release)(WmiHiPerf *);
    HRESULT (WINAPI *AddObjects)(WmiHiPerf *, LONG, ULONG, LONG *, void **);
    HRESULT (WINAPI *RemoveObjects)(WmiHiPerf *, LONG, ULONG, LONG *);
    HRESULT (WINAPI *GetObjects)(WmiHiPerf *, LONG, ULONG, void **, ULONG *);
    HRESULT (WINAPI *RemoveAll)(WmiHiPerf *, LONG);
} WmiHiPerfVtbl;
struct WmiHiPerf { const WmiHiPerfVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(WmiCfgRef *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WmiCfgRef *);
    ULONG   (WINAPI *Release)(WmiCfgRef *);
    HRESULT (WINAPI *AddObjectByPath)(WmiCfgRef *, void *, LPCWSTR, LONG, void *, WmiObj **, LONG *);
    HRESULT (WINAPI *AddObjectByTemplate)(WmiCfgRef *, void *, void *, LONG, void *, WmiObj **, LONG *);
    HRESULT (WINAPI *AddRefresher)(WmiCfgRef *, void *, LONG, LONG *);
    HRESULT (WINAPI *Remove)(WmiCfgRef *, LONG, LONG);
    HRESULT (WINAPI *AddEnum)(WmiCfgRef *, void *, LPCWSTR, LONG, void *, WmiHiPerf **, LONG *);
} WmiCfgRefVtbl;
struct WmiCfgRef { const WmiCfgRefVtbl *vt; };

typedef struct {
    void **vtbl;
    TrackedShort3 *target;
} ShortSinkQiObj;

static HRESULT WINAPI ssq_qi(void *t, REFIID iid, void **out)
{
    ShortSinkQiObj *o = (ShortSinkQiObj *)t;
    if (!out) return E_POINTER;
    if (iid && IsEqualIID(iid, &IID_WbemSink_)) {
        InterlockedIncrement(&o->target->refs);
        *out = o->target;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

typedef struct {
    void **vtbl;
    TrackedShort3 *ret_obj;
} FakeSvcBadObj;

static HRESULT WINAPI fsv_getobj(void *t, BSTR path, LONG f, void *ctx, WmiObj **out, void **res)
{
    (void)path; (void)f; (void)ctx; (void)res;
    FakeSvcBadObj *s = (FakeSvcBadObj *)t;
    InterlockedIncrement(&s->ret_obj->refs);
    *out = (WmiObj *)s->ret_obj;
    return S_OK;
}

static void test_wmi_com_hardening(void *unmapped)
{
    FakeCom bad_vtbl = { (void **)unmapped };
    void *vt3[24] = { (void *)d_qi, (void *)d_ar, (void *)d_rl, NULL };
    void *vt6[24] = { (void *)d_qi, (void *)d_ar, (void *)d_rl, (void *)d_ok, (void *)d_ok, (void *)d_ok, NULL };
    FakeCom fc3 = { vt3 };
    FakeCom fc6 = { vt6 };

    WmiLoc *loc = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemLoc_, NULL, CLSCTX_INPROC_SERVER, &IID_WbemLoc_, (void **)&loc) == S_OK && loc,
          "CoCreateInstance WbemLocator");
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    WmiSvc *svc = NULL;
    CHECK(loc->vt->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc, "ConnectServer");
    SysFreeString(ns);

    if (svc) {
        BSTR cls = SysAllocString(L"Win32_OperatingSystem");
        BSTR wql = SysAllocString(L"WQL");
        BSTR qry = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
        BSTR mth = SysAllocString(L"Create");
        BSTR pth = SysAllocString(L"Win32_Process");

        /* All async methods reject unmapped and 3-slot IWbemObjectSink */
        CHECK(svc->vt->GetObjectAsync(svc, cls, 0, NULL, &bad_vtbl) == WBEM_E_INVALID_PARAM_, "GetObjectAsync bad vtbl");
        CHECK(svc->vt->GetObjectAsync(svc, cls, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "GetObjectAsync 3-slot sink");
        CHECK(svc->vt->PutClassAsync(svc, NULL, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "PutClassAsync 3-slot sink");
        CHECK(svc->vt->DeleteClassAsync(svc, cls, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "DeleteClassAsync 3-slot sink");
        CHECK(svc->vt->CreateClassEnumAsync(svc, cls, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "CreateClassEnumAsync 3-slot sink");
        CHECK(svc->vt->PutInstanceAsync(svc, NULL, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "PutInstanceAsync 3-slot sink");
        CHECK(svc->vt->DeleteInstanceAsync(svc, cls, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "DeleteInstanceAsync 3-slot sink");
        CHECK(svc->vt->CreateInstanceEnumAsync(svc, cls, 0, NULL, &bad_vtbl) == WBEM_E_INVALID_PARAM_, "CreateInstanceEnumAsync bad vtbl");
        CHECK(svc->vt->CreateInstanceEnumAsync(svc, cls, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "CreateInstanceEnumAsync 3-slot sink");
        CHECK(svc->vt->ExecQueryAsync(svc, wql, qry, 0, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "ExecQueryAsync 3-slot sink");
        CHECK(svc->vt->ExecMethodAsync(svc, pth, mth, 0, NULL, NULL, &fc3) == WBEM_E_INVALID_PARAM_, "ExecMethodAsync 3-slot sink");

        /* ExecMethod rejects bad / 3-slot in_params */
        WmiObj *out_co = NULL;
        CHECK(svc->vt->ExecMethod(svc, pth, mth, 0, NULL, &bad_vtbl, &out_co, NULL) == WBEM_E_INVALID_PARAM_, "ExecMethod bad in_params");
        CHECK(svc->vt->ExecMethod(svc, pth, mth, 0, NULL, &fc3, &out_co, NULL) == WBEM_E_INVALID_PARAM_, "ExecMethod 3-slot in_params");

        /* ClassObject::CompareTo rejects bad / 3-slot other */
        WmiObj *co = NULL;
        CHECK(svc->vt->GetObject(svc, cls, 0, NULL, &co, NULL) == S_OK && co, "GetObject Win32_OperatingSystem");
        if (co) {
            CHECK(co->vt->CompareTo(co, 0, &bad_vtbl) == WBEM_E_INVALID_PARAM_, "CompareTo bad vtbl");
            CHECK(co->vt->CompareTo(co, 0, &fc3) == WBEM_E_INVALID_PARAM_, "CompareTo 3-slot");
            co->vt->Release(co);
        }

        /* Enumerator::NextAsync rejects bad / 3-slot sink */
        WmiEnum *en = NULL;
        CHECK(svc->vt->ExecQuery(svc, wql, qry, 0, NULL, &en) == S_OK && en, "ExecQuery");
        if (en) {
            CHECK(en->vt->NextAsync(en, 1, &bad_vtbl) == WBEM_E_INVALID_PARAM_, "NextAsync bad vtbl");
            CHECK(en->vt->NextAsync(en, 1, &fc3) == WBEM_E_INVALID_PARAM_, "NextAsync 3-slot sink");
            en->vt->Release(en);
        }

        /* ClientSecurity::CopyProxy rejects bad vtbl */
        WmiCliSec *cs = NULL;
        CHECK(svc->vt->QI(svc, &IID_CliSec_, (void **)&cs) == S_OK && cs, "QI IClientSecurity");
        if (cs) {
            IUnknown *cp = (IUnknown *)1;
            CHECK(cs->vt->CopyProxy(cs, (IUnknown *)&bad_vtbl, &cp) == E_INVALIDARG && cp == NULL, "CopyProxy bad vtbl");
            cs->vt->Release(cs);
        }

        /* Refresher + HiPerfEnum bad/short COM pointers */
        WmiCfgRef *cfg = NULL;
        CHECK(CoCreateInstance(&CLSID_WbemRef_, NULL, CLSCTX_INPROC_SERVER, &IID_WbemCfgRef_, (void **)&cfg) == S_OK && cfg,
              "CoCreateInstance WbemRefresher");
        if (cfg) {
            WmiObj *ro = NULL;
            WmiHiPerf *hp = NULL;
            LONG rid = 0;
            CHECK(cfg->vt->AddObjectByPath(cfg, &bad_vtbl, L"Win32_OperatingSystem", 0, NULL, &ro, &rid) == WBEM_E_INVALID_PARAM_,
                  "AddObjectByPath bad ns");
            CHECK(cfg->vt->AddObjectByPath(cfg, &fc6, L"Win32_OperatingSystem", 0, NULL, &ro, &rid) == WBEM_E_INVALID_PARAM_,
                  "AddObjectByPath 6-slot ns");
            CHECK(cfg->vt->AddObjectByTemplate(cfg, svc, &fc6, 0, NULL, &ro, &rid) == WBEM_E_INVALID_PARAM_,
                  "AddObjectByTemplate 6-slot tmpl");
            CHECK(cfg->vt->AddRefresher(cfg, &fc3, 0, &rid) == WBEM_E_INVALID_PARAM_,
                  "AddRefresher 3-slot child");
            CHECK(cfg->vt->AddEnum(cfg, &fc6, L"Win32_OperatingSystem", 0, NULL, &hp, &rid) == WBEM_E_INVALID_PARAM_,
                  "AddEnum 6-slot ns");

            /* Fake IWbemServices returning a 3-slot IWbemClassObject must fail and Release() it cleanly */
            TrackedShort3 ret_co = { g_ts3_vtbl, 1 };
            void *fsv_vt[8] = { (void *)d_qi, (void *)d_ar, (void *)d_rl, (void *)d_ok, (void *)d_ok, (void *)d_ok, (void *)fsv_getobj, NULL };
            FakeSvcBadObj fsv = { fsv_vt, &ret_co };
            CHECK(cfg->vt->AddObjectByPath(cfg, &fsv, L"Win32_OperatingSystem", 0, NULL, &ro, &rid) == WBEM_E_FAILED_ &&
                  ro == NULL && ret_co.refs == 1,
                  "AddObjectByPath releases short-vtable returned object");

            /* Valid AddEnum -> HiPerfEnum::AddObjects rejects bad vtbl */
            CHECK(cfg->vt->AddEnum(cfg, svc, L"Win32_OperatingSystem", 0, NULL, &hp, &rid) == S_OK && hp, "AddEnum valid");
            if (hp) {
                LONG ids[1] = { 999 };
                void *bad_objs[1] = { &bad_vtbl };
                CHECK(hp->vt->AddObjects(hp, 0, 1, ids, bad_objs) == WBEM_E_INVALID_PARAM_, "HiPerfEnum::AddObjects bad vtbl");
                hp->vt->Release(hp);
            }
            cfg->vt->Release(cfg);
        }

        SysFreeString(cls); SysFreeString(wql); SysFreeString(qry); SysFreeString(mth); SysFreeString(pth);
        svc->vt->Release(svc);
    }

    /* UnsecuredApartment CreateObjectStub / CreateSinkStub */
    WmiUnsec *ua = NULL;
    CHECK(CoCreateInstance(&CLSID_UnsecApt_, NULL, CLSCTX_INPROC_SERVER, &IID_WbemUnsecApt_, (void **)&ua) == REGDB_E_CLASSNOTREG && !ua,
          "UnsecuredApartment in this process");   /* sweep209 q1440.classes.UnsecuredApartment.* */
    CHECK(CoCreateInstance(&CLSID_UnsecApt_, NULL, CLSCTX_LOCAL_SERVER, &IID_WbemUnsecApt_, (void **)&ua) == S_OK && ua,
          "CoCreateInstance UnsecuredApartment");
    if (ua) {
        IUnknown *st = NULL;
        void *sst = NULL;
        CHECK(ua->vt->CreateObjectStub(ua, (IUnknown *)&bad_vtbl, &st) == WBEM_E_INVALID_PARAM_ && st == NULL,
              "CreateObjectStub bad vtbl");
        CHECK(ua->vt->CreateSinkStub(ua, &fc3, 0, NULL, &sst) == WBEM_E_INVALID_PARAM_ && sst == NULL,
              "CreateSinkStub 3-slot sink");

        TrackedShort3 short_sink = { g_ts3_vtbl, 1 };
        void *ssq_vt[4] = { (void *)ssq_qi, (void *)d_ar, (void *)d_rl, NULL };
        ShortSinkQiObj ssq = { ssq_vt, &short_sink };
        CHECK(ua->vt->CreateObjectStub(ua, (IUnknown *)&ssq, &st) == WBEM_E_INVALID_PARAM_ &&
              st == NULL && short_sink.refs == 1,
              "CreateObjectStub rejects & releases 3-slot QI(IWbemObjectSink)");
        ua->vt->Release(ua);
    }

    loc->vt->Release(loc);
}

/* ---------------- 5. xmllite hostile-QI hardening ---------------- */
static const IID IID_IXmlReader_1436      = { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const IID IID_IXmlWriter_1436      = { 0x7279FC88, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const IID IID_IXmlReaderInput_1436 = { 0x0B3CCC9B, 0x9214, 0x428B, { 0xA2, 0xAE, 0xEF, 0x3A, 0xA8, 0x71, 0xAF, 0xDA } };
static const IID IID_IXmlWriterOut_1436   = { 0xC1131708, 0x0F59, 0x477F, { 0x93, 0x59, 0x7D, 0x33, 0x24, 0x51, 0xBC, 0x1A } };
static const IID IID_OLD_TT_RI_1436       = { 0x7A41E9B2, 0x4C08, 0x4D1E, { 0x9A, 0x36, 0x51, 0xB8, 0x90, 0x2F, 0xE7, 0x11 } };
static const IID IID_OLD_TT_WO_1436       = { 0x7A41E9B3, 0x4C08, 0x4D1E, { 0x9A, 0x36, 0x51, 0xB8, 0x90, 0x2F, 0xE7, 0x12 } };

typedef struct XlReader XlReader;
typedef struct {
    HRESULT (WINAPI *QI)(XlReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(XlReader *);
    ULONG   (WINAPI *Release)(XlReader *);
    HRESULT (WINAPI *SetInput)(XlReader *, IUnknown *);
    void *GetProperty;
    void *SetProperty;
    HRESULT (WINAPI *Read)(XlReader *, int *);
} XlReaderVtbl;
struct XlReader { const XlReaderVtbl *vt; };

typedef struct XlWriter XlWriter;
typedef struct {
    HRESULT (WINAPI *QI)(XlWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(XlWriter *);
    ULONG   (WINAPI *Release)(XlWriter *);
    HRESULT (WINAPI *SetOutput)(XlWriter *, IUnknown *);
    void *GetProperty;
    void *SetProperty;
    void *WriteAttributes;
    void *WriteAttributeString;
    void *WriteCData;
    void *WriteCharEntity;
    void *WriteChars;
    void *WriteComment;
    void *WriteDocType;
    void *WriteElementString;
    void *WriteEndDocument;
    void *WriteEndElement;
    void *WriteEntityRef;
    void *WriteFullEndElement;
    void *WriteName;
    void *WriteNmToken;
    void *WriteNode;
    void *WriteNodeShallow;
    void *WriteProcessingInstruction;
    void *WriteQualifiedName;
    void *WriteRaw;
    void *WriteRawChars;
    void *WriteStartDocument;
    HRESULT (WINAPI *WriteStartElement)(XlWriter *, LPCWSTR, LPCWSTR, LPCWSTR);
    void *WriteString;
    void *WriteSurrogateCharEntity;
    void *WriteWhitespace;
    HRESULT (WINAPI *Flush)(XlWriter *);
} XlWriterVtbl;
struct XlWriter { const XlWriterVtbl *vt; };

typedef struct {
    void **vtbl;
    LONG refs;
    void *return_ptr;   /* if non-NULL, returned WITHOUT AddRef()! */
    int forged_mode;    /* 1 = return self with forged payload */
    DWORD forged_magic[16];
} HostileXmlObj;

static HRESULT WINAPI hxml_qi(void *t, REFIID iid, void **out)
{
    HostileXmlObj *o = (HostileXmlObj *)t;
    if (!out) return E_POINTER;
    if (iid && (IsEqualIID(iid, &IID_IXmlReaderInput_1436) || IsEqualIID(iid, &IID_IXmlWriterOut_1436) ||
                IsEqualIID(iid, &IID_OLD_TT_RI_1436) || IsEqualIID(iid, &IID_OLD_TT_WO_1436))) {
        if (o->return_ptr) {
            *out = o->return_ptr; /* Deliberately omit AddRef()! */
            return S_OK;
        }
        if (o->forged_mode) {
            InterlockedIncrement(&o->refs);
            *out = o;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hxml_ar(void *t) { return (ULONG)InterlockedIncrement(&((HostileXmlObj *)t)->refs); }
static ULONG WINAPI hxml_rl(void *t) { return (ULONG)InterlockedDecrement(&((HostileXmlObj *)t)->refs); }
static void *g_hxml_vtbl[4] = { (void *)hxml_qi, (void *)hxml_ar, (void *)hxml_rl, NULL };

static void test_xmllite_hostile_qi(void)
{
    HMODULE xl = LoadLibraryA("xmllite.dll");
    CHECK(xl != NULL, "load xmllite");
    if (!xl) return;
    typedef HRESULT (WINAPI *pCreateR)(REFIID, void **, void *);
    typedef HRESULT (WINAPI *pCreateW)(REFIID, void **, void *);
    typedef HRESULT (WINAPI *pCreateRI)(IUnknown *, void *, UINT, BOOL, LPCWSTR, IUnknown **);
    typedef HRESULT (WINAPI *pCreateWO)(IUnknown *, void *, UINT, IUnknown **);
    pCreateR fR   = (pCreateR)GetProcAddress(xl, "CreateXmlReader");
    pCreateW fW   = (pCreateW)GetProcAddress(xl, "CreateXmlWriter");
    pCreateRI fRI = (pCreateRI)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingCodePage");
    pCreateWO fWO = (pCreateWO)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingCodePage");
    CHECK(fR && fW && fRI && fWO, "xmllite exports");
    if (!fR || !fW || !fRI || !fWO) { FreeLibrary(xl); return; }

    /* Create valid backing stream with "<a/>" */
    IStream *in_stm = NULL, *out_stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &in_stm) == S_OK && in_stm, "in_stm");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &out_stm) == S_OK && out_stm, "out_stm");
    ULONG wr = 0;
    LARGE_INTEGER zero = { { 0, 0 } };
    IStream_Write(in_stm, "<a/>", 4, &wr);
    IStream_Seek(in_stm, zero, STREAM_SEEK_SET, NULL);

    XlReader *rdr = NULL;
    CHECK(fR(&IID_IXmlReader_1436, (void **)&rdr, NULL) == S_OK && rdr, "CreateXmlReader");
    IUnknown *real_ri = NULL;
    CHECK(fRI((IUnknown *)in_stm, NULL, 65001, FALSE, L"http://ex/", &real_ri) == S_OK && real_ri, "CreateXmlReaderInput");

    if (rdr && real_ri) {
        /* Private IID must no longer be exposed */
        void *priv = NULL;
        CHECK(IUnknown_QueryInterface(real_ri, &IID_OLD_TT_RI_1436, &priv) == E_NOINTERFACE && priv == NULL,
              "XmlReaderInput rejects removed private IID");

        /* Case A: Forged guest struct answering QI(IXmlReaderInput) with forged 'XLRI' payload */
        HostileXmlObj forged = { g_hxml_vtbl, 1, NULL, 1, { 0 } };
        for (int i = 0; i < 16; i++) forged.forged_magic[i] = 0x584C5249u;
        CHECK(rdr->vt->SetInput(rdr, (IUnknown *)&forged) == E_NOINTERFACE && forged.refs == 1,
              "XmlReader::SetInput rejects forged guest struct");

        /* Case B: Hostile guest object returning REAL live XmlReaderInput WITHOUT AddRef() */
        HostileXmlObj hf = { g_hxml_vtbl, 1, real_ri, 0, { 0 } };
        CHECK(rdr->vt->SetInput(rdr, (IUnknown *)&hf) == E_NOINTERFACE,
              "XmlReader::SetInput rejects hostile-forward real XmlReaderInput");
        CHECK(refcount_of(real_ri) == 1, "real XmlReaderInput refcount unchanged (1) after hostile-forward");

        /* Case C: Real live XmlReaderInput still works cleanly */
        int nt = 0;
        CHECK(rdr->vt->SetInput(rdr, real_ri) == S_OK && rdr->vt->Read(rdr, &nt) == S_OK && nt == 1,
              "XmlReader::SetInput valid live XmlReaderInput succeeds (nt=%d)", nt);
        rdr->vt->SetInput(rdr, NULL);
        CHECK(refcount_of(real_ri) == 1, "real XmlReaderInput refcount back to 1");
    }
    if (real_ri) IUnknown_Release(real_ri);
    if (rdr) rdr->vt->Release(rdr);

    XlWriter *wtr = NULL;
    CHECK(fW(&IID_IXmlWriter_1436, (void **)&wtr, NULL) == S_OK && wtr, "CreateXmlWriter");
    IUnknown *real_wo = NULL;
    CHECK(fWO((IUnknown *)out_stm, NULL, 65001, &real_wo) == S_OK && real_wo, "CreateXmlWriterOutput");

    if (wtr && real_wo) {
        void *priv = NULL;
        CHECK(IUnknown_QueryInterface(real_wo, &IID_OLD_TT_WO_1436, &priv) == E_NOINTERFACE && priv == NULL,
              "XmlWriterOutput rejects removed private IID");

        /* Case A: Forged guest struct answering QI(IXmlWriterOutput) */
        HostileXmlObj forged = { g_hxml_vtbl, 1, NULL, 1, { 0 } };
        for (int i = 0; i < 16; i++) forged.forged_magic[i] = 0x584C574Fu;
        CHECK(wtr->vt->SetOutput(wtr, (IUnknown *)&forged) == E_NOINTERFACE && forged.refs == 1,
              "XmlWriter::SetOutput rejects forged guest struct");

        /* Case B1: Hostile guest object returning REAL live XmlWriterOutput WITHOUT AddRef() */
        HostileXmlObj hf1 = { g_hxml_vtbl, 1, real_wo, 0, { 0 } };
        CHECK(wtr->vt->SetOutput(wtr, (IUnknown *)&hf1) == E_NOINTERFACE,
              "XmlWriter::SetOutput rejects hostile-forward real XmlWriterOutput");
        CHECK(refcount_of(real_wo) == 1, "real XmlWriterOutput refcount unchanged (1) after hostile-forward");

        /* Case B2: Hostile guest object returning REAL live OutputIface tear-off WITHOUT AddRef() */
        IUnknown *wo_iface = NULL;
        CHECK(IUnknown_QueryInterface(real_wo, &IID_IXmlWriterOut_1436, (void **)&wo_iface) == S_OK && wo_iface,
              "real XmlWriterOutput QI IXmlWriterOutput");
        if (wo_iface) {
            HostileXmlObj hf2 = { g_hxml_vtbl, 1, wo_iface, 0, { 0 } };
            CHECK(wtr->vt->SetOutput(wtr, (IUnknown *)&hf2) == E_NOINTERFACE,
                  "XmlWriter::SetOutput rejects hostile-forward real OutputIface");
            CHECK(refcount_of(real_wo) == 2, "real XmlWriterOutput refcount unchanged (2) after OutputIface hostile-forward");
            /* Real OutputIface passed directly ALSO works! */
            CHECK(wtr->vt->SetOutput(wtr, wo_iface) == S_OK, "XmlWriter::SetOutput accepts real OutputIface directly");
            wtr->vt->SetOutput(wtr, NULL);
            IUnknown_Release(wo_iface);
        }
        CHECK(refcount_of(real_wo) == 1, "real XmlWriterOutput refcount back to 1");

        /* Case C: Real XmlWriterOutput works end-to-end */
        CHECK(wtr->vt->SetOutput(wtr, real_wo) == S_OK &&
              wtr->vt->WriteStartElement(wtr, NULL, L"ok", NULL) == S_OK &&
              wtr->vt->Flush(wtr) == S_OK, "XmlWriter::SetOutput valid live XmlWriterOutput");
        wtr->vt->SetOutput(wtr, NULL);
        CHECK(refcount_of(real_wo) == 1, "real XmlWriterOutput refcount 1 after SetOutput(NULL)");
    }
    if (real_wo) IUnknown_Release(real_wo);
    if (wtr) wtr->vt->Release(wtr);
    if (in_stm) IStream_Release(in_stm);
    if (out_stm) IStream_Release(out_stm);
    FreeLibrary(xl);
}

/* ---------------- 6. shlwapi/ole32 GetHGlobalFromStream hardening ---------------- */
typedef struct {
    void **vtbl;
    DWORD magic_spray[16];
} SpoofedMagicStream;

static void test_hglobal_stream_hardening(void)
{
    /* Valid HGLOBAL stream + Clone round-trip */
    IStream *s = NULL, *cl = NULL;
    HGLOBAL hg = NULL, hg2 = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && s, "CreateStreamOnHGlobal");
    CHECK(GetHGlobalFromStream(s, &hg) == S_OK && hg != NULL, "GetHGlobalFromStream valid");
    CHECK(IStream_Clone(s, &cl) == S_OK && cl != NULL, "IStream_Clone valid");
    CHECK(GetHGlobalFromStream(cl, &hg2) == S_OK && hg2 == hg, "GetHGlobalFromStream on Clone");
    IStream_Release(cl);
    IStream_Release(s);

    /* Freed stream pointer must be unregistered and rejected */
    HGLOBAL hg_dead = (HGLOBAL)(uintptr_t)0xdeadbeef;
    CHECK(GetHGlobalFromStream(s, &hg_dead) == E_INVALIDARG && hg_dead == (HGLOBAL)(uintptr_t)0xdeadbeef,
          "GetHGlobalFromStream rejects released Stream");

    /* SHCreateMemStream (live, non-HGLOBAL) returns E_INVALIDARG */
    IStream *ms = SHCreateMemStream((const BYTE *)"hi", 2);
    CHECK(ms != NULL, "SHCreateMemStream");
    if (ms) {
        CHECK(GetHGlobalFromStream(ms, &hg_dead) == E_INVALIDARG, "GetHGlobalFromStream rejects SHCreateMemStream");
        IStream_Release(ms);
    }

    /* Forged guest struct spraying old Stream::MAGIC (0x4D535452 'MSTR') across all offsets */
    SpoofedMagicStream spoof;
    void *svt[4] = { (void *)d_qi, (void *)d_ar, (void *)d_rl, NULL };
    spoof.vtbl = svt;
    for (int i = 0; i < 16; i++) spoof.magic_spray[i] = 0x4D535452u;
    CHECK(GetHGlobalFromStream((IStream *)&spoof, &hg_dead) == E_INVALIDARG,
          "GetHGlobalFromStream rejects forged guest struct with spoofed 'MSTR' magic");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    void *unmapped = alloc_unmapped_ptr();

    test_sxs_manifest_hash();
    test_marshal_extconn_parity();
    test_oleacc_win11_parity();
    test_wmi_com_hardening(unmapped);
    test_xmllite_hostile_qi();
    test_hglobal_stream_hardening();

    CoUninitialize();
    printf("test_marshal_sxs_wmi_sibs_1436: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_MARSHAL_SXS_WMI_SIBS_1436 OK\n");
    return g_fail ? 1 : 0;
}
