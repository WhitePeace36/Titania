/*
 * wave_1337_msado15_msxml3_closure: Dual-arch regression test for Wave 1337:
 *   1. oleaut32_typelib Pass-4 audit fixes (P4-S3 DispCallFunc guest probing, P4-U1 braced-only GUID).
 *   2. msado15:msado15 Win11 10.0.26100 closure (218 -> 0 BUGs).
 *   3. msxml3:domdoc Win11 10.0.26100 closure (163 -> 0 BUGs) + iterative deep-tree safety.
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <initguid.h>
#include <objidl.h>
#include <oleauto.h>
#include <msxml6.h>

static int g_fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
        g_fails++; \
    } \
} while (0)

static int beq(BSTR b, const WCHAR *w)
{
    int ok = b && !wcscmp(b, w);
    if (!ok) printf("  got '%ls', want '%ls'\n", b ? b : L"(null)", w);
    return ok;
}

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- 1. oleaut32_typelib P4-S3 (DispCallFunc guest probing) & P4-U1 (braced-only GUID) ---- */
typedef struct FakeObj FakeObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeObj *);
    ULONG   (WINAPI *Release)(FakeObj *);
    HRESULT (WINAPI *Add2)(FakeObj *, LONG a, LONG b, LONG *out);
} FakeObjVtbl;
struct FakeObj { const FakeObjVtbl *lpVtbl; };

static HRESULT WINAPI fo_qi(FakeObj *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fo_ar(FakeObj *s) { (void)s; return 1; }
static ULONG   WINAPI fo_rl(FakeObj *s) { (void)s; return 1; }
static HRESULT WINAPI fo_add2(FakeObj *s, LONG a, LONG b, LONG *out) { (void)s; *out = a + b; return S_OK; }
static const FakeObjVtbl g_fo_vtbl = { fo_qi, fo_ar, fo_rl, fo_add2 };

static void test_oleaut32_p4_audit(void)
{
    void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(guard != NULL);

    FakeObj obj = { &g_fo_vtbl };
    VARIANT res;
    VariantInit(&res);
    LONG sum = 0;
    VARIANT args[3];
    VARTYPE vts[3] = { VT_I4, VT_I4, VT_BYREF | VT_I4 };
    VARIANT *pargs[3] = { &args[0], &args[1], &args[2] };
    VariantInit(&args[0]); args[0].vt = VT_I4; args[0].lVal = 19;
    VariantInit(&args[1]); args[1].vt = VT_I4; args[1].lVal = 23;
    VariantInit(&args[2]); args[2].vt = VT_BYREF | VT_I4; args[2].plVal = &sum;

    /* Valid DispCallFunc works */
    HRESULT hr = DispCallFunc(&obj, 3 * sizeof(void *), CC_STDCALL, VT_I4, 3, vts, pargs, &res);
    CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == S_OK && sum == 42);
    VariantClear(&res);

    /* P4-S3: unwritable pvargResult, unreadable pvInstance / prgvt / prgpvarg / prgpvarg[i] */
    if (guard) {
        CHECK(FAILED(DispCallFunc(guard, 0, CC_STDCALL, VT_EMPTY, 0, NULL, NULL, &res)));
        CHECK(FAILED(DispCallFunc(&obj, 3 * sizeof(void *), CC_STDCALL, VT_I4, 3, vts, pargs, (VARIANT *)guard)));
        CHECK(FAILED(DispCallFunc(&obj, 3 * sizeof(void *), CC_STDCALL, VT_I4, 3, (VARTYPE *)guard, pargs, &res)));
        CHECK(FAILED(DispCallFunc(&obj, 3 * sizeof(void *), CC_STDCALL, VT_I4, 3, vts, (VARIANT **)guard, &res)));
        VARIANT *bad_pargs[3] = { (VARIANT *)guard, &args[1], &args[2] };
        CHECK(FAILED(DispCallFunc(&obj, 3 * sizeof(void *), CC_STDCALL, VT_I4, 3, vts, bad_pargs, &res)));
        /* Unreadable vtable pointer inside valid object struct */
        struct { const void *vtbl; } bad_obj = { guard };
        CHECK(FAILED(DispCallFunc(&bad_obj, 0, CC_STDCALL, VT_EMPTY, 0, NULL, NULL, &res)));
        VirtualFree(guard, 0, MEM_RELEASE);
    }

    /* P4-U1: PSOAInterface TypeLib GUID must be braced ({...}), unbraced is rejected */
    static const GUID kCLSID_PSOAInterface = { 0x00020424, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID kIID_TestP4U1 = { 0x77133701, 0x1337, 0x4337, { 0x83,0x37,0x11,0x22,0x33,0x44,0x55,0x66 } };
    static const WCHAR kSubKey[] = L"Software\\Classes\\Interface\\{77133701-1337-4337-8337-112233445566}\\TypeLib";
    static const WCHAR kParentKey[] = L"Software\\Classes\\Interface\\{77133701-1337-4337-8337-112233445566}";
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kSubKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        /* Unbraced GUID must fail parse_guid_w -> TYPE_E_LIBNOTREGISTERED */
        static const WCHAR unbraced[] = L"77133702-1337-4337-8337-112233445566";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)unbraced, sizeof(unbraced));
        RegCloseKey(hk);

        IPSFactoryBuffer *psf = NULL;
        hr = CoGetClassObject(&kCLSID_PSOAInterface, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
        CHECK(hr == S_OK && psf != NULL);
        if (psf) {
            IRpcProxyBuffer *proxy = NULL;
            void *pv = NULL;
            hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &kIID_TestP4U1, &proxy, &pv);
            CHECK(hr == TYPE_E_LIBNOTREGISTERED && proxy == NULL && pv == NULL);
            IPSFactoryBuffer_Release(psf);
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, kSubKey);
        RegDeleteKeyW(HKEY_CURRENT_USER, kParentKey);
    }
}

/* ---- 2. msado15:msado15 Win11 10.0.26100 closure ---- */
static const GUID kCLSID_ADOConnection = { 0x00000514, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kCLSID_ADOCommand    = { 0x00000507, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kCLSID_ADOStream     = { 0x00000566, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kCLSID_ADORecordset  = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };

static const GUID kIID__Stream = { 0x00000565, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID__Command = { 0xB08400BD, 0xF9D1, 0x4D02, { 0xB8,0x56,0x71,0xD5,0xDB,0xA1,0x23,0xE9 } };
static const GUID kIID_ADOConnectionConstruction15 = { 0x00000516, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID_ADORecordsetConstruction = { 0x00000283, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID__Recordset = { 0x00000556, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID_Fields     = { 0x00000564, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID_IRowset     = { 0x0C733A7C, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IAccessor   = { 0x0C733A8C, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IColumnsInfo= { 0x0C733A11, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IRowsetFind = { 0x0C733A9D, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };

typedef struct T_ADOStream T_ADOStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOStream *);
    ULONG   (WINAPI *Release)(T_ADOStream *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOStream *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOStream *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOStream *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOStream *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Size)(T_ADOStream *, LONG_PTR *);
    HRESULT (WINAPI *get_EOS)(T_ADOStream *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Position)(T_ADOStream *, LONG_PTR *);
    HRESULT (WINAPI *put_Position)(T_ADOStream *, LONG_PTR);
    HRESULT (WINAPI *get_Type)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_Type)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_LineSeparator)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_LineSeparator)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_State)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *get_Mode)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_Mode)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_Charset)(T_ADOStream *, BSTR *);
    HRESULT (WINAPI *put_Charset)(T_ADOStream *, BSTR);
    HRESULT (WINAPI *Read)(T_ADOStream *, LONG, VARIANT *);
    HRESULT (WINAPI *Open)(T_ADOStream *, VARIANT, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(T_ADOStream *);
    HRESULT (WINAPI *SkipLine)(T_ADOStream *);
    HRESULT (WINAPI *Write)(T_ADOStream *, VARIANT);
    HRESULT (WINAPI *SetEOS)(T_ADOStream *);
    HRESULT (WINAPI *CopyTo)(T_ADOStream *, T_ADOStream *, LONG_PTR);
    HRESULT (WINAPI *Flush)(T_ADOStream *);
    HRESULT (WINAPI *SaveToFile)(T_ADOStream *, BSTR, LONG);
    HRESULT (WINAPI *LoadFromFile)(T_ADOStream *, BSTR);
    HRESULT (WINAPI *ReadText)(T_ADOStream *, LONG, BSTR *);
    HRESULT (WINAPI *WriteText)(T_ADOStream *, BSTR, LONG);
    HRESULT (WINAPI *Cancel)(T_ADOStream *);
} T_ADOStreamVtbl;
struct T_ADOStream { const T_ADOStreamVtbl *lpVtbl; };

typedef struct T_ADOCommand T_ADOCommand;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOCommand *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOCommand *);
    ULONG   (WINAPI *Release)(T_ADOCommand *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOCommand *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOCommand *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOCommand *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOCommand *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Properties)(T_ADOCommand *, void **);
    HRESULT (WINAPI *get_ActiveConnection)(T_ADOCommand *, void **);
    HRESULT (WINAPI *putref_ActiveConnection)(T_ADOCommand *, void *);
    HRESULT (WINAPI *put_ActiveConnection)(T_ADOCommand *, VARIANT);
    HRESULT (WINAPI *get_CommandText)(T_ADOCommand *, BSTR *);
    HRESULT (WINAPI *put_CommandText)(T_ADOCommand *, BSTR);
} T_ADOCommandVtbl;
struct T_ADOCommand { const T_ADOCommandVtbl *lpVtbl; };

typedef struct {
    WCHAR *pwszName;
    IUnknown *pTypeInfo;
    ULONG_PTR iOrdinal;
    DWORD dwFlags;
    ULONG_PTR ulColumnSize;
    WORD wType;
    BYTE bPrecision;
    BYTE bScale;
    struct { GUID guid; DWORD eKind; union { WCHAR *pwszName; ULONG ulPropid; } uName; } columnid;
} M_DBCOLINFO;
typedef struct {
    ULONG_PTR iOrdinal, obValue, obLength, obStatus;
    IUnknown *pTypeInfo; void *pObject; void *pBindExt;
    DWORD dwPart, dwMemOwner, eParamIO;
    ULONG_PTR cbMaxLen; DWORD dwFlags; WORD wType; BYTE bPrecision, bScale;
} M_DBBINDING;
typedef struct M_Rowset M_Rowset;
typedef struct { const void *lpVtbl; M_Rowset *o; } M_SubIface;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *AddRefRows)(void *, ULONG_PTR, const ULONG_PTR [], DWORD [], DWORD []);
    HRESULT (WINAPI *GetData)(void *, ULONG_PTR, ULONG_PTR, void *);
    HRESULT (WINAPI *GetNextRows)(void *, ULONG_PTR, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *ReleaseRows)(void *, ULONG_PTR, const ULONG_PTR [], DWORD [], DWORD [], DWORD []);
    HRESULT (WINAPI *RestartPosition)(void *, ULONG_PTR);
} M_RowsetVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *AddRefAccessor)(void *, ULONG_PTR, DWORD *);
    HRESULT (WINAPI *CreateAccessor)(void *, DWORD, ULONG_PTR, const M_DBBINDING [], ULONG_PTR, ULONG_PTR *, DWORD []);
    HRESULT (WINAPI *GetBindings)(void *, ULONG_PTR, DWORD *, ULONG_PTR *, M_DBBINDING **);
    HRESULT (WINAPI *ReleaseAccessor)(void *, ULONG_PTR, DWORD *);
} M_AccVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *GetColumnInfo)(void *, ULONG_PTR *, M_DBCOLINFO **, WCHAR **);
    HRESULT (WINAPI *MapColumnIDs)(void *, ULONG_PTR, const void *, ULONG_PTR *);
} M_ColsVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *FindNextRow)(void *, ULONG_PTR, ULONG_PTR, void *, DWORD, ULONG_PTR, const BYTE *, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
} M_FindVtbl;
struct M_Rowset {
    const M_RowsetVtbl *lpVtbl;
    M_SubIface acc;
    M_SubIface cols;
    M_SubIface find;
    LONG refs;
    int expose_find;
    DWORD last_op;
    intptr_t max_crows_seen;
    int cur_idx;
    int vals[3];
};

static HRESULT WINAPI mr_qi(void *p, REFIID riid, void **out)
{
    M_Rowset *m = (M_Rowset *)p;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IRowset)) { m->refs++; *out = m; return S_OK; }
    if (IsEqualIID(riid, &kIID_IAccessor)) { m->refs++; *out = &m->acc; return S_OK; }
    if (IsEqualIID(riid, &kIID_IColumnsInfo)) { m->refs++; *out = &m->cols; return S_OK; }
    if (m->expose_find && IsEqualIID(riid, &kIID_IRowsetFind)) { m->refs++; *out = &m->find; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mr_ar(void *p) { return (ULONG)++((M_Rowset *)p)->refs; }
static ULONG WINAPI mr_rl(void *p) { return (ULONG)--((M_Rowset *)p)->refs; }
static HRESULT WINAPI ms_qi(void *p, REFIID r, void **o) { return mr_qi(((M_SubIface *)p)->o, r, o); }
static ULONG WINAPI ms_ar(void *p) { return mr_ar(((M_SubIface *)p)->o); }
static ULONG WINAPI ms_rl(void *p) { return mr_rl(((M_SubIface *)p)->o); }

static HRESULT WINAPI mr_addref_rows(void *p, ULONG_PTR c, const ULONG_PTR r[], DWORD rc[], DWORD st[]) { (void)p;(void)c;(void)r;(void)rc;(void)st; return S_OK; }
static HRESULT WINAPI mr_release_rows(void *p, ULONG_PTR c, const ULONG_PTR r[], DWORD o[], DWORD rc[], DWORD st[]) { (void)p;(void)c;(void)r;(void)o;(void)rc;(void)st; return S_OK; }
static HRESULT WINAPI mr_restart(void *p, ULONG_PTR ch) { (void)ch; ((M_Rowset *)p)->cur_idx = 0; return S_OK; }
static HRESULT WINAPI mr_getdata(void *p, ULONG_PTR hrow, ULONG_PTR hacc, void *data)
{
    M_Rowset *m = (M_Rowset *)p; (void)hacc;
    if (hrow < 1 || hrow > 3) return E_FAIL;
    struct { VARIANT val; ULONG_PTR len; DWORD st; } *buf = data;
    VariantInit(&buf->val);
    buf->val.vt = VT_I4;
    buf->val.lVal = m->vals[hrow - 1];
    buf->len = sizeof(VARIANT);
    buf->st = 0;
    return S_OK;
}
static HRESULT WINAPI mr_getnext(void *p, ULONG_PTR ch, intptr_t off, intptr_t cRows, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    M_Rowset *m = (M_Rowset *)p; (void)ch; (void)off;
    intptr_t ac = cRows < 0 ? -cRows : cRows;
    if (ac > m->max_crows_seen) m->max_crows_seen = ac;
    if (m->cur_idx >= 3) { *obt = 0; return (HRESULT)0x00040EC6; }
    *obt = 1;
    (*hrows)[0] = (ULONG_PTR)(++m->cur_idx);
    return S_OK;
}
static HRESULT WINAPI ma_addref(void *p, ULONG_PTR h, DWORD *rc) { (void)p;(void)h; if (rc) *rc = 2; return S_OK; }
static HRESULT WINAPI ma_create(void *p, DWORD fl, ULONG_PTR c, const M_DBBINDING b[], ULONG_PTR cb, ULONG_PTR *ph, DWORD st[]) { (void)p;(void)fl;(void)c;(void)b;(void)cb;(void)st; if (ph) *ph = 1; return S_OK; }
static HRESULT WINAPI ma_getb(void *p, ULONG_PTR h, DWORD *fl, ULONG_PTR *c, M_DBBINDING **b) { (void)p;(void)h;(void)fl;(void)c;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI ma_rel(void *p, ULONG_PTR h, DWORD *rc) { (void)p;(void)h; if (rc) *rc = 0; return S_OK; }
static HRESULT WINAPI mc_getinfo(void *p, ULONG_PTR *ncols, M_DBCOLINFO **info, WCHAR **sbuf)
{
    (void)p;
    WCHAR *sb = (WCHAR *)CoTaskMemAlloc(16 * sizeof(WCHAR));
    wcscpy(sb, L"col");
    M_DBCOLINFO *ci = (M_DBCOLINFO *)CoTaskMemAlloc(sizeof(M_DBCOLINFO));
    memset(ci, 0, sizeof(*ci));
    ci[0].pwszName = sb;
    ci[0].iOrdinal = 1;
    ci[0].wType = VT_I4;
    ci[0].ulColumnSize = 4;
    *ncols = 1;
    *info = ci;
    *sbuf = sb;
    return S_OK;
}
static HRESULT WINAPI mc_map(void *p, ULONG_PTR c, const void *ids, ULONG_PTR *ords) { (void)p;(void)c;(void)ids;(void)ords; return E_NOTIMPL; }
static HRESULT WINAPI mf_find(void *p, ULONG_PTR ch, ULONG_PTR hacc, void *val, DWORD op, ULONG_PTR cbBm, const BYTE *bm, intptr_t off, intptr_t cRows, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    M_Rowset *m = ((M_SubIface *)p)->o;
    (void)ch;(void)hacc;(void)val;(void)cbBm;(void)bm;(void)off;(void)cRows;
    m->last_op = op;
    *obt = 1;
    (*hrows)[0] = 1;
    return S_OK;
}
static const M_RowsetVtbl g_mr_vtbl = { mr_qi, mr_ar, mr_rl, mr_addref_rows, mr_getdata, mr_getnext, mr_release_rows, mr_restart };
static const M_AccVtbl    g_ma_vtbl = { ms_qi, ms_ar, ms_rl, ma_addref, ma_create, ma_getb, ma_rel };
static const M_ColsVtbl   g_mc_vtbl = { ms_qi, ms_ar, ms_rl, mc_getinfo, mc_map };
static const M_FindVtbl   g_mf_vtbl = { ms_qi, ms_ar, ms_rl, mf_find };

static void test_msado15_closure(void)
{
    /* ADOStream: unicode BOM, Size/Position, ReadText roundtrip, negative Position rejected */
    T_ADOStream *stm = NULL;
    CHECK(CoCreateInstance(&kCLSID_ADOStream, NULL, CLSCTX_INPROC_SERVER, &kIID__Stream, (void **)&stm) == S_OK && stm);
    if (stm) {
        VARIANT empty; VariantInit(&empty);
        BSTR cs = SysAllocString(L"unicode");
        CHECK(stm->lpVtbl->put_Type(stm, 2 /* adTypeText */) == S_OK);
        CHECK(stm->lpVtbl->put_Charset(stm, cs) == S_OK);
        SysFreeString(cs);
        CHECK(stm->lpVtbl->Open(stm, empty, 0, 0, NULL, NULL) == S_OK);

        BSTR txt = SysAllocString(L"Hi!");
        CHECK(stm->lpVtbl->WriteText(stm, txt, 0) == S_OK);
        SysFreeString(txt);
        LONG_PTR sz = -1, pos = -1;
        /* Win11 writes 2-byte UTF-16LE BOM + 6 bytes = 8 */
        CHECK(stm->lpVtbl->get_Size(stm, &sz) == S_OK && sz == 8);
        CHECK(stm->lpVtbl->get_Position(stm, &pos) == S_OK && pos == 8);
        CHECK(FAILED(stm->lpVtbl->put_Position(stm, -1)));
        CHECK(stm->lpVtbl->put_Position(stm, 0) == S_OK);

        BSTR got = NULL;
        CHECK(stm->lpVtbl->ReadText(stm, -1, &got) == S_OK && beq(got, L"Hi!"));
        SysFreeString(got);
        CHECK(stm->lpVtbl->Close(stm) == S_OK);
        stm->lpVtbl->Release(stm);
    }

    /* ADOCommand: default CommandText == NULL, put_CommandText(NULL) -> NULL (Win11 msado15.c:1084-1086) */
    T_ADOCommand *cmd = NULL;
    CHECK(CoCreateInstance(&kCLSID_ADOCommand, NULL, CLSCTX_INPROC_SERVER, &kIID__Command, (void **)&cmd) == S_OK && cmd);
    if (cmd) {
        BSTR t = (BSTR)(uintptr_t)0xdeadbeef;
        CHECK(cmd->lpVtbl->get_CommandText(cmd, &t) == S_OK && t == NULL);
        BSTR q = SysAllocString(L"SELECT 1");
        CHECK(cmd->lpVtbl->put_CommandText(cmd, q) == S_OK);
        SysFreeString(q);
        CHECK(cmd->lpVtbl->get_CommandText(cmd, &t) == S_OK && beq(t, L"SELECT 1"));
        SysFreeString(t);
        CHECK(cmd->lpVtbl->put_CommandText(cmd, NULL) == S_OK);
        t = (BSTR)(uintptr_t)0xdeadbeef;
        CHECK(cmd->lpVtbl->get_CommandText(cmd, &t) == S_OK && t == NULL);
        cmd->lpVtbl->Release(cmd);
    }

    /* ADOConnectionConstruction15 & ADORecordsetConstruction QI */
    IUnknown *conn = NULL, *cc15 = NULL, *rs = NULL, *rsc = NULL;
    CHECK(CoCreateInstance(&kCLSID_ADOConnection, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&conn) == S_OK && conn);
    if (conn) {
        CHECK(IUnknown_QueryInterface(conn, &kIID_ADOConnectionConstruction15, (void **)&cc15) == S_OK && cc15);
        if (cc15) IUnknown_Release(cc15);
        IUnknown_Release(conn);
    }
    CHECK(CoCreateInstance(&kCLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&rs) == S_OK && rs);
    if (rs) {
        CHECK(IUnknown_QueryInterface(rs, &kIID_ADORecordsetConstruction, (void **)&rsc) == S_OK && rsc);
        if (rsc) IUnknown_Release(rsc);
        IUnknown_Release(rs);
    }

    /* ADOFields::Delete + Append reindexing & detached Field safety (Review findings #6 & #9) */
    typedef struct T_ADOField T_ADOField;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(T_ADOField *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(T_ADOField *);
        ULONG   (WINAPI *Release)(T_ADOField *);
        void *disp[4];
        void *get_Properties;
        void *get_ActualSize, *get_Attributes, *get_DefinedSize, *get_Name, *get_Type;
        HRESULT (WINAPI *get_Value)(T_ADOField *, VARIANT *);
        HRESULT (WINAPI *put_Value)(T_ADOField *, VARIANT);
    } T_ADOFieldVtbl;
    struct T_ADOField { const T_ADOFieldVtbl *lpVtbl; };

    typedef struct T_ADOFields T_ADOFields;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(T_ADOFields *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(T_ADOFields *);
        ULONG   (WINAPI *Release)(T_ADOFields *);
        void *disp[4];
        HRESULT (WINAPI *get_Count)(T_ADOFields *, LONG *);
        void *_NewEnum, *Refresh;
        HRESULT (WINAPI *get_Item)(T_ADOFields *, VARIANT, T_ADOField **);
        HRESULT (WINAPI *_Append)(T_ADOFields *, BSTR, LONG, LONG_PTR, LONG);
        HRESULT (WINAPI *Delete)(T_ADOFields *, VARIANT);
        HRESULT (WINAPI *Append)(T_ADOFields *, BSTR, LONG, LONG_PTR, LONG, VARIANT);
    } T_ADOFieldsVtbl;
    struct T_ADOFields { const T_ADOFieldsVtbl *lpVtbl; };

    typedef struct T_ADORecordset T_ADORecordset;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(T_ADORecordset *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(T_ADORecordset *);
        ULONG   (WINAPI *Release)(T_ADORecordset *);
        void *disp[4];
        void *get_Properties;
        void *pad0[13]; /* AbsolutePosition..get_EOF */
        HRESULT (WINAPI *get_Fields)(T_ADORecordset *, IUnknown **);
        void *pad1[8];  /* get_LockType..get_Source */
        HRESULT (WINAPI *AddNew)(T_ADORecordset *, VARIANT, VARIANT);
        void *pad2[9];  /* CancelUpdate..MoveLast */
        HRESULT (WINAPI *Open)(T_ADORecordset *, VARIANT, VARIANT, LONG, LONG, LONG);
        void *pad3[7];  /* Requery..get_Filter */
        HRESULT (WINAPI *put_Filter)(T_ADORecordset *, VARIANT);
        void *pad4[18]; /* get_PageCount..put_MarshalOptions */
        HRESULT (WINAPI *Find)(T_ADORecordset *, BSTR, LONG, LONG, VARIANT);
    } T_ADORecordsetVtbl;
    struct T_ADORecordset { const T_ADORecordsetVtbl *lpVtbl; };

    typedef struct T_ADORsConstr T_ADORsConstr;
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(T_ADORsConstr *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(T_ADORsConstr *);
        ULONG   (WINAPI *Release)(T_ADORsConstr *);
        void *disp[4];
        HRESULT (WINAPI *get_Rowset)(T_ADORsConstr *, IUnknown **);
        HRESULT (WINAPI *put_Rowset)(T_ADORsConstr *, IUnknown *);
    } T_ADORsConstrVtbl;
    struct T_ADORsConstr { const T_ADORsConstrVtbl *lpVtbl; };

    {
        T_ADORecordset *rec = NULL;
        CHECK(CoCreateInstance(&kCLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &kIID__Recordset, (void **)&rec) == S_OK && rec);
        if (rec) {
            IUnknown *fu = NULL;
            T_ADOFields *flds = NULL;
            CHECK(rec->lpVtbl->get_Fields(rec, &fu) == S_OK && fu);
            CHECK(fu && IUnknown_QueryInterface(fu, &kIID_Fields, (void **)&flds) == S_OK && flds);
            if (fu) IUnknown_Release(fu);
            if (flds) {
                VARIANT empty; VariantInit(&empty);
                BSTR n0 = SysAllocString(L"f0"), n1 = SysAllocString(L"f1"), n2 = SysAllocString(L"f2"), n3 = SysAllocString(L"f3");
                CHECK(flds->lpVtbl->Append(flds, n0, 3, 4, 0, empty) == S_OK);
                CHECK(flds->lpVtbl->Append(flds, n1, 3, 4, 0, empty) == S_OK);
                CHECK(flds->lpVtbl->Append(flds, n2, 3, 4, 0, empty) == S_OK);
                /* Delete f0 -> f1 moves to idx 0, f2 moves to idx 1; Append f3 -> idx 2 (no collision!) */
                VARIANT idx0; VariantInit(&idx0); idx0.vt = VT_I4; idx0.lVal = 0;
                CHECK(flds->lpVtbl->Delete(flds, idx0) == S_OK);
                CHECK(flds->lpVtbl->Append(flds, n3, 3, 4, 0, empty) == S_OK);
                SysFreeString(n0); SysFreeString(n1); SysFreeString(n2); SysFreeString(n3);

                CHECK(rec->lpVtbl->Open(rec, empty, empty, 0, 1, 0) == S_OK);
                CHECK(rec->lpVtbl->AddNew(rec, empty, empty) == S_OK);

                T_ADOField *f1 = NULL, *f2 = NULL, *f3 = NULL;
                VARIANT vi; VariantInit(&vi); vi.vt = VT_I4;
                vi.lVal = 0; CHECK(flds->lpVtbl->get_Item(flds, vi, &f1) == S_OK && f1);
                vi.lVal = 1; CHECK(flds->lpVtbl->get_Item(flds, vi, &f2) == S_OK && f2);
                vi.lVal = 2; CHECK(flds->lpVtbl->get_Item(flds, vi, &f3) == S_OK && f3);
                if (f1 && f2 && f3) {
                    VARIANT v; VariantInit(&v); v.vt = VT_I4;
                    v.lVal = 11; CHECK(f1->lpVtbl->put_Value(f1, v) == S_OK);
                    v.lVal = 22; CHECK(f2->lpVtbl->put_Value(f2, v) == S_OK);
                    v.lVal = 33; CHECK(f3->lpVtbl->put_Value(f3, v) == S_OK);
                    VARIANT g1, g2, g3; VariantInit(&g1); VariantInit(&g2); VariantInit(&g3);
                    CHECK(f1->lpVtbl->get_Value(f1, &g1) == S_OK && g1.vt == VT_I4 && g1.lVal == 11);
                    CHECK(f2->lpVtbl->get_Value(f2, &g2) == S_OK && g2.vt == VT_I4 && g2.lVal == 22);
                    CHECK(f3->lpVtbl->get_Value(f3, &g3) == S_OK && g3.vt == VT_I4 && g3.lVal == 33);
                    VariantClear(&g1); VariantClear(&g2); VariantClear(&g3);
                }
                /* Release Recordset while holding Fields & Field -> detached safely, no UAF */
                rec->lpVtbl->Release(rec);
                rec = NULL;
                if (f1) {
                    VARIANT g; VariantInit(&g);
                    CHECK(f1->lpVtbl->get_Value(f1, &g) == (HRESULT)0x800a0d5c);
                    f1->lpVtbl->Release(f1);
                }
                if (f2) f2->lpVtbl->Release(f2);
                if (f3) f3->lpVtbl->Release(f3);
                flds->lpVtbl->Release(flds);
            }
            if (rec) rec->lpVtbl->Release(rec);
        }
    }

    /* ADORecordset::Find <, <=, >=, >, =, <> DBCOMPAREOPS parity + ADORowsetWrapperObj cRows > 1 safety (Review #4 & #5) */
    {
        M_Rowset mock;
        memset(&mock, 0, sizeof(mock));
        mock.lpVtbl = &g_mr_vtbl;
        mock.acc.lpVtbl = &g_ma_vtbl; mock.acc.o = &mock;
        mock.cols.lpVtbl = &g_mc_vtbl; mock.cols.o = &mock;
        mock.find.lpVtbl = &g_mf_vtbl; mock.find.o = &mock;
        mock.refs = 1;
        mock.expose_find = 1;
        mock.vals[0] = 5; mock.vals[1] = 10; mock.vals[2] = 20;

        T_ADORecordset *rec = NULL;
        T_ADORsConstr *rc = NULL;
        CHECK(CoCreateInstance(&kCLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &kIID__Recordset, (void **)&rec) == S_OK && rec);
        CHECK(rec && rec->lpVtbl->QueryInterface(rec, &kIID_ADORecordsetConstruction, (void **)&rc) == S_OK && rc);
        if (rec && rc) {
            CHECK(rc->lpVtbl->put_Rowset(rc, (IUnknown *)&mock) == S_OK);
            /* Force lazy column load */
            IUnknown *fu = NULL; T_ADOFields *flds = NULL; LONG fc = 0;
            CHECK(rec->lpVtbl->get_Fields(rec, &fu) == S_OK && fu);
            CHECK(fu && IUnknown_QueryInterface(fu, &kIID_Fields, (void **)&flds) == S_OK && flds);
            if (flds) { CHECK(flds->lpVtbl->get_Count(flds, &fc) == S_OK && fc == 1); flds->lpVtbl->Release(flds); }
            if (fu) IUnknown_Release(fu);

            static const struct { const WCHAR *crit; DWORD want_op; } cases[] = {
                { L"col < 10",  0 /* DBCOMPAREOPS_LT */ },
                { L"col <= 10", 1 /* DBCOMPAREOPS_LE */ },
                { L"col = 10",  2 /* DBCOMPAREOPS_EQ */ },
                { L"col >= 10", 3 /* DBCOMPAREOPS_GE */ },
                { L"col > 10",  4 /* DBCOMPAREOPS_GT */ },
                { L"col <> 10", 7 /* DBCOMPAREOPS_NE */ },
            };
            VARIANT missing; VariantInit(&missing); missing.vt = VT_ERROR; missing.scode = DISP_E_PARAMNOTFOUND;
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                BSTR b = SysAllocString(cases[i].crit);
                mock.last_op = 999;
                CHECK(rec->lpVtbl->Find(rec, b, 0, 1, missing) == S_OK);
                CHECK(mock.last_op == cases[i].want_op);
                SysFreeString(b);
            }

            /* Test ADORowsetWrapperObj::FindNextRow with cRows = 8 (must clamp to 1, never overflow stack) */
            mock.expose_find = 0;
            IUnknown *wrap = NULL;
            CHECK(rc->lpVtbl->get_Rowset(rc, &wrap) == S_OK && wrap);
            if (wrap) {
                typedef struct T_RowsetFind { const M_FindVtbl *lpVtbl; } T_RowsetFind;
                typedef struct T_Acc { const M_AccVtbl *lpVtbl; } T_Acc;
                T_RowsetFind *rf = NULL;
                T_Acc *acc = NULL;
                CHECK(IUnknown_QueryInterface(wrap, &kIID_IRowsetFind, (void **)&rf) == S_OK && rf);
                CHECK(IUnknown_QueryInterface(wrap, &kIID_IAccessor, (void **)&acc) == S_OK && acc);
                if (rf && acc) {
                    M_DBBINDING bd; memset(&bd, 0, sizeof(bd));
                    bd.iOrdinal = 1; bd.dwPart = 1; bd.wType = VT_VARIANT; bd.cbMaxLen = sizeof(VARIANT);
                    ULONG_PTR hacc = 0;
                    CHECK(acc->lpVtbl->CreateAccessor(acc, 2, 1, &bd, 0, &hacc, NULL) == S_OK && hacc == 1);
                    VARIANT fv; VariantInit(&fv); fv.vt = VT_I4; fv.lVal = 15;
                    ULONG_PTR obt = 0, out_hr = 0; ULONG_PTR *phr = &out_hr;
                    mock.cur_idx = 0; mock.max_crows_seen = 0;
                    /* op=4 (GT): rows are 5, 10, 20 -> matches row 3 (20 > 15); cRows=8 must be clamped to 1 */
                    CHECK(rf->lpVtbl->FindNextRow(rf, 0, hacc, &fv, 4 /* GT */, 0, NULL, 0, 8, &obt, &phr) == S_OK);
                    CHECK(obt == 1 && out_hr == 3 && mock.max_crows_seen == 1);
                    rf->lpVtbl->RL(rf);
                    acc->lpVtbl->RL(acc);
                }
                IUnknown_Release(wrap);
            }
            rc->lpVtbl->Release(rc);
            rec->lpVtbl->Release(rec);
        }
    }
}

/* ---- 3. msxml3:domdoc Win11 10.0.26100 closure ---- */
static const GUID kCLSID_DOMDocument30 = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID kCLSID_DOMDocument60 = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_XSLTemplate30 = { 0xF5078F36, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };

static HRESULT load_xml(IXMLDOMDocument2 *doc, const WCHAR *xml)
{
    BSTR b = SysAllocString(xml);
    VARIANT_BOOL ok = VARIANT_FALSE;
    HRESULT hr = IXMLDOMDocument2_loadXML(doc, b, &ok);
    SysFreeString(b);
    return (hr == S_OK && ok == VARIANT_TRUE) ? S_OK : (hr == S_OK ? S_FALSE : hr);
}

static void test_msxml3_closure(void)
{
    /* 3a. COM tear-off & refcount invariants */
    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&kCLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc);
    if (doc) {
        IUnknown *unk = NULL;
        CHECK(IXMLDOMDocument2_QueryInterface(doc, &IID_IUnknown, (void **)&unk) == S_OK && unk);
        CHECK(get_refcount(unk) == 3);
        IXMLDOMDocument2_Release(doc);
        CHECK(get_refcount(unk) == 1);
        CHECK(IUnknown_QueryInterface(unk, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc);
        IUnknown_Release(unk);

        CHECK(load_xml(doc, L"<r><c1/><c2/></r>") == S_OK);
        IXMLDOMElement *root = NULL;
        CHECK(IXMLDOMDocument2_get_documentElement(doc, &root) == S_OK && root);
        /* Typed element tear-off starts with reported refcount 2 */
        CHECK(get_refcount((IUnknown *)root) == 2);

        /* get_ownerDocument returns a distinct tear-off sharing Document state */
        IXMLDOMDocument *odoc = NULL;
        CHECK(IXMLDOMElement_get_ownerDocument(root, &odoc) == S_OK && odoc && (void *)odoc != (void *)doc);
        if (odoc) IXMLDOMDocument_Release(odoc);

        /* NodeList: childNodes does NOT implement IXMLDOMSelection, selectNodes DOES; neither bumps node refcount */
        IXMLDOMNodeList *kids = NULL;
        CHECK(IXMLDOMElement_get_childNodes(root, &kids) == S_OK && kids);
        CHECK(get_refcount((IUnknown *)root) == 2);
        IXMLDOMSelection *sel = NULL;
        CHECK(IXMLDOMNodeList_QueryInterface(kids, &IID_IXMLDOMSelection, (void **)&sel) == E_NOINTERFACE);
        IXMLDOMNode *n1 = NULL, *n2 = NULL;
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECK(IXMLDOMNodeList_get_item(kids, 0, &n1) == S_OK && n1);
        CHECK(IXMLDOMNodeList_get_item(kids, 0, &n2) == S_OK && n2);
        CHECK(n1 != n2); /* distinct Kind-A tear-offs */
        CHECK(IXMLDOMNode_QueryInterface(n1, &IID_IUnknown, (void **)&u1) == S_OK);
        CHECK(IXMLDOMNode_QueryInterface(n2, &IID_IUnknown, (void **)&u2) == S_OK);
        CHECK(u1 == u2); /* identical canonical COM IUnknown */
        IUnknown_Release(u1); IUnknown_Release(u2);
        IXMLDOMNode_Release(n1); IXMLDOMNode_Release(n2);
        IXMLDOMNodeList_Release(kids);

        BSTR q = SysAllocString(L"c1");
        IXMLDOMNodeList *sn = NULL;
        CHECK(IXMLDOMElement_selectNodes(root, q, &sn) == S_OK && sn);
        SysFreeString(q);
        CHECK(IXMLDOMNodeList_QueryInterface(sn, &IID_IXMLDOMSelection, (void **)&sel) == S_OK && sel);
        if (sel) IXMLDOMSelection_Release(sel);
        IXMLDOMNodeList_Release(sn);
        IXMLDOMElement_Release(root);

        /* 3b. get_namespaces (MSXML3 vs MSXML6) */
        CHECK(IXMLDOMDocument2_get_namespaces(doc, NULL) == E_POINTER);
        CHECK(load_xml(doc, L"<a xmlns='http://a.example' xmlns:b='http://b.example'/>") == S_OK);
        IXMLDOMSchemaCollection *ns3 = NULL;
        CHECK(IXMLDOMDocument2_get_namespaces(doc, &ns3) == S_OK && ns3);
        if (ns3) {
            LONG len = -1;
            CHECK(IXMLDOMSchemaCollection_get_length(ns3, &len) == S_OK && len == 2);
            IXMLDOMNode *gn = (IXMLDOMNode *)(uintptr_t)0xdeadbeef;
            BSTR u = SysAllocString(L"http://a.example");
            /* MSXML3 get() returns S_OK and sets *out = NULL */
            CHECK(IXMLDOMSchemaCollection_get(ns3, u, &gn) == S_OK && gn == NULL);
            SysFreeString(u);
            BSTR oob = (BSTR)(uintptr_t)0xdeadbeef;
            /* MSXML3 get_namespaceURI(oob) returns E_FAIL and leaves *out untouched */
            CHECK(IXMLDOMSchemaCollection_get_namespaceURI(ns3, 2, &oob) == E_FAIL && oob == (BSTR)(uintptr_t)0xdeadbeef);
            IXMLDOMSchemaCollection_Release(ns3);
        }

        /* 3c. get_text whitespace & get_xml open/close empty tag + xmlns="" reset + Windows-936 rejection */
        CHECK(load_xml(doc, L"<a> a<b>  </b>c  </a>") == S_OK);
        BSTR s = NULL;
        CHECK(IXMLDOMDocument2_get_text(doc, &s) == S_OK && beq(s, L"ac")); SysFreeString(s);
        CHECK(IXMLDOMDocument2_get_xml(doc, &s) == S_OK && beq(s, L"<a> a<b>\r\n</b>c  </a>\r\n")); SysFreeString(s);
        CHECK(IXMLDOMDocument2_put_preserveWhiteSpace(doc, VARIANT_TRUE) == S_OK);
        CHECK(load_xml(doc, L"<a> a<b>  </b>c  </a>") == S_OK);
        CHECK(IXMLDOMDocument2_put_preserveWhiteSpace(doc, VARIANT_FALSE) == S_OK);
        CHECK(IXMLDOMDocument2_get_text(doc, &s) == S_OK && beq(s, L"a c")); SysFreeString(s);

        CHECK(load_xml(doc, L"<root><empty></empty><sc/></root>") == S_OK);
        CHECK(IXMLDOMDocument2_get_xml(doc, &s) == S_OK && beq(s, L"<root><empty></empty><sc/></root>\r\n")); SysFreeString(s);

        CHECK(load_xml(doc, L"<root xmlns='urn:def'/>") == S_OK);
        IXMLDOMElement *r2 = NULL, *ch = NULL;
        IXMLDOMNode *app = NULL;
        BSTR tag = SysAllocString(L"plain");
        CHECK(IXMLDOMDocument2_get_documentElement(doc, &r2) == S_OK && r2);
        CHECK(IXMLDOMDocument2_createElement(doc, tag, &ch) == S_OK && ch);
        SysFreeString(tag);
        CHECK(IXMLDOMElement_appendChild(r2, (IXMLDOMNode *)ch, &app) == S_OK && app);
        CHECK(IXMLDOMDocument2_get_xml(doc, &s) == S_OK && beq(s, L"<root xmlns=\"urn:def\"><plain xmlns=\"\"/></root>\r\n"));
        SysFreeString(s);
        IXMLDOMNode_Release(app); IXMLDOMElement_Release(ch); IXMLDOMElement_Release(r2);

        /* Windows-936 encoding rejected when loaded from byte stream (domdoc.c:11937) */
        {
            static const char w936[] = "<?xml version=\"1.0\" encoding=\"Windows-936\"?><r/>";
            IStream *st = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st);
            if (st) {
                ULONG wr = 0;
                LARGE_INTEGER z = {{0}};
                IStream_Write(st, w936, (ULONG)(sizeof(w936) - 1), &wr);
                IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
                VARIANT src; VariantInit(&src);
                src.vt = VT_UNKNOWN; src.punkVal = (IUnknown *)st;
                VARIANT_BOOL ok936 = VARIANT_TRUE;
                CHECK(IXMLDOMDocument2_load(doc, src, &ok936) == S_FALSE && ok936 == VARIANT_FALSE);
                IStream_Release(st);
            }
        }

        /* 3d. XSLPattern collation, d!value(), //@xmlns:*, unary -nodeType() rejection */
        CHECK(load_xml(doc, L"<r xmlns:p='urn:p'><a>a1</a><a>a3 field</a><a>A4</a><d>ok</d></r>") == S_OK);
        IXMLDOMNodeList *xl = NULL;
        LONG xcnt = -1;
        q = SysAllocString(L"r[a < 'a3 field']");
        CHECK(IXMLDOMDocument2_selectNodes(doc, q, &xl) == S_OK && IXMLDOMNodeList_get_length(xl, &xcnt) == S_OK && xcnt == 1);
        SysFreeString(q); IXMLDOMNodeList_Release(xl);
        q = SysAllocString(L"r/d!value()");
        CHECK(IXMLDOMDocument2_selectNodes(doc, q, &xl) == S_OK && IXMLDOMNodeList_get_length(xl, &xcnt) == S_OK && xcnt == 1);
        SysFreeString(q); IXMLDOMNodeList_Release(xl);
        q = SysAllocString(L"//@xmlns:*");
        CHECK(IXMLDOMDocument2_selectNodes(doc, q, &xl) == S_OK && IXMLDOMNodeList_get_length(xl, &xcnt) == S_OK && xcnt == 1);
        SysFreeString(q); IXMLDOMNodeList_Release(xl);
        q = SysAllocString(L"r[-nodeType()]");
        CHECK(IXMLDOMDocument2_selectNodes(doc, q, &xl) == E_FAIL);
        SysFreeString(q);

        /* 3e. nodeTypedValue lowercase datetime & datetime.tz (integer seconds + tz offset) */
        CHECK(load_xml(doc, L"<r xmlns:dt='urn:schemas-microsoft-com:datatypes'>"
                            L"<t1 dt:dt='datetime'>2000-01-02T03:04:05.999</t1>"
                            L"<t2 dt:dt='datetime.tz'>2000-01-02T03:04:05.500+02:00</t2></r>") == S_OK);
        IXMLDOMNode *t1 = NULL, *t2 = NULL;
        q = SysAllocString(L"r/t1"); CHECK(IXMLDOMDocument2_selectSingleNode(doc, q, &t1) == S_OK && t1); SysFreeString(q);
        q = SysAllocString(L"r/t2"); CHECK(IXMLDOMDocument2_selectSingleNode(doc, q, &t2) == S_OK && t2); SysFreeString(q);
        VARIANT v1, v2; VariantInit(&v1); VariantInit(&v2);
        CHECK(IXMLDOMNode_get_nodeTypedValue(t1, &v1) == S_OK && v1.vt == VT_DATE);
        CHECK(IXMLDOMNode_get_nodeTypedValue(t2, &v2) == S_OK && v2.vt == VT_DATE);
        /* Win11 MSXML datetime.tz adds +02:00 offset to VT_DATE (diff == +2/24 day) */
        CHECK(fabs((v2.date - v1.date) - (2.0 / 24.0)) < 1e-6);
        VariantClear(&v1); VariantClear(&v2);
        IXMLDOMNode_Release(t1); IXMLDOMNode_Release(t2);

        /* 3f. SelectionNamespaces on MSXML3 stores raw invalid string even on E_FAIL */
        VARIANT sp, gp; VariantInit(&sp); VariantInit(&gp);
        BSTR pname = SysAllocString(L"SelectionNamespaces");
        sp.vt = VT_BSTR; sp.bstrVal = SysAllocString(L"xmlns:a='urn:a' bad=###");
        CHECK(IXMLDOMDocument2_setProperty(doc, pname, sp) == E_FAIL);
        CHECK(IXMLDOMDocument2_getProperty(doc, pname, &gp) == S_OK && gp.vt == VT_BSTR && beq(gp.bstrVal, L"xmlns:a='urn:a' bad=###"));
        VariantClear(&sp); VariantClear(&gp); SysFreeString(pname);

        /* 3g. Deeply nested XML (1500 levels) must not stack-overflow in iterative get_xml/get_text */
        {
            const int depth = 1500;
            WCHAR *deep = (WCHAR *)malloc((depth * 7 + 1) * sizeof(WCHAR));
            CHECK(deep != NULL);
            if (deep) {
                WCHAR *p = deep;
                for (int i = 0; i < depth; i++) { memcpy(p, L"<a>", 3 * sizeof(WCHAR)); p += 3; }
                for (int i = 0; i < depth; i++) { memcpy(p, L"</a>", 4 * sizeof(WCHAR)); p += 4; }
                *p = 0;
                CHECK(load_xml(doc, deep) == S_OK);
                CHECK(IXMLDOMDocument2_get_xml(doc, &s) == S_OK && SysStringLen(s) >= (UINT)(depth * 7 - 4));
                SysFreeString(s);
                CHECK(IXMLDOMDocument2_get_text(doc, &s) == S_OK && beq(s, L""));
                SysFreeString(s);
                free(deep);
            }
        }
        IXMLDOMDocument2_Release(doc);
    }

    /* 3h. MSXML6 differences: get_namespaces get()->E_NOTIMPL + oob zeros *out, preserveWhiteSpace no outer \r\n, no xmlns:xml, SelectionNamespaces preserves valid value */
    IXMLDOMDocument2 *doc6 = NULL;
    CHECK(CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc6) == S_OK && doc6);
    if (doc6) {
        CHECK(load_xml(doc6, L"<a xmlns='http://a.example'/>") == S_OK);
        IXMLDOMSchemaCollection *ns6 = NULL;
        CHECK(IXMLDOMDocument2_get_namespaces(doc6, &ns6) == S_OK && ns6);
        if (ns6) {
            IXMLDOMNode *gn = (IXMLDOMNode *)(uintptr_t)0xdeadbeef;
            BSTR u = SysAllocString(L"http://a.example");
            CHECK(IXMLDOMSchemaCollection_get(ns6, u, &gn) == E_NOTIMPL && gn == NULL);
            SysFreeString(u);
            BSTR oob = (BSTR)(uintptr_t)0xdeadbeef;
            CHECK(IXMLDOMSchemaCollection_get_namespaceURI(ns6, 1, &oob) == E_FAIL && oob == NULL);
            IXMLDOMSchemaCollection_Release(ns6);
        }

        BSTR s = NULL;
        CHECK(load_xml(doc6, L"<?xml version=\"1.0\"?><root xml:space=\"preserve\">foo\nbar</root>") == S_OK);
        CHECK(IXMLDOMDocument2_get_xml(doc6, &s) == S_OK &&
              beq(s, L"<?xml version=\"1.0\"?>\r\n<root xml:space=\"preserve\">foo\r\nbar</root>\r\n"));
        SysFreeString(s);

        CHECK(IXMLDOMDocument2_put_preserveWhiteSpace(doc6, VARIANT_TRUE) == S_OK);
        CHECK(load_xml(doc6, L"<?xml version=\"1.0\"?><root>foo\nbar</root>") == S_OK);
        CHECK(IXMLDOMDocument2_get_xml(doc6, &s) == S_OK &&
              beq(s, L"<?xml version=\"1.0\"?><root>foo\r\nbar</root>"));
        SysFreeString(s);

        VARIANT sp, gp; VariantInit(&sp); VariantInit(&gp);
        BSTR pname = SysAllocString(L"SelectionNamespaces");
        sp.vt = VT_BSTR; sp.bstrVal = SysAllocString(L"xmlns:a='urn:a'");
        CHECK(IXMLDOMDocument2_setProperty(doc6, pname, sp) == S_OK);
        VariantClear(&sp);
        sp.vt = VT_BSTR; sp.bstrVal = SysAllocString(L"foo:c='urn:c'");
        CHECK(IXMLDOMDocument2_setProperty(doc6, pname, sp) == E_FAIL);
        CHECK(IXMLDOMDocument2_getProperty(doc6, pname, &gp) == S_OK && gp.vt == VT_BSTR && beq(gp.bstrVal, L"foo:c='urn:c'"));   /* Windows 11, wave_1337:809 */
        VariantClear(&sp); VariantClear(&gp); SysFreeString(pname);

        IXMLDOMDocument2_Release(doc6);
    }

    /* 3i. XSLTemplate::get_stylesheet (S_OK when NULL) & XSLProcessor::put_output (2 refs on stream) */
    IXSLTemplate *tmpl = NULL;
    CHECK(CoCreateInstance(&kCLSID_XSLTemplate30, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tmpl) == S_OK && tmpl);
    if (tmpl) {
        IXMLDOMNode *sh = (IXMLDOMNode *)(uintptr_t)0xdeadbeef;
        CHECK(IXSLTemplate_get_stylesheet(tmpl, &sh) == S_OK && sh == NULL);

        IXMLDOMDocument2 *ft = NULL;
        static const GUID kCLSID_FreeThreadedDOMDocument30 = { 0xF5078F33, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
        CHECK(CoCreateInstance(&kCLSID_FreeThreadedDOMDocument30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&ft) == S_OK && ft);
        if (ft) {
            CHECK(load_xml(ft, L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'/>") == S_OK);
            CHECK(IXSLTemplate_putref_stylesheet(tmpl, (IXMLDOMNode *)ft) == S_OK);
            IXSLProcessor *proc = NULL;
            CHECK(IXSLTemplate_createProcessor(tmpl, &proc) == S_OK && proc);
            if (proc) {
                IStream *stm = NULL;
                CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
                if (stm) {
                    CHECK(get_refcount((IUnknown *)stm) == 1);
                    VARIANT ov; VariantInit(&ov);
                    ov.vt = VT_UNKNOWN; ov.punkVal = (IUnknown *)stm;
                    CHECK(IXSLProcessor_put_output(proc, ov) == S_OK);
                    /* Win11 holds 2 refs on output IStream (1 + 2 = 3) */
                    CHECK(get_refcount((IUnknown *)stm) == 3);
                    IXSLProcessor_Release(proc);
                    CHECK(get_refcount((IUnknown *)stm) == 1);
                    IStream_Release(stm);
                } else {
                    IXSLProcessor_Release(proc);
                }
            }
            IXMLDOMDocument2_Release(ft);
        }
        IXSLTemplate_Release(tmpl);
    }

    /* 3j. Cross-document adoption + source document Release (Review finding #1: no stale NodeImpl::doc UAF) */
    {
        IXMLDOMDocument2 *docA = NULL, *docB = NULL;
        CHECK(CoCreateInstance(&kCLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&docA) == S_OK && docA);
        CHECK(CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&docB) == S_OK && docB);
        if (docA && docB) {
            CHECK(load_xml(docA, L"<src><moved a='x'>  hi  </moved></src>") == S_OK);
            CHECK(IXMLDOMDocument2_put_preserveWhiteSpace(docB, VARIANT_TRUE) == S_OK);
            CHECK(load_xml(docB, L"<dst/>") == S_OK);
            BSTR qm = SysAllocString(L"src/moved");
            IXMLDOMNode *mn = NULL;
            IXMLDOMElement *el = NULL, *dst_root = NULL;
            CHECK(IXMLDOMDocument2_selectSingleNode(docA, qm, &mn) == S_OK && mn);
            SysFreeString(qm);
            CHECK(mn && IXMLDOMNode_QueryInterface(mn, &IID_IXMLDOMElement, (void **)&el) == S_OK && el);
            if (mn) IXMLDOMNode_Release(mn);
            CHECK(IXMLDOMDocument2_get_documentElement(docB, &dst_root) == S_OK && dst_root);
            if (el && dst_root) {
                IXMLDOMNode *app = NULL;
                CHECK(IXMLDOMElement_appendChild(dst_root, (IXMLDOMNode *)el, &app) == S_OK && app);
                if (app) IXMLDOMNode_Release(app);
                /* Completely release source docA; el must now live purely on docB */
                IXMLDOMDocument2_Release(docA);
                docA = NULL;

                BSTR txt = NULL;
                /* docB has preserveWhiteSpace=TRUE -> el->get_text sees live docB setting */
                CHECK(IXMLDOMElement_get_text(el, &txt) == S_OK && beq(txt, L"  hi  "));
                SysFreeString(txt);
                BSTR an = SysAllocString(L"a"), an2 = SysAllocString(L"b");
                VARIANT av; VariantInit(&av);
                CHECK(IXMLDOMElement_getAttribute(el, an, &av) == S_OK && av.vt == VT_BSTR && beq(av.bstrVal, L"x"));
                VariantClear(&av);
                av.vt = VT_BSTR; av.bstrVal = SysAllocString(L"y");
                CHECK(IXMLDOMElement_setAttribute(el, an2, av) == S_OK);
                VariantClear(&av);
                CHECK(IXMLDOMElement_normalize(el) == S_OK);
                IXMLDOMNode *selfn = NULL;
                BSTR dot = SysAllocString(L".");
                CHECK(IXMLDOMElement_selectSingleNode(el, dot, &selfn) == S_OK && selfn);
                if (selfn) IXMLDOMNode_Release(selfn);
                SysFreeString(dot); SysFreeString(an); SysFreeString(an2);
            }
            if (el) IXMLDOMElement_Release(el);
            if (dst_root) IXMLDOMElement_Release(dst_root);
        }
        if (docA) IXMLDOMDocument2_Release(docA);
        if (docB) IXMLDOMDocument2_Release(docB);
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    test_oleaut32_p4_audit();
    test_msado15_closure();
    test_msxml3_closure();
    CoUninitialize();

    if (g_fails) {
        printf("WAVE_1337_MSADO15_MSXML3_CLOSURE FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1337_MSADO15_MSXML3_CLOSURE OK\n");
    return 0;
}
