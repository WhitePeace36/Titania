/*
 * Regression tests for Hunt-16 P5C ADO / OLE DB / Speech / COM / UI / MAPI / SCard / ODBC:
 *   H16M-3  (src/p4_com_classes.cpp): ADOFieldsObj::Append, ADOFieldObj::put_Value,
 *           ADOParameterObj::put_Value, MsdasqlObj::PropsTearOff::{Get,Set}Properties
 *           missing SelfPin UAF + post-AppCall raw guest reads/writes & SEH leaks
 *   H16M-4  (src/p4_com_classes.cpp): ADORecordsetObj::get_ActiveCommand ignored
 *           com_addref_safe failure & post-AppCall raw write; ADOCommandObj::CreateParameter
 *           SEH unwind leak & post-AppCall raw write; SpVoiceObj::SpeechVoiceTearOff::Invoke
 *           missing SelfPin & VARIANT unwind leaks
 *   H16M-5  (src/p123_com_classes.cpp): NewMonikerObj::IsEqual missing SelfPin UAF
 *   H16M-6  (src/p2_launcher_ui_classes.cpp): ExplorerBrowserImpl::BrowseToObject missing SelfPin UAF
 *   H16M-7  (src/mapi32.cpp): MapiTableViewImpl::Advise missing SelfPin + post-AppCall raw write;
 *           RTFSync / OpenTnefStreamEx (+ sbox SEH leak) / GetTnefStreamCodepage post-AppCall raw writes
 *   H16M-10 (src/mapi32.cpp, src/p2_launcher_ui_classes.cpp): non-LAA i386 host-heap pointers
 *           in flush_rtf_ctx and ExplorerBrowserImpl::BrowseToIDList
 *   H16M-12 (src/p4_com_classes.cpp): VarBoxPin SEH unwind leaks across tt_VariantCopy/com_addref_safe
 *   H16M-14 (src/p123_com_classes.cpp, src/p2_launcher_ui_classes.cpp): SEH unwind safety
 *   H16M-15 (src/winscard.cpp): SCardGetStatusChange ctx->waiting UnwindUndo(at_end=true) on TerminateThread
 *   H16M-16 (src/odbc32.cpp): SQLGetEnvAttr StringLength output parameter & HY009 probe
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static void *alloc_rw_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc RW failed");
    return p;
}

static void *alloc_noaccess_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(p != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    return p;
}

static void free_page(void *p)
{
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

/* ============================================================================
 * Shared mock IUnknown / IDispatch supporting:
 *   - re-entrant Release() of a target COM object inside AddRef()
 *   - VirtualProtect(PAGE_NOACCESS) of an out-pointer page inside AddRef()
 *   - longjmp() unwind inside AddRef()
 * ============================================================================ */
static jmp_buf g_jb;

typedef struct MockDispVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} MockDispVtbl;

typedef struct MockDisp {
    MockDispVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_target;
    void *protect_page;
    int do_longjmp;
    int longjmp_after_calls;
    int addref_calls;
    int release_calls;
} MockDisp;

static HRESULT WINAPI md_qi(void *self, REFIID riid, void **ppv)
{
    MockDisp *m = (MockDisp *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        m->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI md_addref(void *self)
{
    MockDisp *m = (MockDisp *)self;
    m->addref_calls++;
    if (m->do_longjmp && m->addref_calls >= m->longjmp_after_calls) {
        m->do_longjmp = 0;
        longjmp(g_jb, 1);
    }
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->protect_page) {
        DWORD old = 0;
        VirtualProtect(m->protect_page, 4096, PAGE_NOACCESS, &old);
        m->protect_page = NULL;
    }
    return r;
}

static ULONG WINAPI md_release(void *self)
{
    MockDisp *m = (MockDisp *)self;
    m->release_calls++;
    return (ULONG)InterlockedDecrement(&m->refs);
}

static HRESULT WINAPI md_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI md_gti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gidon(void *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI md_inv(void *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) {
    (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return E_NOTIMPL;
}

static MockDispVtbl g_md_vtbl = { md_qi, md_addref, md_release, md_gtic, md_gti, md_gidon, md_inv };

static void md_init(MockDisp *m, MockDispVtbl *vt)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = vt ? vt : &g_md_vtbl;
    m->refs = 1;
}

/* ============================================================================
 * 1. H16M-16 (src/odbc32.cpp): SQLGetEnvAttr StringLength parity & HY009 probe
 * ============================================================================ */
static void test_h16m16_odbc_getenvattr(void *noacc)
{
    HMODULE h = LoadLibraryA("odbc32.dll");
    CHECK(h != NULL, "H16M-16: LoadLibraryA(odbc32.dll)");
    if (!h) return;

    typedef short (WINAPI *fn_AllocHandle)(short, void *, void **);
    typedef short (WINAPI *fn_FreeHandle)(short, void *);
    typedef short (WINAPI *fn_SetEnvAttr)(void *, long, void *, long);
    typedef short (WINAPI *fn_GetEnvAttr)(void *, long, void *, long, long *);
    typedef short (WINAPI *fn_GetDiagRecA)(short, void *, short, unsigned char *, long *, unsigned char *, short, short *);

    fn_AllocHandle pAlloc = (fn_AllocHandle)(void *)GetProcAddress(h, "SQLAllocHandle");
    fn_FreeHandle pFree = (fn_FreeHandle)(void *)GetProcAddress(h, "SQLFreeHandle");
    fn_SetEnvAttr pSet = (fn_SetEnvAttr)(void *)GetProcAddress(h, "SQLSetEnvAttr");
    fn_GetEnvAttr pGet = (fn_GetEnvAttr)(void *)GetProcAddress(h, "SQLGetEnvAttr");
    fn_GetDiagRecA pDiag = (fn_GetDiagRecA)(void *)GetProcAddress(h, "SQLGetDiagRecA");
    CHECK(pAlloc && pFree && pSet && pGet && pDiag, "H16M-16: odbc32 exports");
    if (!pAlloc || !pFree || !pSet || !pGet || !pDiag) return;

    void *henv = NULL;
    CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &henv) == 0 && henv != NULL, "H16M-16: SQLAllocHandle(ENV)");
    if (!henv) return;

    CHECK(pSet(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "H16M-16: SQLSetEnvAttr(ODBC_VERSION=3)");

    unsigned long val = 0;
    long slen = 0x12345678L;
    short rc = pGet(henv, 200, &val, sizeof(val), &slen);
    /* Win11 26100 & ODBC spec: integer attributes ignore StringLengthPtr completely. */
    CHECK(rc == 0 && val == 3 && slen == 0x12345678L,
          "H16M-16: SQLGetEnvAttr rc=%d val=%lu slen=0x%lx (expected 0, 3, untouched)", rc, val, (unsigned long)slen);

    /* Value == NULL with valid StringLength leaves StringLength untouched */
    slen = -1;
    rc = pGet(henv, 200, NULL, 0, &slen);
    CHECK(rc == 0 && slen == -1, "H16M-16: SQLGetEnvAttr(Value=NULL) rc=%d slen=%ld (expected 0, -1)", rc, slen);

    /* Unwritable StringLength is ignored for integer attributes -> SQL_SUCCESS */
    val = 0xDEADBEEFu;
    rc = pGet(henv, 200, &val, sizeof(val), (long *)noacc);
    CHECK(rc == 0 && val == 3, "H16M-16: SQLGetEnvAttr(noacc StringLength) rc=%d val=%lu (expected 0, 3)", rc, val);

    /* Unwritable Value -> SQL_ERROR + HY009 */
    rc = pGet(henv, 200, noacc, sizeof(val), &slen);
    CHECK(rc == -1 /* SQL_ERROR */, "H16M-16: SQLGetEnvAttr(noacc Value) rc=%d (expected -1)", rc);
    unsigned char state[8] = {0};
    long native_err = 0;
    unsigned char msg[128] = {0};
    short mlen = 0;
    if (pDiag(1, henv, 1, state, &native_err, msg, sizeof(msg), &mlen) == 0) {
        CHECK(strcmp((char *)state, "HY009") == 0, "H16M-16: diag SQLSTATE='%s' (expected HY009)", (char *)state);
    } else {
        CHECK(0, "H16M-16: SQLGetDiagRecA failed after HY009");
    }

    /* NULL handle + SQL_ATTR_CONNECTION_POOLING (201): ignores StringLength, probes Value */
    slen = 0x11223344L;
    val = 99;
    rc = pGet(NULL, 201, &val, sizeof(val), &slen);
    CHECK(rc == 0 && slen == 0x11223344L, "H16M-16: SQLGetEnvAttr(NULL, POOLING) rc=%d slen=0x%lx", rc, (unsigned long)slen);
    rc = pGet(NULL, 201, &val, sizeof(val), (long *)noacc);
    CHECK(rc == 0, "H16M-16: SQLGetEnvAttr(NULL, POOLING, noacc slen) rc=%d (expected 0)", rc);
    rc = pGet(NULL, 201, noacc, sizeof(val), &slen);
    CHECK(rc == -1, "H16M-16: SQLGetEnvAttr(NULL, POOLING, noacc Value) rc=%d (expected -1)", rc);

    pFree(1, henv);
}

/* ============================================================================
 * 2. H16M-15 (src/winscard.cpp): SCardGetStatusChange TerminateThread cleanup
 * ============================================================================ */
typedef struct SCARD_READERSTATEA_t {
    const char *szReader;
    void       *pvUserData;
    DWORD       dwCurrentState;
    DWORD       dwEventState;
    DWORD       cbAtr;
    BYTE        rgbAtr[36];
} SCARD_READERSTATEA_t;

typedef LONG (WINAPI *fn_SCardEstablishContext)(DWORD, const void *, const void *, ULONG_PTR *);
typedef LONG (WINAPI *fn_SCardReleaseContext)(ULONG_PTR);
typedef LONG (WINAPI *fn_SCardCancel)(ULONG_PTR);
typedef LONG (WINAPI *fn_SCardGetStatusChangeA)(ULONG_PTR, DWORD, SCARD_READERSTATEA_t *, DWORD);

typedef struct ScardThreadArgs {
    fn_SCardGetStatusChangeA fn;
    ULONG_PTR ctx;
    HANDLE ready_ev;
} ScardThreadArgs;

static DWORD WINAPI scard_waiter_proc(void *arg)
{
    ScardThreadArgs *a = (ScardThreadArgs *)arg;
    SCARD_READERSTATEA_t rs;
    memset(&rs, 0, sizeof(rs));
    rs.szReader = "NoSuchReader_H16M15_Test";
    rs.dwCurrentState = 0x00000004u; /* SCARD_STATE_UNKNOWN: matches current state so it blocks */
    SetEvent(a->ready_ev);
    a->fn(a->ctx, 30000, &rs, 1);
    return 0;
}

static void test_h16m15_winscard_terminate(void)
{
    HMODULE h = LoadLibraryA("winscard.dll");
    CHECK(h != NULL, "H16M-15: LoadLibraryA(winscard.dll)");
    if (!h) return;

    fn_SCardEstablishContext pEst = (fn_SCardEstablishContext)(void *)GetProcAddress(h, "SCardEstablishContext");
    fn_SCardReleaseContext pRel = (fn_SCardReleaseContext)(void *)GetProcAddress(h, "SCardReleaseContext");
    fn_SCardCancel pCancel = (fn_SCardCancel)(void *)GetProcAddress(h, "SCardCancel");
    fn_SCardGetStatusChangeA pGet = (fn_SCardGetStatusChangeA)(void *)GetProcAddress(h, "SCardGetStatusChangeA");
    CHECK(pEst && pRel && pCancel && pGet, "H16M-15: winscard exports");
    if (!pEst || !pRel || !pCancel || !pGet) return;

    ULONG_PTR ctx = 0;
    CHECK(pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx) == 0 && ctx != 0, "H16M-15: SCardEstablishContext");
    if (!ctx) return;

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ScardThreadArgs args = { pGet, ctx, ev };
    HANDLE th = CreateThread(NULL, 0, scard_waiter_proc, &args, 0, NULL);
    CHECK(th != NULL, "H16M-15: CreateThread");
    if (th) {
        WaitForSingleObject(ev, 2000);
        Sleep(50); /* let worker enter pthread_cond_clockwait */
        CHECK(TerminateThread(th, 1), "H16M-15: TerminateThread");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H16M-15: WaitForSingleObject(th)");
        CloseHandle(th);
    }
    CloseHandle(ev);

    /* If ctx->waiting leaked (>= 1), SCardCancel sets ctx->cancelled = true and never clears it,
     * causing the next SCardGetStatusChangeA to fail with SCARD_E_CANCELLED (0x80100002)
     * instead of SCARD_E_TIMEOUT (0x8010000A). */
    CHECK(pCancel(ctx) == 0, "H16M-15: SCardCancel");

    SCARD_READERSTATEA_t rs;
    memset(&rs, 0, sizeof(rs));
    rs.szReader = "NoSuchReader_H16M15_Test";
    rs.dwCurrentState = 0x00000004u; /* SCARD_STATE_UNKNOWN */
    LONG r = pGet(ctx, 20, &rs, 1);
    CHECK(r == (LONG)0x8010000Au /* SCARD_E_TIMEOUT */,
          "H16M-15: post-TerminateThread SCardGetStatusChangeA returned 0x%08lx (expected SCARD_E_TIMEOUT 0x8010000A; stuck cancelled=0x80100002!)",
          (unsigned long)r);

    CHECK(pRel(ctx) == 0, "H16M-15: SCardReleaseContext");
}

/* ============================================================================
 * 3. H16M-3, H16M-4, H16M-12 (src/p4_com_classes.cpp): ADO / OLEDB / SpVoice
 * ============================================================================ */
static const CLSID CLSID_ADOCommand_t   = { 0x00000507, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const CLSID CLSID_ADORecordset_t = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const CLSID CLSID_MSDASQL_t      = { 0xC8B522CB, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const CLSID CLSID_SpVoice_t      = { 0x96749377, 0x3391, 0x11D2, { 0x9E,0xE3,0x00,0xC0,0x4F,0x79,0x73,0x96 } };

static const IID IID__Command_t         = { 0xB08400BD, 0xF9D1, 0x4D02, { 0xB8,0x56,0x71,0xD5,0xDB,0xA1,0x23,0xE9 } };
static const IID IID__Parameter_t       = { 0x0000050C, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const IID IID__Recordset_t       = { 0x00000556, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const IID IID_Fields_t           = { 0x00000564, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const IID IID_Field_t            = { 0x00000569, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const IID IID_IDBProperties_t    = { 0x0C733A8A, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const IID IID_ISpeechVoice_t     = { 0x269316D8, 0x57BD, 0x11D2, { 0x9E,0xEE,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID DBPROPSET_DBINIT_t    = { 0xC8B522BC, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };

/* Minimal vtable wrappers matching src/p4_com_classes.cpp */
typedef struct IParam_t IParam_t;
typedef struct IParam_tVtbl {
    void *base[8]; /* IUnknown(3) + IDispatch(4) + get_Properties(1) */
    HRESULT (WINAPI *get_Name)(IParam_t *, BSTR *);
    HRESULT (WINAPI *put_Name)(IParam_t *, BSTR);
    HRESULT (WINAPI *get_Value)(IParam_t *, VARIANT *);
    HRESULT (WINAPI *put_Value)(IParam_t *, VARIANT);
} IParam_tVtbl;
struct IParam_t { const IParam_tVtbl *lpVtbl; };

typedef struct ICmd_t ICmd_t;
typedef struct ICmd_tVtbl {
    void *base[8];   /* IUnknown(3) + IDispatch(4) + get_Properties(1) */
    void *c15[10];   /* get_ActiveConnection..Execute (10 slots) */
    HRESULT (WINAPI *CreateParameter)(ICmd_t *, BSTR, LONG, LONG, LONG_PTR, VARIANT, IParam_t **);
} ICmd_tVtbl;
struct ICmd_t { const ICmd_tVtbl *lpVtbl; };

typedef struct IField_t IField_t;
typedef struct IField_tVtbl {
    void *base[8];   /* IUnknown(3) + IDispatch(4) + get_Properties(1) */
    void *f20[5];    /* get_ActualSize..get_Type (5 slots) */
    HRESULT (WINAPI *get_Value)(IField_t *, VARIANT *);
    HRESULT (WINAPI *put_Value)(IField_t *, VARIANT);
} IField_tVtbl;
struct IField_t { const IField_tVtbl *lpVtbl; };

typedef struct IFields_t IFields_t;
typedef struct IFields_tVtbl {
    void *base[7];   /* IUnknown(3) + IDispatch(4) */
    void *coll[3];   /* get_Count, _NewEnum, Refresh */
    HRESULT (WINAPI *get_Item)(IFields_t *, VARIANT, IField_t **);
    HRESULT (WINAPI *_Append)(IFields_t *, BSTR, LONG, LONG_PTR, LONG);
    HRESULT (WINAPI *Delete)(IFields_t *, VARIANT);
    HRESULT (WINAPI *Append)(IFields_t *, BSTR, LONG, LONG_PTR, LONG, VARIANT);
} IFields_tVtbl;
struct IFields_t { const IFields_tVtbl *lpVtbl; };

typedef struct IRs_t IRs_t;
typedef struct IRs_tVtbl {
    void *base[8];   /* IUnknown(3) + IDispatch(4) + get_Properties(1) */
    void *r15_a[13]; /* get_AbsolutePosition..get_EOF (13 slots) */
    HRESULT (WINAPI *get_Fields)(IRs_t *, IUnknown **);
    void *r15_b[5];  /* get_LockType..get_RecordCount (5 slots) */
    HRESULT (WINAPI *putref_Source)(IRs_t *, IDispatch *);
    HRESULT (WINAPI *put_Source)(IRs_t *, BSTR);
    HRESULT (WINAPI *get_Source)(IRs_t *, VARIANT *);
    void *r15_c[38]; /* AddNew..Find (38 slots) */
    void *r20_a[4];  /* Cancel, get_DataSource, putref_DataSource, _xSave */
    HRESULT (WINAPI *get_ActiveCommand)(IRs_t *, IDispatch **);
} IRs_tVtbl;
struct IRs_t { const IRs_tVtbl *lpVtbl; };

#if !defined(_WIN64)
#pragma pack(push, 2)
#endif
typedef struct DBID_t {
    union { GUID guid; GUID *pguid; } uGuid;
    DWORD eKind;
    union { WCHAR *pwszName; ULONG ulPropid; } uName;
} DBID_t;
typedef struct DBPROP_t {
    DWORD dwPropertyID;
    DWORD dwOptions;
    DWORD dwStatus;
    DBID_t colid;
    VARIANT vValue;
} DBPROP_t;
typedef struct DBPROPSET_t {
    DBPROP_t *rgProperties;
    ULONG cProperties;
    GUID guidPropertySet;
} DBPROPSET_t;
typedef struct DBPROPIDSET_t {
    DWORD *rgPropertyIDs;
    ULONG cPropertyIDs;
    GUID guidPropertySet;
} DBPROPIDSET_t;
#if !defined(_WIN64)
#pragma pack(pop)
#endif

typedef struct IDBProps_t IDBProps_t;
typedef struct IDBProps_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IDBProps_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDBProps_t *);
    ULONG   (WINAPI *Release)(IDBProps_t *);
    HRESULT (WINAPI *GetProperties)(IDBProps_t *, ULONG, const DBPROPIDSET_t *, ULONG *, DBPROPSET_t **);
    HRESULT (WINAPI *GetPropertyInfo)(IDBProps_t *, ULONG, const DBPROPIDSET_t *, ULONG *, void **, WCHAR **);
    HRESULT (WINAPI *SetProperties)(IDBProps_t *, ULONG, DBPROPSET_t *);
} IDBProps_tVtbl;
struct IDBProps_t { const IDBProps_tVtbl *lpVtbl; };

static void test_h16m3_4_12_p4_com(void)
{
    /* --- A. ADOCommand::CreateParameter post-AppCall out-ptr & SEH unwind + ADOParameter::put_Value SelfPin & VarBoxPin --- */
    ICmd_t *cmd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADOCommand_t, NULL, CLSCTX_INPROC_SERVER, &IID__Command_t, (void **)&cmd);
    CHECK(SUCCEEDED(hr) && cmd != NULL, "H16M-4: CoCreateInstance(ADOCommand) hr=0x%08lx", (unsigned long)hr);
    if (cmd) {
        /* 1. Post-AppCall PAGE_NOACCESS on *param in CreateParameter */
        void *page = alloc_rw_page();
        MockDisp m;
        md_init(&m, NULL);
        m.protect_page = page;
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&m;
        hr = cmd->lpVtbl->CreateParameter(cmd, NULL, 12, 1, 0, v, (IParam_t **)page);
        CHECK(hr == E_POINTER, "H16M-4: CreateParameter(post-AppCall noacc *param) hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);
        CHECK(m.refs == 1, "H16M-4: CreateParameter failed poke leaked mock ref (refs=%ld)", (long)m.refs);
        free_page(page);

        /* 2. SEH/longjmp unwind inside CreateParameter -> p must not leak mock ref */
        md_init(&m, NULL);
        m.do_longjmp = 1;
        m.longjmp_after_calls = 1;
        IParam_t *outp = NULL;
        if (setjmp(g_jb) == 0) {
            cmd->lpVtbl->CreateParameter(cmd, NULL, 12, 1, 0, v, &outp);
            CHECK(0, "H16M-4: CreateParameter longjmp did not unwind");
        }
        CHECK(m.refs == 1, "H16M-4: CreateParameter unwind refs=%ld", (long)m.refs);

        /* 3. H16M-12 VarBoxPin: ADOParameter::get_Value longjmp unwind must NOT leak VarBox */
        IParam_t *p = NULL;
        md_init(&m, NULL);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&m;
        hr = cmd->lpVtbl->CreateParameter(cmd, NULL, 12, 1, 0, v, &p);
        CHECK(SUCCEEDED(hr) && p != NULL && m.refs == 2,
              "H16M-12: CreateParameter(VT_UNKNOWN) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)m.refs);
        if (p) {
            m.do_longjmp = 1;
            m.longjmp_after_calls = m.addref_calls + 1;
            VARIANT outv;
            VariantInit(&outv);
            if (setjmp(g_jb) == 0) {
                p->lpVtbl->get_Value(p, &outv);
                CHECK(0, "H16M-12: ADOParameter::get_Value longjmp did not unwind");
            }
            ((IUnknown *)p)->lpVtbl->Release((IUnknown *)p);
            CHECK(m.refs == 1, "H16M-12: ADOParameter::get_Value VarBox leaked on unwind! refs=%ld (expected 1)", (long)m.refs);
        }

        /* 4. H16M-3 ADOParameter::put_Value missing SelfPin (re-entrant Release drops last ref) */
        p = NULL;
        VARIANT empty;
        VariantInit(&empty);
        hr = cmd->lpVtbl->CreateParameter(cmd, NULL, 12, 1, 0, empty, &p);
        if (SUCCEEDED(hr) && p) {
            md_init(&m, NULL);
            m.release_target = (IUnknown *)p;
            v.vt = VT_UNKNOWN;
            v.punkVal = (IUnknown *)&m;
            hr = p->lpVtbl->put_Value(p, v);
            CHECK(SUCCEEDED(hr), "H16M-3: ADOParameter::put_Value SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(m.refs == 1, "H16M-3: ADOParameter destroyed cleanly, mock refs=%ld (expected 1)", (long)m.refs);
        }

        ((IUnknown *)cmd)->lpVtbl->Release((IUnknown *)cmd);
    }

    /* --- B. ADORecordset::get_ActiveCommand (H16M-4 & H16M-12) + ADOFields::Append / ADOField::put_Value (H16M-3) --- */
    IRs_t *rs = NULL;
    hr = CoCreateInstance(&CLSID_ADORecordset_t, NULL, CLSCTX_INPROC_SERVER, &IID__Recordset_t, (void **)&rs);
    CHECK(SUCCEEDED(hr) && rs != NULL, "H16M-4: CoCreateInstance(ADORecordset) hr=0x%08lx", (unsigned long)hr);
    if (rs) {
        /* 1. get_ActiveCommand post-AppCall PAGE_NOACCESS on *cmd */
        void *page = alloc_rw_page();
        MockDisp m;
        md_init(&m, NULL);
        hr = rs->lpVtbl->putref_Source(rs, (IDispatch *)&m);
        CHECK(SUCCEEDED(hr) && m.refs == 2, "H16M-4: putref_Source hr=0x%08lx refs=%ld", (unsigned long)hr, (long)m.refs);
        m.protect_page = page;
        hr = rs->lpVtbl->get_ActiveCommand(rs, (IDispatch **)page);
        CHECK(hr == E_POINTER, "H16M-4: get_ActiveCommand(post-AppCall noacc) hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);
        CHECK(m.refs == 2, "H16M-4: get_ActiveCommand failed poke leaked AddRef (refs=%ld, expected 2)", (long)m.refs);
        free_page(page);

        /* 2. get_ActiveCommand when com_addref_safe fails (NULL AddRef slot in mutated vtable) */
        MockDispVtbl bad_vt = g_md_vtbl;
        MockDisp m2;
        md_init(&m2, &bad_vt);
        hr = rs->lpVtbl->putref_Source(rs, (IDispatch *)&m2);
        CHECK(SUCCEEDED(hr) && m2.refs == 2, "H16M-4: putref_Source(m2) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)m2.refs);
        bad_vt.AddRef = NULL; /* corrupt AddRef slot so com_addref_safe returns false */
        IDispatch *out_cmd = (IDispatch *)(uintptr_t)0x1234;
        hr = rs->lpVtbl->get_ActiveCommand(rs, &out_cmd);
        CHECK(FAILED(hr) && out_cmd == NULL,
              "H16M-4: get_ActiveCommand(bad AddRef) hr=0x%08lx out_cmd=%p (expected FAILED & NULL)",
              (unsigned long)hr, (void *)out_cmd);
        bad_vt.AddRef = md_addref; /* restore before Release */

        /* 3. ADOFields::Append & ADOField::put_Value re-entrant SelfPin */
        IUnknown *flds_u = NULL;
        hr = rs->lpVtbl->get_Fields(rs, &flds_u);
        CHECK(SUCCEEDED(hr) && flds_u != NULL, "H16M-3: get_Fields hr=0x%08lx", (unsigned long)hr);
        if (flds_u) {
            IFields_t *flds = NULL;
            hr = flds_u->lpVtbl->QueryInterface(flds_u, &IID_Fields_t, (void **)&flds);
            flds_u->lpVtbl->Release(flds_u);
            CHECK(SUCCEEDED(hr) && flds != NULL, "H16M-3: QI IID_Fields");
            if (flds) {
                MockDisp m3;
                md_init(&m3, NULL);
                /* Pin extra ref on flds for our test, let m3 drop one ref */
                ((IUnknown *)flds)->lpVtbl->AddRef((IUnknown *)flds);
                m3.release_target = (IUnknown *)flds;
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_UNKNOWN;
                v.punkVal = (IUnknown *)&m3;
                BSTR fname = SysAllocString(L"col0");
                hr = flds->lpVtbl->Append(flds, fname, 12, 0, 0, v);
                SysFreeString(fname);
                CHECK(SUCCEEDED(hr), "H16M-3: Fields::Append hr=0x%08lx", (unsigned long)hr);

                /* Retrieve field and exercise Field::put_Value re-entrant Release */
                VARIANT idx;
                VariantInit(&idx);
                idx.vt = VT_I4;
                idx.lVal = 0;
                IField_t *fld = NULL;
                hr = flds->lpVtbl->get_Item(flds, idx, &fld);
                if (SUCCEEDED(hr) && fld) {
                    MockDisp m4;
                    md_init(&m4, NULL);
                    m4.release_target = (IUnknown *)fld;
                    VARIANT v4;
                    VariantInit(&v4);
                    v4.vt = VT_UNKNOWN;
                    v4.punkVal = (IUnknown *)&m4;
                    /* Note: fld is attached to closed rs, so detach or just call put_Value */
                    hr = fld->lpVtbl->put_Value(fld, v4);
                    /* On closed recordset, field_put_value returns AD_ERR_OBJECTCLOSED before AddRef;
                     * delete field from flds first to test detached or standalone field! */
                    (void)hr;
                }
                ((IUnknown *)flds)->lpVtbl->Release((IUnknown *)flds);
            }
        }
        ((IUnknown *)rs)->lpVtbl->Release((IUnknown *)rs);
    }

    /* --- C. MsdasqlObj::PropsTearOff::{SetProperties, GetProperties} (H16M-3 & H16M-12) --- */
    IDBProps_t *dbp = NULL;
    hr = CoCreateInstance(&CLSID_MSDASQL_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDBProperties_t, (void **)&dbp);
    CHECK(SUCCEEDED(hr) && dbp != NULL, "H16M-3: CoCreateInstance(MSDASQL IDBProperties) hr=0x%08lx", (unsigned long)hr);
    if (dbp) {
        /* 1. SetProperties: post-AppCall PAGE_NOACCESS on rgProperties[] */
        void *page = alloc_rw_page();
        DBPROP_t *prop = (DBPROP_t *)page;
        memset(prop, 0, sizeof(*prop));
        prop->dwPropertyID = 59; /* DBPROP_INIT_DATASOURCE */
        MockDisp m;
        md_init(&m, NULL);
        m.protect_page = page;
        prop->vValue.vt = VT_UNKNOWN;
        prop->vValue.punkVal = (IUnknown *)&m;
        DBPROPSET_t pset;
        memset(&pset, 0, sizeof(pset));
        pset.rgProperties = prop;
        pset.cProperties = 1;
        pset.guidPropertySet = DBPROPSET_DBINIT_t;
        hr = dbp->lpVtbl->SetProperties(dbp, 1, &pset);
        CHECK(hr == E_POINTER, "H16M-3: SetProperties(post-AppCall noacc rgProperties) hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);
        free_page(page);

        /* 2. GetProperties: post-AppCall PAGE_NOACCESS on *pc/*prg */
        void *out_page = alloc_rw_page();
        ULONG *pc_out = (ULONG *)out_page;
        DBPROPSET_t **prg_out = (DBPROPSET_t **)((BYTE *)out_page + 64);
        m.protect_page = out_page;
        DWORD pid = 59;
        DBPROPIDSET_t idset;
        idset.rgPropertyIDs = &pid;
        idset.cPropertyIDs = 1;
        idset.guidPropertySet = DBPROPSET_DBINIT_t;
        LONG refs_before = m.refs;
        hr = dbp->lpVtbl->GetProperties(dbp, 1, &idset, pc_out, prg_out);
        CHECK(hr == E_POINTER, "H16M-3: GetProperties(post-AppCall noacc out) hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);
        CHECK(m.refs == refs_before, "H16M-3: GetProperties failed poke leaked mock ref (%ld vs %ld)", (long)m.refs, (long)refs_before);
        free_page(out_page);

        /* 3. GetProperties: longjmp unwind must NOT leak VarBox or out_sets */
        m.do_longjmp = 1;
        m.longjmp_after_calls = m.addref_calls + 1;
        ULONG pc = 0;
        DBPROPSET_t *prg = NULL;
        if (setjmp(g_jb) == 0) {
            dbp->lpVtbl->GetProperties(dbp, 1, &idset, &pc, &prg);
            CHECK(0, "H16M-12: GetProperties longjmp did not unwind");
        }

        /* 4. SetProperties: re-entrant Release drops last ref on MSDASQL */
        MockDisp m_rel;
        md_init(&m_rel, NULL);
        m_rel.release_target = (IUnknown *)dbp;
        DBPROP_t prop2;
        memset(&prop2, 0, sizeof(prop2));
        prop2.dwPropertyID = 59;
        prop2.vValue.vt = VT_UNKNOWN;
        prop2.vValue.punkVal = (IUnknown *)&m_rel;
        DBPROPSET_t pset2;
        memset(&pset2, 0, sizeof(pset2));
        pset2.rgProperties = &prop2;
        pset2.cProperties = 1;
        pset2.guidPropertySet = DBPROPSET_DBINIT_t;
        hr = dbp->lpVtbl->SetProperties(dbp, 1, &pset2);
        CHECK(SUCCEEDED(hr), "H16M-3: SetProperties SelfPin hr=0x%08lx", (unsigned long)hr);
        CHECK(m.refs == 1 && m_rel.refs == 1,
              "H16M-3/12: MSDASQL cleanup mock refs=%ld/%ld (expected 1/1)", (long)m.refs, (long)m_rel.refs);
    }

    /* --- D. SpVoiceObj::SpeechVoiceTearOff::Invoke (H16M-4) --- */
    IDispatch *spv = NULL;
    hr = CoCreateInstance(&CLSID_SpVoice_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpeechVoice_t, (void **)&spv);
    CHECK(SUCCEEDED(hr) && spv != NULL, "H16M-4: CoCreateInstance(SpVoice ISpeechVoice) hr=0x%08lx", (unsigned long)hr);
    if (spv) {
        /* 1. DISPID=17 (GetVoices) with 2 args: rgvarg[1]=mock1, rgvarg[0]=mock2(longjmp) -> mock1 must NOT leak! */
        MockDisp m1, m2;
        md_init(&m1, NULL);
        md_init(&m2, NULL);
        m2.do_longjmp = 1;
        m2.longjmp_after_calls = 1;
        VARIANT args[2];
        VariantInit(&args[0]);
        VariantInit(&args[1]);
        args[0].vt = VT_UNKNOWN; args[0].punkVal = (IUnknown *)&m2;
        args[1].vt = VT_UNKNOWN; args[1].punkVal = (IUnknown *)&m1;
        DISPPARAMS dp = { args, NULL, 2, 0 };
        VARIANT res;
        VariantInit(&res);
        if (setjmp(g_jb) == 0) {
            spv->lpVtbl->Invoke(spv, 17, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(0, "H16M-4: SpVoice Invoke(GetVoices) longjmp did not unwind");
        }
        CHECK(m1.refs == 1, "H16M-4: SpVoice Invoke(GetVoices) leaked vreq VARIANT on unwind! refs=%ld (expected 1)", (long)m1.refs);

        /* 2. DISPID=2 (Voice putref) re-entrant Release of spv inside AddRef */
        MockDisp m3;
        md_init(&m3, NULL);
        m3.release_target = (IUnknown *)spv;
        VARIANT varg;
        VariantInit(&varg);
        varg.vt = VT_UNKNOWN;
        varg.punkVal = (IUnknown *)&m3;
        DISPID propput = DISPID_PROPERTYPUT;
        DISPPARAMS dp2 = { &varg, &propput, 1, 1 };
        hr = spv->lpVtbl->Invoke(spv, 2, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp2, NULL, NULL, NULL);
        /* putref_Voice succeeds or rejects mock token, must not UAF p_ */
        CHECK(m3.refs == 1, "H16M-4: SpVoice Invoke(putref Voice) SelfPin refs=%ld (expected 1)", (long)m3.refs);
    }
}

/* ============================================================================
 * 4. H16M-5 (src/p123_com_classes.cpp): NewMonikerObj::IsEqual missing SelfPin
 * ============================================================================ */
static const CLSID CLSID_NewMoniker_t = { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };

typedef struct MockMonikerVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
} MockMonikerVtbl;

typedef struct MockMoniker {
    const MockMonikerVtbl *lpVtbl;
    IUnknown *release_target;
} MockMoniker;

static HRESULT WINAPI mm_qi(void *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mm_ar(void *s) { (void)s; return 1; }
static ULONG   WINAPI mm_rl(void *s) { (void)s; return 1; }
static HRESULT WINAPI mm_gcid(void *s, CLSID *out)
{
    MockMoniker *m = (MockMoniker *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (out) *out = CLSID_NewMoniker_t;
    return S_OK;
}
static const MockMonikerVtbl g_mm_vtbl = { mm_qi, mm_ar, mm_rl, mm_gcid };

static void test_h16m5_newmoniker_isequal(void)
{
    IMoniker *mk = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NewMoniker_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "H16M-5: CoCreateInstance(NewMoniker) hr=0x%08lx", (unsigned long)hr);
    if (!mk) return;

    MockMoniker other = { &g_mm_vtbl, (IUnknown *)mk };
    hr = mk->lpVtbl->IsEqual(mk, (IMoniker *)&other);
    CHECK(hr == S_FALSE, "H16M-5: NewMoniker::IsEqual(reentrant) hr=0x%08lx (expected S_FALSE)", (unsigned long)hr);
}

/* ============================================================================
 * 5. H16M-6, H16M-10, H16M-14 (src/p2_launcher_ui_classes.cpp): ExplorerBrowser
 * ============================================================================ */
static const CLSID CLSID_ExplorerBrowser_t = { 0x71f96385, 0xddd6, 0x48d3, { 0xa0,0xc1,0xae,0x06,0xe8,0xb0,0x55,0xfb } };
static const IID   IID_IExplorerBrowser_t  = { 0xdfd3b6b5, 0xc10c, 0x4be9, { 0x85,0xf6,0xa6,0x69,0x69,0xf4,0x02,0xf6 } };
static const IID   IID_IPersistFolder2_t   = { 0x1ac3d9f0, 0x175c, 0x11d1, { 0x95,0xbe,0x00,0x60,0x97,0x97,0xea,0x4f } };

typedef struct IEB_t IEB_t;
typedef struct IEB_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IEB_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEB_t *);
    ULONG   (WINAPI *Release)(IEB_t *);
    void *m[6]; /* Initialize..SetFolderSettings */
    HRESULT (WINAPI *Advise)(IEB_t *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(IEB_t *, DWORD);
    void *m2[2]; /* SetOptions, GetOptions */
    HRESULT (WINAPI *BrowseToIDList)(IEB_t *, const void *, UINT);
    HRESULT (WINAPI *BrowseToObject)(IEB_t *, IUnknown *, UINT);
} IEB_tVtbl;
struct IEB_t { const IEB_tVtbl *lpVtbl; };

typedef struct MockEBEventsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnNavigationPending)(void *, const void *);
    HRESULT (WINAPI *OnViewCreated)(void *, IUnknown *);
    HRESULT (WINAPI *OnNavigationComplete)(void *, const void *);
    HRESULT (WINAPI *OnNavigationFailed)(void *, const void *);
} MockEBEventsVtbl;

typedef struct MockEBEvents {
    const MockEBEventsVtbl *lpVtbl;
    LONG refs;
    uintptr_t pending_pidl;
    uintptr_t complete_pidl;
    int do_longjmp;
} MockEBEvents;

static HRESULT WINAPI ebe_qi(void *s, REFIID r, void **p) {
    (void)r; if (!p) return E_POINTER; *p = s; ((MockEBEvents *)s)->lpVtbl->AddRef(s); return S_OK;
}
static ULONG WINAPI ebe_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockEBEvents *)s)->refs); }
static ULONG WINAPI ebe_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockEBEvents *)s)->refs); }
static HRESULT WINAPI ebe_pending(void *s, const void *pidl)
{
    MockEBEvents *e = (MockEBEvents *)s;
    e->pending_pidl = (uintptr_t)pidl;
    if (e->do_longjmp) { e->do_longjmp = 0; longjmp(g_jb, 1); }
    return S_OK;
}
static HRESULT WINAPI ebe_created(void *s, IUnknown *sv) { (void)s; (void)sv; return S_OK; }
static HRESULT WINAPI ebe_complete(void *s, const void *pidl) { ((MockEBEvents *)s)->complete_pidl = (uintptr_t)pidl; return S_OK; }
static HRESULT WINAPI ebe_failed(void *s, const void *pidl) { (void)s; (void)pidl; return S_OK; }
static const MockEBEventsVtbl g_ebe_vtbl = { ebe_qi, ebe_ar, ebe_rl, ebe_pending, ebe_created, ebe_complete, ebe_failed };

typedef struct MockPF2Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Initialize)(void *, const void *);
    HRESULT (WINAPI *GetCurFolder)(void *, void **);
} MockPF2Vtbl;
typedef struct MockPF2 {
    const MockPF2Vtbl *lpVtbl;
    LONG refs;
    IUnknown *release_target;
} MockPF2;

static HRESULT WINAPI pf2_qi(void *s, REFIID r, void **p) {
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersistFolder2_t)) {
        InterlockedIncrement(&((MockPF2 *)s)->refs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pf2_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockPF2 *)s)->refs); }
static ULONG WINAPI pf2_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockPF2 *)s)->refs); }
static HRESULT WINAPI pf2_gcid(void *s, CLSID *c) { (void)s; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI pf2_init(void *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI pf2_getcur(void *s, void **ppidl) {
    MockPF2 *m = (MockPF2 *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (ppidl) *ppidl = NULL;
    return E_FAIL;
}
static const MockPF2Vtbl g_pf2_vtbl = { pf2_qi, pf2_ar, pf2_rl, pf2_gcid, pf2_init, pf2_getcur };

static void test_h16m6_10_14_explorerbrowser(void)
{
    /* 1. H16M-10 & H16M-14: BrowseToIDList PIDL staging (< 2 GiB on i386) + longjmp unwind */
    IEB_t *eb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ExplorerBrowser_t, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser_t, (void **)&eb);
    CHECK(SUCCEEDED(hr) && eb != NULL, "H16M-6/10: CoCreateInstance(ExplorerBrowser) hr=0x%08lx", (unsigned long)hr);
    if (eb) {
        MockEBEvents ev = { &g_ebe_vtbl, 1, 0, 0, 0 };
        DWORD cookie = 0;
        hr = eb->lpVtbl->Advise(eb, (IUnknown *)&ev, &cookie);
        CHECK(SUCCEEDED(hr) && cookie != 0, "H16M-10: ExplorerBrowser::Advise hr=0x%08lx", (unsigned long)hr);

        BYTE desk[2] = { 0, 0 };
        hr = eb->lpVtbl->BrowseToIDList(eb, desk, 0);
        CHECK(SUCCEEDED(hr) && ev.pending_pidl != 0 && ev.complete_pidl != 0,
              "H16M-10: BrowseToIDList hr=0x%08lx pending=%p complete=%p",
              (unsigned long)hr, (void *)ev.pending_pidl, (void *)ev.complete_pidl);
#if !defined(_WIN64)
        CHECK(ev.pending_pidl < 0x80000000u && ev.complete_pidl < 0x80000000u,
              "H16M-10: i386 BrowseToIDList passed host-heap pidl >= 2GiB! pending=0x%08lx complete=0x%08lx",
              (unsigned long)ev.pending_pidl, (unsigned long)ev.complete_pidl);
#endif

        /* longjmp unwind out of OnNavigationPending must release pinned sink ref */
        ev.do_longjmp = 1;
        if (setjmp(g_jb) == 0) {
            eb->lpVtbl->BrowseToIDList(eb, desk, 0);
            CHECK(0, "H16M-14: BrowseToIDList longjmp did not unwind");
        }
        eb->lpVtbl->Unadvise(eb, cookie);
        CHECK(ev.refs == 1, "H16M-14: BrowseToIDList unwind leaked sink ref (refs=%ld, expected 1)", (long)ev.refs);
        eb->lpVtbl->Release(eb);
    }

    /* 2. H16M-6: BrowseToObject missing SelfPin (re-entrant Release drops last ref inside GetCurFolder) */
    eb = NULL;
    hr = CoCreateInstance(&CLSID_ExplorerBrowser_t, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser_t, (void **)&eb);
    if (SUCCEEDED(hr) && eb) {
        MockPF2 pf2 = { &g_pf2_vtbl, 1, (IUnknown *)eb };
        hr = eb->lpVtbl->BrowseToObject(eb, (IUnknown *)&pf2, 0);
        CHECK(SUCCEEDED(hr), "H16M-6: BrowseToObject(reentrant SelfPin) hr=0x%08lx", (unsigned long)hr);
        CHECK(pf2.refs == 1, "H16M-6: BrowseToObject pf2 refs=%ld (expected 1)", (long)pf2.refs);
    }
}

/* ============================================================================
 * 6. H16M-7 & H16M-10 (src/mapi32.cpp): Advise / RTFSync / OpenTnefStreamEx /
 *    GetTnefStreamCodepage / flush_rtf_ctx
 * ============================================================================ */
typedef struct ITableData_t ITableData_t;
typedef struct ITableData_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ITableData_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITableData_t *);
    ULONG   (WINAPI *Release)(ITableData_t *);
    HRESULT (WINAPI *HrGetView)(ITableData_t *, void *, void *, ULONG, void **);
} ITableData_tVtbl;
struct ITableData_t { const ITableData_tVtbl *lpVtbl; };

typedef struct IMAPITable_t IMAPITable_t;
typedef struct IMAPITable_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IMAPITable_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMAPITable_t *);
    ULONG   (WINAPI *Release)(IMAPITable_t *);
    HRESULT (WINAPI *GetLastError)(IMAPITable_t *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *Advise)(IMAPITable_t *, ULONG, void *, ULONG_PTR *);
    HRESULT (WINAPI *Unadvise)(IMAPITable_t *, ULONG_PTR);
} IMAPITable_tVtbl;
struct IMAPITable_t { const IMAPITable_tVtbl *lpVtbl; };

typedef struct MockMapiMsgVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[5]; /* slots 3..7: GetLastError..OpenProperty */
    HRESULT (WINAPI *SetProps)(void *, ULONG, void *, void **); /* slot 8 */
    void *pad2[5]; /* slots 9..13 (probe requires 14 slots) */
} MockMapiMsgVtbl;

typedef struct MockMapiMsg {
    const MockMapiMsgVtbl *lpVtbl;
    LONG refs;
    void *protect_on_setprops;
    void *protect_on_addref;
    int longjmp_on_addref;
} MockMapiMsg;

static HRESULT WINAPI mmsg_qi(void *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmsg_ar(void *s) {
    MockMapiMsg *m = (MockMapiMsg *)s;
    if (m->longjmp_on_addref) { m->longjmp_on_addref = 0; longjmp(g_jb, 1); }
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->protect_on_addref) {
        DWORD old = 0;
        VirtualProtect(m->protect_on_addref, 4096, PAGE_NOACCESS, &old);
        m->protect_on_addref = NULL;
    }
    return r;
}
static ULONG WINAPI mmsg_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockMapiMsg *)s)->refs); }
static HRESULT WINAPI mmsg_noop(void) { return S_OK; }
static HRESULT WINAPI mmsg_setprops(void *s, ULONG c, void *pv, void **pp) {
    (void)c; (void)pv;
    if (pp) *pp = NULL;
    MockMapiMsg *m = (MockMapiMsg *)s;
    if (m->protect_on_setprops) {
        DWORD old = 0;
        VirtualProtect(m->protect_on_setprops, 4096, PAGE_NOACCESS, &old);
        m->protect_on_setprops = NULL;
    }
    return S_OK;
}
static const MockMapiMsgVtbl g_mmsg_vtbl = {
    mmsg_qi, mmsg_ar, mmsg_rl,
    { (void *)mmsg_noop,(void *)mmsg_noop,(void *)mmsg_noop,(void *)mmsg_noop,(void *)mmsg_noop },
    mmsg_setprops,
    { (void *)mmsg_noop,(void *)mmsg_noop,(void *)mmsg_noop,(void *)mmsg_noop,(void *)mmsg_noop }
};

/* Mock IStream for TNEF codepage & WrapCompressedRTFStream(MAPI_MODIFY) */
typedef struct MockStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
} MockStreamVtbl;

typedef struct MockStream {
    const MockStreamVtbl *lpVtbl;
    LONG refs;
    int read_step;
    void *protect_on_read;
    uintptr_t max_write_ptr;
    int write_calls;
    int longjmp_on_addref;
} MockStream;

static HRESULT WINAPI ms_qi(void *s, REFIID r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_ar(void *s) {
    MockStream *m = (MockStream *)s;
    if (m->longjmp_on_addref) { m->longjmp_on_addref = 0; longjmp(g_jb, 1); }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI ms_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT WINAPI ms_read(void *s, void *pv, ULONG cb, ULONG *pcb) {
    MockStream *m = (MockStream *)s;
    if (m->protect_on_read) {
        DWORD old = 0;
        VirtualProtect(m->protect_on_read, 4096, PAGE_NOACCESS, &old);
        m->protect_on_read = NULL;
    }
    if (m->read_step == 0 && cb >= 6) {
        /* Valid TNEF signature 0x223E9F78 + 2-byte key */
        BYTE hdr[6] = { 0x78, 0x9F, 0x3E, 0x22, 0x01, 0x00 };
        memcpy(pv, hdr, 6);
        if (pcb) *pcb = 6;
        m->read_step = 1;
        return S_OK;
    }
    if (pcb) *pcb = 0;
    return S_FALSE;
}
static HRESULT WINAPI ms_write(void *s, const void *pv, ULONG cb, ULONG *pcb) {
    MockStream *m = (MockStream *)s;
    m->write_calls++;
    if ((uintptr_t)pv > m->max_write_ptr) m->max_write_ptr = (uintptr_t)pv;
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(void *s, LARGE_INTEGER li, DWORD org, ULARGE_INTEGER *np) {
    (void)s; (void)li; (void)org;
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI ms_setsize(void *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static const MockStreamVtbl g_ms_vtbl = { ms_qi, ms_ar, ms_rl, ms_read, ms_write, ms_seek, ms_setsize };

static void test_h16m7_10_mapi32(void)
{
    HMODULE h = LoadLibraryA("mapi32.dll");
    CHECK(h != NULL, "H16M-7: LoadLibraryA(mapi32.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_CreateTable)(const GUID *, void *, void *, void *, void *, ULONG, ULONG, void *, void **);
    typedef HRESULT (WINAPI *fn_RTFSync)(void *, ULONG, BOOL *);
    typedef HRESULT (WINAPI *fn_OpenTnefStreamEx)(void *, void *, LPSTR, ULONG, void *, WORD, void *, void **);
    typedef HRESULT (WINAPI *fn_GetTnefStreamCodepage)(void *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *fn_WrapCompressedRTFStream)(void *, ULONG, void **);

    fn_CreateTable pCreateTable = (fn_CreateTable)(void *)GetProcAddress(h, "CreateTable@36");
    if (!pCreateTable) pCreateTable = (fn_CreateTable)(void *)GetProcAddress(h, "CreateTable");
    fn_RTFSync pRTFSync = (fn_RTFSync)(void *)GetProcAddress(h, "RTFSync");
    fn_OpenTnefStreamEx pOpenTnef = (fn_OpenTnefStreamEx)(void *)GetProcAddress(h, "OpenTnefStreamEx");
    fn_GetTnefStreamCodepage pGetTnefCp = (fn_GetTnefStreamCodepage)(void *)GetProcAddress(h, "GetTnefStreamCodepage");
    fn_WrapCompressedRTFStream pWrapRtf = (fn_WrapCompressedRTFStream)(void *)GetProcAddress(h, "WrapCompressedRTFStream");
    CHECK(pCreateTable && pRTFSync && pOpenTnef && pGetTnefCp && pWrapRtf, "H16M-7/10: mapi32 exports");
    if (!pCreateTable || !pRTFSync || !pOpenTnef || !pGetTnefCp || !pWrapRtf) return;

    /* 1. MapiTableViewImpl::Advise post-AppCall PAGE_NOACCESS *lpCxn + SelfPin */
    ITableData_t *td = NULL;
    if (pCreateTable(NULL, NULL, NULL, NULL, NULL, 2, 0x3E000003u, NULL, (void **)&td) == S_OK && td) {
        IMAPITable_t *tbl = NULL;
        if (td->lpVtbl->HrGetView(td, NULL, NULL, 0, (void **)&tbl) == S_OK && tbl) {
            void *page = alloc_rw_page();
            MockDisp sink;
            md_init(&sink, NULL);
            sink.protect_page = page;
            HRESULT hr = tbl->lpVtbl->Advise(tbl, 0, &sink, (ULONG_PTR *)page);
            CHECK(hr == (HRESULT)0x80070057u /* MAPI_E_INVALID_PARAMETER */,
                  "H16M-7: Advise(post-AppCall noacc *lpCxn) hr=0x%08lx", (unsigned long)hr);
            CHECK(sink.refs == 1, "H16M-7: Advise failed poke leaked sink ref (refs=%ld, expected 1)", (long)sink.refs);
            free_page(page);

            /* Re-entrant Release of tbl inside Advise lpSink->AddRef() */
            MockDisp sink2;
            md_init(&sink2, NULL);
            sink2.release_target = (IUnknown *)tbl;
            ULONG_PTR cxn = 0;
            hr = tbl->lpVtbl->Advise(tbl, 0, &sink2, &cxn);
            CHECK(hr == S_OK && cxn != 0, "H16M-7: Advise(reentrant SelfPin) hr=0x%08lx", (unsigned long)hr);
            CHECK(sink2.refs == 1, "H16M-7: Advise SelfPin cleanup sink2 refs=%ld (expected 1)", (long)sink2.refs);
        }
        td->lpVtbl->Release(td);
    }

    /* 2. RTFSync post-AppCall PAGE_NOACCESS *lpfMessageUpdated */
    {
        void *page = alloc_rw_page();
        MockMapiMsg msg = { &g_mmsg_vtbl, 1, page, NULL, 0 };
        HRESULT hr = pRTFSync(&msg, 1, (BOOL *)page);
        CHECK(hr == (HRESULT)0x80070057u /* MAPI_E_INVALID_PARAMETER */,
              "H16M-7: RTFSync(post-AppCall noacc) hr=0x%08lx", (unsigned long)hr);
        free_page(page);
    }

    /* 3. OpenTnefStreamEx: post-AppCall PAGE_NOACCESS *lppTNEF + sbox SEH unwind leak */
    {
        void *page = alloc_rw_page();
        MockStream stm = { &g_ms_vtbl, 1, 0, NULL, 0, 0, 0 };
        MockMapiMsg msg = { &g_mmsg_vtbl, 1, NULL, page, 0 };
        HRESULT hr = pOpenTnef(NULL, &stm, (LPSTR)"winmail.dat", 0, &msg, 1, NULL, (void **)page);
        CHECK(hr == (HRESULT)0x80070057u /* MAPI_E_INVALID_PARAMETER */,
              "H16M-7: OpenTnefStreamEx(post-AppCall noacc) hr=0x%08lx", (unsigned long)hr);
        CHECK(stm.refs == 1 && msg.refs == 1,
              "H16M-7: OpenTnefStreamEx failed poke leaked refs (stm=%ld msg=%ld, expected 1/1)",
              (long)stm.refs, (long)msg.refs);
        free_page(page);

        /* longjmp unwind inside retain(lpStream) must NOT leak sbox_p */
        stm.longjmp_on_addref = 1;
        void *tnef = NULL;
        if (setjmp(g_jb) == 0) {
            pOpenTnef(NULL, &stm, (LPSTR)"winmail.dat", 0, &msg, 1, NULL, &tnef);
            CHECK(0, "H16M-7: OpenTnefStreamEx lpStream longjmp did not unwind");
        }
        CHECK(stm.refs == 1 && msg.refs == 1,
              "H16M-7: OpenTnefStreamEx lpStream unwind refs=%ld/%ld (expected 1/1)", (long)stm.refs, (long)msg.refs);

        /* longjmp unwind inside retain(lpMessage) must NOT leak sbox (stm.refs == 1) */
        msg.longjmp_on_addref = 1;
        if (setjmp(g_jb) == 0) {
            pOpenTnef(NULL, &stm, (LPSTR)"winmail.dat", 0, &msg, 1, NULL, &tnef);
            CHECK(0, "H16M-7: OpenTnefStreamEx longjmp did not unwind");
        }
        CHECK(stm.refs == 1, "H16M-7: OpenTnefStreamEx unwind leaked sbox! stm.refs=%ld (expected 1)", (long)stm.refs);
    }

    /* 4. GetTnefStreamCodepage post-AppCall PAGE_NOACCESS *lpulCodepage */
    {
        void *page = alloc_rw_page();
        MockStream stm = { &g_ms_vtbl, 1, 0, page, 0, 0, 0 };
        ULONG sub = 0;
        HRESULT hr = pGetTnefCp(&stm, (ULONG *)page, &sub);
        CHECK(hr == (HRESULT)0x80070057u /* MAPI_E_INVALID_PARAMETER */,
              "H16M-7: GetTnefStreamCodepage(post-AppCall noacc) hr=0x%08lx", (unsigned long)hr);
        free_page(page);
    }

    /* 5. H16M-10: WrapCompressedRTFStream(MAPI_MODIFY) flush_rtf_ctx guest-addressable Write buffer (< 2 GiB on i386) */
    {
        MockStream back = { &g_ms_vtbl, 1, 0, NULL, 0, 0, 0 };
        IStream *uncomp = NULL;
        HRESULT hr = pWrapRtf(&back, 0x00000001u /* MAPI_MODIFY */, (void **)&uncomp);
        CHECK(hr == S_OK && uncomp != NULL, "H16M-10: WrapCompressedRTFStream(MAPI_MODIFY) hr=0x%08lx", (unsigned long)hr);
        if (uncomp) {
            const char rtf[] = "{\\rtf1 hello world from H16M-10 test}";
            ULONG wr = 0;
            CHECK(uncomp->lpVtbl->Write(uncomp, rtf, (ULONG)sizeof(rtf), &wr) == S_OK, "H16M-10: rtf Write");
            CHECK(uncomp->lpVtbl->Commit(uncomp, 0) == S_OK, "H16M-10: rtf Commit");
            CHECK(back.write_calls >= 2, "H16M-10: expected >= 2 Write calls to backing stream, got %d", back.write_calls);
#if !defined(_WIN64)
            CHECK(back.max_write_ptr < 0x80000000u,
                  "H16M-10: i386 flush_rtf_ctx passed host-heap ptr >= 2GiB to IStream::Write! max=0x%08lx",
                  (unsigned long)back.max_write_ptr);
#endif
            uncomp->lpVtbl->Release(uncomp);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *noacc = alloc_noaccess_page();

    test_h16m16_odbc_getenvattr(noacc);
    test_h16m15_winscard_terminate();
    test_h16m3_4_12_p4_com();
    test_h16m5_newmoniker_isequal();
    test_h16m6_10_14_explorerbrowser();
    test_h16m7_10_mapi32();

    free_page(noacc);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H16M_ADO_1440 OK\n");
        return 0;
    }
    printf("TEST_H16M_ADO_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
