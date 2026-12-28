/*
 * Regression tests for Sweep 148 Wave 2+3 Win11 26100 parity fixes
 * (S148-OPEN-5..13, 15, 18, 19) across 12 disjoint src/ modules.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <commdlg.h>
#include <cderr.h>
#include <oledlg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static LONG g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " #c " ", __LINE__); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ---- 1. S148-OPEN-5: kernel32 PSS flags / len-before-flag / WalkMarkerFree(NULL) ---- */
static void test_open5_pss(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *cap_t)(HANDLE, DWORD, DWORD, HANDLE *);
    typedef DWORD (WINAPI *qry_t)(HANDLE, DWORD, void *, DWORD);
    typedef DWORD (WINAPI *dup_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
    typedef DWORD (WINAPI *free_t)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *wm_free_t)(void *);

    cap_t pCap = (cap_t)(void *)GetProcAddress(k32, "PssCaptureSnapshot");
    qry_t pQry = (qry_t)(void *)GetProcAddress(k32, "PssQuerySnapshot");
    dup_t pDup = (dup_t)(void *)GetProcAddress(k32, "PssDuplicateSnapshot");
    free_t pFree = (free_t)(void *)GetProcAddress(k32, "PssFreeSnapshot");
    wm_free_t pWmFree = (wm_free_t)(void *)GetProcAddress(k32, "PssWalkMarkerFree");
    CHECK(pCap && pQry && pDup && pFree && pWmFree, "PSS exports present");
    if (!pCap || !pQry || !pDup || !pFree || !pWmFree) return;

    /* PssWalkMarkerFree(NULL) -> ERROR_INVALID_HANDLE (6) */
    CHECK(pWmFree(NULL) == ERROR_INVALID_HANDLE, "PssWalkMarkerFree(NULL) got %lu", (unsigned long)pWmFree(NULL));

    /* 0x00004000 (IPT_TRACE / formerly reserved) accepted; 0x00000002 still rejected */
    HANDLE snap = NULL;
    DWORD r = pCap(GetCurrentProcess(), 0x00000002u, 0, &snap);
    CHECK(r == ERROR_INVALID_PARAMETER && snap == NULL, "PssCapture(0x2) r=%lu", (unsigned long)r);

    r = pCap(GetCurrentProcess(), 0x00004000u, 0, &snap);
    CHECK(r == ERROR_SUCCESS && snap != NULL, "PssCapture(0x4000) r=%lu", (unsigned long)r);
    if (snap) {
        /* PssQuerySnapshot validates exact length BEFORE capture-flag presence */
        BYTE buf[512];
        memset(buf, 0, sizeof buf);
        r = pQry(snap, 6 /* PSS_QUERY_HANDLE_TRACE_INFORMATION */, buf, 48);
        CHECK(r == ERROR_BAD_LENGTH, "PssQuery(class=6, 48B) r=%lu", (unsigned long)r);
        r = pQry(snap, 6, buf, (DWORD)(sizeof(HANDLE) + sizeof(DWORD) + (sizeof(void *) == 8 ? 4 : 0)));
        CHECK(r == ERROR_NOT_FOUND, "PssQuery(class=6, exact) r=%lu", (unsigned long)r);
        r = pQry(snap, 7 /* PSS_QUERY_PERFORMANCE_COUNTERS */, buf, 48);
        CHECK(r == ERROR_BAD_LENGTH, "PssQuery(class=7, 48B) r=%lu", (unsigned long)r);
        r = pQry(snap, 7, buf, 96);
        CHECK(r == ERROR_NOT_FOUND, "PssQuery(class=7, 96B) r=%lu", (unsigned long)r);
        r = pQry(snap, 2 /* PSS_QUERY_AUXILIARY_PAGES_INFORMATION */, buf, 8);
        CHECK(r == ERROR_BAD_LENGTH, "PssQuery(class=2, oversized 8B) r=%lu", (unsigned long)r);
        r = pQry(snap, 2, buf, 4);
        CHECK(r == ERROR_NOT_FOUND, "PssQuery(class=2, exact 4B, not captured) r=%lu", (unsigned long)r);

        /* PssDuplicateSnapshot tolerates unknown high flag bit 0x80000000 */
        HANDLE dup = NULL;
        r = pDup(GetCurrentProcess(), snap, GetCurrentProcess(), &dup, 0x80000000u);
        CHECK(r == ERROR_SUCCESS && dup != NULL, "PssDuplicate(0x80000000) r=%lu", (unsigned long)r);
        if (dup) CHECK(pFree(GetCurrentProcess(), dup) == ERROR_SUCCESS, "PssFree(dup)");
        CHECK(pFree(GetCurrentProcess(), snap) == ERROR_SUCCESS, "PssFree(snap)");
    }
}

/* ---- 2. S148-OPEN-6: profapi #104 unknown folder_id -> 0x80070032 ---- */
static void test_open6_profapi(void)
{
    HMODULE prof = LoadLibraryA("profapi.dll");
    CHECK(prof != NULL, "LoadLibrary(profapi.dll)");
    if (!prof) return;
    typedef HRESULT (WINAPI *pf104_t)(ULONG, LPCWSTR, LPWSTR, size_t);
    pf104_t p104 = (pf104_t)(void *)GetProcAddress(prof, MAKEINTRESOURCEA(104));
    CHECK(p104 != NULL, "profapi #104 present");
    if (p104) {
        WCHAR buf[MAX_PATH] = { 0 };
        HRESULT hr = p104(99, NULL, buf, MAX_PATH);
        CHECK(hr == (HRESULT)0x80070032u, "profapi #104(99) hr=0x%08lx", (unsigned long)hr);
        hr = p104(0, NULL, buf, MAX_PATH);
        CHECK(hr == (HRESULT)0x80070032u, "profapi #104(0) hr=0x%08lx", (unsigned long)hr);
        hr = p104(5, NULL, buf, 0);
        CHECK(hr == E_INVALIDARG, "profapi #104(cch=0) hr=0x%08lx", (unsigned long)hr);
        hr = p104(5, NULL, buf, 2);
        CHECK(hr == (HRESULT)0x8007007Au, "profapi #104(short) hr=0x%08lx", (unsigned long)hr);
        hr = p104(5, NULL, buf, MAX_PATH);
        CHECK(hr == S_OK && buf[0] != 0, "profapi #104(5) hr=0x%08lx", (unsigned long)hr);
    }
    FreeLibrary(prof);
}

/* ---- 3. S148-OPEN-7: nls_geo 3-decimal lat/lon formatting ---- */
static void test_open7_geo(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef int (WINAPI *geo_ex_t)(const WCHAR *, DWORD, WCHAR *, int);
    geo_ex_t pEx = (geo_ex_t)(void *)GetProcAddress(k32, "GetGeoInfoEx");
    CHECK(pEx != NULL, "GetGeoInfoEx present");

    char a[64] = { 0 };
    CHECK(GetGeoInfoA(244, GEO_LATITUDE, a, sizeof a, 0) > 0 && strcmp(a, "39.450") == 0, "US lat A='%s'", a);
    CHECK(GetGeoInfoA(244, GEO_LONGITUDE, a, sizeof a, 0) > 0 && strcmp(a, "-98.908") == 0, "US lon A='%s'", a);
    if (pEx) {
        WCHAR w[64] = { 0 };
        CHECK(pEx(L"US", GEO_LATITUDE, w, 64) > 0 && wcscmp(w, L"39.450") == 0, "US lat Ex='%ls'", w);
        CHECK(pEx(L"US", GEO_LONGITUDE, w, 64) > 0 && wcscmp(w, L"-98.908") == 0, "US lon Ex='%ls'", w);
        CHECK(pEx(L"019", GEO_LATITUDE, w, 64) > 0 && wcscmp(w, L"15.000") == 0, "019 lat Ex='%ls'", w);
    }
}

/* ---- 4. S148-OPEN-8: xpsservices GetDocumentTypeFromFile(missing) -> 0x80070002 ---- */
typedef struct XpsF1Vtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[37];
    HRESULT (WINAPI *GetDocumentTypeFromFile)(void *, LPCWSTR, int *);
} XpsF1Vtbl_;
typedef struct { XpsF1Vtbl_ *v; } XpsF1_;

static void test_open8_xps(void)
{
    static const GUID kCLSID_XpsOMObjectFactory = { 0xe974d26d, 0x3d9b, 0x4d47, { 0x88,0xcc,0x38,0x72,0xf2,0xdc,0x35,0x85 } };
    static const GUID kIID_IXpsOMObjectFactory1 = { 0x0a91b617, 0xd612, 0x4181, { 0xbf,0x7c,0xbe,0x58,0x24,0xe9,0xcc,0x8f } };
    XpsF1_ *f1 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XpsOMObjectFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IXpsOMObjectFactory1, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "CoCreateInstance(XpsOMObjectFactory1) hr=0x%08lx", (unsigned long)hr);
    if (!f1) return;

    int dt = 77;
    hr = f1->v->GetDocumentTypeFromFile(f1, L"C:\\s148_w2_no_such_file_999.xps", &dt);
    CHECK(hr == (HRESULT)0x80070002u && dt == 0, "GetDocumentTypeFromFile(missing) hr=0x%08lx dt=%d", (unsigned long)hr, dt);
    CHECK(f1->v->GetDocumentTypeFromFile(f1, NULL, &dt) == E_POINTER, "GetDocumentTypeFromFile(NULL path)");
    CHECK(f1->v->GetDocumentTypeFromFile(f1, L"", &dt) == E_INVALIDARG, "GetDocumentTypeFromFile(empty path)");
    CHECK(f1->v->GetDocumentTypeFromFile(f1, L"C:\\x.xps", NULL) == E_POINTER, "GetDocumentTypeFromFile(NULL out)");

    /* Existing file: must not leak handle */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_file[MAX_PATH] = { 0 };
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"xps", 0, tmp_file)) {
        dt = 55;
        hr = f1->v->GetDocumentTypeFromFile(f1, tmp_file, &dt);
        CHECK(hr == E_NOTIMPL && dt == 0, "GetDocumentTypeFromFile(existing) hr=0x%08lx dt=%d", (unsigned long)hr, dt);
        CHECK(DeleteFileW(tmp_file) != 0, "DeleteFileW after GetDocumentTypeFromFile (no handle leak)");
    }
    f1->v->Release(f1);
}

/* ---- 5. S148-OPEN-9: ntdll RtlReadThreadProfilingData C00000F0 / C00000F1 ---- */
typedef struct {
    WORD Size; BYTE Version, HwCountersCount; DWORD ContextSwitchCount;
    DWORD64 WaitReasonBitMap, CycleTime; DWORD RetryCount, Reserved;
    struct { DWORD Type, Reserved; DWORD64 Value; } Hw[16];
} ProfPerf_;

static void test_open9_thread_profiling(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef LONG  (WINAPI *ren_t)(HANDLE, ULONG, DWORD64, HANDLE *);
    typedef LONG  (WINAPI *rdis_t)(HANDLE);
    typedef LONG  (WINAPI *rrd_t)(HANDLE, ULONG, ProfPerf_ *);
    typedef DWORD (WINAPI *krd_t)(HANDLE, DWORD, ProfPerf_ *);

    ren_t rEn = (ren_t)(void *)GetProcAddress(nt, "RtlEnableThreadProfiling");
    rdis_t rDis = (rdis_t)(void *)GetProcAddress(nt, "RtlDisableThreadProfiling");
    rrd_t rRd = (rrd_t)(void *)GetProcAddress(nt, "RtlReadThreadProfilingData");
    krd_t kRd = (krd_t)(void *)GetProcAddress(k32, "ReadThreadProfilingData");
    CHECK(rEn && rDis && rRd && kRd, "thread profiling exports");
    if (!rEn || !rDis || !rRd || !kRd) return;

    HANDLE h = NULL;
    CHECK(rEn(GetCurrentThread(), 0, 0, &h) == 0 && h != NULL, "RtlEnableThreadProfiling");
    if (h) {
        ProfPerf_ p;
        memset(&p, 0, sizeof p); p.Size = sizeof p; p.Version = 1;
        CHECK(rRd(h, 0, &p) == 0, "RtlReadThreadProfilingData valid");
        CHECK(rRd(h, 8, &p) == (LONG)0xC00000F0u, "RtlRead bad flags -> C00000F0");
        CHECK(kRd(h, 8, &p) == ERROR_INVALID_PARAMETER, "k32 Read bad flags -> 87");
        CHECK(rRd(h, 0, NULL) == (LONG)0xC00000F1u, "RtlRead NULL buf -> C00000F1");
        CHECK(kRd(h, 0, NULL) == ERROR_INVALID_PARAMETER, "k32 Read NULL buf -> 87");
        p.Version = 2;
        CHECK(rRd(h, 0, &p) == (LONG)0xC00000F1u, "RtlRead bad Version -> C00000F1");
        CHECK(kRd(h, 0, &p) == ERROR_INVALID_PARAMETER, "k32 Read bad Version -> 87");
        p.Version = 1; p.Size = 16;
        CHECK(rRd(h, 0, &p) == (LONG)0xC0000206u, "RtlRead bad Size -> C0000206");
        CHECK(rDis(h) == 0, "RtlDisableThreadProfiling");
    }
}

/* ---- 6. S148-OPEN-10: wbemdisp SWbemServices::ExecNotificationQuery ---- */
typedef HRESULT (WINAPI *wbem_conn_t)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, void **);
typedef HRESULT (WINAPI *wbem_enq_t)(void *, BSTR, BSTR, LONG, IDispatch *, void **);
typedef ULONG   (WINAPI *rel_t)(void *);

static void test_open10_wbemdisp(void)
{
    static const GUID kCLSID_SWbemLocator = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b,0x02,0x00,0x60,0x08,0x06,0xd9,0xb6 } };
    static const GUID kIID_ISWbemLocator  = { 0x76a6415b, 0xcb41, 0x11d1, { 0x8b,0x02,0x00,0x60,0x08,0x06,0xd9,0xb6 } };
    void *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemLocator, &loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(SWbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    void **lv = *(void ***)loc;
    BSTR ns = SysAllocString(L"root\\cimv2");
    void *svc = NULL;
    hr = ((wbem_conn_t)lv[7])(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        void **sv = *(void ***)svc;
        wbem_enq_t pEnq = (wbem_enq_t)sv[21];
        BSTR good = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
        BSTR empty = SysAllocString(L"");
        BSTR badq = SysAllocString(L"NOT A VALID WQL QUERY");
        BSTR badl = SysAllocString(L"BOGUSLANG");
        void *es = NULL;

        CHECK(pEnq(svc, good, NULL, 0x30, NULL, NULL) == (HRESULT)0x800706F4u, "ENQ NULL out -> 0x800706F4");
        CHECK(pEnq(svc, empty, NULL, 0x30, NULL, &es) == (HRESULT)0x80041058u && es == NULL, "ENQ empty -> 0x80041058");
        CHECK(pEnq(svc, NULL, NULL, 0x30, NULL, &es) == (HRESULT)0x80041058u && es == NULL, "ENQ NULL q -> 0x80041058");
        CHECK(pEnq(svc, badq, NULL, 0x30, NULL, &es) == (HRESULT)0x80041058u && es == NULL, "ENQ bad WQL -> 0x80041058");
        CHECK(pEnq(svc, good, badl, 0x30, NULL, &es) == (HRESULT)0x80041018u && es == NULL, "ENQ bad lang -> 0x80041018");
        CHECK(pEnq(svc, (BSTR)(uintptr_t)0x1234, NULL, 0x30, NULL, &es) == (HRESULT)0x80041008u, "ENQ bad guest ptr -> 0x80041008");
        hr = pEnq(svc, good, NULL, 0x30, NULL, &es);
        CHECK(hr == S_OK && es != NULL, "ENQ valid hr=0x%08lx", (unsigned long)hr);
        if (es) ((rel_t)(*(void ***)es)[2])(es);

        SysFreeString(good); SysFreeString(empty); SysFreeString(badq); SysFreeString(badl);
        ((rel_t)sv[2])(svc);
    }
    ((rel_t)lv[2])(loc);
}

/* ---- 7. S148-OPEN-11: secur32 LsaLogonUser status codes ---- */
typedef struct { USHORT Length, MaximumLength; char *Buffer; } LsaStrA_;
typedef struct { char SourceName[8]; LUID SourceIdentifier; } TokSrc_;

static void test_open11_lsa_logon(void)
{
    HMODULE hsec = LoadLibraryA("secur32.dll");
    CHECK(hsec != NULL, "LoadLibrary(secur32.dll)");
    if (!hsec) return;

    typedef LONG (WINAPI *conn_t)(HANDLE *);
    typedef LONG (WINAPI *dereg_t)(HANDLE);
    typedef LONG (WINAPI *lookup_t)(HANDLE, LsaStrA_ *, ULONG *);
    typedef LONG (WINAPI *logon_t)(HANDLE, LsaStrA_ *, int, ULONG, void *, ULONG, void *, TokSrc_ *, void **, ULONG *, LUID *, HANDLE *, void *, LONG *);

    conn_t pConn = (conn_t)(void *)GetProcAddress(hsec, "LsaConnectUntrusted");
    dereg_t pDereg = (dereg_t)(void *)GetProcAddress(hsec, "LsaDeregisterLogonProcess");
    lookup_t pLookup = (lookup_t)(void *)GetProcAddress(hsec, "LsaLookupAuthenticationPackage");
    logon_t pLogon = (logon_t)(void *)GetProcAddress(hsec, "LsaLogonUser");
    CHECK(pConn && pDereg && pLookup && pLogon, "Lsa* exports");
    if (!pConn || !pDereg || !pLookup || !pLogon) { FreeLibrary(hsec); return; }

    HANDLE hlsa = NULL;
    CHECK(pConn(&hlsa) == 0 && hlsa != NULL, "LsaConnectUntrusted");
    char pkg_name[] = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
    LsaStrA_ pkg_s = { (USHORT)(sizeof(pkg_name) - 1), (USHORT)sizeof(pkg_name), pkg_name };
    ULONG pkg_id = 0xFFFFFFFFu;
    CHECK(pLookup(hlsa, &pkg_s, &pkg_id) == 0, "LsaLookupAuthenticationPackage");

    char orig_name[] = "S148App";
    LsaStrA_ orig = { 7, 8, orig_name };
    TokSrc_ src; memset(&src, 0, sizeof src); memcpy(src.SourceName, "S148Src ", 8);
    ULONG bad_msg = 999;
    void *prof = NULL; ULONG plen = 0; LUID luid = { 0, 0 }; HANDLE tok = NULL;
    BYTE quotas[64]; memset(quotas, 0, sizeof quotas);
    LONG sub = 0;

    CHECK(pLogon((HANDLE)(uintptr_t)0x1234, &orig, 2, pkg_id, &bad_msg, sizeof bad_msg, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub) == (LONG)0xC0030005u,
          "LsaLogonUser bad handle -> C0030005");
    CHECK(pLogon(hlsa, &orig, 2, 0x9999u, &bad_msg, sizeof bad_msg, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub) == (LONG)0xC00000BBu,
          "LsaLogonUser bad pkg -> C00000BB");
    CHECK(pLogon(hlsa, &orig, 2, pkg_id, NULL, 0, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub) == (LONG)0xC000000Du,
          "LsaLogonUser NULL info -> C000000D");
    CHECK(pLogon(hlsa, &orig, 99, pkg_id, &bad_msg, sizeof bad_msg, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub) == (LONG)0xC000010Bu,
          "LsaLogonUser bad logon type -> C000010B");
    sub = 0;
    CHECK(pLogon(hlsa, &orig, 2, pkg_id, &bad_msg, sizeof bad_msg, NULL, &src, &prof, &plen, &luid, &tok, quotas, &sub) == (LONG)0xC000000Du && sub == (LONG)0xC000000Du,
          "LsaLogonUser bad msg_type -> C000000D");

    pDereg(hlsa);
    FreeLibrary(hsec);
}

/* ---- 8. S148-OPEN-12: coremessaging CoreUIOpenExisting before CoreUICreate -> S_OK ---- */
static void test_open12_coremessaging(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibrary(coremessaging.dll)");
    if (!cm) return;
    typedef HRESULT (WINAPI *open_t)(void **);
    typedef HRESULT (WINAPI *create_t)(void **);
    open_t pOpen = (open_t)(void *)GetProcAddress(cm, "CoreUIOpenExisting");
    create_t pCreate = (create_t)(void *)GetProcAddress(cm, "CoreUICreate");
    CHECK(pOpen && pCreate, "CoreUI exports");
    if (pOpen && pCreate) {
        CHECK(pOpen(NULL) == E_POINTER, "CoreUIOpenExisting(NULL) -> E_POINTER");
        IUnknown *s0 = NULL, *s1 = NULL, *s2 = NULL;
        CHECK(pOpen((void **)&s0) == S_OK && s0 != NULL, "CoreUIOpenExisting before create -> S_OK");
        CHECK(pCreate((void **)&s1) == S_OK && s1 != NULL, "CoreUICreate -> S_OK");
        CHECK(pOpen((void **)&s2) == S_OK && s2 != NULL, "CoreUIOpenExisting after create -> S_OK");
        if (s2) s2->lpVtbl->Release(s2);
        if (s1) s1->lpVtbl->Release(s1);
        if (s0) s0->lpVtbl->Release(s0);
    }
    FreeLibrary(cm);
}

/* ---- 9. S148-OPEN-13: ole32 frozen default IContext -> E_FAIL ---- */
typedef struct { void **v; LONG refs; } MiniUnk_;
static HRESULT WINAPI mu_qi(void *self, REFIID r, void **o) { (void)self; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mu_add(void *self) { return (ULONG)InterlockedIncrement(&((MiniUnk_ *)self)->refs); }
static ULONG WINAPI mu_rel(void *self) { return (ULONG)InterlockedDecrement(&((MiniUnk_ *)self)->refs); }
static void *g_mu_vtbl[3] = { (void *)mu_qi, (void *)mu_add, (void *)mu_rel };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, const GUID *, DWORD, void *);
    HRESULT (WINAPI *RemoveProperty)(void *, const GUID *);
    HRESULT (WINAPI *GetProperty)(void *, const GUID *, DWORD *, void **);
    HRESULT (WINAPI *EnumContextProps)(void *, void **);
} MiniCtxVtbl_;
typedef struct { MiniCtxVtbl_ *v; } MiniCtx_;

static void test_open13_icontext(void)
{
    static const GUID kIID_IObjContext = { 0x000001c6, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };
    static const GUID kProp = { 0x22222222, 0x3333, 0x4444, { 1,2,3,4,5,6,7,8 } };
    HMODULE hole = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *get_ctx_t)(const GUID *, void **);
    get_ctx_t pGetCtx = (get_ctx_t)(void *)GetProcAddress(hole, "CoGetObjectContext");
    CHECK(pGetCtx != NULL, "CoGetObjectContext present");
    if (!pGetCtx) return;

    MiniCtx_ *ctx = NULL;
    CHECK(pGetCtx(&kIID_IObjContext, (void **)&ctx) == S_OK && ctx != NULL, "CoGetObjectContext");
    if (!ctx) return;

    MiniUnk_ u = { g_mu_vtbl, 1 };
    CHECK(ctx->v->SetProperty(ctx, &kProp, 0, NULL) == E_INVALIDARG, "SetProperty(NULL unk) -> E_INVALIDARG");
    CHECK(ctx->v->SetProperty(ctx, &kProp, 0, &u) == E_FAIL && u.refs == 1, "SetProperty frozen -> E_FAIL, refs=%ld", (long)u.refs);
    DWORD fl = 99; void *gu = (void *)1;
    CHECK(ctx->v->GetProperty(ctx, &kProp, &fl, &gu) == S_OK && gu == NULL, "GetProperty -> S_OK + NULL");
    IUnknown *en = NULL;
    CHECK(ctx->v->EnumContextProps(ctx, (void **)&en) == S_OK && en != NULL, "EnumContextProps -> S_OK");
    if (en) en->lpVtbl->Release(en);
    CHECK(ctx->v->RemoveProperty(ctx, &kProp) == E_FAIL, "RemoveProperty frozen -> E_FAIL");
    ctx->v->Release(ctx);
}

/* ---- 10. S148-OPEN-15: ncrypt NCryptNotifyChangeKey & GetKeyStorage/SChannelInterface ---- */
static void test_open15_ncrypt(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibrary(ncrypt.dll)");
    if (!nc) return;

    typedef LONG (WINAPI *open_t)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *free_t)(ULONG_PTR);
    typedef LONG (WINAPI *notify_t)(ULONG_PTR, HANDLE *, DWORD);
    typedef LONG (WINAPI *get_iface_t)(LPCWSTR, void **, DWORD);

    open_t pOpen = (open_t)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    free_t pFree = (free_t)(void *)GetProcAddress(nc, "NCryptFreeObject");
    notify_t pNotify = (notify_t)(void *)GetProcAddress(nc, "NCryptNotifyChangeKey");
    get_iface_t pKsp = (get_iface_t)(void *)GetProcAddress(nc, "GetKeyStorageInterface");
    get_iface_t pSch = (get_iface_t)(void *)GetProcAddress(nc, "GetSChannelInterface");
    CHECK(pOpen && pFree && pNotify && pKsp && pSch, "ncrypt exports");
    if (!pOpen || !pFree || !pNotify || !pKsp || !pSch) { FreeLibrary(nc); return; }

    ULONG_PTR prov = 0;
    CHECK(pOpen(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov != 0, "NCryptOpenStorageProvider");
    if (prov) {
        HANDLE ev = NULL;
        CHECK(pNotify(0, &ev, 1) == (LONG)0x80090026u, "Notify bad handle -> 80090026");
        CHECK(pNotify(prov, NULL, 1) == (LONG)0x80090011u, "Notify NULL event + REGISTER -> 80090011");
        CHECK(pNotify(prov, NULL, 2) == (LONG)0x80090027u, "Notify NULL event + UNREGISTER -> 80090027");
        CHECK(pNotify(prov, &ev, 0) == (LONG)0x80090027u, "Notify flags=0 -> 80090027");
        CHECK(pNotify(prov, &ev, 3) == (LONG)0x80090011u, "Notify flags=3 -> 80090011");
        CHECK(pNotify(prov, &ev, 2) == (LONG)0x80090027u, "Notify UNREGISTER *ev=NULL -> 80090027");
        /* Working register + unregister still succeeds */
        CHECK(pNotify(prov, &ev, 1) == 0 && ev != NULL, "Notify REGISTER succeeds");
        if (ev) CHECK(pNotify(prov, &ev, 2) == 0 && ev == NULL, "Notify UNREGISTER succeeds");
        pFree(prov);
    }

    void *tbl = (void *)(uintptr_t)1;
    CHECK(pKsp(L"Microsoft Software Key Storage Provider", &tbl, 0) == (LONG)0x8007007Fu && tbl == NULL, "GetKeyStorageInterface(ok) -> 8007007F");
    tbl = (void *)(uintptr_t)1;
    CHECK(pKsp(L"NoSuchProv", &tbl, 0) == (LONG)0x8007007Fu && tbl == NULL, "GetKeyStorageInterface(bad) -> 8007007F");
    CHECK(pKsp(L"Microsoft Software Key Storage Provider", NULL, 0) == (LONG)0x8007007Fu, "GetKeyStorageInterface(NULL) -> 8007007F");

    tbl = (void *)(uintptr_t)1;
    CHECK(pSch(NULL, &tbl, 0) == (LONG)0x8007007Fu && tbl == NULL, "GetSChannelInterface(NULL prov) -> 8007007F");
    tbl = (void *)(uintptr_t)1;
    CHECK(pSch(L"NoSuchSsl", &tbl, 0) == (LONG)0x8007007Fu && tbl == NULL, "GetSChannelInterface(bad) -> 8007007F");
    CHECK(pSch(NULL, NULL, 0) == (LONG)0x8007007Fu, "GetSChannelInterface(NULL out) -> 8007007F");

    FreeLibrary(nc);
}

/* ---- 11. S148-OPEN-18: comdlg32 PageSetupDlg conflicting unit flags -> 0x1006 ---- */
static void test_open18_pagesetup(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    CHECK(cd != NULL, "LoadLibrary(comdlg32.dll)");
    if (!cd) return;
    typedef BOOL (WINAPI *psdw_t)(PAGESETUPDLGW *);
    typedef BOOL (WINAPI *psda_t)(PAGESETUPDLGA *);
    typedef DWORD (WINAPI *err_t)(void);
    psdw_t pW = (psdw_t)(void *)GetProcAddress(cd, "PageSetupDlgW");
    psda_t pA = (psda_t)(void *)GetProcAddress(cd, "PageSetupDlgA");
    err_t pErr = (err_t)(void *)GetProcAddress(cd, "CommDlgExtendedError");
    CHECK(pW && pA && pErr, "comdlg32 PageSetupDlg exports");
    if (pW && pA && pErr) {
        PAGESETUPDLGW pw; memset(&pw, 0, sizeof pw);
        pw.lStructSize = sizeof pw;
        pw.Flags = PSD_RETURNDEFAULT | PSD_INTHOUSANDTHSOFINCHES | PSD_INHUNDREDTHSOFMILLIMETERS;
        CHECK(!pW(&pw) && pErr() == PDERR_INITFAILURE, "PageSetupDlgW conflicting units -> 0x%04lx", (unsigned long)pErr());

        PAGESETUPDLGA pa; memset(&pa, 0, sizeof pa);
        pa.lStructSize = sizeof pa;
        pa.Flags = PSD_RETURNDEFAULT | PSD_INTHOUSANDTHSOFINCHES | PSD_INHUNDREDTHSOFMILLIMETERS;
        CHECK(!pA(&pa) && pErr() == PDERR_INITFAILURE, "PageSetupDlgA conflicting units -> 0x%04lx", (unsigned long)pErr());

        /* Single unit flag still succeeds */
        memset(&pw, 0, sizeof pw);
        pw.lStructSize = sizeof pw;
        pw.Flags = PSD_RETURNDEFAULT | PSD_INTHOUSANDTHSOFINCHES;
        CHECK(pW(&pw) && pw.hDevMode && pw.hDevNames, "PageSetupDlgW single unit succeeds");
        if (pw.hDevMode) GlobalFree(pw.hDevMode);
        if (pw.hDevNames) GlobalFree(pw.hDevNames);
    }
    FreeLibrary(cd);
}

/* ---- 12. S148-OPEN-19: oledlg exact cbStruct validation -> 103 ---- */
static void test_open19_oledlg(void)
{
    HMODULE od = LoadLibraryA("oledlg.dll");
    CHECK(od != NULL, "LoadLibrary(oledlg.dll)");
    if (!od) return;
    typedef UINT (WINAPI *dlg_t)(void *);

    const struct { const char *name; DWORD exact; } cases[] = {
        { "OleUIInsertObjectA",    (DWORD)sizeof(OLEUIINSERTOBJECTA) },
        { "OleUIInsertObjectW",    (DWORD)sizeof(OLEUIINSERTOBJECTW) },
        { "OleUIPasteSpecialA",    (DWORD)sizeof(OLEUIPASTESPECIALA) },
        { "OleUIPasteSpecialW",    (DWORD)sizeof(OLEUIPASTESPECIALW) },
        { "OleUIEditLinksA",       (DWORD)sizeof(OLEUIEDITLINKSA) },
        { "OleUIEditLinksW",       (DWORD)sizeof(OLEUIEDITLINKSW) },
        { "OleUIChangeIconA",      (DWORD)sizeof(OLEUICHANGEICONA) },
        { "OleUIChangeIconW",      (DWORD)sizeof(OLEUICHANGEICONW) },
        { "OleUIConvertA",         (DWORD)sizeof(OLEUICONVERTA) },
        { "OleUIConvertW",         (DWORD)sizeof(OLEUICONVERTW) },
        { "OleUIBusyA",            (DWORD)sizeof(OLEUIBUSYA) },
        { "OleUIBusyW",            (DWORD)sizeof(OLEUIBUSYW) },
        { "OleUIObjectPropertiesA",(DWORD)sizeof(OLEUIOBJECTPROPSA) },
        { "OleUIObjectPropertiesW",(DWORD)sizeof(OLEUIOBJECTPROPSW) },
        { "OleUIChangeSourceA",    (DWORD)sizeof(OLEUICHANGESOURCEA) },
        { "OleUIChangeSourceW",    (DWORD)sizeof(OLEUICHANGESOURCEW) },
    };

    BYTE buf[1024];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        dlg_t fn = (dlg_t)(void *)GetProcAddress(od, cases[i].name);
        CHECK(fn != NULL, "%s export present", cases[i].name);
        if (!fn) continue;
        CHECK(fn(NULL) == OLEUI_ERR_STRUCTURENULL, "%s(NULL)", cases[i].name);
        memset(buf, 0, sizeof buf);
        CHECK(fn(buf) == OLEUI_ERR_CBSTRUCTINCORRECT, "%s(cb=0)", cases[i].name);
        *(DWORD *)buf = 4;
        CHECK(fn(buf) == OLEUI_ERR_CBSTRUCTINCORRECT, "%s(cb=4)", cases[i].name);
        *(DWORD *)buf = cases[i].exact - 4;
        CHECK(fn(buf) == OLEUI_ERR_CBSTRUCTINCORRECT, "%s(cb=exact-4)", cases[i].name);
        *(DWORD *)buf = cases[i].exact + 4;
        CHECK(fn(buf) == OLEUI_ERR_CBSTRUCTINCORRECT, "%s(cb=exact+4)", cases[i].name);
        *(DWORD *)buf = cases[i].exact;
        CHECK(fn(buf) == OLEUI_CANCEL, "%s(cb=exact=%lu)", cases[i].name, (unsigned long)cases[i].exact);
    }
    /* Explicit S148-RP-25 probe: OleUIInsertObjectW(cb=200) -> 103 */
    dlg_t pInsW = (dlg_t)(void *)GetProcAddress(od, "OleUIInsertObjectW");
    if (pInsW) {
        memset(buf, 0, sizeof buf);
        *(DWORD *)buf = 200;
        CHECK(pInsW(buf) == OLEUI_ERR_CBSTRUCTINCORRECT, "OleUIInsertObjectW(cb=200) -> 103");
    }
    FreeLibrary(od);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_open5_pss();
    test_open6_profapi();
    test_open7_geo();
    test_open8_xps();
    test_open9_thread_profiling();
    test_open10_wbemdisp();
    test_open11_lsa_logon();
    test_open12_coremessaging();
    test_open13_icontext();
    test_open15_ncrypt();
    test_open18_pagesetup();
    test_open19_oledlg();

    CoUninitialize();
    if (g_fail) {
        printf("TEST_S148_W2_1440 FAILED (%ld)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_S148_W2_1440 OK\n");
    return 0;
}
