/*
 * Sweep-119 Wave 2 Win11 26100 oracle parity regression test:
 *  1. S119-OPEN-6:  CUIAutomation / CUIAutomation8 brings up and holds the process implicit MTA past Release().
 *  2. S119-OPEN-8:  CoInitializeSecurity returns RPC_E_TOO_LATE (0x80010119) after CoMarshalInterface /
 *                   CoMarshalInterThreadInterfaceInStream / CoUnmarshalInterface, and resets when last apartment exits.
 *  3. Win11 RoGetActivationFactory implicit MTA hold: implicit-MTA RoGetActivationFactory leaves 1 bounded sticky
 *                   process-wide implicit MTA hold alive past CoDecrementMTAUsage (explicit MTA still tears down cleanly).
 *  4. S119-OPEN-9:  OleIsCurrentClipboard returns S_FALSE after OleUninitialize even with outer CoInitializeEx active,
 *                   and keeps IDataObject refcount=2 across OleUninitialize & CoUninitialize (Win11 refs=2/2/2).
 *  5. S119-OPEN-13: SHGetKnownFolderPath supports FOLDERID_Playlists & FOLDERID_GameTasks and matches Win11 26100
 *                   existence/creation semantics (0 verifies -> 0x80070002 when missing; KF_FLAG_DONT_VERIFY skips
 *                   verify without creating; KF_FLAG_CREATE creates).
 *  6. S119-OPEN-14: DefWindowProc(WM_PRINT) paints NC frame for PRF_NONCLIENT (LastError=0), offsets client origin
 *                   by (client_x, client_y) for PRF_NONCLIENT|PRF_CLIENT, restores DC, and keeps PRF_CLIENT-only at (0,0).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pfn_CoGetAptType)(int *, int *);
typedef HRESULT (WINAPI *pfn_CoIncMTA)(void **);
typedef HRESULT (WINAPI *pfn_CoDecMTA)(void *);
typedef HRESULT (WINAPI *pfn_CoInitSec)(void *, LONG, void *, void *, DWORD, DWORD, void *, DWORD, void *);
typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_t, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_WinCreateStr)(const WCHAR *, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WinDelStr)(HSTRING_t);
typedef HRESULT (WINAPI *pfn_SHGetKF)(const GUID *, DWORD, HANDLE, WCHAR **);

static const GUID k_CLSID_CUIAutomation  = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87, 0x54,0x10,0x3e,0xef,0x59,0x4e } };
static const GUID k_CLSID_CUIAutomation8 = { 0xe22ad333, 0xb25f, 0x460c, { 0x83,0xd0, 0x05,0x81,0x10,0x73,0x95,0xc9 } };
static const GUID k_IID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID k_IID_DummyMissing     = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa, 0xbb,0xcc,0xdd,0xee,0xff,0x01 } };

static const GUID k_KF_System     = { 0x1ac14e77, 0x02e7, 0x4e5d, { 0xb7,0x44, 0x2e,0xb1,0xae,0x51,0x98,0xb7 } };
static const GUID k_KF_Desktop    = { 0xb4bfcc3a, 0xdb2c, 0x424c, { 0xb0,0x29, 0x7f,0xe9,0x9a,0x87,0xc6,0x41 } };
static const GUID k_KF_SavedGames = { 0x4c5c32ff, 0xbb9d, 0x43b0, { 0xb5,0xb4, 0x2d,0x72,0xe5,0x4e,0xaa,0xa4 } };
static const GUID k_KF_Playlists  = { 0xde92c1c7, 0x837f, 0x4f69, { 0xa3,0xbb, 0x86,0xe6,0x31,0x20,0x4a,0x23 } };
static const GUID k_KF_GameTasks  = { 0x054fae61, 0x4dd8, 0x4787, { 0x80,0xb6, 0x09,0x02,0x20,0xc4,0xb7,0x00 } };
static const GUID k_KF_LocalLow   = { 0xa520a1a4, 0x1780, 0x4ff6, { 0xbd,0x18, 0x16,0x73,0x43,0xc5,0xaf,0x16 } };

typedef struct {
    HRESULT hr;
    int apt;
    int qual;
} AptSnap;

static DWORD WINAPI worker_snap_proc(void *p)
{
    AptSnap *s = (AptSnap *)p;
    HMODULE m = LoadLibraryA("ole32.dll");
    pfn_CoGetAptType fn = m ? (pfn_CoGetAptType)(void *)GetProcAddress(m, "CoGetApartmentType") : NULL;
    s->hr = E_NOTIMPL;
    s->apt = -9;
    s->qual = -9;
    if (fn) s->hr = fn(&s->apt, &s->qual);
    return 0;
}

static void probe_worker_mta(AptSnap *s)
{
    HANDLE th = CreateThread(NULL, 0, worker_snap_proc, s, 0, NULL);
    CHECK(th != NULL, "CreateThread(worker_snap_proc) failed");
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
}

/* ================================================================== 1. S119-OPEN-6 (CUIAutomation / CUIAutomation8) */
static void child_uia(int v8)
{
    AptSnap before, during, after;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    probe_worker_mta(&before);
    CHECK(before.hr == CO_E_NOTINITIALIZED, "UIA(v8=%d) before must be CO_E_NOTINITIALIZED, got %#lx", v8, (unsigned long)before.hr);

    const GUID *clsid = v8 ? &k_CLSID_CUIAutomation8 : &k_CLSID_CUIAutomation;
    if (v8) {
        /* Failed QI must not spin up the MTA hold */
        IUnknown *bad = NULL;
        HRESULT hbad = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &k_IID_DummyMissing, (void **)&bad);
        CHECK(hbad == E_NOINTERFACE && bad == NULL, "UIA8 bad QI hr=%#lx", (unsigned long)hbad);
        AptSnap mid;
        probe_worker_mta(&mid);
        CHECK(mid.hr == CO_E_NOTINITIALIZED, "UIA8 failed QI must not acquire MTA, got %#lx", (unsigned long)mid.hr);
    }

    IUnknown *u = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u != NULL, "CoCreateInstance(UIA v8=%d) hr=%#lx", v8, (unsigned long)hr);
    probe_worker_mta(&during);
    CHECK(during.hr == S_OK && during.apt == 1 && during.qual == 1,
          "UIA(v8=%d) during expected S_OK/1/1, got %#lx/%d/%d", v8, (unsigned long)during.hr, during.apt, during.qual);

    if (u) IUnknown_Release(u);
    probe_worker_mta(&after);
    CHECK(after.hr == S_OK && after.apt == 1 && after.qual == 1,
          "UIA(v8=%d) after Release expected S_OK/1/1, got %#lx/%d/%d", v8, (unsigned long)after.hr, after.apt, after.qual);

    /* Second create+release stays bounded & healthy */
    u = NULL;
    hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u != NULL, "CoCreateInstance #2 (UIA v8=%d) hr=%#lx", v8, (unsigned long)hr);
    if (u) IUnknown_Release(u);
    CoUninitialize();
}

/* R1 #2: concurrent first-time CUIAutomation creators must never observe uninitialized MTA after S_OK */
typedef struct {
    HANDLE ev_go;
    int ro_mode;
    HSTRING_t hs;
    pfn_RoGetAF pRoAF;
    pfn_CoGetAptType pGetApt;
    HRESULT op_hr;
    HRESULT apt_hr;
    int apt;
    int qual;
} RaceCtx;

static DWORD WINAPI mta_race_worker(void *p)
{
    RaceCtx *c = (RaceCtx *)p;
    if (!c->ro_mode) CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    WaitForSingleObject(c->ev_go, 5000);
    if (!c->ro_mode) {
        IUnknown *u = NULL;
        c->op_hr = CoCreateInstance(&k_CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        if (u) IUnknown_Release(u);
        /* Probe from an uninitialized worker thread immediately after CoCreateInstance returns S_OK */
        AptSnap s;
        probe_worker_mta(&s);
        c->apt_hr = s.hr; c->apt = s.apt; c->qual = s.qual;
        CoUninitialize();
    } else {
        IUnknown *af = NULL;
        c->op_hr = c->pRoAF(c->hs, &k_IID_IActivationFactory, (void **)&af);
        if (af) IUnknown_Release(af);
        c->apt_hr = c->pGetApt(&c->apt, &c->qual);
    }
    return 0;
}

static void child_mta_race(int ro_mode)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hcb  = LoadLibraryA("combase.dll");
    pfn_CoIncMTA pInc = hole ? (pfn_CoIncMTA)(void *)GetProcAddress(hole, "CoIncrementMTAUsage") : NULL;
    pfn_CoDecMTA pDec = hole ? (pfn_CoDecMTA)(void *)GetProcAddress(hole, "CoDecrementMTAUsage") : NULL;
    pfn_CoGetAptType pGetApt = hole ? (pfn_CoGetAptType)(void *)GetProcAddress(hole, "CoGetApartmentType") : NULL;
    pfn_RoGetAF pRoAF = hcb ? (pfn_RoGetAF)(void *)GetProcAddress(hcb, "RoGetActivationFactory") : NULL;
    pfn_WinCreateStr pMkStr = hcb ? (pfn_WinCreateStr)(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    pfn_WinDelStr pDelStr = hcb ? (pfn_WinDelStr)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
    if (!pInc || !pDec || !pGetApt || !pRoAF || !pMkStr || !pDelStr) { CHECK(0, "race missing procs"); return; }

    void *cookie = NULL;
    HSTRING_t hs = NULL;
    if (ro_mode) {
        CHECK(pInc(&cookie) == S_OK && cookie != NULL, "race CoIncrementMTAUsage");
        CHECK(pMkStr(L"Windows.Foundation.Uri", 22, &hs) == S_OK && hs != NULL, "race WindowsCreateString");
    }

    HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    RaceCtx ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        ctx[i].ev_go = ev_go;
        ctx[i].ro_mode = ro_mode;
        ctx[i].hs = hs;
        ctx[i].pRoAF = pRoAF;
        ctx[i].pGetApt = pGetApt;
        ctx[i].op_hr = E_FAIL;
        ctx[i].apt_hr = E_FAIL;
        th[i] = CreateThread(NULL, 0, mta_race_worker, &ctx[i], 0, NULL);
    }
    SetEvent(ev_go);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        if (th[i]) CloseHandle(th[i]);
        CHECK(ctx[i].op_hr == S_OK && ctx[i].apt_hr == S_OK && ctx[i].apt == 1 && ctx[i].qual == 1,
              "race(ro=%d)[%d] op=%#lx apt=%#lx/%d/%d", ro_mode, i,
              (unsigned long)ctx[i].op_hr, (unsigned long)ctx[i].apt_hr, ctx[i].apt, ctx[i].qual);
    }
    CloseHandle(ev_go);
    if (ro_mode) {
        CHECK(pDec(cookie) == S_OK, "race CoDecrementMTAUsage");
        AptSnap after;
        probe_worker_mta(&after);
        CHECK(after.hr == S_OK && after.apt == 1 && after.qual == 1,
              "race(ro=1) after dec expected S_OK/1/1, got %#lx/%d/%d", (unsigned long)after.hr, after.apt, after.qual);
        pDelStr(hs);
    }
}

/* ================================================================== 2. S119-OPEN-8 (CoInitializeSecurity after marshal) */
static void child_coinitsec_marshal(int mode)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    pfn_CoInitSec pInitSec = hole ? (pfn_CoInitSec)(void *)GetProcAddress(hole, "CoInitializeSecurity") : NULL;
    CHECK(pInitSec != NULL, "missing CoInitializeSecurity");
    if (!pInitSec) return;

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
    if (mode == 0) {
        /* CoMarshalInterface */
        hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)stm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(hr == S_OK, "CoMarshalInterface hr=%#lx", (unsigned long)hr);
        HRESULT hrs = pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
        CHECK(hrs == (HRESULT)0x80010119L, "CoInitializeSecurity after CoMarshalInterface expected RPC_E_TOO_LATE, got %#lx", (unsigned long)hrs);
        LARGE_INTEGER z; z.QuadPart = 0;
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        CoReleaseMarshalData(stm);
        IStream_Release(stm);
        /* Exiting last apartment resets security so a fresh apartment can call CoInitializeSecurity again */
        CoUninitialize();
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        hrs = pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
        CHECK(hrs == S_OK, "CoInitializeSecurity after STA reset expected S_OK, got %#lx", (unsigned long)hrs);
        CoUninitialize();
    } else if (mode == 1) {
        /* CoMarshalInterThreadInterfaceInStream */
        IStream *ms = NULL;
        hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)stm, &ms);
        CHECK(hr == S_OK && ms != NULL, "CoMarshalInterThreadInterfaceInStream hr=%#lx", (unsigned long)hr);
        HRESULT hrs = pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
        CHECK(hrs == (HRESULT)0x80010119L, "CoInitializeSecurity after CoMarshalInterThread expected RPC_E_TOO_LATE, got %#lx", (unsigned long)hrs);
        if (ms) { CoReleaseMarshalData(ms); IStream_Release(ms); }
        IStream_Release(stm);
        CoUninitialize();
    } else if (mode == 2) {
        /* Direct StdMarshal::MarshalInterface locks COM security */
        IMarshal *sm = NULL;
        hr = CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)stm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sm);
        CHECK(hr == S_OK && sm != NULL, "CoGetStandardMarshal hr=%#lx", (unsigned long)hr);
        if (sm) {
            hr = IMarshal_MarshalInterface(sm, stm, &IID_IUnknown, stm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == S_OK, "StdMarshal::MarshalInterface hr=%#lx", (unsigned long)hr);
            IMarshal_Release(sm);
        }
        HRESULT hrs = pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
        CHECK(hrs == (HRESULT)0x80010119L, "CoInitializeSecurity after StdMarshal expected RPC_E_TOO_LATE, got %#lx", (unsigned long)hrs);
        LARGE_INTEGER z; z.QuadPart = 0;
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        CoReleaseMarshalData(stm);
        IStream_Release(stm);
        CoUninitialize();
    } else {
        /* R1 #3: CoUnmarshalInterface on a fresh apartment after STA reset also locks COM security */
        IUnknown *ftm = NULL;
        hr = CoCreateFreeThreadedMarshaler((IUnknown *)stm, &ftm);
        CHECK(hr == S_OK && ftm != NULL, "CoCreateFreeThreadedMarshaler hr=%#lx", (unsigned long)hr);
        IStream *ms = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &ms);
        if (ftm && ms) {
            hr = CoMarshalInterface(ms, &IID_IUnknown, ftm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == S_OK, "CoMarshalInterface(FTM) hr=%#lx", (unsigned long)hr);
            /* Exit STA to reset com_security_set, then re-enter STA and unmarshal FTM stream */
            CoUninitialize();
            CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
            LARGE_INTEGER z; z.QuadPart = 0;
            IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
            IUnknown *unm = NULL;
            hr = CoUnmarshalInterface(ms, &IID_IUnknown, (void **)&unm);
            CHECK(hr == S_OK && unm != NULL, "CoUnmarshalInterface(FTM) hr=%#lx", (unsigned long)hr);
            HRESULT hrs = pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
            CHECK(hrs == (HRESULT)0x80010119L, "CoInitializeSecurity after CoUnmarshalInterface expected RPC_E_TOO_LATE, got %#lx", (unsigned long)hrs);
            if (unm) IUnknown_Release(unm);
        }
        if (ms) IStream_Release(ms);
        if (ftm) IUnknown_Release(ftm);
        IStream_Release(stm);
        CoUninitialize();
    }
}

/* ================================================================== 3. Win11 RoGetActivationFactory implicit MTA hold */
static void child_ro_mta(int explicit_mta)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hcb  = LoadLibraryA("combase.dll");
    pfn_CoIncMTA pInc = hole ? (pfn_CoIncMTA)(void *)GetProcAddress(hole, "CoIncrementMTAUsage") : NULL;
    pfn_CoDecMTA pDec = hole ? (pfn_CoDecMTA)(void *)GetProcAddress(hole, "CoDecrementMTAUsage") : NULL;
    pfn_RoGetAF pRoAF = hcb ? (pfn_RoGetAF)(void *)GetProcAddress(hcb, "RoGetActivationFactory") : NULL;
    pfn_WinCreateStr pMkStr = hcb ? (pfn_WinCreateStr)(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    pfn_WinDelStr pDelStr = hcb ? (pfn_WinDelStr)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
    CHECK(pInc && pDec && pRoAF && pMkStr && pDelStr, "missing WinRT/MTA procs");
    if (!pInc || !pDec || !pRoAF || !pMkStr || !pDelStr) return;

    HSTRING_t hs = NULL;
    CHECK(pMkStr(L"Windows.Foundation.Uri", 22, &hs) == S_OK && hs != NULL, "WindowsCreateString");

    if (!explicit_mta) {
        void *cookie = NULL;
        CHECK(pInc(&cookie) == S_OK && cookie != NULL, "CoIncrementMTAUsage");
        for (int i = 0; i < 4; i++) {
            IUnknown *af = NULL;
            HRESULT hr = pRoAF(hs, &k_IID_IActivationFactory, (void **)&af);
            CHECK(hr == S_OK && af != NULL, "implicit-MTA RoGetActivationFactory[%d] hr=%#lx", i, (unsigned long)hr);
            if (af) IUnknown_Release(af);
        }
        AptSnap during, after;
        probe_worker_mta(&during);
        CHECK(during.hr == S_OK && during.apt == 1 && during.qual == 1,
              "Ro implicit during expected S_OK/1/1, got %#lx/%d/%d", (unsigned long)during.hr, during.apt, during.qual);
        CHECK(pDec(cookie) == S_OK, "CoDecrementMTAUsage");
        probe_worker_mta(&after);
        CHECK(after.hr == S_OK && after.apt == 1 && after.qual == 1,
              "Ro implicit after CoDecrementMTAUsage expected Win11 S_OK/1/1, got %#lx/%d/%d",
              (unsigned long)after.hr, after.apt, after.qual);
    } else {
        /* Explicit MTA thread calling RoGetActivationFactory must still tear down cleanly on CoUninitialize */
        CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx(MTA)");
        IUnknown *af = NULL;
        HRESULT hr = pRoAF(hs, &k_IID_IActivationFactory, (void **)&af);
        CHECK(hr == S_OK && af != NULL, "explicit-MTA RoGetActivationFactory hr=%#lx", (unsigned long)hr);
        if (af) IUnknown_Release(af);
        CoUninitialize();
        AptSnap after;
        probe_worker_mta(&after);
        CHECK(after.hr == CO_E_NOTINITIALIZED,
              "explicit-MTA after CoUninitialize must be CO_E_NOTINITIALIZED, got %#lx", (unsigned long)after.hr);
    }
    pDelStr(hs);
}

/* ================================================================== 4. S119-OPEN-9 (OleIsCurrentClipboard) */
typedef struct {
    const IEnumFORMATETCVtbl *lpVtbl;
    LONG refs;
    int pos;
} MinEnum;
static HRESULT WINAPI me_qi(IEnumFORMATETC *i, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) { InterlockedIncrement(&((MinEnum *)i)->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI me_ar(IEnumFORMATETC *i) { return (ULONG)InterlockedIncrement(&((MinEnum *)i)->refs); }
static ULONG WINAPI me_rl(IEnumFORMATETC *i) { ULONG r = (ULONG)InterlockedDecrement(&((MinEnum *)i)->refs); if (!r) free(i); return r; }
static HRESULT WINAPI me_next(IEnumFORMATETC *i, ULONG c, FORMATETC *rg, ULONG *f) {
    MinEnum *e = (MinEnum *)i;
    if (f) *f = 0;
    if (!c || e->pos > 0) return S_FALSE;
    FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    rg[0] = fe; e->pos = 1; if (f) *f = 1;
    return c == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI me_skip(IEnumFORMATETC *i, ULONG c) { ((MinEnum *)i)->pos += (int)c; return S_OK; }
static HRESULT WINAPI me_reset(IEnumFORMATETC *i) { ((MinEnum *)i)->pos = 0; return S_OK; }
static HRESULT WINAPI me_clone(IEnumFORMATETC *i, IEnumFORMATETC **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IEnumFORMATETCVtbl g_me_vtbl = { me_qi, me_ar, me_rl, me_next, me_skip, me_reset, me_clone };

typedef struct {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
} MinDO;
static HRESULT WINAPI md_qi(IDataObject *i, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) { InterlockedIncrement(&((MinDO *)i)->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((MinDO *)i)->refs); }
static ULONG WINAPI md_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((MinDO *)i)->refs); }
static HRESULT WINAPI md_gd(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i;(void)f;(void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI md_gdh(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI md_qgd(IDataObject *i, FORMATETC *f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI md_gcfe(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i;(void)a;(void)b; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI md_sd(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI md_efe(IDataObject *i, DWORD d, IEnumFORMATETC **o) {
    (void)i;
    if (d != DATADIR_GET) { *o = NULL; return E_NOTIMPL; }
    MinEnum *e = (MinEnum *)calloc(1, sizeof *e);
    if (!e) { *o = NULL; return E_OUTOFMEMORY; }
    e->lpVtbl = &g_me_vtbl; e->refs = 1; *o = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI md_da(IDataObject *i, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)i;(void)f;(void)fl;(void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI md_du(IDataObject *i, DWORD c) { (void)i;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI md_eda(IDataObject *i, IEnumSTATDATA **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_md_vtbl = { md_qi, md_ar, md_rl, md_gd, md_gdh, md_qgd, md_gcfe, md_sd, md_efe, md_da, md_du, md_eda };

static void child_oleclip(void)
{
    MinDO obj = { &g_md_vtbl, 1 };
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT hr_ole = OleInitialize(NULL);
    CHECK(hr_co == S_OK && hr_ole == S_OK, "CoInit/OleInit %#lx/%#lx", (unsigned long)hr_co, (unsigned long)hr_ole);
    CHECK(OleSetClipboard((IDataObject *)&obj) == S_OK, "OleSetClipboard");
    LONG rc_set = obj.refs;
    HRESULT cur1 = OleIsCurrentClipboard((IDataObject *)&obj);
    CHECK(rc_set == 2 && cur1 == S_OK, "before OleUninit expected refs=2 cur1=S_OK, got %ld/%#lx", rc_set, (unsigned long)cur1);

    OleUninitialize();
    LONG rc_after_ole = obj.refs;
    HRESULT cur2 = OleIsCurrentClipboard((IDataObject *)&obj);
    CHECK(rc_after_ole == 2 && cur2 == S_FALSE,
          "after OleUninit (outer CoInit alive) expected refs=2 cur2=S_FALSE, got %ld/%#lx", rc_after_ole, (unsigned long)cur2);

    CoUninitialize();
    LONG rc_after_co = obj.refs;
    CHECK(rc_after_co == 2, "after CoUninit expected refs=2 (Win11 26100 refs=2/2/2), got %ld", rc_after_co);

    /* Re-initializing OLE later: detached object is NOT current, and OleSetClipboard(NULL) releases it cleanly */
    CHECK(OleInitialize(NULL) == S_OK, "re-OleInitialize");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj) == S_FALSE, "re-init OleIsCurrentClipboard must be S_FALSE");
    CHECK(OleSetClipboard(NULL) == S_OK, "cleanup OleSetClipboard(NULL)");
    CHECK(obj.refs == 1, "after cleanup OleSetClipboard(NULL) expected refs=1, got %ld", obj.refs);
    OleUninitialize();
}

/* ================================================================== 5. S119-OPEN-13 (SHGetKnownFolderPath) */
static void test_known_folders(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    pfn_SHGetKF fn = sh ? (pfn_SHGetKF)(void *)GetProcAddress(sh, "SHGetKnownFolderPath") : NULL;
    CHECK(fn != NULL, "missing SHGetKnownFolderPath");
    if (!fn) return;

    /* System, Desktop, SavedGames, GameTasks: exist & succeed under both KF_FLAG_DONT_VERIFY and 0 */
    const GUID *exist_ids[4] = { &k_KF_System, &k_KF_Desktop, &k_KF_SavedGames, &k_KF_GameTasks };
    const char *exist_names[4] = { "System", "Desktop", "SavedGames", "GameTasks" };
    for (int i = 0; i < 4; i++) {
        WCHAR *p_dv = NULL, *p0 = NULL;
        HRESULT h_dv = fn(exist_ids[i], 0x4000u /* KF_FLAG_DONT_VERIFY */, NULL, &p_dv);
        CHECK(h_dv == S_OK && p_dv != NULL, "KF %s DONT_VERIFY hr=%#lx", exist_names[i], (unsigned long)h_dv);
        if (p_dv) {
            DWORD attr = GetFileAttributesW(p_dv);
            CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
                  "KF %s expected existing dir (%ls), attr=%#lx", exist_names[i], p_dv, (unsigned long)attr);
        }
        HRESULT h0 = fn(exist_ids[i], 0, NULL, &p0);
        CHECK(h0 == S_OK && p0 != NULL, "KF %s flags=0 hr=%#lx", exist_names[i], (unsigned long)h0);
        if (i == 3 && p0) {
            CHECK(wcsstr(p0, L"\\Microsoft\\Windows\\GameExplorer") != NULL,
                  "KF GameTasks unexpected path: %ls", p0);
        }
        if (p_dv) CoTaskMemFree(p_dv);
        if (p0) CoTaskMemFree(p0);
    }

    /* Playlists: does NOT exist initially -> DONT_VERIFY succeeds without creating, flags=0 fails 0x80070002, CREATE creates */
    WCHAR *p_dv = NULL, *p0 = NULL, *p_cr = NULL;
    HRESULT h_dv = fn(&k_KF_Playlists, 0x4000u, NULL, &p_dv);
    CHECK(h_dv == S_OK && p_dv != NULL, "KF Playlists DONT_VERIFY hr=%#lx", (unsigned long)h_dv);
    if (p_dv) {
        CHECK(wcsstr(p_dv, L"\\Music\\Playlists") != NULL, "KF Playlists unexpected path: %ls", p_dv);
        /* Ensure clean non-existent starting state (in case a prior run left it) */
        RemoveDirectoryW(p_dv);
        CHECK(GetFileAttributesW(p_dv) == INVALID_FILE_ATTRIBUTES, "KF Playlists must not exist before CREATE");

        HRESULT h0 = fn(&k_KF_Playlists, 0, NULL, &p0);
        CHECK(h0 == (HRESULT)0x80070002L && p0 == NULL,
              "KF Playlists flags=0 on missing dir expected 0x80070002/NULL, got %#lx/%p", (unsigned long)h0, (void *)p0);
        CHECK(GetFileAttributesW(p_dv) == INVALID_FILE_ATTRIBUTES, "KF Playlists flags=0 must NOT create dir");

        HRESULT hcr = fn(&k_KF_Playlists, 0x8000u /* KF_FLAG_CREATE */, NULL, &p_cr);
        CHECK(hcr == S_OK && p_cr != NULL, "KF Playlists KF_FLAG_CREATE hr=%#lx", (unsigned long)hcr);
        CHECK(GetFileAttributesW(p_dv) != INVALID_FILE_ATTRIBUTES, "KF Playlists KF_FLAG_CREATE must create dir");

        HRESULT h0_after = fn(&k_KF_Playlists, 0, NULL, &p0);
        CHECK(h0_after == S_OK && p0 != NULL, "KF Playlists flags=0 after CREATE hr=%#lx", (unsigned long)h0_after);
        if (p0) { CoTaskMemFree(p0); p0 = NULL; }
        if (p_cr) { CoTaskMemFree(p_cr); p_cr = NULL; }

        /* Cleanup and re-verify missing returns 0x80070002 again */
        RemoveDirectoryW(p_dv);
        h0 = fn(&k_KF_Playlists, 0, NULL, &p0);
        CHECK(h0 == (HRESULT)0x80070002L && p0 == NULL,
              "KF Playlists flags=0 after RemoveDirectory expected 0x80070002, got %#lx", (unsigned long)h0);
        if (p0) CoTaskMemFree(p0);
        CoTaskMemFree(p_dv);
    }

    /* R1 #1: service-account token FOLDERID_LocalAppDataLow with dwFlags=0 must succeed (S_OK) */
    HANDLE stok = NULL;
    if (LogonUserA("LocalService", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &stok) && stok) {
        WCHAR *sp = NULL;
        HRESULT hs = fn(&k_KF_LocalLow, 0, stok, &sp);
        CHECK(hs == S_OK && sp != NULL && wcsstr(sp, L"AppData\\LocalLow") != NULL,
              "KF LocalAppDataLow(LocalService, flags=0) expected S_OK, got %#lx (%ls)", (unsigned long)hs, sp ? sp : L"(null)");
        if (sp) CoTaskMemFree(sp);
        CloseHandle(stok);
    } else {
        CHECK(0, "LogonUserA(LocalService) failed err=%lu", (unsigned long)GetLastError());
    }
}

/* ================================================================== 6. S119-OPEN-14 (WM_PRINT PRF_NONCLIENT) */
static LRESULT CALLBACK print_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PRINTCLIENT) {
        RECT rc;
        HBRUSH br = CreateSolidBrush(RGB(0, 255, 0));
        GetClientRect(h, &rc);
        FillRect((HDC)w, &rc, br);
        DeleteObject(br);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_wm_print_nc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = print_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S119Wave2PrintWnd";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassW(&wc);

    HWND w = CreateWindowExW(0, L"S119Wave2PrintWnd", L"Pr", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 160, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindowExW(S119Wave2PrintWnd)");
    if (!w) return;

    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 160;
    bi.bmiHeader.biHeight = -120;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    DWORD *px = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    CHECK(dc && bm && px, "CreateDIBSection");
    if (dc && bm && px) {
        HGDIOBJ obm = SelectObject(dc, bm);
        for (int i = 0; i < 160 * 120; i++) px[i] = 0x00123456u;

        SetLastError(0x12345u);
        LRESULT r1 = SendMessageW(w, WM_PRINT, (WPARAM)dc, PRF_NONCLIENT);
        DWORD le1 = GetLastError();
        GdiFlush();
        int nc_changed = 0, green_nc_only = 0;
        for (int i = 0; i < 160 * 120; i++) {
            DWORD c = px[i] & 0xFFFFFFu;
            if (c != 0x123456u) nc_changed++;
            if (c == 0x00FF00u) green_nc_only++;
        }
        POINT org = { -1, -1 };
        GetViewportOrgEx(dc, &org);
        CHECK(r1 == 1 && le1 == 0, "WM_PRINT(PRF_NONCLIENT) expected ret=1 err=0, got %ld err=%lu", (long)r1, (unsigned long)le1);
        CHECK(nc_changed > 0 && green_nc_only == 0, "PRF_NONCLIENT nc_changed=%d green_nc_only=%d", nc_changed, green_nc_only);
        CHECK(org.x == 0 && org.y == 0, "PRF_NONCLIENT must preserve DC viewport org (%ld,%ld)", (long)org.x, (long)org.y);

        /* PRF_NONCLIENT | PRF_CLIENT */
        for (int i = 0; i < 160 * 120; i++) px[i] = 0x00123456u;
        LRESULT r2 = SendMessageW(w, WM_PRINT, (WPARAM)dc, PRF_NONCLIENT | PRF_CLIENT);
        GdiFlush();
        int green_both = 0, top_y_green = -1, left_x_green = 9999;
        for (int i = 0; i < 160 * 120; i++) {
            if ((px[i] & 0xFFFFFFu) == 0x00FF00u) {
                int y = i / 160, x = i % 160;
                if (top_y_green < 0) top_y_green = y;
                if (x < left_x_green) left_x_green = x;
                green_both++;
            }
        }
        RECT wr;
        POINT pt = { 0, 0 };
        GetWindowRect(w, &wr);
        ClientToScreen(w, &pt);
        int off_x = (int)(pt.x - wr.left);
        int off_y = (int)(pt.y - wr.top);
        GetViewportOrgEx(dc, &org);
        CHECK(r2 == 1 && green_both > 0, "PRF_NONCLIENT|PRF_CLIENT r2=%ld green=%d", (long)r2, green_both);
        CHECK(top_y_green == off_y && left_x_green == off_x,
              "PRF_NONCLIENT|PRF_CLIENT green origin=(%d,%d) expected client_offset=(%d,%d)",
              left_x_green, top_y_green, off_x, off_y);
        CHECK(org.x == 0 && org.y == 0, "PRF_NONCLIENT|PRF_CLIENT must restore DC viewport org (%ld,%ld)", (long)org.x, (long)org.y);

        /* PRF_CLIENT alone (without PRF_NONCLIENT) starts at (0,0) */
        for (int i = 0; i < 160 * 120; i++) px[i] = 0x00123456u;
        SendMessageW(w, WM_PRINT, (WPARAM)dc, PRF_CLIENT);
        GdiFlush();
        CHECK((px[0] & 0xFFFFFFu) == 0x00FF00u, "PRF_CLIENT-only must draw at (0,0), got %#lx", (unsigned long)(px[0] & 0xFFFFFFu));

        SelectObject(dc, obm);
        DeleteObject(bm);
        DeleteDC(dc);
    }
    DestroyWindow(w);
    UnregisterClassW(L"S119Wave2PrintWnd", wc.hInstance);
}

static void run_child(const char *arg)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %hs", self, arg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(%s) failed err=%lu", arg, (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CHECK(w == WAIT_OBJECT_0 && code == 0, "child %s wait=%lu exit=%lu", arg, (unsigned long)w, (unsigned long)code);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "--uia"))               child_uia(0);
        else if (!strcmp(argv[1], "--uia8"))         child_uia(1);
        else if (!strcmp(argv[1], "--uia-race"))     child_mta_race(0);
        else if (!strcmp(argv[1], "--ro-race"))      child_mta_race(1);
        else if (!strcmp(argv[1], "--sec-marshal"))  child_coinitsec_marshal(0);
        else if (!strcmp(argv[1], "--sec-itf"))      child_coinitsec_marshal(1);
        else if (!strcmp(argv[1], "--sec-stdm"))     child_coinitsec_marshal(2);
        else if (!strcmp(argv[1], "--sec-unmarshal")) child_coinitsec_marshal(3);
        else if (!strcmp(argv[1], "--ro-imp"))       child_ro_mta(0);
        else if (!strcmp(argv[1], "--ro-exp"))       child_ro_mta(1);
        else if (!strcmp(argv[1], "--oleclip"))      child_oleclip();
        else { fprintf(stderr, "unknown child arg %s\n", argv[1]); return 2; }
        return g_fail ? 1 : 0;
    }

    run_child("--uia");
    run_child("--uia8");
    run_child("--uia-race");
    run_child("--ro-race");
    run_child("--sec-marshal");
    run_child("--sec-itf");
    run_child("--sec-stdm");
    run_child("--sec-unmarshal");
    run_child("--ro-imp");
    run_child("--ro-exp");
    run_child("--oleclip");
    test_known_folders();
    test_wm_print_nc();

    if (g_fail) {
        fprintf(stderr, "TEST_S119_WAVE2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S119_WAVE2_1440 OK\n");
    return 0;
}
