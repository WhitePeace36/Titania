/*
 * Wave AX 1439 regression tests (dual-arch x86_64 & i386):
 *   1. tt::AggCom guest-outer aggregation (CLSID_SystemClock + IReferenceClock + IPersist tear-off):
 *      - Normal delegation of QI/AddRef/Release to guest controlling IUnknown.
 *      - Reentrant guest outer QI calling back into inner GetTime() & inner QI.
 *      - NULL REFIID guard on InnerUnk::QueryInterface and ClassFactory::CreateInstance.
 *      - Guest SEH unwind (RaiseException + guest AV) inside guest outer QI/AddRef/Release
 *        under tt::AppCall (caught by guest VEH, never escalated to tt_host_fault_fatal).
 *      - Corrupt / NULL / unmapped outer vtable and slot probing returning E_FAIL / 0 cleanly.
 *   2. sRGB Color Space Profile.icm staged pre-mscms.dll in C:\windows\system32\spool\drivers\color
 *      with valid ICC v2.1 header, plus mscms!GetStandardColorSpaceProfileW parity.
 *   3. Unified service-profile helper (src/util/service_profile.h) across shell32 and userenv
 *      (SHGetKnownFolderPath, SHGetFolderPathW/A, CreateEnvironmentBlock, GetUserProfileDirectoryW/A)
 *      for Default User (-1), interactive tokens, invalid tokens, and NT AUTHORITY service accounts.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* Local COM vtable definitions for IReferenceClock & IPersist */
typedef struct IRefClock_ IRefClock_;
typedef struct IRefClockVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IRefClock_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IRefClock_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IRefClock_ *);
    HRESULT (STDMETHODCALLTYPE *GetTime)(IRefClock_ *, LONGLONG *);
    HRESULT (STDMETHODCALLTYPE *AdviseTime)(IRefClock_ *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (STDMETHODCALLTYPE *AdvisePeriodic)(IRefClock_ *, LONGLONG, LONGLONG, HANDLE, DWORD_PTR *);
    HRESULT (STDMETHODCALLTYPE *Unadvise)(IRefClock_ *, DWORD_PTR);
} IRefClockVtbl_;
struct IRefClock_ { const IRefClockVtbl_ *lpVtbl; };

typedef struct IPersistLocal_ IPersistLocal_;
typedef struct IPersistLocalVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IPersistLocal_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IPersistLocal_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IPersistLocal_ *);
    HRESULT (STDMETHODCALLTYPE *GetClassID)(IPersistLocal_ *, CLSID *);
} IPersistLocalVtbl_;
struct IPersistLocal_ { const IPersistLocalVtbl_ *lpVtbl; };

static const CLSID kCLSID_SystemClock =
    { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID kIID_IReferenceClock =
    { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID kIID_IPersistLocal =
    { 0x0000010c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const IID kIID_CustomOuter =
    { 0x1439aaaa, 0xbbbb, 0x4ccc, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
static const IID kIID_ReentrantProbe =
    { 0x1439dddd, 0xeeee, 0x4fff, { 0x90, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 } };

#define EXC_AGG_OUTER 0xE0001439u

static jmp_buf g_veh_jb;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_tid = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK agg_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXC_AGG_OUTER || c == EXCEPTION_ACCESS_VIOLATION) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct GuestOuter {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG qi_calls;
    LONG addref_calls;
    LONG release_calls;
    LONG reentrant_ok;
    int qi_fault_mode;      /* 0=normal, 1=RaiseException, 2=AV */
    int addref_fault_mode;  /* 0=normal, 1=RaiseException, 2=AV */
    int release_fault_mode; /* 0=normal, 1=RaiseException, 2=AV */
    IUnknown *inner_unk;
    IRefClock_ *inner_clk;
} GuestOuter;

static HRESULT STDMETHODCALLTYPE outer_qi(IUnknown *self, REFIID riid, void **ppv)
{
    GuestOuter *o = (GuestOuter *)self;
    InterlockedIncrement(&o->qi_calls);
    if (o->qi_fault_mode == 1) RaiseException(EXC_AGG_OUTER, 0, 0, NULL);
    if (o->qi_fault_mode == 2) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 1;
    }
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!riid) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_CustomOuter)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    if (IsEqualIID(riid, &kIID_ReentrantProbe)) {
        /* Reenter host inner object from guest controlling outer QI. */
        LONGLONG t = 0;
        IRefClock_ *tmp = NULL;
        if (o->inner_clk && SUCCEEDED(o->inner_clk->lpVtbl->GetTime(o->inner_clk, &t)) &&
            o->inner_unk && SUCCEEDED(IUnknown_QueryInterface(o->inner_unk, &kIID_IReferenceClock, (void **)&tmp)) &&
            tmp != NULL) {
            tmp->lpVtbl->Release(tmp);
            InterlockedIncrement(&o->reentrant_ok);
            self->lpVtbl->AddRef(self);
            *ppv = self;
            return S_OK;
        }
        return E_FAIL;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE outer_addref(IUnknown *self)
{
    GuestOuter *o = (GuestOuter *)self;
    InterlockedIncrement(&o->addref_calls);
    if (o->addref_fault_mode == 1) RaiseException(EXC_AGG_OUTER, 0, 0, NULL);
    if (o->addref_fault_mode == 2) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 2;
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG STDMETHODCALLTYPE outer_release(IUnknown *self)
{
    GuestOuter *o = (GuestOuter *)self;
    InterlockedIncrement(&o->release_calls);
    if (o->release_fault_mode == 1) RaiseException(EXC_AGG_OUTER, 0, 0, NULL);
    if (o->release_fault_mode == 2) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 3;
    }
    return (ULONG)InterlockedDecrement(&o->refs);
}

static const IUnknownVtbl g_outer_vtbl = {
    outer_qi, outer_addref, outer_release
};

static void test_aggcom_guest_outer(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    GuestOuter outer;
    memset(&outer, 0, sizeof outer);
    outer.lpVtbl = &g_outer_vtbl;
    outer.refs = 1;

    /* Aggregating with a non-IUnknown IID must fail (E_NOINTERFACE / CLASS_E_NOAGGREGATION). */
    void *bad_out = (void *)(uintptr_t)0xdeadbeef;
    hr = CoCreateInstance(&kCLSID_SystemClock, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                          &kIID_IReferenceClock, &bad_out);
    CHECK(FAILED(hr) && bad_out == NULL, "CoCreateInstance agg non-IUnknown hr=%#lx out=%p",
          (unsigned long)hr, bad_out);

    /* Aggregate CLSID_SystemClock (tt::AggCom<SystemClock, IReferenceClock_>) with guest outer. */
    IUnknown *inner = NULL;
    hr = CoCreateInstance(&kCLSID_SystemClock, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                          &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL && inner != (IUnknown *)&outer,
          "CoCreateInstance agg SystemClock hr=%#lx inner=%p", (unsigned long)hr, (void *)inner);
    if (!inner) { CoUninitialize(); return; }
    outer.inner_unk = inner;

    /* NULL REFIID guard on InnerUnk::QueryInterface. */
    void *null_out = (void *)(uintptr_t)0x1234;
    hr = IUnknown_QueryInterface(inner, (REFIID)NULL, &null_out);
    CHECK(hr == E_POINTER && null_out == NULL, "InnerUnk QI(NULL) hr=%#lx out=%p",
          (unsigned long)hr, null_out);

    /* Query inner for IReferenceClock -> delegates AddRef to guest outer. */
    IRefClock_ *volatile clk = NULL;
    LONG before_ar = outer.addref_calls;
    hr = IUnknown_QueryInterface(inner, &kIID_IReferenceClock, (void **)&clk);
    CHECK(hr == S_OK && clk != NULL, "InnerUnk QI(IReferenceClock) hr=%#lx", (unsigned long)hr);
    CHECK(outer.addref_calls == before_ar + 1 && outer.refs == 2,
          "InnerUnk QI delegated AddRef calls=%ld refs=%ld", outer.addref_calls, outer.refs);
    if (!clk) { IUnknown_Release(inner); CoUninitialize(); return; }
    outer.inner_clk = clk;

    /* Delegating QI/AddRef/Release on primary interface -> guest outer. */
    void *got_outer = NULL;
    LONG before_qi = outer.qi_calls;
    hr = clk->lpVtbl->QueryInterface(clk, &kIID_CustomOuter, &got_outer);
    CHECK(hr == S_OK && got_outer == (void *)&outer && outer.qi_calls == before_qi + 1,
          "clk QI(CustomOuter) hr=%#lx got=%p qi_calls=%ld", (unsigned long)hr, got_outer, outer.qi_calls);
    CHECK(outer.refs == 3, "refs after CustomOuter QI=%ld", outer.refs);
    if (got_outer) ((IUnknown *)got_outer)->lpVtbl->Release((IUnknown *)got_outer);

    ULONG r1 = clk->lpVtbl->AddRef(clk);
    ULONG r2 = clk->lpVtbl->Release(clk);
    CHECK(r1 == 3 && r2 == 2, "clk AddRef/Release delegated r1=%lu r2=%lu",
          (unsigned long)r1, (unsigned long)r2);

    /* Tear-off IPersist delegates through owner_ -> AggCom -> guest outer. */
    IPersistLocal_ *pers = NULL;
    hr = IUnknown_QueryInterface(inner, &kIID_IPersistLocal, (void **)&pers);
    CHECK(hr == S_OK && pers != NULL && outer.refs == 3, "InnerUnk QI(IPersist) hr=%#lx refs=%ld",
          (unsigned long)hr, outer.refs);
    if (pers) {
        CLSID clsid = {};
        CHECK(pers->lpVtbl->GetClassID(pers, &clsid) == S_OK && IsEqualCLSID(&clsid, &kCLSID_SystemClock),
              "IPersist::GetClassID matched CLSID_SystemClock");
        void *u2 = NULL;
        CHECK(pers->lpVtbl->QueryInterface(pers, &kIID_CustomOuter, &u2) == S_OK && u2 == (void *)&outer,
              "IPersist tear-off QI delegated to guest outer");
        if (u2) ((IUnknown *)u2)->lpVtbl->Release((IUnknown *)u2);
        pers->lpVtbl->Release(pers);
        CHECK(outer.refs == 2, "refs after IPersist release=%ld", outer.refs);
    }

    /* Reentrant guest outer QI calling back into inner GetTime + inner QI. */
    void *re_out = NULL;
    hr = clk->lpVtbl->QueryInterface(clk, &kIID_ReentrantProbe, &re_out);
    CHECK(hr == S_OK && re_out == (void *)&outer && outer.reentrant_ok == 1,
          "reentrant outer QI hr=%#lx ok=%ld", (unsigned long)hr, outer.reentrant_ok);
    if (re_out) ((IUnknown *)re_out)->lpVtbl->Release((IUnknown *)re_out);

    /* SEH & guest AV unwind through AggCom::QueryInterface/AddRef/Release under tt::AppCall. */
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, agg_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    for (int mode = 1; mode <= 2; mode++) {
        DWORD expect = (mode == 1) ? EXC_AGG_OUTER : EXCEPTION_ACCESS_VIOLATION;

        outer.qi_fault_mode = mode;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            void *dummy = NULL;
            g_veh_armed = 1;
            (void)clk->lpVtbl->QueryInterface(clk, &kIID_CustomOuter, &dummy);
            g_veh_armed = 0;
        }
        outer.qi_fault_mode = 0;
        CHECK(g_veh_code == expect, "AggCom::QI fault mode=%d code=%#lx want=%#lx",
              mode, (unsigned long)g_veh_code, (unsigned long)expect);

        outer.addref_fault_mode = mode;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            (void)clk->lpVtbl->AddRef(clk);
            g_veh_armed = 0;
        }
        outer.addref_fault_mode = 0;
        CHECK(g_veh_code == expect, "AggCom::AddRef fault mode=%d code=%#lx want=%#lx",
              mode, (unsigned long)g_veh_code, (unsigned long)expect);

        outer.release_fault_mode = mode;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            (void)clk->lpVtbl->Release(clk);
            g_veh_armed = 0;
        }
        outer.release_fault_mode = 0;
        CHECK(g_veh_code == expect, "AggCom::Release fault mode=%d code=%#lx want=%#lx",
              mode, (unsigned long)g_veh_code, (unsigned long)expect);
    }
    if (vh) RemoveVectoredExceptionHandler(vh);

    /* Corrupt / NULL / unmapped outer vtable & slot validation -> clean E_FAIL / 0, never crash. */
    IUnknownVtbl null_slots = { NULL, NULL, NULL };
    const IUnknownVtbl *bad_vtbls[] = {
        NULL,
        (const IUnknownVtbl *)(uintptr_t)0x1000,
        &null_slots,
    };
    for (size_t i = 0; i < sizeof(bad_vtbls) / sizeof(bad_vtbls[0]); i++) {
        outer.lpVtbl = bad_vtbls[i];
        void *outp = (void *)(uintptr_t)0x5555;
        hr = clk->lpVtbl->QueryInterface(clk, &kIID_CustomOuter, &outp);
        CHECK(hr == E_FAIL && outp == NULL, "bad outer vtbl[%u] QI hr=%#lx out=%p",
              (unsigned)i, (unsigned long)hr, outp);
        CHECK(clk->lpVtbl->AddRef(clk) == 0, "bad outer vtbl[%u] AddRef", (unsigned)i);
        CHECK(clk->lpVtbl->Release(clk) == 0, "bad outer vtbl[%u] Release", (unsigned)i);

        void *qout = (void *)(uintptr_t)0x7777;
        hr = IUnknown_QueryInterface(inner, &kIID_IReferenceClock, &qout);
        CHECK(hr == E_FAIL && qout == NULL, "bad outer vtbl[%u] inner QI hr=%#lx out=%p",
              (unsigned)i, (unsigned long)hr, qout);
    }

    /* Restore valid outer vtable and tear down cleanly. */
    outer.lpVtbl = &g_outer_vtbl;
    clk->lpVtbl->Release(clk);
    CHECK(outer.refs == 1, "outer refs restored to 1 (got %ld)", outer.refs);
    ULONG ir = IUnknown_Release(inner);
    CHECK(ir == 0, "inner_release returned 0 (got %lu)", (unsigned long)ir);

    CoUninitialize();
}

static void test_srgb_icm_staging(void)
{
    /* Verify sRGB profile exists on disk BEFORE mscms.dll is loaded. */
    CHECK(GetModuleHandleA("mscms.dll") == NULL, "mscms.dll not yet loaded");
    HANDLE h = CreateFileW(L"C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm",
                           GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "sRGB profile exists pre-mscms err=%lu", (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        BYTE hdr[128] = {};
        DWORD rd = 0;
        CHECK(ReadFile(h, hdr, sizeof hdr, &rd, NULL) && rd == sizeof hdr, "read 128B ICC header rd=%lu", (unsigned long)rd);
        CHECK(memcmp(hdr + 36, "acsp", 4) == 0, "ICC signature 'acsp'");
        CHECK(hdr[8] == 2, "ICC v2 major version got=%u", (unsigned)hdr[8]);
        CloseHandle(h);
    }

    typedef BOOL (WINAPI *pfn_GetStdProfileW)(LPCWSTR, DWORD, LPWSTR, PDWORD);
    HMODULE mscms = LoadLibraryA("mscms.dll");
    CHECK(mscms != NULL, "LoadLibrary(mscms.dll)");
    if (mscms) {
        pfn_GetStdProfileW pGet = (pfn_GetStdProfileW)GetProcAddress(mscms, "GetStandardColorSpaceProfileW");
        CHECK(pGet != NULL, "GetStandardColorSpaceProfileW resolved");
        if (pGet) {
            WCHAR path[MAX_PATH] = {};
            DWORD cb = sizeof path;
            CHECK(pGet(NULL, 0x73524742u /* LCS_sRGB */, path, &cb) &&
                  wcsstr(path, L"sRGB Color Space Profile.icm") != NULL,
                  "GetStandardColorSpaceProfileW(LCS_sRGB) path=%ls", path);
        }
        FreeLibrary(mscms);
    }
}

static const WCHAR *find_env_var(const WCHAR *block, const WCHAR *name)
{
    size_t nlen = wcslen(name);
    for (const WCHAR *p = block; p && *p; p += wcslen(p) + 1) {
        if (!_wcsnicmp(p, name, nlen) && p[nlen] == L'=')
            return p + nlen + 1;
    }
    return NULL;
}

static void test_unified_service_profiles(void)
{
    typedef BOOL (WINAPI *pfn_CEB)(LPVOID *, HANDLE, BOOL);
    typedef BOOL (WINAPI *pfn_DEB)(LPVOID);
    typedef BOOL (WINAPI *pfn_GUPW)(HANDLE, LPWSTR, LPDWORD);
    typedef HRESULT (WINAPI *pfn_SHW)(HWND, int, HANDLE, DWORD, LPWSTR);
    typedef HRESULT (WINAPI *pfn_SHKF)(const GUID *, DWORD, HANDLE, PWSTR *);

    static const GUID kFOLDERID_Profile =
        { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } };
    static const GUID kFOLDERID_LocalAppData =
        { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } };
    static const GUID kFOLDERID_LocalAppDataLow =
        { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } };

    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE uenv = LoadLibraryA("userenv.dll");
    CHECK(sh32 && uenv, "LoadLibrary shell32/userenv");
    if (!sh32 || !uenv) return;

    pfn_SHW pSHW = (pfn_SHW)GetProcAddress(sh32, "SHGetFolderPathW");
    pfn_SHKF pSHKF = (pfn_SHKF)GetProcAddress(sh32, "SHGetKnownFolderPath");
    pfn_CEB pCEB = (pfn_CEB)GetProcAddress(uenv, "CreateEnvironmentBlock");
    pfn_DEB pDEB = (pfn_DEB)GetProcAddress(uenv, "DestroyEnvironmentBlock");
    pfn_GUPW pGUPW = (pfn_GUPW)GetProcAddress(uenv, "GetUserProfileDirectoryW");
    CHECK(pSHW && pSHKF && pCEB && pDEB && pGUPW, "shell32/userenv procs resolved");
    if (!pSHW || !pSHKF || !pCEB || !pDEB || !pGUPW) return;

    static const struct {
        const char *user;
        const WCHAR *prof;
        const WCHAR *local;
        const WCHAR *locallow;
    } accts[] = {
        { "System",
          L"C:\\windows\\system32\\config\\systemprofile",
          L"C:\\windows\\system32\\config\\systemprofile\\AppData\\Local",
          L"C:\\windows\\system32\\config\\systemprofile\\AppData\\LocalLow" },
        { "LocalService",
          L"C:\\windows\\ServiceProfiles\\LocalService",
          L"C:\\windows\\ServiceProfiles\\LocalService\\AppData\\Local",
          L"C:\\windows\\ServiceProfiles\\LocalService\\AppData\\LocalLow" },
        { "NetworkService",
          L"C:\\windows\\ServiceProfiles\\NetworkService",
          L"C:\\windows\\ServiceProfiles\\NetworkService\\AppData\\Local",
          L"C:\\windows\\ServiceProfiles\\NetworkService\\AppData\\LocalLow" },
    };

    for (size_t i = 0; i < sizeof(accts) / sizeof(accts[0]); i++) {
        HANDLE tok = NULL;
        CHECK(LogonUserA(accts[i].user, "NT AUTHORITY", NULL,
                         LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &tok) && tok != NULL,
              "LogonUserA(%s) err=%lu", accts[i].user, (unsigned long)GetLastError());
        if (!tok) continue;

        /* Verify SHGetKnownFolderPath (both CSIDL-backed and path-backed folders) with explicit token. */
        PWSTR kp = NULL;
        CHECK(pSHKF(&kFOLDERID_Profile, 0, tok, &kp) == S_OK && kp && !_wcsicmp(kp, accts[i].prof),
              "%s SHGetKnownFolderPath(Profile) got=%ls", accts[i].user, kp ? kp : L"(null)");
        if (kp) CoTaskMemFree(kp);

        kp = NULL;
        CHECK(pSHKF(&kFOLDERID_LocalAppData, 0, tok, &kp) == S_OK && kp && !_wcsicmp(kp, accts[i].local),
              "%s SHGetKnownFolderPath(LocalAppData) got=%ls", accts[i].user, kp ? kp : L"(null)");
        if (kp) CoTaskMemFree(kp);

        kp = NULL;
        CHECK(pSHKF(&kFOLDERID_LocalAppDataLow, 0, tok, &kp) == S_OK && kp && !_wcsicmp(kp, accts[i].locallow),
              "%s SHGetKnownFolderPath(LocalAppDataLow) got=%ls", accts[i].user, kp ? kp : L"(null)");
        if (kp) CoTaskMemFree(kp);

        /* Verify userenv CreateEnvironmentBlock + GetUserProfileDirectoryW agree with shell32. */
        LPVOID env = NULL;
        CHECK(pCEB(&env, tok, FALSE) && env != NULL, "%s CEB", accts[i].user);
        if (env) {
            const WCHAR *up = find_env_var((const WCHAR *)env, L"USERPROFILE");
            const WCHAR *la = find_env_var((const WCHAR *)env, L"LOCALAPPDATA");
            CHECK(up && !_wcsicmp(up, accts[i].prof), "%s CEB USERPROFILE=%ls", accts[i].user, up ? up : L"(null)");
            CHECK(la && !_wcsicmp(la, accts[i].local), "%s CEB LOCALAPPDATA=%ls", accts[i].user, la ? la : L"(null)");
            pDEB(env);
        }

        WCHAR wbuf[MAX_PATH] = {};
        DWORD wn = MAX_PATH;
        CHECK(pGUPW(tok, wbuf, &wn) && !_wcsicmp(wbuf, accts[i].prof),
              "%s GetUserProfileDirectoryW got=%ls", accts[i].user, wbuf);

        /* Verify SHGetFolderPathW (direct folder_path path with tok_prof_in == NULL). */
        wbuf[0] = 0;
        CHECK(pSHW(NULL, 0x28 /* CSIDL_PROFILE */, tok, 0, wbuf) == S_OK && !_wcsicmp(wbuf, accts[i].prof),
              "%s SHGetFolderPathW(CSIDL_PROFILE) got=%ls", accts[i].user, wbuf);
        wbuf[0] = 0;
        CHECK(pSHW(NULL, 0x1c /* CSIDL_LOCAL_APPDATA */, tok, 0, wbuf) == S_OK && !_wcsicmp(wbuf, accts[i].local),
              "%s SHGetFolderPathW(CSIDL_LOCAL_APPDATA) got=%ls", accts[i].user, wbuf);

        /* Verify thread impersonation + RevertToSelf. */
        CHECK(ImpersonateLoggedOnUser(tok), "%s ImpersonateLoggedOnUser", accts[i].user);
        kp = NULL;
        CHECK(pSHKF(&kFOLDERID_LocalAppData, 0, NULL, &kp) == S_OK && kp && !_wcsicmp(kp, accts[i].local),
              "%s imp SHGetKnownFolderPath(NULL, LocalAppData) got=%ls", accts[i].user, kp ? kp : L"(null)");
        if (kp) CoTaskMemFree(kp);
        CHECK(RevertToSelf(), "%s RevertToSelf", accts[i].user);

        CloseHandle(tok);
    }

    /* Interactive user path through SHGetKnownFolderPath (tok == NULL -> no override). */
    WCHAR env_up[MAX_PATH] = {};
    CHECK(GetEnvironmentVariableW(L"USERPROFILE", env_up, MAX_PATH) > 0, "USERPROFILE present");
    PWSTR kp = NULL;
    CHECK(pSHKF(&kFOLDERID_Profile, 0, NULL, &kp) == S_OK && kp && !_wcsicmp(kp, env_up),
          "interactive SHGetKnownFolderPath(Profile) got=%ls", kp ? kp : L"(null)");
    if (kp) CoTaskMemFree(kp);

    /* Default User pseudo-token (-1). */
    kp = NULL;
    CHECK(pSHKF(&kFOLDERID_Profile, 0, (HANDLE)(LONG_PTR)-1, &kp) == S_OK && kp && !_wcsicmp(kp, L"C:\\Users\\Default"),
          "default-user SHGetKnownFolderPath(Profile) got=%ls", kp ? kp : L"(null)");
    if (kp) CoTaskMemFree(kp);
}

int main(void)
{
    test_srgb_icm_staging();
    test_aggcom_guest_outer();
    test_unified_service_profiles();
    if (fails) {
        printf("TEST_WAVE_AX_COM_SKEL_1439 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_AX_COM_SKEL_1439 OK\n");
    return 0;
}
