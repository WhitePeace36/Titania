/* wave_1108: Wine/XP behaviour replaced by Windows 11 26100's (the 877-unit Wine conformance run on 26100):
 * RtlQueryAtomInAtomTable reads NameLength first for every atom; CoWaitForMultipleHandles' *index on a timeout (WAIT_TIMEOUT,
 * untouched in an STA);
 * CoRevokeClassObject from another apartment; the event log checks the handle first; idle thread pool workers and
 * wait threads run APCs; GetThreadGroupAffinity(NULL) per architecture; msvcrt strtol/strtoul clear errno, _gmtime32
 * and _gmtime64 take -43200..-1; WldpGetLockdownPolicy S_OK; IHolographicSpaceInterop::CreateForWindow checks the IID
 * first; a PER ASN1 module keeps no functions; GetDllDirectoryA's trailing backslash; CreateEnvironmentBlock's
 * SystemRoot; GetSecurityIdEx2 without a buffer; NetWkstaTransportEnum's total. */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <urlmon.h>
#include <userenv.h>
#include <lm.h>
#include <msasn1.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define FN(mod, name) ((void *)GetProcAddress(LoadLibraryA(mod), name))

/* ---- 1. RtlQueryAtomInAtomTable */
static void atoms(void)
{
    NTSTATUS (WINAPI *create)(ULONG, void **) = FN("ntdll.dll", "RtlCreateAtomTable");
    NTSTATUS (WINAPI *destroy)(void *) = FN("ntdll.dll", "RtlDestroyAtomTable");
    NTSTATUS (WINAPI *add)(void *, const WCHAR *, USHORT *) = FN("ntdll.dll", "RtlAddAtomToAtomTable");
    NTSTATUS (WINAPI *query)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *) = FN("ntdll.dll", "RtlQueryAtomInAtomTable");
    void *t = NULL;
    USHORT a = 0;
    ULONG ref, pin, len;
    CHECK(create && destroy && add && query);
    if (!create || !destroy || !add || !query) return;
    CHECK(!create(37, &t) && t);
    CHECK(!add(t, L"Wave1108", &a) && a >= 0xC000);
    /* no NameLength: an access violation for every atom, ref and pin untouched (Wine's ntdll atom.c 369-392) */
    USHORT list[5] = { 0, 1, 0xBFFF, 0xC000, a };
    for (int i = 0; i < 5; i++) {
        ref = pin = 0x55;
        CHECK(query(t, list[i], &ref, &pin, NULL, NULL) == (NTSTATUS)0xC0000005 && ref == 0x55 && pin == 0x55);
    }
    len = 0;
    CHECK(query(t, 0, NULL, NULL, NULL, &len) == (NTSTATUS)0xC000000D);
    CHECK(query(t, (USHORT)(a + 1), NULL, NULL, NULL, &len) == (NTSTATUS)0xC0000008);
    ref = pin = 0;
    CHECK(query(t, 1, &ref, &pin, NULL, &len) == 0 && ref == 1 && pin == 1);
    ref = 0; pin = 9;
    CHECK(query(t, a, &ref, &pin, NULL, &len) == 0 && ref == 1 && pin == 0);
    destroy(t);
}

/* ---- 2. CoWaitForMultipleHandles, CoRevokeClassObject */
static void cowait(void)
{
    HANDLE ev[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    DWORD idx = 0xdeadbeef;
    CHECK(CoWaitForMultipleHandles(0, 10, 2, ev, &idx) == RPC_S_CALLPENDING && idx == WAIT_TIMEOUT);   /* Windows 11, wave_1108:57/58 */
    idx = 0xdeadbeef;
    CHECK(CoWaitForMultipleHandles(COWAIT_WAITALL, 10, 2, ev, &idx) == RPC_S_CALLPENDING && idx == WAIT_TIMEOUT);
    CHECK(CoWaitForMultipleHandles(0, 0, 2, ev, NULL) == E_INVALIDARG);
    idx = 0xdeadbeef;
    CHECK(CoWaitForMultipleHandles(0, 0, 0, NULL, &idx) == E_INVALIDARG && idx == 0);
    idx = 0xdeadbeef;
    CHECK(CoWaitForMultipleHandles(0, 0, 1, NULL, &idx) == E_INVALIDARG && idx == 0);
    idx = 0xdeadbeef;
    CHECK(CoWaitForMultipleHandles(0, 0, 0, ev, &idx) == RPC_E_NO_SYNC && idx == 0);
    SetEvent(ev[1]);
    idx = 0xdeadbeef;
    CHECK(CoWaitForMultipleHandles(0, 10, 2, ev, &idx) == S_OK && idx == 1);
    CloseHandle(ev[0]); CloseHandle(ev[1]);
}

static LONG cf_refs = 1;
static HRESULT WINAPI cf_qi(IClassFactory *f, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = f; InterlockedIncrement(&cf_refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *f) { return InterlockedIncrement(&cf_refs); }
static ULONG WINAPI cf_release(IClassFactory *f) { return InterlockedDecrement(&cf_refs); }
static HRESULT WINAPI cf_create(IClassFactory *f, IUnknown *o, REFIID iid, void **out) { *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cf_lock(IClassFactory *f, BOOL l) { return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory cf = { &cf_vtbl };
static const CLSID CLSID_Wave1108 = { 0x1108c0de, 0x1108, 0x4c0d, { 0x80, 0x11, 0x08, 0x11, 0x08, 0x11, 0x08, 0x11 } };
static DWORD revoke_cookie;
static HRESULT revoke_hr;
static DWORD WINAPI revoke_thread(void *arg)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    revoke_hr = CoRevokeClassObject(revoke_cookie);
    CoUninitialize();
    return 0;
}
static DWORD WINAPI sta_thread(void *arg)
{
    IClassFactory *got = NULL;
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    /* an STA's wait pumps: a timeout leaves *index */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD idx = 0xdeadbeef;
    PostThreadMessageW(GetCurrentThreadId(), WM_USER, 0, 0);
    CHECK(CoWaitForMultipleHandles(0, 20, 1, &ev, &idx) == RPC_S_CALLPENDING && idx == 0xdeadbeef);
    CloseHandle(ev);
    LONG base = cf_refs;
    CHECK(CoRegisterClassObject(&CLSID_Wave1108, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &revoke_cookie) == S_OK);
    CHECK(cf_refs > base);
    HANDLE t = CreateThread(NULL, 0, revoke_thread, NULL, 0, NULL);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(revoke_hr == S_OK);   /* Win8+: any apartment (XP: RPC_E_WRONG_THREAD) */
    /* but the registration stays its owner's (Windows 11, wave_1108:111/112) */
    CHECK(CoGetClassObject(&CLSID_Wave1108, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&got) == S_OK && got == (IClassFactory *)&cf);
    if (got) IClassFactory_Release(got);
    CHECK(cf_refs == base + 1);
    CHECK(CoRevokeClassObject(revoke_cookie) == S_OK);
    CHECK(cf_refs == base);
    CoUninitialize();
    return 0;
}

/* ---- 3. event log: the handle first */
static void eventlog(void)
{
    DWORD n = 0xdeadbeef, rd = 0xdeadbeef, need = 0xdeadbeef;
    BOOL (WINAPI *info)(HANDLE, DWORD, void *, DWORD, DWORD *) = FN("advapi32.dll", "GetEventLogInformation");
    BYTE buf[256];
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetOldestEventLogRecord(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(info && !info(NULL, 1, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!BackupEventLogA(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, 0, 0, NULL, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(NULL, 0, 0, NULL, 0, &rd, &need) && GetLastError() == ERROR_INVALID_HANDLE && rd == 0xdeadbeef && need == 0xdeadbeef);
    HANDLE h = OpenEventLogA(NULL, "Application");
    CHECK(h != NULL);
    if (!h) return;
    /* with a good handle the other checks stay */
    SetLastError(0xdeadbeef);
    CHECK(!GetNumberOfEventLogRecords(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetOldestEventLogRecord(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(info && !info(h, 1, buf, sizeof buf, &n) && GetLastError() == ERROR_INVALID_LEVEL);
    SetLastError(0xdeadbeef);
    CHECK(info && !info(h, 0, NULL, 0, NULL) && GetLastError() == RPC_X_NULL_REF_POINTER);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(h, 0, 0, buf, sizeof buf, &rd, &need) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ReadEventLogA(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, NULL, sizeof buf, &rd, &need) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!BackupEventLogA(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetNumberOfEventLogRecords(h, &n));
    CloseEventLog(h);
}

/* ---- 4. APCs on thread pool threads (Vista+) */
static HANDLE done_sem;
static volatile DWORD cb_tid;
static void CALLBACK wait_cb(void *ctx, BOOLEAN timed_out) { cb_tid = GetCurrentThreadId(); ReleaseSemaphore(done_sem, 1, NULL); }
static void CALLBACK apc_cb(ULONG_PTR arg) { ReleaseSemaphore(done_sem, 1, NULL); }
static DWORD WINAPI work_cb(void *arg) { ReleaseSemaphore(done_sem, 1, NULL); return 0; }
static void pool_apcs(void)
{
    NTSTATUS (WINAPI *reg)(HANDLE *, HANDLE, WAITORTIMERCALLBACK, void *, ULONG, ULONG) = FN("ntdll.dll", "RtlRegisterWait");
    NTSTATUS (WINAPI *dereg)(HANDLE, HANDLE) = FN("ntdll.dll", "RtlDeregisterWaitEx");
    static const ULONG flags[] = { WT_EXECUTEDEFAULT, WT_EXECUTEINIOTHREAD, WT_EXECUTEINWAITTHREAD };
    CHECK(reg && dereg);
    if (!reg || !dereg) return;
    done_sem = CreateSemaphoreW(NULL, 0, 16, NULL);
    for (int i = 0; i < 3; i++) {
        HANDLE trig = CreateSemaphoreW(NULL, 0, 1, NULL), w = NULL;
        cb_tid = 0;
        CHECK(!reg(&w, trig, wait_cb, NULL, INFINITE, flags[i]) && w);
        ReleaseSemaphore(trig, 1, NULL);
        CHECK(WaitForSingleObject(done_sem, 5000) == WAIT_OBJECT_0);
        CHECK(cb_tid && cb_tid != GetCurrentThreadId());
        HANDLE th = OpenThread(THREAD_SET_CONTEXT, FALSE, cb_tid);
        CHECK(th != NULL);
        if (th) {
            CHECK(QueueUserAPC(apc_cb, th, 0));
            /* Win11: the idle worker or wait thread runs it (Wine's threadpool.c 387/413 expect XP's WAIT_TIMEOUT) */
            CHECK(WaitForSingleObject(done_sem, 5000) == WAIT_OBJECT_0);
            CloseHandle(th);
        }
        if (w) CHECK(!dereg(w, INVALID_HANDLE_VALUE));
        CloseHandle(trig);
    }
    /* the pool still runs work after the APCs */
    for (int i = 0; i < 4; i++) CHECK(QueueUserWorkItem(work_cb, NULL, WT_EXECUTEDEFAULT));
    for (int i = 0; i < 4; i++) CHECK(WaitForSingleObject(done_sem, 5000) == WAIT_OBJECT_0);
    CloseHandle(done_sem);
}

/* ---- 5. GetThreadGroupAffinity */
static void group_affinity(void)
{
    BOOL (WINAPI *get)(HANDLE, GROUP_AFFINITY *) = FN("kernel32.dll", "GetThreadGroupAffinity");
    GROUP_AFFINITY ga;
    CHECK(get != NULL);
    if (!get) return;
    SetLastError(0xdeadbeef);
    CHECK(!get(GetCurrentThread(), NULL));
#ifdef _WIN64
    CHECK(GetLastError() == ERROR_NOACCESS);
#else
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
#endif
    SetLastError(0xdeadbeef);
    CHECK(!get(GetCurrentThread(), (GROUP_AFFINITY *)1) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!get(NULL, &ga) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(get(GetCurrentThread(), &ga) && ga.Mask && ga.Group == 0);
}

/* ---- 6. msvcrt strtol/strtoul and gmtime */
struct crt_tm { int sec, min, hour, mday, mon, year, wday, yday, isdst; };
static void crt(void)
{
    HMODULE m = LoadLibraryA("msvcrt.dll"), u = LoadLibraryA("ucrtbase.dll");
    int *(__cdecl *merr)(void) = (void *)GetProcAddress(m, "_errno");
    long (__cdecl *mstrtol)(const char *, char **, int) = (void *)GetProcAddress(m, "strtol");
    unsigned long (__cdecl *mstrtoul)(const char *, char **, int) = (void *)GetProcAddress(m, "strtoul");
    struct crt_tm *(__cdecl *gm32)(const INT32 *) = (void *)GetProcAddress(m, "_gmtime32");
    int (__cdecl *gm32s)(struct crt_tm *, const INT32 *) = (void *)GetProcAddress(m, "_gmtime32_s");
    struct crt_tm *(__cdecl *gm64)(const INT64 *) = (void *)GetProcAddress(m, "_gmtime64");
    int (__cdecl *gm64s)(struct crt_tm *, const INT64 *) = (void *)GetProcAddress(m, "_gmtime64_s");
    CHECK(merr && mstrtol && mstrtoul && gm32 && gm32s && gm64 && gm64s);
    if (!merr || !mstrtol || !mstrtoul || !gm32 || !gm32s || !gm64 || !gm64s) return;
    char *e;
    *merr() = 9;
    CHECK(mstrtol("-1234", &e, 0) == -1234 && *merr() == 0);
    *merr() = 9;
    CHECK(mstrtoul("1234", &e, 0) == 1234 && *merr() == 0);
    *merr() = 9;
    CHECK(mstrtol("99999999999", &e, 10) == 0x7fffffff && *merr() == 34 /* ERANGE */);
    if (u) {   /* the UCRT's strtol keeps errno */
        int *(__cdecl *uerr)(void) = (void *)GetProcAddress(u, "_errno");
        long (__cdecl *ustrtol)(const char *, char **, int) = (void *)GetProcAddress(u, "strtol");
        CHECK(uerr && ustrtol);
        if (uerr && ustrtol) { *uerr() = 9; CHECK(ustrtol("-1234", &e, 0) == -1234 && *uerr() == 9); }
    }

    INT32 t32 = -1;
    struct crt_tm *p, tm;
    p = gm32(&t32);
    CHECK(p && p->year == 70 && p->mon == 0 && p->mday == 1 && p->hour == 0 && p->min == 0 && p->sec == -1);
    memset(&tm, 0xcc, sizeof tm);
    CHECK(gm32s(&tm, &t32) == 0 && tm.year == 70 && tm.sec == -1);
    t32 = -43200;
    memset(&tm, 0xcc, sizeof tm);
    CHECK(gm32(&t32) != NULL && gm32s(&tm, &t32) == 0 && tm.year == 70 && tm.hour == -12 && tm.min == 0 && tm.sec == 0);
    t32 = -43201;
    *merr() = 0;
    CHECK(gm32(&t32) == NULL && *merr() == 22 /* EINVAL */);
    memset(&tm, 0, sizeof tm);
    CHECK(gm32s(&tm, &t32) == 22 && tm.year == -1);
    CHECK(gm32(NULL) == NULL);

    INT64 t64 = -1;
    memset(&tm, 0xcc, sizeof tm);
    p = gm64(&t64);
    CHECK(p && p->year == 69 && p->hour == 23 && p->min == 59 && p->sec == 59);
    CHECK(gm64s(&tm, &t64) == 0 && tm.year == 69 && tm.mon == 11 && tm.mday == 31 && tm.hour == 23 && tm.sec == 59);
    t64 = -43200;
    CHECK(gm64(&t64) != NULL && gm64s(&tm, &t64) == 0 && tm.year == 69 && tm.hour == 12);
    t64 = -43201;
    CHECK(gm64(&t64) == NULL);
    memset(&tm, 0, sizeof tm);
    CHECK(gm64s(&tm, &t64) == 22 && tm.year == -1 && tm.hour == -1);
    t64 = 32535291599LL;   /* _MAX__TIME64_T + 46800: 3001-01-01 20:59:59 UTC (Win11 26100 msvcrt) */
    p = gm64(&t64);
    CHECK(p != NULL && p->year == 1101 && p->mon == 0 && p->mday == 1 && p->hour == 20 && p->min == 59 && p->sec == 59);
    CHECK(gm64s(&tm, &t64) == 0 && tm.year == 1101 && tm.hour == 20 && tm.sec == 59);
    t64++;
    CHECK(gm64(&t64) == NULL && gm64s(&tm, &t64) == 22);
}

/* ---- 7. WldpGetLockdownPolicy */
static void wldp(void)
{
    HRESULT (WINAPI *get)(const void *, DWORD *, DWORD) = FN("wldp.dll", "WldpGetLockdownPolicy");
    DWORD state = 0xdeadbeef;
    CHECK(get != NULL);
    if (!get) return;
    CHECK(get(NULL, &state, 0) == S_OK && state == 0x80000000 /* WLDP_LOCKDOWN_DEFINED_FLAG */);
    CHECK(get(NULL, NULL, 0) == E_INVALIDARG);
    state = 0xdeadbeef;
    CHECK(get(NULL, &state, 1) == E_INVALIDARG && state == 0xdeadbeef);
}

/* ---- 8. IHolographicSpaceInterop::CreateForWindow */
typedef struct interop interop;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(interop *, REFIID, void **);
    ULONG (WINAPI *AddRef)(interop *);
    ULONG (WINAPI *Release)(interop *);
    HRESULT (WINAPI *GetIids)(interop *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(interop *, void **);
    HRESULT (WINAPI *GetTrustLevel)(interop *, int *);
    HRESULT (WINAPI *CreateForWindow)(interop *, HWND, REFIID, void **);
} interop_vtbl;
struct interop { const interop_vtbl *lpVtbl; };
static const GUID IID_IActivationFactory_ = { 0x00000035, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IHolographicSpaceInterop_ = { 0x5c4ee536, 0x6a98, 0x4b86, { 0xa1, 0x70, 0x58, 0x70, 0x13, 0xd6, 0xfd, 0x4b } };
static const GUID IID_IHolographicSpace_ = { 0x4380dba6, 0x5e78, 0x434f, { 0x80, 0x7c, 0x34, 0x33, 0xd1, 0xef, 0xe8, 0xb7 } };
static void holographic(void)
{
    HRESULT (WINAPI *mk)(const WCHAR *, UINT32, void **) = FN("combase.dll", "WindowsCreateString");
    HRESULT (WINAPI *del)(void *) = FN("combase.dll", "WindowsDeleteString");
    HRESULT (WINAPI *getf)(void *, REFIID, void **) = FN("combase.dll", "RoGetActivationFactory");
    static const WCHAR name[] = L"Windows.Graphics.Holographic.HolographicSpace";
    void *hs = NULL;
    IUnknown *f = NULL;
    interop *in = NULL;
    CHECK(mk && del && getf);
    if (!mk || !del || !getf) return;
    CHECK(mk(name, (UINT32)wcslen(name), &hs) == S_OK);
    CHECK(getf(hs, &IID_IActivationFactory_, (void **)&f) == S_OK && f);
    del(hs);
    if (!f) return;
    CHECK(IUnknown_QueryInterface(f, &IID_IHolographicSpaceInterop_, (void **)&in) == S_OK && in);
    if (in) {
        void *out = (void *)0xdeadbeef;
        /* the IID before the window (Wine's perception.c 241) */
        CHECK(in->lpVtbl->CreateForWindow(in, (HWND)0xdeadbeef, &IID_IHolographicSpaceInterop_, &out) == E_NOINTERFACE && out == NULL);
        out = (void *)0xdeadbeef;
        CHECK(in->lpVtbl->CreateForWindow(in, (HWND)0xdeadbeef, &IID_IHolographicSpace_, &out) == E_INVALIDARG && out == NULL);
        out = (void *)0xdeadbeef;
        CHECK(in->lpVtbl->CreateForWindow(in, NULL, &IID_IHolographicSpaceInterop_, &out) == E_INVALIDARG && out == (void *)0xdeadbeef);
        in->lpVtbl->Release(in);
    }
    IUnknown_Release(f);
}

/* ---- 9. ASN1_CreateModule */
static ASN1error_e WINAPI asn_enc(ASN1encoding_t e, ASN1uint32_t tag, void *data) { return ASN1_SUCCESS; }
static ASN1error_e WINAPI asn_dec(ASN1decoding_t d, ASN1uint32_t tag, void *data) { return ASN1_SUCCESS; }
static void WINAPI asn_free(void *p) { }
static void asn1(void)
{
    ASN1module_t (WINAPI *create)(ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t, const ASN1GenericFun_t[],
                                  const ASN1GenericFun_t[], const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t) = FN("msasn1.dll", "ASN1_CreateModule");
    void (WINAPI *close)(ASN1module_t) = FN("msasn1.dll", "ASN1_CloseModule");
    ASN1GenericFun_t enc[1] = { (ASN1GenericFun_t)asn_enc }, dec[1] = { (ASN1GenericFun_t)asn_dec };
    ASN1FreeFun_t fr[1] = { asn_free };
    ASN1uint32_t size[1] = { 4 };
    CHECK(create && close);
    if (!create || !close) return;
    ASN1module_t mod = create(ASN1_THIS_VERSION, ASN1_PER_RULE_ALIGNED, ASN1FLAGS_NOASSERT, 1, enc, dec, fr, size, 0x1108);
    CHECK(mod != NULL);
    if (mod) {
        CHECK(mod->eRule == ASN1_PER_RULE_ALIGNED && mod->cPDUs == 1 && mod->apfnFreeMemory == fr && mod->acbStructSize == size);
        CHECK(!mod->PER.apfnEncoder && !mod->PER.apfnDecoder);   /* Win7+ (Wine's asn1.c 80/82: XP's tables) */
        close(mod);
    }
    mod = create(ASN1_THIS_VERSION, ASN1_BER_RULE_DER, ASN1FLAGS_NOASSERT, 1, enc, dec, fr, size, 0x1108);
    CHECK(mod != NULL);
    if (mod) {
        CHECK(mod->BER.apfnEncoder == (const ASN1BerEncFun_t *)enc && mod->BER.apfnDecoder == (const ASN1BerDecFun_t *)dec);
        close(mod);
    }
}

/* ---- 10. GetDllDirectoryA, CreateEnvironmentBlock */
static void dlldir_env(void)
{
    static const char dir[] = "C:\\Some\\Path\\";
    char a[MAX_PATH];
    WCHAR w[MAX_PATH];
    DWORD len = (DWORD)strlen(dir);
    CHECK(SetDllDirectoryA(dir));
    memset(a, 'A', sizeof a);
    CHECK(GetDllDirectoryA(len + 1, a) == len - 1 && !strcmp(a, dir) && a[len + 1] == 'A');
    CHECK(GetDllDirectoryA(MAX_PATH, a) == len - 1 && !strcmp(a, dir));
    CHECK(GetDllDirectoryA(len, a) == len + 1 && a[0] == 0);
    CHECK(GetDllDirectoryW(len + 1, w) == len && !lstrcmpW(w, L"C:\\Some\\Path\\"));
    CHECK(SetDllDirectoryA("C:\\Some\\Path"));
    CHECK(GetDllDirectoryA(MAX_PATH, a) == len - 1 && !strcmp(a, "C:\\Some\\Path"));
    CHECK(SetDllDirectoryA(NULL));

    WCHAR sysroot[MAX_PATH], want[MAX_PATH + 16];
    char saved[MAX_PATH];
    DWORD had = GetEnvironmentVariableA("SystemRoot", saved, sizeof saved);
    UINT n = GetSystemWindowsDirectoryW(sysroot, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    wsprintfW(want, L"SystemRoot=%s", sysroot);
    CHECK(SetEnvironmentVariableA("SystemRoot", "overwrite"));
    for (int inherit = 0; inherit < 2; inherit++) {
        WCHAR *env = NULL;
        int found = 0;
        CHECK(CreateEnvironmentBlock((void **)&env, NULL, inherit));
        for (WCHAR *p = env; p && *p; p += lstrlenW(p) + 1)
            if (!_wcsnicmp(p, L"SystemRoot=", 11)) { found = 1; CHECK(!lstrcmpiW(p, want)); }
        CHECK(found);
        if (env) DestroyEnvironmentBlock(env);
    }
    SetEnvironmentVariableA("SystemRoot", had && had < sizeof saved ? saved : NULL);
}

/* ---- 11. GetSecurityIdEx2 */
static void security_id(void)
{
    HRESULT (WINAPI *mksm)(IServiceProvider *, IInternetSecurityManager **, DWORD) = FN("urlmon.dll", "CoInternetCreateSecurityManager");
    HRESULT (WINAPI *mkuri)(const WCHAR *, DWORD, DWORD_PTR, IUri **) = FN("urlmon.dll", "CreateUri");
    IInternetSecurityManager *sm = NULL;
    IInternetSecurityManagerEx2 *sm2 = NULL;
    IUri *uri = NULL;
    BYTE buf[512];
    DWORD size;
    CHECK(mksm && mkuri);
    if (!mksm || !mkuri) return;
    CHECK(mksm(NULL, &sm, 0) == S_OK && sm);
    if (!sm) return;
    CHECK(IInternetSecurityManager_QueryInterface(sm, &IID_IInternetSecurityManagerEx2, (void **)&sm2) == S_OK && sm2);
    CHECK(mkuri(L"http://www.winehq.org", 0, 0, &uri) == S_OK && uri);
    if (sm2 && uri) {
        size = sizeof buf;
        CHECK(IInternetSecurityManagerEx2_GetSecurityIdEx2(sm2, uri, NULL, &size, 0) == S_OK && size == sizeof buf);
        CHECK(IInternetSecurityManagerEx2_GetSecurityIdEx2(sm2, uri, buf, NULL, 0) == E_INVALIDARG);
        CHECK(IInternetSecurityManagerEx2_GetSecurityIdEx2(sm2, NULL, buf, &size, 0) == E_INVALIDARG);
        size = sizeof buf;
        CHECK(IInternetSecurityManagerEx2_GetSecurityIdEx2(sm2, uri, buf, &size, 0) == S_OK && size > 0 && size < sizeof buf);
        /* the URL form keeps refusing a missing buffer */
        size = sizeof buf;
        CHECK(IInternetSecurityManager_GetSecurityId(sm, L"http://www.winehq.org", NULL, &size, 0) == E_INVALIDARG);
    }
    if (uri) IUri_Release(uri);
    if (sm2) IInternetSecurityManagerEx2_Release(sm2);
    IInternetSecurityManager_Release(sm);
}

/* ---- 12. NetWkstaTransportEnum */
static void wksta(void)
{
    BYTE *buf = NULL;
    DWORD er = 0xdeadbeef, tot = 0xdeadbeef, rh = 0;
    CHECK(NetWkstaTransportEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(buf && er >= 1 && tot == 0);   /* Win7+: no total when all fit (Wine's wksta.c 148) */
    if (buf) NetApiBufferFree(buf);
    CHECK(NetWkstaTransportEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, NULL, NULL) == RPC_X_NULL_REF_POINTER);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    atoms();
    cowait();
    HANDLE t = CreateThread(NULL, 0, sta_thread, NULL, 0, NULL);
    WaitForSingleObject(t, 20000); CloseHandle(t);
    eventlog();
    pool_apcs();
    group_affinity();
    crt();
    wldp();
    holographic();
    asn1();
    dlldir_env();
    security_id();
    wksta();
    CoUninitialize();
    if (fails) { printf("wave_1108: %d failures\n", fails); return 1; }
    printf("WAVE_1108 OK\n");
    return 0;
}
