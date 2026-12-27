/* Regression test for SIB-FIFO-OPEN-25/26/28, SIB-MTA-5, H19B-10, H19C-8 + FileView::map_fd race:
 *   1. SIB-FIFO-OPEN-25 (src/credman.cpp:220): CredReadW must not hang on a FIFO at credentials.dat.
 *   2. SIB-FIFO-OPEN-26 (src/taskschd_model.cpp:922,985; src/taskschd_engine.cpp:745,764):
 *      Task Scheduler state load must not hang on a FIFO at tasksched/state/<key>.
 *   3. SIB-FIFO-OPEN-28 (src/registry.cpp): checked in run_tests.sh harness via --check-prefix
 *      against FIFO system.reg, read-only FIFO system.reg.log, and FIFO system.reg.lock.
 *   4. SIB-MTA-5 (src/dsound_internal.h:828): ~DSound must keep the implicit MTA alive until
 *      after Device::shutdown() drains the mixer thread, then drop it cleanly.
 *   5. H19C-8 + FileView::map_fd race (src/crypt_msg.cpp):
 *      - WinVerifyTrust(WTD_CHOICE_CERT) must accept >64 pahStores and >1 MiB cbCertEncoded
 *        without artificial cap rejection.
 *      - CryptQueryObject(BLOB) UTF-16LE PEM base64 decode without throwing STL/cap.
 *      - FileView::map_fd PROT_NONE -> tt_vm_hide_range -> RW -> PROT_NONE -> unhide -> munmap
 *        never exposes a rogue PAGE_READWRITE mapping to concurrent VirtualQuery scans. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <wincred.h>
#include <taskschd.h>
#include <mmsystem.h>
#include <dsound.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <mssip.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ================================================================== 1. SIB-FIFO-OPEN-25: credman FIFO */
typedef struct {
    volatile BOOL ok;
    volatile DWORD err;
} cred_job_t;

static DWORD WINAPI cred_fifo_worker(void *arg)
{
    cred_job_t *j = (cred_job_t *)arg;
    PCREDENTIALW cred = NULL;
    SetLastError(0);
    j->ok = CredReadW(L"SIB_FIFO_OPEN_25_TARGET", CRED_TYPE_GENERIC, 0, &cred);
    j->err = GetLastError();
    if (cred) CredFree(cred);
    return 0;
}

static void test_sib_fifo_open_25_credman(void)
{
    cred_job_t j = { TRUE, 0 };
    HANDLE th = CreateThread(NULL, 0, cred_fifo_worker, &j, 0, NULL);
    CHECK(th != NULL, "SIB-FIFO-OPEN-25 CreateThread failed (%lu)", GetLastError());
    if (!th) return;
    DWORD wr = WaitForSingleObject(th, 1500);
    CHECK(wr == WAIT_OBJECT_0, "SIB-FIFO-OPEN-25 CredReadW hung on FIFO credentials.dat (wr=%lu)", wr);
    if (wr == WAIT_OBJECT_0) {
        CHECK(!j.ok, "SIB-FIFO-OPEN-25 CredReadW unexpectedly succeeded on FIFO");
        CloseHandle(th);
    }
}

/* ================================================================== 2. SIB-FIFO-OPEN-26: taskschd FIFO */
typedef struct {
    volatile HRESULT hr_co;
    volatile HRESULT hr_get;
    volatile HRESULT hr_res;
    volatile LONG last_res;
} task_job_t;

static DWORD WINAPI task_fifo_worker(void *arg)
{
    task_job_t *j = (task_job_t *)arg;
    j->hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    if (SUCCEEDED(hr) && svc) {
        VARIANT vempty;
        VariantInit(&vempty);
        hr = ITaskService_Connect(svc, vempty, vempty, vempty, vempty);
        if (SUCCEEDED(hr)) {
            ITaskFolder *root = NULL;
            BSTR bslash = SysAllocString(L"\\");
            hr = ITaskService_GetFolder(svc, bslash, &root);
            SysFreeString(bslash);
            if (SUCCEEDED(hr) && root) {
                IRegisteredTask *rt = NULL;
                BSTR bname = SysAllocString(L"\\FifoStateTask");
                j->hr_get = ITaskFolder_GetTask(root, bname, &rt);
                SysFreeString(bname);
                if (SUCCEEDED(j->hr_get) && rt) {
                    LONG lr = 0;
                    j->hr_res = IRegisteredTask_get_LastTaskResult(rt, &lr);
                    j->last_res = lr;
                    IRegisteredTask_Release(rt);
                }
                ITaskFolder_Release(root);
            }
        }
        ITaskService_Release(svc);
    }
    if (SUCCEEDED(j->hr_co)) CoUninitialize();
    return 0;
}

static void test_sib_fifo_open_26_taskschd(void)
{
    task_job_t j;
    memset(&j, 0, sizeof j);
    j.hr_get = E_FAIL;
    j.hr_res = E_FAIL;
    HANDLE th = CreateThread(NULL, 0, task_fifo_worker, &j, 0, NULL);
    CHECK(th != NULL, "SIB-FIFO-OPEN-26 CreateThread failed (%lu)", GetLastError());
    if (!th) return;
    DWORD wr = WaitForSingleObject(th, 2000);
    CHECK(wr == WAIT_OBJECT_0, "SIB-FIFO-OPEN-26 TaskScheduler load_state hung on FIFO state file (wr=%lu)", wr);
    if (wr == WAIT_OBJECT_0) {
        CHECK(SUCCEEDED(j.hr_get) && SUCCEEDED(j.hr_res),
              "SIB-FIFO-OPEN-26 GetTask/get_LastTaskResult failed (get=%#lx res=%#lx)",
              (unsigned long)j.hr_get, (unsigned long)j.hr_res);
        CloseHandle(th);
    }
}

/* ================================================================== 3. SIB-MTA-5: ~DSound MTA order */
static const GUID CLSID_TestDmoMta5 = { 0x7A91E210, 0x4C3B, 0x4F22, { 0x91, 0x55, 0xA8, 0x10, 0x14, 0x40, 0x05, 0xAA } };
static const GUID IID_IMediaObject_T = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID IID_IMediaObjectInPlace_T = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };

typedef HRESULT (WINAPI *co_get_apt_t)(APTTYPE *, APTTYPEQUALIFIER *);
static co_get_apt_t pCoGetApartmentType;

static HANDLE g_dmo_in_proc, g_dmo_ds_releasing;
static volatile LONG g_dmo_checked;
static volatile HRESULT g_dmo_apt_hr = E_FAIL;
static volatile APTTYPE g_dmo_apt_type = (APTTYPE)-1;
static volatile APTTYPEQUALIFIER g_dmo_apt_qual = (APTTYPEQUALIFIER)-1;

typedef struct TestDmo TestDmo;
typedef struct {
    void *vtbl[22];
} MoVtbl;
typedef struct {
    void *vtbl[6];
} IpVtbl;

struct TestDmo {
    const MoVtbl *mo_vtbl;
    const IpVtbl *ip_vtbl;
    volatile LONG refs;
};

static TestDmo *dmo_from_ip(void *p) { return (TestDmo *)((char *)p - offsetof(TestDmo, ip_vtbl)); }

static HRESULT WINAPI dmo_qi(void *self, REFIID iid, void **out)
{
    TestDmo *d = (TestDmo *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMediaObject_T)) {
        InterlockedIncrement(&d->refs);
        *out = &d->mo_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IMediaObjectInPlace_T)) {
        InterlockedIncrement(&d->refs);
        *out = &d->ip_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestDmo *)self)->refs); }
static ULONG WINAPI dmo_release(void *self)
{
    TestDmo *d = (TestDmo *)self;
    LONG r = InterlockedDecrement(&d->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, d);
    return (ULONG)r;
}
static HRESULT WINAPI dmo_ok0(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI dmo_ok1(void *self, DWORD a) { (void)self; (void)a; return S_OK; }
static HRESULT WINAPI dmo_ok2(void *self, DWORD a, void *b) { (void)self; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dmo_ok3(void *self, DWORD a, void *b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI dmo_ok4(void *self, DWORD a, void *b, void *c, void *d) { (void)self; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI dmo_set_type(void *self, DWORD idx, const void *mt, DWORD flags)
{
    (void)self; (void)idx; (void)mt; (void)flags;
    return S_OK;
}

static HRESULT WINAPI dmo_ip_qi(void *self, REFIID iid, void **out) { return dmo_qi(dmo_from_ip(self), iid, out); }
static ULONG WINAPI dmo_ip_addref(void *self) { return dmo_addref(dmo_from_ip(self)); }
static ULONG WINAPI dmo_ip_release(void *self) { return dmo_release(dmo_from_ip(self)); }
static HRESULT WINAPI dmo_ip_process(void *self, ULONG size, BYTE *data, LONGLONG start, DWORD flags)
{
    (void)self; (void)size; (void)data; (void)start; (void)flags;
    if (InterlockedCompareExchange(&g_dmo_checked, 1, 0) == 0) {
        SetEvent(g_dmo_in_proc);
        /* Wait until main thread starts ds->Release(), then give ~DSound() time to enter Device::shutdown().
         * On buggy code, ~DSound() calls CoDecrementMTAUsage BEFORE Device::shutdown(), so this mixer
         * thread loses the implicit MTA while still inside Process(). */
        if (WaitForSingleObject(g_dmo_ds_releasing, 2000) == WAIT_OBJECT_0) {
            Sleep(40);
            APTTYPE t = (APTTYPE)-1;
            APTTYPEQUALIFIER q = (APTTYPEQUALIFIER)-1;
            g_dmo_apt_hr = pCoGetApartmentType ? pCoGetApartmentType(&t, &q) : E_FAIL;
            g_dmo_apt_type = t;
            g_dmo_apt_qual = q;
        }
    }
    return S_OK;
}
static HRESULT WINAPI dmo_ip_clone(void *self, void **out) { (void)self; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmo_ip_latency(void *self, LONGLONG *lat) { (void)self; if (lat) *lat = 0; return S_OK; }

static const MoVtbl g_mo_vtbl = { {
    (void *)dmo_qi, (void *)dmo_addref, (void *)dmo_release,
    (void *)dmo_ok2, (void *)dmo_ok2, (void *)dmo_ok2,
    (void *)dmo_ok3, (void *)dmo_ok3,
    (void *)dmo_set_type, (void *)dmo_set_type,
    (void *)dmo_ok2, (void *)dmo_ok2,
    (void *)dmo_ok4, (void *)dmo_ok3,
    (void *)dmo_ok2, (void *)dmo_ok2,
    (void *)dmo_ok0, (void *)dmo_ok1,
    (void *)dmo_ok0, (void *)dmo_ok0,
    (void *)dmo_ok2, (void *)dmo_ok1
} };
static const IpVtbl g_ip_vtbl = { {
    (void *)dmo_ip_qi, (void *)dmo_ip_addref, (void *)dmo_ip_release,
    (void *)dmo_ip_process, (void *)dmo_ip_clone, (void *)dmo_ip_latency
} };

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
} TestCf;

static HRESULT WINAPI cf_qi(IClassFactory *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((TestCf *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *self) { return (ULONG)InterlockedIncrement(&((TestCf *)self)->refs); }
static ULONG WINAPI cf_release(IClassFactory *self) { return (ULONG)InterlockedDecrement(&((TestCf *)self)->refs); }
static HRESULT WINAPI cf_create(IClassFactory *self, IUnknown *outer, REFIID iid, void **out)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    TestDmo *d = (TestDmo *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *d);
    if (!d) return E_OUTOFMEMORY;
    d->mo_vtbl = &g_mo_vtbl;
    d->ip_vtbl = &g_ip_vtbl;
    d->refs = 1;
    HRESULT hr = dmo_qi(d, iid, out);
    dmo_release(d);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *self, BOOL lock) { (void)self; (void)lock; return S_OK; }
static const IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };

static volatile HRESULT g_probe_apt_hr;
static DWORD WINAPI probe_apt_thread(void *arg)
{
    (void)arg;
    APTTYPE t = (APTTYPE)-1;
    APTTYPEQUALIFIER q = (APTTYPEQUALIFIER)-1;
    g_probe_apt_hr = pCoGetApartmentType ? pCoGetApartmentType(&t, &q) : E_FAIL;
    return 0;
}

static HRESULT check_uninit_apt(void)
{
    g_probe_apt_hr = E_FAIL;
    HANDLE t = CreateThread(NULL, 0, probe_apt_thread, NULL, 0, NULL);
    if (!t) return E_FAIL;
    WaitForSingleObject(t, 3000);
    CloseHandle(t);
    return g_probe_apt_hr;
}

static DWORD WINAPI ds_release_worker(void *arg)
{
    IDirectSound8 *ds = (IDirectSound8 *)arg;
    SetEvent(g_dmo_ds_releasing);
    IDirectSound8_Release(ds);
    return 0;
}

static void test_sib_mta_5_dsound_dtor(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = LoadLibraryA("ole32.dll");
    pCoGetApartmentType = ole ? (co_get_apt_t)GetProcAddress(ole, "CoGetApartmentType") : NULL;
    CHECK(pCoGetApartmentType != NULL, "SIB-MTA-5 CoGetApartmentType missing");
    if (!pCoGetApartmentType) return;

    /* Run on an STA thread so mta_users == 0 initially and DSound::mta_cookie is the sole MTA holder */
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr_co), "SIB-MTA-5 CoInitializeEx(STA) failed (%#lx)", (unsigned long)hr_co);
    CHECK(check_uninit_apt() == CO_E_NOTINITIALIZED, "SIB-MTA-5 expected no MTA before DirectSoundCreate8");

    TestCf cf = { &g_cf_vtbl, 1 };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestDmoMta5, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(hr), "SIB-MTA-5 CoRegisterClassObject failed (%#lx)", (unsigned long)hr);

    IDirectSound8 *ds = NULL;
    hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(SUCCEEDED(hr) && ds != NULL, "SIB-MTA-5 DirectSoundCreate8 failed (%#lx)", (unsigned long)hr);
    if (SUCCEEDED(hr) && ds) {
        hr = IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
        CHECK(SUCCEEDED(hr), "SIB-MTA-5 SetCooperativeLevel failed (%#lx)", (unsigned long)hr);

        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 44100;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 44100 * 4;

        DSBUFFERDESC desc;
        memset(&desc, 0, sizeof desc);
        desc.dwSize = sizeof desc;
        desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        desc.dwBufferBytes = wf.nAvgBytesPerSec / 2;
        desc.lpwfxFormat = &wf;

        IDirectSoundBuffer *b = NULL;
        IDirectSoundBuffer8 *b8 = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &b, NULL);
        CHECK(SUCCEEDED(hr) && b != NULL, "SIB-MTA-5 CreateSoundBuffer failed (%#lx)", (unsigned long)hr);
        if (SUCCEEDED(hr) && b) {
            hr = IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8);
            IDirectSoundBuffer_Release(b);
        }
        if (b8) {
            DSEFFECTDESC fx;
            memset(&fx, 0, sizeof fx);
            fx.dwSize = sizeof fx;
            fx.guidDSFXClass = CLSID_TestDmoMta5;
            DWORD res = 0;
            hr = IDirectSoundBuffer8_SetFX(b8, 1, &fx, &res);
            CHECK(SUCCEEDED(hr), "SIB-MTA-5 SetFX(custom DMO) failed (%#lx, res=%lu)", (unsigned long)hr, res);

            g_dmo_in_proc = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_dmo_ds_releasing = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_dmo_checked = 0;
            g_dmo_apt_hr = E_FAIL;

            if (SUCCEEDED(hr)) {
                hr = IDirectSoundBuffer8_Play(b8, 0, 0, DSBPLAY_LOOPING);
                CHECK(SUCCEEDED(hr), "SIB-MTA-5 Play failed (%#lx)", (unsigned long)hr);
                DWORD wr = WaitForSingleObject(g_dmo_in_proc, 2000);
                CHECK(wr == WAIT_OBJECT_0, "SIB-MTA-5 DMO Process not invoked on mixer thread (wr=%lu)", wr);
                if (wr == WAIT_OBJECT_0) {
                    HANDLE rth = CreateThread(NULL, 0, ds_release_worker, ds, 0, NULL);
                    CHECK(rth != NULL, "SIB-MTA-5 release worker failed");
                    if (rth) {
                        CHECK(WaitForSingleObject(rth, 3000) == WAIT_OBJECT_0, "SIB-MTA-5 ~DSound timed out");
                        CloseHandle(rth);
                        ds = NULL;
                    }
                    CHECK(g_dmo_apt_hr == S_OK && g_dmo_apt_type == APTTYPE_MTA &&
                          g_dmo_apt_qual == APTTYPEQUALIFIER_IMPLICIT_MTA,
                          "SIB-MTA-5 implicit MTA dropped prematurely during ~DSound/Device::shutdown (hr=%#lx type=%d qual=%d)",
                          (unsigned long)g_dmo_apt_hr, (int)g_dmo_apt_type, (int)g_dmo_apt_qual);
                }
            }
            if (g_dmo_in_proc) CloseHandle(g_dmo_in_proc);
            if (g_dmo_ds_releasing) CloseHandle(g_dmo_ds_releasing);
            IDirectSoundBuffer8_Release(b8);
        }
        if (ds) IDirectSound8_Release(ds);
        /* After ~DSound completes, MTA must be cleanly released (no ref leak) */
        HRESULT after = check_uninit_apt();
        CHECK(after == CO_E_NOTINITIALIZED, "SIB-MTA-5 MTA leaked after ~DSound (hr=%#lx)", (unsigned long)after);
    }
    if (reg) CoRevokeClassObject(reg);
    if (SUCCEEDED(hr_co)) CoUninitialize();
}

/* ================================================================== 4. H19C-8 + FileView::map_fd */
#define FV_FILE_SZ (6u << 20)
#define FV_BASE_CAP 256
typedef struct {
    uintptr_t bases[FV_BASE_CAP];
    int nbases;
    volatile LONG stop;
    volatile LONG leaked;
    uintptr_t leak_base;
    SIZE_T leak_size;
} fv_scan_t;

static int in_baseline(const fv_scan_t *s, uintptr_t b)
{
    for (int i = 0; i < s->nbases; i++) if (s->bases[i] == b) return 1;
    return 0;
}

static DWORD WINAPI fv_scan_worker(void *arg)
{
    fv_scan_t *s = (fv_scan_t *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        uintptr_t addr = 0x10000u;
        MEMORY_BASIC_INFORMATION mbi;
        for (;;) {
            memset(&mbi, 0, sizeof mbi);
            if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
                mbi.RegionSize >= (5u << 20) && mbi.RegionSize <= (8u << 20) &&
                !in_baseline(s, (uintptr_t)mbi.AllocationBase)) {
                s->leak_base = (uintptr_t)mbi.BaseAddress;
                s->leak_size = mbi.RegionSize;
                InterlockedIncrement(&s->leaked);
                return 0;
            }
            uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
    }
    return 0;
}

static void test_h19c8_crypt_msg_and_fileview(void)
{
    /* 4a. WTD_CHOICE_CERT must accept >64 pahStores and >1 MiB cbCertEncoded (no artificial cap) */
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    BYTE dummy_der[32] = { 0x30, 0x1e, 0x00 };
    CERT_CONTEXT fake_cert;
    memset(&fake_cert, 0, sizeof fake_cert);
    fake_cert.dwCertEncodingType = X509_ASN_ENCODING;
    fake_cert.pbCertEncoded = dummy_der;
    fake_cert.cbCertEncoded = sizeof dummy_der;

    HCERTSTORE stores80[80];
    memset(stores80, 0, sizeof stores80);

    WINTRUST_CERT_INFO wci;
    memset(&wci, 0, sizeof wci);
    wci.cbStruct = sizeof wci;
    wci.psCertContext = &fake_cert;
    wci.chStores = 80;
    wci.pahStores = stores80;

    WINTRUST_DATA wtd;
    memset(&wtd, 0, sizeof wtd);
    wtd.cbStruct = sizeof wtd;
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_CERT;
    wtd.pCert = &wci;
    wtd.dwStateAction = WTD_STATEACTION_IGNORE;

    LONG r80 = WinVerifyTrust(NULL, &act, &wtd);
    CHECK(r80 != (LONG)0x80070057 && r80 != ERROR_INVALID_PARAMETER,
          "H19C-8 WTD_CHOICE_CERT rejected chStores=80 with artificial cap (r=%#lx)", (unsigned long)r80);

    /* >1 MiB cbCertEncoded must not be rejected with ERROR_INVALID_PARAMETER (87) */
    const DWORD big_sz = (1u << 20) + 4096u;
    BYTE *big_cert = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_cert != NULL, "H19C-8 VirtualAlloc big_cert");
    if (big_cert) {
        big_cert[0] = 0x30;
        fake_cert.pbCertEncoded = big_cert;
        fake_cert.cbCertEncoded = big_sz;
        wci.chStores = 0;
        wci.pahStores = NULL;
        LONG rbig = WinVerifyTrust(NULL, &act, &wtd);
        CHECK(rbig != ERROR_INVALID_PARAMETER && rbig != (LONG)0x80070057,
              "H19C-8 WTD_CHOICE_CERT rejected >1 MiB cbCertEncoded with artificial cap (r=%#lx)", (unsigned long)rbig);
        VirtualFree(big_cert, 0, MEM_RELEASE);
    }

    /* 4b. CryptQueryObject(BLOB) ASCII & UTF-16LE PEM decode (decode_b64_a/w/any) +
     *     WTD_CHOICE_CATALOG with cbCalculatedFileHash = 300 (> old 256-byte artificial cap) */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH], catpath[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tn > 0 && tn < MAX_PATH - 32, "FileView GetTempPathW");
    if (tn > 0 && tn < MAX_PATH - 32) {
        swprintf(catpath, MAX_PATH, L"%sh19c8_cat_%lu.cat", tmpdir, GetCurrentProcessId());
        HANDLE hcat = CryptCATOpen(catpath, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_2, 0);
        BOOL cat_ok = hcat != INVALID_HANDLE_VALUE && CryptCATPersistStore(hcat);
        if (hcat != INVALID_HANDLE_VALUE) CryptCATClose(hcat);
        CHECK(cat_ok, "H19C-8 create test catalog for PEM/WTD_CHOICE_CATALOG");
        if (cat_ok) {
            HANDLE hcf = CreateFileW(catpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            DWORD cat_sz = hcf != INVALID_HANDLE_VALUE ? GetFileSize(hcf, NULL) : 0;
            BYTE *cat_der = (cat_sz > 0 && cat_sz < (1u << 20)) ? (BYTE *)malloc(cat_sz) : NULL;
            DWORD rd = 0;
            if (cat_der && ReadFile(hcf, cat_der, cat_sz, &rd, NULL) && rd == cat_sz) {
                /* ASCII PEM via decode_b64_a */
                DWORD acch = 0;
                if (CryptBinaryToStringA(cat_der, cat_sz, CRYPT_STRING_BASE64HEADER, NULL, &acch) && acch > 0) {
                    char *apem = (char *)malloc(acch);
                    if (apem && CryptBinaryToStringA(cat_der, cat_sz, CRYPT_STRING_BASE64HEADER, apem, &acch)) {
                        CERT_BLOB ab = { acch, (BYTE *)apem };
                        DWORD et = 0, ct = 0, ft = 0;
                        HCRYPTMSG hmsg = NULL;
                        BOOL qok = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &ab,
                                                    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                                                    CERT_QUERY_FORMAT_FLAG_BASE64_ENCODED,
                                                    0, &et, &ct, &ft, NULL, &hmsg, NULL);
                        CHECK(qok && ct == CERT_QUERY_CONTENT_PKCS7_SIGNED && ft == CERT_QUERY_FORMAT_BASE64_ENCODED && hmsg != NULL,
                              "H19C-8 CryptQueryObject(BLOB, ASCII PEM) ok=%d ct=%lu ft=%lu err=%#lx",
                              qok, ct, ft, GetLastError());
                        if (hmsg) CryptMsgClose(hmsg);
                    } else {
                        CHECK(0, "H19C-8 CryptBinaryToStringA failed");
                    }
                    free(apem);
                } else {
                    CHECK(0, "H19C-8 CryptBinaryToStringA size query failed");
                }
                /* UTF-16LE PEM via decode_b64_w */
                DWORD wcch = 0;
                if (CryptBinaryToStringW(cat_der, cat_sz, CRYPT_STRING_BASE64HEADER, NULL, &wcch) && wcch > 0) {
                    WCHAR *wpem = (WCHAR *)malloc((size_t)wcch * sizeof(WCHAR));
                    if (wpem && CryptBinaryToStringW(cat_der, cat_sz, CRYPT_STRING_BASE64HEADER, wpem, &wcch)) {
                        CERT_BLOB wb = { (DWORD)((size_t)wcch * sizeof(WCHAR)), (BYTE *)wpem };
                        DWORD et = 0, ct = 0, ft = 0;
                        HCRYPTMSG hmsg = NULL;
                        BOOL qok = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &wb,
                                                    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                                                    CERT_QUERY_FORMAT_FLAG_BASE64_ENCODED,
                                                    0, &et, &ct, &ft, NULL, &hmsg, NULL);
                        CHECK(qok && ct == CERT_QUERY_CONTENT_PKCS7_SIGNED && ft == CERT_QUERY_FORMAT_BASE64_ENCODED && hmsg != NULL,
                              "H19C-8 CryptQueryObject(BLOB, UTF-16LE PEM) ok=%d ct=%lu ft=%lu err=%#lx",
                              qok, ct, ft, GetLastError());
                        if (hmsg) CryptMsgClose(hmsg);
                    } else {
                        CHECK(0, "H19C-8 CryptBinaryToStringW failed");
                    }
                    free(wpem);
                } else {
                    CHECK(0, "H19C-8 CryptBinaryToStringW size query failed");
                }
            } else {
                CHECK(0, "H19C-8 read test catalog failed");
            }
            free(cat_der);
            if (hcf != INVALID_HANDLE_VALUE) CloseHandle(hcf);

            /* WTD_CHOICE_CATALOG with cbCalculatedFileHash = 300 (> old 256-byte cap): must reach
             * digest mismatch (TRUST_E_BAD_DIGEST 0x80096010), NOT E_INVALIDARG (0x80070057) */
            BYTE hash300[300];
            memset(hash300, 0x5A, sizeof hash300);
            WINTRUST_CATALOG_INFO wcat;
            memset(&wcat, 0, sizeof wcat);
            wcat.cbStruct = sizeof wcat;
            wcat.pcwszCatalogFilePath = catpath;
            wcat.pcwszMemberTag = L"no_such_member";
            wcat.pbCalculatedFileHash = hash300;
            wcat.cbCalculatedFileHash = sizeof hash300;
            WINTRUST_DATA cwtd;
            memset(&cwtd, 0, sizeof cwtd);
            cwtd.cbStruct = sizeof cwtd;
            cwtd.dwUIChoice = WTD_UI_NONE;
            cwtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            cwtd.dwUnionChoice = WTD_CHOICE_CATALOG;
            cwtd.pCatalog = &wcat;
            cwtd.dwStateAction = WTD_STATEACTION_IGNORE;
            LONG rcat = WinVerifyTrust(NULL, &act, &cwtd);
            CHECK(rcat == (LONG)0x80096010,
                  "H19C-8 WTD_CHOICE_CATALOG(cbCalculatedFileHash=300) returned %#lx (want TRUST_E_BAD_DIGEST 0x80096010, not E_INVALIDARG 0x80070057)",
                  (unsigned long)rcat);
            DeleteFileW(catpath);
        }

        /* 4c. FileView::map_fd PROT_NONE hide/unhide race (tight VirtualQuery scan) */
        swprintf(fpath, MAX_PATH, L"%sfv_race_%lu.bin", tmpdir, GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "FileView CreateFileW (%lu)", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE *chunk = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            memset(chunk, 0xFF, 65536);
            for (SIZE_T off = 0; off < FV_FILE_SZ; off += 65536) {
                DWORD wr = 0;
                WriteFile(hf, chunk, 65536, &wr, NULL);
            }
            VirtualFree(chunk, 0, MEM_RELEASE);
            CloseHandle(hf);

            fv_scan_t sc;
            memset(&sc, 0, sizeof sc);
            uintptr_t addr = 0x10000u;
            MEMORY_BASIC_INFORMATION mbi;
            for (;;) {
                memset(&mbi, 0, sizeof mbi);
                if (!VirtualQuery((const void *)addr, &mbi, sizeof mbi) || !mbi.RegionSize) break;
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE &&
                    mbi.RegionSize >= (5u << 20) && mbi.RegionSize <= (8u << 20) && sc.nbases < FV_BASE_CAP) {
                    sc.bases[sc.nbases++] = (uintptr_t)mbi.AllocationBase;
                }
                uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
                if (next <= addr) break;
                addr = next;
            }

            HANDLE sth = CreateThread(NULL, 0, fv_scan_worker, &sc, 0, NULL);
            CHECK(sth != NULL, "FileView scanner thread");
            if (sth) {
                for (int i = 0; i < 30 && !InterlockedCompareExchange(&sc.leaked, 0, 0); i++) {
                    DWORD enc = 0, ct = 0, ft = 0;
                    CryptQueryObject(CERT_QUERY_OBJECT_FILE, fpath,
                                     CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_BINARY,
                                     0, &enc, &ct, &ft, NULL, NULL, NULL);
                }
                InterlockedExchange(&sc.stop, 1);
                WaitForSingleObject(sth, 5000);
                CloseHandle(sth);
            }
            DeleteFileW(fpath);
            CHECK(sc.leaked == 0, "FileView::map_fd exposed unhidden PAGE_READWRITE mmap (base=%p size=%#Ix)",
                  (void *)sc.leak_base, sc.leak_size);
        }
    }
}

int main(void)
{
    test_sib_mta_5_dsound_dtor();
    test_h19c8_crypt_msg_and_fileview();
    test_sib_fifo_open_25_credman();
    test_sib_fifo_open_26_taskschd();

    if (g_fail) {
        printf("TEST_SIB_FIFO_H19P2_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_SIB_FIFO_H19P2_1440 OK (%d checks)\n", g_pass);
    return 0;
}
