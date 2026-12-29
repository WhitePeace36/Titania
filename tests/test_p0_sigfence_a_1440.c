/* Regression test for P0/P1/P2 signal-fence fixes (sib-sigfence-tls.md):
 *  - SIB-SIGFENCE-1: src/util/count_lock.h (tt_count_lock_sleep via keyed events + TitaniaTestCountLockSleep)
 *  - SIB-SIGFENCE-4 & 7: src/audio.cpp (ClientLock::lock_slow/unlock) & src/xaudio2_hrtf.cpp (HrtfLock::lock_slow/trylock/unlock)
 *  - SIB-SIGFENCE-6: src/util/unwind_undo.h (tt_pin_add/drop) & src/seh_host_unwind.cpp (tt_pin_drop_older)
 *  - SIB-SIGFENCE-7: src/util/unwind_lock.h (NoStop::~NoStop via CryptAcquireContext / CallLock) */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <xapo.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails, g_checks;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ---- 1. SIB-SIGFENCE-1: count_lock (keyed events + TitaniaTestCountLockSleep) ---- */
typedef LONG (WINAPI *pfn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, void *, ULONG);
typedef LONG (WINAPI *pfn_NtWaitForKeyedEvent)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (WINAPI *pfn_NtReleaseKeyedEvent)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);

static pfn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static pfn_NtReleaseKeyedEvent pNtReleaseKeyedEvent;
static HANDLE g_ke;
static volatile LONG g_ke_stop;
static volatile LONG g_ke_iters;

static DWORD WINAPI ke_waiter(void *arg)
{
    void *key = arg;
    LARGE_INTEGER to;
    to.QuadPart = -10000LL; /* 1 ms */
    while (!g_ke_stop) {
        pNtWaitForKeyedEvent(g_ke, key, FALSE, &to);
        InterlockedIncrement(&g_ke_iters);
    }
    return 0;
}

static DWORD WINAPI ke_releaser(void *arg)
{
    void *key = arg;
    LARGE_INTEGER to;
    to.QuadPart = -10000LL; /* 1 ms */
    while (!g_ke_stop) {
        pNtReleaseKeyedEvent(g_ke, key, FALSE, &to);
    }
    return 0;
}

static volatile LONG g_cl_lock = 1, g_cl_ready = 0;
static DWORD WINAPI cl_sleeper(void *hook)
{
    return ((BOOL (WINAPI *)(volatile LONG *, volatile LONG *))hook)(&g_cl_lock, &g_cl_ready);
}

static void test_count_lock_sigfence(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateKeyedEvent pCreate = (pfn_NtCreateKeyedEvent)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent = (pfn_NtWaitForKeyedEvent)(void *)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent = (pfn_NtReleaseKeyedEvent)(void *)GetProcAddress(nt, "NtReleaseKeyedEvent");
    CHECK(pCreate && pNtWaitForKeyedEvent && pNtReleaseKeyedEvent, "keyed event exports");
    if (!pCreate || !pNtWaitForKeyedEvent || !pNtReleaseKeyedEvent) return;

    LONG st = pCreate(&g_ke, 0x001F0003u, NULL, 0);
    CHECK(st == 0 && g_ke != NULL, "NtCreateKeyedEvent -> %lx", st);
    if (st != 0 || !g_ke) return;

    g_ke_stop = 0;
    g_ke_iters = 0;
    void *key1 = (void *)(uintptr_t)0x100;
    HANDLE w1 = CreateThread(NULL, 0, ke_waiter, key1, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, ke_waiter, key1, 0, NULL);
    HANDLE r1 = CreateThread(NULL, 0, ke_releaser, key1, 0, NULL);
    HANDLE victim = CreateThread(NULL, 0, ke_waiter, (void *)(uintptr_t)0x200, 0, NULL);
    CHECK(w1 && w2 && r1 && victim, "create keyed event threads");

    for (int i = 0; i < 40; i++) {
        if (SuspendThread(w1) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(w1);
        }
        if (SuspendThread(r1) != (DWORD)-1) {
            ResumeThread(r1);
        }
    }
    CHECK(TerminateThread(victim, 0x42), "TerminateThread keyed event waiter");
    CHECK(WaitForSingleObject(victim, 5000) == WAIT_OBJECT_0, "victim exited");
    CloseHandle(victim);

    g_ke_stop = 1;
    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0, "ke waiter 1 exited");
    CHECK(WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0, "ke waiter 2 exited");
    CHECK(WaitForSingleObject(r1, 5000) == WAIT_OBJECT_0, "ke releaser exited");
    CloseHandle(w1);
    CloseHandle(w2);
    CloseHandle(r1);

    /* Verify keyed event lock is clean and uncontended after suspend/terminate churn */
    LARGE_INTEGER zero = { .QuadPart = 0 };
    st = pNtWaitForKeyedEvent(g_ke, (void *)(uintptr_t)0x300, FALSE, &zero);
    CHECK(st == 0x00000102L /* STATUS_TIMEOUT */, "post-stress keyed event probe -> %lx", st);
    CloseHandle(g_ke);

    /* Direct tt_count_lock_sleep hook test when TITANIA_TEST_HOOKS=1 */
    void *hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestCountLockSleep");
    if (hook) {
        g_cl_lock = 1;
        g_cl_ready = 0;
        HANDLE t1 = CreateThread(NULL, 0, cl_sleeper, hook, 0, NULL);
        while (t1 && !g_cl_ready && WaitForSingleObject(t1, 0) == WAIT_TIMEOUT) Sleep(0);
        if (g_cl_ready) {
            for (int i = 0; i < 16; i++) {
                CHECK(SuspendThread(t1) == 0, "cl suspend %d", i);
                CHECK(g_cl_lock == 1, "cl lock after suspend %d: %lx", i, g_cl_lock);
                CHECK(ResumeThread(t1) == 1, "cl resume %d", i);
                Sleep(1);
            }
            CHECK(SuspendThread(t1) == 0, "cl final suspend");
            CHECK(g_cl_lock == 1, "cl lock before release: %lx", g_cl_lock);
            g_cl_lock = 0;
            CHECK(ResumeThread(t1) == 1, "cl final resume");
            CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "cl sleeper acquired lock");
            DWORD ec = 0;
            CHECK(GetExitCodeThread(t1, &ec) && ec == 1 && g_cl_lock == 1, "cl sleeper exit=%lu lock=%lx", ec, g_cl_lock);
            CloseHandle(t1);

            /* Also terminate a sleeping count_lock waiter and verify count returns cleanly to 1 */
            g_cl_lock = 1;
            g_cl_ready = 0;
            HANDLE t2 = CreateThread(NULL, 0, cl_sleeper, hook, 0, NULL);
            while (t2 && !g_cl_ready && WaitForSingleObject(t2, 0) == WAIT_TIMEOUT) Sleep(0);
            Sleep(5);
            CHECK(TerminateThread(t2, 0x55), "cl terminate sleeper");
            CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "cl terminated sleeper joined");
            CHECK(g_cl_lock == 1, "cl lock clean after TerminateThread: %lx", g_cl_lock);
            CloseHandle(t2);
        } else if (t1) {
            CloseHandle(t1);
        }
    }
}

/* ---- 2. SIB-SIGFENCE-4 & 7: src/audio.cpp ClientLock ---- */
static IAudioClient *g_ac;
static volatile LONG g_ac_stop;

static DWORD WINAPI ac_hammer(void *arg)
{
    (void)arg;
    while (!g_ac_stop) {
        UINT32 pad = 0, buf = 0;
        IAudioClient_GetCurrentPadding(g_ac, &pad);
        IAudioClient_GetBufferSize(g_ac, &buf);
    }
    return 0;
}

static void test_audio_client_lock_sigfence(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    WAVEFORMATEX *wfx = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance(MMDeviceEnumerator) -> %lx", (long)hr);
    if (FAILED(hr) || !en) return;

    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint -> %lx", (long)hr);
    if (SUCCEEDED(hr) && dev) {
        hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&g_ac);
        CHECK(SUCCEEDED(hr) && g_ac != NULL, "Activate(IAudioClient) -> %lx", (long)hr);
        if (SUCCEEDED(hr) && g_ac) {
            hr = IAudioClient_GetMixFormat(g_ac, &wfx);
            CHECK(SUCCEEDED(hr) && wfx != NULL, "GetMixFormat -> %lx", (long)hr);
            if (SUCCEEDED(hr) && wfx) {
                hr = IAudioClient_Initialize(g_ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, wfx, NULL);
                CHECK(SUCCEEDED(hr), "IAudioClient::Initialize -> %lx", (long)hr);
                if (SUCCEEDED(hr)) {
                    g_ac_stop = 0;
                    HANDLE t[3];
                    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, ac_hammer, NULL, 0, NULL);
                    for (int i = 0; i < 40; i++) {
                        int idx = i % 2;
                        if (SuspendThread(t[idx]) != (DWORD)-1) {
                            UINT32 pad = 0;
                            IAudioClient_GetCurrentPadding(g_ac, &pad);
                            ResumeThread(t[idx]);
                        }
                    }
                    CHECK(TerminateThread(t[2], 0x33), "TerminateThread ClientLock worker");
                    CHECK(WaitForSingleObject(t[2], 5000) == WAIT_OBJECT_0, "ClientLock victim joined");
                    CloseHandle(t[2]);
                    g_ac_stop = 1;
                    CHECK(WaitForSingleObject(t[0], 5000) == WAIT_OBJECT_0, "ClientLock worker 0 joined");
                    CHECK(WaitForSingleObject(t[1], 5000) == WAIT_OBJECT_0, "ClientLock worker 1 joined");
                    CloseHandle(t[0]);
                    CloseHandle(t[1]);
                    UINT32 pad = 0;
                    hr = IAudioClient_GetCurrentPadding(g_ac, &pad);
                    CHECK(SUCCEEDED(hr), "post-stress GetCurrentPadding -> %lx", (long)hr);
                }
                CoTaskMemFree(wfx);
            }
            IAudioClient_Release(g_ac);
            g_ac = NULL;
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ---- 3. SIB-SIGFENCE-4 & 7: src/xaudio2_hrtf.cpp HrtfLock ---- */
typedef struct { float x, y, z; } HRTF_POS;
typedef struct { float element[9]; } HRTF_ORIENT;
typedef struct IHrtfParams IHrtfParams;
struct IHrtfParams {
    const struct {
        HRESULT (WINAPI *QueryInterface)(IHrtfParams *, REFIID, void **);
        ULONG (WINAPI *AddRef)(IHrtfParams *);
        ULONG (WINAPI *Release)(IHrtfParams *);
        HRESULT (WINAPI *SetSourcePosition)(IHrtfParams *, const HRTF_POS *);
        HRESULT (WINAPI *SetSourceOrientation)(IHrtfParams *, const HRTF_ORIENT *);
        HRESULT (WINAPI *SetSourceGain)(IHrtfParams *, float);
    } *lpVtbl;
};
DEFINE_GUID(IID_IXAPOHrtfParameters_, 0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);

static IHrtfParams *g_hp;
static IXAPO *g_hapo;
static volatile LONG g_hp_stop;

static DWORD WINAPI hrtf_param_hammer(void *arg)
{
    int id = (int)(intptr_t)arg;
    float v = (float)(id + 1);
    while (!g_hp_stop) {
        HRTF_POS pos = { v, 0.5f, -1.0f };
        g_hp->lpVtbl->SetSourcePosition(g_hp, &pos);
        g_hp->lpVtbl->SetSourceGain(g_hp, -1.0f);
    }
    return 0;
}

static DWORD WINAPI hrtf_proc_hammer(void *arg)
{
    (void)arg;
    float in_buf[64], out_buf[128];
    memset(in_buf, 0, sizeof in_buf);
    memset(out_buf, 0, sizeof out_buf);
    XAPO_PROCESS_BUFFER_PARAMETERS ib = { in_buf, XAPO_BUFFER_VALID, 64 };
    XAPO_PROCESS_BUFFER_PARAMETERS ob = { out_buf, XAPO_BUFFER_VALID, 64 };
    while (!g_hp_stop) {
        IXAPO_Process(g_hapo, 1, &ib, 1, &ob, TRUE);
    }
    return 0;
}

static void test_hrtf_lock_sigfence(void)
{
    HMODULE ha = LoadLibraryA("hrtfapo.dll");
    HRESULT (WINAPI *pCreate)(const void *, IXAPO **) = ha ? (HRESULT (WINAPI *)(const void *, IXAPO **))(void *)GetProcAddress(ha, "CreateHrtfApo") : NULL;
    CHECK(pCreate != NULL, "CreateHrtfApo export");
    if (!pCreate) return;

    const void *init[2] = { NULL, NULL };
    HRESULT hr = pCreate(init, &g_hapo);
    CHECK(SUCCEEDED(hr) && g_hapo != NULL, "CreateHrtfApo -> %lx", (long)hr);
    if (FAILED(hr) || !g_hapo) return;

    hr = IXAPO_QueryInterface(g_hapo, &IID_IXAPOHrtfParameters_, (void **)&g_hp);
    CHECK(SUCCEEDED(hr) && g_hp != NULL, "QI(IXAPOHrtfParameters) -> %lx", (long)hr);
    if (SUCCEEDED(hr) && g_hp) {
        WAVEFORMATEX wf_in  = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
        WAVEFORMATEX wf_out = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS li = { &wf_in, 64 };
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lo = { &wf_out, 64 };
        hr = IXAPO_LockForProcess(g_hapo, 1, &li, 1, &lo);
        CHECK(SUCCEEDED(hr), "HrtfApo::LockForProcess -> %lx", (long)hr);

        g_hp_stop = 0;
        HANDLE t0 = CreateThread(NULL, 0, hrtf_param_hammer, (void *)0, 0, NULL);
        HANDLE t1 = CreateThread(NULL, 0, hrtf_proc_hammer, NULL, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, hrtf_param_hammer, (void *)2, 0, NULL);
        for (int i = 0; i < 40; i++) {
            HANDLE cur = (i & 1) ? t1 : t0;
            if (SuspendThread(cur) != (DWORD)-1) {
                HRTF_POS pos = { 0.0f, 0.0f, -2.0f };
                g_hp->lpVtbl->SetSourcePosition(g_hp, &pos);
                ResumeThread(cur);
            }
        }
        CHECK(TerminateThread(t2, 0x44), "TerminateThread HrtfLock worker");
        CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "HrtfLock victim joined");
        CloseHandle(t2);
        g_hp_stop = 1;
        CHECK(WaitForSingleObject(t0, 5000) == WAIT_OBJECT_0, "HrtfLock param worker joined");
        CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "HrtfLock proc worker joined");
        CloseHandle(t0);
        CloseHandle(t1);

        HRTF_POS pos = { 1.0f, 0.0f, -1.0f };
        CHECK(g_hp->lpVtbl->SetSourcePosition(g_hp, &pos) == S_OK, "post-stress SetSourcePosition");
        g_hp->lpVtbl->Release(g_hp);
        g_hp = NULL;
    }
    IXAPO_Release(g_hapo);
    g_hapo = NULL;
}

/* ---- 4. SIB-SIGFENCE-6 (tt_pins) & SIB-SIGFENCE-7 (NoStop::~NoStop) ---- */
typedef void (WINAPI *pfn_SHSetInstanceExplorer)(IUnknown *);
typedef HRESULT (WINAPI *pfn_SHGetInstanceExplorer)(IUnknown **);

static pfn_SHSetInstanceExplorer pSHSetInstanceExplorer;
static pfn_SHGetInstanceExplorer pSHGetInstanceExplorer;
static volatile LONG g_pin_entered;
static volatile LONG g_pin_stall;
static volatile LONG g_pin_stop;
static volatile LONG g_pin_refs = 1;

static HRESULT WINAPI pin_qi(IUnknown *self, REFIID riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&g_pin_refs);
    return S_OK;
}
static ULONG WINAPI pin_addref(IUnknown *self)
{
    (void)self;
    if (g_pin_stall) {
        InterlockedExchange(&g_pin_entered, 1);
        while (g_pin_stall) Sleep(1);
    }
    return (ULONG)InterlockedIncrement(&g_pin_refs);
}
static ULONG WINAPI pin_release(IUnknown *self)
{
    (void)self;
    return (ULONG)InterlockedDecrement(&g_pin_refs);
}
static IUnknownVtbl g_pin_vtbl = { pin_qi, pin_addref, pin_release };
static IUnknown g_pin_unk = { &g_pin_vtbl };

static DWORD WINAPI pin_worker(void *arg)
{
    (void)arg;
    while (!g_pin_stop) {
        IUnknown *p = NULL;
        if (SUCCEEDED(pSHGetInstanceExplorer(&p)) && p)
            IUnknown_Release(p);
    }
    return 0;
}

static DWORD WINAPI pin_victim_worker(void *arg)
{
    (void)arg;
    IUnknown *p = NULL;
    if (SUCCEEDED(pSHGetInstanceExplorer(&p)) && p)
        IUnknown_Release(p);
    return 0;
}

static DWORD WINAPI crypt_nostop_worker(void *arg)
{
    (void)arg;
    while (!g_pin_stop) {
        HCRYPTPROV prov = 0;
        if (CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
            CryptReleaseContext(prov, 0);
    }
    return 0;
}

static void test_pins_and_nostop_sigfence(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    pSHSetInstanceExplorer = sh ? (pfn_SHSetInstanceExplorer)(void *)GetProcAddress(sh, "SHSetInstanceExplorer") : NULL;
    pSHGetInstanceExplorer = sh ? (pfn_SHGetInstanceExplorer)(void *)GetProcAddress(sh, "SHGetInstanceExplorer") : NULL;
    CHECK(pSHSetInstanceExplorer && pSHGetInstanceExplorer, "SHGet/SetInstanceExplorer exports");
    if (!pSHSetInstanceExplorer || !pSHGetInstanceExplorer) return;

    g_pin_stall = 0;
    g_pin_stop = 0;
    pSHSetInstanceExplorer(&g_pin_unk);

    HANDLE w1 = CreateThread(NULL, 0, pin_worker, NULL, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, crypt_nostop_worker, NULL, 0, NULL);
    for (int i = 0; i < 40; i++) {
        HANDLE cur = (i & 1) ? w2 : w1;
        if (SuspendThread(cur) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(cur);
        }
    }
    g_pin_stop = 1;
    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0, "pin worker joined");
    CHECK(WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0, "crypt NoStop worker joined");
    CloseHandle(w1);
    CloseHandle(w2);

    /* Terminate a thread while pinned inside SHGetInstanceExplorer -> AddRef(),
     * then verify SHSetInstanceExplorer(NULL) drains cleanly via tt_undo_thread_ended! */
    g_pin_entered = 0;
    g_pin_stall = 1;
    HANDLE victim = CreateThread(NULL, 0, pin_victim_worker, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    while (!g_pin_entered && GetTickCount() - t0 < 5000) Sleep(1);
    CHECK(g_pin_entered == 1, "pin victim entered AddRef");
    CHECK(TerminateThread(victim, 0x66), "TerminateThread pinned victim");
    CHECK(WaitForSingleObject(victim, 5000) == WAIT_OBJECT_0, "pinned victim joined");
    CloseHandle(victim);
    g_pin_stall = 0;

    pSHSetInstanceExplorer(NULL);
    IUnknown *out = (IUnknown *)(uintptr_t)0xdeadbeef;
    CHECK(FAILED(pSHGetInstanceExplorer(&out)), "SHGetInstanceExplorer cleared after drained pin");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_count_lock_sigfence();
    test_audio_client_lock_sigfence();
    test_hrtf_lock_sigfence();
    test_pins_and_nostop_sigfence();
    CoUninitialize();
    if (g_fails) {
        printf("TEST_P0_SIGFENCE_A_1440 FAIL (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_P0_SIGFENCE_A_1440 OK (%d checks)\n", g_checks);
    return 0;
}
