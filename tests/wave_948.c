/* Wave 948: P0/P1 Concurrency, Deadlock & UAF Hardening
 *   1. threadpool.cpp: concurrent UnregisterWaitEx double-unregister / async+blocking race
 *   2. xaudio2_voice.cpp / xaudio2_internal.h: AB-BA deadlock in SetEffectParameters/GetEffectParameters/
 *      CommitChanges/SetEffectChain/DestroyVoice vs engine thread IXAPO::Process
 *   3. ws2_32_afd.cpp: IOCTL_AFD_POLL with the same socket repeated 3+ times in one AFD_POLL_INFO
 *   4. winmm_wave.cpp: waveOutOpen immediately followed by waveOutPause/waveOutReset startup race */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <mmsystem.h>
#include <initguid.h>
#include <xaudio2.h>
#include <xapo.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu wsa=%d)\n", __LINE__, #c, GetLastError(), WSAGetLastError()); fails++; } } while (0)

/* ------------------------------------------------------------------ 1. UnregisterWaitEx race */
static HANDLE g_uw_h;
static HANDLE g_uw_go;
static HANDLE g_uw_cb_entered;
static HANDLE g_uw_cb_release;
static volatile LONG g_uw_ready;
static volatile LONG g_uw_wins;
static volatile LONG g_uw_inval;
static volatile LONG g_uw_other;

static void CALLBACK uw_spin_cb(void *ctx, BOOLEAN fired)
{
    (void)fired;
    if (ctx) {
        SetEvent(g_uw_cb_entered);
        WaitForSingleObject(g_uw_cb_release, 5000);
    } else {
        for (volatile int i = 0; i < 4000; i++) {}
    }
}

typedef struct { int mode; } UwArg; /* 0 = blocking, 1 = async */
static DWORD WINAPI uw_racer(void *p)
{
    UwArg *a = (UwArg *)p;
    InterlockedIncrement(&g_uw_ready);
    while (WaitForSingleObject(g_uw_go, 0) != WAIT_OBJECT_0) {}
    SetLastError(0);
    BOOL ok = UnregisterWaitEx(g_uw_h, a->mode == 0 ? INVALID_HANDLE_VALUE : NULL);
    DWORD e = GetLastError();
    if (ok || (a->mode == 1 && e == ERROR_IO_PENDING)) InterlockedIncrement(&g_uw_wins);
    else if (e == ERROR_INVALID_HANDLE) InterlockedIncrement(&g_uw_inval);
    else InterlockedIncrement(&g_uw_other);
    return 0;
}

static void test_unregister_wait_race(void)
{
    /* A: Deterministic async + blocking sequence while callback is actively running */
    g_uw_cb_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_uw_cb_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 20; i++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE comp = CreateEventW(NULL, TRUE, FALSE, NULL);
        ResetEvent(g_uw_cb_entered);
        ResetEvent(g_uw_cb_release);
        HANDLE rw = NULL;
        CHECK(RegisterWaitForSingleObject(&rw, ev, uw_spin_cb, (void *)1, INFINITE, WT_EXECUTEONLYONCE));
        SetEvent(ev);
        CHECK(WaitForSingleObject(g_uw_cb_entered, 5000) == WAIT_OBJECT_0);
        /* Async unregister claims handle while callback is running */
        SetLastError(0);
        BOOL r1 = UnregisterWaitEx(rw, comp);
        CHECK(!r1 && GetLastError() == ERROR_IO_PENDING);
        /* Second (blocking) unregister MUST reject immediately with ERROR_INVALID_HANDLE (no double-free/UAF) */
        SetLastError(0);
        BOOL r2 = UnregisterWaitEx(rw, INVALID_HANDLE_VALUE);
        CHECK(!r2 && GetLastError() == ERROR_INVALID_HANDLE);
        SetEvent(g_uw_cb_release);
        CHECK(WaitForSingleObject(comp, 5000) == WAIT_OBJECT_0);
        CloseHandle(comp);
        CloseHandle(ev);
    }
    CloseHandle(g_uw_cb_entered);
    CloseHandle(g_uw_cb_release);

    /* B: Concurrent 2-thread race across 120 iterations (blocking+blocking, async+blocking, async+async) */
    g_uw_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int it = 0; it < 120; it++) {
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_uw_h = NULL;
        CHECK(RegisterWaitForSingleObject(&g_uw_h, ev, uw_spin_cb, NULL, INFINITE, WT_EXECUTEONLYONCE));
        if (it % 2 == 0) SetEvent(ev);
        ResetEvent(g_uw_go);
        g_uw_ready = g_uw_wins = g_uw_inval = g_uw_other = 0;
        UwArg a1 = { it % 3 == 2 ? 1 : 0 };
        UwArg a2 = { it % 3 == 0 ? 0 : 1 };
        HANDLE t1 = CreateThread(NULL, 0, uw_racer, &a1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, uw_racer, &a2, 0, NULL);
        while (g_uw_ready < 2) SwitchToThread();
        SetEvent(g_uw_go);
        CHECK(WaitForSingleObject(t1, 10000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0);
        CloseHandle(t1);
        CloseHandle(t2);
        CHECK(g_uw_wins == 1 && g_uw_inval == 1 && g_uw_other == 0);
        CloseHandle(ev);
    }
    CloseHandle(g_uw_go);
}

/* ------------------------------------------------------------------ 2. XAudio2 AB-BA deadlock */
typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

typedef struct ReentXapo ReentXapo;
struct ReentXapo {
    IXAPO xapo;
    IXAPOParameters params;
    volatile LONG refs;
    CRITICAL_SECTION *app_cs;
    IXAudio2MasteringVoice *master;
    IXAudio2SourceVoice *voice;
    volatile LONG proc_calls;
    volatile LONG lock_calls;
    volatile LONG unlock_calls;
    volatile LONG setp_calls;
    volatile LONG getp_calls;
    float gain;
};

static ReentXapo *from_params(IXAPOParameters *p)
{
    return (ReentXapo *)((char *)p - offsetof(ReentXapo, params));
}

static void reent_callback_into_xa2(ReentXapo *x)
{
    EnterCriticalSection(x->app_cs);
    if (x->master) {
        float vol = 0.0f;
        IXAudio2MasteringVoice_GetVolume(x->master, &vol);
    }
    if (x->voice) {
        float vol = 0.0f;
        XAUDIO2_VOICE_STATE st;
        IXAudio2SourceVoice_GetVolume(x->voice, &vol);
        IXAudio2SourceVoice_GetState(x->voice, &st, 0);
    }
    LeaveCriticalSection(x->app_cs);
}

static HRESULT WINAPI rx_qi(IXAPO *This, REFIID iid, void **out)
{
    ReentXapo *x = (ReentXapo *)This;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&x->refs);
        *out = &x->xapo;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IXAPOParameters)) {
        InterlockedIncrement(&x->refs);
        *out = &x->params;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rx_addref(IXAPO *This) { ReentXapo *x = (ReentXapo *)This; return (ULONG)InterlockedIncrement(&x->refs); }
static ULONG WINAPI rx_release(IXAPO *This) { ReentXapo *x = (ReentXapo *)This; return (ULONG)InterlockedDecrement(&x->refs); }
static HRESULT WINAPI rx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI rx_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI rx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI rx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI rx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in, UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    ReentXapo *x = (ReentXapo *)This;
    (void)ni; (void)in; (void)no; (void)out;
    InterlockedIncrement(&x->lock_calls);
    reent_callback_into_xa2(x);
    return S_OK;
}
static void WINAPI rx_unlock(IXAPO *This)
{
    ReentXapo *x = (ReentXapo *)This;
    InterlockedIncrement(&x->unlock_calls);
    reent_callback_into_xa2(x);
}
static void WINAPI rx_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in, UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    ReentXapo *x = (ReentXapo *)This;
    (void)ni; (void)no; (void)en;
    InterlockedIncrement(&x->proc_calls);
    /* Engine thread acquires app_cs -> calls GetVolume/GetState (acquires Engine::lock).
     * Before our fix, concurrent SetEffectParameters/SetEffectChain holding Engine::lock -> app_cs deadlocked! */
    reent_callback_into_xa2(x);
    out->ValidFrameCount = in->ValidFrameCount;
    out->BufferFlags = in->BufferFlags;
}
static UINT32 WINAPI rx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

static HRESULT WINAPI rxp_qi(IXAPOParameters *This, REFIID iid, void **out) { return rx_qi(&from_params(This)->xapo, iid, out); }
static ULONG WINAPI rxp_addref(IXAPOParameters *This) { return rx_addref(&from_params(This)->xapo); }
static ULONG WINAPI rxp_release(IXAPOParameters *This) { return rx_release(&from_params(This)->xapo); }
static void WINAPI rxp_set(IXAPOParameters *This, const void *p, UINT32 sz)
{
    ReentXapo *x = from_params(This);
    InterlockedIncrement(&x->setp_calls);
    if (p && sz >= sizeof(float)) x->gain = *(const float *)p;
    reent_callback_into_xa2(x);
}
static void WINAPI rxp_get(IXAPOParameters *This, void *p, UINT32 sz)
{
    ReentXapo *x = from_params(This);
    InterlockedIncrement(&x->getp_calls);
    if (p && sz >= sizeof(float)) *(float *)p = x->gain;
    reent_callback_into_xa2(x);
}

static IXAPOVtbl rx_vtbl = {
    rx_qi, rx_addref, rx_release, rx_props, rx_fmt, rx_fmt, rx_init, rx_reset, rx_lock, rx_unlock, rx_process, rx_calc, rx_calc
};
static IXAPOParametersVtbl rxp_vtbl = { rxp_qi, rxp_addref, rxp_release, rxp_set, rxp_get };

static void rx_setup(ReentXapo *x, CRITICAL_SECTION *cs, IXAudio2MasteringVoice *m, IXAudio2SourceVoice *v)
{
    memset(x, 0, sizeof *x);
    x->xapo.lpVtbl = &rx_vtbl;
    x->params.lpVtbl = &rxp_vtbl;
    x->refs = 1;
    x->app_cs = cs;
    x->master = m;
    x->voice = v;
    x->gain = 1.0f;
}

static void test_xaudio2_deadlock(void)
{
    HMODULE dll = LoadLibraryA("xaudio2_9.dll");
    CHECK(dll != NULL);
    if (!dll) return;
    xa2_create_t pCreate = (xa2_create_t)GetProcAddress(dll, "XAudio2Create");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    CRITICAL_SECTION app_cs;
    InitializeCriticalSection(&app_cs);

    IXAudio2 *xa = NULL;
    CHECK(pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK);
    if (!xa) { DeleteCriticalSection(&app_cs); return; }

    IXAudio2MasteringVoice *master = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK);
    if (!master) { IXAudio2_Release(xa); DeleteCriticalSection(&app_cs); return; }

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    IXAudio2SourceVoice *src = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &src, &wf, 0, 2.0f, NULL, NULL, NULL) == S_OK);
    if (!src) { IXAudio2MasteringVoice_DestroyVoice(master); IXAudio2_Release(xa); DeleteCriticalSection(&app_cs); return; }

    ReentXapo fx1, fx2;
    rx_setup(&fx1, &app_cs, master, src);
    rx_setup(&fx2, &app_cs, master, src);

    XAUDIO2_EFFECT_DESCRIPTOR d1 = { (IUnknown *)&fx1.xapo, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN c1 = { 1, &d1 };
    XAUDIO2_EFFECT_DESCRIPTOR d2 = { (IUnknown *)&fx2.xapo, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN c2 = { 1, &d2 };

    CHECK(IXAudio2SourceVoice_SetEffectChain(src, &c1) == S_OK);

    static short pcm[4800 * 2];
    XAUDIO2_BUFFER buf;
    memset(&buf, 0, sizeof buf);
    buf.AudioBytes = sizeof pcm;
    buf.pAudioData = (const BYTE *)pcm;
    buf.LoopCount = XAUDIO2_LOOP_INFINITE;
    CHECK(IXAudio2SourceVoice_SubmitSourceBuffer(src, &buf, NULL) == S_OK);
    CHECK(IXAudio2SourceVoice_Start(src, 0, XAUDIO2_COMMIT_NOW) == S_OK);

    /* Wait until Process() has run at least once so the audio engine thread is actively contending */
    DWORD t0 = GetTickCount();
    while (fx1.proc_calls == 0 && GetTickCount() - t0 < 3000) Sleep(5);
    CHECK(fx1.proc_calls > 0);

    /* Hammer SetEffectParameters (immediate + deferred CommitChanges), GetEffectParameters, and SetEffectChain */
    for (int i = 0; i < 60; i++) {
        float g = 0.5f + (i % 5) * 0.1f, out_g = 0.0f;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(src, 0, &g, sizeof g, XAUDIO2_COMMIT_NOW) == S_OK);
        CHECK(IXAudio2SourceVoice_GetEffectParameters(src, 0, &out_g, sizeof out_g) == S_OK);
        CHECK(out_g == g);
        g += 0.05f;
        CHECK(IXAudio2SourceVoice_SetEffectParameters(src, 0, &g, sizeof g, 7) == S_OK);
        CHECK(IXAudio2_CommitChanges(xa, 7) == S_OK);
        if (i % 10 == 0) {
            CHECK(IXAudio2SourceVoice_SetEffectChain(src, (i / 10) % 2 == 0 ? &c2 : &c1) == S_OK);
            Sleep(5);
        }
    }

    CHECK(fx1.setp_calls > 0 && fx1.getp_calls > 0 && fx1.lock_calls > 0 && fx1.unlock_calls > 0);
    CHECK(fx2.proc_calls > 0 || fx2.lock_calls > 0);

    /* DestroyVoice with an active FX chain whose UnlockForProcess re-enters XAudio2 (via master) under app_cs */
    EnterCriticalSection(&app_cs);
    fx1.voice = NULL;
    fx2.voice = NULL;
    LeaveCriticalSection(&app_cs);
    IXAudio2SourceVoice_DestroyVoice(src);
    CHECK(fx1.lock_calls == fx1.unlock_calls);
    CHECK(fx2.lock_calls == fx2.unlock_calls);
    CHECK(fx1.refs == 1 && fx2.refs == 1);

    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);
    DeleteCriticalSection(&app_cs);
    FreeLibrary(dll);
}

/* ------------------------------------------------------------------ 3. AFD poll 3x duplicate socket */
#define POLL_READ 1
#define POLL_HUP 8
#define IOCTL_POLL 0x12024
#pragma pack(push, 4)
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; struct { SOCKET s; int flags, status; } e[4]; } POLLP;
#pragma pack(pop)
#define PSIZE(n) ((ULONG)offsetof(POLLP, e[n]))

typedef NTSTATUS (NTAPI *nt_ioctl_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *nt_open_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);

static void tcp_pair(SOCKET *a, SOCKET *b)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof sa;
    CHECK(bind(l, (struct sockaddr *)&sa, sizeof sa) == 0);
    CHECK(listen(l, 1) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&sa, &len) == 0);
    *a = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(*a, (struct sockaddr *)&sa, sizeof sa) == 0);
    *b = accept(l, NULL, NULL);
    CHECK(*b != INVALID_SOCKET);
    closesocket(l);
}

static void test_afd_poll_dup3(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_ioctl_t pIoctl = (nt_ioctl_t)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    nt_open_t pOpen = (nt_open_t)GetProcAddress(ntdll, "NtOpenFile");
    CHECK(pIoctl && pOpen);
    if (!pIoctl || !pOpen) return;

    UNICODE_STRING u;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io, io2;
    HANDLE afd = NULL;
    WCHAR name[] = L"\\Device\\Afd\\Wave948";
    u.Buffer = name;
    u.Length = (USHORT)(lstrlenW(name) * 2);
    u.MaximumLength = u.Length + 2;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    CHECK(pOpen(&afd, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0) == 0 && afd);

    SOCKET a, b;
    tcp_pair(&a, &b);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* Same socket repeated 3x in one AFD_POLL_INFO + a second poll watching POLL_HUP on the same socket */
    POLLP in, out, in2, out2;
    memset(&in, 0, sizeof in);
    in.timeout = MAXLONGLONG;
    in.count = 3;
    in.e[0].s = a; in.e[0].flags = POLL_READ;
    in.e[1].s = a; in.e[1].flags = POLL_READ;
    in.e[2].s = a; in.e[2].flags = POLL_READ;
    memset(&out, 0xcc, sizeof out);
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(3), &out, PSIZE(3)) == (NTSTATUS)0x103);

    memset(&in2, 0, sizeof in2);
    in2.timeout = MAXLONGLONG;
    in2.count = 1;
    in2.e[0].s = a; in2.e[0].flags = POLL_HUP;
    memset(&out2, 0xcc, sizeof out2);
    CHECK(pIoctl(afd, ev2, NULL, NULL, &io2, IOCTL_POLL, &in2, PSIZE(1), &out2, PSIZE(1)) == (NTSTATUS)0x103);

    CHECK(send(b, "z", 1, 0) == 1);
    CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0);
    /* Must report count == 1 (NOT 2!) and preserve the second poll on the same socket */
    CHECK(io.Status == 0);
    CHECK(out.count == 1);
    CHECK(io.Information == PSIZE(1));
    CHECK(out.e[0].s == a && out.e[0].flags == POLL_READ);
    CHECK(WaitForSingleObject(ev2, 50) == WAIT_TIMEOUT);

    /* Also test 4x duplicates on the same socket */
    char ch = 0;
    CHECK(recv(a, &ch, 1, 0) == 1);
    ResetEvent(ev);
    memset(&in, 0, sizeof in);
    in.timeout = MAXLONGLONG;
    in.count = 4;
    for (int i = 0; i < 4; i++) { in.e[i].s = a; in.e[i].flags = POLL_READ; }
    memset(&out, 0xcc, sizeof out);
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(4), &out, PSIZE(4)) == (NTSTATUS)0x103);
    CHECK(send(b, "w", 1, 0) == 1);
    CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0);
    CHECK(io.Status == 0 && out.count == 1 && io.Information == PSIZE(1));

    /* Second poll (POLL_HUP) must still fire cleanly when peer shuts down */
    shutdown(b, SD_SEND);
    CHECK(WaitForSingleObject(ev2, 3000) == WAIT_OBJECT_0);
    CHECK(io2.Status == 0 && out2.count == 1 && (out2.e[0].flags & POLL_HUP));

    CloseHandle(ev);
    CloseHandle(ev2);
    CloseHandle(afd);
    closesocket(a);
    closesocket(b);
    WSACleanup();
}

/* ------------------------------------------------------------------ 4. waveOutOpen startup race */
static void test_waveout_startup_race(void)
{
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 44100 * 4;

    static char silence[4410 * 4];
    for (int i = 0; i < 40; i++) {
        HWAVEOUT hwo = NULL;
        MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
        CHECK(mr == MMSYSERR_NOERROR && hwo != NULL);
        if (mr != MMSYSERR_NOERROR || !hwo) break;

        if (i % 2 == 0) {
            /* Immediate pause right after open: must not be undone by worker->Start() */
            CHECK(waveOutPause(hwo) == MMSYSERR_NOERROR);
            if (i < 6) {
                WAVEHDR hdr;
                memset(&hdr, 0, sizeof hdr);
                hdr.lpData = silence;
                hdr.dwBufferLength = sizeof silence;
                CHECK(waveOutPrepareHeader(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
                CHECK(waveOutWrite(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
                Sleep(30);
                /* Buffer must remain in queue while paused (not drained by a late Start()) */
                CHECK(!(hdr.dwFlags & WHDR_DONE));
                CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR);
                CHECK((hdr.dwFlags & WHDR_DONE) != 0);
                CHECK(waveOutUnprepareHeader(hwo, &hdr, sizeof hdr) == MMSYSERR_NOERROR);
            } else {
                CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR);
                CHECK(waveOutRestart(hwo) == MMSYSERR_NOERROR);
            }
        } else {
            /* Immediate reset right after open */
            CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR);
            CHECK(waveOutPause(hwo) == MMSYSERR_NOERROR);
            CHECK(waveOutRestart(hwo) == MMSYSERR_NOERROR);
        }
        CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_unregister_wait_race();
    test_xaudio2_deadlock();
    test_afd_poll_dup3();
    test_waveout_startup_race();
    CoUninitialize();
    if (fails) { printf("WAVE_948 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_948 OK\n");
    return 0;
}
