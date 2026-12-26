/* Hunt-15 P2A Audio regression test (test_h15c_aud_1440):
 *   H15C-2  (xaudio2_voice.cpp): DestroyVoice vs set_sends race on mastering voice
 *   H15C-4  (dsound_fx.cpp):     DmoState::acceptable/SetInputType/SetOutputType probes & TOCTOU
 *   H15C-5  (xaudio2_fx.cpp):    XapoBase::LockForProcess unbounded nSamplesPerSec & fallible delay allocs
 *   H15C-9  (mmdevapi.cpp):      modMessage/midMessage concurrent MODM_DATA vs MODM_CLOSE UAF
 *   H15C-13 (winmm_midi.cpp):    MOM_CLOSE SEH leak (MidiOut/synth thread) & midiOutLongMsg 16 MiB SEH leak
 *   H15C-14 (xaudio2_fx.cpp):    VolumeMeter::Process probes & XAPO_BUFFER_SILENT; X3DAudioCalculate TOCTOU
 *   H15C-15 (audio.cpp):         AudioClient::init wf probe/TOCTOU & SpatialAudioStream SEH leaks / mix_buf_
 *   H15C-22 (dsound.cpp):        BufferConfig::Load/Save 16 MiB SEH unwind leak
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <ks.h>
#include <ksmedia.h>
#include <dsound.h>
#include <mediaobj.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <xaudio2.h>
#include <xapo.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

#define EXC_H15C_SEH 0xE015C001u
#ifndef DMO_E_TYPE_NOT_ACCEPTED
#define DMO_E_TYPE_NOT_ACCEPTED ((HRESULT)0x80040205L)
#endif

/* ---- Dual-arch real SEH unwind harness (triggers RtlUnwindEx/RtlUnwind -> tt::UnwindUndo) ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static SIZE_T current_private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof(pmc)))
        return pmc.PrivateUsage ? pmc.PrivateUsage : pmc.WorkingSetSize;
    return 0;
}

static int count_own_threads(void)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    int n = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) n++;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return n;
}

/* Guarded 2-page memory: [g_rw_page (RW)][g_noaccess (NOACCESS)] */
static BYTE *g_rw_page;
static BYTE *g_noaccess;

static const GUID MY_IID_IUnknown               = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IPersistStream         = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IMediaObject           = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID MY_GUID_DSFX_ECHO             = { 0xEF3E932C, 0xD40B, 0x4F51, { 0x8C, 0xCF, 0x3F, 0x98, 0xF1, 0xB2, 0x9D, 0x5D } };
static const GUID MY_MEDIATYPE_Audio            = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_MEDIASUBTYPE_PCM           = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_FORMAT_WaveFormatEx        = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const GUID MY_CLSID_FXEcho               = { 0x5039D740, 0xF736, 0x449A, { 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87 } };
static const GUID MY_CLSID_FXReverb             = { 0x7D9ACA56, 0xCB68, 0x4807, { 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96 } };
static const GUID MY_CLSID_DirectSoundBufCfg    = { 0xB2F586D4, 0x5558, 0x49D1, { 0xA0, 0x7B, 0x32, 0x49, 0xDB, 0xBB, 0x33, 0xC2 } };
static const GUID MY_CLSID_MMDeviceEnumerator   = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID MY_IID_IMMDeviceEnumerator    = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID MY_IID_IAudioClient           = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID MY_IID_ISpatialAudioClient    = { 0xBBF8E066, 0xAAAA, 0x49BE, { 0x9A, 0x4D, 0xFD, 0x2A, 0x85, 0x8E, 0xA2, 0x7F } };
static const GUID MY_IID_ISpatialAudioStream    = { 0xBAB5F473, 0xB423, 0x477B, { 0x85, 0xF5, 0xB5, 0xA3, 0x32, 0xA0, 0x41, 0x53 } };

/* =========================================================================
 * H15C-2: XAudio2 VoiceImpl::DestroyVoice vs set_sends race on master voice
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_XAudio2Create)(IXAudio2 **, UINT32, UINT32);
typedef HRESULT (WINAPI *pfn_CreateAudioVolumeMeter)(IUnknown **);
typedef HRESULT (__cdecl *pfn_CreateFX)(const GUID *, IUnknown **, const void *, UINT32);

typedef struct GateXapo {
    IXAPO x;
    volatile LONG refs;
    volatile LONG proc_calls;
    volatile LONG gate_armed;
    HANDLE ev_in_fx;
    HANDLE ev_release_fx;
} GateXapo;

static HRESULT WINAPI gx_qi(IXAPO *t, REFIID iid, void **out)
{
    GateXapo *g = (GateXapo *)t;
    if (IsEqualIID(iid, &MY_IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) {
        InterlockedIncrement(&g->refs);
        *out = &g->x;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gx_addref(IXAPO *t) { return (ULONG)InterlockedIncrement(&((GateXapo *)t)->refs); }
static ULONG WINAPI gx_release(IXAPO *t) { return (ULONG)InterlockedDecrement(&((GateXapo *)t)->refs); }
static HRESULT WINAPI gx_props(IXAPO *t, XAPO_REGISTRATION_PROPERTIES **pp)
{
    (void)t;
    *pp = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof(**pp));
    if (!*pp) return E_OUTOFMEMORY;
    memset(*pp, 0, sizeof(**pp));
    (*pp)->Flags = XAPO_FLAG_CHANNELS_MUST_MATCH | XAPO_FLAG_INPLACE_SUPPORTED;
    (*pp)->MinInputBufferCount = (*pp)->MaxInputBufferCount = 1;
    (*pp)->MinOutputBufferCount = (*pp)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI gx_fmt(IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{
    (void)t; (void)a; (void)b;
    if (c) *c = NULL;
    return S_OK;
}
static HRESULT WINAPI gx_init(IXAPO *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; return S_OK; }
static void WINAPI gx_reset(IXAPO *t) { (void)t; }
static HRESULT WINAPI gx_lock(IXAPO *t, UINT32 a, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *b,
                              UINT32 c, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *d)
{
    (void)t; (void)a; (void)b; (void)c; (void)d;
    return S_OK;
}
static void WINAPI gx_unlock(IXAPO *t) { (void)t; }
static void WINAPI gx_process(IXAPO *t, UINT32 nin, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                              UINT32 nout, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{
    GateXapo *g = (GateXapo *)t;
    (void)nin; (void)nout; (void)en;
    InterlockedIncrement(&g->proc_calls);
    if (InterlockedCompareExchange(&g->gate_armed, 0, 1) == 1) {
        SetEvent(g->ev_in_fx);
        WaitForSingleObject(g->ev_release_fx, 3000);
    }
    if (in && out) {
        out->ValidFrameCount = in->ValidFrameCount;
        out->BufferFlags = in->BufferFlags;
    }
}
static UINT32 WINAPI gx_calc(IXAPO *t, UINT32 n) { (void)t; return n; }

static IXAPOVtbl g_gx_vtbl = {
    gx_qi, gx_addref, gx_release, gx_props, gx_fmt, gx_fmt, gx_init, gx_reset,
    gx_lock, gx_unlock, gx_process, gx_calc, gx_calc
};

static DWORD WINAPI destroy_voice_thread(void *arg)
{
    IXAudio2Voice *v = (IXAudio2Voice *)arg;
    IXAudio2Voice_DestroyVoice(v);
    return 0;
}

static void test_h15c_2(HMODULE xa2_mod)
{
    pfn_XAudio2Create pCreate = (pfn_XAudio2Create)GetProcAddress(xa2_mod, "XAudio2Create");
    NEED(pCreate != NULL, "XAudio2Create missing");

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    NEED(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);

    GateXapo gx;
    memset(&gx, 0, sizeof(gx));
    gx.x.lpVtbl = &g_gx_vtbl;
    gx.refs = 1;
    gx.ev_in_fx = CreateEventA(NULL, TRUE, FALSE, NULL);
    gx.ev_release_fx = CreateEventA(NULL, TRUE, FALSE, NULL);
    gx.gate_armed = 1;

    XAUDIO2_EFFECT_DESCRIPTOR desc;
    desc.pEffect = (IUnknown *)&gx.x;
    desc.InitialState = TRUE;
    desc.OutputChannels = 2;
    XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };

    IXAudio2MasteringVoice *master = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, &chain, 0);
    NEED(hr == S_OK && master != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    hr = IXAudio2_StartEngine(xa);
    CHECK(hr == S_OK, "StartEngine hr=0x%08lx", (unsigned long)hr);

    /* Wait until the engine thread is inside master's IXAPO::Process (fx_busy == master) */
    DWORD w = WaitForSingleObject(gx.ev_in_fx, 3000);
    CHECK(w == WAIT_OBJECT_0, "master FX Process did not fire: w=%lu", (unsigned long)w);

    /* Spawn thread calling master->DestroyVoice(): it sets master->dead=true and parks in wait_idle */
    HANDLE th = CreateThread(NULL, 0, destroy_voice_thread, (IXAudio2Voice *)master, 0, NULL);
    NEED(th != NULL, "CreateThread failed");

    /* Deterministically wait until master->dead == true (explicit send to master fails with INVALID_CALL) */
    XAUDIO2_SEND_DESCRIPTOR msend = { 0, (IXAudio2Voice *)master };
    XAUDIO2_VOICE_SENDS explicit_master = { 1, &msend };
    int saw_dead = 0;
    for (int i = 0; i < 2000; i++) {
        IXAudio2SubmixVoice *probe = NULL;
        hr = IXAudio2_CreateSubmixVoice(xa, &probe, 2, 48000, 0, 0, &explicit_master, NULL);
        if (hr == XAUDIO2_E_INVALID_CALL) { saw_dead = 1; break; }
        if (probe) IXAudio2Voice_DestroyVoice((IXAudio2Voice *)probe);
        Sleep(1);
    }
    CHECK(saw_dead, "DestroyVoice did not enter wait_idle / set master->dead");

    /* Subtest A: NULL sends (default master) MUST reject dying master instead of attaching send! */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 192000;

    IXAudio2SourceVoice *src_def = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &src_def, &wfx, 0, 2.0f, NULL, NULL, NULL);
    CHECK(hr == XAUDIO2_E_INVALID_CALL && src_def == NULL,
          "H15C-2A: CreateSourceVoice(NULL sends) during master DestroyVoice wait_idle returned 0x%08lx (expected INVALID_CALL)",
          (unsigned long)hr);
    if (src_def) IXAudio2Voice_DestroyVoice((IXAudio2Voice *)src_def);

    /* Subtest B: 0-send source voice during master's wait_idle MUST also be rejected so
     * DestroyVoice cannot be thwarted mid-teardown and leave master half-dead/bricked! */
    XAUDIO2_VOICE_SENDS empty_sends = { 0, NULL };
    IXAudio2SourceVoice *src0 = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &src0, &wfx, 0, 2.0f, NULL, &empty_sends, NULL);
    CHECK(hr == XAUDIO2_E_INVALID_CALL && src0 == NULL,
          "H15C-2B: 0-send CreateSourceVoice during master DestroyVoice returned 0x%08lx (expected INVALID_CALL)",
          (unsigned long)hr);
    if (src0) IXAudio2Voice_DestroyVoice((IXAudio2Voice *)src0);

    /* Release FX so DestroyVoice completes cleanly and frees master */
    SetEvent(gx.ev_release_fx);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "DestroyVoice thread timed out");
    CloseHandle(th);

    /* Master must be cleanly destroyed (NOT left bricked in engine), so creating a new master succeeds & runs FX! */
    IXAudio2MasteringVoice *master2 = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &master2, 2, 48000, 0, NULL, &chain, 0);
    CHECK(hr == S_OK && master2 != NULL,
          "H15C-2B: CreateMasteringVoice after clean DestroyVoice failed hr=0x%08lx (old master bricked!)",
          (unsigned long)hr);
    if (master2) {
        XAUDIO2_SEND_DESCRIPTOR msend2 = { 0, (IXAudio2Voice *)master2 };
        XAUDIO2_VOICE_SENDS explicit_master2 = { 1, &msend2 };
        IXAudio2SubmixVoice *sub = NULL;
        hr = IXAudio2_CreateSubmixVoice(xa, &sub, 2, 48000, 0, 0, &explicit_master2, NULL);
        CHECK(hr == S_OK && sub != NULL, "H15C-2B: submix to new master hr=0x%08lx", (unsigned long)hr);
        LONG calls_before = InterlockedCompareExchange(&gx.proc_calls, 0, 0);
        int fx_running = 0;
        for (int i = 0; i < 100; i++) {
            if (InterlockedCompareExchange(&gx.proc_calls, 0, 0) > calls_before) { fx_running = 1; break; }
            Sleep(5);
        }
        CHECK(fx_running, "H15C-2B: new master FX did not run");
        if (sub) IXAudio2Voice_DestroyVoice((IXAudio2Voice *)sub);
        IXAudio2Voice_DestroyVoice((IXAudio2Voice *)master2);
    }
    IXAudio2_StopEngine(xa);
    IXAudio2_Release(xa);
    CloseHandle(gx.ev_in_fx);
    CloseHandle(gx.ev_release_fx);
}

/* =========================================================================
 * H15C-4: dsound_fx DmoState::acceptable/SetInputType/SetOutputType probes & TOCTOU
 * ========================================================================= */
struct h15c4_call_arg {
    IMediaObject *dmo;
    const DMO_MEDIA_TYPE *mt;
    int is_out;
    HRESULT hr;
};
static void h15c4_set_type_call(void *p)
{
    struct h15c4_call_arg *a = (struct h15c4_call_arg *)p;
    if (a->is_out) a->hr = IMediaObject_SetOutputType(a->dmo, 0, a->mt, 0);
    else           a->hr = IMediaObject_SetInputType(a->dmo, 0, a->mt, 0);
}

struct h15c4_race_arg {
    volatile WAVEFORMATEX *wfx;
    volatile LONG stop;
};
static DWORD WINAPI h15c4_racer(void *p)
{
    struct h15c4_race_arg *a = (struct h15c4_race_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->wfx->nChannels = 999;
        a->wfx->nBlockAlign = 0;
        a->wfx->nChannels = 2;
        a->wfx->nBlockAlign = 4;
    }
    return 0;
}

static void test_h15c_4(void)
{
    IMediaObject *dmo = NULL;
    HRESULT hr = CoCreateInstance(&MY_GUID_DSFX_ECHO, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMediaObject, (void **)&dmo);
    NEED(hr == S_OK && dmo != NULL, "CoCreateInstance(DSFX_ECHO) hr=0x%08lx", (unsigned long)hr);

    struct seh_node sn;
    struct h15c4_call_arg a;

    /* Unreadable mt pointer on SetInputType */
    memset(&sn, 0, sizeof(sn));
    a.dmo = dmo; a.mt = (const DMO_MEDIA_TYPE *)(uintptr_t)0x1234; a.is_out = 0; a.hr = S_OK;
    int caught = seh_call(h15c4_set_type_call, &a, &sn);
    CHECK(!caught && a.hr == E_POINTER, "H15C-4: unreadable mt SetInputType caught=%d hr=0x%08lx", caught, (unsigned long)a.hr);

    /* Unreadable mt pointer on SetOutputType */
    memset(&sn, 0, sizeof(sn));
    a.is_out = 1; a.hr = S_OK;
    caught = seh_call(h15c4_set_type_call, &a, &sn);
    CHECK(!caught && a.hr == E_POINTER, "H15C-4: unreadable mt SetOutputType caught=%d hr=0x%08lx", caught, (unsigned long)a.hr);

    /* Valid mt with unreadable pbFormat */
    DMO_MEDIA_TYPE bad_pb;
    memset(&bad_pb, 0, sizeof(bad_pb));
    bad_pb.majortype = MY_MEDIATYPE_Audio;
    bad_pb.subtype = MY_MEDIASUBTYPE_PCM;
    bad_pb.formattype = MY_FORMAT_WaveFormatEx;
    bad_pb.cbFormat = sizeof(WAVEFORMATEX);
    bad_pb.pbFormat = (BYTE *)(uintptr_t)0x1234;

    memset(&sn, 0, sizeof(sn));
    a.mt = &bad_pb; a.is_out = 0; a.hr = S_OK;
    caught = seh_call(h15c4_set_type_call, &a, &sn);
    CHECK(!caught && a.hr == DMO_E_TYPE_NOT_ACCEPTED,
          "H15C-4: unreadable pbFormat SetInputType caught=%d hr=0x%08lx", caught, (unsigned long)a.hr);

    memset(&sn, 0, sizeof(sn));
    a.is_out = 1; a.hr = S_OK;
    caught = seh_call(h15c4_set_type_call, &a, &sn);
    CHECK(!caught && a.hr == DMO_E_TYPE_NOT_ACCEPTED,
          "H15C-4: unreadable pbFormat SetOutputType caught=%d hr=0x%08lx", caught, (unsigned long)a.hr);

    /* TOCTOU stress: mutating pbFormat concurrently must never store invalid nChannels/nBlockAlign */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 192000;

    DMO_MEDIA_TYPE mt = bad_pb;
    mt.pbFormat = (BYTE *)&wfx;
    hr = IMediaObject_SetInputType(dmo, 0, &mt, 0);
    CHECK(hr == S_OK, "H15C-4: valid SetInputType hr=0x%08lx", (unsigned long)hr);
    hr = IMediaObject_SetOutputType(dmo, 0, &mt, 0);
    CHECK(hr == S_OK, "H15C-4: valid SetOutputType hr=0x%08lx", (unsigned long)hr);

    struct h15c4_race_arg ra = { &wfx, 0 };
    HANDLE rth = CreateThread(NULL, 0, h15c4_racer, &ra, 0, NULL);
    int bad_stored = 0;
    for (int i = 0; i < 4000; i++) {
        if (IMediaObject_SetInputType(dmo, 0, &mt, 0) == S_OK) {
            DMO_MEDIA_TYPE cur;
            memset(&cur, 0, sizeof(cur));
            if (IMediaObject_GetInputCurrentType(dmo, 0, &cur) == S_OK && cur.pbFormat) {
                const WAVEFORMATEX *cf = (const WAVEFORMATEX *)cur.pbFormat;
                if (cf->nChannels != 2 || cf->nBlockAlign != 4) bad_stored++;
                CoTaskMemFree(cur.pbFormat);
            }
        }
    }
    InterlockedExchange(&ra.stop, 1);
    if (rth) { WaitForSingleObject(rth, 2000); CloseHandle(rth); }
    CHECK(bad_stored == 0, "H15C-4: TOCTOU stored %d invalid formats", bad_stored);

    IMediaObject_Release(dmo);
}

/* =========================================================================
 * H15C-5: XapoBase::LockForProcess unbounded nSamplesPerSec
 * ========================================================================= */
static void test_h15c_5(HMODULE xa2_mod)
{
    pfn_CreateFX pCreateFX = (pfn_CreateFX)GetProcAddress(xa2_mod, "CreateFX");
    NEED(pCreateFX != NULL, "CreateFX missing");

    const GUID *clsids[2] = { &MY_CLSID_FXEcho, &MY_CLSID_FXReverb };
    const UINT32 bad_rates[4] = { 0u, 500u, 200001u, 0xFFFFFFFFu };

    for (int f = 0; f < 2; f++) {
        IUnknown *unk = NULL;
        HRESULT hr = pCreateFX(clsids[f], &unk, NULL, 0);
        NEED(hr == S_OK && unk != NULL, "CreateFX[%d] hr=0x%08lx", f, (unsigned long)hr);
        IXAPO *xapo = NULL;
        hr = IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo);
        IUnknown_Release(unk);
        NEED(hr == S_OK && xapo != NULL, "QI IXAPO[%d] hr=0x%08lx", f, (unsigned long)hr);

        for (int r = 0; r < 4; r++) {
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof(wf));
            wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
            wf.nChannels = 2;
            wf.nSamplesPerSec = bad_rates[r];
            wf.wBitsPerSample = 32;
            wf.nBlockAlign = 8;
            wf.nAvgBytesPerSec = bad_rates[r] * 8;
            XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 256 };
            hr = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
            CHECK(hr == E_INVALIDARG, "H15C-5: fx[%d] bad rate %u returned 0x%08lx (expected E_INVALIDARG)",
                  f, (unsigned)bad_rates[r], (unsigned long)hr);
        }

        /* Valid 48 kHz must still succeed and process cleanly */
        WAVEFORMATEX good;
        memset(&good, 0, sizeof(good));
        good.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
        good.nChannels = 2;
        good.nSamplesPerSec = 48000;
        good.wBitsPerSample = 32;
        good.nBlockAlign = 8;
        good.nAvgBytesPerSec = 48000 * 8;
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &good, 256 };
        hr = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
        CHECK(hr == S_OK, "H15C-5: fx[%d] valid 48kHz LockForProcess hr=0x%08lx", f, (unsigned long)hr);
        float buf[128];
        for (int i = 0; i < 128; i++) buf[i] = 0.25f;
        XAPO_PROCESS_BUFFER_PARAMETERS pb = { buf, XAPO_BUFFER_VALID, 64 };
        IXAPO_Process(xapo, 1, &pb, 1, &pb, TRUE);
        IXAPO_UnlockForProcess(xapo);
        IXAPO_Release(xapo);
    }
}

/* =========================================================================
 * H15C-14: VolumeMeter::Process probes & XAPO_BUFFER_SILENT; X3DAudioCalculate TOCTOU
 * ========================================================================= */
#pragma pack(push, 1)
typedef struct MY_VOLUMEMETER_LEVELS {
    float *pPeakLevels;
    float *pRMSLevels;
    UINT32 ChannelCount;
} MY_VOLUMEMETER_LEVELS;
#pragma pack(pop)

struct vm_proc_arg {
    IXAPO *xapo;
    const XAPO_PROCESS_BUFFER_PARAMETERS *in;
    XAPO_PROCESS_BUFFER_PARAMETERS *out;
};
static void vm_proc_call(void *p)
{
    struct vm_proc_arg *a = (struct vm_proc_arg *)p;
    IXAPO_Process(a->xapo, 1, a->in, 1, a->out, TRUE);
}

typedef struct MY_X3DVEC { float x, y, z; } MY_X3DVEC;
typedef struct MY_X3D_LISTENER { MY_X3DVEC OrientFront, OrientTop, Position, Velocity; void *pCone; } MY_X3D_LISTENER;
typedef struct MY_X3D_EMITTER {
    void *pCone; MY_X3DVEC OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle; UINT32 ChannelCount; float ChannelRadius; float *pChannelAzimuths;
    void *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
} MY_X3D_EMITTER;
typedef struct MY_X3D_DSP {
    float *pMatrixCoefficients, *pDelayTimes; UINT32 SrcChannelCount, DstChannelCount;
    float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor, EmitterToListenerAngle,
          EmitterToListenerDistance, EmitterVelocityComponent, ListenerVelocityComponent;
} MY_X3D_DSP;

typedef HRESULT (__cdecl *pfn_X3DAudioInitialize)(UINT32, float, BYTE *);
typedef void (__cdecl *pfn_X3DAudioCalculate)(const BYTE *, const MY_X3D_LISTENER *, const MY_X3D_EMITTER *, UINT32, MY_X3D_DSP *);

struct x3d_race_arg {
    volatile MY_X3D_DSP *dsp;
    volatile LONG stop;
};
static DWORD WINAPI x3d_racer(void *p)
{
    struct x3d_race_arg *a = (struct x3d_race_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->dsp->DstChannelCount = 64;
        a->dsp->DstChannelCount = 2;
    }
    return 0;
}

struct x3d_calc_arg {
    pfn_X3DAudioCalculate fn;
    const BYTE *h;
    const MY_X3D_LISTENER *l;
    const MY_X3D_EMITTER *e;
    MY_X3D_DSP *dsp;
};
static void x3d_calc_loop(void *p)
{
    struct x3d_calc_arg *a = (struct x3d_calc_arg *)p;
    for (int i = 0; i < 8000; i++)
        a->fn(a->h, a->l, a->e, 1u | 2u /* MATRIX | DELAY */, a->dsp);
}

static void test_h15c_14(HMODULE xa2_mod)
{
    pfn_CreateAudioVolumeMeter pVM = (pfn_CreateAudioVolumeMeter)GetProcAddress(xa2_mod, "CreateAudioVolumeMeter");
    NEED(pVM != NULL, "CreateAudioVolumeMeter missing");

    IUnknown *unk = NULL;
    HRESULT hr = pVM(&unk);
    NEED(hr == S_OK && unk != NULL, "CreateAudioVolumeMeter hr=0x%08lx", (unsigned long)hr);
    IXAPO *xapo = NULL;
    IXAPOParameters *xpar = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo);
    CHECK(hr == S_OK && xapo != NULL, "QI IXAPO");
    hr = IUnknown_QueryInterface(unk, &IID_IXAPOParameters, (void **)&xpar);
    CHECK(hr == S_OK && xpar != NULL, "QI IXAPOParameters");
    IUnknown_Release(unk);
    if (!xapo || !xpar) { if (xapo) IXAPO_Release(xapo); if (xpar) IXAPOParameters_Release(xpar); return; }

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 32;
    wf.nBlockAlign = 8;
    wf.nAvgBytesPerSec = 48000 * 8;
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 64 };
    hr = IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp);
    CHECK(hr == S_OK, "VolumeMeter LockForProcess hr=0x%08lx", (unsigned long)hr);

    /* First: valid signal 0.5f -> peak & rms == 0.5f */
    float in_buf[16], out_buf[16];
    for (int i = 0; i < 16; i++) { in_buf[i] = 0.5f; out_buf[i] = 0.0f; }
    XAPO_PROCESS_BUFFER_PARAMETERS pin = { in_buf, XAPO_BUFFER_VALID, 8 };
    XAPO_PROCESS_BUFFER_PARAMETERS pout = { out_buf, XAPO_BUFFER_VALID, 8 };
    IXAPO_Process(xapo, 1, &pin, 1, &pout, TRUE);

    float pk[2] = { -1.0f, -1.0f }, rms[2] = { -1.0f, -1.0f };
    MY_VOLUMEMETER_LEVELS lv = { pk, rms, 2 };
    IXAPOParameters_GetParameters(xpar, &lv, sizeof(lv));
    CHECK(fabsf(pk[0] - 0.5f) < 1e-4f && fabsf(rms[0] - 0.5f) < 1e-4f,
          "H15C-14: valid peak=%f rms=%f", pk[0], rms[0]);

    /* Second: XAPO_BUFFER_SILENT with non-null stale data 0.9f -> MUST zero out_buf & report 0.0f */
    for (int i = 0; i < 16; i++) { in_buf[i] = 0.9f; out_buf[i] = 0.7f; }
    pin.pBuffer = in_buf; pin.BufferFlags = XAPO_BUFFER_SILENT; pin.ValidFrameCount = 8;
    pout.pBuffer = out_buf; pout.BufferFlags = XAPO_BUFFER_VALID; pout.ValidFrameCount = 0;
    IXAPO_Process(xapo, 1, &pin, 1, &pout, TRUE);
    IXAPOParameters_GetParameters(xpar, &lv, sizeof(lv));
    CHECK(pk[0] == 0.0f && pk[1] == 0.0f && rms[0] == 0.0f && rms[1] == 0.0f,
          "H15C-14: SILENT buffer measured stale data peak=%f/%f rms=%f/%f", pk[0], pk[1], rms[0], rms[1]);
    CHECK(out_buf[0] == 0.0f && out_buf[15] == 0.0f,
          "H15C-14: SILENT buffer did not zero out_buf (%f, %f)", out_buf[0], out_buf[15]);
    CHECK(pout.BufferFlags == XAPO_BUFFER_SILENT && pout.ValidFrameCount == 8,
          "H15C-14: SILENT out flags=%u frames=%u", (unsigned)pout.BufferFlags, (unsigned)pout.ValidFrameCount);

    /* Third: invalid/unreadable pointers in VolumeMeter::Process must not fault */
    struct seh_node sn;
    struct vm_proc_arg va;
    va.xapo = xapo;

    memset(&sn, 0, sizeof(sn));
    va.in = (const XAPO_PROCESS_BUFFER_PARAMETERS *)(uintptr_t)0x1234; va.out = &pout;
    CHECK(!seh_call(vm_proc_call, &va, &sn), "H15C-14: VolumeMeter bad in ptr faulted");

    memset(&sn, 0, sizeof(sn));
    va.in = &pin; va.out = (XAPO_PROCESS_BUFFER_PARAMETERS *)(uintptr_t)0x1234;
    CHECK(!seh_call(vm_proc_call, &va, &sn), "H15C-14: VolumeMeter bad out ptr faulted");

    XAPO_PROCESS_BUFFER_PARAMETERS bad_in = { (void *)(uintptr_t)0x1234, XAPO_BUFFER_VALID, 8 };
    memset(&sn, 0, sizeof(sn));
    va.in = &bad_in; va.out = &pout;
    CHECK(!seh_call(vm_proc_call, &va, &sn), "H15C-14: VolumeMeter bad in->pBuffer faulted");

    XAPO_PROCESS_BUFFER_PARAMETERS bad_out = { (void *)(uintptr_t)0x1234, XAPO_BUFFER_VALID, 8 };
    pin.BufferFlags = XAPO_BUFFER_VALID;
    memset(&sn, 0, sizeof(sn));
    va.in = &pin; va.out = &bad_out;
    CHECK(!seh_call(vm_proc_call, &va, &sn), "H15C-14: VolumeMeter bad out->pBuffer faulted");

    IXAPOParameters_Release(xpar);
    IXAPO_Release(xapo);

    /* Fourth: X3DAudioCalculate DstChannelCount TOCTOU against guard page */
    pfn_X3DAudioInitialize pX3dInit = (pfn_X3DAudioInitialize)GetProcAddress(xa2_mod, "X3DAudioInitialize");
    pfn_X3DAudioCalculate pX3dCalc = (pfn_X3DAudioCalculate)GetProcAddress(xa2_mod, "X3DAudioCalculate");
    NEED(pX3dInit && pX3dCalc, "X3DAudio exports missing");

    BYTE x3dh[20];
    hr = pX3dInit(0x3u, 343.0f, x3dh);
    CHECK(hr == S_OK, "X3DAudioInitialize hr=0x%08lx", (unsigned long)hr);

    /* Place 2-float matrix & delay buffers right at the end of g_rw_page before g_noaccess */
    float *mat_edge = (float *)(g_noaccess - 2 * sizeof(float));
    float *del_edge = (float *)(g_noaccess - 2 * sizeof(float));

    MY_X3D_LISTENER lst;
    memset(&lst, 0, sizeof(lst));
    lst.OrientFront.z = 1.0f; lst.OrientTop.y = 1.0f;

    MY_X3D_EMITTER em;
    memset(&em, 0, sizeof(em));
    em.OrientFront.z = 1.0f; em.OrientTop.y = 1.0f;
    em.Position.x = 2.0f; em.Position.z = 2.0f;
    em.ChannelCount = 1;
    em.CurveDistanceScaler = 1.0f;

    MY_X3D_DSP dsp;
    memset(&dsp, 0, sizeof(dsp));
    dsp.pMatrixCoefficients = mat_edge;
    dsp.pDelayTimes = del_edge;
    dsp.SrcChannelCount = 1;
    dsp.DstChannelCount = 2;

    struct x3d_race_arg xr = { &dsp, 0 };
    HANDLE xth = CreateThread(NULL, 0, x3d_racer, &xr, 0, NULL);
    struct x3d_calc_arg xc = { pX3dCalc, x3dh, &lst, &em, &dsp };
    memset(&sn, 0, sizeof(sn));
    int x3d_faulted = seh_call(x3d_calc_loop, &xc, &sn);
    InterlockedExchange(&xr.stop, 1);
    if (xth) { WaitForSingleObject(xth, 2000); CloseHandle(xth); }
    CHECK(!x3d_faulted, "H15C-14: X3DAudioCalculate DstChannelCount TOCTOU faulted (code=0x%08lx)", (unsigned long)sn.code);
}

/* =========================================================================
 * H15C-9: mmdevapi modMessage concurrent MODM_DATA vs MODM_CLOSE UAF
 * ========================================================================= */
typedef DWORD (WINAPI *pfn_modMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef DWORD (WINAPI *pfn_midMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef struct MY_MIDIOPENDESC { HANDLE hMidi; DWORD_PTR callback, instance, devnode; } MY_MIDIOPENDESC;

static volatile LONG g_mid_cb_hits;
static volatile LONG g_mid_close_hits;
static void CALLBACK h15c9_mid_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == MIM_DATA) InterlockedIncrement(&g_mid_cb_hits);
    else if (msg == MIM_CLOSE) InterlockedIncrement(&g_mid_close_hits);
}

struct midm_send_arg {
    HMIDIOUT vout;
    volatile LONG stop;
};
static DWORD WINAPI midm_virtual_sender(void *p)
{
    struct midm_send_arg *a = (struct midm_send_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0))
        midiOutShortMsg(a->vout, 0x00403C90u);
    return 0;
}

struct modm_race_arg {
    pfn_modMessage mod;
    DWORD_PTR user;
    volatile LONG go;
    volatile LONG stop;
};
static DWORD WINAPI modm_data_worker(void *p)
{
    struct modm_race_arg *a = (struct modm_race_arg *)p;
    while (!InterlockedCompareExchange(&a->go, 0, 0)) {}
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->mod(0, 7 /* MODM_DATA */, a->user, 0x00003C80u, 0);
        DWORD vol = 0;
        a->mod(0, 10 /* MODM_GETVOLUME */, a->user, (DWORD_PTR)&vol, 0);
    }
    return 0;
}

static void test_h15c_9(void)
{
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    NEED(mm != NULL, "LoadLibrary(mmdevapi) failed");
    pfn_modMessage mod = (pfn_modMessage)GetProcAddress(mm, "modMessage");
    pfn_midMessage mid = (pfn_midMessage)GetProcAddress(mm, "midMessage");
    NEED(mod != NULL && mid != NULL, "modMessage/midMessage missing");

    DWORD ndevs = mod(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0);
    NEED(ndevs > 0, "MODM_GETNUMDEVS == 0");

    /* Bogus unreadable user pointer must not fault */
    DWORD r = mod(0, 7 /* MODM_DATA */, (DWORD_PTR)0x1234, 0x00403C90u, 0);
    CHECK(r == MMSYSERR_INVALHANDLE, "H15C-9: bogus user MODM_DATA r=%lu", (unsigned long)r);

    /* Concurrent MODM_DATA + MODM_GETVOLUME vs MODM_CLOSE stress */
    for (int iter = 0; iter < 60; iter++) {
        MY_MIDIOPENDESC d = { (HANDLE)(uintptr_t)(0x1000 + iter), 0, 0, 0 };
        DWORD_PTR user = 0;
        r = mod(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user, (DWORD_PTR)&d, 0);
        NEED(r == MMSYSERR_NOERROR && user != 0, "MODM_OPEN[%d] r=%lu", iter, (unsigned long)r);

        struct modm_race_arg ra = { mod, user, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, modm_data_worker, &ra, 0, NULL);
        InterlockedExchange(&ra.go, 1);
        if (iter & 1) Sleep(0);
        DWORD rc = mod(0, 4 /* MODM_CLOSE */, user, 0, 0);
        CHECK(rc == MMSYSERR_NOERROR, "H15C-9: MODM_CLOSE[%d] r=%lu", iter, (unsigned long)rc);
        /* Double close must fail cleanly */
        DWORD rc2 = mod(0, 4 /* MODM_CLOSE */, user, 0, 0);
        CHECK(rc2 == MMSYSERR_INVALHANDLE, "H15C-9: double MODM_CLOSE[%d] r=%lu", iter, (unsigned long)rc2);
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        /* Post-close MODM_DATA must return INVALHANDLE */
        CHECK(mod(0, 7 /* MODM_DATA */, user, 0x00003C80u, 0) == MMSYSERR_INVALHANDLE,
              "H15C-9: post-close MODM_DATA[%d]", iter);
    }

    /* Concurrent virtual MIDI In delivery (drv_midi_cb off-lock) vs MIDM_CLOSE stress */
    UINT vin_id = (UINT)-1, vout_id = (UINT)-1;
    UINT nin = mid(0, 53 /* MIDM_GETNUMDEVS */, 0, 0, 0);
    for (UINT i = 0; i < nin; i++) {
        MIDIINCAPSW c;
        memset(&c, 0, sizeof(c));
        if (mid(i, 54 /* MIDM_GETDEVCAPS */, 0, (DWORD_PTR)&c, sizeof(c)) == MMSYSERR_NOERROR &&
            wcsstr(c.szPname, L"Virtual")) { vin_id = i; break; }
    }
    UINT nout = midiOutGetNumDevs();
    for (UINT i = 0; i < nout; i++) {
        MIDIOUTCAPSW c;
        memset(&c, 0, sizeof(c));
        if (midiOutGetDevCapsW(i, &c, sizeof(c)) == MMSYSERR_NOERROR &&
            wcsstr(c.szPname, L"Virtual")) { vout_id = i; break; }
    }
    NEED(vin_id != (UINT)-1 && vout_id != (UINT)-1, "H15C-9: virtual MIDI devices missing (nin=%u nout=%u)", nin, nout);

    HMIDIOUT vout = NULL;
    NEED(midiOutOpen(&vout, vout_id, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && vout != NULL,
         "H15C-9: midiOutOpen(virtual) failed");
    InterlockedExchange(&g_mid_cb_hits, 0);
    InterlockedExchange(&g_mid_close_hits, 0);
    struct midm_send_arg sa = { vout, 0 };
    HANDLE sth = CreateThread(NULL, 0, midm_virtual_sender, &sa, 0, NULL);
    for (int iter = 0; iter < 60; iter++) {
        MY_MIDIOPENDESC d = { (HANDLE)(uintptr_t)(0x2000 + iter), (DWORD_PTR)h15c9_mid_cb, 0x55AAu, 0 };
        DWORD_PTR user = 0;
        r = mid(vin_id, 55 /* MIDM_OPEN */, (DWORD_PTR)&user, (DWORD_PTR)&d, CALLBACK_FUNCTION);
        NEED(r == MMSYSERR_NOERROR && user != 0, "MIDM_OPEN[%d] r=%lu", iter, (unsigned long)r);
        CHECK(mid(vin_id, 60 /* MIDM_START */, user, 0, 0) == MMSYSERR_NOERROR, "MIDM_START[%d]", iter);
        if (iter & 1) Sleep(1);
        CHECK(mid(vin_id, 56 /* MIDM_CLOSE */, user, 0, 0) == MMSYSERR_NOERROR, "MIDM_CLOSE[%d]", iter);
        CHECK(mid(vin_id, 56 /* MIDM_CLOSE */, user, 0, 0) == MMSYSERR_INVALHANDLE, "double MIDM_CLOSE[%d]", iter);
    }
    InterlockedExchange(&sa.stop, 1);
    if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    midiOutClose(vout);
    CHECK(InterlockedCompareExchange(&g_mid_cb_hits, 0, 0) > 0, "H15C-9: expected MIM_DATA callbacks during virtual race");
    CHECK(InterlockedCompareExchange(&g_mid_close_hits, 0, 0) == 60,
          "H15C-9: expected 60 MIM_CLOSE callbacks, got %ld", (long)InterlockedCompareExchange(&g_mid_close_hits, 0, 0));
    FreeLibrary(mm);
}

/* =========================================================================
 * H15C-13: winmm_midi MOM_CLOSE SEH leak & midiOutLongMsg 16 MiB SEH leak
 * ========================================================================= */
static volatile LONG g_midi_throw_msg;
static void CALLBACK h15c13_midi_cb(HMIDIOUT hmo, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)hmo; (void)inst; (void)p1; (void)p2;
    if ((LONG)msg == InterlockedCompareExchange(&g_midi_throw_msg, 0, 0))
        RaiseException(EXC_H15C_SEH, 0, 0, NULL);
}

struct midi_close_arg { HMIDIOUT hmo; };
static void midi_close_call(void *p) { midiOutClose(((struct midi_close_arg *)p)->hmo); }

struct midi_long_arg { HMIDIOUT hmo; MIDIHDR *hdr; };
static void midi_long_call(void *p)
{
    struct midi_long_arg *a = (struct midi_long_arg *)p;
    midiOutLongMsg(a->hmo, a->hdr, sizeof(MIDIHDR));
}

static void test_h15c_13(void)
{
    /* Subtest A: MOM_CLOSE SEH unwind must still free MidiOut & call synth_release() so synth thread exits */
    int base_threads = count_own_threads();
    HMIDIOUT hmo = NULL;
    InterlockedExchange(&g_midi_throw_msg, 0);
    MMRESULT mr = midiOutOpen(&hmo, 0, (DWORD_PTR)h15c13_midi_cb, 0, CALLBACK_FUNCTION);
    NEED(mr == MMSYSERR_NOERROR && hmo != NULL, "midiOutOpen(0) mr=%u", (unsigned)mr);
    int open_threads = count_own_threads();

    InterlockedExchange(&g_midi_throw_msg, MOM_CLOSE);
    struct seh_node sn;
    memset(&sn, 0, sizeof(sn));
    struct midi_close_arg ca = { hmo };
    int caught = seh_call(midi_close_call, &ca, &sn);
    InterlockedExchange(&g_midi_throw_msg, 0);
    CHECK(caught && sn.code == EXC_H15C_SEH, "H15C-13A: MOM_CLOSE SEH not caught (%d, 0x%08lx)", caught, (unsigned long)sn.code);

    /* Wait briefly for synth thread to finish exiting if open_threads > base_threads */
    int final_threads = count_own_threads();
    for (int i = 0; i < 60 && final_threads > base_threads; i++) {
        Sleep(10);
        final_threads = count_own_threads();
    }
    CHECK(open_threads <= base_threads || final_threads <= base_threads,
          "H15C-13A: synth thread leaked after MOM_CLOSE SEH (base=%d open=%d final=%d)",
          base_threads, open_threads, final_threads);

    /* Subtest B: midiOutLongMsg SEH unwind from MOM_DONE must NOT leak the 4 MiB copy buffer */
    hmo = NULL;
    mr = midiOutOpen(&hmo, 0, (DWORD_PTR)h15c13_midi_cb, 0, CALLBACK_FUNCTION);
    NEED(mr == MMSYSERR_NOERROR && hmo != NULL, "midiOutOpen(0) for LongMsg mr=%u", (unsigned)mr);

    const DWORD SYSEX_LEN = 4u * 1024u * 1024u;
    BYTE *sysex = (BYTE *)VirtualAlloc(NULL, SYSEX_LEN, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    NEED(sysex != NULL, "VirtualAlloc sysex failed");
    memset(sysex, 0x40, SYSEX_LEN);
    sysex[0] = 0xF0;
    sysex[SYSEX_LEN - 1] = 0xF7;

    MIDIHDR hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.lpData = (LPSTR)sysex;
    hdr.dwBufferLength = SYSEX_LEN;
    mr = midiOutPrepareHeader(hmo, &hdr, sizeof(hdr));
    NEED(mr == MMSYSERR_NOERROR, "midiOutPrepareHeader mr=%u", (unsigned)mr);

    /* Warmup one normal call, then measure baseline */
    mr = midiOutLongMsg(hmo, &hdr, sizeof(hdr));
    CHECK(mr == MMSYSERR_NOERROR, "warmup midiOutLongMsg mr=%u", (unsigned)mr);
    SIZE_T mem_before = current_private_bytes();

    InterlockedExchange(&g_midi_throw_msg, MOM_DONE);
    for (int i = 0; i < 16; i++) {
        memset(&sn, 0, sizeof(sn));
        struct midi_long_arg la = { hmo, &hdr };
        caught = seh_call(midi_long_call, &la, &sn);
        CHECK(caught && sn.code == EXC_H15C_SEH, "H15C-13B: MOM_DONE SEH[%d] caught=%d", i, caught);
    }
    InterlockedExchange(&g_midi_throw_msg, 0);
    SIZE_T mem_after = current_private_bytes();
    SIZE_T growth = mem_after > mem_before ? mem_after - mem_before : 0;
    CHECK(growth < 16u * 1024u * 1024u,
          "H15C-13B: midiOutLongMsg SEH leaked %llu MiB (before=%llu after=%llu)",
          (unsigned long long)(growth >> 20), (unsigned long long)(mem_before >> 20), (unsigned long long)(mem_after >> 20));

    midiOutUnprepareHeader(hmo, &hdr, sizeof(hdr));
    midiOutClose(hmo);
    VirtualFree(sysex, 0, MEM_RELEASE);
}

/* =========================================================================
 * H15C-15: AudioClient::init wf probe/TOCTOU & SpatialAudioStream SEH leaks
 * ========================================================================= */
typedef struct MY_ISpatialAudioClient MY_ISpatialAudioClient;
typedef struct MY_ISpatialAudioClientVtbl {
    HRESULT (WINAPI *QueryInterface)(MY_ISpatialAudioClient *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MY_ISpatialAudioClient *);
    ULONG   (WINAPI *Release)(MY_ISpatialAudioClient *);
    HRESULT (WINAPI *GetStaticObjectPosition)(MY_ISpatialAudioClient *, UINT32, float *, float *, float *);
    HRESULT (WINAPI *GetNativeStaticObjectTypeMask)(MY_ISpatialAudioClient *, UINT32 *);
    HRESULT (WINAPI *GetMaxDynamicObjectCount)(MY_ISpatialAudioClient *, UINT32 *);
    HRESULT (WINAPI *GetSupportedAudioObjectFormatEnumerator)(MY_ISpatialAudioClient *, void **);
    HRESULT (WINAPI *GetMaxFrameCount)(MY_ISpatialAudioClient *, const WAVEFORMATEX *, UINT32 *);
    HRESULT (WINAPI *IsAudioObjectFormatSupported)(MY_ISpatialAudioClient *, const WAVEFORMATEX *);
    HRESULT (WINAPI *IsSpatialAudioStreamAvailable)(MY_ISpatialAudioClient *, REFIID, const PROPVARIANT *);
    HRESULT (WINAPI *ActivateSpatialAudioStream)(MY_ISpatialAudioClient *, const PROPVARIANT *, REFIID, void **);
} MY_ISpatialAudioClientVtbl;
struct MY_ISpatialAudioClient { MY_ISpatialAudioClientVtbl *lpVtbl; };

typedef struct MY_ISpatialStream MY_ISpatialStream;
typedef struct MY_ISpatialStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(MY_ISpatialStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MY_ISpatialStream *);
    ULONG   (WINAPI *Release)(MY_ISpatialStream *);
    HRESULT (WINAPI *GetAvailableDynamicObjectCount)(MY_ISpatialStream *, UINT32 *);
    HRESULT (WINAPI *GetService)(MY_ISpatialStream *, REFIID, void **);
    HRESULT (WINAPI *Start)(MY_ISpatialStream *);
    HRESULT (WINAPI *Stop)(MY_ISpatialStream *);
    HRESULT (WINAPI *Reset)(MY_ISpatialStream *);
    HRESULT (WINAPI *BeginUpdatingAudioObjects)(MY_ISpatialStream *, UINT32 *, UINT32 *);
    HRESULT (WINAPI *EndUpdatingAudioObjects)(MY_ISpatialStream *);
    HRESULT (WINAPI *ActivateSpatialAudioObject)(MY_ISpatialStream *, UINT32, void **);
} MY_ISpatialStreamVtbl;
struct MY_ISpatialStream { MY_ISpatialStreamVtbl *lpVtbl; };

typedef struct MY_SPATIAL_ACT_PARAMS {
    const WAVEFORMATEX *ObjectFormat;
    UINT32 StaticObjectTypeMask;
    UINT32 MinDynamicObjectCount;
    UINT32 MaxDynamicObjectCount;
    int Category;
    HANDLE EventHandle;
    void *NotifyObject;
} MY_SPATIAL_ACT_PARAMS;

typedef struct FaultNotify {
    void *lpVtbl;
    volatile LONG refs;
    int throw_addref;
    int throw_release;
} FaultNotify;

static HRESULT WINAPI fn_qi(FaultNotify *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fn_addref(FaultNotify *t)
{
    if (t->throw_addref) RaiseException(EXC_H15C_SEH, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI fn_release(FaultNotify *t)
{
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (t->throw_release) RaiseException(EXC_H15C_SEH, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI fn_avail(FaultNotify *t, void *s, UINT32 d) { (void)t; (void)s; (void)d; return S_OK; }
static void *g_fn_vtbl[4] = { (void *)fn_qi, (void *)fn_addref, (void *)fn_release, (void *)fn_avail };

struct ac_init_arg { IAudioClient *ac; const WAVEFORMATEX *wf; HRESULT hr; };
static void ac_init_call(void *p)
{
    struct ac_init_arg *a = (struct ac_init_arg *)p;
    a->hr = IAudioClient_Initialize(a->ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, a->wf, NULL);
}
static void ac_is_fmt_call(void *p)
{
    struct ac_init_arg *a = (struct ac_init_arg *)p;
    WAVEFORMATEX *closest = NULL;
    a->hr = IAudioClient_IsFormatSupported(a->ac, AUDCLNT_SHAREMODE_SHARED, a->wf, &closest);
    if (closest) CoTaskMemFree(closest);
}
struct ac_wf_race_arg {
    volatile WAVEFORMATEX *wf;
    volatile LONG stop;
};
static DWORD WINAPI ac_wf_racer(void *p)
{
    struct ac_wf_race_arg *a = (struct ac_wf_race_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->wf->nChannels = 0;
        a->wf->nBlockAlign = 0;
        a->wf->nChannels = 2;
        a->wf->nBlockAlign = 4;
    }
    return 0;
}

struct sp_act_arg { MY_ISpatialAudioClient *sac; const PROPVARIANT *pv; void *out; HRESULT hr; };
static void sp_act_call(void *p)
{
    struct sp_act_arg *a = (struct sp_act_arg *)p;
    a->hr = a->sac->lpVtbl->ActivateSpatialAudioStream(a->sac, a->pv, &MY_IID_ISpatialAudioStream, &a->out);
}

struct sp_rel_arg { MY_ISpatialStream *st; };
static void sp_rel_call(void *p)
{
    struct sp_rel_arg *a = (struct sp_rel_arg *)p;
    a->st->lpVtbl->Release(a->st);
}

static void test_h15c_15(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &MY_IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    NEED(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);

    /* Subtest A: AudioClient::Initialize with unreadable wf must return E_POINTER (no AV!) */
    IAudioClient *ac = NULL;
    hr = IMMDevice_Activate(dev, &MY_IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    NEED(hr == S_OK && ac != NULL, "Activate IAudioClient hr=0x%08lx", (unsigned long)hr);

    struct seh_node sn;
    memset(&sn, 0, sizeof(sn));
    struct ac_init_arg ia = { ac, (const WAVEFORMATEX *)(uintptr_t)0x1234, S_OK };
    int caught = seh_call(ac_init_call, &ia, &sn);
    CHECK(!caught && ia.hr == E_POINTER,
          "H15C-15A: unreadable wf Initialize caught=%d hr=0x%08lx", caught, (unsigned long)ia.hr);

    memset(&sn, 0, sizeof(sn));
    ia.hr = S_OK;
    caught = seh_call(ac_is_fmt_call, &ia, &sn);
    CHECK(!caught && ia.hr == E_POINTER,
          "H15C-15A: unreadable wf IsFormatSupported caught=%d hr=0x%08lx", caught, (unsigned long)ia.hr);

    /* 16-byte PCMWAVEFORMAT placed right before PAGE_NOACCESS must still succeed with AUTOCONVERTPCM */
    WAVEFORMATEX *mix = NULL;
    hr = IAudioClient_GetMixFormat(ac, &mix);
    NEED(hr == S_OK && mix != NULL, "H15C-15A: GetMixFormat hr=0x%08lx", (unsigned long)hr);
    PCMWAVEFORMAT *pcm = (PCMWAVEFORMAT *)(g_noaccess - sizeof(PCMWAVEFORMAT));
    pcm->wf.wFormatTag = WAVE_FORMAT_PCM;
    pcm->wf.nChannels = mix->nChannels <= 2 ? mix->nChannels : 2;
    pcm->wf.nSamplesPerSec = mix->nSamplesPerSec;
    pcm->wBitsPerSample = 16;
    pcm->wf.nBlockAlign = (WORD)(pcm->wf.nChannels * 2);
    pcm->wf.nAvgBytesPerSec = pcm->wf.nSamplesPerSec * pcm->wf.nBlockAlign;
    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0x80000000u /* AUTOCONVERTPCM */,
                                 1000000, 0, (const WAVEFORMATEX *)pcm, NULL);
    CHECK(hr == S_OK, "H15C-15A: 16B PCMWAVEFORMAT at page end hr=0x%08lx", (unsigned long)hr);
    IAudioClient_Release(ac);

    /* Concurrent wf TOCTOU stress on Initialize & IsFormatSupported: must never accept mutated invalid format */
    WAVEFORMATEX rwf;
    memset(&rwf, 0, sizeof(rwf));
    rwf.wFormatTag = WAVE_FORMAT_PCM;
    rwf.nChannels = 2;
    rwf.nSamplesPerSec = mix->nSamplesPerSec;
    rwf.wBitsPerSample = 16;
    rwf.nBlockAlign = 4;
    rwf.nAvgBytesPerSec = mix->nSamplesPerSec * 4;
    CoTaskMemFree(mix);

    struct ac_wf_race_arg wra = { &rwf, 0 };
    HANDLE wth = CreateThread(NULL, 0, ac_wf_racer, &wra, 0, NULL);
    int bad_buf = 0;
    for (int i = 0; i < 80; i++) {
        IAudioClient *ac2 = NULL;
        if (IMMDevice_Activate(dev, &MY_IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac2) == S_OK && ac2) {
            WAVEFORMATEX *cl = NULL;
            IAudioClient_IsFormatSupported(ac2, AUDCLNT_SHAREMODE_SHARED, &rwf, &cl);
            if (cl) CoTaskMemFree(cl);
            if (IAudioClient_Initialize(ac2, AUDCLNT_SHAREMODE_SHARED, 0x80000000u, 1000000, 0, &rwf, NULL) == S_OK) {
                UINT32 bs = 0;
                if (IAudioClient_GetBufferSize(ac2, &bs) != S_OK || bs == 0) bad_buf++;
            }
            IAudioClient_Release(ac2);
        }
    }
    InterlockedExchange(&wra.stop, 1);
    if (wth) { WaitForSingleObject(wth, 2000); CloseHandle(wth); }
    CHECK(bad_buf == 0, "H15C-15A: wf TOCTOU produced %d broken clients", bad_buf);

    /* Subtest B: SpatialAudioStream SEH unwind in NotifyObject->AddRef() & NotifyObject->Release() */
    MY_ISpatialAudioClient *sac = NULL;
    hr = IMMDevice_Activate(dev, &MY_IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac);
    NEED(hr == S_OK && sac != NULL, "Activate ISpatialAudioClient hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX swf;
    memset(&swf, 0, sizeof(swf));
    swf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    swf.nChannels = 1;
    swf.nSamplesPerSec = 48000;
    swf.wBitsPerSample = 32;
    swf.nBlockAlign = 4;
    swf.nAvgBytesPerSec = 48000 * 4;

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    FaultNotify fn;
    memset(&fn, 0, sizeof(fn));
    fn.lpVtbl = g_fn_vtbl;
    fn.refs = 1;
    fn.throw_addref = 1;

    MY_SPATIAL_ACT_PARAMS ap;
    memset(&ap, 0, sizeof(ap));
    ap.ObjectFormat = &swf;
    ap.StaticObjectTypeMask = 0;
    ap.MinDynamicObjectCount = 0;
    ap.MaxDynamicObjectCount = 4;
    ap.EventHandle = ev;
    ap.NotifyObject = &fn;

    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof(ap);
    pv.blob.pBlobData = (BYTE *)&ap;

    /* ActivateSpatialAudioStream unwinding inside NotifyObject->AddRef() must not leak AudioClients */
    for (int i = 0; i < 6; i++) {
        memset(&sn, 0, sizeof(sn));
        struct sp_act_arg sa = { sac, &pv, NULL, S_OK };
        caught = seh_call(sp_act_call, &sa, &sn);
        CHECK(caught && sn.code == EXC_H15C_SEH && sa.out == NULL,
              "H15C-15B: Notify->AddRef SEH[%d] caught=%d", i, caught);
    }

    /* Normal activation, update cycle, then SEH unwind in NotifyObject->Release() */
    fn.throw_addref = 0;
    fn.throw_release = 1;
    MY_ISpatialStream *st = NULL;
    hr = sac->lpVtbl->ActivateSpatialAudioStream(sac, &pv, &MY_IID_ISpatialAudioStream, (void **)&st);
    NEED(hr == S_OK && st != NULL, "H15C-15B: normal ActivateSpatialAudioStream hr=0x%08lx", (unsigned long)hr);
    CHECK(fn.refs == 2, "H15C-15B: notify refs=%ld (expected 2)", (long)fn.refs);

    UINT32 avail_dyn = 0, nframes = 0;
    CHECK(st->lpVtbl->Start(st) == S_OK, "Spatial Start");
    CHECK(st->lpVtbl->BeginUpdatingAudioObjects(st, &avail_dyn, &nframes) == S_OK && nframes > 0,
          "Spatial BeginUpdating nframes=%u", (unsigned)nframes);
    CHECK(st->lpVtbl->EndUpdatingAudioObjects(st) == S_OK, "Spatial EndUpdating");
    CHECK(st->lpVtbl->Stop(st) == S_OK, "Spatial Stop");

    memset(&sn, 0, sizeof(sn));
    struct sp_rel_arg sr = { st };
    caught = seh_call(sp_rel_call, &sr, &sn);
    CHECK(caught && sn.code == EXC_H15C_SEH && fn.refs == 1,
          "H15C-15B: Notify->Release SEH caught=%d refs=%ld", caught, (long)fn.refs);

    CloseHandle(ev);
    sac->lpVtbl->Release(sac);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* =========================================================================
 * H15C-22 (dsound.cpp): BufferConfig::Load/Save 16 MiB SEH unwind leak
 * ========================================================================= */
typedef struct FaultStream {
    IStream st;
    volatile LONG refs;
    ULONG read_chunks_before_throw;
    ULONG read_chunks_done;
    int throw_on_write;
} FaultStream;

static HRESULT WINAPI fs_qi(IStream *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fs_addref(IStream *t) { return (ULONG)InterlockedIncrement(&((FaultStream *)t)->refs); }
static ULONG WINAPI fs_release(IStream *t) { return (ULONG)InterlockedDecrement(&((FaultStream *)t)->refs); }
static HRESULT WINAPI fs_read(IStream *t, void *pv, ULONG cb, ULONG *pcbRead)
{
    FaultStream *fs = (FaultStream *)t;
    if (fs->read_chunks_done >= fs->read_chunks_before_throw) {
        if (fs->read_chunks_before_throw > 0 && fs->throw_on_write == -1)
            RaiseException(EXC_H15C_SEH, 0, 0, NULL);
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    memset(pv, 0x5A, cb);
    if (pcbRead) *pcbRead = cb;
    fs->read_chunks_done++;
    return S_OK;
}
static HRESULT WINAPI fs_write(IStream *t, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    FaultStream *fs = (FaultStream *)t;
    (void)pv;
    if (fs->throw_on_write > 0)
        RaiseException(EXC_H15C_SEH, 0, 0, NULL);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI fs_stub(IStream *t, ...) { (void)t; return E_NOTIMPL; }

static IStreamVtbl g_fs_vtbl = {
    fs_qi, fs_addref, fs_release, fs_read, fs_write,
    (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub,
    (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub, (void *)fs_stub
};

struct cfg_io_arg { IPersistStream *ps; IStream *stm; int is_save; };
static void cfg_io_call(void *p)
{
    struct cfg_io_arg *a = (struct cfg_io_arg *)p;
    if (a->is_save) IPersistStream_Save(a->ps, a->stm, FALSE);
    else            IPersistStream_Load(a->ps, a->stm);
}

static void test_h15c_22(void)
{
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectSoundBufCfg, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IPersistStream, (void **)&ps);
    NEED(hr == S_OK && ps != NULL, "CoCreateInstance(DirectSoundBufferConfig) hr=0x%08lx", (unsigned long)hr);

    FaultStream fs;
    memset(&fs, 0, sizeof(fs));
    fs.st.lpVtbl = &g_fs_vtbl;
    fs.refs = 1;

    /* Subtest A: Load reads 4 MiB (1024 * 4096) then unwinds via SEH -> repeat 16x (64 MiB) */
    SIZE_T mem_before = current_private_bytes();
    for (int i = 0; i < 16; i++) {
        fs.read_chunks_before_throw = 1024;
        fs.read_chunks_done = 0;
        fs.throw_on_write = -1;
        struct seh_node sn;
        memset(&sn, 0, sizeof(sn));
        struct cfg_io_arg a = { ps, &fs.st, 0 };
        int caught = seh_call(cfg_io_call, &a, &sn);
        CHECK(caught && sn.code == EXC_H15C_SEH, "H15C-22A: Load SEH[%d] caught=%d", i, caught);
    }
    SIZE_T mem_after = current_private_bytes();
    SIZE_T growth = mem_after > mem_before ? mem_after - mem_before : 0;
    CHECK(growth < 16u * 1024u * 1024u,
          "H15C-22A: BufferConfig::Load SEH leaked %llu MiB", (unsigned long long)(growth >> 20));

    /* Load 4 MiB cleanly so Save has 4 MiB to snapshot */
    fs.read_chunks_before_throw = 1024;
    fs.read_chunks_done = 0;
    fs.throw_on_write = 0;
    hr = IPersistStream_Load(ps, &fs.st);
    NEED(hr == S_OK, "H15C-22B: clean Load 4 MiB hr=0x%08lx", (unsigned long)hr);

    /* Subtest B: Save snapshots 4 MiB then unwinds via SEH in Write -> repeat 16x (64 MiB) */
    mem_before = current_private_bytes();
    for (int i = 0; i < 16; i++) {
        fs.throw_on_write = 1;
        struct seh_node sn;
        memset(&sn, 0, sizeof(sn));
        struct cfg_io_arg a = { ps, &fs.st, 1 };
        int caught = seh_call(cfg_io_call, &a, &sn);
        CHECK(caught && sn.code == EXC_H15C_SEH, "H15C-22B: Save SEH[%d] caught=%d", i, caught);
    }
    mem_after = current_private_bytes();
    growth = mem_after > mem_before ? mem_after - mem_before : 0;
    CHECK(growth < 16u * 1024u * 1024u,
          "H15C-22B: BufferConfig::Save SEH leaked %llu MiB", (unsigned long long)(growth >> 20));

    IPersistStream_Release(ps);
}

int main(void)
{
    SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1");
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) { printf("CoInitializeEx failed 0x%08lx\n", (unsigned long)hr); return 1; }

    g_rw_page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_rw_page) { printf("VirtualAlloc failed\n"); return 1; }
    g_noaccess = g_rw_page + 4096;
    DWORD oldp = 0;
    VirtualProtect(g_noaccess, 4096, PAGE_NOACCESS, &oldp);

    HMODULE xa2_mod = LoadLibraryA("xaudio2_9.dll");
    if (!xa2_mod) { printf("LoadLibrary(xaudio2_9) failed\n"); return 1; }

    test_h15c_2(xa2_mod);
    test_h15c_4();
    test_h15c_5(xa2_mod);
    test_h15c_14(xa2_mod);
    test_h15c_9();
    test_h15c_13();
    test_h15c_15();
    test_h15c_22();

    FreeLibrary(xa2_mod);
    VirtualFree(g_rw_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        printf("TEST_H15C_AUD_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H15C_AUD_1440 OK (%d checks)\n", g_checks);
    return 0;
}
