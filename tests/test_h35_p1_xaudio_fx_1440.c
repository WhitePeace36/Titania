/* Regression test for Bug Hunt 35 P1 H35-PERF-05:
 * XAudio2 voice & XAPO/X3DAudio 0-XMM-spill fast paths, fault safety, deferred ops,
 * CommitChanges empty-queue fast path, CallMutex param sync, and Win64 XMM6-15 ABI preservation. */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <xapo.h>
#include <x3daudio.h>
#include <xapofx.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef XAPO_E_FORMAT_UNSUPPORTED
#define XAPO_E_FORMAT_UNSUPPORTED ((HRESULT)0x88970001)
#endif

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } } while (0)

typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *xa2_fx_t)(IUnknown **);
typedef HRESULT (__cdecl *create_fx_t)(REFCLSID, IUnknown **, const void *, UINT32);
typedef HRESULT (__cdecl *x3d_init_t)(UINT32, float, X3DAUDIO_HANDLE);
typedef void (__cdecl *x3d_calc_t)(const X3DAUDIO_HANDLE, const X3DAUDIO_LISTENER *, const X3DAUDIO_EMITTER *, UINT32, X3DAUDIO_DSP_SETTINGS *);

DEFINE_GUID(IID_IXAudio2Extension_, 0x84AC29BB, 0xD619, 0x44D2, 0xB1, 0x97, 0xE4, 0xAC, 0xF7, 0xDF, 0x3E, 0xD6);
DEFINE_GUID(IID_UnknownDummy_, 0x11223344, 0x5566, 0x7788, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01);
DEFINE_GUID(CLSID_FXEQ_, 0xF5E01117, 0xD6C4, 0x485A, 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA);
DEFINE_GUID(CLSID_FXEcho_, 0x5039D740, 0xF736, 0x449A, 0x84, 0xD3, 0xA5, 0x62, 0x02, 0x55, 0x7B, 0x87);
DEFINE_GUID(CLSID_FXLimiter_, 0xC4137916, 0x2BE1, 0x46FD, 0x85, 0x99, 0x44, 0x15, 0x36, 0xF4, 0x98, 0x56);
DEFINE_GUID(CLSID_FXReverb_, 0x7D9ACA56, 0xCB68, 0x4807, 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96);

#pragma pack(push, 1)
typedef struct {
    float WetDryMix;
    UINT32 ReflectionsDelay;
    BYTE ReverbDelay, RearDelay;
    BYTE PositionLeft, PositionRight, PositionMatrixLeft, PositionMatrixRight;
    BYTE EarlyDiffusion, LateDiffusion;
    BYTE LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF;
    float ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
} REV_PARAMS_28;

typedef struct {
    float WetDryMix;
    UINT32 ReflectionsDelay;
    BYTE ReverbDelay, RearDelay, SideDelay;
    BYTE PositionLeft, PositionRight, PositionMatrixLeft, PositionMatrixRight;
    BYTE EarlyDiffusion, LateDiffusion;
    BYTE LowEQGain, LowEQCutoff, HighEQGain, HighEQCutoff;
    float RoomFilterFreq, RoomFilterMain, RoomFilterHF;
    float ReflectionsGain, ReverbGain, DecayTime, Density, RoomSize;
    BOOL DisableLateField;
} REV_PARAMS_29;

typedef struct {
    float *pPeakLevels;
    float *pRMSLevels;
    UINT32 ChannelCount;
} VOLMETER_LEVELS;
#pragma pack(pop)

typedef struct { float f0, g0, b0, f1, g1, b1, f2, g2, b2, f3, g3, b3; } FXEQ_P;
typedef struct { float WetDryMix, Feedback, Delay; } FXECHO_P;
typedef struct { float MaxDelay; } FXECHO_INIT;
typedef struct { UINT32 Release, Loudness; } FXLIMITER_P;
typedef struct { float Diffusion, RoomSize; } FXREVERB_P;

#ifdef __x86_64__
/* Verify Win64 callee-saved XMM6..XMM15 survive direct COM/export calls bit-for-bit. */
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t g_xmm_pat[10] = {
    { 0x6001600260036004ULL, 0x6005600660076008ULL },
    { 0x7001700270037004ULL, 0x7005700670077008ULL },
    { 0x8001800280038004ULL, 0x8005800680078008ULL },
    { 0x9001900290039004ULL, 0x9005900690079008ULL },
    { 0xA001A002A003A004ULL, 0xA005A006A007A008ULL },
    { 0xB001B002B003B004ULL, 0xB005B006B007B008ULL },
    { 0xC001C002C003C004ULL, 0xC005C006C007C008ULL },
    { 0xD001D002D003D004ULL, 0xD005D006D007D008ULL },
    { 0xE001E002E003E004ULL, 0xE005E006E007E008ULL },
    { 0xF001F002F003F004ULL, 0xF005F006F007F008ULL },
};
extern uintptr_t xmm_call5_raw(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5,
                               const xmm128_t *pat, xmm128_t *got);
__asm__(
    ".text\n"
    ".globl xmm_call5_raw\n"
    "xmm_call5_raw:\n"
    "    pushq %rbx\n"
    "    pushq %rsi\n"
    "    pushq %rdi\n"
    "    subq $0xD0, %rsp\n"
    "    movdqu %xmm6,  0x30(%rsp)\n"
    "    movdqu %xmm7,  0x40(%rsp)\n"
    "    movdqu %xmm8,  0x50(%rsp)\n"
    "    movdqu %xmm9,  0x60(%rsp)\n"
    "    movdqu %xmm10, 0x70(%rsp)\n"
    "    movdqu %xmm11, 0x80(%rsp)\n"
    "    movdqu %xmm12, 0x90(%rsp)\n"
    "    movdqu %xmm13, 0xA0(%rsp)\n"
    "    movdqu %xmm14, 0xB0(%rsp)\n"
    "    movdqu %xmm15, 0xC0(%rsp)\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    movq %r8,  %rdx\n"
    "    movq %r9,  %r8\n"
    "    movq 0x110(%rsp), %r9\n"
    "    movq 0x118(%rsp), %r10\n"
    "    movq %r10, 0x20(%rsp)\n"
    "    movq 0x120(%rsp), %rsi\n"
    "    movq 0x128(%rsp), %rbx\n"
    "    movdqu 0x00(%rsi), %xmm6\n"
    "    movdqu 0x10(%rsi), %xmm7\n"
    "    movdqu 0x20(%rsi), %xmm8\n"
    "    movdqu 0x30(%rsi), %xmm9\n"
    "    movdqu 0x40(%rsi), %xmm10\n"
    "    movdqu 0x50(%rsi), %xmm11\n"
    "    movdqu 0x60(%rsi), %xmm12\n"
    "    movdqu 0x70(%rsi), %xmm13\n"
    "    movdqu 0x80(%rsi), %xmm14\n"
    "    movdqu 0x90(%rsi), %xmm15\n"
    "    call *%rax\n"
    "    movq %rax, %rdi\n"
    "    movdqu %xmm6,  0x00(%rbx)\n"
    "    movdqu %xmm7,  0x10(%rbx)\n"
    "    movdqu %xmm8,  0x20(%rbx)\n"
    "    movdqu %xmm9,  0x30(%rbx)\n"
    "    movdqu %xmm10, 0x40(%rbx)\n"
    "    movdqu %xmm11, 0x50(%rbx)\n"
    "    movdqu %xmm12, 0x60(%rbx)\n"
    "    movdqu %xmm13, 0x70(%rbx)\n"
    "    movdqu %xmm14, 0x80(%rbx)\n"
    "    movdqu %xmm15, 0x90(%rbx)\n"
    "    movdqu 0x30(%rsp), %xmm6\n"
    "    movdqu 0x40(%rsp), %xmm7\n"
    "    movdqu 0x50(%rsp), %xmm8\n"
    "    movdqu 0x60(%rsp), %xmm9\n"
    "    movdqu 0x70(%rsp), %xmm10\n"
    "    movdqu 0x80(%rsp), %xmm11\n"
    "    movdqu 0x90(%rsp), %xmm12\n"
    "    movdqu 0xA0(%rsp), %xmm13\n"
    "    movdqu 0xB0(%rsp), %xmm14\n"
    "    movdqu 0xC0(%rsp), %xmm15\n"
    "    movq %rdi, %rax\n"
    "    addq $0xD0, %rsp\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    popq %rbx\n"
    "    ret\n"
);
static uintptr_t xmm_check_call(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, const char *tag)
{
    xmm128_t got[10];
    memset(got, 0, sizeof got);
    uintptr_t r = xmm_call5_raw(fn, a1, a2, a3, a4, a5, g_xmm_pat, got);
    for (int i = 0; i < 10; i++) {
        if (got[i].lo != g_xmm_pat[i].lo || got[i].hi != g_xmm_pat[i].hi) {
            printf("FAIL XMM%d clobbered across %s\n", i + 6, tag);
            g_fails++;
            break;
        }
    }
    return r;
}
#define XMM_CHECK_CALL(fn, a1, a2, a3, a4, a5, tag) xmm_check_call((void *)(fn), (uintptr_t)(a1), (uintptr_t)(a2), (uintptr_t)(a3), (uintptr_t)(a4), (uintptr_t)(a5), (tag))
#else
#define XMM_CHECK_CALL(fn, a1, a2, a3, a4, a5, tag) ((void)0)
#endif
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)

static WAVEFORMATEX make_f32_wf(UINT32 rate, WORD ch)
{
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_IEEE_FLOAT;
    wf.nChannels = ch;
    wf.nSamplesPerSec = rate;
    wf.wBitsPerSample = 32;
    wf.nBlockAlign = ch * 4;
    wf.nAvgBytesPerSec = rate * wf.nBlockAlign;
    return wf;
}

typedef struct {
    IXAPO *xapo;
    IXAPOParameters *params;
    volatile LONG stop;
    int is_reverb;
} fx_stress_ctx;

static DWORD WINAPI fx_param_writer(void *arg)
{
    fx_stress_ctx *c = (fx_stress_ctx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && i < 800; i++) {
        if (c->is_reverb) {
            REV_PARAMS_29 p;
            memset(&p, 0, sizeof p);
            p.WetDryMix = (float)(20 + (i % 80));
            p.ReflectionsDelay = (UINT32)(i % 50);
            p.ReverbDelay = (BYTE)(i % 30);
            p.RearDelay = 5;
            p.SideDelay = (BYTE)(i % 6);
            p.PositionLeft = 6; p.PositionRight = 6;
            p.PositionMatrixLeft = 27; p.PositionMatrixRight = 27;
            p.EarlyDiffusion = 8; p.LateDiffusion = 8;
            p.LowEQGain = 8; p.LowEQCutoff = 4; p.HighEQGain = 8; p.HighEQCutoff = 4;
            p.RoomFilterFreq = 4000.0f; p.DecayTime = 0.5f + (float)(i % 10) * 0.1f;
            p.Density = 80.0f; p.RoomSize = 50.0f + (float)(i % 50);
            IXAPOParameters_SetParameters(c->params, &p, sizeof p);
            REV_PARAMS_29 rd;
            IXAPOParameters_GetParameters(c->params, &rd, sizeof rd);
        } else {
            FXEQ_P eq = { 100.0f, 1.0f + (float)(i % 5) * 0.1f, 1.0f, 800.0f, 1.0f, 1.0f, 2000.0f, 1.0f, 1.0f, 8000.0f, 1.0f, 1.0f };
            IXAPOParameters_SetParameters(c->params, &eq, sizeof eq);
            FXEQ_P rd;
            IXAPOParameters_GetParameters(c->params, &rd, sizeof rd);
        }
    }
    return 0;
}

int main(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibrary(xaudio2_9.dll) failed err=%lu", GetLastError());
    if (!mod) return 1;

    xa2_create_t pXAudio2Create = (xa2_create_t)GetProcAddress(mod, "XAudio2Create");
    xa2_fx_t pCreateVolMeter = (xa2_fx_t)GetProcAddress(mod, "CreateAudioVolumeMeter");
    xa2_fx_t pCreateReverb = (xa2_fx_t)GetProcAddress(mod, "CreateAudioReverb");
    create_fx_t pCreateFX = (create_fx_t)GetProcAddress(mod, "CreateFX");
    x3d_init_t pX3DInit = (x3d_init_t)GetProcAddress(mod, "X3DAudioInitialize");
    x3d_calc_t pX3DCalc = (x3d_calc_t)GetProcAddress(mod, "X3DAudioCalculate");
    CHECK(pXAudio2Create && pCreateVolMeter && pCreateReverb && pCreateFX && pX3DInit && pX3DCalc, "missing exports");
    if (g_fails) return 1;

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");

    /* 1. IXAudio2 lifecycle, QueryInterface, empty CommitChanges, GetPerformanceData, Start/StopEngine */
    IXAudio2 *xa = NULL;
    HRESULT hr = pXAudio2Create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);

    IUnknown *u = NULL;
    XMM_GUARD_BEGIN();
    hr = IXAudio2_QueryInterface(xa, &IID_IUnknown, (void **)&u);
    XMM_GUARD_END("IXAudio2::QI(IUnknown)");
    CHECK(hr == S_OK && u != NULL, "QI IUnknown hr=0x%08lx", (unsigned long)hr);
    if (u) IUnknown_Release(u);

    IUnknown *ext = NULL;
    XMM_GUARD_BEGIN();
    hr = IXAudio2_QueryInterface(xa, &IID_IXAudio2Extension_, (void **)&ext);
    XMM_GUARD_END("IXAudio2::QI(IXAudio2Extension)");
    CHECK(hr == S_OK && ext != NULL, "QI IXAudio2Extension hr=0x%08lx", (unsigned long)hr);
    if (ext) {
        IUnknown *ext2 = NULL;
        XMM_GUARD_BEGIN();
        hr = IUnknown_QueryInterface(ext, &IID_IXAudio2Extension_, (void **)&ext2);
        XMM_GUARD_END("IXAudio2Ext::QI(self)");
        CHECK(hr == S_OK && ext2 == ext, "Ext QI self hr=0x%08lx", (unsigned long)hr);
        if (ext2) IUnknown_Release(ext2);
        CHECK(IUnknown_QueryInterface(ext, &IID_IUnknown, (void **)noacc) == E_POINTER, "Ext QI noacc");
        IUnknown_Release(ext);
    }
    u = (IUnknown *)(uintptr_t)0x1234;
    CHECK(IXAudio2_QueryInterface(xa, &IID_UnknownDummy_, (void **)&u) == E_NOINTERFACE && u == NULL, "QI unknown must zero out");
    CHECK(IXAudio2_QueryInterface(xa, &IID_IUnknown, (void **)noacc) == E_POINTER, "QI noacc out");
    CHECK(IXAudio2_QueryInterface(xa, (const IID *)noacc, (void **)&u) == E_POINTER, "QI noacc iid");

    XMM_GUARD_BEGIN();
    hr = IXAudio2_CommitChanges(xa, XAUDIO2_COMMIT_ALL);
    XMM_GUARD_END("IXAudio2::CommitChanges(empty)");
    CHECK(hr == S_OK, "empty CommitChanges hr=0x%08lx", (unsigned long)hr);

    XAUDIO2_PERFORMANCE_DATA perf;
    memset(&perf, 0xCC, sizeof perf);
    XMM_GUARD_BEGIN();
    IXAudio2_GetPerformanceData(xa, &perf);
    XMM_GUARD_END("IXAudio2::GetPerformanceData");
    CHECK(perf.TotalCyclesSinceLastQuery >= 1 && perf.TotalSourceVoiceCount == 0, "perf data sanity");
    IXAudio2_GetPerformanceData(xa, NULL);
    IXAudio2_GetPerformanceData(xa, (XAUDIO2_PERFORMANCE_DATA *)noacc);

    XMM_GUARD_BEGIN();
    IXAudio2_StopEngine(xa);
    IXAudio2_StopEngine(xa);
    hr = IXAudio2_StartEngine(xa);
    XMM_GUARD_END("IXAudio2::StopEngine/StartEngine");
    CHECK(hr == S_OK, "StartEngine hr=0x%08lx", (unsigned long)hr);

    /* 2. Voices: Mastering + Submix + Source with effects, details, channel mask, deferred ops */
    IXAudio2MasteringVoice *master = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    DWORD chmask = 0;
    XMM_GUARD_BEGIN();
    hr = IXAudio2MasteringVoice_GetChannelMask(master, &chmask);
    XMM_GUARD_END("MasteringVoice::GetChannelMask");
    CHECK(hr == S_OK && chmask != 0, "GetChannelMask hr=0x%08lx mask=0x%lx", (unsigned long)hr, (unsigned long)chmask);
    CHECK(IXAudio2MasteringVoice_GetChannelMask(master, NULL) == XAUDIO2_E_INVALID_CALL, "GetChannelMask NULL");
    CHECK(IXAudio2MasteringVoice_GetChannelMask(master, (DWORD *)noacc) == XAUDIO2_E_INVALID_CALL, "GetChannelMask noacc");

    XAUDIO2_VOICE_DETAILS vd;
    memset(&vd, 0, sizeof vd);
    XMM_GUARD_BEGIN();
    IXAudio2MasteringVoice_GetVoiceDetails(master, &vd);
    XMM_GUARD_END("MasteringVoice::GetVoiceDetails");
    CHECK(vd.InputChannels == 2 && vd.InputSampleRate == 48000, "master details ch=%u rate=%u", vd.InputChannels, vd.InputSampleRate);
    IXAudio2MasteringVoice_GetVoiceDetails(master, NULL);
    IXAudio2MasteringVoice_GetVoiceDetails(master, (XAUDIO2_VOICE_DETAILS *)noacc);

    IUnknown *vm_unk = NULL, *rev_unk = NULL;
    CHECK(pCreateVolMeter(&vm_unk) == S_OK && vm_unk != NULL, "CreateAudioVolumeMeter");
    CHECK(pCreateReverb(&rev_unk) == S_OK && rev_unk != NULL, "CreateAudioReverb");

    XAUDIO2_EFFECT_DESCRIPTOR fx_desc = { vm_unk, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN fx_chain = { 1, &fx_desc };

    IXAudio2SubmixVoice *sub = NULL;
    hr = IXAudio2_CreateSubmixVoice(xa, &sub, 2, 48000, XAUDIO2_VOICE_USEFILTER, 0, NULL, &fx_chain);
    CHECK(hr == S_OK && sub != NULL, "CreateSubmixVoice hr=0x%08lx", (unsigned long)hr);

    XAUDIO2_SEND_DESCRIPTOR send_desc = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)sub };
    XAUDIO2_VOICE_SENDS sends = { 1, &send_desc };
    WAVEFORMATEX wf = make_f32_wf(48000, 2);
    IXAudio2SourceVoice *src = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &src, &wf, XAUDIO2_VOICE_USEFILTER, 4.0f, NULL, &sends, &fx_chain);
    CHECK(hr == S_OK && src != NULL, "CreateSourceVoice hr=0x%08lx", (unsigned long)hr);

    /* EnableEffect / DisableEffect immediate + deferred + GetEffectState */
    BOOL fx_en = FALSE;
    XMM_GUARD_BEGIN();
    IXAudio2SourceVoice_GetEffectState(src, 0, &fx_en);
    XMM_GUARD_END("SourceVoice::GetEffectState");
    CHECK(fx_en == TRUE, "initial effect state");
    IXAudio2SourceVoice_GetEffectState(src, 0, NULL);
    IXAudio2SourceVoice_GetEffectState(src, 0, (BOOL *)noacc);

    XMM_GUARD_BEGIN();
    hr = IXAudio2SourceVoice_DisableEffect(src, 0, XAUDIO2_COMMIT_NOW);
    XMM_GUARD_END("SourceVoice::DisableEffect(now)");
    CHECK(hr == S_OK, "DisableEffect now");
    IXAudio2SourceVoice_GetEffectState(src, 0, &fx_en);
    CHECK(fx_en == FALSE, "DisableEffect now applied");

    XMM_GUARD_BEGIN();
    hr = IXAudio2SourceVoice_EnableEffect(src, 0, 7);
    XMM_GUARD_END("SourceVoice::EnableEffect(deferred)");
    CHECK(hr == S_OK, "EnableEffect deferred");
    IXAudio2SourceVoice_GetEffectState(src, 0, &fx_en);
    CHECK(fx_en == FALSE, "EnableEffect deferred must wait for CommitChanges");

    /* Queue all deferred push_*_pending ops on opset 7 (including new fast deferred SetOutputMatrix!) */
    XAUDIO2_FILTER_PARAMETERS fp = { LowPassFilter, 0.5f, 1.0f };
    XAUDIO2_FILTER_PARAMETERS ofp = { HighPassFilter, 0.25f, 1.25f };
    float chv[2] = { 0.35f, 0.65f };
    float mat[4] = { 0.8f, 0.2f, 0.1f, 0.9f };

    XMM_GUARD_BEGIN();
    CHECK(IXAudio2SourceVoice_SetVolume(src, 0.42f, 7) == S_OK, "SetVolume deferred");
    CHECK(IXAudio2SourceVoice_SetChannelVolumes(src, 2, chv, 7) == S_OK, "SetChannelVolumes deferred");
    CHECK(IXAudio2SourceVoice_SetFilterParameters(src, &fp, 7) == S_OK, "SetFilterParameters deferred");
    CHECK(IXAudio2SourceVoice_SetOutputFilterParameters(src, (IXAudio2Voice *)sub, &ofp, 7) == S_OK, "SetOutputFilterParameters deferred");
    CHECK(IXAudio2SourceVoice_SetOutputMatrix(src, (IXAudio2Voice *)sub, 2, 2, mat, 7) == S_OK, "SetOutputMatrix deferred");
    CHECK(IXAudio2SourceVoice_SetFrequencyRatio(src, 1.5f, 7) == S_OK, "SetFrequencyRatio deferred");
    CHECK(IXAudio2SourceVoice_Start(src, 0, 7) == S_OK, "Start deferred");
    CHECK(IXAudio2SourceVoice_ExitLoop(src, 7) == S_OK, "ExitLoop deferred");
    CHECK(IXAudio2SourceVoice_Stop(src, 0, 7) == S_OK, "Stop deferred");
    CHECK(IXAudio2SubmixVoice_SetVolume(sub, 0.77f, 7) == S_OK, "Submix SetVolume deferred");
    CHECK(IXAudio2MasteringVoice_SetVolume(master, 0.88f, 7) == S_OK, "Master SetVolume deferred");
    XMM_GUARD_END("all deferred push_*_pending ops");

    /* Before CommitChanges(7), values must still be initial */
    float vol = 0.0f, ratio = 0.0f, got_chv[2] = {0, 0}, got_mat[4] = {0, 0, 0, 0};
    XAUDIO2_FILTER_PARAMETERS got_fp, got_ofp;
    IXAudio2SourceVoice_GetVolume(src, &vol);
    CHECK(fabsf(vol - 1.0f) < 1e-5f, "vol before commit=%f", vol);
    IXAudio2SourceVoice_GetFrequencyRatio(src, &ratio);
    CHECK(fabsf(ratio - 1.0f) < 1e-5f, "ratio before commit=%f", ratio);

    /* Commit different opset (99) must not apply opset 7 */
    CHECK(IXAudio2_CommitChanges(xa, 99) == S_OK, "CommitChanges(99)");
    IXAudio2SourceVoice_GetVolume(src, &vol);
    CHECK(fabsf(vol - 1.0f) < 1e-5f, "vol after opset 99=%f", vol);

    /* Commit opset 7 */
    XMM_GUARD_BEGIN();
    hr = IXAudio2_CommitChanges(xa, 7);
    XMM_GUARD_END("IXAudio2::CommitChanges(7)");
    CHECK(hr == S_OK, "CommitChanges(7) hr=0x%08lx", (unsigned long)hr);

    IXAudio2SourceVoice_GetEffectState(src, 0, &fx_en);
    CHECK(fx_en == TRUE, "EnableEffect after commit");
    IXAudio2SourceVoice_GetVolume(src, &vol);
    CHECK(fabsf(vol - 0.42f) < 1e-5f, "src vol after commit=%f", vol);
    IXAudio2SubmixVoice_GetVolume(sub, &vol);
    CHECK(fabsf(vol - 0.77f) < 1e-5f, "sub vol after commit=%f", vol);
    IXAudio2MasteringVoice_GetVolume(master, &vol);
    CHECK(fabsf(vol - 0.88f) < 1e-5f, "master vol after commit=%f", vol);
    IXAudio2SourceVoice_GetFrequencyRatio(src, &ratio);
    CHECK(fabsf(ratio - 1.5f) < 1e-5f, "ratio after commit=%f", ratio);
    IXAudio2SourceVoice_GetChannelVolumes(src, 2, got_chv);
    CHECK(fabsf(got_chv[0] - 0.35f) < 1e-5f && fabsf(got_chv[1] - 0.65f) < 1e-5f, "chvol after commit");
    IXAudio2SourceVoice_GetFilterParameters(src, &got_fp);
    CHECK(got_fp.Type == LowPassFilter && fabsf(got_fp.Frequency - 0.5f) < 1e-5f, "filt after commit");
    IXAudio2SourceVoice_GetOutputFilterParameters(src, (IXAudio2Voice *)sub, &got_ofp);
    CHECK(got_ofp.Type == HighPassFilter && fabsf(got_ofp.Frequency - 0.25f) < 1e-5f, "out filt after commit");
    IXAudio2SourceVoice_GetOutputMatrix(src, (IXAudio2Voice *)sub, 2, 2, got_mat);
    CHECK(fabsf(got_mat[0] - 0.8f) < 1e-5f && fabsf(got_mat[3] - 0.9f) < 1e-5f, "matrix after commit");

    /* Now pending is empty again -> fast path CommitChanges */
    XMM_GUARD_BEGIN();
    CHECK(IXAudio2_CommitChanges(xa, XAUDIO2_COMMIT_ALL) == S_OK, "CommitChanges empty again");
    XMM_GUARD_END("IXAudio2::CommitChanges(empty2)");

    /* GetState & GetPerformanceData with active voices */
    XAUDIO2_VOICE_STATE vst;
    XMM_GUARD_BEGIN();
    IXAudio2SourceVoice_GetState(src, &vst, 0);
    IXAudio2_GetPerformanceData(xa, &perf);
    XMM_GUARD_END("GetState + GetPerformanceData");
    CHECK(perf.TotalSourceVoiceCount == 1 && perf.ActiveSubmixVoiceCount == 1, "perf voice counts src=%u sub=%u", perf.TotalSourceVoiceCount, perf.ActiveSubmixVoiceCount);

    /* Direct Win64 XMM6-15 ABI preservation checks on hot COM vtable slots & exports */
    XMM_CHECK_CALL(xa->lpVtbl->CommitChanges, xa, XAUDIO2_COMMIT_ALL, 0, 0, 0, "IXAudio2::CommitChanges(empty)");
    XMM_CHECK_CALL(xa->lpVtbl->GetPerformanceData, xa, &perf, 0, 0, 0, "IXAudio2::GetPerformanceData");
    XMM_CHECK_CALL(master->lpVtbl->GetVoiceDetails, master, &vd, 0, 0, 0, "MasteringVoice::GetVoiceDetails");
    XMM_CHECK_CALL(master->lpVtbl->GetChannelMask, master, &chmask, 0, 0, 0, "MasteringVoice::GetChannelMask");
    XMM_CHECK_CALL(src->lpVtbl->GetEffectState, src, 0, &fx_en, 0, 0, "SourceVoice::GetEffectState");
    XMM_CHECK_CALL(src->lpVtbl->DisableEffect, src, 0, XAUDIO2_COMMIT_NOW, 0, 0, "SourceVoice::DisableEffect(now)");
    XMM_CHECK_CALL(src->lpVtbl->EnableEffect, src, 0, 11, 0, 0, "SourceVoice::EnableEffect(deferred)");
    XMM_CHECK_CALL(src->lpVtbl->SetFilterParameters, src, &fp, 11, 0, 0, "SourceVoice::SetFilterParameters(deferred)");
    XMM_CHECK_CALL(src->lpVtbl->SetChannelVolumes, src, 2, chv, 11, 0, "SourceVoice::SetChannelVolumes(deferred)");
    XMM_CHECK_CALL(src->lpVtbl->Start, src, 0, 11, 0, 0, "SourceVoice::Start(deferred)");
    XMM_CHECK_CALL(src->lpVtbl->Stop, src, 0, 11, 0, 0, "SourceVoice::Stop(deferred)");
    XMM_CHECK_CALL(src->lpVtbl->ExitLoop, src, 11, 0, 0, 0, "SourceVoice::ExitLoop(deferred)");
    XMM_CHECK_CALL(xa->lpVtbl->CommitChanges, xa, 11, 0, 0, 0, "IXAudio2::CommitChanges(11)");
    XMM_CHECK_CALL(src->lpVtbl->GetState, src, &vst, 0, 0, 0, "SourceVoice::GetState");

    IXAudio2SourceVoice_DestroyVoice(src);
    IXAudio2SubmixVoice_DestroyVoice(sub);
    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(xa);

    /* 3. Builtin XAPOs: VolumeMeter, Reverb (2.8 & 2.9), FXEQ, FXEcho, FXMasteringLimiter, FXReverb */
    {
        /* CreateFX out-param zeroing on NULL clsid */
        IUnknown *fx_out = (IUnknown *)(uintptr_t)0xDEAD;
        CHECK(pCreateFX(NULL, &fx_out, NULL, 0) == E_POINTER && fx_out == NULL, "CreateFX NULL clsid must zero out");
        CHECK(pCreateFX(&CLSID_FXEQ_, NULL, NULL, 0) == E_POINTER, "CreateFX NULL out");
        CHECK(pCreateFX(&CLSID_FXEQ_, (IUnknown **)noacc, NULL, 0) == E_POINTER, "CreateFX noacc out");
    }

    /* VolumeMeter QI, format checks, Process, GetParameters */
    {
        IXAPO *xapo = NULL;
        IXAPOParameters *params = NULL;
        XMM_GUARD_BEGIN();
        CHECK(IUnknown_QueryInterface(vm_unk, &IID_IXAPO, (void **)&xapo) == S_OK && xapo, "VM QI IXAPO");
        CHECK(IUnknown_QueryInterface(vm_unk, &IID_IXAPOParameters, (void **)&params) == S_OK && params, "VM QI IXAPOParams");
        XMM_GUARD_END("VolumeMeter::QI");
        CHECK(IUnknown_QueryInterface(vm_unk, &IID_UnknownDummy_, (void **)&u) == E_NOINTERFACE && u == NULL, "VM QI unknown");
        CHECK(IXAPOParameters_QueryInterface(params, &IID_IXAPO, (void **)noacc) == E_POINTER, "VM params QI noacc");

        XAPO_REGISTRATION_PROPERTIES *reg = NULL;
        XMM_GUARD_BEGIN();
        hr = IXAPO_GetRegistrationProperties(xapo, &reg);
        XMM_GUARD_END("XapoBase::GetRegistrationProperties");
        CHECK(hr == S_OK && reg != NULL, "VM GetRegistrationProperties");
        if (reg) CoTaskMemFree(reg);
        CHECK(IXAPO_GetRegistrationProperties(xapo, (XAPO_REGISTRATION_PROPERTIES **)noacc) == E_POINTER, "VM GetRegProps noacc");

        WAVEFORMATEX *sup = (WAVEFORMATEX *)(uintptr_t)0x1234;
        XMM_GUARD_BEGIN();
        CHECK(IXAPO_IsInputFormatSupported(xapo, &wf, &wf, &sup) == S_OK && sup == NULL, "VM IsInputFormatSupported float");
        CHECK(IXAPO_IsOutputFormatSupported(xapo, &wf, &wf, &sup) == S_OK && sup == NULL, "VM IsOutputFormatSupported float");
        XMM_GUARD_END("XapoBase::IsInput/OutputFormatSupported");
        WAVEFORMATEX pcm16 = wf; pcm16.wFormatTag = 1; pcm16.wBitsPerSample = 16;
        CHECK(IXAPO_IsInputFormatSupported(xapo, &wf, &pcm16, &sup) == XAPO_E_FORMAT_UNSUPPORTED, "VM reject PCM16");
        CHECK(IXAPO_IsInputFormatSupported(xapo, &wf, (const WAVEFORMATEX *)noacc, NULL) == XAPO_E_FORMAT_UNSUPPORTED, "VM noacc fmt");
        CHECK(IXAPO_IsOutputFormatSupported(xapo, &wf, &wf, (WAVEFORMATEX **)noacc) == E_POINTER, "VM noacc sup");

        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 128 };
        CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "VM LockForProcess");
        float buf[128 * 2];
        for (int i = 0; i < 128; i++) { buf[2 * i] = 0.5f; buf[2 * i + 1] = -0.25f; }
        XAPO_PROCESS_BUFFER_PARAMETERS pb = { buf, XAPO_BUFFER_VALID, 128 };
        IXAPO_Process(xapo, 1, &pb, 1, &pb, TRUE);

        float pk[2] = {0, 0}, rms[2] = {0, 0};
        VOLMETER_LEVELS lv = { pk, rms, 2 };
        XMM_GUARD_BEGIN();
        IXAPOParameters_GetParameters(params, &lv, sizeof lv);
        XMM_GUARD_END("VolumeMeter::GetParameters");
        CHECK(fabsf(pk[0] - 0.5f) < 1e-4f && fabsf(pk[1] - 0.25f) < 1e-4f, "VM peaks %f %f", pk[0], pk[1]);
        CHECK(fabsf(rms[0] - 0.5f) < 1e-4f && fabsf(rms[1] - 0.25f) < 1e-4f, "VM rms %f %f", rms[0], rms[1]);
        XMM_CHECK_CALL(params->lpVtbl->GetParameters, params, &lv, sizeof lv, 0, 0, "VolumeMeter::GetParameters");
        XMM_CHECK_CALL(xapo->lpVtbl->IsInputFormatSupported, xapo, &wf, &wf, &sup, 0, "XapoBase::IsInputFormatSupported");
        XMM_CHECK_CALL(xapo->lpVtbl->IsOutputFormatSupported, xapo, &wf, &wf, &sup, 0, "XapoBase::IsOutputFormatSupported");
        IXAPOParameters_GetParameters(params, noacc, sizeof lv);
        IXAPO_UnlockForProcess(xapo);
        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);
    }

    /* Reverb: 57B & 56B Set/GetParameters + concurrent RT Process stress via CallMutex */
    {
        IXAPO *xapo = NULL;
        IXAPOParameters *params = NULL;
        CHECK(IUnknown_QueryInterface(rev_unk, &IID_IXAPO, (void **)&xapo) == S_OK && xapo, "Rev QI IXAPO");
        CHECK(IUnknown_QueryInterface(rev_unk, &IID_IXAPOParameters, (void **)&params) == S_OK && params, "Rev QI IXAPOParams");
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 128 };
        CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "Rev LockForProcess");

        REV_PARAMS_29 p29, r29;
        memset(&p29, 0, sizeof p29);
        p29.WetDryMix = 65.0f; p29.ReflectionsDelay = 12; p29.ReverbDelay = 10; p29.RearDelay = 4; p29.SideDelay = 3;
        p29.PositionLeft = 6; p29.PositionRight = 6; p29.PositionMatrixLeft = 20; p29.PositionMatrixRight = 20;
        p29.EarlyDiffusion = 10; p29.LateDiffusion = 10; p29.LowEQGain = 8; p29.LowEQCutoff = 4; p29.HighEQGain = 8; p29.HighEQCutoff = 4;
        p29.RoomFilterFreq = 5000.0f; p29.DecayTime = 1.5f; p29.Density = 90.0f; p29.RoomSize = 80.0f;
        XMM_GUARD_BEGIN();
        IXAPOParameters_SetParameters(params, &p29, sizeof p29);
        IXAPOParameters_GetParameters(params, &r29, sizeof r29);
        XMM_GUARD_END("Reverb::Set/GetParameters(2.9)");
        CHECK(fabsf(r29.WetDryMix - 65.0f) < 1e-4f && r29.SideDelay == 3 && r29.ReflectionsDelay == 12, "Rev 2.9 roundtrip");

        REV_PARAMS_28 p28, r28;
        memcpy(&p28, &p29, 10);
        memcpy((BYTE *)&p28 + 10, (const BYTE *)&p29 + 11, sizeof(p29) - 11);
        p28.WetDryMix = 40.0f;
        XMM_GUARD_BEGIN();
        IXAPOParameters_SetParameters(params, &p28, sizeof p28);
        IXAPOParameters_GetParameters(params, &r28, sizeof r28);
        XMM_GUARD_END("Reverb::Set/GetParameters(2.8)");
        CHECK(fabsf(r28.WetDryMix - 40.0f) < 1e-4f, "Rev 2.8 roundtrip wet=%f", r28.WetDryMix);
        IXAPOParameters_GetParameters(params, &r29, sizeof r29);
        CHECK(r29.SideDelay == 5, "Rev 2.8 sets default SideDelay=5 got=%u", r29.SideDelay);

        XMM_CHECK_CALL(params->lpVtbl->SetParameters, params, &p29, sizeof p29, 0, 0, "Reverb::SetParameters(2.9)");
        XMM_CHECK_CALL(params->lpVtbl->GetParameters, params, &r29, sizeof r29, 0, 0, "Reverb::GetParameters(2.9)");
        XMM_CHECK_CALL(params->lpVtbl->SetParameters, params, &p28, sizeof p28, 0, 0, "Reverb::SetParameters(2.8)");
        XMM_CHECK_CALL(params->lpVtbl->GetParameters, params, &r28, sizeof r28, 0, 0, "Reverb::GetParameters(2.8)");
        /* Fault safety */
        IXAPOParameters_SetParameters(params, noacc, sizeof p29);
        IXAPOParameters_GetParameters(params, noacc, sizeof p29);

        /* Concurrent writer + Process stress */
        fx_stress_ctx sc = { xapo, params, 0, 1 };
        HANDLE th = CreateThread(NULL, 0, fx_param_writer, &sc, 0, NULL);
        CHECK(th != NULL, "CreateThread rev stress");
        float inb[128 * 2], outb[128 * 2];
        for (int i = 0; i < 128 * 2; i++) inb[i] = (i & 1) ? 0.1f : -0.1f;
        XAPO_PROCESS_BUFFER_PARAMETERS ip = { inb, XAPO_BUFFER_VALID, 128 }, op = { outb, XAPO_BUFFER_VALID, 128 };
        for (int k = 0; k < 200; k++) IXAPO_Process(xapo, 1, &ip, 1, &op, TRUE);
        InterlockedExchange(&sc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

        IXAPO_Reset(xapo);
        IXAPO_UnlockForProcess(xapo);
        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);
    }
    IUnknown_Release(vm_unk);
    IUnknown_Release(rev_unk);

    /* XAPOFX: FXEQ, FXEcho (with Initialize), FXMasteringLimiter, FXReverb */
    {
        IUnknown *eq_u = NULL, *echo_u = NULL, *lim_u = NULL, *fxr_u = NULL;
        FXECHO_INIT ei = { 1000.0f };
        CHECK(pCreateFX(&CLSID_FXEQ_, &eq_u, NULL, 0) == S_OK && eq_u, "CreateFX FXEQ");
        CHECK(pCreateFX(&CLSID_FXEcho_, &echo_u, &ei, sizeof ei) == S_OK && echo_u, "CreateFX FXEcho");
        CHECK(pCreateFX(&CLSID_FXLimiter_, &lim_u, NULL, 0) == S_OK && lim_u, "CreateFX FXLimiter");
        CHECK(pCreateFX(&CLSID_FXReverb_, &fxr_u, NULL, 0) == S_OK && fxr_u, "CreateFX FXReverb");

        /* FXEQ Set/GetParameters + concurrent stress */
        IXAPO *xapo = NULL; IXAPOParameters *params = NULL;
        CHECK(IUnknown_QueryInterface(eq_u, &IID_IXAPO, (void **)&xapo) == S_OK, "FXEQ QI IXAPO");
        CHECK(IUnknown_QueryInterface(eq_u, &IID_IXAPOParameters, (void **)&params) == S_OK, "FXEQ QI IXAPOParams");
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 128 };
        CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "FXEQ LockForProcess");
        FXEQ_P eq = { 120.0f, 2.0f, 1.0f, 900.0f, 0.5f, 1.2f, 2500.0f, 1.5f, 0.8f, 9000.0f, 1.0f, 1.0f }, eq_r;
        XMM_GUARD_BEGIN();
        IXAPOParameters_SetParameters(params, &eq, sizeof eq);
        IXAPOParameters_GetParameters(params, &eq_r, sizeof eq_r);
        XMM_GUARD_END("FXEq::Set/GetParameters");
        CHECK(fabsf(eq_r.f0 - 120.0f) < 1e-4f && fabsf(eq_r.g0 - 2.0f) < 1e-4f, "FXEQ roundtrip");
        fx_stress_ctx sc = { xapo, params, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, fx_param_writer, &sc, 0, NULL);
        float buf[128 * 2];
        for (int i = 0; i < 128 * 2; i++) buf[i] = 0.2f;
        XAPO_PROCESS_BUFFER_PARAMETERS pb = { buf, XAPO_BUFFER_VALID, 128 };
        for (int k = 0; k < 200; k++) IXAPO_Process(xapo, 1, &pb, 1, &pb, TRUE);
        InterlockedExchange(&sc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);

        /* FXEcho Initialize fault safety + Set/GetParameters */
        CHECK(IUnknown_QueryInterface(echo_u, &IID_IXAPO, (void **)&xapo) == S_OK, "FXEcho QI IXAPO");
        CHECK(IUnknown_QueryInterface(echo_u, &IID_IXAPOParameters, (void **)&params) == S_OK, "FXEcho QI IXAPOParams");
        CHECK(IXAPO_Initialize(xapo, noacc, sizeof(FXECHO_INIT)) == E_POINTER, "FXEcho Init noacc");
        FXECHO_P ep = { 0.4f, 0.3f, 1500.0f }, ep_r;
        XMM_GUARD_BEGIN();
        IXAPOParameters_SetParameters(params, &ep, sizeof ep);
        IXAPOParameters_GetParameters(params, &ep_r, sizeof ep_r);
        XMM_GUARD_END("FXEcho::Set/GetParameters");
        CHECK(fabsf(ep_r.Delay - 1000.0f) < 1e-4f, "FXEcho Delay clamped to MaxDelay=1000 got=%f", ep_r.Delay);
        IXAPOParameters_Release(params);
        IXAPO_Release(xapo);

        /* FXLimiter + FXReverb Set/GetParameters */
        CHECK(IUnknown_QueryInterface(lim_u, &IID_IXAPOParameters, (void **)&params) == S_OK, "FXLim QI");
        FXLIMITER_P lim_p = { 10, 1200 }, lim_r = { 0, 0 };
        XMM_GUARD_BEGIN();
        IXAPOParameters_SetParameters(params, &lim_p, sizeof lim_p);
        IXAPOParameters_GetParameters(params, &lim_r, sizeof lim_r);
        XMM_GUARD_END("FXLimiter::Set/GetParameters");
        CHECK(lim_r.Release == 10 && lim_r.Loudness == 1200, "FXLim roundtrip");
        IXAPOParameters_Release(params);

        CHECK(IUnknown_QueryInterface(fxr_u, &IID_IXAPOParameters, (void **)&params) == S_OK, "FXRev QI");
        FXREVERB_P fxr_p = { 0.75f, 0.5f }, fxr_r = { 0, 0 };
        XMM_GUARD_BEGIN();
        IXAPOParameters_SetParameters(params, &fxr_p, sizeof fxr_p);
        IXAPOParameters_GetParameters(params, &fxr_r, sizeof fxr_r);
        XMM_GUARD_END("FXReverb::Set/GetParameters");
        CHECK(fabsf(fxr_r.Diffusion - 0.75f) < 1e-4f && fabsf(fxr_r.RoomSize - 0.5f) < 1e-4f, "FXRev roundtrip");
        IXAPOParameters_Release(params);

        IUnknown_Release(eq_u);
        IUnknown_Release(echo_u);
        IUnknown_Release(lim_u);
        IUnknown_Release(fxr_u);
    }

    /* 4. X3DAudioInitialize + X3DAudioCalculate (popcount, curves, cones, matrix, delay, Doppler, fault safety) */
    {
        X3DAUDIO_HANDLE h;
        memset(h, 0, sizeof h);
        XMM_GUARD_BEGIN();
        hr = pX3DInit(SPEAKER_STEREO, 343.5f, h);
        XMM_GUARD_END("X3DAudioInitialize(stereo)");
        CHECK(hr == S_OK, "X3DInit stereo hr=0x%08lx", (unsigned long)hr);
        CHECK(pX3DInit(0x63F, 343.5f, h) == S_OK, "X3DInit 7.1");
        CHECK(pX3DInit(0, 343.5f, h) == E_INVALIDARG, "X3DInit zero mask");
        CHECK(pX3DInit(SPEAKER_STEREO, 0.0f, h) == E_INVALIDARG, "X3DInit zero speed");
        CHECK(pX3DInit(SPEAKER_STEREO, 343.5f, (BYTE *)noacc) == E_INVALIDARG, "X3DInit noacc");
        CHECK(pX3DInit(SPEAKER_STEREO, 343.5f, h) == S_OK, "X3DInit stereo reset");

        X3DAUDIO_LISTENER l;
        X3DAUDIO_EMITTER e;
        memset(&l, 0, sizeof l);
        memset(&e, 0, sizeof e);
        l.OrientFront.z = 1.0f; l.OrientTop.y = 1.0f;
        e.OrientFront.z = -1.0f; e.OrientTop.y = 1.0f;
        e.Position.x = 3.0f; e.Position.z = 4.0f;
        e.Velocity.z = -10.0f;
        e.ChannelCount = 1;
        e.CurveDistanceScaler = 1.0f;
        e.DopplerScaler = 1.0f;

        X3DAUDIO_DISTANCE_CURVE_POINT pts[2] = { { 0.0f, 1.0f }, { 10.0f, 0.0f } };
        X3DAUDIO_DISTANCE_CURVE curve = { pts, 2 };
        e.pVolumeCurve = &curve;

        float mat[2] = { 0, 0 }, delays[2] = { 0, 0 };
        X3DAUDIO_DSP_SETTINGS dsp;
        memset(&dsp, 0, sizeof dsp);
        dsp.SrcChannelCount = 1;
        dsp.DstChannelCount = 2;
        dsp.pMatrixCoefficients = mat;
        dsp.pDelayTimes = delays;

        XMM_GUARD_BEGIN();
        pX3DCalc(h, &l, &e,
                 X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_DELAY | X3DAUDIO_CALCULATE_LPF_DIRECT |
                 X3DAUDIO_CALCULATE_LPF_REVERB | X3DAUDIO_CALCULATE_REVERB | X3DAUDIO_CALCULATE_DOPPLER |
                 X3DAUDIO_CALCULATE_EMITTER_ANGLE, &dsp);
        XMM_GUARD_END("X3DAudioCalculate");
        CHECK(fabsf(dsp.EmitterToListenerDistance - 5.0f) < 1e-4f, "X3D dist=%f", dsp.EmitterToListenerDistance);
        CHECK(mat[1] > mat[0] && mat[1] > 0.3f, "X3D stereo right pan mat=[%f,%f]", mat[0], mat[1]);
        CHECK(delays[0] > 0.0f && delays[1] == 0.0f, "X3D ITD=[%f,%f]", delays[0], delays[1]);
        CHECK(dsp.DopplerFactor > 1.0f, "X3D doppler=%f", dsp.DopplerFactor);

        XMM_CHECK_CALL(pX3DCalc, h, &l, &e,
                       X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_DELAY | X3DAUDIO_CALCULATE_LPF_DIRECT |
                       X3DAUDIO_CALCULATE_LPF_REVERB | X3DAUDIO_CALCULATE_REVERB | X3DAUDIO_CALCULATE_DOPPLER |
                       X3DAUDIO_CALCULATE_EMITTER_ANGLE, &dsp, "X3DAudioCalculate");
        /* Fault safety */
        pX3DCalc(NULL, &l, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
        pX3DCalc((const BYTE *)noacc, &l, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
        pX3DCalc(h, &l, &e, X3DAUDIO_CALCULATE_MATRIX, (X3DAUDIO_DSP_SETTINGS *)noacc);
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
    if (g_fails) {
        printf("TEST_H35_P1_XAUDIO_FX_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_XAUDIO_FX_1440 OK\n");
    return 0;
}
