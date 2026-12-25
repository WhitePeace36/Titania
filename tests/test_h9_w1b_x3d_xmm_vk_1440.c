/* Hunt-9 Wave 1B:
 * - H9A-11: X3DAudioCalculate without libm calls: accuracy of the inline trigonometry, bad pointers (no crash, nothing written),
 *           a bound on a call with every pointer set (no system call per pointer); the XAPO effects' Process and reverb parameters
 *           with bad pointers
 * - H9A-12: InitializeCriticalSectionEx debug info, SwitchToFiber keeps xmm6-15, NtWaitForKeyedEvent/NtReleaseKeyedEvent,
 *           RtlGetSuiteMask, RtlGetActiveConsoleId, RtlSetThreadSubProcessTag
 * - H9A-5:  timed waits after the i386 division change (relative over a second, absolute, condition variable, signal-and-wait)
 * - H9P-8:  DCompositionGetStatistics / GetTargetStatistics: targets and bad pointers, speed without process_vm_writev
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <xapo.h>
#include <x3daudio.h>
#include <xapofx.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef HRESULT (__cdecl *x3d_init_t)(UINT32, float, X3DAUDIO_HANDLE);
typedef void (__cdecl *x3d_calc_t)(const X3DAUDIO_HANDLE, const X3DAUDIO_LISTENER *, const X3DAUDIO_EMITTER *, UINT32, X3DAUDIO_DSP_SETTINGS *);
typedef HRESULT (__cdecl *create_fx_t)(REFCLSID, IUnknown **, const void *, UINT32);
typedef HRESULT (WINAPI *xa2_fx_t)(IUnknown **);

static double now_ms(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}
static BYTE *page(DWORD prot)
{
    BYTE *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    if (p && prot != PAGE_READWRITE) VirtualProtect(p, 4096, prot, &old);
    return p;
}

/* ------------------------------------------------------------------ H9A-11 */
static X3DAUDIO_HANDLE h2;
static x3d_calc_t calc;
static const X3DAUDIO_LISTENER lis = { { 0, 0, 1 }, { 0, 1, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, NULL };

static void x3d_emitter(X3DAUDIO_EMITTER *e, float x, float y, float z)
{
    memset(e, 0, sizeof *e);
    e->OrientFront = (X3DAUDIO_VECTOR){ 0, 0, 1 };
    e->OrientTop = (X3DAUDIO_VECTOR){ 0, 1, 0 };
    e->Position = (X3DAUDIO_VECTOR){ x, y, z };
    e->ChannelCount = 1;
    e->CurveDistanceScaler = 1.0f;
}

static void test_x3d_accuracy(void)
{
    float mat[4];
    X3DAUDIO_DSP_SETTINGS dsp = { mat, NULL, 1, 2 };
    X3DAUDIO_EMITTER e;
    double worst = 0;
    /* stereo pan in front: atan2 of the source, then cos/sin of the pan angle (speakers at -pi/4, pi/4) */
    for (int i = 0; i <= 64; i++) {
        double a = -M_PI / 4 + 0.01 + (M_PI / 2 - 0.02) * i / 64;
        float x = (float)sin(a), z = (float)cos(a);
        x3d_emitter(&e, x, 0, z);
        calc(h2, &lis, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
        double t = atan2((double)x, (double)z) + M_PI / 4, el = fabs(mat[0] - cos(t)), er = fabs(mat[1] - sin(t));
        if (el > worst) worst = el;
        if (er > worst) worst = er;
    }
    CHECK(worst < 2e-6, "H9A-11: stereo pan off by %g", worst);
    x3d_emitter(&e, 1, 0, 0);   /* hard right */
    calc(h2, &lis, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
    CHECK(fabsf(mat[0]) < 1e-6f && fabsf(mat[1] - 1) < 1e-6f, "H9A-11: hard right %g %g", mat[0], mat[1]);

    /* the emitter's angle (acos) */
    worst = 0;
    for (int i = 0; i <= 64; i++) {
        double b = 0.05 + (M_PI - 0.1) * i / 64;
        x3d_emitter(&e, 0, 0, 2);
        e.OrientFront = (X3DAUDIO_VECTOR){ (float)sin(b), 0, (float)-cos(b) };
        calc(h2, &lis, &e, X3DAUDIO_CALCULATE_EMITTER_ANGLE, &dsp);
        double f = sqrt((double)e.OrientFront.x * e.OrientFront.x + (double)e.OrientFront.z * e.OrientFront.z);
        double err = fabs(dsp.EmitterToListenerAngle - acos(-e.OrientFront.z / f));
        if (err > worst) worst = err;
    }
    CHECK(worst < 2e-5, "H9A-11: emitter angle off by %g", worst);

    /* channels of a multichannel emitter on a circle (sin/cos of any azimuth, wrapped) */
    static const float az[][2] = { { 0.3f, -0.5f }, { 0.3f + 6.2831853f, -0.5f - 12.566371f }, { 628.5f, -0.1f }, { 2000000256.0f, -2999999232.0f } };   /* wrapped into the front arc */
    worst = 0;
    for (int k = 0; k < 4; k++) {   /* (review: beyond 1e9 quadrants the polynomial overflowed) */
        float azk[2] = { az[k][0], az[k][1] };
        x3d_emitter(&e, 0, 0, 0);
        e.ChannelCount = 2;
        e.ChannelRadius = 1;
        e.pChannelAzimuths = azk;
        dsp.SrcChannelCount = 2;
        calc(h2, &lis, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
        for (int s = 0; s < 2; s++) {
            double a = atan2(sin((double)azk[s]), cos((double)azk[s])), t = a + M_PI / 4;
            double el = fabs(mat[0 * 2 + s] - cos(t)), er = fabs(mat[1 * 2 + s] - sin(t));
            if (el > worst) worst = el;
            if (er > worst) worst = er;
        }
    }
    CHECK(worst < 1e-5, "H9A-11: channel azimuths off by %g", worst);
    /* an infinite azimuth: sin/cos NaN, the channel is spread over both speakers (review: it was +-inf, then panned) */
    float azi[2] = { INFINITY, 0.3f };
    e.pChannelAzimuths = azi;
    calc(h2, &lis, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
    CHECK(fabsf(mat[0] - 0.70710678f) < 1e-6f && fabsf(mat[2] - 0.70710678f) < 1e-6f, "H9A-11: infinite azimuth %g %g", mat[0], mat[2]);
    dsp.SrcChannelCount = 1;

    /* the program's curves, between their points */
    X3DAUDIO_DISTANCE_CURVE_POINT vp[3] = { { 0, 1 }, { 1, 0.5f }, { 2, 0.25f } }, lp[2] = { { 0, 0.2f }, { 4, 0.6f } };
    X3DAUDIO_DISTANCE_CURVE vc = { vp, 3 }, lc = { lp, 2 };
    x3d_emitter(&e, 0, 0, 1.5f);
    e.pVolumeCurve = &vc;
    e.pLPFDirectCurve = &lc;
    e.pReverbCurve = &vc;
    calc(h2, &lis, &e, X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_LPF_DIRECT | X3DAUDIO_CALCULATE_REVERB, &dsp);
    CHECK(fabsf(mat[0] * mat[0] + mat[1] * mat[1] - 0.375f * 0.375f) < 1e-5f && fabsf(dsp.LPFDirectCoefficient - 0.35f) < 1e-6f &&
          fabsf(dsp.ReverbLevel - 0.375f) < 1e-6f, "H9A-11: curves %g %g %g %g", mat[0], mat[1], dsp.LPFDirectCoefficient, dsp.ReverbLevel);
}

static void test_x3d_bad_pointers(void)
{
    BYTE *na = page(PAGE_NOACCESS), *ro = page(PAGE_READONLY);
    float mat[2] = { 7, 7 }, dly[2] = { 7, 7 };
    X3DAUDIO_DSP_SETTINGS dsp = { mat, dly, 1, 2 };
    X3DAUDIO_EMITTER e;
    x3d_emitter(&e, 0, 0, 3);
    const UINT32 all = X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_DELAY | X3DAUDIO_CALCULATE_LPF_DIRECT | X3DAUDIO_CALCULATE_REVERB |
                       X3DAUDIO_CALCULATE_EMITTER_ANGLE;

    /* curves that cannot be read: the defaults (inverse law, LPF 1 -> 0.75 over the first unit) */
    X3DAUDIO_DISTANCE_CURVE pts_na = { (X3DAUDIO_DISTANCE_CURVE_POINT *)na, 2 }, too_many = { (X3DAUDIO_DISTANCE_CURVE_POINT *)mat, 5000 };
    e.pVolumeCurve = (X3DAUDIO_DISTANCE_CURVE *)na;
    e.pLPFDirectCurve = &pts_na;
    e.pReverbCurve = &too_many;
    calc(h2, &lis, &e, all, &dsp);
    CHECK(fabsf(mat[0] * mat[0] + mat[1] * mat[1] - 1.0f / 9) < 1e-5f && fabsf(dsp.LPFDirectCoefficient - 0.75f) < 1e-6f &&
          fabsf(dsp.ReverbLevel) < 1e-6f && fabsf(dsp.EmitterToListenerDistance - 3) < 1e-6f,
          "H9A-11: unreadable curves %g %g %g %g", mat[0], mat[1], dsp.LPFDirectCoefficient, dsp.ReverbLevel);

    /* a matrix and delays that cannot be written: skipped, the rest is there */
    x3d_emitter(&e, 0, 0, 2);
    dsp.pMatrixCoefficients = (float *)ro;
    dsp.pDelayTimes = (float *)na;
    dsp.LPFDirectCoefficient = -1;
    calc(h2, &lis, &e, all, &dsp);
    CHECK(fabsf(dsp.LPFDirectCoefficient - 0.75f) < 1e-6f && fabsf(dsp.EmitterToListenerDistance - 2) < 1e-6f && ro[0] == 0,
          "H9A-11: read-only matrix %g", dsp.LPFDirectCoefficient);

    /* channel azimuths that cannot be read: 0 */
    e.ChannelCount = 2;
    e.ChannelRadius = 1;
    e.pChannelAzimuths = (float *)na;
    float m4[4] = { 7, 7, 7, 7 };
    dsp.pMatrixCoefficients = m4;
    dsp.SrcChannelCount = 2;
    dsp.pDelayTimes = NULL;
    calc(h2, &lis, &e, X3DAUDIO_CALCULATE_MATRIX, &dsp);
    CHECK(fabsf(m4[0] - m4[1]) < 1e-6f && fabsf(m4[2] - m4[3]) < 1e-6f && m4[0] != 7, "H9A-11: unreadable azimuths %g %g %g %g", m4[0], m4[1], m4[2], m4[3]);

    /* a structure that cannot be read or written: nothing happens */
    X3DAUDIO_DSP_SETTINGS keep = { mat, dly, 1, 2, 5, 5, 5, 5, 5, 5, 5, 5 }, d2 = keep;
    x3d_emitter(&e, 0, 0, 2);
    calc(h2, (const X3DAUDIO_LISTENER *)na, &e, all, &d2);
    calc(h2, &lis, (const X3DAUDIO_EMITTER *)na, all, &d2);
    calc(na, &lis, &e, all, &d2);
    CHECK(!memcmp(&d2, &keep, sizeof d2), "H9A-11: unreadable listener/emitter/handle wrote");
    calc(h2, &lis, &e, all, (X3DAUDIO_DSP_SETTINGS *)na);
    calc(h2, &lis, &e, all, (X3DAUDIO_DSP_SETTINGS *)ro);
    CHECK(ro[0] == 0 && ro[40] == 0, "H9A-11: read-only settings written");
    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* every pointer set: 5 curves, 2 cones, azimuths, matrix, delays (~20 probes: none may become a system call) */
static void test_x3d_speed(void)
{
    X3DAUDIO_DISTANCE_CURVE_POINT vp[3] = { { 0, 1 }, { 1, 0.5f }, { 2, 0.25f } };
    X3DAUDIO_DISTANCE_CURVE vc = { vp, 3 };
    X3DAUDIO_CONE cone = { 1.0f, 2.0f, 1.0f, 0.5f, 1.0f, 0.5f, 1.0f, 0.5f };
    X3DAUDIO_LISTENER l = lis;
    l.pCone = &cone;
    float azv[2] = { 0.5f, -0.5f }, mat[4], dly[2];
    X3DAUDIO_EMITTER e;
    x3d_emitter(&e, 1, 0, 2);
    e.pCone = &cone;
    e.ChannelCount = 2;
    e.ChannelRadius = 0.5f;
    e.pChannelAzimuths = azv;
    e.pVolumeCurve = e.pLFECurve = e.pLPFDirectCurve = e.pLPFReverbCurve = e.pReverbCurve = &vc;
    X3DAUDIO_DSP_SETTINGS dsp = { mat, dly, 2, 2 };
    const UINT32 all = X3DAUDIO_CALCULATE_MATRIX | X3DAUDIO_CALCULATE_DELAY | X3DAUDIO_CALCULATE_LPF_DIRECT | X3DAUDIO_CALCULATE_LPF_REVERB |
                       X3DAUDIO_CALCULATE_REVERB | X3DAUDIO_CALCULATE_DOPPLER | X3DAUDIO_CALCULATE_EMITTER_ANGLE;
    double best = 1e9;
    for (int r = 0; r < 3; r++) {
        double t0 = now_ms();
        for (int i = 0; i < 20000; i++) calc(h2, &l, &e, all, &dsp);
        double us = (now_ms() - t0) * 1000.0 / 20000;
        if (us < best) best = us;
    }
    CHECK(best < 1.5, "H9A-11: X3DAudioCalculate takes %.2f us a call (system calls?)", best);   /* ~0.3 us */
}

/* the effects' Process and the reverb's parameters with the program's bad pointers */
static void test_xapo_bad_pointers(HMODULE xa9)
{
    create_fx_t create_fx = (create_fx_t)GetProcAddress(xa9, "CreateFX");
    xa2_fx_t rev_fn = (xa2_fx_t)GetProcAddress(xa9, "CreateAudioReverb");
    CHECK(create_fx && rev_fn, "H9A-11: CreateFX/CreateAudioReverb");
    if (!create_fx || !rev_fn) return;
    BYTE *na = page(PAGE_NOACCESS), *ro = page(PAGE_READONLY);
    IUnknown *unk = NULL;
    IXAPO *xapo = NULL;
    CHECK(create_fx(&CLSID_FXEQ, &unk, NULL, 0) == S_OK && unk, "H9A-11: FXEQ");
    if (unk && IUnknown_QueryInterface(unk, &IID_IXAPO, (void **)&xapo) == S_OK) {
        WAVEFORMATEX wf = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &wf, 256 };
        CHECK(IXAPO_LockForProcess(xapo, 1, &lp, 1, &lp) == S_OK, "H9A-11: FXEQ lock");
        float in[512], out[512];
        for (int i = 0; i < 512; i++) { in[i] = (float)i; out[i] = -1; }
        XAPO_PROCESS_BUFFER_PARAMETERS ip = { in, XAPO_BUFFER_VALID, 256 }, op = { out, XAPO_BUFFER_SILENT, 0 };
        IXAPO_Process(xapo, 1, &ip, 1, &op, FALSE);   /* off: the samples are copied */
        CHECK(op.ValidFrameCount == 256 && op.BufferFlags == XAPO_BUFFER_VALID && out[0] == 0 && out[511] == 511, "H9A-11: FXEQ copy %u %g",
              op.ValidFrameCount, out[511]);
        XAPO_PROCESS_BUFFER_PARAMETERS bad_in = { na, XAPO_BUFFER_VALID, 256 }, ro_out = { ro, XAPO_BUFFER_VALID, 256 };
        op.ValidFrameCount = 7;
        IXAPO_Process(xapo, 1, &bad_in, 1, &op, TRUE);
        IXAPO_Process(xapo, 1, &ip, 1, &ro_out, TRUE);
        IXAPO_Process(xapo, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)na, 1, &op, TRUE);
        IXAPO_Process(xapo, 1, &ip, 1, (XAPO_PROCESS_BUFFER_PARAMETERS *)ro, TRUE);
        CHECK(op.ValidFrameCount == 7 && ro[0] == 0, "H9A-11: FXEQ bad buffers wrote");
        ip.pBuffer = out;
        IXAPO_Process(xapo, 1, &ip, 1, &ip, TRUE);   /* in place */
        IXAPO_UnlockForProcess(xapo);
        IXAPO_Release(xapo);
    }
    if (unk) IUnknown_Release(unk);

    IUnknown *rev = NULL;
    IXAPOParameters *p = NULL;
    if (rev_fn(&rev) == S_OK && rev && IUnknown_QueryInterface(rev, &IID_IXAPOParameters, (void **)&p) == S_OK) {
        BYTE v57[57], v56[56];
        IXAPOParameters_SetParameters(p, na, 57);   /* refused, no crash */
        IXAPOParameters_GetParameters(p, na, 57);
        IXAPOParameters_GetParameters(p, ro, 56);
        IXAPOParameters_GetParameters(p, v57, 57);
        memset(v56, 0xEE, sizeof v56);
        IXAPOParameters_GetParameters(p, v56, 56);   /* XAudio2 2.8's layout: without SideDelay (byte 10) */
        CHECK(!memcmp(v56, v57, 10) && !memcmp(v56 + 10, v57 + 11, 46) && ro[0] == 0, "H9A-11: reverb parameters");
        IXAPOParameters_Release(p);
    }
    if (rev) IUnknown_Release(rev);
    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ H9A-12 */
typedef NTSTATUS (WINAPI *keyed_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
static keyed_t nt_wait_keyed, nt_release_keyed;

static void test_cs_ex(void)
{
    CRITICAL_SECTION cs;
    CHECK(InitializeCriticalSectionEx(&cs, 0, 0x10000000 /* RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO */), "H9A-12: debug info");
    CHECK(cs.DebugInfo && cs.DebugInfo != (void *)(LONG_PTR)-1 && ((void **)cs.DebugInfo)[1] == &cs, "H9A-12: DebugInfo %p", (void *)cs.DebugInfo);
    EnterCriticalSection(&cs);
    CHECK(cs.RecursionCount == 1, "H9A-12: entered");
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    CHECK(InitializeCriticalSectionEx(&cs, 100, 0) && cs.DebugInfo == (void *)(LONG_PTR)-1, "H9A-12: no debug info %p", (void *)cs.DebugInfo);
    DeleteCriticalSection(&cs);
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0x01000000, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "H9A-12: flags in the spin count");
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0, 0x20000000) && GetLastError() == ERROR_INVALID_PARAMETER, "H9A-12: unknown flag");
}

#ifdef _WIN64
static void *main_fiber;
static void WINAPI clobber_fiber(void *p)
{
    (void)p;
    for (;;) {
        __asm__ volatile("pcmpeqd %%xmm6, %%xmm6\n\tpcmpeqd %%xmm7, %%xmm7\n\tpcmpeqd %%xmm8, %%xmm8\n\tpcmpeqd %%xmm9, %%xmm9\n\t"
                         "pcmpeqd %%xmm10, %%xmm10\n\tpcmpeqd %%xmm11, %%xmm11\n\tpcmpeqd %%xmm12, %%xmm12\n\tpcmpeqd %%xmm13, %%xmm13\n\t"
                         "pcmpeqd %%xmm14, %%xmm14\n\tpcmpeqd %%xmm15, %%xmm15"
                         ::: "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
        SwitchToFiber(main_fiber);
    }
}
/* xmm6-15 are the caller's across SwitchToFiber (Windows x64: nonvolatile, saved with the fiber) */
static void test_fiber_xmm(void)
{
    main_fiber = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, clobber_fiber, NULL);
    CHECK(main_fiber && f, "H9A-12: fibers");
    if (!main_fiber || !f) return;
    unsigned char in[160], out[160];
    for (int i = 0; i < 160; i++) { in[i] = (unsigned char)(i * 7 + 1); out[i] = 0; }
    void *fn = (void *)SwitchToFiber;
    __asm__ volatile("movdqu 0(%0), %%xmm6\n\tmovdqu 16(%0), %%xmm7\n\tmovdqu 32(%0), %%xmm8\n\tmovdqu 48(%0), %%xmm9\n\t"
                     "movdqu 64(%0), %%xmm10\n\tmovdqu 80(%0), %%xmm11\n\tmovdqu 96(%0), %%xmm12\n\tmovdqu 112(%0), %%xmm13\n\t"
                     "movdqu 128(%0), %%xmm14\n\tmovdqu 144(%0), %%xmm15\n\t"
                     "mov %%rsp, %%rbx\n\tand $-16, %%rsp\n\tsub $32, %%rsp\n\tmov %3, %%rcx\n\tcall *%2\n\tmov %%rbx, %%rsp\n\t"
                     "movdqu %%xmm6, 0(%1)\n\tmovdqu %%xmm7, 16(%1)\n\tmovdqu %%xmm8, 32(%1)\n\tmovdqu %%xmm9, 48(%1)\n\t"
                     "movdqu %%xmm10, 64(%1)\n\tmovdqu %%xmm11, 80(%1)\n\tmovdqu %%xmm12, 96(%1)\n\tmovdqu %%xmm13, 112(%1)\n\t"
                     "movdqu %%xmm14, 128(%1)\n\tmovdqu %%xmm15, 144(%1)"
                     :
                     : "r"(in), "r"(out), "r"(fn), "r"(f)
                     : "rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
                       "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory", "cc");
    CHECK(!memcmp(in, out, sizeof in), "H9A-12: xmm6-15 changed across SwitchToFiber");
    DeleteFiber(f);
    ConvertFiberToThread();
}
#endif

static DWORD WINAPI keyed_waiter(void *key)
{
    return (DWORD)nt_wait_keyed(NULL, key, FALSE, NULL);
}
static void test_keyed_and_rtl(HMODULE nt)
{
    LARGE_INTEGER t20 = { .QuadPart = -200000 };
    CHECK(nt_wait_keyed(NULL, (void *)1, FALSE, &t20) == (NTSTATUS)0xC00000EF && nt_release_keyed(NULL, (void *)3, FALSE, &t20) == (NTSTATUS)0xC00000EF,
          "H9A-12: odd key");
    double t0 = now_ms();
    NTSTATUS st = nt_wait_keyed(NULL, (void *)0x1000, FALSE, &t20);
    double took = now_ms() - t0;
    CHECK(st == 0x102 && took >= 19.5 && took < 500, "H9A-12: keyed wait timeout %#lx in %.1f ms", (unsigned long)st, took);
    CHECK(nt_release_keyed(NULL, (void *)0x1000, FALSE, &t20) == 0x102, "H9A-12: keyed release without waiter");
    HANDLE th = CreateThread(NULL, 0, keyed_waiter, (void *)0x2000, 0, NULL);
    LARGE_INTEGER t2s = { .QuadPart = -20000000 };
    CHECK(nt_release_keyed(NULL, (void *)0x2000, FALSE, &t2s) == 0, "H9A-12: keyed release");
    DWORD code = 1;
    WaitForSingleObject(th, 2000);
    GetExitCodeThread(th, &code);
    CloseHandle(th);
    CHECK(code == 0, "H9A-12: keyed wait %#lx", (unsigned long)code);

    ULONG (WINAPI *suite)(void) = (void *)GetProcAddress(nt, "RtlGetSuiteMask");
    ULONG (WINAPI *console)(void) = (void *)GetProcAddress(nt, "RtlGetActiveConsoleId");
    void (WINAPI *tag)(void *) = (void *)GetProcAddress(nt, "RtlSetThreadSubProcessTag");
    CHECK(suite && console && tag, "H9A-12: Rtl exports");
    if (!suite || !console || !tag) return;
    CHECK(suite() == *(volatile ULONG *)0x7FFE02D0, "H9A-12: RtlGetSuiteMask %#lx", suite());
    CHECK(console() == *(volatile ULONG *)0x7FFE02D8, "H9A-12: RtlGetActiveConsoleId %lu", console());
    BYTE *teb = (BYTE *)NtCurrentTeb();
    void *volatile *slot = (void *volatile *)(teb + (sizeof(void *) == 8 ? 0x1720 : 0xF60));
    void *was = *slot;
    tag((void *)0x5A5A1230);
    CHECK(*slot == (void *)0x5A5A1230, "H9A-12: SubProcessTag %p", *slot);
    tag(was);
}

/* ------------------------------------------------------------------ H9A-5 */
typedef NTSTATUS (WINAPI *wait1_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
static wait1_t nt_wait1;
static HANDLE never;
static double long_took[2];
static NTSTATUS long_st[2];
static DWORD WINAPI long_wait(void *p)
{
    int i = (int)(INT_PTR)p;
    LARGE_INTEGER t = { .QuadPart = -10200000 };   /* 1.02 s: seconds and a remainder */
    double t0 = now_ms();
    long_st[i] = i ? nt_wait_keyed(NULL, (void *)0x3000, FALSE, &t) : nt_wait1(never, FALSE, &t);
    long_took[i] = now_ms() - t0;
    return 0;
}
static void test_timed_waits(HMODULE nt)
{
    NTSTATUS (WINAPI *saw)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *) = (void *)GetProcAddress(nt, "NtSignalAndWaitForSingleObject");
    LARGE_INTEGER t;
    double t0, took;
    /* absolute: 30 ms from now */
    GetSystemTimePreciseAsFileTime((FILETIME *)&t);
    t.QuadPart += 300000;
    t0 = now_ms();
    NTSTATUS st = nt_wait1(never, FALSE, &t);
    took = now_ms() - t0;
    CHECK(st == 0x102 && took >= 28 && took < 500, "H9A-5: absolute wait %#lx in %.1f ms", (unsigned long)st, took);
    /* condition variable, 25 ms */
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    t0 = now_ms();
    BOOL ok = SleepConditionVariableCS(&cv, &cs, 25);
    took = now_ms() - t0;
    CHECK(!ok && GetLastError() == ERROR_TIMEOUT && took >= 24.5 && took < 500, "H9A-5: condition variable %.1f ms", took);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    /* signal and wait, 30 ms */
    HANDLE sig = CreateEventA(NULL, TRUE, FALSE, NULL);
    t.QuadPart = -300000;
    t0 = now_ms();
    st = saw ? saw(sig, never, FALSE, &t) : -1;
    took = now_ms() - t0;
    CHECK(st == 0x102 && took >= 29 && took < 500 && WaitForSingleObject(sig, 0) == 0, "H9A-5: signal and wait %#lx in %.1f ms", (unsigned long)st, took);
    CloseHandle(sig);
}

/* ------------------------------------------------------------------ H9P-8 */
typedef struct { UINT64 start, target, period; } FSTATS;
typedef struct { DWORD dl; LONG dh; DWORD rl; LONG rh; UINT source, target, unique; } TARGET;
typedef struct { UINT presents, refreshes, vrefreshes, pad; UINT64 time; } STATS;
typedef struct { UINT outstanding, pad; UINT64 present_time, vblank; STATS presented, completed; } TSTATS;

static void test_dcomp(void)
{
    HMODULE d = LoadLibraryA("dcomp.dll");
    HRESULT (WINAPI *id)(int, UINT64 *) = (void *)GetProcAddress(d, "DCompositionGetFrameId");
    HRESULT (WINAPI *stat)(UINT64, FSTATS *, UINT, TARGET *, UINT *) = (void *)GetProcAddress(d, "DCompositionGetStatistics");
    HRESULT (WINAPI *tstat)(UINT64, const TARGET *, TSTATS *) = (void *)GetProcAddress(d, "DCompositionGetTargetStatistics");
    CHECK(id && stat && tstat, "H9P-8: dcomp exports");
    if (!id || !stat || !tstat) return;
    BYTE *na = page(PAGE_NOACCESS), *ro = page(PAGE_READONLY);
    UINT64 f = 0;
    FSTATS fs;
    TARGET tg[8];
    TSTATS ts;
    UINT n = 0;
    memset(tg, 0, sizeof tg);
    CHECK(id(0, &f) == S_OK && stat(f, &fs, 8, tg, &n) == S_OK && n >= 1, "H9P-8: statistics %u", n);
    for (UINT i = 0; i < n && i < 8; i++)
        CHECK(tg[i].dl && tg[i].dl == tg[0].dl && tg[i].dh == tg[0].dh && tg[i].rl == tg[i].dl && tg[i].rh == tg[i].dh && tg[i].source == i &&
              tg[i].target == i && tg[i].unique == i + 1, "H9P-8: target %u: %#lx %u %u %u", i, (unsigned long)tg[i].dl, tg[i].source, tg[i].target, tg[i].unique);
    CHECK(tstat(f, &tg[0], &ts) == S_OK, "H9P-8: target statistics");
    TARGET other = tg[0];
    other.dl ^= 1;
    CHECK(tstat(f, &other, &ts) == E_INVALIDARG, "H9P-8: another adapter");
    CHECK(tstat(f, (const TARGET *)na, &ts) == E_INVALIDARG && tstat(f, NULL, &ts) == E_INVALIDARG && tstat(f, &tg[0], (TSTATS *)ro) == E_INVALIDARG,
          "H9P-8: target statistics bad pointers");
    CHECK(stat(f, (FSTATS *)ro, 0, NULL, NULL) == E_INVALIDARG && stat(f, &fs, 1, (TARGET *)ro, NULL) == E_INVALIDARG &&
          stat(f, &fs, 0, NULL, (UINT *)na) == E_INVALIDARG && ro[0] == 0, "H9P-8: statistics bad pointers");
    /* per frame of a compositor loop: no system call, no copy of the adapters */
    double best = 1e9;
    for (int r = 0; r < 3; r++) {
        double t0 = now_ms();
        for (int i = 0; i < 5000; i++) { stat(f, &fs, 1, tg, &n); tstat(f, &tg[0], &ts); }
        double us = (now_ms() - t0) * 1000.0 / 5000;
        if (us < best) best = us;
    }
    CHECK(best < 2.0, "H9P-8: statistics take %.2f us a frame", best);   /* ~0.25 us */
    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_wait_keyed = (keyed_t)GetProcAddress(nt, "NtWaitForKeyedEvent");
    nt_release_keyed = (keyed_t)GetProcAddress(nt, "NtReleaseKeyedEvent");
    nt_wait1 = (wait1_t)GetProcAddress(nt, "NtWaitForSingleObject");
    never = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE lw[2] = { CreateThread(NULL, 0, long_wait, (void *)0, 0, NULL), CreateThread(NULL, 0, long_wait, (void *)1, 0, NULL) };

    HMODULE xa9 = LoadLibraryA("xaudio2_9.dll");
    x3d_init_t init = (x3d_init_t)GetProcAddress(xa9, "X3DAudioInitialize");
    calc = (x3d_calc_t)GetProcAddress(xa9, "X3DAudioCalculate");
    CHECK(init && calc && init(SPEAKER_STEREO, 343.5f, h2) == S_OK, "H9A-11: X3DAudio");
    if (init && calc) {
        test_x3d_accuracy();
        test_x3d_bad_pointers();
        test_x3d_speed();
    }
    if (xa9) test_xapo_bad_pointers(xa9);
    test_cs_ex();
#ifdef _WIN64
    test_fiber_xmm();
#endif
    test_keyed_and_rtl(nt);
    test_timed_waits(nt);
    test_dcomp();

    WaitForMultipleObjects(2, lw, TRUE, 5000);
    for (int i = 0; i < 2; i++)
        CHECK(long_st[i] == 0x102 && long_took[i] >= 1015 && long_took[i] < 1700, "H9A-5: 1.02 s wait %d: %#lx in %.1f ms", i,
              (unsigned long)long_st[i], long_took[i]);
    if (!fails) printf("TEST_H9_W1B_X3D_XMM_VK_1440 OK\n");
    return fails != 0;
}
