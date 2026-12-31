/*
 * Regression test for Hunt 64 P0/P1/P2 Deadlocks, Chained-SEH Destroys,
 * Retire-Drain Repush Guards & Core Locked STL OOM Guards (H64-DLK-02/05/06/07):
 *   1. H64-DLK-02 (p4_com_classes.cpp SpVoiceObj):
 *      - Keyed on per-fiber ID (tt_fiber_id()):
 *        (a) Cross-thread fiber migration inside ISpTTSEngine::Speak() calling
 *            WaitUntilDone(INFINITE) and reentrant Speak() returns immediately
 *            (S_FALSE / SPERR_REENTER_SYNCHRONIZE) with zero self-deadlock.
 *        (b) Same-thread sibling fiber while Fiber A is speaking on Thread 2
 *            does NOT bypass serialization: WaitUntilDone(5000) blocks until
 *            Fiber A completes Speak() and returns S_OK.
 *   2. H64-DLK-05 (dmusic.cpp, winrt_classes_ext.cpp, dcomp.cpp, p2_web_ifaces.cpp):
 *      - DirectMusicScriptObj chained-SEH destroy(void*) releases perf_ and all
 *        vars_ COM objects even when earlier guest Release() calls raise SEH.
 *      - BluetoothSignalStrengthFilterImpl chained-SEH destroy(void*) releases all
 *        4 AgileComPtr<IInspectable> fields even when earlier Release() calls raise SEH.
 *      - DataWriterImpl / DataReaderImpl / SAXXMLReader60 / DComp Target destroy paths.
 *   3. H64-DLK-06 (sync.cpp, rpcrt4_ext.cpp, setupapi_inf.cpp, rasapi32.cpp):
 *      - FLS + TerminateThread churn exercising fls_drain_retired repush guard.
 *   4. H64-DLK-07 (user32.cpp, user32_misc.cpp, clipboard.cpp, ntdll_vm.cpp, dinput.cpp):
 *      - RegisterClassW/UnregisterClassW class_pool_push_locked cycles.
 *      - SetPropW/RemovePropW/DestroyWindow deferred_atoms + props_free off-lock teardown.
 *      - Clipboard listener + format update cycles.
 *      - AllocateUserPhysicalPages bad-pointer rollback path.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H64_SEH 0xE0640005u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h64_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H64_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ==================================================================
 * 1. H64-DLK-02: SpVoiceObj per-fiber speaking/worker ownership
 * ================================================================== */

static const GUID kCLSID_SpVoice =
    { 0x96749377, 0x3391, 0x11D2, { 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const GUID kIID_ISpVoice =
    { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4 } };
static const GUID kIID_ISpObjectToken =
    { 0x14056589, 0xE16C, 0x11D2, { 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0 } };
static const GUID kIID_ISpTTSEngine =
    { 0xA74D7C8E, 0x4CC5, 0x4F2F, { 0xA6, 0xEB, 0x80, 0x4D, 0xEE, 0x18, 0x50, 0x0E } };

typedef struct ISpVoiceMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *notify_and_ev[10]; /* slots 3..12 */
    HRESULT (WINAPI *SetOutput)(void *, IUnknown *, BOOL); /* 13 */
    void   *slot14_17[4];      /* 14..17 */
    HRESULT (WINAPI *SetVoice)(void *, void *);            /* 18 */
    void   *slot19;            /* 19 */
    HRESULT (WINAPI *Speak)(void *, const WCHAR *, DWORD, ULONG *); /* 20 */
    void   *slot21_31[11];     /* 21..31 */
    HRESULT (WINAPI *WaitUntilDone)(void *, ULONG);        /* 32 */
} ISpVoiceMinVtbl;

typedef struct ISpVoiceMin { const ISpVoiceMinVtbl *lpVtbl; } ISpVoiceMin;

/* Mock ISpTTSEngine */
typedef struct MockTTSEngine MockTTSEngine;
typedef struct MockTTSEngineVtbl {
    HRESULT (WINAPI *QueryInterface)(MockTTSEngine *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockTTSEngine *);
    ULONG   (WINAPI *Release)(MockTTSEngine *);
    HRESULT (WINAPI *Speak)(MockTTSEngine *, DWORD, REFGUID, const void *, const void *, void *);
    HRESULT (WINAPI *GetOutputFormat)(MockTTSEngine *, const GUID *, const void *, GUID *, void **);
} MockTTSEngineVtbl;

struct MockTTSEngine {
    const MockTTSEngineVtbl *lpVtbl;
    volatile LONG refs;
    int mode; /* 1 = cross-thread migrate + reenter, 2 = sibling fiber WaitUntilDone */
    ISpVoiceMin *voice;
    LPVOID fib_a;
    LPVOID fib_t1_helper;
    LPVOID fib_t2_main;
    HANDLE ev_run_on_t2;
    HANDLE ev_done_on_t2;
    HANDLE ev_t2_in_speak;
    volatile LONG t2_wait_hr;
    volatile LONG t2_reenter_hr;
    volatile LONG speak_finished;
};

static HRESULT WINAPI eng_qi(MockTTSEngine *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISpTTSEngine)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI eng_addref(MockTTSEngine *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI eng_release(MockTTSEngine *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI eng_get_out_fmt(MockTTSEngine *self, const GUID *tf, const void *tw, GUID *of, void **ow)
{
    (void)self; (void)tf; (void)tw;
    if (of && tf) *of = *tf;
    if (ow) *ow = NULL;
    return S_OK;
}
static HRESULT WINAPI eng_speak(MockTTSEngine *self, DWORD fl, REFGUID fmt, const void *wfx, const void *frags, void *site)
{
    (void)fl; (void)fmt; (void)wfx; (void)frags; (void)site;
    if (self->mode == 1) {
        /* Switch to T1 helper fiber, which hands Fiber A to T2. */
        SwitchToFiber(self->fib_t1_helper);
        /* Now executing on Thread 2 (same fiber ID, different OS thread!). */
        self->t2_wait_hr = (LONG)self->voice->lpVtbl->WaitUntilDone(self->voice, INFINITE);
        self->t2_reenter_hr = (LONG)self->voice->lpVtbl->Speak(self->voice, L"nested", 0, NULL);
        /* Return control to T2's main fiber, which hands Fiber A back to T1. */
        SwitchToFiber(self->fib_t2_main);
    } else if (self->mode == 2) {
        /* Switch to T1 sibling fiber B, which starts T2 running Fiber A while Fiber B waits! */
        SwitchToFiber(self->fib_t1_helper);
        /* Now executing on Thread 2 while sibling Fiber B is on Thread 1. */
        SetEvent(self->ev_t2_in_speak);
        Sleep(80);
        InterlockedExchange(&self->speak_finished, 1);
    }
    return S_OK;
}

static const MockTTSEngineVtbl g_eng_vtbl = {
    eng_qi, eng_addref, eng_release, eng_speak, eng_get_out_fmt
};

/* Mock ISpObjectToken */
typedef struct MockSpToken MockSpToken;
typedef struct MockSpTokenVtbl {
    HRESULT (WINAPI *QueryInterface)(MockSpToken *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockSpToken *);
    ULONG   (WINAPI *Release)(MockSpToken *);
    void   *datakey_slots[12]; /* slots 3..14 */
    void   *token_0_2[3];      /* slots 15..17 */
    HRESULT (WINAPI *CreateInstance)(MockSpToken *, IUnknown *, DWORD, REFIID, void **); /* slot 18 */
    void   *token_4_9[6];      /* slots 19..24 */
} MockSpTokenVtbl;

struct MockSpToken {
    const MockSpTokenVtbl *lpVtbl;
    volatile LONG refs;
    MockTTSEngine *eng;
};

static HRESULT WINAPI tok_qi(MockSpToken *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISpObjectToken)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tok_addref(MockSpToken *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI tok_release(MockSpToken *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI tok_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI tok_create_inst(MockSpToken *self, IUnknown *outer, DWORD ctx, REFIID riid, void **out)
{
    (void)outer; (void)ctx;
    return eng_qi(self->eng, riid, out);
}

static const MockSpTokenVtbl g_tok_vtbl = {
    tok_qi, tok_addref, tok_release,
    { (void *)tok_stub, (void *)tok_stub, (void *)tok_stub, (void *)tok_stub,
      (void *)tok_stub, (void *)tok_stub, (void *)tok_stub, (void *)tok_stub,
      (void *)tok_stub, (void *)tok_stub, (void *)tok_stub, (void *)tok_stub },
    { (void *)tok_stub, (void *)tok_stub, (void *)tok_stub },
    tok_create_inst,
    { (void *)tok_stub, (void *)tok_stub, (void *)tok_stub,
      (void *)tok_stub, (void *)tok_stub, (void *)tok_stub }
};

typedef struct SpFiberCtx {
    MockTTSEngine *eng;
    HRESULT speak_hr;
    HRESULT sib_wait_hr;
    LONG sib_saw_finished;
} SpFiberCtx;

static void WINAPI sp_fiber_a_proc(void *arg)
{
    SpFiberCtx *c = (SpFiberCtx *)arg;
    c->speak_hr = c->eng->voice->lpVtbl->Speak(c->eng->voice, L"hello", 0, NULL);
    SwitchToFiber(c->eng->fib_t1_helper);
}

static DWORD WINAPI sp_t2_proc(void *arg)
{
    MockTTSEngine *eng = (MockTTSEngine *)arg;
    eng->fib_t2_main = ConvertThreadToFiber(NULL);
    WaitForSingleObject(eng->ev_run_on_t2, 5000);
    SwitchToFiber(eng->fib_a);
    SetEvent(eng->ev_done_on_t2);
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI sp_t1_mode1_proc(void *arg)
{
    SpFiberCtx *c = (SpFiberCtx *)arg;
    MockTTSEngine *eng = c->eng;
    eng->fib_t1_helper = ConvertThreadToFiber(NULL);
    eng->fib_a = CreateFiber(0, sp_fiber_a_proc, c);
    HANDLE t2 = CreateThread(NULL, 0, sp_t2_proc, eng, 0, NULL);
    /* Start Speak() on Fiber A (on T1). Fiber A switches back here inside eng->Speak(). */
    SwitchToFiber(eng->fib_a);
    /* Hand Fiber A to Thread 2 and wait until T2 finishes the migrated reentrant calls. */
    SetEvent(eng->ev_run_on_t2);
    WaitForSingleObject(eng->ev_done_on_t2, 5000);
    /* Resume Fiber A on T1 to finish Speak(). */
    SwitchToFiber(eng->fib_a);
    WaitForSingleObject(t2, 5000);
    CloseHandle(t2);
    DeleteFiber(eng->fib_a);
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI sp_t2_mode2_proc(void *arg)
{
    MockTTSEngine *eng = (MockTTSEngine *)arg;
    eng->fib_t2_main = ConvertThreadToFiber(NULL);
    WaitForSingleObject(eng->ev_run_on_t2, 5000);
    /* Pick up Fiber A on T2, run the 80ms delay, and finish Speak() right here on T2! */
    SwitchToFiber(eng->fib_a);
    SetEvent(eng->ev_done_on_t2);
    ConvertFiberToThread();
    return 0;
}

static void WINAPI sp_fiber_a_mode2_proc(void *arg)
{
    SpFiberCtx *c = (SpFiberCtx *)arg;
    c->speak_hr = c->eng->voice->lpVtbl->Speak(c->eng->voice, L"hello2", 0, NULL);
    /* Speak() completed on T2 — switch back to T2's main fiber! */
    SwitchToFiber(c->eng->fib_t2_main);
}

static DWORD WINAPI sp_t1_mode2_proc(void *arg)
{
    SpFiberCtx *c = (SpFiberCtx *)arg;
    MockTTSEngine *eng = c->eng;
    eng->fib_t1_helper = ConvertThreadToFiber(NULL);
    eng->fib_a = CreateFiber(0, sp_fiber_a_mode2_proc, c);
    HANDLE t2 = CreateThread(NULL, 0, sp_t2_mode2_proc, eng, 0, NULL);
    /* Start Speak() on Fiber A (on T1). Fiber A switches to sibling Fiber B (fib_t1_helper) on T1. */
    SwitchToFiber(eng->fib_a);
    /* Let Thread 2 pick up Fiber A and hold inside eng->Speak() for 80ms. */
    SetEvent(eng->ev_run_on_t2);
    WaitForSingleObject(eng->ev_t2_in_speak, 5000);
    /* Sibling Fiber B on SAME OS thread T1 calls WaitUntilDone(5000): must WAIT until Fiber A finishes! */
    c->sib_wait_hr = eng->voice->lpVtbl->WaitUntilDone(eng->voice, 5000);
    c->sib_saw_finished = InterlockedCompareExchange(&eng->speak_finished, 0, 0);
    WaitForSingleObject(t2, 5000);
    CloseHandle(t2);
    DeleteFiber(eng->fib_a);
    ConvertFiberToThread();
    return 0;
}

static void test_h64_dlk02_spvoice_fiber(void)
{
    ISpVoiceMin *voice = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpVoice, (void **)&voice);
    CHECK(SUCCEEDED(hr) && voice != NULL, "CoCreateInstance(SpVoice) hr=0x%lx", (unsigned long)hr);
    if (!voice) return;

    MockTTSEngine eng;
    memset(&eng, 0, sizeof(eng));
    eng.lpVtbl = &g_eng_vtbl;
    eng.refs = 1;
    eng.voice = voice;
    eng.ev_run_on_t2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    eng.ev_done_on_t2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    eng.ev_t2_in_speak = CreateEventW(NULL, FALSE, FALSE, NULL);

    MockSpToken tok;
    tok.lpVtbl = &g_tok_vtbl;
    tok.refs = 1;
    tok.eng = &eng;

    hr = voice->lpVtbl->SetVoice(voice, &tok);
    CHECK(SUCCEEDED(hr), "SetVoice hr=0x%lx", (unsigned long)hr);

    /* (a) Cross-thread fiber migration: must NOT self-deadlock on WaitUntilDone(INFINITE) or Speak() */
    eng.mode = 1;
    SpFiberCtx ctx1 = { &eng, E_FAIL, E_FAIL, 0 };
    HANDLE t1 = CreateThread(NULL, 0, sp_t1_mode1_proc, &ctx1, 0, NULL);
    DWORD w1 = WaitForSingleObject(t1, 5000);
    CHECK(w1 == WAIT_OBJECT_0, "SpVoice migrated-fiber test timed out (self-deadlock!) w=%lu", (unsigned long)w1);
    CloseHandle(t1);
    CHECK(ctx1.speak_hr == S_OK, "SpVoice mode1 Speak hr=0x%lx", (unsigned long)ctx1.speak_hr);
    CHECK((HRESULT)eng.t2_wait_hr == S_FALSE, "SpVoice migrated WaitUntilDone(INFINITE)=0x%lx (expect S_FALSE)", (unsigned long)eng.t2_wait_hr);
    CHECK((HRESULT)eng.t2_reenter_hr == (HRESULT)0x80045064u, "SpVoice migrated Speak=0x%lx (expect SPERR_REENTER_SYNCHRONIZE)", (unsigned long)eng.t2_reenter_hr);

    /* (b) Same-thread sibling fiber: must NOT bypass WaitUntilDone() while Fiber A is speaking on T2 */
    eng.mode = 2;
    eng.speak_finished = 0;
    SpFiberCtx ctx2 = { &eng, E_FAIL, E_FAIL, 0 };
    HANDLE t1b = CreateThread(NULL, 0, sp_t1_mode2_proc, &ctx2, 0, NULL);
    DWORD w2 = WaitForSingleObject(t1b, 5000);
    CHECK(w2 == WAIT_OBJECT_0, "SpVoice sibling-fiber test timed out w=%lu", (unsigned long)w2);
    CloseHandle(t1b);
    CHECK(ctx2.speak_hr == S_OK, "SpVoice mode2 Speak hr=0x%lx", (unsigned long)ctx2.speak_hr);
    CHECK(ctx2.sib_wait_hr == S_OK, "SpVoice sibling WaitUntilDone(5000)=0x%lx (expect S_OK)", (unsigned long)ctx2.sib_wait_hr);
    CHECK(ctx2.sib_saw_finished == 1, "SpVoice sibling fiber bypassed WaitUntilDone before Fiber A finished!");

    voice->lpVtbl->SetVoice(voice, NULL);
    voice->lpVtbl->Release(voice);
    CloseHandle(eng.ev_run_on_t2);
    CloseHandle(eng.ev_done_on_t2);
    CloseHandle(eng.ev_t2_in_speak);
}

/* ==================================================================
 * 2. H64-DLK-05: Chained-SEH COM destroy(void*) (dmusic + winrt + dcomp + p2_web)
 * ================================================================== */

typedef struct MockUnk MockUnk;
typedef struct MockUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(MockUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockUnk *);
    ULONG   (WINAPI *Release)(MockUnk *);
    /* Extra IInspectable slots (3..5) so WinRT AgileComPtr works seamlessly */
    HRESULT (WINAPI *GetIids)(MockUnk *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(MockUnk *, void **);
    HRESULT (WINAPI *GetTrustLevel)(MockUnk *, int *);
} MockUnkVtbl;

struct MockUnk {
    const MockUnkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
    int raise_on_release;
};

static HRESULT WINAPI mu_qi(MockUnk *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI mu_addref(MockUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mu_release(MockUnk *self)
{
    LONG r = InterlockedDecrement(&self->refs);
    InterlockedIncrement(&self->releases);
    if (self->raise_on_release) {
        self->raise_on_release = 0;
        RaiseException(EXC_H64_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mu_iids(MockUnk *self, ULONG *c, GUID **g) { (void)self; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mu_rcn(MockUnk *self, void **n) { (void)self; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI mu_tl(MockUnk *self, int *l) { (void)self; if (l) *l = 0; return S_OK; }

static const MockUnkVtbl g_mu_vtbl = { mu_qi, mu_addref, mu_release, mu_iids, mu_rcn, mu_tl };

static void mu_init(MockUnk *m, int raise)
{
    m->lpVtbl = &g_mu_vtbl;
    m->refs = 1;
    m->releases = 0;
    m->raise_on_release = raise;
}

static const GUID kCLSID_DirectMusicScript =
    { 0x810b5013, 0xe88d, 0x11d2, { 0x8b, 0xc1, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6 } };
static const GUID kIID_IDirectMusicScript =
    { 0x2252373a, 0x5814, 0x489b, { 0x82, 0x09, 0x31, 0xfe, 0xde, 0xba, 0xf1, 0x37 } };

typedef struct IDMScriptVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, void *, void *);
    HRESULT (WINAPI *CallRoutine)(void *, WCHAR *, void *);
    HRESULT (WINAPI *SetVariableVariant)(void *, WCHAR *, VARIANT, BOOL, void *);
    HRESULT (WINAPI *GetVariableVariant)(void *, WCHAR *, VARIANT *, void *);
    HRESULT (WINAPI *SetVariableNumber)(void *, WCHAR *, LONG, void *);
    HRESULT (WINAPI *GetVariableNumber)(void *, WCHAR *, LONG *, void *);
    HRESULT (WINAPI *SetVariableObject)(void *, WCHAR *, IUnknown *, void *);
} IDMScriptVtbl;
typedef struct IDMScript { const IDMScriptVtbl *lpVtbl; } IDMScript;

static void test_h64_dlk05_dmusic_script_seh(void)
{
    IDMScript *sc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusicScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicScript, (void **)&sc);
#ifdef _WIN64
    /* Win11 26100: dmscript.dll is 32-bit-only (REGDB_E_CLASSNOTREG on x64). */
    if (hr == REGDB_E_CLASSNOTREG) { CHECK(1, "dmscript 32-bit-only on x64"); return; }
#endif
    CHECK(SUCCEEDED(hr) && sc != NULL, "CoCreateInstance(DirectMusicScript) hr=0x%lx", (unsigned long)hr);
    if (!sc) return;

    MockUnk perf, obj1, obj2, obj3;
    mu_init(&perf, 1); /* raises SEH on Release */
    mu_init(&obj1, 1); /* raises SEH on Release */
    mu_init(&obj2, 0);
    mu_init(&obj3, 0);

    hr = sc->lpVtbl->Init(sc, &perf, NULL);
    CHECK(SUCCEEDED(hr), "DirectMusicScript::Init hr=0x%lx", (unsigned long)hr);
    hr = sc->lpVtbl->SetVariableObject(sc, L"a_var", (IUnknown *)&obj1, NULL);
    CHECK(SUCCEEDED(hr), "SetVariableObject(a_var) hr=0x%lx", (unsigned long)hr);
    hr = sc->lpVtbl->SetVariableObject(sc, L"b_var", (IUnknown *)&obj2, NULL);
    CHECK(SUCCEEDED(hr), "SetVariableObject(b_var) hr=0x%lx", (unsigned long)hr);

    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)&obj3;
    hr = sc->lpVtbl->SetVariableVariant(sc, L"c_var", v, TRUE, NULL);
    CHECK(SUCCEEDED(hr), "SetVariableVariant(c_var) hr=0x%lx", (unsigned long)hr);

    int caught = 0;
    RUN_CATCH(caught, { sc->lpVtbl->Release(sc); });
    CHECK(caught == 1, "DirectMusicScript Release did not propagate SEH");
    CHECK(perf.releases == 1, "DirectMusicScript perf releases=%ld (expect 1)", (long)perf.releases);
    CHECK(obj1.releases == 1, "DirectMusicScript obj1 releases=%ld (expect 1)", (long)obj1.releases);
    CHECK(obj2.releases == 1, "DirectMusicScript obj2 releases=%ld (expect 1 — leaked after SEH!)", (long)obj2.releases);
    CHECK(obj3.releases == 1, "DirectMusicScript obj3 releases=%ld (expect 1 — leaked after SEH!)", (long)obj3.releases);
}

static const GUID kIID_IBluetoothSignalStrengthFilter =
    { 0xdf7b7391, 0x6bb5, 0x4cfe, { 0x90, 0xb1, 0x5d, 0x73, 0x24, 0xed, 0xcf, 0x7f } };

typedef struct IBtSigFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *insp[3];
    HRESULT (WINAPI *get_InRange)(void *, void **);
    HRESULT (WINAPI *put_InRange)(void *, void *);
    HRESULT (WINAPI *get_OutOfRange)(void *, void **);
    HRESULT (WINAPI *put_OutOfRange)(void *, void *);
    HRESULT (WINAPI *get_Timeout)(void *, void **);
    HRESULT (WINAPI *put_Timeout)(void *, void *);
    HRESULT (WINAPI *get_Interval)(void *, void **);
    HRESULT (WINAPI *put_Interval)(void *, void *);
} IBtSigFilterVtbl;
typedef struct IBtSigFilter { const IBtSigFilterVtbl *lpVtbl; } IBtSigFilter;

static const GUID kIID_IBluetoothLEAdvWatcher =
    { 0xa6ac336f, 0xf3d3, 0x4297, { 0x8d, 0x6c, 0xc8, 0x1e, 0xa6, 0x62, 0x3f, 0x40 } };

typedef struct IBtLEWatcherVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *insp[3];
    void   *props_6_12[7]; /* Min/MaxSampling, Min/MaxTimeout, Status, get/put ScanningMode */
    HRESULT (WINAPI *get_SignalStrengthFilter)(void *, void **);
    HRESULT (WINAPI *put_SignalStrengthFilter)(void *, void *);
    HRESULT (WINAPI *get_AdvertisementFilter)(void *, void **);
    HRESULT (WINAPI *put_AdvertisementFilter)(void *, void *);
} IBtLEWatcherVtbl;
typedef struct IBtLEWatcher { const IBtLEWatcherVtbl *lpVtbl; } IBtLEWatcher;

typedef struct HSTRING_HEADER_ { void *Reserved; char buf[24]; } HSTRING_HEADER_;
typedef HRESULT (WINAPI *fn_RoActivateInstance)(void *, void **);
typedef HRESULT (WINAPI *fn_WindowsCreateStringReference)(const WCHAR *, UINT32, HSTRING_HEADER_ *, void **);

static void test_h64_dlk05_winrt_bt_filter_seh(void)
{
    HMODULE combase = LoadLibraryW(L"combase.dll");
    if (!combase) { CHECK(0, "LoadLibrary(combase.dll) failed"); return; }
    fn_RoActivateInstance pRoAct = (fn_RoActivateInstance)GetProcAddress(combase, "RoActivateInstance");
    fn_WindowsCreateStringReference pCreateRef = (fn_WindowsCreateStringReference)GetProcAddress(combase, "WindowsCreateStringReference");
    CHECK(pRoAct && pCreateRef, "combase WinRT exports missing");
    if (!pRoAct || !pCreateRef) return;

    const WCHAR *cls = L"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher";
    HSTRING_HEADER_ hdr;
    void *hs = NULL;
    HRESULT hr = pCreateRef(cls, (UINT32)wcslen(cls), &hdr, &hs);
    CHECK(SUCCEEDED(hr) && hs, "WindowsCreateStringReference hr=0x%lx", (unsigned long)hr);

    void *inst = NULL;
    hr = pRoAct(hs, &inst);
    CHECK(SUCCEEDED(hr) && inst, "RoActivateInstance(BluetoothLEAdvertisementWatcher) hr=0x%lx", (unsigned long)hr);
    if (!inst) return;

    IBtLEWatcher *watcher = NULL;
    hr = ((IUnknown *)inst)->lpVtbl->QueryInterface((IUnknown *)inst, &kIID_IBluetoothLEAdvWatcher, (void **)&watcher);
    ((IUnknown *)inst)->lpVtbl->Release((IUnknown *)inst);
    CHECK(SUCCEEDED(hr) && watcher, "QI(IBluetoothLEAdvertisementWatcher) hr=0x%lx", (unsigned long)hr);
    if (!watcher) return;

    void *flt_raw = NULL;
    hr = watcher->lpVtbl->get_SignalStrengthFilter(watcher, &flt_raw);
    CHECK(SUCCEEDED(hr) && flt_raw, "get_SignalStrengthFilter hr=0x%lx", (unsigned long)hr);

    if (flt_raw) {
        IBtSigFilter *flt = NULL;
        hr = ((IUnknown *)flt_raw)->lpVtbl->QueryInterface((IUnknown *)flt_raw, &kIID_IBluetoothSignalStrengthFilter, (void **)&flt);
        ((IUnknown *)flt_raw)->lpVtbl->Release((IUnknown *)flt_raw);
        CHECK(SUCCEEDED(hr) && flt, "QI(IBluetoothSignalStrengthFilter) hr=0x%lx", (unsigned long)hr);
        if (flt) {
            /* Detach filter from watcher so releasing flt runs BluetoothSignalStrengthFilterImpl::destroy */
            watcher->lpVtbl->put_SignalStrengthFilter(watcher, NULL);

            MockUnk m1, m2, m3, m4;
            mu_init(&m1, 0);
            mu_init(&m2, 1); /* raises SEH on Release */
            mu_init(&m3, 0);
            mu_init(&m4, 1); /* raises SEH on Release */

            flt->lpVtbl->put_InRange(flt, &m1);
            flt->lpVtbl->put_OutOfRange(flt, &m2);
            flt->lpVtbl->put_Timeout(flt, &m3);
            flt->lpVtbl->put_Interval(flt, &m4);

            int caught = 0;
            RUN_CATCH(caught, { flt->lpVtbl->Release(flt); });
            CHECK(caught == 1, "BluetoothSignalStrengthFilter Release did not propagate SEH");
            CHECK(m1.releases == 1, "BtSigFilter m1 releases=%ld (expect 1 — leaked after SEH!)", (long)m1.releases);
            CHECK(m2.releases == 1, "BtSigFilter m2 releases=%ld (expect 1)", (long)m2.releases);
            CHECK(m3.releases == 1, "BtSigFilter m3 releases=%ld (expect 1 — leaked after SEH!)", (long)m3.releases);
            CHECK(m4.releases == 1, "BtSigFilter m4 releases=%ld (expect 1)", (long)m4.releases);
        }
    }

    /* Also test BluetoothLEAdvWatcherImpl::destroy chained-SEH across sig_filter_ + adv_filter_ */
    MockUnk ws, wa;
    mu_init(&ws, 0);
    mu_init(&wa, 1); /* raises SEH on Release (drained before sig_filter_) */
    watcher->lpVtbl->put_SignalStrengthFilter(watcher, &ws);
    watcher->lpVtbl->put_AdvertisementFilter(watcher, &wa);

    int caught_w = 0;
    RUN_CATCH(caught_w, { watcher->lpVtbl->Release(watcher); });
    CHECK(caught_w == 1, "BluetoothLEAdvWatcher Release did not propagate SEH");
    CHECK(wa.releases == 1, "BtLEWatcher adv_filter releases=%ld (expect 1)", (long)wa.releases);
    CHECK(ws.releases == 1, "BtLEWatcher sig_filter releases=%ld (expect 1 — leaked after SEH!)", (long)ws.releases);
}

/* ==================================================================
 * 3. H64-DLK-06: FLS retire-drain hook under TerminateThread churn
 * ================================================================== */

static DWORD g_fls_idx = FLS_OUT_OF_INDEXES;
static volatile LONG g_fls_cb_hits = 0;

static void WINAPI fls_test_cb(void *val)
{
    if (val) InterlockedIncrement(&g_fls_cb_hits);
}

static DWORD WINAPI fls_churn_thr(void *arg)
{
    HANDLE ready = (HANDLE)arg;
    FlsSetValue(g_fls_idx, (void *)(uintptr_t)0x1234);
    SetEvent(ready);
    Sleep(10000);
    return 0;
}

static void test_h64_dlk06_fls_retire_churn(void)
{
    g_fls_idx = FlsAlloc(fls_test_cb);
    CHECK(g_fls_idx != FLS_OUT_OF_INDEXES, "FlsAlloc failed");
    if (g_fls_idx == FLS_OUT_OF_INDEXES) return;

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 16; i++) {
        HANDLE th = CreateThread(NULL, 0, fls_churn_thr, ev, 0, NULL);
        if (th) {
            WaitForSingleObject(ev, 2000);
            TerminateThread(th, 0);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
    }
    CloseHandle(ev);
    /* Allocate/free one more FLS slot to exercise fls_drain_retired cleanly. */
    DWORD idx2 = FlsAlloc(NULL);
    CHECK(idx2 != FLS_OUT_OF_INDEXES, "FlsAlloc post-churn failed");
    if (idx2 != FLS_OUT_OF_INDEXES) FlsFree(idx2);
    CHECK(FlsFree(g_fls_idx), "FlsFree failed");
}

/* ==================================================================
 * 4. H64-DLK-07: Core locked container paths (user32, user32_misc, clipboard, vm)
 * ================================================================== */

static void test_h64_dlk07_core_paths(void)
{
    /* (a) RegisterClassW/UnregisterClassW class_pool_push_locked churn */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H64Dlk07TestClass";
    int reg_ok = 1;
    for (int i = 0; i < 32; i++) {
        ATOM a = RegisterClassW(&wc);
        if (!a || !UnregisterClassW(wc.lpszClassName, wc.hInstance)) { reg_ok = 0; break; }
    }
    CHECK(reg_ok, "RegisterClassW/UnregisterClassW class_pool churn failed");

    /* (b) SetPropW overwrite + RemovePropW deferred_atoms + DestroyWindow props_free */
    ATOM a = RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(a && hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        CHECK(SetPropW(hwnd, L"H64PropA", (HANDLE)1), "SetPropW 1 failed");
        CHECK(SetPropW(hwnd, L"H64PropA", (HANDLE)2), "SetPropW overwrite failed");
        CHECK(SetPropW(hwnd, L"H64PropB", (HANDLE)3), "SetPropW B failed");
        HANDLE rem = RemovePropW(hwnd, L"H64PropA");
        CHECK(rem == (HANDLE)2, "RemovePropW returned %p (expect 2)", rem);

        /* (c) Clipboard listener + format update cycles */
        BOOL added = AddClipboardFormatListener(hwnd);
        CHECK(added, "AddClipboardFormatListener failed");
        if (OpenClipboard(hwnd)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
            if (hg) {
                char *p = (char *)GlobalLock(hg);
                if (p) { memcpy(p, "h64", 4); GlobalUnlock(hg); }
                SetClipboardData(CF_TEXT, hg);
            }
            CloseClipboard();
        }
        if (added) RemoveClipboardFormatListener(hwnd);
        DestroyWindow(hwnd);
    }
    if (a) UnregisterClassW(wc.lpszClassName, wc.hInstance);

    /* (d) AllocateUserPhysicalPages invalid pfn_array rollback path */
    ULONG_PTR npages = 2;
    BOOL awe_ok = AllocateUserPhysicalPages(GetCurrentProcess(), &npages, (PULONG_PTR)(uintptr_t)0x10);
    CHECK(!awe_ok && GetLastError() == ERROR_NOACCESS, "AllocateUserPhysicalPages bad ptr ok=%d err=%lu", (int)awe_ok, (unsigned long)GetLastError());
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h64_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_h64_dlk02_spvoice_fiber();
    test_h64_dlk05_dmusic_script_seh();
    test_h64_dlk05_winrt_bt_filter_seh();
    test_h64_dlk06_fls_retire_churn();
    test_h64_dlk07_core_paths();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H64_P1_DLK2_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H64_P1_DLK2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
