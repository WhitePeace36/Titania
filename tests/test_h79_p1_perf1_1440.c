/*
 * Focused dual-arch regression test for Bug Hunt 79 Domain 3 Part A + H79-AV-03:
 *   - H79-PRF-01: src/sync.cpp shared-object single-spill paths (named Event/Mutex/Semaphore/Timer,
 *                 SignalObjectAndWait, WaitForMultipleObjects any/all, WaitCompletionPacket)
 *   - H79-PRF-02: src/d3d10.cpp ScalarView::GetFloat/GetInt/GetBool, src/d2d1_effect.cpp
 *                 EffectContext::GetDpi/GetMaximumSupportedFeatureLevel & BlendTransform/BoundsAdjustmentTransform,
 *                 src/d2d1_ink.cpp InkStyle/Ink Set/Get & SetSegmentAtEnd
 *   - H79-AV-03:  src/d2d1_effect.cpp Effect::SetValue & CustomEffect::SetValue probe tt_mem_readable(v, n)
 *                 BEFORE vcopy.resize(n) -> E_INVALIDARG (never E_OUTOFMEMORY) for huge n + bad ptr
 *   - H79-PRF-03: src/gdi_region.cpp BeginPaint/EndPaint/GetDC/ReleaseDC, src/d3dkmt.cpp VRAM/sync/paging queue,
 *                 src/gdi_text.cpp PolyTextOutW/ExtTextOut/DrawText/OutlineTextMetrics/KerningPairs/EnumFonts,
 *                 src/loader_api.cpp GetModuleHandle/GetModuleFileName/LdrFindResource_U/FindResource/Load/Sizeof,
 *                 src/kernel32_heap.cpp LFH magazine spill + private heap free + HeapReAlloc,
 *                 src/atom.cpp Global/Local/Rtl/Nt atom ops, src/user32_window.cpp Create/Show/Destroy/NotifyWinEvent,
 *                 src/d3d10.cpp Blend/Ds/Rs/Sampler GetBackingStore
 *   - H79-PRF-08: src/seh.cpp KiUserCallbackDispatcher 0-spill fast path & invalid/NULL/unmapped probes
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", label); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

/* =========================================================================
 * 1. H79-PRF-01: src/sync.cpp shared sync objects
 * ========================================================================= */
static void test_h79_prf01_sync(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *nt_ev_t)(HANDLE, LONG *);
    typedef LONG (WINAPI *nt_rel_mut_t)(HANDLE, LONG *);
    typedef LONG (WINAPI *nt_rel_sem_t)(HANDLE, LONG, LONG *);
    typedef LONG (WINAPI *nt_wcp_create_t)(HANDLE *, ACCESS_MASK, void *);
    typedef LONG (WINAPI *nt_wcp_assoc_t)(HANDLE, HANDLE, HANDLE, void *, void *, LONG, ULONG_PTR, BOOLEAN *);
    typedef LONG (WINAPI *nt_wcp_cancel_t)(HANDLE, BOOLEAN, BOOLEAN *);

    nt_ev_t pNtSetEvent = (nt_ev_t)(void *)GetProcAddress(hnt, "NtSetEvent");
    nt_ev_t pNtResetEvent = (nt_ev_t)(void *)GetProcAddress(hnt, "NtResetEvent");
    nt_ev_t pNtPulseEvent = (nt_ev_t)(void *)GetProcAddress(hnt, "NtPulseEvent");
    nt_rel_mut_t pNtReleaseMutant = (nt_rel_mut_t)(void *)GetProcAddress(hnt, "NtReleaseMutant");
    nt_rel_sem_t pNtReleaseSem = (nt_rel_sem_t)(void *)GetProcAddress(hnt, "NtReleaseSemaphore");
    nt_wcp_create_t pNtCreateWcp = (nt_wcp_create_t)(void *)GetProcAddress(hnt, "NtCreateWaitCompletionPacket");
    nt_wcp_assoc_t pNtAssocWcp = (nt_wcp_assoc_t)(void *)GetProcAddress(hnt, "NtAssociateWaitCompletionPacket");
    nt_wcp_cancel_t pNtCancelWcp = (nt_wcp_cancel_t)(void *)GetProcAddress(hnt, "NtCancelWaitCompletionPacket");

    DWORD pid = GetCurrentProcessId();
    WCHAR nm_ev1[96], nm_ev2[96], nm_mut[96], nm_sem[96], nm_tmr[96];
    swprintf(nm_ev1, 96, L"Local\\h79_ev1_%lu", (unsigned long)pid);
    swprintf(nm_ev2, 96, L"Local\\h79_ev2_%lu", (unsigned long)pid);
    swprintf(nm_mut, 96, L"Local\\h79_mut_%lu", (unsigned long)pid);
    swprintf(nm_sem, 96, L"Local\\h79_sem_%lu", (unsigned long)pid);
    swprintf(nm_tmr, 96, L"Local\\h79_tmr_%lu", (unsigned long)pid);

    /* Named objects promote to shared shobj pages */
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, nm_ev1);
    HANDLE ev2 = CreateEventW(NULL, FALSE, FALSE, nm_ev2);
    HANDLE mut = CreateMutexW(NULL, TRUE, nm_mut);
    HANDLE sem = CreateSemaphoreW(NULL, 0, 4, nm_sem);
    HANDLE tmr = CreateWaitableTimerW(NULL, TRUE, nm_tmr);
    CHECK(ev1 && ev2 && mut && sem && tmr, "Create named sync objects");
    if (!ev1 || !ev2 || !mut || !sem || !tmr) return;

    BOOL ok = FALSE;
    LONG prev = -99, st = -1;
    DWORD wr = 0;

    /* Shared Event: Set / Reset / Pulse (Win32 + NT) */
    XMM_CHECK("SetEvent(shared)", ok = SetEvent(ev1));
    CHECK(ok, "SetEvent(shared)");
    XMM_CHECK("WaitForSingleObject(shared ev1)", wr = WaitForSingleObject(ev1, 0));
    CHECK(wr == WAIT_OBJECT_0, "WFSO(ev1)=%lu", (unsigned long)wr);
    XMM_CHECK("ResetEvent(shared)", ok = ResetEvent(ev1));
    CHECK(ok && WaitForSingleObject(ev1, 0) == WAIT_TIMEOUT, "ResetEvent(shared)");
    if (pNtSetEvent && pNtResetEvent && pNtPulseEvent) {
        XMM_CHECK("NtSetEvent(shared)", st = pNtSetEvent(ev1, &prev));
        CHECK(st == 0 && prev == 0, "NtSetEvent st=0x%lx prev=%ld", (long)st, (long)prev);
        XMM_CHECK("NtResetEvent(shared)", st = pNtResetEvent(ev1, &prev));
        CHECK(st == 0 && prev == 1, "NtResetEvent st=0x%lx prev=%ld", (long)st, (long)prev);
        XMM_CHECK("NtPulseEvent(shared)", st = pNtPulseEvent(ev1, &prev));
        CHECK(st == 0 && prev == 0, "NtPulseEvent st=0x%lx prev=%ld", (long)st, (long)prev);
    }

    /* Shared Mutex: recursive acquire + ReleaseMutex + NtReleaseMutant + not-owned error */
    CHECK(WaitForSingleObject(mut, 0) == WAIT_OBJECT_0, "recursive WaitForSingleObject(shared mut)");
    XMM_CHECK("ReleaseMutex(shared rec=2->1)", ok = ReleaseMutex(mut));
    CHECK(ok, "ReleaseMutex rec=2->1");
    if (pNtReleaseMutant) {
        prev = -99;
        XMM_CHECK("NtReleaseMutant(shared rec=1->0)", st = pNtReleaseMutant(mut, &prev));
        CHECK(st == 0 && prev == 0, "NtReleaseMutant st=0x%lx prev=%ld", (long)st, (long)prev);
        XMM_CHECK("NtReleaseMutant(not owned)", st = pNtReleaseMutant(mut, &prev));
        CHECK(st == (LONG)0xC0000046, "NtReleaseMutant not-owned st=0x%lx", (long)st);
    } else {
        CHECK(ReleaseMutex(mut), "ReleaseMutex rec=1->0");
    }
    CHECK(!ReleaseMutex(mut) && GetLastError() == ERROR_NOT_OWNER, "ReleaseMutex not-owned");

    /* Shared Semaphore: ReleaseSemaphore + NtReleaseSemaphore + limit exceeded */
    prev = -1;
    XMM_CHECK("ReleaseSemaphore(shared)", ok = ReleaseSemaphore(sem, 2, &prev));
    CHECK(ok && prev == 0, "ReleaseSemaphore prev=%ld", (long)prev);
    if (pNtReleaseSem) {
        prev = -1;
        XMM_CHECK("NtReleaseSemaphore(shared)", st = pNtReleaseSem(sem, 2, &prev));
        CHECK(st == 0 && prev == 2, "NtReleaseSemaphore st=0x%lx prev=%ld", (long)st, (long)prev);
        XMM_CHECK("NtReleaseSemaphore(limit)", st = pNtReleaseSem(sem, 1, &prev));
        CHECK(st == (LONG)0xC0000047, "NtReleaseSemaphore limit st=0x%lx", (long)st);
    }
    CHECK(!ReleaseSemaphore(sem, 1, NULL) && GetLastError() == ERROR_TOO_MANY_POSTS, "ReleaseSemaphore limit");
    CHECK(WaitForSingleObject(sem, 0) == WAIT_OBJECT_0, "consume shared sem #1");

    /* Shared WaitableTimer: Set + Cancel + fire */
    LARGE_INTEGER due;
    due.QuadPart = -10000000LL; /* 1s */
    XMM_CHECK("SetWaitableTimer(shared)", ok = SetWaitableTimer(tmr, &due, 0, NULL, NULL, FALSE));
    CHECK(ok, "SetWaitableTimer(shared)");
    XMM_CHECK("CancelWaitableTimer(shared)", ok = CancelWaitableTimer(tmr));
    CHECK(ok, "CancelWaitableTimer(shared)");
    due.QuadPart = -10000LL; /* 1ms */
    CHECK(SetWaitableTimer(tmr, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer(shared short)");
    CHECK(WaitForSingleObject(tmr, 2000) == WAIT_OBJECT_0, "shared timer fired");

    /* SignalObjectAndWait on shared objects (pair + self + error) */
    ResetEvent(ev1);
    ResetEvent(ev2);
    XMM_CHECK("SignalObjectAndWait(shared self)", wr = SignalObjectAndWait(ev2, ev2, 0, FALSE));
    CHECK(wr == WAIT_OBJECT_0, "SOAW(ev2,ev2)=%lu", (unsigned long)wr);
    SetEvent(ev1);
    XMM_CHECK("SignalObjectAndWait(shared pair)", wr = SignalObjectAndWait(ev2, ev1, 0, FALSE));
    CHECK(wr == WAIT_OBJECT_0, "SOAW(ev2,ev1)=%lu", (unsigned long)wr);
    CHECK(WaitForSingleObject(ev2, 0) == WAIT_OBJECT_0, "SOAW signaled ev2");

    /* WaitForMultipleObjects (any + all) across multiple shared + local objects */
    HANDLE ev_loc = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE arr[3] = { ev_loc, ev1, sem };
    SetEvent(ev1);
    XMM_CHECK("WFMO(all, mixed local+shared)", wr = WaitForMultipleObjects(3, arr, TRUE, 0));
    CHECK(wr == WAIT_OBJECT_0, "WFMO(all)=%lu", (unsigned long)wr);
    ResetEvent(ev_loc);
    XMM_CHECK("WFMO(any, mixed local+shared)", wr = WaitForMultipleObjects(3, arr, FALSE, 0));
    CHECK(wr == WAIT_OBJECT_0 + 1, "WFMO(any)=%lu", (unsigned long)wr);
    CloseHandle(ev_loc);

    /* WaitCompletionPacket on shared event (already signaled & nonsignaled) */
    if (pNtCreateWcp && pNtAssocWcp && pNtCancelWcp) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE wcp = NULL;
        if (iocp && pNtCreateWcp(&wcp, 0x001F0003u, NULL) == 0 && wcp) {
            BOOLEAN already = FALSE;
            SetEvent(ev1);
            XMM_CHECK("NtAssociateWCP(shared signaled)",
                      st = pNtAssocWcp(wcp, iocp, ev1, (void *)(uintptr_t)0x55, (void *)(uintptr_t)0x66, 0, 7, &already));
            CHECK(st == 0 && already == TRUE, "WCP shared signaled st=0x%lx already=%u", (long)st, (unsigned)already);
            DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 1000) && key == 0x55, "GQCS WCP signaled");

            ResetEvent(ev1);
            already = TRUE;
            XMM_CHECK("NtAssociateWCP(shared nonsignaled)",
                      st = pNtAssocWcp(wcp, iocp, ev1, (void *)(uintptr_t)0x77, (void *)(uintptr_t)0x88, 0, 9, &already));
            CHECK(st == 0 && already == FALSE, "WCP shared nonsignaled st=0x%lx already=%u", (long)st, (unsigned)already);
            SetEvent(ev1);
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 1000) && key == 0x77, "GQCS WCP woken");
            CloseHandle(wcp);
        }
        if (iocp) CloseHandle(iocp);
    }

    CloseHandle(tmr);
    CloseHandle(sem);
    CloseHandle(mut);
    CloseHandle(ev2);
    CloseHandle(ev1);
}

/* =========================================================================
 * 2. H79-PRF-02 + H79-PRF-03: src/d3d10.cpp ScalarView + StateViews
 * ========================================================================= */
typedef struct DummyDev { const void *vtbl; LONG refs; } DummyDev;
static HRESULT WINAPI d10_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyDev *)s)->refs); }
static ULONG WINAPI d10_rel(void *s) { return (ULONG)InterlockedDecrement(&((DummyDev *)s)->refs); }
static const void *g_d10_dev_vtbl[3] = { (const void *)d10_qi, (const void *)d10_addref, (const void *)d10_rel };

typedef struct Blob10 {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *(WINAPI *GetBufferPointer)(void *);
        SIZE_T (WINAPI *GetBufferSize)(void *);
    } *v;
} Blob10;

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

static void test_h79_d3d10(void *ro_page)
{
    HMODULE hd10 = LoadLibraryA("d3d10.dll");
    CHECK(hd10 != NULL, "LoadLibrary(d3d10.dll)");
    if (!hd10) return;

    typedef HRESULT (WINAPI *compile_t)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, Blob10 **, Blob10 **);
    typedef HRESULT (WINAPI *create_t)(void *, SIZE_T, UINT, void *, void *, void **);
    compile_t pCompile = (compile_t)(void *)GetProcAddress(hd10, "D3D10CompileEffectFromMemory");
    create_t  pCreate  = (create_t)(void *)GetProcAddress(hd10, "D3D10CreateEffectFromMemory");
    if (!pCompile || !pCreate) return;

    static const char fx_src[] =
        "cbuffer CB { float gF; int gI; bool gB; };\n"
        "BlendState BS { BlendEnable[0] = TRUE; };\n"
        "DepthStencilState DS { DepthEnable = FALSE; };\n"
        "RasterizerState RS { CullMode = NONE; };\n"
        "SamplerState SS { Filter = MIN_MAG_MIP_LINEAR; };\n"
        "float4 PS() : SV_Target { return float4(gF, gI, gB ? 1.0 : 0.0, 1.0); }\n"
        "technique10 T { pass P { SetBlendState(BS, float4(0,0,0,0), 0xFFFFFFFF); SetDepthStencilState(DS, 0); SetRasterizerState(RS); SetPixelShader(CompileShader(ps_4_0, PS())); } }\n";

    Blob10 *code = NULL, *err = NULL;
    HRESULT hr = pCompile((void *)fx_src, sizeof(fx_src) - 1, "h79.fx", NULL, NULL, 0, 0, &code, &err);
    if (err) err->v->Release(err);
    if (hr == (HRESULT)0x8007007Eu) return; /* 32-bit libvkd3d-utils.so.1 optional on host */
    CHECK(SUCCEEDED(hr) && code != NULL, "D3D10CompileEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !code) return;

    DummyDev dev = { g_d10_dev_vtbl, 1 };
    void *fx = NULL;
    hr = pCreate(code->v->GetBufferPointer(code), code->v->GetBufferSize(code), 0, &dev, NULL, &fx);
    code->v->Release(code);
    CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (!fx) return;

    typedef void *(WINAPI *get_var_t)(void *, const char *);
    typedef void *(WINAPI *as_t)(void *);
    get_var_t pGetVar = (get_var_t)vt_slot(fx, 10);

    void *vf_raw = pGetVar(fx, "gF"), *vi_raw = pGetVar(fx, "gI"), *vb_raw = pGetVar(fx, "gB");
    void *vf = ((as_t)vt_slot(vf_raw, 10))(vf_raw);
    void *vi = ((as_t)vt_slot(vi_raw, 10))(vi_raw);
    void *vb = ((as_t)vt_slot(vb_raw, 10))(vb_raw);

    float fv = 0.0f; int iv = 0; BOOL bv = FALSE;
    XMM_CHECK("ScalarView::SetFloat", hr = ((HRESULT (WINAPI *)(void *, float))vt_slot(vf, 25))(vf, 6.5f));
    CHECK(hr == S_OK, "SetFloat");
    XMM_CHECK("ScalarView::GetFloat", hr = ((HRESULT (WINAPI *)(void *, float *))vt_slot(vf, 26))(vf, &fv));
    CHECK(hr == S_OK && fv == 6.5f, "GetFloat=%g", fv);
    CHECK(((HRESULT (WINAPI *)(void *, float *))vt_slot(vf, 26))(vf, (float *)ro_page) == E_INVALIDARG, "GetFloat RO");

    XMM_CHECK("ScalarView::SetInt", hr = ((HRESULT (WINAPI *)(void *, int))vt_slot(vi, 29))(vi, -123));
    CHECK(hr == S_OK, "SetInt");
    XMM_CHECK("ScalarView::GetInt", hr = ((HRESULT (WINAPI *)(void *, int *))vt_slot(vi, 30))(vi, &iv));
    CHECK(hr == S_OK && iv == -123, "GetInt=%d", iv);
    CHECK(((HRESULT (WINAPI *)(void *, int *))vt_slot(vi, 30))(vi, (int *)ro_page) == E_INVALIDARG, "GetInt RO");

    XMM_CHECK("ScalarView::SetBool", hr = ((HRESULT (WINAPI *)(void *, BOOL))vt_slot(vb, 33))(vb, TRUE));
    CHECK(hr == S_OK, "SetBool");
    XMM_CHECK("ScalarView::GetBool", hr = ((HRESULT (WINAPI *)(void *, BOOL *))vt_slot(vb, 34))(vb, &bv));
    CHECK(hr == S_OK && bv != 0, "GetBool=%d", bv);
    CHECK(((HRESULT (WINAPI *)(void *, BOOL *))vt_slot(vb, 34))(vb, (BOOL *)ro_page) == E_INVALIDARG, "GetBool RO");

    /* State views: Blend/DS/RS/Sampler GetBackingStore (slot 26 on each state view) */
    void *vbs = ((as_t)vt_slot(pGetVar(fx, "BS"), 19))(pGetVar(fx, "BS"));
    void *vds = ((as_t)vt_slot(pGetVar(fx, "DS"), 20))(pGetVar(fx, "DS"));
    void *vrs = ((as_t)vt_slot(pGetVar(fx, "RS"), 21))(pGetVar(fx, "RS"));
    void *vss = ((as_t)vt_slot(pGetVar(fx, "SS"), 22))(pGetVar(fx, "SS"));
    BYTE buf[128];
    if (vbs && ((BOOL (WINAPI *)(void *))vt_slot(vbs, 0))(vbs)) {
        memset(buf, 0, sizeof buf);
        XMM_CHECK("BlendView::GetBackingStore", hr = ((HRESULT (WINAPI *)(void *, UINT, void *))vt_slot(vbs, 26))(vbs, 0, buf));
        CHECK(hr == S_OK, "BlendView::GetBackingStore hr=0x%08lx", (unsigned long)hr);
    }
    if (vds && ((BOOL (WINAPI *)(void *))vt_slot(vds, 0))(vds)) {
        memset(buf, 0, sizeof buf);
        XMM_CHECK("DsView::GetBackingStore", hr = ((HRESULT (WINAPI *)(void *, UINT, void *))vt_slot(vds, 26))(vds, 0, buf));
        CHECK(hr == S_OK, "DsView::GetBackingStore hr=0x%08lx", (unsigned long)hr);
    }
    if (vrs && ((BOOL (WINAPI *)(void *))vt_slot(vrs, 0))(vrs)) {
        memset(buf, 0, sizeof buf);
        XMM_CHECK("RsView::GetBackingStore", hr = ((HRESULT (WINAPI *)(void *, UINT, void *))vt_slot(vrs, 26))(vrs, 0, buf));
        CHECK(hr == S_OK, "RsView::GetBackingStore hr=0x%08lx", (unsigned long)hr);
    }
    if (vss && ((BOOL (WINAPI *)(void *))vt_slot(vss, 0))(vss)) {
        memset(buf, 0, sizeof buf);
        XMM_CHECK("SamplerView::GetBackingStore", hr = ((HRESULT (WINAPI *)(void *, UINT, void *))vt_slot(vss, 26))(vss, 0, buf));
        CHECK(hr == S_OK, "SamplerView::GetBackingStore hr=0x%08lx", (unsigned long)hr);
    }
    com_rel(fx);
}

/* =========================================================================
 * 3. H79-PRF-02 + H79-AV-03: src/d2d1_effect.cpp & src/d2d1_ink.cpp
 * ========================================================================= */
static const GUID IID_IUnknown_T            = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID3D11Device_T        = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_T       = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_T= { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_T         = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID2D1Factory1_T       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Device2_T        = { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } };
static const GUID IID_ID2D1EffectImpl_T     = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID CLSID_D2D1ColorMatrix_T   = { 0x921f03d6, 0x641c, 0x47df, { 0x85, 0x2d, 0xb4, 0xbb, 0x61, 0x53, 0xae, 0x11 } };
static const GUID CLSID_H79CustomFx_T       = { 0x791440ab, 0x2345, 0x4679, { 0x89, 0xab, 0xcd, 0xef, 0x11, 0x22, 0x33, 0x79 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
typedef struct MockD3D { void **vt; LONG refs; int kind; } MockD3D;
static void *g_dev_vt[64], *g_ctx_vt[140], *g_res_vt[8];
static MockD3D *md3d_new(void **vt, int kind) { MockD3D *o = (MockD3D *)calloc(1, sizeof *o); o->vt = vt; o->refs = 1; o->kind = kind; return o; }
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_T)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_T) || guid_eq(iid, &IID_ID3D11Device1_T) || guid_eq(iid, &IID_IDXGIDevice_T))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_T)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *a, const void *b, void **o) { (void)d;(void)a;(void)b; *o = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **o) { (void)d;(void)a;(void)b;(void)c; *o = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_st(MockD3D *d, const void *a, void **o) { (void)d;(void)a; *o = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **o) { (void)d; *o = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **o)
{ (void)d;(void)f;(void)fl;(void)n;(void)sdk;(void)iid; if (ch) *ch = 0xb000; *o = md3d_new(g_res_vt, 3); return S_OK; }

typedef struct { void **vt; LONG refs; } MockFxImpl;
static void *g_ro_for_fx = NULL;
static HRESULT WINAPI mfx_qi(MockFxImpl *m, const GUID *iid, void **o)
{
    *o = NULL;
    if (guid_eq(iid, &IID_IUnknown_T) || guid_eq(iid, &IID_ID2D1EffectImpl_T)) {
        InterlockedIncrement(&m->refs); *o = m; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mfx_addref(MockFxImpl *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mfx_release(MockFxImpl *m) { LONG r = InterlockedDecrement(&m->refs); if (!r) free(m); return (ULONG)r; }
static HRESULT WINAPI mfx_init(MockFxImpl *m, void *ectx, void *graph)
{
    (void)m; (void)graph;
    /* H79-PRF-02: EffectContextImpl::GetDpi + GetMaximumSupportedFeatureLevel */
    float dx = 0.0f, dy = 0.0f;
    XMM_CHECK("EffectContext::GetDpi", ((void (WINAPI *)(void *, float *, float *))vt_slot(ectx, 3))(ectx, &dx, &dy));
    CHECK(dx == 96.0f && dy == 96.0f, "GetDpi=%g,%g", dx, dy);
    ((void (WINAPI *)(void *, float *, float *))vt_slot(ectx, 3))(ectx, (float *)g_ro_for_fx, NULL);

    UINT32 lvls[3] = { 0x9100u, 0xb000u, 0xc000u }, maxl = 0;
    HRESULT hr = E_FAIL;
    XMM_CHECK("EffectContext::GetMaxFL", hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT32 *))vt_slot(ectx, 5))(ectx, lvls, 3, &maxl));
    CHECK(hr == S_OK && maxl == 0xb000u, "GetMaxFL hr=0x%08lx max=0x%x", (unsigned long)hr, maxl);
    hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT32 *))vt_slot(ectx, 5))(ectx, lvls, 3, (UINT32 *)g_ro_for_fx);
    CHECK(hr == E_INVALIDARG, "GetMaxFL RO hr=0x%08lx", (unsigned long)hr);
    hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT32 *))vt_slot(ectx, 5))(ectx, NULL, 0, &maxl);
    CHECK(hr == (HRESULT)0x88990026 && maxl == 0, "GetMaxFL empty hr=0x%08lx", (unsigned long)hr);

    /* H79-PRF-02: BlendTransformImpl::SetDescription & BoundsAdjustmentTransformImpl::SetOutputBounds */
    struct { UINT32 src, dst, op, src_a, dst_a, op_a; float factor[4]; } bd = { 1, 2, 1, 1, 2, 1, { 0, 0, 0, 0 } };
    struct { UINT32 src, dst, op, src_a, dst_a, op_a; float factor[4]; } bd_got;
    memset(&bd_got, 0, sizeof bd_got);
    void *bt = NULL;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, const void *, void **))vt_slot(ectx, 7))(ectx, 2, &bd, &bt);
    CHECK(hr == S_OK && bt != NULL, "CreateBlendTransform hr=0x%08lx", (unsigned long)hr);
    if (bt) {
        struct { UINT32 src, dst, op, src_a, dst_a, op_a; float factor[4]; } bd2 = { 3, 4, 2, 3, 4, 2, { 0.25f, 0.5f, 0.75f, 1.0f } };
        XMM_CHECK("BlendTransform::SetDescription", ((void (WINAPI *)(void *, const void *))vt_slot(bt, 6))(bt, &bd2));
        ((void (WINAPI *)(void *, void *))vt_slot(bt, 7))(bt, &bd_got);
        CHECK(memcmp(&bd2, &bd_got, sizeof bd2) == 0, "BlendTransform Set/GetDescription");
        ((void (WINAPI *)(void *, const void *))vt_slot(bt, 6))(bt, (const void *)(uintptr_t)0x1000);
        com_rel(bt);
    }

    RECT r0 = { 1, 2, 10, 20 }, r1 = { 5, 6, 30, 40 }, rgot = {};
    void *bat = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const RECT *, void **))vt_slot(ectx, 10))(ectx, &r0, &bat);
    CHECK(hr == S_OK && bat != NULL, "CreateBoundsAdjustmentTransform hr=0x%08lx", (unsigned long)hr);
    if (bat) {
        XMM_CHECK("BoundsAdjustment::SetOutputBounds", ((void (WINAPI *)(void *, const RECT *))vt_slot(bat, 4))(bat, &r1));
        ((void (WINAPI *)(void *, RECT *))vt_slot(bat, 5))(bat, &rgot);
        CHECK(rgot.left == 5 && rgot.bottom == 40, "BoundsAdjustment Set/GetOutputBounds");
        ((void (WINAPI *)(void *, const RECT *))vt_slot(bat, 4))(bat, (const RECT *)(uintptr_t)0x1000);
        com_rel(bat);
    }
    return S_OK;
}
static HRESULT WINAPI mfx_prep(MockFxImpl *m, UINT32 c) { (void)m; (void)c; return S_OK; }
static HRESULT WINAPI mfx_setg(MockFxImpl *m, void *g) { (void)m; (void)g; return S_OK; }
static void *g_mfx_vt[6] = { (void *)mfx_qi, (void *)mfx_addref, (void *)mfx_release, (void *)mfx_init, (void *)mfx_prep, (void *)mfx_setg };
static HRESULT WINAPI create_h79_fx_impl(void **o) { MockFxImpl *m = (MockFxImpl *)calloc(1, sizeof *m); m->vt = g_mfx_vt; m->refs = 1; *o = m; return S_OK; }

typedef struct { float _11, _12, _21, _22, _31, _32; } MAT32;
typedef struct { float x, y, radius; } INK_PT;
typedef struct { INK_PT p1, p2, p3; } INK_SEG;
typedef struct { UINT32 shape; MAT32 xf; } INK_STYLE_P;

static void test_h79_d2d1(void *ro_page)
{
    g_ro_for_fx = ro_page;
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create_buf; g_dev_vt[5] = (void *)md3d_create_buf;
    g_dev_vt[7] = (void *)md3d_create_buf; g_dev_vt[9] = (void *)md3d_create_buf;
    g_dev_vt[12] = (void *)md3d_create_sh; g_dev_vt[15] = (void *)md3d_create_sh;
    g_dev_vt[20] = (void *)md3d_create_st; g_dev_vt[22] = (void *)md3d_create_st;
    g_dev_vt[23] = (void *)md3d_create_st;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *cf_t)(UINT32, const GUID *, const void *, void **);
    cf_t pCF = (cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    void *fac = NULL;
    HRESULT hr = pCF ? pCF(1, &IID_ID2D1Factory1_T, NULL, &fac) : E_FAIL;
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_dev_vt, 1);
    void *dev = NULL, *dev2 = NULL, *dc = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mdev, &dev);
    if (SUCCEEDED(hr) && dev) hr = com_qi(dev, &IID_ID2D1Device2_T, &dev2);
    if (SUCCEEDED(hr) && dev2) hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev2, 12))(dev2, 0, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "D2D1 DeviceContext2 hr=0x%08lx", (unsigned long)hr);

    if (dc) {
        /* H79-AV-03: Built-in Effect::SetValue with huge n + bad ptr -> E_INVALIDARG (NOT E_OUTOFMEMORY) */
        void *fx_cm = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1ColorMatrix_T, &fx_cm);
        CHECK(hr == S_OK && fx_cm != NULL, "CreateEffect(ColorMatrix)");
        if (fx_cm) {
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx_cm, 9))(
                fx_cm, 0, 0, (const BYTE *)(uintptr_t)0x1000, 0x7FFFF000u);
            CHECK(hr == E_INVALIDARG, "H79-AV-03 Effect::SetValue huge bad ptr -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
            /* Valid >64B write still works */
            float m54[20] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1, 0.5f,0,0,0 };
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx_cm, 9))(
                fx_cm, 0, 0, (const BYTE *)m54, sizeof m54);
            CHECK(hr == S_OK, "Effect::SetValue 80B valid hr=0x%08lx", (unsigned long)hr);
            com_rel(fx_cm);
        }

        /* H79-AV-03 + H79-PRF-02: CustomEffect::SetValue huge bad ptr + EffectContext tests inside mfx_init */
        static const WCHAR k_xml[] =
            L"<?xml version='1.0'?><Effect>"
            L"<Property name='DisplayName' type='string' value='H79'/>"
            L"<Property name='Author' type='string' value='T'/>"
            L"<Property name='Category' type='string' value='T'/>"
            L"<Property name='Description' type='string' value='T'/>"
            L"<Inputs minimum='0' maximum='1'><Input name='In0'/></Inputs></Effect>";
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *))vt_slot(fac, 23))(
            fac, &CLSID_H79CustomFx_T, k_xml, NULL, 0, (void *)create_h79_fx_impl);
        CHECK(hr == S_OK, "RegisterEffectFromString hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            void *cfx = NULL;
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_H79CustomFx_T, &cfx);
            CHECK(hr == S_OK && cfx != NULL, "CreateEffect(H79Custom)");
            if (cfx) {
                hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(cfx, 9))(
                    cfx, 0x80000006u, 0, (const BYTE *)(uintptr_t)0x1000, 0x7FFFF000u);
                CHECK(hr == E_INVALIDARG, "H79-AV-03 CustomEffect::SetValue huge bad ptr -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
                com_rel(cfx);
            }
            ((HRESULT (WINAPI *)(void *, const GUID *))vt_slot(fac, 24))(fac, &CLSID_H79CustomFx_T);
        }

        /* H79-PRF-02: InkStyle & Ink 0-spill methods */
        INK_STYLE_P sp = { 0, { 1, 0, 0, 1, 0, 0 } };
        void *istyle = NULL, *ink = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const void *, void **))vt_slot(dc, 96))(dc, &sp, &istyle);
        if (SUCCEEDED(hr) && istyle) {
            MAT32 m2 = { 3, 0, 0, 4, 2, 1 }, mgot = {};
            XMM_CHECK("InkStyle::SetNibTransform", ((void (WINAPI *)(void *, const MAT32 *))vt_slot(istyle, 4))(istyle, &m2));
            XMM_CHECK("InkStyle::GetNibTransform", ((void (WINAPI *)(void *, MAT32 *))vt_slot(istyle, 5))(istyle, &mgot));
            CHECK(mgot._11 == 3.0f && mgot._22 == 4.0f, "InkStyle Set/GetNibTransform");
        }
        INK_PT stpt = { 1, 2, 3 };
        hr = ((HRESULT (WINAPI *)(void *, const void *, void **))vt_slot(dc, 95))(dc, &stpt, &ink);
        if (SUCCEEDED(hr) && ink) {
            INK_PT p2 = { 7, 8, 2 }, pgot = {};
            XMM_CHECK("Ink::SetStartPoint", ((void (WINAPI *)(void *, const INK_PT *))vt_slot(ink, 4))(ink, &p2));
            XMM_CHECK("Ink::GetStartPoint", ((INK_PT *(WINAPI *)(void *, INK_PT *))vt_slot(ink, 5))(ink, &pgot));
            CHECK(pgot.x == 7.0f && pgot.y == 8.0f, "Ink Set/GetStartPoint");
            INK_SEG seg1 = { { 1, 1, 1 }, { 2, 2, 1 }, { 3, 3, 1 } };
            INK_SEG seg2 = { { 4, 4, 2 }, { 5, 5, 2 }, { 6, 6, 2 } }, sgot = {};
            CHECK(((HRESULT (WINAPI *)(void *, const INK_SEG *, UINT32))vt_slot(ink, 6))(ink, &seg1, 1) == S_OK, "Ink::AddSegments");
            XMM_CHECK("Ink::SetSegmentAtEnd", hr = ((HRESULT (WINAPI *)(void *, const INK_SEG *))vt_slot(ink, 9))(ink, &seg2));
            CHECK(hr == S_OK, "Ink::SetSegmentAtEnd hr=0x%08lx", (unsigned long)hr);
            CHECK(((HRESULT (WINAPI *)(void *, UINT32, INK_SEG *, UINT32))vt_slot(ink, 11))(ink, 0, &sgot, 1) == S_OK && sgot.p3.x == 6.0f,
                  "Ink::GetSegments after SetSegmentAtEnd");
            CHECK(((HRESULT (WINAPI *)(void *, const INK_SEG *))vt_slot(ink, 9))(ink, (const INK_SEG *)(uintptr_t)0x1000) == E_INVALIDARG,
                  "Ink::SetSegmentAtEnd bad ptr");
            com_rel(ink);
        }
        com_rel(istyle);
    }
    com_rel(dc); com_rel(dev2); com_rel(dev); md3d_release(mdev);
    com_rel(fac);
}

/* =========================================================================
 * 4. H79-PRF-03: GDI region/text, User32 window, D3DKMT, Loader, Heap, Atom
 * ========================================================================= */
static int CALLBACK enum_font_cb_w(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)lp)++;
    return 0; /* stop after first */
}
static int CALLBACK enum_font_cb_a(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)lp)++;
    return 0;
}

static void test_h79_prf03_gdi_user_kmt_loader_heap_atom(void)
{
    /* gdi_region + user32_window: CreateWindowExW / ShowWindow / BeginPaint / EndPaint / GetDC / ReleaseDC / NotifyWinEvent / DestroyWindow */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H79Perf1WndCls";
    RegisterClassW(&wc);

    HWND hw = NULL;
    XMM_CHECK("CreateWindowExW", hw = CreateWindowExW(0, L"H79Perf1WndCls", L"H79", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL));
    CHECK(hw != NULL, "CreateWindowExW");
    if (hw) {
        XMM_CHECK("ShowWindow", ShowWindow(hw, SW_SHOWNOACTIVATE));
        HDC wdc = NULL;
        XMM_CHECK("GetDC", wdc = GetDC(hw));
        CHECK(wdc != NULL, "GetDC");
        if (wdc) {
            int rel = 0;
            XMM_CHECK("ReleaseDC", rel = ReleaseDC(hw, wdc));
            CHECK(rel == 1, "ReleaseDC=%d", rel);
        }
        CHECK(ReleaseDC(hw, NULL) == 0, "ReleaseDC(NULL)");
        InvalidateRect(hw, NULL, TRUE);
        PAINTSTRUCT ps;
        HDC pdc = NULL;
        XMM_CHECK("BeginPaint", pdc = BeginPaint(hw, &ps));
        CHECK(pdc != NULL && ps.hdc == pdc, "BeginPaint");
        if (pdc) {
            BOOL ep = FALSE;
            XMM_CHECK("EndPaint", ep = EndPaint(hw, &ps));
            CHECK(ep, "EndPaint");
        }
        XMM_CHECK("NotifyWinEvent", NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hw, OBJID_WINDOW, CHILDID_SELF));
        BOOL dw = FALSE;
        XMM_CHECK("DestroyWindow", dw = DestroyWindow(hw));
        CHECK(dw, "DestroyWindow");
    }

    /* gdi_text: PolyTextOutW, ExtTextOutW/A, DrawTextW/A, GetOutlineTextMetricsW/A, GetKerningPairsW/A, EnumFontFamiliesExW/A */
    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(mdc, 64, 32);
    HGDIOBJ oldb = SelectObject(mdc, bmp);
    CHECK(mdc && bmp, "CreateCompatibleDC+Bitmap");
    if (mdc && bmp) {
        POLYTEXTW pt[3];
        memset(pt, 0, sizeof pt);
        for (int i = 0; i < 3; i++) {
            pt[i].x = i * 8; pt[i].y = 4; pt[i].n = 2; pt[i].lpstr = L"Hi";
        }
        BOOL ok = FALSE;
        XMM_CHECK("PolyTextOutW(0)", ok = PolyTextOutW(mdc, NULL, 0));
        CHECK(ok, "PolyTextOutW(0)");
        XMM_CHECK("PolyTextOutW(3)", ok = PolyTextOutW(mdc, pt, 3));
        CHECK(ok, "PolyTextOutW(3)");
        CHECK(!PolyTextOutW(mdc, (const POLYTEXTW *)(uintptr_t)0x1000, 1), "PolyTextOutW bad ptr");

        XMM_CHECK("ExtTextOutW", ok = ExtTextOutW(mdc, 0, 0, 0, NULL, L"AB", 2, NULL));
        CHECK(ok, "ExtTextOutW");
        XMM_CHECK("ExtTextOutA", ok = ExtTextOutA(mdc, 0, 0, 0, NULL, "AB", 2, NULL));
        CHECK(ok, "ExtTextOutA");

        RECT tr = { 0, 0, 64, 32 };
        int dh = 0;
        XMM_CHECK("DrawTextW", dh = DrawTextW(mdc, L"Hello", -1, &tr, DT_CALCRECT));
        CHECK(dh > 0, "DrawTextW=%d", dh);
        XMM_CHECK("DrawTextA", dh = DrawTextA(mdc, "Hello", -1, &tr, DT_CALCRECT));
        CHECK(dh > 0, "DrawTextA=%d", dh);
        XMM_CHECK("DrawTextExW", dh = DrawTextExW(mdc, (LPWSTR)L"Hello", -1, &tr, DT_CALCRECT, NULL));
        CHECK(dh > 0, "DrawTextExW=%d", dh);
        XMM_CHECK("DrawTextExA", dh = DrawTextExA(mdc, (LPSTR)"Hello", -1, &tr, DT_CALCRECT, NULL));
        CHECK(dh > 0, "DrawTextExA=%d", dh);

        UINT otm_w = 0, otm_a = 0;
        XMM_CHECK("GetOutlineTextMetricsW", otm_w = GetOutlineTextMetricsW(mdc, 0, NULL));
        XMM_CHECK("GetOutlineTextMetricsA", otm_a = GetOutlineTextMetricsA(mdc, 0, NULL));
        CHECK(otm_w > 0 && otm_a > 0, "OutlineTextMetrics W=%u A=%u", otm_w, otm_a);

        DWORD kp_w = 0, kp_a = 0;
        XMM_CHECK("GetKerningPairsW", kp_w = GetKerningPairsW(mdc, 0, NULL));
        XMM_CHECK("GetKerningPairsA", kp_a = GetKerningPairsA(mdc, 0, NULL));
        (void)kp_w; (void)kp_a;

        LOGFONTW lfw; memset(&lfw, 0, sizeof lfw); lfw.lfCharSet = DEFAULT_CHARSET;
        LOGFONTA lfa; memset(&lfa, 0, sizeof lfa); lfa.lfCharSet = DEFAULT_CHARSET;
        int ew = 0, ea = 0;
        XMM_CHECK("EnumFontFamiliesExW", EnumFontFamiliesExW(mdc, &lfw, enum_font_cb_w, (LPARAM)&ew, 0));
        XMM_CHECK("EnumFontFamiliesExA", EnumFontFamiliesExA(mdc, &lfa, enum_font_cb_a, (LPARAM)&ea, 0));
        CHECK(ew >= 1 && ea >= 1, "EnumFontFamiliesEx W=%d A=%d", ew, ea);
    }
    if (oldb) SelectObject(mdc, oldb);
    if (bmp) DeleteObject(bmp);
    if (mdc) DeleteDC(mdc);

    /* d3dkmt: OpenAdapterFromHdc -> CreateDevice -> QueryVideoMemoryInfo -> Create/DestroyPagingQueue */
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *kmt_fn_t)(void *);
    kmt_fn_t pOpenHdc = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTOpenAdapterFromHdc");
    kmt_fn_t pCloseAd = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    kmt_fn_t pQvm = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTQueryVideoMemoryInfo");
    kmt_fn_t pCreateDev = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateDevice");
    kmt_fn_t pDestroyDev = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTDestroyDevice");
    kmt_fn_t pCreatePq = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTCreatePagingQueue");
    kmt_fn_t pDestroyPq = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTDestroyPagingQueue");
    kmt_fn_t pCheckVidPn = (kmt_fn_t)(void *)GetProcAddress(hgdi, "D3DKMTCheckVidPnExclusiveOwnership");
    if (pOpenHdc && pCloseAd && pQvm && pCreateDev && pDestroyDev && pCreatePq && pDestroyPq) {
        HDC sdc = GetDC(NULL);
        struct { HDC hDc; UINT hAdapter; LUID luid; UINT src; } oa;
        memset(&oa, 0, sizeof oa);
        oa.hDc = sdc;
        LONG st = pOpenHdc(&oa);
        if (sdc) ReleaseDC(NULL, sdc);
        CHECK(st == 0 && oa.hAdapter != 0, "D3DKMTOpenAdapterFromHdc st=0x%lx ad=%u", (long)st, oa.hAdapter);
        if (st == 0 && oa.hAdapter) {
            struct { HANDLE hProc; UINT hAd; UINT grp; UINT64 budget, usage, resv, avail; UINT idx; } qv;
            memset(&qv, 0, sizeof qv);
            qv.hAd = oa.hAdapter;
            XMM_CHECK("D3DKMTQueryVideoMemoryInfo", st = pQvm(&qv));
            CHECK(st == 0 && qv.budget > 0, "D3DKMTQueryVideoMemoryInfo st=0x%lx budget=%llu", (long)st, (unsigned long long)qv.budget);

            if (pCheckVidPn) {
                struct { UINT hAd; UINT src; } cv = { oa.hAdapter, 0 };
                XMM_CHECK("D3DKMTCheckVidPnExclusiveOwnership", st = pCheckVidPn(&cv));
                CHECK(st == 0, "CheckVidPn st=0x%lx", (long)st);
            }

            struct { union { UINT hAd; void *pAd; } u; UINT flags; UINT hDev; void *cmd; UINT cmdsz; void *al; UINT alsz; void *pl; UINT plsz; } cd;
            memset(&cd, 0, sizeof cd);
            cd.u.hAd = oa.hAdapter;
            XMM_CHECK("D3DKMTCreateDevice", st = pCreateDev(&cd));
            CHECK(st == 0 && cd.hDev != 0, "D3DKMTCreateDevice st=0x%lx dev=%u", (long)st, cd.hDev);
            if (st == 0 && cd.hDev) {
                struct { UINT hDev; UINT prio; UINT hPq; UINT hSync; void *va; UINT idx; } pq;
                memset(&pq, 0, sizeof pq);
                pq.hDev = cd.hDev;
                XMM_CHECK("D3DKMTCreatePagingQueue", st = pCreatePq(&pq));
                CHECK(st == 0 && pq.hPq != 0 && pq.hSync != 0, "D3DKMTCreatePagingQueue st=0x%lx", (long)st);
                if (st == 0 && pq.hPq) {
                    XMM_CHECK("D3DKMTDestroyPagingQueue", st = pDestroyPq(&pq.hPq));
                    CHECK(st == 0, "D3DKMTDestroyPagingQueue st=0x%lx", (long)st);
                }
                pDestroyDev(&cd.hDev);
            }
            pCloseAd(&oa.hAdapter);
        }
    }

    /* loader_api: GetModuleHandleW/A, GetModuleFileNameW/A, LdrFindResource_U / LdrFindResourceDirectory_U */
    HMODULE hk32 = NULL, hmain = NULL;
    XMM_CHECK("GetModuleHandleW", hk32 = GetModuleHandleW(L"kernel32.dll"));
    XMM_CHECK("GetModuleHandleA", hmain = GetModuleHandleA("kernel32.dll"));
    CHECK(hk32 != NULL && hk32 == hmain, "GetModuleHandleW/A");
    WCHAR fnw[512]; char fna[512];
    DWORD nw = 0, na = 0;
    XMM_CHECK("GetModuleFileNameW", nw = GetModuleFileNameW(NULL, fnw, 512));
    XMM_CHECK("GetModuleFileNameA", na = GetModuleFileNameA(NULL, fna, 512));
    CHECK(nw > 0 && na > 0, "GetModuleFileName W=%lu A=%lu", (unsigned long)nw, (unsigned long)na);

    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef struct { ULONG_PTR Type, Name; ULONG Lang; } LDR_RES_INFO;
    typedef LONG (WINAPI *ldr_fr_t)(HMODULE, const LDR_RES_INFO *, ULONG, void **);
    ldr_fr_t pLdrFindRes = (ldr_fr_t)(void *)GetProcAddress(hnt, "LdrFindResource_U");
    ldr_fr_t pLdrFindDir = (ldr_fr_t)(void *)GetProcAddress(hnt, "LdrFindResourceDirectory_U");
    if (pLdrFindRes && pLdrFindDir) {
        LDR_RES_INFO ri = { 24, 1, 0 };
        void *out = NULL;
        LONG st = 0;
        XMM_CHECK("LdrFindResource_U", st = pLdrFindRes(GetModuleHandleW(NULL), &ri, 3, &out));
        CHECK(st == 0 || (ULONG)st >= 0xC0000000u, "LdrFindResource_U st=0x%lx", (long)st);
        XMM_CHECK("LdrFindResourceDirectory_U", st = pLdrFindDir(GetModuleHandleW(NULL), &ri, 1, &out));
        CHECK(st == 0 || (ULONG)st >= 0xC0000000u, "LdrFindResourceDirectory_U st=0x%lx", (long)st);
    }

    /* kernel32_heap: overflow LFH magazine on process + private heap (lfh_free_slow_sysv + lfh_free_slow_ms) */
    HANDLE pheap = GetProcessHeap();
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(pheap && priv, "GetProcessHeap + HeapCreate");
    if (pheap && priv) {
        void *ptrs[300];
        for (int i = 0; i < 300; i++) ptrs[i] = HeapAlloc(pheap, 0, 64);
        for (int i = 0; i < 300; i++) {
            BOOL ok = FALSE;
            if (i == 299) XMM_CHECK("HeapFree(process slow)", ok = HeapFree(pheap, 0, ptrs[i]));
            else ok = HeapFree(pheap, 0, ptrs[i]);
            CHECK(ok, "HeapFree process #%d", i);
        }
        for (int i = 0; i < 300; i++) ptrs[i] = HeapAlloc(priv, 0, 64);
        for (int i = 0; i < 300; i++) {
            BOOL ok = FALSE;
            if (i == 299) XMM_CHECK("HeapFree(private slow)", ok = HeapFree(priv, 0, ptrs[i]));
            else ok = HeapFree(priv, 0, ptrs[i]);
            CHECK(ok, "HeapFree private #%d", i);
        }
        void *rp = HeapAlloc(pheap, 0, 64);
        void *rp2 = HeapReAlloc(pheap, 0, rp, 512);
        CHECK(rp2 != NULL && HeapFree(pheap, 0, rp2), "HeapReAlloc+Free");
        HeapDestroy(priv);
    }

    /* atom: GlobalAddAtomW/A, AddAtomW/A, DeleteAtom, Rtl*AtomTable, NtAddAtom */
    ATOM ga = 0, la = 0;
    XMM_CHECK("GlobalAddAtomW", ga = GlobalAddAtomW(L"H79Perf1GlobalAtom"));
    CHECK(ga >= 0xC000 && GlobalFindAtomW(L"H79Perf1GlobalAtom") == ga, "GlobalAdd/FindAtomW");
    GlobalDeleteAtom(ga);
    XMM_CHECK("AddAtomW", la = AddAtomW(L"H79Perf1LocalAtom"));
    CHECK(la >= 0xC000 && FindAtomW(L"H79Perf1LocalAtom") == la, "Add/FindAtomW");
    XMM_CHECK("DeleteAtom", DeleteAtom(la));
    CHECK(DeleteAtom(123) == 0, "DeleteAtom(int)");

    typedef LONG (WINAPI *rtl_cat_t)(ULONG, void **);
    typedef LONG (WINAPI *rtl_add_t)(void *, LPCWSTR, ATOM *);
    typedef LONG (WINAPI *rtl_del_t)(void *, ATOM);
    typedef LONG (WINAPI *rtl_des_t)(void *);
    typedef LONG (WINAPI *nt_add_t)(LPCWSTR, ULONG, ATOM *);
    rtl_cat_t pRtlCreate = (rtl_cat_t)(void *)GetProcAddress(hnt, "RtlCreateAtomTable");
    rtl_add_t pRtlAdd = (rtl_add_t)(void *)GetProcAddress(hnt, "RtlAddAtomToAtomTable");
    rtl_add_t pRtlLook = (rtl_add_t)(void *)GetProcAddress(hnt, "RtlLookupAtomInAtomTable");
    rtl_del_t pRtlDel = (rtl_del_t)(void *)GetProcAddress(hnt, "RtlDeleteAtomFromAtomTable");
    rtl_des_t pRtlDest = (rtl_des_t)(void *)GetProcAddress(hnt, "RtlDestroyAtomTable");
    nt_add_t pNtAdd = (nt_add_t)(void *)GetProcAddress(hnt, "NtAddAtom");
    if (pRtlCreate && pRtlAdd && pRtlLook && pRtlDel && pRtlDest) {
        void *tab = NULL;
        ATOM a1 = 0, a2 = 0;
        CHECK(pRtlCreate(37, &tab) == 0 && tab != NULL, "RtlCreateAtomTable");
        if (tab) {
            LONG st = 0;
            XMM_CHECK("RtlAddAtomToAtomTable", st = pRtlAdd(tab, L"H79RtlAtom", &a1));
            CHECK(st == 0 && a1 >= 0xC000, "RtlAddAtom st=0x%lx a=%u", (long)st, a1);
            XMM_CHECK("RtlLookupAtomInAtomTable", st = pRtlLook(tab, L"H79RtlAtom", &a2));
            CHECK(st == 0 && a2 == a1, "RtlLookupAtom st=0x%lx", (long)st);
            XMM_CHECK("RtlDeleteAtomFromAtomTable", st = pRtlDel(tab, a1));
            CHECK(st == 0, "RtlDeleteAtom st=0x%lx", (long)st);
            CHECK(pRtlDest(tab) == 0, "RtlDestroyAtomTable");
        }
    }
    if (pNtAdd) {
        ATOM na1 = 0;
        LONG st = 0;
        const WCHAR *s = L"H79NtAtom";
        XMM_CHECK("NtAddAtom", st = pNtAdd(s, (ULONG)(wcslen(s) * sizeof(WCHAR)), &na1));
        CHECK(st == 0 && na1 >= 0xC000, "NtAddAtom st=0x%lx a=%u", (long)st, na1);
        GlobalDeleteAtom(na1);
    }
}

/* =========================================================================
 * 5. H79-PRF-08: src/seh.cpp KiUserCallbackDispatcher
 * ========================================================================= */
static volatile ULONG g_kcb_seen_len = 0;
static LONG WINAPI test_kcb_fn(void *args, ULONG len)
{
    g_kcb_seen_len = len;
    if (args) *(DWORD *)args = 0x12345678u;
    return 0x00001440;
}

static void test_h79_prf08_kcb(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *kcb_disp_t)(ULONG, void *, ULONG);
    kcb_disp_t pDisp = (kcb_disp_t)(void *)GetProcAddress(hnt, "KiUserCallbackDispatcher");
    CHECK(pDisp != NULL, "GetProcAddress(KiUserCallbackDispatcher)");
    if (!pDisp) return;

    BYTE *peb = NULL;
#ifdef __x86_64__
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    size_t kcb_off = 0x58;
#else
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    size_t kcb_off = 0x2C;
#endif
    CHECK(peb != NULL, "PEB non-NULL");
    if (!peb) return;

    void **kcb_slot = (void **)(peb + kcb_off);
    void *orig_tbl = *kcb_slot;

    void *my_tbl[4] = { (void *)test_kcb_fn, NULL, NULL, NULL };
    *kcb_slot = (void *)my_tbl;

    DWORD out_val = 0;
    LONG st = 0;
    XMM_CHECK("KiUserCallbackDispatcher(valid)", st = pDisp(0, &out_val, 42));
    CHECK(st == 0x00001440 && out_val == 0x12345678u && g_kcb_seen_len == 42,
          "KCB valid st=0x%lx out=0x%lx len=%lu", (long)st, (unsigned long)out_val, (unsigned long)g_kcb_seen_len);

    XMM_CHECK("KiUserCallbackDispatcher(null slot)", st = pDisp(1, NULL, 0));
    CHECK(st == (LONG)0xC000000D, "KCB null slot st=0x%lx", (long)st);

    /* Unmapped table pointer -> STATUS_ACCESS_VIOLATION (0xC0000005) */
    *kcb_slot = (void *)(uintptr_t)0x1000;
    XMM_CHECK("KiUserCallbackDispatcher(unmapped)", st = pDisp(0, NULL, 0));
    CHECK(st == (LONG)0xC0000005, "KCB unmapped st=0x%lx", (long)st);

    *kcb_slot = orig_tbl;
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return 1;

    test_h79_prf01_sync();
    test_h79_d3d10(ro_page);
    test_h79_d2d1(ro_page);
    test_h79_prf03_gdi_user_kmt_loader_heap_atom();
    test_h79_prf08_kcb();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) {
        printf("TEST_H79_P1_PERF1_1440 OK\n");
        return 0;
    }
    return 1;
}
