/*
 * Regression tests for Hunt-17 Gaming P1 findings:
 *   H17A-1 (src/wayland_popup.cpp): max_send_locked / max_sync_done !ww->fullscreen gate (no xdg_toplevel.set_maximized on fullscreen)
 *   H17B-2 (src/d3dkmt.cpp): multi-object monitored fence wait suspend/terminate safety
 *   H17B-8 (src/d3dkmt.cpp): D3DKMTAcquireKeyedMutex / D3DKMTAcquireKeyedMutex2 post-wait fault-safe writes (tt_poke_copy)
 *   H17D-2 (src/xusb.cpp): at_end=true sync_undo PlainLock + deferred tt_object_release under TerminateThread + contention
 *   H17D-3 (src/user32_hooks.cpp): at_end=true on_hook PlainLock under TerminateThread + longjmp unwind
 *   H17B-1 (src/user32_xproc.cpp, src/xwindow.cpp): at_end=true on_fd PlainLock (tt_xm_release_plain) under TerminateThread + longjmp
 *   H17D-4 (src/user32_input.cpp): tt_SetPhysicalCursorPos restores thread_dpi_ctx before WM_NCHITTEST / survives longjmp
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setupapi.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)e_); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    HANDLE h;
    HANDLE done;
    DWORD prev;
} SuspCheck;

static DWORD WINAPI susp_helper(void *p)
{
    SuspCheck *sc = (SuspCheck *)p;
    sc->prev = SuspendThread(sc->h);
    if (sc->prev != (DWORD)-1) ResumeThread(sc->h);
    SetEvent(sc->done);
    return 0;
}

static void check_thread_suspendable(HANDLE thr, const char *label)
{
    SuspCheck sc = { thr, CreateEventA(NULL, TRUE, FALSE, NULL), (DWORD)-1 };
    HANDLE h = CreateThread(NULL, 0, susp_helper, &sc, 0, NULL);
    DWORD w = WaitForSingleObject(sc.done, 1500);
    CHECK(w == WAIT_OBJECT_0 && sc.prev != (DWORD)-1,
          "%s: thread not suspendable (wait=%lu prev=%lu)",
          label, (unsigned long)w, (unsigned long)sc.prev);
    if (w == WAIT_OBJECT_0) WaitForSingleObject(h, 1500);
    CloseHandle(h);
    CloseHandle(sc.done);
}

/* ============================================================================
 * 1. H17B-8 & H17B-2: D3DKMT keyed mutex post-wait writes & multi-fence wait
 * ============================================================================ */
typedef LONG NTSTATUS_;
#define ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define ST_ACCESS_VIOLATION  ((NTSTATUS_)0xC0000005)

typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;

typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_;

typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2_ Info;
    UINT hSyncObject;
} KMT_CREATESYNC2_;

typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_;

typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU_;

typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_;

typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATE_KM2_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
} KMT_ACQUIRE_KM1_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_ACQUIRE_KM2_;

typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_RELEASE_KM2_;

typedef struct { UINT hKeyedMutex; } KMT_DESTROY_KM_;

static UINT kmt_open_adapter(HMODULE gdi)
{
    kmt_fn pEnum2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    if (!pEnum2) return 0;
    KMT_ENUMADAPTERS2_ e2;
    memset(&e2, 0, sizeof e2);
    if (pEnum2(&e2) != ST_SUCCESS || e2.NumAdapters == 0) return 0;
    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(e2.NumAdapters, sizeof *infos);
    if (!infos) return 0;
    e2.pAdapters = infos;
    UINT ha = 0;
    if (pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters > 0) {
        ha = infos[0].hAdapter;
        kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        for (ULONG i = 1; i < e2.NumAdapters; i++) {
            KMT_CLOSEADAPTER_ ca = { infos[i].hAdapter };
            if (pClose) pClose(&ca);
        }
    }
    free(infos);
    return ha;
}

typedef struct {
    kmt_fn fn;
    void *arg;
    HANDLE ev_start;
    NTSTATUS_ st;
} KmtWorkerArg;

static DWORD WINAPI kmt_call_worker(void *p)
{
    KmtWorkerArg *a = (KmtWorkerArg *)p;
    SetEvent(a->ev_start);
    a->st = a->fn(a->arg);
    return 0;
}

static void test_d3dkmt(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (!gdi) gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32.dll load");
    if (!gdi) return;

    UINT ha = kmt_open_adapter(gdi);
    CHECK(ha != 0, "kmt_open_adapter");
    if (!ha) return;

    kmt_fn pCreateDev  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateSync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync= (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pSignalCpu  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu    = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pCreateKm2  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    kmt_fn pAcqKm1     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex");
    kmt_fn pAcqKm2     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex2");
    kmt_fn pRelKm2     = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTReleaseKeyedMutex2");
    kmt_fn pDestroyKm  = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ha;
    CHECK(pCreateDev && pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");

    /* --- H17B-2: Multi-object monitored fence wait SuspendThread + TerminateThread --- */
    if (cd.hDevice && pCreateSync && pDestroySync && pSignalCpu && pWaitCpu) {
        KMT_CREATESYNC2_ s1, s2;
        memset(&s1, 0, sizeof s1);
        memset(&s2, 0, sizeof s2);
        s1.hDevice = cd.hDevice; s1.Info.Type = 5 /* MONITORED_FENCE */;
        s2.hDevice = cd.hDevice; s2.Info.Type = 5 /* MONITORED_FENCE */;
        CHECK(pCreateSync(&s1) == ST_SUCCESS && s1.hSyncObject != 0, "CreateSync f1");
        CHECK(pCreateSync(&s2) == ST_SUCCESS && s2.hSyncObject != 0, "CreateSync f2");
        if (s1.hSyncObject && s2.hSyncObject) {
            UINT hs[2] = { s1.hSyncObject, s2.hSyncObject };
            UINT64 vs1[2] = { 1, 1 };
            KMT_WAIT_CPU_ w1 = { cd.hDevice, 2, hs, vs1, NULL, 0 };
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            KmtWorkerArg wa = { pWaitCpu, &w1, ev, -1 };
            HANDLE th = CreateThread(NULL, 0, kmt_call_worker, &wa, 0, NULL);
            CHECK(th != NULL, "CreateThread multi-fence");
            if (th) {
                WaitForSingleObject(ev, 2000);
                Sleep(40);
                check_thread_suspendable(th, "H17B-2 multi-fence SuspendThread");
                KMT_SIGNAL_CPU_ sig = { cd.hDevice, 2, hs, vs1, 0 };
                CHECK(pSignalCpu(&sig) == ST_SUCCESS, "SignalCpu (1,1)");
                DWORD wr = WaitForSingleObject(th, 2000);
                CHECK(wr == WAIT_OBJECT_0 && wa.st == ST_SUCCESS,
                      "H17B-2 multi-fence wait wr=%lu st=0x%08lX", (unsigned long)wr, (unsigned long)wa.st);
                CloseHandle(th);
            }
            CloseHandle(ev);

            UINT64 vs2[2] = { 2, 2 };
            KMT_WAIT_CPU_ w2 = { cd.hDevice, 2, hs, vs2, NULL, 0 };
            HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
            KmtWorkerArg wa2 = { pWaitCpu, &w2, ev2, -1 };
            HANDLE th2 = CreateThread(NULL, 0, kmt_call_worker, &wa2, 0, NULL);
            CHECK(th2 != NULL, "CreateThread multi-fence term");
            if (th2) {
                WaitForSingleObject(ev2, 2000);
                Sleep(40);
                CHECK(TerminateThread(th2, 0x55), "H17B-2 TerminateThread multi-fence");
                DWORD wr = WaitForSingleObject(th2, 2000);
                CHECK(wr == WAIT_OBJECT_0, "H17B-2 terminated multi-fence waiter hung");
                CloseHandle(th2);
            }
            CloseHandle(ev2);

            KMT_DESTROYSYNC_ d1 = { s1.hSyncObject }, d2 = { s2.hSyncObject };
            pDestroySync(&d1);
            pDestroySync(&d2);
        }
    }

    /* --- H17B-8a: AcquireKeyedMutex2 post-wait raw memcpy to priv_buf --- */
    if (pCreateKm2 && pAcqKm2 && pRelKm2 && pDestroyKm) {
        BYTE init_priv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        KMT_CREATE_KM2_ ckm;
        memset(&ckm, 0, sizeof ckm);
        ckm.InitialValue = 0;
        ckm.pPrivateRuntimeData = init_priv;
        ckm.PrivateRuntimeDataSize = sizeof init_priv;
        CHECK(pCreateKm2(&ckm) == ST_SUCCESS && ckm.hKeyedMutex != 0, "CreateKeyedMutex2 (8a)");
        if (ckm.hKeyedMutex) {
            LONGLONG to = -50000000LL; /* 5s */
            KMT_ACQUIRE_KM2_ a0;
            memset(&a0, 0, sizeof a0);
            a0.hKeyedMutex = ckm.hKeyedMutex;
            a0.Key = 0;
            a0.pTimeout = &to;
            CHECK(pAcqKm2(&a0) == ST_SUCCESS, "AcquireKeyedMutex2 initial key 0");

            void *priv_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(priv_page != NULL, "VirtualAlloc priv_page");
            if (priv_page) {
                KMT_ACQUIRE_KM2_ a1;
                memset(&a1, 0, sizeof a1);
                a1.hKeyedMutex = ckm.hKeyedMutex;
                a1.Key = 1;
                a1.pTimeout = &to;
                a1.pPrivateRuntimeData = priv_page;
                a1.PrivateRuntimeDataSize = sizeof init_priv;

                HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                KmtWorkerArg wa = { pAcqKm2, &a1, ev, 0 };
                HANDLE th = CreateThread(NULL, 0, kmt_call_worker, &wa, 0, NULL);
                CHECK(th != NULL, "CreateThread 8a");
                if (th) {
                    WaitForSingleObject(ev, 2000);
                    Sleep(40);
                    DWORD oldp = 0;
                    CHECK(VirtualProtect(priv_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect priv_page RO");
                    BYTE rel_priv[16] = { 0xAA, 0xBB, 0xCC, 0xDD };
                    KMT_RELEASE_KM2_ r1 = { ckm.hKeyedMutex, 1, 77, rel_priv, sizeof rel_priv };
                    CHECK(pRelKm2(&r1) == ST_SUCCESS, "ReleaseKeyedMutex2 key 1 (8a)");
                    DWORD wr = WaitForSingleObject(th, 2000);
                    CHECK(wr == WAIT_OBJECT_0, "H17B-8a worker timed out");
                    CHECK(wa.st == ST_ACCESS_VIOLATION, "H17B-8a expected STATUS_ACCESS_VIOLATION, got 0x%08lX", (unsigned long)wa.st);
                    CloseHandle(th);
                }
                CloseHandle(ev);
                VirtualFree(priv_page, 0, MEM_RELEASE);
            }
            KMT_DESTROY_KM_ dk = { ckm.hKeyedMutex };
            pDestroyKm(&dk);
        }
    }

    /* --- H17B-8b: AcquireKeyedMutex2 post-wait raw memcpy to *p --- */
    if (pCreateKm2 && pAcqKm2 && pRelKm2 && pDestroyKm) {
        KMT_CREATE_KM2_ ckm;
        memset(&ckm, 0, sizeof ckm);
        ckm.InitialValue = 0;
        CHECK(pCreateKm2(&ckm) == ST_SUCCESS && ckm.hKeyedMutex != 0, "CreateKeyedMutex2 (8b)");
        if (ckm.hKeyedMutex) {
            LONGLONG to = -50000000LL;
            KMT_ACQUIRE_KM2_ a0;
            memset(&a0, 0, sizeof a0);
            a0.hKeyedMutex = ckm.hKeyedMutex;
            a0.Key = 0;
            a0.pTimeout = &to;
            CHECK(pAcqKm2(&a0) == ST_SUCCESS, "AcquireKeyedMutex2 initial key 0 (8b)");

            KMT_ACQUIRE_KM2_ *p_page = (KMT_ACQUIRE_KM2_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(p_page != NULL, "VirtualAlloc p_page (8b)");
            if (p_page) {
                memset(p_page, 0, sizeof *p_page);
                p_page->hKeyedMutex = ckm.hKeyedMutex;
                p_page->Key = 1;
                p_page->pTimeout = &to;
                HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                KmtWorkerArg wa = { pAcqKm2, p_page, ev, 0 };
                HANDLE th = CreateThread(NULL, 0, kmt_call_worker, &wa, 0, NULL);
                CHECK(th != NULL, "CreateThread 8b");
                if (th) {
                    WaitForSingleObject(ev, 2000);
                    Sleep(40);
                    DWORD oldp = 0;
                    CHECK(VirtualProtect(p_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect p_page RO (8b)");
                    KMT_RELEASE_KM2_ r1 = { ckm.hKeyedMutex, 1, 88, NULL, 0 };
                    CHECK(pRelKm2(&r1) == ST_SUCCESS, "ReleaseKeyedMutex2 key 1 (8b)");
                    DWORD wr = WaitForSingleObject(th, 2000);
                    CHECK(wr == WAIT_OBJECT_0, "H17B-8b worker timed out");
                    CHECK(wa.st == ST_ACCESS_VIOLATION, "H17B-8b expected STATUS_ACCESS_VIOLATION, got 0x%08lX", (unsigned long)wa.st);
                    CloseHandle(th);
                }
                CloseHandle(ev);
                VirtualFree(p_page, 0, MEM_RELEASE);
            }
            KMT_DESTROY_KM_ dk = { ckm.hKeyedMutex };
            pDestroyKm(&dk);
        }
    }

    /* --- H17B-8c: AcquireKeyedMutex (v1) post-wait raw memcpy to *p --- */
    if (pCreateKm2 && pAcqKm1 && pRelKm2 && pDestroyKm) {
        KMT_CREATE_KM2_ ckm;
        memset(&ckm, 0, sizeof ckm);
        ckm.InitialValue = 0;
        CHECK(pCreateKm2(&ckm) == ST_SUCCESS && ckm.hKeyedMutex != 0, "CreateKeyedMutex2 (8c)");
        if (ckm.hKeyedMutex) {
            LONGLONG to = -50000000LL;
            KMT_ACQUIRE_KM1_ a0 = { ckm.hKeyedMutex, 0, &to, 0 };
            CHECK(pAcqKm1(&a0) == ST_SUCCESS, "AcquireKeyedMutex initial key 0 (8c)");

            KMT_ACQUIRE_KM1_ *p_page = (KMT_ACQUIRE_KM1_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(p_page != NULL, "VirtualAlloc p_page (8c)");
            if (p_page) {
                memset(p_page, 0, sizeof *p_page);
                p_page->hKeyedMutex = ckm.hKeyedMutex;
                p_page->Key = 1;
                p_page->pTimeout = &to;
                HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                KmtWorkerArg wa = { pAcqKm1, p_page, ev, 0 };
                HANDLE th = CreateThread(NULL, 0, kmt_call_worker, &wa, 0, NULL);
                CHECK(th != NULL, "CreateThread 8c");
                if (th) {
                    WaitForSingleObject(ev, 2000);
                    Sleep(40);
                    DWORD oldp = 0;
                    CHECK(VirtualProtect(p_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect p_page RO (8c)");
                    KMT_RELEASE_KM2_ r1 = { ckm.hKeyedMutex, 1, 99, NULL, 0 };
                    CHECK(pRelKm2(&r1) == ST_SUCCESS, "ReleaseKeyedMutex2 key 1 (8c)");
                    DWORD wr = WaitForSingleObject(th, 2000);
                    CHECK(wr == WAIT_OBJECT_0, "H17B-8c worker timed out");
                    CHECK(wa.st == ST_ACCESS_VIOLATION, "H17B-8c expected STATUS_ACCESS_VIOLATION, got 0x%08lX", (unsigned long)wa.st);
                    CloseHandle(th);
                }
                CloseHandle(ev);
                VirtualFree(p_page, 0, MEM_RELEASE);
            }
            KMT_DESTROY_KM_ dk = { ckm.hKeyedMutex };
            pDestroyKm(&dk);
        }
    }

    if (cd.hDevice && pDestroyDev) { KMT_DESTROYDEVICE_ dd = { cd.hDevice }; pDestroyDev(&dd); }
    if (pCloseAd) { KMT_CLOSEADAPTER_ ca = { ha }; pCloseAd(&ca); }
}

/* ============================================================================
 * 2. H17D-4: tt_SetPhysicalCursorPos clobbering thread_dpi_ctx across WM_NCHITTEST
 * ============================================================================ */
typedef HANDLE (WINAPI *PFN_SetThreadDpiAwarenessContext)(HANDLE);
typedef HANDLE (WINAPI *PFN_GetThreadDpiAwarenessContext)(void);
typedef BOOL   (WINAPI *PFN_AreDpiAwarenessContextsEqual)(HANDLE, HANDLE);

static PFN_GetThreadDpiAwarenessContext g_pGetDpiCtx;
static PFN_AreDpiAwarenessContextsEqual g_pAreDpiEq;
static int g_nchittest_seen;
static int g_nchittest_dpi_ok;
static int g_nchittest_do_jmp;
static jmp_buf g_nchittest_jb;

static LRESULT CALLBACK dpi_child_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST) {
        g_nchittest_seen++;
        if (g_pGetDpiCtx && g_pAreDpiEq) {
            HANDLE cur = g_pGetDpiCtx();
            if (g_pAreDpiEq(cur, (HANDLE)(intptr_t)-2 /* DPI_AWARENESS_CONTEXT_SYSTEM_AWARE */))
                g_nchittest_dpi_ok++;
        }
        if (g_nchittest_do_jmp) {
            g_nchittest_do_jmp = 0;
            longjmp(g_nchittest_jb, 1);
        }
        return HTCLIENT;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_set_physical_cursor_dpi(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    PFN_SetThreadDpiAwarenessContext pSetDpi = (PFN_SetThreadDpiAwarenessContext)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    g_pGetDpiCtx = (PFN_GetThreadDpiAwarenessContext)(void *)GetProcAddress(u32, "GetThreadDpiAwarenessContext");
    g_pAreDpiEq  = (PFN_AreDpiAwarenessContextsEqual)(void *)GetProcAddress(u32, "AreDpiAwarenessContextsEqual");
    CHECK(pSetDpi && g_pGetDpiCtx && g_pAreDpiEq, "DPI context APIs missing");
    if (!pSetDpi || !g_pGetDpiCtx || !g_pAreDpiEq) return;

    HANDLE sys_ctx = (HANDLE)(intptr_t)-2; /* DPI_AWARENESS_CONTEXT_SYSTEM_AWARE */
    HANDLE prev_ctx = pSetDpi(sys_ctx);
    CHECK(prev_ctx != NULL, "SetThreadDpiAwarenessContext(SYSTEM_AWARE)");
    CHECK(g_pAreDpiEq(g_pGetDpiCtx(), sys_ctx), "initial thread DPI ctx not SYSTEM_AWARE");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H17D4Top";
    RegisterClassW(&wc);

    wc.lpfnWndProc = dpi_child_wndproc;
    wc.lpszClassName = L"H17D4Child";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, L"H17D4Top", L"top", WS_POPUP | WS_VISIBLE,
                               100, 100, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(top != NULL, "CreateWindowExW H17D4Top");
    HWND ch = CreateWindowExW(0, L"H17D4Child", L"child", WS_CHILD | WS_VISIBLE,
                              0, 0, 200, 200, top, NULL, wc.hInstance, NULL);
    CHECK(ch != NULL, "CreateWindowExW H17D4Child");

    /* Move cursor outside first, then onto child so cursor_moved -> WM_NCHITTEST fires */
    SetPhysicalCursorPos(10, 10);
    g_nchittest_seen = 0;
    g_nchittest_dpi_ok = 0;
    g_nchittest_do_jmp = 0;
    CHECK(SetPhysicalCursorPos(150, 150), "SetPhysicalCursorPos(150,150)");
    CHECK(g_nchittest_seen > 0, "H17D-4: WM_NCHITTEST did not fire during SetPhysicalCursorPos");
    CHECK(g_nchittest_dpi_ok == g_nchittest_seen,
          "H17D-4a: thread_dpi_ctx clobbered inside WM_NCHITTEST (ok=%d seen=%d)",
          g_nchittest_dpi_ok, g_nchittest_seen);
    CHECK(g_pAreDpiEq(g_pGetDpiCtx(), sys_ctx), "H17D-4a: thread_dpi_ctx not restored after return");

    /* Now longjmp out of WM_NCHITTEST and verify thread_dpi_ctx is preserved */
    g_nchittest_do_jmp = 1;
    if (setjmp(g_nchittest_jb) == 0) {
        SetPhysicalCursorPos(160, 160);
        CHECK(0, "H17D-4b: expected longjmp out of WM_NCHITTEST");
    }
    CHECK(g_pAreDpiEq(g_pGetDpiCtx(), sys_ctx),
          "H17D-4b: thread_dpi_ctx permanently corrupted after longjmp out of WM_NCHITTEST");

    if (ch) DestroyWindow(ch);
    if (top) DestroyWindow(top);
    pSetDpi(prev_ctx);
}

/* ============================================================================
 * 3. H17D-3: user32_hooks.cpp at_end=true on_hook PlainLock
 * ============================================================================ */
static HANDLE g_ll_ready;
static HANDLE g_ll_stop;
static HHOOK g_ll_hook;

static LRESULT CALLBACK ll_kb_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static DWORD WINAPI ll_owner_thread(void *p)
{
    (void)p;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE); /* create queue, intentionally do NOT pump */
    g_ll_hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kb_proc, GetModuleHandleW(NULL), 0);
    SetEvent(g_ll_ready);
    WaitForSingleObject(g_ll_stop, 3000);
    if (g_ll_hook) { UnhookWindowsHookEx(g_ll_hook); g_ll_hook = NULL; }
    return 0;
}

static HANDLE g_si_entered;
static DWORD WINAPI send_input_worker(void *p)
{
    (void)p;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    INPUT in;
    memset(&in, 0, sizeof in);
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = VK_F24;
    SetEvent(g_si_entered);
    SendInput(1, &in, sizeof in);
    return 0;
}

static volatile LONG g_hook_churn_stop;
static LRESULT CALLBACK dummy_cbt_proc(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }
static DWORD WINAPI hook_churn_worker(void *p)
{
    (void)p;
    DWORD tid = GetCurrentThreadId();
    while (!InterlockedCompareExchange(&g_hook_churn_stop, 0, 0)) {
        HHOOK h = SetWindowsHookExW(WH_CBT, dummy_cbt_proc, NULL, tid);
        if (h) UnhookWindowsHookEx(h);
    }
    return 0;
}

static void test_user32_hooks_at_end(HANDLE self_thr)
{
    g_ll_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ll_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_si_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_hook_churn_stop = 0;

    HANDLE owner = CreateThread(NULL, 0, ll_owner_thread, NULL, 0, NULL);
    CHECK(owner != NULL && WaitForSingleObject(g_ll_ready, 2000) == WAIT_OBJECT_0 && g_ll_hook != NULL,
          "H17D-3: LL hook owner setup");
    HANDLE churn = CreateThread(NULL, 0, hook_churn_worker, NULL, 0, NULL);

    for (int i = 0; i < 3; i++) {
        ResetEvent(g_si_entered);
        HANDLE w = CreateThread(NULL, 0, send_input_worker, NULL, 0, NULL);
        CHECK(w != NULL, "H17D-3: CreateThread send_input_worker %d", i);
        if (w) {
            WaitForSingleObject(g_si_entered, 1500);
            Sleep(25);
            CHECK(TerminateThread(w, 0x33), "H17D-3: TerminateThread send_input_worker %d", i);
            CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "H17D-3: worker %d wait", i);
            CloseHandle(w);
        }
    }

    InterlockedExchange(&g_hook_churn_stop, 1);
    if (churn) { WaitForSingleObject(churn, 2000); CloseHandle(churn); }
    SetEvent(g_ll_stop);
    if (owner) { WaitForSingleObject(owner, 2000); CloseHandle(owner); }
    CloseHandle(g_ll_ready);
    CloseHandle(g_ll_stop);
    CloseHandle(g_si_entered);
    check_thread_suspendable(self_thr, "H17D-3 after LL hook terminate");
}

/* ============================================================================
 * 4. H17B-1: user32_xproc.cpp at_end=true on_fd -> tt_xm_release_plain
 * ============================================================================ */
static HWND g_xproc_target;
static HANDLE g_xproc_started;
static DWORD WINAPI xproc_send_worker(void *p)
{
    (void)p;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(g_xproc_started);
    SendMessageW(g_xproc_target, WM_USER + 1, 0, 0);
    return 0;
}

static LRESULT CALLBACK xproc_child_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_USER + 1) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, "H17B1_XPROC_RELEASE");
        if (ev) {
            WaitForSingleObject(ev, 2000);
            CloseHandle(ev);
        }
        return 0x1234;
    }
    if (m == WM_USER + 2) return 0x5678;
    if (m == WM_USER + 3) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_child(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = xproc_child_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H17B1ChildCls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"H17B1ChildCls", L"H17B1_XPROC_WIN", WS_OVERLAPPEDWINDOW,
                             0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    if (!h) return 2;
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, "H17B1_XPROC_READY");
    if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(h);
    return 0;
}

static void test_xproc_at_end(HANDLE self_thr)
{
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, "H17B1_XPROC_READY");
    HANDLE ev_rel   = CreateEventA(NULL, TRUE, FALSE, "H17B1_XPROC_RELEASE");
    CHECK(ev_ready && ev_rel, "H17B-1: create events");
    if (!ev_ready || !ev_rel) return;

    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child-xproc", exe);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H17B-1: CreateProcessW child-xproc");
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 3000) == WAIT_OBJECT_0, "H17B-1: child ready timeout");
        HWND target = FindWindowW(L"H17B1ChildCls", L"H17B1_XPROC_WIN");
        CHECK(target != NULL, "H17B-1: FindWindowW child");
        if (target) {
            g_xproc_target = target;
            g_xproc_started = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE w = CreateThread(NULL, 0, xproc_send_worker, NULL, 0, NULL);
            CHECK(w != NULL, "H17B-1: CreateThread xproc_send_worker");
            if (w) {
                WaitForSingleObject(g_xproc_started, 2000);
                Sleep(40);
                CHECK(TerminateThread(w, 0x44), "H17B-1: TerminateThread xproc_send_worker");
                CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "H17B-1: terminated xproc worker hung");
                CloseHandle(w);
            }
            CloseHandle(g_xproc_started);
            SetEvent(ev_rel);
            /* Verify xproc channel still works cleanly after at_end release */
            LRESULT r = SendMessageW(target, WM_USER + 2, 0, 0);
            CHECK(r == 0x5678, "H17B-1: post-terminate SendMessageW got 0x%lx", (unsigned long)r);
            PostMessageW(target, WM_USER + 3, 0, 0);
        } else {
            SetEvent(ev_rel);
        }
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_rel);
    check_thread_suspendable(self_thr, "H17B-1 after xproc terminate");
}

/* ============================================================================
 * 5. H17D-2: xusb.cpp at_end=true sync_undo PlainLock + deferred tt_object_release
 * ============================================================================ */
static const GUID T_GUID_DEVINTERFACE_XUSB = {
    0xec87f1e3u, 0xc13bu, 0x4100u, { 0xb5, 0xf7, 0x8b, 0x84, 0xd5, 0x42, 0x60, 0xcb }
};

static HANDLE open_first_xusb(void)
{
    HDEVINFO di = SetupDiGetClassDevsW(&T_GUID_DEVINTERFACE_XUSB, NULL, NULL,
                                       DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (di == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA did;
    did.cbSize = sizeof did;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (DWORD idx = 0; SetupDiEnumDeviceInterfaces(di, NULL, &T_GUID_DEVINTERFACE_XUSB, idx, &did); idx++) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof *det;
        if (SetupDiGetDeviceInterfaceDetailW(di, &did, det, sizeof buf, NULL, NULL)) {
            h = CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) break;
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    return h;
}

typedef struct {
    HANDLE hx;
    HANDLE ev_start;
} XusbTermArg;

static DWORD WINAPI xusb_sync_wait_worker(void *p)
{
    XusbTermArg *a = (XusbTermArg *)p;
    BYTE in4[4] = { 0x03, 0x01, 0x00, 0x00 };
    BYTE out[24];
    DWORD ret = 0;
    SetEvent(a->ev_start);
    DeviceIoControl(a->hx, 0x8000E388u /* WAIT_SYSTEM_EVENT */, in4, 4, out, sizeof out, &ret, NULL);
    return 0;
}

static DWORD WINAPI xusb_lock_holder(void *p)
{
    XusbTermArg *a = (XusbTermArg *)p;
    BYTE in4[4] = { 0x03, 0x01, 0x00, 8 }; /* holds xs.lock for 80ms under TITANIA_TEST_HOOKS=1 */
    DWORD ret = 0;
    SetEvent(a->ev_start);
    DeviceIoControl(a->hx, 0x8000A01Cu /* POWER_DOWN */, in4, 4, NULL, 0, &ret, NULL);
    return 0;
}

static void test_xusb_at_end(HANDLE self_thr)
{
    const char *xdir = getenv("H17_XUSB_DIR");
    if (!xdir || !*xdir) return;

    HANDLE hx1 = open_first_xusb();
    HANDLE hx2 = open_first_xusb();
    CHECK(hx1 != INVALID_HANDLE_VALUE && hx2 != INVALID_HANDLE_VALUE, "H17D-2: open_first_xusb");
    if (hx1 == INVALID_HANDLE_VALUE || hx2 == INVALID_HANDLE_VALUE) {
        if (hx1 != INVALID_HANDLE_VALUE) CloseHandle(hx1);
        if (hx2 != INVALID_HANDLE_VALUE) CloseHandle(hx2);
        return;
    }

    HANDLE ev_wait = CreateEventA(NULL, TRUE, FALSE, NULL);
    XusbTermArg wa = { hx1, ev_wait };
    HANDLE w = CreateThread(NULL, 0, xusb_sync_wait_worker, &wa, 0, NULL);
    CHECK(w != NULL, "H17D-2: CreateThread xusb_sync_wait_worker");
    if (w) {
        WaitForSingleObject(ev_wait, 2000);
        Sleep(35);
        /* Close hx1 so wait_sync's sync->obj holds the LAST reference to the XUSB file object */
        CloseHandle(hx1);
        hx1 = INVALID_HANDLE_VALUE;

        /* Hold xs.lock via POWER_DOWN test hook while TerminateThread runs sync_undo (at_end=true) */
        HANDLE ev_hold = CreateEventA(NULL, TRUE, FALSE, NULL);
        XusbTermArg ha = { hx2, ev_hold };
        HANDLE holder = CreateThread(NULL, 0, xusb_lock_holder, &ha, 0, NULL);
        if (holder) { WaitForSingleObject(ev_hold, 2000); Sleep(10); }

        CHECK(TerminateThread(w, 0x22), "H17D-2: TerminateThread xusb worker");
        CHECK(WaitForSingleObject(w, 2000) == WAIT_OBJECT_0, "H17D-2: terminated xusb worker hung");
        CloseHandle(w);
        if (holder) { WaitForSingleObject(holder, 2000); CloseHandle(holder); }
        CloseHandle(ev_hold);
    }
    CloseHandle(ev_wait);

    /* Subsequent XUSB call on hx2 drains deferred_syncs and verifies xs.lock is healthy */
    BYTE in3[3] = { 0x03, 0x01, 0x00 };
    BYTE out[32];
    DWORD ret = 0;
    CHECK(DeviceIoControl(hx2, 0x8000E00Cu /* GET_STATE */, in3, 3, out, 29, &ret, NULL) && ret == 29,
          "H17D-2: post-terminate GET_STATE failed");
    CloseHandle(hx2);
    if (hx1 != INVALID_HANDLE_VALUE) CloseHandle(hx1);
    check_thread_suspendable(self_thr, "H17D-2 after xusb terminate");
}

/* ============================================================================
 * 6. H17A-1: wayland_popup.cpp max_send_locked / max_sync_done !ww->fullscreen
 * ============================================================================ */
static void wire_mark(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    fflush(stdout);
    fprintf(stderr, "%s\n", buf);
    fflush(stderr);
}

static void pump_for(DWORD ms)
{
    MSG msg;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static int g_h17a1_sw, g_h17a1_sh;
static int g_h17a1_shrink_mmi;

static LRESULT CALLBACK h17a1_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETMINMAXINFO && g_h17a1_shrink_mmi && lp) {
        MINMAXINFO *mmi = (MINMAXINFO *)lp;
        mmi->ptMaxSize.x = g_h17a1_sw - 20;
        mmi->ptMaxSize.y = g_h17a1_sh - 20;
        return 0;
    }
    if (m == WM_WINDOWPOSCHANGING && g_h17a1_shrink_mmi && lp) {
        WINDOWPOS *p = (WINDOWPOS *)lp;
        if (!(p->flags & SWP_NOSIZE)) { p->cx = g_h17a1_sw; p->cy = g_h17a1_sh; }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_wayland_h17a1(void)
{
    POINT pt = { 0, 0 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    CHECK(GetMonitorInfoW(hm, &mi), "H17A-1: GetMonitorInfoW");
    RECT mr = mi.rcMonitor;
    int sw = mr.right - mr.left, sh = mr.bottom - mr.top;
    CHECK(sw >= 640 && sh >= 480, "H17A-1: monitor %dx%d", sw, sh);
    g_h17a1_sw = sw;
    g_h17a1_sh = sh;
    g_h17a1_shrink_mmi = 0;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = h17a1_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H17A1Wl";
    RegisterClassW(&wc);

    /* Trigger path #1: hidden child with WS_MAXIMIZE -> SetParent(h, NULL) calls
     * tt_wl_set_maximized(new_wl, true) while hidden (sets ww->maximized=true, ww->max_req!=0,
     * g->max_sent=false). Then promote to borderless monitor-sized fullscreen before SW_SHOW. */
    HWND par = CreateWindowExW(0, L"H17A1Wl", L"h17a1_par", WS_OVERLAPPEDWINDOW,
                               0, 0, 300, 200, NULL, NULL, wc.hInstance, NULL);
    HWND h = CreateWindowExW(0, L"H17A1Wl", L"h17a1_fs", WS_CHILD | WS_MAXIMIZE,
                             20, 20, 300, 200, par, NULL, wc.hInstance, NULL);
    CHECK(par != NULL && h != NULL, "H17A-1: CreateWindowExW");
    if (h) {
        SetParent(h, NULL);
        SetWindowLongW(h, GWL_STYLE, WS_POPUP | WS_MAXIMIZE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN);
        SetWindowPos(h, HWND_TOP, mr.left, mr.top, sw, sh, SWP_FRAMECHANGED | SWP_NOACTIVATE);
        ShowWindow(h, SW_SHOW);
        pump_for(180);

        RECT cr;
        CHECK(IsZoomed(h), "H17A-1: IsZoomed lost after initial fullscreen configure");
        CHECK(GetClientRect(h, &cr) && cr.right == sw && cr.bottom == sh,
              "H17A-1: client %ldx%ld != %dx%d", cr.right, cr.bottom, sw, sh);
        wire_mark("H17A1 CHECK h17a1_fs fs=1 max=0 max_reqs=0");

        /* Wait past the 500 ms max_sync_done retry window to verify no delayed set_maximized */
        pump_for(550);
        CHECK(IsZoomed(h), "H17A-1: IsZoomed lost after 500ms sync window");
        wire_mark("H17A1 CHECK h17a1_fs fs=1 max=0 max_reqs=0");
        DestroyWindow(h);
    }
    if (par) DestroyWindow(par);

    /* Trigger path #2: mapped fullscreen window receiving ShowWindow(SW_MAXIMIZE) when
     * compute_max_rect < rcMonitor (e.g. taskbar/workarea or WM_GETMINMAXINFO ptMaxSize):
     * user32_window.cpp calls tt_wl_set_maximized(w->wl, true) -> max_send_locked() while
     * ww->fullscreen == true; max_send_locked() must NOT emit xdg_toplevel.set_maximized! */
    HWND hm2 = CreateWindowExW(0, L"H17A1Wl", L"h17a1_mfs",
                               WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
                               mr.left, mr.top, sw, sh, NULL, NULL, wc.hInstance, NULL);
    CHECK(hm2 != NULL, "H17A-1: CreateWindowExW h17a1_mfs");
    if (hm2) {
        pump_for(150);
        g_h17a1_shrink_mmi = 1;
        ShowWindow(hm2, SW_MAXIMIZE);
        g_h17a1_shrink_mmi = 0;
        pump_for(180);
        CHECK(IsZoomed(hm2), "H17A-1 mfs: IsZoomed lost");
        wire_mark("H17A1 CHECK h17a1_mfs fs=1 max=0 max_reqs=0");
        DestroyWindow(hm2);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child-xproc") == 0)
        return run_xproc_child();

    if (argc >= 2 && strcmp(argv[1], "wayland") == 0) {
        test_wayland_h17a1();
        if (g_fails) {
            fprintf(stderr, "TEST_H17_GAME1_1440 WAYLAND FAIL (%d)\n", g_fails);
            return 1;
        }
        fprintf(stderr, "TEST_H17_GAME1_1440 WAYLAND OK\n");
        return 0;
    }

    HANDLE self_thr = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &self_thr, 0, FALSE, DUPLICATE_SAME_ACCESS);

    test_set_physical_cursor_dpi();
    test_user32_hooks_at_end(self_thr);
    test_xproc_at_end(self_thr);
    test_xusb_at_end(self_thr);
    test_d3dkmt();

    if (self_thr) CloseHandle(self_thr);

    if (g_fails) {
        printf("TEST_H17_GAME1_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H17_GAME1_1440 OK\n");
    return 0;
}
