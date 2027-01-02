/* Bug Hunt 91 P0+P1 regression test (H91-DLK-01 & H91-DLK-02):
 *  1. H91-DLK-01 (dxva2.cpp + video_device_handles.cpp):
 *     - IDirect3DDeviceManager9::LockDevice SEH unwind during IDirect3DStateBlock9::Apply and Release
 *       must unlock the handle, release refs, and never deadlock.
 *     - TerminateThread while LockDevice is inside IDirect3DStateBlock9::Apply must run host-only
 *       unlock_at_end (PlainLock, no SysvScopedLock / guest COM / delete under tt_unwind_ending),
 *       wake a thread blocked in LockDevice(..., block=TRUE), and survive repeated stress rounds.
 *  2. H91-DLK-02 (user32_hooks.cpp):
 *     - hooks_reap() must re-arm drain_gone_hooks across FreeLibrary(h->mod) SEH/longjmp unwinds so
 *       remaining dead hooks are freed and their DLLs detach and unload (2-DLL, 3-DLL nested, and
 *       on_reap unwind paths). */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <d3d9.h>
#include <dxva2api.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ---- VEH + longjmp harness ---- */
static volatile LONG g_veh_armed;
static volatile DWORD g_veh_expect;
static volatile LONG g_veh_hits;
static jmp_buf g_veh_jb;

static LONG CALLBACK h91_veh(EXCEPTION_POINTERS *ep)
{
    if (!InterlockedCompareExchange(&g_veh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != g_veh_expect) return EXCEPTION_CONTINUE_SEARCH;
    LONG h = InterlockedIncrement(&g_veh_hits);
    longjmp(g_veh_jb, (int)h);
}

/* ---- H91-DLK-01: stand-in IDirect3DDevice9 + IDirect3DStateBlock9 ---- */
typedef struct { void **vtbl; LONG refs; } fake_obj;
static void *dev_vtbl[119], *sb_vtbl[6];
static fake_obj g_dev = { dev_vtbl, 1 };
static volatile LONG g_blocks_alive;
static volatile LONG g_sb_apply_raise;
static volatile LONG g_sb_release_raise;
static volatile LONG g_sb_apply_park;
static HANDLE g_ev_in_apply;
static HANDLE g_ev_never;

static ULONG WINAPI o_addref(fake_obj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI o_release(fake_obj *o) { return (ULONG)InterlockedDecrement(&o->refs); }

static HRESULT WINAPI dev_qi(fake_obj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9)) {
        o_addref(o);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static HRESULT WINAPI sb_qi(fake_obj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { o_addref(o); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI sb_release(fake_obj *o)
{
    if (InterlockedExchange(&g_sb_release_raise, 0)) {
        LONG r = InterlockedDecrement(&o->refs);
        if (!r) { InterlockedDecrement(&g_blocks_alive); free(o); }
        RaiseException(0xE0910001u, 0, 0, NULL);
    }
    LONG r = InterlockedDecrement(&o->refs);
    if (!r) { InterlockedDecrement(&g_blocks_alive); free(o); }
    return (ULONG)r;
}

static HRESULT WINAPI sb_apply(fake_obj *o)
{
    (void)o;
    if (InterlockedExchange(&g_sb_apply_raise, 0))
        RaiseException(0xE0910001u, 0, 0, NULL);
    if (InterlockedExchange(&g_sb_apply_park, 0)) {
        SetEvent(g_ev_in_apply);
        WaitForSingleObject(g_ev_never, INFINITE);
    }
    return S_OK;
}

static HRESULT WINAPI dev_create_sb(fake_obj *o, D3DSTATEBLOCKTYPE t, fake_obj **out)
{
    (void)o;
    if (t != D3DSBT_ALL) { *out = NULL; return D3DERR_INVALIDCALL; }
    fake_obj *b = (fake_obj *)malloc(sizeof(*b));
    if (!b) { *out = NULL; return E_OUTOFMEMORY; }
    b->vtbl = sb_vtbl;
    b->refs = 1;
    InterlockedIncrement(&g_blocks_alive);
    *out = b;
    return S_OK;
}

typedef struct {
    IDirect3DDeviceManager9 *m;
    HANDLE h;
    BOOL block;
} lock_arg;

static DWORD WINAPI lock_worker(void *p)
{
    lock_arg *a = (lock_arg *)p;
    IDirect3DDevice9 *d = NULL;
    HRESULT hr = IDirect3DDeviceManager9_LockDevice(a->m, a->h, &d, a->block);
    if (d) IDirect3DDevice9_Release(d);
    return (DWORD)hr;
}

static void test_h91_dlk01(void)
{
    dev_vtbl[0] = dev_qi; dev_vtbl[1] = o_addref; dev_vtbl[2] = o_release;
    dev_vtbl[59] = dev_create_sb;
    sb_vtbl[0] = sb_qi; sb_vtbl[1] = o_addref; sb_vtbl[2] = sb_release; sb_vtbl[5] = sb_apply;

    IDirect3DDeviceManager9 *m = NULL;
    UINT token = 0;
    HANDLE h = NULL, h2 = NULL;
    IDirect3DDevice9 *d = NULL;

    CHECK(DXVA2CreateDirect3DDeviceManager9(&token, &m) == S_OK && m);
    CHECK(IDirect3DDeviceManager9_ResetDevice(m, (IDirect3DDevice9 *)&g_dev, token) == S_OK);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h) == S_OK && h);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h2) == S_OK && h2);

    LONG base_refs = g_dev.refs;

    /* 1a: SEH unwind during IDirect3DStateBlock9::Apply */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK && d);
    if (d) { IDirect3DDevice9_Release(d); d = NULL; }
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, TRUE) == S_OK);
    CHECK(g_blocks_alive == 1);

    g_veh_expect = 0xE0910001u;
    g_veh_hits = 0;
    InterlockedExchange(&g_sb_apply_raise, 1);
    InterlockedExchange(&g_veh_armed, 1);
    int jumped = setjmp(g_veh_jb);
    if (!jumped) {
        (void)IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE);
    }
    InterlockedExchange(&g_veh_armed, 0);
    CHECK(jumped == 1 && g_veh_hits == 1);
    CHECK(g_blocks_alive == 0);
    CHECK(g_dev.refs == base_refs);
    /* Handle must be unlocked after SEH unwind */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK && d);
    if (d) { IDirect3DDevice9_Release(d); d = NULL; }
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, TRUE) == S_OK);
    CHECK(g_blocks_alive == 1);

    /* 1b: SEH unwind during IDirect3DStateBlock9::Release */
    g_veh_expect = 0xE0910001u;
    g_veh_hits = 0;
    InterlockedExchange(&g_sb_release_raise, 1);
    InterlockedExchange(&g_veh_armed, 1);
    jumped = setjmp(g_veh_jb);
    if (!jumped) {
        (void)IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE);
    }
    InterlockedExchange(&g_veh_armed, 0);
    CHECK(jumped == 1 && g_veh_hits == 1);
    CHECK(g_blocks_alive == 0);
    CHECK(g_dev.refs == base_refs);
    /* Handle must be unlocked after SEH unwind in Release */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK && d);
    if (d) { IDirect3DDevice9_Release(d); d = NULL; }
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, FALSE) == S_OK);

    /* 1c: TerminateThread while LockDevice is inside IDirect3DStateBlock9::Apply
     * + concurrent blocked waiter on h2 (must wake with S_OK, zero Wave B1 deadlock).
     * Repeat 8 rounds to exercise LockUnlockCtx freelist / TT_RETIRE_DRAIN_HOOK. */
    g_ev_in_apply = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_ev_never = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_ev_in_apply && g_ev_never);

    for (int round = 0; round < 8; round++) {
        CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK && d);
        if (d) { IDirect3DDevice9_Release(d); d = NULL; }
        CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, TRUE) == S_OK);

        ResetEvent(g_ev_in_apply);
        InterlockedExchange(&g_sb_apply_park, 1);
        lock_arg a1 = { m, h, FALSE };
        HANDLE w1 = CreateThread(NULL, 0, lock_worker, &a1, 0, NULL);
        CHECK(w1 != NULL);
        CHECK(WaitForSingleObject(g_ev_in_apply, 5000) == WAIT_OBJECT_0);

        /* Start blocked waiter on h2 while w1 holds h inside sb_apply */
        lock_arg a2 = { m, h2, TRUE };
        HANDLE w2 = CreateThread(NULL, 0, lock_worker, &a2, 0, NULL);
        CHECK(w2 != NULL);
        if (round == 0) {
            Sleep(30);
            CHECK(WaitForSingleObject(w2, 0) == WAIT_TIMEOUT);
        }

        CHECK(TerminateThread(w1, 0x91));
        CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0);
        CloseHandle(w1);

        /* w2 must wake up immediately now that unlock_at_end unlocked h */
        CHECK(WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0);
        DWORD code = 0;
        CHECK(GetExitCodeThread(w2, &code) && (HRESULT)code == S_OK);
        CloseHandle(w2);

        CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h2, FALSE) == S_OK);
        CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK && d);
        if (d) { IDirect3DDevice9_Release(d); d = NULL; }
        CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, FALSE) == S_OK);
    }

    CloseHandle(g_ev_in_apply);
    CloseHandle(g_ev_never);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h) == S_OK);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h2) == S_OK);
    /* Note: terminated threads did not release their pinned self/dev refs, which is expected under TerminateThread;
     * verify manager still works cleanly and releases without hang. */
    (void)IDirect3DDeviceManager9_Release(m);
}

/* ---- H91-DLK-02: multi-hook DLL unload SEH unwind ---- */
typedef void (WINAPI *h91_cfg_fn)(volatile LONG *, volatile LONG *, volatile LONG *);

typedef struct {
    HMODULE mods[3];
    HOOKPROC procs[3];
    int count;
    HHOOK hooks[3];
    HANDLE ev_ready;
    HANDLE ev_go;
} hook_worker_arg;

static DWORD WINAPI hook_installer_worker(void *p)
{
    hook_worker_arg *a = (hook_worker_arg *)p;
    for (int i = 0; i < a->count; i++)
        a->hooks[i] = SetWindowsHookExW(WH_CBT, a->procs[i], a->mods[i], 0);
    SetEvent(a->ev_ready);
    WaitForSingleObject(a->ev_go, 5000);
    /* Exit without unhooking: hooks_thread_exit marks all hooks HOOK_DEAD without calling FreeLibrary */
    return 0;
}

static volatile LONG g_onreap_hook_fired;
static LRESULT CALLBACK raising_thread_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    (void)code; (void)wp; (void)lp;
    InterlockedIncrement(&g_onreap_hook_fired);
    RaiseException(0xE0910002u, 0, 0, NULL);
    return 0;
}

static void run_multi_hook_reap_case(const char *src_dll, const char *tmp_dir, const char *tag, int count, int raise_budget)
{
    char paths[3][MAX_PATH];
    HMODULE mods[3] = { 0 };
    HOOKPROC procs[3] = { 0 };
    volatile LONG detaches[3] = { 0 };
    volatile LONG total_detaches = 0;
    volatile LONG budget = raise_budget;

    for (int i = 0; i < count; i++) {
        snprintf(paths[i], sizeof(paths[i]), "%s\\h91_%s_%d.dll", tmp_dir, tag, i);
        CHECK(CopyFileA(src_dll, paths[i], FALSE));
        mods[i] = LoadLibraryA(paths[i]);
        CHECK(mods[i] != NULL);
        if (!mods[i]) return;
        h91_cfg_fn cfg = (h91_cfg_fn)GetProcAddress(mods[i], "h91_hook_cfg");
        procs[i] = (HOOKPROC)GetProcAddress(mods[i], "h91_hook_proc");
        CHECK(cfg != NULL && procs[i] != NULL);
        if (!cfg || !procs[i]) return;
        cfg(&detaches[i], &budget, &total_detaches);
    }

    hook_worker_arg wa;
    memset(&wa, 0, sizeof(wa));
    wa.count = count;
    for (int i = 0; i < count; i++) { wa.mods[i] = mods[i]; wa.procs[i] = procs[i]; }
    wa.ev_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    wa.ev_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE wt = CreateThread(NULL, 0, hook_installer_worker, &wa, 0, NULL);
    CHECK(wt && wa.ev_ready && wa.ev_go);
    CHECK(WaitForSingleObject(wa.ev_ready, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < count; i++) CHECK(wa.hooks[i] != NULL);

    /* Drop our own LoadLibrary references while worker's hooks still pin each DLL */
    for (int i = 0; i < count; i++) {
        CHECK(FreeLibrary(mods[i]));
        CHECK(detaches[i] == 0);
        CHECK(GetModuleHandleA(paths[i]) == mods[i]);
    }

    /* Let worker exit: hooks_thread_exit marks all hooks HOOK_DEAD without reaping */
    SetEvent(wa.ev_go);
    CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0);
    CloseHandle(wt);
    CloseHandle(wa.ev_ready);
    CloseHandle(wa.ev_go);
    CHECK(total_detaches == 0);

    /* Trigger hooks_reap() with SEH catch */
    g_veh_expect = 0xE0910002u;
    g_veh_hits = 0;
    InterlockedExchange(&g_veh_armed, 1);
    int jumped = setjmp(g_veh_jb);
    if (!jumped) {
        /* UnhookWindowsHookEx(NULL) calls hooks_reap() directly at entry */
        (void)UnhookWindowsHookEx(NULL);
    }
    InterlockedExchange(&g_veh_armed, 0);

    CHECK(jumped >= 1);
    CHECK(g_veh_hits == raise_budget);
    /* Every single dead hook in the unlinked gone list MUST have run DLL_PROCESS_DETACH */
    CHECK(total_detaches == count);
    for (int i = 0; i < count; i++) CHECK(detaches[i] == 1);

    /* At least (count - raise_budget) DLLs completed FreeLibrary cleanly without longjmping out of DllMain
     * and must no longer be loaded. */
    int unloaded = 0;
    for (int i = 0; i < count; i++) {
        if (GetModuleHandleA(paths[i]) == NULL) unloaded++;
    }
    CHECK(unloaded >= count - raise_budget);

    /* Clean up temp DLL files where unloaded */
    for (int i = 0; i < count; i++) DeleteFileA(paths[i]);
}

static void run_on_reap_unwind_case(const char *src_dll, const char *tmp_dir)
{
    char paths[2][MAX_PATH];
    HMODULE mods[2] = { 0 };
    HOOKPROC procs[2] = { 0 };
    volatile LONG detaches[2] = { 0 };
    volatile LONG total_detaches = 0;
    volatile LONG budget = 1;

    /* Install raising thread hook FIRST (before worker thread dies) so SetWindowsHookExW won't reap early */
    g_onreap_hook_fired = 0;
    HHOOK th = SetWindowsHookExW(WH_GETMESSAGE, raising_thread_hook_proc, NULL, GetCurrentThreadId());
    CHECK(th != NULL);

    for (int i = 0; i < 2; i++) {
        snprintf(paths[i], sizeof(paths[i]), "%s\\h91_onreap_%d.dll", tmp_dir, i);
        CHECK(CopyFileA(src_dll, paths[i], FALSE));
        mods[i] = LoadLibraryA(paths[i]);
        CHECK(mods[i] != NULL);
        if (!mods[i]) { UnhookWindowsHookEx(th); return; }
        h91_cfg_fn cfg = (h91_cfg_fn)GetProcAddress(mods[i], "h91_hook_cfg");
        procs[i] = (HOOKPROC)GetProcAddress(mods[i], "h91_hook_proc");
        CHECK(cfg && procs[i]);
        if (!cfg || !procs[i]) { UnhookWindowsHookEx(th); return; }
        cfg(&detaches[i], &budget, &total_detaches);
    }

    hook_worker_arg wa;
    memset(&wa, 0, sizeof(wa));
    wa.count = 2;
    wa.mods[0] = mods[0]; wa.procs[0] = procs[0];
    wa.mods[1] = mods[1]; wa.procs[1] = procs[1];
    wa.ev_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    wa.ev_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE wt = CreateThread(NULL, 0, hook_installer_worker, &wa, 0, NULL);
    CHECK(wt && wa.ev_ready && wa.ev_go);
    CHECK(WaitForSingleObject(wa.ev_ready, 5000) == WAIT_OBJECT_0);
    CHECK(wa.hooks[0] && wa.hooks[1]);

    for (int i = 0; i < 2; i++) CHECK(FreeLibrary(mods[i]));
    SetEvent(wa.ev_go);
    CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0);
    CloseHandle(wt);
    CloseHandle(wa.ev_ready);
    CloseHandle(wa.ev_go);
    CHECK(total_detaches == 0);

    /* Post a message and call PeekMessageW -> fires WH_GETMESSAGE -> raises SEH -> on_reap runs hooks_reap()
     * -> DLL 1 raises SEH inside DllMain -> re-arming drain_gone_hooks still detaches & unloads DLL 2! */
    CHECK(PostThreadMessageW(GetCurrentThreadId(), WM_APP + 91, 0, 0));
    g_veh_expect = 0xE0910002u;
    g_veh_hits = 0;
    InterlockedExchange(&g_veh_armed, 1);
    int jumped = setjmp(g_veh_jb);
    if (!jumped) {
        MSG msg;
        PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
    }
    InterlockedExchange(&g_veh_armed, 0);

    CHECK(g_onreap_hook_fired == 1);
    CHECK(g_veh_hits == 2);   /* 1 from raising_thread_hook_proc + 1 from first DLL's DllMain */
    CHECK(total_detaches == 2);
    CHECK(detaches[0] == 1 && detaches[1] == 1);
    int unloaded = (GetModuleHandleA(paths[0]) == NULL) + (GetModuleHandleA(paths[1]) == NULL);
    CHECK(unloaded >= 1);

    CHECK(UnhookWindowsHookEx(th));
    DeleteFileA(paths[0]);
    DeleteFileA(paths[1]);
}

static void test_h91_dlk02(void)
{
    char src_dll[MAX_PATH], tmp_base[MAX_PATH], tmp_dir[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, src_dll, sizeof(src_dll));
    CHECK(n > 0 && n < sizeof(src_dll));
    char *slash = strrchr(src_dll, '\\');
    CHECK(slash != NULL);
    if (!slash) return;
    strcpy(slash + 1, "h91_hook_dll.dll");

    n = GetTempPathA(sizeof(tmp_base), tmp_base);
    CHECK(n > 0 && n < sizeof(tmp_base));
    snprintf(tmp_dir, sizeof(tmp_dir), "%sh91_dlk1_%lu", tmp_base, GetCurrentProcessId());
    CreateDirectoryA(tmp_dir, NULL);

    /* 2a: 2 dead global hooks, first DLL_PROCESS_DETACH raises SEH -> second still detaches & unloads */
    run_multi_hook_reap_case(src_dll, tmp_dir, "two", 2, 1);

    /* 2b: 3 dead global hooks, first TWO DLL_PROCESS_DETACH raise SEH -> third still detaches & unloads */
    run_multi_hook_reap_case(src_dll, tmp_dir, "three", 3, 2);

    /* 2c: on_reap SEH unwind path with 2 dead global hooks */
    run_on_reap_unwind_case(src_dll, tmp_dir);

    RemoveDirectoryA(tmp_dir);
}

#ifdef __x86_64__
static void test_xmm6_15_preserved(void)
{
    unsigned char before[160], after[160];
    for (int i = 0; i < 160; i++) before[i] = (unsigned char)(0x60 + i);
    __asm__ volatile(
        "movdqu   0(%0), %%xmm6\n\t"
        "movdqu  16(%0), %%xmm7\n\t"
        "movdqu  32(%0), %%xmm8\n\t"
        "movdqu  48(%0), %%xmm9\n\t"
        "movdqu  64(%0), %%xmm10\n\t"
        "movdqu  80(%0), %%xmm11\n\t"
        "movdqu  96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15"
    );
    HHOOK hh = SetWindowsHookExW(WH_GETMESSAGE, raising_thread_hook_proc, NULL, GetCurrentThreadId());
    if (hh) UnhookWindowsHookEx(hh);
    __asm__ volatile(
        "movdqu %%xmm6,    0(%0)\n\t"
        "movdqu %%xmm7,   16(%0)\n\t"
        "movdqu %%xmm8,   32(%0)\n\t"
        "movdqu %%xmm9,   48(%0)\n\t"
        "movdqu %%xmm10,  64(%0)\n\t"
        "movdqu %%xmm11,  80(%0)\n\t"
        "movdqu %%xmm12,  96(%0)\n\t"
        "movdqu %%xmm13, 112(%0)\n\t"
        "movdqu %%xmm14, 128(%0)\n\t"
        "movdqu %%xmm15, 144(%0)\n\t"
        : : "r"(after) : "memory"
    );
    CHECK(memcmp(before, after, sizeof(before)) == 0);
}
#endif

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h91_veh);
    CHECK(veh != NULL);

    test_h91_dlk01();
    test_h91_dlk02();
#ifdef __x86_64__
    test_xmm6_15_preserved();
#endif

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (fails) {
        printf("TEST_H91_P0_DLK1_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H91_P0_DLK1_1440 OK\n");
    return 0;
}
