/* Regression tests for sib-fiber-tls-undo #24, #25, #27, #41, #52:
 *   1. clipboard.cpp (#52): longjmp / __builtin_longjmp out of WM_RENDERFORMAT restores in_render_format & clip_render_tids.
 *   2. user32_hooks.cpp (#27): HOOKPROC unwind (>HOOK_DEPTH iterations) + cross-thread fiber migration + Thread A exit (no stack/heap UAF).
 *   3. loader.cpp (#25): DllMain longjmp unwind & ExitThread out of DllMain keep tl_attaching_top/tl_snap_top/tt_loader_lock clean.
 *   4. p2_web_script_classes.cpp (#41): ScriptDispatchObj::Release Class_Terminate longjmp unwind & fiber migration (no nested underflow or leaked waiting list).
 *   5. rpc_rt.cpp (#24): RPC server security callback longjmp/impersonation unwind & t_call cleanup.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <rpc.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* =========================================================================
 * 1. Clipboard WM_RENDERFORMAT longjmp + __builtin_longjmp (#52)
 * ========================================================================= */
static jmp_buf g_clip_jb;
static void *g_clip_bjb[5];
static volatile int g_clip_jump_mode;
static volatile int g_clip_render_calls;

static LRESULT CALLBACK clip_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_RENDERFORMAT && wp == CF_UNICODETEXT) {
        g_clip_render_calls++;
        if (g_clip_jump_mode == 1) {
            g_clip_jump_mode = 0;
            longjmp(g_clip_jb, 1);
        }
        if (g_clip_jump_mode == 2) {
            g_clip_jump_mode = 0;
            __builtin_longjmp(g_clip_bjb, 1);
        }
        static const WCHAR text[] = L"P0_CLIP_OK";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(text));
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) { memcpy(p, text, sizeof(text)); GlobalUnlock(hg); }
            SetClipboardData(CF_UNICODETEXT, hg);
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_clipboard_render_unwind(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = clip_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P0ClipUnwindCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed: %lu", GetLastError());
    if (!hw) return;

    CHECK(OpenClipboard(hw), "OpenClipboard(1) failed: %lu", GetLastError());
    CHECK(EmptyClipboard(), "EmptyClipboard(1) failed: %lu", GetLastError());
    SetClipboardData(CF_UNICODETEXT, NULL); /* delayed rendering */
    CHECK(CloseClipboard(), "CloseClipboard(1) failed: %lu", GetLastError());

    CHECK(OpenClipboard(hw), "OpenClipboard(2) failed: %lu", GetLastError());

    g_clip_render_calls = 0;
    g_clip_jump_mode = 1;
    int jumped1 = 0;
    if (!setjmp(g_clip_jb)) {
        (void)GetClipboardData(CF_UNICODETEXT);
    } else {
        jumped1 = 1;
    }
    CHECK(jumped1 == 1, "clipboard longjmp did not fire");
    CHECK(g_clip_render_calls == 1, "clip_render_calls after longjmp=%d", (int)g_clip_render_calls);

    g_clip_jump_mode = 2;
    int jumped2 = 0;
    if (!__builtin_setjmp(g_clip_bjb)) {
        (void)GetClipboardData(CF_UNICODETEXT);
    } else {
        jumped2 = 1;
    }
    CHECK(jumped2 == 1, "clipboard __builtin_longjmp did not fire");
    CHECK(g_clip_render_calls == 2, "clip_render_calls after __builtin_longjmp=%d", (int)g_clip_render_calls);

    /* Delayed rendering must still work after both unwinds. */
    g_clip_jump_mode = 0;
    HANDLE hd = GetClipboardData(CF_UNICODETEXT);
    CHECK(g_clip_render_calls == 3, "delayed render disabled after unwind (calls=%d)", (int)g_clip_render_calls);
    CHECK(hd != NULL, "GetClipboardData returned NULL after unwind: %lu", GetLastError());
    if (hd) {
        const WCHAR *s = (const WCHAR *)GlobalLock(hd);
        CHECK(s && lstrcmpW(s, L"P0_CLIP_OK") == 0, "unexpected clipboard text");
        if (s) GlobalUnlock(hd);
    }
    CHECK(CloseClipboard(), "CloseClipboard(2) failed: %lu", GetLastError());

    /* Verify clip_render_tids is clean via fresh EmptyClipboard. */
    CHECK(OpenClipboard(hw), "OpenClipboard(3) failed");
    CHECK(EmptyClipboard(), "EmptyClipboard(3) failed");
    CHECK(CloseClipboard(), "CloseClipboard(3) failed");

    DestroyWindow(hw);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* =========================================================================
 * 2. user32_hooks.cpp HOOKPROC unwind + cross-thread fiber migration (#27)
 * ========================================================================= */
static jmp_buf g_hook_jb;
static void *g_hook_bjb[5];
static volatile int g_hook_jump_mode;
static volatile int g_hook1_hits;
static volatile int g_hook2_hits;

static LRESULT CALLBACK hook_inner_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        CWPSTRUCT *c = (CWPSTRUCT *)lp;
        if (c && c->message == WM_APP + 10) g_hook2_hits++;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK hook_outer_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        CWPSTRUCT *c = (CWPSTRUCT *)lp;
        if (c && c->message == WM_APP + 10) {
            g_hook1_hits++;
            if (g_hook_jump_mode == 1) longjmp(g_hook_jb, 1);
            if (g_hook_jump_mode == 2) __builtin_longjmp(g_hook_bjb, 1);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK simple_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

typedef struct {
    void *main_A;
    void *main_B;
    void *mig_fiber;
    HWND hwndA;
    HHOOK h_mig;
    HANDLE ev_parked;
    HANDLE ev_B_done;
    int do_longjmp_on_B;
    volatile int resumed_on_B;
    volatile int jumped_on_B;
    DWORD tid_A;
    DWORD tid_B;
    jmp_buf fib_jb;
} HookMigCtx;

static HookMigCtx *g_mig_ctx;

static LRESULT CALLBACK mig_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    HookMigCtx *ctx = g_mig_ctx;
    if (code >= 0 && ctx) {
        CWPSTRUCT *c = (CWPSTRUCT *)lp;
        if (c && c->message == WM_APP + 20) {
            /* Currently running on Thread A inside mig_fiber: park back to main_A so Thread B can adopt mig_fiber. */
            SwitchToFiber(ctx->main_A);
            /* Now resumed on Thread B! */
            if (GetCurrentThreadId() == ctx->tid_B) ctx->resumed_on_B = 1;
            if (ctx->do_longjmp_on_B) {
                longjmp(ctx->fib_jb, 1);
            }
            return 0;
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static VOID CALLBACK mig_fiber_proc(PVOID p)
{
    HookMigCtx *ctx = (HookMigCtx *)p;
    if (ctx->do_longjmp_on_B) {
        if (!setjmp(ctx->fib_jb)) {
            SendMessageW(ctx->hwndA, WM_APP + 20, 0, 0);
        } else {
            ctx->jumped_on_B = 1;
        }
    } else {
        SendMessageW(ctx->hwndA, WM_APP + 20, 0, 0);
    }
    /* Unhook on Thread B so h->state reaches HOOK_DEAD and is freed before Thread A exits. */
    if (ctx->h_mig) {
        UnhookWindowsHookEx(ctx->h_mig);
        ctx->h_mig = NULL;
    }
    SetEvent(ctx->ev_B_done);
    SwitchToFiber(ctx->main_B);
}

static DWORD WINAPI hook_mig_thread_A(PVOID p)
{
    HookMigCtx *ctx = (HookMigCtx *)p;
    ctx->tid_A = GetCurrentThreadId();
    ctx->main_A = ConvertThreadToFiber(NULL);
    ctx->hwndA = CreateWindowExW(0, L"P0HookSimpleCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    ctx->h_mig = SetWindowsHookExW(WH_CALLWNDPROC, mig_hook_proc, NULL, ctx->tid_A);
    ctx->mig_fiber = CreateFiber(0, mig_fiber_proc, ctx);
    SwitchToFiber(ctx->mig_fiber);
    /* Back from mig_hook_proc: mig_fiber is parked; hand it to Thread B. */
    SetEvent(ctx->ev_parked);
    WaitForSingleObject(ctx->ev_B_done, 10000);
    if (ctx->hwndA) { DestroyWindow(ctx->hwndA); ctx->hwndA = NULL; }
    /* Thread A exits here -> runs hooks_thread_exit()! Must NOT UAF f.undo or f.hook! */
    return 0;
}

static DWORD WINAPI hook_mig_thread_B(PVOID p)
{
    HookMigCtx *ctx = (HookMigCtx *)p;
    ctx->tid_B = GetCurrentThreadId();
    ctx->main_B = ConvertThreadToFiber(NULL);
    WaitForSingleObject(ctx->ev_parked, 10000);
    SwitchToFiber(ctx->mig_fiber);
    DeleteFiber(ctx->mig_fiber);
    ctx->mig_fiber = NULL;
    return 0;
}

static void run_hook_migration_case(int do_longjmp_on_B)
{
    HookMigCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.do_longjmp_on_B = do_longjmp_on_B;
    ctx.ev_parked = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_B_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mig_ctx = &ctx;

    HANDLE thB = CreateThread(NULL, 0, hook_mig_thread_B, &ctx, 0, NULL);
    HANDLE thA = CreateThread(NULL, 0, hook_mig_thread_A, &ctx, 0, NULL);
    CHECK(WaitForSingleObject(thA, 10000) == WAIT_OBJECT_0, "hook mig Thread A timed out (jmp=%d)", do_longjmp_on_B);
    CHECK(WaitForSingleObject(thB, 10000) == WAIT_OBJECT_0, "hook mig Thread B timed out (jmp=%d)", do_longjmp_on_B);
    CHECK(ctx.resumed_on_B == 1, "hook mig fiber did not resume on Thread B (jmp=%d)", do_longjmp_on_B);
    if (do_longjmp_on_B) CHECK(ctx.jumped_on_B == 1, "hook mig longjmp on Thread B did not fire");

    CloseHandle(thA);
    CloseHandle(thB);
    CloseHandle(ctx.ev_parked);
    CloseHandle(ctx.ev_B_done);
    g_mig_ctx = NULL;
}

static void test_hooks_unwind_and_migration(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = simple_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P0HookSimpleCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "hook test window failed");
    if (!hw) return;

    DWORD tid = GetCurrentThreadId();
    HHOOK h2 = SetWindowsHookExW(WH_CALLWNDPROC, hook_inner_proc, NULL, tid);
    HHOOK h1 = SetWindowsHookExW(WH_CALLWNDPROC, hook_outer_proc, NULL, tid);
    CHECK(h1 != NULL && h2 != NULL, "SetWindowsHookExW failed");

    /* 30 jumps (> HOOK_DEPTH = 25): 15 longjmp + 15 __builtin_longjmp
     * (Run longjmp before __builtin_longjmp so i386 setjmp does not snapshot a
     * stale fs:[0] record left by __builtin_longjmp before the next Win32 call drains it.) */
    g_hook1_hits = 0;
    g_hook2_hits = 0;
    int jumps = 0;
    for (int i = 0; i < 15; i++) {
        g_hook_jump_mode = 1;
        if (!setjmp(g_hook_jb)) SendMessageW(hw, WM_APP + 10, 0, 0);
        else jumps++;
    }
    for (int i = 0; i < 15; i++) {
        g_hook_jump_mode = 2;
        if (!__builtin_setjmp(g_hook_bjb)) SendMessageW(hw, WM_APP + 10, 0, 0);
        else jumps++;
    }
    CHECK(jumps == 30 && g_hook1_hits == 30, "hook jumps=%d hits=%d", jumps, (int)g_hook1_hits);

    /* Chain must still work normally without hitting HOOK_DEPTH cap! */
    g_hook_jump_mode = 0;
    SendMessageW(hw, WM_APP + 10, 0, 0);
    CHECK(g_hook1_hits == 31 && g_hook2_hits == 1, "post-unwind hook chain failed: h1=%d h2=%d", (int)g_hook1_hits, (int)g_hook2_hits);

    CHECK(UnhookWindowsHookEx(h1), "UnhookWindowsHookEx(h1) failed");
    CHECK(UnhookWindowsHookEx(h2), "UnhookWindowsHookEx(h2) failed");
    DestroyWindow(hw);

    /* Cross-thread fiber migration out of HOOKPROC (both normal return and longjmp) + Thread A exit */
    run_hook_migration_case(0);
    run_hook_migration_case(1);

    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* =========================================================================
 * 3. loader.cpp DllMain longjmp & ExitThread unwind (#25)
 * ========================================================================= */
static jmp_buf g_ldr_jb;
static volatile DWORD g_ldr_jump_tid;
static volatile int g_ldr_do_jump;
static volatile int g_ldr_jumped;
static volatile DWORD g_ldr_exit_tid;
static volatile LONG g_ldr_attach_ok;
static volatile DWORD g_rpc_srv_tid;
static volatile LONG g_rpc_detach_checked;
static volatile LONG g_rpc_detach_tcall_ok;
static volatile LONG g_rpc_detach_notok_ok;

__declspec(dllexport) BOOL llk_note(HMODULE h, DWORD reason)
{
    (void)h;
    if (reason == DLL_PROCESS_ATTACH) {
        DWORD me = GetCurrentThreadId();
        if (g_ldr_do_jump && me == g_ldr_jump_tid) {
            g_ldr_do_jump = 0;
            longjmp(g_ldr_jb, 1);
        }
        if (g_ldr_exit_tid && me == g_ldr_exit_tid) {
            g_ldr_exit_tid = 0;
            ExitThread(77);
        }
        InterlockedIncrement(&g_ldr_attach_ok);
    } else if (reason == DLL_THREAD_DETACH) {
        DWORD srv = g_rpc_srv_tid;
        if (srv && GetCurrentThreadId() == srv) {
            g_rpc_srv_tid = 0;
            RPC_STATUS st = RpcImpersonateClient(NULL);
            HANDLE tok = NULL;
            BOOL ok_tok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
            DWORD err = ok_tok ? 0 : GetLastError();
            if (tok) CloseHandle(tok);
            if (st == RPC_S_NO_CALL_ACTIVE) InterlockedExchange(&g_rpc_detach_tcall_ok, 1);
            if (!ok_tok && err == ERROR_NO_TOKEN) InterlockedExchange(&g_rpc_detach_notok_ok, 1);
            InterlockedExchange(&g_rpc_detach_checked, 1);
        }
    }
    return TRUE;
}

typedef struct {
    char dll_path[MAX_PATH * 2];
} LdrThreadArg;

static DWORD WINAPI ldr_jump_thread(PVOID p)
{
    LdrThreadArg *a = (LdrThreadArg *)p;
    g_ldr_jump_tid = GetCurrentThreadId();
    g_ldr_do_jump = 1;
    g_ldr_jumped = 0;
    if (!setjmp(g_ldr_jb)) {
        (void)LoadLibraryA(a->dll_path);
    } else {
        g_ldr_jumped = 1;
    }
    g_ldr_jump_tid = 0;
    /* Must NOT deadlock on tt_loader_lock and must clear m->attaching so second LoadLibrary works cleanly. */
    HMODULE m = LoadLibraryA(a->dll_path);
    CHECK(m != NULL, "LoadLibraryA after DllMain longjmp failed: %lu", GetLastError());
    if (m) FreeLibrary(m);
    /* Thread exits -> tt_loader_unlock_for_thread_exit() must NOT walk dead tl_attaching_top! */
    return 0;
}

static DWORD WINAPI ldr_exit_thread(PVOID p)
{
    LdrThreadArg *a = (LdrThreadArg *)p;
    g_ldr_exit_tid = GetCurrentThreadId();
    (void)LoadLibraryA(a->dll_path);
    return 99;
}

static void test_loader_dllmain_unwind(void)
{
    char exe[MAX_PATH], dir[MAX_PATH], src[MAX_PATH * 2], tmpdir[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    strcpy(dir, exe);
    char *sl = strrchr(dir, '\\');
    if (sl) *sl = 0;
    snprintf(src, sizeof(src), "%s\\test_loader_lock_dll.dll", dir);
    if (GetFileAttributesA(src) == INVALID_FILE_ATTRIBUTES) {
        CHECK(0, "missing %s", src);
        return;
    }
    GetTempPathA(sizeof(tmpdir), tmpdir);
    LdrThreadArg a1, a2;
    DWORD pid = GetCurrentProcessId();
    snprintf(a1.dll_path, sizeof(a1.dll_path), "%sp0_fib_ldr1_%lu.dll", tmpdir, (unsigned long)pid);
    snprintf(a2.dll_path, sizeof(a2.dll_path), "%sp0_fib_ldr2_%lu.dll", tmpdir, (unsigned long)pid);
    CHECK(CopyFileA(src, a1.dll_path, FALSE), "CopyFileA(1) failed: %lu", GetLastError());
    CHECK(CopyFileA(src, a2.dll_path, FALSE), "CopyFileA(2) failed: %lu", GetLastError());

    HANDLE th1 = CreateThread(NULL, 0, ldr_jump_thread, &a1, 0, NULL);
    CHECK(WaitForSingleObject(th1, 10000) == WAIT_OBJECT_0, "ldr_jump_thread timed out (loader lock leaked?)");
    CHECK(g_ldr_jumped == 1, "DllMain longjmp did not fire");
    CloseHandle(th1);

    /* ExitThread inside DllMain + DLL_THREAD_DETACH teardown + subsequent LoadLibrary on main thread */
    HANDLE th2 = CreateThread(NULL, 0, ldr_exit_thread, &a2, 0, NULL);
    CHECK(WaitForSingleObject(th2, 10000) == WAIT_OBJECT_0, "ldr_exit_thread timed out");
    DWORD ec = 0;
    GetExitCodeThread(th2, &ec);
    CHECK(ec == 77, "ldr_exit_thread exit code=%lu expected 77", (unsigned long)ec);
    CloseHandle(th2);

    HMODULE m2 = LoadLibraryA(a2.dll_path);
    CHECK(m2 != NULL, "LoadLibraryA(a2) after ExitThread in DllMain failed: %lu", GetLastError());
    if (m2) FreeLibrary(m2);

    DeleteFileA(a1.dll_path);
    DeleteFileA(a2.dll_path);
}

/* =========================================================================
 * 4. p2_web_script_classes.cpp ScriptDispatchObj::Release unwind & migration (#41)
 * ========================================================================= */
static const GUID kClsidVbs = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID kIidScript = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID kIidParse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID kIidParse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static jmp_buf g_vbs_jb;
static volatile int g_vbs_mode;   /* 1=longjmp, 2=fiber switch to main_A */
static volatile LONG g_vbs_ticks;
static void *g_vbs_main_A;

static HRESULT WINAPI vh_qi(IDispatch *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) { *out = d; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI vh_ref(IDispatch *d) { (void)d; return 1; }
static HRESULT WINAPI vh_tic(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI vh_ti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI vh_names(IDispatch *d, REFIID iid, LPOLESTR *w, UINT n, LCID l, DISPID *id)
{
    (void)d; (void)iid; (void)n; (void)l;
    if (!lstrcmpiW(*w, L"boom")) { *id = 1; return S_OK; }
    if (!lstrcmpiW(*w, L"tick")) { *id = 2; return S_OK; }
    *id = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI vh_invoke(IDispatch *d, DISPID id, REFIID iid, LCID l, WORD fl, DISPPARAMS *p, VARIANT *r, EXCEPINFO *x, UINT *a)
{
    (void)d; (void)iid; (void)l; (void)fl; (void)p; (void)r; (void)x; (void)a;
    if (id == 1) {
        if (g_vbs_mode == 1) { g_vbs_mode = 0; longjmp(g_vbs_jb, 1); }
        return S_OK;
    }
    if (id == 2) { InterlockedIncrement(&g_vbs_ticks); return S_OK; }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl g_vh_vtbl = { vh_qi, vh_ref, vh_ref, vh_tic, vh_ti, vh_names, vh_invoke };
static IDispatch g_vh = { &g_vh_vtbl };

/* Minimal guest COM object whose Release() switches fiber back to Thread A's main fiber,
 * isolating ScriptDispatchObj::Release() -> delete this -> guest Release() migration (#41). */
static volatile LONG g_mig_disp_refs;
static ULONG WINAPI vm_addref(IDispatch *d) { (void)d; return (ULONG)InterlockedIncrement(&g_mig_disp_refs); }
static ULONG WINAPI vm_release(IDispatch *d)
{
    (void)d;
    LONG r = InterlockedDecrement(&g_mig_disp_refs);
    if (g_vbs_mode == 2) {
        g_vbs_mode = 0;
        SwitchToFiber(g_vbs_main_A);
    }
    return (ULONG)(r > 0 ? r : 0);
}
static IDispatchVtbl g_vm_vtbl = { vh_qi, vm_addref, vm_release, vh_tic, vh_ti, vh_names, vh_invoke };
static IDispatch g_vm = { &g_vm_vtbl };

static HRESULT WINAPI vs_qi(IActiveScriptSite *s, REFIID iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI vs_ref(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI vs_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = 1033; return S_OK; }
static HRESULT WINAPI vs_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{
    (void)s; (void)t;
    if (!lstrcmpW(n, L"host") && (m & SCRIPTINFO_IUNKNOWN)) { *u = (IUnknown *)&g_vh; return S_OK; }
    if (!lstrcmpW(n, L"migobj") && (m & SCRIPTINFO_IUNKNOWN)) { vm_addref(&g_vm); *u = (IUnknown *)&g_vm; return S_OK; }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI vs_ver(IActiveScriptSite *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI vs_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI vs_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI vs_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI vs_void(IActiveScriptSite *s) { (void)s; return S_OK; }
static IActiveScriptSiteVtbl g_vs_vtbl = { vs_qi, vs_ref, vs_ref, vs_lcid, vs_item, vs_ver, vs_term, vs_state, vs_err, vs_void, vs_void };
static IActiveScriptSite g_vs = { &g_vs_vtbl };

static IDispatch *vbs_call0(IDispatch *disp, const WCHAR *name)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    if (FAILED(IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm, 1, 1033, &id))) return NULL;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT res;
    VariantInit(&res);
    HRESULT hr = IDispatch_Invoke(disp, id, &IID_NULL, 1033, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    if (FAILED(hr) || res.vt != VT_DISPATCH) { VariantClear(&res); return NULL; }
    return res.pdispVal;
}

static IDispatch *vbs_call1_i4(IDispatch *disp, const WCHAR *name, LONG arg)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    if (FAILED(IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm, 1, 1033, &id))) return NULL;
    VARIANT a; VariantInit(&a); a.vt = VT_I4; a.lVal = arg;
    DISPPARAMS dp = { &a, NULL, 1, 0 };
    VARIANT res; VariantInit(&res);
    HRESULT hr = IDispatch_Invoke(disp, id, &IID_NULL, 1033, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    if (FAILED(hr) || res.vt != VT_DISPATCH) { VariantClear(&res); return NULL; }
    return res.pdispVal;
}

static BOOL vbs_setup(IActiveScript **out_as, IDispatch **out_disp)
{
    static const WCHAR kCode[] =
        L"Class BoomObj\r\n"
        L"  Private Sub Class_Terminate()\r\n"
        L"    host.boom\r\n"
        L"  End Sub\r\n"
        L"End Class\r\n"
        L"Class ChainNode\r\n"
        L"  Public nxt\r\n"
        L"  Private Sub Class_Terminate()\r\n"
        L"    host.tick\r\n"
        L"  End Sub\r\n"
        L"End Class\r\n"
        L"Class HolderObj\r\n"
        L"  Public child\r\n"
        L"End Class\r\n"
        L"Function MakeHolder()\r\n"
        L"  Dim h\r\n"
        L"  Set h = New HolderObj\r\n"
        L"  Set h.child = migobj\r\n"
        L"  Set MakeHolder = h\r\n"
        L"End Function\r\n"
        L"Function MakeBoom()\r\n"
        L"  Set MakeBoom = New BoomObj\r\n"
        L"End Function\r\n"
        L"Function MakeChain(n)\r\n"
        L"  Dim i, h, cur\r\n"
        L"  Set h = New ChainNode\r\n"
        L"  Set cur = h\r\n"
        L"  For i = 2 To n\r\n"
        L"    Set cur.nxt = New ChainNode\r\n"
        L"    Set cur = cur.nxt\r\n"
        L"  Next\r\n"
        L"  Set MakeChain = h\r\n"
        L"End Function\r\n";

    IActiveScript *as = NULL;
    IActiveScriptParse *ap = NULL;
    HRESULT hr = CoCreateInstance(&kClsidVbs, NULL, CLSCTX_INPROC_SERVER, &kIidScript, (void **)&as);
    if (FAILED(hr) || !as) return FALSE;
    hr = IActiveScript_QueryInterface(as, &kIidParse, (void **)&ap);
    if (FAILED(hr) || !ap) { IActiveScript_Release(as); return FALSE; }
    IActiveScript_SetScriptSite(as, &g_vs);
    ap->lpVtbl->InitNew(ap);
    IActiveScript_AddNamedItem(as, L"host", SCRIPTITEM_ISVISIBLE);
    IActiveScript_AddNamedItem(as, L"migobj", SCRIPTITEM_ISVISIBLE);
    hr = ap->lpVtbl->ParseScriptText(ap, kCode, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    ap->lpVtbl->Release(ap);
    if (FAILED(hr)) { IActiveScript_Close(as); IActiveScript_Release(as); return FALSE; }
    IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED);
    IDispatch *disp = NULL;
    hr = IActiveScript_GetScriptDispatch(as, NULL, &disp);
    if (FAILED(hr) || !disp) { IActiveScript_Close(as); IActiveScript_Release(as); return FALSE; }
    *out_as = as;
    *out_disp = disp;
    return TRUE;
}

typedef struct {
    void *main_B;
    void *mig_fiber;
    IDispatch *boom_obj;
    HANDLE ev_parked;
    HANDLE ev_B_done;
    volatile int chain_ok_on_B;
} VbsMigCtx;

static VOID CALLBACK vbs_mig_fiber_proc(PVOID p)
{
    VbsMigCtx *ctx = (VbsMigCtx *)p;
    g_vbs_mode = 2;
    /* Starts ScriptDispatchObj::Release() on Thread A -> Class_Terminate switches to main_A ->
     * Thread B resumes this fiber -> Release() finishes on Thread B (must NOT underflow nested to 0xFFFFFFFF!). */
    IDispatch_Release(ctx->boom_obj);
    ctx->boom_obj = NULL;
    SwitchToFiber(ctx->main_B);
}

static DWORD WINAPI vbs_mig_thread_A(PVOID p)
{
    VbsMigCtx *ctx = (VbsMigCtx *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_vbs_main_A = ConvertThreadToFiber(NULL);
    IActiveScript *as = NULL;
    IDispatch *disp = NULL;
    g_mig_disp_refs = 0;
    if (vbs_setup(&as, &disp)) {
        ctx->boom_obj = vbs_call0(disp, L"MakeHolder");
        if (ctx->boom_obj) {
            ctx->mig_fiber = CreateFiber(0, vbs_mig_fiber_proc, ctx);
            SwitchToFiber(ctx->mig_fiber);
            SetEvent(ctx->ev_parked);
            WaitForSingleObject(ctx->ev_B_done, 10000);
        } else {
            SetEvent(ctx->ev_parked);
        }
        IDispatch_Release(disp);
        IActiveScript_Close(as);
        IActiveScript_Release(as);
    } else {
        SetEvent(ctx->ev_parked);
    }
    CoUninitialize();
    return 0;
}

static DWORD WINAPI vbs_mig_thread_B(PVOID p)
{
    VbsMigCtx *ctx = (VbsMigCtx *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    ctx->main_B = ConvertThreadToFiber(NULL);
    WaitForSingleObject(ctx->ev_parked, 10000);
    if (ctx->mig_fiber) {
        SwitchToFiber(ctx->mig_fiber);
        DeleteFiber(ctx->mig_fiber);
        ctx->mig_fiber = NULL;
    }
    /* Now verify Thread B's s_release_nested_ did NOT underflow to 0xFFFFFFFF:
     * releasing a deep chain must drain every single ChainNode (all 1200 Class_Terminate calls!). */
    IActiveScript *as = NULL;
    IDispatch *disp = NULL;
    if (vbs_setup(&as, &disp)) {
        IDispatch *head = vbs_call1_i4(disp, L"MakeChain", 1200);
        if (head) {
            g_vbs_ticks = 0;
            IDispatch_Release(head);
            if (g_vbs_ticks == 1200) ctx->chain_ok_on_B = 1;
        }
        IDispatch_Release(disp);
        IActiveScript_Close(as);
        IActiveScript_Release(as);
    }
    SetEvent(ctx->ev_B_done);
    CoUninitialize();
    return 0;
}

static void test_script_release_unwind(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IActiveScript *as = NULL;
    IDispatch *disp = NULL;
    CHECK(vbs_setup(&as, &disp), "VBScript setup failed");
    if (as && disp) {
        IDispatch *b = vbs_call0(disp, L"MakeBoom");
        CHECK(b != NULL, "MakeBoom failed");
        if (b) {
            g_vbs_mode = 1;
            int jumped = 0;
            if (!setjmp(g_vbs_jb)) {
                IDispatch_Release(b);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1, "Class_Terminate longjmp did not fire");
        }
        /* After longjmp out of ScriptDispatchObj::Release, nested must be back to 0 so
         * releasing a 1500-node chain (hitting tt_stack_ends deferral) drains ALL 1500 nodes! */
        IDispatch *head = vbs_call1_i4(disp, L"MakeChain", 1500);
        CHECK(head != NULL, "MakeChain(1500) failed");
        if (head) {
            g_vbs_ticks = 0;
            IDispatch_Release(head);
            CHECK(g_vbs_ticks == 1500, "deferred waiting drain broken after unwind: ticks=%ld (expected 1500)", (long)g_vbs_ticks);
        }
        IDispatch_Release(disp);
        IActiveScript_Close(as);
        IActiveScript_Release(as);
    }
    CoUninitialize();

    /* Cross-thread fiber migration during Class_Terminate: Thread B's nested must NOT underflow! */
    VbsMigCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.ev_parked = CreateEventW(NULL, TRUE, FALSE, NULL);
    mctx.ev_B_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE thB = CreateThread(NULL, 0, vbs_mig_thread_B, &mctx, 0, NULL);
    HANDLE thA = CreateThread(NULL, 0, vbs_mig_thread_A, &mctx, 0, NULL);
    CHECK(WaitForSingleObject(thA, 15000) == WAIT_OBJECT_0, "vbs mig Thread A timed out");
    CHECK(WaitForSingleObject(thB, 15000) == WAIT_OBJECT_0, "vbs mig Thread B timed out");
    CHECK(mctx.chain_ok_on_B == 1, "vbs Thread B nested underflowed (ticks=%ld)", (long)g_vbs_ticks);
    CloseHandle(thA);
    CloseHandle(thB);
    CloseHandle(mctx.ev_parked);
    CloseHandle(mctx.ev_B_done);
}

/* =========================================================================
 * 5. rpc_rt.cpp in-process ncalrpc t_call & impersonation unwind (#24)
 * ========================================================================= */
#define RPC_U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)
#define RPC_PSZ ((unsigned)sizeof(void *))

static void * __RPC_USER p0_midl_alloc(size_t n) { return malloc(n); }
static void __RPC_USER p0_midl_free(void *p) { free(p); }

static const GUID kP0RpcIf = { 0x62d91e40, 0x1440, 0x4b5c, { 0x91, 0x24, 0x52, 0xaa, 0xbb, 0xcc, 0xdd, 0x24 } };
static const RPC_SYNTAX_IDENTIFIER kP0Ndr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
};

static volatile LONG g_rpc_mode;
static volatile LONG g_rpc_sec_hits;
static volatile LONG g_rpc_sec_imp_ok;
static volatile LONG g_rpc_sec_prev_reverted;
static volatile LONG g_rpc_mgr_hits;
static volatile LONG g_rpc_mgr_imp_ok;
static volatile LONG g_rpc_veh_armed;
static volatile DWORD g_rpc_cli_tid;
static volatile DWORD g_rpc_veh_code;
static jmp_buf g_rpc_veh_jb;

static LONG CALLBACK p0_rpc_veh(EXCEPTION_POINTERS *ep)
{
    if (g_rpc_veh_armed && GetCurrentThreadId() == g_rpc_cli_tid && ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == 0xE0002401u ||
         ep->ExceptionRecord->ExceptionCode == 0xE0002402u ||
         ep->ExceptionRecord->ExceptionCode == RPC_S_ACCESS_DENIED)) {
        g_rpc_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_rpc_veh_armed = 0;
        longjmp(g_rpc_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL rpc_has_thread_token(DWORD *err_out)
{
    HANDLE tok = NULL;
    BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
    if (err_out) *err_out = ok ? 0 : GetLastError();
    if (tok) CloseHandle(tok);
    return ok;
}

static RPC_STATUS RPC_ENTRY p0_rpc_sec_cb(RPC_IF_HANDLE ifh, void *ctx)
{
    (void)ifh; (void)ctx;
    g_rpc_srv_tid = GetCurrentThreadId();
    InterlockedIncrement(&g_rpc_sec_hits);
    LONG m = g_rpc_mode;
    if (m >= 2) {
        DWORD err = 0;
        if (!rpc_has_thread_token(&err) && err == ERROR_NO_TOKEN)
            InterlockedIncrement(&g_rpc_sec_prev_reverted);
    }
    if (m == 1) {
        /* Impersonate, verify active token, then raise SEH without reverting! */
        if (RpcImpersonateClient(NULL) == RPC_S_OK && rpc_has_thread_token(NULL))
            InterlockedIncrement(&g_rpc_sec_imp_ok);
        RaiseException(0xE0002401u, 0, 0, NULL);
    } else if (m == 2) {
        /* Impersonate and allow manager routine to run (manager raises SEH without reverting). */
        if (RpcImpersonateClient(NULL) == RPC_S_OK && rpc_has_thread_token(NULL))
            InterlockedIncrement(&g_rpc_sec_imp_ok);
        return RPC_S_OK;
    } else if (m == 3) {
        /* Impersonate + local longjmp & __builtin_longjmp inside sec callback, then allow manager (returns without reverting). */
        if (RpcImpersonateClient(NULL) == RPC_S_OK && rpc_has_thread_token(NULL))
            InterlockedIncrement(&g_rpc_sec_imp_ok);
        jmp_buf jb;
        if (!setjmp(jb)) longjmp(jb, 1);
        void *bjb[5];
        if (!__builtin_setjmp(bjb)) __builtin_longjmp(bjb, 1);
        return RPC_S_OK;
    }
    return RPC_S_OK;
}

static LONG __stdcall p0_rpc_srv_op(handle_t h, LONG mode, LONG val, LONG *out_v)
{
    (void)h;
    InterlockedIncrement(&g_rpc_mgr_hits);
    if (mode == 2) {
        if (rpc_has_thread_token(NULL)) InterlockedIncrement(&g_rpc_mgr_imp_ok);
        RaiseException(0xE0002402u, 0, 0, NULL);
    }
    *out_v = val + 24;
    return 240;
}

static const unsigned char kP0RpcTypeFmt[] = { 0x00, 0x00 };
static const unsigned char kP0RpcProcFmt[] = {
    0x00, 0x00, RPC_U16(0), RPC_U16(4 * RPC_PSZ),
    0x32, 0x00, RPC_U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    RPC_U16(0x0048), RPC_U16(1 * RPC_PSZ), 0x08, 0x00,
    RPC_U16(0x0048), RPC_U16(2 * RPC_PSZ), 0x08, 0x00,
    RPC_U16(0x0150), RPC_U16(3 * RPC_PSZ), 0x08, 0x00,
    RPC_U16(0x0070), RPC_U16(4 * RPC_PSZ), 0x08, 0x00,
};
static const unsigned short kP0RpcOffsets[] = { 0 };
static const SERVER_ROUTINE kP0RpcRoutines[] = { (SERVER_ROUTINE)p0_rpc_srv_op };
static RPC_DISPATCH_FUNCTION kP0RpcDispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kP0RpcDisp = { 1, kP0RpcDispFns, 0 };
static RPC_SERVER_INTERFACE kP0RpcSrvIf;
static RPC_CLIENT_INTERFACE kP0RpcCliIf;
static MIDL_STUB_DESC kP0RpcSrvDesc, kP0RpcCliDesc;
static MIDL_SERVER_INFO kP0RpcSrvInfo;

static LONG p0_rpc_call(handle_t h, LONG mode, LONG val, LONG *out_v)
{
#ifdef _WIN64
    return (LONG)NdrClientCall2(&kP0RpcCliDesc, kP0RpcProcFmt, h, mode, val, out_v).Simple;
#else
    void *frame[4] = { h, (void *)(intptr_t)mode, (void *)(intptr_t)val, out_v };
    return (LONG)NdrClientCall2(&kP0RpcCliDesc, kP0RpcProcFmt, frame).Simple;
#endif
}

static void test_rpc_tcall_unwind(void)
{
    /* Outside any RPC call: t_call must be NULL and no thread token active. */
    CHECK(RpcImpersonateClient(NULL) == RPC_S_NO_CALL_ACTIVE, "outer RpcImpersonateClient(NULL)");
    CHECK(RpcRevertToSelf() == RPC_S_NO_CALL_ACTIVE, "outer RpcRevertToSelf()");

    /* Keep test_loader_lock_dll.dll loaded so conn_thread exit fires llk_note(DLL_THREAD_DETACH) on conn_thread. */
    char exe[MAX_PATH], dir[MAX_PATH], dll_path[MAX_PATH * 2];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    strcpy(dir, exe);
    char *sl = strrchr(dir, '\\');
    if (sl) *sl = 0;
    snprintf(dll_path, sizeof(dll_path), "%s\\test_loader_lock_dll.dll", dir);
    HMODULE detach_probe = LoadLibraryA(dll_path);

    kP0RpcSrvIf.Length = sizeof(kP0RpcSrvIf);
    kP0RpcSrvIf.InterfaceId.SyntaxGUID = kP0RpcIf;
    kP0RpcSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kP0RpcSrvIf.TransferSyntax = kP0Ndr20;
    kP0RpcSrvIf.DispatchTable = &kP0RpcDisp;
    kP0RpcSrvIf.InterpreterInfo = &kP0RpcSrvInfo;
    kP0RpcCliIf.Length = sizeof(kP0RpcCliIf);
    kP0RpcCliIf.InterfaceId = kP0RpcSrvIf.InterfaceId;
    kP0RpcCliIf.TransferSyntax = kP0Ndr20;
    kP0RpcSrvDesc.RpcInterfaceInformation = &kP0RpcSrvIf;
    kP0RpcSrvDesc.pfnAllocate = p0_midl_alloc;
    kP0RpcSrvDesc.pfnFree = p0_midl_free;
    kP0RpcSrvDesc.pFormatTypes = kP0RpcTypeFmt;
    kP0RpcSrvDesc.Version = 0x50002;
    kP0RpcSrvDesc.MIDLVersion = 0x8000253;
    kP0RpcCliDesc = kP0RpcSrvDesc;
    kP0RpcCliDesc.RpcInterfaceInformation = &kP0RpcCliIf;
    kP0RpcSrvInfo.pStubDesc = &kP0RpcSrvDesc;
    kP0RpcSrvInfo.DispatchTable = kP0RpcRoutines;
    kP0RpcSrvInfo.ProcString = kP0RpcProcFmt;
    kP0RpcSrvInfo.FmtStringOffset = kP0RpcOffsets;

    char ep[64];
    snprintf(ep, sizeof(ep), "p0_fib_rpc_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIfEx(&kP0RpcSrvIf, NULL, NULL, 0, 10, p0_rpc_sec_cb) == RPC_S_OK, "RpcServerRegisterIfEx");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "RpcServerListen");

    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "Compose");
    CHECK(RpcBindingFromStringBindingA(sb, &bh) == RPC_S_OK, "FromStringBinding");

    g_rpc_cli_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, p0_rpc_veh);
    if (bh) {
        LONG out_v = 0;

        /* Call 1: security callback impersonates and raises SEH without reverting. */
        g_rpc_mode = 1;
        g_rpc_veh_code = 0;
        if (!setjmp(g_rpc_veh_jb)) {
            g_rpc_veh_armed = 1;
            (void)p0_rpc_call(bh, 1, 10, &out_v);
            g_rpc_veh_armed = 0;
        }
        CHECK(g_rpc_veh_code == 0xE0002401u, "RPC call 1 SEH code=0x%08lx", (unsigned long)g_rpc_veh_code);

        /* Call 2: same conn_thread must have reverted impersonation; manager impersonates & raises SEH. */
        g_rpc_mode = 2;
        g_rpc_veh_code = 0;
        if (!setjmp(g_rpc_veh_jb)) {
            g_rpc_veh_armed = 1;
            (void)p0_rpc_call(bh, 2, 10, &out_v);
            g_rpc_veh_armed = 0;
        }
        CHECK(g_rpc_veh_code == 0xE0002402u, "RPC call 2 manager SEH code=0x%08lx", (unsigned long)g_rpc_veh_code);

        /* Call 3: same conn_thread must have reverted; sec_cb impersonates + longjmp/__builtin_longjmp, manager returns. */
        g_rpc_mode = 3;
        out_v = 0;
        LONG r3 = p0_rpc_call(bh, 3, 10, &out_v);
        CHECK(r3 == 240 && out_v == 34, "RPC call 3 r=%ld out=%ld", (long)r3, (long)out_v);

        /* Call 4: verifies Call 3's un-reverted impersonation was reverted cleanly. */
        g_rpc_mode = 4;
        out_v = 0;
        LONG r4 = p0_rpc_call(bh, 4, 20, &out_v);
        CHECK(r4 == 240 && out_v == 44, "RPC call 4 r=%ld out=%ld", (long)r4, (long)out_v);

        CHECK(g_rpc_sec_hits == 4, "rpc sec hits=%ld expected 4", (long)g_rpc_sec_hits);
        CHECK(g_rpc_sec_imp_ok == 3, "rpc sec imp ok=%ld expected 3", (long)g_rpc_sec_imp_ok);
        CHECK(g_rpc_sec_prev_reverted == 3, "rpc prev reverted=%ld expected 3", (long)g_rpc_sec_prev_reverted);
        CHECK(g_rpc_mgr_hits == 3 && g_rpc_mgr_imp_ok == 1, "rpc mgr hits=%ld imp=%ld", (long)g_rpc_mgr_hits, (long)g_rpc_mgr_imp_ok);

        RpcBindingFree(&bh);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (sb) RpcStringFreeA(&sb);

    RpcMgmtStopServerListening(NULL);
    RpcServerUnregisterIf(&kP0RpcSrvIf, NULL, TRUE);

    /* Wait briefly for conn_thread exit DLL_THREAD_DETACH check (t_call == NULL & ERROR_NO_TOKEN on conn_thread). */
    for (int i = 0; i < 100 && !g_rpc_detach_checked; i++) Sleep(10);
    if (detach_probe) {
        CHECK(g_rpc_detach_checked == 1, "conn_thread DLL_THREAD_DETACH probe did not fire");
        CHECK(g_rpc_detach_tcall_ok == 1, "conn_thread t_call not cleared on exit");
        CHECK(g_rpc_detach_notok_ok == 1, "conn_thread impersonation token leaked on exit");
        FreeLibrary(detach_probe);
    }
}

int main(void)
{
    test_clipboard_render_unwind();
    test_hooks_unwind_and_migration();
    test_loader_dllmain_unwind();
    test_script_release_unwind();
    test_rpc_tcall_unwind();

    if (fails) {
        printf("TEST_P0_FIB_UNGUARDED_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P0_FIB_UNGUARDED_1440 OK\n");
    return 0;
}
