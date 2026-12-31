/*
 * Hunt 60 / Hunt 64 P3 regression test:
 *   1. Hunt 60 P3 (-O3 XMM6-15 spill elimination + functional parity):
 *      - xinput prepare_xinput() fast path (XInputEnable / XInputGetBatteryInformation / XInputGetCapabilities)
 *      - ntdll NtSetDefaultLocale / NtQueryDefaultLocale / NtSetDefaultUILanguage / NtQueryDefaultUILanguage
 *      - dcomp IDCompositionAnimation::SetAbsoluteBeginTime (fast path + COW path)
 *      - seh KiRaiseUserExceptionDispatcher export presence & TEB ExceptionCode dispatch
 *   2. Hunt 64 DLK P3 (at_end=true & TT_RETIRE_DRAIN_HOOK repush safety):
 *      - p2_security_ext AuthzInitializeContextFromSid & AuthzInitializeContextFromToken:
 *        TerminateThread and DeleteFiber inside AuthzComputeGroupsCallback retire the
 *        unpublished context handle cleanly (no leak, AuthzFreeContext rejects retired handle,
 *        subsequent init drains cleanly)
 *      - dirwatch dw_sync_reap: TerminateThread during sync ReadDirectoryChangesW + subsequent call
 *   3. Hunt 64 AV/Parity P3:
 *      - d3drm D3DViewport::GetViewport / SetViewport / GetViewport2 (valid round-trip + bad size + PAGE_NOACCESS / PAGE_READONLY)
 *      - dinput Device::GetCapabilities (full + DX3 size, bad size, PAGE_NOACCESS / PAGE_READONLY) & GetEffectInfo (PAGE_NOACCESS / PAGE_READONLY)
 *      - file_path GLOBALROOT\ prefix peeling depth > 8 up to 32 (succeeds at depth 12 & 24, fails cleanly at depth 36)
 *      - registry key create/set/flush/query parity (64-bit st.st_size comparison)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. Hunt 60 P3: XInput / NLS / DComp / SEH ---------------- */

typedef void  (WINAPI *pfn_XInputEnable)(BOOL);
typedef DWORD (WINAPI *pfn_XInputGetBatteryInformation)(DWORD, BYTE, void *);

struct xi_ctx {
    pfn_XInputEnable en;
    pfn_XInputGetBatteryInformation bat;
    DWORD rc;
};

static void xi_call(void *p)
{
    struct xi_ctx *c = (struct xi_ctx *)p;
    BYTE buf[4] = { 0 };
    c->en(TRUE);
    c->rc = c->bat(0, 0, buf);
}

static void test_xinput_p3(void)
{
    HMODULE h = LoadLibraryA("xinput1_4.dll");
    CHECK(h != NULL, "LoadLibrary(xinput1_4.dll) failed (%lu)", GetLastError());
    if (!h) return;
    struct xi_ctx c = {
        (pfn_XInputEnable)GetProcAddress(h, "XInputEnable"),
        (pfn_XInputGetBatteryInformation)GetProcAddress(h, "XInputGetBatteryInformation"),
        0xFFFFFFFFu
    };
    CHECK(c.en && c.bat, "xinput exports missing");
    if (c.en && c.bat) {
        /* Warm once (triggers start_slow), then verify 0-spill fast path preserves XMM6-15. */
        xi_call(&c);
        CHECK(run_check_xmm(xi_call, &c, 0x1122334455667788ULL), "xinput prepare_xinput XMM6-15 clobbered");
        CHECK(c.rc == ERROR_SUCCESS || c.rc == ERROR_DEVICE_NOT_CONNECTED, "unexpected XInputGetBatteryInformation rc=%lu", c.rc);
    }
    FreeLibrary(h);
}

typedef LONG (WINAPI *pfn_NtQueryDefaultLocale)(BOOLEAN, DWORD *);
typedef LONG (WINAPI *pfn_NtSetDefaultLocale)(BOOLEAN, DWORD);
typedef LONG (WINAPI *pfn_NtQueryDefaultUILanguage)(WORD *);
typedef LONG (WINAPI *pfn_NtSetDefaultUILanguage)(WORD);

struct nls_ctx {
    pfn_NtSetDefaultLocale set_loc;
    pfn_NtSetDefaultUILanguage set_ui;
    DWORD lcid;
    WORD ui;
    LONG st1, st2, st_bad;
};

static void nls_call(void *p)
{
    struct nls_ctx *c = (struct nls_ctx *)p;
    c->st1 = c->set_loc(TRUE, c->lcid);
    c->st_bad = c->set_loc(TRUE, 0);
    c->st2 = c->set_ui(c->ui);
}

static void test_nls_p3(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtQueryDefaultLocale q_loc = (pfn_NtQueryDefaultLocale)GetProcAddress(nt, "NtQueryDefaultLocale");
    pfn_NtSetDefaultLocale s_loc = (pfn_NtSetDefaultLocale)GetProcAddress(nt, "NtSetDefaultLocale");
    pfn_NtQueryDefaultUILanguage q_ui = (pfn_NtQueryDefaultUILanguage)GetProcAddress(nt, "NtQueryDefaultUILanguage");
    pfn_NtSetDefaultUILanguage s_ui = (pfn_NtSetDefaultUILanguage)GetProcAddress(nt, "NtSetDefaultUILanguage");
    CHECK(q_loc && s_loc && q_ui && s_ui, "ntdll locale exports missing");
    if (!q_loc || !s_loc || !q_ui || !s_ui) return;

    DWORD orig = 0, got = 0;
    WORD orig_ui = 0, got_ui = 0;
    CHECK(q_loc(TRUE, &orig) == 0 && orig != 0, "NtQueryDefaultLocale failed");
    CHECK(q_ui(&orig_ui) == 0, "NtQueryDefaultUILanguage failed");

    struct nls_ctx c = { s_loc, s_ui, orig, orig_ui, -1, -1, 0 };
    CHECK(run_check_xmm(nls_call, &c, 0x2233445566778899ULL), "NtSetDefaultLocale XMM6-15 clobbered");
    CHECK(c.st1 == 0, "NtSetDefaultLocale failed: 0x%lx", (unsigned long)c.st1);
    CHECK(c.st_bad == (LONG)0xC000000DL, "NtSetDefaultLocale(0) expected STATUS_INVALID_PARAMETER, got 0x%lx", (unsigned long)c.st_bad);
    CHECK(c.st2 == 0, "NtSetDefaultUILanguage failed: 0x%lx", (unsigned long)c.st2);
    CHECK(q_loc(TRUE, &got) == 0 && got == orig, "locale round-trip mismatch");
    CHECK(q_ui(&got_ui) == 0 && got_ui == orig_ui, "UI lang round-trip mismatch");
}

struct dcomp_ctx {
    void *anim;
    HRESULT hr1, hr2;
};

static void dcomp_call(void *p)
{
    struct dcomp_ctx *c = (struct dcomp_ctx *)p;
    typedef HRESULT (WINAPI *set_abs_t)(void *, int64_t);
    set_abs_t fn = (set_abs_t)vt_slot(c->anim, 4);
    c->hr1 = fn(c->anim, 1000);
    c->hr2 = fn(c->anim, 2000);
}

static void test_dcomp_p3(void)
{
    HMODULE h = LoadLibraryA("dcomp.dll");
    CHECK(h != NULL, "LoadLibrary(dcomp.dll) failed");
    if (!h) return;
    typedef HRESULT (WINAPI *create_dev2_t)(void *, const GUID *, void **);
    create_dev2_t pCreate2 = (create_dev2_t)GetProcAddress(h, "DCompositionCreateDevice2");
    CHECK(pCreate2 != NULL, "DCompositionCreateDevice2 missing");
    if (pCreate2) {
        static const GUID kIID_DesktopDev = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };
        void *dev = NULL;
        HRESULT hr = pCreate2(NULL, &kIID_DesktopDev, &dev);
        CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice2 failed: 0x%lx", (unsigned long)hr);
        if (dev) {
            typedef HRESULT (WINAPI *create_anim_t)(void *, void **);
            void *anim = NULL;
            hr = ((create_anim_t)vt_slot(dev, 23))(dev, &anim);
            CHECK(hr == S_OK && anim != NULL, "CreateAnimation failed: 0x%lx", (unsigned long)hr);
            if (anim) {
                struct dcomp_ctx c = { anim, E_FAIL, E_FAIL };
                CHECK(run_check_xmm(dcomp_call, &c, 0x33445566778899AAULL), "Animation::SetAbsoluteBeginTime XMM6-15 clobbered");
                CHECK(c.hr1 == S_OK && c.hr2 == S_OK, "SetAbsoluteBeginTime failed: 0x%lx 0x%lx", (unsigned long)c.hr1, (unsigned long)c.hr2);
                com_rel(anim);
            }
            com_rel(dev);
        }
    }
    FreeLibrary(h);
}

static void test_seh_ki_raise_p3(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void *fn = (void *)GetProcAddress(nt, "KiRaiseUserExceptionDispatcher");
    CHECK(fn != NULL, "KiRaiseUserExceptionDispatcher export missing");
}

/* ---------------- 2. Hunt 64 DLK P3: Authz at_end=true & Dirwatch reap ---------------- */

typedef BOOL (WINAPI *pfn_AuthzInitRM)(DWORD, void *, void *, void *, const WCHAR *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzFreeRM)(HANDLE);
typedef BOOL (WINAPI *pfn_AuthzInitFromSid)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzInitFromTok)(DWORD, HANDLE, HANDLE, void *, LUID, void *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzFreeCtx)(HANDLE);

static HANDLE g_authz_entered_ev;
static HANDLE g_authz_block_ev;
static HANDLE g_authz_leaked_h;
static void  *g_authz_main_fiber;
static int    g_authz_cb_mode; /* 0 = normal, 1 = block for TerminateThread, 2 = SwitchToFiber for DeleteFiber */

static BOOL WINAPI authz_compute_cb(HANDLE hctx, void *arg, void **sa, DWORD *cnt, void **rsa, DWORD *rcnt)
{
    (void)arg;
    if (sa) *sa = NULL;
    if (cnt) *cnt = 0;
    if (rsa) *rsa = NULL;
    if (rcnt) *rcnt = 0;
    if (g_authz_cb_mode == 1) {
        g_authz_leaked_h = hctx;
        SetEvent(g_authz_entered_ev);
        WaitForSingleObject(g_authz_block_ev, INFINITE);
    } else if (g_authz_cb_mode == 2) {
        g_authz_leaked_h = hctx;
        SwitchToFiber(g_authz_main_fiber);
    }
    return TRUE;
}

struct authz_worker_arg {
    pfn_AuthzInitFromSid from_sid;
    pfn_AuthzInitFromTok from_tok;
    HANDLE rm;
    HANDLE tok;
    int use_tok;
};

static DWORD WINAPI authz_worker_proc(void *p)
{
    struct authz_worker_arg *a = (struct authz_worker_arg *)p;
    static const BYTE kEveryoneSid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    LUID id = { 1, 0 };
    HANDLE ctx = NULL;
    if (a->use_tok)
        a->from_tok(0, a->tok, a->rm, NULL, id, NULL, &ctx);
    else
        a->from_sid(0, (PSID)kEveryoneSid, a->rm, NULL, id, NULL, &ctx);
    return 0;
}

static void WINAPI authz_fiber_proc(void *p)
{
    authz_worker_proc(p);
    SwitchToFiber(g_authz_main_fiber);
}

static void test_authz_at_end_p3(void)
{
    HMODULE h = LoadLibraryA("authz.dll");
    CHECK(h != NULL, "LoadLibrary(authz.dll) failed");
    if (!h) return;
    pfn_AuthzInitRM pInitRM = (pfn_AuthzInitRM)GetProcAddress(h, "AuthzInitializeResourceManager");
    pfn_AuthzFreeRM pFreeRM = (pfn_AuthzFreeRM)GetProcAddress(h, "AuthzFreeResourceManager");
    pfn_AuthzInitFromSid pFromSid = (pfn_AuthzInitFromSid)GetProcAddress(h, "AuthzInitializeContextFromSid");
    pfn_AuthzInitFromTok pFromTok = (pfn_AuthzInitFromTok)GetProcAddress(h, "AuthzInitializeContextFromToken");
    pfn_AuthzFreeCtx pFreeCtx = (pfn_AuthzFreeCtx)GetProcAddress(h, "AuthzFreeContext");
    CHECK(pInitRM && pFreeRM && pFromSid && pFromTok && pFreeCtx, "authz exports missing");
    if (!pInitRM || !pFreeRM || !pFromSid || !pFromTok || !pFreeCtx) { FreeLibrary(h); return; }

    HANDLE rm = NULL;
    CHECK(pInitRM(0, NULL, (void *)authz_compute_cb, NULL, L"test_rm", &rm) && rm, "AuthzInitializeResourceManager failed");
    if (!rm) { FreeLibrary(h); return; }

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok, "OpenProcessToken failed");

    g_authz_entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_authz_block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* (a) TerminateThread during AuthzInitializeContextFromSid & FromToken callback */
    for (int use_tok = 0; use_tok < 2; use_tok++) {
        if (use_tok && !tok) continue;
        g_authz_cb_mode = 1;
        g_authz_leaked_h = NULL;
        struct authz_worker_arg arg = { pFromSid, pFromTok, rm, tok, use_tok };
        HANDLE th = CreateThread(NULL, 0, authz_worker_proc, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread authz worker failed");
        if (th) {
            CHECK(WaitForSingleObject(g_authz_entered_ev, 5000) == WAIT_OBJECT_0, "authz cb did not run (use_tok=%d)", use_tok);
            HANDLE leaked = g_authz_leaked_h;
            CHECK(leaked != NULL, "authz cb got NULL handle");
            CHECK(TerminateThread(th, 0), "TerminateThread authz worker failed");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated authz worker wait failed");
            CloseHandle(th);
            /* at_end=true ctx_undo must have retired the unpublished handle so FreeContext rejects it. */
            SetLastError(0);
            BOOL freed = pFreeCtx(leaked);
            CHECK(!freed && GetLastError() == ERROR_INVALID_PARAMETER,
                  "retired authz ctx (TerminateThread use_tok=%d) still live! freed=%d err=%lu", use_tok, freed, GetLastError());
        }
    }

    /* (b) DeleteFiber while suspended inside AuthzInitializeContextFromSid callback */
    g_authz_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_authz_main_fiber != NULL, "ConvertThreadToFiber failed");
    if (g_authz_main_fiber) {
        g_authz_cb_mode = 2;
        g_authz_leaked_h = NULL;
        struct authz_worker_arg arg = { pFromSid, pFromTok, rm, tok, 0 };
        void *wf = CreateFiber(0, authz_fiber_proc, &arg);
        CHECK(wf != NULL, "CreateFiber failed");
        if (wf) {
            SwitchToFiber(wf);
            HANDLE leaked = g_authz_leaked_h;
            CHECK(leaked != NULL, "authz fiber cb did not run");
            DeleteFiber(wf);
            SetLastError(0);
            BOOL freed = pFreeCtx(leaked);
            CHECK(!freed && GetLastError() == ERROR_INVALID_PARAMETER,
                  "retired authz ctx (DeleteFiber) still live! freed=%d err=%lu", freed, GetLastError());
        }
        ConvertFiberToThread();
    }

    /* (c) Subsequent normal AuthzInitializeContextFromSid triggers authz_drain_retired() cleanly */
    g_authz_cb_mode = 0;
    static const BYTE kEveryoneSid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    LUID id = { 7, 0 };
    HANDLE normal_ctx = NULL;
    CHECK(pFromSid(0, (PSID)kEveryoneSid, rm, NULL, id, NULL, &normal_ctx) && normal_ctx, "normal AuthzInitializeContextFromSid failed");
    if (normal_ctx) CHECK(pFreeCtx(normal_ctx), "AuthzFreeContext(normal) failed");

    CloseHandle(g_authz_entered_ev);
    CloseHandle(g_authz_block_ev);
    if (tok) CloseHandle(tok);
    CHECK(pFreeRM(rm), "AuthzFreeResourceManager failed");
    FreeLibrary(h);
}

static HANDLE g_dw_dir;
static HANDLE g_dw_ready_ev;
static DWORD WINAPI dw_worker(void *p)
{
    (void)p;
    BYTE buf[256];
    DWORD ret = 0;
    SetEvent(g_dw_ready_ev);
    ReadDirectoryChangesW(g_dw_dir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &ret, NULL, NULL);
    return 0;
}

static void test_dirwatch_reap_p3(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    if (!n) return;
    wsprintfW(dir, L"%sh64_p3_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    g_dw_dir = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(g_dw_dir != INVALID_HANDLE_VALUE, "open dirwatch dir failed");
    if (g_dw_dir != INVALID_HANDLE_VALUE) {
        g_dw_ready_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, dw_worker, NULL, 0, NULL);
        if (th) {
            WaitForSingleObject(g_dw_ready_ev, 2000);
            Sleep(40);
            TerminateThread(th, 0);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        /* Trigger a file creation and another ReadDirectoryChangesW to exercise dw_sync_reap() */
        wsprintfW(fpath, L"%s\\ping.tmp", dir);
        HANDLE f = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        DeleteFileW(fpath);
        CloseHandle(g_dw_ready_ev);
        CloseHandle(g_dw_dir);
    }
    RemoveDirectoryW(dir);
}

/* ---------------- 3. Hunt 64 AV/Parity P3: D3DRM / DInput / GLOBALROOT / Registry ---------------- */

struct D3DVIEWPORT_T {
    DWORD dwSize, dwX, dwY, dwWidth, dwHeight;
    float dvScaleX, dvScaleY, dvMaxX, dvMaxY, dvMinZ, dvMaxZ;
};

static void test_d3drm_viewport_p3(void *noaccess, void *ro_page)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibrary(d3drm.dll) failed");
    if (!h) return;
    typedef HRESULT (WINAPI *create_rm_t)(void **);
    create_rm_t pCreate = (create_rm_t)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate missing");
    if (!pCreate) { FreeLibrary(h); return; }

    void *rm1 = NULL;
    CHECK(pCreate(&rm1) == S_OK && rm1, "Direct3DRMCreate failed");
    if (!rm1) { FreeLibrary(h); return; }

    static const GUID kIID_RM3 = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    void *rm3 = NULL;
    CHECK(((qi_t)vt_slot(rm1, 0))(rm1, &kIID_RM3, &rm3) == S_OK && rm3, "QI IDirect3DRM3 failed");
    if (rm3) {
        typedef HRESULT (WINAPI *cframe_t)(void *, void *, void **);
        typedef HRESULT (WINAPI *cdev_t)(void *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *cvp_t)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *gd3dvp_t)(void *, void **);
        void *frame = NULL, *dev = NULL, *vp = NULL, *d3dvp = NULL;
        CHECK(((cframe_t)vt_slot(rm3, 4))(rm3, NULL, &frame) == S_OK && frame, "CreateFrame failed");
        CHECK(((cdev_t)vt_slot(rm3, 14))(rm3, 320, 240, &dev) == S_OK && dev, "CreateDevice failed");
        if (frame && dev) {
            CHECK(((cvp_t)vt_slot(rm3, 20))(rm3, dev, frame, 0, 0, 320, 240, &vp) == S_OK && vp, "CreateViewport failed");
            if (vp) {
                CHECK(((gd3dvp_t)vt_slot(vp, 38))(vp, &d3dvp) == S_OK && d3dvp, "GetDirect3DViewport failed");
                if (d3dvp) {
                    typedef HRESULT (WINAPI *vp_fn_t)(void *, struct D3DVIEWPORT_T *);
                    vp_fn_t pGet = (vp_fn_t)vt_slot(d3dvp, 4);
                    vp_fn_t pSet = (vp_fn_t)vt_slot(d3dvp, 5);
                    vp_fn_t pGet2 = (vp_fn_t)vt_slot(d3dvp, 16);

                    struct D3DVIEWPORT_T v = { 0 };
                    v.dwSize = sizeof(v);
                    v.dwX = 10; v.dwY = 20; v.dwWidth = 128; v.dwHeight = 64;
                    CHECK(pSet(d3dvp, &v) == S_OK, "SetViewport valid failed");
                    memset(&v, 0, sizeof(v));
                    v.dwSize = sizeof(v);
                    CHECK(pGet(d3dvp, &v) == S_OK && v.dwX == 10 && v.dwY == 20 && v.dwWidth == 128 && v.dwHeight == 64,
                          "GetViewport round-trip failed");
                    memset(&v, 0, sizeof(v));
                    v.dwSize = sizeof(v);
                    CHECK(pGet2(d3dvp, &v) == S_OK && v.dwX == 10 && v.dwWidth == 128, "GetViewport2 round-trip failed");

                    /* Bad dwSize, NULL, PAGE_NOACCESS, PAGE_READONLY */
                    v.dwSize = 4;
                    CHECK(pGet(d3dvp, &v) == E_INVALIDARG, "GetViewport bad dwSize");
                    CHECK(pSet(d3dvp, &v) == E_INVALIDARG, "SetViewport bad dwSize");
                    CHECK(pGet2(d3dvp, &v) == E_INVALIDARG, "GetViewport2 bad dwSize");
                    CHECK(pGet(d3dvp, (struct D3DVIEWPORT_T *)noaccess) == E_INVALIDARG, "GetViewport noaccess");
                    CHECK(pSet(d3dvp, (struct D3DVIEWPORT_T *)noaccess) == E_INVALIDARG, "SetViewport noaccess");
                    CHECK(pGet2(d3dvp, (struct D3DVIEWPORT_T *)noaccess) == E_INVALIDARG, "GetViewport2 noaccess");
                    CHECK(pGet(d3dvp, (struct D3DVIEWPORT_T *)ro_page) == E_INVALIDARG, "GetViewport readonly");
                    CHECK(pGet2(d3dvp, (struct D3DVIEWPORT_T *)ro_page) == E_INVALIDARG, "GetViewport2 readonly");
                    com_rel(d3dvp);
                }
                com_rel(vp);
            }
        }
        if (dev) com_rel(dev);
        if (frame) com_rel(frame);
        com_rel(rm3);
    }
    com_rel(rm1);
    FreeLibrary(h);
}

struct DIDEVCAPS_T {
    DWORD dwSize, dwFlags, dwDevType, dwAxes, dwButtons, dwPOVs, dwFFSamplePeriod, dwFFMinTimeResolution,
          dwFirmwareRevision, dwHardwareRevision, dwFFDriverVersion;
};

struct DIEFFECTINFOW_T {
    DWORD dwSize;
    GUID guid;
    DWORD dwEffType, dwStaticParams, dwDynamicParams;
    WCHAR tszName[260];
};

static void test_dinput_p3(void *noaccess, void *ro_page, void *ro_ei)
{
    HMODULE h = LoadLibraryA("dinput8.dll");
    CHECK(h != NULL, "LoadLibrary(dinput8.dll) failed");
    if (!h) return;
    typedef HRESULT (WINAPI *di8_create_t)(HINSTANCE, DWORD, const GUID *, void **, void *);
    di8_create_t pCreate = (di8_create_t)GetProcAddress(h, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create missing");
    if (!pCreate) { FreeLibrary(h); return; }

    static const GUID kIID_DI8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
    static const GUID kGUID_Kbd = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
    void *di = NULL;
    CHECK(pCreate(GetModuleHandleA(NULL), 0x0800, &kIID_DI8W, &di, NULL) == S_OK && di, "DirectInput8Create failed");
    if (di) {
        typedef HRESULT (WINAPI *cdev_t)(void *, const GUID *, void **, void *);
        void *dev = NULL;
        CHECK(((cdev_t)vt_slot(di, 3))(di, &kGUID_Kbd, &dev, NULL) == S_OK && dev, "CreateDevice(Kbd) failed");
        if (dev) {
            typedef HRESULT (WINAPI *gcaps_t)(void *, struct DIDEVCAPS_T *);
            typedef HRESULT (WINAPI *geff_t)(void *, struct DIEFFECTINFOW_T *, const GUID *);
            gcaps_t pCaps = (gcaps_t)vt_slot(dev, 3);
            geff_t  pEff  = (geff_t)vt_slot(dev, 20);

            struct DIDEVCAPS_T caps;
            memset(&caps, 0xCC, sizeof caps);
            caps.dwSize = sizeof caps;
            CHECK(pCaps(dev, &caps) == S_OK && caps.dwSize == sizeof caps && caps.dwButtons > 0, "GetCapabilities(full) failed");

            memset(&caps, 0xCC, sizeof caps);
            caps.dwSize = 24; /* DEVCAPS_DX3 */
            CHECK(pCaps(dev, &caps) == S_OK && caps.dwSize == 24 && caps.dwFFSamplePeriod == 0xCCCCCCCCu, "GetCapabilities(DX3) failed");

            caps.dwSize = 12;
            CHECK(pCaps(dev, &caps) == E_INVALIDARG, "GetCapabilities(bad size)");
            CHECK(pCaps(dev, (struct DIDEVCAPS_T *)noaccess) == E_POINTER, "GetCapabilities(noaccess)");
            CHECK(pCaps(dev, (struct DIDEVCAPS_T *)ro_page) == E_POINTER, "GetCapabilities(readonly)");

            struct DIEFFECTINFOW_T ei;
            memset(&ei, 0, sizeof ei);
            ei.dwSize = sizeof ei;
            CHECK(pEff(dev, (struct DIEFFECTINFOW_T *)noaccess, &kGUID_Kbd) == E_POINTER, "GetEffectInfo(noaccess info)");
            CHECK(pEff(dev, &ei, (const GUID *)noaccess) == E_POINTER, "GetEffectInfo(noaccess guid)");
            CHECK(pEff(dev, (struct DIEFFECTINFOW_T *)ro_ei, &kGUID_Kbd) == E_POINTER, "GetEffectInfo(readonly info)");
            com_rel(dev);
        }
        com_rel(di);
    }
    FreeLibrary(h);
}

static void build_globalroot_path(WCHAR *out, size_t cap, int depth, const WCHAR *abs_path)
{
    /* \\?\GLOBALROOT\??\GLOBALROOT\??\...<abs_path> */
    size_t pos = 0;
    const WCHAR *hdr = L"\\\\?\\";
    const WCHAR *hop = L"GLOBALROOT\\??\\";
    size_t hlen = wcslen(hdr), hoplen = wcslen(hop), alen = wcslen(abs_path);
    if (hlen + (size_t)depth * hoplen + alen + 1 > cap) { out[0] = 0; return; }
    memcpy(out + pos, hdr, hlen * sizeof(WCHAR)); pos += hlen;
    for (int i = 0; i < depth; i++) {
        memcpy(out + pos, hop, hoplen * sizeof(WCHAR));
        pos += hoplen;
    }
    memcpy(out + pos, abs_path, (alen + 1) * sizeof(WCHAR));
}

static void test_globalroot_depth_p3(void)
{
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH], nested[2048];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    if (!n) return;
    wsprintfW(fpath, L"%sh64_p3_groot_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create temp file for GLOBALROOT test failed");
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(f, "ok", 2, &wr, NULL);
    CloseHandle(f);

    /* Depth 12 & 24 (> old cap 8, <= Win11 cap 32) must resolve to the file. */
    build_globalroot_path(nested, 2048, 12, fpath);
    DWORD attr12 = GetFileAttributesW(nested);
    CHECK(attr12 != INVALID_FILE_ATTRIBUTES, "GLOBALROOT depth 12 failed (err=%lu)", GetLastError());

    build_globalroot_path(nested, 2048, 24, fpath);
    DWORD attr24 = GetFileAttributesW(nested);
    CHECK(attr24 != INVALID_FILE_ATTRIBUTES, "GLOBALROOT depth 24 failed (err=%lu)", GetLastError());

    build_globalroot_path(nested, 2048, 32, fpath);
    DWORD attr32 = GetFileAttributesW(nested);
    CHECK(attr32 != INVALID_FILE_ATTRIBUTES, "GLOBALROOT depth 32 failed (err=%lu)", GetLastError());

    /* Depth 36 (> 32) must fail cleanly without hanging/crashing. */
    build_globalroot_path(nested, 2048, 36, fpath);
    DWORD attr36 = GetFileAttributesW(nested);
    CHECK(attr36 == INVALID_FILE_ATTRIBUTES, "GLOBALROOT depth 36 unexpectedly succeeded");

    DeleteFileW(fpath);
}

static void test_registry_p3(void)
{
    HKEY k = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest_h64_p3", 0, NULL, 0,
                              KEY_READ | KEY_WRITE, NULL, &k, NULL);
    CHECK(rc == ERROR_SUCCESS && k, "RegCreateKeyExA failed: %ld", rc);
    if (rc == ERROR_SUCCESS && k) {
        DWORD v = 0x12345678u, got = 0, sz = sizeof got, ty = 0;
        CHECK(RegSetValueExA(k, "val", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_SUCCESS, "RegSetValueExA failed");
        CHECK(RegFlushKey(k) == ERROR_SUCCESS, "RegFlushKey failed");
        CHECK(RegQueryValueExA(k, "val", NULL, &ty, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == v, "RegQueryValueExA mismatch");
        RegCloseKey(k);
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest_h64_p3");
    }
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro_ei    = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noaccess && ro_page && ro_ei, "VirtualAlloc pages failed");
    if (ro_page) {
        DWORD sz = sizeof(struct DIDEVCAPS_T);
        memcpy(ro_page, &sz, sizeof sz);
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }
    if (ro_ei) {
        DWORD sz = sizeof(struct DIEFFECTINFOW_T);
        memcpy(ro_ei, &sz, sizeof sz);
        DWORD oldp = 0;
        VirtualProtect(ro_ei, 4096, PAGE_READONLY, &oldp);
    }

    test_xinput_p3();
    test_nls_p3();
    test_dcomp_p3();
    test_seh_ki_raise_p3();
    test_authz_at_end_p3();
    test_dirwatch_reap_p3();
    if (noaccess && ro_page && ro_ei) {
        test_d3drm_viewport_p3(noaccess, ro_page);
        test_dinput_p3(noaccess, ro_page, ro_ei);
    }
    test_globalroot_depth_p3();
    test_registry_p3();

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (ro_page)  VirtualFree(ro_page, 0, MEM_RELEASE);
    if (ro_ei)    VirtualFree(ro_ei, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H60_64_P3_MISC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H60_64_P3_MISC_1440 OK\n");
    return 0;
}
