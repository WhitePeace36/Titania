/* Hunt 68 P1 Perf1 regression test (H68-PRF-03 + H68-PRF-06):
 *  - H68-PRF-03: Direct2D MT FLock (d2d::flock_enter_ms / d2d::flock_leave_ms) + Factory::QueryInterface
 *      (including IID_ID2D1Multithread, standard Factory IIDs, E_NOINTERFACE, NULL/RO out, invalid riid,
 *      multi-thread FLock contention & nested MT factories).
 *  - H68-PRF-06:
 *      1. rtl_sync ms_futex_wake_all via multi-thread SynchronizationBarrier (BLOCK_ONLY phases).
 *      2. kernel32_vm mem_lock_wake_ms under multi-thread VirtualAlloc/Protect/Query/Free contention.
 *      3. ntdll_thread NtOpenProcessToken[Ex] / NtOpenThreadToken[Ex] (valid, error/probe/pseudo-handle paths,
 *         impersonation, LastError preservation).
 *      4. user32_misc GetThreadDesktop (fast path default desktop, invalid/zero TID, cross-thread lookup,
 *         slow path with custom CreateDesktopW + SetThreadDesktop).
 *  - Verifies Win64 XMM6-15 preservation across all exercised paths on x86_64.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) void xmm_seed_begin(xmm_val out[10], xmm_val saved[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x2468ACE013579BDFULL + (uint64_t)i * 0x0102030405060708ULL;
        out[i].hi = 0x0123456789ABCDEFULL ^ ((uint64_t)(i + 1) * 0x1111222233334444ULL);
    }
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%1)\n"
        "movdqu %%xmm7,  0x10(%1)\n"
        "movdqu %%xmm8,  0x20(%1)\n"
        "movdqu %%xmm9,  0x30(%1)\n"
        "movdqu %%xmm10, 0x40(%1)\n"
        "movdqu %%xmm11, 0x50(%1)\n"
        "movdqu %%xmm12, 0x60(%1)\n"
        "movdqu %%xmm13, 0x70(%1)\n"
        "movdqu %%xmm14, 0x80(%1)\n"
        "movdqu %%xmm15, 0x90(%1)\n"
        "movdqu 0x00(%0), %%xmm6\n"
        "movdqu 0x10(%0), %%xmm7\n"
        "movdqu 0x20(%0), %%xmm8\n"
        "movdqu 0x30(%0), %%xmm9\n"
        "movdqu 0x40(%0), %%xmm10\n"
        "movdqu 0x50(%0), %%xmm11\n"
        "movdqu 0x60(%0), %%xmm12\n"
        "movdqu 0x70(%0), %%xmm13\n"
        "movdqu 0x80(%0), %%xmm14\n"
        "movdqu 0x90(%0), %%xmm15\n"
        :: "r"(out), "r"(saved) : "memory");
}
static __attribute__((noinline)) int xmm_seed_end(const xmm_val expect[10], const xmm_val saved[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n"
        "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n"
        "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n"
        "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n"
        "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n"
        "movdqu %%xmm15, 0x90(%0)\n"
        "movdqu 0x00(%1), %%xmm6\n"
        "movdqu 0x10(%1), %%xmm7\n"
        "movdqu 0x20(%1), %%xmm8\n"
        "movdqu 0x30(%1), %%xmm9\n"
        "movdqu 0x40(%1), %%xmm10\n"
        "movdqu 0x50(%1), %%xmm11\n"
        "movdqu 0x60(%1), %%xmm12\n"
        "movdqu 0x70(%1), %%xmm13\n"
        "movdqu 0x80(%1), %%xmm14\n"
        "movdqu 0x90(%1), %%xmm15\n"
        :: "r"(got), "r"(saved) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
#define XMM_DECL() xmm_val _xmm_exp[10], _xmm_sav[10]
#define XMM_BEGIN() xmm_seed_begin(_xmm_exp, _xmm_sav)
#define XMM_END(tag) CHECK(xmm_seed_end(_xmm_exp, _xmm_sav), "XMM6-15 clobbered in " tag)
#else
#define XMM_DECL() ((void)0)
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

/* ---- 1. H68-PRF-03: Direct2D MT FLock & Factory::QueryInterface ---- */
typedef HRESULT (WINAPI *fn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);

struct d2d_worker_ctx {
    ID2D1Factory *f1;
    ID2D1Factory *f2;
    HANDLE go_ev;
};

static DWORD WINAPI d2d_flock_worker(LPVOID arg)
{
    struct d2d_worker_ctx *c = (struct d2d_worker_ctx *)arg;
    XMM_DECL();
    WaitForSingleObject(c->go_ev, 5000);
    for (int i = 0; i < 64; i++) {
        D2D1_RECT_F r = { (float)i, 0.0f, (float)(i + 10), 10.0f };
        ID2D1RectangleGeometry *rg = NULL;
        XMM_BEGIN();
        HRESULT hr = ID2D1Factory_CreateRectangleGeometry(c->f1, &r, &rg);
        XMM_END("CreateRectangleGeometry(MT)");
        CHECK(hr == S_OK && rg != NULL, "MT CreateRectangleGeometry");
        if (rg) {
            D2D1_RECT_F bounds = {0};
            XMM_BEGIN();
            hr = ID2D1RectangleGeometry_GetBounds(rg, NULL, &bounds);
            XMM_END("RectangleGeometry::GetBounds(MT)");
            CHECK(hr == S_OK && bounds.right == (float)(i + 10), "MT GetBounds");
            ID2D1RectangleGeometry_Release(rg);
        }
        ID2D1PathGeometry *pg = NULL;
        XMM_BEGIN();
        hr = ID2D1Factory_CreatePathGeometry(c->f2, &pg);
        XMM_END("CreatePathGeometry(MT2)");
        CHECK(hr == S_OK && pg != NULL, "MT2 CreatePathGeometry");
        if (pg) ID2D1PathGeometry_Release(pg);
    }
    return 0;
}

static void test_d2d1_flock_and_qi(void)
{
    XMM_DECL();
    HMODULE hmod = LoadLibraryA("d2d1.dll");
    CHECK(hmod != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hmod) return;
    fn_D2D1CreateFactory pCreate = (fn_D2D1CreateFactory)(void *)GetProcAddress(hmod, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!pCreate) { FreeLibrary(hmod); return; }

    ID2D1Factory *f1 = NULL, *f2 = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "D2D1CreateFactory MT #1");
    hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f2);
    CHECK(hr == S_OK && f2 != NULL, "D2D1CreateFactory MT #2");
    if (!f1 || !f2) {
        if (f1) ID2D1Factory_Release(f1);
        if (f2) ID2D1Factory_Release(f2);
        FreeLibrary(hmod);
        return;
    }

    /* Factory::QueryInterface fast & cold paths + fault safety */
    void *out = NULL;
    XMM_BEGIN();
    hr = ID2D1Factory_QueryInterface(f1, &IID_ID2D1Factory, &out);
    XMM_END("Factory::QI(ID2D1Factory)");
    CHECK(hr == S_OK && out != NULL, "Factory QI ID2D1Factory");
    if (out) IUnknown_Release((IUnknown *)out);

    out = NULL;
    XMM_BEGIN();
    hr = ID2D1Factory_QueryInterface(f1, &IID_IUnknown, &out);
    XMM_END("Factory::QI(IUnknown)");
    CHECK(hr == S_OK && out != NULL, "Factory QI IUnknown");
    if (out) IUnknown_Release((IUnknown *)out);

    ID2D1Multithread *mt = NULL;
    XMM_BEGIN();
    hr = ID2D1Factory_QueryInterface(f1, &IID_ID2D1Multithread, (void **)&mt);
    XMM_END("Factory::QI(ID2D1Multithread)");
    CHECK(hr == S_OK && mt != NULL, "Factory QI ID2D1Multithread");
    if (mt) {
        CHECK(mt->lpVtbl->GetMultithreadProtected(mt) == TRUE, "GetMultithreadProtected");
        mt->lpVtbl->Enter(mt);
        /* Nested MT factory call while holding mt lock on f1 */
        ID2D1PathGeometry *pg = NULL;
        XMM_BEGIN();
        hr = ID2D1Factory_CreatePathGeometry(f2, &pg);
        XMM_END("Nested FLock f2 under f1::Enter");
        CHECK(hr == S_OK && pg != NULL, "CreatePathGeometry f2 under f1::Enter");
        if (pg) ID2D1PathGeometry_Release(pg);
        mt->lpVtbl->Leave(mt);
        mt->lpVtbl->Base.Release((IUnknown *)mt);
    }

    out = (void *)0x1234;
    XMM_BEGIN();
    hr = ID2D1Factory_QueryInterface(f1, &IID_ID2D1RenderTarget, &out);
    XMM_END("Factory::QI(E_NOINTERFACE)");
    CHECK(hr == E_NOINTERFACE && out == NULL, "Factory QI unknown IID zeroes out");

    XMM_BEGIN();
    hr = ID2D1Factory_QueryInterface(f1, &IID_ID2D1Factory, NULL);
    XMM_END("Factory::QI(NULL out)");
    CHECK(hr == E_POINTER, "Factory QI NULL out");

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    if (ro) {
        XMM_BEGIN();
        hr = ID2D1Factory_QueryInterface(f1, &IID_ID2D1Factory, (void **)ro);
        XMM_END("Factory::QI(RO out)");
        CHECK(hr == E_POINTER, "Factory QI RO out");
        XMM_BEGIN();
        hr = ID2D1Factory_QueryInterface(f1, &IID_ID2D1Multithread, (void **)ro);
        XMM_END("Factory::QI(MT RO out)");
        CHECK(hr == E_POINTER, "Factory QI MT RO out");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    out = (void *)0x1234;
    XMM_BEGIN();
    hr = ID2D1Factory_QueryInterface(f1, (const GUID *)(uintptr_t)0x1000, &out);
    XMM_END("Factory::QI(bad riid)");
    CHECK(hr == E_POINTER && out == NULL, "Factory QI bad riid");

    /* Contended MT FLock stress across 4 threads */
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct d2d_worker_ctx ctx = { f1, f2, go };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, d2d_flock_worker, &ctx, 0, NULL);
    SetEvent(go);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(go);

    ID2D1Factory_Release(f2);
    ID2D1Factory_Release(f1);
    FreeLibrary(hmod);
}

/* ---- 2. H68-PRF-06 #1: rtl_sync ms_futex_wake_all via SynchronizationBarrier ---- */
struct barrier_ctx {
    SYNCHRONIZATION_BARRIER bar;
    volatile LONG leaders;
    volatile LONG entered;
    int phases;
};

static DWORD WINAPI barrier_worker(LPVOID arg)
{
    struct barrier_ctx *c = (struct barrier_ctx *)arg;
    XMM_DECL();
    for (int p = 0; p < c->phases; p++) {
        InterlockedIncrement(&c->entered);
        XMM_BEGIN();
        BOOL last = EnterSynchronizationBarrier(&c->bar, SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY);
        XMM_END("EnterSynchronizationBarrier");
        if (last) InterlockedIncrement(&c->leaders);
    }
    return 0;
}

static void test_barrier_futex_wake(void)
{
    struct barrier_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.phases = 32;
    CHECK(InitializeSynchronizationBarrier(&ctx.bar, 4, 0), "InitializeSynchronizationBarrier");
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, barrier_worker, &ctx, 0, NULL);
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "barrier threads completed");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(ctx.entered == 4 * 32, "barrier entered count");
    CHECK(ctx.leaders == 32, "barrier exact 1 leader per phase");
    CHECK(DeleteSynchronizationBarrier(&ctx.bar), "DeleteSynchronizationBarrier");
}

/* ---- 3. H68-PRF-06 #2: kernel32_vm mem_lock_wake_ms contention ---- */
static DWORD WINAPI vm_contention_worker(LPVOID arg)
{
    HANDLE go = (HANDLE)arg;
    XMM_DECL();
    WaitForSingleObject(go, 5000);
    for (int i = 0; i < 150; i++) {
        XMM_BEGIN();
        void *p = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        XMM_END("VirtualAlloc(contention)");
        if (!p) { CHECK(0, "VirtualAlloc in contention"); break; }
        *(volatile uint32_t *)p = 0xA55A0000u | (uint32_t)i;
        DWORD oldp = 0;
        XMM_BEGIN();
        BOOL ok = VirtualProtect(p, 8192, PAGE_READONLY, &oldp);
        XMM_END("VirtualProtect(contention)");
        CHECK(ok && oldp == PAGE_READWRITE, "VirtualProtect RO contention");
        MEMORY_BASIC_INFORMATION mbi;
        XMM_BEGIN();
        SIZE_T q = VirtualQuery(p, &mbi, sizeof(mbi));
        XMM_END("VirtualQuery(contention)");
        CHECK(q == sizeof(mbi) && mbi.Protect == PAGE_READONLY, "VirtualQuery contention");
        CHECK(*(volatile uint32_t *)p == (0xA55A0000u | (uint32_t)i), "VM payload intact");
        XMM_BEGIN();
        ok = VirtualFree(p, 0, MEM_RELEASE);
        XMM_END("VirtualFree(contention)");
        CHECK(ok, "VirtualFree contention");
    }
    return 0;
}

static void test_vm_mem_lock_wake(void)
{
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, vm_contention_worker, go, 0, NULL);
    SetEvent(go);
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 15000);
    CHECK(w == WAIT_OBJECT_0, "VM contention threads completed");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(go);
}

/* ---- 4. H68-PRF-06 #3: ntdll_thread NtOpenProcessToken[Ex] / NtOpenThreadToken[Ex] ---- */
typedef LONG (NTAPI *fn_NtOpenProcessToken)(HANDLE, ACCESS_MASK, PHANDLE);
typedef LONG (NTAPI *fn_NtOpenProcessTokenEx)(HANDLE, ACCESS_MASK, ULONG, PHANDLE);
typedef LONG (NTAPI *fn_NtOpenThreadToken)(HANDLE, ACCESS_MASK, BOOLEAN, PHANDLE);
typedef LONG (NTAPI *fn_NtOpenThreadTokenEx)(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, PHANDLE);

static void test_nt_open_tokens(void)
{
    XMM_DECL();
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    if (!nt) return;
    fn_NtOpenProcessToken pProcTok = (fn_NtOpenProcessToken)(void *)GetProcAddress(nt, "NtOpenProcessToken");
    fn_NtOpenProcessTokenEx pProcTokEx = (fn_NtOpenProcessTokenEx)(void *)GetProcAddress(nt, "NtOpenProcessTokenEx");
    fn_NtOpenThreadToken pThrTok = (fn_NtOpenThreadToken)(void *)GetProcAddress(nt, "NtOpenThreadToken");
    fn_NtOpenThreadTokenEx pThrTokEx = (fn_NtOpenThreadTokenEx)(void *)GetProcAddress(nt, "NtOpenThreadTokenEx");
    CHECK(pProcTok && pProcTokEx && pThrTok && pThrTokEx, "resolve NtOpen*Token*");
    if (!pProcTok || !pProcTokEx || !pThrTok || !pThrTokEx) return;

    HANDLE tok = NULL;
    SetLastError(0x4321u);
    XMM_BEGIN();
    LONG st = pProcTok((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, &tok);
    XMM_END("NtOpenProcessToken(-1)");
    CHECK(st == 0 && tok != NULL, "NtOpenProcessToken(-1) succeeds");
    CHECK(GetLastError() == 0x4321u, "NtOpenProcessToken preserves LastError");
    if (tok) CloseHandle(tok);

    tok = NULL;
    XMM_BEGIN();
    st = pProcTokEx((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, 2 /* OBJ_INHERIT */, &tok);
    XMM_END("NtOpenProcessTokenEx(-1, OBJ_INHERIT)");
    CHECK(st == 0 && tok != NULL, "NtOpenProcessTokenEx(-1) succeeds");
    if (tok) CloseHandle(tok);

    /* Probe & parameter error paths (must not spill XMM6-15 or crash) */
    XMM_BEGIN();
    st = pProcTok((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, NULL);
    XMM_END("NtOpenProcessToken(NULL)");
    CHECK((DWORD)st == 0xC0000005u, "NtOpenProcessToken NULL -> AV");

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    if (ro) {
        XMM_BEGIN();
        st = pProcTok((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, (PHANDLE)ro);
        XMM_END("NtOpenProcessToken(RO)");
        CHECK((DWORD)st == 0xC0000005u, "NtOpenProcessToken RO -> AV");
        XMM_BEGIN();
        st = pThrTok((HANDLE)(LONG_PTR)-2, TOKEN_QUERY, TRUE, (PHANDLE)ro);
        XMM_END("NtOpenThreadToken(RO)");
        CHECK((DWORD)st == 0xC0000005u, "NtOpenThreadToken RO -> AV");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    tok = NULL;
    XMM_BEGIN();
    st = pProcTokEx((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, 1 /* invalid attr */, &tok);
    XMM_END("NtOpenProcessTokenEx(bad attrs)");
    CHECK((DWORD)st == 0xC000000Du, "NtOpenProcessTokenEx bad attrs -> INVALID_PARAMETER");

    XMM_BEGIN();
    st = pProcTok((HANDLE)(LONG_PTR)-2, TOKEN_QUERY, &tok);
    XMM_END("NtOpenProcessToken(-2 mismatch)");
    CHECK((DWORD)st == 0xC0000024u, "NtOpenProcessToken(-2) -> OBJECT_TYPE_MISMATCH");

    XMM_BEGIN();
    st = pProcTok((HANDLE)(uintptr_t)0x123456, TOKEN_QUERY, &tok);
    XMM_END("NtOpenProcessToken(bad handle)");
    CHECK((DWORD)st == 0xC0000008u, "NtOpenProcessToken bad handle -> INVALID_HANDLE");

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(hp != NULL, "OpenProcess(self)");
    if (hp) {
        tok = NULL;
        XMM_BEGIN();
        st = pProcTok(hp, TOKEN_QUERY, &tok);
        XMM_END("NtOpenProcessToken(real handle)");
        CHECK(st == 0 && tok != NULL, "NtOpenProcessToken(real handle)");
        if (tok) CloseHandle(tok);
        CloseHandle(hp);
    }

    /* Thread token without impersonation -> STATUS_NO_TOKEN */
    tok = NULL;
    SetLastError(0x5678u);
    XMM_BEGIN();
    st = pThrTok((HANDLE)(LONG_PTR)-2, TOKEN_QUERY, TRUE, &tok);
    XMM_END("NtOpenThreadToken(no token)");
    CHECK((DWORD)st == 0xC000007Cu && tok == NULL, "NtOpenThreadToken -> STATUS_NO_TOKEN");
    CHECK(GetLastError() == 0x5678u, "NtOpenThreadToken preserves LastError");

    XMM_BEGIN();
    st = pThrTok((HANDLE)(LONG_PTR)-1, TOKEN_QUERY, TRUE, &tok);
    XMM_END("NtOpenThreadToken(-1 mismatch)");
    CHECK((DWORD)st == 0xC0000024u, "NtOpenThreadToken(-1) -> OBJECT_TYPE_MISMATCH");

    XMM_BEGIN();
    st = pThrTokEx((HANDLE)(LONG_PTR)-2, TOKEN_QUERY, TRUE, 1 /* invalid attr */, &tok);
    XMM_END("NtOpenThreadTokenEx(bad attrs)");
    CHECK((DWORD)st == 0xC000000Du, "NtOpenThreadTokenEx bad attrs -> INVALID_PARAMETER");

    XMM_BEGIN();
    st = pThrTok((HANDLE)(uintptr_t)0x123456, TOKEN_QUERY, TRUE, &tok);
    XMM_END("NtOpenThreadToken(bad handle)");
    CHECK((DWORD)st == 0xC0000008u, "NtOpenThreadToken bad handle -> INVALID_HANDLE");

    /* ImpersonateSelf -> NtOpenThreadToken & Ex succeed */
    if (ImpersonateSelf(SecurityImpersonation)) {
        tok = NULL;
        XMM_BEGIN();
        st = pThrTok((HANDLE)(LONG_PTR)-2, TOKEN_QUERY, TRUE, &tok);
        XMM_END("NtOpenThreadToken(impersonated)");
        CHECK(st == 0 && tok != NULL, "NtOpenThreadToken impersonated succeeds");
        if (tok) CloseHandle(tok);

        tok = NULL;
        XMM_BEGIN();
        st = pThrTokEx((HANDLE)(LONG_PTR)-2, TOKEN_QUERY, TRUE, 0, &tok);
        XMM_END("NtOpenThreadTokenEx(impersonated)");
        CHECK(st == 0 && tok != NULL, "NtOpenThreadTokenEx impersonated succeeds");
        if (tok) CloseHandle(tok);

        RevertToSelf();
    } else {
        CHECK(0, "ImpersonateSelf");
    }
}

/* ---- 5. H68-PRF-06 #4: user32_misc GetThreadDesktop fast + slow paths ---- */
struct desk_ctx {
    HDESK custom;
    HANDLE ready_ev;
    HANDLE done_ev;
    DWORD tid;
    HDESK observed;
};

static DWORD WINAPI desk_worker(LPVOID arg)
{
    struct desk_ctx *c = (struct desk_ctx *)arg;
    XMM_DECL();
    c->tid = GetCurrentThreadId();
    if (c->custom) {
        CHECK(SetThreadDesktop(c->custom), "SetThreadDesktop(custom)");
    }
    XMM_BEGIN();
    c->observed = GetThreadDesktop(c->tid);
    XMM_END("GetThreadDesktop(worker)");
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->done_ev, 5000);
    return 0;
}

static void test_get_thread_desktop(void)
{
    XMM_DECL();
    DWORD self_tid = GetCurrentThreadId();

    /* Fast path: thread_desktop_count == 0 */
    XMM_BEGIN();
    HDESK d0 = GetThreadDesktop(self_tid);
    XMM_END("GetThreadDesktop(self fast)");
    CHECK(d0 != NULL, "GetThreadDesktop(self) non-NULL");

    SetLastError(0);
    XMM_BEGIN();
    HDESK d_zero = GetThreadDesktop(0);
    XMM_END("GetThreadDesktop(0)");
    CHECK(d_zero == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "GetThreadDesktop(0) -> INVALID_PARAMETER");

    SetLastError(0);
    XMM_BEGIN();
    HDESK d_bad = GetThreadDesktop(0x7FFFFFFEu);
    XMM_END("GetThreadDesktop(bad tid)");
    CHECK(d_bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "GetThreadDesktop(bad tid) -> INVALID_PARAMETER");

    /* Cross-thread fast path (thread_desktop_count == 0, exercises tt_threads_lock rdlock) */
    struct desk_ctx c1 = { NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0, NULL };
    HANDLE t1 = CreateThread(NULL, 0, desk_worker, &c1, 0, NULL);
    WaitForSingleObject(c1.ready_ev, 5000);
    XMM_BEGIN();
    HDESK d_other = GetThreadDesktop(c1.tid);
    XMM_END("GetThreadDesktop(other fast)");
    CHECK(d_other == d0 && c1.observed == d0, "cross-thread default desktop matches");
    SetEvent(c1.done_ev);
    WaitForSingleObject(t1, 5000);
    CloseHandle(t1);
    CloseHandle(c1.ready_ev);
    CloseHandle(c1.done_ev);

    /* Slow path: thread_desktop_count > 0 via CreateDesktopW + SetThreadDesktop */
    HDESK cust = CreateDesktopW(L"tt_h68_perf1_desk", NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(cust != NULL, "CreateDesktopW");
    if (cust) {
        struct desk_ctx c2 = { cust, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0, NULL };
        HANDLE t2 = CreateThread(NULL, 0, desk_worker, &c2, 0, NULL);
        WaitForSingleObject(c2.ready_ev, 5000);
        XMM_BEGIN();
        HDESK d_cust_other = GetThreadDesktop(c2.tid);
        XMM_END("GetThreadDesktop(other slow)");
        XMM_BEGIN();
        HDESK d_self_slow = GetThreadDesktop(self_tid);
        XMM_END("GetThreadDesktop(self slow)");
        CHECK(d_cust_other == cust && c2.observed == cust, "GetThreadDesktop returns custom desktop");
        CHECK(d_self_slow == d0, "main thread still on default desktop");
        SetEvent(c2.done_ev);
        WaitForSingleObject(t2, 5000);
        CloseHandle(t2);
        CloseHandle(c2.ready_ev);
        CloseHandle(c2.done_ev);
        CloseDesktop(cust);
    }
}

int main(void)
{
    test_d2d1_flock_and_qi();
    test_barrier_futex_wake();
    test_vm_mem_lock_wake();
    test_nt_open_tokens();
    test_get_thread_desktop();
    if (g_fail) {
        printf("TEST_H68_P1_PERF1_1440 FAILED (%ld)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_H68_P1_PERF1_1440 OK\n");
    return 0;
}
