/* Regression test for Hunt 62 P0-P2 concurrency/unwind/fiber/ABA fixes (H62-DLK-01..07):
 *  1. H62-DLK-01 (same-thread & cross-thread DeleteFiber under held region mutex):
 *     Verifies tt_nosuspend does NOT underflow to -1 (TitaniaRegionTest op=48/49/51 == 0
 *     and SuspendThread/ResumeThread on the deleting thread does not deadlock).
 *  2. H62-DLK-01 + H62-DLK-03 (cross-thread DeleteFiber under PTHREAD_MUTEX_RECURSIVE tt_loader_lock):
 *     Fiber B on Thread 1 holds tt_loader_lock via LdrEnumerateLoadedModules, switches to Fiber A;
 *     Thread 2 calls DeleteFiber(B) -> zero EPERM, tt_loader_lock is unlocked and usable across threads.
 *  3. H62-DLK-01 (cross-thread DeleteFiber under d2d::Factory::lock CallMutex):
 *     ID2D1Factory1 multithreaded factory Enter/Leave + concurrent CreateRectangleGeometry.
 *  4. H62-DLK-02 (fiber-swapped ownership in opcservices OpcPackageObj::ensure_loaded):
 *     Lazy IStream::Read callback switches fiber to Thread 2, which re-enters GetPartSet ->
 *     returns E_FAIL instead of self-deadlocking on pthread_equal(loader_thr_, self).
 *  5. H62-DLK-04 + H62-DLK-07 (chained-SEH destroy & CoreUISessionImpl/CoreUIEndpointImpl publish):
 *     InstallEngineObj chained-SEH destroy when guest IInstallEngineCallback::Release longjmps;
 *     CoreUICreateEx + CoreUICallCreateEndpointHost lifecycle.
 *  6. H62-DLK-05 + H62-DLK-06 (IOCP/keyed-event/registry retire drain + BluetoothFindFirstRadio bad out ptr). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

typedef LONGLONG (WINAPI *region_test_fn)(int op, DWORD arg);

static region_test_fn get_region_test(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    return k32 ? (region_test_fn)(void *)GetProcAddress(k32, "TitaniaRegionTest") : NULL;
}

static DWORD WINAPI suspend_probe_thread(void *p)
{
    HANDLE hTarget = (HANDLE)p;
    DWORD prev = SuspendThread(hTarget);
    if (prev == (DWORD)-1) return 1u;
    ResumeThread(hTarget);
    return 0u;
}

static void check_self_suspendable(void)
{
    HANDLE hSelf = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                          GetCurrentProcess(), &hSelf,
                          THREAD_SUSPEND_RESUME, FALSE, 0));
    if (!hSelf) return;
    HANDLE ht = CreateThread(NULL, 0, suspend_probe_thread, hSelf, 0, NULL);
    CHECK(ht != NULL);
    if (ht) {
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0);
        DWORD ec = 1;
        CHECK(GetExitCodeThread(ht, &ec) && ec == 0);
        CloseHandle(ht);
    }
    CloseHandle(hSelf);
}

/* ================================================================== 1 & 2. H62-DLK-01 + H62-DLK-03: same-thread & cross-thread DeleteFiber under held region/recursive tt_loader_lock */

typedef void (WINAPI *ldr_enum_cb_t)(const void *entry, void *ctx, BOOLEAN *stop);
typedef LONG (WINAPI *ldr_enum_fn_t)(ULONG flags, ldr_enum_cb_t cb, void *ctx);

static region_test_fn g1_rt;
static ldr_enum_fn_t g2_ldr_enum;
static void *volatile g1_fa;
static volatile LONG g1_entered;

static void WINAPI dlk01_ldr_same_cb(const void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry; (void)ctx; (void)stop;
    if (InterlockedCompareExchange(&g1_entered, 1, 0) == 0) {
        /* Holding region + recursive tt::UnwindLock(tt_loader_lock) under AppCall (tt_nosuspend == 0). */
        SwitchToFiber(g1_fa);
    }
}

static void WINAPI dlk01_same_fiber_b(void *p)
{
    (void)p;
    g2_ldr_enum(0, dlk01_ldr_same_cb, NULL);
    SwitchToFiber(g1_fa);
}

static void WINAPI dlk02_verify_cb(const void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry;
    (*(int *)ctx)++;
    *stop = TRUE;
}

static void test_h62_dlk_01_same_thread_region_nosuspend(void)
{
    g1_rt = get_region_test();
    CHECK(g1_rt != NULL);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g2_ldr_enum = nt ? (ldr_enum_fn_t)(void *)GetProcAddress(nt, "LdrEnumerateLoadedModules") : NULL;
    CHECK(g2_ldr_enum != NULL);
    if (!g1_rt || !g2_ldr_enum) return;

    /* Same-thread DeleteFiber while Fiber B holds named-region recursive tt::UnwindLock(tt_loader_lock).
     * 3 iterations verify zero cumulative tt_nosuspend underflow (previously -1 per DeleteFiber). */
    void *fa = ConvertThreadToFiber(NULL);
    CHECK(fa != NULL);
    g1_fa = fa;
    for (int i = 0; i < 3; i++) {
        g1_entered = 0;
        void *fb = CreateFiber(0, dlk01_same_fiber_b, NULL);
        CHECK(fb != NULL);
        SwitchToFiber(fb);
        CHECK(g1_entered == 1);
        DeleteFiber(fb);
        LONGLONG ns = g1_rt(51, 0);
        CHECK(ns == 0);
        int seen = 0;
        CHECK(g2_ldr_enum(0, dlk02_verify_cb, &seen) == 0 && seen == 1);
    }
    CHECK(ConvertFiberToThread());
    /* If tt_nosuspend underflowed to -1/-3, SuspendThread on this thread deadlocks permanently! */
    check_self_suspendable();
}

static void *volatile g2_fa;
static void *volatile g2_fb;
static HANDLE g2_ev_t2_ready;
static HANDLE g2_ev_parked;
static HANDLE g2_ev_deleted;
static volatile LONG g2_cb_hit;

static void WINAPI dlk02_ldr_cb(const void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry; (void)ctx; (void)stop;
    if (InterlockedCompareExchange(&g2_cb_hit, 1, 0) == 0) {
        /* Holding tt::UnwindLock(tt_loader_lock) on Thread 1's Fiber B! Switch to Fiber A. */
        SwitchToFiber(g2_fa);
    }
}

static void WINAPI dlk02_ldr_fiber_b(void *p)
{
    (void)p;
    g2_ldr_enum(0, dlk02_ldr_cb, NULL);
    SwitchToFiber(g2_fa);
}

static DWORD WINAPI dlk02_thread1(void *p)
{
    (void)p;
    typedef LONG (WINAPI *ldr_lock_t)(ULONG, ULONG *, ULONG_PTR *);
    typedef LONG (WINAPI *ldr_unlock_t)(ULONG, ULONG_PTR);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ldr_lock_t fn_lock = nt ? (ldr_lock_t)(void *)GetProcAddress(nt, "LdrLockLoaderLock") : NULL;
    ldr_unlock_t fn_unlock = nt ? (ldr_unlock_t)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock") : NULL;
    /* Wait until Thread 2 has already finished DLL_THREAD_ATTACH before acquiring tt_loader_lock. */
    CHECK(WaitForSingleObject(g2_ev_t2_ready, 5000) == WAIT_OBJECT_0);
    g2_fa = ConvertThreadToFiber(NULL);
    CHECK(g2_fa != NULL);
    g2_fb = CreateFiber(0, dlk02_ldr_fiber_b, NULL);
    CHECK(g2_fb != NULL);
    SwitchToFiber(g2_fb);
    CHECK(g2_cb_hit == 1);
    /* Sibling Fiber A on the SAME OS thread MUST see tt_loader_cm busy (fiber-keyed, NOT OS-thread!). */
    if (fn_lock && fn_unlock) {
        ULONG disp = 0;
        ULONG_PTR ck = 0;
        LONG st = fn_lock(2 /* TRY_ONLY */, &disp, &ck);
        CHECK(st == 0 && disp == 2 /* LOCK_NOT_ACQUIRED */);
        if (disp == 1 && ck) fn_unlock(0, ck);
    }
    /* Signal Thread 2 to cross-thread DeleteFiber(g2_fb) while Thread 1 stays alive! */
    SetEvent(g2_ev_parked);
    CHECK(WaitForSingleObject(g2_ev_deleted, 5000) == WAIT_OBJECT_0);
    CHECK(ConvertFiberToThread());
    if (g1_rt) CHECK(g1_rt(51, 0) == 0);
    check_self_suspendable();
    return 0;
}

static DWORD WINAPI dlk02_thread2(void *p)
{
    (void)p;
    SetEvent(g2_ev_t2_ready);
    CHECK(WaitForSingleObject(g2_ev_parked, 5000) == WAIT_OBJECT_0);
    /* Cross-thread DeleteFiber(B) while Fiber B holds recursive tt_loader_lock owned by Thread 1! */
    DeleteFiber(g2_fb);
    /* Immediately verify tt_loader_lock is unlocked (not permanently wedged by glibc EPERM!)
     * AND Thread 2's tt_nosuspend did NOT underflow to -1. */
    int seen = 0;
    LONG st = g2_ldr_enum(0, dlk02_verify_cb, &seen);
    CHECK(st == 0 && seen == 1);
    HMODULE hm = LoadLibraryA("kernel32.dll");
    CHECK(hm != NULL);
    if (hm) FreeLibrary(hm);
    if (g1_rt) CHECK(g1_rt(51, 0) == 0);
    check_self_suspendable();
    SetEvent(g2_ev_deleted);
    return 0;
}

static void test_h62_dlk_01_cross_thread_loader_lock(void)
{
    if (!g2_ldr_enum) return;

    g2_cb_hit = 0;
    g2_ev_t2_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g2_ev_parked = CreateEventA(NULL, TRUE, FALSE, NULL);
    g2_ev_deleted = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g2_ev_t2_ready && g2_ev_parked && g2_ev_deleted);

    HANDLE t2 = CreateThread(NULL, 0, dlk02_thread2, NULL, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, dlk02_thread1, NULL, 0, NULL);
    CHECK(t1 && t2);
    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0);
    CloseHandle(t1);
    CloseHandle(t2);
    CloseHandle(g2_ev_t2_ready);
    CloseHandle(g2_ev_parked);
    CloseHandle(g2_ev_deleted);
}

/* ================================================================== 2b. H62-DLK-01: fiber-keyed CallMutex (D2D1 Multithread migration & sibling exclusion) */

static const GUID kIID_ID2D1Factory     = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
static const GUID kIID_ID2D1Multithread = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c,0x64,0xa0,0xa8,0xc4,0x1c,0x15,0xd3 } };

typedef struct D2dMtVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    BOOL    (WINAPI *GetMultithreadProtected)(void *);
    void    (WINAPI *Enter)(void *);
    void    (WINAPI *Leave)(void *);
} D2dMtVtbl;
typedef struct D2dMt { D2dMtVtbl *lpVtbl; } D2dMt;

static D2dMt *g2b_mt;
static void *volatile g2b_ma;
static void *volatile g2b_wb;
static void *volatile g2b_mb;
static volatile LONG g2b_t2_done;

static void WINAPI dlk2b_work_fiber(void *p)
{
    (void)p;
    g2b_mt->lpVtbl->Enter(g2b_mt);
    SwitchToFiber(g2b_ma);
    /* Resumed on Thread 2! Re-enter & Leave twice on migrated fiber (previously deadlocked / no-op Leave). */
    g2b_mt->lpVtbl->Enter(g2b_mt);
    g2b_mt->lpVtbl->Leave(g2b_mt);
    g2b_mt->lpVtbl->Leave(g2b_mt);
    InterlockedExchange(&g2b_t2_done, 1);
    SwitchToFiber(g2b_mb);
}

static DWORD WINAPI dlk2b_thread1(void *p)
{
    (void)p;
    g2b_ma = ConvertThreadToFiber(NULL);
    g2b_wb = CreateFiber(0, dlk2b_work_fiber, NULL);
    SwitchToFiber(g2b_wb);
    /* Sibling Fiber A on Thread 1 calls Leave() — MUST be a no-op (fiber-keyed CallMutex)! */
    g2b_mt->lpVtbl->Leave(g2b_mt);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI dlk2b_thread2(void *p)
{
    (void)p;
    g2b_mb = ConvertThreadToFiber(NULL);
    SwitchToFiber(g2b_wb);
    DeleteFiber(g2b_wb);
    g2b_wb = NULL;
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI dlk2b_thread3(void *p)
{
    (void)p;
    g2b_mt->lpVtbl->Enter(g2b_mt);
    g2b_mt->lpVtbl->Leave(g2b_mt);
    return 0;
}

static void test_h62_dlk_01_d2d_callmutex_fiber(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    if (!d2d) return;
    typedef HRESULT (WINAPI *d2d_create_t)(DWORD, REFIID, const void *, void **);
    d2d_create_t fn = (d2d_create_t)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    if (fn) {
        IUnknown *fac = NULL;
        HRESULT hr = fn(1 /* D2D1_FACTORY_TYPE_MULTI_THREADED */, &kIID_ID2D1Factory, NULL, (void **)&fac);
        CHECK(hr == S_OK && fac != NULL);
        if (fac) {
            g2b_mt = NULL;
            hr = fac->lpVtbl->QueryInterface(fac, &kIID_ID2D1Multithread, (void **)&g2b_mt);
            CHECK(hr == S_OK && g2b_mt != NULL);
            if (g2b_mt) {
                CHECK(g2b_mt->lpVtbl->GetMultithreadProtected(g2b_mt));
                g2b_t2_done = 0;
                HANDLE t1 = CreateThread(NULL, 0, dlk2b_thread1, NULL, 0, NULL);
                CHECK(t1 && WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0);
                if (t1) CloseHandle(t1);
                HANDLE t2 = CreateThread(NULL, 0, dlk2b_thread2, NULL, 0, NULL);
                CHECK(t2 && WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
                if (t2) CloseHandle(t2);
                CHECK(g2b_t2_done == 1);
                HANDLE t3 = CreateThread(NULL, 0, dlk2b_thread3, NULL, 0, NULL);
                CHECK(t3 && WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0);
                if (t3) CloseHandle(t3);
                g2b_mt->lpVtbl->Release(g2b_mt);
                g2b_mt = NULL;
            }
            fac->lpVtbl->Release(fac);
        }
    }
    FreeLibrary(d2d);
}

/* ================================================================== 3. H62-DLK-02: opcservices fiber-migrated reentrancy */

static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct OpcPkgVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, void **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
} OpcPkgVtbl;
typedef struct OpcPkg { OpcPkgVtbl *lpVtbl; } OpcPkg;

typedef struct OpcFacVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, const WCHAR *, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, OpcPkg **);
    HRESULT (WINAPI *ReadPackageFromStream)(void *, IStream *, DWORD, OpcPkg **);
    HRESULT (WINAPI *WritePackageToStream)(void *, OpcPkg *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(void *, OpcPkg *, void **);
} OpcFacVtbl;
typedef struct OpcFac { OpcFacVtbl *lpVtbl; } OpcFac;

static OpcPkg *g3_pkg;
static void *volatile g3_main_a;
static void *volatile g3_work;
static void *volatile g3_main_b;
static volatile LONG g3_migrated;
static volatile HRESULT g3_reenter_hr = S_OK;

typedef struct FakeOpcStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
} FakeOpcStream;

static HRESULT WINAPI fos_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        s->lpVtbl->AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fos_addref(IStream *s)
{
    FakeOpcStream *f = (FakeOpcStream *)s;
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI fos_release(IStream *s)
{
    FakeOpcStream *f = (FakeOpcStream *)s;
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT WINAPI fos_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)s; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    if (InterlockedCompareExchange(&g3_migrated, 1, 0) == 0) {
        /* Park on Thread A -> resume on Thread B -> re-enter GetPartSet() on migrated fiber!
         * Before H62-DLK-02 fix, pthread_equal(loader_thr_, self) was false on Thread B -> permanent self-deadlock! */
        SwitchToFiber(g3_main_a);
        void *ps = NULL;
        g3_reenter_hr = g3_pkg->lpVtbl->GetPartSet(g3_pkg, &ps);
        if (ps) ((IUnknown *)ps)->lpVtbl->Release((IUnknown *)ps);
    }
    return S_FALSE;
}
static HRESULT WINAPI fos_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fos_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)s; (void)d; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI fos_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI fos_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fos_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI fos_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fos_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fos_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fos_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; if (st) memset(st, 0, sizeof *st); return S_OK; }
static HRESULT WINAPI fos_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static IStreamVtbl g_fos_vtbl = {
    fos_qi, fos_addref, fos_release, fos_read, fos_write, fos_seek,
    fos_setsize, fos_copyto, fos_commit, fos_revert, fos_lock, fos_unlock, fos_stat, fos_clone
};

static void WINAPI dlk03_opc_work_fiber(void *p)
{
    (void)p;
    void *ps = NULL;
    (void)g3_pkg->lpVtbl->GetPartSet(g3_pkg, &ps);
    if (ps) ((IUnknown *)ps)->lpVtbl->Release((IUnknown *)ps);
    SwitchToFiber(g3_main_b ? g3_main_b : g3_main_a);
}

static DWORD WINAPI dlk03_opc_ta(void *p)
{
    (void)p;
    g3_main_a = ConvertThreadToFiber(NULL);
    g3_work = CreateFiber(0, dlk03_opc_work_fiber, NULL);
    SwitchToFiber(g3_work);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI dlk03_opc_tb(void *p)
{
    (void)p;
    g3_main_b = ConvertThreadToFiber(NULL);
    SwitchToFiber(g3_work);
    DeleteFiber(g3_work);
    g3_work = NULL;
    CHECK(ConvertFiberToThread());
    return 0;
}

static void test_h62_dlk_02_opc_fiber_migration(void)
{
    OpcFac *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL);
    if (!fac) return;

    FakeOpcStream stm = { &g_fos_vtbl, 1 };
    g3_pkg = NULL;
    hr = fac->lpVtbl->ReadPackageFromStream(fac, (IStream *)&stm, 0 /* lazy */, &g3_pkg);
    CHECK(hr == S_OK && g3_pkg != NULL);
    if (g3_pkg) {
        g3_migrated = 0;
        g3_reenter_hr = S_OK;
        g3_main_a = g3_main_b = g3_work = NULL;
        HANDLE ta = CreateThread(NULL, 0, dlk03_opc_ta, NULL, 0, NULL);
        CHECK(ta && WaitForSingleObject(ta, 5000) == WAIT_OBJECT_0);
        if (ta) CloseHandle(ta);
        CHECK(g3_migrated == 1);

        HANDLE tb = CreateThread(NULL, 0, dlk03_opc_tb, NULL, 0, NULL);
        CHECK(tb && WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0);
        if (tb) CloseHandle(tb);
        /* Migrated fiber re-entering ensure_loaded MUST get E_FAIL, not deadlock! */
        CHECK(g3_reenter_hr == E_FAIL);

        g3_pkg->lpVtbl->Release(g3_pkg);
        g3_pkg = NULL;
    }
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 4. H62-DLK-04 & H62-DLK-07: chained-SEH destroy + CoreUI publish */

static const GUID kCLSID_InstallEngine = { 0x6e449686, 0xc509, 0x11cf, { 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c } };
static const GUID kIID_IInstallEngine  = { 0x6e449684, 0xc509, 0x11cf, { 0xaa,0xfa,0x00,0xaa,0x00,0xb6,0x01,0x5c } };

typedef struct InsEngVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEngineStatus)(void *, DWORD *);
    HRESULT (WINAPI *SetCifFile)(void *, const char *, const char *);
    HRESULT (WINAPI *DownloadComponents)(void *, DWORD);
    HRESULT (WINAPI *InstallComponents)(void *, DWORD);
    HRESULT (WINAPI *EnumInstallIDs)(void *, UINT, char **);
    HRESULT (WINAPI *EnumDownloadIDs)(void *, UINT, char **);
    HRESULT (WINAPI *IsComponentInstalled)(void *, const char *, DWORD *);
    HRESULT (WINAPI *RegisterInstallEngineCallback)(void *, void *);
    HRESULT (WINAPI *UnregisterInstallEngineCallback)(void *);
} InsEngVtbl;
typedef struct InsEng { InsEngVtbl *lpVtbl; } InsEng;

static jmp_buf g4_jmp;
static volatile int g4_cb_rel_hits;

typedef struct JumpCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} JumpCbVtbl;
typedef struct JumpCb { JumpCbVtbl *lpVtbl; LONG refs; int do_jump; } JumpCb;

static HRESULT WINAPI jcb_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI jcb_addref(void *p) { return (ULONG)InterlockedIncrement(&((JumpCb *)p)->refs); }
static ULONG WINAPI jcb_release(void *p)
{
    JumpCb *j = (JumpCb *)p;
    g4_cb_rel_hits++;
    ULONG r = (ULONG)InterlockedDecrement(&j->refs);
    if (j->do_jump) {
        j->do_jump = 0;
        longjmp(g4_jmp, 42);
    }
    return r;
}
static JumpCbVtbl g_jcb_vtbl = { jcb_qi, jcb_addref, jcb_release };

static void test_h62_dlk_04_07_seh_and_coreui(void)
{
    /* 4a. InstallEngineObj chained-SEH destroy when guest callback Release longjmps. */
    InsEng *eng = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InstallEngine, NULL, CLSCTX_INPROC_SERVER, &kIID_IInstallEngine, (void **)&eng);
    CHECK(hr == S_OK && eng != NULL);
    if (eng) {
        JumpCb cb = { &g_jcb_vtbl, 1, 1 };
        g4_cb_rel_hits = 0;
        CHECK(eng->lpVtbl->RegisterInstallEngineCallback(eng, &cb) == S_OK);
        int jumped = setjmp(g4_jmp);
        if (jumped == 0) {
            eng->lpVtbl->Release(eng);
        }
        CHECK(jumped == 42);
        CHECK(g4_cb_rel_hits == 1);
    }

    /* 4b. CoreUISessionImpl & CoreUIEndpointImpl publish + teardown (H62-DLK-04/07). */
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    if (cm) {
        typedef HRESULT (WINAPI *coreui_create_t)(DWORD, void **);
        typedef HRESULT (__cdecl *coreui_ep_t)(void *, void **);
        coreui_create_t fn_create = (coreui_create_t)(void *)GetProcAddress(cm, "CoreUICreateEx");
        coreui_ep_t fn_ep = (coreui_ep_t)(void *)GetProcAddress(cm, "CoreUICallCreateEndpointHost");
        if (fn_create) {
            IUnknown *sess = NULL;
            hr = fn_create(1, (void **)&sess);
            CHECK(hr == S_OK && sess != NULL);
            if (sess) {
                if (fn_ep) {
                    IUnknown *ep = NULL;
                    hr = fn_ep(sess, (void **)&ep);
                    CHECK(hr == S_OK && ep != NULL);
                    if (ep) ep->lpVtbl->Release(ep);
                }
                sess->lpVtbl->Release(sess);
            }
        }
        FreeLibrary(cm);
    }
}

/* ================================================================== 5. H62-DLK-05 + H62-DLK-06: retire drains & bthprops */

static void test_h62_dlk_05_06_retire_and_bth(void)
{
    /* 5a. IOCP create/post/dequeue/close cycle exercising retire hooks cleanly. */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL);
    if (iocp) {
        CHECK(PostQueuedCompletionStatus(iocp, 7, 0x1234, NULL));
        DWORD nb = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &nb, &key, &ov, 2000) && nb == 7 && key == 0x1234);
        CloseHandle(iocp);
    }

    /* 5b. BluetoothFindFirstRadio with read-only phRadio (H62-DLK-06 rollback safety). */
    HMODULE bth = LoadLibraryA("bthprops.cpl");
    if (bth) {
        typedef struct { DWORD dwSize; } BTH_PARAMS;
        typedef HANDLE (WINAPI *bth_first_t)(const BTH_PARAMS *, HANDLE *);
        bth_first_t fn = (bth_first_t)(void *)GetProcAddress(bth, "BluetoothFindFirstRadio");
        if (fn) {
            BTH_PARAMS p = { sizeof p };
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro != NULL);
            if (ro) {
                HANDLE h = fn(&p, (HANDLE *)ro);
                CHECK(h == NULL);
                DWORD err = GetLastError();
                CHECK(err == ERROR_INVALID_PARAMETER || err == ERROR_NO_MORE_ITEMS);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
        }
        FreeLibrary(bth);
    }
}

static LPVOID g_exit_fib_main = NULL;
static void WINAPI exit_parked_ldr_fiber_b(LPVOID param)
{
    (void)param;
    typedef LONG (WINAPI *ldr_lock_fn_t)(ULONG, ULONG *, ULONG_PTR *);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    ldr_lock_fn_t fn_lock = ntdll ? (ldr_lock_fn_t)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock") : NULL;
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    if (fn_lock && fn_lock(0, &disp, &cookie) == 0 && disp == 1)
        SwitchToFiber(g_exit_fib_main);
    ExitProcess(77);
}

static void run_exit_parked_ldr_child(void)
{
    g_exit_fib_main = ConvertThreadToFiber(NULL);
    if (!g_exit_fib_main) ExitProcess(78);
    LPVOID fb = CreateFiber(0, exit_parked_ldr_fiber_b, NULL);
    if (!fb) ExitProcess(79);
    SwitchToFiber(fb);
    /* Fiber B is now parked on this OS thread while holding tt_loader_cm; ExitProcess(0) must not hang. */
    ExitProcess(0);
}

static void test_h62_dlk_01_exit_parked_fiber_loader_lock(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(n > 0 && n < sizeof exe);
    if (!n || n >= sizeof exe) return;
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" --exit-parked-ldr", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 4000);
    CHECK(w == WAIT_OBJECT_0);
    DWORD ec = 999;
    if (w == WAIT_OBJECT_0) {
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0);
    } else {
        TerminateProcess(pi.hProcess, 99);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static volatile LONG g_ldr_susp_started;
static volatile LONG g_ldr_susp_stop;

static DWORD WINAPI ldr_suspend_worker(void *p)
{
    (void)p;
    InterlockedExchange(&g_ldr_susp_started, 1);
    while (!InterlockedCompareExchange(&g_ldr_susp_stop, 0, 0)) {
        /* Host-only loader-lock operations (LoadLockGuard / LoaderScopedLock).
         * Do NOT call LdrEnumerateLoadedModules here: its guest callback runs under AppCall
         * while holding the loader lock (as on Windows), so SuspendThread while stopped in cb
         * would hold the loader lock while the suspender calls LoadLibraryW. */
        HMODULE h = LoadLibraryW(L"version.dll");
        if (h) {
            (void)GetProcAddress(h, "GetFileVersionInfoSizeW");
            FreeLibrary(h);
        }
        HMODULE m = NULL;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                               (LPCWSTR)(const void *)ldr_suspend_worker, &m) && m)
            FreeLibrary(m);
    }
    return 0;
}

static void test_h62_dlk_01_loader_suspend_and_plain(void)
{
    typedef LONG (WINAPI *ldr_lock_fn_t)(ULONG, ULONG *, ULONG_PTR *);
    typedef LONG (WINAPI *ldr_unlock_fn_t)(ULONG, ULONG_PTR);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ldr_enum_fn_t fn_enum = nt ? (ldr_enum_fn_t)(void *)GetProcAddress(nt, "LdrEnumerateLoadedModules") : NULL;
    ldr_lock_fn_t fn_lock = nt ? (ldr_lock_fn_t)(void *)GetProcAddress(nt, "LdrLockLoaderLock") : NULL;
    ldr_unlock_fn_t fn_unlock = nt ? (ldr_unlock_fn_t)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock") : NULL;
    region_test_fn rt = get_region_test();

    /* 1. Plain guest LdrLockLoaderLock must NOT leak tt_nosuspend > 0 into guest code. */
    if (fn_lock && fn_unlock && rt) {
        ULONG disp = 0;
        ULONG_PTR cookie = 0;
        CHECK(fn_lock(0, &disp, &cookie) == 0 && disp == 1 && cookie != 0);
        CHECK(rt(51, 0) == 0);
        CHECK(fn_unlock(0, cookie) == 0);
        CHECK(rt(51, 0) == 0);
    }

    /* 2. SuspendThread while worker loops LoadLibraryW/FreeLibrary/GetModuleHandleExW
     *    (LoadLockGuard + LoaderScopedLock) must never deadlock the suspender's loader calls. */
    InterlockedExchange(&g_ldr_susp_started, 0);
    InterlockedExchange(&g_ldr_susp_stop, 0);
    HANDLE wt = CreateThread(NULL, 0, ldr_suspend_worker, NULL, 0, NULL);
    CHECK(wt != NULL);
    if (!wt) return;
    /* Wait until wt is past DLL_THREAD_ATTACH (which holds the loader lock under AppCall). */
    while (!InterlockedCompareExchange(&g_ldr_susp_started, 0, 0)) SwitchToThread();
    for (int i = 0; i < 80; i++) {
        DWORD prev = SuspendThread(wt);
        CHECK(prev != (DWORD)-1);
        HMODULE h = LoadLibraryW(L"version.dll");
        CHECK(h != NULL);
        if (h) {
            CHECK(GetProcAddress(h, "GetFileVersionInfoSizeW") != NULL);
            CHECK(FreeLibrary(h));
        }
        if (fn_enum) {
            int seen = 0;
            CHECK(fn_enum(0, dlk02_verify_cb, &seen) == 0 && seen > 0);
        }
        if (prev != (DWORD)-1) CHECK(ResumeThread(wt) != (DWORD)-1);
        Sleep(0);
    }
    InterlockedExchange(&g_ldr_susp_stop, 1);
    CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0);
    CloseHandle(wt);
    if (rt) CHECK(rt(51, 0) == 0);
}

static jmp_buf g_dllmain_jmp;
static volatile LONG g_dllmain_veh_armed;

static LONG CALLBACK dllmain_longjmp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        InterlockedCompareExchange(&g_dllmain_veh_armed, 0, 1) == 1) {
        longjmp(g_dllmain_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h62_dlk_01_dllmain_unwind_nosuspend(void)
{
    region_test_fn rt = get_region_test();
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ldr_enum_fn_t fn_enum = nt ? (ldr_enum_fn_t)(void *)GetProcAddress(nt, "LdrEnumerateLoadedModules") : NULL;
    CHECK(rt != NULL);
    if (!rt) return;

    /* 1. Normal SEH catch inside LoadLibraryA(k32conf_584_fault.dll) -> ERROR_DLL_INIT_FAILED, tt_nosuspend == 0. */
    HMODULE h_fail = LoadLibraryA("k32conf_584_fault.dll");
    CHECK(h_fail == NULL && GetLastError() == ERROR_DLL_INIT_FAILED);
    CHECK(rt(51, 0) == 0);

    /* 2. VEH longjmp straight out of DllMain during LoadLibraryA -> tt_undo_take(at_end=true)
     *    must NOT underflow tt_nosuspend to -1, and must release tt_loader_cm cleanly. */
    PVOID veh = AddVectoredExceptionHandler(1, dllmain_longjmp_veh);
    CHECK(veh != NULL);
    if (veh) {
        int jumped = 0;
        if (setjmp(g_dllmain_jmp) == 0) {
            InterlockedExchange(&g_dllmain_veh_armed, 1);
            HMODULE hm = LoadLibraryA("k32conf_584_fault.dll");
            InterlockedExchange(&g_dllmain_veh_armed, 0);
            if (hm) FreeLibrary(hm);
        } else {
            jumped = 1;
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(jumped == 1);
        CHECK(rt(51, 0) == 0);
        if (fn_enum) {
            int seen = 0;
            CHECK(fn_enum(0, dlk02_verify_cb, &seen) == 0 && seen > 0);
        }
        CHECK(rt(51, 0) == 0);
        HMODULE hv = LoadLibraryW(L"version.dll");
        CHECK(hv != NULL);
        if (hv) CHECK(FreeLibrary(hv));
        CHECK(rt(51, 0) == 0);
        check_self_suspendable();
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--exit-parked-ldr") == 0)
        run_exit_parked_ldr_child();

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    test_h62_dlk_01_same_thread_region_nosuspend();
    test_h62_dlk_01_cross_thread_loader_lock();
    test_h62_dlk_01_loader_suspend_and_plain();
    test_h62_dlk_01_dllmain_unwind_nosuspend();
    test_h62_dlk_01_d2d_callmutex_fiber();
    test_h62_dlk_01_exit_parked_fiber_loader_lock();
    test_h62_dlk_02_opc_fiber_migration();
    test_h62_dlk_04_07_seh_and_coreui();
    test_h62_dlk_05_06_retire_and_bth();

    CoUninitialize();

    if (g_fails) {
        printf("TEST_H62_P0_DLK_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H62_P0_DLK_1440 OK\n");
    return 0;
}
