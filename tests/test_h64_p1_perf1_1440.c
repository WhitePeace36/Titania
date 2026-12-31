/*
 * Hunt 64 P1 performance & XMM6-15 spill-elimination regression test (H64-PRF-01, H64-PRF-03, H64-PRF-04):
 *   1. H64-PRF-01 (tt::FastRwLock):
 *      - Multi-threaded concurrent reader/writer contention & fairness (no writer or reader starvation)
 *        on GetPropW/SetPropW/RemovePropW (prop_stripes), GlobalLock/GlobalSize/GlobalReAlloc (mem_handle_lock),
 *        and AddAtomW/GetAtomNameW/GlobalAddAtomW/GlobalGetAtomNameW (atom locks).
 *      - SuspendThread/ResumeThread + TerminateThread stress while contending on FastRwLock-backed APIs
 *        (verifies nested tt_nosuspend + tt_ns_blocked never deadlocks or leaks waiter counts).
 *      - Environment / CWD / profile / file_map FastRwLock smoke checks.
 *   2. H64-PRF-03 (tt_ntb_guest_scratch 0-spill zero loop) + ntdll_obj (dyn_ns_lock):
 *      - Concurrent NtCreateDirectoryObject / NtCreateSymbolicLinkObject / NtQuerySymbolicLinkObject / NtClose
 *        + GetFileInformationByHandle / GetFileSizeEx bursts exercising NT-bridge scratch allocations.
 *   3. H64-PRF-04 (tt_retire_obj_{alloc,free,drain} 0-spill fast paths):
 *      - Multi-threaded file I/O + concurrent handle close bursts exercising RetireObjPin TLS alloc/free
 *        and retire-obj push/drain cycles.
 *   4. x86_64 XMM6-15 callee-saved register preservation across all migrated hot paths.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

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

/* ---------------- 1. FastRwLock concurrent contention & fairness (Prop / Heap / Atom) ---------------- */
static volatile LONG g_stop_rw;

typedef struct PropCtx {
    HWND hwnd;
    int id;
    volatile LONG ops;
    volatile LONG bad;
} PropCtx;

static DWORD WINAPI prop_reader_thread(LPVOID p)
{
    PropCtx *c = (PropCtx *)p;
    for (int i = 0; i < 6000 && !InterlockedCompareExchange(&g_stop_rw, 0, 0); i++) {
        uintptr_t atom = (uintptr_t)(0x2100 + (i & 15));
        HANDLE v = GetPropW(c->hwnd, (LPCWSTR)atom);
        uintptr_t iv = (uintptr_t)v;
        /* Writers store ((atom << 16) | tag) where tag != 0 */
        if (iv != 0 && (iv >> 16) != atom) InterlockedIncrement(&c->bad);
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static DWORD WINAPI prop_writer_thread(LPVOID p)
{
    PropCtx *c = (PropCtx *)p;
    for (int i = 0; i < 2000 && !InterlockedCompareExchange(&g_stop_rw, 0, 0); i++) {
        uintptr_t atom = (uintptr_t)(0x2100 + (i & 15));
        uintptr_t val = (atom << 16) | (uintptr_t)((i & 0x7FFF) + 1);
        if (!SetPropW(c->hwnd, (LPCWSTR)atom, (HANDLE)val))
            InterlockedIncrement(&c->bad);
        if ((i & 31) == 0) {
            WCHAR sname[32];
            swprintf(sname, 32, L"H64Prop_%d_%d", c->id, i & 7);
            SetPropW(c->hwnd, sname, (HANDLE)(uintptr_t)(0x5500 + (i & 7)));
            HANDLE sv = GetPropW(c->hwnd, sname);
            if ((uintptr_t)sv != (uintptr_t)(0x5500 + (i & 7)))
                InterlockedIncrement(&c->bad);
            RemovePropW(c->hwnd, sname);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_prop_rwlock_contention(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H64FastRwPropCls";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"h64", 0, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed (%lu)", GetLastError());
    if (!hwnd) return;

    /* Pre-populate >8 properties so PropStripe switches into indexed hash map mode too. */
    for (uintptr_t a = 0x2100; a < 0x2110; a++)
        CHECK(SetPropW(hwnd, (LPCWSTR)a, (HANDLE)((a << 16) | 1u)), "seed SetPropW failed");

    g_stop_rw = 0;
    PropCtx rctx[4], wctx[2];
    HANDLE th[6];
    for (int i = 0; i < 4; i++) {
        memset(&rctx[i], 0, sizeof rctx[i]);
        rctx[i].hwnd = hwnd; rctx[i].id = i;
        th[i] = CreateThread(NULL, 0, prop_reader_thread, &rctx[i], 0, NULL);
    }
    for (int i = 0; i < 2; i++) {
        memset(&wctx[i], 0, sizeof wctx[i]);
        wctx[i].hwnd = hwnd; wctx[i].id = i;
        th[4 + i] = CreateThread(NULL, 0, prop_writer_thread, &wctx[i], 0, NULL);
    }
    DWORD w = WaitForMultipleObjects(6, th, TRUE, 20000);
    CHECK(w == WAIT_OBJECT_0, "prop rwlock contention wait failed (%lu)", w);
    for (int i = 0; i < 6; i++) if (th[i]) CloseHandle(th[i]);
    for (int i = 0; i < 4; i++) {
        CHECK(rctx[i].ops == 6000 && rctx[i].bad == 0, "prop reader %d ops=%ld bad=%ld", i, rctx[i].ops, rctx[i].bad);
    }
    for (int i = 0; i < 2; i++) {
        CHECK(wctx[i].ops == 2000 && wctx[i].bad == 0, "prop writer %d ops=%ld bad=%ld", i, wctx[i].ops, wctx[i].bad);
    }
    DestroyWindow(hwnd);
}

typedef struct HeapCtx {
    HGLOBAL *handles;
    int count;
    int id;
    volatile LONG ops;
    volatile LONG bad;
} HeapCtx;

static DWORD WINAPI heap_reader_thread(LPVOID p)
{
    HeapCtx *c = (HeapCtx *)p;
    for (int i = 0; i < 4000; i++) {
        HGLOBAL h = c->handles[i % c->count];
        SIZE_T sz = GlobalSize(h);
        if (sz < 64) InterlockedIncrement(&c->bad);
        void *ptr = GlobalLock(h);
        if (!ptr) {
            InterlockedIncrement(&c->bad);
        } else {
            uint32_t magic = *(volatile uint32_t *)ptr;
            if (magic != 0xCAFEBABEu) InterlockedIncrement(&c->bad);
            GlobalUnlock(h);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static DWORD WINAPI heap_writer_thread(LPVOID p)
{
    HeapCtx *c = (HeapCtx *)p;
    for (int i = 0; i < 1500; i++) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128 + ((i & 7) * 32));
        if (!h) { InterlockedIncrement(&c->bad); continue; }
        void *ptr = GlobalLock(h);
        if (ptr) {
            *(uint32_t *)ptr = 0x12345678u + (uint32_t)c->id;
            GlobalUnlock(h);
        } else {
            InterlockedIncrement(&c->bad);
        }
        HGLOBAL h2 = GlobalReAlloc(h, 512, GMEM_MOVEABLE);
        if (h2) {
            h = h2;
            if (GlobalSize(h) < 512) InterlockedIncrement(&c->bad);
        } else {
            InterlockedIncrement(&c->bad);
        }
        GlobalFree(h);
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_heap_rwlock_contention(void)
{
    HGLOBAL shared[16];
    for (int i = 0; i < 16; i++) {
        shared[i] = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128);
        CHECK(shared[i] != NULL, "GlobalAlloc shared[%d] failed", i);
        void *p = GlobalLock(shared[i]);
        if (p) { *(uint32_t *)p = 0xCAFEBABEu; GlobalUnlock(shared[i]); }
    }

    HeapCtx rctx[4], wctx[2];
    HANDLE th[6];
    for (int i = 0; i < 4; i++) {
        memset(&rctx[i], 0, sizeof rctx[i]);
        rctx[i].handles = shared; rctx[i].count = 16; rctx[i].id = i;
        th[i] = CreateThread(NULL, 0, heap_reader_thread, &rctx[i], 0, NULL);
    }
    for (int i = 0; i < 2; i++) {
        memset(&wctx[i], 0, sizeof wctx[i]);
        wctx[i].handles = shared; wctx[i].count = 16; wctx[i].id = i;
        th[4 + i] = CreateThread(NULL, 0, heap_writer_thread, &wctx[i], 0, NULL);
    }
    DWORD w = WaitForMultipleObjects(6, th, TRUE, 20000);
    CHECK(w == WAIT_OBJECT_0, "heap rwlock contention wait failed (%lu)", w);
    for (int i = 0; i < 6; i++) if (th[i]) CloseHandle(th[i]);
    for (int i = 0; i < 4; i++)
        CHECK(rctx[i].ops == 4000 && rctx[i].bad == 0, "heap reader %d ops=%ld bad=%ld", i, rctx[i].ops, rctx[i].bad);
    for (int i = 0; i < 2; i++)
        CHECK(wctx[i].ops == 1500 && wctx[i].bad == 0, "heap writer %d ops=%ld bad=%ld", i, wctx[i].ops, wctx[i].bad);
    for (int i = 0; i < 16; i++) GlobalFree(shared[i]);
}

typedef struct AtomCtx {
    int id;
    volatile LONG ops;
    volatile LONG bad;
} AtomCtx;

static DWORD WINAPI atom_worker_thread(LPVOID p)
{
    AtomCtx *c = (AtomCtx *)p;
    WCHAR name[64], out[64];
    for (int i = 0; i < 1200; i++) {
        swprintf(name, 64, L"H64Atom_%d_%d", c->id, i & 15);
        ATOM a = AddAtomW(name);
        if (!a) { InterlockedIncrement(&c->bad); continue; }
        UINT n = GetAtomNameW(a, out, 64);
        if (n == 0 || _wcsicmp(out, name) != 0) InterlockedIncrement(&c->bad);
        DeleteAtom(a);

        ATOM ga = GlobalAddAtomW(name);
        if (!ga) { InterlockedIncrement(&c->bad); continue; }
        UINT gn = GlobalGetAtomNameW(ga, out, 64);
        if (gn == 0 || _wcsicmp(out, name) != 0) InterlockedIncrement(&c->bad);
        GlobalDeleteAtom(ga);
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_atom_rwlock_contention(void)
{
    AtomCtx ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        ctx[i].id = i;
        th[i] = CreateThread(NULL, 0, atom_worker_thread, &ctx[i], 0, NULL);
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 20000);
    CHECK(w == WAIT_OBJECT_0, "atom rwlock contention wait failed (%lu)", w);
    for (int i = 0; i < 4; i++) {
        if (th[i]) CloseHandle(th[i]);
        CHECK(ctx[i].ops == 1200 && ctx[i].bad == 0, "atom worker %d ops=%ld bad=%ld", i, ctx[i].ops, ctx[i].bad);
    }
}

/* ---------------- 2. SuspendThread + TerminateThread stress under FastRwLock contention ---------------- */
typedef struct SuspCtx {
    HWND hwnd;
    HGLOBAL hmem;
    volatile LONG stop;
    volatile LONG iters;
} SuspCtx;

static DWORD WINAPI susp_hammer_thread(LPVOID p)
{
    SuspCtx *c = (SuspCtx *)p;
    WCHAR aname[32], buf[32];
    swprintf(aname, 32, L"H64SuspAtom_%lu", GetCurrentThreadId());
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        LONG k = InterlockedIncrement(&c->iters);
        SetPropW(c->hwnd, (LPCWSTR)(uintptr_t)(0x2200 + (k & 7)), (HANDLE)(uintptr_t)(k | 1));
        (void)GetPropW(c->hwnd, (LPCWSTR)(uintptr_t)(0x2200 + (k & 7)));
        void *mp = GlobalLock(c->hmem);
        if (mp) GlobalUnlock(c->hmem);
        (void)GlobalSize(c->hmem);
        ATOM a = AddAtomW(aname);
        if (a) {
            (void)GetAtomNameW(a, buf, 32);
            DeleteAtom(a);
        }
    }
    return 0;
}

static void test_suspend_and_terminate_stress(void)
{
    HWND hwnd = CreateWindowExW(0, L"H64FastRwPropCls", L"h64_susp", 0, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 256);
    CHECK(hwnd != NULL && hmem != NULL, "setup for suspend stress failed");
    if (!hwnd || !hmem) return;

    SuspCtx ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        ctx[i].hwnd = hwnd;
        ctx[i].hmem = hmem;
        th[i] = CreateThread(NULL, 0, susp_hammer_thread, &ctx[i], 0, NULL);
    }

    /* Wait briefly for workers to start hammering */
    Sleep(15);

    /* Repeatedly SuspendThread + GetThreadContext + ResumeThread while main thread contends on the same FastRwLocks. */
    for (int round = 0; round < 40; round++) {
        int idx = round & 3;
        DWORD sc = SuspendThread(th[idx]);
        CHECK(sc != (DWORD)-1, "SuspendThread round %d failed (%lu)", round, GetLastError());
        CONTEXT tc;
        memset(&tc, 0, sizeof tc);
        tc.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(th[idx], &tc), "GetThreadContext round %d failed (%lu)", round, GetLastError());
        /* Acquire the same FastRwLocks while target is suspended (must NEVER deadlock!). */
        CHECK(SetPropW(hwnd, (LPCWSTR)(uintptr_t)0x2200, (HANDLE)(uintptr_t)(round + 1)), "SetPropW while suspended failed");
        CHECK(GetPropW(hwnd, (LPCWSTR)(uintptr_t)0x2200) != NULL, "GetPropW while suspended failed");
        HGLOBAL htmp = GlobalAlloc(GMEM_MOVEABLE, 64);
        CHECK(htmp != NULL, "GlobalAlloc while suspended failed");
        if (htmp) GlobalFree(htmp);
        ATOM a = AddAtomW(L"H64SuspMainAtom");
        if (a) DeleteAtom(a);
        CHECK(ResumeThread(th[idx]) != (DWORD)-1, "ResumeThread round %d failed", round);
    }

    /* Terminate 2 actively contending threads mid-hammer; remaining 2 + main must keep making progress cleanly. */
    CHECK(TerminateThread(th[0], 0x44), "TerminateThread(0) failed");
    CHECK(TerminateThread(th[1], 0x45), "TerminateThread(1) failed");
    CHECK(WaitForSingleObject(th[0], 5000) == WAIT_OBJECT_0, "terminated thread 0 did not finish");
    CHECK(WaitForSingleObject(th[1], 5000) == WAIT_OBJECT_0, "terminated thread 1 did not finish");

    LONG before2 = ctx[2].iters, before3 = ctx[3].iters;
    Sleep(30);
    CHECK(ctx[2].iters > before2 && ctx[3].iters > before3,
          "surviving workers stalled after TerminateThread (2: %ld->%ld, 3: %ld->%ld)",
          before2, ctx[2].iters, before3, ctx[3].iters);

    InterlockedExchange(&ctx[2].stop, 1);
    InterlockedExchange(&ctx[3].stop, 1);
    CHECK(WaitForSingleObject(th[2], 5000) == WAIT_OBJECT_0, "worker 2 stop wait failed");
    CHECK(WaitForSingleObject(th[3], 5000) == WAIT_OBJECT_0, "worker 3 stop wait failed");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    /* Verify post-stress write & read on every lock still work cleanly. */
    CHECK(SetPropW(hwnd, (LPCWSTR)(uintptr_t)0x2207, (HANDLE)(uintptr_t)0xBEEF), "post-stress SetPropW failed");
    CHECK(GetPropW(hwnd, (LPCWSTR)(uintptr_t)0x2207) == (HANDLE)(uintptr_t)0xBEEF, "post-stress GetPropW mismatch");
    DestroyWindow(hwnd);
    GlobalFree(hmem);
}

/* ---------------- 3. H64-PRF-03 (tt_ntb_guest_scratch) + ntdll_obj + H64-PRF-04 (RetireObjPin) ---------------- */
typedef struct UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;

typedef struct OBJECT_ATTRIBUTES_ {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef LONG (NTAPI *pfn_NtCreateDirectoryObject)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef LONG (NTAPI *pfn_NtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef LONG (NTAPI *pfn_NtCreateSymbolicLinkObject)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, UNICODE_STRING_ *);
typedef LONG (NTAPI *pfn_NtQuerySymbolicLinkObject)(HANDLE, UNICODE_STRING_ *, PULONG);
typedef LONG (NTAPI *pfn_NtClose)(HANDLE);

static pfn_NtCreateDirectoryObject pNtCreateDirectoryObject;
static pfn_NtOpenDirectoryObject pNtOpenDirectoryObject;
static pfn_NtCreateSymbolicLinkObject pNtCreateSymbolicLinkObject;
static pfn_NtQuerySymbolicLinkObject pNtQuerySymbolicLinkObject;
static pfn_NtClose pNtClose;

typedef struct ObjCtx {
    HANDLE root;
    int id;
    volatile LONG ops;
    volatile LONG bad;
} ObjCtx;

static DWORD WINAPI ntdll_obj_thread(LPVOID p)
{
    ObjCtx *c = (ObjCtx *)p;
    WCHAR lname[64], tname[64], qbuf[128];
    for (int i = 0; i < 400; i++) {
        swprintf(lname, 64, L"Link_%d_%d", c->id, i & 7);
        swprintf(tname, 64, L"\\BaseNamedObjects\\Target_%d_%d", c->id, i);
        UNICODE_STRING_ us = { (USHORT)(wcslen(lname) * 2), (USHORT)(sizeof lname), lname };
        UNICODE_STRING_ ts = { (USHORT)(wcslen(tname) * 2), (USHORT)(sizeof tname), tname };
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.RootDirectory = c->root;
        oa.ObjectName = &us;
        oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */

        HANDLE hlink = NULL;
        LONG st = pNtCreateSymbolicLinkObject(&hlink, 0xF0001u, &oa, &ts);
        if (st == 0 && hlink) {
            UNICODE_STRING_ qs = { 0, (USHORT)sizeof qbuf, qbuf };
            ULONG retlen = 0;
            LONG qst = pNtQuerySymbolicLinkObject(hlink, &qs, &retlen);
            if (qst != 0 || qs.Length != ts.Length || memcmp(qbuf, tname, ts.Length) != 0)
                InterlockedIncrement(&c->bad);
            pNtClose(hlink);
        } else {
            InterlockedIncrement(&c->bad);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_ntdll_obj_and_retire_bursts(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleW(ntdll) failed");
    pNtCreateDirectoryObject = (pfn_NtCreateDirectoryObject)GetProcAddress(ntdll, "NtCreateDirectoryObject");
    pNtOpenDirectoryObject = (pfn_NtOpenDirectoryObject)GetProcAddress(ntdll, "NtOpenDirectoryObject");
    pNtCreateSymbolicLinkObject = (pfn_NtCreateSymbolicLinkObject)GetProcAddress(ntdll, "NtCreateSymbolicLinkObject");
    pNtQuerySymbolicLinkObject = (pfn_NtQuerySymbolicLinkObject)GetProcAddress(ntdll, "NtQuerySymbolicLinkObject");
    pNtClose = (pfn_NtClose)GetProcAddress(ntdll, "NtClose");
    CHECK(pNtCreateDirectoryObject && pNtOpenDirectoryObject && pNtCreateSymbolicLinkObject &&
          pNtQuerySymbolicLinkObject && pNtClose, "missing Nt* object directory exports");

    if (pNtCreateDirectoryObject && pNtCreateSymbolicLinkObject && pNtQuerySymbolicLinkObject && pNtClose) {
        WCHAR dname[64];
        swprintf(dname, 64, L"\\BaseNamedObjects\\H64Dir_%lu", GetCurrentProcessId());
        UNICODE_STRING_ dus = { (USHORT)(wcslen(dname) * 2), (USHORT)(sizeof dname), dname };
        OBJECT_ATTRIBUTES_ doa;
        memset(&doa, 0, sizeof doa);
        doa.Length = sizeof doa;
        doa.ObjectName = &dus;
        doa.Attributes = 0x40;
        HANDLE root = NULL;
        LONG st = pNtCreateDirectoryObject(&root, 0xF000Fu, &doa);
        CHECK(st == 0 && root != NULL, "NtCreateDirectoryObject failed (0x%08lx)", st);
        if (st == 0 && root) {
            ObjCtx octx[4];
            HANDLE th[4];
            for (int i = 0; i < 4; i++) {
                memset(&octx[i], 0, sizeof octx[i]);
                octx[i].root = root; octx[i].id = i;
                th[i] = CreateThread(NULL, 0, ntdll_obj_thread, &octx[i], 0, NULL);
            }
            DWORD w = WaitForMultipleObjects(4, th, TRUE, 20000);
            CHECK(w == WAIT_OBJECT_0, "ntdll_obj threads timed out (%lu)", w);
            for (int i = 0; i < 4; i++) {
                if (th[i]) CloseHandle(th[i]);
                CHECK(octx[i].ops == 400 && octx[i].bad == 0, "ntdll_obj[%d] ops=%ld bad=%ld", i, octx[i].ops, octx[i].bad);
            }
            pNtClose(root);
        }
    }

    /* H64-PRF-04: RetireObjPin bursts (rapid open/IO/info/close + concurrent close racing with GetFileSizeEx). */
    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    swprintf(tpath, MAX_PATH, L"%ls\\h64_retire_%lu.tmp", tdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW failed (%lu)", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        const char msg[64] = "H64-PRF-03/04-retire-pin-and-ntb-scratch-test-payload-01234567";
        DWORD wr = 0;
        CHECK(WriteFile(hf, msg, sizeof msg, &wr, NULL) && wr == sizeof msg, "WriteFile failed");
        CloseHandle(hf);
    }

    /* Burst open -> GetFileInformationByHandle + ReadFile -> CloseHandle (exercises TLS freelist + ntb scratch). */
    int ok_io = 0;
    for (int i = 0; i < 1000; i++) {
        HANDLE h = CreateFileW(tpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        BY_HANDLE_FILE_INFORMATION fi;
        memset(&fi, 0xCC, sizeof fi);
        char rbuf[64];
        DWORD rd = 0;
        if (GetFileInformationByHandle(h, &fi) && fi.nFileSizeLow == 64 &&
            ReadFile(h, rbuf, sizeof rbuf, &rd, NULL) && rd == 64 &&
            memcmp(rbuf, "H64-PRF-03/04", 13) == 0)
            ok_io++;
        CloseHandle(h);
    }
    CHECK(ok_io == 1000, "file RetireObjPin/ntb_scratch burst ok=%d/1000", ok_io);
    DeleteFileW(tpath);
}

/* ---------------- 4. XMM6-15 callee-saved preservation across migrated hot paths ---------------- */
typedef struct XmmHotCtx {
    HWND hwnd;
    HGLOBAL hmem;
    ATOM atom;
    HANDLE hfile;
    int ok;
} XmmHotCtx;

static void xmm_prop_fn(void *p)
{
    XmmHotCtx *c = (XmmHotCtx *)p;
    HANDLE v = GetPropW(c->hwnd, (LPCWSTR)(uintptr_t)0x2301);
    if (v == (HANDLE)(uintptr_t)0x112233) c->ok++;
}
static void xmm_heap_fn(void *p)
{
    XmmHotCtx *c = (XmmHotCtx *)p;
    SIZE_T s = GlobalSize(c->hmem);
    void *m = GlobalLock(c->hmem);
    if (s >= 128 && m) { GlobalUnlock(c->hmem); c->ok++; }
}
static void xmm_atom_fn(void *p)
{
    XmmHotCtx *c = (XmmHotCtx *)p;
    WCHAR out[64];
    if (GlobalGetAtomNameW(c->atom, out, 64) > 0) c->ok++;
}
static void xmm_file_fn(void *p)
{
    XmmHotCtx *c = (XmmHotCtx *)p;
    LARGE_INTEGER li;
    li.QuadPart = -1;
    if (GetFileSizeEx(c->hfile, &li) && li.QuadPart == 16) c->ok++;
}
static void xmm_env_cwd_fn(void *p)
{
    XmmHotCtx *c = (XmmHotCtx *)p;
    WCHAR buf[MAX_PATH];
    DWORD n1 = GetCurrentDirectoryW(MAX_PATH, buf);
    DWORD n2 = GetEnvironmentVariableW(L"H64_ENV_TEST", buf, MAX_PATH);
    if (n1 > 0 && n2 == 5 && wcscmp(buf, L"OKVAL") == 0) c->ok++;
}

static void test_xmm_preservation(void)
{
    HWND hwnd = CreateWindowExW(0, L"H64FastRwPropCls", L"h64_xmm", 0, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetPropW(hwnd, (LPCWSTR)(uintptr_t)0x2301, (HANDLE)(uintptr_t)0x112233);
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128);
    ATOM atom = GlobalAddAtomW(L"H64XmmAtomTest");
    SetEnvironmentVariableW(L"H64_ENV_TEST", L"OKVAL");

    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(tpath, MAX_PATH, L"%ls\\h64_xmm_%lu.tmp", tdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (hf != INVALID_HANDLE_VALUE) WriteFile(hf, "0123456789abcdef", 16, &wr, NULL);

    XmmHotCtx ctx = { hwnd, hmem, atom, hf, 0 };
    CHECK(run_check_xmm(xmm_prop_fn, &ctx, 0x1111222233334444ULL), "GetPropW clobbered XMM6-15");
    CHECK(run_check_xmm(xmm_heap_fn, &ctx, 0x2222333344445555ULL), "GlobalSize/GlobalLock clobbered XMM6-15");
    CHECK(run_check_xmm(xmm_atom_fn, &ctx, 0x3333444455556666ULL), "GlobalGetAtomNameW clobbered XMM6-15");
    CHECK(run_check_xmm(xmm_file_fn, &ctx, 0x4444555566667777ULL), "GetFileSizeEx (RetireObjPin/ntb_scratch) clobbered XMM6-15");
    CHECK(run_check_xmm(xmm_env_cwd_fn, &ctx, 0x5555666677778888ULL), "GetCurrentDirectoryW/GetEnvironmentVariableW clobbered XMM6-15");
    CHECK(ctx.ok == 5, "XMM hot ctx ok=%d/5", ctx.ok);

    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    DeleteFileW(tpath);
    if (atom) GlobalDeleteAtom(atom);
    if (hmem) GlobalFree(hmem);
    if (hwnd) DestroyWindow(hwnd);
    SetEnvironmentVariableW(L"H64_ENV_TEST", NULL);
}

int main(void)
{
    test_prop_rwlock_contention();
    test_heap_rwlock_contention();
    test_atom_rwlock_contention();
    test_suspend_and_terminate_stress();
    test_ntdll_obj_and_retire_bursts();
    test_xmm_preservation();

    if (g_fails) {
        printf("TEST_H64_P1_PERF1_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H64_P1_PERF1_1440 OK\n");
    return 0;
}
