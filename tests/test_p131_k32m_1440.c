/*
 * Regression tests for Push 131 kernel32_heap + proclist + SIB-ALIM-19/20:
 *   1. SIB-H16CB2-3 (src/kernel32_heap.cpp): RtlCreateHeap CommitRoutine tt_code_callable validation
 *      (both at RtlCreateHeap entry and re-check on xh_grow_commit).
 *   2. SIB-H16HC-5  (src/kernel32_heap.cpp): xheap *h pinned across unlocked CommitRoutine vs
 *      same-thread re-entrant RtlDestroyHeap + VirtualFree(ext_base), concurrent-thread HeapDestroy,
 *      and SEH unwind out of CommitRoutine.
 *   3. H17E-6       (src/kernel32_heap.cpp): xh_resize_in_place vblk shrink vs RO header page
 *      (tt_poke<true> instead of fatal host fault) and concurrent HeapDestroy (offlock pin).
 *   4. BBIT-PRE-5-PROCLIST (src/proclist.cpp): hbroker peer IPC from copied wine64-preloader in
 *      TITANIA32 dir (hbhold / hbfetch subcommands).
 *   5. SIB-ALIM-19 / SIB-ALIM-20 (kernelbase_{state,appmodel,internal,nls}_ext.cpp, dstorage.cpp):
 *      uncapped State repos/values/Stm chunks/GP notifies, AppModel package status & handles,
 *      PCW queries/items/notifiers/payload/tracked resource IDs, MUI cache handles/entries/strings,
 *      and DirectStorage >256-char debug names.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    LONG (WINAPI *CommitRoutine)(void *base, void **addr, SIZE_T *size);
    SIZE_T Reserved[2];
} T_RTL_HEAP_PARAMETERS;

typedef HANDLE   (WINAPI *PFN_RtlCreateHeap)(ULONG, void *, SIZE_T, SIZE_T, void *, void *);
typedef HANDLE   (WINAPI *PFN_RtlDestroyHeap)(HANDLE);
typedef LONGLONG (WINAPI *PFN_TitaniaHeapTest)(HANDLE, int);

/* ---- 1. SIB-H16CB2-3: RtlCreateHeap CommitRoutine tt_code_callable ---- */

static LONG WINAPI valid_commit_cb(void *base, void **addr, SIZE_T *size)
{
    (void)base;
    if (!addr || !size || !*size) return (LONG)0xC000000D;
    void *p = VirtualAlloc(*addr, *size, MEM_COMMIT, PAGE_READWRITE);
    return p ? 0 : (LONG)0xC0000017;
}

static void test_h16cb2_3(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_RtlCreateHeap  pCreate  = (PFN_RtlCreateHeap)(void *)GetProcAddress(nt, "RtlCreateHeap");
    PFN_RtlDestroyHeap pDestroy = (PFN_RtlDestroyHeap)(void *)GetProcAddress(nt, "RtlDestroyHeap");
    CHECK(pCreate && pDestroy, "RtlCreateHeap/RtlDestroyHeap lookup");
    if (!pCreate || !pDestroy) return;

    void *ext = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
    void *nx_page = VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ext && nx_page, "VirtualAlloc ext/nx_page");
    if (!ext || !nx_page) return;
    /* Fill NX page with ret (0xC3) so even if wrongly executed without DEP it would be obvious */
    memset(nx_page, 0xC3, 16);

    T_RTL_HEAP_PARAMETERS hp;
    memset(&hp, 0, sizeof(hp));
    hp.Length = sizeof(hp);
    hp.CommitRoutine = (LONG (WINAPI *)(void *, void **, SIZE_T *))nx_page;
    HANDLE h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
    CHECK(h == NULL, "SIB-H16CB2-3: RtlCreateHeap must reject NX PAGE_READWRITE CommitRoutine");
    if (h) pDestroy(h);

    hp.CommitRoutine = (LONG (WINAPI *)(void *, void **, SIZE_T *))(uintptr_t)0x12340000u;
    h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
    CHECK(h == NULL, "SIB-H16CB2-3: RtlCreateHeap must reject unmapped CommitRoutine");
    if (h) pDestroy(h);

    /* Dynamic executable thunk made non-executable before xh_grow_commit */
    uint8_t *thunk = (uint8_t *)VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(thunk != NULL, "VirtualAlloc RWX thunk");
    if (thunk) {
        /* Jump directly to valid_commit_cb:
         * x64: mov rax, imm64; jmp rax
         * i386: mov eax, imm32; jmp eax */
#if defined(_WIN64)
        thunk[0] = 0x48; thunk[1] = 0xB8;
        uintptr_t target = (uintptr_t)(void *)valid_commit_cb;
        memcpy(thunk + 2, &target, sizeof(target));
        thunk[10] = 0xFF; thunk[11] = 0xE0;
#else
        thunk[0] = 0xB8;
        uintptr_t target = (uintptr_t)(void *)valid_commit_cb;
        memcpy(thunk + 1, &target, sizeof(target));
        thunk[5] = 0xFF; thunk[6] = 0xE0;
#endif
        FlushInstructionCache(GetCurrentProcess(), thunk, 16);
        hp.CommitRoutine = (LONG (WINAPI *)(void *, void **, SIZE_T *))(void *)thunk;
        h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
        CHECK(h != NULL, "SIB-H16CB2-3: RtlCreateHeap with RWX thunk CommitRoutine");
        if (h) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(thunk, 4096u, PAGE_READWRITE, &oldp) != 0, "VirtualProtect thunk -> RW");
            /* Allocation exceeding initial 8 KiB commit triggers xh_grow_commit -> must reject NX thunk cleanly */
            void *p = HeapAlloc(h, 0, 16384u);
            CHECK(p == NULL, "SIB-H16CB2-3: xh_grow_commit must reject now-NX CommitRoutine without crashing");
            pDestroy(h);
        }
        VirtualFree(thunk, 0, MEM_RELEASE);
    }

    VirtualFree(nx_page, 0, MEM_RELEASE);
    VirtualFree(ext, 0, MEM_RELEASE);
}

/* ---- 2. SIB-H16HC-5: xheap UAF across unlocked CommitRoutine ---- */

static PFN_RtlDestroyHeap g_pDestroyHeap = NULL;
static void *g_reent_ext = NULL;
static volatile LONG g_reent_calls = 0;
static volatile int g_reent_mode = 0; /* 1=same-thread destroy+unmap, 2=concurrent destroy, 3=SEH unwind */
static HANDLE g_cb_entered_ev = NULL;
static HANDLE g_cb_locked_ev = NULL;
static volatile LONG g_b_stop = 0;

static LONG WINAPI uaf_commit_cb(void *base, void **addr, SIZE_T *size)
{
    LONG n = InterlockedIncrement(&g_reent_calls);
    if (n == 1) {
        /* Initial RtlCreateHeap commit */
        void *p = VirtualAlloc(*addr, *size, MEM_COMMIT, PAGE_READWRITE);
        return p ? 0 : (LONG)0xC0000017;
    }
    if (g_reent_mode == 1) {
        /* Re-entrantly destroy the heap AND unmap ext_base before returning! */
        HANDLE rem = g_pDestroyHeap((HANDLE)base);
        CHECK(rem == NULL, "SIB-H16HC-5a: re-entrant RtlDestroyHeap inside CommitRoutine");
        if (g_reent_ext) {
            BOOL vf = VirtualFree(g_reent_ext, 0, MEM_RELEASE);
            CHECK(vf != 0, "SIB-H16HC-5a: VirtualFree(ext_base) inside CommitRoutine");
            g_reent_ext = NULL;
        }
        return (LONG)0xC0000017;
    }
    if (g_reent_mode == 2) {
        /* Signal concurrent destroyer thread, wait briefly so it enters xheap_destroy, then return */
        SetEvent(g_cb_entered_ev);
        Sleep(40);
        return (LONG)0xC0000017;
    }
    if (g_reent_mode == 3) {
        RaiseException(0xE0001234u, 0, 0, NULL);
    }
    if (g_reent_mode == 4) {
        /* Signal Thread B to exercise HeapAlloc/HeapFree on h (acquiring h->lock), then re-entrantly destroy.
         * xheap_destroy MUST run the h->lock/h->inner drain barrier even when my_pins > 0.
         * (ext is freed after joining Thread B so Thread B has no guest-side UAF on ext.) */
        SetEvent(g_cb_entered_ev);
        WaitForSingleObject(g_cb_locked_ev, 5000);
        Sleep(15);
        InterlockedExchange(&g_b_stop, 1);
        HANDLE rem = g_pDestroyHeap((HANDLE)base);
        CHECK(rem == NULL, "SIB-H16HC-5d: re-entrant RtlDestroyHeap while other thread exercises h->lock");
        return (LONG)0xC0000017;
    }
    return (LONG)0xC0000017;
}

static DWORD WINAPI heap_lock_holder_thr(LPVOID param)
{
    HANDLE h = (HANDLE)param;
    WaitForSingleObject(g_cb_entered_ev, 5000);
    SetEvent(g_cb_locked_ev);
    while (!InterlockedCompareExchange(&g_b_stop, 0, 0)) {
        void *q = HeapAlloc(h, 0, 64u);
        if (!q) break;
        HeapFree(h, 0, q);
    }
    return 0u;
}

static DWORD WINAPI concurrent_destroy_thr(LPVOID param)
{
    HANDLE h = (HANDLE)param;
    WaitForSingleObject(g_cb_entered_ev, 5000);
    HANDLE rem = g_pDestroyHeap(h);
    return rem == NULL ? 0u : 1u;
}

static jmp_buf g_seh_jb;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK seh_veh(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001234u) {
        InterlockedExchange(&g_seh_caught, 1);
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h16hc_5(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_RtlCreateHeap  pCreate  = (PFN_RtlCreateHeap)(void *)GetProcAddress(nt, "RtlCreateHeap");
    PFN_RtlDestroyHeap pDestroy = (PFN_RtlDestroyHeap)(void *)GetProcAddress(nt, "RtlDestroyHeap");
    if (!pCreate || !pDestroy) return;
    g_pDestroyHeap = pDestroy;

    /* 2a: Same-thread re-entrant RtlDestroyHeap + VirtualFree(ext_base) inside CommitRoutine */
    {
        void *ext = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
        CHECK(ext != NULL, "5a VirtualAlloc");
        if (ext) {
            g_reent_ext = ext;
            g_reent_calls = 0;
            g_reent_mode = 1;
            T_RTL_HEAP_PARAMETERS hp;
            memset(&hp, 0, sizeof(hp));
            hp.Length = sizeof(hp);
            hp.CommitRoutine = uaf_commit_cb;
            HANDLE h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
            CHECK(h != NULL, "5a RtlCreateHeap");
            if (h) {
                void *p = HeapAlloc(h, 0, 16384u);
                CHECK(p == NULL, "SIB-H16HC-5a: HeapAlloc returns NULL cleanly after re-entrant destroy+unmap");
                CHECK(g_reent_calls == 2 && g_reent_ext == NULL, "SIB-H16HC-5a: CommitRoutine ran destroy+unmap");
            }
            if (g_reent_ext) { VirtualFree(g_reent_ext, 0, MEM_RELEASE); g_reent_ext = NULL; }
        }
    }

    /* 2b: Concurrent other-thread RtlDestroyHeap while CommitRoutine is executing */
    {
        void *ext = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
        CHECK(ext != NULL, "5b VirtualAlloc");
        if (ext) {
            g_cb_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_reent_calls = 0;
            g_reent_mode = 2;
            T_RTL_HEAP_PARAMETERS hp;
            memset(&hp, 0, sizeof(hp));
            hp.Length = sizeof(hp);
            hp.CommitRoutine = uaf_commit_cb;
            HANDLE h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
            CHECK(h != NULL, "5b RtlCreateHeap");
            if (h) {
                HANDLE thr = CreateThread(NULL, 0, concurrent_destroy_thr, h, 0, NULL);
                void *p = HeapAlloc(h, 0, 16384u);
                CHECK(p == NULL, "SIB-H16HC-5b: HeapAlloc returns NULL after concurrent destroy");
                DWORD wr = WaitForSingleObject(thr, 5000);
                DWORD ec = 99;
                GetExitCodeThread(thr, &ec);
                CloseHandle(thr);
                CHECK(wr == WAIT_OBJECT_0 && ec == 0, "SIB-H16HC-5b: concurrent RtlDestroyHeap completed cleanly (wr=%lu ec=%lu)",
                      (unsigned long)wr, (unsigned long)ec);
            }
            CloseHandle(g_cb_entered_ev);
            g_cb_entered_ev = NULL;
            VirtualFree(ext, 0, MEM_RELEASE);
        }
    }

    /* 2c: SEH unwind out of CommitRoutine must unpin offlock so subsequent RtlDestroyHeap does not hang */
    {
        void *ext = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
        CHECK(ext != NULL, "5c VirtualAlloc");
        if (ext) {
            g_reent_calls = 0;
            g_reent_mode = 3;
            T_RTL_HEAP_PARAMETERS hp;
            memset(&hp, 0, sizeof(hp));
            hp.Length = sizeof(hp);
            hp.CommitRoutine = uaf_commit_cb;
            HANDLE h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
            CHECK(h != NULL, "5c RtlCreateHeap");
            if (h) {
                InterlockedExchange(&g_seh_caught, 0);
                PVOID veh = AddVectoredExceptionHandler(1, seh_veh);
                if (setjmp(g_seh_jb) == 0) {
                    (void)HeapAlloc(h, 0, 16384u);
                }
                if (veh) RemoveVectoredExceptionHandler(veh);
                CHECK(g_seh_caught == 1, "SIB-H16HC-5c: caught SEH exception from CommitRoutine");
                HANDLE rem = pDestroy(h);
                CHECK(rem == NULL, "SIB-H16HC-5c: RtlDestroyHeap after CommitRoutine SEH unwind did not hang");
            }
            VirtualFree(ext, 0, MEM_RELEASE);
        }
    }

    /* 2d: Re-entrant RtlDestroyHeap inside CommitRoutine while another thread holds HeapLock */
    {
        void *ext = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
        CHECK(ext != NULL, "5d VirtualAlloc");
        if (ext) {
            g_cb_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_cb_locked_ev  = CreateEventA(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_b_stop, 0);
            g_reent_ext = ext;
            g_reent_calls = 0;
            g_reent_mode = 4;
            T_RTL_HEAP_PARAMETERS hp;
            memset(&hp, 0, sizeof(hp));
            hp.Length = sizeof(hp);
            hp.CommitRoutine = uaf_commit_cb;
            HANDLE h = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
            CHECK(h != NULL, "5d RtlCreateHeap");
            if (h) {
                HANDLE thr = CreateThread(NULL, 0, heap_lock_holder_thr, h, 0, NULL);
                void *p = HeapAlloc(h, 0, 16384u);
                CHECK(p == NULL, "SIB-H16HC-5d: HeapAlloc returned NULL after re-entrant destroy");
                DWORD wr = WaitForSingleObject(thr, 5000);
                DWORD ec = 99;
                GetExitCodeThread(thr, &ec);
                CloseHandle(thr);
                CHECK(wr == WAIT_OBJECT_0 && ec == 0,
                      "SIB-H16HC-5d: HeapLock holder thread finished cleanly (wr=%lu ec=%lu)",
                      (unsigned long)wr, (unsigned long)ec);
            }
            CloseHandle(g_cb_entered_ev);
            CloseHandle(g_cb_locked_ev);
            g_cb_entered_ev = NULL;
            g_cb_locked_ev  = NULL;
            if (g_reent_ext) { VirtualFree(g_reent_ext, 0, MEM_RELEASE); g_reent_ext = NULL; }
        }
    }

    /* 2e: Growable heap segment unlinking (xh_not_roomy clears stale next_roomy) */
    {
        HANDLE h = HeapCreate(0, 8192u, 0);
        CHECK(h != NULL, "5e HeapCreate growable");
        if (h) {
            void *a = HeapAlloc(h, 0, 56u * 1024u); /* fills seg0 -> xh_not_roomy(&seg0) */
            void *b = HeapAlloc(h, 0, 200u * 1024u); /* extra segment via xh_grow */
            void *c = HeapAlloc(h, 0, 200u * 1024u);
            CHECK(a && b && c, "5e growable heap allocs");
            if (b) HeapFree(h, 0, b);
            if (c) HeapFree(h, 0, c);
            void *d = HeapAlloc(h, 0, 2048u);
            CHECK(d != NULL, "5e post-unlink alloc");
            if (d) HeapFree(h, 0, d);
            if (a) HeapFree(h, 0, a);
            CHECK(HeapDestroy(h) != 0, "5e HeapDestroy");
        }
    }
}

/* ---- 3. H17E-6: xh_resize_in_place vblk shrink vs RO header & concurrent HeapDestroy ---- */

typedef struct {
    HANDLE heap;
    void *blk;
    HANDLE started_ev;
} ShrinkArgs;

static DWORD WINAPI shrink_thr(LPVOID param)
{
    ShrinkArgs *a = (ShrinkArgs *)param;
    SetEvent(a->started_ev);
    void *r = HeapReAlloc(a->heap, HEAP_REALLOC_IN_PLACE_ONLY, a->blk, 64u * 1024u);
    return r == a->blk ? 0u : 1u;
}

static void test_h17e_6(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_TitaniaHeapTest pTest = (PFN_TitaniaHeapTest)(void *)GetProcAddress(k32, "TitaniaHeapTest");
    CHECK(pTest != NULL, "TitaniaHeapTest export available (TITANIA_TEST_HOOKS=1)");
    if (!pTest) return;

    /* 3a: vblk shrink paused off-lock while guest write-protects vblk header page -> no fatal fault */
    {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "H17E-6a HeapCreate");
        if (h) {
            void *p = HeapAlloc(h, 0, 2u * 1024u * 1024u);
            CHECK(p != NULL, "H17E-6a HeapAlloc 2 MiB vblk");
            if (p) {
                pTest(h, 5); /* 200 ms pause in xh_resize_in_place off-lock window */
                ShrinkArgs args = { h, p, CreateEventA(NULL, TRUE, FALSE, NULL) };
                HANDLE thr = CreateThread(NULL, 0, shrink_thr, &args, 0, NULL);
                WaitForSingleObject(args.started_ev, 5000);
                Sleep(40);
                void *hdr_page = (void *)((uintptr_t)p & ~(uintptr_t)4095u);
                DWORD oldp = 0;
                CHECK(VirtualProtect(hdr_page, 4096u, PAGE_READONLY, &oldp) != 0, "H17E-6a VirtualProtect RO");
                DWORD wr = WaitForSingleObject(thr, 5000);
                CHECK(wr == WAIT_OBJECT_0, "H17E-6a shrink thread finished cleanly despite RO header");
                VirtualProtect(hdr_page, 4096u, PAGE_READWRITE, &oldp);
                CloseHandle(thr);
                CloseHandle(args.started_ev);
                pTest(h, 6);
            }
            CHECK(HeapDestroy(h) != 0, "H17E-6a HeapDestroy");
        }
    }

    /* 3b: vblk shrink paused off-lock while another thread calls HeapDestroy -> no UAF / SIGSEGV */
    {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "H17E-6b HeapCreate");
        if (h) {
            void *p = HeapAlloc(h, 0, 2u * 1024u * 1024u);
            CHECK(p != NULL, "H17E-6b HeapAlloc 2 MiB vblk");
            if (p) {
                pTest(h, 5); /* 200 ms pause */
                ShrinkArgs args = { h, p, CreateEventA(NULL, TRUE, FALSE, NULL) };
                HANDLE thr = CreateThread(NULL, 0, shrink_thr, &args, 0, NULL);
                WaitForSingleObject(args.started_ev, 5000);
                Sleep(40);
                /* HeapDestroy must wait for xh_resize_in_place's offlock pin to drain before unmapping seg->base */
                BOOL destroyed = HeapDestroy(h);
                CHECK(destroyed != 0, "H17E-6b concurrent HeapDestroy succeeded");
                DWORD wr = WaitForSingleObject(thr, 5000);
                CHECK(wr == WAIT_OBJECT_0, "H17E-6b shrink thread completed cleanly without UAF");
                CloseHandle(thr);
                CloseHandle(args.started_ev);
                pTest(GetProcessHeap(), 6);
            } else {
                HeapDestroy(h);
            }
        }
    }

    /* 3c: TerminateThread on thread paused in xh_resize_in_place offlock window must not leak offlock */
    {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "H17E-6c HeapCreate");
        if (h) {
            void *p = HeapAlloc(h, 0, 2u * 1024u * 1024u);
            CHECK(p != NULL, "H17E-6c HeapAlloc 2 MiB vblk");
            if (p) {
                pTest(h, 5); /* 200 ms pause */
                ShrinkArgs args = { h, p, CreateEventA(NULL, TRUE, FALSE, NULL) };
                HANDLE thr = CreateThread(NULL, 0, shrink_thr, &args, 0, NULL);
                WaitForSingleObject(args.started_ev, 5000);
                Sleep(40);
                CHECK(TerminateThread(thr, 77) != 0, "H17E-6c TerminateThread");
                DWORD wr = WaitForSingleObject(thr, 5000);
                CHECK(wr == WAIT_OBJECT_0, "H17E-6c terminated shrink thread exited cleanly");
                CloseHandle(thr);
                CloseHandle(args.started_ev);
                pTest(GetProcessHeap(), 6);
                CHECK(HeapDestroy(h) != 0, "H17E-6c HeapDestroy did not hang after TerminateThread in offlock");
            } else {
                HeapDestroy(h);
            }
        }
    }
}

/* ---- 4. SIB-ALIM-19 & SIB-ALIM-20: kernelbase_*_ext.cpp + dstorage.cpp ---- */

typedef struct {
    ULONG Magic;
    ULONG TotalSize;
    ULONG ChunkSize;
    ULONG MaxSize;
    void *Head;
    void *Tail;
    void *FlatBuffer;
    ULONG FlatSize;
    ULONG Flags;
} T_STM_STREAM;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} T_US;

static void test_alim_kernelbase_state(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HANDLE (WINAPI *pOpenStateExp)(HANDLE, LPCWSTR) = (HANDLE (WINAPI *)(HANDLE, LPCWSTR))(void *)GetProcAddress(kb, "OpenStateExplicit");
    BOOL   (WINAPI *pCloseState)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(kb, "CloseState");
    HANDLE (WINAPI *pCreateCtr)(HANDLE, DWORD, LPCWSTR, DWORD) = (HANDLE (WINAPI *)(HANDLE, DWORD, LPCWSTR, DWORD))(void *)GetProcAddress(kb, "CreateStateContainer");
    BOOL   (WINAPI *pCloseCtr)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(kb, "CloseStateContainer");
    BOOL   (WINAPI *pWriteVal)(HANDLE, LPCWSTR, DWORD, const void *, UINT32, DWORD) = (BOOL (WINAPI *)(HANDLE, LPCWSTR, DWORD, const void *, UINT32, DWORD))(void *)GetProcAddress(kb, "WriteStateContainerValue");
    BOOL   (WINAPI *pReadVal)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *) = (BOOL (WINAPI *)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *))(void *)GetProcAddress(kb, "ReadStateContainerValue");
    LONG   (WINAPI *pStmInit)(T_STM_STREAM *, void *, ULONG, ULONG, ULONG) = (LONG (WINAPI *)(T_STM_STREAM *, void *, ULONG, ULONG, ULONG))(void *)GetProcAddress(kb, "StmInitialize");
    LONG   (WINAPI *pStmWrite)(T_STM_STREAM *, const void *, ULONG) = (LONG (WINAPI *)(T_STM_STREAM *, const void *, ULONG))(void *)GetProcAddress(kb, "StmWrite");
    LONG   (WINAPI *pStmCoalesce)(T_STM_STREAM *, void *, ULONG) = (LONG (WINAPI *)(T_STM_STREAM *, void *, ULONG))(void *)GetProcAddress(kb, "StmCoalesceChunks");
    LONG   (WINAPI *pStmReduce)(T_STM_STREAM *, ULONG) = (LONG (WINAPI *)(T_STM_STREAM *, ULONG))(void *)GetProcAddress(kb, "StmReduceSize");
    void   (WINAPI *pStmDeinit)(T_STM_STREAM *) = (void (WINAPI *)(T_STM_STREAM *))(void *)GetProcAddress(kb, "StmDeinitialize");
    BOOL   (WINAPI *pRegGP)(HANDLE, BOOL) = (BOOL (WINAPI *)(HANDLE, BOOL))(void *)GetProcAddress(kb, "RegisterGPNotificationInternal");
    BOOL   (WINAPI *pUnregGP)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(kb, "UnregisterGPNotificationInternal");

    /* >256 simultaneous distinct State repos */
    HANDLE states[270];
    int ok_repos = 0;
    for (int i = 0; i < 270; i++) {
        WCHAR pfn[64];
        wsprintfW(pfn, L"Titania.AlimRepo%d_8wekyb3d8bbwe", i);
        states[i] = pOpenStateExp(NULL, pfn);
        if (states[i]) ok_repos++;
    }
    CHECK(ok_repos == 270, "SIB-ALIM-19 state repos > 256: got %d/270", ok_repos);

    /* >512 values in one container + >65536 byte value */
    if (states[0]) {
        HANDLE ctr = pCreateCtr(states[0], 1, L"AlimCtr", 1);
        CHECK(ctr != NULL, "CreateStateContainer");
        if (ctr) {
            int ok_vals = 0;
            for (int i = 0; i < 525; i++) {
                WCHAR vname[32];
                wsprintfW(vname, L"v_%d", i);
                DWORD v = (DWORD)i;
                if (pWriteVal(ctr, vname, 4, &v, sizeof(v), 0)) ok_vals++;
            }
            CHECK(ok_vals == 525, "SIB-ALIM-19 state values > 512: got %d/525", ok_vals);

            UINT32 big_sz = 80000u;
            uint8_t *big = (uint8_t *)malloc(big_sz);
            memset(big, 0x5A, big_sz);
            CHECK(pWriteVal(ctr, L"BigVal", 3, big, big_sz, 0) != 0, "SIB-ALIM-19 state value > 64 KiB write");
            DWORD rtype = 0;
            UINT32 rsz = big_sz;
            uint8_t *rbuf = (uint8_t *)calloc(1, big_sz);
            CHECK(pReadVal(ctr, L"BigVal", &rtype, rbuf, &rsz) != 0 && rsz == big_sz && rbuf[79999] == 0x5A,
                  "SIB-ALIM-19 state value > 64 KiB read back");
            free(big);
            free(rbuf);
            pCloseCtr(ctr);
        }
    }
    for (int i = 0; i < 270; i++) if (states[i]) pCloseState(states[i]);

    /* Stm > 4096 chunks */
    {
        T_STM_STREAM s;
        memset(&s, 0, sizeof(s));
        CHECK(pStmInit(&s, NULL, 0, 16, 0) == 0, "StmInitialize unbounded");
        char blk[16];
        memset(blk, 'Q', sizeof(blk));
        int ok_wr = 0;
        for (int i = 0; i < 4200; i++) {
            if (pStmWrite(&s, blk, 16) == 0) ok_wr++;
        }
        CHECK(ok_wr == 4200 && s.TotalSize == 4200u * 16u, "StmWrite 4200 chunks");
        uint8_t *out = (uint8_t *)calloc(1, 4200u * 16u);
        LONG cr = pStmCoalesce(&s, out, 4200u * 16u);
        CHECK(cr == 0 && out[4200u * 16u - 1] == 'Q', "SIB-ALIM-19 StmCoalesceChunks > 4096 chunks (cr=0x%08lx)", (unsigned long)cr);
        free(out);
        pStmDeinit(&s);
    }

    /* StmReduceSize on cyclic chunk list must fail with STATUS_INVALID_PARAMETER without mutating TotalSize */
    {
        typedef struct T_STM_CHUNK {
            struct T_STM_CHUNK *Next;
            ULONG Used;
            ULONG Capacity;
        } T_STM_CHUNK;
        T_STM_STREAM s;
        memset(&s, 0, sizeof(s));
        CHECK(pStmInit(&s, NULL, 0, 16, 0) == 0, "StmInitialize cycle");
        char blk[16];
        memset(blk, 'C', sizeof(blk));
        CHECK(pStmWrite(&s, blk, 16) == 0 && pStmWrite(&s, blk, 16) == 0, "StmWrite 2 chunks for cycle");
        T_STM_CHUNK *tail = (T_STM_CHUNK *)s.Tail;
        T_STM_CHUNK *head = (T_STM_CHUNK *)s.Head;
        if (tail && head) {
            tail->Next = head;
            s.TotalSize = 100;
            LONG rr = pStmReduce(&s, 80);
            CHECK(rr == (LONG)0xC000000D && s.TotalSize == 100,
                  "StmReduceSize cyclic list returns STATUS_INVALID_PARAMETER (rr=0x%08lx tot=%lu)",
                  (unsigned long)rr, (unsigned long)s.TotalSize);
            tail->Next = NULL;
            s.TotalSize = 32;
        }
        pStmDeinit(&s);
    }

    /* >256 GP notifications */
    {
        HANDLE evs[265];
        int ok_gp = 0;
        for (int i = 0; i < 265; i++) {
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (evs[i] && pRegGP(evs[i], TRUE)) ok_gp++;
        }
        CHECK(ok_gp == 265, "SIB-ALIM-19 RegisterGPNotificationInternal > 256: got %d/265", ok_gp);
        for (int i = 0; i < 265; i++) {
            if (evs[i]) { pUnregGP(evs[i]); CloseHandle(evs[i]); }
        }
    }
}

static void test_alim_kernelbase_appmodel(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    LONG (WINAPI *pUpdSt)(const WCHAR *, UINT32, UINT32) = (LONG (WINAPI *)(const WCHAR *, UINT32, UINT32))(void *)GetProcAddress(kb, "UpdatePackageStatus");
    LONG (WINAPI *pRemSt)(const WCHAR *) = (LONG (WINAPI *)(const WCHAR *))(void *)GetProcAddress(kb, "RemovePackageStatus");
    LONG (WINAPI *pOpenPkg)(const WCHAR *, UINT32, void **) = (LONG (WINAPI *)(const WCHAR *, UINT32, void **))(void *)GetProcAddress(kb, "OpenPackageInfoByFullName");
    LONG (WINAPI *pClosePkg)(void *) = (LONG (WINAPI *)(void *))(void *)GetProcAddress(kb, "ClosePackageInfo");
    LONG (WINAPI *pSaveAltRoot)(const WCHAR *) = (LONG (WINAPI *)(const WCHAR *))(void *)GetProcAddress(kb, "SaveAlternatePackageRootPath");
    LONG (WINAPI *pAddAliases)(const WCHAR *, UINT32, const WCHAR *const *) =
        (LONG (WINAPI *)(const WCHAR *, UINT32, const WCHAR *const *))(void *)GetProcAddress(kb, "AddPackageNameAliasesByPackageFullName");

    /* >2048 machine package status entries */
    int ok_st = 0;
    for (int i = 0; i < 2060; i++) {
        WCHAR full[128];
        wsprintfW(full, L"Titania.AlimSt%d_1.0.0.0_x64__8wekyb3d8bbwe", i);
        if (pUpdSt(full, 1u, 0) == ERROR_SUCCESS) ok_st++;
    }
    CHECK(ok_st == 2060, "SIB-ALIM-19 UpdatePackageStatus > 2048: got %d/2060", ok_st);
    for (int i = 0; i < 2060; i++) {
        WCHAR full[128];
        wsprintfW(full, L"Titania.AlimSt%d_1.0.0.0_x64__8wekyb3d8bbwe", i);
        pRemSt(full);
    }

    /* >1024 simultaneous OpenPackageInfoByFullName handles */
    const WCHAR *full = L"Titania.AlimPkg_1.0.0.0_x64__8wekyb3d8bbwe";
    WCHAR reg_path[256];
    wsprintfW(reg_path, L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages\\%ls", full);
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, reg_path, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *root = L"C:\\Windows";
        RegSetValueExW(hk, L"Path", 0, REG_SZ, (const BYTE *)root, (DWORD)((wcslen(root) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);

        void *refs[1040];
        int ok_h = 0;
        for (int i = 0; i < 1040; i++) {
            refs[i] = NULL;
            if (pOpenPkg(full, 0, &refs[i]) == ERROR_SUCCESS && refs[i]) ok_h++;
        }
        CHECK(ok_h == 1040, "SIB-ALIM-19 OpenPackageInfoByFullName > 1024 handles: got %d/1040", ok_h);
        for (int i = 0; i < 1040; i++) if (refs[i]) pClosePkg(refs[i]);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, reg_path);
    }

    /* >64 SaveAlternatePackageRootPath entries */
    int ok_roots = 0;
    for (int i = 0; i < 70; i++) {
        WCHAR rp[64];
        wsprintfW(rp, L"C:\\TitaniaAlimRoot%d", i);
        if (pSaveAltRoot && pSaveAltRoot(rp) == ERROR_SUCCESS) ok_roots++;
    }
    CHECK(ok_roots == 70, "SIB-ALIM-19 SaveAlternatePackageRootPath > 64: got %d/70", ok_roots);

    /* >4096 alias count & >64 distinct aliases in AddPackageNameAliasesByPackageFullName */
    if (pAddAliases) {
        const WCHAR **arr = (const WCHAR **)malloc(4100 * sizeof(WCHAR *));
        WCHAR (*names)[32] = (WCHAR (*)[32])malloc(70 * 32 * sizeof(WCHAR));
        for (int i = 0; i < 70; i++) wsprintfW(names[i], L"alias_%d", i);
        for (int i = 0; i < 4100; i++) arr[i] = names[i % 70];
        LONG hr_al = pAddAliases(full, 4100u, arr);
        CHECK(hr_al == S_OK, "SIB-ALIM-19 AddPackageNameAliasesByPackageFullName >4096/>64 hr=0x%08lx", (unsigned long)hr_al);
        free(arr);
        free(names);
    }
}

static void test_alim_kernelbase_internal(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    LONG (WINAPI *pCrQ)(HANDLE *, const void *) = (LONG (WINAPI *)(HANDLE *, const void *))(void *)GetProcAddress(kb, "PcwCreateQuery");
    LONG (WINAPI *pAddQ)(HANDLE, ULONG, const T_US *, const T_US *, const T_US *, ULONG, const void *, ULONG, ULONG) =
        (LONG (WINAPI *)(HANDLE, ULONG, const T_US *, const T_US *, const T_US *, ULONG, const void *, ULONG, ULONG))(void *)GetProcAddress(kb, "PcwAddQueryItem");
    LONG (WINAPI *pCrN)(HANDLE *, const T_US *) = (LONG (WINAPI *)(HANDLE *, const T_US *))(void *)GetProcAddress(kb, "PcwCreateNotifier");
    LONG (WINAPI *pSendN)(HANDLE, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *) =
        (LONG (WINAPI *)(HANDLE, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *))(void *)GetProcAddress(kb, "PcwSendNotification");
    ULONG_PTR (WINAPI *pMapRes)(LPCWSTR) = (ULONG_PTR (WINAPI *)(LPCWSTR))(void *)GetProcAddress(kb, "BaseDllMapResourceIdW");
    void (WINAPI *pFreeRes)(ULONG_PTR) = (void (WINAPI *)(ULONG_PTR))(void *)GetProcAddress(kb, "BaseDllFreeResourceId");

    /* >512 simultaneous PcwCreateQuery handles + >256 items on one query */
    HANDLE qs[520];
    int ok_q = 0;
    for (int i = 0; i < 520; i++) {
        qs[i] = NULL;
        if (pCrQ(&qs[i], NULL) == 0 && qs[i]) ok_q++;
    }
    CHECK(ok_q == 520, "SIB-ALIM-19 PcwCreateQuery > 512: got %d/520", ok_q);
    if (qs[0]) {
        WCHAR cs[] = L"Processor";
        WCHAR inst[] = L"*";
        T_US ucs = { (USHORT)(wcslen(cs) * 2), (USHORT)((wcslen(cs) + 1) * 2), cs };
        T_US uinst = { (USHORT)(wcslen(inst) * 2), (USHORT)((wcslen(inst) + 1) * 2), inst };
        int ok_it = 0;
        for (int i = 0; i < 270; i++) {
            if (pAddQ(qs[0], (ULONG)(i + 1), NULL, &ucs, &uinst, 0, NULL, 0, 0) == 0) ok_it++;
        }
        CHECK(ok_it == 270, "SIB-ALIM-19 PcwAddQueryItem > 256: got %d/270", ok_it);
    }
    for (int i = 0; i < 520; i++) if (qs[i]) CloseHandle(qs[i]);

    /* PcwSendNotification > 65536 payload & > 256 queued items */
    HANDLE hn = NULL;
    CHECK(pCrN(&hn, NULL) == 0 && hn != NULL, "PcwCreateNotifier");
    if (hn) {
        uint8_t *big = (uint8_t *)calloc(1, 70000u);
        ULONG br = 0;
        CHECK(pSendN(hn, 1u, big, 70000u, NULL, 0, &br, NULL) == 0, "SIB-ALIM-19 PcwSendNotification > 64 KiB payload");
        free(big);
        int ok_nq = 0;
        DWORD tiny = 1;
        for (int i = 0; i < 270; i++) {
            if (pSendN(hn, (ULONG)(i + 2), &tiny, sizeof(tiny), NULL, 0, &br, NULL) == 0) ok_nq++;
        }
        CHECK(ok_nq == 270, "SIB-ALIM-19 PcwSendNotification queue > 256: got %d/270", ok_nq);
        CloseHandle(hn);
    }

    /* >4096 BaseDllMapResourceIdW tracked allocations */
    ULONG_PTR *ids = (ULONG_PTR *)calloc(4110, sizeof(ULONG_PTR));
    int ok_ids = 0;
    for (int i = 0; i < 4110; i++) {
        ids[i] = pMapRes(L"MY_RES_NAME");
        if (ids[i] != (ULONG_PTR)-1 && ids[i] >= 0x10000u) ok_ids++;
    }
    CHECK(ok_ids == 4110, "SIB-ALIM-19 BaseDllMapResourceIdW > 4096: got %d/4110", ok_ids);
    for (int i = 0; i < 4110; i++) if (ids[i] != (ULONG_PTR)-1 && ids[i] >= 0x10000u) pFreeRes(ids[i]);
    free(ids);
}

static void test_alim_kernelbase_nls(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HANDLE (WINAPI *pOpenMui)(DWORD, void *, void *, void *, void *, void *) = (HANDLE (WINAPI *)(DWORD, void *, void *, void *, void *, void *))(void *)GetProcAddress(kb, "_OpenMuiStringCache");
    BOOL   (WINAPI *pAddMui)(HANDLE, const WCHAR *, const WCHAR *, DWORD) = (BOOL (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD))(void *)GetProcAddress(kb, "_AddMUIStringToCache");
    BOOL   (WINAPI *pGetMui)(HANDLE, const WCHAR *, WCHAR *, DWORD *, DWORD, void *) = (BOOL (WINAPI *)(HANDLE, const WCHAR *, WCHAR *, DWORD *, DWORD, void *))(void *)GetProcAddress(kb, "_GetMUIStringFromCache");
    LONG   (WINAPI *pWerRegProc)(DWORD, DWORD) = (LONG (WINAPI *)(DWORD, DWORD))(void *)GetProcAddress(kb, "WerRegisterAdditionalProcess");
    LONG   (WINAPI *pWerUnregProc)(DWORD) = (LONG (WINAPI *)(DWORD))(void *)GetProcAddress(kb, "WerUnregisterAdditionalProcess");
    LONG   (WINAPI *pWerRegExcl)(const void *, DWORD) = (LONG (WINAPI *)(const void *, DWORD))(void *)GetProcAddress(kb, "WerRegisterExcludedMemoryBlock");
    LONG   (WINAPI *pWerUnregExcl)(const void *) = (LONG (WINAPI *)(const void *))(void *)GetProcAddress(kb, "WerUnregisterExcludedMemoryBlock");

    /* >64 distinct MUI cache handles (handle #65 must not alias handle #0) */
    HANDLE h0 = pOpenMui(0, NULL, NULL, NULL, NULL, NULL);
    HANDLE h65 = NULL;
    for (int i = 1; i <= 65; i++) h65 = pOpenMui(0, NULL, NULL, NULL, NULL, NULL);
    CHECK(h0 && h65 && h65 != h0, "SIB-ALIM-19 _OpenMuiStringCache > 64 distinct handles (h0=%p h65=%p)", h0, h65);

    /* >512 entries without evicting entry #0, and >2048-char string value */
    WCHAR *long_val = (WCHAR *)malloc(3100 * sizeof(WCHAR));
    for (int i = 0; i < 3000; i++) long_val[i] = (WCHAR)(L'A' + (i % 26));
    long_val[3000] = 0;
    CHECK(pAddMui(h0, L"alim_key_0", long_val, 0) != 0, "SIB-ALIM-19 _AddMUIStringToCache > 2048 chars");
    for (int i = 1; i <= 530; i++) {
        WCHAR k[32];
        wsprintfW(k, L"alim_key_%d", i);
        pAddMui(h0, k, L"v", 0);
    }
    WCHAR *out = (WCHAR *)calloc(3100, sizeof(WCHAR));
    DWORD cch = 3100;
    BOOL got0 = pGetMui(h0, L"alim_key_0", out, &cch, 0, NULL);
    CHECK(got0 && cch == 3001 && out[2999] == long_val[2999], "SIB-ALIM-19 MUI entry 0 survived >512 inserts & 3000 chars (got=%d cch=%lu)",
          got0, (unsigned long)cch);
    free(long_val);
    free(out);

    /* >64 WerRegisterAdditionalProcess entries (verify 69th is stored, not silently dropped) */
    if (pWerRegProc && pWerUnregProc) {
        int ok_wp = 0;
        for (int i = 0; i < 70; i++) {
            if (pWerRegProc((DWORD)(10000 + i), 0) == S_OK) ok_wp++;
        }
        LONG ur = pWerUnregProc(10068u);
        CHECK(ok_wp == 70 && ur == S_OK, "SIB-ALIM-19 WerRegisterAdditionalProcess > 64 (ok=%d ur=0x%08lx)",
              ok_wp, (unsigned long)ur);
        for (int i = 0; i < 70; i++) if (i != 68) pWerUnregProc((DWORD)(10000 + i));
    }

    /* >256 WerRegisterExcludedMemoryBlock entries (verify 266th is stored, not silently dropped) */
    if (pWerRegExcl && pWerUnregExcl) {
        int ok_we = 0;
        for (int i = 0; i < 270; i++) {
            if (pWerRegExcl((const void *)(uintptr_t)(0x20000u + (uintptr_t)i * 16u), 16u) == S_OK) ok_we++;
        }
        LONG ur = pWerUnregExcl((const void *)(uintptr_t)(0x20000u + 265u * 16u));
        CHECK(ok_we == 270 && ur == S_OK, "SIB-ALIM-19 WerRegisterExcludedMemoryBlock > 256 (ok=%d ur=0x%08lx)",
              ok_we, (unsigned long)ur);
        for (int i = 0; i < 270; i++) if (i != 265) pWerUnregExcl((const void *)(uintptr_t)(0x20000u + (uintptr_t)i * 16u));
    }
}

/* ---- 5. dstorage.cpp: >256-char debug name ---- */

static const GUID IID_IDStorageFactory_T = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID IID_IDStorageStatusArray_T = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };

struct DsFactoryVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const void *, const GUID *, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, UINT32, const char *, const GUID *, void **);
};
struct DsFactoryObj { struct DsFactoryVtbl *lpVtbl; };

static void test_alim_dstorage(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    if (!ds) return;
    HRESULT (WINAPI *pGetFac)(const GUID *, void **) = (HRESULT (WINAPI *)(const GUID *, void **))(void *)GetProcAddress(ds, "DStorageGetFactory");
    CHECK(pGetFac != NULL, "DStorageGetFactory");
    if (!pGetFac) return;
    struct DsFactoryObj *fac = NULL;
    HRESULT hr = pGetFac(&IID_IDStorageFactory_T, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=0x%08lx", (unsigned long)hr);
    if (fac) {
        char long_name[320];
        memset(long_name, 'd', 300);
        long_name[300] = 0;
        struct DsFactoryObj *sa = NULL;
        hr = fac->lpVtbl->CreateStatusArray(fac, 4, long_name, &IID_IDStorageStatusArray_T, (void **)&sa);
        CHECK(hr == S_OK && sa != NULL, "SIB-ALIM-20 dstorage CreateStatusArray >256-char name hr=0x%08lx", (unsigned long)hr);
        if (sa) sa->lpVtbl->Release(sa);
        fac->lpVtbl->Release(fac);
    }
}

/* ---- 6. BBIT-PRE-5-PROCLIST: hbroker peer IPC helpers (hbhold / hbfetch) ---- */

static int run_hbhold(const char *info_path, const char *done_path)
{
    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    if (!ev) return 2;
    FILE *f = fopen(info_path, "wb");
    if (!f) return 3;
    fprintf(f, "%lu %llu\n", (unsigned long)GetCurrentProcessId(), (unsigned long long)(uintptr_t)ev);
    fclose(f);
    for (int i = 0; i < 200; i++) {
        if (GetFileAttributesA(done_path) != INVALID_FILE_ATTRIBUTES) break;
        Sleep(20);
    }
    CloseHandle(ev);
    return 0;
}

static int run_hbfetch(const char *pid_s, const char *hdl_s)
{
    DWORD pid = (DWORD)strtoul(pid_s, NULL, 10);
    HANDLE remote_h = (HANDLE)(uintptr_t)_strtoui64(hdl_s, NULL, 10);
    HANDLE hp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
    if (!hp) {
        fprintf(stderr, "hbfetch OpenProcess(%lu) failed gle=%lu\n", (unsigned long)pid, (unsigned long)GetLastError());
        return 10;
    }
    HANDLE dup = NULL;
    BOOL ok = DuplicateHandle(hp, remote_h, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
    DWORD gle = GetLastError();
    CloseHandle(hp);
    if (!ok || !dup) {
        fprintf(stderr, "hbfetch DuplicateHandle failed gle=%lu\n", (unsigned long)gle);
        return 11;
    }
    DWORD wr = WaitForSingleObject(dup, 0);
    CloseHandle(dup);
    return wr == WAIT_OBJECT_0 ? 0 : 12;
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "hbhold") == 0) return run_hbhold(argv[2], argv[3]);
    if (argc >= 4 && strcmp(argv[1], "hbfetch") == 0) return run_hbfetch(argv[2], argv[3]);

    const char *only = argc >= 2 ? argv[1] : NULL;
    if (!only || strcmp(only, "cb") == 0) test_h16cb2_3();
    if (!only || strcmp(only, "hc5") == 0) test_h16hc_5();
    if (!only || strcmp(only, "e6") == 0) test_h17e_6();
    if (!only || strcmp(only, "alim") == 0) {
        test_alim_kernelbase_state();
        test_alim_kernelbase_appmodel();
        test_alim_kernelbase_internal();
        test_alim_kernelbase_nls();
        test_alim_dstorage();
    }

    if (g_fail) {
        fprintf(stderr, "TEST_P131_K32M_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P131_K32M_1440 OK\n");
    return 0;
}
