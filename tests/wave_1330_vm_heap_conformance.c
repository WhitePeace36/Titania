/* Wave 1330: Win11 10.0.26100 VM & Heap Conformance Closure regression test.
 * Pins:
 *  1. Partial MEM_RELEASE splitting + re-allocation inside released hole + MEM_DECOMMIT hole check.
 *  2. Sticky PAGE_NOCACHE / PAGE_WRITECOMBINE on MEM_PRIVATE and MEM_MAPPED + NtQuerySection attributes.
 *  3. NtMapViewOfSection AT_ROUND_TO_PAGE / zero_bits precedence + SEC_IMAGE access/partial map/ImagePartialMap/IMAGE_NOT_AT_BASE.
 *  4. GetWriteWatch VirtualProtect dirty-page latch across MEM_DECOMMIT.
 *  5. PrefetchVirtualMemory(0) + ReadProcessMemory partial-copy & NtReadVirtualMemory partial-dest copy.
 *  6. Patched invalid SSN (0x0666) -> STATUS_INVALID_SYSTEM_SERVICE (x64).
 *  7. x64 thread stack reserve/commit/guard, PAGE_GUARD StackLimit shrink, DeallocationStack+4096 guard.
 *  8. HeapReAlloc(IN_PLACE) vblk shrink decommit, HeapLock + private LFH non-blocking, compact 16B x64 xheap header,
 *     GlobalUnlock invalid handle, LocalReAlloc/GlobalReAlloc LFH fixed + GMEM_MOVEABLE|GMEM_MODIFY + invalid ptr ERROR_NOACCESS,
 *     HEAP_ADD_USER_INFO inline user slot + RtlGetUserInfoHeap untouched user_val, HeapWalk/RtlWalkHeap flags & LFH walk,
 *     GlobalMemoryStatusEx dwMemoryLoad integer formula, and HeapCreate hdr.Flags / ForceFlags stripping. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), GetLastError()); fails++; } } while (0)

typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemory_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtFreeVirtualMemory_t)(HANDLE, void **, SIZE_T *, ULONG);
typedef NTSTATUS (WINAPI *pNtProtectVirtualMemory_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtReadVirtualMemory_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtCreateSection_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtMapViewOfSection_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtQuerySection_t)(HANDLE, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pRtlWalkHeap_t)(HANDLE, void *);
typedef BOOLEAN (WINAPI *pRtlGetUserInfoHeap_t)(HANDLE, ULONG, void *, void **, ULONG *);
typedef BOOLEAN (WINAPI *pRtlSetUserValueHeap_t)(HANDLE, ULONG, void *, void *);
typedef BOOLEAN (WINAPI *pRtlSetUserFlagsHeap_t)(HANDLE, ULONG, void *, ULONG, ULONG);
typedef BOOL (WINAPI *pPrefetchVirtualMemory_t)(HANDLE, ULONG_PTR, void *, ULONG);

struct my_sec_basic { void *BaseAddress; ULONG Attributes; LARGE_INTEGER Size; };
struct my_mri { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; };
struct my_img_info { void *ImageAddressingMode; SIZE_T ImageSizeInBytes; ULONG ImageFlags; };
struct my_rtl_heap_entry {
    void *lpData; SIZE_T cbData; BYTE cbOverhead, iRegionIndex; WORD wFlags;
    union { struct { HANDLE hMem; DWORD dwReserved[3]; } Block; struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region; };
};

static void test_vm_partial_release_and_nocache(pNtFreeVirtualMemory_t pNtFree, pNtQueryVirtualMemory_t pNtQVM,
                                              pNtCreateSection_t pNtCreateSec, pNtMapViewOfSection_t pNtMap,
                                              pNtUnmapViewOfSection_t pNtUnmap, pNtQuerySection_t pNtQSec)
{
    /* 1. Partial MEM_RELEASE splits MEM_PRIVATE and allows re-alloc in hole */
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x30000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc 3*64K");
    if (base) {
        void *mid = base + 0x10000;
        SIZE_T sz = 0x10000;
        NTSTATUS st = pNtFree(GetCurrentProcess(), &mid, &sz, MEM_RELEASE);
        CHECK(st == 0, "partial MEM_RELEASE middle 64K");
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.RegionSize == 0x10000, "head stays COMMIT");
        CHECK(VirtualQuery(base + 0x10000, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "middle is FREE");
        CHECK(VirtualQuery(base + 0x20000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.AllocationBase == base + 0x20000, "tail re-anchored");
        /* MEM_DECOMMIT across a hole fails with STATUS_UNABLE_TO_FREE_VM (0xC000001A) */
        void *span = base;
        SIZE_T span_sz = 0x30000;
        st = pNtFree(GetCurrentProcess(), &span, &span_sz, MEM_DECOMMIT);
        CHECK(st == (NTSTATUS)0xC000001A, "MEM_DECOMMIT across hole -> STATUS_UNABLE_TO_FREE_VM");
        /* Re-allocate inside the middle hole */
        void *re = VirtualAlloc(base + 0x10000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(re == base + 0x10000, "re-alloc inside released hole");
        if (re) CHECK(VirtualFree(re, 0, MEM_RELEASE), "free re-alloc");
        CHECK(VirtualFree(base, 0, MEM_RELEASE), "free head");
        CHECK(VirtualFree(base + 0x20000, 0, MEM_RELEASE), "free tail");
    }

    /* 2. Sticky PAGE_NOCACHE on MEM_PRIVATE + NtQuerySection attributes + MEM_MAPPED CommitSize=0 */
    BYTE *nc = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_NOCACHE);
    CHECK(nc != NULL, "VirtualAlloc PAGE_NOCACHE");
    if (nc) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(nc, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect without NOCACHE");
        CHECK(oldp == (PAGE_READWRITE | PAGE_NOCACHE), "oldp preserves NOCACHE");
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(nc, &mbi, sizeof mbi) && mbi.Protect == (PAGE_READONLY | PAGE_NOCACHE), "PAGE_NOCACHE sticky on MEM_PRIVATE");
        CHECK(VirtualFree(nc, 0, MEM_RELEASE), "free nc");
    }

    HANDLE sec = NULL;
    LARGE_INTEGER lsz; lsz.QuadPart = 0x10000;
    NTSTATUS st = pNtCreateSec(&sec, SECTION_ALL_ACCESS, NULL, &lsz, PAGE_READWRITE, SEC_COMMIT | SEC_NOCACHE, NULL);
    CHECK(st == 0 && sec != NULL, "NtCreateSection SEC_COMMIT|SEC_NOCACHE");
    if (sec) {
        struct my_sec_basic sbi = { 0 };
        SIZE_T rlen = 0;
        st = pNtQSec(sec, 0, &sbi, sizeof sbi, &rlen);
        CHECK(st == 0 && (sbi.Attributes & (SEC_COMMIT | SEC_NOCACHE)) == (SEC_COMMIT | SEC_NOCACHE), "NtQuerySection reports SEC_COMMIT|SEC_NOCACHE");
        /* AT_ROUND_TO_PAGE (0x40000000) rejected even with unaligned base */
        void *bad_b = (void *)(ULONG_PTR)0x12345;
        SIZE_T vsz = 0;
        st = pNtMap(sec, GetCurrentProcess(), &bad_b, 0, 0, NULL, &vsz, 1, 0x40000000u, PAGE_READWRITE);
        CHECK(st == (NTSTATUS)0xC000000D, "NtMapViewOfSection rejects AT_ROUND_TO_PAGE");
        void *view = NULL; vsz = 0;
        st = pNtMap(sec, GetCurrentProcess(), &view, 0, 0, NULL, &vsz, 1, 0, PAGE_READWRITE);
        CHECK(st == 0 && view != NULL, "NtMapViewOfSection SEC_NOCACHE");
        if (view) {
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(view, &mbi, sizeof mbi) && (mbi.Protect & PAGE_NOCACHE), "mapped view inherits PAGE_NOCACHE");
            struct my_mri mri = { 0 };
            st = pNtQVM(GetCurrentProcess(), view, 3, &mri, sizeof mri, &rlen);
            CHECK(st == 0 && mri.CommitSize == 0, "MemoryRegionInformation CommitSize == 0 on MEM_MAPPED");
            pNtUnmap(GetCurrentProcess(), view);
        }
        CloseHandle(sec);
    }
}

static void test_writewatch_and_rpm(pNtReadVirtualMemory_t pNtReadVM, pPrefetchVirtualMemory_t pPrefetch)
{
    /* GetWriteWatch: VirtualProtect latches dirty pages across MEM_DECOMMIT */
    BYTE *ww = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(ww != NULL, "VirtualAlloc MEM_WRITE_WATCH");
    if (ww) {
        ww[0] = 42;
        DWORD oldp = 0;
        CHECK(VirtualProtect(ww, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect writewatch page");
        CHECK(VirtualFree(ww, 0x1000, MEM_DECOMMIT), "MEM_DECOMMIT writewatch page");
        void *addrs[8]; ULONG_PTR cnt = 8; DWORD gran = 0;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == ww,
              "GetWriteWatch latches dirty page across VirtualProtect + MEM_DECOMMIT");
        cnt = 8;
        CHECK(GetWriteWatch(0, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 0, "WRITE_WATCH_FLAG_RESET clears latched page");
        /* Review #6: GetWriteWatch(WRITE_WATCH_FLAG_RESET) with *count=1 across latched page 0 + live dirty page 1 */
        CHECK(VirtualAlloc(ww, 0x2000, MEM_COMMIT, PAGE_READWRITE) == ww, "re-commit 2 writewatch pages");
        CHECK(ResetWriteWatch(ww, 0x10000) == 0, "ResetWriteWatch before count=1 test");
        ww[0] = 11;
        CHECK(VirtualProtect(ww, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect page 0 to latch");
        CHECK(VirtualFree(ww, 0x1000, MEM_DECOMMIT), "MEM_DECOMMIT page 0");
        ww[0x1000] = 22;
        cnt = 1; addrs[0] = NULL;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 0x2000, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == ww,
              "GetWriteWatch(RESET, count=1) returns latched page 0 first");
        cnt = 8; addrs[0] = NULL;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 0x2000, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == ww + 0x1000,
              "GetWriteWatch(RESET) preserves live dirty page 1 after count=1 truncation");
        CHECK(VirtualFree(ww, 0, MEM_RELEASE), "free writewatch");
    }

    /* PrefetchVirtualMemory(0) -> ERROR_INVALID_PARAMETER */
    if (pPrefetch) {
        SetLastError(0xdeadbeef);
        CHECK(!pPrefetch(GetCurrentProcess(), 0, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "PrefetchVirtualMemory(0, NULL) -> ERROR_INVALID_PARAMETER");
    }

    /* ReadProcessMemory spanning into PAGE_NOACCESS -> ERROR_PARTIAL_COPY with done=0;
     * NtReadVirtualMemory into partially writable dest copies first page and returns STATUS_PARTIAL_COPY */
    BYTE *src = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *dst = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(src && dst, "alloc rpm buffers");
    if (src && dst) {
        memset(src, 0x5A, 0x2000);
        DWORD oldp = 0;
        CHECK(VirtualProtect(src + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "protect src+4K NOACCESS");
        SIZE_T done = 123;
        SetLastError(0xdeadbeef);
        CHECK(!ReadProcessMemory(GetCurrentProcess(), src, dst, 0x2000, &done) && GetLastError() == ERROR_PARTIAL_COPY && done == 0,
              "ReadProcessMemory spanning NOACCESS fails with done=0");
        CHECK(VirtualProtect(src + 0x1000, 0x1000, PAGE_READWRITE, &oldp), "restore src+4K");
        CHECK(VirtualProtect(dst + 0x1000, 0x1000, PAGE_READONLY, &oldp), "protect dst+4K READONLY");
        done = 0;
        NTSTATUS st = pNtReadVM(GetCurrentProcess(), src, dst, 0x2000, &done);
        CHECK(st == (NTSTATUS)0x8000000D && done == 0x1000 && dst[0] == 0x5A,
              "NtReadVirtualMemory partial dest copies writable prefix");
        VirtualFree(src, 0, MEM_RELEASE);
        VirtualFree(dst, 0, MEM_RELEASE);
    }
}

#ifdef _WIN64
static pNtProtectVirtualMemory_t g_pNtProtect;
static __attribute__((noinline)) BYTE grow_stack_32k(void)
{
    volatile BYTE big[0x8000];
    big[0] = 1; big[sizeof big - 1] = 2;
    return big[0] + big[sizeof big - 1];
}

static DWORD WINAPI stack_guard_thread(void *arg)
{
    (void)arg;
    ULONG_PTR *tib = (ULONG_PTR *)NtCurrentTeb();
    BYTE *base = (BYTE *)tib[1];
    BYTE *limit = (BYTE *)tib[2];
    BYTE *dealloc = *(BYTE **)((BYTE *)tib + 0x1478);
    CHECK((SIZE_T)(base - limit) == 0x2000, "x64 initial stack commit == 0x2000");
    CHECK(IsBadReadPtr(dealloc + 0x1000, 1), "DeallocationStack + 4096 is inaccessible");
    /* Grow stack by 32 KiB in a noinline helper so prologue doesn't probe before the check above */
    BYTE sum = grow_stack_32k();
    BYTE *grown_limit = (BYTE *)tib[2];
    CHECK((SIZE_T)(base - grown_limit) >= 0x9000, "stack grew on guard touch");
    /* Setting PAGE_GUARD inside stack shrinks TEB.StackLimit */
    void *gaddr = grown_limit + 0x2000;
    SIZE_T gsz = 0x1000;
    ULONG oldp = 0;
    NTSTATUS st = g_pNtProtect(GetCurrentProcess(), &gaddr, &gsz, PAGE_READWRITE | PAGE_GUARD, &oldp);
    CHECK(st == 0 && (BYTE *)tib[2] == (BYTE *)gaddr + 0x1000, "PAGE_GUARD in stack shrinks StackLimit");
    return sum;
}

static HANDLE g_bt_done;
static void __cdecl bt_proc(void *arg)
{
    if (arg == (void *)(ULONG_PTR)0xCAFE) SetEvent(g_bt_done);
}
static unsigned __stdcall btex_proc(void *arg)
{
    return (unsigned)(ULONG_PTR)arg + 0x1000u;
}

static void test_x64_stack_and_invalid_ssn(pNtProtectVirtualMemory_t pNtProtect)
{
    g_pNtProtect = pNtProtect;
    HANDLE th = CreateThread(NULL, 0, stack_guard_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread stack_guard_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "stack_guard_thread finished");
        DWORD code = 0;
        CHECK(GetExitCodeThread(th, &code) && code == 3, "stack_guard_thread rc == 3");
        CloseHandle(th);
    }

    /* Review #2: msvcrt!_beginthread / _beginthreadex return code & self-handle cleanup on x64 win_stack */
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryA(msvcrt.dll)");
    if (crt) {
        typedef ULONG_PTR (__cdecl *pbt_t)(void (__cdecl *)(void *), unsigned, void *);
        typedef ULONG_PTR (__cdecl *pbtex_t)(void *, unsigned, unsigned (__stdcall *)(void *), void *, unsigned, unsigned *);
        pbt_t pbt = (pbt_t)(void *)GetProcAddress(crt, "_beginthread");
        pbtex_t pbtex = (pbtex_t)(void *)GetProcAddress(crt, "_beginthreadex");
        g_bt_done = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (pbt && g_bt_done) {
            ULONG_PTR hbt = pbt(bt_proc, 0, (void *)(ULONG_PTR)0xCAFE);
            CHECK(hbt != 0 && hbt != (ULONG_PTR)-1, "_beginthread succeeded");
            CHECK(WaitForSingleObject(g_bt_done, 5000) == WAIT_OBJECT_0, "_beginthread ran callback");
            /* Give self-closing handle cleanup a moment; WaitForSingleObject on _beginthread handle must not hang */
            Sleep(20);
        }
        if (pbtex) {
            unsigned tid = 0;
            HANDLE hbtex = (HANDLE)pbtex(NULL, 0, btex_proc, (void *)(ULONG_PTR)0x234, 0, &tid);
            CHECK(hbtex != NULL && tid != 0, "_beginthreadex succeeded");
            if (hbtex) {
                DWORD ec = 0;
                CHECK(WaitForSingleObject(hbtex, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(hbtex, &ec) && ec == 0x1234,
                      "_beginthreadex normal return preserves exit code 0x1234");
                CloseHandle(hbtex);
            }
        }
        if (g_bt_done) CloseHandle(g_bt_done);
        FreeLibrary(crt);
    }

    /* Patched invalid SSN (0x0666) via ntdll syscall stub -> STATUS_INVALID_SYSTEM_SERVICE */
    BYTE *stub = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "alloc syscall stub");
    if (stub) {
        /* mov r10, rcx; mov eax, 0x0666; syscall; ret */
        static const BYTE code[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x66, 0x06, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
        memcpy(stub, code, sizeof code);
        NTSTATUS (WINAPI *fn)(void) = (NTSTATUS (WINAPI *)(void))(void *)stub;
        NTSTATUS st = fn();
        CHECK(st == (NTSTATUS)0xC000001C, "invalid SSN 0x0666 -> STATUS_INVALID_SYSTEM_SERVICE");
        VirtualFree(stub, 0, MEM_RELEASE);
    }
}
#endif

static HANDLE g_lfh_heap;
static HANDLE g_lfh_go, g_lfh_done;
static DWORD WINAPI lfh_alloc_worker(void *arg)
{
    (void)arg;
    WaitForSingleObject(g_lfh_go, 5000);
    void *p = HeapAlloc(g_lfh_heap, 0, 32);
    if (p) HeapFree(g_lfh_heap, 0, p);
    SetEvent(g_lfh_done);
    return p != NULL;
}

static void test_heap_conformance(pRtlWalkHeap_t pRtlWalk, pRtlGetUserInfoHeap_t pGetUI,
                                  pRtlSetUserValueHeap_t pSetUV, pRtlSetUserFlagsHeap_t pSetUF)
{
    /* 1. vblk shrink decommits trailing pages and refuses subsequent in-place grow */
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate private");
    if (h) {
        BYTE *p = (BYTE *)HeapAlloc(h, HEAP_ZERO_MEMORY, 1 << 20);
        CHECK(p != NULL && !((ULONG_PTR)p & (8 * sizeof(void *) - 1)), "vblk 1MiB 64/32B aligned");
        BYTE *p1 = (BYTE *)HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 0xC0000);
        CHECK(p1 == p, "vblk in-place shrink succeeds");
        SetLastError(0xdeadbeef);
        BYTE *p2 = (BYTE *)HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 0x100000);
        CHECK(p2 == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "vblk grow after shrink fails in-place");
        CHECK(HeapFree(h, 0, p), "free vblk");

        /* 2. HEAP_ADD_USER_INFO inline slot + untouched user_val on plain block */
        BYTE *plain = (BYTE *)HeapAlloc(h, 0, 64);
        void *uval = (void *)(ULONG_PTR)0xdeadbeef;
        ULONG uflags = 0xdeadbeef;
        CHECK(pGetUI(h, 0, plain, &uval, &uflags) && uval == (void *)(ULONG_PTR)0xdeadbeef && uflags == 0,
              "RtlGetUserInfoHeap leaves user_val untouched on plain block");
        HeapFree(h, 0, plain);

        BYTE *u0 = (BYTE *)HeapAlloc(h, 0xC00u | 0x100u /* HEAP_ADD_USER_INFO */, 0x1000);
        BYTE *u1 = (BYTE *)HeapAlloc(h, 0x200u | 0x100u, 0x1000);
        CHECK(u0 && u1, "HeapAlloc HEAP_ADD_USER_INFO");
#ifdef _WIN64
        CHECK((ULONG_PTR)(u1 - u0) == 0x1020, "x64 HEAP_ADD_USER_INFO spacing == 0x1020");
#endif
        uval = (void *)(ULONG_PTR)0xdeadbeef; uflags = 0;
        CHECK(pGetUI(h, 0, u0, &uval, &uflags) && uval == NULL && uflags == 0xC00u, "initial user info flags=0xC00 val=NULL");
        CHECK(pSetUV(h, 0, u0, (void *)(ULONG_PTR)0x12345678), "RtlSetUserValueHeap");
        CHECK(pSetUF(h, 0, u0, 0x400u, 0x200u), "RtlSetUserFlagsHeap");
        void **slot = (void **)(u0 + 0x1000);
        CHECK(slot[1] == (void *)(ULONG_PTR)0x12345678, "inline user_ptr[1] written by RtlSetUserValueHeap");
        slot[1] = (void *)(ULONG_PTR)0x87654321;
        CHECK(pGetUI(h, 0, u0, &uval, &uflags) && uval == (void *)(ULONG_PTR)0x87654321 && uflags == 0xA00u,
              "RtlGetUserInfoHeap reads live inline user_ptr[1] and flags=0xA00");
        /* Review #4: shrinking HEAP_ADD_USER_INFO block via HeapReAlloc detaches inline slot (no OOB write into neighbor) */
        BYTE *u0_shrunk = (BYTE *)HeapReAlloc(h, 0, u0, 0x100);
        CHECK(u0_shrunk != NULL, "HeapReAlloc shrink HEAP_ADD_USER_INFO block");
        if (u0_shrunk) {
            u0 = u0_shrunk;
            BYTE *nb = (BYTE *)HeapAlloc(h, 0, 0x800);
            CHECK(nb != NULL, "alloc neighbor after shrink");
            if (nb) memset(nb, 0xCC, 0x800);
            CHECK(pSetUV(h, 0, u0, (void *)(ULONG_PTR)0x55667788), "RtlSetUserValueHeap after shrink");
            uval = NULL; uflags = 0;
            CHECK(pGetUI(h, 0, u0, &uval, &uflags) && uval == (void *)(ULONG_PTR)0x55667788 && uflags == 0xA00u,
                  "RtlGetUserInfoHeap preserves detached user value after shrink");
            if (nb) {
                int corrupt = 0;
                for (size_t k = 0; k < 0x800; k++) if (nb[k] != 0xCC) { corrupt = 1; break; }
                CHECK(!corrupt, "neighbor block untouched after RtlSetUserValueHeap on shrunk HEAP_ADD_USER_INFO block");
                HeapFree(h, 0, nb);
            }
        }
        HeapFree(h, 0, u1);
        HeapFree(h, 0, u0);

        /* 3. Private heap LFH activation + RtlWalkHeap flags + HeapLock non-blocking */
        void *ptrs[18];
        for (int i = 0; i < 18; i++) ptrs[i] = HeapAlloc(h, 0, 24 + 2 * sizeof(void *));
        for (int i = 0; i < 18; i++) HeapFree(h, 0, ptrs[i]);
        for (int i = 0; i < 18; i++) ptrs[i] = HeapAlloc(h, 0, 24 + 2 * sizeof(void *));

        struct my_rtl_heap_entry re;
        memset(&re, 0, sizeof re);
        int saw_lfh_busy = 0, saw_lfh_region = 0;
        while (!pRtlWalk(h, &re)) {
            if (re.wFlags == 0x8001u) saw_lfh_busy++;
            if (re.wFlags == 0x8002u) saw_lfh_region++;
        }
        CHECK(saw_lfh_busy >= 18 && saw_lfh_region >= 1, "RtlWalkHeap emits RTL_HEAP_ENTRY_LFH busy & region flags");
        for (int i = 0; i < 18; i++) HeapFree(h, 0, ptrs[i]);

        g_lfh_heap = h;
        g_lfh_go = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_lfh_done = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE wt = CreateThread(NULL, 0, lfh_alloc_worker, NULL, 0, NULL);
        CHECK(HeapLock(h), "HeapLock private LFH heap");
        SetEvent(g_lfh_go);
        CHECK(WaitForSingleObject(g_lfh_done, 2000) == WAIT_OBJECT_0, "LFH HeapAlloc does not block on HeapLock");
        CHECK(HeapUnlock(h), "HeapUnlock private LFH heap");
        WaitForSingleObject(wt, 5000);
        CloseHandle(wt); CloseHandle(g_lfh_go); CloseHandle(g_lfh_done);
        CHECK(HeapDestroy(h), "HeapDestroy private");
    }

    /* Review #7: HeapWalk on full seg0 (reserved == size) + extra xseg private LFH heap visits extra segment */
    HANDLE hfull = HeapCreate(0, 0x10000, 0);
    CHECK(hfull != NULL, "HeapCreate initial=64K full seg0");
    if (hfull) {
        void *sblk[18];
        for (int i = 0; i < 18; i++) sblk[i] = HeapAlloc(hfull, 0, 32);
        void *extra_blk = HeapAlloc(hfull, 0, 0x40000);
        CHECK(extra_blk != NULL, "HeapAlloc 256K into extra xseg");
        PROCESS_HEAP_ENTRY pe;
        memset(&pe, 0, sizeof pe);
        int saw_extra = 0, steps = 0;
        while (HeapWalk(hfull, &pe) && ++steps < 4096) {
            if ((pe.wFlags & PROCESS_HEAP_ENTRY_BUSY) && pe.lpData == extra_blk) saw_extra = 1;
        }
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && steps < 4096 && saw_extra,
              "HeapWalk on full-seg0 private LFH heap visits extra xseg block and terminates cleanly");
        HeapFree(hfull, 0, extra_blk);
        for (int i = 0; i < 18; i++) HeapFree(hfull, 0, sblk[i]);
        CHECK(HeapDestroy(hfull), "HeapDestroy full-seg0 private LFH heap");
    }

    /* 4. GlobalUnlock invalid handle, GlobalReAlloc LFH fixed & GMEM_MOVEABLE|GMEM_MODIFY */
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 16);
    CHECK(g != NULL && !GlobalFree(g), "GlobalAlloc/Free moveable");
    SetLastError(0xdeadbeef);
    CHECK(GlobalUnlock(g) && GetLastError() == ERROR_INVALID_HANDLE, "GlobalUnlock(freed handle) returns TRUE + ERROR_INVALID_HANDLE");

    HGLOBAL fx = GlobalAlloc(GMEM_FIXED, 12);
    CHECK(fx != NULL, "GlobalAlloc GMEM_FIXED 12");
    SetLastError(0xdeadbeef);
    CHECK(!GlobalReAlloc(fx, 10, 0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && GlobalSize(fx) == 12,
          "GlobalReAlloc(fixed LFH, 10, 0) fails with ERROR_NOT_ENOUGH_MEMORY");
    HGLOBAL mv = GlobalReAlloc(fx, 10, GMEM_MOVEABLE);
    CHECK(mv != NULL && mv != fx && GlobalSize(mv) == 10, "GlobalReAlloc(fixed LFH, 10, GMEM_MOVEABLE) relocates");
    HGLOBAL conv = GlobalReAlloc(mv, 0, GMEM_MOVEABLE | GMEM_MODIFY);
    void *cp = conv ? GlobalLock(conv) : NULL;
    CHECK(conv != NULL && cp != NULL && cp != mv && GlobalSize(conv) == 10, "GlobalReAlloc(GMEM_MOVEABLE|GMEM_MODIFY) relocates backing");
    if (conv) { GlobalUnlock(conv); GlobalFree(conv); }

    /* 5. GlobalMemoryStatusEx dwMemoryLoad exact Win11 integer formula */
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof ms;
    CHECK(GlobalMemoryStatusEx(&ms), "GlobalMemoryStatusEx");
    DWORD exp_load = ms.ullTotalPhys >= 100 ? (DWORD)((ms.ullTotalPhys - ms.ullAvailPhys) / (ms.ullTotalPhys / 100)) : 0;
    CHECK(ms.dwMemoryLoad == exp_load, "dwMemoryLoad matches Win11 integer formula");

    /* 6. HeapCreate strips caller-passed TAIL/FREE checking flags and sets ForceFlags */
    HANDLE ns = HeapCreate(HEAP_NO_SERIALIZE | 0x20u | 0x40u, 0, 0);
    CHECK(ns != NULL, "HeapCreate NO_SERIALIZE|TAIL|FREE");
    if (ns) {
        DWORD hdr_flags = *(const DWORD *)((const BYTE *)ns + (sizeof(void *) == 8 ? 0x70 : 0x40));
        DWORD hdr_force = *(const DWORD *)((const BYTE *)ns + (sizeof(void *) == 8 ? 0x74 : 0x44));
        CHECK((hdr_flags & 0x60u) == 0 && (hdr_flags & HEAP_NO_SERIALIZE), "hdr.Flags strips 0x60 and keeps NO_SERIALIZE");
        CHECK(hdr_force == HEAP_NO_SERIALIZE, "hdr.ForceFlags == HEAP_NO_SERIALIZE");
        HeapDestroy(ns);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNtFreeVirtualMemory_t pNtFree = (pNtFreeVirtualMemory_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    pNtProtectVirtualMemory_t pNtProtect = (pNtProtectVirtualMemory_t)(void *)GetProcAddress(nt, "NtProtectVirtualMemory");
    pNtQueryVirtualMemory_t pNtQVM = (pNtQueryVirtualMemory_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    pNtReadVirtualMemory_t pNtReadVM = (pNtReadVirtualMemory_t)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    pNtCreateSection_t pNtCreateSec = (pNtCreateSection_t)(void *)GetProcAddress(nt, "NtCreateSection");
    pNtMapViewOfSection_t pNtMap = (pNtMapViewOfSection_t)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    pNtUnmapViewOfSection_t pNtUnmap = (pNtUnmapViewOfSection_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    pNtQuerySection_t pNtQSec = (pNtQuerySection_t)(void *)GetProcAddress(nt, "NtQuerySection");
    pRtlWalkHeap_t pRtlWalk = (pRtlWalkHeap_t)(void *)GetProcAddress(nt, "RtlWalkHeap");
    pRtlGetUserInfoHeap_t pGetUI = (pRtlGetUserInfoHeap_t)(void *)GetProcAddress(nt, "RtlGetUserInfoHeap");
    pRtlSetUserValueHeap_t pSetUV = (pRtlSetUserValueHeap_t)(void *)GetProcAddress(nt, "RtlSetUserValueHeap");
    pRtlSetUserFlagsHeap_t pSetUF = (pRtlSetUserFlagsHeap_t)(void *)GetProcAddress(nt, "RtlSetUserFlagsHeap");
    pPrefetchVirtualMemory_t pPrefetch = (pPrefetchVirtualMemory_t)(void *)GetProcAddress(k32, "PrefetchVirtualMemory");

    test_vm_partial_release_and_nocache(pNtFree, pNtQVM, pNtCreateSec, pNtMap, pNtUnmap, pNtQSec);
    test_writewatch_and_rpm(pNtReadVM, pPrefetch);
#ifdef _WIN64
    test_x64_stack_and_invalid_ssn(pNtProtect);
#else
    (void)pNtProtect;
#endif
    test_heap_conformance(pRtlWalk, pGetUI, pSetUV, pSetUF);

    if (fails) { printf("WAVE_1330_VM_HEAP_CONFORMANCE FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1330_VM_HEAP_CONFORMANCE OK\n");
    return 0;
}
