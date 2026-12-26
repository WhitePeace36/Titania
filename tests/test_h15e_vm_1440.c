/*
 * Hunt-15 P3A Core VM / Sync / Fiber / Registry regression tests:
 *   H15E-1:  DiscardVirtualMemory (>= 4 MiB) on MEM_WRITE_WATCH preserves userfaultfd watch
 *   H15E-2:  RtlTryConvertSRWLockSharedToExclusiveOrRelease clears SRW_WBARRIER (8u)
 *   H15E-4:  NtCreateSection validates SEC_IMAGE size & sets SEC_NO_CHANGE before publishing name
 *   H15E-5:  NtMapViewOfSection CommitSize > 0 on SEC_RESERVE preserves modifiers & checks errors
 *   H15E-10: x64 SwitchToFiber reclaims parked host stacks on cross-thread resume
 *   H15E-11: CreateMutexW(owned=TRUE) atomically links owned mutex before suspend/terminate window
 *   H15E-12: NtAllocateUserPhysicalPagesEx checks 8-byte params alignment & ep.Type upper bits
 *   H15E-13: RegUnLoadKeyW retries tt_handle_enum without fixed-cap truncation (> 64 handles)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { if (!(c)) { \
    InterlockedIncrement(&g_fails); \
    printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); \
    fflush(stdout); \
} } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } H15_UNICODE_STRING;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    H15_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} H15_OBJECT_ATTRIBUTES;

typedef struct {
    void *BaseAddress;
    ULONG AllocationAttributes;
    LARGE_INTEGER MaximumSize;
} H15_SECTION_BASIC_INFO;

typedef struct __attribute__((aligned(8))) {
    uint64_t Type;
    union {
        uint64_t ULong64;
        void *Pointer;
        SIZE_T Size;
        HANDLE Handle;
        DWORD ULong;
    };
} H15_EXT_PARAM;

typedef DWORD (WINAPI *discard_vm_t)(void *, SIZE_T);
typedef BOOLEAN (WINAPI *rtl_try_conv_srw_t)(SRWLOCK *);
typedef NTSTATUS (WINAPI *nt_create_section_t)(HANDLE *, ACCESS_MASK, H15_OBJECT_ATTRIBUTES *,
                                               const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *nt_open_section_t)(HANDLE *, ACCESS_MASK, H15_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *nt_query_section_t)(HANDLE, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *nt_map_view_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T,
                                         const LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *nt_unmap_view_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *nt_alloc_awe_ex_t)(HANDLE, ULONG_PTR *, ULONG_PTR *,
                                             const H15_EXT_PARAM *, ULONG);

static nt_create_section_t pNtCreateSection;
static nt_open_section_t pNtOpenSection;
static nt_query_section_t pNtQuerySection;
static nt_map_view_t pNtMapViewOfSection;
static nt_unmap_view_t pNtUnmapViewOfSection;
static nt_alloc_awe_ex_t pNtAllocateUserPhysicalPagesEx;
static rtl_try_conv_srw_t pRtlTryConvertSRW;
static discard_vm_t pDiscardVirtualMemory;

static void init_oa(H15_OBJECT_ATTRIBUTES *oa, H15_UNICODE_STRING *us, WCHAR *name)
{
    SIZE_T len = wcslen(name) * sizeof(WCHAR);
    us->Length = (USHORT)len;
    us->MaximumLength = (USHORT)(len + sizeof(WCHAR));
    us->Buffer = name;
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = us;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

/* ================================================================== H15E-1 */
static void test_h15e1_discard_write_watch(void)
{
    if (!pDiscardVirtualMemory) { CHECK(0, "DiscardVirtualMemory missing"); return; }
    const SIZE_T sz = 4u << 20; /* >= 4 MiB triggers vm_away::move */
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!p) {
        DWORD e = GetLastError();
        if (e == ERROR_NOT_SUPPORTED) {
            printf("  H15E-1 skipped: MEM_WRITE_WATCH unsupported on kernel\n");
            return;
        }
        CHECK(0, "VirtualAlloc(MEM_WRITE_WATCH, 4MiB) gle=%lu", (unsigned long)e);
        return;
    }

    /* Confirm write-watch is active before DiscardVirtualMemory */
    p[0] = 0x11;
    void *addrs[16];
    ULONG_PTR cnt = 16;
    DWORD gran = 0;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, sz, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == p,
          "pre-discard GetWriteWatch cnt=%lu a0=%p", (unsigned long)cnt, cnt ? addrs[0] : NULL);

    /* Discard full 4 MiB watched region */
    DWORD derr = pDiscardVirtualMemory(p, sz);
    CHECK(derr == ERROR_SUCCESS, "DiscardVirtualMemory(4MiB) err=%lu", (unsigned long)derr);

    /* Case 1A: Without ResetWriteWatch, writing a discarded page must still be reported (and clean pages not) */
    p[0x2000] = 0x44;
    cnt = 16;
    gran = 0;
    UINT r0 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, sz, addrs, &cnt, &gran);
    CHECK(r0 == 0 && cnt == 1 && addrs[0] == p + 0x2000,
          "post-discard (no reset) GetWriteWatch r=%u cnt=%lu a0=%p",
          r0, (unsigned long)cnt, cnt > 0 ? addrs[0] : NULL);

    /* Case 1B: Reset write watch, then write two distinct pages and verify GetWriteWatch still tracks them */
    CHECK(ResetWriteWatch(p, sz) == 0, "ResetWriteWatch after discard gle=%lu", (unsigned long)GetLastError());
    p[0x1000] = 0x22;
    p[2u << 20] = 0x33;

    cnt = 16;
    gran = 0;
    UINT r = GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, sz, addrs, &cnt, &gran);
    CHECK(r == 0 && cnt == 2 && addrs[0] == p + 0x1000 && addrs[1] == p + (2u << 20),
          "post-discard GetWriteWatch r=%u cnt=%lu a0=%p a1=%p",
          r, (unsigned long)cnt, cnt > 0 ? addrs[0] : NULL, cnt > 1 ? addrs[1] : NULL);

    VirtualFree(p, 0, MEM_RELEASE);
}

/* ================================================================== H15E-2 */
typedef struct {
    SRWLOCK *srw;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile LONG stop;
    volatile LONG acquired;
} srw_writer_ctx;

static DWORD WINAPI srw_contend_writer(void *arg)
{
    srw_writer_ctx *c = (srw_writer_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        WaitForSingleObject(c->go_ev, 500);
        if (InterlockedCompareExchange(&c->stop, 0, 0)) break;
        AcquireSRWLockExclusive(c->srw);
        InterlockedIncrement(&c->acquired);
        ReleaseSRWLockExclusive(c->srw);
        SetEvent(c->done_ev);
    }
    return 0;
}

static void test_h15e2_srw_convert_wbarrier(void)
{
    CHECK(pRtlTryConvertSRW != NULL, "RtlTryConvertSRWLockSharedToExclusiveOrRelease missing");
    if (!pRtlTryConvertSRW) return;

    /* 1. Direct bit-state regression: sole reader + SRW_WBARRIER (8u) set by spinning writer */
    {
        SRWLOCK srw = SRWLOCK_INIT;
        AcquireSRWLockShared(&srw);
        /* Simulate spinning exclusive writer setting SRW_WBARRIER (bit 3 = 8u) while sole reader holds shared */
        uint32_t *raw = (uint32_t *)&srw;
        if ((*raw & 0xFFFF0000u) == 0x00010000u) {
            __atomic_or_fetch(raw, 8u, __ATOMIC_RELAXED);
            BOOLEAN conv = pRtlTryConvertSRW(&srw);
            CHECK(conv == TRUE, "convert with SRW_WBARRIER failed");
            if (conv) {
                CHECK((*raw & 8u) == 0, "SRW_WBARRIER still set after convert: raw=%#x", *raw);
                ReleaseSRWLockExclusive(&srw);
                CHECK(*raw == 0, "SRWLOCK non-zero after release: raw=%#x", *raw);
                BOOLEAN sh = TryAcquireSRWLockShared(&srw);
                CHECK(sh == TRUE, "TryAcquireSRWLockShared failed after release (raw=%#x)", *raw);
                if (sh) ReleaseSRWLockShared(&srw);
            }
        } else {
            ReleaseSRWLockShared(&srw);
        }
    }

    /* 2. Concurrent stress: sole reader converts while exclusive writer contends */
    {
        SRWLOCK srw = SRWLOCK_INIT;
        srw_writer_ctx ctx = { &srw, CreateEventW(NULL, FALSE, FALSE, NULL),
                               CreateEventW(NULL, FALSE, FALSE, NULL), 0, 0 };
        HANDLE th = CreateThread(NULL, 0, srw_contend_writer, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread srw_contend_writer gle=%lu", (unsigned long)GetLastError());
        if (th) {
            for (int i = 0; i < 64; i++) {
                AcquireSRWLockShared(&srw);
                SetEvent(ctx.go_ev);
                if (pRtlTryConvertSRW(&srw))
                    ReleaseSRWLockExclusive(&srw);
                CHECK(WaitForSingleObject(ctx.done_ev, 2000) == WAIT_OBJECT_0, "writer stalled iter=%d", i);
                BOOLEAN sh = TryAcquireSRWLockShared(&srw);
                CHECK(sh == TRUE, "post-convert TryAcquireSRWLockShared failed iter=%d", i);
                if (sh) ReleaseSRWLockShared(&srw);
            }
            InterlockedExchange(&ctx.stop, 1);
            SetEvent(ctx.go_ev);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        CloseHandle(ctx.go_ev);
        CloseHandle(ctx.done_ev);
    }
}

/* ================================================================== H15E-4 */
typedef struct {
    WCHAR name[128];
    volatile LONG stop;
    volatile LONG bogus_opens;
    volatile LONG nochange_breach;
    int mode; /* 0 = oversized SEC_IMAGE race, 1 = SEC_NO_CHANGE race */
} sec_race_ctx;

static DWORD WINAPI sec_opener_thread(void *arg)
{
    sec_race_ctx *c = (sec_race_ctx *)arg;
    H15_UNICODE_STRING us;
    H15_OBJECT_ATTRIBUTES oa;
    init_oa(&oa, &us, c->name);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = NULL;
        NTSTATUS st = pNtOpenSection(&h, SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_QUERY, &oa);
        if (st == 0 && h) {
            if (c->mode == 0) {
                InterlockedIncrement(&c->bogus_opens);
            } else {
                void *base = NULL;
                SIZE_T vsz = 0;
                NTSTATUS mst = pNtMapViewOfSection(h, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
                if (mst == 0 && base) {
                    DWORD oldp = 0;
                    if (VirtualProtect(base, 4096, PAGE_READONLY, &oldp))
                        InterlockedIncrement(&c->nochange_breach);
                    pNtUnmapViewOfSection(GetCurrentProcess(), base);
                }
            }
            CloseHandle(h);
        }
    }
    return 0;
}

static void test_h15e4_create_section_pub(void)
{
    WCHAR exe_path[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0, "GetModuleFileNameW");
    HANDLE f = CreateFileW(exe_path, GENERIC_READ | GENERIC_EXECUTE,
                           FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open self exe gle=%lu", (unsigned long)GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    DWORD pid = GetCurrentProcessId();

    /* 1. Oversized named SEC_IMAGE must return STATUS_SECTION_TOO_BIG and NEVER publish name */
    {
        sec_race_ctx rc;
        memset(&rc, 0, sizeof rc);
        swprintf(rc.name, 128, L"\\BaseNamedObjects\\TitaniaH15E4ImgBig_%lu", (unsigned long)pid);
        rc.mode = 0;
        HANDLE th = CreateThread(NULL, 0, sec_opener_thread, &rc, 0, NULL);
        CHECK(th != NULL, "CreateThread sec_opener_thread");
        H15_UNICODE_STRING us;
        H15_OBJECT_ATTRIBUTES oa;
        init_oa(&oa, &us, rc.name);
        LARGE_INTEGER huge;
        huge.QuadPart = 512LL << 20; /* way larger than test exe image */
        for (int i = 0; i < 80; i++) {
            HANDLE h = NULL;
            NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &huge, PAGE_READONLY,
                                           SEC_IMAGE | 0x00400000u /* SEC_NO_CHANGE */, f);
            CHECK(st == (NTSTATUS)0xC0000040 && !h, "oversized SEC_IMAGE st=%#lx h=%p", (unsigned long)st, h);
            if (h) CloseHandle(h);
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(rc.bogus_opens == 0, "concurrent NtOpenSection pinned rejected SEC_IMAGE (%ld times)",
              (long)rc.bogus_opens);
    }

    /* 2. Named SEC_IMAGE with smaller MaximumSize + SEC_NO_CHANGE: size & SEC_NO_CHANGE visible at creation */
    {
        WCHAR name[128];
        swprintf(name, 128, L"\\BaseNamedObjects\\TitaniaH15E4ImgSmall_%lu", (unsigned long)pid);
        H15_UNICODE_STRING us;
        H15_OBJECT_ATTRIBUTES oa;
        init_oa(&oa, &us, name);
        LARGE_INTEGER req;
        req.QuadPart = 0x2000;
        HANDLE h = NULL;
        NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &req, PAGE_READONLY,
                                       SEC_IMAGE | 0x00400000u /* SEC_NO_CHANGE */, f);
        CHECK(st == 0 && h != NULL, "SEC_IMAGE small max st=%#lx", (unsigned long)st);
        if (h) {
            H15_SECTION_BASIC_INFO sbi;
            memset(&sbi, 0, sizeof sbi);
            SIZE_T retlen = 0;
            NTSTATUS qst = pNtQuerySection(h, 0, &sbi, sizeof sbi, &retlen);
            CHECK(qst == 0 && sbi.MaximumSize.QuadPart == 0x2000,
                  "SEC_IMAGE queried size=%#llx qst=%#lx",
                  (unsigned long long)sbi.MaximumSize.QuadPart, (unsigned long)qst);
            CloseHandle(h);
        }
    }

    /* 3. Named data section with SEC_NO_CHANGE: concurrent opener must NEVER bypass SEC_NO_CHANGE */
    {
        sec_race_ctx rc;
        memset(&rc, 0, sizeof rc);
        swprintf(rc.name, 128, L"\\BaseNamedObjects\\TitaniaH15E4NoChg_%lu", (unsigned long)pid);
        rc.mode = 1;
        HANDLE th = CreateThread(NULL, 0, sec_opener_thread, &rc, 0, NULL);
        CHECK(th != NULL, "CreateThread sec_opener_thread mode 1");
        H15_UNICODE_STRING us;
        H15_OBJECT_ATTRIBUTES oa;
        init_oa(&oa, &us, rc.name);
        LARGE_INTEGER sz;
        sz.QuadPart = 0x10000;
        for (int i = 0; i < 60; i++) {
            HANDLE h = NULL;
            NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE,
                                           SEC_COMMIT | 0x00400000u /* SEC_NO_CHANGE */, NULL);
            if (st == 0 && h) {
                void *base = NULL;
                SIZE_T vsz = 0;
                NTSTATUS mst = pNtMapViewOfSection(h, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
                if (mst == 0 && base) {
                    DWORD oldp = 0;
                    CHECK(!VirtualProtect(base, 4096, PAGE_READONLY, &oldp),
                          "SEC_NO_CHANGE allowed VirtualProtect on creator view");
                    pNtUnmapViewOfSection(GetCurrentProcess(), base);
                }
                CloseHandle(h);
            }
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(rc.nochange_breach == 0, "concurrent opener bypassed SEC_NO_CHANGE (%ld times)",
              (long)rc.nochange_breach);
    }

    CloseHandle(f);
}

/* ================================================================== H15E-5 */
static void test_h15e5_map_view_commit_rsec(void)
{
    LARGE_INTEGER sz;
    sz.QuadPart = 0x10000; /* 64 KiB */
    HANDLE sec = NULL;
    NTSTATUS st = pNtCreateSection(&sec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_RESERVE, NULL);
    CHECK(st == 0 && sec != NULL, "NtCreateSection(SEC_RESERVE) st=%#lx", (unsigned long)st);
    if (!sec) return;

    /* 1. CommitSize = 4096 with PAGE_READWRITE | PAGE_GUARD must preserve PAGE_GUARD on committed page */
    {
        void *base = NULL;
        SIZE_T vsz = 0;
        st = pNtMapViewOfSection(sec, GetCurrentProcess(), &base, 0, 0x1000, NULL, &vsz, 2, 0,
                                 PAGE_READWRITE | PAGE_GUARD);
        CHECK(st == 0 && base != NULL, "NtMapViewOfSection(SEC_RESERVE, commit=4K, GUARD) st=%#lx",
              (unsigned long)st);
        if (st == 0 && base) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(base, &mbi, sizeof mbi) == sizeof mbi, "VirtualQuery page 0");
            CHECK(mbi.State == MEM_COMMIT, "page 0 state=%#lx want MEM_COMMIT", (unsigned long)mbi.State);
            CHECK(mbi.Protect == (PAGE_READWRITE | PAGE_GUARD),
                  "page 0 protect=%#lx want PAGE_READWRITE|PAGE_GUARD (%#x)",
                  (unsigned long)mbi.Protect, (unsigned)(PAGE_READWRITE | PAGE_GUARD));
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery((BYTE *)base + 0x1000, &mbi, sizeof mbi) == sizeof mbi, "VirtualQuery page 1");
            CHECK(mbi.State == MEM_RESERVE, "page 1 state=%#lx want MEM_RESERVE", (unsigned long)mbi.State);
            pNtUnmapViewOfSection(GetCurrentProcess(), base);
        }
    }

    /* 2. SEC_RESERVE | SEC_NOCACHE with CommitSize = 4096 preserves PAGE_NOCACHE */
    {
        HANDLE nsec = NULL;
        NTSTATUS nst = pNtCreateSection(&nsec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE,
                                        SEC_RESERVE | SEC_NOCACHE, NULL);
        CHECK(nst == 0 && nsec != NULL, "NtCreateSection(SEC_RESERVE|SEC_NOCACHE) st=%#lx", (unsigned long)nst);
        if (nsec) {
            void *base = NULL;
            SIZE_T vsz = 0;
            nst = pNtMapViewOfSection(nsec, GetCurrentProcess(), &base, 0, 0x1000, NULL, &vsz, 2, 0,
                                      PAGE_READWRITE | PAGE_NOCACHE);
            CHECK(nst == 0 && base != NULL, "NtMapViewOfSection(NOCACHE, commit=4K) st=%#lx", (unsigned long)nst);
            if (nst == 0 && base) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof mbi);
                CHECK(VirtualQuery(base, &mbi, sizeof mbi) == sizeof mbi, "VirtualQuery nocache page 0");
                CHECK(mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_NOCACHE),
                      "nocache page 0 state=%#lx prot=%#lx", (unsigned long)mbi.State, (unsigned long)mbi.Protect);
                pNtUnmapViewOfSection(GetCurrentProcess(), base);
            }
            CloseHandle(nsec);
        }
    }

    /* 3. SEC_RESERVE | SEC_NO_CHANGE with CommitSize = 4096 + PAGE_GUARD commits guarded page before marking no-change */
    {
        HANDLE ncsec = NULL;
        NTSTATUS nst = pNtCreateSection(&ncsec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE,
                                        SEC_RESERVE | 0x00400000u /* SEC_NO_CHANGE */, NULL);
        CHECK(nst == 0 && ncsec != NULL, "NtCreateSection(SEC_RESERVE|SEC_NO_CHANGE) st=%#lx", (unsigned long)nst);
        if (ncsec) {
            void *base = NULL;
            SIZE_T vsz = 0;
            nst = pNtMapViewOfSection(ncsec, GetCurrentProcess(), &base, 0, 0x1000, NULL, &vsz, 2, 0,
                                      PAGE_READWRITE | PAGE_GUARD);
            CHECK(nst == 0 && base != NULL, "NtMapViewOfSection(SEC_NO_CHANGE, commit=4K, GUARD) st=%#lx",
                  (unsigned long)nst);
            if (nst == 0 && base) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof mbi);
                VirtualQuery(base, &mbi, sizeof mbi);
                CHECK(mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD),
                      "SEC_NO_CHANGE+GUARD page 0 state=%#lx prot=%#lx",
                      (unsigned long)mbi.State, (unsigned long)mbi.Protect);
                DWORD oldp = 0;
                CHECK(!VirtualProtect(base, 0x1000, PAGE_READONLY, &oldp),
                      "SEC_NO_CHANGE view allowed VirtualProtect");
                pNtUnmapViewOfSection(GetCurrentProcess(), base);
            }
            CloseHandle(ncsec);
        }
    }

    /* 4. SEC_RESERVE with CommitSize = 4096 + PAGE_WRITECOPY preserves PAGE_WRITECOPY & CoW isolation */
    {
        HANDLE csec = NULL;
        NTSTATUS cst = pNtCreateSection(&csec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_RESERVE, NULL);
        CHECK(cst == 0 && csec != NULL, "NtCreateSection(SEC_RESERVE CoW) st=%#lx", (unsigned long)cst);
        if (csec) {
            void *cow = NULL, *ro = NULL;
            SIZE_T vsz1 = 0, vsz2 = 0;
            cst = pNtMapViewOfSection(csec, GetCurrentProcess(), &cow, 0, 0x1000, NULL, &vsz1, 2, 0, PAGE_WRITECOPY);
            CHECK(cst == 0 && cow != NULL, "NtMapViewOfSection(SEC_RESERVE, commit=4K, WRITECOPY) st=%#lx",
                  (unsigned long)cst);
            if (cst == 0 && cow) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof mbi);
                VirtualQuery(cow, &mbi, sizeof mbi);
                CHECK(mbi.State == MEM_COMMIT && mbi.Protect == PAGE_WRITECOPY,
                      "CoW page 0 state=%#lx prot=%#lx want MEM_COMMIT+PAGE_WRITECOPY",
                      (unsigned long)mbi.State, (unsigned long)mbi.Protect);
                *(volatile DWORD *)cow = 0xCAFEBABEu;
                NTSTATUS rst = pNtMapViewOfSection(csec, GetCurrentProcess(), &ro, 0, 0, NULL, &vsz2, 2, 0, PAGE_READONLY);
                CHECK(rst == 0 && ro != NULL, "second RO view st=%#lx", (unsigned long)rst);
                if (rst == 0 && ro) {
                    CHECK(*(volatile DWORD *)ro == 0, "CoW write leaked to RO view: %#lx",
                          (unsigned long)*(volatile DWORD *)ro);
                    pNtUnmapViewOfSection(GetCurrentProcess(), ro);
                }
                pNtUnmapViewOfSection(GetCurrentProcess(), cow);
            }
            CloseHandle(csec);
        }
    }

    /* 5. MEM_REPLACE_PLACEHOLDER + SEC_RESERVE + CommitSize = 4096 commits and preserves placeholder on unmap */
    {
        typedef void *(WINAPI *va2_t)(HANDLE, void *, SIZE_T, ULONG, ULONG, void *, ULONG);
        typedef NTSTATUS (WINAPI *unmap_ex_t)(HANDLE, void *, ULONG);
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        va2_t pVA2 = (va2_t)(void *)(kb ? GetProcAddress(kb, "VirtualAlloc2") : NULL);
        unmap_ex_t pUnmapEx = (unmap_ex_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSectionEx");
        CHECK(pVA2 != NULL && pUnmapEx != NULL, "VirtualAlloc2/NtUnmapViewOfSectionEx missing");
        if (pVA2 && pUnmapEx) {
            void *ph = pVA2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE | 0x00040000u /* MEM_RESERVE_PLACEHOLDER */,
                            PAGE_NOACCESS, NULL, 0);
            CHECK(ph != NULL, "VirtualAlloc2(PLACEHOLDER) gle=%lu", (unsigned long)GetLastError());
            if (ph) {
                HANDLE psec = NULL;
                NTSTATUS pst = pNtCreateSection(&psec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_RESERVE, NULL);
                CHECK(pst == 0 && psec != NULL, "NtCreateSection(ph SEC_RESERVE) st=%#lx", (unsigned long)pst);
                if (psec) {
                    void *base = ph;
                    SIZE_T vsz = 0x10000;
                    pst = pNtMapViewOfSection(psec, GetCurrentProcess(), &base, 0, 0x1000, NULL, &vsz, 2,
                                              0x00004000u /* MEM_REPLACE_PLACEHOLDER */, PAGE_READWRITE);
                    CHECK(pst == 0 && base == ph, "NtMapViewOfSection(REPLACE_PLACEHOLDER, commit=4K) st=%#lx",
                          (unsigned long)pst);
                    if (pst == 0 && base == ph) {
                        MEMORY_BASIC_INFORMATION mbi;
                        memset(&mbi, 0, sizeof mbi);
                        VirtualQuery(base, &mbi, sizeof mbi);
                        CHECK(mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
                              "placeholder view page 0 state=%#lx prot=%#lx",
                              (unsigned long)mbi.State, (unsigned long)mbi.Protect);
                        NTSTATUS ust = pUnmapEx(GetCurrentProcess(), base, 2 /* MEM_PRESERVE_PLACEHOLDER */);
                        CHECK(ust == 0, "NtUnmapViewOfSectionEx(MEM_PRESERVE_PLACEHOLDER) st=%#lx", (unsigned long)ust);
                        memset(&mbi, 0, sizeof mbi);
                        VirtualQuery(ph, &mbi, sizeof mbi);
                        CHECK(mbi.State == MEM_RESERVE, "placeholder not restored: state=%#lx", (unsigned long)mbi.State);
                    }
                    CloseHandle(psec);
                }
                VirtualFree(ph, 0, MEM_RELEASE);
            }
        }
    }

    CloseHandle(sec);
}

/* ================================================================== H15E-10 */
#ifdef _WIN64
typedef NTSTATUS (WINAPI *nt_create_file_t)(
    HANDLE *, ACCESS_MASK, void *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
static nt_create_file_t g_orig_nt_create;
static BYTE *g_fn_nt_create;
static BYTE g_saved_nt_create[16];
static size_t g_len_nt_create;
static HMODULE g_self_exe;
static WCHAR g_fib_tmp[MAX_PATH];
static volatile LONG g_fib_mode;
static volatile LONG g_fib_fallback;
static void *volatile g_t1_back;
static void *volatile g_t1_parked;
static void *volatile g_t2_donor;
static HANDLE g_ev_t1_ready, g_ev_t2_done;
static volatile LONG g_fib_stop;

static void check_ntb_unwinds_to_exe(void)
{
    CONTEXT ctx;
    RtlCaptureContext(&ctx);
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    int saw_kb = 0, saw_exe = 0;
    for (int step = 0; step < 8; step++) {
        DWORD64 base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
        if (!rf) break;
        if (base == (DWORD64)kb) saw_kb = 1;
        else if (saw_kb && base == (DWORD64)g_self_exe) { saw_exe = 1; break; }
        void *hd = NULL;
        DWORD64 est = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, rf, &ctx, &hd, &est, NULL);
        if (!ctx.Rip) break;
    }
    if (!saw_exe) InterlockedIncrement(&g_fib_fallback);
}

static NTSTATUS WINAPI h15_hook_nt_create(
    HANDLE *fh, ACCESS_MASK acc, void *oa, void *iosb, LARGE_INTEGER *alloc,
    ULONG attr, ULONG share, ULONG disp, ULONG opts, void *ea, ULONG ealen)
{
    LONG m = g_fib_mode;
    if (m == 1) {
        g_fib_mode = 0;
        SwitchToFiber(g_t1_back);
    } else if (m == 2) {
        check_ntb_unwinds_to_exe();
    }
    return g_orig_nt_create(fh, acc, oa, iosb, alloc, attr, share, disp, opts, ea, ealen);
}

static size_t x64_head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

static void x64_put_jmp(BYTE *at, const void *to)
{
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
}

static int install_nt_create_hook(BYTE **out_page)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = (BYTE *)VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!page) return 0;
    BYTE *fn = (BYTE *)GetProcAddress(nt, "NtCreateFile");
    if (!fn) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    size_t len = x64_head_len(fn, 6);
    if (!len) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    BYTE *tramp = page, *relay = page + 32;
    memcpy(tramp, fn, len);
    x64_put_jmp(tramp + len, fn + len);
    x64_put_jmp(relay, (const void *)h15_hook_nt_create);
    int64_t rel = (int64_t)(uintptr_t)relay - (int64_t)((uintptr_t)fn + 6);
    if (rel < INT32_MIN || rel > INT32_MAX) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    int32_t r32 = (int32_t)rel;
    DWORD old = 0, tmp = 0;
    if (!VirtualProtect(fn, len, PAGE_EXECUTE_READWRITE, &old)) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    memcpy(g_saved_nt_create, fn, len);
    BYTE patch[16];
    memset(patch, 0x90, sizeof patch);
    patch[1] = 0xE9;
    memcpy(patch + 2, &r32, 4);
    memcpy(fn, patch, len);
    VirtualProtect(fn, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), fn, len);
    g_fn_nt_create = fn;
    g_len_nt_create = len;
    g_orig_nt_create = (nt_create_file_t)(void *)tramp;
    *out_page = page;
    return 1;
}

static void uninstall_nt_create_hook(BYTE *page)
{
    DWORD old = 0, tmp = 0;
    if (g_fn_nt_create && g_len_nt_create &&
        VirtualProtect(g_fn_nt_create, g_len_nt_create, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(g_fn_nt_create, g_saved_nt_create, g_len_nt_create);
        VirtualProtect(g_fn_nt_create, g_len_nt_create, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), g_fn_nt_create, g_len_nt_create);
    }
    if (page) VirtualFree(page, 0, MEM_RELEASE);
}

static void WINAPI h15_ntb_park_fiber(void *arg)
{
    (void)arg;
    HANDLE h = CreateFileW(g_fib_tmp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    SwitchToFiber(g_t1_back);
}

static void *volatile g_t2_home;
static void WINAPI h15_donor_fiber(void *arg)
{
    (void)arg;
    /* Initially runs on T2, yields back to T2 so owner_serial == T2 */
    SwitchToFiber(g_t2_home);
    /* Resumed on T1 (cross-thread resume: resumed->serial != owner_serial)! */
    g_fib_mode = 2;
    HANDLE h = CreateFileW(g_fib_tmp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    g_fib_mode = 0;
    SwitchToFiber(g_t1_back);
}

static DWORD WINAPI h15_fiber_helper(void *arg)
{
    (void)arg;
    void *home = ConvertThreadToFiber(NULL);
    g_t2_home = home;
    while (!InterlockedCompareExchange(&g_fib_stop, 0, 0)) {
        WaitForSingleObject(g_ev_t1_ready, 2000);
        if (InterlockedCompareExchange(&g_fib_stop, 0, 0)) break;
        /* Delete T1's parked fiber (queues cross_parks for T1) and prepare a fresh donor owned by T2 */
        void *p = g_t1_parked;
        g_t1_parked = NULL;
        if (p) DeleteFiber(p);
        void *d = CreateFiber(0, h15_donor_fiber, NULL);
        SwitchToFiber(d);
        g_t2_donor = d;
        SetEvent(g_ev_t2_done);
    }
    ConvertFiberToThread();
    return 0;
}

static void test_h15e10_x64_cross_thread_reclaim(void)
{
    WCHAR tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(g_fib_tmp, MAX_PATH, L"%sh15e10_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(g_fib_tmp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create h15e10 temp file");
    if (hf == INVALID_HANDLE_VALUE) return;
    CloseHandle(hf);

    BYTE *page = NULL;
    CHECK(install_nt_create_hook(&page), "install_nt_create_hook");
    if (!page) { DeleteFileW(g_fib_tmp); return; }

    g_self_exe = GetModuleHandleW(NULL);
    g_fib_fallback = 0;
    g_fib_stop = 0;
    g_ev_t1_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_t2_done = CreateEventW(NULL, FALSE, FALSE, NULL);

    void *t1_home = ConvertThreadToFiber(NULL);
    CHECK(t1_home != NULL, "ConvertThreadToFiber");
    g_t1_back = t1_home;

    HANDLE th = CreateThread(NULL, 0, h15_fiber_helper, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread h15_fiber_helper");
    if (th) {
        for (int i = 0; i < 350; i++) {
            void *pf = CreateFiber(0, h15_ntb_park_fiber, NULL);
            CHECK(pf != NULL, "CreateFiber iter=%d", i);
            if (!pf) break;
            g_fib_mode = 1;
            SwitchToFiber(pf); /* parks pf on T1's NTB stack and returns to t1_home */
            g_t1_parked = pf;
            SetEvent(g_ev_t1_ready);
            CHECK(WaitForSingleObject(g_ev_t2_done, 2000) == WAIT_OBJECT_0, "helper timeout iter=%d", i);
            void *donor = g_t2_donor;
            g_t2_donor = NULL;
            if (donor) {
                /* Resumes donor on T1 (cross-thread resume!) which checks NTB stack health */
                SwitchToFiber(donor);
                DeleteFiber(donor);
            }
        }
        InterlockedExchange(&g_fib_stop, 1);
        SetEvent(g_ev_t1_ready);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    CHECK(g_fib_fallback == 0, "x64 cross-thread fiber reclaim missed (NTB fallback=%ld)",
          (long)g_fib_fallback);
    ConvertFiberToThread();
    CloseHandle(g_ev_t1_ready);
    CloseHandle(g_ev_t2_done);
    uninstall_nt_create_hook(page);
    DeleteFileW(g_fib_tmp);
}
#endif

/* ================================================================== H15E-11 */
typedef struct {
    WCHAR name[128];
    HANDLE ready_ev;
} mtx_owner_ctx;

static DWORD WINAPI mtx_creator_thread(void *arg)
{
    mtx_owner_ctx *c = (mtx_owner_ctx *)arg;
    HANDLE h = CreateMutexW(NULL, TRUE, c->name);
    SetEvent(c->ready_ev);
    if (h) {
        Sleep(5000);
        CloseHandle(h);
    }
    return 0;
}

static DWORD WINAPI mtx_creator_loop_thread(void *arg)
{
    WCHAR *base_name = (WCHAR *)arg;
    for (int i = 0; i < 2000; i++) {
        WCHAR nm[128];
        swprintf(nm, 128, L"%ls_%d", base_name, i & 7);
        HANDLE h = CreateMutexW(NULL, TRUE, nm);
        if (h) {
            ReleaseMutex(h);
            CloseHandle(h);
        }
    }
    return 0;
}

static void test_h15e11_create_mutex_own_link(void)
{
    DWORD pid = GetCurrentProcessId();

    /* 1. Basic CreateMutexW(owned=TRUE) + TerminateThread -> waiter gets WAIT_ABANDONED */
    {
        mtx_owner_ctx ctx;
        swprintf(ctx.name, 128, L"TitaniaH15E11Basic_%lu", (unsigned long)pid);
        ctx.ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, mtx_creator_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread mtx_creator_thread");
        if (th) {
            CHECK(WaitForSingleObject(ctx.ready_ev, 2000) == WAIT_OBJECT_0, "mtx ready timeout");
            HANDLE hOpen = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, ctx.name);
            CHECK(hOpen != NULL, "OpenMutexW gle=%lu", (unsigned long)GetLastError());
            CHECK(TerminateThread(th, 1), "TerminateThread gle=%lu", (unsigned long)GetLastError());
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            if (hOpen) {
                DWORD w = WaitForSingleObject(hOpen, 2000);
                CHECK(w == WAIT_ABANDONED, "WaitForSingleObject after TerminateThread=%#lx want WAIT_ABANDONED",
                      (unsigned long)w);
                if (w == WAIT_ABANDONED || w == WAIT_OBJECT_0) ReleaseMutex(hOpen);
                CloseHandle(hOpen);
            }
        }
        CloseHandle(ctx.ready_ev);
    }

    /* 2. Race: terminate creator mid-CreateMutexW(owned=TRUE) loop; no opened mutex may ever deadlock */
    {
        for (int round = 0; round < 16; round++) {
            WCHAR base[96];
            swprintf(base, 96, L"TitaniaH15E11R%lu_%d", (unsigned long)pid, round);
            HANDLE th = CreateThread(NULL, 0, mtx_creator_loop_thread, base, 0, NULL);
            if (!th) break;
            /* Open any active mutexes while creator is running, then terminate it mid-loop */
            HANDLE opened[8] = { 0 };
            for (int k = 0; k < 8; k++) {
                WCHAR nm[128];
                swprintf(nm, 128, L"%ls_%d", base, k);
                opened[k] = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, nm);
            }
            TerminateThread(th, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            int dead = 0;
            for (int k = 0; k < 8; k++) {
                if (!opened[k]) continue;
                DWORD w = WaitForSingleObject(opened[k], 150);
                if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) dead++;
                CHECK(w == WAIT_OBJECT_0 || w == WAIT_ABANDONED,
                      "mutex %d deadlocked after TerminateThread round=%d w=%#lx", k, round, (unsigned long)w);
                if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) ReleaseMutex(opened[k]);
                CloseHandle(opened[k]);
            }
            if (dead) break;
        }
    }
}

/* ================================================================== H15E-12 */
static void test_h15e12_awe_ext_params(void)
{
    CHECK(pNtAllocateUserPhysicalPagesEx != NULL, "NtAllocateUserPhysicalPagesEx missing");
    if (!pNtAllocateUserPhysicalPagesEx) return;

    /* 1. Misaligned MEM_EXTENDED_PARAMETER array (not 8-byte aligned) -> STATUS_DATATYPE_MISALIGNMENT */
    {
        __attribute__((aligned(16))) BYTE raw[64];
        memset(raw, 0, sizeof raw);
        H15_EXT_PARAM ep;
        memset(&ep, 0, sizeof ep);
        ep.Type = 2; /* MemExtendedParameterNumaNode */
        ep.ULong = 0;
        memcpy(raw + 4, &ep, sizeof ep);
        ULONG_PTR n = 0;
        NTSTATUS st = pNtAllocateUserPhysicalPagesEx(GetCurrentProcess(), &n, NULL,
                                                     (const H15_EXT_PARAM *)(raw + 4), 1);
        CHECK(st == (NTSTATUS)0x80000002,
              "misaligned params st=%#lx want STATUS_DATATYPE_MISALIGNMENT (0x80000002)", (unsigned long)st);
    }

    /* 2. Reserved upper bits set in ep.Type (e.g. 0x102) -> STATUS_INVALID_PARAMETER */
    {
        H15_EXT_PARAM ep;
        memset(&ep, 0, sizeof ep);
        ep.Type = 0x102ULL; /* MemExtendedParameterNumaNode | reserved bit 8 */
        ep.ULong = 0;
        ULONG_PTR n = 0;
        NTSTATUS st = pNtAllocateUserPhysicalPagesEx(GetCurrentProcess(), &n, NULL, &ep, 1);
        CHECK(st == (NTSTATUS)0xC000000D,
              "ep.Type upper bits st=%#lx want STATUS_INVALID_PARAMETER (0xC000000D)", (unsigned long)st);
    }

    /* 3. param_count == 0 with misaligned non-NULL params must not fail alignment */
    {
        __attribute__((aligned(16))) BYTE raw[32];
        ULONG_PTR n = 0;
        NTSTATUS st = pNtAllocateUserPhysicalPagesEx(GetCurrentProcess(), &n, NULL,
                                                     (const H15_EXT_PARAM *)(raw + 4), 0);
        CHECK(st != (NTSTATUS)0x80000002, "param_count=0 checked misaligned params: st=%#lx", (unsigned long)st);
    }
}

/* ================================================================== H15E-13 */
static int enable_priv(const WCHAR *name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return 0;
    LUID luid;
    int ok = 0;
    if (LookupPrivilegeValueW(NULL, name, &luid)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

typedef struct {
    volatile LONG stop;
    volatile LONG ready;
} handle_churn_ctx;

static DWORD WINAPI handle_churn_thread(void *arg)
{
    handle_churn_ctx *c = (handle_churn_ctx *)arg;
    HANDLE hs[160];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        for (int i = 0; i < 160; i++) hs[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        InterlockedExchange(&c->ready, 1);
        for (int i = 0; i < 160; i++) if (hs[i]) CloseHandle(hs[i]);
    }
    return 0;
}

static void test_h15e13_unload_key_handle_enum(void)
{
    if (!enable_priv(L"SeRestorePrivilege") || !enable_priv(L"SeBackupPrivilege")) {
        CHECK(0, "failed to enable SeRestorePrivilege/SeBackupPrivilege");
        return;
    }
    DWORD pid = GetCurrentProcessId();
    WCHAR src_sub[128], load_sub[128], tmpdir[MAX_PATH], hiv_path[MAX_PATH];
    swprintf(src_sub, 128, L"Software\\TitaniaH15E13Src_%lu", (unsigned long)pid);
    swprintf(load_sub, 128, L"TitaniaH15E13Load_%lu", (unsigned long)pid);
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(hiv_path, MAX_PATH, L"%sh15e13_%lu.hiv", tmpdir, (unsigned long)pid);
    DeleteFileW(hiv_path);

    HKEY hsrc = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, src_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsrc, NULL);
    CHECK(r == ERROR_SUCCESS, "RegCreateKeyExW src r=%ld", (long)r);
    if (r != ERROR_SUCCESS) return;
    DWORD val = 0x1234;
    RegSetValueExW(hsrc, L"V", 0, REG_DWORD, (const BYTE *)&val, sizeof val);
    r = RegSaveKeyW(hsrc, hiv_path, NULL);
    RegCloseKey(hsrc);
    RegDeleteKeyW(HKEY_CURRENT_USER, src_sub);
    CHECK(r == ERROR_SUCCESS, "RegSaveKeyW r=%ld", (long)r);
    if (r != ERROR_SUCCESS) { DeleteFileW(hiv_path); return; }

    r = RegLoadKeyW(HKEY_USERS, load_sub, hiv_path);
    CHECK(r == ERROR_SUCCESS, "RegLoadKeyW r=%ld", (long)r);
    if (r == ERROR_SUCCESS) {
        /* Place open hive key handle at a high handle slot (> 160) so handle-table truncation misses it */
        HANDLE pad[180];
        for (int i = 0; i < 180; i++) pad[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        HKEY hopen = NULL;
        r = RegOpenKeyExW(HKEY_USERS, load_sub, 0, KEY_READ, &hopen);
        CHECK(r == ERROR_SUCCESS && hopen != NULL, "RegOpenKeyExW loaded hive r=%ld", (long)r);
        for (int i = 0; i < 180; i++) if (pad[i]) CloseHandle(pad[i]);

        if (hopen) {
            handle_churn_ctx hc = { 0, 0 };
            HANDLE th = CreateThread(NULL, 0, handle_churn_thread, &hc, 0, NULL);
            CHECK(th != NULL, "CreateThread handle_churn_thread");
            int wrong_unloads = 0;
            for (int i = 0; i < 60; i++) {
                LONG ur = RegUnLoadKeyW(HKEY_USERS, load_sub);
                if (ur == ERROR_SUCCESS) {
                    wrong_unloads++;
                    break;
                }
                CHECK(ur == ERROR_ACCESS_DENIED, "RegUnLoadKeyW with live handle ur=%ld", (long)ur);
            }
            InterlockedExchange(&hc.stop, 1);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            CHECK(wrong_unloads == 0, "RegUnLoadKeyW truncated handle scan and unloaded hive with open key");
            RegCloseKey(hopen);
            if (!wrong_unloads) {
                LONG ur = RegUnLoadKeyW(HKEY_USERS, load_sub);
                CHECK(ur == ERROR_SUCCESS, "final RegUnLoadKeyW after close ur=%ld", (long)ur);
            }
        } else {
            RegUnLoadKeyW(HKEY_USERS, load_sub);
        }
    }
    DeleteFileW(hiv_path);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pNtCreateSection = (nt_create_section_t)(void *)GetProcAddress(nt, "NtCreateSection");
    pNtOpenSection = (nt_open_section_t)(void *)GetProcAddress(nt, "NtOpenSection");
    pNtQuerySection = (nt_query_section_t)(void *)GetProcAddress(nt, "NtQuerySection");
    pNtMapViewOfSection = (nt_map_view_t)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    pNtUnmapViewOfSection = (nt_unmap_view_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    pNtAllocateUserPhysicalPagesEx = (nt_alloc_awe_ex_t)(void *)GetProcAddress(nt, "NtAllocateUserPhysicalPagesEx");
    pRtlTryConvertSRW = (rtl_try_conv_srw_t)(void *)GetProcAddress(nt, "RtlTryConvertSRWLockSharedToExclusiveOrRelease");
    pDiscardVirtualMemory = (discard_vm_t)(void *)GetProcAddress(k32, "DiscardVirtualMemory");
    if (!pDiscardVirtualMemory && kb)
        pDiscardVirtualMemory = (discard_vm_t)(void *)GetProcAddress(kb, "DiscardVirtualMemory");

    test_h15e1_discard_write_watch();
    test_h15e2_srw_convert_wbarrier();
    test_h15e4_create_section_pub();
    test_h15e5_map_view_commit_rsec();
#ifdef _WIN64
    test_h15e10_x64_cross_thread_reclaim();
#endif
    test_h15e11_create_mutex_own_link();
    test_h15e12_awe_ext_params();
    test_h15e13_unload_key_handle_enum();

    if (g_fails) {
        printf("TEST_H15E_VM_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H15E_VM_1440 OK\n");
    return 0;
}
