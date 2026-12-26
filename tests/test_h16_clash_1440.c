/*
 * Regression test for H16S-FRAME8K stack-clash guard-page probing
 * (-fstack-clash-protection --param=stack-clash-protection-probe-interval=11).
 *
 * Tests 4 real unshrunk >= 8 KiB Win32/COM APIs inside 4 KiB-committed fibers
 * (CreateFiberEx(4096, 262144, ...)) with a VEH guard check:
 *   1. shcore!IStream_Copy      (~16.7 KiB x64 ms_abi XMM6-15 save / ~16.5 KiB i386)
 *   2. kernel32!GetFileAttributesW -> tt_win_to_unix_ex (~13.6 KiB x64 / ~13.6 KiB i386)
 *   3. oleaut32!LoadTypeLib     -> tt_load_typelib (~13.1 KiB x64 / ~12.5 KiB i386)
 *   4. kernel32!GetTempPathW    (~8.3 KiB x64 ms_abi XMM6-15 save / ~8.2 KiB i386 + callee)
 *
 * Part A (tight 4 KiB-committed fiber):
 *   Steps RSP down near StackLimit (without crossing it) and invokes each API; verifies
 *   clean stack growth (StackLimit advances), valid Win32/COM result, and 0 VEH faults.
 *
 * Part B (single-page PAGE_GUARD skip detection):
 *   Pre-commits 48 KiB on the fiber stack, arms a single 4 KiB PAGE_GUARD at page P
 *   immediately below the current RSP page (with committed PAGE_READWRITE below P), then
 *   invokes each API. Without <= 2 KiB probing, unprobed >= 8 KiB frames jump straight
 *   past P into the PAGE_READWRITE pages below it, leaving P's PAGE_GUARD unconsumed
 *   (and failing to advance StackLimit). With probe-interval=11, every >= 4 KiB frame
 *   probes in 2 KiB steps descending, touching P and consuming its PAGE_GUARD cleanly.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NI __attribute__((noinline))
#define LIMIT ((ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit)

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_veh_hits = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK clash_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == STATUS_GUARD_PAGE_VIOLATION || c == STATUS_ACCESS_VIOLATION || c == STATUS_STACK_OVERFLOW) {
        InterlockedIncrement(&g_veh_hits);
        g_veh_code = c;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD prot_of(ULONG_PTR addr)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((void *)addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT)
        return 0;
    return mbi.Protect;
}

typedef HRESULT (WINAPI *PFN_IStream_Copy)(IStream *pstmFrom, IStream *pstmTo, DWORD cb);

static void *g_main_fiber = NULL;
static PFN_IStream_Copy g_pfn_IStream_Copy = NULL;

typedef struct FiberCase {
    const char *name;
    void (*fn)(void);
    int mode; /* 0 = tight 4 KiB fiber, 1 = single PAGE_GUARD skip check */
    ULONG_PTR limit_before;
    ULONG_PTR limit_after;
    ULONG_PTR guard_page;
    DWORD prot_after;
    int ran;
    int setup_ok;
} FiberCase;

static NI int grow_pages(int pages)
{
    volatile BYTE buf[3600];
    buf[0] = (BYTE)pages;
    buf[sizeof(buf) - 1] = (BYTE)pages;
    if (pages > 0)
        return grow_pages(pages - 1) + buf[0];
    return buf[sizeof(buf) - 1];
}

/*
 * Part A: step down within the already-committed 4 KiB page in 256-byte increments
 * until RSP sits <= 768 bytes above StackLimit (without crossing StackLimit), then call fn().
 */
static NI int step_to_limit_and_call(FiberCase *fc, ULONG_PTR target_limit)
{
    volatile BYTE pad[256];
    pad[0] = (BYTE)(target_limit & 0xFF);
    ULONG_PTR sp = (ULONG_PTR)pad;
    if (sp > target_limit + 768)
        return step_to_limit_and_call(fc, target_limit) + pad[0];
    fc->limit_before = LIMIT;
    fc->setup_ok = (fc->limit_before == target_limit && sp >= target_limit && sp <= target_limit + 768);
    fc->fn();
    fc->limit_after = LIMIT;
    fc->ran = 1;
    return pad[0];
}

/*
 * Part B: step RSP close to the bottom of the page right above an already-armed
 * single 4 KiB PAGE_GUARD (<= 768 B above guard_page + 0x1000) without making any
 * other API calls, then invoke fn() directly.
 */
static NI int call_above_armed_guard(FiberCase *fc, ULONG_PTR guard_page)
{
    volatile BYTE pad[256];
    pad[0] = (BYTE)(guard_page & 0xFF);
    ULONG_PTR sp = (ULONG_PTR)pad;
    ULONG_PTR guard_top = guard_page + 0x1000;
    if (sp > guard_top + 768)
        return call_above_armed_guard(fc, guard_page) + pad[0];
    fc->limit_before = LIMIT;
    fc->setup_ok = (fc->setup_ok && sp >= guard_top && sp <= guard_top + 768);
    fc->fn();
    fc->limit_after = LIMIT;
    fc->ran = 1;
    return pad[0];
}

static void WINAPI fiber_entry(void *param)
{
    FiberCase *fc = (FiberCase *)param;
    if (fc->mode == 0) {
        ULONG_PTR initial_limit = LIMIT;
        step_to_limit_and_call(fc, initial_limit);
    } else {
        volatile BYTE anchor = 0;
        grow_pages(20); /* pre-commit >= 70 KiB below anchor */
        ULONG_PTR cur_page = (ULONG_PTR)&anchor & ~(ULONG_PTR)0xFFF;
        /* Arm PAGE_GUARD 4 pages (16 KiB) below anchor so VirtualProtect/VirtualQuery never touch it. */
        ULONG_PTR guard_page = cur_page - 0x4000;
        DWORD old = 0;
        BOOL vp_ok = VirtualProtect((void *)guard_page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        fc->guard_page = guard_page;
        fc->setup_ok = (vp_ok && old == PAGE_READWRITE &&
                        prot_of(guard_page) == (PAGE_READWRITE | PAGE_GUARD) &&
                        prot_of(guard_page - 0x1000) == PAGE_READWRITE &&
                        prot_of(guard_page - 0x2000) == PAGE_READWRITE &&
                        prot_of(guard_page - 0x3000) == PAGE_READWRITE);
        call_above_armed_guard(fc, guard_page);
        fc->prot_after = prot_of(guard_page);
    }
    SwitchToFiber(g_main_fiber);
}

static void run_case(const char *name, void (*fn)(void), int mode)
{
    FiberCase fc;
    memset(&fc, 0, sizeof(fc));
    fc.name = name;
    fc.fn = fn;
    fc.mode = mode;

    LONG veh_before = g_veh_hits;
    void *fib = CreateFiberEx(4096, 262144, 0, fiber_entry, &fc);
    CHECK(fib != NULL, "%s (mode %d): CreateFiberEx failed (%lu)", name, mode, GetLastError());
    if (!fib) return;

    SwitchToFiber(fib);
    DeleteFiber(fib);

    CHECK(fc.ran == 1, "%s (mode %d): fiber did not complete", name, mode);
    CHECK(fc.setup_ok == 1, "%s (mode %d): setup failed (limit_before=%p guard=%p)",
          name, mode, (void *)fc.limit_before, (void *)fc.guard_page);
    if (mode == 0) {
        CHECK(fc.limit_after < fc.limit_before,
              "%s (tight): fiber StackLimit did not grow (%p -> %p)",
              name, (void *)fc.limit_before, (void *)fc.limit_after);
    } else {
        CHECK(fc.prot_after == PAGE_READWRITE,
              "%s (guard-skip): PAGE_GUARD at %p was skipped (prot_after=0x%lx, expected PAGE_READWRITE)",
              name, (void *)fc.guard_page, (unsigned long)fc.prot_after);
        CHECK(fc.limit_after <= fc.guard_page,
              "%s (guard-skip): StackLimit did not advance past guard (%p vs %p)",
              name, (void *)fc.limit_after, (void *)fc.guard_page);
    }
    CHECK(g_veh_hits == veh_before,
          "%s (mode %d): unexpected VEH hits (%ld, last code 0x%08lx)",
          name, mode, (long)(g_veh_hits - veh_before), (unsigned long)g_veh_code);
}

static IStream *g_src_stm = NULL;
static IStream *g_dst_stm = NULL;

static void case_istream_copy(void)
{
    LARGE_INTEGER zero = { 0 };
    IStream_Seek(g_src_stm, zero, STREAM_SEEK_SET, NULL);
    IStream_Seek(g_dst_stm, zero, STREAM_SEEK_SET, NULL);
    HRESULT hr = g_pfn_IStream_Copy(g_src_stm, g_dst_stm, 128);
    CHECK(hr == S_OK, "IStream_Copy hr=0x%08lx", (unsigned long)hr);
}

static void case_get_file_attrs(void)
{
    DWORD attr = GetFileAttributesW(L"C:\\windows\\system32");
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0,
          "GetFileAttributesW(C:\\windows\\system32) attr=0x%08lx err=%lu", (unsigned long)attr, GetLastError());
}

static void case_load_typelib(void)
{
    ITypeLib *tlb = NULL;
    HRESULT hr = LoadTypeLib(L"C:\\windows\\system32\\stdole2.tlb", &tlb);
    CHECK(hr == S_OK && tlb != NULL, "LoadTypeLib(stdole2.tlb) hr=0x%08lx tlb=%p", (unsigned long)hr, (void *)tlb);
    if (tlb) ITypeLib_Release(tlb);
}

static void case_get_temp_path(void)
{
    WCHAR buf[MAX_PATH];
    buf[0] = 0;
    DWORD n = GetTempPathW(MAX_PATH, buf);
    CHECK(n > 0 && n < MAX_PATH && buf[0] != 0, "GetTempPathW n=%lu err=%lu", (unsigned long)n, GetLastError());
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    void *veh = AddVectoredExceptionHandler(1, clash_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    HMODULE shcore = LoadLibraryA("shcore.dll");
    CHECK(shcore != NULL, "LoadLibraryA(shcore.dll) failed (%lu)", GetLastError());
    if (shcore)
        g_pfn_IStream_Copy = (PFN_IStream_Copy)(void *)GetProcAddress(shcore, "IStream_Copy");
    CHECK(g_pfn_IStream_Copy != NULL, "GetProcAddress(IStream_Copy) failed");

    static const char payload[128] = "H16S-FRAME8K stack-clash probe payload 0123456789abcdef";
    HRESULT hr1 = CreateStreamOnHGlobal(NULL, TRUE, &g_src_stm);
    HRESULT hr2 = CreateStreamOnHGlobal(NULL, TRUE, &g_dst_stm);
    CHECK(hr1 == S_OK && g_src_stm && hr2 == S_OK && g_dst_stm,
          "CreateStreamOnHGlobal hr1=0x%08lx hr2=0x%08lx", (unsigned long)hr1, (unsigned long)hr2);
    if (g_src_stm) {
        ULONG wr = 0;
        IStream_Write(g_src_stm, payload, sizeof(payload), &wr);
    }

    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber failed (%lu)", GetLastError());

    if (g_main_fiber) {
        for (int mode = 0; mode <= 1; mode++) {
            if ((!only || strcmp(only, "istream") == 0) && g_pfn_IStream_Copy && g_src_stm && g_dst_stm) {
                run_case("IStream_Copy", case_istream_copy, mode);
                char verify[128] = { 0 };
                ULONG rd = 0;
                LARGE_INTEGER zero = { 0 };
                IStream_Seek(g_dst_stm, zero, STREAM_SEEK_SET, NULL);
                IStream_Read(g_dst_stm, verify, sizeof(verify), &rd);
                CHECK(rd == sizeof(payload) && memcmp(verify, payload, sizeof(payload)) == 0,
                      "IStream_Copy (mode %d) payload mismatch (rd=%lu)", mode, (unsigned long)rd);
            }
            if (!only || strcmp(only, "fileattr") == 0)
                run_case("GetFileAttributesW", case_get_file_attrs, mode);
            if (!only || strcmp(only, "typelib") == 0)
                run_case("LoadTypeLib", case_load_typelib, mode);
            if (!only || strcmp(only, "temppath") == 0)
                run_case("GetTempPathW", case_get_temp_path, mode);
        }
        ConvertFiberToThread();
    }

    if (g_src_stm) IStream_Release(g_src_stm);
    if (g_dst_stm) IStream_Release(g_dst_stm);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        printf("TEST_H16_CLASH_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_CLASH_1440 OK\n");
    return 0;
}
