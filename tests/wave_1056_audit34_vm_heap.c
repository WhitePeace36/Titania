/* Wave 1056: Deep Audit #34 (virtual memory, write watch, heap) regression tests:
 *   - VirtualAlloc2(MEM_REPLACE_PLACEHOLDER | MEM_COMMIT | MEM_WRITE_WATCH): the committed pages are watched (bug: the
 *     userfaultfd watch was registered on the placeholder's mapping, which the commit then replaced: no write was
 *     ever reported)
 *   - MEM_PHYSICAL takes MEM_RESERVE and no other values: MEM_WRITE_WATCH fails with ERROR_INVALID_PARAMETER, also
 *     for allocations placed by NtAllocateVirtualMemory's zero_bits or VirtualAlloc2's address requirements (bug: that
 *     path checked no type: MEM_PHYSICAL with MEM_WRITE_WATCH or MEM_COMMIT succeeded, MEM_LARGE_PAGES without
 *     SeLockMemoryPrivilege too)
 *   - a heap block's user value (RtlSetUserValueHeap) goes with the block when LocalFree/GlobalFree frees it and
 *     moves with it when LocalReAlloc moves it (bug: only HeapFree/HeapReAlloc did; the next block at the address
 *     inherited the value)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

#ifndef MEM_RESERVE_PLACEHOLDER
#define MEM_RESERVE_PLACEHOLDER 0x00040000
#endif
#ifndef MEM_REPLACE_PLACEHOLDER
#define MEM_REPLACE_PLACEHOLDER 0x00004000
#endif
#ifndef MEM_PHYSICAL
#define MEM_PHYSICAL 0x00400000
#endif
#ifndef HEAP_SETTABLE_USER_VALUE
#define HEAP_SETTABLE_USER_VALUE 0x00000100
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef void *(WINAPI *va2_t)(HANDLE, void *, SIZE_T, ULONG, ULONG, void *, ULONG);

static void test_placeholder_write_watch(void)
{
    va2_t va2 = (va2_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "VirtualAlloc2");
    CHECK(va2 != NULL, "VirtualAlloc2");
    if (!va2) return;
    BYTE *ph = va2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
    CHECK(ph != NULL, "placeholder");
    if (!ph) return;
    BYTE *m = va2(GetCurrentProcess(), ph, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER | MEM_WRITE_WATCH, PAGE_READWRITE, NULL, 0);
    if (!m) {
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "replace with MEM_WRITE_WATCH");
        printf("write watch: not supported by this kernel\n");
        VirtualFree(ph, 0, MEM_RELEASE);
        return;
    }
    CHECK(m == ph, "replaced at %p, got %p", ph, m);
    void *addrs[16];
    ULONG_PTR n = 16;
    ULONG gran = 0;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 0 && gran == 0x1000, "nothing written yet: n %lu", (unsigned long)n);
    m[0x2000] = 1; m[0x9123] = 2;
    n = 16;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, m, 0x10000, addrs, &n, &gran) == 0 && n == 2 &&
          addrs[0] == m + 0x2000 && addrs[1] == m + 0x9000, "the commit's writes are watched: n %lu", (unsigned long)n);
    n = 16;
    CHECK(GetWriteWatch(0, m, 0x10000, addrs, &n, &gran) == 0 && n == 0, "reset: n %lu", (unsigned long)n);
    CHECK(VirtualFree(m, 0, MEM_RELEASE), "release");
}

static void test_physical_write_watch(void)
{
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_PHYSICAL | MEM_WRITE_WATCH, PAGE_READWRITE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "MEM_PHYSICAL | MEM_WRITE_WATCH");
    void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(p != NULL, "MEM_PHYSICAL alone");
    if (p) CHECK(VirtualFree(p, 0, MEM_RELEASE), "release");
}

typedef LONG (WINAPI *ntalloc_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef struct { void *lowest, *highest; SIZE_T alignment; } addr_req_t;              /* MEM_ADDRESS_REQUIREMENTS */
typedef struct { DWORD64 type; union { DWORD64 u64; void *ptr; } v; } ext_param_t;     /* MEM_EXTENDED_PARAMETER */
_Static_assert(sizeof(ext_param_t) == 16, "MEM_EXTENDED_PARAMETER");

/* allocations placed inside limits take the same type checks as VirtualAlloc */
static void test_physical_constrained(void)
{
    ntalloc_t nt_alloc = (ntalloc_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAllocateVirtualMemory");
    va2_t va2 = (va2_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "VirtualAlloc2");
    CHECK(nt_alloc && va2, "NtAllocateVirtualMemory, VirtualAlloc2");
    if (!nt_alloc || !va2) return;
    void *b = NULL; SIZE_T sz = 0x10000;
    LONG st = nt_alloc(GetCurrentProcess(), &b, 1, &sz, MEM_RESERVE | MEM_PHYSICAL | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(st == (LONG)0xC000000D && !b, "zero_bits 1, MEM_PHYSICAL | MEM_WRITE_WATCH: 0x%lx", (unsigned long)st);
    b = NULL; sz = 0x10000;
    st = nt_alloc(GetCurrentProcess(), &b, 1, &sz, MEM_RESERVE | MEM_COMMIT | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(st == (LONG)0xC000000D && !b, "zero_bits 1, MEM_PHYSICAL | MEM_COMMIT: 0x%lx", (unsigned long)st);
    b = NULL; sz = 0x200000;
    st = nt_alloc(GetCurrentProcess(), &b, 1, &sz, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE);
    CHECK(st == (LONG)0xC0000061 && !b, "zero_bits 1, MEM_LARGE_PAGES without the privilege: 0x%lx", (unsigned long)st);
    b = NULL; sz = 0x200000;
    st = nt_alloc(GetCurrentProcess(), &b, 0, &sz, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE);
    CHECK(st == (LONG)0xC0000061 && !b, "MEM_LARGE_PAGES without the privilege: 0x%lx", (unsigned long)st);
    b = NULL; sz = 0x10000;
    st = nt_alloc(GetCurrentProcess(), &b, 1, &sz, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(st == 0 && b && (ULONG_PTR)b + sz - 1 <= 0x7FFFFFFF, "zero_bits 1, MEM_PHYSICAL alone: 0x%lx %p", (unsigned long)st, b);
    if (!st && b) CHECK(VirtualFree(b, 0, MEM_RELEASE), "release");

    addr_req_t req = { NULL, (void *)(ULONG_PTR)0x7FFFFFFF, 0 };
    ext_param_t ep = { 1 /* MemExtendedParameterAddressRequirements */, { 0 } };
    ep.v.ptr = &req;
    SetLastError(0xdeadbeef);
    CHECK(!va2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE | MEM_PHYSICAL | MEM_WRITE_WATCH, PAGE_READWRITE, &ep, 1) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "VirtualAlloc2 requirements, MEM_PHYSICAL | MEM_WRITE_WATCH");
    void *p = va2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE, &ep, 1);
    CHECK(p && (ULONG_PTR)p + 0xFFFF <= 0x7FFFFFFF, "VirtualAlloc2 requirements, MEM_PHYSICAL alone: %p", p);
    if (p) CHECK(VirtualFree(p, 0, MEM_RELEASE), "release");
}

typedef BOOLEAN (WINAPI *set_uv_t)(HANDLE, ULONG, void *, void *);
typedef BOOLEAN (WINAPI *get_ui_t)(HANDLE, ULONG, void *, void **, ULONG *);

static void test_heap_user_value(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    set_uv_t set_uv = (set_uv_t)(void *)GetProcAddress(nt, "RtlSetUserValueHeap");
    get_ui_t get_ui = (get_ui_t)(void *)GetProcAddress(nt, "RtlGetUserInfoHeap");
    CHECK(set_uv && get_ui, "RtlSetUserValueHeap/RtlGetUserInfoHeap");
    if (!set_uv || !get_ui) return;
    HANDLE heap = GetProcessHeap();
    void *const tag = (void *)(uintptr_t)0x5A5A0000;
    void *val = NULL; ULONG fl = 0;

    /* LocalFree drops the value: the next block at that address has none */
    void *p = HeapAlloc(heap, HEAP_SETTABLE_USER_VALUE, 40);
    CHECK(p && set_uv(heap, 0, p, tag), "set the user value");
    CHECK(get_ui(heap, 0, p, &val, &fl) && val == tag, "value set: %p", val);
    CHECK(LocalFree(p) == NULL, "LocalFree");
    void *q = NULL;
    for (int i = 0; i < 64 && q != p; i++) q = HeapAlloc(heap, HEAP_SETTABLE_USER_VALUE, 40);   /* (the rest stay: a few bytes) */
    if (q == p) {
        val = (void *)1;
        CHECK(get_ui(heap, 0, q, &val, &fl) && val == NULL, "a new block at %p inherited %p", q, val);
        HeapFree(heap, 0, q);
    } else printf("heap user value: the address was not reused, reuse check skipped\n");

    /* LocalReAlloc moves the value with the block */
    p = HeapAlloc(heap, HEAP_SETTABLE_USER_VALUE, 40);
    CHECK(p && set_uv(heap, 0, p, tag), "set the user value");
    q = LocalReAlloc(p, 0x40000, LMEM_MOVEABLE);
    CHECK(q != NULL, "LocalReAlloc");
    if (q && q != p) {
        val = NULL;
        CHECK(get_ui(heap, 0, q, &val, &fl) && val == tag, "moved block's value: %p", val);
    }
    if (q) GlobalFree(q);
}

int main(void)
{
    test_placeholder_write_watch();
    test_physical_write_watch();
    test_physical_constrained();
    test_heap_user_value();
    if (g_fail) { printf("WAVE_1056 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1056 OK\n");
    return 0;
}
