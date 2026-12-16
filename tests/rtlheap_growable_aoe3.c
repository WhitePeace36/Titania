/* RtlCreateHeap(HEAP_GROWABLE, NULL, ReserveSize, CommitSize): ReserveSize is only the first reservation, the heap
 * grows past it (AoE3DE creates its heaps like this at start). Bug: Titania made such a heap fixed at ReserveSize,
 * RtlAllocateHeap returned NULL once it was full and the game wrote through the NULL. Without HEAP_GROWABLE and
 * with a ReserveSize the heap is fixed (what HeapCreate(i, m != 0) asks for): allocations past it fail. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef HANDLE (WINAPI *create_t)(ULONG, void *, SIZE_T, SIZE_T, void *, void *);
typedef void *(WINAPI *alloc_t)(HANDLE, ULONG, SIZE_T);
typedef HANDLE (WINAPI *destroy_t)(HANDLE);

/* allocates n blocks of sz bytes; returns how many succeeded */
static int fill(alloc_t alloc, HANDLE h, int n, SIZE_T sz)
{
    int i;
    for (i = 0; i < n; i++) {
        unsigned char *p = alloc(h, 0, sz);
        if (!p) break;
        p[0] = p[sz - 1] = 0x5a;
    }
    return i;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    create_t create = (create_t)GetProcAddress(nt, "RtlCreateHeap");
    alloc_t alloc = (alloc_t)GetProcAddress(nt, "RtlAllocateHeap");
    destroy_t destroy = (destroy_t)GetProcAddress(nt, "RtlDestroyHeap");
    if (!create || !alloc || !destroy) { printf("FAIL: ntdll heap exports missing\n"); return 1; }

    /* growable, 64 KiB reserve, one page committed: 4 MiB of blocks must fit, plus one block over the reserve */
    HANDLE h = create(HEAP_GROWABLE, NULL, 0x10000, 0x1000, NULL, NULL);
    CHECK(h != NULL, "RtlCreateHeap(HEAP_GROWABLE, 64K reserve)");
    if (h) {
        CHECK(fill(alloc, h, 1024, 4096) == 1024, "growable heap stopped at its ReserveSize");
        CHECK(fill(alloc, h, 1, 0x30000) == 1, "growable heap refused a block larger than its ReserveSize");
        CHECK(destroy(h) == NULL, "RtlDestroyHeap(growable)");
    }

    /* growable with CommitSize > ReserveSize */
    h = create(HEAP_GROWABLE, NULL, 0x1000, 0x8000, NULL, NULL);
    CHECK(h != NULL, "RtlCreateHeap(HEAP_GROWABLE, commit > reserve)");
    if (h) {
        CHECK(fill(alloc, h, 64, 4096) == 64, "growable heap (commit > reserve) did not grow");
        destroy(h);
    }

    /* not growable, 64 KiB reserve: fixed, so 4 MiB cannot fit; NULL (no exception without HEAP_GENERATE_EXCEPTIONS) */
    h = create(0, NULL, 0x10000, 0x1000, NULL, NULL);
    CHECK(h != NULL, "RtlCreateHeap(0, 64K reserve)");
    if (h) {
        int got = fill(alloc, h, 1024, 4096);
        CHECK(got > 0 && got < 1024, "fixed heap: %d of 1024 blocks", got);
        CHECK(alloc(h, 0, 0x30000) == NULL, "fixed heap gave a block larger than itself");
        destroy(h);
    }

    /* HeapCreate with a maximum stays fixed; without one it grows */
    h = HeapCreate(0, 0, 0x10000);
    CHECK(h != NULL, "HeapCreate(0, 0, 64K)");
    if (h) {
        CHECK(HeapAlloc(h, 0, 0x30000) == NULL, "HeapCreate fixed heap gave a block larger than itself");
        HeapDestroy(h);
    }
    h = HeapCreate(0, 0x1000, 0);
    CHECK(h != NULL, "HeapCreate(0, 4K, 0)");
    if (h) {
        CHECK(fill(alloc, h, 1024, 4096) == 1024, "HeapCreate growable heap did not grow");
        HeapDestroy(h);
    }

    if (fails) { printf("RTLHEAP_GROWABLE_AOE3 FAILED (%d)\n", fails); return 1; }
    printf("RTLHEAP_GROWABLE_AOE3 OK\n");
    return 0;
}
