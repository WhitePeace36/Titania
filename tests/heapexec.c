/* Executable heaps: HeapCreate(HEAP_CREATE_ENABLE_EXECUTE). Mono's JIT (Unity games) puts the code of
 * dynamic methods (Reflection.Emit, Expression.Compile, Newtonsoft.Json's property accessors) into
 * blocks of such a heap and runs it there.
 * Bug: the flag was ignored and the blocks came from the process heap, which is not executable: the
 * first call into a dynamic method faulted and Mono reported a NullReferenceException (Unturned's menu).
 * Ordinary heaps stay non-executable (DEP on 64-bit Windows). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef HEAP_CREATE_ENABLE_EXECUTE
#define HEAP_CREATE_ENABLE_EXECUTE 0x00040000
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static DWORD prot_of(const void *p) { MEMORY_BASIC_INFORMATION m; return VirtualQuery(p, &m, sizeof m) ? m.Protect : 0; }
static DWORD state_of(const void *p) { MEMORY_BASIC_INFORMATION m; return VirtualQuery(p, &m, sizeof m) ? m.State : 0; }
static BOOL executable(const void *p) { DWORD pr = prot_of(p) & 0xFF; return pr == PAGE_EXECUTE_READWRITE || pr == PAGE_EXECUTE_READ || pr == PAGE_EXECUTE_WRITECOPY; }

/* mov eax, v; ret: called only when the memory is executable (a fault would end the test) */
static int run_code(void *p, int v)
{
    unsigned char *c = p;
    c[0] = 0xB8; memcpy(c + 1, &v, 4); c[5] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), p, 6);
    if (!executable(p)) return ~v;
    return ((int (*)(void))p)();
}

static HANDLE xh;
static volatile LONG thread_fails;
static DWORD WINAPI churn(void *arg)
{
    unsigned seed = (unsigned)(ULONG_PTR)arg * 2654435761u;
    void *live[64] = { 0 }; SIZE_T sz[64] = { 0 };
    for (int i = 0; i < 4000; i++) {
        seed = seed * 1103515245u + 12345u;
        int k = (seed >> 8) & 63;
        if (live[k]) {
            unsigned char *b = live[k];
            for (SIZE_T j = 6; j < sz[k]; j++) if (b[j] != (unsigned char)(k + j)) { InterlockedIncrement(&thread_fails); break; }
            if (run_code(b, k * 7 + i) != k * 7 + i || HeapSize(xh, 0, b) != sz[k]) InterlockedIncrement(&thread_fails);
            if (!HeapFree(xh, 0, b)) InterlockedIncrement(&thread_fails);
            live[k] = NULL;
        } else {
            sz[k] = 6 + ((seed >> 16) % ((seed & 1) ? 300 : 70000));
            unsigned char *b = HeapAlloc(xh, 0, sz[k]);
            if (!b) { InterlockedIncrement(&thread_fails); continue; }
            for (SIZE_T j = 6; j < sz[k]; j++) b[j] = (unsigned char)(k + j);
            live[k] = b;
        }
    }
    for (int k = 0; k < 64; k++) if (live[k] && !HeapFree(xh, 0, live[k])) InterlockedIncrement(&thread_fails);
    return 0;
}

/* HeapAlloc+HeapFree pairs on the process heap: ns per pair */
static double bench_pairs(void)
{
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
    double best = 1e9;
    for (int r = 0; r < 5; r++) {
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 1000000; i++) { void *p = HeapAlloc(GetProcessHeap(), 0, 48); HeapFree(GetProcessHeap(), 0, p); }
        QueryPerformanceCounter(&t1);
        double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / 1e6;
        if (ns < best) best = ns;
    }
    return best;
}

static void test_misuse(void)
{
    HANDLE h = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
    CHECK(h != NULL);
    /* the CRT and the process heap's functions route a block to its executable heap */
    void *e = HeapAlloc(h, 0, 64);
    CHECK(e && _msize(e) == 64);
    void *e2 = realloc(e, 4000);
    CHECK(e2 && _msize(e2) == 4000 && run_code(e2, 11) == 11);
    free(e2);
    CHECK(!HeapValidate(h, 0, e2));
    void *e3 = HeapAlloc(h, 0, 32);
    CHECK(e3 && HeapSize(GetProcessHeap(), 0, e3) == 32);
    CHECK(HeapFree(GetProcessHeap(), 0, e3));
    CHECK(!HeapValidate(h, 0, e3));
    /* LocalSize/LocalFree take a heap block as a fixed one */
    void *e4 = HeapAlloc(h, 0, 24);
    CHECK(e4 && LocalSize(e4) == 24);
    CHECK(LocalFree(e4) == NULL);
    /* a second free is refused */
    void *e5 = HeapAlloc(h, 0, 40);
    CHECK(e5 && HeapFree(h, 0, e5));
    SetLastError(0xdeadbeef);
    CHECK(!HeapFree(h, 0, e5) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a size nobody can have: NULL, the block stays as it was */
    unsigned char *e6 = HeapAlloc(h, 0, 100);
    CHECK(e6 != NULL);
    if (e6) {
        CHECK(run_code(e6, 21) == 21);
        CHECK(HeapReAlloc(h, 0, e6, ~(SIZE_T)0 - 64) == NULL);
        CHECK(HeapReAlloc(h, 0, e6, ~(SIZE_T)0 / 2) == NULL);
        CHECK(HeapSize(h, 0, e6) == 100 && e6[0] == 0xB8 && run_code(e6, 22) == 22);
    }
    /* RtlAllocateHeap on the executable heap's handle */
    void *(WINAPI *pRtlAllocateHeap)(HANDLE, ULONG, SIZE_T) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAllocateHeap");
    BOOLEAN (WINAPI *pRtlFreeHeap)(HANDLE, ULONG, void *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlFreeHeap");
    CHECK(pRtlAllocateHeap && pRtlFreeHeap);
    if (pRtlAllocateHeap && pRtlFreeHeap) {
        void *r = pRtlAllocateHeap(h, HEAP_ZERO_MEMORY, 80);
        CHECK(r && executable(r) && run_code(r, 31) == 31);
        CHECK(pRtlFreeHeap(h, 0, r));
    }
    /* a block of a destroyed heap is no block any more */
    CHECK(HeapDestroy(h));
    CHECK(HeapSize(h, 0, e6) == (SIZE_T)-1);
    SetLastError(0xdeadbeef);
    CHECK(!HeapFree(GetProcessHeap(), 0, e6) && GetLastError() == ERROR_NOACCESS);

    /* in place into the free block after it, HEAP_ZERO_MEMORY zeroes what is new (a fresh heap: A, B, C in a row) */
    HANDLE h2 = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
    unsigned char *A = HeapAlloc(h2, 0, 32), *B = HeapAlloc(h2, 0, 400), *C = HeapAlloc(h2, 0, 32);
    CHECK(A && B && C && A < B && B < C);
    if (A && B && C) {
        memset(A, 0x77, 32); memset(B, 0x55, 400);
        CHECK(HeapReAlloc(h2, HEAP_REALLOC_IN_PLACE_ONLY, A, 300) == NULL);   /* B is in use */
        CHECK(HeapFree(h2, 0, B));
        CHECK(HeapReAlloc(h2, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, A, 300) == A);
        int nz = 0; for (int i = 32; i < 300; i++) nz |= A[i];
        CHECK(nz == 0 && A[31] == 0x77 && HeapSize(h2, 0, A) == 300);
        CHECK(HeapFree(h2, 0, A) && HeapFree(h2, 0, C));
    }
    CHECK(HeapDestroy(h2));

    /* a fixed-size heap (dwMaximumSize): no growth, no blocks near 1 MiB */
    HANDLE fx = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0x10000);
    CHECK(fx != NULL);
    if (fx) {
        void *s1 = HeapAlloc(fx, 0, 0x4000);
        CHECK(s1 && run_code(s1, 41) == 41);
        int got = 0;
        for (int i = 0; i < 64; i++) if (HeapAlloc(fx, 0, 0x4000)) got++;
        CHECK(got < 8);   /* 64 KiB hold at most 3 more */
        CHECK(HeapDestroy(fx));
    }
    HANDLE fx2 = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0x10000, 4u << 20);
    CHECK(fx2 != NULL);
    if (fx2) {
        CHECK(HeapAlloc(fx2, 0, 0x180000) == NULL);   /* above the largest block of a fixed heap */
        void *s2 = HeapAlloc(fx2, 0, 0x40000);
        CHECK(s2 != NULL && run_code(s2, 51) == 51);
        CHECK(HeapDestroy(fx2));
    }
    /* an initial size that cannot be committed fails HeapCreate */
    CHECK(HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, ~(SIZE_T)0 / 2, 0) == NULL);
    /* an initial size bigger than the maximum: the maximum grows to it */
    HANDLE fx3 = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0x20000, 0x10000);
    CHECK(fx3 != NULL);
    if (fx3) { CHECK(HeapAlloc(fx3, 0, 0x18000) != NULL); CHECK(HeapDestroy(fx3)); }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "bench")) {
        double before = bench_pairs();
        HANDLE x = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
        void *keep = HeapAlloc(x, 0, 64);
        double with = bench_pairs();
        printf("process heap HeapAlloc+HeapFree: %.1f ns/pair without an executable heap, %.1f ns/pair with one\n", before, with);
        HeapFree(x, 0, keep); HeapDestroy(x);
        return 0;
    }
    /* ordinary heaps: not executable */
    void *pp = HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK(pp && !executable(pp));
    HANDLE plain = HeapCreate(0, 0, 0);
    CHECK(plain != NULL);
    void *q = HeapAlloc(plain, 0, 64);
    CHECK(q && !executable(q) && HeapSize(plain, 0, q) == 64);
    CHECK(HeapFree(plain, 0, q));
    CHECK(HeapDestroy(plain));
    HeapFree(GetProcessHeap(), 0, pp);

    xh = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
    CHECK(xh != NULL && xh != GetProcessHeap());

    /* a block runs; its size is exact; it is 16-byte aligned like every heap block */
    void *a = HeapAlloc(xh, 0, 100);
    CHECK(a != NULL);
    CHECK(((ULONG_PTR)a & (2 * sizeof(void *) - 1)) == 0);
    CHECK(prot_of(a) == PAGE_EXECUTE_READWRITE && state_of(a) == MEM_COMMIT);
    CHECK(run_code(a, 42) == 42);
    CHECK(HeapSize(xh, 0, a) == 100);
    CHECK(HeapValidate(xh, 0, a));

    /* size 0: a block of its own */
    void *z = HeapAlloc(xh, 0, 0);
    CHECK(z != NULL && z != a && HeapSize(xh, 0, z) == 0);
    CHECK(HeapFree(xh, 0, z));

    /* a block given back and taken again with HEAP_ZERO_MEMORY is zeroed */
    void *d = HeapAlloc(xh, 0, 256);
    CHECK(d != NULL);
    if (d) memset(d, 0xCC, 256);
    CHECK(HeapFree(xh, 0, d));
    unsigned char *zz = HeapAlloc(xh, HEAP_ZERO_MEMORY, 256);
    CHECK(zz != NULL);
    if (zz) { int nz = 0; for (int i = 0; i < 256; i++) nz |= zz[i]; CHECK(nz == 0); }

    /* in place: shrinking keeps the block; growing into a block in use fails and leaves it as it was */
    void *b = HeapAlloc(xh, 0, 64), *after = HeapAlloc(xh, 0, 64);
    CHECK(b && after);
    void *b2 = HeapReAlloc(xh, HEAP_REALLOC_IN_PLACE_ONLY, b, 16);
    CHECK(b2 == b && HeapSize(xh, 0, b) == 16);
    SetLastError(0xdeadbeef);
    CHECK(HeapReAlloc(xh, HEAP_REALLOC_IN_PLACE_ONLY, b, 4096) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(HeapSize(xh, 0, b) == 16 && run_code(b, 7) == 7);
    /* moving: the content goes along, the new block runs, HEAP_ZERO_MEMORY zeroes only what is new */
    unsigned char *m = HeapReAlloc(xh, HEAP_ZERO_MEMORY, b, 5000);
    CHECK(m != NULL);
    if (m) {
        CHECK(HeapSize(xh, 0, m) == 5000 && m[0] == 0xB8 && m[5] == 0xC3);
        int nz = 0; for (int i = 16; i < 5000; i++) nz |= m[i]; CHECK(nz == 0);
        CHECK(run_code(m, 9) == 9);
        CHECK(HeapFree(xh, 0, m));
    }
    /* growing in place into the free space after it */
    CHECK(HeapFree(xh, 0, after));
    void *g = HeapAlloc(xh, 0, 32), *g2 = NULL;
    CHECK(g != NULL);
    if (g) {
        g2 = HeapReAlloc(xh, HEAP_REALLOC_IN_PLACE_ONLY, g, 40);   /* within its own chunk or the free one after it */
        CHECK(g2 == g && HeapSize(xh, 0, g) == 40);
        CHECK(HeapFree(xh, 0, g));
    }
    /* a freed block is no block */
    void *f = HeapAlloc(xh, 0, 48);
    CHECK(f && HeapFree(xh, 0, f));
    CHECK(!HeapValidate(xh, 0, f));

    /* nonsense sizes fail */
    CHECK(HeapAlloc(xh, 0, ~(SIZE_T)0) == NULL);
    CHECK(HeapAlloc(xh, 0, ~(SIZE_T)0 - 64) == NULL);

    /* a big block gets memory of its own, which goes back with it */
    SIZE_T big = 8u << 20;
    unsigned char *L = HeapAlloc(xh, 0, big);
    CHECK(L != NULL);
    if (L) {
        CHECK(executable(L) && executable(L + big - 1));
        L[big - 1] = 0x5A;
        CHECK(run_code(L + big - 4096, 5) == 5);
        CHECK(HeapFree(xh, 0, L));
        CHECK(state_of(L) == MEM_FREE);
    }

    /* many blocks, freed in an order that merges neighbours on both sides, then one that needs the
     * merged space; every block still runs */
    enum { N = 2000 };
    static void *v[N];
    for (int i = 0; i < N; i++) { v[i] = HeapAlloc(xh, 0, 16 + (i % 37) * 24); CHECK(v[i] != NULL); }
    for (int i = 0; i < N; i += 2) CHECK(HeapFree(xh, 0, v[i]));
    for (int i = 1; i < N; i += 4) CHECK(run_code(v[i], i) == i);
    for (int i = 1; i < N; i += 2) CHECK(HeapFree(xh, 0, v[i]));
    void *merged = HeapAlloc(xh, 0, 200000);
    CHECK(merged != NULL && run_code(merged, 77) == 77);
    CHECK(HeapFree(xh, 0, merged));

    /* several threads at once on one heap */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, churn, (void *)(ULONG_PTR)(i + 1), 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(thread_fails == 0);

    /* a second executable heap is separate; destroying a heap gives its memory back */
    HANDLE xh2 = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0x10000, 0);
    CHECK(xh2 != NULL && xh2 != xh);
    void *c2 = HeapAlloc(xh2, 0, 128);
    CHECK(c2 != NULL && run_code(c2, 3) == 3);
    CHECK(HeapDestroy(xh2));
    CHECK(state_of(c2) == MEM_FREE);

    test_misuse();

    CHECK(run_code(a, 43) == 43);
    CHECK(HeapFree(xh, 0, a));
    CHECK(HeapDestroy(xh));
    CHECK(state_of(a) == MEM_FREE);

    if (!fails) printf("HEAPEXEC OK\n");
    return fails != 0;
}
