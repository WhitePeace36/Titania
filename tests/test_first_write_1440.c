/* The first write to fresh memory, by group (one run line each):
 *   cost     many first writes in a row to an image's pages take no signal each
 *   image    and VirtualQuery, VirtualProtect, QueryWorkingSetEx still tell a written page from one that is not
 *   full     the same when there is no room for one more mapping
 *   edge     a thread that waits for the memory manager's lock may need one more page of its stack meanwhile */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <malloc.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define PG 4096u
#define MB (1u << 20)

/* ---- image */
#define PAGES 24576u
static __attribute__((aligned(4096))) volatile unsigned char data[PAGES * PG];
static __attribute__((aligned(4096))) volatile unsigned char filled[64 * PG] = { [0 ... 64 * PG - 1] = 0x5A };
static volatile unsigned char *page(unsigned i) { return data + (size_t)i * PG; }
static DWORD prot_of(const volatile void *p, SIZE_T *size)
{
    MEMORY_BASIC_INFORMATION m = { 0 };
    if (!VirtualQuery((const void *)p, &m, sizeof m)) return 0;
    if (size) *size = m.RegionSize;
    return m.Protect;
}
/* the pages [a, b) that do not have the protection want */
static unsigned others(unsigned a, unsigned b, DWORD want)
{
    unsigned n = 0;
    for (unsigned i = a; i < b; i++) n += prot_of(page(i), NULL) != want;
    return n;
}
static ULONG_PTR ws_of(const volatile void *p)
{
    PSAPI_WORKING_SET_EX_INFORMATION w = { (void *)p, { 0 } };
    return QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w) ? w.VirtualAttributes.Flags : ~(ULONG_PTR)0;
}
static ULONG64 cycles(void) { ULONG64 c = 0; QueryThreadCycleTime(GetCurrentThread(), &c); return c; }
static volatile LONG stop_looking;
static DWORD WINAPI look_around(void *arg)
{
    unsigned bad = 0;
    (void)arg;
    for (unsigned i = 0; !stop_looking; i = (i + 37) % 2048) {
        DWORD p = prot_of(page(4096 + i), NULL);
        if (p != PAGE_WRITECOPY && p != PAGE_READWRITE) bad++;
        if (!(i % 5)) SwitchToThread();
    }
    return bad;
}
static DWORD WINAPI write_part(void *arg)   /* 500 of the 512 pages of its part */
{
    unsigned first = 4096 + (unsigned)(ULONG_PTR)arg * 512;
    for (unsigned i = 0; i < 500; i++) *(volatile unsigned *)page(first + i) = first + i;
    return 0;
}
static void image(void)
{
    SIZE_T size;
    DWORD old;
    /* a run: written pages and the others, at every length */
    CHECK(prot_of(page(0), NULL) == PAGE_WRITECOPY);
    for (unsigned i = 0; i < 300; i++) page(i)[7] = 1;
    CHECK(prot_of(page(0), &size) == PAGE_READWRITE && size == 300 * PG);
    CHECK(prot_of(page(300), NULL) == PAGE_WRITECOPY);
    CHECK(others(0, 300, PAGE_READWRITE) == 0 && others(300, 1024, PAGE_WRITECOPY) == 0);
    page(310)[0] = 1;   /* after the question */
    CHECK(others(300, 310, PAGE_WRITECOPY) == 0 && prot_of(page(310), &size) == PAGE_READWRITE && size == PG && prot_of(page(311), NULL) == PAGE_WRITECOPY);
    /* a run with gaps */
    for (unsigned i = 1024; i < 1324; i++) if (i < 1100 || i % 7) page(i)[0] = 1;
    unsigned wrong = 0;
    for (unsigned i = 1323; i >= 1024; i--) wrong += prot_of(page(i), NULL) != (DWORD)(i < 1100 || i % 7 ? PAGE_READWRITE : PAGE_WRITECOPY);
    CHECK(wrong == 0);
    /* VirtualProtect over a run and what follows it: the written pages stay the process's own */
    for (unsigned i = 1500; i < 1600; i++) page(i)[0] = 1;
    CHECK(VirtualProtect((void *)page(1599), PG, PAGE_READWRITE, &old) && old == PAGE_READWRITE);
    CHECK(VirtualProtect((void *)page(1600), PG, PAGE_READWRITE, &old) && old == PAGE_WRITECOPY);
    CHECK(VirtualProtect((void *)page(1500), 200 * PG, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(others(1500, 1700, PAGE_READONLY) == 0);
    CHECK(!IsBadReadPtr((void *)page(1500), 200 * PG) && IsBadWritePtr((void *)page(1650), 1) && IsBadWritePtr((void *)page(1550), 1));
    CHECK(VirtualProtect((void *)page(1500), 200 * PG, PAGE_READWRITE, &old) && old == PAGE_READONLY);
    CHECK(others(1500, 1600, PAGE_READWRITE) == 0 && others(1600, 1700, PAGE_WRITECOPY) == 0);
    /* the working set tells shared pages from the process's own */
    for (unsigned i = 1800; i < 1900; i++) page(i)[0] = 1;
    unsigned char c = page(1900)[0];
    CHECK(!c && (ws_of(page(1899)) & 0x8001) == 1 && (ws_of(page(1900)) & 0x8001) == 0x8001);
    CHECK(prot_of(page(1900), NULL) == PAGE_WRITECOPY);
    /* the system writes into pages that lie ahead of the program's own writes */
    static char src[40 * PG];
    memset(src, 0x33, sizeof src);
    SIZE_T got = 0;
    for (unsigned i = 2000; i < 2100; i++) page(i)[0] = 1;
    CHECK(ReadProcessMemory(GetCurrentProcess(), src, (void *)page(2110), sizeof src, &got) && got == sizeof src);
    CHECK(!memcmp((void *)page(2110), src, sizeof src) && page(2100)[0] == 0 && page(2150)[0] == 0);
    CHECK(others(2110, 2150, PAGE_READWRITE) == 0 && others(2100, 2110, PAGE_WRITECOPY) == 0 && others(2150, 2200, PAGE_WRITECOPY) == 0);
    /* the rest of a written page keeps the image's contents */
    for (unsigned i = 0; i < 64; i++) filled[i * PG + 9] = 1;
    wrong = 0;
    for (unsigned i = 0; i < sizeof filled; i++) wrong += filled[i] != (i % PG == 9 ? 1 : 0x5A);
    CHECK(wrong == 0);
    /* four threads write while another asks */
    HANDLE t[5];
    t[4] = CreateThread(NULL, 0, look_around, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, write_part, (void *)(ULONG_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, t, TRUE, INFINITE);
    InterlockedExchange(&stop_looking, 1);
    WaitForSingleObject(t[4], INFINITE);
    DWORD bad = 1;
    CHECK(GetExitCodeThread(t[4], &bad) && !bad);
    for (int i = 0; i < 5; i++) CloseHandle(t[i]);
    wrong = 0;
    for (unsigned i = 0; i < 2048; i++) {
        wrong += *(volatile unsigned *)page(4096 + i) != (i % 512 < 500 ? 4096 + i : 0);
        wrong += prot_of(page(4096 + i), NULL) != (DWORD)(i % 512 < 500 ? PAGE_READWRITE : PAGE_WRITECOPY);
    }
    CHECK(wrong == 0);
}
/* TITANIA_VM_TEST=cowfull: pages opened ahead cannot be closed again, as at vm.max_map_count. Bug (FW-3): VirtualQuery never returned */
static void full(void)
{
    SIZE_T size;
    DWORD old;
    for (unsigned i = 0; i < 20; i++) page(i)[7] = 1;
    CHECK(prot_of(page(0), &size) == PAGE_READWRITE && size >= 20 * PG);
    CHECK(others(0, 20, PAGE_READWRITE) == 0);
    unsigned open = (unsigned)(size / PG), wrong = 0;   /* the pages opened ahead count as written, and can be */
    CHECK(open < 64 && others(open, 1024, PAGE_WRITECOPY) == 0);
    for (unsigned i = 0; i < 1024; i++) { page(i)[9] = 3; wrong += page(i)[9] != 3 || page(i)[7] != (i < 20); }
    CHECK(wrong == 0 && others(0, 1024, PAGE_READWRITE) == 0);
    CHECK(VirtualProtect((void *)page(0), 1024 * PG, PAGE_READONLY, &old) && old == PAGE_READWRITE && others(0, 1024, PAGE_READONLY) == 0);
}
/* cost N: the first writes to N pages in a row. The runner counts the instructions of N = 0 and N = 24000 */
static void cost(unsigned n)
{
    ULONG64 t = cycles();
    for (unsigned i = 0; i < n; i++) page(i)[0] = 1;
    t = cycles() - t;
    if (n) printf("%u cycles for each page\n", (unsigned)(t / n));
}

/* ---- edge: nobody may need the memory manager's lock for a page of the stack while it waits for that lock. Bug (FW-1): a
 * waiter that held a second lock meanwhile needed one more page of stack for it, and the fault waited for that lock for ever */
static volatile LONG hold, holding, ready, go;
static char *big, *mine;
static ULONG_PTR grown;
static DWORD WINAPI holder(void *arg)   /* has the lock nearly always while hold is set */
{
    DWORD old;
    (void)arg;
    for (;;) {
        if (!hold) { holding = 0; YieldProcessor(); continue; }
        VirtualProtect(big, 16 * MB, PAGE_READONLY, &old);
        holding = 1;
        VirtualProtect(big, 16 * MB, PAGE_READWRITE, &old);
    }
}
static __declspec(noinline) void sink(volatile char *p) { p[0] = 1; }
static __declspec(noinline) void commit_down(void) { volatile char b[60000]; for (int i = 59999; i > 0; i -= 4000) sink(b + i); sink(b); }
static ULONG_PTR stack_limit(void) { return (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit; }
static __declspec(noinline) void call(unsigned api)
{
    MEMORY_BASIC_INFORMATION m;
    if (api == 0) VirtualQuery(mine, &m, sizeof m);
    else if (api == 1) VirtualAlloc(mine, PG, MEM_COMMIT, PAGE_READWRITE);
    else VirtualFree(mine + PG, PG, MEM_DECOMMIT);
}
static DWORD WINAPI at_edge(void *arg)   /* calls api with the stack pointer distance bytes above the guard page */
{
    volatile char here;
    const unsigned api = (unsigned)(ULONG_PTR)arg >> 16, distance = (unsigned)(ULONG_PTR)arg & 0xFFFF;
    commit_down();
    const ULONG_PTR limit = stack_limit();
    sink(alloca((ULONG_PTR)&here - (limit + distance)));
    ready = 1;
    while (!go) YieldProcessor();
    call(api);
    grown = limit - stack_limit();
    return 0;
}
static void edge(void)
{
    static const char *const name[] = { "VirtualQuery", "VirtualAlloc", "VirtualFree" };
    DWORD old;
    big = VirtualAlloc(NULL, 16 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    mine = VirtualAlloc(NULL, 2 * PG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big && mine);
    for (unsigned i = 0; i < 16 * MB; i += PG) big[i] = 1;
    for (unsigned i = 0; i < 16 * MB; i += 2 * MB) VirtualProtect(big + i, PG, PAGE_READONLY, &old), VirtualProtect(big + i, PG, PAGE_READWRITE, &old);   /* (small pages: more work) */
    CreateThread(NULL, 0, holder, NULL, 0, NULL);
    for (unsigned api = 0; api < 3; api++) {
        unsigned grew = 0, calls = 0;
        for (unsigned d = PG; d >= 64; d -= 16, calls++) {
            ready = go = 0;
            HANDLE t = CreateThread(NULL, 0, at_edge, (void *)(ULONG_PTR)(api << 16 | d), 0, NULL);
            while (!ready) SwitchToThread();
            hold = 1;
            while (!holding) YieldProcessor();
            go = 1;
            WaitForSingleObject(t, 1);
            hold = 0;
            if (WaitForSingleObject(t, 2000)) {
                printf("FAIL: %s with %u bytes of stack left waits for ever, nobody holds the lock (%u calls before)\nFIRST WRITE FAILED\n", name[api], d, calls);
                TerminateProcess(GetCurrentProcess(), 1);
            }
            CloseHandle(t);
            grew += grown != 0;
        }
        printf("%s: %u calls, in %u of them the stack grew\n", name[api], calls, grew);
        CHECK(grew);
    }
}

int main(int argc, char **argv)
{
    const char *g = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(g, "image")) image();
    else if (!strcmp(g, "cost")) cost(argc > 2 ? strtoul(argv[2], NULL, 0) : 0);
    else if (!strcmp(g, "full")) full();
    else if (!strcmp(g, "edge")) edge();
    else { printf("which group?\n"); return 2; }
    printf(fails ? "FIRST WRITE FAILED: %d\n" : "FIRST WRITE OK\n", fails);
    return fails != 0;
}
