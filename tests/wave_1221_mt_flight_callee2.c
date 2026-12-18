/* Wave 1221 (BO4 + AoE3:DE TITANIA_DEBUG=1 diagnostic upgrades):
 *  1. Multi-thread flight recorder: worker thread triggers LoadLibraryA failure (+ direct NtClose
 *     syscall on x86_64) and exits; main thread calls MessageBoxA and log dumps the exited worker's
 *     failure and direct syscall under `flight-recorder (other tid=...)`.
 *  2. x86_64 2-level caller bool-callee recursion (`+0x800` window): 0xCC-preceded caller ->
 *     `caller bool-callee` (with nested call & marker past +0x600 inside +0x800) ->
 *     `caller bool-callee2` (+0x800, deduped, stops at depth 2, preserves adjacent PAGE_GUARD).
 *  3. FindFirstFileW / FindFirstFileExW (TITANIA_DEBUG=2) appends `from <module>+0x<off>`. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int g_fails;

#ifdef _WIN64
typedef LONG (WINAPI *nt_close_t)(HANDLE);

static nt_close_t make_raw_ntclose(uint8_t *rwx)
{
    /* mov r10, rcx; mov eax, 0x0f (NtClose); syscall; ret */
    static const uint8_t stub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    memcpy(rwx, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), rwx, sizeof stub);
    return (nt_close_t)(void *)rwx;
}

static void write_rel32_call(uint8_t *at, const uint8_t *target)
{
    int32_t rel = (int32_t)((intptr_t)target - (intptr_t)(at + 5));
    at[0] = 0xE8;
    memcpy(at + 1, &rel, 4);
}
#endif

static DWORD WINAPI worker_fn(LPVOID param)
{
    (void)param;
    HMODULE m = LoadLibraryA("no_such_worker_1221.dll");
    if (m) { printf("FAIL: worker LoadLibraryA unexpectedly succeeded\n"); g_fails++; }
#ifdef _WIN64
    uint8_t *rwx = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!rwx) { printf("FAIL: worker VirtualAlloc %lu\n", GetLastError()); g_fails++; return 1; }
    nt_close_t raw_close = make_raw_ntclose(rwx);
    raw_close((HANDLE)(uintptr_t)0x1221beefu);
    VirtualFree(rwx, 0, MEM_RELEASE);
#endif
    return 0;
}

static __attribute__((noinline)) void show_with_spilled(const void *entry, const char *title)
{
    const void *volatile spilled = entry;
    int r = MessageBoxA(NULL, "Wave 1221 check", title, MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA(%s)=%d (%lu)\n", title, r, GetLastError()); g_fails++; }
    (void)spilled;
    __asm__ volatile("" ::: "memory");
}

static void run_mt_and_callee2(void)
{
    /* 1. Worker thread records failure (+ direct syscall on x64) and exits BEFORE MessageBoxA */
    HANDLE th = CreateThread(NULL, 0, worker_fn, NULL, 0, NULL);
    if (!th) { printf("FAIL: CreateThread %lu\n", GetLastError()); g_fails++; return; }
    if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) {
        printf("FAIL: WaitForSingleObject worker\n"); g_fails++;
    }
    CloseHandle(th);

    int r = MessageBoxA(NULL, "MT flight recorder", "wave1221_mt", MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA(mt)=%d (%lu)\n", r, GetLastError()); g_fails++; }

#ifdef _WIN64
    /* 2. 2-level 0xCC -> bool-callee (+0x800) -> bool-callee2 (+0x800) + dedup + PAGE_GUARD */
    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, 4 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) { printf("FAIL: VirtualAlloc %lu\n", GetLastError()); g_fails++; return; }

    uint8_t *page0 = mem;            /* lower PAGE_GUARD */
    uint8_t *page1 = mem + 4096;     /* caller + callee1 */
    uint8_t *page2 = mem + 8192;     /* callee2a + callee3 + callee2b */
    uint8_t *page3 = mem + 12288;    /* upper PAGE_GUARD */

    uint8_t *guard_lo = page0 + 0x10;
    uint8_t *caller   = page1 + 0x10;
    uint8_t *callee1  = page1 + 0x400;  /* +0x800 ends at page1 + 0xC00 (in page1) */
    uint8_t *callee2a = page2 + 0x020;  /* +0x800 ends at page2 + 0x820 (in page2) */
    uint8_t *callee3  = page2 + 0x900;  /* depth-3 target: must NOT be dumped */
    uint8_t *callee2b = page2 + 0xF00;  /* +0x800 crosses into upper PAGE_GUARD page3 */

    page1[0x0F] = 0xCC;
    size_t off = 0;
    write_rel32_call(caller + off, callee1); off += 5;
    caller[off++] = 0x84; caller[off++] = 0xC0; caller[off++] = 0x74; caller[off++] = 0x02;
    caller[off++] = 0xC3;

    /* Inside callee1 PAST +0x600 (at +0x650): nested bool-callee calls + dedup + guard skip */
    off = 0x650;
    write_rel32_call(callee1 + off, callee2a); off += 5;
    callee1[off++] = 0x84; callee1[off++] = 0xC0; callee1[off++] = 0x75; callee1[off++] = 0x00;
    /* Duplicate callee2a (must deduplicate) */
    write_rel32_call(callee1 + off, callee2a); off += 5;
    callee1[off++] = 0x84; callee1[off++] = 0xC0; callee1[off++] = 0x74; callee1[off++] = 0x00;
    /* Back-edge to caller & self-edge to callee1 (both must deduplicate) */
    write_rel32_call(callee1 + off, caller); off += 5;
    callee1[off++] = 0x84; callee1[off++] = 0xC0; callee1[off++] = 0x74; callee1[off++] = 0x00;
    write_rel32_call(callee1 + off, callee1); off += 5;
    callee1[off++] = 0x84; callee1[off++] = 0xC0; callee1[off++] = 0x74; callee1[off++] = 0x00;
    /* Guard-page target (must skip without consuming PAGE_GUARD) */
    write_rel32_call(callee1 + off, guard_lo); off += 5;
    callee1[off++] = 0x84; callee1[off++] = 0xC0; callee1[off++] = 0x74; callee1[off++] = 0x00;
    /* Second unique level-2 callee crossing upper PAGE_GUARD */
    write_rel32_call(callee1 + off, callee2b); off += 5;
    callee1[off++] = 0x84; callee1[off++] = 0xC0;
    callee1[off++] = 0x0F; callee1[off++] = 0x84;
    memset(callee1 + off, 0, 4); off += 4;
    callee1[off++] = 0xC3;

    /* Inside callee2a: a depth-3 bool-callee call that must NOT recurse further */
    write_rel32_call(callee2a + 0x10, callee3);
    callee2a[0x15] = 0x84; callee2a[0x16] = 0xC0; callee2a[0x17] = 0x74; callee2a[0x18] = 0x00;

    static const uint8_t sig1[8]  = { 0xc1, 0x22, 0x10, 0x00, 0x78, 0x00, 0xaa, 0x11 };
    static const uint8_t sig2a[8] = { 0xc2, 0x22, 0x1a, 0x00, 0x78, 0x00, 0xbb, 0x22 };
    static const uint8_t sig2b[8] = { 0xc2, 0x22, 0x1b, 0x00, 0xe0, 0x00, 0xcc, 0x33 };
    static const uint8_t sig3[8]  = { 0xc3, 0x22, 0x1c, 0x00, 0x20, 0x00, 0xdd, 0x44 };
    memcpy(callee1  + 0x780, sig1,  sizeof sig1);
    memcpy(callee2a + 0x780, sig2a, sizeof sig2a);
    memcpy(callee2b + 0xE0,  sig2b, sizeof sig2b);
    memcpy(callee3  + 0x20,  sig3,  sizeof sig3);
    FlushInstructionCache(GetCurrentProcess(), page1, 2 * 4096);

    DWORD old = 0;
    if (!VirtualProtect(page0, 4096, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old) ||
        !VirtualProtect(page3, 4096, PAGE_READWRITE | PAGE_GUARD, &old)) {
        printf("FAIL: VirtualProtect PAGE_GUARD %lu\n", GetLastError());
        VirtualFree(mem, 0, MEM_RELEASE);
        g_fails++;
        return;
    }

    show_with_spilled(caller, "wave1221_callee2");

    MEMORY_BASIC_INFORMATION mbi0 = {0}, mbi3 = {0};
    if (!VirtualQuery(page0, &mbi0, sizeof mbi0) || !(mbi0.Protect & PAGE_GUARD)) {
        printf("FAIL: lower PAGE_GUARD consumed (protect=0x%lx)\n", (unsigned long)mbi0.Protect);
        g_fails++;
    }
    if (!VirtualQuery(page3, &mbi3, sizeof mbi3) || !(mbi3.Protect & PAGE_GUARD)) {
        printf("FAIL: upper PAGE_GUARD consumed (protect=0x%lx)\n", (unsigned long)mbi3.Protect);
        g_fails++;
    }
    VirtualFree(mem, 0, MEM_RELEASE);
    printf("X64_CHECK 1\n");
#endif
}

static __attribute__((noinline)) void run_find(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h1 = FindFirstFileW(L"no_such_1221_*.xml", &fd);
    if (h1 != INVALID_HANDLE_VALUE) {
        printf("FAIL: FindFirstFileW(no_such) unexpectedly matched\n");
        FindClose(h1);
        g_fails++;
    }
    HANDLE h2 = FindFirstFileExW(L"wave_1221_mt_flight_callee2.exe", FindExInfoStandard, &fd,
                                 FindExSearchNameMatch, NULL, 0);
    if (h2 == INVALID_HANDLE_VALUE) {
        printf("FAIL: FindFirstFileExW(exe) failed %lu\n", GetLastError());
        g_fails++;
    } else {
        FindClose(h2);
    }
    __asm__ volatile("" ::: "memory");
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "find"))
        run_find();
    else
        run_mt_and_callee2();
    if (g_fails) { printf("WAVE_1221 FAILED (%d)\n", g_fails); return 1; }
    printf("WAVE_1221 RAN\n");
    return 0;
}
