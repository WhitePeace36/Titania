/* Wave 1262: TITANIA_DEBUG>=1 trace_vp_exec recent-sleep ring, sleep-code, and frame-hex
 * regression test (x64 + i386):
 *  1. Two distinct guest Sleep/SleepEx call sites (with repeated newest site) record into
 *     the per-thread ring, dump oldest->newest as vp recent-sleep[i], and dump the last 2
 *     distinct guest caller sites as vp sleep-code[0..1] [-0x80..+0x40].
 *  2. VirtualProtect(..., PAGE_EXECUTE_READWRITE) on a heap buffer dumps vp frame-hex
 *     bounded to TEB stack bounds containing the guest caller's stack frame marker.
 *  3. Worker thread: ring wraparound (>8 sleeps) keeps the newest 8 entries, and a dynamic
 *     Sleep caller made PAGE_NOACCESS before VirtualProtect never faults.
 *  4. Under TITANIA_DEBUG=0, exits cleanly with zero log output.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile DWORD g_sink;
static volatile uint64_t g_marker_hi = 0x1262aabbccdd0000ULL;
static volatile uint64_t g_marker_lo = 0x000000000000eeffULL;

static void __attribute__((noinline)) sleep_site_a(DWORD ms)
{
    __asm__ volatile(".rept 160\n\tnop\n\t.endr");
    Sleep(ms);
    __asm__ volatile(".rept 80\n\tnop\n\t.endr");
    g_sink ^= ms;
}

static void __attribute__((noinline)) sleep_site_b(DWORD ms, BOOL alertable)
{
    __asm__ volatile(".rept 160\n\tnop\n\t.endr");
    SleepEx(ms, alertable);
    __asm__ volatile(".rept 80\n\tnop\n\t.endr");
    g_sink ^= (ms + 1u);
}

static int __attribute__((noinline)) vp_on_heap_with_marker(void *page)
{
    volatile uint64_t marker = g_marker_hi | g_marker_lo;
    DWORD oldp = 0, dummy = 0;
    BOOL ok = VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &oldp);
    if (!ok) return 0;
    /* Keep marker live across the call so it sits in the caller's stack frame */
    g_sink ^= (DWORD)(marker & 0xFFFFFFFFu);
    VirtualProtect(page, 0x1000, oldp, &dummy);
    return (oldp & 0xF0u) == 0;
}

typedef void (WINAPI *dyn_sleep_t)(DWORD);

static DWORD WINAPI worker_wrap_and_noaccess(LPVOID arg)
{
    (void)arg;
    /* Wrap the 8-entry ring: 10 sleeps with ms = 0..9 -> ring retains ms = 2..9?
     * Keep ms small (0/1) so test stays fast (<20ms): 9 calls of Sleep(0) + 1 Sleep(1). */
    for (DWORD i = 0; i < 9; i++)
        sleep_site_a(0);
    sleep_site_b(1, FALSE);

    /* Dynamic executable thunk that calls Sleep(0), then becomes PAGE_NOACCESS before VP */
    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code_pg || !target) return 1;

    uintptr_t sleep_addr = (uintptr_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
    if (!sleep_addr) return 2;
    uint8_t *thunk = code_pg + 0x100;
#ifdef _WIN64
    uint8_t stub[21] = {
        0x48, 0x83, 0xEC, 0x28,                     /* sub rsp, 0x28 */
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,         /* movabs rax, Sleep */
        0xFF, 0xD0,                                 /* call rax */
        0x48, 0x83, 0xC4, 0x28,                     /* add rsp, 0x28 */
        0xC3                                        /* ret */
    };
    memcpy(stub + 6, &sleep_addr, 8);
    memcpy(thunk, stub, sizeof stub);
#else
    uint8_t stub[14] = {
        0xFF, 0x74, 0x24, 0x04,                     /* push [esp+4] */
        0xB8, 0, 0, 0, 0,                           /* mov eax, Sleep */
        0xFF, 0xD0,                                 /* call eax */
        0xC2, 0x04, 0x00                            /* ret 4 */
    };
    memcpy(stub + 5, &sleep_addr, 4);
    memcpy(thunk, stub, sizeof stub);
#endif
    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x1000, PAGE_EXECUTE_READ, &oldp)) return 3;
    ((dyn_sleep_t)(void *)thunk)(0);
    /* Make the dynamic Sleep caller PAGE_NOACCESS before VirtualProtect(RWX) */
    if (!VirtualProtect(code_pg, 0x1000, PAGE_NOACCESS, &oldp)) return 4;

    memset(target, 0x90, 0x100);
    BOOL ok = VirtualProtect(target, 0x1000, PAGE_EXECUTE_READWRITE, &oldp);
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);
    return ok ? 0 : 5;
}

int main(void)
{
    uint8_t *raw = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, 0x3000);
    if (!raw) { printf("FAIL: HeapAlloc\n"); return 1; }
    uint8_t *page = (uint8_t *)(((uintptr_t)raw + 0xFFFu) & ~(uintptr_t)0xFFFu);
    memset(page, 0x90, 0x1000);

    sleep_site_a(1);
    sleep_site_b(2, FALSE);
    sleep_site_b(3, FALSE);

    if (!vp_on_heap_with_marker(page)) {
        printf("FAIL: vp_on_heap_with_marker\n");
        HeapFree(GetProcessHeap(), 0, raw);
        return 1;
    }
    HeapFree(GetProcessHeap(), 0, raw);

    HANDLE th = CreateThread(NULL, 0, worker_wrap_and_noaccess, NULL, 0, NULL);
    if (!th) { printf("FAIL: CreateThread\n"); return 1; }
    if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) {
        printf("FAIL: worker timeout\n");
        CloseHandle(th);
        return 1;
    }
    DWORD ec = 99;
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    if (ec != 0) { printf("FAIL: worker ec=%lu\n", (unsigned long)ec); return 1; }

    printf("WAVE_1262 OK\n");
    return 0;
}
