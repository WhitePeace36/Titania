/* Wave 1201 (AoE3:DE MessageBox caller code dump): under TITANIA_DEBUG=1, MessageBox logs live bytes
 * around up to 3 unique stack callers via process_vm_readv without faulting or consuming PAGE_GUARD.
 * Verifies: (1) normal PE caller dump + deduplication on recursive frames, (2) executable stub adjacent
 * to a preceding PAGE_GUARD page (start in guard page, addr in readable page) and a following PAGE_GUARD
 * page (addr in readable page, end in guard page) both dump the readable half and leave PAGE_GUARD intact. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int g_fails;

static __attribute__((noinline)) void show_box(const char *title)
{
    int r = MessageBoxA(NULL, "Initialization Failed", title, MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA(%s) = %d (%lu)\n", title, r, GetLastError()); g_fails++; }
    __asm__ volatile("" ::: "memory");
}

static __attribute__((noinline)) void rec_caller(int depth)
{
    if (depth > 0) rec_caller(depth - 1);
    else show_box("wave1201_pe");
    __asm__ volatile("" ::: "memory");
}

static __attribute__((noinline)) void guard_lo_box(void)
{
    int r = MessageBoxA(NULL, "Initialization Failed", "wave1201_guard_lo", MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA(guard_lo) = %d (%lu)\n", r, GetLastError()); g_fails++; }
    __asm__ volatile("" ::: "memory");
}

static __attribute__((noinline)) void guard_hi_box(void)
{
    int r = MessageBoxA(NULL, "Initialization Failed", "wave1201_guard_hi", MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA(guard_hi) = %d (%lu)\n", r, GetLastError()); g_fails++; }
    __asm__ volatile("" ::: "memory");
}

int main(void)
{
    rec_caller(4);

    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) { printf("FAIL: VirtualAlloc %lu\n", GetLastError()); return 1; }

#ifdef _WIN64
    static const uint8_t stub[] = { 0x48, 0x83, 0xec, 0x28, 0xff, 0xd1, 0x48, 0x83, 0xc4, 0x28, 0xc3 };
    typedef void (*stub_fn)(void (*)(void));
    printf("STUB_HEX 4883ec28ffd14883c428c3\n");
#else
    static const uint8_t stub[] = { 0xff, 0x54, 0x24, 0x04, 0xc3 };
    typedef void (__cdecl *stub_fn)(void (__cdecl *)(void));
    printf("STUB_HEX ff542404c3\n");
#endif
    uint8_t *page1 = mem + 4096;
    memcpy(page1 + 0x10, stub, sizeof stub);
    memcpy(page1 + 0xFF0, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), page1, 4096);

    DWORD old = 0;
    if (!VirtualProtect(mem, 4096, PAGE_READWRITE | PAGE_GUARD, &old) ||
        !VirtualProtect(mem + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &old)) {
        printf("FAIL: VirtualProtect PAGE_GUARD %lu\n", GetLastError());
        VirtualFree(mem, 0, MEM_RELEASE);
        return 1;
    }

    ((stub_fn)(page1 + 0x10))(guard_lo_box);
    ((stub_fn)(page1 + 0xFF0))(guard_hi_box);

    MEMORY_BASIC_INFORMATION mbi0 = {0}, mbi2 = {0};
    if (!VirtualQuery(mem, &mbi0, sizeof mbi0) || !(mbi0.Protect & PAGE_GUARD)) {
        printf("FAIL: lower PAGE_GUARD consumed (protect=0x%lx)\n", (unsigned long)mbi0.Protect);
        g_fails++;
    }
    if (!VirtualQuery(mem + 8192, &mbi2, sizeof mbi2) || !(mbi2.Protect & PAGE_GUARD)) {
        printf("FAIL: upper PAGE_GUARD consumed (protect=0x%lx)\n", (unsigned long)mbi2.Protect);
        g_fails++;
    }

    VirtualFree(mem, 0, MEM_RELEASE);
    if (g_fails) { printf("WAVE_1201 FAILED (%d)\n", g_fails); return 1; }
    printf("WAVE_1201 RAN\n");
    return 0;
}
