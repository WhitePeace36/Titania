/* Regression test for tt_ntdll_hooked_slow (#6389):
 * Patching ntdll!LdrGetProcedureAddress at offset NT_BODY_JMP (+24 x64, +14 i386) with an
 * external FF 25 [slot] or (x64) E8 rel32 detour while leaving the thunk head intact must
 * still be detected as hooked by GetProcAddress -> tt_ntdll_hooked_slow. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN64
#define BODY_JMP_OFF 24u
#else
#define BODY_JMP_OFF 14u
#endif

typedef LONG NTSTATUS_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} ANSI_STRING_;

static int g_hits;
static const uintptr_t SENTINEL_PROC = (uintptr_t)0x12345670u;

static NTSTATUS_ WINAPI hook_ldr_gpa(HMODULE mod, const ANSI_STRING_ *name, ULONG ord, void **out)
{
    (void)mod; (void)name; (void)ord;
    g_hits++;
    if (out) *out = (void *)SENTINEL_PROC;
    return 0;
}

#ifdef _WIN64
static uint8_t *alloc_near_rwx(void *target)
{
    uintptr_t base = ((uintptr_t)target + 0x100000u) & ~(uintptr_t)0xFFFFu;
    for (int i = 0; i < 4096; i++) {
        uintptr_t cand = base + (uintptr_t)i * 0x10000u;
        intptr_t diff = (intptr_t)cand - (intptr_t)target;
        if (diff > 0x70000000LL || diff < -0x70000000LL) break;
        void *p = VirtualAlloc((void *)cand, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t *)p;
    }
    base = ((uintptr_t)target - 0x100000u) & ~(uintptr_t)0xFFFFu;
    for (int i = 0; i < 4096 && base > 0x100000u; i++) {
        uintptr_t cand = base - (uintptr_t)i * 0x10000u;
        intptr_t diff = (intptr_t)cand - (intptr_t)target;
        if (diff > 0x70000000LL || diff < -0x70000000LL) break;
        void *p = VirtualAlloc((void *)cand, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t *)p;
    }
    return NULL;
}
#endif

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL: " fmt "\n", ##__VA_ARGS__); fails++; } \
} while (0)

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    uint8_t *fn = (uint8_t *)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    FARPROC orig_cfw = GetProcAddress(k32, "CreateFileW");
    CHECK(fn != NULL && orig_cfw != NULL, "resolve ntdll!LdrGetProcedureAddress / kernel32!CreateFileW");
    if (!fn || !orig_cfw) return 1;

    uint8_t saved[8];
    memcpy(saved, fn + BODY_JMP_OFF, sizeof saved);
    DWORD oldp = 0;
    CHECK(VirtualProtect(fn, 32, PAGE_EXECUTE_READWRITE, &oldp), "VirtualProtect RWX gle=%lu", GetLastError());

    /* Case 1: FF 25 external slot at BODY_JMP_OFF (leaving thunk head bytes untouched) */
#ifdef _WIN64
    uint8_t *near_pg = alloc_near_rwx(fn);
    CHECK(near_pg != NULL, "alloc_near_rwx");
    if (near_pg) {
        void *hk = (void *)hook_ldr_gpa;
        memcpy(near_pg, &hk, sizeof hk);
        int64_t disp = (int64_t)((uintptr_t)near_pg - ((uintptr_t)fn + BODY_JMP_OFF + 6u));
        int32_t d32 = (int32_t)disp;
        fn[BODY_JMP_OFF] = 0xFF; fn[BODY_JMP_OFF + 1] = 0x25;
        memcpy(fn + BODY_JMP_OFF + 2, &d32, 4);
        FlushInstructionCache(GetCurrentProcess(), fn, 32);

        g_hits = 0;
        FARPROC r = GetProcAddress(k32, "CreateFileW");
        CHECK(g_hits == 1 && (uintptr_t)r == SENTINEL_PROC,
              "x64 FF 25 at +24: hits=%d r=%p", g_hits, (void *)r);

        /* Case 2: E8 rel32 external call at BODY_JMP_OFF (leaving thunk head bytes untouched) */
        uint8_t *tramp = near_pg + 64;
        /* pop rax (discard E8 return addr); mov rax, hook_ldr_gpa; jmp rax */
        tramp[0] = 0x58;
        tramp[1] = 0x48; tramp[2] = 0xB8;
        memcpy(tramp + 3, &hk, 8);
        tramp[11] = 0xFF; tramp[12] = 0xE0;
        int64_t rel = (int64_t)((uintptr_t)tramp - ((uintptr_t)fn + BODY_JMP_OFF + 5u));
        int32_t r32 = (int32_t)rel;
        fn[BODY_JMP_OFF] = 0xE8;
        memcpy(fn + BODY_JMP_OFF + 1, &r32, 4);
        fn[BODY_JMP_OFF + 5] = 0x90;
        FlushInstructionCache(GetCurrentProcess(), fn, 32);

        g_hits = 0;
        r = GetProcAddress(k32, "CreateFileW");
        CHECK(g_hits == 1 && (uintptr_t)r == SENTINEL_PROC,
              "x64 E8 at +24: hits=%d r=%p", g_hits, (void *)r);

        memcpy(fn + BODY_JMP_OFF, saved, sizeof saved);
        FlushInstructionCache(GetCurrentProcess(), fn, 32);
        VirtualFree(near_pg, 0, MEM_RELEASE);
    }
#else
    static void *slot32;
    slot32 = (void *)hook_ldr_gpa;
    uint32_t abs_slot = (uint32_t)(uintptr_t)&slot32;
    fn[BODY_JMP_OFF] = 0xFF; fn[BODY_JMP_OFF + 1] = 0x25;
    memcpy(fn + BODY_JMP_OFF + 2, &abs_slot, 4);
    FlushInstructionCache(GetCurrentProcess(), fn, 32);

    g_hits = 0;
    FARPROC r = GetProcAddress(k32, "CreateFileW");
    CHECK(g_hits == 1 && (uintptr_t)r == SENTINEL_PROC,
          "i386 FF 25 at +14: hits=%d r=%p", g_hits, (void *)r);

    memcpy(fn + BODY_JMP_OFF, saved, sizeof saved);
    FlushInstructionCache(GetCurrentProcess(), fn, 32);
#endif

    VirtualProtect(fn, 32, oldp, &oldp);
    g_hits = 0;
    FARPROC restored = GetProcAddress(k32, "CreateFileW");
    CHECK(g_hits == 0 && restored == orig_cfw, "restored CreateFileW: hits=%d got=%p want=%p",
          g_hits, (void *)restored, (void *)orig_cfw);

    if (fails) return 1;
    printf("TEST_NTDLL_BODY_JMP_1440 OK\n");
    return 0;
}
