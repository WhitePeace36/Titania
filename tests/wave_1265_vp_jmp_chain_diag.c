/* Wave 1265: TITANIA_DEBUG>=1 trace_vp_exec basic-block jump-chain diagnostic
 * regression test (x64 + i386):
 *  1. Dynamic RX trampoline calls Sleep(0) then follows:
 *       hop0: nop; jmp rel32 hop1
 *       hop1: nop; mov eax, 0x90c3ebe9 (embedded e9/eb/c3 in imm32); mov eax, [rsp/esp]; jmp rel8 hop2
 *       hop2: or eax, 1; jz +0x10 (logs both taken and fall)
 *       hop3: epilog + ret (terminates cleanly)
 *     followed by VirtualProtect(..., PAGE_EXECUTE_READWRITE) under TITANIA_DEBUG=1.
 *  2. Worker thread: trampoline with jz -> epilog and fallthrough jmp rel32 back to hop0
 *     verifies visited[] loop detection terminates immediately.
 *  3. Under TITANIA_DEBUG=0, exits cleanly with zero log output.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void (WINAPI *dyn_sleep_t)(DWORD);

static void write_epilog(uint8_t *dst)
{
#ifdef _WIN64
    static const uint8_t ep[5] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 }; /* add rsp, 0x28; ret */
#else
    static const uint8_t ep[3] = { 0xC2, 0x04, 0x00 };             /* ret 4 */
#endif
    memcpy(dst, ep, sizeof ep);
}

static size_t write_call_sleep(uint8_t *dst, uintptr_t sleep_addr)
{
#ifdef _WIN64
    uint8_t stub[16] = {
        0x48, 0x83, 0xEC, 0x28,                     /* sub rsp, 0x28 */
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,         /* movabs rax, Sleep */
        0xFF, 0xD0                                  /* call rax */
    };
    memcpy(stub + 6, &sleep_addr, 8);
    memcpy(dst, stub, sizeof stub);
    return sizeof stub;
#else
    uint8_t stub[11] = {
        0xFF, 0x74, 0x24, 0x04,                     /* push [esp+4] */
        0xB8, 0, 0, 0, 0,                           /* mov eax, Sleep */
        0xFF, 0xD0                                  /* call eax */
    };
    memcpy(stub + 5, &sleep_addr, 4);
    memcpy(dst, stub, sizeof stub);
    return sizeof stub;
#endif
}

static DWORD WINAPI worker_loop_chain(LPVOID arg)
{
    uintptr_t sleep_addr = (uintptr_t)arg;
    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code_pg || !target) return 1;

    uint8_t *thunk = code_pg + 0x100;
    size_t call_len = write_call_sleep(thunk, sleep_addr);
    uint8_t *hop0 = thunk + call_len;
    /* hop0: xor eax, eax; jz +5 (to epilog); jmp rel32 -9 (back to hop0 -> cycle) */
    static const uint8_t body[9] = {
        0x31, 0xC0,                                 /* xor eax, eax */
        0x74, 0x05,                                 /* jz +5 */
        0xE9, 0xF7, 0xFF, 0xFF, 0xFF                /* jmp rel32 -9 -> hop0 */
    };
    memcpy(hop0, body, sizeof body);
    write_epilog(hop0 + sizeof body);

    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x1000, PAGE_EXECUTE_READ, &oldp)) return 2;
    ((dyn_sleep_t)(void *)thunk)(0);

    memset(target, 0x90, 0x100);
    BOOL ok = VirtualProtect(target, 0x1000, PAGE_EXECUTE_READWRITE, &oldp);
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);
    return ok ? 0 : 3;
}

int main(void)
{
    uintptr_t sleep_addr = (uintptr_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
    if (!sleep_addr) { printf("FAIL: GetProcAddress(Sleep)\n"); return 1; }

    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code_pg || !target) { printf("FAIL: VirtualAlloc\n"); return 1; }

    uint8_t *thunk = code_pg + 0x100;
    size_t call_len = write_call_sleep(thunk, sleep_addr);
    uint8_t *hop0 = thunk + call_len;
    uint8_t *hop1 = code_pg + 0x200;
    uint8_t *hop2 = code_pg + 0x240;

    /* hop0: nop; jmp rel32 hop1 */
    hop0[0] = 0x90;
    hop0[1] = 0xE9;
    int32_t rel1 = (int32_t)((intptr_t)hop1 - (intptr_t)(hop0 + 6));
    memcpy(hop0 + 2, &rel1, 4);

    /* hop1: nop; mov eax, 0x90c3ebe9; mov eax, [rsp/esp]; jmp rel8 hop2 */
    static const uint8_t blk1[11] = {
        0x90,                                       /* nop */
        0xB8, 0xE9, 0xEB, 0xC3, 0x90,               /* mov eax, 0x90c3ebe9 */
        0x8B, 0x04, 0x24,                           /* mov eax, [rsp/esp] */
        0xEB, 0x35                                  /* jmp rel8 +0x35 -> hop2 */
    };
    memcpy(hop1, blk1, sizeof blk1);

    /* hop2: or eax, 1; jz +0x10 (fall -> hop2+5 = hop3, taken -> hop2+0x15) */
    static const uint8_t blk2[5] = {
        0x83, 0xC8, 0x01,                           /* or eax, 1 */
        0x74, 0x10                                  /* jz +0x10 */
    };
    memcpy(hop2, blk2, sizeof blk2);
    write_epilog(hop2 + 5);
    write_epilog(hop2 + 0x15);

    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x1000, PAGE_EXECUTE_READ, &oldp)) {
        printf("FAIL: VirtualProtect(code_pg)\n");
        return 1;
    }
    ((dyn_sleep_t)(void *)thunk)(0);

    memset(target, 0x90, 0x100);
    if (!VirtualProtect(target, 0x1000, PAGE_EXECUTE_READWRITE, &oldp)) {
        printf("FAIL: VirtualProtect(target)\n");
        return 1;
    }
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);

    HANDLE th = CreateThread(NULL, 0, worker_loop_chain, (LPVOID)sleep_addr, 0, NULL);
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

    printf("WAVE_1265 OK\n");
    return 0;
}
