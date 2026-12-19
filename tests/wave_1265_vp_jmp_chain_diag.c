/* Wave 1265 + Wave 1267 + diag-vp-ret-bfs: TITANIA_DEBUG>=1 trace_vp_exec basic-block
 * jump-chain, multi-level BFS across JCC + movabs+(indirect-jmp|ret 0xC3), x64 RIP-relative
 * annotation (PAGE_GUARD-safe + module symbol resolution), and distinct[1] regression test:
 *  1. Dynamic RX trampoline calls Sleep(0) then follows:
 *       hop0: nop; jmp rel32 hop1
 *       hop1: nop; mov eax, 0x90c3ebe9 (embedded e9/eb/c3 in imm32); mov eax, [rsp/esp]; jmp rel8 hop2
 *       hop2: or eax, 1; jz +0x10 (logs both taken and fall)
 *       hop3: epilog + ret (terminates cleanly)
 *     followed by VirtualProtect(..., PAGE_EXECUTE_READWRITE) under TITANIA_DEBUG=1.
 *  2. Worker thread 1: trampoline with jz -> epilog and fallthrough jmp rel32 back to hop0
 *     verifies visited[] loop detection terminates immediately.
 *  3. Worker thread 2: two distinct Sleep(0) sites before VirtualProtect(RWX):
 *     - site1 (distinct[1]): nop; jmp rel8 +4 -> epilog+ret (both x64 and i386)
 *     - site2 (distinct[0]): on x64, mov rax, [rip+disp32] (0x1122334455667788) +
 *       lea rcx, [rip+disp32] (PAGE_GUARD page, must not be read or lifted) +
 *       movabs rbp, armA; movabs rdx, armB; test rax, rax; cmove rbp, rdx;
 *       mov [rsp-8], rbp; jmp qword ptr [rsp-8] -> verifies RIP-rel value, PAGE_GUARD
 *       preservation, and BOTH arm[0] and arm[1] chains!
 *  4. Under TITANIA_DEBUG=0, exits cleanly with zero log output.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void (WINAPI *dyn_sleep_t)(DWORD);
typedef void (WINAPI *dyn_void_t)(void);
#ifdef _WIN64
typedef uint64_t (WINAPI *dyn_sleep_u64_t)(DWORD);
#endif

static BOOL WINAPI dummy_enum_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd;
    (void)lp;
    return FALSE;
}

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

static DWORD WINAPI worker_rip_branch_and_distinct(LPVOID arg)
{
    uintptr_t sleep_addr = (uintptr_t)arg;
    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code_pg || !target) return 1;

    /* site1 (becomes distinct[1]): Sleep(0) -> nop; jmp rel8 +4 -> epilog+ret */
    uint8_t *site1 = code_pg + 0x100;
    size_t call_len1 = write_call_sleep(site1, sleep_addr);
    uint8_t *s1_hop0 = site1 + call_len1;
    static const uint8_t s1_body[7] = { 0x90, 0xEB, 0x04, 0xCC, 0xCC, 0xCC, 0xCC };
    memcpy(s1_hop0, s1_body, sizeof s1_body);
    write_epilog(s1_hop0 + sizeof s1_body);

    /* site2 (becomes distinct[0]) */
    uint8_t *site2 = code_pg + 0x200;
#ifdef _WIN64
    uint64_t sentinel = 0x1122334455667788ULL;
    uint64_t guard_sentinel = 0xDEAD0000BEEF0001ULL;
    uint8_t *val_slot = code_pg + 0x800;
    uint8_t *guard_pg = code_pg + 0x1000;
    memcpy(val_slot, &sentinel, sizeof sentinel);
    memcpy(guard_pg, &guard_sentinel, sizeof guard_sentinel);

    uint8_t *armA = code_pg + 0x300;
    static const uint8_t armA_code[13] = {
        0x90, 0xEB, 0x04, 0xCC, 0xCC, 0xCC, 0xCC,   /* nop; jmp rel8 +4; int3*4 */
        0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3          /* add rsp, 0x20; pop rbp; ret */
    };
    memcpy(armA, armA_code, sizeof armA_code);

    uint8_t *armB = code_pg + 0x340;
    static const uint8_t armB_code[8] = {
        0x90, 0x90,                                 /* nop; nop */
        0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3          /* add rsp, 0x20; pop rbp; ret */
    };
    memcpy(armB, armB_code, sizeof armB_code);

    uint8_t *p = site2;
    /* push rbp; sub rsp, 0x20; movabs rax, Sleep; call rax */
    p[0] = 0x55;
    p[1] = 0x48; p[2] = 0x83; p[3] = 0xEC; p[4] = 0x20;
    p[5] = 0x48; p[6] = 0xB8;
    memcpy(p + 7, &sleep_addr, 8);
    p[15] = 0xFF; p[16] = 0xD0;
    p += 17;

    /* mov rax, [rip + disp32] -> val_slot (0x1122334455667788) */
    p[0] = 0x48; p[1] = 0x8B; p[2] = 0x05;
    int32_t d_val = (int32_t)((intptr_t)val_slot - (intptr_t)(p + 7));
    memcpy(p + 3, &d_val, 4);
    p += 7;

    /* lea rcx, [rip + disp32] -> guard_pg (PAGE_GUARD: must not be read or lifted) */
    p[0] = 0x48; p[1] = 0x8D; p[2] = 0x0D;
    int32_t d_grd = (int32_t)((intptr_t)guard_pg - (intptr_t)(p + 7));
    memcpy(p + 3, &d_grd, 4);
    p += 7;

    /* movabs rbp, armA; movabs rdx, armB */
    uintptr_t a_addr = (uintptr_t)armA, b_addr = (uintptr_t)armB;
    p[0] = 0x48; p[1] = 0xBD; memcpy(p + 2, &a_addr, 8); p += 10;
    p[0] = 0x48; p[1] = 0xBA; memcpy(p + 2, &b_addr, 8); p += 10;

    /* test rax, rax; cmove rbp, rdx; mov [rsp-8], rbp; jmp qword ptr [rsp-8] */
    static const uint8_t tail[16] = {
        0x48, 0x85, 0xC0,                           /* test rax, rax */
        0x48, 0x0F, 0x44, 0xEA,                     /* cmove rbp, rdx */
        0x48, 0x89, 0x6C, 0x24, 0xF8,               /* mov [rsp-8], rbp */
        0xFF, 0x64, 0x24, 0xF8                      /* jmp qword ptr [rsp-8] */
    };
    memcpy(p, tail, sizeof tail);
#else
    size_t call_len2 = write_call_sleep(site2, sleep_addr);
    site2[call_len2] = 0x90;
    site2[call_len2 + 1] = 0x90;
    write_epilog(site2 + call_len2 + 2);
#endif

    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x1000, PAGE_EXECUTE_READ, &oldp)) return 2;
#ifdef _WIN64
    if (!VirtualProtect(guard_pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp)) return 3;
#endif

    ((dyn_sleep_t)(void *)site1)(0);
#ifdef _WIN64
    uint64_t got_val = ((dyn_sleep_u64_t)(void *)site2)(0);
    if (got_val != sentinel) return 4;
#else
    ((dyn_sleep_t)(void *)site2)(0);
#endif

    memset(target, 0x90, 0x100);
    BOOL ok = VirtualProtect(target, 0x1000, PAGE_EXECUTE_READWRITE, &oldp);
#ifdef _WIN64
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(guard_pg, &mbi, sizeof mbi) || !(mbi.Protect & PAGE_GUARD)) ok = FALSE;
#endif
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);
    return ok ? 0 : 5;
}

#ifdef _WIN64
static DWORD WINAPI worker_ret_bfs_and_rip_sym(LPVOID arg)
{
    uintptr_t sleep_addr = (uintptr_t)arg;
    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!code_pg || !target) return 1;

    uint8_t *sym_slot = code_pg + 0x800;
    uint64_t sym_val = (uint64_t)sleep_addr;
    memcpy(sym_slot, &sym_val, sizeof sym_val);

    uint8_t *armA = code_pg + 0x300;
    static const uint8_t armA_code[8] = {
        0x90, 0x90, 0x90,                           /* nop; nop; nop */
        0x48, 0x83, 0xC4, 0x28, 0xC3                /* add rsp, 0x28; ret */
    };
    memcpy(armA, armA_code, sizeof armA_code);

    uint8_t *armB2 = code_pg + 0x380;
    static const uint8_t armB2_code[6] = {
        0x90,                                       /* nop */
        0x48, 0x83, 0xC4, 0x28, 0xC3                /* add rsp, 0x28; ret */
    };
    memcpy(armB2, armB2_code, sizeof armB2_code);

    /* armB (d=1): nested 2nd-level movabs + ret -> armB2 (d=2) */
    uint8_t *armB = code_pg + 0x340;
    uintptr_t b2_addr = (uintptr_t)armB2;
    armB[0] = 0x50;                                 /* push rax */
    armB[1] = 0x48; armB[2] = 0xB9;                 /* movabs rcx, armB2 */
    memcpy(armB + 3, &b2_addr, 8);
    armB[11] = 0x48; armB[12] = 0x89; armB[13] = 0x0C; armB[14] = 0x24; /* mov [rsp], rcx */
    armB[15] = 0xC3;                                /* ret */

    /* site: Sleep(0) -> mov rax, [rip+sym_slot]; push rbp; movabs rbp, armA;
     * xchg [rsp], rbp; movabs rcx, armB; mov rdx, [rsp]; test rax, rax;
     * cmovne rdx, rcx; mov [rsp], rdx; ret (48 B) */
    uint8_t *site = code_pg + 0x100;
    size_t call_len = write_call_sleep(site, sleep_addr);
    uint8_t *p = site + call_len;
    p[0] = 0x48; p[1] = 0x8B; p[2] = 0x05;
    int32_t d_sym = (int32_t)((intptr_t)sym_slot - (intptr_t)(p + 7));
    memcpy(p + 3, &d_sym, 4);
    p += 7;
    p[0] = 0x55;                                    /* push rbp */
    p += 1;
    uintptr_t a_addr = (uintptr_t)armA, b_addr = (uintptr_t)armB;
    p[0] = 0x48; p[1] = 0xBD; memcpy(p + 2, &a_addr, 8); p += 10; /* movabs rbp, armA */
    p[0] = 0x48; p[1] = 0x87; p[2] = 0x2C; p[3] = 0x24; p += 4;   /* xchg [rsp], rbp */
    p[0] = 0x48; p[1] = 0xB9; memcpy(p + 2, &b_addr, 8); p += 10; /* movabs rcx, armB */
    static const uint8_t tail[16] = {
        0x48, 0x8B, 0x14, 0x24,                     /* mov rdx, [rsp] */
        0x48, 0x85, 0xC0,                           /* test rax, rax */
        0x48, 0x0F, 0x45, 0xD1,                     /* cmovne rdx, rcx */
        0x48, 0x89, 0x14, 0x24,                     /* mov [rsp], rdx */
        0xC3                                        /* ret */
    };
    memcpy(p, tail, sizeof tail);

    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x1000, PAGE_EXECUTE_READ, &oldp)) return 2;
    uint64_t got_val = ((dyn_sleep_u64_t)(void *)site)(0);
    if (got_val != sym_val) return 3;

    memset(target, 0x90, 0x100);
    BOOL ok = VirtualProtect(target, 0x1000, PAGE_EXECUTE_READWRITE, &oldp);
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);
    return ok ? 0 : 4;
}
#endif

static DWORD WINAPI worker_coalesce_enumwin_and_heap_hdr(LPVOID arg)
{
    uintptr_t sleep_addr = (uintptr_t)arg;
    HMODULE u32 = LoadLibraryA("user32.dll");
    uintptr_t enumwin_addr = u32 ? (uintptr_t)(void *)GetProcAddress(u32, "EnumWindows") : 0;
    if (!enumwin_addr) return 1;

    uint8_t *code_pg = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint32_t *heap_hdr = (uint32_t *)HeapAlloc(GetProcessHeap(), 0, 16);
    if (!code_pg || !target || !heap_hdr) return 2;
    heap_hdr[0] = 0x00000007u;
    heap_hdr[1] = 0xCAFEBABEu;
    heap_hdr[2] = 0x12345678u;
    heap_hdr[3] = 0x9ABCDEF0u;

    /* Two distinct Sleep stubs: early_stub (called once, ms=2) and rep_stub (called 12x, ms=1) */
    uint8_t *early_stub = code_pg + 0x080;
    size_t cl = write_call_sleep(early_stub, sleep_addr);
    write_epilog(early_stub + cl);

    uint8_t *rep_stub = code_pg + 0x100;
    cl = write_call_sleep(rep_stub, sleep_addr);
    write_epilog(rep_stub + cl);

    /* EnumWindows trampoline: calls EnumWindows(dummy_enum_cb, 0), followed by a branchable chain */
    uint8_t *ew_thunk = code_pg + 0x200;
    uintptr_t cb_addr = (uintptr_t)(void *)dummy_enum_cb;
#ifdef _WIN64
    uint8_t *guard_pg = code_pg + 0x1000;
    uint64_t guard_data = 0xDEAD1234BEEF5678ULL;
    memcpy(guard_pg, &guard_data, sizeof guard_data);

    uint8_t *ptr_heap = code_pg + 0x800;
    uint8_t *ptr_guard = code_pg + 0x808;
    uint64_t heap_u64 = (uint64_t)(uintptr_t)heap_hdr;
    uint64_t guard_u64 = (uint64_t)(uintptr_t)guard_pg;
    memcpy(ptr_heap, &heap_u64, sizeof heap_u64);
    memcpy(ptr_guard, &guard_u64, sizeof guard_u64);

    uint8_t *p = ew_thunk;
    /* sub rsp, 0x28; movabs rcx, cb_addr; xor edx, edx; movabs rax, enumwin_addr; call rax */
    p[0] = 0x48; p[1] = 0x83; p[2] = 0xEC; p[3] = 0x28; p += 4;
    p[0] = 0x48; p[1] = 0xB9; memcpy(p + 2, &cb_addr, 8); p += 10;
    p[0] = 0x31; p[1] = 0xD2; p += 2;
    p[0] = 0x48; p[1] = 0xB8; memcpy(p + 2, &enumwin_addr, 8); p += 10;
    p[0] = 0xFF; p[1] = 0xD0; p += 2;

    /* hop0 (19 B): mov rax, [rip+ptr_heap]; mov rdx, [rip+ptr_guard]; test rax, rax; jz +0x10 */
    p[0] = 0x48; p[1] = 0x8B; p[2] = 0x05;
    int32_t d_heap = (int32_t)((intptr_t)ptr_heap - (intptr_t)(p + 7));
    memcpy(p + 3, &d_heap, 4);
    p += 7;
    p[0] = 0x48; p[1] = 0x8B; p[2] = 0x15;
    int32_t d_guard = (int32_t)((intptr_t)ptr_guard - (intptr_t)(p + 7));
    memcpy(p + 3, &d_guard, 4);
    p += 7;
    p[0] = 0x48; p[1] = 0x85; p[2] = 0xC0;          /* test rax, rax */
    p[3] = 0x74; p[4] = 0x10;                       /* jz +0x10 */
    p += 5;
    /* hop1 (fall, 5 B): add rsp, 0x28; ret */
    write_epilog(p);
    /* taken (at p + 0x10, 6 B): nop; add rsp, 0x28; ret */
    p[0x10] = 0x90;
    write_epilog(p + 0x11);
#else
    uint8_t *p = ew_thunk;
    /* push 0; push cb_addr; mov eax, enumwin_addr; call eax */
    p[0] = 0x6A; p[1] = 0x00; p += 2;
    p[0] = 0x68; memcpy(p + 1, &cb_addr, 4); p += 5;
    p[0] = 0xB8; memcpy(p + 1, &enumwin_addr, 4); p += 5;
    p[0] = 0xFF; p[1] = 0xD0; p += 2;
    /* hop0 (5 B): or eax, 1; jz +0x10 */
    p[0] = 0x83; p[1] = 0xC8; p[2] = 0x01;
    p[3] = 0x74; p[4] = 0x10;
    p += 5;
    /* hop1 (fall, 1 B): ret */
    p[0] = 0xC3;
    /* taken (at p + 0x10, 2 B): nop; ret */
    p[0x10] = 0x90;
    p[0x11] = 0xC3;
#endif

    DWORD oldp = 0;
    if (!VirtualProtect(code_pg, 0x1000, PAGE_EXECUTE_READ, &oldp)) return 3;
#ifdef _WIN64
    if (!VirtualProtect(guard_pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp)) return 4;
#endif

    ((dyn_sleep_t)(void *)early_stub)(2);
    for (int i = 0; i < 12; i++)
        ((dyn_sleep_t)(void *)rep_stub)(1);
    ((dyn_void_t)(void *)ew_thunk)();

    memset(target, 0x90, 0x100);
    BOOL ok = VirtualProtect(target, 0x1000, PAGE_EXECUTE_READWRITE, &oldp);
#ifdef _WIN64
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(guard_pg, &mbi, sizeof mbi) || !(mbi.Protect & PAGE_GUARD)) ok = FALSE;
#endif
    HeapFree(GetProcessHeap(), 0, heap_hdr);
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(code_pg, 0, MEM_RELEASE);
    return ok ? 0 : 5;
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

    HANDLE th2 = CreateThread(NULL, 0, worker_rip_branch_and_distinct, (LPVOID)sleep_addr, 0, NULL);
    if (!th2) { printf("FAIL: CreateThread 2\n"); return 1; }
    if (WaitForSingleObject(th2, 10000) != WAIT_OBJECT_0) {
        printf("FAIL: worker 2 timeout\n");
        CloseHandle(th2);
        return 1;
    }
    ec = 99;
    GetExitCodeThread(th2, &ec);
    CloseHandle(th2);
    if (ec != 0) { printf("FAIL: worker 2 ec=%lu\n", (unsigned long)ec); return 1; }

#ifdef _WIN64
    HANDLE th3 = CreateThread(NULL, 0, worker_ret_bfs_and_rip_sym, (LPVOID)sleep_addr, 0, NULL);
    if (!th3) { printf("FAIL: CreateThread 3\n"); return 1; }
    if (WaitForSingleObject(th3, 10000) != WAIT_OBJECT_0) {
        printf("FAIL: worker 3 timeout\n");
        CloseHandle(th3);
        return 1;
    }
    ec = 99;
    GetExitCodeThread(th3, &ec);
    CloseHandle(th3);
    if (ec != 0) { printf("FAIL: worker 3 ec=%lu\n", (unsigned long)ec); return 1; }
#endif

    HANDLE th4 = CreateThread(NULL, 0, worker_coalesce_enumwin_and_heap_hdr, (LPVOID)sleep_addr, 0, NULL);
    if (!th4) { printf("FAIL: CreateThread 4\n"); return 1; }
    if (WaitForSingleObject(th4, 10000) != WAIT_OBJECT_0) {
        printf("FAIL: worker 4 timeout\n");
        CloseHandle(th4);
        return 1;
    }
    ec = 99;
    GetExitCodeThread(th4, &ec);
    CloseHandle(th4);
    if (ec != 0) { printf("FAIL: worker 4 ec=%lu\n", (unsigned long)ec); return 1; }

#ifdef _WIN64
    printf("WAVE_1265 OK x64\n");
#else
    printf("WAVE_1265 OK i386\n");
#endif
    return 0;
}
