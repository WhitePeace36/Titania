/* Wave 1253: BO4 / AoE3 TITANIA_DEBUG>=1 diagnostics regression test (x64 + i386):
 *  1. VEH returning EXCEPTION_CONTINUE_EXECUTION (-1) on 0xC0000096 and 0xC000001D emits
 *     VEH-cont with orig_pc -> modified Rip/Eip, Rsp/Esp, regs, and 64B target code.
 *  2. trace_vp_exec widens vp code[0] to [-0x580..+0x40] (1472B, chunked so tt_log never
 *     truncates) on the first 8 hits while keeping vp code[1] at [-0x80..+0x40] and safely
 *     handling a PAGE_NOACCESS boundary immediately before the caller page.
 *  3. Stop-time stack dumper generalized to SIGINT: GUI/non-handler processes killed by
 *     SIGINT emit "SIGINT: thread stacks" and exit with SIGINT / 0xC000013A, while console
 *     apps with registered SetConsoleCtrlHandler handlers remain unchanged.
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static jmp_buf g_cont_jb;
static volatile int g_arm_veh;
static volatile int g_veh_hits;
static volatile DWORD g_expect_code;
static uintptr_t g_land_stack[4096] __attribute__((aligned(16)));

static void __attribute__((noinline)) cont_landing(void)
{
    volatile unsigned x = 0x1253u;
    x ^= (unsigned)g_veh_hits;
    (void)x;
    longjmp(g_cont_jb, 1);
}

static LONG CALLBACK veh_continue_exec_handler(EXCEPTION_POINTERS *ep)
{
    if (g_arm_veh && ep && ep->ExceptionRecord && ep->ContextRecord &&
        ep->ExceptionRecord->ExceptionCode == g_expect_code) {
        g_arm_veh = 0;
        g_veh_hits++;
#ifdef _WIN64
        ep->ContextRecord->Rip = (DWORD64)(ULONG_PTR)cont_landing;
        ep->ContextRecord->Rsp = ((DWORD64)(ULONG_PTR)&g_land_stack[3840] & ~15ULL) - 8ULL;
        ep->ContextRecord->Rax = 0x12530001ULL;
        ep->ContextRecord->Rcx = 0x12530002ULL;
        ep->ContextRecord->Rdx = 0x12530003ULL;
        ep->ContextRecord->Rbx = 0x12530004ULL;
#else
        ep->ContextRecord->Eip = (DWORD)(ULONG_PTR)cont_landing;
        ep->ContextRecord->Esp = ((DWORD)(ULONG_PTR)&g_land_stack[3840] & ~15u) - 4u;
        ep->ContextRecord->Eax = 0x12530001u;
        ep->ContextRecord->Ecx = 0x12530002u;
        ep->ContextRecord->Edx = 0x12530003u;
        ep->ContextRecord->Ebx = 0x12530004u;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int __attribute__((noinline)) run_veh_cont(DWORD code)
{
    int before = g_veh_hits;
    if (!setjmp(g_cont_jb)) {
        g_expect_code = code;
        g_arm_veh = 1;
        RaiseException(code, 0, 0, NULL);
        return 0;
    }
    g_arm_veh = 0;
    return g_veh_hits == before + 1;
}

/* Pad >= 0x600 bytes of executable code immediately before vp_wide_inner so [ra-0x580..ra+0x40]
 * is guaranteed readable on both x64 and i386. */
static int __attribute__((noinline)) vp_wide_inner(void *p, SIZE_T sz, DWORD prot, DWORD *oldp)
{
    __asm__ volatile(".rept 1536\n\tnop\n\t.endr");
    volatile unsigned pad = 0x1253u;
    BOOL ok = VirtualProtect(p, sz, prot, oldp);
    return ok ? (int)(pad & 1u) : 0;
}

static int __attribute__((noinline)) vp_wide_outer(void *p, SIZE_T sz, DWORD prot, DWORD *oldp)
{
    volatile unsigned pad = 0x2253u;
    int r = vp_wide_inner(p, sz, prot, oldp);
    return r + (int)(pad & 0u);
}

typedef BOOL (WINAPI *vp_fn_t)(void *, SIZE_T, DWORD, DWORD *);

static int test_page_boundary_caller(void)
{
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t *target = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pages || !target) return 0;
    memset(target, 0x90, 0x400);
    DWORD oldp = 0;
    if (!VirtualProtect(pages, 0x1000, PAGE_NOACCESS, &oldp)) return 0;

    uint8_t *thunk = pages + 0x1020;
    uintptr_t vp_addr = (uintptr_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "VirtualProtect");
    if (!vp_addr) return 0;
#ifdef _WIN64
    uint8_t code[21] = {
        0x48, 0x83, 0xEC, 0x28,                         /* sub rsp, 0x28 */
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,             /* movabs rax, VirtualProtect */
        0xFF, 0xD0,                                     /* call rax */
        0x48, 0x83, 0xC4, 0x28,                         /* add rsp, 0x28 */
        0xC3                                            /* ret */
    };
    memcpy(code + 6, &vp_addr, 8);
    memcpy(thunk, code, sizeof code);
#else
    uint8_t code[26] = {
        0xFF, 0x74, 0x24, 0x10,                         /* push [esp+16] (oldp) */
        0xFF, 0x74, 0x24, 0x10,                         /* push [esp+16] (prot) */
        0xFF, 0x74, 0x24, 0x10,                         /* push [esp+16] (sz) */
        0xFF, 0x74, 0x24, 0x10,                         /* push [esp+16] (addr) */
        0xB8, 0, 0, 0, 0,                               /* mov eax, VirtualProtect */
        0xFF, 0xD0,                                     /* call eax */
        0xC2, 0x10, 0x00                                /* ret 16 */
    };
    memcpy(code + 17, &vp_addr, 4);
    memcpy(thunk, code, sizeof code);
#endif
    if (!VirtualProtect(pages + 0x1000, 0x1000, PAGE_EXECUTE_READ, &oldp)) return 0;
    vp_fn_t call_vp = (vp_fn_t)(void *)thunk;
    BOOL ok = call_vp(target, 0x400, PAGE_EXECUTE_READWRITE, &oldp);
    VirtualFree(target, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
    return ok && oldp == PAGE_READWRITE;
}

static void touch_ready(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (f) { fputs("ready\n", f); fclose(f); }
}

static BOOL WINAPI con_ctrl_handler(DWORD ev)
{
    (void)ev;
    ExitProcess(42);
    return TRUE;
}

static int run_sigint_parent(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64], evname[64];
    if (!GetModuleFileNameA(NULL, self, sizeof self)) return 0;
    snprintf(evname, sizeof evname, "Local\\w1253_sig_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
    if (!ev) return 0;
    snprintf(cmd, sizeof cmd, "\"%s\" sigint-child %s", self, evname);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NEW_PROCESS_GROUP, NULL, NULL, &si, &pi)) {
        CloseHandle(ev);
        return 0;
    }
    int ok = 0;
    if (WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0) {
        if (GenerateConsoleCtrlEvent(CTRL_C_EVENT, pi.dwProcessId) &&
            WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0) {
            DWORD ec = 0;
            if (GetExitCodeProcess(pi.hProcess, &ec) && ec == 0xC000013Au)
                ok = 1;
            else
                printf("FAIL: child exit code=0x%lx (want 0xC000013A)\n", (unsigned long)ec);
        } else {
            printf("FAIL: GenerateConsoleCtrlEvent/wait failed err=%lu\n", (unsigned long)GetLastError());
            TerminateProcess(pi.hProcess, 1);
        }
    } else {
        printf("FAIL: child ready event timeout\n");
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "gui-hang") == 0) {
        FreeConsole();
        touch_ready(argv[2]);
        Sleep(10000);
        return 1;
    }
    if (argc >= 3 && strcmp(argv[1], "con-handler") == 0) {
        if (!SetConsoleCtrlHandler(con_ctrl_handler, TRUE)) return 2;
        touch_ready(argv[2]);
        Sleep(10000);
        return 1;
    }
    if (argc >= 3 && strcmp(argv[1], "sigint-child") == 0) {
        /* Re-enable CTRL_C_EVENT without registering any handler so ctrl_default_end() runs */
        SetConsoleCtrlHandler(NULL, FALSE);
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        Sleep(10000);
        return 1;
    }
    if (argc >= 2 && strcmp(argv[1], "sigint-parent") == 0) {
        if (!run_sigint_parent()) return 1;
        printf("WAVE_1253_SIGINT_PARENT OK\n");
        return 0;
    }

    /* 1. VEH returning EXCEPTION_CONTINUE_EXECUTION on 0xC0000096 and 0xC000001D */
    void *vh = AddVectoredExceptionHandler(1, veh_continue_exec_handler);
    if (!vh) { printf("FAIL: AddVectoredExceptionHandler\n"); return 1; }
    if (!run_veh_cont(0xC0000096u)) { printf("FAIL: VEH cont 0xC0000096\n"); return 1; }
    if (!run_veh_cont(0xC000001Du)) { printf("FAIL: VEH cont 0xC000001D\n"); return 1; }
    RemoveVectoredExceptionHandler(vh);

    /* 2. Widened vp code[0] (0x400 RWX right against PAGE_NOACCESS) + leading PAGE_NOACCESS caller */
    uint8_t *blk = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!blk) { printf("FAIL: VirtualAlloc\n"); return 1; }
    memset(blk + 0xC00, 0x90, 0x400);
    DWORD oldp = 0;
    if (!VirtualProtect(blk + 0x1000, 0x1000, PAGE_NOACCESS, &oldp)) {
        printf("FAIL: guard PAGE_NOACCESS\n");
        return 1;
    }
    if (!vp_wide_outer(blk + 0xC00, 0x400, PAGE_EXECUTE_READWRITE, &oldp) || oldp != PAGE_READWRITE) {
        printf("FAIL: vp_wide_outer old=%#lx\n", (unsigned long)oldp);
        return 1;
    }
    VirtualFree(blk, 0, MEM_RELEASE);

    if (!test_page_boundary_caller()) {
        printf("FAIL: test_page_boundary_caller\n");
        return 1;
    }

    printf("WAVE_1253 OK\n");
    return 0;
}
