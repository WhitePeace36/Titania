/* Wave AI (1439): regression pins for ntdll:exception x86_64 crash/bugs & ntdll:wow64 parity:
 *   1. ProcessExecuteFlags (cls=34): Win11 10.0.26100 x64 0xD (DISABLE|DISABLE_THUNK_EMULATION|PERMANENT) vs i386 0x9.
 *   2. ThreadZeroTlsCell (cls=10): zeroes TLS slot across threads without tripping user HWBP watchpoints, plus bounds/probes.
 *   3. NtQueueApcThreadEx2 (QUEUE_USER_APC_CALLBACK_DATA_CONTEXT = 0x10000) + x64 KiUserApcDispatcher Win11 0x530 layout
 *      and unwrapped apc3 (P1Home..P4Home, KCONTINUE_ARGUMENT, APC_CALLBACK_DATA, MACHINE_FRAME).
 *   4. x64 ThreadWow64Context (cls=29) query/set, RtlWow64Get/SetThreadContext, ThreadBasicInformation TEB64 +
 *      WOW64_TLS_CPURESERVED + RtlWow64GetCpuAreaInfo, zero-extended FloatSave.ControlWord, and 64->32 NtSetContextThread.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pfn_NtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtSIT)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtQueueApcThread)(HANDLE, PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS_ (WINAPI *pfn_NtQueueApcThreadEx)(HANDLE, HANDLE, PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS_ (WINAPI *pfn_NtQueueApcThreadEx2)(HANDLE, HANDLE, ULONG, PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef NTSTATUS_ (WINAPI *pfn_NtSetContextThread)(HANDLE, const CONTEXT *);
typedef NTSTATUS_ (WINAPI *pfn_RtlWow64GetThreadContext)(HANDLE, PVOID);
typedef NTSTATUS_ (WINAPI *pfn_RtlWow64SetThreadContext)(HANDLE, const VOID *);
typedef NTSTATUS_ (WINAPI *pfn_RtlWow64GetCpuAreaInfo)(PVOID, ULONG, PVOID);

typedef struct _APC_CALLBACK_DATA_ {
    ULONG_PTR Parameter;
    CONTEXT *ContextRecord;
    ULONG_PTR Reserved0;
    ULONG_PTR Reserved1;
} APC_CALLBACK_DATA_;

/* ---------------- 1. ProcessExecuteFlags ---------------- */
static void test_process_execute_flags(HMODULE ntdll)
{
    pfn_NtQIP pQip = (pfn_NtQIP)GetProcAddress(ntdll, "NtQueryInformationProcess");
    CHECK(pQip != NULL, "NtQueryInformationProcess");
    if (!pQip) return;
    ULONG val = 0, rl = 0;
#ifdef _WIN64
    const ULONG want = 0x1u | 0x4u | 0x8u; /* DISABLE | DISABLE_THUNK_EMULATION | PERMANENT */
#else
    const ULONG want = 0x1u | 0x8u;        /* DISABLE | PERMANENT */
#endif
    NTSTATUS_ st = pQip(GetCurrentProcess(), 34 /* ProcessExecuteFlags */, &val, sizeof val, &rl);
    CHECK(st == 0 && rl == sizeof val && val == want,
          "ProcessExecuteFlags st=%#lx rl=%lu val=%#lx want=%#lx",
          (unsigned long)st, (unsigned long)rl, (unsigned long)val, (unsigned long)want);
}

/* ---------------- 2. ThreadZeroTlsCell (cls=10) ---------------- */
struct tls_zero_worker_ctx {
    DWORD idx;
    HANDLE ready;
    HANDLE check_now;
    HANDLE done;
    void *before_val;
    void *after_val;
};

static DWORD WINAPI tls_zero_worker(void *arg)
{
    struct tls_zero_worker_ctx *c = (struct tls_zero_worker_ctx *)arg;
    TlsSetValue(c->idx, (void *)(uintptr_t)0xCAFEBABEu);
    c->before_val = TlsGetValue(c->idx);
    SetEvent(c->ready);
    WaitForSingleObject(c->check_now, 5000);
    c->after_val = TlsGetValue(c->idx);
    SetEvent(c->done);
    return 0;
}

#ifdef _WIN64
static volatile LONG g_hwbp_trapped = 0;
static LONG CALLBACK hwbp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP) {
        g_hwbp_trapped = 1;
        ep->ContextRecord->Dr7 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void test_thread_zero_tls_cell(HMODULE ntdll)
{
    pfn_NtSIT pSit = (pfn_NtSIT)GetProcAddress(ntdll, "NtSetInformationThread");
    CHECK(pSit != NULL, "NtSetInformationThread");
    if (!pSit) return;

    /* Negative probes */
    ULONG bad_idx = 0;
    CHECK(pSit(GetCurrentThread(), 10, &bad_idx, 2) == (NTSTATUS_)0xC0000004, "ThreadZeroTlsCell bad len");
    CHECK(pSit(GetCurrentThread(), 10, NULL, 4) == (NTSTATUS_)0xC0000005, "ThreadZeroTlsCell NULL buf");
    bad_idx = 99999;
    CHECK(pSit(GetCurrentThread(), 10, &bad_idx, 4) == 0, "ThreadZeroTlsCell out-of-range idx");

    DWORD idx = TlsAlloc();
    CHECK(idx != TLS_OUT_OF_INDEXES && idx < 64, "TlsAlloc idx=%lu", (unsigned long)idx);
    if (idx == TLS_OUT_OF_INDEXES) return;

    TlsSetValue(idx, (void *)(uintptr_t)0xDEADBEEFu);
    struct tls_zero_worker_ctx wc = { idx, CreateEventW(NULL, TRUE, FALSE, NULL),
                                      CreateEventW(NULL, TRUE, FALSE, NULL),
                                      CreateEventW(NULL, TRUE, FALSE, NULL), NULL, (void *)1 };
    HANDLE th = CreateThread(NULL, 0, tls_zero_worker, &wc, 0, NULL);
    CHECK(th != NULL, "CreateThread for ThreadZeroTlsCell");
    if (th) {
        WaitForSingleObject(wc.ready, 5000);
        CHECK(wc.before_val == (void *)(uintptr_t)0xCAFEBABEu, "worker before=%p", wc.before_val);

#ifdef _WIN64
        /* Pin HWBP non-trap during kernel-mode zeroing (exception.c:330-345) */
        void *veh = AddVectoredExceptionHandler(1, hwbp_veh);
        uint8_t *teb = (uint8_t *)NtCurrentTeb();
        void *volatile *slot_ptr = (void *volatile *)(teb + 0x1480) + idx;
        CONTEXT dr = {};
        dr.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        dr.Dr0 = (ULONG64)(uintptr_t)slot_ptr;
        dr.Dr7 = 3u | (3u << 16) | (3u << 18); /* 4B r/w watchpoint */
        g_hwbp_trapped = 0;
        CHECK(SetThreadContext(GetCurrentThread(), &dr), "SetThreadContext DR0");
        /* Confirm HWBP fires on user write */
        *slot_ptr = (void *)(uintptr_t)0xDEADBEEFu;
        CHECK(g_hwbp_trapped == 1, "HWBP armed and trapped user write");
        /* Re-arm and run ThreadZeroTlsCell: must NOT trap and must zero slot */
        g_hwbp_trapped = 0;
        dr.Dr7 = 3u | (3u << 16) | (3u << 18);
        CHECK(SetThreadContext(GetCurrentThread(), &dr), "Re-arm DR0");
        NTSTATUS_ st = pSit(GetCurrentThread(), 10 /* ThreadZeroTlsCell */, &idx, sizeof idx);
        CHECK(st == 0, "ThreadZeroTlsCell st=%#lx", (unsigned long)st);
        CHECK(g_hwbp_trapped == 0, "ThreadZeroTlsCell must not trip user HWBP");
        dr.Dr7 = 0;
        SetThreadContext(GetCurrentThread(), &dr);
        if (veh) RemoveVectoredExceptionHandler(veh);
#else
        NTSTATUS_ st = pSit(GetCurrentThread(), 10 /* ThreadZeroTlsCell */, &idx, sizeof idx);
        CHECK(st == 0, "ThreadZeroTlsCell st=%#lx", (unsigned long)st);
#endif
        CHECK(TlsGetValue(idx) == NULL, "current thread slot zeroed, got %p", TlsGetValue(idx));
        SetEvent(wc.check_now);
        WaitForSingleObject(wc.done, 5000);
        CHECK(wc.after_val == NULL, "worker thread slot zeroed, got %p", wc.after_val);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(wc.ready);
    CloseHandle(wc.check_now);
    CloseHandle(wc.done);
    TlsFree(idx);
}

/* ---------------- 3. NtQueueApcThreadEx2 + KiUserApcDispatcher ---------------- */
static int g_apc_hits = 0;
static ULONG g_apc_mode = 0;
static void CALLBACK test_apc_cb(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    CHECK(a1 == 0x1234u, "apc a1=%#Ix", a1);
    if (g_apc_mode & 0x00010000u) {
        APC_CALLBACK_DATA_ *d = (APC_CALLBACK_DATA_ *)a2;
        CHECK(d != NULL && d->Parameter == 0x5678u && d->ContextRecord != NULL &&
              d->Reserved0 == 0 && d->Reserved1 == 0,
              "APC_CALLBACK_DATA p=%#Ix ctx=%p r0=%#Ix r1=%#Ix",
              d ? d->Parameter : 0, d ? d->ContextRecord : NULL,
              d ? d->Reserved0 : 0, d ? d->Reserved1 : 0);
    } else {
        CHECK(a2 == 0x5678u, "apc a2=%#Ix", a2);
    }
    CHECK(a3 == 0xdeadbeefu, "apc a3=%#Ix", a3);
    g_apc_hits++;
}

#ifdef _WIN64
typedef struct _KCONTINUE_ARG_ { ULONG ContinueType, ContinueFlags; ULONG64 Reserved[2]; } KCONTINUE_ARG_;
typedef struct _MACH_FRAME_ { ULONG64 Rip, Cs, EFlags, Rsp, Ss; } MACH_FRAME_;
static BYTE g_saved_kuad[12];
static void *g_pKuad = NULL;
static int g_kuad_hook_hits = 0;

static void *WINAPI kuad_hook(CONTEXT *ctx)
{
    CHECK(ctx->P1Home == 0x1234u, "kuad P1Home=%#Ix", (ULONG_PTR)ctx->P1Home);
    CHECK(ctx->P3Home == 0xdeadbeefu, "kuad P3Home=%#Ix", (ULONG_PTR)ctx->P3Home);
    CHECK(ctx->P4Home == (ULONG64)(uintptr_t)test_apc_cb, "kuad P4Home=%#Ix want=%p",
          (ULONG_PTR)ctx->P4Home, (void *)test_apc_cb);
    KCONTINUE_ARG_ *carg = (KCONTINUE_ARG_ *)((char *)ctx + sizeof(CONTEXT) + 0x20);
    APC_CALLBACK_DATA_ *cbd = (APC_CALLBACK_DATA_ *)((char *)carg + sizeof(KCONTINUE_ARG_) + sizeof(void *));
    MACH_FRAME_ *mf = (MACH_FRAME_ *)(cbd + 1);
    CHECK((char *)mf - (char *)ctx == 0x530, "kuad frame offset=%#Ix", (ULONG_PTR)((char *)mf - (char *)ctx));
    CHECK(carg->ContinueType == 1u, "kuad ContinueType=%lu", (unsigned long)carg->ContinueType);
    ULONG want_cf = (g_apc_mode & 1u) ? 2u : 3u;
    CHECK(carg->ContinueFlags == want_cf, "kuad ContinueFlags=%lu want=%lu",
          (unsigned long)carg->ContinueFlags, (unsigned long)want_cf);
    if (g_apc_mode & 0x00010000u)
        CHECK((void *)ctx->P2Home == (void *)cbd, "kuad P2Home=%p cbd=%p", (void *)ctx->P2Home, (void *)cbd);
    else
        CHECK(ctx->P2Home == 0x5678u, "kuad P2Home=%#Ix", (ULONG_PTR)ctx->P2Home);
    CHECK(mf->Rip == ctx->Rip && mf->Rsp == ctx->Rsp, "kuad machine_frame rip/rsp match");
    g_kuad_hook_hits++;
    memcpy(g_pKuad, g_saved_kuad, sizeof g_saved_kuad);
    return g_pKuad;
}
#endif

static void test_apc_ex2_and_dispatcher(HMODULE ntdll)
{
    pfn_NtQueueApcThread pQ = (pfn_NtQueueApcThread)GetProcAddress(ntdll, "NtQueueApcThread");
    pfn_NtQueueApcThreadEx pQEx = (pfn_NtQueueApcThreadEx)GetProcAddress(ntdll, "NtQueueApcThreadEx");
    pfn_NtQueueApcThreadEx2 pQEx2 = (pfn_NtQueueApcThreadEx2)GetProcAddress(ntdll, "NtQueueApcThreadEx2");
    CHECK(pQ && pQEx && pQEx2, "NtQueueApcThread/Ex/Ex2 resolved");
    if (!pQ || !pQEx || !pQEx2) return;

    /* Invalid flags rejected */
    CHECK(pQEx2(GetCurrentThread(), NULL, 0x2u, (void *)test_apc_cb, 0, 0, 0) == (NTSTATUS_)0xC000000D,
          "NtQueueApcThreadEx2 invalid flag 0x2");
    CHECK(pQEx2(GetCurrentThread(), NULL, 0x20000u, (void *)test_apc_cb, 0, 0, 0) == (NTSTATUS_)0xC000000D,
          "NtQueueApcThreadEx2 invalid flag 0x20000");

    /* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT works on both arches */
    g_apc_hits = 0;
    g_apc_mode = 0x00010000u;
    NTSTATUS_ st = pQEx2(GetCurrentThread(), NULL, 0x00010000u, (void *)test_apc_cb, 0x1234, 0x5678, 0xdeadbeef);
    CHECK(st == 0 && g_apc_hits == 0, "NtQueueApcThreadEx2(CALLBACK_DATA_CONTEXT) st=%#lx hits=%d",
          (unsigned long)st, g_apc_hits);
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1, "NtQueueApcThreadEx2(CALLBACK_DATA_CONTEXT) ran once, hits=%d", g_apc_hits);

#ifdef _WIN64
    g_pKuad = (void *)GetProcAddress(ntdll, "KiUserApcDispatcher");
    CHECK(g_pKuad != NULL, "KiUserApcDispatcher resolved");
    if (!g_pKuad) return;
    BYTE *tramp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(tramp != NULL, "VirtualAlloc tramp");
    if (!tramp) return;
    BYTE code[] = {
        0x48, 0x89, 0xE1,                   /* mov %rsp, %rcx */
        0x48, 0xB8, 0,0,0,0,0,0,0,0,        /* movabs kuad_hook, %rax */
        0xFF, 0xD0,                         /* call *%rax */
        0xFF, 0xE0,                         /* jmp *%rax */
    };
    *(ULONG_PTR *)(code + 5) = (ULONG_PTR)kuad_hook;
    memcpy(tramp, code, sizeof code);

    DWORD oldp = 0;
    CHECK(VirtualProtect(g_pKuad, sizeof g_saved_kuad, PAGE_EXECUTE_READWRITE, &oldp), "VirtualProtect KUAD");
    memcpy(g_saved_kuad, g_pKuad, sizeof g_saved_kuad);
    BYTE patch[12];
    patch[0] = 0x48; patch[1] = 0xB8;
    *(void **)(patch + 2) = tramp;
    patch[10] = 0xFF; patch[11] = 0xE0;

    /* Normal APC */
    memcpy(g_pKuad, patch, sizeof patch);
    g_apc_hits = 0; g_kuad_hook_hits = 0; g_apc_mode = 0;
    CHECK(pQ(GetCurrentThread(), (void *)test_apc_cb, 0x1234, 0x5678, 0xdeadbeef) == 0, "pQ");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_kuad_hook_hits == 1, "normal APC hits=%d hook=%d", g_apc_hits, g_kuad_hook_hits);

    /* Special user APC */
    memcpy(g_pKuad, patch, sizeof patch);
    g_apc_hits = 0; g_kuad_hook_hits = 0; g_apc_mode = 1u;
    CHECK(pQEx(GetCurrentThread(), (HANDLE)1, (void *)test_apc_cb, 0x1234, 0x5678, 0xdeadbeef) == 0, "pQEx special");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_kuad_hook_hits == 1, "special APC hits=%d hook=%d", g_apc_hits, g_kuad_hook_hits);

    /* CALLBACK_DATA_CONTEXT APC */
    memcpy(g_pKuad, patch, sizeof patch);
    g_apc_hits = 0; g_kuad_hook_hits = 0; g_apc_mode = 0x00010000u;
    CHECK(pQEx2(GetCurrentThread(), NULL, 0x00010000u, (void *)test_apc_cb, 0x1234, 0x5678, 0xdeadbeef) == 0, "pQEx2 cbd");
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_kuad_hook_hits == 1, "cbd APC hits=%d hook=%d", g_apc_hits, g_kuad_hook_hits);

    memcpy(g_pKuad, g_saved_kuad, sizeof g_saved_kuad);
    VirtualProtect(g_pKuad, sizeof g_saved_kuad, oldp, &oldp);
    VirtualFree(tramp, 0, MEM_RELEASE);
#endif
}

/* ---------------- 4. x64 WOW64 ThreadWow64Context + TEB64 + CPU area + 64->32 NtSetContextThread ---------------- */
#ifdef _WIN64
typedef struct _WOW64_CPURESERVED_ { USHORT Flags, Machine; } WOW64_CPURESERVED_;
typedef struct _WOW64_CPU_AREA_INFO_ {
    void *Context;
    void *ContextEx;
    void *ContextFlagsLocation;
    WOW64_CPURESERVED_ *CpuReserved;
    ULONG ContextFlag;
    USHORT Machine;
    void *CpuAreaEnd;
} WOW64_CPU_AREA_INFO_;
typedef struct _TBI_ {
    LONG ExitStatus;
    void *TebBaseAddress;
    ULONG_PTR UniqueProcess, UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority, BasePriority;
} TBI_;

static void test_wow64_thread_and_cpu_area(HMODULE ntdll)
{
    pfn_NtQIT pQit = (pfn_NtQIT)GetProcAddress(ntdll, "NtQueryInformationThread");
    pfn_NtSIT pSit = (pfn_NtSIT)GetProcAddress(ntdll, "NtSetInformationThread");
    pfn_NtSetContextThread pNtSetCtx = (pfn_NtSetContextThread)GetProcAddress(ntdll, "NtSetContextThread");
    pfn_RtlWow64GetThreadContext pGetW = (pfn_RtlWow64GetThreadContext)GetProcAddress(ntdll, "RtlWow64GetThreadContext");
    pfn_RtlWow64SetThreadContext pSetW = (pfn_RtlWow64SetThreadContext)GetProcAddress(ntdll, "RtlWow64SetThreadContext");
    pfn_RtlWow64GetCpuAreaInfo pCpuArea = (pfn_RtlWow64GetCpuAreaInfo)GetProcAddress(ntdll, "RtlWow64GetCpuAreaInfo");
    CHECK(pQit && pSit && pNtSetCtx && pGetW && pSetW && pCpuArea, "WOW64 exports resolved");
    if (!pQit || !pSit || !pNtSetCtx || !pGetW || !pSetW || !pCpuArea) return;

    WOW64_CONTEXT wctx;
    memset(&wctx, 0x55, sizeof wctx);
    wctx.ContextFlags = WOW64_CONTEXT_ALL;
    /* Native 64-bit thread -> STATUS_INVALID_PARAMETER */
    CHECK(pGetW(GetCurrentThread(), &wctx) == (NTSTATUS_)0xC000000D, "RtlWow64GetThreadContext(self) -> INVALID_PARAM");
    CHECK(pSetW(GetCurrentThread(), &wctx) == (NTSTATUS_)0xC000000D, "RtlWow64SetThreadContext(self) -> INVALID_PARAM");
    /* Handle checked before length on cls=29 */
    CHECK(pQit((HANDLE)(uintptr_t)0xdeadbeef, 29, &wctx, 4, NULL) == (NTSTATUS_)0xC0000008, "QIT(29) bad handle before len");
    CHECK(pQit(GetCurrentThread(), 29, &wctx, 4, NULL) == (NTSTATUS_)0xC0000004, "QIT(29) bad len on self");
    CHECK(pSit((HANDLE)(uintptr_t)0xdeadbeef, 29, &wctx, 4) == (NTSTATUS_)0xC0000008, "SIT(29) bad handle before len");

    STARTUPINFOA si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof si;
    char cmd[] = "\"C:\\windows\\syswow64\\cmd.exe\" /c exit 0";
    BOOL created = CreateProcessA("C:\\windows\\syswow64\\cmd.exe", cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(created, "CreateProcessA syswow64\\cmd.exe err=%lu", (unsigned long)GetLastError());
    if (!created) return;

    memset(&wctx, 0x55, sizeof wctx);
    wctx.ContextFlags = WOW64_CONTEXT_ALL;
    ULONG rl = 0;
    NTSTATUS_ st = pQit(pi.hThread, 29, &wctx, sizeof wctx, &rl);
    CHECK(st == 0 && rl == sizeof wctx, "QIT(29) child st=%#lx rl=%lu", (unsigned long)st, (unsigned long)rl);
    CHECK(wctx.ContextFlags == WOW64_CONTEXT_ALL, "wctx.ContextFlags=%#lx", (unsigned long)wctx.ContextFlags);
    CHECK(wctx.FloatSave.ControlWord == 0x027Fu, "FloatSave.ControlWord=%#lx want=0x27f", (unsigned long)wctx.FloatSave.ControlWord);
    CHECK(*(WORD *)wctx.ExtendedRegisters == 0x027Fu, "SSE cw=%#x", *(WORD *)wctx.ExtendedRegisters);

    /* ThreadBasicInformation returns TEB64 with populated WOW64_TLS_CPURESERVED */
    TBI_ tbi = {};
    CHECK(pQit(pi.hThread, 0, &tbi, sizeof tbi, NULL) == 0 && tbi.TebBaseAddress != NULL, "QIT(0) child");
    uint8_t teb64[0x1838];
    SIZE_T got = 0;
    CHECK(ReadProcessMemory(pi.hProcess, tbi.TebBaseAddress, teb64, sizeof teb64, &got) && got == sizeof teb64,
          "ReadProcessMemory TEB64 got=%Iu", got);
    void *self_ptr = NULL, *exc_list = NULL, *stack_base = NULL, *cpu_res = NULL;
    int32_t wow_off = 0;
    uint32_t gdi_batch = 1;
    memcpy(&exc_list, teb64 + 0x00, 8);
    memcpy(&stack_base, teb64 + 0x08, 8);
    memcpy(&self_ptr, teb64 + 0x30, 8);
    memcpy(&cpu_res, teb64 + 0x1488, 8); /* TlsSlots[WOW64_TLS_CPURESERVED] */
    memcpy(&gdi_batch, teb64 + 0x1740, 4);
    memcpy(&wow_off, teb64 + 0x180C, 4);
    CHECK(self_ptr == tbi.TebBaseAddress, "TEB64.Self=%p want=%p", self_ptr, tbi.TebBaseAddress);
    CHECK(wow_off == 0x2000, "TEB64.WowTebOffset=%d", wow_off);
    CHECK(exc_list == (char *)tbi.TebBaseAddress + 0x2000, "TEB64.ExceptionList=%p", exc_list);
    CHECK(gdi_batch == 0, "TEB64.GdiBatchCount=%u", gdi_batch);
    CHECK(cpu_res != NULL && cpu_res == stack_base, "TEB64.TlsSlots[1]=%p StackBase=%p", cpu_res, stack_base);

    SIZE_T cpu_size = 0x1000 - ((ULONG_PTR)cpu_res & 0xfff);
    WOW64_CPURESERVED_ *cpu = (WOW64_CPURESERVED_ *)malloc(cpu_size);
    CHECK(cpu != NULL, "malloc cpu_size=%Iu", cpu_size);
    if (cpu) {
        CHECK(ReadProcessMemory(pi.hProcess, cpu_res, cpu, cpu_size, &got) && got == cpu_size,
              "ReadProcessMemory cpu_res got=%Iu/%Iu", got, cpu_size);
        CHECK(cpu->Machine == 0x014Cu, "cpu->Machine=%#x", cpu->Machine);
        WOW64_CPU_AREA_INFO_ cinfo = {};
        CHECK(pCpuArea(cpu, 0, &cinfo) == 0, "RtlWow64GetCpuAreaInfo");
        WOW64_CONTEXT *ctx_ptr = (WOW64_CONTEXT *)cinfo.Context;
        CHECK(cinfo.ContextEx != NULL && *(void **)cinfo.ContextEx == NULL, "ContextEx NULL");
        CHECK(ctx_ptr->Eax == wctx.Eax && ctx_ptr->FloatSave.ControlWord == wctx.FloatSave.ControlWord,
              "cpu area matches wctx eax=%#lx/%#lx cw=%#lx/%#lx",
              (unsigned long)ctx_ptr->Eax, (unsigned long)wctx.Eax,
              (unsigned long)ctx_ptr->FloatSave.ControlWord, (unsigned long)wctx.FloatSave.ControlWord);

        /* RtlWow64SetThreadContext updates both context and TEB64 CPU area */
        wctx.Ecx = 0x12345678u;
        CHECK(pSetW(pi.hThread, &wctx) == 0, "RtlWow64SetThreadContext");
        CHECK(ReadProcessMemory(pi.hProcess, cpu_res, cpu, cpu_size, &got) && got == cpu_size, "RPM cpu_res after set");
        CHECK(ctx_ptr->Ecx == 0x12345678u, "cpu area Ecx=%#lx", (unsigned long)ctx_ptr->Ecx);

        /* 64->32 NtSetContextThread with partial CONTEXT_DEBUG_REGISTERS preserves Ecx & updates Dr0..Dr3,Dr7 */
        CONTEXT ctx64 = {};
        ctx64.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        ctx64.Dr0 = 0x56780000u;
        ctx64.Dr1 = 0x56780001u;
        ctx64.Dr2 = 0x56780002u;
        ctx64.Dr3 = 0x56780003u;
        ctx64.Dr7 = 0x101u;
        CHECK(pNtSetCtx(pi.hThread, &ctx64) == 0, "NtSetContextThread(64->32 DR)");
        WOW64_CONTEXT w2 = {};
        w2.ContextFlags = WOW64_CONTEXT_ALL;
        CHECK(pGetW(pi.hThread, &w2) == 0, "RtlWow64GetThreadContext after NtSetContextThread");
        CHECK(w2.Dr0 == 0x56780000u && w2.Dr3 == 0x56780003u && w2.Dr7 == 0x101u && w2.Ecx == 0x12345678u,
              "w2 dr0=%#lx dr3=%#lx dr7=%#lx ecx=%#lx",
              (unsigned long)w2.Dr0, (unsigned long)w2.Dr3, (unsigned long)w2.Dr7, (unsigned long)w2.Ecx);
        free(cpu);
    }

    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
#endif

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "ntdll.dll");
    if (ntdll) {
        test_process_execute_flags(ntdll);
        test_thread_zero_tls_cell(ntdll);
        test_apc_ex2_and_dispatcher(ntdll);
#ifdef _WIN64
        test_wow64_thread_and_cpu_area(ntdll);
#endif
    }
    if (g_fail) {
        printf("TEST_WAVE_AI_NTDLL_EXC64_1439 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AI_NTDLL_EXC64_1439 OK\n");
    return 0;
}
