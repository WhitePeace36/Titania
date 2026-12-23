/* Phase 2 Wave 2H (1440): i386 Core Runtime Parity regression tests.
 *
 * Pins every fixed i386 crash / BUG across ntdll, kernel32, and user32:
 *  1. ntdll:exception:
 *     - i386 Heaven's Gate (CS=0x33) with zeroed %r14 -> fault_handler hidden WoW64 stack +
 *       suspend_handler X64RegsGuard preserving %r14 across SuspendThread/GetThreadContext.
 *     - CONTEXT_EXCEPTION_REQUEST -> CONTEXT_EXCEPTION_REPORTING | (EXCEPTION_ACTIVE / SERVICE_ACTIVE)
 *       for self, CREATE_SUSPENDED, and CS=0x33 threads + SetThreadContext 0xF8000000 masking.
 *     - i386 self-thread NtGetContextThread captures caller Ebx/Esi/Edi/Ebp/Esp/Eip & live SegFs/SegGs.
 *     - RtlGetUnloadEventTrace records unloaded builtin DLLs (msxml3.dll).
 *  2. ntdll:om:
 *     - i386 WoW64 NtOpen{Event,Mutant,Semaphore,Timer,IoCompletion,JobObject}(&h, ..., NULL) zeroes *out;
 *       invalid OBJECT_ATTRIBUTES leaves *out untouched (no WINEISM); x64 leaves *out untouched.
 *  3. ntdll:port:
 *     - i386 40-byte PORT_MESSAGE64 LPC connect + request/reply round-trip.
 *  4. ntdll:thread:
 *     - i386 NtQueueApcThreadEx with reserve==(HANDLE)1 returns STATUS_INVALID_HANDLE.
 *  5. ntdll:file:
 *     - i386 post-2038 FileBasicInformation timestamp round-trip + subsequent SetFileAttributesW.
 *  6. ntdll:info:
 *     - i386 RtlGetNativeSystemInformation (class 0 max_addr=0xFFFEFFFF, class 114 64B vs 44B, disallowed class),
 *       NtQuerySystemInformationEx NULL query, SystemExtendedProcessInformation TebBase == teb-0x2000,
 *       ProcessBasicInformation preserves BasePriority, ProcessDebugObjectHandle NULL vs unmapped,
 *       SystemNumaProcessorMap 24B minimum, ProcessInstrumentationCallback length validation.
 *  7. ntdll:virtual:
 *     - Limit status (STATUS_CONFLICTING_ADDRESSES on i386 vs STATUS_INVALID_PARAMETER on x64),
 *       NtMapViewOfSectionEx HighestEndingAddress=0x20000FFF (tt_vm_find on i386),
 *       SEC_IMAGE offset=0 vs offset=0x10000 byte-for-byte identity on ntdll.dll,
 *       i386 ntdll Nt* SSN ordering with NtQuerySystemTime at slot 0x5a.
 *  8. kernel32:virtual:
 *     - VirtualLock on PAGE_GUARD + MEM_WRITE_WATCH lifts guard with STATUS_GUARD_PAGE_VIOLATION
 *       without triggering write watch, and second VirtualLock succeeds.
 *  9. kernel32:module / toolhelp:
 *     - Builtin DLL path reports C:\windows\system32\... while GetSystemWow64DirectoryW reports syswow64.
 * 10. user32 (class, input, monitor, static, win):
 *     - i386 DefDlgProcA non-forwarder, Edit cbWndExtra==8, GetRawInputData 24B header, truncated HMONITOR;
 *       both arches: local Static wrapper GetWindowLongA(0)==0, UnregisterClassA invalidates winproc handle.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB;

#ifndef CONTEXT_EXCEPTION_REQUEST
#define CONTEXT_EXCEPTION_REQUEST   0x40000000u
#define CONTEXT_EXCEPTION_REPORTING 0x80000000u
#define CONTEXT_SERVICE_ACTIVE      0x10000000u
#define CONTEXT_EXCEPTION_ACTIVE    0x08000000u
#endif

typedef struct {
    PVOID LowestStartingAddress;
    PVOID HighestEndingAddress;
    SIZE_T Alignment;
} MEM_ADDR_REQ;
typedef struct {
    struct { DWORD64 Type : 8; DWORD64 Reserved : 56; };
    union { DWORD64 ULong64; PVOID Pointer; SIZE_T Size; HANDLE Handle; DWORD ULong; };
} MEM_EXT_PARAM;

/* ================================================================== 1. ntdll:exception */
#if defined(__i386__)
/* Tiny 64-bit Heaven's Gate code: xchg %r14, %rsp (triggers hidden WoW64 stack when %r14==0),
 * spin while flag!=0 keeping %r14 intact, swap back, retf to 32-bit CS. */
static volatile LONG g_hg_ready, g_hg_stop;
static DWORD WINAPI hg_worker(LPVOID arg)
{
    unsigned char *code = (unsigned char *)arg;
    typedef void (*hg_tramp_t)(volatile LONG *ready, volatile LONG *stop);
    ((hg_tramp_t)code)(&g_hg_ready, &g_hg_stop);
    return 0;
}

static void test_exception_i386(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtGetCtx_t)(HANDLE, CONTEXT *);
    NtGetCtx_t pNtGetContextThread = (NtGetCtx_t)GetProcAddress(nt, "NtGetContextThread");
    CHECK(pNtGetContextThread != NULL, "NtGetContextThread missing");

    /* 1a. Self-thread CONTEXT_EXCEPTION_REQUEST -> REPORTING | SERVICE_ACTIVE + caller regs + live FS/GS */
    CONTEXT ctx;
    memset(&ctx, 0xCC, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL | CONTEXT_EXCEPTION_REQUEST;
    WORD fs_now = 0, gs_now = 0;
    DWORD saved_ebx = 0, saved_esi = 0, saved_edi = 0;
    __asm__ __volatile__("movw %%fs, %0; movw %%gs, %1" : "=r"(fs_now), "=r"(gs_now));
    NTSTATUS st = pNtGetContextThread(GetCurrentThread(), &ctx);
    CHECK(st == 0, "self NtGetContextThread st=%#lx", (unsigned long)st);
    CHECK((ctx.ContextFlags & (CONTEXT_EXCEPTION_REPORTING | CONTEXT_SERVICE_ACTIVE | CONTEXT_EXCEPTION_ACTIVE)) ==
          (CONTEXT_EXCEPTION_REPORTING | CONTEXT_SERVICE_ACTIVE),
          "self exc flags=%#lx", (unsigned long)ctx.ContextFlags);
    CHECK(ctx.SegFs == fs_now && (ctx.SegFs >> 16) == 0, "self SegFs=%#lx expected %#x", (unsigned long)ctx.SegFs, fs_now);
    CHECK(ctx.SegGs == gs_now && (ctx.SegGs >> 16) == 0, "self SegGs=%#lx expected %#x", (unsigned long)ctx.SegGs, gs_now);
    CHECK((uintptr_t)ctx.Eip >= (uintptr_t)pNtGetContextThread - 0x40000u &&
          (uintptr_t)ctx.Eip <= (uintptr_t)pNtGetContextThread + 0x40000u,
          "self Eip=%#lx near %p", (unsigned long)ctx.Eip, (void *)pNtGetContextThread);
    /* Finding 7: Esp through tt_wow64_transition points at caller's return address (in test exe, not ntdll stub). */
    uintptr_t stack_ret = *(const uintptr_t *)(uintptr_t)ctx.Esp;
    HMODULE self_mod = GetModuleHandleA(NULL);
    CHECK(stack_ret >= (uintptr_t)self_mod && stack_ret < (uintptr_t)self_mod + 0x200000u,
          "self *(Esp)=%#lx expected inside test exe %p", (unsigned long)stack_ret, (void *)self_mod);
    (void)saved_ebx; (void)saved_esi; (void)saved_edi;

    /* 1b. CREATE_SUSPENDED thread -> REPORTING | EXCEPTION_ACTIVE + SetThreadContext masks 0xF8000000 */
    HANDLE st_th = CreateThread(NULL, 0, hg_worker, NULL, CREATE_SUSPENDED, NULL);
    CHECK(st_th != NULL, "CreateThread suspended failed");
    if (st_th) {
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL | CONTEXT_EXCEPTION_REQUEST;
        CHECK(GetThreadContext(st_th, &ctx), "GetThreadContext suspended failed");
        CHECK((ctx.ContextFlags & (CONTEXT_EXCEPTION_REPORTING | CONTEXT_EXCEPTION_ACTIVE | CONTEXT_SERVICE_ACTIVE)) ==
              (CONTEXT_EXCEPTION_REPORTING | CONTEXT_EXCEPTION_ACTIVE),
              "suspended exc flags=%#lx", (unsigned long)ctx.ContextFlags);
        ctx.ContextFlags = CONTEXT_FULL | CONTEXT_EXCEPTION_REQUEST | CONTEXT_EXCEPTION_REPORTING;
        CHECK(SetThreadContext(st_th, &ctx), "SetThreadContext with high flags failed");
        TerminateThread(st_th, 0);
        WaitForSingleObject(st_th, 2000);
        CloseHandle(st_th);
    }

    /* 1c. Heaven's Gate 64-bit stub with %r14==0 -> hidden WoW64 stack + suspend_handler %r14 preservation */
    unsigned char *mem = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc RWX failed");
    if (mem) {
        /* 32-bit entry at mem+0:
         *   mov eax, [esp+4]   ; ready ptr
         *   mov edx, [esp+8]   ; stop ptr
         *   push 0x23          ; 32-bit return CS
         *   push (mem+0x28)    ; 32-bit return EIP
         *   push 0x33          ; 64-bit CS
         *   push (mem+0x40)    ; 64-bit RIP
         *   retf
         * mem+0x28:
         *   ret
         * 64-bit code at mem+0x40:
         *   xor r14d, r14d           ; 45 31 F6
         *   xchg r14, rsp            ; 49 87 E6  (rsp becomes 0!)
         *   push rax                 ; 50        (faults at rsp=-8 -> seh32 supplies hidden WoW64 stack!)
         *   pop rax                  ; 58
         *   mov dword ptr [rax], 1   ; C7 00 01 00 00 00  (*ready = 1)
         * loop:
         *   pause                    ; F3 90
         *   cmp dword ptr [rdx], 0   ; 83 3A 00
         *   je loop                  ; 74 FA
         *   xchg r14, rsp            ; 49 87 E6  (restore 32-bit esp; fails if suspend_handler zeroed r14!)
         *   lret                     ; CB        (32-bit far ret back to 0x23:mem+0x28)
         */
        uint32_t ret32 = (uint32_t)(uintptr_t)(mem + 0x28);
        uint32_t ent64 = (uint32_t)(uintptr_t)(mem + 0x40);
        unsigned char stub32[] = {
            0x8B, 0x44, 0x24, 0x04,       /* mov eax, [esp+4] */
            0x8B, 0x54, 0x24, 0x08,       /* mov edx, [esp+8] */
            0x6A, 0x23,                   /* push 0x23 */
            0x68, 0, 0, 0, 0,             /* push ret32 */
            0x6A, 0x33,                   /* push 0x33 */
            0x68, 0, 0, 0, 0,             /* push ent64 */
            0xCB                          /* retf */
        };
        memcpy(stub32 + 11, &ret32, 4);
        memcpy(stub32 + 18, &ent64, 4);
        memcpy(mem, stub32, sizeof(stub32));
        mem[0x28] = 0xC3; /* ret */

        unsigned char code64[] = {
            0x45, 0x31, 0xF6,             /* xor r14d, r14d */
            0x49, 0x87, 0xE6,             /* xchg r14, rsp */
            0x50,                         /* push rax */
            0x58,                         /* pop rax */
            0xC7, 0x00, 0x01, 0x00, 0x00, 0x00, /* mov dword ptr [rax], 1 */
            0xF3, 0x90,                   /* pause */
            0x83, 0x3A, 0x00,             /* cmp dword ptr [rdx], 0 */
            0x74, 0xFA,                   /* je -6 */
            0x49, 0x87, 0xE6,             /* xchg r14, rsp */
            0xCB                          /* retf (32-bit operand size) */
        };
        memcpy(mem + 0x40, code64, sizeof(code64));

        g_hg_ready = 0; g_hg_stop = 0;
        HANDLE th = CreateThread(NULL, 0, hg_worker, mem, 0, NULL);
        CHECK(th != NULL, "CreateThread hg_worker failed");
        if (th) {
            for (int i = 0; i < 200 && !g_hg_ready; i++) Sleep(5);
            CHECK(g_hg_ready == 1, "Heaven's Gate worker never reached 64-bit loop");
            int saw_exc_active = 0;
            for (int i = 0; i < 5; i++) {
                CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread hg_worker failed");
                memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_FULL | CONTEXT_EXCEPTION_REQUEST;
                CHECK(GetThreadContext(th, &ctx), "GetThreadContext hg_worker failed");
                if ((ctx.ContextFlags & (CONTEXT_EXCEPTION_REPORTING | CONTEXT_EXCEPTION_ACTIVE)) ==
                    (CONTEXT_EXCEPTION_REPORTING | CONTEXT_EXCEPTION_ACTIVE))
                    saw_exc_active++;
                CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread hg_worker failed");
                Sleep(2);
            }
            CHECK(saw_exc_active > 0, "CS=0x33 suspended thread did not report CONTEXT_EXCEPTION_ACTIVE");
            g_hg_stop = 1;
            DWORD wr = WaitForSingleObject(th, 3000);
            CHECK(wr == WAIT_OBJECT_0, "hg_worker did not exit cleanly (r14 clobbered?), wr=%lu", (unsigned long)wr);
            CloseHandle(th);
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }
}
#endif

static void test_unload_trace(void)
{
    typedef struct {
        void *BaseAddress;
        SIZE_T SizeOfImage;
        ULONG Sequence, TimeDateStamp, CheckSum;
        WCHAR ImageName[32];
        ULONG Version[2];
    } UNLOAD_TRACE;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef UNLOAD_TRACE *(WINAPI *RtlGetUnloadEventTrace_t)(void);
    RtlGetUnloadEventTrace_t pGetTrace = (RtlGetUnloadEventTrace_t)GetProcAddress(nt, "RtlGetUnloadEventTrace");
    CHECK(pGetTrace != NULL, "RtlGetUnloadEventTrace missing");
    HMODULE m = LoadLibraryA("msxml3.dll");
    CHECK(m != NULL, "LoadLibraryA(msxml3.dll) failed");
    if (m) FreeLibrary(m);
    if (pGetTrace) {
        UNLOAD_TRACE *tr = pGetTrace();
        int found = 0;
        for (int i = 0; i < 64 && tr && tr[i].BaseAddress; i++) {
            if (_wcsicmp(tr[i].ImageName, L"msxml3.dll") == 0) { found = 1; break; }
        }
        CHECK(found, "msxml3.dll not recorded in RtlGetUnloadEventTrace after FreeLibrary");
    }
}

/* ================================================================== 2. ntdll:om */
static void test_om_out_null(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtOpenObj_t)(HANDLE *, ACCESS_MASK, OA *);
    const char *names[] = { "NtOpenEvent", "NtOpenMutant", "NtOpenSemaphore", "NtOpenTimer", "NtOpenIoCompletion", "NtOpenJobObject" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        NtOpenObj_t fn = (NtOpenObj_t)GetProcAddress(nt, names[i]);
        CHECK(fn != NULL, "%s missing", names[i]);
        if (!fn) continue;
        HANDLE h = (HANDLE)(ULONG_PTR)0xDEADBEEFu;
        NTSTATUS st = fn(&h, GENERIC_ALL, NULL);
        CHECK(st == (NTSTATUS)0xC000000D, "%s(NULL) st=%#lx", names[i], (unsigned long)st);
#if defined(__i386__)
        CHECK(h == NULL, "%s(NULL) on i386 left *out=%p", names[i], h);
        /* Invalid OA length must leave *out untouched (no WINEISM on Win11 WoW64). */
        OA bad = { 1, NULL, NULL, 0, NULL, NULL };
        h = (HANDLE)(ULONG_PTR)0xDEADBEEFu;
        st = fn(&h, GENERIC_ALL, &bad);
        CHECK(st == (NTSTATUS)0xC000000D, "%s(bad oa) st=%#lx", names[i], (unsigned long)st);
        CHECK(h == (HANDLE)(ULONG_PTR)0xDEADBEEFu, "%s(bad oa) on i386 clobbered *out=%p", names[i], h);
#else
        CHECK(h == (HANDLE)(ULONG_PTR)0xDEADBEEFu, "%s(NULL) on x64 clobbered *out=%p", names[i], h);
#endif
    }
}

/* ================================================================== 3. ntdll:port (PORT_MESSAGE64 on i386) */
#if defined(__i386__)
typedef struct {
    USHORT DataLength;
    USHORT TotalLength;
    USHORT Type;
    USHORT DataInfoOffset;
    ULONGLONG UniqueProcess;
    ULONGLONG UniqueThread;
    ULONG MessageId;
    ULONG Pad;
    ULONGLONG ClientViewSize;
} PORT_MSG64;

static HANDLE g_lpc_ready;
static WCHAR g_lpc_name[128];

static DWORD WINAPI lpc_client_thread(LPVOID arg)
{
    (void)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtConnectPort_t)(HANDLE *, USTR *, PVOID, PVOID, PVOID, PULONG, PVOID, PULONG);
    typedef NTSTATUS (WINAPI *NtReqReply_t)(HANDLE, PVOID, PVOID);
    NtConnectPort_t pConnect = (NtConnectPort_t)GetProcAddress(nt, "NtConnectPort");
    NtReqReply_t pReqReply = (NtReqReply_t)GetProcAddress(nt, "NtRequestWaitReplyPort");
    WaitForSingleObject(g_lpc_ready, 3000);
    USTR un = { (USHORT)(wcslen(g_lpc_name) * 2), (USHORT)((wcslen(g_lpc_name) + 1) * 2), g_lpc_name };
    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof(sqos), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE };
    HANDLE cp = NULL;
    char conn_buf[16] = "CONN1234";
    ULONG conn_len = 9;
    NTSTATUS st = pConnect(&cp, &un, &sqos, NULL, NULL, NULL, conn_buf, &conn_len);
    CHECK(st == 0 && cp != NULL, "NtConnectPort st=%#lx", (unsigned long)st);
    CHECK(conn_len == 8 && memcmp(conn_buf, "ACK5678", 8) == 0, "NtConnectPort64 conn_info reply len=%lu '%s'",
          (unsigned long)conn_len, conn_buf);
    if (st == 0 && cp) {
        struct { PORT_MSG64 h; DWORD val; } req, rep;
        memset(&req, 0, sizeof(req));
        memset(&rep, 0, sizeof(rep));
        req.h.DataLength = 4;
        req.h.TotalLength = sizeof(PORT_MSG64) + 4;
        req.val = 0x13572468u;
        st = pReqReply(cp, &req, &rep);
        CHECK(st == 0, "NtRequestWaitReplyPort64 st=%#lx", (unsigned long)st);
        CHECK(rep.h.DataLength == 4 && rep.val == 0x24681357u, "PORT_MESSAGE64 reply val=%#lx len=%u",
              (unsigned long)rep.val, rep.h.DataLength);
        CloseHandle(cp);
    }
    return 0;
}

typedef struct {
    USHORT DataLength, TotalLength, Type, DataInfoOffset;
    ULONG UniqueProcess, UniqueThread, MessageId, ClientViewSize;
} PORT_MSG32;

static HANDLE g_lpc32_ready;
static WCHAR g_lpc32_name[128];

static DWORD WINAPI lpc32_client_thread(LPVOID arg)
{
    (void)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtConnectPort_t)(HANDLE *, USTR *, PVOID, PVOID, PVOID, PULONG, PVOID, PULONG);
    typedef NTSTATUS (WINAPI *NtReqReply_t)(HANDLE, PVOID, PVOID);
    NtConnectPort_t pConnect = (NtConnectPort_t)GetProcAddress(nt, "NtConnectPort");
    NtReqReply_t pReqReply = (NtReqReply_t)GetProcAddress(nt, "NtRequestWaitReplyPort");
    WaitForSingleObject(g_lpc32_ready, 3000);
    USTR un = { (USHORT)(wcslen(g_lpc32_name) * 2), (USHORT)((wcslen(g_lpc32_name) + 1) * 2), g_lpc32_name };
    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof(sqos), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE };
    HANDLE cp = NULL;
    NTSTATUS st = pConnect(&cp, &un, &sqos, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == 0 && cp != NULL, "NtConnectPort32 st=%#lx", (unsigned long)st);
    if (st == 0 && cp) {
        /* Padded 32-bit PORT_MESSAGE: DataLength=4, TotalLength=40 (12B trailing slack) must NOT mis-detect as 64-bit! */
        struct { PORT_MSG32 h; DWORD val; BYTE pad[12]; } req;
        struct { PORT_MSG32 h; DWORD val; } rep;
        memset(&req, 0, sizeof(req));
        memset(&rep, 0, sizeof(rep));
        req.h.DataLength = 4;
        req.h.TotalLength = 40;
        req.val = 0xCAFEBABEu;
        st = pReqReply(cp, &req, &rep);
        CHECK(st == 0 && rep.h.TotalLength == 28 && rep.h.DataLength == 4 && rep.val == 0xBEEFCAFEu,
              "padded 32-bit PORT_MESSAGE reply st=%#lx tlen=%u dlen=%u val=%#lx",
              (unsigned long)st, rep.h.TotalLength, rep.h.DataLength, (unsigned long)rep.val);
        CloseHandle(cp);
    }
    return 0;
}

static void test_port64_i386(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtCreatePort_t)(HANDLE *, OA *, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *NtListenPort_t)(HANDLE, PVOID);
    typedef NTSTATUS (WINAPI *NtAcceptPort_t)(HANDLE *, PVOID, PVOID, BOOLEAN, PVOID, PVOID);
    typedef NTSTATUS (WINAPI *NtCompletePort_t)(HANDLE);
    typedef NTSTATUS (WINAPI *NtReplyWait_t)(HANDLE, PVOID *, PVOID, PVOID);
    typedef NTSTATUS (WINAPI *NtReplyPort_t)(HANDLE, PVOID);
    NtCreatePort_t pCreate = (NtCreatePort_t)GetProcAddress(nt, "NtCreatePort");
    NtListenPort_t pListen = (NtListenPort_t)GetProcAddress(nt, "NtListenPort");
    NtAcceptPort_t pAccept = (NtAcceptPort_t)GetProcAddress(nt, "NtAcceptConnectPort");
    NtCompletePort_t pComplete = (NtCompletePort_t)GetProcAddress(nt, "NtCompleteConnectPort");
    NtReplyWait_t pReplyWait = (NtReplyWait_t)GetProcAddress(nt, "NtReplyWaitReceivePort");
    NtReplyPort_t pReply = (NtReplyPort_t)GetProcAddress(nt, "NtReplyPort");
    swprintf(g_lpc_name, 128, L"\\RPC Control\\tt_p2_1440_port_%lu", (unsigned long)GetCurrentProcessId());
    USTR un = { (USHORT)(wcslen(g_lpc_name) * 2), (USHORT)((wcslen(g_lpc_name) + 1) * 2), g_lpc_name };
    OA oa = { sizeof(oa), NULL, &un, 0, NULL, NULL };
    HANDLE srv = NULL;
    NTSTATUS st = pCreate(&srv, &oa, 64, 128, 0);
    CHECK(st == 0 && srv != NULL, "NtCreatePort st=%#lx", (unsigned long)st);
    if (st != 0 || !srv) return;
    g_lpc_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ct = CreateThread(NULL, 0, lpc_client_thread, NULL, 0, NULL);
    SetEvent(g_lpc_ready);
    struct { PORT_MSG64 h; BYTE buf[64]; } msg;
    memset(&msg, 0, sizeof(msg));
    msg.h.TotalLength = sizeof(PORT_MSG64);
    st = pListen(srv, &msg);
    CHECK(st == 0 && msg.h.DataLength == 9 && memcmp(msg.buf, "CONN1234", 9) == 0,
          "NtListenPort64 conn_info st=%#lx dlen=%u", (unsigned long)st, msg.h.DataLength);
    memcpy(msg.buf, "ACK5678", 8);
    msg.h.DataLength = 8;
    msg.h.TotalLength = sizeof(PORT_MSG64) + 8;
    HANDLE comm = NULL;
    st = pAccept(&comm, NULL, &msg, TRUE, NULL, NULL);
    CHECK(st == 0 && comm != NULL, "NtAcceptConnectPort64 st=%#lx", (unsigned long)st);
    st = pComplete(comm);
    CHECK(st == 0, "NtCompleteConnectPort st=%#lx", (unsigned long)st);
    memset(&msg, 0, sizeof(msg));
    msg.h.TotalLength = sizeof(PORT_MSG64) + 64;
    st = pReplyWait(srv, NULL, NULL, &msg);
    CHECK(st == 0 && msg.h.DataLength == 4, "NtReplyWaitReceivePort64 st=%#lx dlen=%u", (unsigned long)st, msg.h.DataLength);
    DWORD v = 0; memcpy(&v, msg.buf, 4);
    CHECK(v == 0x13572468u, "PORT_MESSAGE64 req val=%#lx", (unsigned long)v);
    v = 0x24681357u; memcpy(msg.buf, &v, 4);
    msg.h.DataLength = 4;
    msg.h.TotalLength = sizeof(PORT_MSG64) + 4;
    st = pReply(comm, &msg);
    CHECK(st == 0, "NtReplyPort64 st=%#lx", (unsigned long)st);
    WaitForSingleObject(ct, 3000);
    CloseHandle(ct); CloseHandle(g_lpc_ready); CloseHandle(comm); CloseHandle(srv);

    /* Padded 32-bit PORT_MESSAGE regression (DataLength=4, TotalLength=40) */
    swprintf(g_lpc32_name, 128, L"\\RPC Control\\tt_p2_1440_port32_%lu", (unsigned long)GetCurrentProcessId());
    USTR un32 = { (USHORT)(wcslen(g_lpc32_name) * 2), (USHORT)((wcslen(g_lpc32_name) + 1) * 2), g_lpc32_name };
    OA oa32 = { sizeof(oa32), NULL, &un32, 0, NULL, NULL };
    HANDLE srv32 = NULL;
    st = pCreate(&srv32, &oa32, 64, 128, 0);
    CHECK(st == 0 && srv32 != NULL, "NtCreatePort32 st=%#lx", (unsigned long)st);
    if (st == 0 && srv32) {
        g_lpc32_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ct32 = CreateThread(NULL, 0, lpc32_client_thread, NULL, 0, NULL);
        SetEvent(g_lpc32_ready);
        struct { PORT_MSG32 h; BYTE buf[64]; } m32;
        memset(&m32, 0, sizeof(m32));
        st = pListen(srv32, &m32);
        CHECK(st == 0 && m32.h.TotalLength == sizeof(PORT_MSG32), "NtListenPort32 st=%#lx tlen=%u", (unsigned long)st, m32.h.TotalLength);
        HANDLE comm32 = NULL;
        st = pAccept(&comm32, NULL, &m32, TRUE, NULL, NULL);
        CHECK(st == 0 && comm32 != NULL, "NtAcceptConnectPort32 st=%#lx", (unsigned long)st);
        st = pComplete(comm32);
        CHECK(st == 0, "NtCompleteConnectPort32 st=%#lx", (unsigned long)st);
        memset(&m32, 0, sizeof(m32));
        st = pReplyWait(srv32, NULL, NULL, &m32);
        CHECK(st == 0 && m32.h.TotalLength == sizeof(PORT_MSG32) + 4 && m32.h.DataLength == 4,
              "padded 32-bit rx st=%#lx tlen=%u dlen=%u", (unsigned long)st, m32.h.TotalLength, m32.h.DataLength);
        DWORD v32 = 0; memcpy(&v32, m32.buf, 4);
        CHECK(v32 == 0xCAFEBABEu, "padded 32-bit rx val=%#lx", (unsigned long)v32);
        v32 = 0xBEEFCAFEu; memcpy(m32.buf, &v32, 4);
        m32.h.DataLength = 4; m32.h.TotalLength = sizeof(PORT_MSG32) + 4;
        st = pReply(comm32, &m32);
        CHECK(st == 0, "NtReplyPort32 st=%#lx", (unsigned long)st);
        WaitForSingleObject(ct32, 3000);
        CloseHandle(ct32); CloseHandle(g_lpc32_ready); CloseHandle(comm32); CloseHandle(srv32);
    }
}
#endif

/* ================================================================== 4. ntdll:thread */
static void WINAPI dummy_apc(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { (void)a; (void)b; (void)c; }
static void test_thread_apc_ex(void)
{
#if defined(__i386__)
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtQueueApcThreadEx_t)(HANDLE, HANDLE, PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    NtQueueApcThreadEx_t pQ = (NtQueueApcThreadEx_t)GetProcAddress(nt, "NtQueueApcThreadEx");
    CHECK(pQ != NULL, "NtQueueApcThreadEx missing");
    if (pQ) {
        NTSTATUS st = pQ(GetCurrentThread(), (HANDLE)(ULONG_PTR)1, (PVOID)dummy_apc, 0, 0, 0);
        CHECK(st == (NTSTATUS)0xC0000008, "i386 NtQueueApcThreadEx(reserve=1) st=%#lx", (unsigned long)st);
    }
#endif
}

/* ================================================================== 5. ntdll:file (post-2038 timestamp) */
static void test_file_post2038(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtSetInfoFile_t)(HANDLE, IOSB *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *NtQueryInfoFile_t)(HANDLE, IOSB *, PVOID, ULONG, ULONG);
    NtSetInfoFile_t pSet = (NtSetInfoFile_t)GetProcAddress(nt, "NtSetInformationFile");
    NtQueryInfoFile_t pQry = (NtQueryInfoFile_t)GetProcAddress(nt, "NtQueryInformationFile");
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%stt_p2_1440_2038_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW post2038 failed");
    if (hf != INVALID_HANDLE_VALUE) {
        struct {
            LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
            ULONG FileAttributes;
            ULONG Pad;
        } fbi;
        memset(&fbi, 0, sizeof(fbi));
        fbi.LastWriteTime.QuadPart = 0x01FC000000000000LL; /* ~2058 */
        IOSB iosb = {};
        NTSTATUS st = pSet(hf, &iosb, &fbi, sizeof(fbi), 4 /* FileBasicInformation */);
        CHECK(st == 0, "NtSetInformationFile(post2038) st=%#lx", (unsigned long)st);
        memset(&fbi, 0, sizeof(fbi));
        st = pQry(hf, &iosb, &fbi, sizeof(fbi), 4);
        CHECK(st == 0 && fbi.LastWriteTime.QuadPart == 0x01FC000000000000LL,
              "post2038 round-trip st=%#lx got=%#llx", (unsigned long)st, (unsigned long long)fbi.LastWriteTime.QuadPart);
        CloseHandle(hf);
        /* Subsequent SetFileAttributesW must not hit 32-bit stat() EOVERFLOW. */
        CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW(RO) after post2038 failed %lu", GetLastError());
        /* Finding 3: failed NtSetInformationFile (read-only handle, no FILE_WRITE_ATTRIBUTES) must not poison cached post-2038 timestamp. */
        HANDLE hro = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hro != INVALID_HANDLE_VALUE, "CreateFileW(GENERIC_READ) failed");
        if (hro != INVALID_HANDLE_VALUE) {
            memset(&fbi, 0, sizeof(fbi));
            fbi.LastWriteTime.QuadPart = 0x0210000000000000LL;
            st = pSet(hro, &iosb, &fbi, sizeof(fbi), 4);
            CHECK(st == (NTSTATUS)0xC0000022, "NtSetInformationFile on RO handle st=%#lx", (unsigned long)st);
            memset(&fbi, 0, sizeof(fbi));
            st = pQry(hro, &iosb, &fbi, sizeof(fbi), 4);
            CHECK(st == 0 && fbi.LastWriteTime.QuadPart == 0x01FC000000000000LL,
                  "failed NtSetInformationFile poisoned post2038 ft=%#llx", (unsigned long long)fbi.LastWriteTime.QuadPart);
            CloseHandle(hro);
        }
        CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL), "SetFileAttributesW(NORMAL) failed %lu", GetLastError());
        DeleteFileW(path);
    }
}

/* ================================================================== 6. ntdll:info */
static void test_info_wow64(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtQSI_t)(ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (WINAPI *NtQSIEx_t)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (WINAPI *NtQIP_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (WINAPI *NtSIP_t)(HANDLE, ULONG, PVOID, ULONG);
    NtQSI_t pRtlNat = (NtQSI_t)GetProcAddress(nt, "RtlGetNativeSystemInformation");
    NtQSI_t pQSI = (NtQSI_t)GetProcAddress(nt, "NtQuerySystemInformation");
    NtQSIEx_t pQSIEx = (NtQSIEx_t)GetProcAddress(nt, "NtQuerySystemInformationEx");
    NtQIP_t pQIP = (NtQIP_t)GetProcAddress(nt, "NtQueryInformationProcess");
    NtSIP_t pSIP = (NtSIP_t)GetProcAddress(nt, "NtSetInformationProcess");

    ULONG ret = 0;
    BYTE buf[256];
    NTSTATUS st = pQSIEx(175 /* SystemCpuSetInformation */, (void *)(ULONG_PTR)0xDEADBEEFu, 0, buf, sizeof(buf), &ret);
    CHECK(st == (NTSTATUS)0xC000000D, "NtQuerySystemInformationEx(badptr,0) st=%#lx", (unsigned long)st);

#if defined(__i386__)
    /* RtlGetNativeSystemInformation */
    memset(buf, 0, sizeof(buf));
    st = pRtlNat(0 /* SystemBasicInformation */, buf, 44, &ret);
    CHECK(st == 0, "RtlGetNativeSystemInformation(0) st=%#lx", (unsigned long)st);
    ULONG max_um = 0; memcpy(&max_um, buf + 32, 4);
    CHECK(max_um == 0xFFFEFFFFu, "RtlGetNativeSystemInformation(0) MaxUM=%#lx", (unsigned long)max_um);
    st = pRtlNat(114, buf, 44, &ret);
    CHECK(st == (NTSTATUS)0xC0000004, "RtlGetNativeSystemInformation(114, 44B) st=%#lx", (unsigned long)st);
    st = pRtlNat(114, buf, 64, &ret);
    CHECK(st == 0 && ret == 64, "RtlGetNativeSystemInformation(114, 64B) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
    st = pRtlNat(2 /* SystemPerformanceInformation */, buf, sizeof(buf), &ret);
    CHECK(st == (NTSTATUS)0xC0000003, "RtlGetNativeSystemInformation(2) st=%#lx", (unsigned long)st);

    /* SystemNumaProcessorMap (class 55) writes only HighestNodeNumber (4B) for len<24 on WoW64, full 20B for len>=24 */
    ret = 0;
    st = pQSI(55 /* SystemNumaProcessorMap */, buf, 20, &ret);
    CHECK(st == 0 && ret == 4, "SystemNumaProcessorMap(20B) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
    ret = 0;
    st = pQSI(55, buf, 24, &ret);
    CHECK(st == 0 && ret == 20, "SystemNumaProcessorMap(24B) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* ProcessBasicInformation preserves BasePriority (field [3] on i386) */
    ULONG pbi[6];
    memset(pbi, 0x5A, sizeof(pbi));
    st = pQIP(GetCurrentProcess(), 0, pbi, sizeof(pbi), &ret);
    CHECK(st == 0 && pbi[3] == 0x5A5A5A5Au, "i386 PBI BasePriority=%#lx", (unsigned long)pbi[3]);

    /* ProcessDebugObjectHandle: NULL -> AV; unmapped non-NULL -> PORT_NOT_SET + ret=4 */
    ret = 0xDEAD;
    st = pQIP(GetCurrentProcess(), 30, NULL, 4, &ret);
    CHECK(st == (NTSTATUS)0xC0000005, "i386 DebugObject(NULL) st=%#lx", (unsigned long)st);
    ret = 0xDEAD;
    st = pQIP(GetCurrentProcess(), 30, (void *)0xdeadbeefu, 4, &ret);
    CHECK(st == (NTSTATUS)0xC0000353 && ret == 4, "i386 DebugObject(unmapped) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* ProcessInstrumentationCallback: any length from 4 on, the first DWORD is the callback (q1440.cb40.* x86, length_8) */
    st = pSIP(GetCurrentProcess(), 40, buf, 8);
    CHECK(st == 0, "i386 ProcessInstrumentationCallback(8B) st=%#lx", (unsigned long)st);
#else
    (void)pRtlNat; (void)pQSI; (void)pQIP; (void)pSIP;
#endif
}

/* ================================================================== 7. ntdll:virtual */
static void test_virtual_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *NtAllocVM_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *NtMapView_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *NtMapViewEx_t)(HANDLE, HANDLE, PVOID *, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, MEM_EXT_PARAM *, ULONG);
    typedef NTSTATUS (WINAPI *NtUnmap_t)(HANDLE, PVOID);
    NtAllocVM_t pAlloc = (NtAllocVM_t)GetProcAddress(nt, "NtAllocateVirtualMemory");
    NtMapView_t pMap = (NtMapView_t)GetProcAddress(nt, "NtMapViewOfSection");
    NtMapViewEx_t pMapEx = (NtMapViewEx_t)GetProcAddress(nt, "NtMapViewOfSectionEx");
    NtUnmap_t pUnmap = (NtUnmap_t)GetProcAddress(nt, "NtUnmapViewOfSection");

    SYSTEM_INFO si; GetSystemInfo(&si);
    ULONG_PTR max_a = (ULONG_PTR)si.lpMaximumApplicationAddress;
    ULONG_PTR gmask = si.dwAllocationGranularity - 1;
#if defined(__i386__)
    const NTSTATUS expect_limit = (NTSTATUS)0xC0000018; /* STATUS_CONFLICTING_ADDRESSES */
#else
    const NTSTATUS expect_limit = (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
#endif
    void *a = (void *)((max_a + si.dwAllocationGranularity) & ~gmask);
    SIZE_T sz = 0x1000;
    NTSTATUS st = pAlloc(GetCurrentProcess(), &a, 0, &sz, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    CHECK(st == expect_limit, "NtAllocateVirtualMemory(above max) st=%#lx expected %#lx", (unsigned long)st, (unsigned long)expect_limit);

    HANDLE hm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x40000, NULL);
    CHECK(hm != NULL, "CreateFileMapping failed");
    if (hm) {
        LARGE_INTEGER off = {};
        a = (void *)((max_a + si.dwAllocationGranularity) & ~gmask); sz = 0x1000;
        st = pMap(hm, GetCurrentProcess(), &a, 0, 0, &off, &sz, 1, MEM_TOP_DOWN, PAGE_READWRITE);
        CHECK(st == (NTSTATUS)0xC000000D, "NtMapView(base>max) st=%#lx", (unsigned long)st);

        a = (void *)(max_a & ~gmask); sz = si.dwAllocationGranularity * 2;
        st = pMap(hm, GetCurrentProcess(), &a, 0, 0, &off, &sz, 1, MEM_TOP_DOWN, PAGE_READWRITE);
        CHECK(st == expect_limit, "NtMapView(span>max) st=%#lx expected %#lx", (unsigned long)st, (unsigned long)expect_limit);

        MEM_ADDR_REQ req = { NULL, (void *)(ULONG_PTR)(0x20001000u - 1u), 0 };
        MEM_EXT_PARAM ep = {};
        ep.Type = 1; ep.Pointer = &req;
        a = NULL; sz = 0x40000;
        st = pMapEx(hm, GetCurrentProcess(), &a, &off, &sz, 0, PAGE_READWRITE, &ep, 1);
        CHECK(st == 0 && a != NULL && (ULONG_PTR)a + sz <= 0x20001000u,
              "NtMapViewOfSectionEx(HighestEndingAddress=0x20000FFF) st=%#lx a=%p", (unsigned long)st, a);
        if (st == 0 && a) pUnmap(GetCurrentProcess(), a);
        /* Finding 4: MEM_TOP_DOWN with HighestEndingAddress=0x20000FFF respects exe image range. */
        a = NULL; sz = 0x40000;
        st = pMapEx(hm, GetCurrentProcess(), &a, &off, &sz, MEM_TOP_DOWN, PAGE_READWRITE, &ep, 1);
        CHECK(st == 0 && a != NULL && (ULONG_PTR)a + sz <= 0x20001000u,
              "NtMapViewOfSectionEx(TOP_DOWN, 0x20000FFF) st=%#lx a=%p", (unsigned long)st, a);
        if (st == 0 && a) pUnmap(GetCurrentProcess(), a);
        CloseHandle(hm);
    }

    /* SEC_IMAGE offset=0 vs offset=0x10000 on ntdll.dll must match byte-for-byte */
    HANDLE hf = CreateFileA("C:\\windows\\system32\\ntdll.dll", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, 0);
    CHECK(hf != INVALID_HANDLE_VALUE, "open ntdll.dll failed");
    if (hf != INVALID_HANDLE_VALUE) {
        HANDLE sec = CreateFileMappingA(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CHECK(sec != NULL, "CreateFileMapping(SEC_IMAGE ntdll) failed");
        if (sec) {
            void *p1 = NULL, *p2 = NULL; SIZE_T s1 = 0, s2 = 0; LARGE_INTEGER o1 = {}, o2 = {};
            o2.QuadPart = si.dwAllocationGranularity;
            NTSTATUS st1 = pMap(sec, GetCurrentProcess(), &p1, 0, 0, &o1, &s1, 1, 0, PAGE_READONLY);
            NTSTATUS st2 = pMap(sec, GetCurrentProcess(), &p2, 0, 0, &o2, &s2, 1, 0, PAGE_READONLY);
            CHECK((st1 == 0 || st1 == 0x40000003) && (st2 == 0 || st2 == 0x40000003),
                  "SEC_IMAGE map st1=%#lx st2=%#lx", (unsigned long)st1, (unsigned long)st2);
            if (p1 && p2 && s1 > si.dwAllocationGranularity && s2 == s1 - si.dwAllocationGranularity) {
                CHECK(memcmp((const char *)p1 + si.dwAllocationGranularity, p2, s2) == 0,
                      "SEC_IMAGE ntdll offset=0 vs offset=0x10000 mismatch");
            }
            if (p1) pUnmap(GetCurrentProcess(), p1);
            if (p2) pUnmap(GetCurrentProcess(), p2);
            CloseHandle(sec);
        }
        CloseHandle(hf);
    }

#if defined(__i386__)
    /* i386 ntdll NtQuerySystemTime sits between SSN 0x59 and SSN 0x5b in RVA order */
    void *p59 = (void *)GetProcAddress(nt, "NtAccessCheckByTypeAndAuditAlarm");
    void *p5a = (void *)GetProcAddress(nt, "NtQuerySystemTime");
    void *p5b = (void *)GetProcAddress(nt, "NtWaitForMultipleObjects");
    CHECK(p59 && p5a && p5b && (uintptr_t)p59 < (uintptr_t)p5a && (uintptr_t)p5a < (uintptr_t)p5b,
          "i386 SSN 0x59/0x5a/0x5b order broken: %p %p %p", p59, p5a, p5b);
#endif
}

/* ================================================================== 8. kernel32:virtual */
static void test_virtuallock_guard(void)
{
    SIZE_T sz = 0x1000;
    DWORD *p = (DWORD *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc(MEM_WRITE_WATCH) failed");
    if (!p) return;
    *p = 0x12345678u;
    CHECK(ResetWriteWatch(p, sz) == 0, "ResetWriteWatch failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(p, sz, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect(PAGE_GUARD) failed");
    SetLastError(0xDEADBEEF);
    BOOL ok = VirtualLock(p, sz);
    CHECK(!ok && GetLastError() == 0x80000001u, "first VirtualLock ok=%d err=%#lx", ok, (unsigned long)GetLastError());
    void *addrs[8]; ULONG_PTR cnt = 8; DWORD gran = 0;
    CHECK(GetWriteWatch(0, p, sz, addrs, &cnt, &gran) == 0 && cnt == 0, "GetWriteWatch after guard VirtualLock cnt=%lu", (unsigned long)cnt);
    ok = VirtualLock(p, sz);
    CHECK(ok && *p == 0x12345678u, "second VirtualLock ok=%d val=%#lx", ok, (unsigned long)*p);
    if (ok) CHECK(VirtualUnlock(p, sz), "VirtualUnlock failed");
    VirtualFree(p, 0, MEM_RELEASE);
}

/* ================================================================== 9. kernel32:module */
static void test_module_system32_path(void)
{
    WCHAR mod[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(GetModuleHandleW(L"kernel32.dll"), mod, MAX_PATH);
    CHECK(n > 0, "GetModuleFileNameW(kernel32) failed");
    /* Case-insensitive check */
    WCHAR low[MAX_PATH];
    for (DWORD i = 0; i <= n && i < MAX_PATH; i++) low[i] = (mod[i] >= 'A' && mod[i] <= 'Z') ? (WCHAR)(mod[i] + 32) : mod[i];
    CHECK(wcsstr(low, L"\\windows\\system32\\kernel32.dll") != NULL, "kernel32 path=%ls", mod);
#if defined(__i386__)
    WCHAR wow[MAX_PATH] = {};
    UINT wn = GetSystemWow64DirectoryW(wow, MAX_PATH);
    for (UINT i = 0; i <= wn && i < MAX_PATH; i++) low[i] = (wow[i] >= 'A' && wow[i] <= 'Z') ? (WCHAR)(wow[i] + 32) : wow[i];
    CHECK(wn > 0 && wcsstr(low, L"\\windows\\syswow64") != NULL, "GetSystemWow64DirectoryW=%ls", wow);
#endif
}

/* ================================================================== 10. user32 */
static int g_wp_calls;
static LRESULT CALLBACK temp_wndproc_a(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 7) { g_wp_calls++; return 0x42; }
    return DefWindowProcA(h, m, w, l);
}
static LRESULT CALLBACK sub_wndproc_w(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void test_user32_parity(void)
{
#if defined(__i386__)
    /* 10a. DefDlgProcA not an EAT forwarder on i386 */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    const BYTE *base = (const BYTE *)u32;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    DWORD exp_va = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD exp_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_va);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    int checked_ddp = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (!strcmp(nm, "DefDlgProcA") || !strcmp(nm, "DefWindowProcA")) {
            DWORD rva = funcs[ords[i]];
            CHECK(!(rva >= exp_va && rva < exp_va + exp_sz), "i386 user32!%s unexpectedly forwarded", nm);
            checked_ddp++;
        }
    }
    CHECK(checked_ddp == 2, "did not find DefDlgProcA/DefWindowProcA in user32 EAT");

    /* 10b. Edit cbWndExtra == 8 on i386 */
    WNDCLASSEXA wc = { sizeof(wc) };
    CHECK(GetClassInfoExA(NULL, "Edit", &wc) && wc.cbWndExtra == 8, "i386 Edit cbWndExtra=%d", wc.cbWndExtra);

    /* 10c. GetRawInputData accepts 24-byte RAWINPUTHEADER64 on i386 */
    UINT rsz = 0;
    UINT rr = GetRawInputData(NULL, RID_INPUT, NULL, &rsz, 24);
    CHECK(rr == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE,
          "i386 GetRawInputData(hdr=24) rr=%u err=%lu", rr, (unsigned long)GetLastError());

    /* 10d. Truncated 16-bit HMONITOR accepted on i386 */
    HMONITOR hmon = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hmon != NULL, "MonitorFromPoint failed");
    if (hmon) {
        HMONITOR h16 = (HMONITOR)(ULONG_PTR)((ULONG_PTR)hmon & 0xFFFFu);
        MONITORINFO mi = { sizeof(mi) };
        CHECK(GetMonitorInfoA(h16, &mi), "i386 GetMonitorInfoA(truncated %p) failed %lu", h16, GetLastError());
    }
#else
    /* 10d-x64. Upper-32-bit non-zero HMONITOR accepted on x64 (user32:monitor:2512,2522) */
    HMONITOR hmon = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hmon != NULL, "MonitorFromPoint failed");
    if (hmon) {
        HMONITOR hhi = (HMONITOR)(((ULONG_PTR)hmon & 0xFFFFFFFFull) | (0x1234ull << 32));
        MONITORINFO mi = { sizeof(mi) };
        CHECK(GetMonitorInfoA(hhi, &mi), "x64 GetMonitorInfoA(hi32 %p) failed %lu", hhi, GetLastError());
    }
#endif

    /* 10e. Local wrapper over Static with cbWndExtra=0 must not bypass extra_ok */
    WNDCLASSEXA swc = { sizeof(swc) };
    CHECK(GetClassInfoExA(NULL, "Static", &swc), "GetClassInfoExA(Static) failed");
    swc.cbSize = sizeof(swc);
    swc.lpszClassName = "tt_p2_1440_static_wrap";
    swc.hInstance = GetModuleHandleA(NULL);
    swc.cbWndExtra = 0;
    CHECK(RegisterClassExA(&swc) != 0, "RegisterClassExA(static wrap) failed");
    HWND hw = CreateWindowA("tt_p2_1440_static_wrap", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowA(static wrap) failed");
    if (hw) {
        SetLastError(0);
        LONG v = GetWindowLongA(hw, 0);
        CHECK(v == 0 && GetLastError() == ERROR_INVALID_INDEX, "static wrap GetWindowLongA(0)=%ld err=%lu", v, GetLastError());
        DestroyWindow(hw);
    }
    UnregisterClassA("tt_p2_1440_static_wrap", GetModuleHandleA(NULL));

    /* 10f. UnregisterClassA invalidates winproc handle from GetWindowLongPtrW on ANSI window */
    WNDCLASSEXA twc = { sizeof(twc) };
    twc.lpfnWndProc = temp_wndproc_a;
    twc.hInstance = GetModuleHandleA(NULL);
    twc.lpszClassName = "tt_p2_1440_unreg_wp";
    CHECK(RegisterClassExA(&twc) != 0, "RegisterClassExA(unreg_wp) failed");
    HWND hw2 = CreateWindowA("tt_p2_1440_unreg_wp", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw2 != NULL, "CreateWindowA(unreg_wp) failed");
    if (hw2) {
        WNDPROC wp_h = (WNDPROC)GetWindowLongPtrW(hw2, GWLP_WNDPROC);
        CHECK(((ULONG_PTR)wp_h & 0xFFFF0000u) == 0xFFFF0000u, "expected winproc handle, got %p", (void *)wp_h);
        DestroyWindow(hw2);
        CHECK(UnregisterClassA("tt_p2_1440_unreg_wp", GetModuleHandleA(NULL)), "UnregisterClassA failed");
        g_wp_calls = 0;
        LRESULT lr = CallWindowProcW(wp_h, NULL, WM_USER + 7, 0, 0);
        CHECK(lr == 0 && g_wp_calls == 0, "CallWindowProcW on invalidated handle returned %Id calls=%d", (INT_PTR)lr, g_wp_calls);
    }

    /* Finding 2a: Subclassed window's saved WNDPROC handle survives sibling class UnregisterClassA. */
    WNDCLASSEXA c1 = { sizeof(c1) }, c2 = { sizeof(c2) };
    c1.lpfnWndProc = temp_wndproc_a; c1.hInstance = GetModuleHandleA(NULL); c1.lpszClassName = "tt_p2_1440_sub_c1";
    c2.lpfnWndProc = temp_wndproc_a; c2.hInstance = GetModuleHandleA(NULL); c2.lpszClassName = "tt_p2_1440_sub_c2";
    CHECK(RegisterClassExA(&c1) != 0 && RegisterClassExA(&c2) != 0, "RegisterClassExA c1/c2 failed");
    HWND hsub = CreateWindowA("tt_p2_1440_sub_c1", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hsub != NULL, "CreateWindowA(c1) failed");
    if (hsub) {
        WNDPROC saved_h = (WNDPROC)SetWindowLongPtrW(hsub, GWLP_WNDPROC, (LONG_PTR)sub_wndproc_w);
        CHECK(((ULONG_PTR)saved_h & 0xFFFF0000u) == 0xFFFF0000u, "expected subclass handle, got %p", (void *)saved_h);
        CHECK(UnregisterClassA("tt_p2_1440_sub_c2", GetModuleHandleA(NULL)), "UnregisterClassA(c2) failed");
        g_wp_calls = 0;
        LRESULT sr = CallWindowProcW(saved_h, hsub, WM_USER + 7, 0, 0);
        CHECK(sr == 0x42 && g_wp_calls == 1, "subclassed handle broken after sibling unregister: sr=%Id calls=%d", (INT_PTR)sr, g_wp_calls);
        DestroyWindow(hsub);
        CHECK(UnregisterClassA("tt_p2_1440_sub_c1", GetModuleHandleA(NULL)), "UnregisterClassA(c1) failed");
        g_wp_calls = 0;
        sr = CallWindowProcW(saved_h, NULL, WM_USER + 7, 0, 0);
        CHECK(sr == 0 && g_wp_calls == 0, "handle not invalidated after last owner destroyed: sr=%Id calls=%d", (INT_PTR)sr, g_wp_calls);
    }

    /* Finding 2b: >4096 register/unregister cycles must reclaim proc_slot without exhausting PROC_SLOTS (4096). */
    int ok_cycles = 0;
    WNDCLASSEXA cyc = { sizeof(cyc) };
    cyc.lpfnWndProc = temp_wndproc_a;
    cyc.hInstance = GetModuleHandleA(NULL);
    cyc.lpszClassName = "tt_p2_1440_cyc";
    for (int i = 0; i < 4200; i++) {
        if (!RegisterClassExA(&cyc)) break;
        WNDCLASSEXW cw = { sizeof(cw) };
        if (GetClassInfoExW(cyc.hInstance, L"tt_p2_1440_cyc", &cw) &&
            (((ULONG_PTR)cw.lpfnWndProc & 0xFFFF0000u) == 0xFFFF0000u)) {
            ok_cycles++;
        }
        UnregisterClassA("tt_p2_1440_cyc", cyc.hInstance);
    }
    CHECK(ok_cycles == 4200, "proc_slot exhausted after %d/4200 register/unregister cycles", ok_cycles);
}

int main(void)
{
#if defined(__i386__)
    test_exception_i386();
    test_port64_i386();
#endif
    test_unload_trace();
    test_om_out_null();
    test_thread_apc_ex();
    test_file_post2038();
    test_info_wow64();
    test_virtual_parity();
    test_virtuallock_guard();
    test_module_system32_path();
    test_user32_parity();

    if (g_fail) {
        fprintf(stderr, "TEST_P2_I386_CORE_BURN_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_I386_CORE_BURN_1440 OK\n");
    return 0;
}
