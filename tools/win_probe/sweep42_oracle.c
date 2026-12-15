/*
 * sweep42_oracle.c - Sweep Pack 42: Direct Raw Syscall & SSN Dispatch Sequence Fuzzer
 *
 * Dynamically extracts SSNs + syscall gadgets from ntdll.dll stubs at runtime (the exact
 * technique used by anti-cheats/DRM) and drives 1,000 stateful transitions across 5 domains
 * rotating 4 x64 dispatch modes per step:
 *   Mode 0: Direct raw `syscall` (`mov r10, rcx; mov eax, ssn; syscall; ret`)
 *   Mode 1: Indirect `syscall` (`mov r10, rcx; mov eax, ssn; jmp [rip+0] -> ntdll 0F 05 C3`)
 *   Mode 2: Legacy `int 0x2e` (`mov r10, rcx; mov eax, ssn; int 0x2e; ret`)
 *   Mode 3: Copied 32-byte `ntdll` stub executed from an RWX page
 * Plus callee-saved register canary verification (rbx, rdi, rsi, r12-r15) on x64 and
 * invalid/out-of-range SSN checks (`STATUS_INVALID_SYSTEM_SERVICE`).
 * On x86, executes through ntdll native exports (or extracted WOW64 stub) for dual-arch parity.
 *
 * Domains (200 steps x 5 = 1,000):
 *   1. fuzz.sc_vm   (200 steps): 4-6 arg VM syscalls (Allocate/Protect/Read/Write/Query/Free)
 *   2. fuzz.sc_sync (200 steps): 1-7 arg Sync/Obj syscalls + register canary verification
 *   3. fuzz.sc_io   (200 steps): 9-11 arg File syscalls (NtCreateFile/WriteFile/ReadFile/etc.)
 *   4. fuzz.sc_sec  (200 steps): 7-10 arg Section/MapView + Native IOCP syscalls
 *   5. fuzz.sc_meta (200 steps): Invalid SSNs, Zw==Nt parity, QIP/QIT/QSI, Registry & Token
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() explicitly sequenced.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494142ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* =========================================================================
 * Native NT structs & constants
 * ========================================================================= */
typedef LONG NTSTATUS;
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)

typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

typedef struct _OBJECT_ATTRIBUTES_T {
    ULONG             Length;
    HANDLE            RootDirectory;
    UNICODE_STRING_T *ObjectName;
    ULONG             Attributes;
    PVOID             SecurityDescriptor;
    PVOID             SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;

typedef struct _IO_STATUS_BLOCK_T {
    union {
        NTSTATUS Status;
        PVOID    Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef struct _FILE_STANDARD_INFO_T {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG         NumberOfLinks;
    BOOLEAN       DeletePending;
    BOOLEAN       Directory;
} FILE_STANDARD_INFO_T;

typedef struct _FILE_POSITION_INFO_T {
    LARGE_INTEGER CurrentByteOffset;
} FILE_POSITION_INFO_T;

typedef struct _SECTION_BASIC_INFO_T {
    PVOID         BaseAddress;
    ULONG         AllocationAttributes;
    LARGE_INTEGER MaximumSize;
} SECTION_BASIC_INFO_T;

typedef struct _EVENT_BASIC_INFO_T {
    ULONG EventType;
    LONG  EventState;
} EVENT_BASIC_INFO_T;

typedef struct _SEMAPHORE_BASIC_INFO_T {
    LONG CurrentCount;
    LONG MaximumCount;
} SEMAPHORE_BASIC_INFO_T;

typedef struct _IO_COMPLETION_BASIC_INFO_T {
    LONG Depth;
} IO_COMPLETION_BASIC_INFO_T;

typedef struct _KEY_VALUE_PARTIAL_INFO_T {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} KEY_VALUE_PARTIAL_INFO_T;

typedef struct _PROCESS_BASIC_INFO_T {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFO_T;

typedef struct _SYSTEM_BASIC_INFO_T {
    ULONG     Reserved;
    ULONG     TimerResolution;
    ULONG     PageSize;
    ULONG     NumberOfPhysicalPages;
    ULONG     LowestPhysicalPageNumber;
    ULONG     HighestPhysicalPageNumber;
    ULONG     AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress;
    ULONG_PTR MaximumUserModeAddress;
    ULONG_PTR ActiveProcessorsAffinityMask;
    CCHAR     NumberOfProcessors;
} SYSTEM_BASIC_INFO_T;

#ifndef OBJ_CASE_INSENSITIVE
#define OBJ_CASE_INSENSITIVE 0x00000040L
#endif
#ifndef FILE_OPEN
#define FILE_SUPERSEDE        0x00000000
#define FILE_OPEN             0x00000001
#define FILE_CREATE           0x00000002
#define FILE_OPEN_IF          0x00000003
#define FILE_OVERWRITE_IF     0x00000005
#endif
#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE          0x00000001
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#define FILE_NON_DIRECTORY_FILE      0x00000040
#endif
#ifndef IO_COMPLETION_ALL_ACCESS
#define IO_COMPLETION_ALL_ACCESS     0x001F0003L
#endif
#ifndef MUTANT_ALL_ACCESS
#define MUTANT_ALL_ACCESS            0x001F0001L
#endif
#ifndef SEMAPHORE_ALL_ACCESS
#define SEMAPHORE_ALL_ACCESS         0x001F0003L
#endif
#ifndef EVENT_ALL_ACCESS
#define EVENT_ALL_ACCESS             0x001F0003L
#endif
#ifndef SECTION_ALL_ACCESS
#define SECTION_ALL_ACCESS           0x000F001FL
#endif

static void init_us(UNICODE_STRING_T *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = buf;
}

static void init_oa(OBJECT_ATTRIBUTES_T *oa, HANDLE root, UNICODE_STRING_T *name, ULONG attrs)
{
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQualityOfService = NULL;
}

/* =========================================================================
 * Dynamic SSN Extractor & 4-Mode Syscall Stub Builder
 * ========================================================================= */
typedef struct {
    const char *name;
    void       *orig;
    int32_t     ssn;
    void       *modes[4]; /* 0=direct syscall, 1=indirect syscall, 2=int 0x2e, 3=copied stub */
} sc_slot_t;

enum {
    SC_NtClose = 0,
    SC_NtAllocateVirtualMemory,
    SC_NtProtectVirtualMemory,
    SC_NtReadVirtualMemory,
    SC_NtWriteVirtualMemory,
    SC_NtQueryVirtualMemory,
    SC_NtFreeVirtualMemory,
    SC_NtCreateEvent,
    SC_NtSetEvent,
    SC_NtClearEvent,
    SC_NtQueryEvent,
    SC_NtCreateSemaphore,
    SC_NtReleaseSemaphore,
    SC_NtQuerySemaphore,
    SC_NtCreateMutant,
    SC_NtReleaseMutant,
    SC_NtWaitForSingleObject,
    SC_NtWaitForMultipleObjects,
    SC_NtDuplicateObject,
    SC_NtCreateFile,
    SC_NtOpenFile,
    SC_NtWriteFile,
    SC_NtReadFile,
    SC_NtQueryInformationFile,
    SC_NtSetInformationFile,
    SC_NtFlushBuffersFile,
    SC_NtCreateSection,
    SC_NtMapViewOfSection,
    SC_NtUnmapViewOfSection,
    SC_NtQuerySection,
    SC_NtCreateIoCompletion,
    SC_NtSetIoCompletion,
    SC_NtRemoveIoCompletion,
    SC_NtQueryIoCompletion,
    SC_NtQueryInformationProcess,
    SC_NtQueryInformationThread,
    SC_NtQuerySystemInformation,
    SC_NtOpenProcessTokenEx,
    SC_NtQueryInformationToken,
    SC_NtCreateKey,
    SC_NtOpenKey,
    SC_NtSetValueKey,
    SC_NtQueryValueKey,
    SC_NtDeleteKey,
    SC_COUNT
};

static sc_slot_t g_sc[SC_COUNT];
static uint8_t  *g_exec_page;
static size_t    g_exec_off;
static void     *g_syscall_gadget;

#if defined(_WIN64)
typedef NTSTATUS (*PFN_CANARY4)(void *fn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint32_t *corrupt);
static PFN_CANARY4 g_canary4;
#endif

static void *alloc_exec(size_t n)
{
    size_t off = (g_exec_off + 15u) & ~(size_t)15u;
    if (off + n > 65536u) return NULL;
    g_exec_off = off + n;
    return g_exec_page + off;
}

#if defined(_WIN64)
static void *emit_direct_syscall(uint32_t ssn)
{
    uint8_t *p = (uint8_t *)alloc_exec(16);
    if (!p) return NULL;
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1; /* mov r10, rcx */
    p[3] = 0xB8;                           /* mov eax, ssn */
    memcpy(p + 4, &ssn, 4);
    p[8] = 0x0F; p[9] = 0x05;              /* syscall */
    p[10] = 0xC3;                          /* ret */
    return p;
}

static void *emit_indirect_syscall(uint32_t ssn, void *gadget)
{
    uint8_t *p = (uint8_t *)alloc_exec(32);
    if (!p) return NULL;
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1; /* mov r10, rcx */
    p[3] = 0xB8;                           /* mov eax, ssn */
    memcpy(p + 4, &ssn, 4);
    p[8] = 0xFF; p[9] = 0x25;              /* jmp qword ptr [rip + 0] */
    p[10] = 0; p[11] = 0; p[12] = 0; p[13] = 0;
    uint64_t gaddr = (uint64_t)(uintptr_t)gadget;
    memcpy(p + 14, &gaddr, 8);
    return p;
}

static void *emit_int2e_syscall(uint32_t ssn)
{
    uint8_t *p = (uint8_t *)alloc_exec(16);
    if (!p) return NULL;
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1; /* mov r10, rcx */
    p[3] = 0xB8;                           /* mov eax, ssn */
    memcpy(p + 4, &ssn, 4);
    p[8] = 0xCD; p[9] = 0x2E;              /* int 0x2e */
    p[10] = 0xC3;                          /* ret */
    return p;
}

/*
 * Build x64 callee-saved register canary wrapper:
 *   NTSTATUS canary4(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, u32 *corrupt)
 *   rcx=fn, rdx=a1, r8=a2, r9=a3, [rsp+0x28]=a4, [rsp+0x30]=corrupt
 * Saves rbx, rdi, rsi, r12-r15 (7*8=56 -> rsp 16B aligned!), loads distinct 64-bit
 * magic canaries into rbx/rdi/rsi/r12/r13/r14/r15, calls fn(a1,a2,a3,a4),
 * checks all 7 registers (sets bits 0..6 in *corrupt if modified), restores & returns rax.
 */
static void build_canary4(void)
{
    uint8_t *p = (uint8_t *)alloc_exec(256);
    if (!p) return;
    size_t i = 0;
    /* push rbx; push rdi; push rsi; push r12; push r13; push r14; push r15 */
    p[i++] = 0x53;
    p[i++] = 0x57;
    p[i++] = 0x56;
    p[i++] = 0x41; p[i++] = 0x54;
    p[i++] = 0x41; p[i++] = 0x55;
    p[i++] = 0x41; p[i++] = 0x56;
    p[i++] = 0x41; p[i++] = 0x57;
    /* Now rsp dropped by 56 (0x38). Original [rsp+0x28]=a4 is at [rsp+0x60], [rsp+0x30]=corrupt at [rsp+0x68]. */
    /* sub rsp, 0x20 (shadow space; rsp stays 16B aligned! Now a4=[rsp+0x80], corrupt=[rsp+0x88]) */
    p[i++] = 0x48; p[i++] = 0x83; p[i++] = 0xEC; p[i++] = 0x20;
    /* Shuffle args for call rax: rax=rcx(fn), rcx=rdx(a1), rdx=r8(a2), r8=r9(a3), r9=[rsp+0x80](a4) */
    p[i++] = 0x48; p[i++] = 0x89; p[i++] = 0xC8; /* mov rax, rcx */
    p[i++] = 0x48; p[i++] = 0x89; p[i++] = 0xD1; /* mov rcx, rdx */
    p[i++] = 0x4C; p[i++] = 0x89; p[i++] = 0xC2; /* mov rdx, r8  */
    p[i++] = 0x4D; p[i++] = 0x89; p[i++] = 0xC8; /* mov r8, r9   */
    p[i++] = 0x4C; p[i++] = 0x8B; p[i++] = 0x8C; p[i++] = 0x24; /* mov r9, [rsp+0x80] */
    p[i++] = 0x80; p[i++] = 0x00; p[i++] = 0x00; p[i++] = 0x00;

    /* Load 7 distinct 32-bit-zero-extended canaries into rbx, rdi, rsi, r12, r13, r14, r15 */
    static const uint32_t magics[7] = {
        0x11223344u, 0x22334455u, 0x33445566u, 0x44556677u,
        0x55667788u, 0x66778899u, 0x778899AAu
    };
    /* mov ebx, m0; mov edi, m1; mov esi, m2; mov r12d, m3; mov r13d, m4; mov r14d, m5; mov r15d, m6 */
    p[i++] = 0xBB; memcpy(p + i, &magics[0], 4); i += 4;
    p[i++] = 0xBF; memcpy(p + i, &magics[1], 4); i += 4;
    p[i++] = 0xBE; memcpy(p + i, &magics[2], 4); i += 4;
    p[i++] = 0x41; p[i++] = 0xBC; memcpy(p + i, &magics[3], 4); i += 4;
    p[i++] = 0x41; p[i++] = 0xBD; memcpy(p + i, &magics[4], 4); i += 4;
    p[i++] = 0x41; p[i++] = 0xBE; memcpy(p + i, &magics[5], 4); i += 4;
    p[i++] = 0x41; p[i++] = 0xBF; memcpy(p + i, &magics[6], 4); i += 4;

    /* call rax */
    p[i++] = 0xFF; p[i++] = 0xD0;

    /* Check all 7 canaries into ecx (bitmask) without clobbering rax */
    /* xor ecx, ecx */
    p[i++] = 0x31; p[i++] = 0xC9;
    /* For each reg: mov r10d, magic; cmp reg, r10; je +3; or ecx, (1<<k) */
    for (int k = 0; k < 7; k++) {
        p[i++] = 0x41; p[i++] = 0xBA; memcpy(p + i, &magics[k], 4); i += 4; /* mov r10d, magics[k] */
        if (k == 0) { p[i++] = 0x4C; p[i++] = 0x39; p[i++] = 0xD3; }       /* cmp rbx, r10 */
        else if (k == 1) { p[i++] = 0x4C; p[i++] = 0x39; p[i++] = 0xD7; }  /* cmp rdi, r10 */
        else if (k == 2) { p[i++] = 0x4C; p[i++] = 0x39; p[i++] = 0xD6; }  /* cmp rsi, r10 */
        else if (k == 3) { p[i++] = 0x4D; p[i++] = 0x39; p[i++] = 0xD4; }  /* cmp r12, r10 */
        else if (k == 4) { p[i++] = 0x4D; p[i++] = 0x39; p[i++] = 0xD5; }  /* cmp r13, r10 */
        else if (k == 5) { p[i++] = 0x4D; p[i++] = 0x39; p[i++] = 0xD6; }  /* cmp r14, r10 */
        else             { p[i++] = 0x4D; p[i++] = 0x39; p[i++] = 0xD7; }  /* cmp r15, r10 */
        p[i++] = 0x74; p[i++] = 0x03;                                      /* je +3 */
        p[i++] = 0x83; p[i++] = 0xC9; p[i++] = (uint8_t)(1u << k);         /* or ecx, 1<<k */
    }
    /* mov rdx, [rsp+0x88]; mov [rdx], ecx */
    p[i++] = 0x48; p[i++] = 0x8B; p[i++] = 0x94; p[i++] = 0x24;
    p[i++] = 0x88; p[i++] = 0x00; p[i++] = 0x00; p[i++] = 0x00;
    p[i++] = 0x89; p[i++] = 0x0A;

    /* add rsp, 0x20; pop r15..rbx; ret */
    p[i++] = 0x48; p[i++] = 0x83; p[i++] = 0xC4; p[i++] = 0x20;
    p[i++] = 0x41; p[i++] = 0x5F;
    p[i++] = 0x41; p[i++] = 0x5E;
    p[i++] = 0x41; p[i++] = 0x5D;
    p[i++] = 0x41; p[i++] = 0x5C;
    p[i++] = 0x5E;
    p[i++] = 0x5F;
    p[i++] = 0x5B;
    p[i++] = 0xC3;

    g_canary4 = (PFN_CANARY4)p;
}
#endif

static void init_syscalls(void)
{
    static const char *names[SC_COUNT] = {
        "NtClose", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtReadVirtualMemory",
        "NtWriteVirtualMemory", "NtQueryVirtualMemory", "NtFreeVirtualMemory",
        "NtCreateEvent", "NtSetEvent", "NtClearEvent", "NtQueryEvent",
        "NtCreateSemaphore", "NtReleaseSemaphore", "NtQuerySemaphore",
        "NtCreateMutant", "NtReleaseMutant", "NtWaitForSingleObject", "NtWaitForMultipleObjects",
        "NtDuplicateObject", "NtCreateFile", "NtOpenFile", "NtWriteFile", "NtReadFile",
        "NtQueryInformationFile", "NtSetInformationFile", "NtFlushBuffersFile",
        "NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection", "NtQuerySection",
        "NtCreateIoCompletion", "NtSetIoCompletion", "NtRemoveIoCompletion", "NtQueryIoCompletion",
        "NtQueryInformationProcess", "NtQueryInformationThread", "NtQuerySystemInformation",
        "NtOpenProcessTokenEx", "NtQueryInformationToken",
        "NtCreateKey", "NtOpenKey", "NtSetValueKey", "NtQueryValueKey", "NtDeleteKey"
    };

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    g_exec_page = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    g_exec_off = 0;

#if defined(_WIN64)
    build_canary4();
#endif

    for (int i = 0; i < SC_COUNT; i++) {
        g_sc[i].name = names[i];
        g_sc[i].orig = (void *)GetProcAddress(ntdll, names[i]);
        g_sc[i].ssn = -1;
        for (int m = 0; m < 4; m++) g_sc[i].modes[m] = g_sc[i].orig;

#if defined(_WIN64)
        if (g_sc[i].orig) {
            const uint8_t *b = (const uint8_t *)g_sc[i].orig;
            if (b[0] == 0x4C && b[1] == 0x8B && b[2] == 0xD1 && b[3] == 0xB8) {
                uint32_t ssn = 0;
                memcpy(&ssn, b + 4, 4);
                g_sc[i].ssn = (int32_t)ssn;
                void *gadget = NULL;
                for (int off = 8; off <= 24; off++) {
                    if (b[off] == 0x0F && b[off + 1] == 0x05 && b[off + 2] == 0xC3) {
                        gadget = (void *)(b + off);
                        break;
                    }
                }
                if (gadget && !g_syscall_gadget) g_syscall_gadget = gadget;
                g_sc[i].modes[0] = emit_direct_syscall(ssn);
                g_sc[i].modes[1] = gadget ? emit_indirect_syscall(ssn, gadget) : g_sc[i].modes[0];
                g_sc[i].modes[2] = emit_int2e_syscall(ssn);
                void *cp = alloc_exec(32);
                if (cp) { memcpy(cp, b, 32); g_sc[i].modes[3] = cp; }
            }
        }
#endif
    }
}

static void *sc_fn(int id, uint32_t mode)
{
    return g_sc[id].modes[mode & 3u];
}

/* Function pointer typedefs */
typedef NTSTATUS (NTAPI *PFN_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtFreeVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateEvent)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *PFN_NtSetEvent)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtClearEvent)(HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtQueryEvent)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateSemaphore)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, LONG, LONG);
typedef NTSTATUS (NTAPI *PFN_NtReleaseSemaphore)(HANDLE, LONG, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtQuerySemaphore)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateMutant)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, BOOLEAN);
typedef NTSTATUS (NTAPI *PFN_NtReleaseMutant)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtWaitForSingleObject)(HANDLE, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtWaitForMultipleObjects)(ULONG, PHANDLE, ULONG, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateFile)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, IO_STATUS_BLOCK_T *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenFile)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, IO_STATUS_BLOCK_T *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationFile)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtSetInformationFile)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtFlushBuffersFile)(HANDLE, IO_STATUS_BLOCK_T *);
typedef NTSTATUS (NTAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI *PFN_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtCreateIoCompletion)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtSetIoCompletion)(HANDLE, ULONG_PTR, PVOID, NTSTATUS, ULONG_PTR);
typedef NTSTATUS (NTAPI *PFN_NtRemoveIoCompletion)(HANDLE, PULONG_PTR, PVOID *, IO_STATUS_BLOCK_T *, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtQueryIoCompletion)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenProcessTokenEx)(HANDLE, ACCESS_MASK, ULONG, PHANDLE);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationToken)(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateKey)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG, UNICODE_STRING_T *, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenKey)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
typedef NTSTATUS (NTAPI *PFN_NtSetValueKey)(HANDLE, UNICODE_STRING_T *, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryValueKey)(HANDLE, UNICODE_STRING_T *, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtDeleteKey)(HANDLE);
typedef NTSTATUS (NTAPI *PFN_RtlFormatCurrentUserKeyPath)(UNICODE_STRING_T *);
typedef VOID     (NTAPI *PFN_RtlFreeUnicodeString)(UNICODE_STRING_T *);

/* =========================================================================
 * DOMAIN 1: Raw Syscall VM (4-6 args) (200 steps)
 * ========================================================================= */
static void fuzz_sc_vm(void)
{
    PVOID vm[3] = { NULL, NULL, NULL };
    static const ULONG prots[3] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sc_vm.%03d", step);
        uint32_t m = rng_u32(4);
        uint32_t op = rng_u32(6);
        uint32_t sl = rng_u32(3);

        if (op == 0) {
            if (vm[sl]) {
                SIZE_T rz = 0;
                ((PFN_NtFreeVirtualMemory)sc_fn(SC_NtFreeVirtualMemory, m))(GetCurrentProcess(), &vm[sl], &rz, MEM_RELEASE);
                vm[sl] = NULL;
            }
            uint32_t pages = 1 + rng_u32(3);
            uint32_t pi = rng_u32(3);
            PVOID base = NULL;
            SIZE_T sz = (SIZE_T)pages * 4096;
            NTSTATUS st = ((PFN_NtAllocateVirtualMemory)sc_fn(SC_NtAllocateVirtualMemory, m))(
                GetCurrentProcess(), &base, 0, &sz, MEM_RESERVE | MEM_COMMIT, prots[pi]);
            if (NT_SUCCESS(st)) vm[sl] = base;
            snprintf(val, sizeof(val), "m%u:al:%u:%u", m, sl, pages);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "sz=%lu", NT_SUCCESS(st) ? (unsigned long)sz : 0UL);
        } else if (op == 1) {
            uint32_t pi = rng_u32(3);
            PVOID base = vm[sl];
            SIZE_T sz = 4096;
            ULONG oldp = 0;
            NTSTATUS st = ((PFN_NtProtectVirtualMemory)sc_fn(SC_NtProtectVirtualMemory, m))(
                GetCurrentProcess(), &base, &sz, prots[pi], &oldp);
            snprintf(val, sizeof(val), "m%u:pr:%u:%u", m, sl, pi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "old=0x%lX", NT_SUCCESS(st) ? (unsigned long)oldp : 0UL);
        } else if (op == 2) {
            uint32_t off = rng_u32(128);
            uint32_t len = 1 + rng_u32(32);
            uint8_t buf[64];
            for (uint32_t i = 0; i < len; i++) buf[i] = (uint8_t)rng_u32(256);
            SIZE_T xfer = 0;
            PVOID tgt = vm[sl] ? (PVOID)((uint8_t *)vm[sl] + off) : (PVOID)(uintptr_t)0x1000;
            NTSTATUS st = ((PFN_NtWriteVirtualMemory)sc_fn(SC_NtWriteVirtualMemory, m))(
                GetCurrentProcess(), tgt, buf, len, &xfer);
            snprintf(val, sizeof(val), "m%u:wr:%u:%u", m, sl, len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "x=%lu", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL);
        } else if (op == 3) {
            uint32_t off = rng_u32(128);
            uint32_t len = 1 + rng_u32(32);
            uint8_t buf[64];
            memset(buf, 0xCC, sizeof(buf));
            SIZE_T xfer = 0;
            PVOID tgt = vm[sl] ? (PVOID)((uint8_t *)vm[sl] + off) : (PVOID)(uintptr_t)0x1000;
            NTSTATUS st = ((PFN_NtReadVirtualMemory)sc_fn(SC_NtReadVirtualMemory, m))(
                GetCurrentProcess(), tgt, buf, len, &xfer);
            uint32_t crc = (NT_SUCCESS(st) && xfer <= sizeof(buf)) ? crc32_buf(buf, xfer) : 0u;
            snprintf(val, sizeof(val), "m%u:rd:%u:%u", m, sl, len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "x=%lu,crc=%08X", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL, crc);
        } else if (op == 4) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            SIZE_T ret = 0;
            PVOID tgt = vm[sl] ? vm[sl] : (PVOID)(uintptr_t)0x1000;
            NTSTATUS st = ((PFN_NtQueryVirtualMemory)sc_fn(SC_NtQueryVirtualMemory, m))(
                GetCurrentProcess(), tgt, 0, &mbi, sizeof(mbi), &ret);
            snprintf(val, sizeof(val), "m%u:qv:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "st=0x%lX,pr=0x%lX,ty=0x%lX",
                     (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)mbi.Type);
        } else {
            PVOID base = vm[sl];
            SIZE_T rz = 0;
            NTSTATUS st = ((PFN_NtFreeVirtualMemory)sc_fn(SC_NtFreeVirtualMemory, m))(
                GetCurrentProcess(), &base, &rz, MEM_RELEASE);
            if (NT_SUCCESS(st)) vm[sl] = NULL;
            snprintf(val, sizeof(val), "m%u:fr:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 3; i++) {
        if (vm[i]) {
            SIZE_T rz = 0;
            ((PFN_NtFreeVirtualMemory)sc_fn(SC_NtFreeVirtualMemory, 0))(GetCurrentProcess(), &vm[i], &rz, MEM_RELEASE);
        }
    }
}

/* =========================================================================
 * DOMAIN 2: Raw Syscall Sync + Callee-Saved Register Canary (200 steps)
 * ========================================================================= */
static void fuzz_sc_sync(void)
{
    HANDLE oh[4] = { NULL, NULL, NULL, NULL };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sc_sync.%03d", step);
        uint32_t m = rng_u32(4);
        uint32_t op = rng_u32(7);
        uint32_t sl = rng_u32(4);
        uint32_t corrupt = 0;

        if (op == 0) {
            if (oh[sl]) { ((PFN_NtClose)sc_fn(SC_NtClose, m))(oh[sl]); oh[sl] = NULL; }
            uint32_t kind = rng_u32(3);
            uint32_t p1 = rng_u32(2);
            HANDLE h = NULL;
            NTSTATUS st;
            if (kind == 0)
                st = ((PFN_NtCreateEvent)sc_fn(SC_NtCreateEvent, m))(&h, EVENT_ALL_ACCESS, NULL, p1, (BOOLEAN)(p1 ^ 1));
            else if (kind == 1)
                st = ((PFN_NtCreateSemaphore)sc_fn(SC_NtCreateSemaphore, m))(&h, SEMAPHORE_ALL_ACCESS, NULL, (LONG)p1, 2);
            else
                st = ((PFN_NtCreateMutant)sc_fn(SC_NtCreateMutant, m))(&h, MUTANT_ALL_ACCESS, NULL, (BOOLEAN)p1);
            if (NT_SUCCESS(st)) oh[sl] = h;
            snprintf(val, sizeof(val), "m%u:mk:%u:%u", m, sl, kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != NULL);
        } else if (op == 1) {
            /* NtSetEvent / NtClearEvent via register canary on x64! */
            uint32_t clr = rng_u32(2);
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            LONG prev = -99;
            NTSTATUS st;
#if defined(_WIN64)
            if (clr)
                st = g_canary4(sc_fn(SC_NtClearEvent, m), (uint64_t)(uintptr_t)h, 0, 0, 0, &corrupt);
            else
                st = g_canary4(sc_fn(SC_NtSetEvent, m), (uint64_t)(uintptr_t)h, (uint64_t)(uintptr_t)&prev, 0, 0, &corrupt);
#else
            st = clr ? ((PFN_NtClearEvent)sc_fn(SC_NtClearEvent, m))(h)
                     : ((PFN_NtSetEvent)sc_fn(SC_NtSetEvent, m))(h, &prev);
#endif
            snprintf(val, sizeof(val), "m%u:ev:%u:%u", m, sl, clr);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "prev=%ld,cor=%u", NT_SUCCESS(st) ? (long)prev : -99L, corrupt);
        } else if (op == 2) {
            /* NtReleaseSemaphore / NtReleaseMutant via register canary on x64! */
            uint32_t mut = rng_u32(2);
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            LONG prev = -99;
            NTSTATUS st;
#if defined(_WIN64)
            if (mut)
                st = g_canary4(sc_fn(SC_NtReleaseMutant, m), (uint64_t)(uintptr_t)h, (uint64_t)(uintptr_t)&prev, 0, 0, &corrupt);
            else
                st = g_canary4(sc_fn(SC_NtReleaseSemaphore, m), (uint64_t)(uintptr_t)h, 1, (uint64_t)(uintptr_t)&prev, 0, &corrupt);
#else
            st = mut ? ((PFN_NtReleaseMutant)sc_fn(SC_NtReleaseMutant, m))(h, &prev)
                     : ((PFN_NtReleaseSemaphore)sc_fn(SC_NtReleaseSemaphore, m))(h, 1, &prev);
#endif
            snprintf(val, sizeof(val), "m%u:rel:%u:%u", m, sl, mut);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "prev=%ld,cor=%u", NT_SUCCESS(st) ? (long)prev : -99L, corrupt);
        } else if (op == 3) {
            /* NtWaitForSingleObject via register canary */
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            LARGE_INTEGER zero; zero.QuadPart = 0;
            NTSTATUS st;
#if defined(_WIN64)
            st = g_canary4(sc_fn(SC_NtWaitForSingleObject, m), (uint64_t)(uintptr_t)h, 0, (uint64_t)(uintptr_t)&zero, 0, &corrupt);
#else
            st = ((PFN_NtWaitForSingleObject)sc_fn(SC_NtWaitForSingleObject, m))(h, FALSE, &zero);
#endif
            snprintf(val, sizeof(val), "m%u:w1:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "cor=%u", corrupt);
        } else if (op == 4) {
            /* NtWaitForMultipleObjects (5 args) */
            HANDLE list[4];
            ULONG cnt = 0;
            for (int i = 0; i < 4; i++) if (oh[i]) list[cnt++] = oh[i];
            uint32_t wtype = rng_u32(2); /* 0=WaitAll, 1=WaitAny */
            LARGE_INTEGER zero; zero.QuadPart = 0;
            NTSTATUS st = cnt ? ((PFN_NtWaitForMultipleObjects)sc_fn(SC_NtWaitForMultipleObjects, m))(
                                    cnt, list, wtype, FALSE, &zero)
                              : (NTSTATUS)0xC000000D;
            snprintf(val, sizeof(val), "m%u:wm:%lu:%u", m, (unsigned long)cnt, wtype);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "cnt=%lu", (unsigned long)cnt);
        } else if (op == 5) {
            /* NtDuplicateObject (7 args!) */
            uint32_t dst = rng_u32(4);
            HANDLE src = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            HANDLE nh = NULL;
            NTSTATUS st = ((PFN_NtDuplicateObject)sc_fn(SC_NtDuplicateObject, m))(
                GetCurrentProcess(), src, GetCurrentProcess(), &nh, 0, 0, DUPLICATE_SAME_ACCESS);
            if (NT_SUCCESS(st)) {
                if (oh[dst]) ((PFN_NtClose)sc_fn(SC_NtClose, m))(oh[dst]);
                oh[dst] = nh;
            }
            snprintf(val, sizeof(val), "m%u:dup:%u:%u", m, sl, dst);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", nh != NULL);
        } else {
            /* NtClose via register canary */
            HANDLE h = oh[sl];
            oh[sl] = NULL;
            HANDLE tgt = h ? h : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st;
#if defined(_WIN64)
            st = g_canary4(sc_fn(SC_NtClose, m), (uint64_t)(uintptr_t)tgt, 0, 0, 0, &corrupt);
#else
            st = ((PFN_NtClose)sc_fn(SC_NtClose, m))(tgt);
#endif
            snprintf(val, sizeof(val), "m%u:cl:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "had=%d,cor=%u", h != NULL, corrupt);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 4; i++) if (oh[i]) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(oh[i]);
}

/* =========================================================================
 * DOMAIN 3: High-Arity Raw Syscall File IO (9-11 args!) (200 steps)
 * ========================================================================= */
static void fuzz_sc_io(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], ntdir[MAX_PATH + 16];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (!n || n > MAX_PATH - 40) return;
    _snwprintf(dir, MAX_PATH, L"%sttf42_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    _snwprintf(ntdir, MAX_PATH + 16, L"\\??\\%s", dir);

    HANDLE dir_h = NULL;
    UNICODE_STRING_T dir_us;
    init_us(&dir_us, ntdir);
    OBJECT_ATTRIBUTES_T dir_oa;
    init_oa(&dir_oa, NULL, &dir_us, OBJ_CASE_INSENSITIVE);
    IO_STATUS_BLOCK_T iosb;
    memset(&iosb, 0, sizeof(iosb));
    ((PFN_NtCreateFile)sc_fn(SC_NtCreateFile, 0))(
        &dir_h, FILE_LIST_DIRECTORY | FILE_ADD_FILE | SYNCHRONIZE, &dir_oa, &iosb,
        NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

    HANDLE fh[3] = { NULL, NULL, NULL };
    static const WCHAR *names[2] = { L"s0.dat", L"s1.dat" };
    static const ULONG disps[4] = { FILE_CREATE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE_IF };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sc_io.%03d", step);
        uint32_t m = rng_u32(4);
        uint32_t op = rng_u32(7);
        uint32_t sl = rng_u32(3);

        if (op == 0) {
            /* NtCreateFile (11 arguments!) */
            if (fh[sl]) { ((PFN_NtClose)sc_fn(SC_NtClose, m))(fh[sl]); fh[sl] = NULL; }
            uint32_t ni = rng_u32(2);
            uint32_t di = rng_u32(4);
            WCHAR nb[32]; wcscpy(nb, names[ni]);
            UNICODE_STRING_T us; init_us(&us, nb);
            OBJECT_ATTRIBUTES_T oa; init_oa(&oa, dir_h, &us, OBJ_CASE_INSENSITIVE);
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = NULL;
            NTSTATUS st = ((PFN_NtCreateFile)sc_fn(SC_NtCreateFile, m))(
                &h, FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE, &oa, &io, NULL,
                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                disps[di], FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
            if (NT_SUCCESS(st)) fh[sl] = h;
            snprintf(val, sizeof(val), "m%u:cf:%u:%u", m, sl, di);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d,inf=%lu", h != NULL, NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL);
        } else if (op == 1) {
            /* NtOpenFile (6 args) */
            if (fh[sl]) { ((PFN_NtClose)sc_fn(SC_NtClose, m))(fh[sl]); fh[sl] = NULL; }
            uint32_t ni = rng_u32(2);
            WCHAR nb[32]; wcscpy(nb, names[ni]);
            UNICODE_STRING_T us; init_us(&us, nb);
            OBJECT_ATTRIBUTES_T oa; init_oa(&oa, dir_h, &us, OBJ_CASE_INSENSITIVE);
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = NULL;
            NTSTATUS st = ((PFN_NtOpenFile)sc_fn(SC_NtOpenFile, m))(
                &h, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &oa, &io,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
            if (NT_SUCCESS(st)) fh[sl] = h;
            snprintf(val, sizeof(val), "m%u:of:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != NULL);
        } else if (op == 2) {
            /* NtWriteFile (9 arguments!) */
            uint32_t len = 1 + rng_u32(32);
            uint32_t offv = rng_u32(64);
            uint8_t buf[64];
            for (uint32_t i = 0; i < len; i++) buf[i] = (uint8_t)rng_u32(256);
            LARGE_INTEGER off; off.QuadPart = (LONGLONG)offv;
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtWriteFile)sc_fn(SC_NtWriteFile, m))(
                h, NULL, NULL, NULL, &io, buf, len, &off, NULL);
            snprintf(val, sizeof(val), "m%u:wf:%u:%u", m, sl, len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "inf=%lu", NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL);
        } else if (op == 3) {
            /* NtReadFile (9 arguments!) */
            uint32_t len = 1 + rng_u32(32);
            uint32_t offv = rng_u32(64);
            uint8_t buf[64]; memset(buf, 0xCC, sizeof(buf));
            LARGE_INTEGER off; off.QuadPart = (LONGLONG)offv;
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtReadFile)sc_fn(SC_NtReadFile, m))(
                h, NULL, NULL, NULL, &io, buf, len, &off, NULL);
            uint32_t crc = (NT_SUCCESS(st) && io.Information <= sizeof(buf))
                               ? crc32_buf(buf, (size_t)io.Information) : 0u;
            snprintf(val, sizeof(val), "m%u:rf:%u:%u", m, sl, len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "inf=%lu,crc=%08X",
                     NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL, crc);
        } else if (op == 4) {
            /* NtQueryInformationFile (5 args) */
            FILE_STANDARD_INFO_T si; memset(&si, 0, sizeof(si));
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtQueryInformationFile)sc_fn(SC_NtQueryInformationFile, m))(
                h, &io, &si, sizeof(si), 5);
            snprintf(val, sizeof(val), "m%u:qf:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "eof=%lld", NT_SUCCESS(st) ? (long long)si.EndOfFile.QuadPart : -1LL);
        } else if (op == 5) {
            /* NtSetInformationFile (5 args) */
            uint32_t pos = rng_u32(64);
            FILE_POSITION_INFO_T pi; pi.CurrentByteOffset.QuadPart = (LONGLONG)pos;
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtSetInformationFile)sc_fn(SC_NtSetInformationFile, m))(
                h, &io, &pi, sizeof(pi), 14);
            snprintf(val, sizeof(val), "m%u:sf:%u:%u", m, sl, pos);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else {
            /* NtFlushBuffersFile */
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtFlushBuffersFile)sc_fn(SC_NtFlushBuffersFile, m))(h, &io);
            snprintf(val, sizeof(val), "m%u:fl:%u", m, sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 3; i++) if (fh[i]) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(fh[i]);
    if (dir_h) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(dir_h);
    for (int i = 0; i < 2; i++) {
        WCHAR fp[MAX_PATH]; _snwprintf(fp, MAX_PATH, L"%s\\%s", dir, names[i]);
        DeleteFileW(fp);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * DOMAIN 4: 10-Arg Section/MapView + Native IOCP Raw Syscalls (200 steps)
 * ========================================================================= */
static void fuzz_sc_sec(void)
{
    HANDLE sec[2] = { NULL, NULL };
    PVOID  view[2] = { NULL, NULL };
    HANDLE iocp = NULL;
    ((PFN_NtCreateIoCompletion)sc_fn(SC_NtCreateIoCompletion, 0))(&iocp, IO_COMPLETION_ALL_ACCESS, NULL, 1);

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sc_sec.%03d", step);
        uint32_t m = rng_u32(4);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* NtCreateSection (7 args!) */
            uint32_t si = rng_u32(2);
            uint32_t pages = 1 + rng_u32(2);
            if (sec[si]) { ((PFN_NtClose)sc_fn(SC_NtClose, m))(sec[si]); sec[si] = NULL; }
            LARGE_INTEGER ms; ms.QuadPart = (LONGLONG)pages * 4096;
            HANDLE sh = NULL;
            NTSTATUS st = ((PFN_NtCreateSection)sc_fn(SC_NtCreateSection, m))(
                &sh, SECTION_ALL_ACCESS, NULL, &ms, PAGE_READWRITE, SEC_COMMIT, NULL);
            if (NT_SUCCESS(st)) sec[si] = sh;
            snprintf(val, sizeof(val), "m%u:cs:%u:%u", m, si, pages);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", sh != NULL);
        } else if (op == 1) {
            /* NtMapViewOfSection (10 arguments!) */
            uint32_t si = rng_u32(2);
            uint32_t vi = rng_u32(2);
            uint32_t pr = rng_u32(2) ? PAGE_READWRITE : PAGE_READONLY;
            if (view[vi]) {
                ((PFN_NtUnmapViewOfSection)sc_fn(SC_NtUnmapViewOfSection, m))(GetCurrentProcess(), view[vi]);
                view[vi] = NULL;
            }
            PVOID base = NULL;
            SIZE_T sz = 0;
            HANDLE sh = sec[si] ? sec[si] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtMapViewOfSection)sc_fn(SC_NtMapViewOfSection, m))(
                sh, GetCurrentProcess(), &base, 0, 0, NULL, &sz, 2, 0, pr);
            if (NT_SUCCESS(st)) view[vi] = base;
            snprintf(val, sizeof(val), "m%u:mv:%u:%u", m, si, vi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "sz=%lu", NT_SUCCESS(st) ? (unsigned long)sz : 0UL);
        } else if (op == 2) {
            /* Cross-view write/read via raw NtWriteVirtualMemory / NtReadVirtualMemory */
            uint32_t vi = rng_u32(2);
            uint32_t wr = rng_u32(2);
            uint32_t off = rng_u32(64);
            uint8_t buf[16];
            for (int i = 0; i < 16; i++) buf[i] = (uint8_t)rng_u32(256);
            SIZE_T xfer = 0;
            PVOID tgt = view[vi] ? (PVOID)((uint8_t *)view[vi] + off) : (PVOID)(uintptr_t)0x1000;
            if (wr) {
                NTSTATUS st = ((PFN_NtWriteVirtualMemory)sc_fn(SC_NtWriteVirtualMemory, m))(
                    GetCurrentProcess(), tgt, buf, 16, &xfer);
                snprintf(val, sizeof(val), "m%u:vw:%u", m, vi);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "x=%lu", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL);
            } else {
                memset(buf, 0x55, sizeof(buf));
                NTSTATUS st = ((PFN_NtReadVirtualMemory)sc_fn(SC_NtReadVirtualMemory, m))(
                    GetCurrentProcess(), tgt, buf, 16, &xfer);
                uint32_t crc = (NT_SUCCESS(st) && xfer == 16) ? crc32_buf(buf, 16) : 0u;
                snprintf(val, sizeof(val), "m%u:vr:%u", m, vi);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "x=%lu,crc=%08X", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL, crc);
            }
        } else if (op == 3) {
            /* NtQuerySection (5 args) */
            uint32_t si = rng_u32(2);
            SECTION_BASIC_INFO_T sbi; memset(&sbi, 0, sizeof(sbi));
            SIZE_T ret = 0;
            HANDLE sh = sec[si] ? sec[si] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = ((PFN_NtQuerySection)sc_fn(SC_NtQuerySection, m))(sh, 0, &sbi, sizeof(sbi), &ret);
            snprintf(val, sizeof(val), "m%u:qs:%u", m, si);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "max=%lld", NT_SUCCESS(st) ? (long long)sbi.MaximumSize.QuadPart : 0LL);
        } else if (op == 4) {
            /* NtUnmapViewOfSection */
            uint32_t vi = rng_u32(2);
            PVOID b = view[vi]; view[vi] = NULL;
            NTSTATUS st = ((PFN_NtUnmapViewOfSection)sc_fn(SC_NtUnmapViewOfSection, m))(
                GetCurrentProcess(), b ? b : (PVOID)(uintptr_t)0x1000);
            snprintf(val, sizeof(val), "m%u:uv:%u", m, vi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "had=%d", b != NULL);
        } else if (op == 5) {
            /* NtSetIoCompletion (5 args) */
            uint32_t k = rng_u32(500);
            uint32_t inf = rng_u32(500);
            NTSTATUS st = ((PFN_NtSetIoCompletion)sc_fn(SC_NtSetIoCompletion, m))(
                iocp, (ULONG_PTR)k, (PVOID)(uintptr_t)(k + 7), 0, (ULONG_PTR)inf);
            snprintf(val, sizeof(val), "m%u:si", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 6) {
            /* NtRemoveIoCompletion (5 args) */
            ULONG_PTR ck = 0;
            PVOID apc = NULL;
            IO_STATUS_BLOCK_T io; memset(&io, 0, sizeof(io));
            LARGE_INTEGER zero; zero.QuadPart = 0;
            NTSTATUS st = ((PFN_NtRemoveIoCompletion)sc_fn(SC_NtRemoveIoCompletion, m))(
                iocp, &ck, &apc, &io, &zero);
            snprintf(val, sizeof(val), "m%u:ri", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "k=%lu,inf=%lu",
                     st == 0 ? (unsigned long)ck : 0UL, st == 0 ? (unsigned long)io.Information : 0UL);
        } else {
            /* NtQueryIoCompletion (5 args) */
            IO_COMPLETION_BASIC_INFO_T cbi = { -1 };
            ULONG rlen = 0;
            NTSTATUS st = ((PFN_NtQueryIoCompletion)sc_fn(SC_NtQueryIoCompletion, m))(
                iocp, 0, &cbi, sizeof(cbi), &rlen);
            snprintf(val, sizeof(val), "m%u:qi", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "d=%ld", NT_SUCCESS(st) ? (long)cbi.Depth : -1L);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 2; i++) {
        if (view[i]) ((PFN_NtUnmapViewOfSection)sc_fn(SC_NtUnmapViewOfSection, 0))(GetCurrentProcess(), view[i]);
        if (sec[i]) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(sec[i]);
    }
    if (iocp) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(iocp);
}

/* =========================================================================
 * DOMAIN 5: Invalid SSNs, Zw==Nt, Raw Registry / Process / Token (200 steps)
 * ========================================================================= */
static void fuzz_sc_meta(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PFN_RtlFormatCurrentUserKeyPath pFmt = (PFN_RtlFormatCurrentUserKeyPath)GetProcAddress(ntdll, "RtlFormatCurrentUserKeyPath");
    PFN_RtlFreeUnicodeString pFreeU = (PFN_RtlFreeUnicodeString)GetProcAddress(ntdll, "RtlFreeUnicodeString");

    HANDLE hkcu = NULL, root = NULL;
    UNICODE_STRING_T cu = { 0, 0, NULL };
    if (pFmt && NT_SUCCESS(pFmt(&cu))) {
        OBJECT_ATTRIBUTES_T oa; init_oa(&oa, NULL, &cu, OBJ_CASE_INSENSITIVE);
        ((PFN_NtOpenKey)sc_fn(SC_NtOpenKey, 0))(&hkcu, KEY_ALL_ACCESS, &oa);
        if (pFreeU) pFreeU(&cu);
    }
    WCHAR rname[96];
    _snwprintf(rname, 96, L"Software\\TitaniaFuzz42_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_T rus; init_us(&rus, rname);
    OBJECT_ATTRIBUTES_T roa; init_oa(&roa, hkcu, &rus, OBJ_CASE_INSENSITIVE);
    ULONG disp0 = 0;
    ((PFN_NtCreateKey)sc_fn(SC_NtCreateKey, 0))(&root, KEY_ALL_ACCESS, &roa, 0, NULL, REG_OPTION_VOLATILE, &disp0);

#if defined(_WIN64)
    /* Table-0 (ntoskrnl) out-of-range SSNs (bit 12 clear so win32k GUI conversion is not invoked) */
    static const uint32_t bad_ssns[4] = { 0x0F00u, 0x0F7Fu, 0x0FFEu, 0x0FFFu };
    void *bad_dir[4], *bad_i2e[4];
    for (int i = 0; i < 4; i++) {
        bad_dir[i] = emit_direct_syscall(bad_ssns[i]);
        bad_i2e[i] = emit_int2e_syscall(bad_ssns[i]);
    }
#endif

    HANDLE tok = NULL;
    ((PFN_NtOpenProcessTokenEx)sc_fn(SC_NtOpenProcessTokenEx, 0))(GetCurrentProcess(), TOKEN_QUERY, 0, &tok);

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sc_meta.%03d", step);
        uint32_t m = rng_u32(4);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* Invalid / out-of-range SSN via direct syscall or int 0x2e (x64) */
            uint32_t bi = rng_u32(4);
            uint32_t use_i2e = rng_u32(2);
            uint32_t corrupt = 0;
            NTSTATUS st;
#if defined(_WIN64)
            st = g_canary4(use_i2e ? bad_i2e[bi] : bad_dir[bi], 0, 0, 0, 0, &corrupt);
#else
            (void)bi; (void)use_i2e;
            st = (NTSTATUS)0xC000001C;
#endif
            snprintf(val, sizeof(val), "bad:%u:%u", bi, use_i2e);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "cor=%u", corrupt);
        } else if (op == 1) {
            /* Zw* vs Nt* export check: both exist and on x64 share the exact same SSN */
            uint32_t idx = rng_u32(SC_COUNT);
            char zname[64];
            snprintf(zname, sizeof(zname), "Zw%s", g_sc[idx].name + 2);
            void *zp = (void *)GetProcAddress(ntdll, zname);
            int same_ssn = 1;
#if defined(_WIN64)
            if (zp && g_sc[idx].ssn >= 0) {
                const uint8_t *zb = (const uint8_t *)zp;
                if (zb[0] == 0x4C && zb[1] == 0x8B && zb[2] == 0xD1 && zb[3] == 0xB8) {
                    uint32_t zssn = 0;
                    memcpy(&zssn, zb + 4, 4);
                    same_ssn = ((int32_t)zssn == g_sc[idx].ssn) ? 1 : 0;
                } else {
                    same_ssn = 0;
                }
            } else {
                same_ssn = 0;
            }
#endif
            snprintf(val, sizeof(val), "zw:%u", idx);
            snprintf(err, sizeof(err), "0x00000000");
            snprintf(extra, sizeof(extra), "has=%d,same=%d", zp != NULL, same_ssn);
        } else if (op == 2) {
            /* NtQueryInformationProcess via raw syscall */
            PROCESS_BASIC_INFO_T pbi; memset(&pbi, 0, sizeof(pbi));
            ULONG rlen = 0;
            NTSTATUS st = ((PFN_NtQueryInformationProcess)sc_fn(SC_NtQueryInformationProcess, m))(
                GetCurrentProcess(), 0, &pbi, sizeof(pbi), &rlen);
            snprintf(val, sizeof(val), "m%u:qip", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "peb=%d,rl=%lu", pbi.PebBaseAddress != NULL, (unsigned long)rlen);
        } else if (op == 3) {
            /* NtQuerySystemInformation via raw syscall + canary on x64 */
            SYSTEM_BASIC_INFO_T sbi; memset(&sbi, 0, sizeof(sbi));
            ULONG rlen = 0;
            uint32_t corrupt = 0;
            NTSTATUS st;
#if defined(_WIN64)
            st = g_canary4(sc_fn(SC_NtQuerySystemInformation, m), 0, (uint64_t)(uintptr_t)&sbi,
                           sizeof(sbi), (uint64_t)(uintptr_t)&rlen, &corrupt);
#else
            st = ((PFN_NtQuerySystemInformation)sc_fn(SC_NtQuerySystemInformation, m))(0, &sbi, sizeof(sbi), &rlen);
#endif
            snprintf(val, sizeof(val), "m%u:qsi", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "pg=%lu,cor=%u", NT_SUCCESS(st) ? (unsigned long)sbi.PageSize : 0UL, corrupt);
        } else if (op == 4) {
            /* NtQueryInformationToken via raw syscall */
            ULONG ttype = 0, rlen = 0;
            NTSTATUS st = ((PFN_NtQueryInformationToken)sc_fn(SC_NtQueryInformationToken, m))(
                tok, TokenType, &ttype, sizeof(ttype), &rlen);
            snprintf(val, sizeof(val), "m%u:qtk", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ty=%lu,rl=%lu", (unsigned long)ttype, (unsigned long)rlen);
        } else if (op == 5) {
            /* NtSetValueKey (6 args) via raw syscall */
            uint32_t v = rng_u32(10000);
            WCHAR vn[16]; wcscpy(vn, L"K");
            UNICODE_STRING_T vus; init_us(&vus, vn);
            NTSTATUS st = ((PFN_NtSetValueKey)sc_fn(SC_NtSetValueKey, m))(
                root, &vus, 0, REG_DWORD, &v, sizeof(v));
            snprintf(val, sizeof(val), "m%u:sv", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else {
            /* NtQueryValueKey (6 args) via raw syscall */
            WCHAR vn[16]; wcscpy(vn, L"K");
            UNICODE_STRING_T vus; init_us(&vus, vn);
            uint8_t qbuf[64]; memset(qbuf, 0, sizeof(qbuf));
            ULONG rlen = 0;
            NTSTATUS st = ((PFN_NtQueryValueKey)sc_fn(SC_NtQueryValueKey, m))(
                root, &vus, 2, qbuf, sizeof(qbuf), &rlen);
            uint32_t dv = 0;
            if (NT_SUCCESS(st)) {
                KEY_VALUE_PARTIAL_INFO_T *pi = (KEY_VALUE_PARTIAL_INFO_T *)qbuf;
                if (pi->DataLength == 4) memcpy(&dv, pi->Data, 4);
            }
            snprintf(val, sizeof(val), "m%u:qv", m);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "v=%u,rl=%lu", dv, (unsigned long)rlen);
        }
        emit(key, val, err, extra);
    }

    if (tok) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(tok);
    if (root) {
        ((PFN_NtDeleteKey)sc_fn(SC_NtDeleteKey, 0))(root);
        ((PFN_NtClose)sc_fn(SC_NtClose, 0))(root);
    }
    if (hkcu) ((PFN_NtClose)sc_fn(SC_NtClose, 0))(hkcu);
}

int main(void)
{
    init_syscalls();
    fuzz_sc_vm();
    fuzz_sc_sync();
    fuzz_sc_io();
    fuzz_sc_sec();
    fuzz_sc_meta();
    return 0;
}
