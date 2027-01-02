/*
 * Titania - a Wayland-native Windows compatibility runtime.
 * Core header: Windows ABI types, NT structures, module/export registry, helpers.
 *
 * All functions exported to PE code use the Microsoft x64 calling convention
 * (WINAPI == __attribute__((ms_abi))). Host-internal helpers use SysV.
 */
#pragma once
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <dlfcn.h>   /* before dlopen/dlclose are redirected below */
#ifdef __cplusplus
/* libstdc++'s own mutex code, compiled before pthread_mutex_lock & co. are redirected below (no-suspend regions):
 * std::mutex is the same plain pthread mutex in every file, whatever the include order */
#include <mutex>
#include <condition_variable>
#include <shared_mutex>
#include <string>
#include <type_traits>
#endif

#ifdef __x86_64__
#define WINAPI   __attribute__((ms_abi))
#define CDECL    __attribute__((ms_abi))      /* C runtime and varargs exports: one convention on x64 */
#define TT_64 1
#else
#define WINAPI   __attribute__((stdcall))     /* 32-bit Windows: callee pops the arguments */
#define CDECL    __attribute__((cdecl))       /* the C runtime, wsprintf and every varargs export */
#define TT_64 0
#endif
#define TT_UNUSED __attribute__((unused))
/* A rare slow path of a hot export: TT_COLD_FN uintptr_t fn(uintptr_t, uintptr_t), called with TT_COLD_CALL(fn, a, b);
 * fn must be a static function of the runtime (a direct call within the image: no PLT, no GOT register). "X", not
 * "i": the PIE's i386 code takes no symbol address as an immediate; the static_assert keeps a pointer ("call %eax") out.
 * i386: the runtime is built with -mincoming-stack-boundary=2 (Windows callers keep 4-byte alignment, host code wants
 * 16), so every function that calls anything realigns its stack in the prologue, also on its fast path
 * (Enter+LeaveCriticalSection 6.7 -> 12.3 ns). The call is hidden in asm (register arguments, no stack change, so the
 * caller's unwind info stays right) and the callee, compiled code too, realigns itself. x64: an ms_abi callee, so
 * that an ms_abi caller does not spill xmm6-15 (process.md). */
#ifdef __x86_64__
#define TT_COLD_FN __attribute__((ms_abi, noinline, cold))
#define TT_COLD_CALL(fn, a, b) ((uintptr_t)(fn)((uintptr_t)(a), (uintptr_t)(b)))
#else
#define TT_COLD_FN __attribute__((regparm(2), noinline, cold, used))
#define TT_COLD_CALL(fn, a, b) ({                                                                                     \
    static_assert(__is_function(__typeof__(fn)), "TT_COLD_CALL: fn must name a function, not a pointer");          \
    uintptr_t (__attribute__((regparm(2))) *const tt_cc_check_)(uintptr_t, uintptr_t) = (fn); (void)tt_cc_check_;    \
    uintptr_t tt_cc_a_ = (uintptr_t)(a), tt_cc_b_ = (uintptr_t)(b), tt_cc_c_;                                         \
    __asm__ volatile("call %P[f]" : "+a"(tt_cc_a_), "+d"(tt_cc_b_), "=c"(tt_cc_c_) : [f] "X"(fn)                     \
                     : "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",                 \
                       "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)");                          \
    (void)tt_cc_c_; tt_cc_a_; })
#endif
/* a layout check written with the x64 sizes */
#define TT_ASSERT64(cond, ...) static_assert(!TT_64 || (cond), "" __VA_ARGS__)
/* the variable arguments of a WINAPI/CDECL varargs export */
#ifdef __x86_64__
#define tt_va_list  __builtin_ms_va_list
#define tt_va_start __builtin_ms_va_start
#define tt_va_end   __builtin_ms_va_end
#else
#define tt_va_list  __builtin_va_list
#define tt_va_start __builtin_va_start
#define tt_va_end   __builtin_va_end
#endif

/* ---- basic Windows types (LLP64) ---- */
typedef uint8_t  BYTE, BOOLEAN, UCHAR;
typedef uint16_t WORD, USHORT, WCHAR;
typedef uint32_t DWORD, ULONG, UINT;
typedef uint32_t UINT32;
typedef int32_t  LONG, INT, BOOL;
typedef int16_t  SHORT;
#ifdef __x86_64__
typedef int64_t  LONGLONG;
typedef uint64_t ULONGLONG, DWORD64, ULONG64, UINT64;
typedef double   DOUBLE;
#define TT_PAD64(name) uint32_t name;   /* padding that exists only in the 64-bit layout */
#else
/* MSVC aligns 64-bit members to 8 also on x86; i386 Linux aligns them to 4 (as Wine does) */
typedef int64_t  LONGLONG __attribute__((aligned(8)));
typedef uint64_t ULONGLONG __attribute__((aligned(8))), DWORD64 __attribute__((aligned(8))), ULONG64 __attribute__((aligned(8))), UINT64 __attribute__((aligned(8)));
typedef double   DOUBLE __attribute__((aligned(8)));
#define TT_PAD64(name)
#endif
static_assert(alignof(LONGLONG) == 8 && alignof(ULONGLONG) == 8 && alignof(UINT64) == 8 && alignof(DOUBLE) == 8);
typedef intptr_t  LONG_PTR, INT_PTR, SSIZE_T;
typedef uintptr_t ULONG_PTR, UINT_PTR, SIZE_T, DWORD_PTR;
typedef void    *HANDLE, *HMODULE, *HINSTANCE, *LPVOID, *PVOID, *HWND, *HDC, *HMONITOR, *HICON, *HCURSOR, *HBRUSH, *HMENU, *FARPROC;
typedef const void *LPCVOID;
typedef char    *LPSTR;  typedef const char *LPCSTR;
typedef WCHAR   *LPWSTR; typedef const WCHAR *LPCWSTR;
typedef LONG     NTSTATUS;
typedef LONG     HRESULT;
/* Windows HRESULT_FROM_WIN32(e): pass through <= 0 (S_OK and existing HRESULTs); map positive Win32 errors to FACILITY_WIN32. */
static inline HRESULT tt_hr_from_win32(DWORD e)
{
    return (LONG)e <= 0 ? (HRESULT)e : (HRESULT)((e & 0xFFFFu) | 0x80070000u);
}
typedef ULONG_PTR WPARAM; typedef LONG_PTR LPARAM, LRESULT;

#define TRUE  1
#define FALSE 0
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#define INFINITE 0xFFFFFFFFu
#define MAX_PATH 260

/* common error codes */
#define ERROR_SUCCESS               0
#define ERROR_INVALID_FUNCTION      1
#define ERROR_FILE_NOT_FOUND        2
#define ERROR_INVALID_DATA          13
#define ERROR_INVALID_SID           1337
#define ERROR_INVALID_FLAGS         1004
#define ERROR_BAD_LENGTH            24
#define ERROR_NOACCESS              998
#define ERROR_PARTIAL_COPY          299
#define ERROR_UNABLE_TO_MOVE_REPLACEMENT   1176
#define ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 1177
#define ERROR_PATH_NOT_FOUND        3
#define ERROR_ACCESS_DENIED         5
#define ERROR_INVALID_HANDLE        6
#define ERROR_NOT_ENOUGH_MEMORY     8
#define ERROR_TOO_MANY_OPEN_FILES   4
#define ERROR_NO_MORE_FILES        18
#define ERROR_NOT_SUPPORTED        50
#define ERROR_FILE_EXISTS          80
#define ERROR_INVALID_PARAMETER    87
#define ERROR_CALL_NOT_IMPLEMENTED 120
#define ERROR_NO_SYSTEM_RESOURCES 1450
#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_INVALID_NAME 123
#define ERROR_MOD_NOT_FOUND       126
#define ERROR_PROC_NOT_FOUND      127
#define ERROR_DIR_NOT_EMPTY       145
#define ERROR_ALREADY_EXISTS      183
#define ERROR_ENVVAR_NOT_FOUND    203
#define ERROR_MORE_DATA           234
#define WAIT_TIMEOUT              258
#define ERROR_NO_MORE_ITEMS       259
#define ERROR_NOT_OWNER           288
#define ERROR_TOO_MANY_POSTS      298
#define ERROR_IO_PENDING          997
#define ERROR_TIMEOUT            1460
#define ERROR_INVALID_WINDOW_HANDLE 1400
#define ERROR_CLASS_ALREADY_EXISTS 1410
#define ERROR_CLASS_DOES_NOT_EXIST 1411

#define WAIT_OBJECT_0       0u
#define WAIT_ABANDONED_0    0x80u
#define WAIT_IO_COMPLETION  0xC0u
#define WAIT_FAILED         0xFFFFFFFFu
#define STILL_ACTIVE        259

/* ---- NT status codes used by SEH ---- */
#define STATUS_SUCCESS                  0x00000000
#define STATUS_ACCESS_VIOLATION         ((NTSTATUS)0xC0000005)
#define STATUS_ILLEGAL_INSTRUCTION      ((NTSTATUS)0xC000001D)
#define STATUS_NONCONTINUABLE_EXCEPTION ((NTSTATUS)0xC0000025)
#define STATUS_INVALID_DISPOSITION      ((NTSTATUS)0xC0000026)
#define STATUS_INTEGER_DIVIDE_BY_ZERO   ((NTSTATUS)0xC0000094)
#define STATUS_STACK_OVERFLOW           ((NTSTATUS)0xC00000FD)
#define STATUS_INVALID_UNWIND_TARGET    ((NTSTATUS)0xC0000029)
#define STATUS_BREAKPOINT               ((NTSTATUS)0x80000003)
#define STATUS_FLOAT_DIVIDE_BY_ZERO     ((NTSTATUS)0xC000008E)

#define EXCEPTION_NONCONTINUABLE 0x01
#define EXCEPTION_UNWINDING      0x02
#define EXCEPTION_EXIT_UNWIND    0x04
#define EXCEPTION_STACK_INVALID  0x08
#define EXCEPTION_NESTED_CALL    0x10
#define EXCEPTION_TARGET_UNWIND  0x20
#define EXCEPTION_COLLIDED_UNWIND 0x40
#define EXCEPTION_UNWIND (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)
#define EXCEPTION_MAXIMUM_PARAMETERS 15

typedef enum { ExceptionContinueExecution, ExceptionContinueSearch, ExceptionNestedException, ExceptionCollidedUnwind } EXCEPTION_DISPOSITION;

typedef struct _EXCEPTION_RECORD {
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    struct _EXCEPTION_RECORD *ExceptionRecord;
    PVOID ExceptionAddress;
    DWORD NumberParameters;
    ULONG_PTR ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
} EXCEPTION_RECORD;

#ifdef __x86_64__
typedef struct { ULONGLONG Low; LONGLONG High; } __attribute__((aligned(16))) M128A;

typedef struct _CONTEXT {
    DWORD64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    DWORD ContextFlags;
    DWORD MxCsr;
    WORD SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    DWORD EFlags;
    DWORD64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    DWORD64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    DWORD64 R8, R9, R10, R11, R12, R13, R14, R15;
    DWORD64 Rip;
    union {
        struct {                      /* XMM_SAVE_AREA32 (FXSAVE layout) */
            WORD ControlWord, StatusWord; BYTE TagWord, Reserved1; WORD ErrorOpcode;
            DWORD ErrorOffset; WORD ErrorSelector, Reserved2; DWORD DataOffset; WORD DataSelector, Reserved3;
            DWORD MxCsr; DWORD MxCsr_Mask; M128A FloatRegisters[8]; M128A XmmRegisters[16]; BYTE Reserved4[96];
        } FltSave;
        struct { M128A Header[2]; M128A Legacy[8]; M128A Xmm[16]; } s;
    };
    M128A VectorRegister[26];
    DWORD64 VectorControl, DebugControl, LastBranchToRip, LastBranchFromRip, LastExceptionToRip, LastExceptionFromRip;
} __attribute__((aligned(16))) CONTEXT;
static_assert(offsetof(CONTEXT, Rax) == 0x78, "CONTEXT.Rax");
static_assert(offsetof(CONTEXT, Rip) == 0xF8, "CONTEXT.Rip");
static_assert(offsetof(CONTEXT, FltSave) == 0x100, "CONTEXT.FltSave");
static_assert(sizeof(CONTEXT) == 0x4D0, "CONTEXT size");

#define CONTEXT_AMD64   0x00100000
#define CONTEXT_ARCH    CONTEXT_AMD64
#define CONTEXT_CONTROL (CONTEXT_AMD64 | 0x1)
#define CONTEXT_INTEGER (CONTEXT_AMD64 | 0x2)
#define CONTEXT_FLOATING_POINT (CONTEXT_AMD64 | 0x8)
#define CONTEXT_FULL (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#else
typedef struct {
    DWORD ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    BYTE RegisterArea[80];
    DWORD Cr0NpxState;
} FLOATING_SAVE_AREA;
typedef struct _CONTEXT {
    DWORD ContextFlags;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    FLOATING_SAVE_AREA FloatSave;
    DWORD SegGs, SegFs, SegEs, SegDs;
    DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
    DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    BYTE ExtendedRegisters[512];   /* FXSAVE image */
} CONTEXT;
static_assert(offsetof(CONTEXT, Eax) == 0xB0, "CONTEXT.Eax");
static_assert(offsetof(CONTEXT, Eip) == 0xB8, "CONTEXT.Eip");
static_assert(offsetof(CONTEXT, Esp) == 0xC4, "CONTEXT.Esp");
static_assert(sizeof(CONTEXT) == 0x2CC, "CONTEXT size");

#define CONTEXT_i386    0x00010000
#define CONTEXT_ARCH    CONTEXT_i386
#define CONTEXT_CONTROL (CONTEXT_i386 | 0x1)
#define CONTEXT_INTEGER (CONTEXT_i386 | 0x2)
#define CONTEXT_SEGMENTS (CONTEXT_i386 | 0x4)
#define CONTEXT_FLOATING_POINT (CONTEXT_i386 | 0x8)
#define CONTEXT_EXTENDED_REGISTERS (CONTEXT_i386 | 0x20)
#define CONTEXT_FULL (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS)

/* x86 SEH: a chain of registration records on the stack, head at fs:[0], end (void *)-1 */
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    EXCEPTION_DISPOSITION (CDECL *Handler)(EXCEPTION_RECORD *, struct _EXCEPTION_REGISTRATION_RECORD *, CONTEXT *, void *);
} EXCEPTION_REGISTRATION_RECORD;
#endif

typedef struct { EXCEPTION_RECORD *ExceptionRecord; CONTEXT *ContextRecord; } EXCEPTION_POINTERS;

typedef struct { DWORD BeginAddress, EndAddress, UnwindData; } RUNTIME_FUNCTION;

struct _DISPATCHER_CONTEXT;
typedef EXCEPTION_DISPOSITION (WINAPI *PEXCEPTION_ROUTINE)(EXCEPTION_RECORD *, PVOID, CONTEXT *, struct _DISPATCHER_CONTEXT *);
typedef struct _DISPATCHER_CONTEXT {
    DWORD64 ControlPc, ImageBase;
    RUNTIME_FUNCTION *FunctionEntry;
    DWORD64 EstablisherFrame, TargetIp;
    CONTEXT *ContextRecord;
    PEXCEPTION_ROUTINE LanguageHandler;
    PVOID HandlerData;
    void *HistoryTable;
    DWORD ScopeIndex, Fill0;
} DISPATCHER_CONTEXT;

/* ---- strings ---- */
typedef struct { USHORT Length, MaximumLength; TT_PAD64(pad) WCHAR *Buffer; } UNICODE_STRING;
typedef struct LIST_ENTRY { struct LIST_ENTRY *Flink, *Blink; } LIST_ENTRY;

/* ---- loader data (enough for code that walks PEB->Ldr) ---- */
#define LDRP_IMAGE_DLL              0x00000004u
#define LDRP_ENTRY_PROCESSED        0x00004000u
#define LDRP_DONT_CALL_FOR_THREADS  0x00040000u
#define LDRP_PROCESS_ATTACH_CALLED  0x00080000u
#define LDRP_IMAGE_NOT_AT_BASE      0x00200000u

typedef struct _RTL_BALANCED_NODE {
    struct _RTL_BALANCED_NODE *Left;
    struct _RTL_BALANCED_NODE *Right;
    ULONG_PTR ParentValue;
} RTL_BALANCED_NODE;
static_assert(sizeof(RTL_BALANCED_NODE) == (TT_64 ? 0x18 : 0x0C), "RTL_BALANCED_NODE.size");

enum {
    LdrModulesPlaceHolder = 0,
    LdrModulesMapping = 1,
    LdrModulesMapped = 2,
    LdrModulesWaitingForDependencies = 3,
    LdrModulesSnapping = 4,
    LdrModulesSnapped = 5,
    LdrModulesCondensed = 6,
    LdrModulesReadyToInit = 7,
    LdrModulesInitializing = 8,
    LdrModulesReadyToRun = 9,
};
enum {
    LoadReasonStaticDependency = 0,
    LoadReasonStaticForwarderDependency = 1,
    LoadReasonDynamicForwarderDependency = 2,
    LoadReasonDelayloadDependency = 3,
    LoadReasonDynamicLoad = 4,
    LoadReasonAsImageLoad = 5,
    LoadReasonAsDataLoad = 6,
    LoadReasonUnknown = -1,
};

typedef struct _LDR_DDAG_NODE {
    LIST_ENTRY Modules;
    PVOID ServiceTagList;
    LONG LoadCount;
    ULONG LoadWhileUnloadingCount;
    ULONG LowestLink;
    TT_PAD64(pad0)
    PVOID DependenciesTail;
    PVOID IncomingDependenciesTail;
    LONG State;
    TT_PAD64(pad1)
    PVOID CondenseLink;
    ULONG PreorderNumber;
    TT_PAD64(pad2)
} LDR_DDAG_NODE;
static_assert(offsetof(LDR_DDAG_NODE, LoadCount) == (TT_64 ? 0x18 : 0x0C), "LDR_DDAG_NODE.LoadCount");
static_assert(offsetof(LDR_DDAG_NODE, State) == (TT_64 ? 0x38 : 0x20), "LDR_DDAG_NODE.State");
static_assert(sizeof(LDR_DDAG_NODE) == (TT_64 ? 0x50 : 0x2C), "LDR_DDAG_NODE.size");

typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint; ULONG SizeOfImage; TT_PAD64(pad0)
    UNICODE_STRING FullDllName, BaseDllName;
    ULONG Flags; USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp; TT_PAD64(pad1)
    PVOID EntryPointActivationContext;
    PVOID Lock;
    LDR_DDAG_NODE *DdagNode;
    LIST_ENTRY NodeModuleLink;
    PVOID LoadContext;
    PVOID ParentDllBase;
    PVOID SwitchBackContext;
    RTL_BALANCED_NODE BaseAddressIndexNode;
    RTL_BALANCED_NODE MappingInfoIndexNode;
    ULONG_PTR OriginalBase;
    alignas(8) LONGLONG LoadTime;
    ULONG BaseNameHashValue;
    ULONG LoadReason;
    ULONG ImplicitPathOptions;
    ULONG ReferenceCount;
    ULONG DependentLoadFlags;
    BYTE SigningLevel;
    BYTE pad2[3];
} LDR_DATA_TABLE_ENTRY;
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, DllBase) == (TT_64 ? 0x30 : 0x18), "LDR_DATA_TABLE_ENTRY.DllBase");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, FullDllName) == (TT_64 ? 0x48 : 0x24), "LDR_DATA_TABLE_ENTRY.FullDllName");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, BaseDllName) == (TT_64 ? 0x58 : 0x2C), "LDR_DATA_TABLE_ENTRY.BaseDllName");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, Flags) == (TT_64 ? 0x68 : 0x34), "LDR_DATA_TABLE_ENTRY.Flags");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, HashLinks) == (TT_64 ? 0x70 : 0x3C), "LDR_DATA_TABLE_ENTRY.HashLinks");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, TimeDateStamp) == (TT_64 ? 0x80 : 0x44), "LDR_DATA_TABLE_ENTRY.TimeDateStamp");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, EntryPointActivationContext) == (TT_64 ? 0x88 : 0x48), "LDR_DATA_TABLE_ENTRY.EntryPointActivationContext");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, DdagNode) == (TT_64 ? 0x98 : 0x50), "LDR_DATA_TABLE_ENTRY.DdagNode");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, NodeModuleLink) == (TT_64 ? 0xA0 : 0x54), "LDR_DATA_TABLE_ENTRY.NodeModuleLink");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, BaseAddressIndexNode) == (TT_64 ? 0xC8 : 0x68), "LDR_DATA_TABLE_ENTRY.BaseAddressIndexNode");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, OriginalBase) == (TT_64 ? 0xF8 : 0x80), "LDR_DATA_TABLE_ENTRY.OriginalBase");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, LoadTime) == (TT_64 ? 0x100 : 0x88), "LDR_DATA_TABLE_ENTRY.LoadTime");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, BaseNameHashValue) == (TT_64 ? 0x108 : 0x90), "LDR_DATA_TABLE_ENTRY.BaseNameHashValue");
static_assert(offsetof(LDR_DATA_TABLE_ENTRY, LoadReason) == (TT_64 ? 0x10C : 0x94), "LDR_DATA_TABLE_ENTRY.LoadReason");
static_assert(sizeof(LDR_DATA_TABLE_ENTRY) == (TT_64 ? 0x120 : 0xA8), "LDR_DATA_TABLE_ENTRY.size");

typedef struct {
    ULONG Length; BOOLEAN Initialized; BYTE pad0[3]; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
    PVOID EntryInProgress;
    BOOLEAN ShutdownInProgress; BYTE pad1[3]; TT_PAD64(pad2)
    HANDLE ShutdownThreadId;
} PEB_LDR_DATA;
static_assert(offsetof(PEB_LDR_DATA, InLoadOrderModuleList) == (TT_64 ? 0x10 : 0x0C), "PEB_LDR_DATA.InLoadOrderModuleList");
static_assert(offsetof(PEB_LDR_DATA, EntryInProgress) == (TT_64 ? 0x40 : 0x24), "PEB_LDR_DATA.EntryInProgress");
static_assert(offsetof(PEB_LDR_DATA, ShutdownInProgress) == (TT_64 ? 0x48 : 0x28), "PEB_LDR_DATA.ShutdownInProgress");
static_assert(offsetof(PEB_LDR_DATA, ShutdownThreadId) == (TT_64 ? 0x50 : 0x2C), "PEB_LDR_DATA.ShutdownThreadId");
static_assert(sizeof(PEB_LDR_DATA) == (TT_64 ? 0x58 : 0x30), "PEB_LDR_DATA.size");

/* Windows 10 2004-22H2 ntdll!LdrSystemDllInitBlock (PS_SYSTEM_DLL_INIT_BLOCK, 0xF0 bytes on both x64 and WoW64 x86) */
typedef struct {
    ULONG Size;
    ULONG _pad0;
    alignas(8) uint64_t SystemDllWowRelocation;
    alignas(8) uint64_t SystemDllNativeRelocation;
    alignas(8) uint64_t Wow64SharedInformation[16];
    ULONG RngData;
    ULONG Flags;
    alignas(8) uint64_t MitigationOptionsMap[3];
    alignas(8) uint64_t MitigationAuditOptionsMap[3];
    alignas(8) uint64_t HotPatchState;
    alignas(8) uint64_t CfgBitMap;
    alignas(8) uint64_t CfgBitMapSize;
    alignas(8) uint64_t Wow64CfgBitMap;
} PS_SYSTEM_DLL_INIT_BLOCK;
static_assert(offsetof(PS_SYSTEM_DLL_INIT_BLOCK, Wow64SharedInformation) == 0x18, "PS_SYSTEM_DLL_INIT_BLOCK.Wow64SharedInformation");
static_assert(offsetof(PS_SYSTEM_DLL_INIT_BLOCK, RngData) == 0x98, "PS_SYSTEM_DLL_INIT_BLOCK.RngData");
static_assert(offsetof(PS_SYSTEM_DLL_INIT_BLOCK, MitigationOptionsMap) == 0xA0, "PS_SYSTEM_DLL_INIT_BLOCK.MitigationOptionsMap");
static_assert(offsetof(PS_SYSTEM_DLL_INIT_BLOCK, CfgBitMap) == 0xD8, "PS_SYSTEM_DLL_INIT_BLOCK.CfgBitMap");
static_assert(sizeof(PS_SYSTEM_DLL_INIT_BLOCK) == 0xF0, "PS_SYSTEM_DLL_INIT_BLOCK.size");

typedef struct {
    USHORT Flags;
    USHORT Length;
    ULONG TimeStamp;
    UNICODE_STRING DosPath;
} RTL_DRIVE_LETTER_CURDIR;
typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    HANDLE ConsoleHandle; ULONG ConsoleFlags; TT_PAD64(pad0)
    HANDLE StdInput, StdOutput, StdError;
    UNICODE_STRING CurrentDirectoryPath; HANDLE CurrentDirectoryHandle;
    UNICODE_STRING DllPath, ImagePathName, CommandLine;
    PVOID Environment;
    ULONG StartingX, StartingY, CountX, CountY;
    ULONG CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
    TT_PAD64(pad1)
    UNICODE_STRING WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    RTL_DRIVE_LETTER_CURDIR CurrentDirectores[32];
    ULONG_PTR EnvironmentSize;
    ULONG_PTR EnvironmentVersion;
    PVOID PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
} RTL_USER_PROCESS_PARAMETERS;
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, ImagePathName) == (TT_64 ? 0x60 : 0x38), "RUPP.ImagePathName");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, CommandLine) == (TT_64 ? 0x70 : 0x40), "RUPP.CommandLine");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, Environment) == (TT_64 ? 0x80 : 0x48), "RUPP.Environment");
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, EnvironmentSize) == (TT_64 ? 0x3F0 : 0x290), "RUPP.EnvironmentSize");
static_assert(sizeof(RTL_USER_PROCESS_PARAMETERS) == (TT_64 ? 0x410 : 0x2A4), "RUPP.size");

/* PEB/TEB are accessed by raw offset: apps and CRTs read fixed offsets. */
#define PEB_SIZE 0x1000
#define PEB_BeingDebugged     0x002
#define PEB_BitField          0x003
#define PEB_BF_DYNAMICALLY_RELOCATED 0x04u
#define PEB_CPF_IN_JOB        0x1u
#define PEB_CPF_INITIALIZING  0x2u
#define PEB_CPF_USING_VEH     0x4u
#define PEB_CPF_USING_VCH     0x8u
#ifdef __x86_64__
#define PEB_Mutant                         0x008
#define PEB_ImageBaseAddress               0x010
#define PEB_Ldr                            0x018
#define PEB_ProcessParameters              0x020
#define PEB_ProcessHeap                    0x030
#define PEB_FastPebLock                    0x038
#define PEB_CrossProcessFlags              0x050
#define PEB_KernelCallbackTable            0x058
#define PEB_ApiSetMap                      0x068
#define PEB_TlsBitmap                      0x078   /* RTL_BITMAP *: 64 bits in TlsBitmapBits */
#define PEB_TlsBitmapBits                  0x080
#define PEB_ReadOnlySharedMemoryBase       0x088
#define PEB_ReadOnlyStaticServerData       0x098
#define PEB_AnsiCodePageData               0x0A0
#define PEB_OemCodePageData                0x0A8
#define PEB_UnicodeCaseTableData           0x0B0
#define PEB_NumberOfProcessors             0x0B8
#define PEB_NtGlobalFlag                   0x0BC
#define PEB_CriticalSectionTimeout         0x0C0
#define PEB_HeapSegmentReserve             0x0C8
#define PEB_HeapSegmentCommit              0x0D0
#define PEB_HeapDeCommitTotalFreeThreshold 0x0D8
#define PEB_HeapDeCommitFreeBlockThreshold 0x0E0
#define PEB_NumberOfHeaps                  0x0E8
#define PEB_MaximumNumberOfHeaps           0x0EC
#define PEB_ProcessHeaps                   0x0F0
#define PEB_GdiSharedHandleTable           0x0F8
#define PEB_GdiDCAttributeList             0x108
#define PEB_LoaderLock                     0x110
#define PEB_OSMajorVersion                 0x118
#define PEB_OSMinorVersion                 0x11C
#define PEB_OSBuildNumber                  0x120
#define PEB_OSPlatformId                   0x124
#define PEB_ActiveProcessAffinityMask      0x138
#define PEB_TlsExpansionBitmap             0x238   /* RTL_BITMAP *: 1024 bits in TlsExpansionBitmapBits */
#define PEB_TlsExpansionBitmapBits         0x240
#define PEB_SessionId                      0x2C0
#define PEB_SystemDefaultActivationContextData 0x308
#define PEB_ActiveCodePage                 0x34C
#define PEB_OemCodePage                    0x34E
#define PEB_CsrServerReadOnlySharedMemoryBase 0x380
#define PEB_TppWorkerpList                 0x390
#else   /* 32-bit PEB */
#define PEB_Mutant                         0x004
#define PEB_ImageBaseAddress               0x008
#define PEB_Ldr                            0x00C
#define PEB_ProcessParameters              0x010
#define PEB_ProcessHeap                    0x018
#define PEB_FastPebLock                    0x01C
#define PEB_CrossProcessFlags              0x028
#define PEB_KernelCallbackTable            0x02C
#define PEB_ApiSetMap                      0x038
#define PEB_TlsBitmap                      0x040
#define PEB_TlsBitmapBits                  0x044
#define PEB_ReadOnlySharedMemoryBase       0x04C
#define PEB_ReadOnlyStaticServerData       0x054
#define PEB_AnsiCodePageData               0x058
#define PEB_OemCodePageData                0x05C
#define PEB_UnicodeCaseTableData           0x060
#define PEB_NumberOfProcessors             0x064
#define PEB_NtGlobalFlag                   0x068
#define PEB_CriticalSectionTimeout         0x070
#define PEB_HeapSegmentReserve             0x078
#define PEB_HeapSegmentCommit              0x07C
#define PEB_HeapDeCommitTotalFreeThreshold 0x080
#define PEB_HeapDeCommitFreeBlockThreshold 0x084
#define PEB_NumberOfHeaps                  0x088
#define PEB_MaximumNumberOfHeaps           0x08C
#define PEB_ProcessHeaps                   0x090
#define PEB_GdiSharedHandleTable           0x094
#define PEB_GdiDCAttributeList             0x09C
#define PEB_LoaderLock                     0x0A0
#define PEB_OSMajorVersion                 0x0A4
#define PEB_OSMinorVersion                 0x0A8
#define PEB_OSBuildNumber                  0x0AC
#define PEB_OSPlatformId                   0x0B0
#define PEB_ActiveProcessAffinityMask      0x0C0
#define PEB_TlsExpansionBitmap             0x150
#define PEB_TlsExpansionBitmapBits         0x154
#define PEB_SessionId                      0x1D4
#define PEB_SystemDefaultActivationContextData 0x200
#define PEB_ActiveCodePage                 0x228
#define PEB_OemCodePage                    0x22A
#define PEB_CsrServerReadOnlySharedMemoryBase 0x248
#define PEB_TppWorkerpList                 0x254
#endif
/* The two RTL_BITMAP headers PEB_TlsBitmap / PEB_TlsExpansionBitmap point to (ntdll data on Windows) own the last
 * bytes of the PEB page; nothing else may use that tail. */
struct tt_peb_bitmap { unsigned int bits; unsigned int *buf; };   /* RTL_BITMAP: 8 bytes on i386, 16 on x64 */
#define PEB_TlsBitmapHeaders  (PEB_SIZE - 2 * sizeof(tt_peb_bitmap))
#define PEB_ProcessHeapsCap   16
#define PEB_ProcessHeapsArray (PEB_TlsBitmapHeaders - PEB_ProcessHeapsCap * sizeof(void *))
static_assert(sizeof(tt_peb_bitmap) == 2 * sizeof(void *), "RTL_BITMAP layout");
static_assert(PEB_TlsExpansionBitmapBits + 128 == PEB_SessionId, "TlsExpansionBitmapBits sits right below PEB_SessionId");
static_assert(PEB_ProcessHeapsArray >= PEB_TppWorkerpList + 2 * sizeof(void *), "ProcessHeaps and TLS bitmap headers lie above every PEB field");

#define TEB_SIZE              0x2000   /* also on 32-bit: the tt_thread pointer lives at 0x1FF8 */
#define TEB_ExceptionList     0x000
#ifdef __x86_64__
#define TEB_StackBase         0x008
#define TEB_StackLimit        0x010
#define TEB_Self              0x030
#define TEB_ClientId          0x040
#define TEB_ThreadLocalStoragePointer 0x058
#define TEB_Peb               0x060
#define TEB_LastErrorValue    0x068
#define TEB_DeallocationStack 0x1478
#define TEB_TlsSlots          0x1480
#define TEB_DbgSsReserved     0x16A0   /* PVOID[2]: [1] is the thread's debug object handle (DbgUi*) */
#define TEB_ActivityId        0x1710   /* GUID: the thread's ETW activity ID */
#define TEB_GuaranteedStackBytes 0x1748 /* SetThreadStackGuarantee */
#define TEB_ReservedForOle    0x1758   /* SOleTlsData: ole32's per-thread block (apartment flags at +0x14) */
#define TEB_TlsExpansionSlots 0x1780
#define TEB_SameTebFlags      0x17EE
#else   /* 32-bit TEB, reached through %fs */
#define TEB_StackBase         0x004
#define TEB_StackLimit        0x008
#define TEB_Self              0x018
#define TEB_ClientId          0x020
#define TEB_ThreadLocalStoragePointer 0x02C
#define TEB_Peb               0x030
#define TEB_LastErrorValue    0x034
#define TEB_DeallocationStack 0xE0C
#define TEB_TlsSlots          0xE10
#define TEB_DbgSsReserved     0xF20    /* PVOID[2]: [1] is the thread's debug object handle (DbgUi*) */
#define TEB_ActivityId        0xF50
#define TEB_GuaranteedStackBytes 0xF78
#define TEB_ReservedForOle    0xF80    /* SOleTlsData (apartment flags at +0x0C) */
#define TEB_TlsExpansionSlots 0xF94
#define TEB_SameTebFlags      0x0FCA
#endif
#define TEB_STF_IN_DEBUG_PRINT     0x0002u
#define TEB_STF_HAS_FIBER_DATA     0x0004u
#define TEB_STF_SKIP_THREAD_ATTACH 0x0008u
#define TEB_STF_RAN_PROCESS_INIT   0x0020u
#define TEB_STF_INITIAL_THREAD     0x0400u
#define TEB_STF_LOADER_WORKER      0x2000u
#define TEB_STF_SKIP_LOADER_INIT   0x4000u
#define TLS_MINIMUM_AVAILABLE 64
#define TLS_EXPANSION_SLOTS   1024

#define TT_FIBER_GUARD        0x8000   /* no access at the low end of a fiber's stack, up to StackLimit (fiber.cpp) */

/* ---- host thread state ---- */
struct tt_object;
typedef struct alignas(64) tt_thread {
    uint8_t *teb;
    pthread_t pthread;
    pid_t tid;
    int priority;                   /* SetThreadPriority value (THREAD_PRIORITY_*) */
    bool background;                /* THREAD_MODE_BACKGROUND_BEGIN */
    uint8_t ideal_cpu;              /* SetThreadIdealProcessor (a hint; process_thread.cpp) */
    bool counted;                   /* keeps the process alive (process.cpp live_threads): program threads, not Titania's own */
    uint8_t crt_kind;               /* 0: CreateThread, 1: _beginthreadex, 2: _beginthread */
    HANDLE crt_own;                 /* _beginthread: thread's own handle, closed on return or _endthread */
    void *crt_module;               /* _beginthread[ex]: the start routine's module, referenced until the thread ends (tt_crt_thread_module_release); (void *)-1 once released */
    uint8_t mem_priority;           /* SetThreadInformation (process_thread.cpp): ThreadMemoryPriority + 1, 0: normal */
    uint8_t throttle[2];            /* ThreadPowerThrottling ControlMask, StateMask */
    bool dyn_code_optout;           /* ThreadDynamicCodePolicy: THREAD_DYNAMIC_CODE_ALLOW set (an ACG opt-out) */
    DWORD_PTR affinity;             /* SetThreadAffinityMask, 0: the process mask */
    uint64_t cpu_sets;              /* SetThreadSelectedCpuSets as logical CPU indexes, 0: the process default (soft) */
    bool affinity_applied;          /* Titania set its Linux affinity (process.cpp apply_thread); else it is left alone */
    struct tt_object *handle_obj;   /* thread object (waitable) */
    DWORD (WINAPI *start)(void *);
    void *win32_start;              /* ETHREAD.Win32StartAddress: EXE EP or thread proc (immutable except NtSetInformationThread cls=9) */
    uint64_t create_time;           /* Windows FILETIME when this thread was created */
    void *arg;
    volatile DWORD exit_code;
    volatile int finished;
    int suspended;                  /* created with CREATE_SUSPENDED */
    uint32_t resume_futex;
    int susp_count;                 /* total active stops on a running thread (user_susp + dbg_frozen + ctx_pins) */
    int user_susp;                  /* user SuspendThread / NtSuspendProcess count (suspend_lock; lockless atomic-readable) */
    int dbg_frozen;                 /* 1: one stop of susp_count is a debugger's freeze of the process (suspend_lock) */
    int ctx_pins;                   /* internal Get/SetThreadContext stops included in susp_count (suspend_lock) */
    int dbg_gate;                   /* 1: held by that freeze before its start (process.cpp freeze_gate; suspend_lock) */
    uint32_t susp_ack;              /* futex: the last suspend request (susp_req) the stopped thread acknowledged */
    uint32_t susp_req;              /* suspend request generation */
    uint32_t susp_in;               /* 1 while the thread sits in the suspend handler with susp_ctx saved */
    uint32_t susp_sig_pending;      /* bit 1: normal SIG_SUSPEND queued, bit 2: SUSP_FORCE queued */
    CONTEXT *susp_ctx;              /* its registers while suspended (16-byte aligned) */
    alignas(16) uint8_t susp_ymmh[256]; /* ... their YMM upper halves (also an unstarted thread's, set before its start) */
    uint8_t susp_ymm;               /* 1: susp_ymmh holds them (0: initial state), 2: a SetThreadContext changed them */
    bool susp_dirty;                /* SetThreadContext changed susp_ctx: apply on resume */
    bool susp_rgn;                  /* this suspension's context was taken inside a no-suspend region (susp_shown) */
    bool susp_seen;                 /* a GetThreadContext returned this suspension's in-region context (it stays the view) */
    uint32_t susp_ctx_busy;         /* lock (spin, then futex): susp_ctx/susp_shown being read or written (the handler and context calls) */
    CONTEXT *susp_shown;            /* the context taken inside the region, as GetThreadContext showed it (16-byte aligned) */
    bool susp_pe, susp_pe_pend;     /* susp_ctx shows the program's last frame (stopped inside Titania's code; with the Set pending there) */
    uintptr_t *susp_pe_slot, susp_pe_ra;
    int susp_pe_rec;                /* susp_pe_pend: the pending record shown (process.cpp pe_recs) */
    int susp_pe_resv;               /* the record a Set that changes the program's last frame reserved (index + 1; 0: none) */
    bool susp_slow;                 /* a context call waited 250 ms for the real stop of this suspension in vain */
    bool susp_dl;                   /* its last "busy" answer was for a dynamic-linker lock it holds (suspend_wait backs off) */
    CONTEXT *init_ctx;              /* created suspended, not started: the initial context after a SetThreadContext (suspend_lock) */
    uintptr_t init_sp;              /* the stack pointer its initial context shows */
    uint32_t term_deferred;         /* declared terminated while still inside a no-suspend region: it unwaits and abandons its
                                     * mutexes itself when it stops (process.cpp suspend_handler, sync.cpp) */
    WCHAR *description;             /* SetThreadDescription (malloc'd) */
    void **tls_blocks;              /* PE static TLS blocks */
    int tls_count;
    void *exit_jmp;                 /* sigjmp_buf* for ExitThread */
    /* Dedicated wake/sleep futex cache line (H46-RMW-10): paired wake_seq/wake_sleeping/msg_waiting/alert_word. */
    alignas(64) uint32_t wake_seq;  /* futex word for kernel-object waits */
    uint32_t wake_sleeping;         /* 1 while blocked on wake_seq in a wait: wakers skip the futex call otherwise */
    uint32_t msg_waiting;           /* > 0 while waiting on the message queue (GetMessage/MsgWait/move_size/send_message_ex) */
    uint32_t alert_word;            /* NtAlertThreadByThreadId (futex; ntdll_obj.cpp) */
    int msg_wake_fd1;               /* eventfd + 1 that tt_thread_wake also signals (an STA waiting for a COM reply, orpc.cpp), 0: none */
    uint32_t msg_wake_busy;         /* wakers writing to it now (the owner closes it only at 0) */
    /* Dedicated APC/alert cache line (H46-RMW-10): polled together on every wait and NtTestAlert. */
    alignas(64) struct tt_apc *apcs;        /* queued user APCs (apc_lock) */
    struct tt_apc *special_apcs;            /* queued special user APCs (QueueUserAPC2 SPECIAL_USER_APC, apc_lock) */
    uint32_t user_alerted;                  /* KTHREAD.Alerted[UserMode]: NtAlertResumeThread / NtTestAlert / alertable waits */
    uint32_t apc_lock;                      /* tt_lock word: the APC queue (native threads queue APCs too) */
    uint8_t apc_closed;                     /* 1 once tt_apc_drain_free closed the APC queues (apc_lock); rejects late APCs */
    /* Dedicated cross-thread atomic counters (H46-RMW-10): isolated from owner-private hot fields. */
    alignas(64) uint32_t async_io_inflight; /* atomic count of in-flight iocp/uring ops issued by this thread (iocp.cpp, uring.cpp) */
    uint32_t refs;                          /* the host thread's own (until it is reaped) and one per thread object; recycled at 0 */
    uint32_t pinned;                        /* named from something that may outlive it (a window, a SendMessage sender, an APC target):
                                             * never recycled (tt_thread_pin) */
    uint64_t serial;                        /* this use of the memory (process.cpp thread_pool): never the same for two threads */
    /* Owner-private hot wait / Winsock / SyncIo / stack state. */
    alignas(64) struct tt_object *owned_mutexes;   /* mutexes this thread owns: abandoned when it exits (sync.cpp) */
    int in_alertable;
    uint32_t sock_wait;             /* 1 while in a blocking Winsock wait (ws2_32.cpp): an APC kicks it with a signal */
    void *sock_pins;                /* Winsock calls in flight on this thread (ws2_32.cpp pin_table) and its registered waits: */
    void *sock_waiters;             /* released when it is terminated or exits from inside one (tt_sock_thread_gone) */
    uint32_t sio;                   /* synchronous I/O (tt::SyncIo, iocp.cpp): generation << 2 | state (0 none, 1 blocked in one, 2 CancelSynchronousIo ended it) */
    uint32_t reg_watches;           /* 1: registry change notifications may be bound to this thread (registry.cpp add_watch) */
    void *sio_iosb;                 /* the IO_STATUS_BLOCK of the NT call it is in (NtCancelSynchronousIoFile's filter), NULL: none */
    void *sio_frame;                /* the owning tt::SyncIo (its stack frame): one below a later wait's frame was unwound */
    void *sio_stack;                /* the stack_base sio_frame lives on (a fiber's stack: frames on others are not compared) */
    void *stack_base, *stack_limit;
    void *owned_stack;              /* 32-bit non-LAA explicit pthread_attr_setstack allocation (process.cpp) */
    size_t owned_stack_size;
#ifdef __x86_64__
    void *win_stack;                /* x64 guest Windows stack (tt_virtual_alloc MEM_RESERVE/GUARD/COMMIT) */
    size_t win_stack_size, win_stack_commit;
#endif
#ifdef __x86_64__
    void *ntb_stack;                /* lazy per-thread host bridge stack (guard + 256 KiB, loader.cpp) */
    size_t ntb_stack_size;
#endif
    struct tt_msgq *msgq;           /* user32 message queue (lazily created) */
    void *imp_token;                /* impersonation token (security.cpp: a token object with a reference), NULL: none */
    void *wait_q;                   /* the wait block of the kernel-object wait it is in (sync.cpp): TerminateThread cancels it */
    struct tt_thread *reap_next;    /* ended CreateThread threads whose TEB block is still to be freed (process.cpp) */
    void *stack_guard, *stack_zone; /* the zone at the end of the stack whose first touch is STATUS_STACK_OVERFLOW (kernel32.cpp): armed / where it is */
    void *stack_guard_end;          /* the armed part is [stack_guard, stack_guard_end): the runtime's own touches open it from the top */
    void **so_slot, *so_ret, *so_addr;   /* an overflow pending for the return to the program: the return address slot, its real value, the touch */
    CONTEXT *dbg_ctx;               /* stopped at a debug event (debugapi.cpp): its context there, which Get/SetThreadContext use */
    bool dbg_hidden;                /* NtSetInformationThread(ThreadHideFromDebugger): no debug events for it */
    uint64_t dr[4];                 /* its debug registers (debugapi.cpp: Dr0-3 with Dr7 are perf_event breakpoints, dr_fd1: fd + 1) */
    uint32_t dr6, dr7;
    int dr_fd1[4];
    struct tt_thread *next;
} tt_thread;
static_assert(alignof(tt_thread) >= 64 &&
              offsetof(tt_thread, wake_seq) / 64 == offsetof(tt_thread, wake_sleeping) / 64 &&
              offsetof(tt_thread, wake_seq) / 64 == offsetof(tt_thread, msg_waiting) / 64 &&
              offsetof(tt_thread, wake_seq) / 64 == offsetof(tt_thread, alert_word) / 64 &&
              offsetof(tt_thread, apcs) / 64 == offsetof(tt_thread, user_alerted) / 64 &&
              offsetof(tt_thread, apcs) / 64 == offsetof(tt_thread, apc_lock) / 64 &&
              offsetof(tt_thread, async_io_inflight) / 64 != offsetof(tt_thread, wake_sleeping) / 64 &&
              offsetof(tt_thread, async_io_inflight) / 64 != offsetof(tt_thread, apcs) / 64 &&
              offsetof(tt_thread, async_io_inflight) / 64 != offsetof(tt_thread, sock_pins) / 64 &&
              offsetof(tt_thread, async_io_inflight) / 64 != offsetof(tt_thread, sio) / 64,
              "tt_thread: cache-line isolation for wake, APC, cross-thread async I/O, and owner-private state");

#ifdef __x86_64__
static inline __attribute__((always_inline)) uint8_t *tt_teb(void) { uint8_t *p; __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p)); return p; }
#else
static inline __attribute__((always_inline)) uint8_t *tt_teb(void) { uint8_t *p; __asm__ volatile("movl %%fs:0x18, %0" : "=r"(p)); return p; }
#endif
#define TEB_FIELD(type, off) (*(type *)(tt_teb() + (off)))
static inline __attribute__((always_inline)) tt_thread *tt_current(void) { return *(tt_thread **)(tt_teb() + 0x1FF8); }
/* tt_thread lifetime (process.cpp). A tt_thread is recycled for a new thread once its host thread has been reaped
 * and its thread object is gone, unless it is pinned; its memory is never freed (a late wake on wake_seq is
 * harmless). Code that uses a tt_thread pointer beyond a list lock or an object reference takes a reference
 * (tt_thread_ref/unref), or pins the thread when the pointer is kept for good; code that only compares threads
 * keeps tt_issuer() (the serial), never the bare pointer. */
void tt_thread_ref(tt_thread *t);
void tt_thread_unref(tt_thread *t);
WINAPI void tt_thread_pin_slow(tt_thread *t) __attribute__((noinline, cold));
static inline __attribute__((always_inline)) void tt_thread_pin(tt_thread *t) { if (t && __builtin_expect(!__atomic_load_n(&t->pinned, __ATOMIC_RELAXED), 0)) tt_thread_pin_slow(t); }
WINAPI bool tt_thread_has_teb(void);   /* async-signal-safe */
/* the calling thread, for "issued by this thread" comparisons (CancelIo); 0 on a host thread without a TEB */
static inline uint64_t tt_issuer(void) { return tt_thread_has_teb() ? tt_current()->serial : 0; }

static inline __attribute__((always_inline)) void tt_set_last_error(DWORD e) { TEB_FIELD(DWORD, TEB_LastErrorValue) = e; }
static inline __attribute__((always_inline)) DWORD tt_get_last_error(void) { return TEB_FIELD(DWORD, TEB_LastErrorValue); }

/* ---- builtin DLL export registry ---- */
typedef struct { const char *name; void *fn; } tt_export;
typedef struct tt_export_table {
    const char *dll;                 /* canonical lowercase name without .dll, e.g. "kernel32" */
    const tt_export *exports;
    size_t count;
    struct tt_export_table *next;
} tt_export_table;
void tt_register_exports(tt_export_table *t);
/* Window procedures of a builtin DLL's own classes (STATIC in user32, SysListView32 in comctl32): Titania's code,
 * which a program reads back (GetClassLongPtr, GetClassInfo, GetWindowLongPtr) as an unnamed thunk inside that DLL's
 * image, as on Windows; never the host address (VirtualQuery says MEM_FREE there). Dispatch keeps the host pointer. */
typedef struct tt_image_proc_table {
    const char *dll;                 /* as tt_export_table's */
    void *const *fn;
    size_t count;
    struct tt_image_proc_table *next;
} tt_image_proc_table;
void tt_register_image_procs(tt_image_proc_table *t);
bool tt_fd_fill(int fd, size_t size);   /* ftruncate to at least size with every page there: no SIGBUS when tmpfs is full (file_lock.cpp) */
int tt_file_grow(int fd, uint64_t from, uint64_t to);   /* a file of size from grown to to, its space allocated: 0 or an errno (file_lock.cpp) */
#ifdef __cplusplus
extern "C"
#endif
bool tt_peek_word(const size_t *addr, size_t *out);   /* one word that may be unmapped: false, no fault */
/* two bytes that may be unreadable, inline: the load and where to resume go into the tt_peek_table
 * section the fault handlers search (tt_peek_resume, kernel32.cpp); async-signal-safe, so the fault
 * handlers use it on the faulting code itself */
static inline __attribute__((always_inline)) bool tt_peek_u16(const void *a, uint16_t *out)
{
    uint16_t v;
    __asm__ goto("1: movw (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "r"(a) : "memory" : fault);
    *out = v;
    return true;
fault:
    return false;
}
static inline __attribute__((always_inline)) bool tt_peek_u32(const void *a, uint32_t *out)
{
    uint32_t v;
    __asm__ goto("1: movl (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "r"(a) : "memory" : fault);
    *out = v;
    return true;
fault:
    return false;
}
/* zero-syscall fault-safe 64-bit / pointer reads via tt_peek_table (i386 splits the 64-bit read so
 * page-straddling LARGE_INTEGERs fault-handle either half) */
static inline __attribute__((always_inline)) bool tt_peek_i64(const void *a, int64_t *out)
{
#ifdef __x86_64__
    int64_t v;
    __asm__ goto("1: movq (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "r"(a) : "memory" : fault);
    *out = v;
    return true;
fault:
    return false;
#else
    uint32_t lo, hi;
    __asm__ goto("1: movl (%2), %0\n"
                 "2: movl 4(%2), %1\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n"
                 ".long 1b - .\n.long %l[fault] - .\n"
                 ".long 2b - .\n.long %l[fault] - .\n"
                 ".popsection\n"
                 : "=&r"(lo), "=r"(hi) : "r"(a) : "memory" : fault);
    *out = (int64_t)(((uint64_t)hi << 32) | lo);
    return true;
fault:
    return false;
#endif
}
static inline __attribute__((always_inline)) bool tt_peek_ptr(const void *a, void **out)
{
    uintptr_t v;
    __asm__ goto("1: mov (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=r"(v) : "r"(a) : "memory" : fault);
    *out = (void *)v;
    return true;
fault:
    return false;
}
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread int tt_peek_fault_vm;   /* kernel32_heap.cpp / seh*.cpp: 1 if tt_peek_* consumed a PAGE_GUARD, -1 on x64 #GP */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_peek_fault_addr; /* kernel32_heap.cpp / seh*.cpp */
static inline void tt_set_probe_fault(uintptr_t a)
{
#ifdef __x86_64__
    const bool nc = ((int64_t)(a << 16) >> 16) != (int64_t)a;
    tt_peek_fault_vm = nc ? -1 : 0;
    tt_peek_fault_addr = nc ? ~(uintptr_t)0 : a;
#else
    tt_peek_fault_vm = 0;
    tt_peek_fault_addr = a;
#endif
}
uintptr_t tt_max_app_address(void);     /* kernel32_vm.cpp */
void tt_vm_seal_above_user_limit(void); /* kernel32_vm.cpp: reserve unmapped gaps above user_limit (32-bit non-LAA) */
void *tt_vm_mmap_user(size_t size, int prot, int flags, int fd, off_t off); /* kernel32_vm.cpp: mmap guaranteed <= tt_max_app_address() */
static inline __attribute__((always_inline)) uintptr_t tt_probe_user_max(void)
{
#ifdef __x86_64__
    return (uintptr_t)0x7FFFFFFEFFFFull;
#else
    return tt_max_app_address();
#endif
}
/* User-mode NT syscall probe for a 64-bit value (PLARGE_INTEGER Timeout / DueTime / ByteOffset):
 * checks 4-byte alignment first (STATUS_DATATYPE_MISALIGNMENT 0x80000002, matching Windows
 * ProbeForReadSmallStructure(..., sizeof(ULONG))), rejects NULL, wrap-around, kernel-space and
 * [vsyscall] pointers without faulting, then reads via tt_peek_i64 and maps a consumed PAGE_GUARD
 * to STATUS_GUARD_PAGE_VIOLATION (0x80000001). */
static inline __attribute__((always_inline)) bool tt_probe_read_i64(const LONGLONG *p, int64_t *out, NTSTATUS *status)
{
    uintptr_t a = (uintptr_t)p;
    if (__builtin_expect((a & 3u) != 0, 0)) {
        tt_set_probe_fault(a);
        if (status) *status = (NTSTATUS)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
        return false;
    }
    uintptr_t max = tt_probe_user_max();
    if (__builtin_expect(!a || a > max || a + sizeof(int64_t) - 1 < a || a + sizeof(int64_t) - 1 > max, 0)) {
        tt_set_probe_fault(a);
        *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (!tt_peek_i64(p, out)) {
        *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}
/* zero-syscall atomic write-probe of a single byte via tt_peek_table: faults on read-only/unmapped/guard pages
 * without racing concurrent writers on adjacent bytes of the same page */
static inline __attribute__((always_inline)) bool tt_touch_write_byte(void *a)
{
    __asm__ goto("1: lock addb $0, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(a) : "cc", "memory" : fault);
    return true;
fault:
    return false;
}
/* User-mode NT syscall write-probe for [p, p + n): rejects NULL, wrap-around, and addresses above
 * tt_probe_user_max() without faulting, then atomically touches one byte per 4 KiB page via tt_peek_table
 * and maps a consumed PAGE_GUARD to STATUS_GUARD_PAGE_VIOLATION (0x80000001). */
static inline __attribute__((always_inline)) bool tt_probe_write_range(void *p, size_t n, NTSTATUS *status)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1;
    if (__builtin_expect(!a || a > max || last < a || last > max, 0)) {
        tt_set_probe_fault(a);
        *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    uintptr_t cur = a;
    for (;;) {
        if (!tt_touch_write_byte((void *)cur)) {
            *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
            return false;
        }
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
/* zero-syscall fault-safe single-byte read via tt_peek_table (symmetric to tt_touch_write_byte) */
static inline __attribute__((always_inline)) bool tt_peek_u8(const void *a, uint8_t *out)
{
    uint8_t v;
    __asm__ goto("1: movb (%1), %0\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : "=q"(v) : "r"(a) : "memory" : fault);
    *out = v;
    return true;
fault:
    return false;
}
/* User-mode NT syscall read-probe for [p, p + n): rejects NULL, wrap-around, and addresses above
 * tt_probe_user_max() without faulting, then reads one byte per 4 KiB page via tt_peek_table
 * and maps a consumed PAGE_GUARD to STATUS_GUARD_PAGE_VIOLATION (0x80000001). */
static inline __attribute__((always_inline)) bool tt_probe_read_range(const void *p, size_t n, NTSTATUS *status)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1;
    if (__builtin_expect(!a || a > max || last < a || last > max, 0)) {
        tt_set_probe_fault(a);
        *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    uintptr_t cur = a;
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)cur, &b)) {
            *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
            return false;
        }
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
/* Alignment-aware user-mode NT syscall probes (matching Windows ProbeForRead / ProbeForWrite):
 * len == 0 is a no-op; misalignment returns STATUS_DATATYPE_MISALIGNMENT (0x80000002) BEFORE
 * user-range/VMA checks (without consuming PAGE_GUARD), while aligned NULL/unmapped/RO return
 * STATUS_ACCESS_VIOLATION (0xC0000005) and aligned PAGE_GUARD returns STATUS_GUARD_PAGE_VIOLATION. */
static inline __attribute__((always_inline)) bool tt_probe_read_aligned(const void *p, size_t len, size_t align, NTSTATUS *status)
{
    if (!len) return true;
    if (__builtin_expect(align > 1 && (((uintptr_t)p) & (align - 1)) != 0, 0)) {
        tt_set_probe_fault((uintptr_t)p);
        if (status) *status = (NTSTATUS)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
        return false;
    }
    return tt_probe_read_range(p, len, status);
}
static inline __attribute__((always_inline)) bool tt_probe_write_aligned(void *p, size_t len, size_t align, NTSTATUS *status)
{
    if (!len) return true;
    if (__builtin_expect(align > 1 && (((uintptr_t)p) & (align - 1)) != 0, 0)) {
        tt_set_probe_fault((uintptr_t)p);
        if (status) *status = (NTSTATUS)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
        return false;
    }
    return tt_probe_write_range(p, len, status);
}
/* Windows ProbeForWriteIoStatus: 4-byte alignment on both x64 and i386 (IO_STATUS_BLOCK = 2 * ULONG_PTR). */
static inline __attribute__((always_inline)) bool tt_probe_write_iosb(void *p, NTSTATUS *status)
{
    return tt_probe_write_aligned(p, 2 * sizeof(ULONG_PTR), 4, status);
}
#ifdef __cplusplus
#include "../src/util/try_alloc.h"
extern WINAPI bool tt_probe_peek_copy(void *dst, const void *src, size_t n);
extern WINAPI bool tt_probe_poke_copy(void *dst, const void *src, size_t n);
extern "C" {
WINAPI bool tt_probe_poke_u8(void *dst, uint8_t v);
WINAPI bool tt_probe_poke_u16(void *dst, uint16_t v);
WINAPI bool tt_probe_poke_u32(void *dst, uint32_t v);
WINAPI bool tt_probe_poke_u64(void *dst, uint64_t v);
}
template <typename T>
static inline bool tt_probe_read_val(const T *p, T *out, NTSTATUS *status)
{
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + sizeof(T) - 1u;
    if (__builtin_expect(!a || a > max || last < a || last > max, 0)) {
        tt_set_probe_fault(a);
        if (status) *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (!tt_probe_peek_copy(out, p, sizeof(T))) {
        if (status) *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}
template <typename T>
static inline __attribute__((always_inline)) bool tt_probe_write_val(T *p, const T &v, NTSTATUS *status)
{
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + sizeof(T) - 1u;
    if (__builtin_expect(!a || a > max || last < a || last > max, 0)) {
        tt_set_probe_fault(a);
        if (status) *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    bool ok;
    if constexpr (std::is_trivially_copyable_v<T> && sizeof(T) == 1) {
        uint8_t raw;
        memcpy(&raw, &v, 1);
        ok = tt_probe_poke_u8(p, raw);
    } else if constexpr (std::is_trivially_copyable_v<T> && sizeof(T) == 2) {
        uint16_t raw;
        memcpy(&raw, &v, 2);
        ok = tt_probe_poke_u16(p, raw);
    } else if constexpr (std::is_trivially_copyable_v<T> && sizeof(T) == 4) {
        uint32_t raw;
        memcpy(&raw, &v, 4);
        ok = tt_probe_poke_u32(p, raw);
    } else if constexpr (std::is_trivially_copyable_v<T> && sizeof(T) == 8) {
        uint64_t raw;
        memcpy(&raw, &v, 8);
        ok = tt_probe_poke_u64(p, raw);
    } else {
        ok = tt_probe_poke_copy(p, &v, sizeof(T));
    }
    if (!ok) {
        if (status) *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}
static inline bool tt_probe_unicode_string(const UNICODE_STRING *us, std::u16string &out, NTSTATUS *status)
{
    out.clear();
    UNICODE_STRING u;
    if (!tt_probe_read_val(us, &u, status)) return false;
    if (u.Length == 0) return true;
    uintptr_t a = (uintptr_t)u.Buffer;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + (size_t)u.Length - 1u;
    if (__builtin_expect(!a || a > max || last < a || last > max, 0)) {
        tt_set_probe_fault(a);
        if (status) *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    size_t n = (size_t)u.Length / 2u;
    if (n && !tt::try_str_reset_resize(out, n)) {
        tt_set_probe_fault(0);
        if (status) *status = (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
        return false;
    }
    if (n && !tt_probe_peek_copy(&out[0], u.Buffer, n * 2u)) {
        out.clear();
        if (status) *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (u.Length & 1u) {
        uint8_t tail = 0;
        if (!tt_probe_peek_copy(&tail, (const uint8_t *)u.Buffer + n * 2u, 1u)) {
            out.clear();
            if (status) *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
            return false;
        }
    }
    return true;
}
struct tt_oa_raw {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(tt_oa_raw) == (TT_64 ? 48 : 24), "OBJECT_ATTRIBUTES ABI size");
struct tt_oa {
    ULONG Length;
    HANDLE RootDirectory;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
    bool has_name;
    std::u16string name;
};
/* The object manager's first look at an OBJECT_ATTRIBUTES (ObpCaptureObjectCreateInformation, every create and
 * open by name): Length is exactly the structure's size and Attributes has no bit outside OBJ_VALID_ATTRIBUTES
 * (0x1FF2 since Windows 10 1607), else STATUS_INVALID_PARAMETER -- before the name, security descriptor or root
 * directory are looked at. Wine's ntdll:om/file/reg tests record the Length rule for all sizes 0..2*sizeof. */
static inline bool tt_oa_header_ok(ULONG length, ULONG attributes)
{
    return length == sizeof(tt_oa_raw) && !(attributes & ~0x1FF2u);
}
/* check_header = false only for the calls that read the fields without the object manager (NtOpenProcess,
 * NtOpenThread: any Length) and for traces */
static inline bool tt_probe_oa(const void *oa_ptr, tt_oa &out, NTSTATUS *status, bool check_header = true)
{
    out.Length = 0; out.RootDirectory = NULL; out.Attributes = 0;
    out.SecurityDescriptor = NULL; out.SecurityQualityOfService = NULL;
    out.has_name = false; out.name.clear();
    tt_oa_raw raw;
    if (!tt_probe_read_val((const tt_oa_raw *)oa_ptr, &raw, status)) return false;
    out.Length = raw.Length;
    out.RootDirectory = raw.RootDirectory;
    out.Attributes = raw.Attributes;
    out.SecurityDescriptor = raw.SecurityDescriptor;
    out.SecurityQualityOfService = raw.SecurityQualityOfService;
    if (check_header && !tt_oa_header_ok(raw.Length, raw.Attributes)) {
        if (status) *status = (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
        return false;
    }
    if (raw.ObjectName) {
        if (!tt_probe_unicode_string(raw.ObjectName, out.name, status)) return false;
        out.has_name = true;
    }
    return true;
}
#endif
WINAPI bool tt_mem_readable(const void *p, size_t n);   /* probes without faulting (zero-syscall tt_peek_u8 per page; kernel32_ext.cpp) */
WINAPI bool tt_mem_writable(void *p, size_t n);         /* the same for writing (zero-syscall tt_touch_write_byte per page; kernel32_ext.cpp) */
/* page-wise guest string probing (1 tt_mem_readable call per 4 KiB page; safe_util.cpp):
 * unit is 1 (char) or 2 (WCHAR); writes the length in units (at most max) to *len if non-NULL */
WINAPI bool tt_safe_strnlen(const void *p, size_t unit, size_t max, size_t *len);
static inline bool tt_safe_wcsnlen(const WCHAR *p, size_t max, size_t *len) { return tt_safe_strnlen(p, sizeof(WCHAR), max, len); }
/* NUL-terminated variants: return true ONLY when a NUL terminator is strictly found
 * (*len < max_chars), preventing callers from passing unterminated guest strings into
 * unbounded NUL-scanning APIs or over-reading p[*len]. */
static inline bool tt_safe_cstrnlen(const char *p, size_t max_chars, size_t *len)
{
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, max_chars, &n) || n >= max_chars) return false;
    if (len) *len = n;
    return true;
}
static inline bool tt_safe_cwcsnlen(const WCHAR *p, size_t max_chars, size_t *len)
{
    size_t n = 0;
    if (!tt_safe_wcsnlen(p, max_chars, &n) || n >= max_chars) return false;
    if (len) *len = n;
    return true;
}
#define TT_X(n) { #n, (void *)tt_##n }
/* A CRT export that calls the program back (qsort's comparator), which may throw through it: on x64 the export is seh_asm.S's
 * SEH_PASS stub around name##_body, which keeps the caller's context for the exception walk (tt_seh_host_call_enter);
 * i386 walks the fs:[0] chain, host frames are no obstacle there. */
#if TT_64
#define TT_SEH_PASS_API(ret, name, args) extern "C" CDECL ret name args; extern "C" CDECL ret name##_body args; CDECL ret name##_body args
#define TT_SEH_PASS_BODY(name) name##_body   /* one such export calling another: the stub's context is already kept */
#else
#define TT_SEH_PASS_API(ret, name, args) static CDECL ret name args
#define TT_SEH_PASS_BODY(name) name
#endif
#define TT_EXPORTS(dllname, tag, ...)                                                     \
    static const tt_export tt_exp_##tag[] = { __VA_ARGS__ };                                 \
    static tt_export_table tt_tab_##tag = { dllname, tt_exp_##tag,                           \
        sizeof(tt_exp_##tag) / sizeof(tt_exp_##tag[0]), NULL };                               \
    __attribute__((constructor)) static void tt_reg_##tag(void) { tt_register_exports(&tt_tab_##tag); }
#define TT_IMAGE_PROCS(dllname, tag, ...)                                                  \
    static void *const tt_ipf_##tag[] = { __VA_ARGS__ };                                     \
    static tt_image_proc_table tt_ipt_##tag = { dllname, tt_ipf_##tag,                       \
        sizeof(tt_ipf_##tag) / sizeof(tt_ipf_##tag[0]), NULL };                               \
    __attribute__((constructor)) static void tt_ipr_##tag(void) { tt_register_image_procs(&tt_ipt_##tag); }

/* ---- modules ---- */
typedef struct tt_module {
    char name[64];            /* lowercase base name, e.g. "d3d11.dll" */
    char *unix_path;
    WCHAR *win_path;
    uint8_t *base;
    size_t size;
    bool builtin;
    void *exports;            /* builtins: GetProcAddress's per-module answer cache (loader.cpp) */
    const char *builtin_group;
    void *entry;
    RUNTIME_FUNCTION *pdata;
    DWORD npdata;
    int tls_index;
    void *tls_dir;
    uintptr_t tls_raw_start;
    uintptr_t tls_raw_end;
    DWORD tls_zero_fill;
    bool no_thread_calls;
    bool exe_as_library;      /* a program file (no IMAGE_FILE_DLL) loaded by LoadLibrary: no entry point, imports or TLS */
    bool relocated;           /* mapped away from OptionalHeader.ImageBase (LDRP_IMAGE_NOT_AT_BASE) */
    bool attaching;           /* init_module_rec recursion guard (separate from initialized) */
    bool initialized;
    bool init_failed;         /* DllMain(PROCESS_ATTACH) returned FALSE (or a dependency's did): detached, never attached again */
    bool unloading;           /* unload_module in progress: blocks re-entrant double-free & UAF resurrection */
    DWORD init_status;        /* the exception that ended its DllMain(PROCESS_ATTACH) (or a dependency's), else 0: for the log */
    bool pinned;              /* GetModuleHandleEx(PIN): never unloaded */
    bool steam_redirected;    /* loader.cpp steam_redirect: a Windows Steam client whose exports jump into lsteamclient */
    signed char wine_names;   /* GetProcAddress of wine_* / __wine_* names from this module's code: 1 resolves, -1 not, 0 not known yet (loader_api.cpp) */
    int refcount;
    uintptr_t original_base;
    LDR_DATA_TABLE_ENTRY *ldr;
    struct tt_module **fwd_deps;  /* targets of its forwarded exports: one reference each, released at unload */
    int nfwd_deps;
    struct tt_module **import_deps;  /* what resolve_imports loaded, one reference per descriptor (in order), released at unload */
    int nimport_deps;
    struct tt_module *next;
} tt_module;

/* Live PEB->Ldr single source of truth helpers (Windows ntdll reads LDR_DATA_TABLE_ENTRY directly;
 * self-unpacking modules update EntryPoint / Flags / SizeOfImage in-place during DLL_PROCESS_ATTACH). */
static inline void *tt_module_entry(const tt_module *m)
{
    if (!m) return NULL;
    if (m->ldr) {
        void *ep = NULL;
        if (tt_peek_ptr(&m->ldr->EntryPoint, &ep)) return ep;
    }
    return m->entry;
}
static inline DWORD tt_module_size(const tt_module *m)
{
    if (!m) return 0;
    if (m->ldr) {
        uint32_t sz = 0;
        if (tt_peek_u32(&m->ldr->SizeOfImage, &sz) && sz) return sz;
    }
    return (DWORD)m->size;
}
static inline ULONG tt_module_ldr_flags(const tt_module *m)
{
    if (!m || !m->ldr) return 0;
    uint32_t fl = 0;
    return tt_peek_u32(&m->ldr->Flags, &fl) ? fl : 0;
}
static inline void tt_module_sync_loadcount(tt_module *m)
{
    if (!m || !m->ldr) return;
    extern tt_module *tt_main_module;
    bool pinned = (m->builtin || m == tt_main_module || m->pinned);
    USHORT lc = pinned
                ? (USHORT)0xFFFFu
                : (USHORT)(m->refcount <= 0 ? 0 : (m->refcount >= 0xFFFF ? 0xFFFF : m->refcount));
    __atomic_store_n(&m->ldr->LoadCount, lc, __ATOMIC_RELEASE);
    ULONG rc = pinned ? 1u : (ULONG)(m->refcount <= 0 ? 0 : m->refcount);
    __atomic_store_n(&m->ldr->ReferenceCount, rc, __ATOMIC_RELEASE);
    if (m->ldr->DdagNode) {
        bool dag_pinned = (m == tt_main_module || m->pinned);
        LONG dlc = dag_pinned ? -1 : (LONG)(m->refcount <= 0 ? 0 : m->refcount);
        __atomic_store_n(&m->ldr->DdagNode->LoadCount, dlc, __ATOMIC_RELEASE);
    }
}

extern tt_module *tt_modules;
extern tt_module *tt_main_module;
extern pthread_mutex_t tt_loader_lock;
/* Module list readers (Windows: LdrpModuleDatatableLock, not the loader lock, so lookups never wait
 * for a DllMain on another thread). Linking and unlinking happen under tt_loader_lock with atomic
 * stores; FreeLibrary frees a module struct only after every read section that may have seen it has
 * ended (tt_modlist_synchronize: two reader counters, flipped by an epoch). A read section never
 * blocks, nests and is async-signal-safe, and costs two atomic increments: no SysV call (no ms_abi
 * xmm spills). Walk tt_modules and use the modules found inside one; do not run code that may raise
 * an exception or block on the loader lock there (copy what is needed and leave first). */
/* Read-mostly module table / epoch state on its own exclusive 64-byte cache line,
 * isolated from the striped reader counters below to eliminate false sharing. */
struct tt_modtab;
struct alignas(64) tt_modlist_ro_line {
    unsigned epoch;
    unsigned tab_seq;
    struct tt_modtab *tab_cur;
};
#define TT_MODLIST_STRIPES 16u
struct alignas(64) tt_modlist_stripe { uint32_t n; };
extern tt_modlist_ro_line tt_modlist_ro;
extern tt_modlist_stripe tt_modlist_readers[2][TT_MODLIST_STRIPES];
extern unsigned tt_modlist_stripe_rr;
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uint8_t tt_modlist_stripe_tls;
#define tt_modlist_epoch (tt_modlist_ro.epoch)
#define tt_modtab_cur    (tt_modlist_ro.tab_cur)
#define tt_modtab_seq    (tt_modlist_ro.tab_seq)
/* no-suspend regions (described further down, with the lock wrappers) */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread int tt_nosuspend;
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread int tt_suspend_pending;
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread int tt_ns_blocked;
WINAPI void tt_nosuspend_leave_slow(void) __attribute__((noinline, cold));
WINAPI void tt_app_call_pending(bool region) __attribute__((noinline, cold));   /* tt::AppCall with a stop pending */
static inline __attribute__((always_inline)) void tt_nosuspend_enter(void) { tt_nosuspend++; __atomic_signal_fence(__ATOMIC_SEQ_CST); }
static inline __attribute__((always_inline)) void tt_nosuspend_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_nosuspend_leave_slow();
    }
}
static inline __attribute__((always_inline)) unsigned tt_modlist_stripe_idx(void)
{
    unsigned s = tt_modlist_stripe_tls;
    if (__builtin_expect(!s, 0)) {
        s = (__atomic_fetch_add(&tt_modlist_stripe_rr, 1u, __ATOMIC_RELAXED) & (TT_MODLIST_STRIPES - 1u)) + 1u;
        tt_modlist_stripe_tls = (uint8_t)s;
    }
    return s - 1u;
}
static inline __attribute__((always_inline)) unsigned tt_modlist_read_begin(void)
{
    unsigned s = tt_modlist_stripe_idx();
    for (;;) {
        unsigned ep = __atomic_load_n(&tt_modlist_epoch, __ATOMIC_SEQ_CST);
        unsigned e = ep & 1u;
        __atomic_fetch_add(&tt_modlist_readers[e][s].n, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&tt_modlist_epoch, __ATOMIC_SEQ_CST) == ep) return (e << 4) | s;
        __atomic_fetch_sub(&tt_modlist_readers[e][s].n, 1, __ATOMIC_RELEASE);   /* a writer flipped: retry */
    }
}
static inline __attribute__((always_inline)) void tt_modlist_read_end(unsigned tok)
{
    __atomic_fetch_sub(&tt_modlist_readers[(tok >> 4) & 1u][tok & (TT_MODLIST_STRIPES - 1u)].n, 1, __ATOMIC_RELEASE);
}
static inline tt_module *tt_modlist_first(void) { return __atomic_load_n(&tt_modules, __ATOMIC_ACQUIRE); }
static inline tt_module *tt_modlist_next(const tt_module *m) { return __atomic_load_n(&m->next, __ATOMIC_ACQUIRE); }
#define TT_FOR_EACH_MODULE(m) for (tt_module *m = tt_modlist_first(); m; m = tt_modlist_next(m))
/* The linked modules' ranges sorted by base, for address lookups in a read section (tt::find_module_by_addr_locked:
 * a binary search instead of a walk over hundreds of modules on every unwind). Changed in place with the list under
 * tt_loader_lock inside a sequence count (odd while it changes); a reader retries or walks the list. A full table
 * is replaced by one twice its size; the old one stays allocated (a reader may still be in it). NULL: not built
 * (out of memory), walk the list. */
struct tt_modrange { uintptr_t base, end; tt_module *mod; };
struct tt_modtab { unsigned cap, n; tt_modrange r[]; };
#ifdef __cplusplus
/* (a no-suspend region: FreeLibrary waits for the readers, and a reader stopped for good held it up for good) */
namespace tt { struct ModListRead { unsigned e; __attribute__((always_inline)) ModListRead() : e((tt_nosuspend_enter(), tt_modlist_read_begin())) {} __attribute__((always_inline)) ~ModListRead() { tt_modlist_read_end(e); tt_nosuspend_leave(); }
                                    ModListRead(const ModListRead &) = delete; ModListRead &operator=(const ModListRead &) = delete; }; }
#endif
tt_module *tt_load_library(const char *name, DWORD *err);  /* name: win or unix path or bare name */
/* Module lookups must use scoped helpers in include/module_lookup.h (tt::with_module_by_addr /
 * tt::with_module_by_name / tt::locate_module_by_addr* / tt::find_module_by_*_locked) so raw
 * tt_module * pointers never escape a ModListRead section or tt_loader_lock. */
tt_module *tt_load_exe(const char *unix_path);
void *tt_get_proc_address(tt_module *m, const char *name, WORD ordinal);
BOOL tt_free_library(HMODULE h);
/* the process heap: HeapAlloc, LocalAlloc, GlobalAlloc, CoTaskMemAlloc, SysAllocString and the CRT
 * malloc all allocate here, so mixing them works as on Windows */
HANDLE tt_get_process_heap(void);
void tt_heap_compact_process(void);
WINAPI void *tt_heap_alloc(size_t n, bool zero);
void *tt_heap_realloc(void *p, size_t n, bool zero_new);
bool tt_heap_resize_in_place(void *p, size_t n);        /* without moving it; false when it would have to */
void tt_heap_free(void *p);                              /* SysV symbol for UnwindUndo/pthread_key_create fn-ptrs */
WINAPI void tt_heap_free_ms(void *p);
#define tt_heap_free(p) tt_heap_free_ms(p)
size_t tt_heap_size(const void *p);                 /* FreeLibrary: drop one reference */
/* global memory by handle (GlobalAlloc & co.): a GMEM_MOVEABLE handle is not a pointer, lock it */
void *tt_global_alloc(unsigned flags, size_t n);
void *tt_global_realloc(void *h, size_t n, unsigned flags);
void *tt_global_lock(void *h);
void tt_global_unlock(void *h);
void tt_global_free(void *h);
bool tt_global_size(void *h, size_t *n);              /* false: not a (live) handle */
WINAPI void *tt_local_alloc(size_t n, bool zero);       /* LocalAlloc memory (freed with LocalFree) */
void tt_process_attach_all(void);
void tt_process_attach_module(tt_module *m);
void tt_thread_attach_all(tt_thread *t, DWORD reason);
void tt_actctx_thread_init(void);   /* actctx.cpp: TEB.ActivationContextStackPointer for the calling thread, at its start */
void tt_actctx_thread_exit(void);
void tt_tls_alloc_for_thread(tt_thread *t);
WINAPI void *tt_builtin_lookup(const char *dll, const char *func);
#ifdef __cplusplus
extern "C" {
#endif
#define TT_BUILTIN_THUNK_HEAD_LEN (TT_64 ? 24 : 14)
extern const uint8_t tt_builtin_thunk_head[TT_BUILTIN_THUNK_HEAD_LEN];
const void *tt_builtin_thunk_target(const void *p);
/* a TT_IMAGE_PROCS procedure as the program sees it (its thunk in the owning DLL's image; fn itself when it is not
 * one or the DLL is not loaded), and back (p itself unless it is such a thunk). Cold paths only. */
const void *tt_image_proc(const void *fn);
const void *tt_image_proc_host(const void *p);
#ifdef __cplusplus
}
#endif
/* A program's routine the runtime starts on a stack of its own (thread, fiber, thread pool, loader, exception
 * dispatch), entered as Proton 11 enters it: x86 with esp = esp_mod mod 16 at its first instruction (a plain call
 * from Titania's realigned code gives 12), x86-64 as any call. Windows promises 4 bytes only, but Linux code the
 * program calls inherits the stack (src/process.cpp: the EAC fork case). Callbacks on the caller's stack (APCs,
 * window procedures, InitOnce, qsort) follow the caller's alignment on Proton and stay plain calls. */
enum { TT_ENTRY_THREAD = 4, TT_ENTRY_BEGINTHREAD = 8, TT_ENTRY_FIBER = 12, TT_ENTRY_WORKITEM = 8, TT_ENTRY_DLLMAIN = 0,
       TT_ENTRY_EXE_TLS = 4, TT_ENTRY_SEH = 0 };
#ifdef __i386__
extern "C" uintptr_t tt_call_entry_n(const void *fn, unsigned esp_mod, unsigned n, const uintptr_t *args);
static inline DWORD tt_call_entry(DWORD (WINAPI *fn)(void *), void *arg, unsigned esp_mod)
{
    uintptr_t a = (uintptr_t)arg;
    return (DWORD)tt_call_entry_n((const void *)fn, esp_mod, 1, &a);
}
#else
static inline DWORD tt_call_entry(DWORD (WINAPI *fn)(void *), void *arg, unsigned) { return fn(arg); }
#endif
/* the system call stubs of src/syscall.cpp (x86-64), one set per DLL that has them: ntdll's Nt and Zw exports, win32u's */
enum { TT_STUBS_NTDLL = 0, TT_STUBS_WIN32U = 1 };
int tt_syscall_stub_index(int set, const char *name);   /* -1: not a stub of the set */
size_t tt_syscall_stub_span(int set);
uint32_t tt_syscall_stub_count(int set);
void tt_syscall_write_stubs(int set, uint8_t *at);
void tt_syscall_stack_init(void *lo, void *top);
WINAPI bool tt_syscall_on_stack(uintptr_t sp);
bool tt_syscall_stack_bounds(uintptr_t *lo, uintptr_t *top);
void tt_syscall_stack_unwind(uintptr_t sp);
void tt_syscall_fiber_park(int delta);
#ifdef __x86_64__
#ifdef __cplusplus
extern "C" {
#endif
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_lo __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_top __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_scratch __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_cur __attribute__((tls_model("local-exec")));
#ifdef __cplusplus
}
#endif
#endif
void tt_win32u_init(void);   /* lazy win32u setup on first load / system32 image read */
/* a builtin export looked up once into *slot (constant-initialised, no guard). The slow path is an ms_abi
 * function: an export whose body only calls through the pointer spills no xmm6-15 (a guarded static's
 * __cxa_guard_acquire, or tt_builtin_lookup, is SysV and would make it do so on every call) */
WINAPI void *tt_builtin_lookup_slot(void **slot, const char *dll, const char *func);
static inline void *tt_cached_builtin(void **slot, const char *dll, const char *func)
{
    void *f = __atomic_load_n(slot, __ATOMIC_RELAXED);
    return __builtin_expect(f != nullptr, 1) ? f : tt_builtin_lookup_slot(slot, dll, func);
}

/* ---- threads / process ---- */
extern uint8_t *tt_peb;
WINAPI uint8_t *tt_current_peb(void);
extern void **tt_u32_kcb_table;      /* default user32 PEB->KernelCallbackTable (loader.cpp) */
enum : size_t { TT_U32_KCB_COUNT = 0x500u / sizeof(void *) };
void tt_loader_publish_lock(void);   /* PEB.LoaderLock -> mirror of the loader lock (RTL_CRITICAL_SECTION) */
void tt_apiset_map_init(void);       /* PEB.ApiSetMap -> read-only Windows 10 Schema v6 API-set namespace */
extern "C" void *tt_fast_peb_lock_ptr(void);
extern "C" void tt_fast_peb_lock_acquire(void);
extern "C" void tt_fast_peb_lock_release(void);
extern "C" BOOLEAN tt_fast_peb_lock_try(void);
void tt_nls_codepage_sync(void);
extern int tt_debug;
extern "C" __attribute__((visibility("hidden"))) uint8_t tt_trace_syscalls;   /* TITANIA_TRACE_SYSCALLS=1 */
/* TITANIA_DEBUG=1 per-thread flight recorder (src/loader.cpp + src/syscall.cpp):
 * zero overhead when !tt_debug; lock-free async-signal-safe ring buffers dumped on fatal events. */
struct tt_diag_sc_rec { uint32_t seq, num; uintptr_t a0, a1, a2, ret, caller; };
const tt_diag_sc_rec *tt_diag_syscall_ring_peek(uint32_t *start, uint32_t *count);
const char *tt_syscall_name_by_num(uint32_t num);
WINAPI void tt_diag_note_fail_slow(const char *kind, const char *detail, uint32_t status, const void *caller) __attribute__((cold));
WINAPI void tt_diag_note_gpa_miss_slow(const char *mod_name, const char *sym_name, uint16_t ord, const void *tag, uint32_t err, const void *caller) __attribute__((cold));
static inline void tt_diag_note_fail(const char *kind, const char *detail, uint32_t status, const void *caller)
{
    if (__builtin_expect(!tt_debug, 1)) return;
    tt_diag_note_fail_slow(kind, detail, status, caller);
}
void tt_diag_dump_flight_recorder(const char *reason);
/* src/redist.cpp: COM classes of Microsoft redistributables (MSXML 4.0, XAudio2 2.0-2.7), see tt_redist_class there */
enum { REDIST_CLASS_QUERY = 0, REDIST_CLASS_MISSING = 1 };
int tt_redist_class(const char *lname, int op);
bool tt_redist_has_clsid(const void *guid16);
void tt_redist_key_missing(const char *path);   /* a registry key a program opened is not there (src/redist.cpp) */
extern bool tt_list_imports;   /* --imports: report unresolved imports and exit before running */
tt_thread *tt_thread_setup(void *stack_base, void *stack_limit);  /* alloc TEB and set GS for the calling host thread */
#ifdef __cplusplus
WINAPI tt_thread *tt_ensure_thread_slow(void) __attribute__((noinline, cold));
static inline __attribute__((always_inline)) tt_thread *tt_ensure_thread(void)
{
    return __builtin_expect(tt_thread_has_teb(), 1) ? tt_current() : tt_ensure_thread_slow();
}
#else
WINAPI tt_thread *tt_ensure_thread(void);
#endif
void tt_thread_list_add(tt_thread *t);
extern tt_thread *tt_threads;
extern pthread_rwlock_t tt_threads_lock;
void __attribute__((noreturn)) tt_exit_process(int code);
/* libc's siglongjmp, never the executable's own (syscall.cpp: that one is for host libraries; inside Titania's signal
 * handlers it would give up a resume slot still in use). Async-signal-safe. */
struct __jmp_buf_tag;
#ifdef __cplusplus
extern "C"
#endif
void __attribute__((noreturn)) tt_real_siglongjmp(struct __jmp_buf_tag *env, int val);

/* ---- objects / handles ---- */
enum tt_obj_type { TT_OBJ_FREE, TT_OBJ_FILE, TT_OBJ_EVENT, TT_OBJ_MUTEX, TT_OBJ_SEMAPHORE, TT_OBJ_THREAD,
                   TT_OBJ_FIND, TT_OBJ_MAPPING, TT_OBJ_PROCESS, TT_OBJ_TIMER, TT_OBJ_IOCP, TT_OBJ_KEY, TT_OBJ_SOCKET,
                   TT_OBJ_CUSTOM /* data + destroy callback: snapshots, power requests, ... */ };
struct tt_wait_entry;   /* a waiting thread's link on one object (sync.cpp) */
/* waitable state: in the object, or in a shared page (shobj.cpp) with the same layout */
struct tt_event_state { bool manual, signaled; };
struct tt_mutex_state { pid_t owner; DWORD recursion; bool abandoned; };
struct tt_sem_state { LONG count, max; };
/* waitable timers (sync.cpp): due in CLOCK_MONOTONIC ns (one clock for every process), period in ms; gen bumped by
 * every set and cancel, fires by every expiry (the setter's completion routine runs once per expiry) */
/* due: CLOCK_MONOTONIC ns (INT64_MAX: never); due_ft: an absolute timer's next expiry as a UTC FILETIME (0: a relative one),
 * due is re-converted from it when the wall clock is set (sync.cpp, tt_clock_watch) */
struct tt_timer_state { bool manual, signaled, armed; uint8_t pad_; uint32_t gen; int64_t due; int32_t period; uint32_t fires; int64_t due_ft; };
#define TT_IOCP_CLOSED_BIT          0x80000000u   /* in tt_object::u.iocp.queued: the port is closed and stays signaled (sync.cpp tests != 0, iocp.cpp masks it for the depth) */
#define TT_IOCP_SLOW_SHARED         1u            /* mirrored in tt_object::u.iocp.slow_flags (H46-RMW-04) */
#define TT_IOCP_SLOW_LIMITED        2u
#define TT_IOCP_SLOW_PSN_DIRTY      4u
#define TT_IOCP_SLOW_ANNOUNCED_UNIT 16u           /* bits 4..31: atomic count of announced packets (prevents concurrent clear races) */
typedef struct alignas(64) tt_object {
    /* CL 0: atomic refcount/handle-count pair, seqlock, and cold metadata (H46-RMW-01). */
    union {
        struct { int refs; int handles; };    /* handles: handle-table entries naming it (refs counts those too); 64-bit CAS pair for tt_object_handle_pin */
        uint64_t refs_handles;
    };
    uint32_t life_seq;                        /* seqlock: odd during object_destroy/recycle, even while live (sync.cpp zero-RMW fast paths); preserved across tt_object_new */
    bool name_released;                       /* the last handle closed: the name is gone though references remain (sync.cpp); tt_object_new zeroes from here */
    char *name;
    void *sd;                                 /* its security descriptor (security.cpp: DWORD length + self-relative), NULL: the defaults */
    struct tt_object *own_next, *own_prev;    /* mutexes: the owner thread's owned_mutexes list */
    /* CL 1: contended per-object lock and waiter queue (isolated from refs_handles and read-mostly state). */
    alignas(64) uint32_t lock;
    struct tt_wait_entry *wait_head, *wait_tail;   /* waiters, oldest first */
    /* CL 2: read-mostly / poll-hot type, shared/dirty flags, and inline payload u.* (sync/IOCP polls touch 1 line). */
    alignas(64) int type;
    uint32_t sock_ev_dirty;                   /* atomic count of WSAEventSelect sockets with deferred FD_READ/FD_OOB re-arm on this event */
    struct tt_shobj *sh;                      /* events, mutexes, semaphores shared with other processes (shobj.cpp) */
    union {
        struct { int fd; char *path; bool delete_on_close; bool is_dir; bool append; bool overlapped; bool unbuffered /* FILE_FLAG_NO_BUFFERING: sector-aligned, never completes at once */; struct tt_pipe *pipe; struct tt_sock *sock; struct tt_dirwatch *watch; struct tt_flocks *locks; struct tt_hidh *hid; struct tt_comm *comm; struct tt_xusbh *xusb;
                 struct tt_share *share; DWORD access; bool posix_delete; bool nsi; uint16_t lk_hint; uint16_t disk;
                 uint8_t link; /* TT_FILE_VIA_LINK, TT_FILE_LINK, TT_FILE_VIA_PLAIN (file.cpp create_file), 0 */
                 uint8_t waits; /* file.cpp: 0 not known yet, 1 transfers can wait (FIFO, terminal, device, socket), 2 they never do; | SyncIo::NO_NOWAIT */
                 uint8_t share_bits; /* share.cpp: packed (acc & 7) | ((deny & 7) << 3) */
                 uint8_t path_raw;   /* file.cpp: lazy canonical_prefix_path pending on tt_file_path_dup */
                 bool ksecdd;
                 uint8_t ftype;      /* file.cpp: cached GetFileType (1=disk, 2=char, 3=pipe; 0=unknown) */ } file;   /* pipe: named pipes (pipe.cpp); sock: Winsock state (ws2_32.cpp);
                 disk: 0x100 | N for \\.\PhysicalDriveN, 'A'..'Z' for the volume \\.\X: (diskdev.cpp);
                 share: CreateFile share mode and delete state (share.cpp); access: granted FILE_* rights (0: not opened by CreateFile); lk_hint: byte-range lock hint counter (file.cpp), 0 unknown */
        struct tt_event_state event;
        struct tt_mutex_state mutex;
        struct tt_sem_state sem;
        struct { struct tt_timer_state st;   /* waitable timers (sync.cpp); st: in the page for shared ones (tt_tms) */
                 int64_t ldue; bool listed; bool is_ir_timer; /* is_ir_timer: IRTimer / Timer2 object (distinct NT type) */
                 int64_t period_ns;              /* Timer2 exact 100ns period in ns (0: use st.period in ms) */
                 uint32_t apc_gen, fires_seen;   /* the completion routine belongs to that set (gen), last expiry it ran for */
                 void *apc, *apc_arg; tt_thread *apc_thread; struct tt_object *next; } timer;
        /* t: a thread of this process. NULL with proc set: the primary thread of a child CreateProcess started,
         * which runs in that process (spawn.cpp): proc is its process object (a reference), tid its id, exit_code
         * valid once ended */
        struct { tt_thread *t; struct tt_object *proc; DWORD tid, exit_code; bool ended, byid; uint16_t machine; int end_fd; uint32_t rsusp; void *rtoken; } thread;   /* rtoken: SetThreadToken on a child's primary thread (security.cpp); byid: any thread of another process by its id (machine: that process's) */
        struct { void *dir; char *dirpath; char *pattern; void *first; } find;
        struct { int fd; uint64_t size; DWORD prot; int hold, slot; bool held; void *rsec; } mapping;   /* held: a file-backed named section's name hold (hold, holder slot); rsec: a SEC_RESERVE section's commit state (kernel32_vm.cpp) */
        struct { int pidfd; pid_t pid, ppid; DWORD status; bool exited, peb_gave_up, setup_gave_up, reaping, host; uint8_t wow64; char *image; uint32_t reap_seq; struct tt_spawn_shared *shared; uint32_t job_id;
                 uint32_t ctrl_group; bool ctrl_console; struct tt_object *main_thread; struct tt_wpm_cache *wpm; } process;   /* spawn.cpp; ppid: the parent, taken while the process lived; wow64: 0 unknown, 1 64-bit, 2 32-bit; ctrl_*: our child's console process group, attached to our console;
                 * host: no Windows process (proclist.h TT_SCOPE_HOST): never ended, stopped, put into a job, read or written; image: its Windows path (UTF-8, also once it has ended; NULL unknown);
                 * main_thread: the primary thread's object while it waits for the process end to learn its exit code (the monitor's reference) */
        /* registry key (registry.cpp): its node and WOW64 view (32/64); cr: opened through HKEY_CLASSES_ROOT, node is
         * the HKCU\Software\Classes half and mnode the HKLM one; cr_user: opened on the user's half (else the HKLM one); the
         * other half may be NULL or deleted, looked for again when cr_gen is stale */
        struct { void *node; int view; void *mnode; uint32_t cr_gen; bool cr, cr_user, watched; uint8_t notify; char *pend; } key;   /* pend: an inherited/duplicated key's path, found on first use (registry.cpp);
                 * watched: change notifications were asked for, notify: which (bit 4: the subtree's too) */
        struct { void *data; void (*destroy)(void *); void (*last_close)(void *); int kind; } custom;
        struct { void *port; uint32_t queued; uint32_t slow_flags; uint32_t port_id_lo, port_id_hi; } iocp;   /* iocp.cpp; queued: packets waiting | TT_IOCP_CLOSED_BIT; slow_flags/port_id: zero-RMW fast path */
    } u;
    /* Trailing CL: completion-port binding and async I/O counters (isolated from wait-polled CL 2). */
    alignas(64) struct tt_object *port;
    ULONG_PTR port_key;
    uint8_t port_flags;                       /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (1), FILE_SKIP_SET_EVENT_ON_HANDLE (2), ports retired by FileReplaceCompletionInformation (TT_PORT_RETIRED, iocp.cpp) */
#define TT_PORT_RETIRED 4u
    uint32_t port_seq;                        /* seqlock (even=stable, odd=updating) for atomic (port, port_key) snapshots */
    uint32_t nt_busy;                         /* atomic count of pending event-less NT I/O requests on this file/socket (nt_io.cpp, sync.cpp) */
    uint32_t async_io_inflight;               /* atomic count of in-flight iocp/uring ops on this object (iocp.cpp, uring.cpp) */
} tt_object;
static_assert(offsetof(tt_object, refs) == 0 && offsetof(tt_object, handles) == 4 &&
              offsetof(tt_object, refs_handles) == 0 && sizeof(int) == 4 && alignof(tt_object) >= 64,
              "tt_object: 64-byte-aligned with (refs, handles) pair at +0");
static_assert(offsetof(tt_object, life_seq) < offsetof(tt_object, name_released) &&
              offsetof(tt_object, name_released) < offsetof(tt_object, name) &&
              offsetof(tt_object, lock) / 64 != offsetof(tt_object, refs_handles) / 64 &&
              offsetof(tt_object, type) / 64 != offsetof(tt_object, lock) / 64 &&
              offsetof(tt_object, u) / 64 == offsetof(tt_object, type) / 64 &&
              offsetof(tt_object, port) / 64 != offsetof(tt_object, type) / 64,
              "tt_object: cache-line isolation between refs/lock/state/async-io");

/* ---- kernel objects shared between processes (shobj.cpp) ----
 * The state of a shared event/mutex/semaphore/timer lives in a page (a memfd for inherited objects, a
 * file in the runtime directory for named ones) guarded by a process-shared robust mutex. State
 * changes bump a shared futex word; relay threads (one per 31 objects) wait on all of them
 * (futex_waitv) and wake the local waiters, so tt_wait works unchanged. */
/* one layout for the 64- and the 32-bit runtime (both map the same page): fixed-size fields only, no pthread
 * types or pointers (bug, topic 158: a pthread_mutex_t here is 40 bytes on x86-64 and 24 on i386, so a 64-bit
 * process's SetEvent never woke a 32-bit waiter); magic is the layout's version (shobj.cpp) */
struct tt_shared_page {
    uint32_t magic, type;                     /* TT_OBJ_EVENT / MUTEX / SEMAPHORE / TIMER */
    uint32_t seq;                             /* futex: bumped on every state change */
    uint32_t lock;                            /* futex: 0 or the owner's tid (| TT_PAGE_WAITERS), shobj.cpp */
    union { struct tt_event_state ev; struct tt_mutex_state mx; struct tt_sem_state sem; };
    uint32_t lock_pid;                        /* the lock owner's process (written right after it took the lock) */
    struct tt_timer_state tm;                 /* TT_OBJ_TIMER (after the others: their offsets stay those of TSB2) */
    int64_t tm_period_ns;                     /* Timer2 exact 100ns period in ns */
    uint32_t tm_is_ir_timer;                  /* non-zero: IRTimer / Timer2 object */
    uint32_t tm_pad;
};
static_assert(sizeof(struct tt_event_state) == 2 && sizeof(struct tt_mutex_state) == 12 && sizeof(struct tt_sem_state) == 8 &&
              sizeof(struct tt_timer_state) == 32 && offsetof(struct tt_timer_state, due) == 8 && offsetof(struct tt_timer_state, fires) == 20 &&
              offsetof(struct tt_timer_state, due_ft) == 24 &&
              offsetof(struct tt_shared_page, ev) == 16 && offsetof(struct tt_shared_page, lock_pid) == 28 &&
              offsetof(struct tt_shared_page, tm) == 32 && offsetof(struct tt_shared_page, tm_period_ns) == 64 &&
              offsetof(struct tt_shared_page, tm_is_ir_timer) == 72 && sizeof(struct tt_shared_page) == 80, "tt_shared_page: one layout on i386 and x86-64");
/* group/slot: its relay registration; die_ms: test hook (shobj.cpp) */
struct tt_shobj { struct tt_shared_page *p; int fd; char *path; uint64_t id; void *group; unsigned slot; int die_ms; };
static inline struct tt_event_state *tt_evs(tt_object *o) { return o->sh ? &o->sh->p->ev : &o->u.event; }
static inline struct tt_mutex_state *tt_mxs(tt_object *o) { return o->sh ? &o->sh->p->mx : &o->u.mutex; }
static inline struct tt_sem_state *tt_sms(tt_object *o) { return o->sh ? &o->sh->p->sem : &o->u.sem; }
static inline struct tt_timer_state *tt_tms(tt_object *o) { return o->sh ? &o->sh->p->tm : &o->u.timer.st; }
void tt_shobj_lock(tt_object *o);             /* no-op for process-local objects */
void tt_shobj_unlock(tt_object *o);
bool tt_shobj_trylock(tt_object *o);          /* shared objects only */
void tt_shobj_notify(tt_object *o);           /* bump the shared futex: other processes re-check */
void tt_timer_sync(tt_object *o);             /* a shared timer changed elsewhere or arrived here: schedule it (sync.cpp) */
void tt_timer_rundown(tt_thread *t);          /* t ended (NULL: the process exits): cancel the timers whose APC targets it */
bool tt_shobj_promote(tt_object *o);          /* under tt_obj_lock(o): move the state into a memfd page */
tt_object *tt_shobj_attach(int fd);           /* an inherited object: map its page */
void tt_shobj_destroy(tt_object *o);
void tt_shobj_unname(tt_object *o);     /* the last handle closed: the name hold goes (the page stays) */
/* named events/mutexes/semaphores: init holds the initial state; *existed tells ERROR_ALREADY_EXISTS */
tt_object *tt_shobj_named(int type, const char *name, const tt_object *init, bool create, bool *existed, DWORD *err);
/* a kernel32 object name in its canonical form, the key of every layer ("x": the session's namespace, "Global\\x":
 * the global one), or "alias\\name" in a private namespace this process opened (CreatePrivateNamespace) as the shared
 * name it stands for: malloc'd, NULL when name already is canonical; *err ERROR_PATH_NOT_FOUND for a subdirectory (an
 * unknown alias) or a session that does not exist. tt_pns_prefix: a namespace handle's object -> the prefix of its
 * objects' names (shobj.cpp) */
char *tt_pns_translate(const char *name, DWORD *err);
char *tt_pns_prefix(tt_object *o);
/* TITANIA_DEBUG=1 traces of named-object calls (sync.cpp); callers test tt_debug first. n: the name's WCHARs,
 * (size_t)-1 for NUL-terminated; oa: an OBJECT_ATTRIBUTES. TT_TRACE_NI on a traced export that others call: an
 * inlined copy would log Titania's call under the program's caller. */
void tt_trace_obj(const char *fn, const WCHAR *name, size_t n, DWORD access, HANDLE h, DWORD code, bool nt, bool create,
                  const void *caller) __attribute__((cold));
void tt_trace_objA(const char *fn, const char *name, DWORD access, HANDLE h, bool create, const void *caller) __attribute__((cold));
void tt_trace_obj_nt(const char *fn, const void *oa, DWORD access, const HANDLE *out, NTSTATUS st, bool create, const void *caller) __attribute__((cold));
const void *tt_sud_unwrap_caller(const void *ra);   /* syscall.cpp: raw SUD syscall caller -> guest resume PC */
#define TT_TRACE_NI __attribute__((noinline))
/* named sections (shobj.cpp "named sections"), pagefile- and file-backed. file_fd >= 0 (with create): a section of
 * that file (the caller's descriptor; the result's fd is the reachable copy of it, never the caller's); size/prot: the
 * new section's. Any section already of that name is opened instead (out->existed), with its creator's size and
 * protection. out->fd: the data to map; out->hold (file-backed only, else -1): our hold on the name, out->slot our
 * entry in its holder list. false + *err on failure. */
struct tt_named_sec { int fd, hold, slot; uint64_t size; DWORD prot; bool existed; };
bool tt_named_section_open(const char *name, int file_fd, uint64_t size, DWORD prot, bool create, tt_named_sec *out, DWORD *err);
/* a file-backed named section's last handle: give up its hold (name: unlink when we are the last holder; NULL for an
 * inherited one); the descriptor stays open until the object goes */
void tt_named_section_unhold(int hold, int slot, const char *name);
/* an inherited / duplicated file-backed named section: data fd + a hold of its own in one fd (a socket); the receiver
 * takes both back (its slot registered) */
int tt_named_section_bundle(int data_fd, int hold);
bool tt_named_section_unbundle(int sock, int *data_fd, int *hold, int *slot);
/* Waitable-object locking (sync.cpp). Every object has its own lock; there is no global lock.
 * A state change that may satisfy waiters is: tt_obj_lock(o); tt_shobj_lock(o); change the
 * state; tt_obj_wake_locked(o); tt_shobj_unlock(o); tt_shobj_notify(o) if shared; tt_obj_unlock(o).
 * tt_obj_wake_locked hands the object to waiting threads directly (exact Windows wake
 * semantics). All of this is plain futex code: native threads without a TEB may call it. */
WINAPI void tt_obj_lock(tt_object *o);
WINAPI void tt_obj_unlock(tt_object *o);
void tt_file_canonicalize_path(tt_object *o);
static inline char *tt_file_path_dup(tt_object *o)
{
    if (!o) return NULL;
    if (__builtin_expect(__atomic_load_n(&o->u.file.path_raw, __ATOMIC_ACQUIRE), 0))
        tt_file_canonicalize_path(o);
    tt_obj_lock(o);
    char *p = o->u.file.path ? strdup(o->u.file.path) : NULL;
    tt_obj_unlock(o);
    return p;
}
static inline void tt_file_path_set(tt_object *o, char *p)
{
    tt_obj_lock(o);
    __atomic_store_n(&o->u.file.path_raw, 0, __ATOMIC_RELEASE);
    char *old = o->u.file.path;
    if (old && p && !strcmp(old, p)) { tt_obj_unlock(o); free(p); return; }
    o->u.file.path = p;
    tt_obj_unlock(o);
    free(old);
}
void tt_obj_wake_locked(tt_object *o);
void tt_event_set(tt_object *o);              /* SetEvent: any thread, local or shared */
void tt_event_reset(tt_object *o);            /* ResetEvent: any thread */
extern uint32_t tt_steam_overlay_gen;         /* odd while __wine_steamclient_GameOverlayActivated is signaled, +1 per open/close (sync.cpp) */
void tt_apc_drop_free(ULONG_PTR p);                                             /* drop callback for malloc'd APC payloads */
static inline bool tt_apc_closed(const tt_thread *t) { return !t || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || __atomic_load_n(&t->apc_closed, __ATOMIC_ACQUIRE); }
bool tt_queue_apc(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg, void (*drop)(ULONG_PTR) = nullptr);   /* native threads too; false: out of memory or thread finished */
bool tt_queue_special_apc(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg, void (*drop)(ULONG_PTR) = nullptr);
void tt_apc_drain_free(tt_thread *t);
WINAPI void tt_alert_thread(tt_thread *t);                                             /* NtAlertResumeThread: user-mode alert */
WINAPI void tt_run_apcs(void);                                                         /* drain calling thread's queued user APCs without touching user_alerted */
/* No-suspend regions. SuspendThread (and TerminateThread, which stops its target first) does not stop a
 * thread while it holds one of Titania's own locks: a thread parked for good, or killed, inside the handle
 * table's, the thread list's, the memory table's or the loader's lock took the next thread that needed it
 * with it (a sampling profiler calls VirtualQuery while its target is stopped; a garbage collector closes
 * handles and allocates). Windows has the same rule for its kernel locks: a thread is suspended only on its
 * way back to user mode. A per-thread counter marks the region; the stop signal's handler leaves a thread in
 * a region alone and sets tt_suspend_pending, and the thread stops itself when the counter returns to 0.
 *
 * Every pthread mutex locked by code that includes this header is such a region (pthread_mutex_lock & co. are
 * redirected below), at the cost of an increment and a decrement of a thread-local when uncontended. Not
 * regions: recursive mutexes other than those named with tt_mutex_region() (they are recursive because
 * their holder calls out, often into the program: window procedures, media callbacks, the CRT's _lock), and
 * std::mutex. Around a call into the program made under a region lock (DllMain under the loader lock), use
 * tt::AppCall: there the thread can be stopped, lock held, as on Windows.
 *
 * A thread that waits for a region lock (a contended mutex) holds nothing of what it waits for: it is stopped
 * right there while it sleeps in the kernel (tt_ns_blocked), or, if it holds other region locks, counted as
 * stopped at once and left to stop itself when it comes out. So a suspender never waits for a lock it holds
 * itself. Condition variables are Titania's own (tt_cond_wait, on futexes; pthread_cond_* are redirected): the
 * wait releases its mutex through the wrapper, so an idle worker is outside every region.
 *
 * libc's own locks (malloc arenas, stdio, the dynamic linker) need no counting: the handler does not stop a
 * thread whose PC is inside libc unless it sleeps in a system call (process.cpp, suspend_handler). */
WINAPI int tt_mutex_lock_blocked(pthread_mutex_t *m);              /* process.cpp: the contended path */
int tt_cond_wait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *abs);   /* abs: CLOCK_REALTIME, NULL: no timeout */
int tt_cond_clockwait(pthread_cond_t *c, pthread_mutex_t *m, clockid_t clock, const struct timespec *abs);   /* abs on clock (REALTIME or MONOTONIC; a condattr clock is ignored: CLOCK_MONOTONIC deadlines go here) */
WINAPI void tt_cond_wake(pthread_cond_t *c, bool all);
WINAPI bool tt_mutex_region_named(const pthread_mutex_t *m);       /* a recursive mutex given to tt_mutex_region */
void tt_mutex_region(pthread_mutex_t *m);                          /* make a recursive mutex a region (before threads use it) */
/* (A recursive mutex is looked up in the table only if its bit in this filter is set: each lock and unlock of
 * any recursive mutex, the window and media paths, used to make an out-of-line call that scanned the table.) */
extern uint64_t tt_region_filter;
static inline __attribute__((always_inline)) unsigned tt_region_bit(const pthread_mutex_t *m) { return (unsigned)(((uintptr_t)m >> 5) ^ ((uintptr_t)m >> 11)) & 63; }
static inline __attribute__((always_inline)) bool tt_mutex_is_region(const pthread_mutex_t *m)
{
    if (__builtin_expect((m->__data.__kind & 127) != PTHREAD_MUTEX_RECURSIVE_NP, 1)) return true;
    return (tt_region_filter >> tt_region_bit(m) & 1) && tt_mutex_region_named(m);
}
/* (EOWNERDEAD, from a robust mutex whose owner died, means the lock is held: the region stays entered. Bug:
 * it was taken for "busy" and the mutex locked a second time, which waits for good: every later use of a
 * named object whose owner process was killed in the middle of a change hung.) */
static inline __attribute__((always_inline)) int tt_mutex_lock_ns(pthread_mutex_t *m)
{
    if (!tt_mutex_is_region(m)) return pthread_mutex_lock(m);
    tt_nosuspend_enter();
    int r = pthread_mutex_trylock(m);
    if (__builtin_expect(r == 0, 1) || r == EOWNERDEAD) return r;
    if (r == EBUSY) r = tt_mutex_lock_blocked(m);
    if (r && r != EOWNERDEAD) tt_nosuspend_leave();   /* not acquired (EDEADLK, EAGAIN, ENOTRECOVERABLE) */
    return r;
}
static inline __attribute__((always_inline)) int tt_mutex_trylock_ns(pthread_mutex_t *m)
{
    if (!tt_mutex_is_region(m)) return pthread_mutex_trylock(m);
    tt_nosuspend_enter();
    int r = pthread_mutex_trylock(m);
    if (r && r != EOWNERDEAD) tt_nosuspend_leave();
    return r;
}
static inline __attribute__((always_inline)) int tt_mutex_unlock_ns(pthread_mutex_t *m)
{
    bool region = tt_mutex_is_region(m);
    int r = pthread_mutex_unlock(m);
    if (region && !r) tt_nosuspend_leave();
    return r;
}
WINAPI void tt_mutex_lock_ms(pthread_mutex_t *m);
WINAPI void tt_mutex_unlock_ms(pthread_mutex_t *m);
/* the plain functions, for a lock the program itself holds across calls (LdrLockLoaderLock) */
static inline int tt_mutex_lock_plain(pthread_mutex_t *m) { return pthread_mutex_lock(m); }
static inline int tt_mutex_trylock_plain(pthread_mutex_t *m) { return pthread_mutex_trylock(m); }
static inline int tt_mutex_unlock_plain(pthread_mutex_t *m) { return pthread_mutex_unlock(m); }
/* SEH-unwind drop callback: dispatch_exception zeroes tt_nosuspend before phase-2 unwind, so only leave if > 0. */
static inline __attribute__((always_inline)) int tt_mutex_unlock_unwind(pthread_mutex_t *m)
{
    bool region = tt_mutex_is_region(m);
    int r = tt_mutex_unlock_plain(m);
    if (region && !r && tt_nosuspend > 0) tt_nosuspend_leave();
    return r;
}
#define pthread_mutex_lock(m) tt_mutex_lock_ns(m)
#define pthread_mutex_trylock(m) tt_mutex_trylock_ns(m)
#define pthread_mutex_unlock(m) tt_mutex_unlock_ns(m)
#define pthread_cond_wait(c, m) tt_cond_wait(c, m, NULL)
#define pthread_cond_timedwait(c, m, t) tt_cond_wait(c, m, t)
#define pthread_cond_clockwait(c, m, k, t) tt_cond_clockwait(c, m, k, t)
static inline __attribute__((always_inline)) int tt_cond_signal_ns(pthread_cond_t *c) { tt_cond_wake(c, false); return 0; }
static inline __attribute__((always_inline)) int tt_cond_broadcast_ns(pthread_cond_t *c) { tt_cond_wake(c, true); return 0; }
#define pthread_cond_signal(c) tt_cond_signal_ns(c)
#define pthread_cond_broadcast(c) tt_cond_broadcast_ns(c)
/* Suspend-safe pthread_once (cxa_guard.cpp): fast-path acquire load (state 2 = done), slow-path runs fn under
 * tt_nosuspend and parks waiters in futex_wait with nested tt_nosuspend + tt_ns_blocked. */
WINAPI int tt_pthread_once_slow(pthread_once_t *o, void (*fn)(void)) __attribute__((noinline, cold));
static inline __attribute__((always_inline)) int tt_pthread_once_ns(pthread_once_t *o, void (*fn)(void))
{
    if (__builtin_expect(__atomic_load_n(o, __ATOMIC_ACQUIRE) == 2, 1)) return 0;
    return tt_pthread_once_slow(o, fn);
}
#ifdef pthread_once
#undef pthread_once
#endif
#define pthread_once(...) tt_pthread_once_ns(__VA_ARGS__)
/* Fork-safe cached process ID (cxa_guard.cpp): inline atomic load, WINAPI cold slow path (zero XMM spills). */
extern __attribute__((visibility("hidden"))) DWORD tt_self_pid_cache;
WINAPI __attribute__((noinline, cold)) DWORD tt_self_pid_slow(void);
static inline DWORD tt_self_pid(void)
{
    DWORD p = __atomic_load_n(&tt_self_pid_cache, __ATOMIC_RELAXED);
    return __builtin_expect(p != 0, 1) ? p : tt_self_pid_slow();
}
/* Calls that run other code under libc's locks are regions: a thread start (libc's stack cache and TLS locks:
 * the new thread's setup), dlopen/dlclose (constructors and destructors of the library run under the dynamic
 * linker's lock, outside libc, where the stop signal would otherwise take the thread). */
static inline int tt_pthread_create_ns(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg)
{
    tt_nosuspend_enter();
    int r = pthread_create(t, a, fn, arg);
    tt_nosuspend_leave();
    return r;
}
#define pthread_create(...) tt_pthread_create_ns(__VA_ARGS__)
static inline void *tt_dlopen_ns(const char *file, int mode) { tt_nosuspend_enter(); void *h = dlopen(file, mode); tt_nosuspend_leave(); return h; }
static inline int tt_dlclose_ns(void *h) { tt_nosuspend_enter(); int r = dlclose(h); tt_nosuspend_leave(); return r; }
#define dlopen(f, m) tt_dlopen_ns(f, m)
#define dlclose(h) tt_dlclose_ns(h)
/* sockets (ws2_32.cpp): SOCKET values are handles of TT_OBJ_FILE objects with u.file.sock set */
void tt_sock_destroy(tt_object *o);
void tt_sock_ev_flush(tt_object *ev);         /* ws2_32.cpp: flush deferred WSAEventSelect re-arm before waiting/querying ev */
void tt_sock_thread_gone(tt_thread *t);   /* TerminateThread/ExitThread: drop its Winsock pins and waits */
void tt_sock_unwound(tt_thread *t, uintptr_t sp);   /* an unwind/longjmp to the frame at sp: Winsock calls below it are gone */
/* A lock held while the runtime touches program memory or calls the program (the CRT's stream locks). A fault or longjmp
 * that leaves its frame skips the destructor; seh.cpp/seh32.cpp then run drop, as a __finally does on Windows. */
static constexpr uint64_t TT_UNWIND_REGION = 1ULL << 63;   /* bit 63 of tt_unwind_lock::seq: entry holds a tt_nosuspend region */
struct tt_unwind_lock { uintptr_t frame; void *obj; void (*drop)(void *obj); uint64_t seq; };   /* frame: of the function that holds the lock; bit 0: tt::CallEntry (util/unwind_lock.h) */
/* The entries are the thread's own memory: after a jump nobody reports (a C++ throw of mingw's SJLJ kind out of an
 * invalid-parameter handler) an entry outlives its frame. obj therefore is nothing on the stack and is never freed.
 * shortcut: locks nested deeper than the array stay held after a jump (and say so once), more entries when a program nests so deep. */
struct tt_unwind_list { unsigned n; tt_unwind_lock e[32]; };
WINAPI void tt_unwind_list_full(void) __attribute__((noinline, cold));   /* process_suspend.cpp */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_unwind_list tt_unwind_locks;   /* msvcrt_io.cpp; outermost first */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uint64_t tt_unwind_seq;   /* seh_host_unwind.cpp; monotonic push order across tt_unwind_locks and tt_undos */
class tt_unwind_entry {
protected:
    unsigned at;
public:
    __attribute__((always_inline)) tt_unwind_entry(void *obj, void (*drop)(void *), bool region = false) : at(tt_unwind_locks.n)
    {
        if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
            tt_unwind_locks.e[at] = { (uintptr_t)__builtin_frame_address(0), obj, drop, ++tt_unwind_seq | (region ? TT_UNWIND_REGION : 0ULL) };
            tt_unwind_locks.n = at + 1;
        } else tt_unwind_list_full();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the entry is there before the next load can fault */
    }
    __attribute__((always_inline)) void set_region(bool on)
    {
        if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (on) tt_unwind_locks.e[at].seq |= TT_UNWIND_REGION;
            else tt_unwind_locks.e[at].seq &= ~TT_UNWIND_REGION;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    __attribute__((always_inline)) ~tt_unwind_entry()
    {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
    }
    tt_unwind_entry(const tt_unwind_entry &) = delete;
    tt_unwind_entry &operator=(const tt_unwind_entry &) = delete;
};
int tt_sock_file_io(tt_object *o, void *buf, DWORD n, DWORD *done, void *ov, bool write, void *cb = nullptr);   /* ReadFile/WriteFile/Ex: 1 ok, 0 failed, -1 pending */
/* CancelIo(Ex): true if an operation was cancelled; only: just those that thread issued (CancelIo) */
bool tt_sock_cancel(tt_object *o, void *ov, tt_thread *only = nullptr);

/* per-handle flags: HANDLE_FLAG_INHERIT (1), HANDLE_FLAG_PROTECT_FROM_CLOSE (2) */
void tt_handle_set_flags(HANDLE h, uint8_t mask, uint8_t value);
uint8_t tt_handle_flags(HANDLE h);
bool tt_sa_inherit(const void *sa);           /* SECURITY_ATTRIBUTES.bInheritHandle */
HANDLE tt_handle_alloc_sa(tt_object *o, const void *sa);   /* alloc + inherit flag from sa */
bool tt_handle_install(HANDLE h, tt_object *o, uint8_t flags);   /* child: an inherited handle at its value */
int tt_handle_enum(HANDLE *out, int max, bool inheritable_only);
void tt_handle_set_access(HANDLE h, DWORD access);   /* granted access of a section handle (0: unrestricted) */
/* DOS device names in a Win32 path ("NUL", "C:\\dir\\nul", "COM1:", "CONIN$"; Windows 11 rules, rtl_path.cpp) */
#define TT_PATH_DEVICE 1
#define TT_PATH_DEVICE_NODIR 2                 /* a device name in a directory that does not exist */
int tt_path_device(const char *win_path, char dev[8]);
/* process handles: the granted rights with TT_PROCESS_ACCESS_TRACKED (0: unrestricted, e.g. CreateProcess's handle) */
#define TT_PROCESS_ACCESS_TRACKED 0x08000000u
/* non-process/thread handles: tracked-rights sentinel (distinguishes granted==0 from legacy 0==unrestricted) */
#define TT_ACCESS_TRACKED 0x00800000u
DWORD tt_process_rights(DWORD access);       /* a requested mask with the generic rights mapped (spawn.cpp) */
DWORD tt_thread_rights(DWORD access);        /* thread equivalent (kernel32_ext.cpp) */
/* the process type's generic mapping (Windows' PsProcessType; Wine server/process.c): TERMINATE is GenericExecute only */
#define TT_PROCESS_GENERIC_READ 0x00020410u      /* READ_CONTROL, VM_READ, QUERY_INFORMATION */
#define TT_PROCESS_GENERIC_WRITE 0x00020BEAu     /* READ_CONTROL, CREATE_THREAD, VM_OPERATION, VM_WRITE, DUP_HANDLE,
                                                    CREATE_PROCESS, SET_QUOTA, SET_INFORMATION, SUSPEND_RESUME */
#define TT_PROCESS_GENERIC_EXECUTE 0x00121001u   /* SYNCHRONIZE, READ_CONTROL, QUERY_LIMITED_INFORMATION, TERMINATE */
/* mandatory integrity (SeAccessCheck): the rights a label above the caller's level takes away under its policy
 * (1 NO_WRITE_UP, 2 NO_READ_UP, 4 NO_EXECUTE_UP): the mapping's generic rights plus standard write/SACL rights
 * (DELETE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY) under NO_WRITE_UP; READ_CONTROL and SYNCHRONIZE stay */
static inline DWORD tt_mic_denied(DWORD policy, DWORD gread, DWORD gwrite, DWORD gexec)
{
    DWORD no = (policy & 1 ? (gwrite | 0x010D0000u) : 0) | (policy & 2 ? gread : 0) | (policy & 4 ? gexec : 0);
    return no & ~(DWORD)(0x00020000 | 0x00100000);
}
/* The low two bits of a handle value are tag bits the program may set: h, h|1, h|2, h|3 name one handle.
 * Code that keys its own tables by handle value uses this (pseudo handles, negative, have no tags). */
static inline HANDLE tt_handle_untag(HANDLE h) { return (intptr_t)h < 0 ? h : (HANDLE)((uintptr_t)h & ~(uintptr_t)3); }
void tt_dirwatch_destroy(tt_object *o);           /* dirwatch.cpp: ReadDirectoryChangesW state */
bool tt_dirwatch_cancel(tt_object *o, void *ov, tt_thread *only = nullptr);
void tt_dirwatch_event_last_close(tt_object *o);   /* sync.cpp: last handle to a change-notification event */
void tt_named_register(tt_object *o);           /* sync.cpp: index a named object for lookups by name */
tt_object *tt_named_lookup(const char *name);  /* sync.cpp: this process's object of that name (+ a reference) or NULL */
/* sync.cpp: atomic create-or-open: indexes o (named) and returns NULL, or, when a live object of that name
 * exists, leaves o unindexed and returns that object (+ a reference) */
tt_object *tt_named_insert(tt_object *o);
DWORD tt_file_access(DWORD access);              /* generic rights -> FILE_* rights */
DWORD tt_section_access(DWORD access);           /* generic rights -> SECTION_* rights */

HANDLE tt_handle_alloc(tt_object *o);
HANDLE tt_handle_alloc_access(tt_object *o, DWORD access);   /* with its granted rights (util/handle_rights.h) */
/* security.cpp: SECURITY_ATTRIBUTES descriptors of creation calls (tt_sa_check before anything is made) */
DWORD tt_sa_check(const void *sa);
void tt_object_created(tt_object *o, const void *sa);
void tt_file_created(HANDLE h, const void *sa);
void tt_dir_created(const char *unix_path, const void *sa);
void tt_key_created(HANDLE k, const void *sa);
WINAPI tt_object *tt_handle_get(HANDLE h, int type);   /* type 0 = any; adds a reference */
WINAPI void tt_object_release(tt_object *o);
bool tt_object_try_ref(tt_object *o);   /* false: already being destroyed */
bool tt_object_handle_pin(tt_object *o);   /* internal handle-count pin without allocating a guest handle slot */
WINAPI void tt_object_handle_unpin(tt_object *o);
WINAPI tt_object *tt_object_new(int type);
bool tt_handle_close(HANDLE h);
WINAPI bool tt_handle_close_if(HANDLE h, tt_object *expect);   /* only while h still refers to expect */
WINAPI bool tt_handle_close_if_ms(HANDLE h, tt_object *expect);
NTSTATUS tt_handle_close_if_nt(HANDLE h, tt_object *expect);   /* 0, STATUS_HANDLE_NOT_CLOSABLE, or STATUS_INVALID_HANDLE */
bool tt_duplicate_handle_internal(HANDLE sp, HANDLE src, HANDLE tp, HANDLE *dst, DWORD access, BOOL inherit, DWORD opts);
NTSTATUS tt_dup_error_status(DWORD err);   /* the NTSTATUS of the failure tt_duplicate_handle_internal just set */
/* the last handle of a file, pipe, socket or device was closed (iocp.cpp): its pending I/O is
 * cancelled (STATUS_CANCELLED to the event, APC and port), as Windows' IRP_MJ_CLEANUP does */
void tt_io_last_close(tt_object *o);
/* the last handle of a completion port was closed: waiting threads return ERROR_ABANDONED_WAIT_0 */
void tt_iocp_last_close(tt_object *port);
/* WaitCompletionPacket (sync.cpp + iocp.cpp) & Timer2/IRTimer (sync.cpp + ntdll_obj.cpp) */
#define TT_WCP_KIND 0x57435031 /* 'WCP1' */
bool tt_iocp_post_wcp(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, uint64_t wcp_tag);
int tt_iocp_wcp_queue_op(tt_object *o, uint64_t wcp_tag, bool remove);
tt_object *tt_wcp_object_new(void);
void tt_wcp_set_last_close_cb(tt_object *o, bool (*cb)(tt_object *));
DWORD tt_wcp_rights(DWORD access);
NTSTATUS tt_wcp_associate(tt_object *wcp_obj, tt_object *iocp_obj, tt_object *target_obj, ULONG_PTR key, void *apc, NTSTATUS status, ULONG_PTR info, bool *already_signaled);
NTSTATUS tt_wcp_cancel(tt_object *wcp_obj, bool remove_signaled);
HANDLE tt_timer2_create(void *sa, bool manual, LPCWSTR name, DWORD access);
void tt_timer2_set(tt_object *o, int64_t due, int64_t period_100ns);
WINAPI bool tt_timer_cancel(tt_object *o);
void tt_timer2_cancel(tt_object *o);
WINAPI HANDLE tt_std_handle(int fd);
DWORD tt_wait(DWORD count, const HANDLE *handles, bool wait_all, DWORD timeout_ms, bool alertable);
DWORD tt_wait_ex(DWORD count, const HANDLE *handles, bool wait_all, DWORD timeout_ms, bool alertable, bool (*extra)(void));
DWORD tt_wait_single(HANDLE h, DWORD timeout_ms, bool alertable);   /* NtWaitForSingleObject: pseudo handles too */
WINAPI NTSTATUS tt_wait_single_nt(HANDLE h, bool alertable, const LONGLONG *timeout);
WINAPI NTSTATUS tt_wait_multi_nt(DWORD count, const HANDLE *handles, bool wait_all, bool alertable, const LONGLONG *timeout);
WINAPI void tt_thread_wake(tt_thread *t);
WINAPI void tt_thread_wake_msg(tt_thread *t);
WINAPI int tt_wait_spin_budget(void);   /* pause iterations a waiter spins before it sleeps (TITANIA_WAIT_SPIN_US) */
void tt_thread_finished(tt_thread *t);
DWORD tt_thread_id(tt_thread *t);   /* its Windows thread ID (waits for a just-created thread to start) */
bool tt_thread_terminated_at_exit(tt_thread *t, DWORD code);   /* ExitProcess/TerminateThread stopped it; true if teardown deferred */

/* ---- child processes (spawn.cpp) ----
 * CreateProcess starts another titania. Parent and child share one page (a memfd at fd 3 in the
 * child, named by TITANIA_SPAWN_FD): the exact command line and environment block go down, the
 * full 32-bit exit code comes back (a Linux exit status keeps 8 bits), and CREATE_SUSPENDED
 * holds the child until ResumeThread. */
struct tt_spawn_shared {
    uint32_t magic, size;
    uint32_t exit_code, exited;      /* written by the child (or TerminateProcess) */
    uint32_t suspended;              /* futex: the child waits while nonzero */
    uint32_t cmdline_off, cmdline_chars, env_off, env_chars;   /* UTF-16 at byte offsets; env: NUL-separated, NUL-terminated */
    uint32_t inherit_off, inherit_count;      /* tt_inherit_entry[]: handles the child gets at the same values */
    uint32_t flags;                           /* TT_SPAWN_ELEVATED */
    uint32_t reserved2_off, reserved2_size;   /* STARTUPINFO.lpReserved2: the C runtime's inherited descriptor table */
    uint32_t ctrl_group;                      /* console process group (GenerateConsoleCtrlEvent); 0: the child's own id */
    uint32_t parent_pid;                      /* the creator: the one process whose thread calls the child's broker takes */
    /* the child's primary thread, with TT_SPAWN_MAIN_THREAD (same layout in both runtimes: 32-bit fields, then 8-aligned) */
    uint32_t main_tid;                        /* futex: its thread id, published as it starts (CreateProcess waits for it) */
    uint32_t main_state;                      /* futex: TT_MAIN_* */
    uint32_t main_exit_code;                  /* valid at TT_MAIN_ENDED */
    int32_t main_end_fd;                      /* the child's end of a pipe it writes to (and closes) when the thread ends */
    uint32_t ctx_machine, ctx_dirty;          /* ctx: 0x8664 or 0x14C CONTEXT; dirty: the parent changed it (SetThreadContext) */
    uint64_t main_teb;
    uint8_t ctx[1280];                        /* its initial CONTEXT while it waits for ResumeThread (TT_MAIN_READY) */
    uint64_t main_peb;                        /* with TT_SPAWN_HAS_PEB: its PEB, published once the image is mapped (ImageBaseAddress, ProcessParameters set) */
    uint32_t main_seq;                        /* futex: bumped after main_peb is stored */
    /* with TT_SPAWN_HAS_TOKEN (security.cpp's token blobs): token_size nonzero: the child's primary token (CreateProcessAsUser,
     * or the restricted token of its creator); imp_*: primary thread's impersonation token written by the parent with
     * SetThreadToken before the first ResumeThread (when imp_off >= size, stored dynamically in the spawn memfd tail; imp_size stored last) */
    uint32_t token_off, token_size;
    uint32_t imp_off, imp_cap, imp_size;
    uint32_t std_inherit[3];                  /* with TT_SPAWN_HAS_STD: the inherited handles that are the child's std handles (0: none) */
    uint32_t attr_ppid;                       /* with TT_SPAWN_PARENT_ATTR: PROC_THREAD_ATTRIBUTE_PARENT_PROCESS's process, the parent it reports */
    /* with TT_SPAWN_MAIN_THREAD: APCs the parent queued to the primary thread before it started (early-bird), run after the DLL
     * initialisation: apc_n entries { routine, arg1, arg2, arg3 } (bit i of apc_user: QueueUserAPC's, one argument);
     * TT_SPAWN_APC_TAKEN in apc_n once the thread started and took them */
    uint32_t apc_n, apc_user;
    uint64_t apc[8][4];
    /* the jobs this process is in, outer -> inner, as (holder process, the job's id there): written by our creator as it
     * assigns us (or the job holder's broker), read by our CreateProcess, which asks each holder (HB_JOB) */
    uint32_t job_n, job_owner[4], job_id[4];
    uint32_t finalizing;                      /* set right before _exit(code) so pipe-EOF -> GetExitCodeProcess waits for exit_notify */
    /* with TT_SPAWN_HAS_SDS: initial self-relative security descriptors from lpProcessAttributes / lpThreadAttributes */
    uint32_t proc_sd_off, proc_sd_size;
    uint32_t thr_sd_off, thr_sd_size;
};
#define TT_SPAWN_APC_TAKEN 0x80000000u
static_assert(offsetof(struct tt_spawn_shared, main_teb) == 88 && offsetof(struct tt_spawn_shared, ctx) == 96 &&
              offsetof(struct tt_spawn_shared, main_peb) == 1376 && offsetof(struct tt_spawn_shared, main_seq) == 1384 &&
              offsetof(struct tt_spawn_shared, imp_size) == 1404 && offsetof(struct tt_spawn_shared, apc) == 1432 &&
              offsetof(struct tt_spawn_shared, proc_sd_off) == 1728 && sizeof(struct tt_spawn_shared) == 1744,
              "tt_spawn_shared: one layout for both runtimes");
#define TT_WL_TOKEN_MAX 512                   /* longest xdg_activation token taken from or handed to a launcher (wayland_surface.cpp) */
void *tt_wl_child_token_begin(void);   /* CreateProcess, as it starts: ask for a focus token for the child (NULL: not asked) */
bool tt_wl_child_token_end(void *h, char *buf, size_t cap);   /* collect it (or the unused launcher token); buf NULL: give up; false: none */
#define TT_MAIN_STARTING 0                    /* not at the start wait yet */
#define TT_MAIN_READY 1                       /* waiting for the first ResumeThread, ctx valid */
#define TT_MAIN_RUNNING 2
#define TT_MAIN_ENDED 3                       /* ended by itself or by TerminateThread; the process may live on */
#define TT_SPAWN_MAIN_THREAD 4                /* the parent made the main_* fields and the end pipe */
#define TT_SPAWN_HAS_PEB 8                    /* the parent's page has main_peb and main_seq (a runtime that knows them) */
#define TT_SPAWN_HAS_TOKEN 16                 /* the parent's page has token_* and imp_* */
#define TT_SPAWN_DEBUG 32                     /* created with DEBUG_PROCESS / DEBUG_ONLY_THIS_PROCESS: waits for its debugger's port */
#define TT_SPAWN_DEBUG_ONLY_THIS 64           /* DEBUG_ONLY_THIS_PROCESS: its own children are not debugged with it */
#define TT_SPAWN_SESSION0 128                 /* a session-0 parent's child without CreateProcessAsUser's token: session 0 too */
#define TT_SPAWN_NO_CONSOLE 256               /* DETACHED_PROCESS: a console program starts without a console */
#define TT_SPAWN_HAS_STD 512                  /* the parent's page has std_inherit */
#define TT_SPAWN_PARENT_ATTR 1024             /* attr_ppid is the reported parent (InheritedFromUniqueProcessId), not the creator */
#define TT_SPAWN_STD_EXPLICIT 2048            /* std_inherit[] was explicitly set by STARTF_USESTDHANDLES */
#define TT_SPAWN_EXT_SUSPENDED 4096           /* primary thread was suspended externally (OpenThread/DebugActiveProcess) */
#define TT_SPAWN_NO_DEBUG_INHERIT_LIVE 8192   /* NoDebugInherit set at runtime (DebugActiveProcess) and preserved past exit */
#define TT_SPAWN_HAS_SDS 16384                /* the parent's page has proc_sd_* and thr_sd_* */
/* access tokens across CreateProcess (security.cpp): the blob of the token a child starts with (CreateProcessAsUser's,
 * else ours when it is restricted; 0: the default token), and the child's side */
uint32_t tt_spawn_token_blob(uint8_t *buf, uint32_t cap);
void tt_token_adopt(const uint8_t *blob, uint32_t size, bool impersonation);
void tt_token_release(void *token);
/* virtual memory without a TEB (kernel32.cpp; *err / the result: a Win32 error), and the same in another Titania
 * process through its handle broker (hbroker.cpp) */
void *tt_virtual_alloc(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err);
void *tt_virtual_alloc_placed(SIZE_T size, DWORD type, DWORD prot, uintptr_t lo, uintptr_t hi, size_t align);
DWORD tt_virtual_protect(void *addr, SIZE_T size, DWORD prot, DWORD *old);
NTSTATUS tt_virtual_protect_nt(void *addr, SIZE_T size, DWORD prot, DWORD *old);
DWORD tt_protect_nt_to_win(NTSTATUS st);
NTSTATUS tt_virtual_free(void *addr, SIZE_T size, DWORD type, void **out_base = nullptr, SIZE_T *out_size = nullptr);
SIZE_T tt_virtual_query(const void *addr, void *mbi, SIZE_T len, DWORD *err);
void tt_vm_hide_range(const void *base, size_t size);
void tt_vm_unhide_range(const void *base, size_t size);
HANDLE tt_thread_create_internal(SIZE_T stack, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid, DWORD *err);
HANDLE tt_thread_create_ex(SIZE_T commit, SIZE_T reserve, ULONG zero_bits, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid, DWORD *err, NTSTATUS *nt_err = nullptr);
void tt_crt_close_own(tt_thread *t);
void tt_crt_thread_module_release(tt_thread *t);   /* misc.cpp: a _beginthread[ex] thread ends */
/* MEMORY_BASIC_INFORMATION of either runtime (a 64-bit process answers a 32-bit one and the other way round) */
struct tt_vm_mbi { uint64_t base, alloc_base, size; uint32_t alloc_prot, state, protect, type; };
/* MEMORY_REGION_INFORMATION of either runtime (32/64-bit cross-arch safe layout) */
struct tt_vm_region { uint64_t alloc_base, region_size, commit_size; uint32_t alloc_prot, region_type; };
enum { TT_VM_ALLOC = 1, TT_VM_FREE = 2, TT_VM_PROTECT = 3, TT_VM_QUERY = 4, TT_VM_HCOUNT = 5, TT_VM_IL = 6, TT_VM_GEN = 7, TT_VM_PINFO = 8, TT_VM_MAPPED_NAME = 9, TT_VM_REGION = 10, TT_VM_CREATE_THREAD = 11, TT_VM_MAP_VIEW = 12, TT_VM_UNMAP_VIEW = 13 };   /* IL: the process's integrity RID in *out */
#ifdef __cplusplus
/* TEB-free local mapped filename lookup (NT path, e.g. \Device\HarddiskVolume1\...): 0 or NTSTATUS */
NTSTATUS tt_local_mapped_filename(const void *addr, std::u16string *out);
/* Remote NtQueryVirtualMemory(MemoryMappedFilenameInformation / MemoryRegionInformation) via handle broker */
NTSTATUS tt_hbroker_vm_mapped_name(pid_t pid, uint64_t addr, std::string *out_utf8);
NTSTATUS tt_hbroker_vm_region(pid_t pid, uint64_t addr, struct tt_vm_region *out_region);
NTSTATUS tt_hbroker_vm_map_view(pid_t pid, int fd, uint64_t sec_size, DWORD sec_prot, uint64_t offset,
                                uint64_t *base, uint64_t *size, uint64_t commit, uint64_t hi,
                                DWORD alloc_type, DWORD view_prot, DWORD access);
NTSTATUS tt_hbroker_vm_unmap_view(pid_t pid, uint64_t addr);
void *tt_map_view_raw(int fd, uint64_t sec_size, DWORD sec_prot, void *rsec, tt_object *sec_obj,
                      DWORD access, uint64_t off, SIZE_T n, void *addr, uintptr_t hi_limit, DWORD *err_out);
bool tt_unmap_view_local(const void *p, bool exact_base);
#endif
/* another process's settings (PINFO): sets (set) or reads its value of a process information class in process pid; d: the
 * value, 24 bytes in and out (tt_process_info_serve, ntdll.cpp, has the layouts). The caller checked its handle's rights,
 * the value and its privileges. Returns the target's NTSTATUS, or STATUS_ACCESS_DENIED with *reached false when the
 * process did not answer (gone, not Titania, stopped, of a higher integrity level), at once for a pid with no broker
 * socket, after 200 ms for a stopped one (review 248 H1) */
LONG tt_hbroker_pinfo(pid_t pid, bool set, int cls, uint8_t d[24], bool *reached);
/* the target's side (its broker's thread: no TEB); il: the sender's integrity RID as the broker has it (~0u: this
 * process's own call, its rights checked) */
LONG tt_process_info_serve(bool set, int cls, uint8_t d[24], DWORD il);
int tt_vm_gen_fd(void);   /* kernel32.cpp: this process's VM generation page (a memfd, uint64 at 0), -1: none */
/* process pid's VM generation page (TT_VM_GEN), mapped read-only, NULL: no answer (kernel32_ext.cpp's WPM cache) */
const uint64_t *tt_hbroker_vm_gen(pid_t pid);
extern __thread bool tt_hb_vm_noanswer;   /* the last tt_hbroker_vm got no answer from the process (gone, not Titania, stopped) */
/* op in process pid: 0 or the Win32 error. hi: ALLOC's highest address (0: any; a 32-bit caller gets memory below
 * 4 GiB); out: ALLOC's address, PROTECT's old protection, HCOUNT's count */
DWORD tt_hbroker_vm(pid_t pid, int op, uint64_t addr, uint64_t size, DWORD type, DWORD prot, uint64_t hi, uint64_t *out, struct tt_vm_mbi *mbi, NTSTATUS *ntst_out = nullptr, uint64_t *out_size = nullptr);
/* the process a memory call names (kernel32.cpp): 0 and *pid (0: this process), or the Win32 error (not a process
 * handle, `need` not granted) */
DWORD tt_vm_target(HANDLE process, DWORD need, pid_t *pid);
NTSTATUS tt_vm_target_nt(HANDLE process, DWORD need, pid_t *pid);
WINAPI bool tt_process_is_self(const tt_object *o);   /* spawn.cpp: a process object of this process (not of an ended one that had our pid) */
/* writes process memory (kernel32_ext.cpp): 0 or the Win32 error; unprotect: WriteProcessMemory's PAGE_EXECUTE(_READ)
 * handling, else NtWriteVirtualMemory's */
DWORD tt_vm_write(HANDLE process, void *addr, const void *buf, SIZE_T n, SIZE_T *done, bool unprotect);
bool tt_proc_stopped(pid_t pid);   /* kernel32_ext.cpp: stopped as a whole (NtSuspendProcess) */
NTSTATUS tt_vm_status(DWORD err, int op);   /* a memory call's Win32 error as the Nt call's status (kernel32.cpp) */
bool tt_vm_mbi_native(const struct tt_vm_mbi &v, void *mbi);   /* as our MEMORY_BASIC_INFORMATION: false beyond our reach */
DWORD tt_process_il(void);                    /* the integrity RID of this process's token (security.cpp) */
DWORD tt_caller_il(void);                     /* ... of the caller's effective token (the thread's when impersonating) */
bool tt_spawn_child_il(pid_t pid, DWORD *il);  /* spawn.cpp: the level a child of ours was started with */
void tt_spawn_wait_setup(HANDLE process);     /* spawn.cpp: a new child's address space is set up (no-op for others) */
void tt_spawn_sync_obj(tt_object *o);         /* spawn.cpp: sync exited flag when pidfd is already readable */
#define TT_SPAWN_ELEVATED 1
#define TT_SPAWN_CTRL_C_OFF 2                 /* Ctrl+C starts ignored (SetConsoleCtrlHandler(NULL, TRUE), CREATE_NEW_PROCESS_GROUP) */
DWORD tt_console_ctrl_group(void);            /* this process' console process group id (spawn.cpp) */
/* GenerateConsoleCtrlEvent's reach into our children: signals (pidfd, never a bare pid) every live child on our
 * console in `group` (0: all of them); returns how many children are in that group (spawn.cpp) */
int tt_spawn_ctrl_signal(DWORD group, int sig);
bool tt_ctrl_c_ignored(void);                 /* SetConsoleCtrlHandler(NULL, TRUE) state (kernel32_more.cpp) */
void tt_ctrl_c_set_ignored(bool on);
extern int tt_exit_signal;                    /* tt_exit_process ends with this signal (default action) after the cleanup */
#define TT_CTRL_SIGVAL 0x54744374             /* si_value of a GenerateConsoleCtrlEvent signal ('TtCt') */
/* the first end of a child (its own exit, TerminateProcess, a job) publishes the exit code; later ones
 * leave it (exited: 0 running, 2 being written, 1 written). False: another end came first. */
static inline bool tt_spawn_claim_exit(struct tt_spawn_shared *sh, uint32_t code)
{
    uint32_t z = 0;
    if (!__atomic_compare_exchange_n(&sh->exited, &z, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return false;
    sh->exit_code = code;
    __atomic_store_n(&sh->exited, 1, __ATOMIC_RELEASE);
    return true;
}
/* UAC emulation (security.cpp): processes started with ShellExecute's "runas" verb, and the children of
 * elevated processes, get an elevated token that includes BUILTIN\Administrators */
extern bool tt_elevated;
/* access checks of objects Titania checks (registry keys): off (no cost) for the full administrator's token; on for UAC's
 * filtered token, restricted or lowered-integrity tokens and once a thread impersonates (security.cpp) */
extern bool tt_sec_limited;
static inline bool tt_access_limited(void) { return !tt_elevated || tt_sec_limited; }
WINAPI bool tt_privilege_enabled(DWORD luid);   /* security.cpp */
/* registry calls of the program: every Reg* and Nt*Key export is checked (Titania's wrappers that act for the program,
 * SHSetValue, setupapi, msi's queries, are its calls too). Titania's own lookups that stand for the kernel and the
 * system's services (fonts, COM activation, time zones, the SCM, the msi service) opt out with a scoped tt_reg_system
 * around the registry calls alone (never around a call into the program's code), or call tt_reg_internal_* directly
 * (src/util/reg_internal.h). */
extern __thread int tt_reg_depth;
extern __thread int tt_reg_sys;
extern __thread bool tt_reg_app;
extern bool tt_reg_checks;   /* registry.cpp: a key has a stored descriptor (checked for the full administrator too) */
WINAPI bool tt_code_is_titania(const void *p);   /* loader.cpp: p is in Titania's own code */
struct tt_reg_call {   /* (kept always: the registry is loaded, and descriptors found, inside the first call) */
    tt_reg_call() { if (!tt_reg_depth++) tt_reg_app = !tt_reg_sys; }
    ~tt_reg_call() { tt_reg_depth--; }
};
struct tt_reg_system {
    int prev_depth;
    bool prev_app;
    tt_reg_system() : prev_depth(tt_reg_depth), prev_app(tt_reg_app) { tt_reg_sys++; tt_reg_depth = 0; tt_reg_app = false; }
    ~tt_reg_system() { tt_reg_sys--; tt_reg_depth = prev_depth; tt_reg_app = prev_app; }
    tt_reg_system(const tt_reg_system &) = delete;
    tt_reg_system &operator=(const tt_reg_system &) = delete;
};
#define TT_REG_CALL tt_reg_call tt_reg_call_
extern __thread bool tt_spawn_elevate;   /* set around CreateProcess by ShellExecute("runas") */
extern __thread bool tt_spawn_deelevate; /* set around CreateProcess of Explorer (src/orpc.cpp): the filtered token */
/* an inherited handle: fd-backed objects arrive at fd 4 + fd_slot in the child */
struct tt_inherit_entry {
    uint32_t handle, type, fd_slot, flags;    /* flags: 1 overlapped, 2 append, 4 pipe server, 8 message pipe, 16 pipe end;
                                              0x8000: share state follows: access bits << 8, deny bits << 11 (share.cpp);
                                              bits 16-17: the file's link kind (u.file.link, TT_FILE_*) */
    uint64_t a __attribute__((aligned(8))), b;   /* mapping: size, protection; process: pid (8-aligned: 32- and 64-bit processes share it) */
    uint32_t path_off, pad;                   /* file: UTF-8 unix path (0: none); pad: granted access (0: unrestricted) */
};
static_assert(sizeof(struct tt_inherit_entry) == 40 && offsetof(struct tt_inherit_entry, a) == 16 && offsetof(struct tt_inherit_entry, path_off) == 32, "one layout for 32- and 64-bit processes");
int tt_topo_cpu_id(int index);   /* logical CPU index (Windows view) -> Linux CPU id, -1: none */
extern uint64_t tt_proc_cpu_sets;   /* SetProcessDefaultCpuSets as logical indexes, 0: none (process.cpp) */
void tt_thread_apply_affinity(tt_thread *t);   /* priority + hard affinity narrowed by the CPU sets */
int tt_ncpus(void);   /* CPUs the process may run on (affinity mask; PROTON_CPU_TOPOLOGY narrows it) */
/* CPU times (100 ns) of logical processors 0..n-1 from /proc/stat, as Windows counts them: idle = idle +
   iowait; kernel = system + irq + softirq + steal + idle (KernelTime includes IdleTime); user = user + nice;
   dpc = softirq, irq = irq. Unknown CPUs stay 0. One definition for GetSystemTimes and
   SystemProcessorPerformanceInformation. */
struct tt_cpu_time { uint64_t idle, kernel, user, dpc, irq; };
/* physical memory (bytes) and commit (kB) as every memory API reports them, from one read of /proc/meminfo (ntdll_sysinfo.cpp) */
struct tt_mem { unsigned long long total, avail, charge_kb, limit_kb, cache_kb, paged_kb, nonpaged_kb; };
void tt_mem_snapshot(struct tt_mem *m);
unsigned long long tt_phys_total(void);
void tt_cpu_times(struct tt_cpu_time *out, int n);
extern struct tt_spawn_shared *tt_spawn_info;   /* non-NULL in a process started by CreateProcess */
uint32_t tt_parent_pid(void);           /* immutable creator PID (Windows InheritedFromUniqueProcessId) */
void tt_spawn_child_init(void);         /* main(): pick up the shared page */
/* the primary thread of a child: started (its id and TEB for the parent), at the start wait (init: its initial context;
 * true with *start set: the parent changed it, the thread goes on there), ended (not by ExitProcess) */
void tt_spawn_main_started(DWORD tid, void *teb);
void tt_spawn_publish_tid_early(DWORD tid);
bool tt_spawn_child_wait_resume(const CONTEXT *init, CONTEXT *start);   /* before DLL init: honour CREATE_SUSPENDED */
void tt_spawn_main_ended(DWORD code);
void tt_process_object_destroy(tt_object *o);
void tt_wpm_cache_free(struct tt_wpm_cache *c);   /* kernel32_ext.cpp: WriteProcessMemory's cache of a process object */
static inline bool tt_thread_obj_remote(const tt_object *o) { return !o->u.thread.t && o->u.thread.proc; }
/* operations on a child's primary thread (spawn.cpp): -1 / FALSE with the last error set */
DWORD tt_rthread_suspend(tt_object *o, bool resume);
BOOL tt_rthread_context(tt_object *o, CONTEXT *c, bool set);
BOOL tt_rthread_terminate(tt_object *o, DWORD code);
void *tt_rthread_teb(tt_object *o);
DWORD tt_rthread_tid(tt_object *o);
HANDLE tt_rthread_open(DWORD pid, DWORD tid);   /* a handle to thread tid of Titania process pid (byid), NULL with the last error */
BOOL tt_rthread_context_machine(tt_object *o, void *c, uint32_t size, uint32_t machine, bool set);   /* Wow64Get/SetThreadContext */
void tt_rthread_set_ended(tt_object *o, DWORD code);   /* a debugger saw it end (EXIT_THREAD_DEBUG_EVENT) */
/* ended (by itself or with its process: review 106 R2, a process is signalled after its threads); code: its exit code */
bool tt_rthread_ended(tt_object *o, DWORD *code);
/* the child side (process.cpp), called by the handle broker on a native thread: 0 or a Win32 error */
DWORD tt_main_thread_op(int op, DWORD arg, CONTEXT *c, DWORD *out);
enum { TT_MT_SUSPEND = 1, TT_MT_RESUME, TT_MT_GETCTX, TT_MT_SETCTX, TT_MT_TERMINATE, TT_MT_INFO, TT_MT_LIST };
/* any thread of ours by its id, for another process (process.cpp, called by the handle broker's HB_TTHREAD) */
struct tt_rthread_info { uint64_t teb, start; uint32_t exit_code, ended; };
struct tt_rthread_ent { uint32_t tid, pad; uint64_t teb; };
DWORD tt_thread_op_by_id(DWORD tid, int op, DWORD arg, CONTEXT *c, DWORD *out, struct tt_rthread_info *info);
uint32_t tt_thread_list_ids(struct tt_rthread_ent *e, uint32_t max, uint32_t skip);
/* the same from the other side (hbroker.cpp): thread tid of Titania process pid. ctx: a CONTEXT of `machine` (0x8664 or
 * 0x14C, ctx_size bytes); out: SUSPEND/RESUME's previous count; info: INFO's answer; list/n: LIST's entries from skip on
 * (*n: in: room, out: written). 0 or a Win32 error. */
DWORD tt_hbroker_tthread(pid_t pid, DWORD tid, int op, DWORD arg, void *ctx, uint32_t ctx_size, uint32_t machine, DWORD *out,
                         struct tt_rthread_info *info, struct tt_rthread_ent *list, uint32_t *n);
DWORD tt_hbroker_thread_op(pid_t pid, int op, DWORD arg, CONTEXT *c, DWORD *out);
/* ---- the debugger API (debugapi.cpp). tt_dbg_on: a debugger is attached (every hook checks it first) */
extern volatile int tt_dbg_on;
bool tt_dbg_exception(EXCEPTION_RECORD *rec, CONTEXT *ctx, bool first, bool int3);   /* true: DBG_CONTINUE, go on at ctx */
void tt_dbg_thread_start(tt_thread *t);
void tt_dbg_thread_exit(tt_thread *t, DWORD code);
void tt_dbg_thread_teardown(tt_thread *t);
bool tt_is_dbg_bp_addr(uintptr_t pc);
void tt_dbg_dll(const struct tt_module *m, bool load);
void tt_dbg_process_exit(DWORD code);
bool tt_dbg_thread_context(tt_thread *t, CONTEXT *c, bool set);   /* a thread stopped at an event: its context there */
void tt_dr_set(tt_thread *t, const CONTEXT *c);   /* the debug registers of a context (CONTEXT_DEBUG_REGISTERS) */
/* The calling thread's own context as its GetThreadContext / SetThreadContext call (Nt or kernel32) returns to the
 * program: x64 captures it at the call's entry (seh_asm.S SELF_CTX_ENTRY, syscall.cpp tt_self_context_init); 32-bit
 * has none (NULL). apply: a SetThreadContext changed it, the call leaves through tt_self_context_leave. */
struct tt_self_context { CONTEXT ctx; uint64_t apply; uint64_t raw_frame; alignas(16) uint8_t ymmh[256]; };   /* ymmh: YMM upper halves at entry (TT_XS_AVX) */
/* the YMM upper halves of a CONTEXT_XSTATE call: Get fills h (state 1; 0: initial state), Set loads h when state is 1 */
struct tt_ymm { alignas(16) uint8_t h[256]; int state; };
BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set, tt_self_context *self = nullptr, tt_ymm *ymm = nullptr);   /* process_suspend.cpp */
/* XState (ntdll_rtl_ext.cpp): AVX (the YMM upper halves) in thread and exception contexts */
enum { TT_XS_AVX = 1, TT_XS_COMPACT = 2, TT_XS_DONE = 0x80 };
uint8_t tt_xstate_flags(void);                                           /* TT_XS_*: the host saves YMM, XSAVEC */
NTSTATUS tt_xstate_get(CONTEXT *c, const uint8_t *ymmh);                 /* a Get's XSTATE part (ymmh NULL: initial) */
const uint8_t *tt_xstate_ymm_in(const CONTEXT *c, uint8_t *out, NTSTATUS *st);   /* a Set's: what to load, or NULL */
uint8_t *tt_fx_ymmh(uint8_t *fx, bool write);                            /* a signal frame's AVX area */
uint8_t *tt_uc_ymmh(void *uc, bool write);                               /* ... of a ucontext (seh.cpp, seh32.cpp) */
void tt_xstate_fault(CONTEXT *c, uint8_t *xs, const uint8_t *ymmh);      /* a fault's context: CONTEXT_XSTATE */
const uint8_t *tt_xstate_raise_ymmh(uint8_t *buf);                      /* a raise's live YMM upper halves (256 B), NULL: no AVX */
void tt_xstate_raise(CONTEXT *c, const uint8_t *ymmh);                   /* a raise's context: CONTEXT_XSTATE behind it */
void tt_ymmh_save(uint8_t *p);                                           /* the live registers */
extern "C" WINAPI void tt_capture_context_self(CONTEXT *c);             /* seh_asm.S: as if it returned (RtlCaptureContext i386: the caller's caller) */
void tt_ymmh_load(const uint8_t *p);
#ifdef __x86_64__
void tt_self_context_init(tt_self_context *self);
void __attribute__((noreturn)) tt_self_context_leave(tt_self_context *self, uint64_t rax);
#endif
void tt_dr_get(tt_thread *t, CONTEXT *c);
void tt_dr_clear(tt_thread *t);
void tt_dr_trap(CONTEXT *c, const void *siginfo);   /* signal handler: a single step or breakpoint hit (Dr6) */
void tt_dr_restore(const CONTEXT *c);               /* the current thread goes on with c (callers: only with CONTEXT_DEBUG_REGISTERS) */
bool tt_dbg_output(const char *a, const WCHAR *w);   /* OutputDebugString to a debugger */
bool tt_dbg_query(HANDLE h, bool *debugged, bool *only_this);
bool tt_dbg_inherited(DWORD create_flags);
bool tt_dbg_created(DWORD pid, HANDLE hproc, DWORD create_flags);
bool tt_dbg_aedebug_launch(void);   /* JIT AeDebug launch on unhandled exception; true if event signaled */
void tt_freeze_others(void);          /* process.cpp: every other program thread stops (a debug event), apart from the suspend counts */
void tt_unfreeze(void);
void tt_thread_initial_context(tt_thread *t, CONTEXT *c);   /* as a new thread shows at RtlUserThreadStart */
DWORD tt_hbroker_debug(pid_t pid, int op, uint32_t arg, int fd, uint32_t *out);
bool tt_spawn_thread_caller_ok(pid_t peer);   /* spawn.cpp: the peer is the process that created us (it alone holds our main thread's handle) */   /* hbroker.cpp: the call into the child */

/* ---- I/O completion ports (iocp.cpp); posting uses only pthread primitives, so native threads may post ---- */
void tt_iocp_post(tt_object *port, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes);
void tt_iocp_destroy(tt_object *port);
/* thread-pool I/O (threadpool.cpp): a handle-less port whose packets go to sink on the completing thread (which may
 * be a native one), and binding a file/socket handle to it (0 or the Win32 error). unbind(key) runs when a file
 * bound to the port is destroyed (its last reference went; sync.cpp calls tt_iocp_file_gone) */
typedef void (*tt_iocp_sink_fn)(ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes);
typedef void (*tt_iocp_unbind_fn)(ULONG_PTR key);
tt_object *tt_iocp_new_sink(tt_iocp_sink_fn sink, tt_iocp_unbind_fn unbind);
DWORD tt_iocp_bind(HANDLE file, tt_object *port, ULONG_PTR key);
/* Atomic coherent snapshot of (o->port, o->port_key) against concurrent FileReplaceCompletionInformation. */
static inline tt_object *tt_iocp_load_binding(tt_object *o, tt_object **port_out, ULONG_PTR *key_out)
{
    if (!o) {
        if (port_out) *port_out = nullptr;
        if (key_out) *key_out = 0;
        return nullptr;
    }
    for (;;) {
        uint32_t s1 = __atomic_load_n(&o->port_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(s1 & 1u, 0)) { __asm__ volatile("pause" ::: "memory"); continue; }
        tt_object *p = __atomic_load_n(&o->port, __ATOMIC_RELAXED);
        ULONG_PTR k = p ? __atomic_load_n(&o->port_key, __ATOMIC_RELAXED) : 0;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&o->port_seq, __ATOMIC_RELAXED);
        if (__builtin_expect(s1 == s2, 1)) {
            if (port_out) *port_out = p;
            if (key_out) *key_out = k;
            return p;
        }
    }
}
void tt_iocp_file_gone(tt_object *file);
/* finish an OVERLAPPED operation on a file/socket object: status/bytes into the OVERLAPPED, wake
 * GetOverlappedResult, set its event, queue a packet to the object's port (sync_success: the call
 * itself returns TRUE, so FILE_SKIP_COMPLETION_PORT_ON_SUCCESS applies) */
void tt_overlapped_complete(tt_object *o, void *ov, DWORD status, ULONG_PTR bytes, bool sync_success);
/* \\.\PhysicalDriveN and \\.\X: (diskdev.cpp): NULL when `path` names neither */
HANDLE tt_disk_open(const char *path, DWORD access);
BOOL tt_disk_ioctl(tt_object *o, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, void *ov);
/* an OVERLAPPED operation starts: reset its event (ReadFile, WriteFile, ConnectNamedPipe do) */
void tt_overlapped_start(void *ov);
/* wake GetOverlappedResult waiters sleeping on ov->Internal when the bucket has waiters */
void tt_ov_wake_if_needed(void *ov);
bool tt_flocks_cancel_sync(uint64_t serial);
bool tt_comm_cancel_sync(uint64_t serial);
void tt_seh_thread_exit(void);

/* ---- unicode / paths ---- */
WINAPI char  *tt_w2u(const WCHAR *w, int len);         /* UTF-16 -> malloc'd UTF-8; len -1 = NUL-terminated */
WINAPI WCHAR *tt_u2w(const char *s, int len);          /* UTF-8 -> malloc'd UTF-16 */
WINAPI size_t tt_wcslen(const WCHAR *w);
WINAPI int    tt_utf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);  /* returns units written (or needed if out==NULL) */
WINAPI int    tt_utf16_to_utf8(const WCHAR *w, int wlen, char *out, int outlen);
/* ---- the ANSI and OEM code pages (src/codepage.cpp). Text is UTF-8 inside Titania; "A" functions
 * take and return it in the ANSI code page (GetACP), the file functions in the OEM one after
 * SetFileApisToOEM. Every conversion below is an identity (or a plain copy) when that page is UTF-8,
 * the default for Unicode-only locales and with a manifest's activeCodePage UTF-8. Unmappable
 * characters get Windows' best fit, else '?' (as RtlUnicodeToMultiByteN). */
struct cp_table;
extern unsigned tt_acp, tt_oemcp;                 /* GetACP, GetOEMCP */
extern const struct cp_table *tt_acp_table;       /* NULL: the ANSI code page is UTF-8 */
extern bool tt_file_apis_oem;                     /* SetFileApisToOEM */
/* slow path for CP_THREAD_ACP (3); ms_abi so inlining tt_cp_resolve into WINAPI hot paths spills no xmm6-15 */
WINAPI unsigned tt_thread_acp(void);
/* CP_ACP, CP_OEMCP, CP_MACCP, CP_THREAD_ACP -> the numeric code page they stand for */
static inline __attribute__((always_inline)) unsigned tt_cp_resolve(unsigned cp)
{
    switch (cp) {
    case 0: return tt_acp;                        /* CP_ACP */
    case 1: return tt_oemcp;                      /* CP_OEMCP */
    case 2: return 10000;                         /* CP_MACCP */
    case 3: return tt_thread_acp();               /* CP_THREAD_ACP */
    }
    return cp;
}
static inline __attribute__((always_inline)) unsigned tt_file_cp(void) { return tt_file_apis_oem ? tt_oemcp : tt_acp; }
static inline __attribute__((always_inline)) bool tt_cp_is_utf8(unsigned cp) { if (cp <= 3) cp = tt_cp_resolve(cp); return cp == 65001 || (cp == tt_acp && !tt_acp_table); }
extern bool tt_acp_ascii;                          /* the ANSI code page maps 0x00-0x7F to themselves */
WINAPI bool tt_cp_ascii(unsigned cp);              /* the same for any code page (UTF-8 too) */
WINAPI bool tt_str_ascii(const char *s);           /* no byte >= 0x80 before the NUL (16 bytes at a time) */
/* AU/UA need no copy: the code page is UTF-8, or s is ASCII and the code page keeps ASCII */
static inline __attribute__((always_inline)) bool tt_au_same(const char *s, unsigned cp)
{
    if (cp <= 3) cp = tt_cp_resolve(cp);
    return (cp == 65001 || (cp == tt_acp && !tt_acp_table)) || ((cp == tt_acp ? tt_acp_ascii : tt_cp_ascii(cp)) && tt_str_ascii(s));
}
/* as tt_utf8_to_utf16 / tt_utf16_to_utf8 (slen -1: with the NUL; -1 back: out too small) in code page cp */
WINAPI int tt_mb_to_utf16(unsigned cp, const char *s, int slen, WCHAR *out, int outlen);
WINAPI int tt_utf16_to_mb(unsigned cp, const WCHAR *w, int wlen, char *out, int outlen);
WINAPI WCHAR *tt_a2w(const char *s, int len, unsigned cp);   /* code page -> malloc'd UTF-16 (len -1: NUL-terminated) */
char  *tt_w2a(const WCHAR *w, int len, unsigned cp);  /* UTF-16 -> malloc'd code page */
char  *tt_a2u(const char *s, int len, unsigned cp);   /* code page -> malloc'd UTF-8 */
char  *tt_u2a(const char *s, int len, unsigned cp);   /* UTF-8 -> malloc'd code page */
/* a locale's ("ja-JP", "de_DE.UTF-8") OEM and ANSI code page as Windows pairs them: 65001 when Unicode-only */
unsigned tt_locale_oem_cp(const char *locale);
unsigned tt_locale_ansi_cp(const char *locale);
void tt_system_code_pages(unsigned *acp, unsigned *oem);   /* the system's: TITANIA_LOCALE, LC_ALL, LC_CTYPE, LANG, TITANIA_ACP; no manifest */
/* a DBCS lead byte of the ANSI code page (IsDBCSLeadByte) */
WINAPI bool tt_acp_lead(unsigned char b);
bool tt_acp_dbcs(void);                              /* the ANSI code page is a double-byte one (932, 936, 949, 950, 1361) */
/* single-byte characters of the ANSI code page: case mapping (only pairs the code page has) and
 * classes (1 alpha, 2 upper, 4 lower, 8 digit); tt_acp_case maps a string, double-byte characters stay */
unsigned char tt_acp_upper(unsigned char b);
unsigned char tt_acp_lower(unsigned char b);
WINAPI unsigned tt_acp_class(unsigned char b);
void tt_acp_case(char *s, size_t n, bool upper);
/* the console's input / output code page (GetConsoleCP / GetConsoleOutputCP): file.cpp converts terminal I/O */
unsigned tt_console_cp(bool output);
/* the next character of an "A" string in code page cp (a DBCS lead byte and its trail are one) */
const char *tt_cp_next_char(unsigned cp, const char *s);
/* the ANSI code page's forms of the above */
static inline WCHAR *tt_acp2w(const char *s, int len) { return tt_a2w(s, len, tt_acp); }
static inline char *tt_w2acp(const WCHAR *w, int len) { return tt_w2a(w, len, tt_acp); }
static inline WINAPI int tt_acp_to_utf16(const char *s, int slen, WCHAR *out, int outlen) { return tt_mb_to_utf16(tt_acp, s, slen, out, outlen); }
static inline WINAPI int tt_utf16_to_acp(const WCHAR *w, int wlen, char *out, int outlen) { return tt_utf16_to_mb(tt_acp, w, wlen, out, outlen); }
char  *tt_win_to_unix(const char *win);          /* malloc'd; resolves case-insensitively */
/* Stack-buffer + stat-forwarding variant of tt_win_to_unix: returns sbo_buf if result fits, else malloc'd.
 * *out_state: 1 = exact lstat succeeded (*out_st valid), -1 = parent dir exists & settled negative miss, 0 = normal. */
char  *tt_win_to_unix_ex(const char *win, char *sbo_buf, size_t sbo_cap, struct stat *out_st, int *out_state);
extern __thread DWORD tt_wow64_fsredir_off;     /* not 0: this thread turned WOW64 file-system redirection off (32-bit processes; tt_win_to_unix) */
char  *tt_unix_to_win(const char *unix_path);    /* malloc'd */
/* host symlinks as Windows sees them (file_path.cpp tt_link_kind): a directory link and a dangling one are reparse points
 * (IO_REPARSE_TAG_SYMLINK), a file link is its file, a prefix-owned link (drive root, user profile folder, case alias)
 * is a plain folder */
enum { TT_LINK_NONE = -1, TT_LINK_FILE = 0, TT_LINK_PLAIN = 1, TT_LINK_DIR = 2, TT_LINK_DANGLING = 3 };
#define TT_REPARSE_TAG_SYMLINK 0xA000000Cu
int tt_link_kind(const char *path, struct stat *st, struct timespec *birth);   /* path: a symlink (lstat said so) */
int tt_stat_win(const char *unix_path, struct stat *st, DWORD *reparse, struct timespec *birth);   /* lstat-first, *reparse 0/0x400 */
/* a file object's u.file.link: opened through a symlink (its last component; delete and rename by handle act on the link,
 * never its target), or the link itself (FILE_FLAG_OPEN_REPARSE_POINT on a reparse-point link: an O_PATH|O_NOFOLLOW fd),
 * or through a prefix-owned link (TT_LINK_PLAIN: a plain folder to Windows, deleted only when empty, but its link goes) */
enum { TT_FILE_VIA_LINK = 1, TT_FILE_LINK = 2, TT_FILE_VIA_PLAIN = 3 };
DWORD tt_file_link_stat(tt_object *o, struct stat *st);   /* a TT_FILE_LINK handle's fstat as Windows sees the link: 0x400, else 0 */
void   tt_cwd_set(const char *win, const char *host); /* SetCurrentDirectory of a 32-bit process: the Windows string and the host dir */
/* a window station or desktop handle (user32_misc.cpp: outside the handle table): its name; false for any other */
bool   tt_user_object_name(HANDLE h, bool *desktop, char *name, size_t n, DWORD *access, int *refs);
void   tt_cwd_publish(void);                     /* the current directory into PEB->ProcessParameters (after it changed) */
char  *tt_cwd_get(void);                         /* malloc'd: the current directory as Windows names it (src/process.cpp) */
extern char *tt_prefix;                           /* unix path of prefix root */
/* <prefix>/<rel> (prefix NULL: tt_prefix) with each existing component in its on-disk case (windows/syswow64 of a
 * Wine-made prefix for "windows/SysWOW64"); never creates anything. Returns buf, "" when it does not fit. */
const char *tt_prefix_path(char *buf, size_t n, const char *prefix, const char *rel);
/* a PE file of Wine's own (DOS stub "Wine builtin DLL" / "Wine placeholder DLL"): what Wine put in a prefix's system
 * directories for its builtins, not a native DLL (src/process_env.cpp) */
bool   tt_wine_builtin_file(const char *path);
/* <XDG_RUNTIME_DIR>/titania-<prefix hash> (else <TMPDIR|/tmp>/titania-<uid>/<prefix hash>), checked to be
 * private to this user at every level we make; "" when none is safe (orpc.cpp) */
const char *tt_prefix_run_dir(void);
uint64_t tt_prefix_hash(void);            /* orpc.cpp: what names the prefix in there and in /dev/shm */
bool tt_private_dir(const char *d);       /* made 0700 when missing; ours, 0700, no symlink */
bool tt_safe_parent_dir(const char *d);   /* ours or root's; sticky when others may write */
/* without XDG_RUNTIME_DIR: a private /tmp/<name>-<uid>[.N] (the same for all our processes, whatever their TMPDIR); false, "" when none */
bool tt_tmp_private_dir(const char *name, char *out, size_t n);
/* A catch point for builtins that call program code (RPC server routines, other callbacks): runs fn(arg); an
 * exception from the code it calls that the program's own handlers do not take, and that filter (NULL: any) accepts,
 * is caught here as by an __except around the call: the program frames in between are unwound (their __finally
 * blocks and destructors run), then it returns false with *code set. true: fn returned. Host frames between the
 * guard and the program code are left by longjmp: they must hold no locks or resources while the program runs (a
 * no-suspend region, which every tt lock is, held there makes the guard decline, logged: unhandled as without it).
 * (seh.cpp: x64, a per-fiber catch frame the dispatcher honours where its walk reaches host code: only the innermost,
 * and only when no program frame lies between that host code and the guard, else the exception is unhandled;
 * seh32.cpp: a registration record on fs:[0]) */
typedef bool (*tt_seh_filter_fn)(const EXCEPTION_RECORD *rec, void *ctx);
bool tt_seh_guard(void (*fn)(void *), void *arg, tt_seh_filter_fn filter, void *fctx, DWORD *code);
/* the Windows user name (C:\users\<name>, USERNAME, GetUserName): TITANIA_USERNAME when it is a valid
 * name (letters, digits, . _ -, at most 20, not starting or ending with .), else $USER (process.cpp) */
const char *tt_user_name(void);
/* shortcuts.cpp: a file was written, deleted or renamed; a .lnk among them (or NULL: maybe) makes
 * this process bring the desktop menu up to date when it exits */
void   tt_shortcuts_changed_unix(const char *unix_path);
char  *tt_env_get(const char *name);             /* Windows environment, malloc'd or NULL */
extern const char *tt_service_name;              /* the service this process runs (SCM-started), else NULL (src/process.cpp) */
void tt_session0_enter(void);                    /* sets tt_session0 and the PEB's SessionId (process_env.cpp) */
extern bool tt_session0;                         /* in session 0: a service, or its CreateProcess child (no user token; process_env.cpp) */
/* The one session id every reporter uses (PEB, ProcessIdToSessionId, NtQueryInformationProcess, token, WTS, pipes,
 * object names): 0 for a session-0 process, else the console session 1. */
static inline unsigned tt_session_id(void) { return tt_session0 ? 0u : 1u; }
void   tt_env_set(const char *name, const char *value);
extern int tt_argc;
extern char **tt_argv;
WINAPI DWORD tt_errno_to_win(int e);
/* Atomically write n bytes to path via a random O_EXCL|O_NOFOLLOW temp file in the same directory,
 * EINTR-safe write loop, optional fsync, close, and rename (unlinks temp and preserves errno on error;
 * refuses non-regular existing destinations; safe_util.cpp). */
bool tt_write_file_atomic(const char *path, const void *data, size_t n, unsigned mode = 0644, bool do_fsync = true);

/* ---- misc ---- */
size_t tt_log_stamp(char *out);   /* process.cpp: "SSSSSSSS.mmm " with TITANIA_DEBUG, else nothing; async-signal-safe */
void tt_log(const char *fmt, ...) __attribute__((format(printf, 1, 2), cold));
/* the /dev/shm name of a session table whose entries name owner pids ("/titania-<uid>-<what>", plus the pid
 * namespace when it is not the first one's: xwindow.cpp); false when the namespace is unknown (no /proc of
 * it): no shared table then. *cookie: the namespace's instance (tt_ns_cookie, hbroker.cpp), which the table
 * keeps in its header; a table of a dead namespace with the same inode has another one and is reset */
bool tt_session_shm_name(char *out, size_t n, const char *what, uint64_t *cookie);
uint64_t tt_ns_cookie(void);
int tt_session_shm_open(const char *name);   /* such a table, held (shared flock) while the process lives; -1 on failure */
void tt_wnf_foreground(bool set);   /* a window of ours became the foreground one / stopped being it (wnf.cpp; any thread) */
/* TITANIA_MILESTONES=1: logs "milestone: <what>" the first time each kind of progress happens (a
 * window mapped, a frame presented by GDI/GL), for gen/corpus.sh; free otherwise */
enum { TT_MS_WINDOW, TT_MS_FRAME_GDI, TT_MS_FRAME_GL, TT_MS_FRAME_REMOTE, TT_MS_FRAME_REMOTE_SYNC, TT_MS_COUNT };
extern uint8_t tt_milestones_on;
void tt_milestone_slow(int kind, const char *what) __attribute__((cold));
static inline void tt_milestone(int kind, const char *what) { if (__builtin_expect(tt_milestones_on, 0)) tt_milestone_slow(kind, what); }
#if defined(__x86_64__) && defined(__cplusplus)
/* Cold ms_abi bridge so WINAPI (ms_abi) callers of TT_TRACE/TT_FIXME never spill XMM6-15 on the fast path. */
template <typename... Args>
inline __attribute__((ms_abi, noinline, cold)) void tt_log_ms(const char *fmt, Args... args) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-security"
    tt_log(fmt, args...);
#pragma GCC diagnostic pop
}
#define TT_TRACE(...) do { if (__builtin_expect(tt_debug, 0)) { if (0) tt_log(__VA_ARGS__); tt_log_ms(__VA_ARGS__); } } while (0)
/* once per site; a plain load first, so a FIXME hit every frame on many threads writes nothing (was once_++ per call) */
#define TT_FIXME(...) do { static int once_; if (__builtin_expect(!__atomic_load_n(&once_, __ATOMIC_RELAXED), 0) && !__atomic_exchange_n(&once_, 1, __ATOMIC_RELAXED)) { if (0) tt_log("fixme: " __VA_ARGS__); tt_log_ms("fixme: " __VA_ARGS__); } } while (0)
#else
#define TT_TRACE(...) do { if (__builtin_expect(tt_debug, 0)) tt_log(__VA_ARGS__); } while (0)
/* once per site; a plain load first, so a FIXME hit every frame on many threads writes nothing (was once_++ per call) */
#define TT_FIXME(...) do { static int once_; if (__builtin_expect(!__atomic_load_n(&once_, __ATOMIC_RELAXED), 0) && !__atomic_exchange_n(&once_, 1, __ATOMIC_RELAXED)) tt_log("fixme: " __VA_ARGS__); } while (0)
#endif
/* CLOCK_MONOTONIC in 100 ns: stops while the host is suspended. The clock of relative waits and of the unbiased
 * interrupt time; also what the compositor (wp_presentation), the Vulkan drivers and the vblank grid count in. */
uint64_t tt_monotonic_100ns(void);
/* NT timeout (NULL: infinite, 0: immediate, negative: relative 100 ns, positive: absolute UTC FILETIME) ->
 * relative nanoseconds (-1: infinite, saturated to INT64_MAX) or milliseconds (INFINITE: infinite/overflow).
 * Samples CLOCK_REALTIME once and clamps past absolute deadlines to 0 (safe_util.cpp). */
int64_t tt_nt_timeout_to_rel_ns(const int64_t *timeout);
DWORD   tt_nt_timeout_to_ms(const int64_t *timeout);
/* CLOCK_BOOTTIME in 100 ns: CLOCK_MONOTONIC plus the time the host spent suspended, plus
 * tt_suspend_test_ms (TITANIA_TEST_SUSPEND_OFFSET_MS, tests only: a simulated suspend of that many ms and
 * 51 ns, kuser.cpp). */
uint64_t tt_boottime_100ns(void);
extern int32_t tt_suspend_test_ms;   /* below 0: CLOCK_BOOTTIME behind CLOCK_MONOTONIC, as a time namespace can set them */
/* QueryPerformanceCounter's clock: CLOCK_BOOTTIME in 100 ns (10 MHz). Like Windows' QPC it counts the time the
 * machine was suspended (docs/arch/sync.md, "Clocks"). Everything handed to a program as a QPC value comes
 * from here, or from a CLOCK_MONOTONIC time stamp plus tt_suspend_bias_ns(). */
static inline uint64_t tt_qpc_100ns(void) { return tt_boottime_100ns(); }
/* CLOCK_BOOTTIME - CLOCK_MONOTONIC in ns: the time spent suspended (with tt_suspend_test_ms), rounded down
 * to a multiple of 100 ns. A CLOCK_MONOTONIC time in ns (presentation feedback, the vblank grid, a driver's
 * calibrated time stamp) plus this, divided by 100, is its QPC value: never ahead of QueryPerformanceCounter,
 * at most a tick (plus the width of a clock read) behind. Internal deadlines and grids stay on
 * CLOCK_MONOTONIC, the clock futex and clock_nanosleep deadlines are on; they are converted where a program
 * sees QPC values.
 * It is constant between two suspends: a cached measurement, checked against the clocks at every call (two
 * vDSO clock reads, or one with tt_suspend_bias_ns_at for a caller that has just read CLOCK_MONOTONIC; a
 * reading that is not fresh only costs time). The first conversion after a resume is right. */
WINAPI int64_t tt_suspend_bias_ns(void);
WINAPI int64_t tt_suspend_bias_ns_at(int64_t mono_ns);
extern uint32_t tt_test_clock_slow_ns;
extern bool tt_kuser_mapped;
/* The interrupt time (Windows' InterruptTime: time since boot, including sleep and hibernation), read through
 * the vDSO (not a _COARSE clock, which steps at the kernel's HZ): GetTickCount(64), timeGetTime, message
 * times, DirectInput time stamps, QueryInterruptTime(Precise) and the page's InterruptTime and TickCount.
 * QPC is the same clock (without the test offset below). The unbiased interrupt time leaves the suspended
 * time out (QueryUnbiasedInterruptTime(Precise)): CLOCK_MONOTONIC. tt_tick_offset_100ns is 0 except under TITANIA_TICK_START_MS (tests, kuser.cpp); it shifts
 * both, so their difference stays the suspended time (the page's InterruptTimeBias). */
extern uint64_t tt_tick_offset_100ns;
static inline uint64_t tt_tick_100ns(void) { return tt_boottime_100ns() + tt_tick_offset_100ns; }
static inline uint64_t tt_tick_ms(void) { return tt_tick_100ns() / 10000; }
static inline uint64_t tt_unbiased_100ns(void) { return tt_monotonic_100ns() + tt_tick_offset_100ns; }
/* KUSER_SHARED_DATA clocks (kuser.cpp): refreshed at the timer resolution, read without a call.
 * When the page is not mapped or its updater is inactive (tt_kuser_mapped == false), fall back to a
 * live host clock read via a cold WINAPI helper (zero XMM6-15 spills in ms_abi leaf callers). */
WINAPI __attribute__((cold)) uint64_t tt_kuser_interrupt_time_fallback(void);
WINAPI __attribute__((cold)) uint64_t tt_kuser_system_time_fallback(void);
WINAPI __attribute__((cold)) uint64_t tt_kuser_unbiased_time_fallback(void);

static inline __attribute__((always_inline)) uint64_t tt_ksystem_time(const volatile uint32_t *k)   /* KSYSTEM_TIME { LowPart, High1Time, High2Time } */
{
    if (__builtin_expect(!k, 0)) return 0;
    uint32_t hi1, lo, hi2;
    for (;;) {
        hi1 = __atomic_load_n(&k[1], __ATOMIC_ACQUIRE);   /* High1Time */
        lo  = __atomic_load_n(&k[0], __ATOMIC_ACQUIRE);   /* LowPart */
        hi2 = __atomic_load_n(&k[2], __ATOMIC_ACQUIRE);   /* High2Time */
        if (__builtin_expect(hi1 == hi2, 1)) return ((uint64_t)hi1 << 32) | lo;
        __builtin_ia32_pause();
    }
}
static inline uint64_t tt_kuser_interrupt_time(void)   /* InterruptTime, 100 ns */
{
    if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0))
        return tt_kuser_interrupt_time_fallback();
    return tt_ksystem_time((const volatile uint32_t *)(uintptr_t)0x7FFE0008);
}
static inline uint64_t tt_kuser_system_time(void)      /* SystemTime, 100 ns UTC FILETIME */
{
    if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0))
        return tt_kuser_system_time_fallback();
    return tt_ksystem_time((const volatile uint32_t *)(uintptr_t)0x7FFE0014);
}
/* Cache-line-aligned seqlock for lock-free ms_abi leaf invariant-TSC QPC (kuser.cpp / kernel32.cpp).
 * Enabled on x86-64 CPUs with invariant TSC and Linux current_clocksource == "tsc" once calibrated by
 * kuser's 1 ms updater; stores full nanosecond anchor (boot0_ns) and Q32.32 ns/tick multiplier (mul_ns)
 * so 100 ns QPC readings are strictly monotonic across updates. Any out-of-window dtsc (suspend/resume,
 * core skew, updater stall) or suspend-test offset falls back to CLOCK_BOOTTIME. */
struct alignas(64) tt_qpc_tsc {
    uint32_t seq;          /* even = stable, odd = writer updating */
    uint32_t ready;        /* 1 once calibrated and published */
    uint64_t tsc0;         /* bracketed rdtsc anchor at update_clocks() */
    uint64_t boot0_ns;     /* CLOCK_BOOTTIME (ns) at tsc0 (strictly monotonic) */
    uint64_t mul_ns;       /* (1000000000 << 32) / tsc_hz (smoothly slewed if ahead) */
    uint64_t max_dtsc;     /* validity window in TSC ticks (>= 100 ms) */
};
extern tt_qpc_tsc tt_qpc_tsc_state;
/* The unbiased interrupt time as Windows computes it, from the page: InterruptTime - InterruptTimeBias. A program that
 * does the subtraction itself gets the same value (bug: a separate CLOCK_MONOTONIC reading that differed from the
 * page's two fields in almost every tick). A resume stores the new bias and then the new InterruptTime; a reader
 * between the two (tt_kuser_bias_seq is odd) gets the time of the tick before, not one earlier by the whole suspend. */
extern uint32_t tt_kuser_bias_seq;
extern uint64_t tt_kuser_resume_unbiased;
static inline __attribute__((always_inline)) uint64_t tt_kuser_unbiased_time(void)
{
    if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0))
        return tt_kuser_unbiased_time_fallback();
    const volatile uint64_t *bias = (const volatile uint64_t *)(uintptr_t)0x7FFE03B0;   /* InterruptTimeBias */
    uint64_t b, it;
    uint32_t seq;
    do {
        seq = __atomic_load_n(&tt_kuser_bias_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(seq & 1, 0)) return __atomic_load_n(&tt_kuser_resume_unbiased, __ATOMIC_RELAXED);
        b = __atomic_load_n(bias, __ATOMIC_ACQUIRE);
        it = tt_ksystem_time((const volatile uint32_t *)(uintptr_t)0x7FFE0008);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
    } while (seq != __atomic_load_n(&tt_kuser_bias_seq, __ATOMIC_RELAXED));
    return it > b ? it - b : 0;
}
void tt_init_environment(int argc, char **argv, const char *exe_unix);
extern char  *tt_cmdline_a;
extern WCHAR *tt_cmdline_w;
void tt_seh_init(void);
void tt_memory_register(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base);
/* SEC_RESERVE sections (kernel32_vm.cpp): the commit state a section object holds (NULL: no memory), dropped with
 * the object; a view of one; the section handed to another process (all committed from then on) */
void *tt_memory_section_new(uint64_t size);
bool tt_memory_section_extend(void *sec, uint64_t new_size);
void tt_memory_section_put(void *sec);
void tt_memory_register_reserved(void *base, size_t size, DWORD prot, void *sec, uint64_t off);
void tt_memory_section_shared(void *sec);
void tt_memory_unregister(void *base);
/* Address space for the program (kernel32.cpp): anonymous private memory of size bytes at addr (a 64 KiB
 * boundary; NULL: errno EEXIST when it is taken) or, with addr NULL, placed as Windows places allocations
 * (bottom-up from low addresses; TT_VM_TOP_DOWN: from the top). The caller may map files over it; it gives
 * all of it back with tt_vm_unmap (same address and size). Use these, not mmap, for anything a program sees
 * at an address it chose or that should lie where Windows puts it. */
#define TT_VM_TOP_DOWN    1u
#define TT_VM_HEADROOM    2u   /* x64: cap below >= 64 MiB contiguous free headroom above ntdll.dll */
#define TT_VM_BUILTIN_GAP 4u   /* x64: reserve 64 MiB headroom above first builtin (ntdll) + 1 MiB gap between builtins */
void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags);
void tt_vm_unmap(void *addr, size_t size);
WINAPI int  tt_futex_wait(uint32_t *addr, uint32_t val, const struct timespec *rel);
WINAPI int tt_futex_wake(uint32_t *addr, int n);

/* SEH entry points used from host code */
void tt_raise_status(NTSTATUS code, DWORD flags);
/* Active exception frames pushed by seh.cpp/seh32.cpp dispatch_exception so RtlCaptureStackBackTrace
 * bridges across host dispatch frames into KiUserExceptionDispatcher + faulting guest context. */
struct tt_exc_bt_slot { const CONTEXT *ctx; uintptr_t sp; };
struct tt_exc_bt_stack { tt_exc_bt_slot slots[8]; int n; };
extern __thread tt_exc_bt_stack tt_exc_bt;
static inline void tt_exc_bt_trim(uintptr_t sp, uintptr_t lo, uintptr_t hi)
{
    if (!lo || !hi || sp < lo || sp > hi) return;
    while (tt_exc_bt.n > 0) {
        uintptr_t top = tt_exc_bt.slots[tt_exc_bt.n - 1].sp;
        if (top >= lo && top <= hi && top > sp) break;
        tt_exc_bt.n--;
    }
}
struct tt_exc_bt_guard {
    int idx = -1;
    tt_exc_bt_guard(const CONTEXT *c, uintptr_t sp, uintptr_t lo, uintptr_t hi) {
        tt_exc_bt_trim(sp, lo, hi);
        if (lo && hi && sp >= lo && sp <= hi && tt_exc_bt.n < 8) {
            idx = tt_exc_bt.n++;
            tt_exc_bt.slots[idx] = { c, sp };
        }
    }
    void pop() { if (idx >= 0 && tt_exc_bt.n > idx) tt_exc_bt.n = idx; idx = -1; }
    ~tt_exc_bt_guard() { pop(); }
};
bool tt_msgbox_auto(void);                     /* user32: message boxes answer themselves (TITANIA_MSGBOX, headless) */
extern const char16_t *const tt_mb_button_text[11];   /* msgbox.cpp: button texts of IDOK (1) .. IDCONTINUE (11), user32 strings 800-810 */
void tt_registry_save(void);                  /* flush dirty hives (called at exit) */
UINT tt_user_atom_add(const WCHAR *name);        /* atom.cpp: the session's user atom table (RegisterWindowMessage, clipboard formats) */
int  tt_user_atom_name(UINT atom, WCHAR *buf, int n);   /* its name (0 + ERROR_INVALID_HANDLE if unknown) */
int  tt_user_atom_lookup(UINT atom, WCHAR *buf, int n); /* the same without the TEB: -1 if unknown */

/* ---------------------------------------------------------------- C++ core idioms
 * Rules (docs/LANGUAGE.md): no exceptions/RTTI, nothing here may be used from the
 * signal handler, and hot futex paths stay hand-written. */
#include <utility>
#include <new>
#include <signal.h>
#include <poll.h>
#include <sys/types.h>
#define SIG_SUSPEND (SIGRTMIN + 4)  /* SuspendThread / TerminateThread stop signal (process_suspend.cpp) */
#define SIG_IOWAKE (SIGRTMIN + 7)   /* kicks a thread out of a blocking Winsock or synchronous I/O wait (no-op handler) */
void tt_iowake_prepare(void);       /* installs its handler (idempotent) */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread void *tt_sio_io;    /* the IO_STATUS_BLOCK of the NT I/O call in progress (tt::SyncIoBlock) */
void tt_sio_drop(struct tt_thread *t);   /* a SyncIo mark whose owner is gone (unwound, the thread exits): cleared */
namespace tt {

/* Clears the magic of an object about to be freed, so that a later call with the stale handle fails as on Windows
 * (ERROR_INVALID_HANDLE & co.). A plain store before delete/free is dead to the compiler and was removed (GCC's
 * dead store elimination: a double close passed the check and freed again; found with make asan). */
template<class T> static inline void kill_magic(T &m) { *(volatile T *)&m = 0; }

/* a call into the program from inside a no-suspend region (DllMain and TLS callbacks under the loader lock):
 * for its duration the thread can be stopped like any thread running the program's code */
class AppCall {
    int saved_;
#ifdef __x86_64__
    uintptr_t sys_prev_ = 0;
#endif
public:
    __attribute__((always_inline)) AppCall() : saved_(tt_nosuspend) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_nosuspend = 0; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_app_call_pending(saved_ != 0);   /* (a thread that was ended does not come back) */
#ifdef __x86_64__
        uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t lo = tt_sys_stack_lo, top = tt_sys_stack_top;
        if (__builtin_expect(lo && sp >= lo && sp <= top, 0)) {
            sys_prev_ = tt_sys_stack_cur;
            uintptr_t nxt = (sp - 512u) & ~(uintptr_t)15u;
            if (nxt >= lo && nxt < sys_prev_) tt_sys_stack_cur = nxt;
        }
#endif
    }
    __attribute__((always_inline)) ~AppCall() {
#ifdef __x86_64__
        if (__builtin_expect(sys_prev_ != 0, 0)) tt_sys_stack_cur = sys_prev_;
#endif
        tt_nosuspend = saved_; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    AppCall(const AppCall &) = delete;
    AppCall &operator=(const AppCall &) = delete;
};

/* scoped pthread mutex; unlock() releases early */
class ScopedLock {
    pthread_mutex_t *m_;
public:
    __attribute__((always_inline)) explicit ScopedLock(pthread_mutex_t &m) : m_(&m) { ::tt_mutex_lock_ms(m_); }
    __attribute__((always_inline)) ~ScopedLock() { if (m_) ::tt_mutex_unlock_ms(m_); }
    __attribute__((always_inline)) void unlock() { if (m_) { ::tt_mutex_unlock_ms(m_); m_ = nullptr; } }
    ScopedLock(const ScopedLock &) = delete;
    ScopedLock &operator=(const ScopedLock &) = delete;
};

/* owning UTF-8 copy of a UTF-16 string (nullptr in, nullptr out) */
class U8 {
    char *s_;
public:
    explicit U8(const WCHAR *w, int len = -1) : s_(w ? tt_w2u(w, len) : nullptr) {}
    ~U8() { free(s_); }
    U8(U8 &&o) noexcept : s_(o.s_) { o.s_ = nullptr; }
    U8(const U8 &) = delete;
    U8 &operator=(const U8 &) = delete;
    const char *c_str() const { return s_; }
    operator const char *() const { return s_; }
    char *release() { char *r = s_; s_ = nullptr; return r; }
};

/* owning UTF-16 copy of a UTF-8 string */
class U16 {
    WCHAR *w_;
public:
    explicit U16(const char *s, int len = -1) : w_(s ? tt_u2w(s, len) : nullptr) {}
    ~U16() { free(w_); }
    U16(U16 &&o) noexcept : w_(o.w_) { o.w_ = nullptr; }
    U16(const U16 &) = delete;
    U16 &operator=(const U16 &) = delete;
    const WCHAR *c_str() const { return w_; }
    operator const WCHAR *() const { return w_; }
    WCHAR *release() { WCHAR *r = w_; w_ = nullptr; return r; }
};

/* owning UTF-16 copy of an "A" string (ANSI code page, or cp) */
class A16 {
    WCHAR *w_;
public:
    explicit A16(const char *s, int len = -1, unsigned cp = tt_acp) : w_(s ? tt_a2w(s, len, cp) : nullptr) {}
    ~A16() { free(w_); }
    A16(const A16 &) = delete;
    A16 &operator=(const A16 &) = delete;
    const WCHAR *c_str() const { return w_; }
    operator const WCHAR *() const { return w_; }
    WCHAR *release() { WCHAR *r = w_; w_ = nullptr; return r; }
};
/* owning "A" copy (ANSI code page, or cp) of a UTF-16 string */
class A8 {
    char *s_;
public:
    explicit A8(const WCHAR *w, int len = -1, unsigned cp = tt_acp) : s_(w ? tt_w2a(w, len, cp) : nullptr) {}
    ~A8() { free(s_); }
    A8(const A8 &) = delete;
    A8 &operator=(const A8 &) = delete;
    const char *c_str() const { return s_; }
    operator const char *() const { return s_; }
    char *release() { char *r = s_; s_ = nullptr; return r; }
};
/* an "A" string as UTF-8 for Titania's internals: the string itself when the code page is UTF-8 or the
 * string ASCII (no allocation: these sit on every A file and object call), else a converted copy
 * (NUL-terminated strings only) */
class AU {
    const char *p_; char *own_;
public:
    explicit AU(const char *s, unsigned cp = tt_acp) : p_(s), own_(nullptr) { if (s && !tt_au_same(s, cp)) p_ = own_ = tt_a2u(s, -1, cp); }
    ~AU() { free(own_); }
    AU(const AU &) = delete;
    AU &operator=(const AU &) = delete;
    const char *c_str() const { return p_; }
    operator const char *() const { return p_; }
};
/* a UTF-8 string from Titania's internals as an "A" string (ANSI code page, or cp) */
class UA {
    const char *p_; char *own_;
public:
    explicit UA(const char *s, unsigned cp = tt_acp) : p_(s), own_(nullptr) { if (s && !tt_au_same(s, cp)) p_ = own_ = tt_u2a(s, -1, cp); }
    ~UA() { free(own_); }
    UA(const UA &) = delete;
    UA &operator=(const UA &) = delete;
    const char *c_str() const { return p_; }
    operator const char *() const { return p_; }
};

/* owning malloc'd pointer */
template <typename T> class Malloc {
    T *p_;
public:
    explicit Malloc(T *p = nullptr) : p_(p) {}
    ~Malloc() { free(p_); }
    Malloc(const Malloc &) = delete;
    Malloc &operator=(const Malloc &) = delete;
    T *get() const { return p_; }
    operator T *() const { return p_; }
    T *release() { T *r = p_; p_ = nullptr; return r; }
};

/* reference to a kernel object; releases on scope exit */
class Ref {
    tt_object *p_;
public:
    Ref() : p_(nullptr) {}
    explicit Ref(tt_object *o) : p_(o) {}
    __attribute__((always_inline)) ~Ref() { if (p_) tt_object_release(p_); }
    Ref(Ref &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    __attribute__((always_inline)) Ref &operator=(Ref &&o) noexcept { if (this != &o) { if (p_) tt_object_release(p_); p_ = o.p_; o.p_ = nullptr; } return *this; }
    Ref(const Ref &) = delete;
    Ref &operator=(const Ref &) = delete;
    tt_object *operator->() const { return p_; }
    tt_object *get() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
    tt_object *release() { tt_object *r = p_; p_ = nullptr; return r; }
};
inline Ref handle(HANDLE h, int type = 0) { return Ref(tt_handle_get(h, type)); }
}   /* namespace tt */
static inline bool tt_is_pseudo_token(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -4 || v == -5 || v == -6;
}
static inline bool tt_is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}
static inline WINAPI NTSTATUS tt_nt_ref(HANDLE h, int want_type, tt::Ref &out)
{
    out = tt::Ref();
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1) return want_type == TT_OBJ_PROCESS ? 0 : (NTSTATUS)0xC0000024;
    if (v == -2) return want_type == TT_OBJ_THREAD ? 0 : (NTSTATUS)0xC0000024;
    if (v == -4 || v == -5 || v == -6) return (NTSTATUS)0xC0000024;
    out = tt::handle(h, 0);
    if (!out) return (NTSTATUS)0xC0000008;
    if (want_type && out->type != want_type) { out = tt::Ref(); return (NTSTATUS)0xC0000024; }
    return 0;
}
namespace tt {
/* Synchronous I/O that CancelSynchronousIo / NtCancelSynchronousIoFile end (iocp.cpp). A synchronous handle's path that
 * blocks waits through one of these instead of poll()/read()/write(): the first wait marks the thread (t->sio = 1), a
 * cancel turns that into 2 and kicks it with SIG_IOWAKE, which the thread keeps blocked except inside ppoll, so a kick
 * sent before the wait starts is not lost. Nothing is marked and no syscall added until a call would block; a call
 * whose data is there never registers. Cancelled: -1 with errno ECANCELED (the caller fails with
 * ERROR_OPERATION_ABORTED / STATUS_CANCELLED). on false (an overlapped handle, which Windows' CancelSynchronousIo does
 * not reach): plain waits. Readiness wins over a cancel that comes at the same time, as an IRP completing first. */
class SyncIo {
public:
    explicit SyncIo(bool on = true) : on_(on) {}
    ~SyncIo() { if (own_) end(); }
    SyncIo(const SyncIo &) = delete;
    SyncIo &operator=(const SyncIo &) = delete;
    bool begin();                                       /* mark the thread now (Winsock's own ppoll); false: not cancellable */
    bool cancelled() const { return t_ && (__atomic_load_n(&t_->sio, __ATOMIC_ACQUIRE) & 3) == 2; }
    const sigset_t *open_mask() const { return &open_; }   /* after begin(): the mask for ppoll (SIG_IOWAKE open) */
    int poll(struct pollfd *p, unsigned long n, int ms);   /* poll(); -1/ECANCELED */
    /* a read on a fd that may block (pipe, FIFO, terminal, device). *hint: the caller's memory for this fd, NO_NOWAIT
     * once RWF_NOWAIT failed with EOPNOTSUPP (terminals): later calls poll first, then read */
    enum { NO_NOWAIT = 4 };
    ssize_t read(int fd, void *buf, size_t n, uint8_t *hint = nullptr);
    ssize_t write(int fd, const void *buf, size_t n, uint8_t *hint = nullptr);   /* the same for writes: all of n unless cancelled or failed */
private:
    void end();
    bool on_, own_ = false;
    tt_thread *t_ = nullptr;
    sigset_t open_;
};
/* around an NT I/O call: its IO_STATUS_BLOCK, which NtCancelSynchronousIoFile can name (SyncIo::begin publishes it;
 * two thread-local stores, nothing for calls that never wait) */
struct SyncIoBlock {
    void *prev;
    explicit SyncIoBlock(void *io) : prev(tt_sio_io) { tt_sio_io = io; }
    ~SyncIoBlock() { tt_sio_io = prev; }
    SyncIoBlock(const SyncIoBlock &) = delete;
    SyncIoBlock &operator=(const SyncIoBlock &) = delete;
};
}   /* namespace tt */
inline struct tt_event_state *tt_evs(const tt::Ref &r) { return tt_evs(r.get()); }
inline struct tt_mutex_state *tt_mxs(const tt::Ref &r) { return tt_mxs(r.get()); }
inline struct tt_sem_state *tt_sms(const tt::Ref &r) { return tt_sms(r.get()); }
namespace tt {

/* zeroed allocation without casts */
template <typename T> inline T *zalloc(size_t n = 1) { return static_cast<T *>(calloc(n, sizeof(T))); }

/* Checked-overflow integer arithmetic.
 * *_overflow return true on overflow (matching __builtin_*_overflow).
 * checked_* return true on success (no overflow) and only update *out on success. */
template <typename A, typename B, typename R>
constexpr bool add_overflow(A a, B b, R *out) noexcept { return __builtin_add_overflow(a, b, out); }
template <typename A, typename B, typename R>
constexpr bool sub_overflow(A a, B b, R *out) noexcept { return __builtin_sub_overflow(a, b, out); }
template <typename A, typename B, typename R>
constexpr bool mul_overflow(A a, B b, R *out) noexcept { return __builtin_mul_overflow(a, b, out); }

template <typename A, typename B, typename R>
constexpr bool checked_add(A a, B b, R *out) noexcept
{
    R tmp{};
    if (__builtin_add_overflow(a, b, &tmp)) return false;
    *out = tmp;
    return true;
}
template <typename A, typename B, typename R>
constexpr bool checked_sub(A a, B b, R *out) noexcept
{
    R tmp{};
    if (__builtin_sub_overflow(a, b, &tmp)) return false;
    *out = tmp;
    return true;
}
template <typename A, typename B, typename R>
constexpr bool checked_mul(A a, B b, R *out) noexcept
{
    R tmp{};
    if (__builtin_mul_overflow(a, b, &tmp)) return false;
    *out = tmp;
    return true;
}

/* Bounds-checked, unaligned-safe little-endian binary reader cursor.
 * All bounds checks use subtraction form (n <= len_ - pos_) so 32-bit size_t/pointer addition
 * never wraps on i386. */
class ByteReader {
    const uint8_t *base_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
public:
    ByteReader() noexcept = default;
    ByteReader(const void *base, size_t len) noexcept
        : base_(static_cast<const uint8_t *>(base)), len_(base ? len : 0), pos_(0) {}

    const uint8_t *data() const noexcept { return base_; }
    const uint8_t *cur() const noexcept { return base_ ? base_ + pos_ : nullptr; }
    size_t size() const noexcept { return len_; }
    size_t pos() const noexcept { return pos_; }
    size_t remaining() const noexcept { return len_ - pos_; }
    bool eof() const noexcept { return pos_ == len_; }
    bool has(size_t n) const noexcept { return n <= len_ - pos_; }

    bool skip(size_t n) noexcept
    {
        if (n > len_ - pos_) return false;
        pos_ += n;
        return true;
    }
    bool seek(size_t off) noexcept
    {
        if (off > len_) return false;
        pos_ = off;
        return true;
    }
    bool align(size_t a) noexcept
    {
        if (a <= 1) return true;
        size_t rem = pos_ % a;
        return !rem || skip(a - rem);
    }
    const uint8_t *peek_slice(size_t n) const noexcept
    {
        if (n > len_ - pos_) return nullptr;
        return base_ ? base_ + pos_ : nullptr;
    }
    const uint8_t *read_slice(size_t n) noexcept
    {
        if (n > len_ - pos_) return nullptr;
        const uint8_t *p = base_ ? base_ + pos_ : nullptr;
        pos_ += n;
        return p;
    }
    bool read_bytes(void *dst, size_t n) noexcept
    {
        if (n > len_ - pos_) return false;
        if (n) {
            if (!dst) return false;
            memcpy(dst, base_ + pos_, n);
        }
        pos_ += n;
        return true;
    }
    bool read_u8(uint8_t *out) noexcept { return out && read_bytes(out, 1); }
    bool read_u16(uint16_t *out) noexcept { return out && read_bytes(out, 2); }
    bool read_u32(uint32_t *out) noexcept { return out && read_bytes(out, 4); }
    bool read_u64(uint64_t *out) noexcept { return out && read_bytes(out, 8); }
    bool read_i32(int32_t *out) noexcept { return out && read_bytes(out, 4); }

    bool sub(size_t n, ByteReader *out) noexcept
    {
        if (!out || n > len_ - pos_) return false;
        *out = ByteReader(base_ ? base_ + pos_ : nullptr, n);
        pos_ += n;
        return true;
    }
    ByteReader sub(size_t n) noexcept
    {
        ByteReader r;
        sub(n, &r);
        return r;
    }
};

/* Atomic lazy builtin function lookup (acquire/release). The slow path is noinline ms_abi/stdcall
 * so hot WINAPI callers do not spill xmm6-15 on the fast path. */
inline __attribute__((noinline)) WINAPI void *builtin_lookup_slow_(void **slot, const char *dll, const char *sym) noexcept
{
    void *f = tt_builtin_lookup(dll, sym);
    __atomic_store_n(slot, f, __ATOMIC_RELEASE);
    return f;
}
template <class FnPtr>
inline FnPtr builtin_fn(void *&cache, const char *dll, const char *sym) noexcept
{
    void *f = __atomic_load_n(&cache, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!f, 0)) f = builtin_lookup_slow_(&cache, dll, sym);
    return reinterpret_cast<FnPtr>(f);
}

#ifdef __x86_64__
extern "C" WINAPI void *tt_ntb_guest_scratch(size_t sz, size_t align);   /* loader.cpp: guest-stack scratch inside tt_ntb_bridge */
extern "C" WINAPI bool tt_ntb_on_stack_fn(uintptr_t sp);                 /* loader.cpp: sp is on host bridge stack */
#endif
extern "C" WINAPI __attribute__((visibility("hidden"))) void *tt_guest_scratch_alloc_slow(size_t sz, uintptr_t frame, void *undo_slot);
extern "C" WINAPI __attribute__((visibility("hidden"))) void  tt_guest_scratch_free_slow(void *ptr, void *undo_slot);

/* Guest-addressable scratch (< tt_probe_user_max()): uses tt_ntb_bridge's guest-stack scratch when
 * running on the host bridge stack, local stack on guest threads, and tt_heap_alloc fallback otherwise.
 * Heap fallback registers an UnwindUndo entry out-of-line via tt_guest_scratch_{alloc,free}_slow (zero
 * unwind overhead or codegen bloat on the stack fast path); public `heap` remains false so legacy
 * caller-side UnwindUndo(gs.heap ? gs.get() : nullptr, ...) never double-free. */
template <typename T>
struct GuestScratch {
    T local;
    T *ptr;
    bool heap;
private:
    bool owned_heap_;
#if !TT_64
    uintptr_t undo_rec_[3];
#endif
    [[gnu::always_inline]] void *undo_slot_() noexcept {
#if !TT_64
        return undo_rec_;
#else
        return &owned_heap_;
#endif
    }
public:
    [[gnu::always_inline]] GuestScratch() noexcept : local{}, ptr(&local), heap(false), owned_heap_(false) {
#ifdef __x86_64__
        if (void *gs = tt_ntb_guest_scratch(sizeof(T), alignof(T))) {
            ptr = (T *)gs;
            return;
        }
#endif
        uintptr_t umax = tt_probe_user_max();
        uintptr_t p = (uintptr_t)ptr;
        bool on_host = ::tt_syscall_on_stack(p);
#ifdef __x86_64__
        on_host = on_host || tt_ntb_on_stack_fn(p);
#endif
        if (__builtin_expect(on_host || p > umax || umax - p < sizeof(T) - 1u, 0)) {
            ptr = (T *)tt_guest_scratch_alloc_slow(sizeof(T), (uintptr_t)__builtin_frame_address(0), undo_slot_());
            owned_heap_ = (ptr != nullptr);
        }
    }
    [[gnu::always_inline]] ~GuestScratch() noexcept {
        if (__builtin_expect(owned_heap_, 0))
            tt_guest_scratch_free_slow(ptr, undo_slot_());
    }
    GuestScratch(const GuestScratch &) = delete;
    GuestScratch &operator=(const GuestScratch &) = delete;
    T *operator->() noexcept { return ptr; }
    T *get() noexcept { return ptr; }
    explicit operator bool() const noexcept { return ptr != nullptr; }
};

} /* namespace tt */

extern "C" WINAPI DWORD tt_ntstatus_to_dos_error_ms(NTSTATUS s);
static inline __attribute__((always_inline)) DWORD tt_ntstatus_to_dos_error(NTSTATUS s) { return tt_ntstatus_to_dos_error_ms(s); }
WINAPI DWORD tt_set_last_nt_error(NTSTATUS s);
WINAPI bool tt_stop_due(void);
WINAPI int  tt_console_kind(HANDLE h);
WINAPI bool tt_console_attached(void);
WINAPI int  tt_ktm_tx_state(HANDLE h);
WINAPI bool tt_kuser_page(void);
WINAPI bool tt_process_is_terminating(void);
WINAPI bool tt_process_only_exiter(void);
WINAPI bool tt_numa_node_ok(DWORD node);

/* Hook-detected ntdll forwarding (loader.cpp): zero overhead when ntdll is unpatched; routes Win32 file/handle APIs
 * through guest-hooked in-image ntdll exports (e.g. Denuvo VFS hooks on NtCreateFile/NtReadFile/NtQueryInformationFile). */
extern bool tt_ntdll_patched;
void tt_note_ntdll_write(const void *addr, size_t size);
WINAPI void *tt_ntdll_export_in_image(void **slot, const char *name);
WINAPI void *tt_ntdll_hooked_slow(void **slot, const char *name);
static inline void *tt_ntdll_hooked(void **slot, const char *name)
{
    if (__builtin_expect(!__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 1)) return nullptr;
    return tt_ntdll_hooked_slow(slot, name);
}

#define TT_BUILTIN_FN(dll, sym, ret, ...)                                                         \
    ([]() noexcept -> ret (WINAPI *)(__VA_ARGS__) {                                               \
        static void *slot_ = nullptr;                                                             \
        return ::tt::builtin_fn<ret (WINAPI *)(__VA_ARGS__)>(slot_, (dll), #sym);                 \
    }())
#define TT_BUILTIN_CDECL(dll, sym, ret, ...)                                                      \
    ([]() noexcept -> ret (CDECL *)(__VA_ARGS__) {                                                \
        static void *slot_ = nullptr;                                                             \
        return ::tt::builtin_fn<ret (CDECL *)(__VA_ARGS__)>(slot_, (dll), #sym);                  \
    }())
