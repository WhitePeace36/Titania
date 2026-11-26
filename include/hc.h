/*
 * Halcyon - a Wayland-native Windows compatibility runtime.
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

#define WINAPI   __attribute__((ms_abi))
#define HC_UNUSED __attribute__((unused))

/* ---- basic Windows types (LLP64) ---- */
typedef uint8_t  BYTE, BOOLEAN, UCHAR;
typedef uint16_t WORD, USHORT, WCHAR;
typedef uint32_t DWORD, ULONG, UINT;
typedef int32_t  LONG, INT, BOOL;
typedef int16_t  SHORT;
typedef int64_t  LONGLONG, LONG_PTR, INT_PTR, SSIZE_T;
typedef uint64_t ULONGLONG, ULONG_PTR, UINT_PTR, SIZE_T, DWORD64, ULONG64, DWORD_PTR;
typedef void    *HANDLE, *HMODULE, *HINSTANCE, *LPVOID, *PVOID, *HWND, *HDC, *HMONITOR, *HICON, *HCURSOR, *HBRUSH, *HMENU, *FARPROC;
typedef const void *LPCVOID;
typedef char    *LPSTR;  typedef const char *LPCSTR;
typedef WCHAR   *LPWSTR; typedef const WCHAR *LPCWSTR;
typedef LONG     NTSTATUS;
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
#define ERROR_PATH_NOT_FOUND        3
#define ERROR_ACCESS_DENIED         5
#define ERROR_INVALID_HANDLE        6
#define ERROR_NOT_ENOUGH_MEMORY     8
#define ERROR_NO_MORE_FILES        18
#define ERROR_NOT_SUPPORTED        50
#define ERROR_FILE_EXISTS          80
#define ERROR_INVALID_PARAMETER    87
#define ERROR_CALL_NOT_IMPLEMENTED 120
#define ERROR_INSUFFICIENT_BUFFER 122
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
_Static_assert(offsetof(CONTEXT, Rax) == 0x78, "CONTEXT.Rax");
_Static_assert(offsetof(CONTEXT, Rip) == 0xF8, "CONTEXT.Rip");
_Static_assert(offsetof(CONTEXT, FltSave) == 0x100, "CONTEXT.FltSave");
_Static_assert(sizeof(CONTEXT) == 0x4D0, "CONTEXT size");

#define CONTEXT_AMD64   0x00100000
#define CONTEXT_CONTROL (CONTEXT_AMD64 | 0x1)
#define CONTEXT_INTEGER (CONTEXT_AMD64 | 0x2)
#define CONTEXT_FLOATING_POINT (CONTEXT_AMD64 | 0x8)
#define CONTEXT_FULL (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)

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
typedef struct { USHORT Length, MaximumLength; uint32_t pad; WCHAR *Buffer; } UNICODE_STRING;
typedef struct LIST_ENTRY { struct LIST_ENTRY *Flink, *Blink; } LIST_ENTRY;

/* ---- loader data (enough for code that walks PEB->Ldr) ---- */
typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint; ULONG SizeOfImage, pad0;
    UNICODE_STRING FullDllName, BaseDllName;
    ULONG Flags; USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY;
typedef struct {
    ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
} PEB_LDR_DATA;

typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    HANDLE ConsoleHandle; ULONG ConsoleFlags, pad0;
    HANDLE StdInput, StdOutput, StdError;
    UNICODE_STRING CurrentDirectoryPath; HANDLE CurrentDirectoryHandle;
    UNICODE_STRING DllPath, ImagePathName, CommandLine;
    PVOID Environment;
} RTL_USER_PROCESS_PARAMETERS;
_Static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, ImagePathName) == 0x60, "RUPP.ImagePathName");
_Static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, CommandLine) == 0x70, "RUPP.CommandLine");

/* PEB/TEB are accessed by raw offset: apps and CRTs read fixed offsets. */
#define PEB_SIZE 0x1000
#define PEB_BeingDebugged     0x002
#define PEB_ImageBaseAddress  0x010
#define PEB_Ldr               0x018
#define PEB_ProcessParameters 0x020
#define PEB_ProcessHeap       0x030
#define PEB_NumberOfProcessors 0x0B8
#define PEB_NtGlobalFlag      0x0BC
#define PEB_OSMajorVersion    0x118
#define PEB_OSMinorVersion    0x11C
#define PEB_OSBuildNumber     0x120
#define PEB_OSPlatformId      0x124

#define TEB_SIZE              0x2000
#define TEB_ExceptionList     0x000
#define TEB_StackBase         0x008
#define TEB_StackLimit        0x010
#define TEB_Self              0x030
#define TEB_ClientId          0x040
#define TEB_ThreadLocalStoragePointer 0x058
#define TEB_Peb               0x060
#define TEB_LastErrorValue    0x068
#define TEB_DeallocationStack 0x1478
#define TEB_TlsSlots          0x1480
#define TEB_TlsExpansionSlots 0x1780
#define TLS_MINIMUM_AVAILABLE 64
#define TLS_EXPANSION_SLOTS   1024

/* ---- host thread state ---- */
struct hc_object;
typedef struct hc_thread {
    uint8_t *teb;
    pthread_t pthread;
    pid_t tid;
    struct hc_object *handle_obj;   /* thread object (waitable) */
    DWORD (WINAPI *start)(void *);
    void *arg;
    volatile DWORD exit_code;
    volatile int finished;
    uint32_t wake_seq;              /* futex word for kernel-object waits */
    int suspended;                  /* created with CREATE_SUSPENDED */
    uint32_t resume_futex;
    void **tls_blocks;              /* PE static TLS blocks */
    int tls_count;
    void *exit_jmp;                 /* sigjmp_buf* for ExitThread */
    struct hc_apc *apcs;            /* queued user APCs */
    int in_alertable;
    void *stack_base, *stack_limit;
    struct hc_msgq *msgq;           /* user32 message queue (lazily created) */
    struct hc_thread *next;
} hc_thread;

static inline uint8_t *hc_teb(void) { uint8_t *p; __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p)); return p; }
#define TEB_FIELD(type, off) (*(type *)(hc_teb() + (off)))
static inline hc_thread *hc_current(void) { return *(hc_thread **)(hc_teb() + 0x1FF8); }

static inline void hc_set_last_error(DWORD e) { TEB_FIELD(DWORD, TEB_LastErrorValue) = e; }
static inline DWORD hc_get_last_error(void) { return TEB_FIELD(DWORD, TEB_LastErrorValue); }

/* ---- builtin DLL export registry ---- */
typedef struct { const char *name; void *fn; } hc_export;
typedef struct hc_export_table {
    const char *dll;                 /* canonical lowercase name without .dll, e.g. "kernel32" */
    const hc_export *exports;
    size_t count;
    struct hc_export_table *next;
} hc_export_table;
void hc_register_exports(hc_export_table *t);
#define HC_X(n) { #n, (void *)hc_##n }
#define HC_EXPORTS(dllname, tag, ...)                                                     \
    static const hc_export hc_exp_##tag[] = { __VA_ARGS__ };                                 \
    static hc_export_table hc_tab_##tag = { dllname, hc_exp_##tag,                           \
        sizeof(hc_exp_##tag) / sizeof(hc_exp_##tag[0]), NULL };                               \
    __attribute__((constructor)) static void hc_reg_##tag(void) { hc_register_exports(&hc_tab_##tag); }

/* ---- modules ---- */
typedef struct hc_module {
    char name[64];            /* lowercase base name, e.g. "d3d11.dll" */
    char *unix_path;
    WCHAR *win_path;
    uint8_t *base;
    size_t size;
    bool builtin;
    const char *builtin_group;
    void *entry;
    RUNTIME_FUNCTION *pdata;
    DWORD npdata;
    int tls_index;
    void *tls_dir;
    bool no_thread_calls;
    bool initialized;
    int refcount;
    LDR_DATA_TABLE_ENTRY *ldr;
    struct hc_module *next;
} hc_module;

extern hc_module *hc_modules;
extern hc_module *hc_main_module;
extern pthread_mutex_t hc_loader_lock;
hc_module *hc_load_library(const char *name, DWORD *err);  /* name: win or unix path or bare name */
hc_module *hc_find_module_by_name(const char *name);
hc_module *hc_find_module_by_addr(const void *addr);
hc_module *hc_load_exe(const char *unix_path);
void *hc_get_proc_address(hc_module *m, const char *name, WORD ordinal);
void hc_process_attach_all(void);
void hc_thread_attach_all(hc_thread *t, DWORD reason);
void hc_tls_alloc_for_thread(hc_thread *t);
void *hc_builtin_lookup(const char *dll, const char *func);

/* ---- threads / process ---- */
extern uint8_t *hc_peb;
extern int hc_debug;
hc_thread *hc_thread_setup(void *stack_base, void *stack_limit);  /* alloc TEB and set GS for the calling host thread */
hc_thread *hc_ensure_thread(void);                                /* for foreign host threads calling into PE code */
void hc_thread_list_add(hc_thread *t);
extern hc_thread *hc_threads;
extern pthread_mutex_t hc_threads_lock;
void __attribute__((noreturn)) hc_exit_process(int code);

/* ---- objects / handles ---- */
enum hc_obj_type { HC_OBJ_FREE, HC_OBJ_FILE, HC_OBJ_EVENT, HC_OBJ_MUTEX, HC_OBJ_SEMAPHORE, HC_OBJ_THREAD,
                   HC_OBJ_FIND, HC_OBJ_MAPPING, HC_OBJ_PROCESS, HC_OBJ_TIMER, HC_OBJ_IOCP };
struct hc_waiter_list { hc_thread **v; int n, cap; };
typedef struct hc_object {
    int type;
    int refs;
    char *name;
    struct hc_waiter_list waiters;
    union {
        struct { int fd; char *path; bool delete_on_close; bool is_dir; bool append; } file;
        struct { bool manual, signaled; } event;
        struct { pid_t owner; DWORD recursion; bool abandoned; } mutex;
        struct { LONG count, max; } sem;
        struct { hc_thread *t; } thread;
        struct { void *dir; char *dirpath; char *pattern; void *first; } find;
        struct { int fd; uint64_t size; DWORD prot; } mapping;
        struct { int pidfd; pid_t pid; int status; bool exited; } process;
    } u;
} hc_object;

HANDLE hc_handle_alloc(hc_object *o);
hc_object *hc_handle_get(HANDLE h, int type);   /* type 0 = any; adds a reference */
void hc_object_release(hc_object *o);
hc_object *hc_object_new(int type);
bool hc_handle_close(HANDLE h);
HANDLE hc_std_handle(int fd);
DWORD hc_wait(DWORD count, const HANDLE *handles, bool wait_all, DWORD timeout_ms, bool alertable);
DWORD hc_wait_ex(DWORD count, const HANDLE *handles, bool wait_all, DWORD timeout_ms, bool alertable, bool (*extra)(void));
void hc_thread_wake(hc_thread *t);
void hc_signal_object_locked(hc_object *o);
extern pthread_mutex_t hc_sync_lock;
void hc_thread_finished(hc_thread *t);

/* ---- unicode / paths ---- */
char  *hc_w2u(const WCHAR *w, int len);         /* UTF-16 -> malloc'd UTF-8; len -1 = NUL-terminated */
WCHAR *hc_u2w(const char *s, int len);          /* UTF-8 -> malloc'd UTF-16 */
size_t hc_wcslen(const WCHAR *w);
int    hc_utf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);  /* returns units written (or needed if out==NULL) */
int    hc_utf16_to_utf8(const WCHAR *w, int wlen, char *out, int outlen);
char  *hc_win_to_unix(const char *win);          /* malloc'd; resolves case-insensitively */
char  *hc_unix_to_win(const char *unix_path);    /* malloc'd */
extern char *hc_prefix;                           /* unix path of prefix root */
char  *hc_env_get(const char *name);             /* Windows environment, malloc'd or NULL */
void   hc_env_set(const char *name, const char *value);
extern int hc_argc;
extern char **hc_argv;
DWORD hc_errno_to_win(int e);

/* ---- misc ---- */
void hc_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define HC_TRACE(...) do { if (hc_debug) hc_log(__VA_ARGS__); } while (0)
#define HC_FIXME(...) do { static int once_; if (!once_++) hc_log("fixme: " __VA_ARGS__); } while (0)
uint64_t hc_monotonic_100ns(void);
void hc_init_environment(int argc, char **argv, const char *exe_unix);
extern char  *hc_cmdline_a;
extern WCHAR *hc_cmdline_w;
void hc_seh_init(void);
void hc_memory_register(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base);
void hc_memory_unregister(void *base);
int  hc_futex_wait(uint32_t *addr, uint32_t val, const struct timespec *rel);
int  hc_futex_wake(uint32_t *addr, int n);

/* SEH entry points used from host code */
void hc_raise_status(NTSTATUS code, DWORD flags);
