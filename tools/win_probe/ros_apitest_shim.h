/* ros_apitest_shim.h: the test framework and the few NT definitions ReactOS apitests need, so the units
 * replay_reactos.py UNITS selects build with the plain Windows SDK (MSVC /MT; mingw-w64 for "check") instead of
 * RosBE + the NDK (Blueprint #16). It stands in for ReactOS's apitest.h, wine/test.h, pseh2.h and ndk/*.h and
 * each DLL's precomp.h ("replay_reactos.py stage" points them all here).
 *
 * Wine's test.h semantics on Windows (broken(x) is x on both sides), its output ("file.c:N: Test failed: ...",
 * the "tests executed" summary) and exit code (the failures, at most 255). Only what the units use is here: a
 * unit added later that needs more fails "replay_reactos.py check". The testlist (STANDALONE) adds main():
 *   ros_<dll>.exe --list-tests      the test names, one per line
 *   ros_<dll>.exe <test> [args]     runs one test (args: for tests that start themselves, winetest_get_mainargs)
 */
#ifndef ROS_APITEST_SHIM_H
#define ROS_APITEST_SHIM_H

#ifndef WIN32_NO_STATUS
#define WIN32_NO_STATUS
#endif
#ifndef OEMRESOURCE
#define OEMRESOURCE
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <assert.h>
#include <float.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <strsafe.h>

#ifdef _MSC_VER
#define ROS_TLS __declspec(thread)
#else
#define ROS_TLS __thread    /* mingw-w64 is only "check"'s compiler */
#endif

/* ---- NT basics (no winternl.h: its MS and mingw versions differ, these are the same for both) ---- */
#define _NTDEF_     /* for ntsecapi.h/subauth.h: UNICODE_STRING & co. come from here */
typedef LONG NTSTATUS, *PNTSTATUS;
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
typedef struct _UNICODE_STRING { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;
typedef struct _STRING { USHORT Length, MaximumLength; PCHAR Buffer; } STRING, *PSTRING, ANSI_STRING, *PANSI_STRING,
    OEM_STRING, *POEM_STRING;
typedef const STRING *PCANSI_STRING, *PCOEM_STRING;
typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length; HANDLE RootDirectory; PUNICODE_STRING ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;
typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; }
    IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
#define OBJ_CASE_INSENSITIVE 0x40
#define InitializeObjectAttributes(p, n, a, r, s) do { (p)->Length = sizeof(OBJECT_ATTRIBUTES); \
    (p)->RootDirectory = (r); (p)->Attributes = (a); (p)->ObjectName = (n); (p)->SecurityDescriptor = (s); \
    (p)->SecurityQualityOfService = NULL; } while (0)
#define NtCurrentProcess() ((HANDLE)(LONG_PTR)-1)
#define NtCurrentPeb() (*(struct _PEB **)((PBYTE)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x60 : 0x30)))
#define RtlGetProcessHeap() GetProcessHeap()
#define RtlInitEmptyUnicodeString(s, b, n) do { (s)->Length = 0; (s)->MaximumLength = (n); (s)->Buffer = (b); } while (0)
#define RtlEqualLuid(a, b) ((a)->LowPart == (b)->LowPart && (a)->HighPart == (b)->HighPart)
#define MAXUSHORT 0xffff
#define PAGE_SIZE 0x1000
#define PAGE_ROUND_DOWN(x) (((ULONG_PTR)(x)) & ~((ULONG_PTR)PAGE_SIZE - 1))
#define PAGE_ROUND_UP(x) ((((ULONG_PTR)(x)) + PAGE_SIZE - 1) & ~((ULONG_PTR)PAGE_SIZE - 1))
#define IsReactOS() is_reactos()
#define FILE_OPEN_IF 3
#define FILE_NON_DIRECTORY_FILE 0x40
typedef enum _RTL_PATH_TYPE { RtlPathTypeUnknown, RtlPathTypeUncAbsolute, RtlPathTypeDriveAbsolute,
    RtlPathTypeDriveRelative, RtlPathTypeRooted, RtlPathTypeRelative, RtlPathTypeLocalDevice,
    RtlPathTypeRootLocalDevice } RTL_PATH_TYPE;
typedef struct _RTL_RELATIVE_NAME_U { UNICODE_STRING RelativeName; HANDLE ContainingDirectory; PVOID CurDirRef; }
    RTL_RELATIVE_NAME_U, *PRTL_RELATIVE_NAME_U;
typedef enum _OBJECT_INFORMATION_CLASS { ObjectBasicInformation } OBJECT_INFORMATION_CLASS;
typedef struct _OBJECT_BASIC_INFORMATION {
    ULONG Attributes; ACCESS_MASK GrantedAccess; ULONG HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    ULONG Reserved[3]; ULONG NameInfoSize, TypeInfoSize, SecurityDescriptorSize; LARGE_INTEGER CreationTime;
} OBJECT_BASIC_INFORMATION, *POBJECT_BASIC_INFORMATION;
/* ntdll exports the units call: as in the DDK/NDK, each in replay_reactos.py NTDLL with its i386 size */
NTSYSAPI VOID NTAPI RtlInitUnicodeString(PUNICODE_STRING, PCWSTR);
NTSYSAPI BOOLEAN NTAPI RtlFreeHeap(PVOID, ULONG, PVOID);
NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);
NTSYSAPI NTSTATUS NTAPI RtlUnicodeStringToAnsiString(PANSI_STRING, PCUNICODE_STRING, BOOLEAN);
NTSYSAPI ULONG NTAPI RtlGetFullPathName_U(PCWSTR, ULONG, PWSTR, PWSTR *);
NTSYSAPI ULONG NTAPI RtlGetLongestNtPathLength(VOID);
NTSYSAPI RTL_PATH_TYPE NTAPI RtlDetermineDosPathNameType_U(PCWSTR);
NTSYSAPI BOOLEAN NTAPI RtlDosPathNameToNtPathName_U(PCWSTR, PUNICODE_STRING, PCWSTR *, PRTL_RELATIVE_NAME_U);
NTSYSAPI VOID NTAPI RtlReleaseRelativeName(PRTL_RELATIVE_NAME_U);
NTSYSAPI BOOLEAN NTAPI RtlIsNameLegalDOS8Dot3(PCUNICODE_STRING, POEM_STRING, PBOOLEAN);
NTSYSAPI NTSTATUS NTAPI NtClose(HANDLE);
NTSYSAPI NTSTATUS NTAPI NtCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                     ULONG, ULONG, ULONG, PVOID, ULONG);
NTSYSAPI NTSTATUS NTAPI NtOpenKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
NTSYSAPI NTSTATUS NTAPI NtQueryObject(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
NTSYSAPI NTSTATUS NTAPI NtAllocateVirtualMemory(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
NTSYSAPI NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG);
NTSYSAPI NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);

/* ---- test framework ---- */
#ifdef __cplusplus
extern "C" {
#endif
struct test { const char *name; void (*func)(void); };
extern const struct test winetest_testlist[];
extern LONG winetest_successes, winetest_failures, winetest_skipped;
void winetest_set_location(const char *file, int line);
void winetest_ok(int condition, const char *msg, ...);
void winetest_skip(const char *msg, ...);
void winetest_trace(const char *msg, ...);
int winetest_get_mainargs(char ***pargv);
#ifdef __cplusplus
}
#endif

#define START_TEST(name) void func_##name(void)
#define ok_(file, line) (winetest_set_location(file, line), 0) ? (void)0 : winetest_ok
#define skip_(file, line) (winetest_set_location(file, line), 0) ? (void)0 : winetest_skip
#define trace_(file, line) (winetest_set_location(file, line), 0) ? (void)0 : winetest_trace
#define ok ok_(__FILE__, __LINE__)
#define skip skip_(__FILE__, __LINE__)
#define win_skip skip_(__FILE__, __LINE__)
#define trace trace_(__FILE__, __LINE__)
#define broken(c) ((c) != 0)
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif
#define is_reactos() (*(unsigned *)((size_t)0x7FFE0FFC) == 0x8EAC705)
#define KUSER_SHARED_DATA_UMPTR 0x7FFE0000
#define GetMajorNTVersion() (*(ULONG *)(KUSER_SHARED_DATA_UMPTR + 0x026C))
#define GetMinorNTVersion() (*(ULONG *)(KUSER_SHARED_DATA_UMPTR + 0x0270))
#define GetNTVersion() ((GetMajorNTVersion() << 8) | GetMinorNTVersion())
#define InvalidPointer ((PVOID)0x5555555555555555ULL)

/* wine/test.h's and apitest.h's checks */
#define ok_hex_(file, line, expression, result) do { int _value = (expression); int _result = (result); \
    ok_(file, line)(_value == _result, "Wrong value for '%s', expected: " #result " (0x%x), got: 0x%x\n", \
                    #expression, _result, _value); } while (0)
#define ok_dec_(file, line, expression, result) do { int _value = (expression); int _result = (result); \
    ok_(file, line)(_value == _result, "Wrong value for '%s', expected: " #result " (%d), got: %d\n", \
                    #expression, _result, _value); } while (0)
#define ok_ptr_(file, line, expression, result) do { const void *_value = (expression); \
    const void *_result = (result); ok_(file, line)(_value == _result, \
    "Wrong value for '%s', expected: " #result " (%p), got: %p\n", #expression, _result, _value); } while (0)
#define ok_size_t_(file, line, expression, result) do { size_t _value = (expression); size_t _result = (result); \
    ok_(file, line)(_value == _result, "Wrong value for '%s', expected: " #result " (%Ix), got: %Ix\n", \
                    #expression, _result, _value); } while (0)
#define ok_hex(e, r) ok_hex_(__FILE__, __LINE__, e, r)
#define ok_dec(e, r) ok_dec_(__FILE__, __LINE__, e, r)
#define ok_ptr(e, r) ok_ptr_(__FILE__, __LINE__, e, r)
#define ok_size_t(e, r) ok_size_t_(__FILE__, __LINE__, e, r)
#define ok_long(e, r) ok_hex(e, r)
#define ok_int(e, r) ok_dec(e, r)
#define ok_ntstatus(s, e) ok_hex(s, e)
#define ok_err(error) \
    ok(GetLastError() == (error), "Wrong last error. Expected " #error ", got 0x%lx\n", GetLastError())
#define ok_str(x, y) ok(strcmp(x, y) == 0, "Wrong string. Expected '%s', got '%s'\n", y, x)
#define ok_wstr(x, y) ok(wcscmp(x, y) == 0, "Wrong string. Expected '%S', got '%S'\n", y, x)
#define ok_eq_print(value, expected, spec) \
    ok((value) == (expected), #value " = " spec ", expected " spec "\n", value, expected)
#define ok_eq_pointer(v, e) ok_eq_print(v, e, "%p")
#define ok_eq_int(v, e) ok_eq_print(v, e, "%d")
#define ok_eq_uint(v, e) ok_eq_print(v, e, "%u")
#define ok_eq_long(v, e) ok_eq_print(v, e, "%ld")
#define ok_eq_ulong(v, e) ok_eq_print(v, e, "%lu")
#define ok_eq_char(v, e) ok_eq_print(v, e, "%c")
#define ok_eq_wchar(v, e) ok_eq_print(v, e, "%C")
#define ok_eq_hex(v, e) ok_eq_print((unsigned long)(v), (unsigned long)(e), "0x%08lx")
#define ok_eq_size(v, e) ok_eq_print((SIZE_T)(v), (SIZE_T)(e), "%Iu")
#define ok_eq_bool(v, e) ok((v) == (e), #v " = %s, expected %s\n", (v) ? "TRUE" : "FALSE", (e) ? "TRUE" : "FALSE")
#define ok_eq_str(v, e) ok(!strcmp(v, e), #v " = \"%s\", expected \"%s\"\n", v, e)
#define ok_eq_wstr(v, e) ok(!wcscmp(v, e), #v " = \"%ls\", expected \"%ls\"\n", v, e)
/* gdi32's precomp.h */
#define CLIPRGN 1
#define TEST(x) ok(x, #x "\n")

/* apitest.h's StartSeh/EndSeh over PSEH2: MSVC's own SEH; mingw (compile check only) runs the body unguarded */
#ifdef _MSC_VER
#define _SEH2_TRY __try
#define _SEH2_EXCEPT(f) __except(f)
#define _SEH2_GetExceptionCode() GetExceptionCode()
#else
#define _SEH2_TRY if (1)
#define _SEH2_EXCEPT(f) else if ((f) && 0)
#define _SEH2_GetExceptionCode() ((NTSTATUS)0)
#endif
#define _SEH2_END
#define StartSeh() { NTSTATUS ExceptionStatus = STATUS_SUCCESS; _SEH2_TRY {
#define EndSeh(ExpectedStatus) } _SEH2_EXCEPT(EXCEPTION_EXECUTE_HANDLER) { \
    ExceptionStatus = _SEH2_GetExceptionCode(); } _SEH2_END; \
    ok(ExceptionStatus == (ExpectedStatus), "Exception 0x%08lx, expected 0x%08lx\n", ExceptionStatus, \
       (ExpectedStatus)); }

#ifdef STANDALONE   /* the generated testlist.c: the framework's state and main() */
LONG winetest_successes, winetest_failures, winetest_skipped;
static int winetest_argc;
static char **winetest_argv;
static ROS_TLS const char *winetest_file;
static ROS_TLS int winetest_line;

void winetest_set_location(const char *file, int line)
{
    const char *p = file;
    for (; *file; file++)   /* the basename: __FILE__ may be a full path */
        if (*file == '\\' || *file == '/')
            p = file + 1;
    winetest_file = p;
    winetest_line = line;
}

/* one write per line: lines from concurrent threads never interleave */
static void winetest_print(const char *kind, const char *msg, va_list args)
{
    char buf[4096];
    int n = _snprintf(buf, sizeof(buf) - 1, "%s:%d: %s", winetest_file, winetest_line, kind);
    if (n < 0 || n >= (int)sizeof(buf) - 1)
        n = 0;
    _vsnprintf(buf + n, sizeof(buf) - 1 - n, msg, args);
    buf[sizeof(buf) - 1] = 0;
    fputs(buf, stdout);
}

void winetest_ok(int condition, const char *msg, ...)
{
    va_list args;
    if (condition) {
        InterlockedIncrement(&winetest_successes);
        return;
    }
    va_start(args, msg);
    winetest_print("Test failed: ", msg, args);
    va_end(args);
    InterlockedIncrement(&winetest_failures);
}

void winetest_skip(const char *msg, ...)
{
    va_list args;
    va_start(args, msg);
    winetest_print("Tests skipped: ", msg, args);
    va_end(args);
    InterlockedIncrement(&winetest_skipped);
}

void winetest_trace(const char *msg, ...)
{
    va_list args;
    va_start(args, msg);
    winetest_print("", msg, args);
    va_end(args);
}

int winetest_get_mainargs(char ***pargv)
{
    *pargv = winetest_argv;
    return winetest_argc;
}

int main(int argc, char **argv)
{
    const struct test *t;
    setvbuf(stdout, NULL, _IONBF, 0);
    winetest_argc = argc;
    winetest_argv = argv;
    if (argc >= 2 && !strcmp(argv[1], "--list-tests")) {
        for (t = winetest_testlist; t->name; t++)
            printf("%s\n", t->name);
        return 0;
    }
    for (t = winetest_testlist; t->name && (argc < 2 || strcmp(t->name, argv[1])); t++)
        ;
    if (!t->name) {
        fprintf(stderr, "usage: %s --list-tests | <test> [args]%s%s\n", argv[0], argc < 2 ? "" : "; no test ",
                argc < 2 ? "" : argv[1]);
        return 2;
    }
    /* a crash ends the process (as Wine's test driver has it), no WER or critical-error dialog waits */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    winetest_file = t->name;
    t->func();
    printf("%04lx:%s: %ld tests executed (%ld marked as todo, 0 as flaky, %ld failures), %ld skipped.\n",
           GetCurrentProcessId(), t->name, winetest_successes + winetest_failures, 0L, winetest_failures,
           winetest_skipped);
    return winetest_failures > 255 ? 255 : (int)winetest_failures;
}
#endif /* STANDALONE */
#endif /* ROS_APITEST_SHIM_H */
