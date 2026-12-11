/*
 * errcode_oracle.c — Ground-truth Windows 10.0.26100 Core Library Error-Code Oracle
 *
 * Compiles identically with MSVC (cl, x64/x86 on GitHub windows-latest) and
 * MinGW (x86_64/i686-w64-mingw32-gcc locally for Titania).
 *
 * Runs ~350+ deterministic error-code probes across 30+ core Windows libraries
 * and emits stable TSV lines:
 *   case_id \t status(OK|EXC|SKIP) \t ret_hex \t gle_hex \t extra
 *
 * SetLastError(GLE_SENTINEL) is called before every probe so we distinguish
 * "explicitly set ERROR_SUCCESS (0)" from "left LastError untouched (UNCHANGED)".
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _MSC_VER
#include <intrin.h>
#else
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define GLE_SENTINEL 0x55AA1234u

typedef LONG NTSTATUS;
typedef struct _TT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TT_UNICODE_STRING;

typedef struct _TT_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

typedef struct _TT_IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    } u;
    ULONG_PTR Information;
} TT_IO_STATUS_BLOCK;

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

static void *gpa_ord(const char *dll, WORD ord)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, MAKEINTRESOURCEA(ord));
}

static uintptr_t read_teb_ptr(size_t off)
{
#if defined(_MSC_VER)
#  if defined(_WIN64)
    return (uintptr_t)__readgsqword((unsigned long)off);
#  else
    return (uintptr_t)__readfsdword((unsigned long)off);
#  endif
#else
#  if defined(_WIN64)
    uintptr_t v = 0;
    __asm__ __volatile__("movq %%gs:(%1), %0" : "=r"(v) : "r"(off));
    return v;
#  else
    uintptr_t v = 0;
    __asm__ __volatile__("movl %%fs:(%1), %0" : "=r"(v) : "r"(off));
    return v;
#  endif
#endif
}

#ifndef _MSC_VER
static volatile int g_veh_armed = 0;
static jmp_buf g_veh_jmp;
static DWORD g_veh_code = 0;

static LONG CALLBACK oracle_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION ||
            c == EXCEPTION_IN_PAGE_ERROR ||
            c == EXCEPTION_DATATYPE_MISALIGNMENT ||
            c == EXCEPTION_ILLEGAL_INSTRUCTION ||
            c == EXCEPTION_INT_DIVIDE_BY_ZERO ||
            c == STATUS_INVALID_HANDLE ||
            c == 0xC0000008u ||
            c == 0xC000000Du ||
            c == 0xC0000235u) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void emit_ok(const char *id, uint64_t ret, DWORD gle, const char *extra)
{
    if (gle == GLE_SENTINEL)
        printf("%s\tOK\t0x%llx\tUNCHANGED\t%s\n", id, (unsigned long long)ret, extra ? extra : "");
    else
        printf("%s\tOK\t0x%llx\t0x%lx\t%s\n", id, (unsigned long long)ret, (unsigned long)gle, extra ? extra : "");
}

static void emit_exc(const char *id, DWORD code)
{
    printf("%s\tEXC\t0x%lx\t-\t\n", id, (unsigned long)code);
}

#ifdef _MSC_VER
#define PROBE_BEGIN(id_str) do { \
    const char *_pid = (id_str); \
    uint64_t _ret = 0; \
    DWORD _gle = 0; \
    char _extra[128]; _extra[0] = 0; \
    SetLastError(GLE_SENTINEL); \
    __try {
#define PROBE_END() \
        _gle = GetLastError(); \
        emit_ok(_pid, _ret, _gle, _extra); \
    } __except(EXCEPTION_EXECUTE_HANDLER) { \
        emit_exc(_pid, GetExceptionCode()); \
    } \
} while (0)
#else
#define PROBE_BEGIN(id_str) do { \
    const char *_pid = (id_str); \
    volatile uint64_t _ret = 0; \
    DWORD _gle = 0; \
    char _extra[128]; _extra[0] = 0; \
    SetLastError(GLE_SENTINEL); \
    if (setjmp(g_veh_jmp) == 0) { \
        g_veh_armed = 1;
#define PROBE_END() \
        g_veh_armed = 0; \
        _gle = GetLastError(); \
        emit_ok(_pid, _ret, _gle, _extra); \
    } else { \
        emit_exc(_pid, g_veh_code); \
    } \
} while (0)
#endif

static HANDLE g_bogus_h = (HANDLE)(uintptr_t)0xdeadbeefULL;
static HANDLE g_closed_h = NULL;
static WCHAR g_tmp_dir[MAX_PATH];
static WCHAR g_tmp_file[MAX_PATH];

/* ================================================================== 1. ntdll */
static void probe_ntdll(void)
{
    typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
    typedef NTSTATUS (NTAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, PLARGE_INTEGER);
    typedef NTSTATUS (NTAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_NtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtFreeVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtOpenFile)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, TT_IO_STATUS_BLOCK *, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtCreateEvent)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, ULONG, BOOLEAN);
    typedef NTSTATUS (NTAPI *fn_NtSetEvent)(HANDLE, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtCreateSemaphore)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, LONG, LONG);
    typedef NTSTATUS (NTAPI *fn_NtReleaseSemaphore)(HANDLE, LONG, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtOpenKey)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (NTAPI *fn_NtQueryValueKey)(HANDLE, TT_UNICODE_STRING *, ULONG, PVOID, ULONG, PULONG);
    typedef ULONG    (NTAPI *fn_RtlNtStatusToDosError)(NTSTATUS);
    typedef NTSTATUS (NTAPI *fn_RtlDosPathNameToNtPathName_U_WithStatus)(PCWSTR, TT_UNICODE_STRING *, PWSTR *, PVOID);
    typedef void     (NTAPI *fn_RtlFreeUnicodeString)(TT_UNICODE_STRING *);

    fn_NtClose pNtClose = (fn_NtClose)gpa("ntdll.dll", "NtClose");
    fn_NtWaitForSingleObject pWait = (fn_NtWaitForSingleObject)gpa("ntdll.dll", "NtWaitForSingleObject");
    fn_NtQuerySystemInformation pQSI = (fn_NtQuerySystemInformation)gpa("ntdll.dll", "NtQuerySystemInformation");
    fn_NtQueryInformationProcess pQIP = (fn_NtQueryInformationProcess)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_NtQueryInformationThread pQIT = (fn_NtQueryInformationThread)gpa("ntdll.dll", "NtQueryInformationThread");
    fn_NtQueryObject pQO = (fn_NtQueryObject)gpa("ntdll.dll", "NtQueryObject");
    fn_NtQueryVirtualMemory pQVM = (fn_NtQueryVirtualMemory)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_NtAllocateVirtualMemory pAVM = (fn_NtAllocateVirtualMemory)gpa("ntdll.dll", "NtAllocateVirtualMemory");
    fn_NtFreeVirtualMemory pFVM = (fn_NtFreeVirtualMemory)gpa("ntdll.dll", "NtFreeVirtualMemory");
    fn_NtProtectVirtualMemory pPVM = (fn_NtProtectVirtualMemory)gpa("ntdll.dll", "NtProtectVirtualMemory");
    fn_NtOpenFile pOpenFile = (fn_NtOpenFile)gpa("ntdll.dll", "NtOpenFile");
    fn_NtCreateEvent pCreateEvent = (fn_NtCreateEvent)gpa("ntdll.dll", "NtCreateEvent");
    fn_NtSetEvent pSetEvent = (fn_NtSetEvent)gpa("ntdll.dll", "NtSetEvent");
    fn_NtCreateSemaphore pCreateSem = (fn_NtCreateSemaphore)gpa("ntdll.dll", "NtCreateSemaphore");
    fn_NtReleaseSemaphore pRelSem = (fn_NtReleaseSemaphore)gpa("ntdll.dll", "NtReleaseSemaphore");
    fn_NtDuplicateObject pDup = (fn_NtDuplicateObject)gpa("ntdll.dll", "NtDuplicateObject");
    fn_NtOpenKey pOpenKey = (fn_NtOpenKey)gpa("ntdll.dll", "NtOpenKey");
    fn_NtQueryValueKey pQVK = (fn_NtQueryValueKey)gpa("ntdll.dll", "NtQueryValueKey");
    fn_RtlNtStatusToDosError pMapErr = (fn_RtlNtStatusToDosError)gpa("ntdll.dll", "RtlNtStatusToDosError");
    fn_RtlDosPathNameToNtPathName_U_WithStatus pDos2Nt = (fn_RtlDosPathNameToNtPathName_U_WithStatus)gpa("ntdll.dll", "RtlDosPathNameToNtPathName_U_WithStatus");
    fn_RtlFreeUnicodeString pFreeUS = (fn_RtlFreeUnicodeString)gpa("ntdll.dll", "RtlFreeUnicodeString");

    static unsigned char buf[4096];

    PROBE_BEGIN("ntdll.NtClose.null"); _ret = (uint32_t)pNtClose(NULL); PROBE_END();
    PROBE_BEGIN("ntdll.NtClose.bogus"); _ret = (uint32_t)pNtClose(g_bogus_h); PROBE_END();
    PROBE_BEGIN("ntdll.NtClose.curproc"); _ret = (uint32_t)pNtClose(GetCurrentProcess()); PROBE_END();
    PROBE_BEGIN("ntdll.NtWaitForSingleObject.null");
        LARGE_INTEGER z = {0};
        _ret = (uint32_t)pWait(NULL, FALSE, &z);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtWaitForSingleObject.bogus");
        LARGE_INTEGER z = {0};
        _ret = (uint32_t)pWait(g_bogus_h, FALSE, &z);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtQuerySystemInformation.bad_class");
        ULONG rl = 0xdead;
        _ret = (uint32_t)pQSI(9999, buf, sizeof(buf), &rl);
        snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQuerySystemInformation.basic_len0");
        ULONG rl = 0xdead;
        _ret = (uint32_t)pQSI(0, NULL, 0, &rl);
        snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQuerySystemInformation.basic_badbuf");
        ULONG rl = 0xdead;
        _ret = (uint32_t)pQSI(0, (PVOID)0x10, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQuerySystemInformation.basic_badretlen");
        _ret = (uint32_t)pQSI(0, buf, 64, (PULONG)0x10);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtQueryInformationProcess.bad_handle");
        ULONG rl = 0;
        _ret = (uint32_t)pQIP(g_bogus_h, 0, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryInformationProcess.bad_class");
        ULONG rl = 0;
        _ret = (uint32_t)pQIP(GetCurrentProcess(), 9999, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryInformationProcess.basic_len4");
        ULONG rl = 0;
        _ret = (uint32_t)pQIP(GetCurrentProcess(), 0, buf, 4, &rl);
        snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryInformationProcess.bad_buf_before_handle");
        _ret = (uint32_t)pQIP(g_bogus_h, 0, (PVOID)0x10, 64, NULL);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtQueryInformationThread.bad_handle");
        ULONG rl = 0;
        _ret = (uint32_t)pQIT(g_bogus_h, 0, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryInformationThread.bad_class");
        ULONG rl = 0;
        _ret = (uint32_t)pQIT(GetCurrentThread(), 9999, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryInformationThread.basic_len4");
        ULONG rl = 0;
        _ret = (uint32_t)pQIT(GetCurrentThread(), 0, buf, 4, &rl);
        snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtQueryObject.bad_handle");
        ULONG rl = 0;
        _ret = (uint32_t)pQO(g_bogus_h, 0, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryObject.bad_class");
        ULONG rl = 0;
        _ret = (uint32_t)pQO(GetCurrentProcess(), 999, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryObject.basic_len4");
        ULONG rl = 0;
        _ret = (uint32_t)pQO(GetCurrentProcess(), 0, buf, 4, &rl);
        snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtQueryVirtualMemory.bad_handle");
        SIZE_T rl = 0;
        _ret = (uint32_t)pQVM(g_bogus_h, (PVOID)GetModuleHandleA(NULL), 0, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryVirtualMemory.bad_class");
        SIZE_T rl = 0;
        _ret = (uint32_t)pQVM(GetCurrentProcess(), (PVOID)GetModuleHandleA(NULL), 99, buf, 64, &rl);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryVirtualMemory.basic_len4");
        SIZE_T rl = 0;
        _ret = (uint32_t)pQVM(GetCurrentProcess(), (PVOID)GetModuleHandleA(NULL), 0, buf, 4, &rl);
        snprintf(_extra, sizeof(_extra), "rl=0x%llx", (unsigned long long)rl);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtAllocateVirtualMemory.size0");
        PVOID base = NULL; SIZE_T sz = 0;
        _ret = (uint32_t)pAVM(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtAllocateVirtualMemory.bad_prot");
        PVOID base = NULL; SIZE_T sz = 4096;
        _ret = (uint32_t)pAVM(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, 0xFFFFu);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtAllocateVirtualMemory.bad_type");
        PVOID base = NULL; SIZE_T sz = 4096;
        _ret = (uint32_t)pAVM(GetCurrentProcess(), &base, 0, &sz, 0, PAGE_READWRITE);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtAllocateVirtualMemory.bad_handle");
        PVOID base = NULL; SIZE_T sz = 4096;
        _ret = (uint32_t)pAVM(g_bogus_h, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtFreeVirtualMemory.null_base");
        PVOID base = NULL; SIZE_T sz = 0;
        _ret = (uint32_t)pFVM(GetCurrentProcess(), &base, &sz, MEM_RELEASE);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtFreeVirtualMemory.release_nonzero_size");
        PVOID base = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        SIZE_T sz = 4096;
        _ret = (uint32_t)pFVM(GetCurrentProcess(), &base, &sz, MEM_RELEASE);
        if (base) VirtualFree(base, 0, MEM_RELEASE);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtProtectVirtualMemory.bad_prot");
        PVOID base = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        SIZE_T sz = 4096; ULONG oldp = 0;
        _ret = (uint32_t)pPVM(GetCurrentProcess(), &base, &sz, 0, &oldp);
        if (base) VirtualFree(base, 0, MEM_RELEASE);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtOpenFile.null_oa");
        HANDLE fh = NULL; TT_IO_STATUS_BLOCK iosb = {0};
        _ret = (uint32_t)pOpenFile(&fh, FILE_READ_DATA, NULL, &iosb, FILE_SHARE_READ, 0);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtOpenFile.not_found");
        HANDLE fh = NULL; TT_IO_STATUS_BLOCK iosb = {0};
        WCHAR p[] = L"\\??\\C:\\__titania_no_such_file_987654__.bin";
        TT_UNICODE_STRING us = { (USHORT)(wcslen(p) * 2), (USHORT)((wcslen(p) + 1) * 2), p };
        TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
        _ret = (uint32_t)pOpenFile(&fh, FILE_READ_DATA, &oa, &iosb, FILE_SHARE_READ, 0);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtOpenFile.bad_syntax");
        HANDLE fh = NULL; TT_IO_STATUS_BLOCK iosb = {0};
        WCHAR p[] = L"relative_no_backslash";
        TT_UNICODE_STRING us = { (USHORT)(wcslen(p) * 2), (USHORT)((wcslen(p) + 1) * 2), p };
        TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
        _ret = (uint32_t)pOpenFile(&fh, FILE_READ_DATA, &oa, &iosb, FILE_SHARE_READ, 0);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtCreateEvent.bad_type");
        HANDLE eh = NULL;
        _ret = (uint32_t)pCreateEvent(&eh, EVENT_ALL_ACCESS, NULL, 99, FALSE);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtSetEvent.wrong_type_mutex");
        HANDLE mh = CreateMutexW(NULL, FALSE, NULL);
        _ret = (uint32_t)pSetEvent(mh, NULL);
        CloseHandle(mh);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtCreateSemaphore.max0");
        HANDLE sh = NULL;
        _ret = (uint32_t)pCreateSem(&sh, SEMAPHORE_ALL_ACCESS, NULL, 0, 0);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtCreateSemaphore.init_gt_max");
        HANDLE sh = NULL;
        _ret = (uint32_t)pCreateSem(&sh, SEMAPHORE_ALL_ACCESS, NULL, 5, 2);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtReleaseSemaphore.count0");
        HANDLE sh = CreateSemaphoreW(NULL, 0, 2, NULL);
        _ret = (uint32_t)pRelSem(sh, 0, NULL);
        CloseHandle(sh);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtReleaseSemaphore.overflow");
        HANDLE sh = CreateSemaphoreW(NULL, 2, 2, NULL);
        _ret = (uint32_t)pRelSem(sh, 1, NULL);
        CloseHandle(sh);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtDuplicateObject.bad_src");
        HANDLE dh = NULL;
        _ret = (uint32_t)pDup(GetCurrentProcess(), g_bogus_h, GetCurrentProcess(), &dh, 0, 0, DUPLICATE_SAME_ACCESS);
    PROBE_END();

    PROBE_BEGIN("ntdll.NtOpenKey.not_found");
        HANDLE kh = NULL;
        WCHAR p[] = L"\\Registry\\Machine\\Software\\__TitaniaNoSuchKey_987__";
        TT_UNICODE_STRING us = { (USHORT)(wcslen(p) * 2), (USHORT)((wcslen(p) + 1) * 2), p };
        TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
        _ret = (uint32_t)pOpenKey(&kh, KEY_READ, &oa);
    PROBE_END();
    PROBE_BEGIN("ntdll.NtQueryValueKey.bad_handle");
        ULONG rl = 0;
        WCHAR v[] = L"Val";
        TT_UNICODE_STRING us = { 6, 8, v };
        _ret = (uint32_t)pQVK(g_bogus_h, &us, 2, buf, 64, &rl);
    PROBE_END();

    PROBE_BEGIN("ntdll.RtlNtStatusToDosError.unmapped");
        _ret = pMapErr((NTSTATUS)0xC0DE9999u);
    PROBE_END();
    PROBE_BEGIN("ntdll.RtlNtStatusToDosError.object_type_mismatch");
        _ret = pMapErr((NTSTATUS)0xC0000024u);
    PROBE_END();
    PROBE_BEGIN("ntdll.RtlNtStatusToDosError.buffer_too_small");
        _ret = pMapErr((NTSTATUS)0xC0000023u);
    PROBE_END();
    PROBE_BEGIN("ntdll.RtlNtStatusToDosError.info_len_mismatch");
        _ret = pMapErr((NTSTATUS)0xC0000004u);
    PROBE_END();
    PROBE_BEGIN("ntdll.RtlNtStatusToDosError.not_implemented");
        _ret = pMapErr((NTSTATUS)0xC0000002u);
    PROBE_END();
    PROBE_BEGIN("ntdll.RtlNtStatusToDosError.invalid_info_class");
        _ret = pMapErr((NTSTATUS)0xC0000003u);
    PROBE_END();
    if (pDos2Nt) {
        PROBE_BEGIN("ntdll.RtlDosPathNameToNtPathName.null");
            TT_UNICODE_STRING us = {0};
            _ret = (uint32_t)pDos2Nt(NULL, &us, NULL, NULL);
        PROBE_END();
        PROBE_BEGIN("ntdll.RtlDosPathNameToNtPathName.empty");
            TT_UNICODE_STRING us = {0};
            _ret = (uint32_t)pDos2Nt(L"", &us, NULL, NULL);
            if (_ret == 0 && pFreeUS) pFreeUS(&us);
        PROBE_END();
    }
}

/* ================================================================== 2. kernel32 / kernelbase */
static void probe_kernel32(void)
{
    WCHAR wbuf[256];
    char abuf[256];

    PROBE_BEGIN("k32.CreateFileW.null");
        HANDLE h = CreateFileW(NULL, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.empty");
        HANDLE h = CreateFileW(L"", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.not_found");
        HANDLE h = CreateFileW(L"C:\\__titania_missing_file_987__.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.path_not_found");
        HANDLE h = CreateFileW(L"C:\\__titania_missing_dir_987__\\a.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.bad_disp");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, 99, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.create_new_exists");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.open_existing_ok_gle");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileW.create_always_existing_gle");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        _ret = (h == INVALID_HANDLE_VALUE) ? 0 : 1;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();

    PROBE_BEGIN("k32.ReadFile.invalid_handle");
        DWORD n = 0; char b[8];
        _ret = ReadFile(INVALID_HANDLE_VALUE, b, 8, &n, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.ReadFile.writeonly_handle");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD n = 0; char b[8];
        SetLastError(GLE_SENTINEL);
        _ret = ReadFile(h, b, 8, &n, NULL);
        DWORD g = GetLastError();
        CloseHandle(h);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.WriteFile.readonly_handle");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD n = 0;
        SetLastError(GLE_SENTINEL);
        _ret = WriteFile(h, "hi", 2, &n, NULL);
        DWORD g = GetLastError();
        CloseHandle(h);
        SetLastError(g);
    PROBE_END();

    PROBE_BEGIN("k32.CloseHandle.null"); _ret = CloseHandle(NULL); PROBE_END();
    PROBE_BEGIN("k32.CloseHandle.bogus"); _ret = CloseHandle(g_bogus_h); PROBE_END();
    PROBE_BEGIN("k32.GetFileAttributesW.null"); _ret = GetFileAttributesW(NULL); PROBE_END();
    PROBE_BEGIN("k32.GetFileAttributesW.empty"); _ret = GetFileAttributesW(L""); PROBE_END();
    PROBE_BEGIN("k32.GetFileAttributesW.not_found"); _ret = GetFileAttributesW(L"C:\\__titania_no_such_987__"); PROBE_END();
    PROBE_BEGIN("k32.GetFileAttributesW.path_not_found"); _ret = GetFileAttributesW(L"C:\\__titania_no_dir_987__\\x"); PROBE_END();
    PROBE_BEGIN("k32.DeleteFileW.not_found"); _ret = DeleteFileW(L"C:\\__titania_no_such_987__"); PROBE_END();
    PROBE_BEGIN("k32.DeleteFileW.dir"); _ret = DeleteFileW(g_tmp_dir); PROBE_END();
    PROBE_BEGIN("k32.RemoveDirectoryW.not_found"); _ret = RemoveDirectoryW(L"C:\\__titania_no_dir_987__"); PROBE_END();
    PROBE_BEGIN("k32.RemoveDirectoryW.file"); _ret = RemoveDirectoryW(g_tmp_file); PROBE_END();
    PROBE_BEGIN("k32.CreateDirectoryW.exists"); _ret = CreateDirectoryW(g_tmp_dir, NULL); PROBE_END();
    PROBE_BEGIN("k32.CreateDirectoryW.parent_missing"); _ret = CreateDirectoryW(L"C:\\__titania_no_dir_987__\\sub", NULL); PROBE_END();
    PROBE_BEGIN("k32.SetFilePointerEx.invalid_method");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        LARGE_INTEGER z = {0};
        SetLastError(GLE_SENTINEL);
        _ret = SetFilePointerEx(h, z, NULL, 99);
        DWORD g = GetLastError();
        CloseHandle(h);
        SetLastError(g);
    PROBE_END();

    PROBE_BEGIN("k32.VirtualAlloc.size0"); _ret = (VirtualAlloc(NULL, 0, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) != NULL); PROBE_END();
    PROBE_BEGIN("k32.VirtualAlloc.bad_prot"); _ret = (VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, 0xFFFFu) != NULL); PROBE_END();
    PROBE_BEGIN("k32.VirtualFree.null"); _ret = VirtualFree(NULL, 0, MEM_RELEASE); PROBE_END();
    PROBE_BEGIN("k32.VirtualFree.release_nonzero");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        SetLastError(GLE_SENTINEL);
        _ret = VirtualFree(p, 4096, MEM_RELEASE);
        DWORD g = GetLastError();
        VirtualFree(p, 0, MEM_RELEASE);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.VirtualProtect.null");
        DWORD oldp = 0;
        _ret = VirtualProtect(NULL, 4096, PAGE_READWRITE, &oldp);
    PROBE_END();
    PROBE_BEGIN("k32.VirtualQuery.bad_len");
        MEMORY_BASIC_INFORMATION mbi;
        _ret = VirtualQuery((void *)probe_kernel32, &mbi, 4);
    PROBE_END();

    PROBE_BEGIN("k32.LoadLibraryW.not_found"); _ret = (LoadLibraryW(L"__titania_no_such_dll_987__.dll") != NULL); PROBE_END();
    PROBE_BEGIN("k32.LoadLibraryW.empty"); _ret = (LoadLibraryW(L"") != NULL); PROBE_END();
    PROBE_BEGIN("k32.GetModuleHandleW.not_found"); _ret = (GetModuleHandleW(L"__titania_no_such_dll_987__.dll") != NULL); PROBE_END();
    PROBE_BEGIN("k32.GetProcAddress.not_found"); _ret = (GetProcAddress(GetModuleHandleA("kernel32.dll"), "__NoSuchProc987__") != NULL); PROBE_END();
    PROBE_BEGIN("k32.GetProcAddress.null_mod"); _ret = (GetProcAddress(NULL, "CreateFileW") != NULL); PROBE_END();
    PROBE_BEGIN("k32.GetModuleFileNameW.small_buf");
        _ret = GetModuleFileNameW(NULL, wbuf, 4);
    PROBE_END();
    PROBE_BEGIN("k32.GetModuleFileNameW.zero_buf");
        _ret = GetModuleFileNameW(NULL, wbuf, 0);
    PROBE_END();

    PROBE_BEGIN("k32.OpenEventW.not_found"); _ret = (OpenEventW(EVENT_ALL_ACCESS, FALSE, L"__TitaniaNoEvent987__") != NULL); PROBE_END();
    PROBE_BEGIN("k32.OpenEventW.null"); _ret = (OpenEventW(EVENT_ALL_ACCESS, FALSE, NULL) != NULL); PROBE_END();
    PROBE_BEGIN("k32.OpenMutexW.not_found"); _ret = (OpenMutexW(SYNCHRONIZE, FALSE, L"__TitaniaNoMutex987__") != NULL); PROBE_END();
    PROBE_BEGIN("k32.ReleaseMutex.not_owned");
        HANDLE m = CreateMutexW(NULL, FALSE, NULL);
        SetLastError(GLE_SENTINEL);
        _ret = ReleaseMutex(m);
        DWORD g = GetLastError();
        CloseHandle(m);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.CreateSemaphoreW.max0"); _ret = (CreateSemaphoreW(NULL, 0, 0, NULL) != NULL); PROBE_END();
    PROBE_BEGIN("k32.WaitForSingleObject.null"); _ret = WaitForSingleObject(NULL, 0); PROBE_END();
    PROBE_BEGIN("k32.WaitForMultipleObjects.count0");
        HANDLE h = NULL;
        _ret = WaitForMultipleObjects(0, &h, FALSE, 0);
    PROBE_END();
    PROBE_BEGIN("k32.WaitForMultipleObjects.count65");
        HANDLE hs[65] = {0};
        _ret = WaitForMultipleObjects(65, hs, FALSE, 0);
    PROBE_END();

    PROBE_BEGIN("k32.OpenProcess.pid0"); _ret = (OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0) != NULL); PROBE_END();
    PROBE_BEGIN("k32.OpenProcess.bad_pid"); _ret = (OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0x7FFFFFFCu) != NULL); PROBE_END();
    PROBE_BEGIN("k32.OpenThread.tid0"); _ret = (OpenThread(THREAD_QUERY_INFORMATION, FALSE, 0) != NULL); PROBE_END();
    PROBE_BEGIN("k32.CreateProcessW.not_found");
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        _ret = CreateProcessW(L"C:\\__titania_no_such_exe_987__.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    PROBE_END();
    PROBE_BEGIN("k32.WaitNamedPipeW.not_found"); _ret = WaitNamedPipeW(L"\\\\.\\pipe\\__titania_no_pipe_987__", 10); PROBE_END();
    PROBE_BEGIN("k32.GetEnvironmentVariableW.not_found"); _ret = GetEnvironmentVariableW(L"__TITANIA_NO_ENV_987__", wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.GetEnvironmentVariableW.small_buf");
        SetEnvironmentVariableW(L"TT_ORACLE_EV", L"ABCDEFGHIJ");
        SetLastError(GLE_SENTINEL);
        _ret = GetEnvironmentVariableW(L"TT_ORACLE_EV", wbuf, 4);
    PROBE_END();

    PROBE_BEGIN("k32.MultiByteToWideChar.bad_cp"); _ret = MultiByteToWideChar(999999, 0, "abc", 3, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.MultiByteToWideChar.utf8_bad_flags"); _ret = MultiByteToWideChar(CP_UTF8, MB_PRECOMPOSED, "abc", 3, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.MultiByteToWideChar.small_buf"); _ret = MultiByteToWideChar(CP_UTF8, 0, "abcdef", 6, wbuf, 2); PROBE_END();
    PROBE_BEGIN("k32.MultiByteToWideChar.cb0"); _ret = MultiByteToWideChar(CP_UTF8, 0, "abc", 0, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.MultiByteToWideChar.invalid_utf8_err"); _ret = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xFF\xFE", 2, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.WideCharToMultiByte.bad_cp"); _ret = WideCharToMultiByte(999999, 0, L"abc", 3, abuf, 256, NULL, NULL); PROBE_END();
    PROBE_BEGIN("k32.WideCharToMultiByte.utf8_defchar");
        BOOL used = FALSE;
        _ret = WideCharToMultiByte(CP_UTF8, 0, L"abc", 3, abuf, 256, "?", &used);
    PROBE_END();
    PROBE_BEGIN("k32.WideCharToMultiByte.small_buf"); _ret = WideCharToMultiByte(CP_UTF8, 0, L"abcdef", 6, abuf, 2, NULL, NULL); PROBE_END();

    PROBE_BEGIN("k32.FormatMessageW.bad_source"); _ret = FormatMessageW(0, NULL, 0, 0, wbuf, 256, NULL); PROBE_END();
    PROBE_BEGIN("k32.FormatMessageW.system_not_found"); _ret = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 0x12345678u, 0, wbuf, 256, NULL); PROBE_END();
    PROBE_BEGIN("k32.GlobalAddAtomW.empty"); _ret = GlobalAddAtomW(L""); PROBE_END();
    PROBE_BEGIN("k32.GlobalAddAtomW.null"); _ret = GlobalAddAtomW(NULL); PROBE_END();
    PROBE_BEGIN("k32.GlobalGetAtomNameW.zero"); _ret = GlobalGetAtomNameW(0, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.GlobalGetAtomNameW.not_found"); _ret = GlobalGetAtomNameW(0xFEFE, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.GetLocaleInfoEx.bad_locale"); _ret = GetLocaleInfoEx(L"zz-INVALID-LOCALE", LOCALE_SLOCALIZEDDISPLAYNAME, wbuf, 256); PROBE_END();
    PROBE_BEGIN("k32.GetLocaleInfoEx.small_buf"); _ret = GetLocaleInfoEx(L"en-US", LOCALE_SISO639LANGNAME, wbuf, 1); PROBE_END();
}

/* ================================================================== 3. advapi32 / sechost */
static void probe_advapi32(void)
{
    WCHAR wbuf[256];
    DWORD sz;

    PROBE_BEGIN("advapi.RegOpenKeyExW.not_found");
        HKEY hk = (HKEY)0x1234;
        _ret = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\__TitaniaNoKey987__", 0, KEY_READ, &hk);
        snprintf(_extra, sizeof(_extra), "hk=%d", hk != NULL);
    PROBE_END();
    PROBE_BEGIN("advapi.RegOpenKeyExW.bad_hkey");
        HKEY hk = NULL;
        _ret = RegOpenKeyExW((HKEY)(uintptr_t)0xdeadbeefULL, L"Sub", 0, KEY_READ, &hk);
    PROBE_END();
    PROBE_BEGIN("advapi.RegOpenKeyExW.null_out");
        _ret = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, NULL);
    PROBE_END();
    PROBE_BEGIN("advapi.RegCloseKey.null"); _ret = RegCloseKey(NULL); PROBE_END();
    PROBE_BEGIN("advapi.RegCloseKey.bogus"); _ret = RegCloseKey((HKEY)(uintptr_t)0xdeadbeefULL); PROBE_END();
    PROBE_BEGIN("advapi.RegQueryValueExW.not_found");
        sz = sizeof(wbuf);
        _ret = RegQueryValueExW(HKEY_CURRENT_USER, L"__TitaniaNoVal987__", NULL, NULL, (LPBYTE)wbuf, &sz);
    PROBE_END();
    PROBE_BEGIN("advapi.RegQueryValueExW.bad_hkey");
        sz = sizeof(wbuf);
        _ret = RegQueryValueExW((HKEY)(uintptr_t)0xdeadbeefULL, L"V", NULL, NULL, (LPBYTE)wbuf, &sz);
    PROBE_END();
    PROBE_BEGIN("advapi.RegQueryValueExW.more_data");
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaOracleTmp", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            const WCHAR *val = L"HelloWorld123456";
            RegSetValueExW(hk, L"TestVal", 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * 2));
            sz = 4;
            SetLastError(GLE_SENTINEL);
            _ret = RegQueryValueExW(hk, L"TestVal", NULL, NULL, (LPBYTE)wbuf, &sz);
            snprintf(_extra, sizeof(_extra), "need=%lu", (unsigned long)sz);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaOracleTmp");
        }
    PROBE_END();
    PROBE_BEGIN("advapi.RegDeleteKeyW.not_found");
        _ret = RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\__TitaniaNoKey987__");
    PROBE_END();
    PROBE_BEGIN("advapi.RegEnumKeyExW.bad_hkey");
        sz = 256;
        _ret = RegEnumKeyExW((HKEY)(uintptr_t)0xdeadbeefULL, 0, wbuf, &sz, NULL, NULL, NULL, NULL);
    PROBE_END();
    PROBE_BEGIN("advapi.RegEnumKeyExW.no_more_items");
        sz = 256;
        _ret = RegEnumKeyExW(HKEY_CURRENT_USER, 999999, wbuf, &sz, NULL, NULL, NULL, NULL);
    PROBE_END();

    PROBE_BEGIN("advapi.OpenProcessToken.null_out"); _ret = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, NULL); PROBE_END();
    PROBE_BEGIN("advapi.OpenProcessToken.bad_proc");
        HANDLE tok = NULL;
        _ret = OpenProcessToken(g_bogus_h, TOKEN_QUERY, &tok);
    PROBE_END();
    PROBE_BEGIN("advapi.GetTokenInformation.small_buf");
        HANDLE tok = NULL; DWORD rl = 0;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
        SetLastError(GLE_SENTINEL);
        _ret = GetTokenInformation(tok, TokenUser, wbuf, 4, &rl);
        DWORD g = GetLastError();
        CloseHandle(tok);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("advapi.GetTokenInformation.bad_class");
        HANDLE tok = NULL; DWORD rl = 0;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
        SetLastError(GLE_SENTINEL);
        _ret = GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)999, wbuf, sizeof(wbuf), &rl);
        DWORD g = GetLastError();
        CloseHandle(tok);
        SetLastError(g);
    PROBE_END();

    typedef BOOL (WINAPI *fn_ConvertStringSidToSidW)(LPCWSTR, PSID *);
    typedef BOOL (WINAPI *fn_ConvertSidToStringSidW)(PSID, LPWSTR *);
    fn_ConvertStringSidToSidW pStr2Sid = (fn_ConvertStringSidToSidW)gpa("advapi32.dll", "ConvertStringSidToSidW");
    fn_ConvertSidToStringSidW pSid2Str = (fn_ConvertSidToStringSidW)gpa("advapi32.dll", "ConvertSidToStringSidW");
    if (pStr2Sid) {
        PROBE_BEGIN("advapi.ConvertStringSidToSidW.invalid");
            PSID sid = NULL;
            _ret = pStr2Sid(L"not-a-sid", &sid);
        PROBE_END();
        PROBE_BEGIN("advapi.ConvertStringSidToSidW.null");
            PSID sid = NULL;
            _ret = pStr2Sid(NULL, &sid);
        PROBE_END();
    }
    if (pSid2Str) {
        PROBE_BEGIN("advapi.ConvertSidToStringSidW.null");
            LPWSTR s = NULL;
            _ret = pSid2Str(NULL, &s);
        PROBE_END();
    }

    typedef SC_HANDLE (WINAPI *fn_OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD);
    typedef SC_HANDLE (WINAPI *fn_OpenServiceW)(SC_HANDLE, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *fn_CloseServiceHandle)(SC_HANDLE);
    fn_OpenSCManagerW pOpenSCM = (fn_OpenSCManagerW)gpa("advapi32.dll", "OpenSCManagerW");
    fn_OpenServiceW pOpenSvc = (fn_OpenServiceW)gpa("advapi32.dll", "OpenServiceW");
    fn_CloseServiceHandle pCloseSvc = (fn_CloseServiceHandle)gpa("advapi32.dll", "CloseServiceHandle");
    if (pOpenSCM && pOpenSvc && pCloseSvc) {
        PROBE_BEGIN("advapi.OpenServiceW.not_found");
            SC_HANDLE scm = pOpenSCM(NULL, NULL, SC_MANAGER_CONNECT);
            SetLastError(GLE_SENTINEL);
            SC_HANDLE svc = pOpenSvc(scm, L"__TitaniaNoSvc987__", SERVICE_QUERY_STATUS);
            DWORD g = GetLastError();
            _ret = (svc != NULL);
            if (svc) pCloseSvc(svc);
            if (scm) pCloseSvc(scm);
            SetLastError(g);
        PROBE_END();
        PROBE_BEGIN("advapi.CloseServiceHandle.null");
            _ret = pCloseSvc(NULL);
        PROBE_END();
    }
}

/* ================================================================== 4. user32 / win32u / gdi32 */
static void probe_user32_gdi32(void)
{
    WCHAR wbuf[256];
    HWND bogus_w = (HWND)(uintptr_t)0xdeadbeefULL;

    PROBE_BEGIN("user32.IsWindow.null"); _ret = IsWindow(NULL); PROBE_END();
    PROBE_BEGIN("user32.IsWindow.bogus"); _ret = IsWindow(bogus_w); PROBE_END();
    PROBE_BEGIN("user32.DestroyWindow.null"); _ret = DestroyWindow(NULL); PROBE_END();
    PROBE_BEGIN("user32.DestroyWindow.bogus"); _ret = DestroyWindow(bogus_w); PROBE_END();
    PROBE_BEGIN("user32.GetWindowRect.null");
        RECT r = {0}; _ret = GetWindowRect(NULL, &r);
    PROBE_END();
    PROBE_BEGIN("user32.GetClientRect.bogus");
        RECT r = {0}; _ret = GetClientRect(bogus_w, &r);
    PROBE_END();
    PROBE_BEGIN("user32.GetWindowLongW.null"); _ret = (uint32_t)GetWindowLongW(NULL, GWL_STYLE); PROBE_END();
    PROBE_BEGIN("user32.GetWindowLongW.bogus"); _ret = (uint32_t)GetWindowLongW(bogus_w, GWL_STYLE); PROBE_END();
    PROBE_BEGIN("user32.GetClassNameW.null"); _ret = GetClassNameW(NULL, wbuf, 256); PROBE_END();
    PROBE_BEGIN("user32.GetClassNameW.bogus"); _ret = GetClassNameW(bogus_w, wbuf, 256); PROBE_END();
    PROBE_BEGIN("user32.SendMessageW.bogus"); _ret = (uint64_t)SendMessageW(bogus_w, WM_NULL, 0, 0); PROBE_END();
    PROBE_BEGIN("user32.PostMessageW.bogus"); _ret = PostMessageW(bogus_w, WM_NULL, 0, 0); PROBE_END();
    PROBE_BEGIN("user32.UnregisterClassW.not_found"); _ret = UnregisterClassW(L"__TitaniaNoCls987__", NULL); PROBE_END();
    PROBE_BEGIN("user32.RegisterClassExW.bad_cbsize");
        WNDCLASSEXW wc = {0}; wc.cbSize = 4; wc.lpszClassName = L"BadCls"; wc.lpfnWndProc = DefWindowProcW;
        _ret = RegisterClassExW(&wc);
    PROBE_END();
    PROBE_BEGIN("user32.CreateWindowExW.unknown_class");
        HWND h = CreateWindowExW(0, L"__TitaniaNoCls987__", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        _ret = (h != NULL);
        if (h) DestroyWindow(h);
    PROBE_END();
    PROBE_BEGIN("user32.RegisterClipboardFormatW.empty"); _ret = RegisterClipboardFormatW(L""); PROBE_END();
    PROBE_BEGIN("user32.GetClipboardFormatNameW.bad_fmt"); _ret = GetClipboardFormatNameW(0xFEFE, wbuf, 256); PROBE_END();
    PROBE_BEGIN("user32.DestroyIcon.null"); _ret = DestroyIcon(NULL); PROBE_END();
    PROBE_BEGIN("user32.DestroyCursor.bogus"); _ret = DestroyCursor((HCURSOR)(uintptr_t)0xdeadbeefULL); PROBE_END();

    typedef ULONG (WINAPI *fn_NtUserGetAtomName)(WORD, TT_UNICODE_STRING *);
    fn_NtUserGetAtomName pGetAtomName = (fn_NtUserGetAtomName)gpa("win32u.dll", "NtUserGetAtomName");
    if (pGetAtomName) {
        PROBE_BEGIN("win32u.NtUserGetAtomName.zero");
            TT_UNICODE_STRING us = { 0, sizeof(wbuf), wbuf };
            _ret = pGetAtomName(0, &us);
        PROBE_END();
        PROBE_BEGIN("win32u.NtUserGetAtomName.0xC000");
            TT_UNICODE_STRING us = { 0, sizeof(wbuf), wbuf };
            _ret = pGetAtomName(0xC000, &us);
        PROBE_END();
        PROBE_BEGIN("win32u.NtUserGetAtomName.pinned_0xC017");
            wbuf[0] = 0;
            TT_UNICODE_STRING us = { 0, sizeof(wbuf), wbuf };
            _ret = pGetAtomName(0xC017, &us);
            snprintf(_extra, sizeof(_extra), "s=%.64ls", wbuf);
        PROBE_END();
        PROBE_BEGIN("win32u.NtUserGetAtomName.tiny_buf");
            UINT cf = RegisterClipboardFormatW(L"TitaniaOracleClipFmt");
            WCHAR tiny[3] = {0};
            TT_UNICODE_STRING us = { 0, sizeof(tiny), tiny };
            SetLastError(GLE_SENTINEL);
            _ret = pGetAtomName((WORD)cf, &us);
        PROBE_END();
        PROBE_BEGIN("win32u.NtUserGetAtomName.zero_buf");
            UINT cf = RegisterClipboardFormatW(L"TitaniaOracleClipFmt");
            TT_UNICODE_STRING us = { 0, 0, wbuf };
            SetLastError(GLE_SENTINEL);
            _ret = pGetAtomName((WORD)cf, &us);
        PROBE_END();
    }

    PROBE_BEGIN("gdi32.DeleteObject.null"); _ret = DeleteObject(NULL); PROBE_END();
    PROBE_BEGIN("gdi32.DeleteObject.bogus"); _ret = DeleteObject((HGDIOBJ)(uintptr_t)0xdeadbeefULL); PROBE_END();
    PROBE_BEGIN("gdi32.DeleteDC.null"); _ret = DeleteDC(NULL); PROBE_END();
    PROBE_BEGIN("gdi32.SelectObject.null_dc"); _ret = (SelectObject(NULL, GetStockObject(BLACK_PEN)) != NULL); PROBE_END();
    PROBE_BEGIN("gdi32.GetObjectW.null"); _ret = GetObjectW(NULL, 64, wbuf); PROBE_END();
    PROBE_BEGIN("gdi32.GetStockObject.invalid"); _ret = (GetStockObject(9999) != NULL); PROBE_END();
    PROBE_BEGIN("gdi32.CreateBitmap.neg_w"); _ret = (CreateBitmap(-1, 10, 1, 32, NULL) != NULL); PROBE_END();
    PROBE_BEGIN("gdi32.GetTextExtentPoint32W.null_dc");
        SIZE s = {0}; _ret = GetTextExtentPoint32W(NULL, L"hi", 2, &s);
    PROBE_END();
}

/* ================================================================== 5. ole32 / combase / oleaut32 / rpcrt4 */
static void probe_com_rpc(void)
{
    typedef HRESULT (WINAPI *fn_CoInitializeEx)(LPVOID, DWORD);
    typedef void    (WINAPI *fn_CoUninitialize)(void);
    typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CLSIDFromString)(LPCWSTR, GUID *);
    typedef HRESULT (WINAPI *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *fn_StgOpenStorage)(const WCHAR *, void *, DWORD, void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_VariantChangeType)(void *, const void *, USHORT, USHORT);
    typedef HRESULT (WINAPI *fn_VarI4FromStr)(LPCWSTR, LCID, ULONG, LONG *);
    typedef HRESULT (WINAPI *fn_VarR8FromStr)(LPCWSTR, LCID, ULONG, double *);
    typedef LONG    (WINAPI *fn_UuidFromStringW)(const WCHAR *, GUID *);
    typedef LONG    (WINAPI *fn_RpcBindingFromStringBindingW)(const WCHAR *, void **);

    fn_CoInitializeEx pCoInit = (fn_CoInitializeEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninitialize pCoUninit = (fn_CoUninitialize)gpa("ole32.dll", "CoUninitialize");
    fn_CoCreateInstance pCoCreate = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
    fn_CLSIDFromString pCLSID = (fn_CLSIDFromString)gpa("ole32.dll", "CLSIDFromString");
    fn_CreateStreamOnHGlobal pCreateStm = (fn_CreateStreamOnHGlobal)gpa("ole32.dll", "CreateStreamOnHGlobal");
    fn_StgOpenStorage pStgOpen = (fn_StgOpenStorage)gpa("ole32.dll", "StgOpenStorage");
    fn_VariantChangeType pVCT = (fn_VariantChangeType)gpa("oleaut32.dll", "VariantChangeType");
    fn_VarI4FromStr pI4 = (fn_VarI4FromStr)gpa("oleaut32.dll", "VarI4FromStr");
    fn_VarR8FromStr pR8 = (fn_VarR8FromStr)gpa("oleaut32.dll", "VarR8FromStr");
    fn_UuidFromStringW pUuid = (fn_UuidFromStringW)gpa("rpcrt4.dll", "UuidFromStringW");
    fn_RpcBindingFromStringBindingW pRpcBind = (fn_RpcBindingFromStringBindingW)gpa("rpcrt4.dll", "RpcBindingFromStringBindingW");

    static const GUID kUnknown = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    static const GUID kIUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };

    if (pCoCreate) {
        PROBE_BEGIN("ole32.CoCreateInstance.uninit");
            void *p = NULL;
            _ret = (uint32_t)pCoCreate(&kUnknown, NULL, 1, &kIUnk, &p);
        PROBE_END();
    }
    if (pCoInit) pCoInit(NULL, 0);
    if (pCoCreate) {
        PROBE_BEGIN("ole32.CoCreateInstance.null_ppv");
            _ret = (uint32_t)pCoCreate(&kUnknown, NULL, 1, &kIUnk, NULL);
        PROBE_END();
        PROBE_BEGIN("ole32.CoCreateInstance.unknown_clsid");
            void *p = NULL;
            _ret = (uint32_t)pCoCreate(&kUnknown, NULL, 1, &kIUnk, &p);
        PROBE_END();
        PROBE_BEGIN("ole32.CoCreateInstance.clsctx0");
            void *p = NULL;
            _ret = (uint32_t)pCoCreate(&kUnknown, NULL, 0, &kIUnk, &p);
        PROBE_END();
    }
    if (pCLSID) {
        PROBE_BEGIN("ole32.CLSIDFromString.null_out"); _ret = (uint32_t)pCLSID(L"{00000000-0000-0000-0000-000000000000}", NULL); PROBE_END();
        PROBE_BEGIN("ole32.CLSIDFromString.bad_str");
            GUID g; _ret = (uint32_t)pCLSID(L"not-a-guid", &g);
        PROBE_END();
        PROBE_BEGIN("ole32.CLSIDFromString.null_str");
            GUID g; _ret = (uint32_t)pCLSID(NULL, &g);
        PROBE_END();
    }
    if (pCreateStm) {
        PROBE_BEGIN("ole32.CreateStreamOnHGlobal.null_out"); _ret = (uint32_t)pCreateStm(NULL, TRUE, NULL); PROBE_END();
    }
    if (pStgOpen) {
        PROBE_BEGIN("ole32.StgOpenStorage.not_found");
            void *s = NULL;
            _ret = (uint32_t)pStgOpen(L"C:\\__titania_no_stg_987__.stg", NULL, 0x10 /* STGM_SHARE_EXCLUSIVE */, NULL, 0, &s);
        PROBE_END();
        PROBE_BEGIN("ole32.StgOpenStorage.null_out");
            _ret = (uint32_t)pStgOpen(L"C:\\x.stg", NULL, 0x10, NULL, 0, NULL);
        PROBE_END();
    }
    if (pVCT) {
        PROBE_BEGIN("oleaut32.VariantChangeType.null_dst");
            unsigned char v[24] = {0};
            _ret = (uint32_t)pVCT(NULL, v, 0, 3 /* VT_I4 */);
        PROBE_END();
        PROBE_BEGIN("oleaut32.VariantChangeType.bad_vt");
            unsigned char d[24] = {0}, s[24] = {0};
            s[0] = 3; /* VT_I4 */
            _ret = (uint32_t)pVCT(d, s, 0, 999);
        PROBE_END();
    }
    if (pI4) {
        PROBE_BEGIN("oleaut32.VarI4FromStr.bad_str");
            LONG v = 0; _ret = (uint32_t)pI4(L"xyz", 0x409, 0, &v);
        PROBE_END();
        PROBE_BEGIN("oleaut32.VarI4FromStr.overflow");
            LONG v = 0; _ret = (uint32_t)pI4(L"999999999999", 0x409, 0, &v);
        PROBE_END();
        PROBE_BEGIN("oleaut32.VarI4FromStr.null_str");
            LONG v = 0; _ret = (uint32_t)pI4(NULL, 0x409, 0, &v);
        PROBE_END();
    }
    if (pR8) {
        PROBE_BEGIN("oleaut32.VarR8FromStr.bad_str");
            double v = 0; _ret = (uint32_t)pR8(L"notanum", 0x409, 0, &v);
        PROBE_END();
    }
    if (pUuid) {
        PROBE_BEGIN("rpcrt4.UuidFromStringW.bad_str");
            GUID g; _ret = (uint32_t)pUuid(L"bad-uuid", &g);
        PROBE_END();
        PROBE_BEGIN("rpcrt4.UuidFromStringW.null_str");
            GUID g; _ret = (uint32_t)pUuid(NULL, &g);
        PROBE_END();
    }
    if (pRpcBind) {
        PROBE_BEGIN("rpcrt4.RpcBindingFromStringBindingW.bad_str");
            void *b = NULL; _ret = (uint32_t)pRpcBind(L":::bad:::", &b);
        PROBE_END();
    }
    if (pCoUninit) pCoUninit();
}

/* ================================================================== 6. ws2_32 / winhttp / wininet / urlmon / iphlpapi */
static void probe_net(void)
{
    typedef int (WINAPI *fn_WSAStartup)(WORD, void *);
    typedef int (WINAPI *fn_WSACleanup)(void);
    typedef int (WINAPI *fn_WSAGetLastError)(void);
    typedef uintptr_t (WINAPI *fn_socket)(int, int, int);
    typedef int (WINAPI *fn_closesocket)(uintptr_t);
    typedef int (WINAPI *fn_send)(uintptr_t, const char *, int, int);
    typedef int (WINAPI *fn_getsockopt)(uintptr_t, int, int, char *, int *);
    typedef int (WINAPI *fn_setsockopt)(uintptr_t, int, int, const char *, int);
    typedef int (WINAPI *fn_getpeername)(uintptr_t, void *, int *);

    fn_WSAStartup pStart = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
    fn_WSACleanup pClean = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
    fn_WSAGetLastError pWGLE = (fn_WSAGetLastError)gpa("ws2_32.dll", "WSAGetLastError");
    fn_socket pSock = (fn_socket)gpa("ws2_32.dll", "socket");
    fn_closesocket pClose = (fn_closesocket)gpa("ws2_32.dll", "closesocket");
    fn_send pSend = (fn_send)gpa("ws2_32.dll", "send");
    fn_getsockopt pGSO = (fn_getsockopt)gpa("ws2_32.dll", "getsockopt");
    fn_setsockopt pSSO = (fn_setsockopt)gpa("ws2_32.dll", "setsockopt");
    fn_getpeername pPeer = (fn_getpeername)gpa("ws2_32.dll", "getpeername");

    if (pSock && pWGLE) {
        PROBE_BEGIN("ws2.socket.before_startup");
            uintptr_t s = pSock(2, 1, 6);
            _ret = (s == ~(uintptr_t)0) ? 0xFFFFFFFFu : 0;
            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
        PROBE_END();
    }
    if (pStart) {
        unsigned char wd[512] = {0};
        pStart(0x0202, wd);
    }
    if (pSock && pWGLE && pClose) {
        PROBE_BEGIN("ws2.socket.bad_af");
            uintptr_t s = pSock(999, 1, 0);
            _ret = (s == ~(uintptr_t)0) ? 0xFFFFFFFFu : 0;
            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
        PROBE_END();
        PROBE_BEGIN("ws2.socket.bad_type");
            uintptr_t s = pSock(2, 999, 0);
            _ret = (s == ~(uintptr_t)0) ? 0xFFFFFFFFu : 0;
            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
        PROBE_END();
        PROBE_BEGIN("ws2.closesocket.invalid");
            _ret = (uint32_t)pClose(~(uintptr_t)0);
            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
        PROBE_END();
        PROBE_BEGIN("ws2.send.invalid_sock");
            _ret = (uint32_t)pSend(~(uintptr_t)0, "a", 1, 0);
            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
        PROBE_END();
        PROBE_BEGIN("ws2.send.not_connected");
            uintptr_t s = pSock(2, 1, 6);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pSend(s, "a", 1, 0);
            DWORD g = GetLastError();
            int w = pWGLE();
            snprintf(_extra, sizeof(_extra), "wsa=%d", w);
            pClose(s);
            SetLastError(g);
        PROBE_END();
        PROBE_BEGIN("ws2.getpeername.not_connected");
            uintptr_t s = pSock(2, 1, 6);
            char sa[32]; int len = sizeof(sa);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pPeer(s, sa, &len);
            DWORD g = GetLastError();
            int w = pWGLE();
            snprintf(_extra, sizeof(_extra), "wsa=%d", w);
            pClose(s);
            SetLastError(g);
        PROBE_END();
        PROBE_BEGIN("ws2.getsockopt.bad_optlen");
            uintptr_t s = pSock(2, 1, 6);
            int val = 0, len = 1;
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pGSO(s, 0xFFFF, 0x1008 /* SO_TYPE */, (char *)&val, &len);
            DWORD g = GetLastError();
            int w = pWGLE();
            snprintf(_extra, sizeof(_extra), "wsa=%d", w);
            pClose(s);
            SetLastError(g);
        PROBE_END();
        PROBE_BEGIN("ws2.setsockopt.bad_optname");
            uintptr_t s = pSock(2, 1, 6);
            int val = 1;
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pSSO(s, 0xFFFF, 0x7777, (const char *)&val, sizeof(val));
            DWORD g = GetLastError();
            int w = pWGLE();
            snprintf(_extra, sizeof(_extra), "wsa=%d", w);
            pClose(s);
            SetLastError(g);
        PROBE_END();
    }
    if (pClean) pClean();

    typedef BOOL (WINAPI *fn_WinHttpCloseHandle)(void *);
    typedef BOOL (WINAPI *fn_WinHttpCrackUrl)(LPCWSTR, DWORD, DWORD, void *);
    fn_WinHttpCloseHandle pWHClose = (fn_WinHttpCloseHandle)gpa("winhttp.dll", "WinHttpCloseHandle");
    fn_WinHttpCrackUrl pWHCrack = (fn_WinHttpCrackUrl)gpa("winhttp.dll", "WinHttpCrackUrl");
    if (pWHClose) {
        PROBE_BEGIN("winhttp.CloseHandle.null"); _ret = pWHClose(NULL); PROBE_END();
        PROBE_BEGIN("winhttp.CloseHandle.bogus"); _ret = pWHClose(g_bogus_h); PROBE_END();
    }
    if (pWHCrack) {
        PROBE_BEGIN("winhttp.CrackUrl.bad_url");
            unsigned char uc[128] = {0};
            *(DWORD *)uc = (sizeof(void *) == 8) ? 104 : 60;
            _ret = pWHCrack(L"not a url", 0, 0, uc);
        PROBE_END();
        PROBE_BEGIN("winhttp.CrackUrl.null_url");
            unsigned char uc[128] = {0};
            *(DWORD *)uc = (sizeof(void *) == 8) ? 104 : 60;
            _ret = pWHCrack(NULL, 0, 0, uc);
        PROBE_END();
    }

    typedef BOOL (WINAPI *fn_InternetCloseHandle)(void *);
    fn_InternetCloseHandle pINClose = (fn_InternetCloseHandle)gpa("wininet.dll", "InternetCloseHandle");
    if (pINClose) {
        PROBE_BEGIN("wininet.InternetCloseHandle.null"); _ret = pINClose(NULL); PROBE_END();
        PROBE_BEGIN("wininet.InternetCloseHandle.bogus"); _ret = pINClose(g_bogus_h); PROBE_END();
    }

    typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    fn_CreateUri pCreateUri = (fn_CreateUri)gpa("urlmon.dll", "CreateUri");
    if (pCreateUri) {
        PROBE_BEGIN("urlmon.CreateUri.null_out"); _ret = (uint32_t)pCreateUri(L"http://example.com/", 0, 0, NULL); PROBE_END();
        PROBE_BEGIN("urlmon.CreateUri.null_uri");
            void *u = NULL; _ret = (uint32_t)pCreateUri(NULL, 0, 0, &u);
        PROBE_END();
        PROBE_BEGIN("urlmon.CreateUri.bad_flags");
            void *u = NULL; _ret = (uint32_t)pCreateUri(L"http://example.com/", 0x80000000u, 0, &u);
        PROBE_END();
    }

    typedef ULONG (WINAPI *fn_GetAdaptersAddresses)(ULONG, ULONG, PVOID, PVOID, PULONG);
    fn_GetAdaptersAddresses pGAA = (fn_GetAdaptersAddresses)gpa("iphlpapi.dll", "GetAdaptersAddresses");
    if (pGAA) {
        PROBE_BEGIN("iphlpapi.GetAdaptersAddresses.null_len"); _ret = pGAA(0, 0, NULL, NULL, NULL); PROBE_END();
        PROBE_BEGIN("iphlpapi.GetAdaptersAddresses.zero_buf");
            ULONG sz = 0; _ret = pGAA(0, 0, NULL, NULL, &sz);
        PROBE_END();
    }
}

/* ================================================================== 7. bcrypt / ncrypt / crypt32 / secur32 */
static void probe_crypto(void)
{
    typedef NTSTATUS (WINAPI *fn_BCryptOpenAlgorithmProvider)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptCloseAlgorithmProvider)(void *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptGetProperty)(void *, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptGenRandom)(void *, PUCHAR, ULONG, ULONG);
    typedef LONG     (WINAPI *fn_NCryptOpenStorageProvider)(void **, LPCWSTR, DWORD);
    typedef LONG     (WINAPI *fn_NCryptFreeObject)(void *);
    typedef BOOL     (WINAPI *fn_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    typedef void *   (WINAPI *fn_CertOpenStore)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
    typedef LONG     (WINAPI *fn_QuerySecurityPackageInfoW)(LPCWSTR, void **);

    fn_BCryptOpenAlgorithmProvider pBOpen = (fn_BCryptOpenAlgorithmProvider)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
    fn_BCryptCloseAlgorithmProvider pBClose = (fn_BCryptCloseAlgorithmProvider)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
    fn_BCryptGetProperty pBGetProp = (fn_BCryptGetProperty)gpa("bcrypt.dll", "BCryptGetProperty");
    fn_BCryptGenRandom pBRand = (fn_BCryptGenRandom)gpa("bcrypt.dll", "BCryptGenRandom");
    fn_NCryptOpenStorageProvider pNOpen = (fn_NCryptOpenStorageProvider)gpa("ncrypt.dll", "NCryptOpenStorageProvider");
    fn_NCryptFreeObject pNFree = (fn_NCryptFreeObject)gpa("ncrypt.dll", "NCryptFreeObject");
    fn_CryptStringToBinaryW pCS2B = (fn_CryptStringToBinaryW)gpa("crypt32.dll", "CryptStringToBinaryW");
    fn_CertOpenStore pCOpen = (fn_CertOpenStore)gpa("crypt32.dll", "CertOpenStore");
    fn_QuerySecurityPackageInfoW pQSP = (fn_QuerySecurityPackageInfoW)gpa("secur32.dll", "QuerySecurityPackageInfoW");

    if (pBOpen && pBClose && pBGetProp) {
        PROBE_BEGIN("bcrypt.OpenAlg.unknown");
            void *h = NULL; _ret = (uint32_t)pBOpen(&h, L"__NO_SUCH_ALG__", NULL, 0);
        PROBE_END();
        PROBE_BEGIN("bcrypt.OpenAlg.null_out");
            _ret = (uint32_t)pBOpen(NULL, L"SHA256", NULL, 0);
        PROBE_END();
        PROBE_BEGIN("bcrypt.OpenAlg.bad_flags");
            void *h = NULL; _ret = (uint32_t)pBOpen(&h, L"SHA256", NULL, 0x12345678u);
        PROBE_END();
        PROBE_BEGIN("bcrypt.CloseAlg.null"); _ret = (uint32_t)pBClose(NULL, 0); PROBE_END();
        PROBE_BEGIN("bcrypt.GetProperty.small_buf");
            void *h = NULL; ULONG res = 0; UCHAR b[1];
            pBOpen(&h, L"SHA256", NULL, 0);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pBGetProp(h, L"HashDigestLength", b, 1, &res, 0);
            snprintf(_extra, sizeof(_extra), "res=%lu", (unsigned long)res);
            pBClose(h, 0);
        PROBE_END();
        PROBE_BEGIN("bcrypt.GetProperty.unknown_prop");
            void *h = NULL; ULONG res = 0; UCHAR b[16];
            pBOpen(&h, L"SHA256", NULL, 0);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pBGetProp(h, L"__NoProp__", b, 16, &res, 0);
            pBClose(h, 0);
        PROBE_END();
    }
    if (pBRand) {
        PROBE_BEGIN("bcrypt.GenRandom.null_alg_no_flag");
            UCHAR b[8]; _ret = (uint32_t)pBRand(NULL, b, 8, 0);
        PROBE_END();
        PROBE_BEGIN("bcrypt.GenRandom.null_buf");
            _ret = (uint32_t)pBRand(NULL, NULL, 8, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */);
        PROBE_END();
    }
    if (pNOpen && pNFree) {
        PROBE_BEGIN("ncrypt.OpenStorageProvider.null_out"); _ret = (uint32_t)pNOpen(NULL, NULL, 0); PROBE_END();
        PROBE_BEGIN("ncrypt.OpenStorageProvider.unknown");
            void *h = NULL; _ret = (uint32_t)pNOpen(&h, L"__NoProvider__", 0);
        PROBE_END();
        PROBE_BEGIN("ncrypt.FreeObject.null"); _ret = (uint32_t)pNFree(NULL); PROBE_END();
    }
    if (pCS2B) {
        PROBE_BEGIN("crypt32.CryptStringToBinaryW.bad_b64");
            BYTE b[32]; DWORD bl = sizeof(b);
            _ret = pCS2B(L"!!!NOTBASE64!!!", 0, 1 /* CRYPT_STRING_BASE64 */, b, &bl, NULL, NULL);
        PROBE_END();
        PROBE_BEGIN("crypt32.CryptStringToBinaryW.small_buf");
            BYTE b[1]; DWORD bl = 1;
            _ret = pCS2B(L"SGVsbG8gV29ybGQ=", 0, 1, b, &bl, NULL, NULL);
        PROBE_END();
    }
    if (pCOpen) {
        PROBE_BEGIN("crypt32.CertOpenStore.bad_provider");
            _ret = (pCOpen((LPCSTR)(uintptr_t)9999, 0, 0, 0, NULL) != NULL);
        PROBE_END();
    }
    if (pQSP) {
        PROBE_BEGIN("secur32.QuerySecurityPackageInfoW.not_found");
            void *pi = NULL; _ret = (uint32_t)pQSP(L"__NoSecPkg987__", &pi);
        PROBE_END();
    }
}

/* ================================================================== 8. shell32 / shlwapi / version / msi / imm32 / dwrite / mfplat / psapi / ucrtbase */
static void probe_misc_core(void)
{
    WCHAR wbuf[256];

    typedef HRESULT (WINAPI *fn_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
    typedef BOOL    (WINAPI *fn_PathCanonicalizeW)(LPWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *fn_UrlCanonicalizeW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef DWORD   (WINAPI *fn_GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
    typedef UINT    (WINAPI *fn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, ULONG *);
    typedef UINT    (WINAPI *fn_MsiGetProductInfoW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
    typedef UINT    (WINAPI *fn_MsiCloseHandle)(ULONG);
    typedef LONG    (WINAPI *fn_ImmGetCompositionStringW)(HANDLE, DWORD, LPVOID, DWORD);
    typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(UINT, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_MFCreateAttributes)(void **, UINT32);
    typedef BOOL    (WINAPI *fn_GetProcessMemoryInfo)(HANDLE, void *, DWORD);
    typedef int     (CDECL  *fn_wfopen_s)(void **, const WCHAR *, const WCHAR *);

    fn_SHGetFolderPathW pSHGFP = (fn_SHGetFolderPathW)gpa("shell32.dll", "SHGetFolderPathW");
    fn_PathCanonicalizeW pPathCan = (fn_PathCanonicalizeW)gpa("shlwapi.dll", "PathCanonicalizeW");
    fn_UrlCanonicalizeW pUrlCan = (fn_UrlCanonicalizeW)gpa("shlwapi.dll", "UrlCanonicalizeW");
    fn_GetFileVersionInfoSizeW pVerSz = (fn_GetFileVersionInfoSizeW)gpa("version.dll", "GetFileVersionInfoSizeW");
    fn_MsiOpenDatabaseW pMsiOpen = (fn_MsiOpenDatabaseW)gpa("msi.dll", "MsiOpenDatabaseW");
    fn_MsiGetProductInfoW pMsiInfo = (fn_MsiGetProductInfoW)gpa("msi.dll", "MsiGetProductInfoW");
    fn_MsiCloseHandle pMsiClose = (fn_MsiCloseHandle)gpa("msi.dll", "MsiCloseHandle");
    fn_ImmGetCompositionStringW pImmComp = (fn_ImmGetCompositionStringW)gpa("imm32.dll", "ImmGetCompositionStringW");
    fn_DWriteCreateFactory pDWCreate = (fn_DWriteCreateFactory)gpa("dwrite.dll", "DWriteCreateFactory");
    fn_MFCreateMemoryBuffer pMFBuf = (fn_MFCreateMemoryBuffer)gpa("mfplat.dll", "MFCreateMemoryBuffer");
    fn_MFCreateAttributes pMFAttr = (fn_MFCreateAttributes)gpa("mfplat.dll", "MFCreateAttributes");
    fn_GetProcessMemoryInfo pGPMI = (fn_GetProcessMemoryInfo)gpa("psapi.dll", "GetProcessMemoryInfo");
    fn_wfopen_s pWFopenS = (fn_wfopen_s)gpa("ucrtbase.dll", "_wfopen_s");

    if (pSHGFP) {
        PROBE_BEGIN("shell32.SHGetFolderPathW.bad_csidl"); _ret = (uint32_t)pSHGFP(NULL, 0x0FFF, NULL, 0, wbuf); PROBE_END();
        PROBE_BEGIN("shell32.SHGetFolderPathW.null_out"); _ret = (uint32_t)pSHGFP(NULL, 0x0024 /* CSIDL_WINDOWS */, NULL, 0, NULL); PROBE_END();
    }
    if (pPathCan) {
        PROBE_BEGIN("shlwapi.PathCanonicalizeW.null_src"); _ret = pPathCan(wbuf, NULL); PROBE_END();
        PROBE_BEGIN("shlwapi.PathCanonicalizeW.null_dst"); _ret = pPathCan(NULL, L"C:\\a\\b"); PROBE_END();
    }
    if (pUrlCan) {
        PROBE_BEGIN("shlwapi.UrlCanonicalizeW.small_buf");
            DWORD sz = 2; _ret = (uint32_t)pUrlCan(L"http://example.com/abc", wbuf, &sz, 0);
        PROBE_END();
        PROBE_BEGIN("shlwapi.UrlCanonicalizeW.null_url");
            DWORD sz = 256; _ret = (uint32_t)pUrlCan(NULL, wbuf, &sz, 0);
        PROBE_END();
    }
    if (pVerSz) {
        PROBE_BEGIN("version.GetFileVersionInfoSizeW.not_found");
            DWORD h = 0xdead; _ret = pVerSz(L"C:\\__titania_no_ver_987__.exe", &h);
            snprintf(_extra, sizeof(_extra), "h=0x%lx", (unsigned long)h);
        PROBE_END();
    }
    if (pMsiOpen && pMsiInfo && pMsiClose) {
        PROBE_BEGIN("msi.MsiOpenDatabaseW.not_found");
            ULONG h = 0; _ret = pMsiOpen(L"C:\\__titania_no_db_987__.msi", (LPCWSTR)0, &h);
        PROBE_END();
        PROBE_BEGIN("msi.MsiOpenDatabaseW.null_out");
            _ret = pMsiOpen(L"C:\\x.msi", (LPCWSTR)0, NULL);
        PROBE_END();
        PROBE_BEGIN("msi.MsiGetProductInfoW.unknown_guid");
            DWORD sz = 256; _ret = pMsiInfo(L"{11111111-2222-3333-4444-555555555555}", L"ProductName", wbuf, &sz);
        PROBE_END();
        PROBE_BEGIN("msi.MsiGetProductInfoW.bad_guid");
            DWORD sz = 256; _ret = pMsiInfo(L"not-a-guid", L"ProductName", wbuf, &sz);
        PROBE_END();
        PROBE_BEGIN("msi.MsiCloseHandle.zero"); _ret = pMsiClose(0); PROBE_END();
        PROBE_BEGIN("msi.MsiCloseHandle.bogus"); _ret = pMsiClose(0x12345); PROBE_END();
    }
    if (pImmComp) {
        PROBE_BEGIN("imm32.ImmGetCompositionStringW.null_himc");
            _ret = (uint32_t)pImmComp(NULL, 8 /* GCS_COMPSTR */, wbuf, sizeof(wbuf));
        PROBE_END();
    }
    if (pDWCreate) {
        static const GUID kDWFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
        PROBE_BEGIN("dwrite.DWriteCreateFactory.bad_type");
            void *f = NULL; _ret = (uint32_t)pDWCreate(99, &kDWFactory, &f);
        PROBE_END();
        PROBE_BEGIN("dwrite.DWriteCreateFactory.null_out");
            _ret = (uint32_t)pDWCreate(0, &kDWFactory, NULL);
        PROBE_END();
    }
    if (pMFBuf) {
        PROBE_BEGIN("mfplat.MFCreateMemoryBuffer.null_out"); _ret = (uint32_t)pMFBuf(64, NULL); PROBE_END();
    }
    if (pMFAttr) {
        PROBE_BEGIN("mfplat.MFCreateAttributes.null_out"); _ret = (uint32_t)pMFAttr(NULL, 4); PROBE_END();
    }
    if (pGPMI) {
        PROBE_BEGIN("psapi.GetProcessMemoryInfo.small_cb");
            unsigned char mc[128] = {0}; _ret = pGPMI(GetCurrentProcess(), mc, 4);
        PROBE_END();
        PROBE_BEGIN("psapi.GetProcessMemoryInfo.bad_handle");
            unsigned char mc[128] = {0}; _ret = pGPMI(g_bogus_h, mc, sizeof(mc));
        PROBE_END();
    }
    if (pWFopenS) {
        PROBE_BEGIN("ucrtbase._wfopen_s.not_found");
            void *f = (void *)0x1; _ret = (uint32_t)pWFopenS(&f, L"C:\\__titania_no_ucrt_987__.txt", L"r");
        PROBE_END();
    }
}

static void CDECL oracle_noop_ip(const WCHAR *e, const WCHAR *f, const WCHAR *file, unsigned int line, uintptr_t r)
{
    (void)e; (void)f; (void)file; (void)line; (void)r;
}

/* ================================================================== 9. Weird Windows behaviors & deep error-code quirks */
static void probe_weird_windows(void)
{
    WCHAR wbuf[256];
    typedef ULONG (NTAPI *fn_RtlNtStatusToDosError)(NTSTATUS);
    fn_RtlNtStatusToDosError pMapErr = (fn_RtlNtStatusToDosError)gpa("ntdll.dll", "RtlNtStatusToDosError");

    /* UCRT invalid parameter handler -> EINVAL without fastfail */
    typedef void (CDECL *fn_ip_handler)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned int, uintptr_t);
    typedef fn_ip_handler (CDECL *fn_set_ip)(fn_ip_handler);
    typedef int (CDECL *fn_strerror_s)(char *, size_t, int);
    fn_set_ip pSetIP = (fn_set_ip)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_strerror_s pStrErrS = (fn_strerror_s)gpa("ucrtbase.dll", "strerror_s");
    if (pSetIP && pStrErrS) {
        fn_ip_handler old = pSetIP(oracle_noop_ip);
        PROBE_BEGIN("ucrtbase.strerror_s.null_buf"); _ret = (uint32_t)pStrErrS(NULL, 16, 2); PROBE_END();
        PROBE_BEGIN("ucrtbase.strerror_s.size0"); char b[4]; _ret = (uint32_t)pStrErrS(b, 0, 2); PROBE_END();
        pSetIP(old);
    }

    /* RtlNtStatusToDosError sweep on notorious/edge NTSTATUS values */
    if (pMapErr) {
        static const struct { const char *name; uint32_t st; } nt_cases[] = {
            { "ntdll.err.0xC0000001_unsuccessful", 0xC0000001u },
            { "ntdll.err.0xC0000005_access_viol",  0xC0000005u },
            { "ntdll.err.0xC0000008_inval_handle", 0xC0000008u },
            { "ntdll.err.0xC000000D_inval_param",  0xC000000Du },
            { "ntdll.err.0xC000000F_no_such_file", 0xC000000Fu },
            { "ntdll.err.0xC0000010_inval_devreq", 0xC0000010u },
            { "ntdll.err.0xC0000011_eof",          0xC0000011u },
            { "ntdll.err.0xC0000017_no_memory",    0xC0000017u },
            { "ntdll.err.0xC0000018_conflict_va",  0xC0000018u },
            { "ntdll.err.0xC0000022_access_den",   0xC0000022u },
            { "ntdll.err.0xC0000033_name_invalid", 0xC0000033u },
            { "ntdll.err.0xC0000034_name_notfnd",  0xC0000034u },
            { "ntdll.err.0xC0000035_name_coll",    0xC0000035u },
            { "ntdll.err.0xC000003A_path_notfnd",  0xC000003Au },
            { "ntdll.err.0xC000003B_path_syntax",  0xC000003Bu },
            { "ntdll.err.0xC0000043_sharing_viol", 0xC0000043u },
            { "ntdll.err.0xC0000046_not_owner",    0xC0000046u },
            { "ntdll.err.0xC0000047_sem_limit",    0xC0000047u },
            { "ntdll.err.0xC00000BB_not_supp",     0xC00000BBu },
            { "ntdll.err.0xC0000101_dir_notempty", 0xC0000101u },
            { "ntdll.err.0xC0000103_not_a_dir",    0xC0000103u },
            { "ntdll.err.0xC0000120_cancelled",    0xC0000120u },
            { "ntdll.err.0xC0000135_dll_notfnd",   0xC0000135u },
            { "ntdll.err.0xC0000138_ord_notfnd",   0xC0000138u },
            { "ntdll.err.0xC0000139_entry_notfnd", 0xC0000139u },
            { "ntdll.err.0xC0000225_not_found",    0xC0000225u },
            { "ntdll.err.0x80000005_buf_overflow", 0x80000005u },
            { "ntdll.err.0x80000006_no_more_file", 0x80000006u },
            { "ntdll.err.0x8000001A_no_more_ent",  0x8000001Au },
            { "ntdll.err.0x00000103_pending",      0x00000103u },
        };
        for (volatile size_t i = 0; i < sizeof(nt_cases) / sizeof(nt_cases[0]); i++) {
            PROBE_BEGIN(nt_cases[i].name);
                _ret = pMapErr((NTSTATUS)nt_cases[i].st);
            PROBE_END();
        }
    }

    /* Weird kernel32 quirks: TLS LastError clearing, invalid dates, file/dir/console/IOCP/pipe edge cases */
    PROBE_BEGIN("k32.TlsGetValue.valid_clears_gle");
        DWORD idx = TlsAlloc();
        TlsSetValue(idx, (LPVOID)0x1234);
        SetLastError(GLE_SENTINEL);
        _ret = (TlsGetValue(idx) == (LPVOID)0x1234);
        DWORD g = GetLastError();
        TlsFree(idx);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.TlsGetValue.invalid_idx"); _ret = (TlsGetValue(0xFFFFFFFEu) != NULL); PROBE_END();
    PROBE_BEGIN("k32.TlsSetValue.invalid_idx"); _ret = TlsSetValue(0xFFFFFFFEu, NULL); PROBE_END();
    PROBE_BEGIN("k32.TlsFree.invalid_idx"); _ret = TlsFree(0xFFFFFFFEu); PROBE_END();

    PROBE_BEGIN("k32.SystemTimeToFileTime.month13");
        SYSTEMTIME st = { 2025, 13, 0, 1, 0, 0, 0, 0 }; FILETIME ft = {0};
        _ret = SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("k32.SystemTimeToFileTime.feb30");
        SYSTEMTIME st = { 2025, 2, 0, 30, 0, 0, 0, 0 }; FILETIME ft = {0};
        _ret = SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("k32.SystemTimeToFileTime.year1600");
        SYSTEMTIME st = { 1600, 1, 0, 1, 0, 0, 0, 0 }; FILETIME ft = {0};
        _ret = SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("k32.SystemTimeToFileTime.hour24");
        SYSTEMTIME st = { 2025, 1, 0, 1, 24, 0, 0, 0 }; FILETIME ft = {0};
        _ret = SystemTimeToFileTime(&st, &ft);
    PROBE_END();

    PROBE_BEGIN("k32.GetFileType.null"); _ret = GetFileType(NULL); PROBE_END();
    PROBE_BEGIN("k32.GetFileType.bogus"); _ret = GetFileType(g_bogus_h); PROBE_END();
    PROBE_BEGIN("k32.FlushFileBuffers.bogus"); _ret = FlushFileBuffers(g_bogus_h); PROBE_END();
    PROBE_BEGIN("k32.FlushFileBuffers.readonly");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(GLE_SENTINEL);
        _ret = FlushFileBuffers(h);
        DWORD g = GetLastError();
        CloseHandle(h);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.SetEndOfFile.readonly");
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(GLE_SENTINEL);
        _ret = SetEndOfFile(h);
        DWORD g = GetLastError();
        CloseHandle(h);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.FindFirstFileW.empty");
        WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW(L"", &fd);
        _ret = (fh != INVALID_HANDLE_VALUE);
        if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    PROBE_END();
    PROBE_BEGIN("k32.FindFirstFileW.not_found");
        WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW(L"C:\\__titania_no_find_987__*", &fd);
        _ret = (fh != INVALID_HANDLE_VALUE);
        if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    PROBE_END();
    PROBE_BEGIN("k32.FindFirstFileW.path_not_found");
        WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW(L"C:\\__titania_no_dir_987__\\*", &fd);
        _ret = (fh != INVALID_HANDLE_VALUE);
        if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    PROBE_END();
    PROBE_BEGIN("k32.FindClose.invalid"); _ret = FindClose(INVALID_HANDLE_VALUE); PROBE_END();
    PROBE_BEGIN("k32.GetFullPathNameW.empty"); _ret = GetFullPathNameW(L"", 256, wbuf, NULL); PROBE_END();
    PROBE_BEGIN("k32.GetFullPathNameW.small_buf"); _ret = GetFullPathNameW(L"C:\\Windows\\System32\\ntdll.dll", 4, wbuf, NULL); PROBE_END();
    PROBE_BEGIN("k32.SetCurrentDirectoryW.missing"); _ret = SetCurrentDirectoryW(L"C:\\__titania_no_dir_987__"); PROBE_END();
    PROBE_BEGIN("k32.SetCurrentDirectoryW.file"); _ret = SetCurrentDirectoryW(g_tmp_file); PROBE_END();
    PROBE_BEGIN("k32.GetDiskFreeSpaceExW.bad_root");
        ULARGE_INTEGER a, b, c; _ret = GetDiskFreeSpaceExW(L"C:\\__titania_no_dir_987__", &a, &b, &c);
    PROBE_END();
    PROBE_BEGIN("k32.GetVolumeInformationW.bad_root");
        _ret = GetVolumeInformationW(L"Z:\\__no_vol_987__\\", wbuf, 256, NULL, NULL, NULL, NULL, 0);
    PROBE_END();
    PROBE_BEGIN("k32.DuplicateHandle.bogus");
        HANDLE dh = NULL; _ret = DuplicateHandle(GetCurrentProcess(), g_bogus_h, GetCurrentProcess(), &dh, 0, FALSE, DUPLICATE_SAME_ACCESS);
    PROBE_END();
    PROBE_BEGIN("k32.CreateIoCompletionPort.bad_existing");
        _ret = (CreateIoCompletionPort(INVALID_HANDLE_VALUE, g_bogus_h, 0, 0) != NULL);
    PROBE_END();
    PROBE_BEGIN("k32.GetQueuedCompletionStatus.bad_port");
        DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        _ret = GetQueuedCompletionStatus(g_bogus_h, &nb, &key, &ov, 0);
    PROBE_END();
    PROBE_BEGIN("k32.GetConsoleMode.bogus");
        DWORD mode = 0; _ret = GetConsoleMode(g_bogus_h, &mode);
    PROBE_END();
    PROBE_BEGIN("k32.GetExitCodeProcess.bogus");
        DWORD ec = 0; _ret = GetExitCodeProcess(g_bogus_h, &ec);
    PROBE_END();
    PROBE_BEGIN("k32.GetExitCodeThread.bogus");
        DWORD ec = 0; _ret = GetExitCodeThread(g_bogus_h, &ec);
    PROBE_END();
    PROBE_BEGIN("k32.GetProcessTimes.bogus");
        FILETIME t1, t2, t3, t4; _ret = GetProcessTimes(g_bogus_h, &t1, &t2, &t3, &t4);
    PROBE_END();
    PROBE_BEGIN("k32.CompareStringEx.bad_locale");
        _ret = CompareStringEx(L"zz-INVALID-LOCALE", 0, L"a", 1, L"b", 1, NULL, NULL, 0);
    PROBE_END();
    PROBE_BEGIN("k32.CompareStringEx.bad_flags");
        _ret = CompareStringEx(L"en-US", 0x80000000u, L"a", 1, L"b", 1, NULL, NULL, 0);
    PROBE_END();
    PROBE_BEGIN("k32.IsValidLocaleName.bad"); _ret = IsValidLocaleName(L"zz-INVALID-LOCALE"); PROBE_END();

    /* Weird user32 / gdi32 / oleaut32 / urlmon / crypto edge cases */
    HWND bogus_w = (HWND)(uintptr_t)0xdeadbeefULL;
    PROBE_BEGIN("user32.GetWindowThreadProcessId.null"); _ret = GetWindowThreadProcessId(NULL, NULL); PROBE_END();
    PROBE_BEGIN("user32.GetWindowThreadProcessId.bogus"); _ret = GetWindowThreadProcessId(bogus_w, NULL); PROBE_END();
    PROBE_BEGIN("user32.GetParent.bogus"); _ret = (GetParent(bogus_w) != NULL); PROBE_END();
    PROBE_BEGIN("user32.ShowWindow.bogus"); _ret = ShowWindow(bogus_w, SW_SHOW); PROBE_END();
    PROBE_BEGIN("user32.EnableWindow.bogus"); _ret = EnableWindow(bogus_w, TRUE); PROBE_END();
    PROBE_BEGIN("user32.IsWindowVisible.bogus"); _ret = IsWindowVisible(bogus_w); PROBE_END();
    PROBE_BEGIN("user32.MoveWindow.bogus"); _ret = MoveWindow(bogus_w, 0, 0, 10, 10, FALSE); PROBE_END();
    PROBE_BEGIN("user32.DestroyMenu.null"); _ret = DestroyMenu(NULL); PROBE_END();
    PROBE_BEGIN("user32.LoadStringW.missing"); _ret = LoadStringW(GetModuleHandleA(NULL), 65432, wbuf, 256); PROBE_END();
    PROBE_BEGIN("gdi32.GetDeviceCaps.null_dc"); _ret = (uint32_t)GetDeviceCaps(NULL, LOGPIXELSX); PROBE_END();
    PROBE_BEGIN("gdi32.GetMapMode.null_dc"); _ret = (uint32_t)GetMapMode(NULL); PROBE_END();
    PROBE_BEGIN("gdi32.GetClipBox.null_dc"); RECT rc; _ret = (uint32_t)GetClipBox(NULL, &rc); PROBE_END();
    PROBE_BEGIN("gdi32.GetRegionData.null"); _ret = GetRegionData(NULL, 0, NULL); PROBE_END();
    PROBE_BEGIN("gdi32.CombineRgn.null"); _ret = (uint32_t)CombineRgn(NULL, NULL, NULL, RGN_AND); PROBE_END();
    PROBE_BEGIN("gdi32.CreateFontIndirectW.null"); _ret = (CreateFontIndirectW(NULL) != NULL); PROBE_END();
    PROBE_BEGIN("gdi32.GetTextMetricsW.null_dc"); TEXTMETRICW tm; _ret = GetTextMetricsW(NULL, &tm); PROBE_END();

    typedef void *  (WINAPI *fn_SafeArrayCreate)(USHORT, UINT, void *);
    typedef HRESULT (WINAPI *fn_SafeArrayDestroy)(void *);
    typedef HRESULT (WINAPI *fn_SafeArrayLock)(void *);
    typedef HRESULT (WINAPI *fn_VariantClear)(void *);
    typedef HRESULT (WINAPI *fn_VarDateFromStr)(LPCWSTR, LCID, ULONG, double *);
    typedef HRESULT (WINAPI *fn_VarBoolFromStr)(LPCWSTR, LCID, ULONG, short *);
    typedef HRESULT (WINAPI *fn_CoInternetParseUrl)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    typedef BOOL    (WINAPI *fn_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);

    fn_SafeArrayCreate pSAC = (fn_SafeArrayCreate)gpa("oleaut32.dll", "SafeArrayCreate");
    fn_SafeArrayDestroy pSAD = (fn_SafeArrayDestroy)gpa("oleaut32.dll", "SafeArrayDestroy");
    fn_SafeArrayLock pSAL = (fn_SafeArrayLock)gpa("oleaut32.dll", "SafeArrayLock");
    fn_VariantClear pVC = (fn_VariantClear)gpa("oleaut32.dll", "VariantClear");
    fn_VarDateFromStr pVDate = (fn_VarDateFromStr)gpa("oleaut32.dll", "VarDateFromStr");
    fn_VarBoolFromStr pVBool = (fn_VarBoolFromStr)gpa("oleaut32.dll", "VarBoolFromStr");
    fn_CoInternetParseUrl pCIPU = (fn_CoInternetParseUrl)gpa("urlmon.dll", "CoInternetParseUrl");
    fn_CryptBinaryToStringW pCB2S = (fn_CryptBinaryToStringW)gpa("crypt32.dll", "CryptBinaryToStringW");

    if (pSAC) {
        struct { ULONG cElements; LONG lLbound; } bnd = { 4, 0 };
        PROBE_BEGIN("oleaut32.SafeArrayCreate.dims0"); _ret = (pSAC(3, 0, &bnd) != NULL); PROBE_END();
        PROBE_BEGIN("oleaut32.SafeArrayCreate.bad_vt"); _ret = (pSAC(999, 1, &bnd) != NULL); PROBE_END();
    }
    if (pSAD) { PROBE_BEGIN("oleaut32.SafeArrayDestroy.null"); _ret = (uint32_t)pSAD(NULL); PROBE_END(); }
    if (pSAL) { PROBE_BEGIN("oleaut32.SafeArrayLock.null"); _ret = (uint32_t)pSAL(NULL); PROBE_END(); }
    if (pVC) {
        PROBE_BEGIN("oleaut32.VariantClear.null"); _ret = (uint32_t)pVC(NULL); PROBE_END();
        PROBE_BEGIN("oleaut32.VariantClear.bad_vt");
            unsigned char v[24] = {0}; *(USHORT *)v = 999;
            _ret = (uint32_t)pVC(v);
        PROBE_END();
    }
    if (pVDate) {
        PROBE_BEGIN("oleaut32.VarDateFromStr.bad"); double d = 0; _ret = (uint32_t)pVDate(L"not-a-date", 0x409, 0, &d); PROBE_END();
    }
    if (pVBool) {
        PROBE_BEGIN("oleaut32.VarBoolFromStr.bad"); short b = 0; _ret = (uint32_t)pVBool(L"maybe", 0x409, 0, &b); PROBE_END();
    }
    if (pCIPU) {
        PROBE_BEGIN("urlmon.CoInternetParseUrl.small_buf");
            DWORD out = 0;
            _ret = (uint32_t)pCIPU(L"http://example.com/path", 1 /* PARSE_CANONICALIZE */, 0, wbuf, 4, &out, 0);
            snprintf(_extra, sizeof(_extra), "out=%lu", (unsigned long)out);
        PROBE_END();
        PROBE_BEGIN("urlmon.CoInternetParseUrl.null_out");
            _ret = (uint32_t)pCIPU(L"http://example.com/", 1, 0, wbuf, 256, NULL, 0);
        PROBE_END();
    }
    if (pCB2S) {
        PROBE_BEGIN("crypt32.CryptBinaryToStringW.small_buf");
            BYTE data[8] = {1,2,3,4,5,6,7,8}; DWORD len = 2;
            _ret = pCB2S(data, 8, 1 /* CRYPT_STRING_BASE64 */, wbuf, &len);
        PROBE_END();
    }
}

/* ================================================================== 10. Pass 2: Deep Kernel / Mapping / Pipe / Locale / Sync / Heap */
static void probe_pass2_kernel(void)
{
    WCHAR wbuf[256];
    typedef NTSTATUS (NTAPI *fn_NtCreateSection)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (NTAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtUnmapViewOfSection)(HANDLE, PVOID);
    typedef NTSTATUS (NTAPI *fn_NtCreateMutant)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, BOOLEAN);
    typedef NTSTATUS (NTAPI *fn_NtReleaseMutant)(HANDLE, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtCreateTimer)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryInformationFile)(HANDLE, TT_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryVolumeInformationFile)(HANDLE, TT_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);

    fn_NtCreateSection pCSec = (fn_NtCreateSection)gpa("ntdll.dll", "NtCreateSection");
    fn_NtMapViewOfSection pMapSec = (fn_NtMapViewOfSection)gpa("ntdll.dll", "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmapSec = (fn_NtUnmapViewOfSection)gpa("ntdll.dll", "NtUnmapViewOfSection");
    fn_NtCreateMutant pCMut = (fn_NtCreateMutant)gpa("ntdll.dll", "NtCreateMutant");
    fn_NtReleaseMutant pRMut = (fn_NtReleaseMutant)gpa("ntdll.dll", "NtReleaseMutant");
    fn_NtCreateTimer pCTim = (fn_NtCreateTimer)gpa("ntdll.dll", "NtCreateTimer");
    fn_NtQueryInformationFile pQIF = (fn_NtQueryInformationFile)gpa("ntdll.dll", "NtQueryInformationFile");
    fn_NtQueryVolumeInformationFile pQVIF = (fn_NtQueryVolumeInformationFile)gpa("ntdll.dll", "NtQueryVolumeInformationFile");

    if (pCSec) {
        PROBE_BEGIN("ntdll.NtCreateSection.zero_pagefile");
            HANDLE sh = NULL; LARGE_INTEGER sz = {0};
            _ret = (uint32_t)pCSec(&sh, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
            if (sh) CloseHandle(sh);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtCreateSection.bad_prot");
            HANDLE sh = NULL; LARGE_INTEGER sz; sz.QuadPart = 4096;
            _ret = (uint32_t)pCSec(&sh, SECTION_ALL_ACCESS, NULL, &sz, 0xFFFFu, SEC_COMMIT, NULL);
            if (sh) CloseHandle(sh);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtCreateSection.bad_attrs");
            HANDLE sh = NULL; LARGE_INTEGER sz; sz.QuadPart = 4096;
            _ret = (uint32_t)pCSec(&sh, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, 0, NULL);
            if (sh) CloseHandle(sh);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtCreateSection.bad_file");
            HANDLE sh = NULL; LARGE_INTEGER sz; sz.QuadPart = 4096;
            _ret = (uint32_t)pCSec(&sh, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, g_bogus_h);
            if (sh) CloseHandle(sh);
        PROBE_END();
    }
    if (pMapSec) {
        PROBE_BEGIN("ntdll.NtMapViewOfSection.bad_sec");
            PVOID base = NULL; SIZE_T vsz = 0;
            _ret = (uint32_t)pMapSec(g_bogus_h, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
        PROBE_END();
    }
    if (pUnmapSec) {
        PROBE_BEGIN("ntdll.NtUnmapViewOfSection.null_base");
            _ret = (uint32_t)pUnmapSec(GetCurrentProcess(), NULL);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtUnmapViewOfSection.bad_proc");
            _ret = (uint32_t)pUnmapSec(g_bogus_h, (PVOID)0x10000);
        PROBE_END();
    }
    if (pCMut && pRMut) {
        PROBE_BEGIN("ntdll.NtReleaseMutant.not_owned");
            HANDLE mh = NULL;
            pCMut(&mh, MUTANT_ALL_ACCESS, NULL, FALSE);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pRMut(mh, NULL);
            CloseHandle(mh);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtReleaseMutant.bad_handle");
            _ret = (uint32_t)pRMut(g_bogus_h, NULL);
        PROBE_END();
    }
    if (pCTim) {
        PROBE_BEGIN("ntdll.NtCreateTimer.bad_type");
            HANDLE th = NULL;
            _ret = (uint32_t)pCTim(&th, TIMER_ALL_ACCESS, NULL, 99);
            if (th) CloseHandle(th);
        PROBE_END();
    }
    if (pQIF) {
        PROBE_BEGIN("ntdll.NtQueryInformationFile.bad_handle");
            TT_IO_STATUS_BLOCK io = {0}; unsigned char b[64];
            _ret = (uint32_t)pQIF(g_bogus_h, &io, b, sizeof(b), 5 /* FileStandardInformation */);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtQueryInformationFile.bad_class");
            HANDLE fh = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            TT_IO_STATUS_BLOCK io = {0}; unsigned char b[64];
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pQIF(fh, &io, b, sizeof(b), 999);
            DWORD g = GetLastError(); CloseHandle(fh); SetLastError(g);
        PROBE_END();
        PROBE_BEGIN("ntdll.NtQueryInformationFile.small_buf");
            HANDLE fh = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            TT_IO_STATUS_BLOCK io = {0}; unsigned char b[4];
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pQIF(fh, &io, b, 4, 5 /* FileStandardInformation */);
            DWORD g = GetLastError(); CloseHandle(fh); SetLastError(g);
        PROBE_END();
    }
    if (pQVIF) {
        PROBE_BEGIN("ntdll.NtQueryVolumeInformationFile.bad_handle");
            TT_IO_STATUS_BLOCK io = {0}; unsigned char b[64];
            _ret = (uint32_t)pQVIF(g_bogus_h, &io, b, sizeof(b), 1);
        PROBE_END();
    }

    /* File mappings & views */
    PROBE_BEGIN("k32.CreateFileMappingW.bad_prot");
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 0, 0, 4096, NULL);
        _ret = (hm != NULL); if (hm) CloseHandle(hm);
    PROBE_END();
    PROBE_BEGIN("k32.CreateFileMappingW.pagefile_zero");
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0, NULL);
        _ret = (hm != NULL); if (hm) CloseHandle(hm);
    PROBE_END();
    PROBE_BEGIN("k32.MapViewOfFile.bad_handle");
        _ret = (MapViewOfFile(g_bogus_h, FILE_MAP_READ, 0, 0, 0) != NULL);
    PROBE_END();
    PROBE_BEGIN("k32.MapViewOfFile.unaligned_off");
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
        SetLastError(GLE_SENTINEL);
        void *p = MapViewOfFile(hm, FILE_MAP_READ, 0, 123, 4096);
        DWORD g = GetLastError();
        _ret = (p != NULL);
        if (p) UnmapViewOfFile(p);
        CloseHandle(hm);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.UnmapViewOfFile.null"); _ret = UnmapViewOfFile(NULL); PROBE_END();

    /* File ops: Move, Copy, SetFileAttributes, Lock/Unlock, ByHandle */
    PROBE_BEGIN("k32.MoveFileExW.not_found");
        _ret = MoveFileExW(L"C:\\__titania_no_src_987__.txt", L"C:\\__titania_no_dst_987__.txt", 0);
    PROBE_END();
    PROBE_BEGIN("k32.CopyFileW.not_found");
        _ret = CopyFileW(L"C:\\__titania_no_src_987__.txt", L"C:\\__titania_no_dst_987__.txt", FALSE);
    PROBE_END();
    PROBE_BEGIN("k32.CopyFileW.dest_exists_failif");
        _ret = CopyFileW(g_tmp_file, g_tmp_file, TRUE);
    PROBE_END();
    PROBE_BEGIN("k32.SetFileAttributesW.not_found");
        _ret = SetFileAttributesW(L"C:\\__titania_no_attr_987__.txt", FILE_ATTRIBUTE_NORMAL);
    PROBE_END();
    PROBE_BEGIN("k32.SetFileAttributesW.empty");
        _ret = SetFileAttributesW(L"", FILE_ATTRIBUTE_NORMAL);
    PROBE_END();
    PROBE_BEGIN("k32.GetFileInformationByHandle.bad_handle");
        BY_HANDLE_FILE_INFORMATION bi; _ret = GetFileInformationByHandle(g_bogus_h, &bi);
    PROBE_END();
    PROBE_BEGIN("k32.LockFile.bad_handle"); _ret = LockFile(g_bogus_h, 0, 0, 10, 0); PROBE_END();
    PROBE_BEGIN("k32.UnlockFile.not_locked");
        HANDLE fh = CreateFileW(g_tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(GLE_SENTINEL);
        _ret = UnlockFile(fh, 0, 0, 4, 0);
        DWORD g = GetLastError(); CloseHandle(fh); SetLastError(g);
    PROBE_END();

    /* Pipes */
    PROBE_BEGIN("k32.CreateNamedPipeW.bad_name");
        HANDLE hp = CreateNamedPipeW(L"not_a_pipe_name", PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, NULL);
        _ret = (hp != INVALID_HANDLE_VALUE); if (hp != INVALID_HANDLE_VALUE) CloseHandle(hp);
    PROBE_END();
    PROBE_BEGIN("k32.CreateNamedPipeW.max0");
        HANDLE hp = CreateNamedPipeW(L"\\\\.\\pipe\\tt_bad_pipe", PIPE_ACCESS_DUPLEX, 0, 0, 512, 512, 0, NULL);
        _ret = (hp != INVALID_HANDLE_VALUE); if (hp != INVALID_HANDLE_VALUE) CloseHandle(hp);
    PROBE_END();
    PROBE_BEGIN("k32.PeekNamedPipe.bad_handle");
        DWORD av = 0; _ret = PeekNamedPipe(g_bogus_h, NULL, 0, NULL, &av, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.GetNamedPipeInfo.bad_handle");
        DWORD fl = 0; _ret = GetNamedPipeInfo(g_bogus_h, &fl, NULL, NULL, NULL);
    PROBE_END();

    /* Paths, env, time, locale, FLS */
    PROBE_BEGIN("k32.GetLongPathNameW.not_found");
        _ret = GetLongPathNameW(L"C:\\__titania_no_lp_987__.txt", wbuf, 256);
    PROBE_END();
    PROBE_BEGIN("k32.GetShortPathNameW.not_found");
        _ret = GetShortPathNameW(L"C:\\__titania_no_sp_987__.txt", wbuf, 256);
    PROBE_END();
    PROBE_BEGIN("k32.SearchPathW.not_found");
        _ret = SearchPathW(NULL, L"__titania_no_search_987__.xyz", NULL, 256, wbuf, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.ExpandEnvironmentStringsW.small_buf");
        _ret = ExpandEnvironmentStringsW(L"%TT_ORACLE_EV%", wbuf, 2);
    PROBE_END();
    PROBE_BEGIN("k32.FileTimeToSystemTime.overflow");
        FILETIME ft = { 0xFFFFFFFFu, 0xFFFFFFFFu }; SYSTEMTIME st;
        _ret = FileTimeToSystemTime(&ft, &st);
    PROBE_END();
    PROBE_BEGIN("k32.GetDateFormatEx.bad_locale");
        _ret = GetDateFormatEx(L"zz-INVALID-LOCALE", 0, NULL, NULL, wbuf, 256, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.GetDateFormatEx.small_buf");
        _ret = GetDateFormatEx(L"en-US", 0, NULL, L"yyyy-MM-dd", wbuf, 2, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.GetTimeFormatEx.bad_locale");
        _ret = GetTimeFormatEx(L"zz-INVALID-LOCALE", 0, NULL, NULL, wbuf, 256);
    PROBE_END();
    PROBE_BEGIN("k32.LCMapStringEx.bad_locale");
        _ret = LCMapStringEx(L"zz-INVALID-LOCALE", LCMAP_LOWERCASE, L"ABC", 3, wbuf, 256, NULL, NULL, 0);
    PROBE_END();
    PROBE_BEGIN("k32.ResolveLocaleName.bad_locale");
        _ret = ResolveLocaleName(L"zz-INVALID-LOCALE-999", wbuf, 256);
    PROBE_END();
    PROBE_BEGIN("k32.FlsGetValue.valid_clears_gle");
        DWORD idx = FlsAlloc(NULL);
        FlsSetValue(idx, (PVOID)0x5678);
        SetLastError(GLE_SENTINEL);
        _ret = (FlsGetValue(idx) == (PVOID)0x5678);
        DWORD g = GetLastError(); FlsFree(idx); SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("k32.FlsGetValue.invalid_idx"); _ret = (FlsGetValue(0xFFFFFFFEu) != NULL); PROBE_END();
    PROBE_BEGIN("k32.FlsFree.invalid_idx"); _ret = FlsFree(0xFFFFFFFEu); PROBE_END();
    PROBE_BEGIN("k32.FormatMessageW.from_string_ok");
        _ret = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"hello", 0, 0, wbuf, 256, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.FormatMessageW.from_string_small");
        _ret = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"hello world", 0, 0, wbuf, 3, NULL);
    PROBE_END();
    PROBE_BEGIN("k32.CreateThreadpoolWork.null_cb");
        PTP_WORK w = CreateThreadpoolWork(NULL, NULL, NULL);
        _ret = (w != NULL); if (w) CloseThreadpoolWork(w);
    PROBE_END();
    PROBE_BEGIN("k32.HeapDestroy.process_heap");
        /* Never destroy process heap; test HeapSize on invalid ptr or HeapCreate bad flags */
        HANDLE hp = HeapCreate(0, 4096, 4096);
        SetLastError(GLE_SENTINEL);
        void *p = HeapAlloc(hp, 0, 1024 * 1024);
        DWORD g = GetLastError();
        _ret = (p != NULL);
        HeapDestroy(hp);
        SetLastError(g);
    PROBE_END();
}

/* ================================================================== 11. Pass 2: Registry / Security / Crypto */
static void probe_pass2_reg_sec_crypto(void)
{
    WCHAR wbuf[256];
    DWORD sz;

    PROBE_BEGIN("advapi.RegCreateKeyExW.bad_hkey");
        HKEY hk = NULL;
        _ret = RegCreateKeyExW((HKEY)(uintptr_t)0xdeadbeefULL, L"Sub", 0, NULL, 0, KEY_READ, NULL, &hk, NULL);
    PROBE_END();
    PROBE_BEGIN("advapi.RegSetValueExW.bad_hkey");
        DWORD v = 1;
        _ret = RegSetValueExW((HKEY)(uintptr_t)0xdeadbeefULL, L"V", 0, REG_DWORD, (const BYTE *)&v, 4);
    PROBE_END();
    PROBE_BEGIN("advapi.RegSetValueExW.readonly_key");
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hk) == 0) {
            DWORD v = 1;
            SetLastError(GLE_SENTINEL);
            _ret = RegSetValueExW(hk, L"__TitaniaRO__", 0, REG_DWORD, (const BYTE *)&v, 4);
            DWORD g = GetLastError(); RegCloseKey(hk); SetLastError(g);
        }
    PROBE_END();
    PROBE_BEGIN("advapi.RegDeleteValueW.not_found");
        _ret = RegDeleteValueW(HKEY_CURRENT_USER, L"__TitaniaNoVal987__");
    PROBE_END();
    PROBE_BEGIN("advapi.RegQueryInfoKeyW.bad_hkey");
        _ret = RegQueryInfoKeyW((HKEY)(uintptr_t)0xdeadbeefULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    PROBE_END();
    PROBE_BEGIN("advapi.RegEnumValueW.bad_hkey");
        sz = 256;
        _ret = RegEnumValueW((HKEY)(uintptr_t)0xdeadbeefULL, 0, wbuf, &sz, NULL, NULL, NULL, NULL);
    PROBE_END();
    PROBE_BEGIN("advapi.RegEnumValueW.no_more_items");
        sz = 256;
        _ret = RegEnumValueW(HKEY_CURRENT_USER, 999999, wbuf, &sz, NULL, NULL, NULL, NULL);
    PROBE_END();

    PROBE_BEGIN("advapi.OpenThreadToken.no_token");
        HANDLE tok = NULL;
        _ret = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
        if (tok) CloseHandle(tok);
    PROBE_END();
    PROBE_BEGIN("advapi.AllocateAndInitializeSid.subauth9");
        SID_IDENTIFIER_AUTHORITY auth = { {0,0,0,0,0,5} };
        PSID sid = NULL;
        _ret = AllocateAndInitializeSid(&auth, 9, 0,0,0,0,0,0,0,0, &sid);
        if (sid) FreeSid(sid);
    PROBE_END();
    PROBE_BEGIN("advapi.IsValidSid.bad_rev");
        unsigned char fake[16] = { 99, 1, 0, 0, 0, 0, 0, 5 };
        _ret = IsValidSid((PSID)fake);
    PROBE_END();
    PROBE_BEGIN("advapi.LookupPrivilegeValueW.unknown");
        LUID luid;
        _ret = LookupPrivilegeValueW(NULL, L"__SeNoSuchPriv987__", &luid);
    PROBE_END();

    typedef BOOL (WINAPI *fn_CryptAcquireContextW)(ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_CryptReleaseContext)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *fn_CryptCreateHash)(ULONG_PTR, unsigned int, ULONG_PTR, DWORD, ULONG_PTR *);
    fn_CryptAcquireContextW pCAC = (fn_CryptAcquireContextW)gpa("advapi32.dll", "CryptAcquireContextW");
    fn_CryptReleaseContext pCRC = (fn_CryptReleaseContext)gpa("advapi32.dll", "CryptReleaseContext");
    fn_CryptCreateHash pCCH = (fn_CryptCreateHash)gpa("advapi32.dll", "CryptCreateHash");
    if (pCAC && pCRC && pCCH) {
        PROBE_BEGIN("advapi.CryptAcquireContextW.bad_provtype");
            ULONG_PTR p = 0; _ret = pCAC(&p, NULL, NULL, 9999, 0xF0000000u /* CRYPT_VERIFYCONTEXT */);
            if (p) pCRC(p, 0);
        PROBE_END();
        PROBE_BEGIN("advapi.CryptAcquireContextW.verify_and_new");
            ULONG_PTR p = 0; _ret = pCAC(&p, NULL, NULL, 1 /* PROV_RSA_FULL */, 0xF0000008u);
            if (p) pCRC(p, 0);
        PROBE_END();
        PROBE_BEGIN("advapi.CryptReleaseContext.null"); _ret = pCRC(0, 0); PROBE_END();
        PROBE_BEGIN("advapi.CryptCreateHash.bad_algid");
            ULONG_PTR p = 0, h = 0;
            pCAC(&p, NULL, NULL, 24 /* PROV_RSA_AES */, 0xF0000000u);
            SetLastError(GLE_SENTINEL);
            _ret = pCCH(p, 0x9999u, 0, 0, &h);
            DWORD g = GetLastError(); pCRC(p, 0); SetLastError(g);
        PROBE_END();
    }

    typedef NTSTATUS (WINAPI *fn_BCryptOpenAlgorithmProvider)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptCloseAlgorithmProvider)(void *, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptCreateHash)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptHashData)(void *, PUCHAR, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptFinishHash)(void *, PUCHAR, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *fn_BCryptDestroyHash)(void *);
    fn_BCryptOpenAlgorithmProvider pBOpen = (fn_BCryptOpenAlgorithmProvider)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
    fn_BCryptCloseAlgorithmProvider pBClose = (fn_BCryptCloseAlgorithmProvider)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
    fn_BCryptCreateHash pBCH = (fn_BCryptCreateHash)gpa("bcrypt.dll", "BCryptCreateHash");
    fn_BCryptHashData pBHD = (fn_BCryptHashData)gpa("bcrypt.dll", "BCryptHashData");
    fn_BCryptFinishHash pBFH = (fn_BCryptFinishHash)gpa("bcrypt.dll", "BCryptFinishHash");
    fn_BCryptDestroyHash pBDH = (fn_BCryptDestroyHash)gpa("bcrypt.dll", "BCryptDestroyHash");
    if (pBOpen && pBClose && pBCH && pBHD && pBFH && pBDH) {
        PROBE_BEGIN("bcrypt.CreateHash.null_alg");
            void *hh = NULL; _ret = (uint32_t)pBCH(NULL, &hh, NULL, 0, NULL, 0, 0);
        PROBE_END();
        PROBE_BEGIN("bcrypt.DestroyHash.null"); _ret = (uint32_t)pBDH(NULL); PROBE_END();
        PROBE_BEGIN("bcrypt.FinishHash.small_buf");
            void *alg = NULL, *hh = NULL; UCHAR out[4];
            pBOpen(&alg, L"SHA256", NULL, 0);
            pBCH(alg, &hh, NULL, 0, NULL, 0, 0);
            pBHD(hh, (PUCHAR)"abc", 3, 0);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pBFH(hh, out, 4, 0);
            pBDH(hh); pBClose(alg, 0);
        PROBE_END();
        PROBE_BEGIN("bcrypt.CreateHash.bad_flags");
            void *alg = NULL, *hh = NULL;
            pBOpen(&alg, L"SHA256", NULL, 0);
            SetLastError(GLE_SENTINEL);
            _ret = (uint32_t)pBCH(alg, &hh, NULL, 0, NULL, 0, 0x12345678u);
            if (hh) pBDH(hh);
            pBClose(alg, 0);
        PROBE_END();
    }

    typedef void * (WINAPI *fn_CertCreateCertificateContext)(DWORD, const BYTE *, DWORD);
    typedef BOOL   (WINAPI *fn_CertFreeCertificateContext)(const void *);
    fn_CertCreateCertificateContext pCCC = (fn_CertCreateCertificateContext)gpa("crypt32.dll", "CertCreateCertificateContext");
    fn_CertFreeCertificateContext pFCC = (fn_CertFreeCertificateContext)gpa("crypt32.dll", "CertFreeCertificateContext");
    if (pCCC) {
        PROBE_BEGIN("crypt32.CertCreateCertificateContext.bad_der");
            const BYTE bad[4] = { 1, 2, 3, 4 };
            _ret = (pCCC(1 /* X509_ASN_ENCODING */, bad, 4) != NULL);
        PROBE_END();
    }
    if (pFCC) {
        PROBE_BEGIN("crypt32.CertFreeCertificateContext.null"); _ret = pFCC(NULL); PROBE_END();
    }
}

/* ================================================================== 12. Pass 2: User32 / GDI32 / Gdiplus / Comctl32 */
static void probe_pass2_ui_gdi_gfx(void)
{
    HWND bogus_w = (HWND)(uintptr_t)0xdeadbeefULL;

    PROBE_BEGIN("user32.SetParent.bogus"); _ret = (SetParent(bogus_w, NULL) != NULL); PROBE_END();
    PROBE_BEGIN("user32.GetDlgItem.bogus"); _ret = (GetDlgItem(bogus_w, 1) != NULL); PROBE_END();
    PROBE_BEGIN("user32.SetTimer.bogus"); _ret = (SetTimer(bogus_w, 1, 100, NULL) != 0); PROBE_END();
    PROBE_BEGIN("user32.KillTimer.bogus"); _ret = KillTimer(bogus_w, 1); PROBE_END();
    PROBE_BEGIN("user32.GetClassInfoExW.missing");
        WNDCLASSEXW wc; memset(&wc, 0, sizeof(wc)); wc.cbSize = sizeof(wc);
        _ret = GetClassInfoExW(NULL, L"__TitaniaNoCls987__", &wc);
    PROBE_END();
    PROBE_BEGIN("user32.ClientToScreen.bogus"); POINT pt = {0, 0}; _ret = ClientToScreen(bogus_w, &pt); PROBE_END();
    PROBE_BEGIN("user32.ScreenToClient.bogus"); POINT pt = {0, 0}; _ret = ScreenToClient(bogus_w, &pt); PROBE_END();
    PROBE_BEGIN("user32.SetWindowPos.bogus"); _ret = SetWindowPos(bogus_w, NULL, 0, 0, 10, 10, 0); PROBE_END();
    PROBE_BEGIN("user32.GetWindowPlacement.bogus");
        WINDOWPLACEMENT wp; memset(&wp, 0, sizeof(wp)); wp.length = sizeof(wp);
        _ret = GetWindowPlacement(bogus_w, &wp);
    PROBE_END();
    PROBE_BEGIN("user32.GetPropW.bogus"); _ret = (GetPropW(bogus_w, L"NoProp") != NULL); PROBE_END();
    PROBE_BEGIN("user32.RemovePropW.bogus"); _ret = (RemovePropW(bogus_w, L"NoProp") != NULL); PROBE_END();
    PROBE_BEGIN("user32.OpenClipboard.bogus"); _ret = OpenClipboard(bogus_w); PROBE_END();
    PROBE_BEGIN("user32.EmptyClipboard.not_open"); _ret = EmptyClipboard(); PROBE_END();
    PROBE_BEGIN("user32.CloseClipboard.not_open"); _ret = CloseClipboard(); PROBE_END();
    PROBE_BEGIN("user32.GetClipboardData.not_open"); _ret = (GetClipboardData(CF_TEXT) != NULL); PROBE_END();

    PROBE_BEGIN("gdi32.GetPixel.null_dc"); _ret = GetPixel(NULL, 0, 0); PROBE_END();
    PROBE_BEGIN("gdi32.SetPixel.null_dc"); _ret = SetPixel(NULL, 0, 0, 0); PROBE_END();
    PROBE_BEGIN("gdi32.BitBlt.null_dc"); _ret = BitBlt(NULL, 0, 0, 10, 10, NULL, 0, 0, SRCCOPY); PROBE_END();
    PROBE_BEGIN("gdi32.CreateCompatibleBitmap.null_dc"); _ret = (CreateCompatibleBitmap(NULL, 10, 10) != NULL); PROBE_END();
    PROBE_BEGIN("gdi32.CreateCompatibleBitmap.neg_w");
        HDC dc = CreateCompatibleDC(NULL);
        SetLastError(GLE_SENTINEL);
        HBITMAP b = CreateCompatibleBitmap(dc, -5, 10);
        DWORD g = GetLastError();
        _ret = (b != NULL);
        if (b) DeleteObject(b);
        DeleteDC(dc);
        SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("gdi32.GetObjectType.null"); _ret = GetObjectType(NULL); PROBE_END();
    PROBE_BEGIN("gdi32.GetObjectType.bogus"); _ret = GetObjectType((HGDIOBJ)(uintptr_t)0xdeadbeefULL); PROBE_END();
    PROBE_BEGIN("gdi32.GetCurrentObject.bad_type");
        HDC dc = CreateCompatibleDC(NULL);
        SetLastError(GLE_SENTINEL);
        _ret = (GetCurrentObject(dc, 999) != NULL);
        DWORD g = GetLastError(); DeleteDC(dc); SetLastError(g);
    PROBE_END();
    PROBE_BEGIN("gdi32.OffsetRgn.null"); _ret = (uint32_t)OffsetRgn(NULL, 1, 1); PROBE_END();
    PROBE_BEGIN("gdi32.PtInRegion.null"); _ret = PtInRegion(NULL, 0, 0); PROBE_END();
    PROBE_BEGIN("gdi32.EqualRgn.null"); _ret = EqualRgn(NULL, NULL); PROBE_END();
    PROBE_BEGIN("gdi32.CreateDIBSection.null_bmi");
        void *bits = NULL; _ret = (CreateDIBSection(NULL, NULL, DIB_RGB_COLORS, &bits, NULL, 0) != NULL);
    PROBE_END();

    typedef int (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const void *, void *);
    typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
    typedef int (WINAPI *fn_GdipCreateBitmapFromScan0)(int, int, int, int, BYTE *, void **);
    typedef int (WINAPI *fn_GdipDeleteGraphics)(void *);
    typedef int (WINAPI *fn_GdipCreateSolidFill)(DWORD, void **);
    fn_GdiplusStartup pGpStart = (fn_GdiplusStartup)gpa("gdiplus.dll", "GdiplusStartup");
    fn_GdiplusShutdown pGpStop = (fn_GdiplusShutdown)gpa("gdiplus.dll", "GdiplusShutdown");
    fn_GdipCreateBitmapFromScan0 pGpBmp = (fn_GdipCreateBitmapFromScan0)gpa("gdiplus.dll", "GdipCreateBitmapFromScan0");
    fn_GdipDeleteGraphics pGpDelG = (fn_GdipDeleteGraphics)gpa("gdiplus.dll", "GdipDeleteGraphics");
    fn_GdipCreateSolidFill pGpFill = (fn_GdipCreateSolidFill)gpa("gdiplus.dll", "GdipCreateSolidFill");
    if (pGpStart && pGpStop) {
        ULONG_PTR tok = 0;
        struct { UINT32 ver; void *cb; BOOL bg; BOOL codec; } in = { 1, NULL, FALSE, FALSE };
        if (pGpStart(&tok, &in, NULL) == 0) {
            if (pGpBmp) {
                PROBE_BEGIN("gdiplus.CreateBitmapFromScan0.neg_w");
                    void *b = NULL; _ret = (uint32_t)pGpBmp(-1, 10, 0, 0x26200A /* 32bppARGB */, NULL, &b);
                PROBE_END();
                PROBE_BEGIN("gdiplus.CreateBitmapFromScan0.null_out");
                    _ret = (uint32_t)pGpBmp(10, 10, 0, 0x26200A, NULL, NULL);
                PROBE_END();
            }
            if (pGpDelG) { PROBE_BEGIN("gdiplus.DeleteGraphics.null"); _ret = (uint32_t)pGpDelG(NULL); PROBE_END(); }
            if (pGpFill) { PROBE_BEGIN("gdiplus.CreateSolidFill.null_out"); _ret = (uint32_t)pGpFill(0xFF000000u, NULL); PROBE_END(); }
            pGpStop(tok);
        }
    }

    typedef void * (WINAPI *fn_ImageList_Create)(int, int, UINT, int, int);
    typedef int    (WINAPI *fn_ImageList_GetImageCount)(void *);
    typedef BOOL   (WINAPI *fn_ImageList_Destroy)(void *);
    typedef BOOL   (WINAPI *fn_InitCommonControlsEx)(const void *);
    fn_ImageList_Create pILC = (fn_ImageList_Create)gpa("comctl32.dll", "ImageList_Create");
    fn_ImageList_GetImageCount pILCnt = (fn_ImageList_GetImageCount)gpa("comctl32.dll", "ImageList_GetImageCount");
    fn_ImageList_Destroy pILD = (fn_ImageList_Destroy)gpa("comctl32.dll", "ImageList_Destroy");
    fn_InitCommonControlsEx pICC = (fn_InitCommonControlsEx)gpa("comctl32.dll", "InitCommonControlsEx");
    if (pILC) {
        PROBE_BEGIN("comctl32.ImageList_Create.zero_dims");
            void *il = pILC(0, 0, 0, 1, 1);
            _ret = (il != NULL); if (il && pILD) pILD(il);
        PROBE_END();
        PROBE_BEGIN("comctl32.ImageList_Create.neg_dims");
            void *il = pILC(-1, 16, 0, 1, 1);
            _ret = (il != NULL); if (il && pILD) pILD(il);
        PROBE_END();
    }
    if (pILCnt) { PROBE_BEGIN("comctl32.ImageList_GetImageCount.null"); _ret = (uint32_t)pILCnt(NULL); PROBE_END(); }
    if (pILD) { PROBE_BEGIN("comctl32.ImageList_Destroy.null"); _ret = pILD(NULL); PROBE_END(); }
    if (pICC) {
        PROBE_BEGIN("comctl32.InitCommonControlsEx.bad_size");
            DWORD icc[2] = { 4, 0xFF }; _ret = pICC(icc);
        PROBE_END();
    }
}

/* ================================================================== 13. Pass 2: COM / OLEAUT32 / Shell / Net / MSI / Dbghelp / DNS / UCRT */
static void probe_pass2_com_shell_net_crt(void)
{
    WCHAR wbuf[256];
    typedef HRESULT (WINAPI *fn_CoInitializeEx)(LPVOID, DWORD);
    typedef void    (WINAPI *fn_CoUninitialize)(void);
    typedef HRESULT (WINAPI *fn_CoGetClassObject)(const GUID *, DWORD, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CoCreateGuid)(GUID *);
    typedef int     (WINAPI *fn_StringFromGUID2)(const GUID *, LPWSTR, int);
    typedef HRESULT (WINAPI *fn_IIDFromString)(LPCWSTR, GUID *);
    typedef HRESULT (WINAPI *fn_ProgIDFromCLSID)(const GUID *, LPWSTR *);
    typedef HRESULT (WINAPI *fn_CLSIDFromProgID)(LPCWSTR, GUID *);
    typedef UINT    (WINAPI *fn_SysStringLen)(void *);
    typedef UINT    (WINAPI *fn_SysStringByteLen)(void *);
    typedef HRESULT (WINAPI *fn_VariantCopy)(void *, const void *);
    typedef HRESULT (WINAPI *fn_SafeArrayAccessData)(void *, void **);
    typedef HRESULT (WINAPI *fn_SafeArrayGetLBound)(void *, UINT, LONG *);
    typedef HRESULT (WINAPI *fn_VarI1FromI4)(LONG, signed char *);
    typedef HRESULT (WINAPI *fn_VarUI1FromI4)(LONG, unsigned char *);
    typedef HRESULT (WINAPI *fn_VarI2FromI4)(LONG, short *);
    typedef HRESULT (WINAPI *fn_VarDecFromStr)(LPCWSTR, LCID, ULONG, void *);
    typedef HRESULT (WINAPI *fn_VarCyFromStr)(LPCWSTR, LCID, ULONG, int64_t *);

    fn_CoInitializeEx pCoInit = (fn_CoInitializeEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninitialize pCoUninit = (fn_CoUninitialize)gpa("ole32.dll", "CoUninitialize");
    fn_CoGetClassObject pCoGCO = (fn_CoGetClassObject)gpa("ole32.dll", "CoGetClassObject");
    fn_CoCreateGuid pCoGuid = (fn_CoCreateGuid)gpa("ole32.dll", "CoCreateGuid");
    fn_StringFromGUID2 pStrGuid = (fn_StringFromGUID2)gpa("ole32.dll", "StringFromGUID2");
    fn_IIDFromString pIID = (fn_IIDFromString)gpa("ole32.dll", "IIDFromString");
    fn_ProgIDFromCLSID pProgID = (fn_ProgIDFromCLSID)gpa("ole32.dll", "ProgIDFromCLSID");
    fn_CLSIDFromProgID pCFromP = (fn_CLSIDFromProgID)gpa("ole32.dll", "CLSIDFromProgID");
    fn_SysStringLen pSSL = (fn_SysStringLen)gpa("oleaut32.dll", "SysStringLen");
    fn_SysStringByteLen pSSBL = (fn_SysStringByteLen)gpa("oleaut32.dll", "SysStringByteLen");
    fn_VariantCopy pVCopy = (fn_VariantCopy)gpa("oleaut32.dll", "VariantCopy");
    fn_SafeArrayAccessData pSAAD = (fn_SafeArrayAccessData)gpa("oleaut32.dll", "SafeArrayAccessData");
    fn_SafeArrayGetLBound pSALB = (fn_SafeArrayGetLBound)gpa("oleaut32.dll", "SafeArrayGetLBound");
    fn_VarI1FromI4 pI1 = (fn_VarI1FromI4)gpa("oleaut32.dll", "VarI1FromI4");
    fn_VarUI1FromI4 pUI1 = (fn_VarUI1FromI4)gpa("oleaut32.dll", "VarUI1FromI4");
    fn_VarI2FromI4 pI2 = (fn_VarI2FromI4)gpa("oleaut32.dll", "VarI2FromI4");
    fn_VarDecFromStr pDec = (fn_VarDecFromStr)gpa("oleaut32.dll", "VarDecFromStr");
    fn_VarCyFromStr pCy = (fn_VarCyFromStr)gpa("oleaut32.dll", "VarCyFromStr");

    static const GUID kUnknown = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    static const GUID kIUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    if (pCoInit) pCoInit(NULL, 0);
    if (pCoGCO) {
        PROBE_BEGIN("ole32.CoGetClassObject.unknown");
            void *p = NULL; _ret = (uint32_t)pCoGCO(&kUnknown, 1, NULL, &kIUnk, &p);
        PROBE_END();
        PROBE_BEGIN("ole32.CoGetClassObject.null_ppv");
            _ret = (uint32_t)pCoGCO(&kUnknown, 1, NULL, &kIUnk, NULL);
        PROBE_END();
    }
    if (pCoGuid) { PROBE_BEGIN("ole32.CoCreateGuid.null"); _ret = (uint32_t)pCoGuid(NULL); PROBE_END(); }
    if (pStrGuid) { PROBE_BEGIN("ole32.StringFromGUID2.small_buf"); _ret = (uint32_t)pStrGuid(&kUnknown, wbuf, 10); PROBE_END(); }
    if (pIID) {
        PROBE_BEGIN("ole32.IIDFromString.bad"); GUID g; _ret = (uint32_t)pIID(L"not-an-iid", &g); PROBE_END();
        PROBE_BEGIN("ole32.IIDFromString.null_str"); GUID g; _ret = (uint32_t)pIID(NULL, &g); PROBE_END();
    }
    if (pProgID) { PROBE_BEGIN("ole32.ProgIDFromCLSID.unknown"); LPWSTR s = NULL; _ret = (uint32_t)pProgID(&kUnknown, &s); PROBE_END(); }
    if (pCFromP) {
        PROBE_BEGIN("ole32.CLSIDFromProgID.unknown"); GUID g; _ret = (uint32_t)pCFromP(L"__Titania.NoProgID.987__", &g); PROBE_END();
        PROBE_BEGIN("ole32.CLSIDFromProgID.null"); GUID g; _ret = (uint32_t)pCFromP(NULL, &g); PROBE_END();
    }
    if (pSSL) { PROBE_BEGIN("oleaut32.SysStringLen.null"); _ret = pSSL(NULL); PROBE_END(); }
    if (pSSBL) { PROBE_BEGIN("oleaut32.SysStringByteLen.null"); _ret = pSSBL(NULL); PROBE_END(); }
    if (pVCopy) {
        PROBE_BEGIN("oleaut32.VariantCopy.bad_vt");
            unsigned char d[24] = {0}, s[24] = {0}; *(USHORT *)s = 999;
            _ret = (uint32_t)pVCopy(d, s);
        PROBE_END();
    }
    if (pSAAD) { PROBE_BEGIN("oleaut32.SafeArrayAccessData.null"); void *p = NULL; _ret = (uint32_t)pSAAD(NULL, &p); PROBE_END(); }
    if (pSALB) { PROBE_BEGIN("oleaut32.SafeArrayGetLBound.null"); LONG lb = 0; _ret = (uint32_t)pSALB(NULL, 1, &lb); PROBE_END(); }
    if (pI1) { PROBE_BEGIN("oleaut32.VarI1FromI4.overflow"); signed char c = 0; _ret = (uint32_t)pI1(500, &c); PROBE_END(); }
    if (pUI1) { PROBE_BEGIN("oleaut32.VarUI1FromI4.negative"); unsigned char c = 0; _ret = (uint32_t)pUI1(-1, &c); PROBE_END(); }
    if (pI2) { PROBE_BEGIN("oleaut32.VarI2FromI4.overflow"); short s = 0; _ret = (uint32_t)pI2(100000, &s); PROBE_END(); }
    if (pDec) { PROBE_BEGIN("oleaut32.VarDecFromStr.bad"); unsigned char dec[16] = {0}; _ret = (uint32_t)pDec(L"notdec", 0x409, 0, dec); PROBE_END(); }
    if (pCy) { PROBE_BEGIN("oleaut32.VarCyFromStr.bad"); int64_t cy = 0; _ret = (uint32_t)pCy(L"notcy", 0x409, 0, &cy); PROBE_END(); }
    if (pCoUninit) pCoUninit();

    /* Shell / Shlwapi / MSI / Dbghelp / DNS / Net */
    typedef HRESULT (WINAPI *fn_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, PWSTR *);
    typedef HRESULT (WINAPI *fn_UrlCombineW)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef BOOL    (WINAPI *fn_StrToIntExW)(LPCWSTR, DWORD, int *);
    typedef int     (WINAPI *fn_MsiQueryProductStateW)(LPCWSTR);
    typedef UINT    (WINAPI *fn_MsiEnumProductsW)(DWORD, LPWSTR);
    typedef UINT    (WINAPI *fn_MsiDatabaseOpenViewW)(ULONG, LPCWSTR, ULONG *);
    typedef DWORD   (WINAPI *fn_UnDecorateSymbolName)(LPCSTR, LPSTR, DWORD, DWORD);
    typedef LONG    (WINAPI *fn_DnsValidateName_W)(LPCWSTR, int);
    fn_SHGetKnownFolderPath pSHGKF = (fn_SHGetKnownFolderPath)gpa("shell32.dll", "SHGetKnownFolderPath");
    fn_UrlCombineW pUrlComb = (fn_UrlCombineW)gpa("shlwapi.dll", "UrlCombineW");
    fn_StrToIntExW pS2I = (fn_StrToIntExW)gpa("shlwapi.dll", "StrToIntExW");
    fn_MsiQueryProductStateW pMsiQPS = (fn_MsiQueryProductStateW)gpa("msi.dll", "MsiQueryProductStateW");
    fn_MsiEnumProductsW pMsiEnum = (fn_MsiEnumProductsW)gpa("msi.dll", "MsiEnumProductsW");
    fn_MsiDatabaseOpenViewW pMsiView = (fn_MsiDatabaseOpenViewW)gpa("msi.dll", "MsiDatabaseOpenViewW");
    fn_UnDecorateSymbolName pUnDec = (fn_UnDecorateSymbolName)gpa("dbghelp.dll", "UnDecorateSymbolName");
    fn_DnsValidateName_W pDnsVal = (fn_DnsValidateName_W)gpa("dnsapi.dll", "DnsValidateName_W");

    if (pSHGKF) {
        PROBE_BEGIN("shell32.SHGetKnownFolderPath.unknown");
            PWSTR p = NULL; _ret = (uint32_t)pSHGKF(&kUnknown, 0, NULL, &p);
        PROBE_END();
        PROBE_BEGIN("shell32.SHGetKnownFolderPath.null_out");
            _ret = (uint32_t)pSHGKF(&kUnknown, 0, NULL, NULL);
        PROBE_END();
    }
    if (pUrlComb) {
        PROBE_BEGIN("shlwapi.UrlCombineW.small_buf");
            DWORD sz = 2; _ret = (uint32_t)pUrlComb(L"http://example.com/", L"a/b/c", wbuf, &sz, 0);
        PROBE_END();
    }
    if (pS2I) {
        PROBE_BEGIN("shlwapi.StrToIntExW.non_digit"); int v = 99; _ret = pS2I(L"abc", 0, &v); PROBE_END();
        PROBE_BEGIN("shlwapi.StrToIntExW.empty"); int v = 99; _ret = pS2I(L"", 0, &v); PROBE_END();
    }
    if (pMsiQPS) {
        PROBE_BEGIN("msi.MsiQueryProductStateW.unknown"); _ret = (uint32_t)pMsiQPS(L"{11111111-2222-3333-4444-555555555555}"); PROBE_END();
        PROBE_BEGIN("msi.MsiQueryProductStateW.bad_guid"); _ret = (uint32_t)pMsiQPS(L"not-a-guid"); PROBE_END();
    }
    if (pMsiEnum) { PROBE_BEGIN("msi.MsiEnumProductsW.huge_idx"); _ret = pMsiEnum(999999, wbuf); PROBE_END(); }
    if (pMsiView) { PROBE_BEGIN("msi.MsiDatabaseOpenViewW.bad_db"); ULONG vh = 0; _ret = pMsiView(0x12345, L"SELECT * FROM A", &vh); PROBE_END(); }
    if (pUnDec) {
        PROBE_BEGIN("dbghelp.UnDecorateSymbolName.null_out"); _ret = pUnDec("?foo@@YAXXZ", NULL, 0, 0); PROBE_END();
    }
    if (pDnsVal) {
        PROBE_BEGIN("dnsapi.DnsValidateName_W.empty"); _ret = (uint32_t)pDnsVal(L"", 0); PROBE_END();
        PROBE_BEGIN("dnsapi.DnsValidateName_W.valid"); _ret = (uint32_t)pDnsVal(L"example.com", 0); PROBE_END();
        PROBE_BEGIN("dnsapi.DnsValidateName_W.bad_space"); _ret = (uint32_t)pDnsVal(L"bad host.com", 0); PROBE_END();
    }

    /* Winsock Pass 2: select(0), InetPtonW, listen/accept/recv/shutdown */
    typedef int (WINAPI *fn_WSAStartup)(WORD, void *);
    typedef int (WINAPI *fn_WSACleanup)(void);
    typedef int (WINAPI *fn_WSAGetLastError)(void);
    typedef uintptr_t (WINAPI *fn_socket)(int, int, int);
    typedef int (WINAPI *fn_closesocket)(uintptr_t);
    typedef int (WINAPI *fn_select)(int, void *, void *, void *, void *);
    typedef int (WINAPI *fn_listen)(uintptr_t, int);
    typedef int (WINAPI *fn_shutdown)(uintptr_t, int);
    typedef int (WINAPI *fn_InetPtonW)(int, LPCWSTR, void *);
    fn_WSAStartup pStart = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
    fn_WSACleanup pClean = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
    fn_WSAGetLastError pWGLE = (fn_WSAGetLastError)gpa("ws2_32.dll", "WSAGetLastError");
    fn_socket pSock = (fn_socket)gpa("ws2_32.dll", "socket");
    fn_closesocket pClose = (fn_closesocket)gpa("ws2_32.dll", "closesocket");
    fn_select pSel = (fn_select)gpa("ws2_32.dll", "select");
    fn_listen pListen = (fn_listen)gpa("ws2_32.dll", "listen");
    fn_shutdown pShut = (fn_shutdown)gpa("ws2_32.dll", "shutdown");
    fn_InetPtonW pPton = (fn_InetPtonW)gpa("ws2_32.dll", "InetPtonW");
    if (pStart && pClean && pWGLE) {
        unsigned char wd[512] = {0};
        pStart(0x0202, wd);
        if (pSel) {
            PROBE_BEGIN("ws2.select.all_null");
                long tv[2] = { 0, 0 };
                _ret = (uint32_t)pSel(0, NULL, NULL, NULL, tv);
                snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
            PROBE_END();
        }
        if (pSock && pClose && pListen) {
            PROBE_BEGIN("ws2.listen.unbound");
                uintptr_t s = pSock(2, 1, 6);
                SetLastError(GLE_SENTINEL);
                _ret = (uint32_t)pListen(s, 5);
                DWORD g = GetLastError(); int w = pWGLE();
                snprintf(_extra, sizeof(_extra), "wsa=%d", w);
                pClose(s); SetLastError(g);
            PROBE_END();
        }
        if (pSock && pClose && pShut) {
            PROBE_BEGIN("ws2.shutdown.not_connected");
                uintptr_t s = pSock(2, 1, 6);
                SetLastError(GLE_SENTINEL);
                _ret = (uint32_t)pShut(s, 2);
                DWORD g = GetLastError(); int w = pWGLE();
                snprintf(_extra, sizeof(_extra), "wsa=%d", w);
                pClose(s); SetLastError(g);
            PROBE_END();
        }
        if (pPton) {
            PROBE_BEGIN("ws2.InetPtonW.bad_af");
                unsigned char a[16]; _ret = (uint32_t)pPton(999, L"127.0.0.1", a);
                snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
            PROBE_END();
            PROBE_BEGIN("ws2.InetPtonW.bad_addr");
                unsigned char a[16]; _ret = (uint32_t)pPton(2, L"999.999.999.999", a);
                snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
            PROBE_END();
            PROBE_BEGIN("ws2.InetPtonW.valid_v4");
                unsigned char a[16]; _ret = (uint32_t)pPton(2, L"127.0.0.1", a);
            PROBE_END();
        }
        pClean();
    }

    /* UCRT *_s safe functions under no-op invalid parameter handler */
    typedef void (CDECL *fn_ip_handler)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned int, uintptr_t);
    typedef fn_ip_handler (CDECL *fn_set_ip)(fn_ip_handler);
    typedef int (CDECL *fn_memcpy_s)(void *, size_t, const void *, size_t);
    typedef int (CDECL *fn_strcpy_s)(char *, size_t, const char *);
    typedef int (CDECL *fn_gmtime64_s)(void *, const int64_t *);
    fn_set_ip pSetIP = (fn_set_ip)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_memcpy_s pMemCpyS = (fn_memcpy_s)gpa("ucrtbase.dll", "memcpy_s");
    fn_strcpy_s pStrCpyS = (fn_strcpy_s)gpa("ucrtbase.dll", "strcpy_s");
    fn_gmtime64_s pGmTimeS = (fn_gmtime64_s)gpa("ucrtbase.dll", "_gmtime64_s");
    if (pSetIP) {
        fn_ip_handler old = pSetIP(oracle_noop_ip);
        if (pMemCpyS) {
            PROBE_BEGIN("ucrtbase.memcpy_s.small_dst"); char d[2]; _ret = (uint32_t)pMemCpyS(d, 2, "abcdef", 6); PROBE_END();
            PROBE_BEGIN("ucrtbase.memcpy_s.null_src"); char d[4]; _ret = (uint32_t)pMemCpyS(d, 4, NULL, 2); PROBE_END();
        }
        if (pStrCpyS) {
            PROBE_BEGIN("ucrtbase.strcpy_s.small_dst"); char d[2]; _ret = (uint32_t)pStrCpyS(d, 2, "abcdef"); PROBE_END();
            PROBE_BEGIN("ucrtbase.strcpy_s.null_src"); char d[4]; _ret = (uint32_t)pStrCpyS(d, 4, NULL); PROBE_END();
        }
        if (pGmTimeS) {
            PROBE_BEGIN("ucrtbase._gmtime64_s.negative");
                int tm[9] = {0}; int64_t t = -1; _ret = (uint32_t)pGmTimeS(tm, &t);
            PROBE_END();
            PROBE_BEGIN("ucrtbase._gmtime64_s.huge");
                int tm[9] = {0}; int64_t t = 0x7FFFFFFFFFFFFFFFLL; _ret = (uint32_t)pGmTimeS(tm, &t);
            PROBE_END();
        }
        pSetIP(old);
    }
}

/* ==================================================== 14. Pass 3: Syscalls & OS ABI */
static void probe_pass3_syscalls_abi(void)
{
    static const char *const k_syscalls[] = {
        "NtClose", "NtOpenFile", "NtCreateFile",
        "NtAllocateVirtualMemory", "NtFreeVirtualMemory", "NtProtectVirtualMemory",
        "NtQueryVirtualMemory", "NtQuerySystemInformation",
        "NtQueryInformationProcess", "NtQueryInformationThread", "NtQueryObject",
        "NtCreateSection", "NtMapViewOfSection", "NtUnmapViewOfSection",
        "NtWaitForSingleObject", "NtOpenKey", "NtQueryValueKey",
        "NtCreateEvent", "NtDelayExecution"
    };
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        for (volatile size_t i = 0; i < sizeof(k_syscalls) / sizeof(k_syscalls[0]); i++) {
            const char *sc_name = k_syscalls[i];
            char pid[96];
            snprintf(pid, sizeof pid, "p3.syscall.%s", sc_name);
            PROBE_BEGIN(pid);
                const unsigned char *p = (const unsigned char *)(uintptr_t)GetProcAddress(ntdll, sc_name);
                if (!p) {
                    _ret = 0xFFFFFFFFULL;
                } else if (sizeof(void *) == 8) {
                    /* x64: 4C 8B D1 B8 <ssn:u32> ... 0F 05 C3 */
                    uint32_t ok_pro = (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) ? 1u : 0u;
                    uint32_t ssn = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
                    uint32_t has_sc = (p[18] == 0x0F && p[19] == 0x05) ? 1u : 0u;
                    _ret = ((uint64_t)ok_pro << 40) | ((uint64_t)has_sc << 32) | (uint64_t)ssn;
                    snprintf(_extra, sizeof _extra, "pro=%u sc=%u ssn=0x%04x", ok_pro, has_sc, ssn);
                } else {
                    /* x86/WOW64: B8 <ssn:u32> ... */
                    uint32_t ok_pro = (p[0] == 0xB8) ? 1u : 0u;
                    uint32_t ssn = (uint32_t)p[1] | ((uint32_t)p[2] << 8) | ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 24);
                    _ret = ((uint64_t)ok_pro << 32) | (uint64_t)(ssn & 0xFFFFu);
                    snprintf(_extra, sizeof _extra, "pro=%u ssn=0x%04x", ok_pro, ssn & 0xFFFFu);
                }
            PROBE_END();
        }
        static const char *const k_disp[] = {
            "KiUserExceptionDispatcher", "KiUserApcDispatcher",
            "KiUserCallbackDispatcher", "RtlUserThreadStart", "LdrInitializeThunk"
        };
        for (volatile size_t i = 0; i < sizeof(k_disp) / sizeof(k_disp[0]); i++) {
            const char *dn = k_disp[i];
            char pid[96];
            snprintf(pid, sizeof pid, "p3.ntdll.export.%s", dn);
            PROBE_BEGIN(pid);
                _ret = GetProcAddress(ntdll, dn) != NULL ? 1u : 0u;
            PROBE_END();
        }
    }

    /* KUSER_SHARED_DATA (0x7FFE0000) */
    {
        const volatile unsigned char *kusd = (const volatile unsigned char *)(uintptr_t)0x7FFE0000u;
        PROBE_BEGIN("p3.abi.kusd.nt_version");
            uint32_t maj = *(const volatile uint32_t *)(kusd + 0x26C);
            uint32_t min = *(const volatile uint32_t *)(kusd + 0x270);
            uint32_t bld = *(const volatile uint32_t *)(kusd + 0x260);
            _ret = ((uint64_t)maj << 32) | ((uint64_t)min << 16) | (bld & 0xFFFFu);
        PROBE_END();
        PROBE_BEGIN("p3.abi.kusd.product_type_valid");
            uint32_t pt = *(const volatile uint32_t *)(kusd + 0x264);
            _ret = (pt >= 1u && pt <= 3u) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.abi.kusd.tick_mult_nonzero");
            uint32_t tm = *(const volatile uint32_t *)(kusd + 0x004);
            _ret = tm != 0u ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.abi.kusd.cookie_nonzero");
            uint32_t ck = *(const volatile uint32_t *)(kusd + 0x330);
            _ret = ck != 0u ? 1u : 0u;
        PROBE_END();
    }

    /* TEB & PEB invariants */
    {
        size_t teb_self_off = sizeof(void *) == 8 ? 0x30u : 0x18u;
        size_t teb_peb_off  = sizeof(void *) == 8 ? 0x60u : 0x30u;
        size_t teb_gle_off  = sizeof(void *) == 8 ? 0x68u : 0x34u;
        size_t teb_pid_off  = sizeof(void *) == 8 ? 0x40u : 0x20u;
        size_t teb_tid_off  = sizeof(void *) == 8 ? 0x48u : 0x24u;
        uintptr_t teb = read_teb_ptr(teb_self_off);
        uintptr_t peb = read_teb_ptr(teb_peb_off);

        PROBE_BEGIN("p3.abi.teb.self_match");
            uintptr_t self_p = *(const uintptr_t *)(teb + teb_self_off);
            _ret = (teb != 0 && self_p == teb) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.abi.teb.peb_match");
            uintptr_t peb_p = *(const uintptr_t *)(teb + teb_peb_off);
            _ret = (peb != 0 && peb_p == peb) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.abi.teb.client_id_match");
            uintptr_t pid_v = *(const uintptr_t *)(teb + teb_pid_off);
            uintptr_t tid_v = *(const uintptr_t *)(teb + teb_tid_off);
            _ret = ((DWORD)pid_v == GetCurrentProcessId() && (DWORD)tid_v == GetCurrentThreadId()) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.abi.teb.last_error_offset");
            SetLastError(0x13572468u);
            DWORD raw_gle = *(const volatile DWORD *)(teb + teb_gle_off);
            *(volatile DWORD *)(teb + teb_gle_off) = 0x24681357u;
            DWORD api_gle = GetLastError();
            SetLastError(GLE_SENTINEL);
            _ret = (raw_gle == 0x13572468u && api_gle == 0x24681357u) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.abi.teb.tls_roundtrip");
            DWORD slot = TlsAlloc();
            DWORD ok = 0;
            if (slot != TLS_OUT_OF_INDEXES) {
                void *sentinel = (void *)(uintptr_t)0x12345678u;
                BOOL s1 = TlsSetValue(slot, sentinel);
                void *got = TlsGetValue(slot);
                BOOL f1 = TlsFree(slot);
                ok = (s1 && got == sentinel && f1) ? 1u : 0u;
            }
            _ret = ok;
        PROBE_END();

        if (peb) {
            const unsigned char *pb = (const unsigned char *)peb;
            PROBE_BEGIN("p3.abi.peb.being_debugged");
                _ret = pb[2];
            PROBE_END();
            PROBE_BEGIN("p3.abi.peb.ldr_and_params");
                size_t ldr_off = sizeof(void *) == 8 ? 0x18u : 0x0Cu;
                size_t pp_off  = sizeof(void *) == 8 ? 0x20u : 0x10u;
                uintptr_t ldr = *(const uintptr_t *)(pb + ldr_off);
                uintptr_t pp  = *(const uintptr_t *)(pb + pp_off);
                _ret = (ldr != 0 && pp != 0) ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p3.abi.peb.os_version");
                size_t maj_off = sizeof(void *) == 8 ? 0x118u : 0xA4u;
                size_t min_off = sizeof(void *) == 8 ? 0x11Cu : 0xA8u;
                size_t bld_off = sizeof(void *) == 8 ? 0x120u : 0xACu;
                size_t pid_off = sizeof(void *) == 8 ? 0x124u : 0xB0u;
                uint32_t maj = *(const uint32_t *)(pb + maj_off);
                uint32_t min = *(const uint32_t *)(pb + min_off);
                uint16_t bld = *(const uint16_t *)(pb + bld_off);
                uint32_t plat = *(const uint32_t *)(pb + pid_off);
                _ret = ((uint64_t)plat << 48) | ((uint64_t)maj << 32) | ((uint64_t)min << 16) | bld;
            PROBE_END();
        }
    }
}

/* ================================================== 15. Pass 3: Ordinal-only exports */
static void probe_pass3_ordinals(void)
{
    /* comctl32: #320..#339 (DSA/DPA), #380, #381, #410..#413 (subclass) */
    {
        static const WORD k_cc_ords[] = {
            320, 321, 322, 323, 324, 325, 326, 327, 328, 329,
            330, 331, 332, 333, 334, 335, 336, 337, 338, 339,
            380, 381, 410, 411, 412, 413
        };
        for (volatile size_t i = 0; i < sizeof(k_cc_ords) / sizeof(k_cc_ords[0]); i++) {
            WORD ord = k_cc_ords[i];
            char pid[64];
            snprintf(pid, sizeof pid, "p3.ord.comctl32.%u", (unsigned)ord);
            PROBE_BEGIN(pid);
                _ret = gpa_ord("comctl32.dll", ord) != NULL ? 1u : 0u;
            PROBE_END();
        }
        typedef void *(WINAPI *fn_DSA_Create)(int, int);
        typedef BOOL (WINAPI *fn_DSA_Destroy)(void *);
        typedef void *(WINAPI *fn_DPA_Create)(int);
        typedef BOOL (WINAPI *fn_DPA_Destroy)(void *);
        typedef void *(WINAPI *fn_DPA_GetPtr)(void *, INT_PTR);
        typedef int (WINAPI *fn_DPA_InsertPtr)(void *, int, void *);
        typedef BOOL (WINAPI *fn_SetWindowSubclass)(HWND, void *, UINT_PTR, DWORD_PTR);
        typedef BOOL (WINAPI *fn_RemoveWindowSubclass)(HWND, void *, UINT_PTR);
        fn_DSA_Create pDsaC = (fn_DSA_Create)gpa_ord("comctl32.dll", 320);
        fn_DSA_Destroy pDsaD = (fn_DSA_Destroy)gpa_ord("comctl32.dll", 321);
        fn_DPA_Create pDpaC = (fn_DPA_Create)gpa_ord("comctl32.dll", 328);
        fn_DPA_Destroy pDpaD = (fn_DPA_Destroy)gpa_ord("comctl32.dll", 329);
        fn_DPA_GetPtr pDpaG = (fn_DPA_GetPtr)gpa_ord("comctl32.dll", 332);
        fn_DPA_InsertPtr pDpaI = (fn_DPA_InsertPtr)gpa_ord("comctl32.dll", 334);
        fn_SetWindowSubclass pSetSub = (fn_SetWindowSubclass)gpa_ord("comctl32.dll", 410);
        fn_RemoveWindowSubclass pRemSub = (fn_RemoveWindowSubclass)gpa_ord("comctl32.dll", 412);
        if (pDsaC && pDsaD) {
            PROBE_BEGIN("p3.ord.comctl32.DSA_Create.zero_size");
                void *h = pDsaC(0, 4);
                _ret = h != NULL ? 1u : 0u;
                if (h) pDsaD(h);
            PROBE_END();
            PROBE_BEGIN("p3.ord.comctl32.DSA_Destroy.null");
                _ret = (uint32_t)pDsaD(NULL);
            PROBE_END();
        }
        if (pDpaC && pDpaD && pDpaG && pDpaI) {
            PROBE_BEGIN("p3.ord.comctl32.DPA_roundtrip");
                void *d = pDpaC(4);
                int idx = d ? pDpaI(d, 0, (void *)(uintptr_t)0x1234u) : -1;
                void *got = (d && idx == 0) ? pDpaG(d, 0) : NULL;
                void *oob = d ? pDpaG(d, 5) : (void *)1;
                BOOL ok = d ? pDpaD(d) : FALSE;
                _ret = (idx == 0 && got == (void *)(uintptr_t)0x1234u && oob == NULL && ok) ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p3.ord.comctl32.DPA_Destroy.null");
                _ret = (uint32_t)pDpaD(NULL);
            PROBE_END();
        }
        if (pSetSub) {
            PROBE_BEGIN("p3.ord.comctl32.SetWindowSubclass.bogus_hwnd");
                _ret = (uint32_t)pSetSub((HWND)g_bogus_h, (void *)(uintptr_t)pSetSub, 1, 0);
            PROBE_END();
        }
        if (pRemSub) {
            PROBE_BEGIN("p3.ord.comctl32.RemoveWindowSubclass.bogus_hwnd");
                _ret = (uint32_t)pRemSub((HWND)g_bogus_h, (void *)(uintptr_t)pRemSub, 1);
            PROBE_END();
        }
    }

    /* uxtheme: #49, #104, #132..#136 */
    {
        static const WORD k_ux_ords[] = { 49, 104, 132, 133, 134, 135, 136 };
        for (volatile size_t i = 0; i < sizeof(k_ux_ords) / sizeof(k_ux_ords[0]); i++) {
            WORD ord = k_ux_ords[i];
            char pid[64];
            snprintf(pid, sizeof pid, "p3.ord.uxtheme.%u", (unsigned)ord);
            PROBE_BEGIN(pid);
                _ret = gpa_ord("uxtheme.dll", ord) != NULL ? 1u : 0u;
            PROBE_END();
        }
    }

    /* shlwapi: #160, #176, #219, #437 (IsOS) */
    {
        static const WORD k_shlw_ords[] = { 160, 176, 219, 437 };
        for (volatile size_t i = 0; i < sizeof(k_shlw_ords) / sizeof(k_shlw_ords[0]); i++) {
            WORD ord = k_shlw_ords[i];
            char pid[64];
            snprintf(pid, sizeof pid, "p3.ord.shlwapi.%u", (unsigned)ord);
            PROBE_BEGIN(pid);
                _ret = gpa_ord("shlwapi.dll", ord) != NULL ? 1u : 0u;
            PROBE_END();
        }
        typedef BOOL (WINAPI *fn_IsOS)(DWORD);
        fn_IsOS pIsOS = (fn_IsOS)gpa_ord("shlwapi.dll", 437);
        if (pIsOS) {
            PROBE_BEGIN("p3.ord.shlwapi.IsOS.nt");
                _ret = (uint32_t)pIsOS(1 /* OS_NT */);
            PROBE_END();
            PROBE_BEGIN("p3.ord.shlwapi.IsOS.invalid");
                _ret = (uint32_t)pIsOS(0xFFFFFFFFu);
            PROBE_END();
        }
    }

    /* shell32: #62, #68, #162, #680 (IsUserAnAdmin) */
    {
        static const WORD k_sh32_ords[] = { 62, 68, 162, 680 };
        for (volatile size_t i = 0; i < sizeof(k_sh32_ords) / sizeof(k_sh32_ords[0]); i++) {
            WORD ord = k_sh32_ords[i];
            char pid[64];
            snprintf(pid, sizeof pid, "p3.ord.shell32.%u", (unsigned)ord);
            PROBE_BEGIN(pid);
                _ret = gpa_ord("shell32.dll", ord) != NULL ? 1u : 0u;
            PROBE_END();
        }
        typedef BOOL (WINAPI *fn_IsUserAnAdmin)(void);
        fn_IsUserAnAdmin pAdm = (fn_IsUserAnAdmin)gpa_ord("shell32.dll", 680);
        if (pAdm) {
            PROBE_BEGIN("p3.ord.shell32.IsUserAnAdmin.valid_bool");
                BOOL r = pAdm();
                _ret = (r == TRUE || r == FALSE) ? 1u : 0u;
            PROBE_END();
        }
    }

    /* ws2_32: #1..#23, #111..#116 */
    {
        PROBE_BEGIN("p3.ord.ws2_32.1_to_23_present");
            uint32_t mask = 0;
            for (WORD o = 1; o <= 23; o++) {
                if (gpa_ord("ws2_32.dll", o) != NULL) mask |= (1u << (o - 1));
            }
            _ret = mask;
        PROBE_END();
        PROBE_BEGIN("p3.ord.ws2_32.111_to_116_present");
            uint32_t mask = 0;
            for (WORD o = 111; o <= 116; o++) {
                if (gpa_ord("ws2_32.dll", o) != NULL) mask |= (1u << (o - 111));
            }
            _ret = mask;
        PROBE_END();
        typedef int (WINAPI *fn_closesocket)(UINT_PTR);
        typedef int (WINAPI *fn_WSAGetLastError)(void);
        typedef void (WINAPI *fn_WSASetLastError)(int);
        fn_closesocket pClose = (fn_closesocket)gpa_ord("ws2_32.dll", 3);
        fn_WSAGetLastError pGetE = (fn_WSAGetLastError)gpa_ord("ws2_32.dll", 111);
        fn_WSASetLastError volatile pSetE = (fn_WSASetLastError)gpa_ord("ws2_32.dll", 112);
        if (pClose) {
            PROBE_BEGIN("p3.ord.ws2_32.closesocket.invalid");
                _ret = (uint32_t)pClose((UINT_PTR)(~(uintptr_t)0));
            PROBE_END();
        }
        if (pGetE && pSetE) {
            PROBE_BEGIN("p3.ord.ws2_32.wsa_err_roundtrip");
                pSetE(10035);
                _ret = (uint32_t)pGetE();
            PROBE_END();
        }
    }
}

/* ============================================== 16. Pass 3: Deeper NTDLL edge cases */
static void probe_pass3_ntdll_deep(void)
{
    typedef NTSTATUS (NTAPI *fn_NtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_NtCreateSection)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (NTAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtUnmapViewOfSection)(HANDLE, PVOID);
    typedef NTSTATUS (NTAPI *fn_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtOpenProcess)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, PVOID);
    typedef NTSTATUS (NTAPI *fn_NtOpenThread)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, PVOID);
    typedef NTSTATUS (NTAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, PLARGE_INTEGER);
    typedef NTSTATUS (NTAPI *fn_NtWaitForMultipleObjects)(ULONG, const HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
    typedef NTSTATUS (NTAPI *fn_NtSetEvent)(HANDLE, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtResetEvent)(HANDLE, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtPulseEvent)(HANDLE, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtQueryEvent)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_NtReleaseMutant)(HANDLE, PLONG);
    typedef NTSTATUS (NTAPI *fn_NtReleaseSemaphore)(HANDLE, LONG, PLONG);
    typedef NTSTATUS (NTAPI *fn_RtlVerifyVersionInfo)(OSVERSIONINFOEXW *, ULONG, ULONGLONG);
    typedef BOOLEAN (NTAPI *fn_RtlDosPathNameToNtPathName_U)(PCWSTR, TT_UNICODE_STRING *, PWSTR *, PVOID);
    typedef VOID (NTAPI *fn_RtlFreeUnicodeString)(TT_UNICODE_STRING *);
    typedef BOOL (WINAPI *fn_WaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);

    fn_NtProtectVirtualMemory pProt = (fn_NtProtectVirtualMemory)gpa("ntdll.dll", "NtProtectVirtualMemory");
    fn_NtQueryVirtualMemory pQvm = (fn_NtQueryVirtualMemory)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_NtCreateSection pCsec = (fn_NtCreateSection)gpa("ntdll.dll", "NtCreateSection");
    fn_NtMapViewOfSection pMap = (fn_NtMapViewOfSection)gpa("ntdll.dll", "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmap = (fn_NtUnmapViewOfSection)gpa("ntdll.dll", "NtUnmapViewOfSection");
    fn_NtDuplicateObject pDup = (fn_NtDuplicateObject)gpa("ntdll.dll", "NtDuplicateObject");
    fn_NtOpenProcess pOpenP = (fn_NtOpenProcess)gpa("ntdll.dll", "NtOpenProcess");
    fn_NtOpenThread pOpenT = (fn_NtOpenThread)gpa("ntdll.dll", "NtOpenThread");
    fn_NtWaitForSingleObject pWait1 = (fn_NtWaitForSingleObject)gpa("ntdll.dll", "NtWaitForSingleObject");
    fn_NtWaitForMultipleObjects pWaitN = (fn_NtWaitForMultipleObjects)gpa("ntdll.dll", "NtWaitForMultipleObjects");
    fn_NtSetEvent pSetEv = (fn_NtSetEvent)gpa("ntdll.dll", "NtSetEvent");
    fn_NtResetEvent pResetEv = (fn_NtResetEvent)gpa("ntdll.dll", "NtResetEvent");
    fn_NtPulseEvent pPulseEv = (fn_NtPulseEvent)gpa("ntdll.dll", "NtPulseEvent");
    fn_NtQueryEvent pQEv = (fn_NtQueryEvent)gpa("ntdll.dll", "NtQueryEvent");
    fn_NtReleaseMutant pRelM = (fn_NtReleaseMutant)gpa("ntdll.dll", "NtReleaseMutant");
    fn_NtReleaseSemaphore pRelS = (fn_NtReleaseSemaphore)gpa("ntdll.dll", "NtReleaseSemaphore");
    fn_RtlVerifyVersionInfo pVer = (fn_RtlVerifyVersionInfo)gpa("ntdll.dll", "RtlVerifyVersionInfo");
    fn_RtlDosPathNameToNtPathName_U pDos2Nt = (fn_RtlDosPathNameToNtPathName_U)gpa("ntdll.dll", "RtlDosPathNameToNtPathName_U");
    fn_RtlFreeUnicodeString pFreeUs = (fn_RtlFreeUnicodeString)gpa("ntdll.dll", "RtlFreeUnicodeString");
    fn_WaitOnAddress pWaitAddr = (fn_WaitOnAddress)gpa("kernelbase.dll", "WaitOnAddress");

    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pProt && pg) {
        PROBE_BEGIN("p3.ntdll.NtProtectVirtualMemory.guard_noaccess");
            void *b = pg; SIZE_T sz = 4096; ULONG old = 0;
            _ret = (uint32_t)pProt(GetCurrentProcess(), &b, &sz, PAGE_NOACCESS | PAGE_GUARD, &old);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtProtectVirtualMemory.bad_prot_zero");
            void *b = pg; SIZE_T sz = 4096; ULONG old = 0;
            _ret = (uint32_t)pProt(GetCurrentProcess(), &b, &sz, 0, &old);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtProtectVirtualMemory.bad_prot_dead");
            void *b = pg; SIZE_T sz = 4096; ULONG old = 0;
            _ret = (uint32_t)pProt(GetCurrentProcess(), &b, &sz, 0xDEADu, &old);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtProtectVirtualMemory.zero_size");
            void *b = pg; SIZE_T sz = 0; ULONG old = 0;
            _ret = (uint32_t)pProt(GetCurrentProcess(), &b, &sz, PAGE_READONLY, &old);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtProtectVirtualMemory.null_old");
            void *b = pg; SIZE_T sz = 4096;
            _ret = (uint32_t)pProt(GetCurrentProcess(), &b, &sz, PAGE_READONLY, NULL);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtProtectVirtualMemory.unmapped");
            void *b = (void *)(uintptr_t)0x10000u; SIZE_T sz = 4096; ULONG old = 0;
            _ret = (uint32_t)pProt(GetCurrentProcess(), &b, &sz, PAGE_READONLY, &old);
        PROBE_END();
        PROBE_BEGIN("p3.k32.VirtualProtect.guard_noaccess");
            DWORD old = 0;
            _ret = (uint32_t)VirtualProtect(pg, 4096, PAGE_NOACCESS | PAGE_GUARD, &old);
        PROBE_END();
        PROBE_BEGIN("p3.k32.VirtualProtect.zero_size");
            DWORD old = 0;
            _ret = (uint32_t)VirtualProtect(pg, 0, PAGE_READONLY, &old);
        PROBE_END();
        PROBE_BEGIN("p3.k32.VirtualProtect.null_old");
            _ret = (uint32_t)VirtualProtect(pg, 4096, PAGE_READONLY, NULL);
        PROBE_END();
        PROBE_BEGIN("p3.k32.VirtualProtect.unmapped");
            DWORD old = 0;
            _ret = (uint32_t)VirtualProtect((void *)(uintptr_t)0x10000u, 4096, PAGE_READONLY, &old);
        PROBE_END();
    }
    if (pQvm && pg) {
        PROBE_BEGIN("p3.ntdll.NtQueryVirtualMemory.bad_class");
            char buf[64] = {0}; SIZE_T rl = 0;
            _ret = (uint32_t)pQvm(GetCurrentProcess(), pg, 99, buf, sizeof buf, &rl);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtQueryVirtualMemory.small_buf");
            char buf[4] = {0}; SIZE_T rl = 0;
            _ret = (uint32_t)pQvm(GetCurrentProcess(), pg, 0, buf, sizeof buf, &rl);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtQueryVirtualMemory.unmapped_region");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof mbi); SIZE_T rl = 0;
            NTSTATUS st = pQvm(GetCurrentProcess(), (void *)(uintptr_t)0x10000u, 0, &mbi, sizeof mbi, &rl);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof _extra, "state=0x%lx", (unsigned long)mbi.State);
        PROBE_END();
    }
    if (pg) VirtualFree(pg, 0, MEM_RELEASE);

    if (pCsec && pMap && pUnmap) {
        PROBE_BEGIN("p3.ntdll.NtCreateSection.zero_size_anon");
            HANDLE h = NULL; LARGE_INTEGER li; li.QuadPart = 0;
            _ret = (uint32_t)pCsec(&h, SECTION_ALL_ACCESS, NULL, &li, PAGE_READWRITE, SEC_COMMIT, NULL);
            if (h) CloseHandle(h);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtCreateSection.bad_prot");
            HANDLE h = NULL; LARGE_INTEGER li; li.QuadPart = 4096;
            _ret = (uint32_t)pCsec(&h, SECTION_ALL_ACCESS, NULL, &li, 0xDEADu, SEC_COMMIT, NULL);
            if (h) CloseHandle(h);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtCreateSection.bad_file_handle");
            HANDLE h = NULL; LARGE_INTEGER li; li.QuadPart = 4096;
            _ret = (uint32_t)pCsec(&h, SECTION_ALL_ACCESS, NULL, &li, PAGE_READWRITE, SEC_COMMIT, g_bogus_h);
            if (h) CloseHandle(h);
        PROBE_END();
        HANDLE sec = NULL; LARGE_INTEGER sz; sz.QuadPart = 65536;
        if (pCsec(&sec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && sec) {
            PROBE_BEGIN("p3.ntdll.NtMapViewOfSection.unaligned_offset");
                void *base = NULL; SIZE_T vsz = 4096; LARGE_INTEGER off; off.QuadPart = 123;
                _ret = (uint32_t)pMap(sec, GetCurrentProcess(), &base, 0, 0, &off, &vsz, 2, 0, PAGE_READWRITE);
                if (base) pUnmap(GetCurrentProcess(), base);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtMapViewOfSection.bad_prot");
                void *base = NULL; SIZE_T vsz = 4096;
                _ret = (uint32_t)pMap(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, 0xDEADu);
                if (base) pUnmap(GetCurrentProcess(), base);
            PROBE_END();
            CloseHandle(sec);
        }
        PROBE_BEGIN("p3.ntdll.NtMapViewOfSection.bogus_sec");
            void *base = NULL; SIZE_T vsz = 4096;
            _ret = (uint32_t)pMap(g_bogus_h, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtUnmapViewOfSection.null");
            _ret = (uint32_t)pUnmap(GetCurrentProcess(), NULL);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtUnmapViewOfSection.bogus");
            _ret = (uint32_t)pUnmap(GetCurrentProcess(), (void *)(uintptr_t)0x10000u);
        PROBE_END();
    }

    if (pDup) {
        PROBE_BEGIN("p3.ntdll.NtDuplicateObject.bogus_src");
            HANDLE dst = NULL;
            _ret = (uint32_t)pDup(GetCurrentProcess(), g_bogus_h, GetCurrentProcess(), &dst, 0, 0, 2);
            if (dst) CloseHandle(dst);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtDuplicateObject.bogus_proc");
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE dst = NULL;
            _ret = (uint32_t)pDup(GetCurrentProcess(), ev, g_bogus_h, &dst, 0, 0, 2);
            if (dst) CloseHandle(dst);
            if (ev) CloseHandle(ev);
        PROBE_END();
    }

    if (pOpenP && pOpenT) {
        typedef struct { HANDLE pid; HANDLE tid; } CID_;
        TT_OBJECT_ATTRIBUTES oa; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa;
        PROBE_BEGIN("p3.ntdll.NtOpenProcess.pid_zero");
            HANDLE h = NULL; CID_ c = {0, 0};
            _ret = (uint32_t)pOpenP(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &c);
            if (h) CloseHandle(h);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtOpenProcess.bogus_pid");
            HANDLE h = NULL; CID_ c = { (HANDLE)(uintptr_t)0x7FFFFFFCu, 0 };
            _ret = (uint32_t)pOpenP(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &c);
            if (h) CloseHandle(h);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtOpenProcess.null_cid");
            HANDLE h = NULL;
            _ret = (uint32_t)pOpenP(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, NULL);
            if (h) CloseHandle(h);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtOpenThread.tid_zero");
            HANDLE h = NULL; CID_ c = {0, 0};
            _ret = (uint32_t)pOpenT(&h, THREAD_QUERY_LIMITED_INFORMATION, &oa, &c);
            if (h) CloseHandle(h);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtOpenThread.bogus_tid");
            HANDLE h = NULL; CID_ c = { 0, (HANDLE)(uintptr_t)0x7FFFFFFCu };
            _ret = (uint32_t)pOpenT(&h, THREAD_QUERY_LIMITED_INFORMATION, &oa, &c);
            if (h) CloseHandle(h);
        PROBE_END();
    }

    if (pWait1 && pWaitN) {
        LARGE_INTEGER z; z.QuadPart = 0;
        PROBE_BEGIN("p3.ntdll.NtWaitForSingleObject.bogus");
            _ret = (uint32_t)pWait1(g_bogus_h, FALSE, &z);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtWaitForMultipleObjects.count_zero");
            HANDLE h = GetCurrentProcess();
            _ret = (uint32_t)pWaitN(0, &h, 1, FALSE, &z);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtWaitForMultipleObjects.count_65");
            HANDLE hs[65]; for (int i = 0; i < 65; i++) hs[i] = GetCurrentProcess();
            _ret = (uint32_t)pWaitN(65, hs, 1, FALSE, &z);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtWaitForMultipleObjects.null_arr");
            _ret = (uint32_t)pWaitN(1, NULL, 1, FALSE, &z);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.NtWaitForMultipleObjects.bad_type");
            HANDLE h = GetCurrentProcess();
            _ret = (uint32_t)pWaitN(1, &h, 99, FALSE, &z);
        PROBE_END();
    }

    if (pSetEv && pResetEv && pPulseEv && pQEv) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) {
            PROBE_BEGIN("p3.ntdll.NtSetEvent.valid_prev");
                LONG prev = -1;
                _ret = (uint32_t)pSetEv(ev, &prev);
                snprintf(_extra, sizeof _extra, "prev=%ld", (long)prev);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtResetEvent.valid_prev");
                LONG prev = -1;
                _ret = (uint32_t)pResetEv(ev, &prev);
                snprintf(_extra, sizeof _extra, "prev=%ld", (long)prev);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtPulseEvent.valid_prev");
                LONG prev = -1;
                _ret = (uint32_t)pPulseEv(ev, &prev);
                snprintf(_extra, sizeof _extra, "prev=%ld", (long)prev);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtQueryEvent.valid");
                ULONG buf[2] = {0, 0}; ULONG rl = 0;
                _ret = (uint32_t)pQEv(ev, 0, buf, sizeof buf, &rl);
                snprintf(_extra, sizeof _extra, "t=%lu s=%lu rl=%lu", (unsigned long)buf[0], (unsigned long)buf[1], (unsigned long)rl);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtQueryEvent.small_buf");
                ULONG buf[1] = {0}; ULONG rl = 0;
                _ret = (uint32_t)pQEv(ev, 0, buf, 4, &rl);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtQueryEvent.bad_class");
                ULONG buf[2] = {0, 0}; ULONG rl = 0;
                _ret = (uint32_t)pQEv(ev, 99, buf, sizeof buf, &rl);
            PROBE_END();
            CloseHandle(ev);
        }
        PROBE_BEGIN("p3.ntdll.NtSetEvent.bogus");
            _ret = (uint32_t)pSetEv(g_bogus_h, NULL);
        PROBE_END();
    }

    if (pRelM) {
        HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
        if (mtx) {
            PROBE_BEGIN("p3.ntdll.NtReleaseMutant.not_owned");
                LONG prev = 0;
                _ret = (uint32_t)pRelM(mtx, &prev);
            PROBE_END();
            CloseHandle(mtx);
        }
        PROBE_BEGIN("p3.ntdll.NtReleaseMutant.bogus");
            _ret = (uint32_t)pRelM(g_bogus_h, NULL);
        PROBE_END();
    }

    if (pRelS) {
        HANDLE sem = CreateSemaphoreW(NULL, 1, 1, NULL);
        if (sem) {
            PROBE_BEGIN("p3.ntdll.NtReleaseSemaphore.limit_exceeded");
                LONG prev = 0;
                _ret = (uint32_t)pRelS(sem, 1, &prev);
            PROBE_END();
            PROBE_BEGIN("p3.ntdll.NtReleaseSemaphore.count_zero");
                LONG prev = 0;
                _ret = (uint32_t)pRelS(sem, 0, &prev);
            PROBE_END();
            CloseHandle(sem);
        }
        PROBE_BEGIN("p3.ntdll.NtReleaseSemaphore.bogus");
            _ret = (uint32_t)pRelS(g_bogus_h, 1, NULL);
        PROBE_END();
    }

    if (pVer) {
        PROBE_BEGIN("p3.ntdll.RtlVerifyVersionInfo.major_99");
            OSVERSIONINFOEXW vi; memset(&vi, 0, sizeof vi);
            vi.dwOSVersionInfoSize = sizeof vi;
            vi.dwMajorVersion = 99;
            ULONGLONG cm = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
            _ret = (uint32_t)pVer(&vi, VER_MAJORVERSION, cm);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.RtlVerifyVersionInfo.major_10_ge");
            OSVERSIONINFOEXW vi; memset(&vi, 0, sizeof vi);
            vi.dwOSVersionInfoSize = sizeof vi;
            vi.dwMajorVersion = 10;
            ULONGLONG cm = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
            _ret = (uint32_t)pVer(&vi, VER_MAJORVERSION, cm);
        PROBE_END();
    }

    if (pDos2Nt && pFreeUs) {
        PROBE_BEGIN("p3.ntdll.RtlDosPathNameToNtPathName_U.null");
            TT_UNICODE_STRING u = {0, 0, NULL};
            _ret = (uint32_t)pDos2Nt(NULL, &u, NULL, NULL);
            if (u.Buffer) pFreeUs(&u);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.RtlDosPathNameToNtPathName_U.empty");
            TT_UNICODE_STRING u = {0, 0, NULL};
            _ret = (uint32_t)pDos2Nt(L"", &u, NULL, NULL);
            if (u.Buffer) pFreeUs(&u);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.RtlDosPathNameToNtPathName_U.drive_abs");
            TT_UNICODE_STRING u = {0, 0, NULL};
            BOOLEAN ok = pDos2Nt(L"C:\\Windows\\System32", &u, NULL, NULL);
            _ret = (ok && u.Buffer && u.Length >= 8 && wcsncmp(u.Buffer, L"\\??\\", 4) == 0) ? 1u : 0u;
            if (u.Buffer) pFreeUs(&u);
        PROBE_END();
        PROBE_BEGIN("p3.ntdll.RtlDosPathNameToNtPathName_U.ext_prefix");
            TT_UNICODE_STRING u = {0, 0, NULL};
            BOOLEAN ok = pDos2Nt(L"\\\\?\\C:\\foo\\bar", &u, NULL, NULL);
            _ret = (ok && u.Buffer && u.Length >= 8 && wcsncmp(u.Buffer, L"\\??\\", 4) == 0) ? 1u : 0u;
            if (u.Buffer) pFreeUs(&u);
        PROBE_END();
    }

    if (pWaitAddr) {
        PROBE_BEGIN("p3.synch.WaitOnAddress.mismatch");
            volatile ULONG a = 1; ULONG cmp = 2;
            _ret = (uint32_t)pWaitAddr(&a, &cmp, sizeof a, 0);
        PROBE_END();
        PROBE_BEGIN("p3.synch.WaitOnAddress.timeout_zero");
            volatile ULONG a = 1; ULONG cmp = 1;
            _ret = (uint32_t)pWaitAddr(&a, &cmp, sizeof a, 0);
        PROBE_END();
        PROBE_BEGIN("p3.synch.WaitOnAddress.bad_size_3");
            volatile ULONG a = 1; ULONG cmp = 1;
            _ret = (uint32_t)pWaitAddr(&a, &cmp, 3, 0);
        PROBE_END();
        PROBE_BEGIN("p3.synch.WaitOnAddress.bad_size_0");
            volatile ULONG a = 1; ULONG cmp = 1;
            _ret = (uint32_t)pWaitAddr(&a, &cmp, 0, 0);
        PROBE_END();
    }
}

/* ============================================ 17. Pass 3: Deeper Kernel32 edge cases */
static void probe_pass3_kernel32_deep(void)
{
    /* FileMapping / MapViewOfFile / UnmapViewOfFile */
    PROBE_BEGIN("p3.k32.CreateFileMappingW.bad_prot");
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 0xDEADu, 0, 4096, NULL);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.CreateFileMappingW.zero_size_anon");
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0, NULL);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.CreateFileMappingW.bogus_file");
        HANDLE h = CreateFileMappingW(g_bogus_h, NULL, PAGE_READWRITE, 0, 4096, NULL);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    {
        HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
        if (fm) {
            PROBE_BEGIN("p3.k32.MapViewOfFile.unaligned_off");
                void *v = MapViewOfFile(fm, FILE_MAP_READ, 0, 123, 4096);
                _ret = v != NULL ? 1u : 0u;
                if (v) UnmapViewOfFile(v);
            PROBE_END();
            PROBE_BEGIN("p3.k32.MapViewOfFile.size_exceeds");
                void *v = MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 0x200000);
                _ret = v != NULL ? 1u : 0u;
                if (v) UnmapViewOfFile(v);
            PROBE_END();
            CloseHandle(fm);
        }
    }
    PROBE_BEGIN("p3.k32.MapViewOfFile.bogus_handle");
        void *v = MapViewOfFile(g_bogus_h, FILE_MAP_READ, 0, 0, 4096);
        _ret = v != NULL ? 1u : 0u;
        if (v) UnmapViewOfFile(v);
    PROBE_END();
    PROBE_BEGIN("p3.k32.UnmapViewOfFile.null");
        _ret = (uint32_t)UnmapViewOfFile(NULL);
    PROBE_END();
    PROBE_BEGIN("p3.k32.UnmapViewOfFile.bogus");
        _ret = (uint32_t)UnmapViewOfFile((void *)(uintptr_t)0x10000u);
    PROBE_END();

    /* NamedPipe / PeekNamedPipe */
    PROBE_BEGIN("p3.k32.CreateNamedPipeW.bad_name");
        HANDLE h = CreateNamedPipeW(L"not_a_pipe_path", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
        _ret = h == INVALID_HANDLE_VALUE ? 0xFFFFFFFFu : 1u;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.CreateNamedPipeW.zero_mode");
        HANDLE h = CreateNamedPipeW(L"\\\\.\\pipe\\tt_oracle_bad_mode", 0, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
        _ret = h == INVALID_HANDLE_VALUE ? 0xFFFFFFFFu : 1u;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.CreateNamedPipeW.zero_max_inst");
        HANDLE h = CreateNamedPipeW(L"\\\\.\\pipe\\tt_oracle_zero_inst", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 0, 4096, 4096, 0, NULL);
        _ret = h == INVALID_HANDLE_VALUE ? 0xFFFFFFFFu : 1u;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.PeekNamedPipe.bogus_handle");
        DWORD av = 0;
        _ret = (uint32_t)PeekNamedPipe(g_bogus_h, NULL, 0, NULL, &av, NULL);
    PROBE_END();
    {
        HANDLE hf = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            PROBE_BEGIN("p3.k32.PeekNamedPipe.file_handle");
                DWORD av = 0;
                _ret = (uint32_t)PeekNamedPipe(hf, NULL, 0, NULL, &av, NULL);
            PROBE_END();
            /* LockFileEx / UnlockFileEx / SetFilePointerEx / GetFileSizeEx / GetFileInformationByHandleEx */
            PROBE_BEGIN("p3.k32.UnlockFileEx.not_locked");
                OVERLAPPED ov; memset(&ov, 0, sizeof ov);
                _ret = (uint32_t)UnlockFileEx(hf, 0, 1, 0, &ov);
            PROBE_END();
            PROBE_BEGIN("p3.k32.LockFileEx.null_ov");
                _ret = (uint32_t)LockFileEx(hf, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.k32.SetFilePointerEx.neg_begin");
                LARGE_INTEGER li; li.QuadPart = -1; LARGE_INTEGER np; np.QuadPart = 0;
                _ret = (uint32_t)SetFilePointerEx(hf, li, &np, FILE_BEGIN);
            PROBE_END();
            PROBE_BEGIN("p3.k32.SetFilePointerEx.bad_method");
                LARGE_INTEGER li; li.QuadPart = 0; LARGE_INTEGER np; np.QuadPart = 0;
                _ret = (uint32_t)SetFilePointerEx(hf, li, &np, 99);
            PROBE_END();
            PROBE_BEGIN("p3.k32.GetFileSizeEx.valid");
                LARGE_INTEGER sz; sz.QuadPart = -1;
                BOOL ok = GetFileSizeEx(hf, &sz);
                _ret = ok ? (uint64_t)sz.QuadPart : 0xFFFFFFFFULL;
            PROBE_END();
            typedef BOOL (WINAPI *fn_GFIBHE)(HANDLE, DWORD, LPVOID, DWORD);
            fn_GFIBHE pGfi = (fn_GFIBHE)gpa("kernel32.dll", "GetFileInformationByHandleEx");
            if (pGfi) {
                PROBE_BEGIN("p3.k32.GetFileInformationByHandleEx.bad_class");
                    char b[64] = {0};
                    _ret = (uint32_t)pGfi(hf, 99, b, sizeof b);
                PROBE_END();
                PROBE_BEGIN("p3.k32.GetFileInformationByHandleEx.small_buf");
                    char b[4] = {0};
                    _ret = (uint32_t)pGfi(hf, 0 /* FileBasicInfo */, b, sizeof b);
                PROBE_END();
                PROBE_BEGIN("p3.k32.GetFileInformationByHandleEx.bogus_handle");
                    char b[64] = {0};
                    _ret = (uint32_t)pGfi(g_bogus_h, 0, b, sizeof b);
                PROBE_END();
            }
            CloseHandle(hf);
        }
    }
    PROBE_BEGIN("p3.k32.GetFileSizeEx.bogus_handle");
        LARGE_INTEGER sz; sz.QuadPart = 0;
        _ret = (uint32_t)GetFileSizeEx(g_bogus_h, &sz);
    PROBE_END();
    PROBE_BEGIN("p3.k32.LockFileEx.bogus_handle");
        OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        _ret = (uint32_t)LockFileEx(g_bogus_h, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov);
    PROBE_END();

    /* IOCP */
    PROBE_BEGIN("p3.k32.CreateIoCompletionPort.bogus_file");
        HANDLE h = CreateIoCompletionPort(g_bogus_h, NULL, 0, 0);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.CreateIoCompletionPort.invalid_existing");
        HANDLE h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, g_bogus_h, 0, 0);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        if (iocp) {
            PROBE_BEGIN("p3.k32.GetQueuedCompletionStatus.timeout_zero");
                DWORD tr = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
                _ret = (uint32_t)GetQueuedCompletionStatus(iocp, &tr, &key, &ov, 0);
            PROBE_END();
            PROBE_BEGIN("p3.k32.GetQueuedCompletionStatus.null_ov");
                DWORD tr = 0; ULONG_PTR key = 0;
                _ret = (uint32_t)GetQueuedCompletionStatus(iocp, &tr, &key, NULL, 0);
            PROBE_END();
            CloseHandle(iocp);
        }
    }
    PROBE_BEGIN("p3.k32.GetQueuedCompletionStatus.bogus_port");
        DWORD tr = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        _ret = (uint32_t)GetQueuedCompletionStatus(g_bogus_h, &tr, &key, &ov, 0);
    PROBE_END();

    /* Job Object */
    {
        HANDLE job = CreateJobObjectW(NULL, NULL);
        if (job) {
            PROBE_BEGIN("p3.k32.QueryInformationJobObject.bad_class");
                char b[64] = {0}; DWORD rl = 0;
                _ret = (uint32_t)QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)99, b, sizeof b, &rl);
            PROBE_END();
            PROBE_BEGIN("p3.k32.QueryInformationJobObject.small_buf");
                char b[4] = {0}; DWORD rl = 0;
                _ret = (uint32_t)QueryInformationJobObject(job, JobObjectBasicLimitInformation, b, sizeof b, &rl);
            PROBE_END();
            PROBE_BEGIN("p3.k32.QueryInformationJobObject.valid_basic");
                JOBOBJECT_BASIC_LIMIT_INFORMATION bli; memset(&bli, 0, sizeof bli); DWORD rl = 0;
                _ret = (uint32_t)QueryInformationJobObject(job, JobObjectBasicLimitInformation, &bli, sizeof bli, &rl);
                snprintf(_extra, sizeof _extra, "rl=%lu", (unsigned long)rl);
            PROBE_END();
            PROBE_BEGIN("p3.k32.SetInformationJobObject.bad_class");
                char b[64] = {0};
                _ret = (uint32_t)SetInformationJobObject(job, (JOBOBJECTINFOCLASS)99, b, sizeof b);
            PROBE_END();
            PROBE_BEGIN("p3.k32.SetInformationJobObject.small_buf");
                char b[4] = {0};
                _ret = (uint32_t)SetInformationJobObject(job, JobObjectBasicLimitInformation, b, sizeof b);
            PROBE_END();
            CloseHandle(job);
        }
        PROBE_BEGIN("p3.k32.QueryInformationJobObject.bogus");
            JOBOBJECT_BASIC_LIMIT_INFORMATION bli; memset(&bli, 0, sizeof bli); DWORD rl = 0;
            _ret = (uint32_t)QueryInformationJobObject(g_bogus_h, JobObjectBasicLimitInformation, &bli, sizeof bli, &rl);
        PROBE_END();
    }

    /* CreateProcessW / GetExitCode / OpenProcess / OpenThread */
    {
        STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
        PROBE_BEGIN("p3.k32.CreateProcessW.both_null");
            _ret = (uint32_t)CreateProcessW(NULL, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        PROBE_END();
        PROBE_BEGIN("p3.k32.CreateProcessW.empty_app");
            _ret = (uint32_t)CreateProcessW(L"", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        PROBE_END();
        PROBE_BEGIN("p3.k32.CreateProcessW.not_found");
            _ret = (uint32_t)CreateProcessW(L"C:\\NoSuchDir_TT\\nosuch_tt.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        PROBE_END();
        PROBE_BEGIN("p3.k32.CreateProcessW.bad_dir");
            WCHAR cmd[] = L"cmd.exe /c exit 0";
            _ret = (uint32_t)CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, L"C:\\NoSuchWorkingDir_TT_999", &si, &pi);
            if (_ret && pi.hProcess) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        PROBE_END();
    }
    PROBE_BEGIN("p3.k32.GetExitCodeProcess.bogus");
        DWORD c = 0; _ret = (uint32_t)GetExitCodeProcess(g_bogus_h, &c);
    PROBE_END();
    PROBE_BEGIN("p3.k32.GetExitCodeProcess.current");
        DWORD c = 0;
        BOOL ok = GetExitCodeProcess(GetCurrentProcess(), &c);
        _ret = ok ? c : 0xFFFFFFFFu;
    PROBE_END();
    PROBE_BEGIN("p3.k32.GetExitCodeThread.bogus");
        DWORD c = 0; _ret = (uint32_t)GetExitCodeThread(g_bogus_h, &c);
    PROBE_END();
    PROBE_BEGIN("p3.k32.GetExitCodeThread.current");
        DWORD c = 0;
        BOOL ok = GetExitCodeThread(GetCurrentThread(), &c);
        _ret = ok ? c : 0xFFFFFFFFu;
    PROBE_END();
    PROBE_BEGIN("p3.k32.OpenProcess.pid_zero");
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.OpenProcess.bogus_pid");
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.OpenProcess.zero_access");
        HANDLE h = OpenProcess(0, FALSE, GetCurrentProcessId());
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.OpenThread.tid_zero");
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();
    PROBE_BEGIN("p3.k32.OpenThread.bogus_tid");
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu);
        _ret = h != NULL ? 1u : 0u;
        if (h) CloseHandle(h);
    PROBE_END();

    /* Environment */
    PROBE_BEGIN("p3.k32.GetEnvironmentVariableW.missing");
        WCHAR b[16] = {0}; _ret = GetEnvironmentVariableW(L"TT_ORACLE_NO_SUCH_VAR_999", b, 16);
    PROBE_END();
    PROBE_BEGIN("p3.k32.GetEnvironmentVariableW.empty");
        WCHAR b[16] = {0}; _ret = GetEnvironmentVariableW(L"", b, 16);
    PROBE_END();
    PROBE_BEGIN("p3.k32.SetEnvironmentVariableW.empty_name");
        _ret = (uint32_t)SetEnvironmentVariableW(L"", L"x");
    PROBE_END();
    PROBE_BEGIN("p3.k32.SetEnvironmentVariableW.eq_in_name");
        _ret = (uint32_t)SetEnvironmentVariableW(L"A=B", L"x");
    PROBE_END();
    {
        SetEnvironmentVariableW(L"TT_ORACLE_ENV_TEST", L"123456");
        PROBE_BEGIN("p3.k32.GetEnvironmentVariableW.small_buf");
            WCHAR b[4] = {0}; _ret = GetEnvironmentVariableW(L"TT_ORACLE_ENV_TEST", b, 4);
        PROBE_END();
        PROBE_BEGIN("p3.k32.ExpandEnvironmentStringsW.small_buf");
            WCHAR b[4] = {0}; _ret = ExpandEnvironmentStringsW(L"%TT_ORACLE_ENV_TEST%", b, 4);
        PROBE_END();
        PROBE_BEGIN("p3.k32.ExpandEnvironmentStringsW.exact");
            WCHAR b[16] = {0}; _ret = ExpandEnvironmentStringsW(L"%TT_ORACLE_ENV_TEST%", b, 16);
        PROBE_END();
        SetEnvironmentVariableW(L"TT_ORACLE_ENV_TEST", NULL);
    }

    /* NLS: MultiByteToWideChar / WideCharToMultiByte / LCMapStringEx / CompareStringEx / GetLocaleInfoEx */
    PROBE_BEGIN("p3.k32.MultiByteToWideChar.bad_cp");
        WCHAR b[8] = {0}; _ret = (uint32_t)MultiByteToWideChar(99999, 0, "abc", 3, b, 8);
    PROBE_END();
    PROBE_BEGIN("p3.k32.MultiByteToWideChar.utf8_invalid_ff");
        WCHAR b[8] = {0}; _ret = (uint32_t)MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xFF\xFE", 2, b, 8);
    PROBE_END();
    PROBE_BEGIN("p3.k32.MultiByteToWideChar.utf8_overlong");
        WCHAR b[8] = {0}; _ret = (uint32_t)MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xC0\xAF", 2, b, 8);
    PROBE_END();
    PROBE_BEGIN("p3.k32.MultiByteToWideChar.utf8_trunc");
        WCHAR b[8] = {0}; _ret = (uint32_t)MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xE2\x82", 2, b, 8);
    PROBE_END();
    PROBE_BEGIN("p3.k32.MultiByteToWideChar.utf8_bad_flags");
        WCHAR b[8] = {0}; _ret = (uint32_t)MultiByteToWideChar(CP_UTF8, MB_PRECOMPOSED, "abc", 3, b, 8);
    PROBE_END();
    PROBE_BEGIN("p3.k32.MultiByteToWideChar.small_buf");
        WCHAR b[2] = {0}; _ret = (uint32_t)MultiByteToWideChar(CP_UTF8, 0, "abcdef", 6, b, 2);
    PROBE_END();
    PROBE_BEGIN("p3.k32.WideCharToMultiByte.bad_cp");
        char b[8] = {0}; _ret = (uint32_t)WideCharToMultiByte(99999, 0, L"abc", 3, b, 8, NULL, NULL);
    PROBE_END();
    PROBE_BEGIN("p3.k32.WideCharToMultiByte.utf8_defchar");
        char b[8] = {0}; _ret = (uint32_t)WideCharToMultiByte(CP_UTF8, 0, L"abc", 3, b, 8, "?", NULL);
    PROBE_END();
    PROBE_BEGIN("p3.k32.WideCharToMultiByte.small_buf");
        char b[2] = {0}; _ret = (uint32_t)WideCharToMultiByte(CP_UTF8, 0, L"abcdef", 6, b, 2, NULL, NULL);
    PROBE_END();

    {
        typedef int (WINAPI *fn_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
        typedef int (WINAPI *fn_CompareStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
        typedef int (WINAPI *fn_GetLocaleInfoEx)(LPCWSTR, LCTYPE, LPWSTR, int);
        fn_LCMapStringEx pLcMap = (fn_LCMapStringEx)gpa("kernel32.dll", "LCMapStringEx");
        fn_CompareStringEx pCmp = (fn_CompareStringEx)gpa("kernel32.dll", "CompareStringEx");
        fn_GetLocaleInfoEx pGli = (fn_GetLocaleInfoEx)gpa("kernel32.dll", "GetLocaleInfoEx");
        if (pLcMap) {
            PROBE_BEGIN("p3.k32.LCMapStringEx.bad_locale");
                WCHAR b[16] = {0}; _ret = (uint32_t)pLcMap(L"zz-ZZ-bogus", LCMAP_UPPERCASE, L"abc", 3, b, 16, NULL, NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p3.k32.LCMapStringEx.small_buf");
                WCHAR b[2] = {0}; _ret = (uint32_t)pLcMap(L"en-US", LCMAP_UPPERCASE, L"abcdef", 6, b, 2, NULL, NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p3.k32.LCMapStringEx.bad_flags");
                WCHAR b[16] = {0}; _ret = (uint32_t)pLcMap(L"en-US", LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"abc", 3, b, 16, NULL, NULL, 0);
            PROBE_END();
        }
        if (pCmp) {
            PROBE_BEGIN("p3.k32.CompareStringEx.bad_locale");
                _ret = (uint32_t)pCmp(L"zz-ZZ-bogus", 0, L"a", 1, L"b", 1, NULL, NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p3.k32.CompareStringEx.empty_eq");
                _ret = (uint32_t)pCmp(L"en-US", 0, L"", 0, L"", 0, NULL, NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p3.k32.CompareStringEx.null_str");
                _ret = (uint32_t)pCmp(L"en-US", 0, NULL, 0, L"a", 1, NULL, NULL, 0);
            PROBE_END();
        }
        if (pGli) {
            PROBE_BEGIN("p3.k32.GetLocaleInfoEx.bad_locale");
                WCHAR b[16] = {0}; _ret = (uint32_t)pGli(L"zz-ZZ-bogus", LOCALE_SISO639LANGNAME, b, 16);
            PROBE_END();
            PROBE_BEGIN("p3.k32.GetLocaleInfoEx.small_buf");
                WCHAR b[1] = {0}; _ret = (uint32_t)pGli(L"en-US", LOCALE_SISO639LANGNAME, b, 1);
            PROBE_END();
            PROBE_BEGIN("p3.k32.GetLocaleInfoEx.bad_lctype");
                WCHAR b[16] = {0}; _ret = (uint32_t)pGli(L"en-US", 0x0FFF0000u, b, 16);
            PROBE_END();
        }
    }

    /* Time conversion edge cases */
    PROBE_BEGIN("p3.k32.SystemTimeToFileTime.year_1600");
        SYSTEMTIME st = { 1600, 1, 0, 1, 0, 0, 0, 0 }; FILETIME ft = {0, 0};
        _ret = (uint32_t)SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("p3.k32.SystemTimeToFileTime.year_1601");
        SYSTEMTIME st = { 1601, 1, 0, 1, 0, 0, 0, 0 }; FILETIME ft = {0, 0};
        _ret = (uint32_t)SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("p3.k32.SystemTimeToFileTime.feb29_nonleap");
        SYSTEMTIME st = { 2023, 2, 0, 29, 0, 0, 0, 0 }; FILETIME ft = {0, 0};
        _ret = (uint32_t)SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("p3.k32.SystemTimeToFileTime.month_13");
        SYSTEMTIME st = { 2024, 13, 0, 1, 0, 0, 0, 0 }; FILETIME ft = {0, 0};
        _ret = (uint32_t)SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("p3.k32.SystemTimeToFileTime.hour_24");
        SYSTEMTIME st = { 2024, 1, 0, 1, 24, 0, 0, 0 }; FILETIME ft = {0, 0};
        _ret = (uint32_t)SystemTimeToFileTime(&st, &ft);
    PROBE_END();
    PROBE_BEGIN("p3.k32.FileTimeToSystemTime.high_bit");
        FILETIME ft = { 0xFFFFFFFFu, 0x80000000u }; SYSTEMTIME st = {0};
        _ret = (uint32_t)FileTimeToSystemTime(&ft, &st);
    PROBE_END();
    PROBE_BEGIN("p3.k32.FileTimeToSystemTime.zero");
        FILETIME ft = { 0, 0 }; SYSTEMTIME st = {0};
        BOOL ok = FileTimeToSystemTime(&ft, &st);
        _ret = ok ? ((uint64_t)st.wYear << 16 | st.wMonth << 8 | st.wDay) : 0xFFFFFFFFULL;
    PROBE_END();
}

/* ========================================= 18. Pass 3: Advapi32 / User32 / GDI32 */
static void probe_pass3_advapi_user_gdi(void)
{
    /* Registry */
    PROBE_BEGIN("p3.advapi.RegCreateKeyExW.bogus_hkey");
        HKEY hk = NULL; _ret = (uint32_t)RegCreateKeyExW((HKEY)g_bogus_h, L"Sub", 0, NULL, 0, KEY_READ, NULL, &hk, NULL);
        if (hk) RegCloseKey(hk);
    PROBE_END();
    PROBE_BEGIN("p3.advapi.RegDeleteKeyExW.missing");
        _ret = (uint32_t)RegDeleteKeyExW(HKEY_CURRENT_USER, L"Software\\TT_Oracle_NoSuch_Key_999", 0, 0);
    PROBE_END();
    PROBE_BEGIN("p3.advapi.RegDeleteKeyExW.bogus_hkey");
        _ret = (uint32_t)RegDeleteKeyExW((HKEY)g_bogus_h, L"Sub", 0, 0);
    PROBE_END();
    PROBE_BEGIN("p3.advapi.RegDeleteValueW.missing");
        _ret = (uint32_t)RegDeleteValueW(HKEY_CURRENT_USER, L"TT_Oracle_NoSuch_Val_999");
    PROBE_END();
    PROBE_BEGIN("p3.advapi.RegDeleteValueW.bogus_hkey");
        _ret = (uint32_t)RegDeleteValueW((HKEY)g_bogus_h, L"V");
    PROBE_END();
    {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TT_Oracle_P3_Tmp", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
            const WCHAR val[] = L"hello_world";
            RegSetValueExW(hk, L"LongValName_Test", 0, REG_SZ, (const BYTE *)val, (DWORD)sizeof(val));
            PROBE_BEGIN("p3.advapi.RegEnumKeyExW.empty_no_more");
                WCHAR nb[32] = {0}; DWORD nl = 32;
                _ret = (uint32_t)RegEnumKeyExW(hk, 0, nb, &nl, NULL, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.RegEnumValueW.small_name_buf");
                WCHAR nb[4] = {0}; DWORD nl = 4; BYTE d[32] = {0}; DWORD dl = sizeof d;
                _ret = (uint32_t)RegEnumValueW(hk, 0, nb, &nl, NULL, NULL, d, &dl);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.RegEnumValueW.small_data_buf");
                WCHAR nb[32] = {0}; DWORD nl = 32; BYTE d[4] = {0}; DWORD dl = sizeof d;
                _ret = (uint32_t)RegEnumValueW(hk, 0, nb, &nl, NULL, NULL, d, &dl);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.RegEnumValueW.no_more");
                WCHAR nb[32] = {0}; DWORD nl = 32;
                _ret = (uint32_t)RegEnumValueW(hk, 1, nb, &nl, NULL, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.RegQueryInfoKeyW.valid");
                DWORD nsub = 99, nval = 99;
                _ret = (uint32_t)RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
                snprintf(_extra, sizeof _extra, "sub=%lu val=%lu", (unsigned long)nsub, (unsigned long)nval);
            PROBE_END();
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TT_Oracle_P3_Tmp");
        }
    }
    PROBE_BEGIN("p3.advapi.RegQueryInfoKeyW.bogus_hkey");
        DWORD nsub = 0;
        _ret = (uint32_t)RegQueryInfoKeyW((HKEY)g_bogus_h, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    PROBE_END();

    /* Security / Token / SDDL / LookupAccount */
    {
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            PROBE_BEGIN("p3.advapi.GetTokenInformation.bad_class");
                char b[64] = {0}; DWORD rl = 0;
                _ret = (uint32_t)GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)99, b, sizeof b, &rl);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.GetTokenInformation.small_buf");
                char b[4] = {0}; DWORD rl = 0;
                _ret = (uint32_t)GetTokenInformation(tok, TokenUser, b, sizeof b, &rl);
            PROBE_END();
            CloseHandle(tok);
        }
        PROBE_BEGIN("p3.advapi.GetTokenInformation.bogus");
            char b[64] = {0}; DWORD rl = 0;
            _ret = (uint32_t)GetTokenInformation(g_bogus_h, TokenUser, b, sizeof b, &rl);
        PROBE_END();
        PROBE_BEGIN("p3.advapi.CheckTokenMembership.null_sid");
            BOOL mem = FALSE; _ret = (uint32_t)CheckTokenMembership(NULL, NULL, &mem);
        PROBE_END();
        PROBE_BEGIN("p3.advapi.CheckTokenMembership.bogus_tok");
            SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
            PSID sid = NULL; BOOL mem = FALSE;
            if (AllocateAndInitializeSid(&world, 1, 0, 0, 0, 0, 0, 0, 0, 0, &sid)) {
                _ret = (uint32_t)CheckTokenMembership(g_bogus_h, sid, &mem);
                FreeSid(sid);
            }
        PROBE_END();

        typedef BOOL (WINAPI *fn_ConvertStringSidToSidW)(LPCWSTR, PSID *);
        fn_ConvertStringSidToSidW pSddl = (fn_ConvertStringSidToSidW)gpa("advapi32.dll", "ConvertStringSidToSidW");
        if (pSddl) {
            PROBE_BEGIN("p3.advapi.ConvertStringSidToSidW.null");
                PSID s = NULL; _ret = (uint32_t)pSddl(NULL, &s); if (s) LocalFree(s);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.ConvertStringSidToSidW.empty");
                PSID s = NULL; _ret = (uint32_t)pSddl(L"", &s); if (s) LocalFree(s);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.ConvertStringSidToSidW.bad");
                PSID s = NULL; _ret = (uint32_t)pSddl(L"not-a-sid", &s); if (s) LocalFree(s);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.ConvertStringSidToSidW.world");
                PSID s = NULL; _ret = (uint32_t)pSddl(L"S-1-1-0", &s); if (s) LocalFree(s);
            PROBE_END();
        }
        PROBE_BEGIN("p3.advapi.LookupAccountNameW.unknown");
            BYTE sid[68] = {0}; DWORD ssz = sizeof sid; WCHAR dom[64] = {0}; DWORD dsz = 64; SID_NAME_USE use = 0;
            _ret = (uint32_t)LookupAccountNameW(NULL, L"TT_NoSuchAccount_99999", sid, &ssz, dom, &dsz, &use);
        PROBE_END();
        PROBE_BEGIN("p3.advapi.LookupAccountSidW.null_sid");
            WCHAR nm[64] = {0}, dm[64] = {0}; DWORD nsz = 64, dsz = 64; SID_NAME_USE use = 0;
            _ret = (uint32_t)LookupAccountSidW(NULL, NULL, nm, &nsz, dm, &dsz, &use);
        PROBE_END();
    }

    /* SCM */
    {
        PROBE_BEGIN("p3.advapi.CloseServiceHandle.bogus");
            _ret = (uint32_t)CloseServiceHandle((SC_HANDLE)g_bogus_h);
        PROBE_END();
        PROBE_BEGIN("p3.advapi.OpenServiceW.bogus_scm");
            SC_HANDLE s = OpenServiceW((SC_HANDLE)g_bogus_h, L"EventLog", SERVICE_QUERY_STATUS);
            _ret = s != NULL ? 1u : 0u;
            if (s) CloseServiceHandle(s);
        PROBE_END();
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (scm) {
            PROBE_BEGIN("p3.advapi.OpenServiceW.missing");
                SC_HANDLE s = OpenServiceW(scm, L"TT_NoSuchService_99999", SERVICE_QUERY_STATUS);
                _ret = s != NULL ? 1u : 0u;
                if (s) CloseServiceHandle(s);
            PROBE_END();
            PROBE_BEGIN("p3.advapi.OpenServiceW.empty_name");
                SC_HANDLE s = OpenServiceW(scm, L"", SERVICE_QUERY_STATUS);
                _ret = s != NULL ? 1u : 0u;
                if (s) CloseServiceHandle(s);
            PROBE_END();
            CloseServiceHandle(scm);
        }
    }

    /* BCrypt */
    {
        typedef NTSTATUS (WINAPI *fn_BCryptGenRandom)(PVOID, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptOpenAlgorithmProvider)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptCloseAlgorithmProvider)(PVOID, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptCreateHash)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptGetProperty)(PVOID, LPCWSTR, PUCHAR, ULONG, PULONG, ULONG);
        fn_BCryptGenRandom pRng = (fn_BCryptGenRandom)gpa("bcrypt.dll", "BCryptGenRandom");
        fn_BCryptOpenAlgorithmProvider pOpenA = (fn_BCryptOpenAlgorithmProvider)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
        fn_BCryptCloseAlgorithmProvider pCloseA = (fn_BCryptCloseAlgorithmProvider)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
        fn_BCryptCreateHash pCHash = (fn_BCryptCreateHash)gpa("bcrypt.dll", "BCryptCreateHash");
        fn_BCryptGetProperty pGProp = (fn_BCryptGetProperty)gpa("bcrypt.dll", "BCryptGetProperty");
        if (pRng) {
            PROBE_BEGIN("p3.bcrypt.GenRandom.bogus_alg");
                UCHAR b[16] = {0}; _ret = (uint32_t)pRng(g_bogus_h, b, sizeof b, 0);
            PROBE_END();
            PROBE_BEGIN("p3.bcrypt.GenRandom.sys_preferred");
                UCHAR b[16] = {0}; _ret = (uint32_t)pRng(NULL, b, sizeof b, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */);
            PROBE_END();
            PROBE_BEGIN("p3.bcrypt.GenRandom.null_buf");
                _ret = (uint32_t)pRng(NULL, NULL, 16, 2);
            PROBE_END();
        }
        if (pOpenA && pCloseA && pCHash && pGProp) {
            PVOID alg = NULL;
            if (pOpenA(&alg, L"SHA256", NULL, 0) == 0 && alg) {
                PROBE_BEGIN("p3.bcrypt.GetProperty.bad_prop");
                    UCHAR b[16] = {0}; ULONG rl = 0;
                    _ret = (uint32_t)pGProp(alg, L"NoSuchProp_TT", b, sizeof b, &rl, 0);
                PROBE_END();
                PROBE_BEGIN("p3.bcrypt.GetProperty.small_buf");
                    UCHAR b[1] = {0}; ULONG rl = 0;
                    _ret = (uint32_t)pGProp(alg, L"HashDigestLength", b, sizeof b, &rl, 0);
                PROBE_END();
                PROBE_BEGIN("p3.bcrypt.CreateHash.null_out");
                    _ret = (uint32_t)pCHash(alg, NULL, NULL, 0, NULL, 0, 0);
                PROBE_END();
                pCloseA(alg, 0);
            }
            PROBE_BEGIN("p3.bcrypt.CreateHash.bogus_alg");
                PVOID hh = NULL; _ret = (uint32_t)pCHash(g_bogus_h, &hh, NULL, 0, NULL, 0, 0);
            PROBE_END();
        }
    }

    /* User32 deep */
    PROBE_BEGIN("p3.user32.CreateWindowExW.unknown_class");
        HWND w = CreateWindowExW(0, L"NoSuchClass_TT_Oracle_999", L"", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        _ret = w != NULL ? 1u : 0u;
        if (w) DestroyWindow(w);
    PROBE_END();
    PROBE_BEGIN("p3.user32.ShowWindow.bogus");
        _ret = (uint32_t)ShowWindow((HWND)g_bogus_h, SW_HIDE);
    PROBE_END();
    PROBE_BEGIN("p3.user32.MoveWindow.bogus");
        _ret = (uint32_t)MoveWindow((HWND)g_bogus_h, 0, 0, 10, 10, FALSE);
    PROBE_END();
    PROBE_BEGIN("p3.user32.SetWindowPos.bogus");
        _ret = (uint32_t)SetWindowPos((HWND)g_bogus_h, NULL, 0, 0, 10, 10, SWP_NOZORDER);
    PROBE_END();
    PROBE_BEGIN("p3.user32.GetWindowLongPtrW.bogus");
        _ret = (uint64_t)(uintptr_t)GetWindowLongPtrW((HWND)g_bogus_h, GWL_STYLE);
    PROBE_END();
    PROBE_BEGIN("p3.user32.SetWindowLongPtrW.bogus");
        _ret = (uint64_t)(uintptr_t)SetWindowLongPtrW((HWND)g_bogus_h, GWLP_USERDATA, 1);
    PROBE_END();
    PROBE_BEGIN("p3.user32.SendMessageW.bogus");
        _ret = (uint64_t)(uintptr_t)SendMessageW((HWND)g_bogus_h, WM_NULL, 0, 0);
    PROBE_END();
    PROBE_BEGIN("p3.user32.PostMessageW.bogus");
        _ret = (uint32_t)PostMessageW((HWND)g_bogus_h, WM_NULL, 0, 0);
    PROBE_END();
    PROBE_BEGIN("p3.user32.PostThreadMessageW.bogus_tid");
        _ret = (uint32_t)PostThreadMessageW(0x7FFFFFFCu, WM_NULL, 0, 0);
    PROBE_END();
    PROBE_BEGIN("p3.user32.PostThreadMessageW.tid_zero");
        _ret = (uint32_t)PostThreadMessageW(0, WM_NULL, 0, 0);
    PROBE_END();
    PROBE_BEGIN("p3.user32.SetTimer.bogus_hwnd");
        _ret = (uint64_t)SetTimer((HWND)g_bogus_h, 1, 1000, NULL);
    PROBE_END();
    PROBE_BEGIN("p3.user32.KillTimer.bogus_hwnd");
        _ret = (uint32_t)KillTimer((HWND)g_bogus_h, 1);
    PROBE_END();
    PROBE_BEGIN("p3.user32.KillTimer.missing_id");
        _ret = (uint32_t)KillTimer(NULL, 0x12345u);
    PROBE_END();
    PROBE_BEGIN("p3.user32.SetWindowsHookExW.bad_id");
        HHOOK hk = SetWindowsHookExW(99, (HOOKPROC)(uintptr_t)DefWindowProcW, NULL, GetCurrentThreadId());
        _ret = hk != NULL ? 1u : 0u;
        if (hk) UnhookWindowsHookEx(hk);
    PROBE_END();
    PROBE_BEGIN("p3.user32.SetWindowsHookExW.null_proc");
        HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, NULL, NULL, GetCurrentThreadId());
        _ret = hk != NULL ? 1u : 0u;
        if (hk) UnhookWindowsHookEx(hk);
    PROBE_END();
    PROBE_BEGIN("p3.user32.UnhookWindowsHookEx.bogus");
        _ret = (uint32_t)UnhookWindowsHookEx((HHOOK)g_bogus_h);
    PROBE_END();
    PROBE_BEGIN("p3.user32.GetMonitorInfoW.bogus");
        MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi;
        _ret = (uint32_t)GetMonitorInfoW((HMONITOR)g_bogus_h, &mi);
    PROBE_END();
    {
        POINT pt = {0, 0};
        HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
        if (hm) {
            PROBE_BEGIN("p3.user32.GetMonitorInfoW.bad_cbsize_0");
                MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = 0;
                _ret = (uint32_t)GetMonitorInfoW(hm, &mi);
            PROBE_END();
            PROBE_BEGIN("p3.user32.GetMonitorInfoW.bad_cbsize_4");
                MONITORINFO mi; memset(&mi, 0, sizeof mi); mi.cbSize = 4;
                _ret = (uint32_t)GetMonitorInfoW(hm, &mi);
            PROBE_END();
        }
    }
    {
        HWND desk = GetDesktopWindow();
        PROBE_BEGIN("p3.user32.IsWindow.desktop");
            _ret = (uint32_t)IsWindow(desk);
        PROBE_END();
        PROBE_BEGIN("p3.user32.IsChild.null_null");
            _ret = (uint32_t)IsChild(NULL, NULL);
        PROBE_END();
        PROBE_BEGIN("p3.user32.IsChild.bogus");
            _ret = (uint32_t)IsChild(desk, (HWND)g_bogus_h);
        PROBE_END();
        PROBE_BEGIN("p3.user32.GetAncestor.null");
            _ret = GetAncestor(NULL, GA_ROOT) != NULL ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.user32.GetAncestor.bogus");
            _ret = GetAncestor((HWND)g_bogus_h, GA_ROOT) != NULL ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p3.user32.GetAncestor.desktop_root");
            _ret = GetAncestor(desk, GA_ROOT) != NULL ? 1u : 0u;
        PROBE_END();
    }

    /* GDI32 deep */
    PROBE_BEGIN("p3.gdi32.CreateBitmap.zero_zero");
        HBITMAP bm = CreateBitmap(0, 0, 1, 32, NULL);
        _ret = bm != NULL ? 1u : 0u;
        if (bm) DeleteObject(bm);
    PROBE_END();
    PROBE_BEGIN("p3.gdi32.CreateBitmap.neg_width");
        HBITMAP bm = CreateBitmap(-10, 10, 1, 32, NULL);
        _ret = bm != NULL ? 1u : 0u;
        if (bm) DeleteObject(bm);
    PROBE_END();
    PROBE_BEGIN("p3.gdi32.SelectObject.null_dc");
        _ret = (uint64_t)(uintptr_t)SelectObject(NULL, GetStockObject(WHITE_BRUSH));
    PROBE_END();
    {
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            PROBE_BEGIN("p3.gdi32.SelectObject.null_obj");
                _ret = (uint64_t)(uintptr_t)SelectObject(dc, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.gdi32.SelectObject.bogus_obj");
                _ret = (uint64_t)(uintptr_t)SelectObject(dc, (HGDIOBJ)g_bogus_h);
            PROBE_END();
            PROBE_BEGIN("p3.gdi32.GetDIBits.bogus_bmp");
                BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                _ret = (uint32_t)GetDIBits(dc, (HBITMAP)g_bogus_h, 0, 1, NULL, &bi, DIB_RGB_COLORS);
            PROBE_END();
            DeleteDC(dc);
        }
    }
    PROBE_BEGIN("p3.gdi32.GetDIBits.null_dc");
        BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        _ret = (uint32_t)GetDIBits(NULL, (HBITMAP)g_bogus_h, 0, 1, NULL, &bi, DIB_RGB_COLORS);
    PROBE_END();
    PROBE_BEGIN("p3.gdi32.OffsetRgn.bogus");
        _ret = (uint32_t)OffsetRgn((HRGN)g_bogus_h, 5, 5);
    PROBE_END();
    PROBE_BEGIN("p3.gdi32.EqualRgn.null");
        _ret = (uint32_t)EqualRgn(NULL, NULL);
    PROBE_END();
    PROBE_BEGIN("p3.gdi32.EqualRgn.empty_pair");
        HRGN r1 = CreateRectRgn(0, 0, 0, 0);
        HRGN r2 = CreateRectRgn(5, 5, 5, 5);
        _ret = (uint32_t)EqualRgn(r1, r2);
        if (r1) DeleteObject(r1);
        if (r2) DeleteObject(r2);
    PROBE_END();
    PROBE_BEGIN("p3.gdi32.DeleteObject.stock_brush");
        _ret = (uint32_t)DeleteObject(GetStockObject(WHITE_BRUSH));
    PROBE_END();
}

/* =========================== 19. Pass 3: COM / OLEAUT32 / Shell / Winsock / WinHTTP / DX */
static void probe_pass3_com_shell_net_dx(void)
{
    /* COM / OLEAUT32 */
    {
        typedef struct { ULONG cElements; LONG lLbound; } SABOUND_;
        typedef struct {
            WORD vt, r1, r2, r3;
            union { LONG lVal; WCHAR *bstrVal; uint64_t pad[2]; } u;
        } VAR_;
        typedef HRESULT (WINAPI *fn_CoInitializeEx)(LPVOID, DWORD);
        typedef int (WINAPI *fn_StringFromGUID2)(const GUID *, LPWSTR, int);
        typedef HRESULT (WINAPI *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
        typedef UINT (WINAPI *fn_SysStringLen)(WCHAR *);
        typedef UINT (WINAPI *fn_SysStringByteLen)(WCHAR *);
        typedef void *(WINAPI *fn_SafeArrayCreate)(WORD, UINT, SABOUND_ *);
        typedef HRESULT (WINAPI *fn_SafeArrayAccessData)(void *, void **);
        typedef HRESULT (WINAPI *fn_SafeArrayDestroy)(void *);
        typedef HRESULT (WINAPI *fn_VariantChangeType)(VAR_ *, const VAR_ *, USHORT, WORD);
        typedef WCHAR *(WINAPI *fn_SysAllocString)(const WCHAR *);
        typedef void (WINAPI *fn_SysFreeString)(WCHAR *);

        fn_CoInitializeEx pCoInit = (fn_CoInitializeEx)gpa("ole32.dll", "CoInitializeEx");
        fn_StringFromGUID2 pStrGuid = (fn_StringFromGUID2)gpa("ole32.dll", "StringFromGUID2");
        fn_CreateStreamOnHGlobal pCStm = (fn_CreateStreamOnHGlobal)gpa("ole32.dll", "CreateStreamOnHGlobal");
        fn_SysStringLen pSsl = (fn_SysStringLen)gpa("oleaut32.dll", "SysStringLen");
        fn_SysStringByteLen pSsbl = (fn_SysStringByteLen)gpa("oleaut32.dll", "SysStringByteLen");
        fn_SafeArrayCreate pSaC = (fn_SafeArrayCreate)gpa("oleaut32.dll", "SafeArrayCreate");
        fn_SafeArrayAccessData pSaA = (fn_SafeArrayAccessData)gpa("oleaut32.dll", "SafeArrayAccessData");
        fn_SafeArrayDestroy pSaD = (fn_SafeArrayDestroy)gpa("oleaut32.dll", "SafeArrayDestroy");
        fn_VariantChangeType pVct = (fn_VariantChangeType)gpa("oleaut32.dll", "VariantChangeType");
        fn_SysAllocString pSas = (fn_SysAllocString)gpa("oleaut32.dll", "SysAllocString");
        fn_SysFreeString pSfs = (fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");

        if (pCoInit) {
            /* Main thread is already COINIT_MULTITHREADED from earlier probes */
            PROBE_BEGIN("p3.ole32.CoInitializeEx.changed_mode");
                _ret = (uint32_t)pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */);
            PROBE_END();
        }
        if (pStrGuid) {
            GUID g = { 0x12345678, 0x1234, 0x5678, {1,2,3,4,5,6,7,8} };
            PROBE_BEGIN("p3.ole32.StringFromGUID2.cch_0");
                WCHAR b[40] = {0}; _ret = (uint32_t)pStrGuid(&g, b, 0);
            PROBE_END();
            PROBE_BEGIN("p3.ole32.StringFromGUID2.cch_38");
                WCHAR b[40] = {0}; _ret = (uint32_t)pStrGuid(&g, b, 38);
            PROBE_END();
            PROBE_BEGIN("p3.ole32.StringFromGUID2.cch_39");
                WCHAR b[40] = {0}; _ret = (uint32_t)pStrGuid(&g, b, 39);
            PROBE_END();
        }
        if (pCStm) {
            typedef struct IStmVtbl_ {
                HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
                HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
                HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
                HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
                HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
                HRESULT (WINAPI *Commit)(void *, DWORD);
                HRESULT (WINAPI *Revert)(void *);
                HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
                HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
                HRESULT (WINAPI *Stat)(void *, void *, DWORD);
            } IStmVtbl_;
            typedef struct { const IStmVtbl_ *vtbl; } IStm_;
            void *stm_raw = NULL;
            if (pCStm(NULL, TRUE, &stm_raw) == 0 && stm_raw) {
                IStm_ *stm = (IStm_ *)stm_raw;
                PROBE_BEGIN("p3.ole32.IStream.Seek.bad_origin");
                    LARGE_INTEGER mv; mv.QuadPart = 0; ULARGE_INTEGER np; np.QuadPart = 0;
                    _ret = (uint32_t)stm->vtbl->Seek(stm, mv, 99, &np);
                PROBE_END();
                PROBE_BEGIN("p3.ole32.IStream.Seek.neg_set");
                    LARGE_INTEGER mv; mv.QuadPart = -1; ULARGE_INTEGER np; np.QuadPart = 0;
                    _ret = (uint32_t)stm->vtbl->Seek(stm, mv, 0 /* STREAM_SEEK_SET */, &np);
                PROBE_END();
                PROBE_BEGIN("p3.ole32.IStream.Read.empty_eof");
                    char b[8] = {0}; ULONG rd = 99;
                    _ret = (uint32_t)stm->vtbl->Read(stm, b, sizeof b, &rd);
                    snprintf(_extra, sizeof _extra, "rd=%lu", (unsigned long)rd);
                PROBE_END();
                PROBE_BEGIN("p3.ole32.IStream.Stat.null");
                    _ret = (uint32_t)stm->vtbl->Stat(stm, NULL, 1);
                PROBE_END();
                PROBE_BEGIN("p3.ole32.IStream.Stat.bad_flag");
                    BYTE stg[128] = {0};
                    _ret = (uint32_t)stm->vtbl->Stat(stm, stg, 99);
                PROBE_END();
                stm->vtbl->Release(stm);
            }
        }
        if (pSsl) {
            PROBE_BEGIN("p3.oleaut32.SysStringLen.null");
                _ret = pSsl(NULL);
            PROBE_END();
        }
        if (pSsbl) {
            PROBE_BEGIN("p3.oleaut32.SysStringByteLen.null");
                _ret = pSsbl(NULL);
            PROBE_END();
        }
        if (pSaC && pSaD) {
            PROBE_BEGIN("p3.oleaut32.SafeArrayCreate.bad_vt");
                SABOUND_ b = { 4, 0 };
                void *sa = pSaC(0xFFFF, 1, &b);
                _ret = sa != NULL ? 1u : 0u;
                if (sa) pSaD(sa);
            PROBE_END();
            PROBE_BEGIN("p3.oleaut32.SafeArrayCreate.zero_dims");
                SABOUND_ b = { 4, 0 };
                void *sa = pSaC(3 /* VT_I4 */, 0, &b);
                _ret = sa != NULL ? 1u : 0u;
                if (sa) pSaD(sa);
            PROBE_END();
        }
        if (pSaA) {
            PROBE_BEGIN("p3.oleaut32.SafeArrayAccessData.null");
                void *p = NULL; _ret = (uint32_t)pSaA(NULL, &p);
            PROBE_END();
        }
        if (pVct && pSas && pSfs) {
            PROBE_BEGIN("p3.oleaut32.VariantChangeType.typemismatch");
                VAR_ src, dst; memset(&src, 0, sizeof src); memset(&dst, 0, sizeof dst);
                src.vt = 8 /* VT_BSTR */; src.u.bstrVal = pSas(L"not_a_number");
                _ret = (uint32_t)pVct(&dst, &src, 0, 3 /* VT_I4 */);
                pSfs(src.u.bstrVal);
            PROBE_END();
            PROBE_BEGIN("p3.oleaut32.VariantChangeType.overflow_i2");
                VAR_ src, dst; memset(&src, 0, sizeof src); memset(&dst, 0, sizeof dst);
                src.vt = 8 /* VT_BSTR */; src.u.bstrVal = pSas(L"999999999");
                _ret = (uint32_t)pVct(&dst, &src, 0, 2 /* VT_I2 */);
                pSfs(src.u.bstrVal);
            PROBE_END();
            PROBE_BEGIN("p3.oleaut32.VariantChangeType.null_dst");
                VAR_ src; memset(&src, 0, sizeof src); src.vt = 3 /* VT_I4 */; src.u.lVal = 1;
                _ret = (uint32_t)pVct(NULL, &src, 0, 3 /* VT_I4 */);
            PROBE_END();
        }
    }

    /* Shell32 / Shlwapi / PathCch */
    {
        typedef HRESULT (WINAPI *fn_PathCchCanonicalizeEx)(PWSTR, size_t, PCWSTR, ULONG);
        typedef BOOL (WINAPI *fn_PathFileExistsW)(LPCWSTR);
        typedef LPWSTR *(WINAPI *fn_CommandLineToArgvW)(LPCWSTR, int *);
        fn_PathCchCanonicalizeEx pCanon = (fn_PathCchCanonicalizeEx)gpa("kernelbase.dll", "PathCchCanonicalizeEx");
        fn_PathFileExistsW pPfe = (fn_PathFileExistsW)gpa("shlwapi.dll", "PathFileExistsW");
        fn_CommandLineToArgvW pArgv = (fn_CommandLineToArgvW)gpa("shell32.dll", "CommandLineToArgvW");
        if (pCanon) {
            PROBE_BEGIN("p3.pathcch.CanonicalizeEx.null_out");
                _ret = (uint32_t)pCanon(NULL, 16, L"C:\\a\\..\\b", 0);
            PROBE_END();
            PROBE_BEGIN("p3.pathcch.CanonicalizeEx.small_buf");
                WCHAR b[4] = {0}; _ret = (uint32_t)pCanon(b, 4, L"C:\\alpha\\beta\\gamma", 0);
            PROBE_END();
            PROBE_BEGIN("p3.pathcch.CanonicalizeEx.dotdot");
                WCHAR b[32] = {0};
                HRESULT hr = pCanon(b, 32, L"C:\\a\\..\\b", 0);
                _ret = (hr == 0 && wcscmp(b, L"C:\\b") == 0) ? 0u : (uint32_t)hr;
            PROBE_END();
        }
        if (pPfe) {
            PROBE_BEGIN("p3.shlwapi.PathFileExistsW.null");
                _ret = (uint32_t)pPfe(NULL);
            PROBE_END();
            PROBE_BEGIN("p3.shlwapi.PathFileExistsW.empty");
                _ret = (uint32_t)pPfe(L"");
            PROBE_END();
            PROBE_BEGIN("p3.shlwapi.PathFileExistsW.missing");
                _ret = (uint32_t)pPfe(L"C:\\NoSuchFile_TT_Oracle_999.xyz");
            PROBE_END();
        }
        if (pArgv) {
            PROBE_BEGIN("p3.shell32.CommandLineToArgvW.empty");
                int n = -1; LPWSTR *av = pArgv(L"", &n);
                _ret = (av != NULL) ? (uint32_t)n : 0xFFFFFFFFu;
                if (av) LocalFree(av);
            PROBE_END();
            PROBE_BEGIN("p3.shell32.CommandLineToArgvW.quoted");
                int n = -1; LPWSTR *av = pArgv(L"prog.exe \"a b\" c", &n);
                _ret = (av != NULL && n == 3 && wcscmp(av[1], L"a b") == 0) ? 3u : 0xFFFFFFFFu;
                if (av) LocalFree(av);
            PROBE_END();
        }
    }

    /* Winsock deep */
    {
        typedef int (WINAPI *fn_WSAStartup)(WORD, void *);
        typedef int (WINAPI *fn_WSACleanup)(void);
        typedef UINT_PTR (WINAPI *fn_socket)(int, int, int);
        typedef int (WINAPI *fn_closesocket)(UINT_PTR);
        typedef int (WINAPI *fn_bind)(UINT_PTR, const void *, int);
        typedef int (WINAPI *fn_getsockopt)(UINT_PTR, int, int, char *, int *);
        typedef int (WINAPI *fn_setsockopt)(UINT_PTR, int, int, const char *, int);
        typedef int (WINAPI *fn_inet_pton)(int, const char *, void *);
        typedef int (WINAPI *fn_WSAGetLastError)(void);
        fn_WSAStartup pStart = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
        fn_WSACleanup pClean = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
        fn_socket pSock = (fn_socket)gpa("ws2_32.dll", "socket");
        fn_closesocket pClose = (fn_closesocket)gpa("ws2_32.dll", "closesocket");
        fn_bind pBind = (fn_bind)gpa("ws2_32.dll", "bind");
        fn_getsockopt pGso = (fn_getsockopt)gpa("ws2_32.dll", "getsockopt");
        fn_setsockopt pSso = (fn_setsockopt)gpa("ws2_32.dll", "setsockopt");
        fn_inet_pton pPton = (fn_inet_pton)gpa("ws2_32.dll", "inet_pton");
        fn_WSAGetLastError pWsaE = (fn_WSAGetLastError)gpa("ws2_32.dll", "WSAGetLastError");
        if (pStart && pClean && pSock && pClose && pBind && pGso && pSso && pWsaE) {
            BYTE wd[512] = {0};
            if (pStart(0x0202, wd) == 0) {
                UINT_PTR inv = (UINT_PTR)(~(uintptr_t)0);
                PROBE_BEGIN("p3.ws2.socket.bad_af");
                    UINT_PTR s = pSock(9999, 1, 0);
                    _ret = s == inv ? (uint32_t)pWsaE() : 0u;
                    if (s != inv) pClose(s);
                PROBE_END();
                PROBE_BEGIN("p3.ws2.socket.bad_type");
                    UINT_PTR s = pSock(2, 9999, 0);
                    _ret = s == inv ? (uint32_t)pWsaE() : 0u;
                    if (s != inv) pClose(s);
                PROBE_END();
                PROBE_BEGIN("p3.ws2.socket.bad_proto");
                    UINT_PTR s = pSock(2, 1, 9999);
                    _ret = s == inv ? (uint32_t)pWsaE() : 0u;
                    if (s != inv) pClose(s);
                PROBE_END();
                PROBE_BEGIN("p3.ws2.bind.invalid_socket");
                    char a[16] = {0};
                    _ret = pBind(inv, a, 16) == -1 ? (uint32_t)pWsaE() : 0u;
                PROBE_END();
                PROBE_BEGIN("p3.ws2.getsockopt.invalid_socket");
                    int v = 0, l = 4;
                    _ret = pGso(inv, 0xFFFF, 0x1008, (char *)&v, &l) == -1 ? (uint32_t)pWsaE() : 0u;
                PROBE_END();
                PROBE_BEGIN("p3.ws2.setsockopt.invalid_socket");
                    int v = 1;
                    _ret = pSso(inv, 0xFFFF, 0x0004, (const char *)&v, 4) == -1 ? (uint32_t)pWsaE() : 0u;
                PROBE_END();
                UINT_PTR s = pSock(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
                if (s != inv) {
                    PROBE_BEGIN("p3.ws2.bind.null_addr");
                        _ret = pBind(s, NULL, 16) == -1 ? (uint32_t)pWsaE() : 0u;
                    PROBE_END();
                    PROBE_BEGIN("p3.ws2.bind.zero_len");
                        char a[16] = {0};
                        _ret = pBind(s, a, 0) == -1 ? (uint32_t)pWsaE() : 0u;
                    PROBE_END();
                    PROBE_BEGIN("p3.ws2.getsockopt.bad_opt");
                        int v = 0, l = 4;
                        _ret = pGso(s, 0xFFFF, 0x7FFF, (char *)&v, &l) == -1 ? (uint32_t)pWsaE() : 0u;
                    PROBE_END();
                    PROBE_BEGIN("p3.ws2.setsockopt.null_val");
                        _ret = pSso(s, 0xFFFF, 0x0004, NULL, 4) == -1 ? (uint32_t)pWsaE() : 0u;
                    PROBE_END();
                    PROBE_BEGIN("p3.ws2.setsockopt.neg_len_tcp");
                        int v = 1;
                        _ret = pSso(s, 6, 1, (const char *)&v, -1) == -1 ? (uint32_t)pWsaE() : 0u;
                    PROBE_END();
                    pClose(s);
                }
                if (pPton) {
                    PROBE_BEGIN("p3.ws2.inet_pton.bad_af");
                        BYTE out[16] = {0};
                        int r = pPton(999, "127.0.0.1", out);
                        _ret = r == -1 ? (uint32_t)pWsaE() : (uint32_t)r;
                    PROBE_END();
                    PROBE_BEGIN("p3.ws2.inet_pton.invalid_v4");
                        BYTE out[16] = {0}; _ret = (uint32_t)pPton(2, "999.1.1.1", out);
                    PROBE_END();
                    PROBE_BEGIN("p3.ws2.inet_pton.valid_v4");
                        BYTE out[16] = {0}; _ret = (uint32_t)pPton(2, "127.0.0.1", out);
                    PROBE_END();
                }
                pClean();
            }
        }
    }

    /* WinHTTP: pre-open and post-open behavior */
    {
        typedef PVOID (WINAPI *fn_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef PVOID (WINAPI *fn_WinHttpConnect)(PVOID, LPCWSTR, WORD, DWORD);
        typedef PVOID (WINAPI *fn_WinHttpOpenRequest)(PVOID, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
        typedef BOOL (WINAPI *fn_WinHttpCloseHandle)(PVOID);
        fn_WinHttpOpen pOpen = (fn_WinHttpOpen)gpa("winhttp.dll", "WinHttpOpen");
        fn_WinHttpConnect pConn = (fn_WinHttpConnect)gpa("winhttp.dll", "WinHttpConnect");
        fn_WinHttpOpenRequest pReq = (fn_WinHttpOpenRequest)gpa("winhttp.dll", "WinHttpOpenRequest");
        fn_WinHttpCloseHandle pClose = (fn_WinHttpCloseHandle)gpa("winhttp.dll", "WinHttpCloseHandle");
        if (pOpen && pConn && pClose) {
            PROBE_BEGIN("p3.winhttp.pre_open.CloseHandle.null");
                _ret = (uint32_t)pClose(NULL);
            PROBE_END();
            PROBE_BEGIN("p3.winhttp.pre_open.CloseHandle.bogus");
                _ret = (uint32_t)pClose(g_bogus_h);
            PROBE_END();
            PVOID hs = pOpen(L"TT-Oracle/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
            if (hs) {
                PROBE_BEGIN("p3.winhttp.post_open.CloseHandle.null");
                    _ret = (uint32_t)pClose(NULL);
                PROBE_END();
                PROBE_BEGIN("p3.winhttp.post_open.CloseHandle.bogus");
                    _ret = (uint32_t)pClose(g_bogus_h);
                PROBE_END();
                PROBE_BEGIN("p3.winhttp.Connect.null_session");
                    PVOID c = pConn(NULL, L"localhost", 80, 0);
                    _ret = c != NULL ? 1u : 0u;
                    if (c) pClose(c);
                PROBE_END();
                PROBE_BEGIN("p3.winhttp.Connect.null_host");
                    PVOID c = pConn(hs, NULL, 80, 0);
                    _ret = c != NULL ? 1u : 0u;
                    if (c) pClose(c);
                PROBE_END();
                PROBE_BEGIN("p3.winhttp.Connect.empty_host");
                    PVOID c = pConn(hs, L"", 80, 0);
                    _ret = c != NULL ? 1u : 0u;
                    if (c) pClose(c);
                PROBE_END();
                if (pReq) {
                    PROBE_BEGIN("p3.winhttp.OpenRequest.bogus_conn");
                        PVOID r = pReq(g_bogus_h, L"GET", L"/", NULL, NULL, NULL, 0);
                        _ret = r != NULL ? 1u : 0u;
                        if (r) pClose(r);
                    PROBE_END();
                }
                pClose(hs);
            }
        }
    }

    /* DirectX: D3D11CreateDevice / CreateDXGIFactory1 */
    {
        typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        typedef HRESULT (WINAPI *fn_CreateDXGIFactory1)(const GUID *, void **);
        fn_D3D11CreateDevice pD3d = (fn_D3D11CreateDevice)gpa("d3d11.dll", "D3D11CreateDevice");
        fn_CreateDXGIFactory1 pDxgi = (fn_CreateDXGIFactory1)gpa("dxgi.dll", "CreateDXGIFactory1");
        if (pD3d) {
            PROBE_BEGIN("p3.d3d11.CreateDevice.bad_driver_type");
                _ret = (uint32_t)pD3d(NULL, 99, NULL, 0, NULL, 0, 7, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.d3d11.CreateDevice.unknown_null_adapter");
                _ret = (uint32_t)pD3d(NULL, 0 /* D3D_DRIVER_TYPE_UNKNOWN */, NULL, 0, NULL, 0, 7, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.d3d11.CreateDevice.bad_sdk_ver");
                _ret = (uint32_t)pD3d(NULL, 1 /* HARDWARE */, NULL, 0, NULL, 0, 0, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.d3d11.CreateDevice.bad_flags");
                _ret = (uint32_t)pD3d(NULL, 5 /* WARP */, NULL, 0x80000000u, NULL, 0, 7, NULL, NULL, NULL);
            PROBE_END();
        }
        if (pDxgi) {
            static const GUID IID_IDXGIFactory1_ = { 0x770aae78, 0xf26f, 0x4dba, {0xa8,0x29,0x25,0x3c,0x83,0xd1,0xb3,0x87} };
            static const GUID IID_Bogus_ = { 0xdeadbeef, 0x1111, 0x2222, {0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa} };
            PROBE_BEGIN("p3.dxgi.CreateDXGIFactory1.null_out");
                _ret = (uint32_t)pDxgi(&IID_IDXGIFactory1_, NULL);
            PROBE_END();
            PROBE_BEGIN("p3.dxgi.CreateDXGIFactory1.bogus_iid");
                void *f = (void *)(uintptr_t)0xdeadbeefu;
                _ret = (uint32_t)pDxgi(&IID_Bogus_, &f);
            PROBE_END();
        }
    }
}

/* ============================================ 20. Pass 4: Graphics Oracle Probes */
static void probe_pass4_graphics(void)
{
    static const GUID k_bogus_iid = { 0xdeadbeef, 0x1111, 0x2222, {0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa} };
    typedef ULONG (WINAPI *fn_Release)(void *);
    #define COM_VTBL(p) (*(void **const *)(p))
    #define COM_REL(p) do { if (p) { ((fn_Release)COM_VTBL(p)[2])(p); (p) = NULL; } } while (0)

    /* 1. DXGI */
    {
        static const GUID k_iid_dxgi1 = { 0x770aae78, 0xf26f, 0x4dba, {0xa8,0x29,0x25,0x3c,0x83,0xd1,0xb3,0x87} };
        static const GUID k_iid_dxgi2 = { 0x50c83a1c, 0xe072, 0x4c48, {0x87,0xb0,0x36,0x30,0xfa,0x36,0xa6,0xd0} };
        typedef HRESULT (WINAPI *fn_CreateDXGIFactory1)(const GUID *, void **);
        typedef HRESULT (WINAPI *fn_CreateDXGIFactory2)(UINT, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_MakeWindowAssoc)(void *, HWND, UINT);
        typedef HRESULT (WINAPI *fn_EnumAdapters1)(void *, UINT, void **);
        fn_CreateDXGIFactory1 pF1 = (fn_CreateDXGIFactory1)gpa("dxgi.dll", "CreateDXGIFactory1");
        fn_CreateDXGIFactory2 pF2 = (fn_CreateDXGIFactory2)gpa("dxgi.dll", "CreateDXGIFactory2");
        if (pF1) {
            PROBE_BEGIN("p4.gfx.dxgi.CreateFactory1.bad_iid");
                void *f = NULL; _ret = (uint32_t)pF1(&k_bogus_iid, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dxgi.CreateFactory1.null_out");
                _ret = (uint32_t)pF1(&k_iid_dxgi1, NULL);
            PROBE_END();
            void *fac = NULL;
            PROBE_BEGIN("p4.gfx.dxgi.CreateFactory1.valid");
                _ret = (uint32_t)pF1(&k_iid_dxgi1, &fac);
            PROBE_END();
            if (fac) {
                PROBE_BEGIN("p4.gfx.dxgi.EnumAdapters1.oob_999");
                    void *ad = NULL;
                    _ret = (uint32_t)((fn_EnumAdapters1)COM_VTBL(fac)[12])(fac, 999, &ad);
                    COM_REL(ad);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.dxgi.EnumAdapters1.null_out");
                    _ret = (uint32_t)((fn_EnumAdapters1)COM_VTBL(fac)[12])(fac, 0, NULL);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.dxgi.MakeWindowAssociation.null_hwnd");
                    _ret = (uint32_t)((fn_MakeWindowAssoc)COM_VTBL(fac)[8])(fac, NULL, 0);
                PROBE_END();
                COM_REL(fac);
            }
        }
        if (pF2) {
            PROBE_BEGIN("p4.gfx.dxgi.CreateFactory2.bad_flags");
                void *f = NULL; _ret = (uint32_t)pF2(0xDEADu, &k_iid_dxgi2, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dxgi.CreateFactory2.bad_iid");
                void *f = NULL; _ret = (uint32_t)pF2(0, &k_bogus_iid, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dxgi.CreateFactory2.valid");
                void *f = NULL; _ret = (uint32_t)pF2(0, &k_iid_dxgi2, &f); COM_REL(f);
            PROBE_END();
        }
    }

    /* 2. D3D11 */
    {
        typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        typedef HRESULT (WINAPI *fn_CreateBuffer)(void *, const void *, const void *, void **);
        typedef HRESULT (WINAPI *fn_CreateTexture2D)(void *, const void *, const void *, void **);
        typedef HRESULT (WINAPI *fn_CreateSRV)(void *, void *, const void *, void **);
        typedef HRESULT (WINAPI *fn_CheckFormatSupport)(void *, UINT, UINT *);
        fn_D3D11CreateDevice pD11 = (fn_D3D11CreateDevice)gpa("d3d11.dll", "D3D11CreateDevice");
        if (pD11) {
            PROBE_BEGIN("p4.gfx.d3d11.CreateDevice.bad_sdk_ver");
                _ret = (uint32_t)pD11(NULL, 5 /* WARP */, NULL, 0, NULL, 0, 0, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d11.CreateDevice.bad_driver_type");
                _ret = (uint32_t)pD11(NULL, 99, NULL, 0, NULL, 0, 7, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d11.CreateDevice.bad_flags");
                _ret = (uint32_t)pD11(NULL, 5 /* WARP */, NULL, 0x80000000u, NULL, 0, 7, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d11.CreateDevice.unknown_null_adapter");
                _ret = (uint32_t)pD11(NULL, 0 /* UNKNOWN */, NULL, 0, NULL, 0, 7, NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d11.CreateDevice.bad_fl_array");
                UINT fl = 0x1234u;
                _ret = (uint32_t)pD11(NULL, 5 /* WARP */, NULL, 0, &fl, 1, 7, NULL, NULL, NULL);
            PROBE_END();

            void *dev = NULL, *ctx = NULL;
            UINT fl_got = 0;
            UINT fl_req = 0xb000u; /* D3D_FEATURE_LEVEL_11_0 */
            PROBE_BEGIN("p4.gfx.d3d11.CreateDevice.warp_valid");
                _ret = (uint32_t)pD11(NULL, 5 /* WARP */, NULL, 0, &fl_req, 1, 7, &dev, &fl_got, &ctx);
            PROBE_END();
            if (dev) {
                typedef struct { UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags, StructureByteStride; } BUF_DESC_;
                typedef struct { UINT W, H, Mips, Arr, Fmt, SCnt, SQ, Usage, Bind, CPU, Misc; } TEX2D_DESC_;
                PROBE_BEGIN("p4.gfx.d3d11.CreateBuffer.null_desc");
                    void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBuffer)COM_VTBL(dev)[3])(dev, NULL, NULL, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateBuffer.zero_width");
                    BUF_DESC_ d = { 0, 0, 1 /* VERTEX */, 0, 0, 0 }; void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBuffer)COM_VTBL(dev)[3])(dev, &d, NULL, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateBuffer.bad_bind_flags");
                    BUF_DESC_ d = { 64, 0, 0x80000000u, 0, 0, 0 }; void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBuffer)COM_VTBL(dev)[3])(dev, &d, NULL, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateTexture2D.null_desc");
                    void *t = NULL;
                    _ret = (uint32_t)((fn_CreateTexture2D)COM_VTBL(dev)[5])(dev, NULL, NULL, &t);
                    COM_REL(t);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateTexture2D.zero_dims");
                    TEX2D_DESC_ d = { 0, 0, 1, 1, 28 /* R8G8B8A8_UNORM */, 1, 0, 0, 8 /* SRV */, 0, 0 }; void *t = NULL;
                    _ret = (uint32_t)((fn_CreateTexture2D)COM_VTBL(dev)[5])(dev, &d, NULL, &t);
                    COM_REL(t);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateTexture2D.bad_format");
                    TEX2D_DESC_ d = { 16, 16, 1, 1, 0xFFFFu, 1, 0, 0, 8 /* SRV */, 0, 0 }; void *t = NULL;
                    _ret = (uint32_t)((fn_CreateTexture2D)COM_VTBL(dev)[5])(dev, &d, NULL, &t);
                    COM_REL(t);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateSRV.null_resource");
                    void *v = NULL;
                    _ret = (uint32_t)((fn_CreateSRV)COM_VTBL(dev)[7])(dev, NULL, NULL, &v);
                    COM_REL(v);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CheckFormatSupport.bad_format");
                    UINT sup = 0;
                    _ret = (uint32_t)((fn_CheckFormatSupport)COM_VTBL(dev)[29])(dev, 0xFFFFu, &sup);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CheckFormatSupport.rgba8_unorm");
                    UINT sup = 0;
                    HRESULT hr = ((fn_CheckFormatSupport)COM_VTBL(dev)[29])(dev, 28 /* R8G8B8A8_UNORM */, &sup);
                    _ret = (hr == 0 && (sup & 0x20u /* TEXTURE2D */) != 0) ? 0u : (uint32_t)hr;
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateBuffer.valid_64b");
                    BUF_DESC_ d = { 64, 0, 1 /* VERTEX */, 0, 0, 0 }; void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBuffer)COM_VTBL(dev)[3])(dev, &d, NULL, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateTexture2D.valid_16x16");
                    TEX2D_DESC_ d = { 16, 16, 1, 1, 28 /* R8G8B8A8_UNORM */, 1, 0, 0, 8 /* SRV */, 0, 0 }; void *t = NULL;
                    _ret = (uint32_t)((fn_CreateTexture2D)COM_VTBL(dev)[5])(dev, &d, NULL, &t);
                    COM_REL(t);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateRTV.null_resource");
                    void *v = NULL;
                    _ret = (uint32_t)((fn_CreateSRV)COM_VTBL(dev)[9])(dev, NULL, NULL, &v);
                    COM_REL(v);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d11.CreateDSV.null_resource");
                    void *v = NULL;
                    _ret = (uint32_t)((fn_CreateSRV)COM_VTBL(dev)[10])(dev, NULL, NULL, &v);
                    COM_REL(v);
                PROBE_END();
                {
                    typedef HRESULT (WINAPI *fn_CreateVS)(void *, const void *, SIZE_T, void *, void **);
                    typedef HRESULT (WINAPI *fn_CreateState)(void *, const void *, void **);
                    PROBE_BEGIN("p4.gfx.d3d11.CreateVertexShader.bad_bc");
                        const char junk[16] = "NOT_DXBC_BYTES!"; void *vs = NULL;
                        _ret = (uint32_t)((fn_CreateVS)COM_VTBL(dev)[12])(dev, junk, sizeof junk, NULL, &vs);
                        COM_REL(vs);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.d3d11.CreateBlendState.null_desc");
                        void *bs = NULL;
                        _ret = (uint32_t)((fn_CreateState)COM_VTBL(dev)[20])(dev, NULL, &bs);
                        COM_REL(bs);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.d3d11.CreateDepthStencilState.null_desc");
                        void *ds = NULL;
                        _ret = (uint32_t)((fn_CreateState)COM_VTBL(dev)[21])(dev, NULL, &ds);
                        COM_REL(ds);
                    PROBE_END();
                }
                COM_REL(ctx);
                COM_REL(dev);
            }
        }
    }

    /* 3. D3D12 */
    {
        static const GUID k_iid_d3d12_dev = { 0x189819f1, 0x1db6, 0x4b57, {0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7} };
        static const GUID k_iid_d3d12_dbg = { 0x344488b7, 0x6846, 0x474b, {0xb9,0x89,0xf0,0x27,0x44,0x82,0x45,0xe0} };
        typedef HRESULT (WINAPI *fn_D3D12CreateDevice)(void *, UINT, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_D3D12GetDebugInterface)(const GUID *, void **);
        typedef HRESULT (WINAPI *fn_D3D12SerializeRS)(const void *, UINT, void **, void **);
        fn_D3D12CreateDevice pD12 = (fn_D3D12CreateDevice)gpa("d3d12.dll", "D3D12CreateDevice");
        fn_D3D12GetDebugInterface pDbg12 = (fn_D3D12GetDebugInterface)gpa("d3d12.dll", "D3D12GetDebugInterface");
        fn_D3D12SerializeRS pSer12 = (fn_D3D12SerializeRS)gpa("d3d12.dll", "D3D12SerializeRootSignature");
        if (pD12) {
            PROBE_BEGIN("p4.gfx.d3d12.CreateDevice.bad_iid");
                void *d = NULL; _ret = (uint32_t)pD12(NULL, 0xb000u, &k_bogus_iid, &d); COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d12.CreateDevice.bad_fl");
                void *d = NULL; _ret = (uint32_t)pD12(NULL, 0x9999u, &k_iid_d3d12_dev, &d); COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d12.CreateDevice.null_adapter_fl11");
                void *d = NULL; _ret = (uint32_t)pD12(NULL, 0xb000u, &k_iid_d3d12_dev, &d); COM_REL(d);
            PROBE_END();
        }
        if (pDbg12) {
            PROBE_BEGIN("p4.gfx.d3d12.GetDebugInterface.bad_iid");
                void *d = NULL; _ret = (uint32_t)pDbg12(&k_bogus_iid, &d); COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d12.GetDebugInterface.null_out");
                _ret = (uint32_t)pDbg12(&k_iid_d3d12_dbg, NULL);
            PROBE_END();
        }
        if (pSer12) {
            typedef struct { UINT np; const void *p; UINT ns; const void *s; UINT fl; } RS_DESC_;
            RS_DESC_ rd = { 0, NULL, 0, NULL, 0 };
            PROBE_BEGIN("p4.gfx.d3d12.SerializeRootSig.null_desc");
                void *b = NULL, *e = NULL; _ret = (uint32_t)pSer12(NULL, 1, &b, &e); COM_REL(b); COM_REL(e);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d12.SerializeRootSig.bad_ver");
                void *b = NULL, *e = NULL; _ret = (uint32_t)pSer12(&rd, 99, &b, &e); COM_REL(b); COM_REL(e);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d12.SerializeRootSig.null_blob");
                void *e = NULL; _ret = (uint32_t)pSer12(&rd, 1, NULL, &e); COM_REL(e);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d12.SerializeRootSig.empty_valid");
                void *b = NULL, *e = NULL; _ret = (uint32_t)pSer12(&rd, 1, &b, &e); COM_REL(b); COM_REL(e);
            PROBE_END();
        }
    }

    /* 4. D3D9 */
    {
        typedef void *(WINAPI *fn_Direct3DCreate9)(UINT);
        typedef HRESULT (WINAPI *fn_Direct3DCreate9Ex)(UINT, void **);
        typedef UINT (WINAPI *fn_GetAdapterCount)(void *);
        typedef HRESULT (WINAPI *fn_CheckDeviceType)(void *, UINT, UINT, UINT, UINT, BOOL);
        fn_Direct3DCreate9 pD9 = (fn_Direct3DCreate9)gpa("d3d9.dll", "Direct3DCreate9");
        fn_Direct3DCreate9Ex pD9Ex = (fn_Direct3DCreate9Ex)gpa("d3d9.dll", "Direct3DCreate9Ex");
        if (pD9) {
            PROBE_BEGIN("p4.gfx.d3d9.Create9.sdk_zero");
                void *d = pD9(0); _ret = d != NULL ? 1u : 0u; COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d9.Create9.sdk_999999");
                void *d = pD9(999999u); _ret = d != NULL ? 1u : 0u; COM_REL(d);
            PROBE_END();
            void *volatile d3d9_v = NULL;
            PROBE_BEGIN("p4.gfx.d3d9.Create9.valid_32");
                void *d = pD9(32 /* D3D_SDK_VERSION */); d3d9_v = d; _ret = d != NULL ? 1u : 0u;
            PROBE_END();
            void *d3d9 = d3d9_v;
            if (d3d9) {
                PROBE_BEGIN("p4.gfx.d3d9.GetAdapterCount.nonzero");
                    UINT n = ((fn_GetAdapterCount)COM_VTBL(d3d9)[4])(d3d9);
                    _ret = n > 0u ? 1u : 0u;
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d3d9.CheckDeviceType.bad_adapter_999");
                    _ret = (uint32_t)((fn_CheckDeviceType)COM_VTBL(d3d9)[9])(d3d9, 999u, 1 /* HAL */, 22 /* X8R8G8B8 */, 22, TRUE);
                PROBE_END();
                COM_REL(d3d9);
            }
        }
        if (pD9Ex) {
            PROBE_BEGIN("p4.gfx.d3d9.Create9Ex.bad_sdk");
                void *d = NULL; _ret = (uint32_t)pD9Ex(0, &d); COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3d9.Create9Ex.null_out");
                _ret = (uint32_t)pD9Ex(32, NULL);
            PROBE_END();
        }
    }

    /* 5. D2D1 & DWrite */
    {
        static const GUID k_iid_d2d1 = { 0x06152247, 0x6f50, 0x465a, {0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07} };
        typedef HRESULT (WINAPI *fn_D2D1CreateFactory)(UINT, const GUID *, const void *, void **);
        typedef HRESULT (WINAPI *fn_CreateRectGeo)(void *, const void *, void **);
        typedef HRESULT (WINAPI *fn_CreatePathGeo)(void *, void **);
        typedef HRESULT (WINAPI *fn_CreateStroke)(void *, const void *, const float *, UINT, void **);
        fn_D2D1CreateFactory pD2D = (fn_D2D1CreateFactory)gpa("d2d1.dll", "D2D1CreateFactory");
        if (pD2D) {
            PROBE_BEGIN("p4.gfx.d2d1.CreateFactory.bad_type");
                void *f = NULL; _ret = (uint32_t)pD2D(99, &k_iid_d2d1, NULL, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d2d1.CreateFactory.bad_iid");
                void *f = NULL; _ret = (uint32_t)pD2D(0, &k_bogus_iid, NULL, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d2d1.CreateFactory.null_out");
                _ret = (uint32_t)pD2D(0, &k_iid_d2d1, NULL, NULL);
            PROBE_END();
            void *fac = NULL;
            PROBE_BEGIN("p4.gfx.d2d1.CreateFactory.single_threaded");
                _ret = (uint32_t)pD2D(0, &k_iid_d2d1, NULL, &fac);
            PROBE_END();
            if (fac) {
                PROBE_BEGIN("p4.gfx.d2d1.CreateRectGeo.null_rect");
                    void *g = NULL; _ret = (uint32_t)((fn_CreateRectGeo)COM_VTBL(fac)[5])(fac, NULL, &g); COM_REL(g);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d2d1.CreatePathGeo.null_out");
                    _ret = (uint32_t)((fn_CreatePathGeo)COM_VTBL(fac)[10])(fac, NULL);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d2d1.CreateStrokeStyle.null_props");
                    void *s = NULL; _ret = (uint32_t)((fn_CreateStroke)COM_VTBL(fac)[11])(fac, NULL, NULL, 0, &s); COM_REL(s);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d2d1.CreateRectGeo.valid");
                    float rc[4] = { 0.0f, 0.0f, 10.0f, 10.0f }; void *g = NULL;
                    _ret = (uint32_t)((fn_CreateRectGeo)COM_VTBL(fac)[5])(fac, rc, &g); COM_REL(g);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d2d1.CreateRoundedRectGeo.null_rect");
                    void *g = NULL; _ret = (uint32_t)((fn_CreateRectGeo)COM_VTBL(fac)[6])(fac, NULL, &g); COM_REL(g);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d2d1.CreateEllipseGeo.null_ellipse");
                    void *g = NULL; _ret = (uint32_t)((fn_CreateRectGeo)COM_VTBL(fac)[7])(fac, NULL, &g); COM_REL(g);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.d2d1.CreatePathGeo.valid");
                    void *g = NULL; _ret = (uint32_t)((fn_CreatePathGeo)COM_VTBL(fac)[10])(fac, &g); COM_REL(g);
                PROBE_END();
                COM_REL(fac);
            }
        }

        static const GUID k_iid_dwrite = { 0xb859ee5a, 0xd838, 0x4b5b, {0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48} };
        typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(UINT, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_GetSysFontColl)(void *, void **, BOOL);
        typedef HRESULT (WINAPI *fn_CreateTextFormat)(void *, const WCHAR *, void *, UINT, UINT, UINT, float, const WCHAR *, void **);
        typedef HRESULT (WINAPI *fn_FindFamilyName)(void *, const WCHAR *, UINT *, BOOL *);
        fn_DWriteCreateFactory pDW = (fn_DWriteCreateFactory)gpa("dwrite.dll", "DWriteCreateFactory");
        if (pDW) {
            PROBE_BEGIN("p4.gfx.dwrite.CreateFactory.bad_type");
                void *f = NULL; _ret = (uint32_t)pDW(99, &k_iid_dwrite, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwrite.CreateFactory.bad_iid");
                void *f = NULL; _ret = (uint32_t)pDW(0, &k_bogus_iid, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwrite.CreateFactory.null_out");
                _ret = (uint32_t)pDW(0, &k_iid_dwrite, NULL);
            PROBE_END();
            void *dwf = NULL;
            PROBE_BEGIN("p4.gfx.dwrite.CreateFactory.shared");
                _ret = (uint32_t)pDW(0 /* SHARED */, &k_iid_dwrite, &dwf);
            PROBE_END();
            if (dwf) {
                PROBE_BEGIN("p4.gfx.dwrite.CreateTextFormat.null_family");
                    void *tf = NULL;
                    _ret = (uint32_t)((fn_CreateTextFormat)COM_VTBL(dwf)[15])(dwf, NULL, NULL, 400, 0, 5, 12.0f, L"en-us", &tf);
                    COM_REL(tf);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.dwrite.CreateTextFormat.zero_size");
                    void *tf = NULL;
                    _ret = (uint32_t)((fn_CreateTextFormat)COM_VTBL(dwf)[15])(dwf, L"Arial", NULL, 400, 0, 5, 0.0f, L"en-us", &tf);
                    COM_REL(tf);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.dwrite.CreateTextFormat.neg_size");
                    void *tf = NULL;
                    _ret = (uint32_t)((fn_CreateTextFormat)COM_VTBL(dwf)[15])(dwf, L"Arial", NULL, 400, 0, 5, -5.0f, L"en-us", &tf);
                    COM_REL(tf);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.dwrite.CreateTextFormat.null_out");
                    _ret = (uint32_t)((fn_CreateTextFormat)COM_VTBL(dwf)[15])(dwf, L"Arial", NULL, 400, 0, 5, 12.0f, L"en-us", NULL);
                PROBE_END();
                void *coll = NULL;
                if (((fn_GetSysFontColl)COM_VTBL(dwf)[3])(dwf, &coll, FALSE) == 0 && coll) {
                    PROBE_BEGIN("p4.gfx.dwrite.FindFamilyName.missing");
                        UINT idx = 0xDEADBEEFu; BOOL ex = TRUE;
                        HRESULT hr = ((fn_FindFamilyName)COM_VTBL(coll)[5])(coll, L"__NoSuchFont999__", &idx, &ex);
                        _ret = (uint32_t)hr;
                        snprintf(_extra, sizeof _extra, "exists=%d", ex ? 1 : 0);
                    PROBE_END();
                    COM_REL(coll);
                }
                COM_REL(dwf);
            }
        }
    }

    /* 6. D3DCompiler (d3dcompiler_47.dll) */
    {
        static const GUID k_iid_refl = { 0x8d536ca1, 0x0cca, 0x4956, {0xa8,0x37,0x78,0x69,0x63,0x75,0x55,0x84} };
        typedef HRESULT (WINAPI *fn_D3DCompile)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **);
        typedef HRESULT (WINAPI *fn_D3DReflect)(const void *, SIZE_T, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_D3DDisassemble)(const void *, SIZE_T, UINT, const char *, void **);
        typedef HRESULT (WINAPI *fn_D3DStripShader)(const void *, SIZE_T, UINT, void **);
        typedef void *(WINAPI *fn_BlobPtr)(void *);
        typedef SIZE_T (WINAPI *fn_BlobSz)(void *);
        fn_D3DCompile pComp = (fn_D3DCompile)gpa("d3dcompiler_47.dll", "D3DCompile");
        fn_D3DReflect pRefl = (fn_D3DReflect)gpa("d3dcompiler_47.dll", "D3DReflect");
        fn_D3DDisassemble pDis = (fn_D3DDisassemble)gpa("d3dcompiler_47.dll", "D3DDisassemble");
        fn_D3DStripShader pStrip = (fn_D3DStripShader)gpa("d3dcompiler_47.dll", "D3DStripShader");
        if (pComp) {
            PROBE_BEGIN("p4.gfx.d3dcompiler.Compile.null_src");
                void *c = NULL, *e = NULL;
                _ret = (uint32_t)pComp(NULL, 0, NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &c, &e);
                COM_REL(c); COM_REL(e);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3dcompiler.Compile.syntax_err");
                const char *bad = "float4 main() : SV_POSITION { @@@ }";
                void *c = NULL, *e = NULL;
                _ret = (uint32_t)pComp(bad, strlen(bad), NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &c, &e);
                COM_REL(c); COM_REL(e);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.d3dcompiler.Compile.bad_target");
                const char *ok = "float4 main():SV_POSITION{return 0;}";
                void *c = NULL, *e = NULL;
                _ret = (uint32_t)pComp(ok, strlen(ok), NULL, NULL, NULL, "main", "vs_9_9", 0, 0, &c, &e);
                COM_REL(c); COM_REL(e);
            PROBE_END();
            void *code = NULL;
            PROBE_BEGIN("p4.gfx.d3dcompiler.Compile.valid_vs");
                const char *ok = "float4 main():SV_POSITION{return 0;}";
                void *e = NULL;
                _ret = (uint32_t)pComp(ok, strlen(ok), NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &code, &e);
                COM_REL(e);
            PROBE_END();
            if (code) {
                const void *volatile bc = ((fn_BlobPtr)COM_VTBL(code)[3])(code);
                volatile SIZE_T bsz = ((fn_BlobSz)COM_VTBL(code)[4])(code);
                if (pRefl) {
                    PROBE_BEGIN("p4.gfx.d3dcompiler.Reflect.valid");
                        void *r = NULL; _ret = (uint32_t)pRefl(bc, bsz, &k_iid_refl, &r); COM_REL(r);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.d3dcompiler.Reflect.bad_iid");
                        void *r = NULL; _ret = (uint32_t)pRefl(bc, bsz, &k_bogus_iid, &r); COM_REL(r);
                    PROBE_END();
                }
                if (pDis) {
                    PROBE_BEGIN("p4.gfx.d3dcompiler.Disassemble.valid");
                        void *d = NULL; _ret = (uint32_t)pDis(bc, bsz, 0, NULL, &d); COM_REL(d);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.d3dcompiler.Disassemble.null_bc");
                        void *d = NULL; _ret = (uint32_t)pDis(NULL, 0, 0, NULL, &d); COM_REL(d);
                    PROBE_END();
                }
                COM_REL(code);
            }
            if (pStrip) {
                PROBE_BEGIN("p4.gfx.d3dcompiler.StripShader.bad_bc");
                    const char junk[16] = "NOT_DXBC_BYTES!";
                    void *s = NULL; _ret = (uint32_t)pStrip(junk, sizeof junk, 0, &s); COM_REL(s);
                PROBE_END();
            }
        }
    }

    /* 7. WIC (windowscodecs.dll) */
    {
        static const GUID k_clsid_wic = { 0xcacaf262, 0x9370, 0x4615, {0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a} };
        static const GUID k_iid_wic   = { 0xec5ec8a9, 0xc395, 0x4314, {0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70} };
        static const GUID k_pf_bgra32 = { 0x6fddc324, 0x4e03, 0x4bfe, {0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f} };
        typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_CreateDecFile)(void *, LPCWSTR, const GUID *, DWORD, UINT, void **);
        typedef HRESULT (WINAPI *fn_CreateStream)(void *, void **);
        typedef HRESULT (WINAPI *fn_CreateBitmap)(void *, UINT, UINT, const GUID *, UINT, void **);
        fn_CoCreateInstance pCci = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
        if (pCci) {
            void *wic = NULL;
            PROBE_BEGIN("p4.gfx.wic.CreateFactory");
                _ret = (uint32_t)pCci(&k_clsid_wic, NULL, 1 /* CLSCTX_INPROC_SERVER */, &k_iid_wic, &wic);
            PROBE_END();
            if (wic) {
                PROBE_BEGIN("p4.gfx.wic.CreateBitmap.zero_zero");
                    void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBitmap)COM_VTBL(wic)[17])(wic, 0, 0, &k_pf_bgra32, 2 /* CacheOnLoad */, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.wic.CreateBitmap.bad_pixel_fmt");
                    void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBitmap)COM_VTBL(wic)[17])(wic, 16, 16, &k_bogus_iid, 2, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.wic.CreateDecoderFromFilename.not_found");
                    void *d = NULL;
                    _ret = (uint32_t)((fn_CreateDecFile)COM_VTBL(wic)[3])(wic, L"C:\\NoSuchImg_TT_Oracle_999.png", NULL, GENERIC_READ, 0, &d);
                    COM_REL(d);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.wic.CreateStream.null_out");
                    _ret = (uint32_t)((fn_CreateStream)COM_VTBL(wic)[14])(wic, NULL);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.wic.CreateBitmap.valid_16x16");
                    void *b = NULL;
                    _ret = (uint32_t)((fn_CreateBitmap)COM_VTBL(wic)[17])(wic, 16, 16, &k_pf_bgra32, 2, &b);
                    COM_REL(b);
                PROBE_END();
                PROBE_BEGIN("p4.gfx.wic.CreateStream.valid");
                    void *s = NULL;
                    _ret = (uint32_t)((fn_CreateStream)COM_VTBL(wic)[14])(wic, &s);
                    COM_REL(s);
                PROBE_END();
                COM_REL(wic);
            }
        }
    }

    /* 8. GDI+ (gdiplus.dll) */
    {
        typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } GP_IN_;
        typedef int (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const GP_IN_ *, void *);
        typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
        typedef int (WINAPI *fn_CreateBmpScan0)(int, int, int, int, BYTE *, void **);
        typedef int (WINAPI *fn_DisposeImg)(void *);
        typedef int (WINAPI *fn_DeleteBrush)(void *);
        typedef int (WINAPI *fn_CreateSolidFill)(DWORD, void **);
        typedef int (WINAPI *fn_CreateMatrix2)(float, float, float, float, float, float, void **);
        typedef int (WINAPI *fn_InvertMatrix)(void *);
        typedef int (WINAPI *fn_DeleteMatrix)(void *);
        fn_GdiplusStartup pUp = (fn_GdiplusStartup)gpa("gdiplus.dll", "GdiplusStartup");
        fn_GdiplusShutdown pDown = (fn_GdiplusShutdown)gpa("gdiplus.dll", "GdiplusShutdown");
        fn_CreateBmpScan0 pBmp = (fn_CreateBmpScan0)gpa("gdiplus.dll", "GdipCreateBitmapFromScan0");
        fn_DisposeImg pDisp = (fn_DisposeImg)gpa("gdiplus.dll", "GdipDisposeImage");
        fn_DeleteBrush pDelBr = (fn_DeleteBrush)gpa("gdiplus.dll", "GdipDeleteBrush");
        fn_CreateSolidFill pFill = (fn_CreateSolidFill)gpa("gdiplus.dll", "GdipCreateSolidFill");
        fn_CreateMatrix2 pMat2 = (fn_CreateMatrix2)gpa("gdiplus.dll", "GdipCreateMatrix2");
        fn_InvertMatrix pInv = (fn_InvertMatrix)gpa("gdiplus.dll", "GdipInvertMatrix");
        fn_DeleteMatrix pDelM = (fn_DeleteMatrix)gpa("gdiplus.dll", "GdipDeleteMatrix");
        if (pUp && pDown) {
            PROBE_BEGIN("p4.gfx.gdiplus.Startup.null_token");
                GP_IN_ in = { 1, NULL, FALSE, FALSE };
                _ret = (uint32_t)pUp(NULL, &in, NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.gdiplus.Startup.bad_version_99");
                ULONG_PTR tok = 0; GP_IN_ in = { 99, NULL, FALSE, FALSE };
                _ret = (uint32_t)pUp(&tok, &in, NULL);
                if (_ret == 0 && tok) pDown(tok);
            PROBE_END();
            ULONG_PTR tok = 0;
            PROBE_BEGIN("p4.gfx.gdiplus.Startup.valid_v1");
                GP_IN_ in = { 1, NULL, FALSE, FALSE };
                _ret = (uint32_t)pUp(&tok, &in, NULL);
            PROBE_END();
            if (tok) {
                if (pBmp && pDisp) {
                    PROBE_BEGIN("p4.gfx.gdiplus.CreateBitmapFromScan0.zero_zero");
                        void *b = NULL; _ret = (uint32_t)pBmp(0, 0, 0, 0x26200A /* 32bppARGB */, NULL, &b); if (b) pDisp(b);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.gdiplus.CreateBitmapFromScan0.neg_dim");
                        void *b = NULL; _ret = (uint32_t)pBmp(-10, 10, 0, 0x26200A, NULL, &b); if (b) pDisp(b);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.gdiplus.CreateBitmapFromScan0.bad_fmt");
                        void *b = NULL; _ret = (uint32_t)pBmp(10, 10, 0, 0x123456, NULL, &b); if (b) pDisp(b);
                    PROBE_END();
                }
                if (pDelBr) {
                    PROBE_BEGIN("p4.gfx.gdiplus.DeleteBrush.null");
                        _ret = (uint32_t)pDelBr(NULL);
                    PROBE_END();
                }
                if (pFill) {
                    PROBE_BEGIN("p4.gfx.gdiplus.CreateSolidFill.null_out");
                        _ret = (uint32_t)pFill(0xFF000000u, NULL);
                    PROBE_END();
                }
                if (pFill && pDelBr) {
                    PROBE_BEGIN("p4.gfx.gdiplus.CreateSolidFill.valid");
                        void *br = NULL; _ret = (uint32_t)pFill(0xFF112233u, &br); if (br) pDelBr(br);
                    PROBE_END();
                }
                if (pMat2 && pInv && pDelM) {
                    PROBE_BEGIN("p4.gfx.gdiplus.InvertMatrix.singular");
                        void *m = NULL;
                        int st = pMat2(0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, &m);
                        _ret = (st == 0 && m) ? (uint32_t)pInv(m) : (uint32_t)st;
                        if (m) pDelM(m);
                    PROBE_END();
                    PROBE_BEGIN("p4.gfx.gdiplus.InvertMatrix.identity");
                        void *m = NULL;
                        int st = pMat2(1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, &m);
                        _ret = (st == 0 && m) ? (uint32_t)pInv(m) : (uint32_t)st;
                        if (m) pDelM(m);
                    PROBE_END();
                }
                pDown(tok);
            }
        }
    }

    /* 9. DWM, OpenGL, DDraw, DXCore, DComp */
    {
        typedef HRESULT (WINAPI *fn_DwmIsComp)(BOOL *);
        typedef HRESULT (WINAPI *fn_DwmGetAttr)(HWND, DWORD, PVOID, DWORD);
        typedef HRESULT (WINAPI *fn_DwmSetAttr)(HWND, DWORD, LPCVOID, DWORD);
        typedef HRESULT (WINAPI *fn_DwmExtend)(HWND, const void *);
        fn_DwmIsComp pDwmC = (fn_DwmIsComp)gpa("dwmapi.dll", "DwmIsCompositionEnabled");
        fn_DwmGetAttr pDwmG = (fn_DwmGetAttr)gpa("dwmapi.dll", "DwmGetWindowAttribute");
        fn_DwmSetAttr pDwmS = (fn_DwmSetAttr)gpa("dwmapi.dll", "DwmSetWindowAttribute");
        fn_DwmExtend pDwmE = (fn_DwmExtend)gpa("dwmapi.dll", "DwmExtendFrameIntoClientArea");
        if (pDwmC) {
            PROBE_BEGIN("p4.gfx.dwm.IsCompositionEnabled.null");
                _ret = (uint32_t)pDwmC(NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwm.IsCompositionEnabled.valid");
                BOOL en = FALSE;
                HRESULT hr = pDwmC(&en);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof _extra, "en=%d", en ? 1 : 0);
            PROBE_END();
        }
        if (pDwmG) {
            PROBE_BEGIN("p4.gfx.dwm.GetWindowAttribute.null_hwnd");
                DWORD v = 0; _ret = (uint32_t)pDwmG(NULL, 1, &v, sizeof v);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwm.GetWindowAttribute.bogus_hwnd");
                DWORD v = 0; _ret = (uint32_t)pDwmG((HWND)g_bogus_h, 1, &v, sizeof v);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwm.GetWindowAttribute.bad_attr");
                DWORD v = 0; _ret = (uint32_t)pDwmG(GetDesktopWindow(), 9999, &v, sizeof v);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwm.GetWindowAttribute.small_cb");
                BYTE v = 0; _ret = (uint32_t)pDwmG(GetDesktopWindow(), 1, &v, 1);
            PROBE_END();
        }
        if (pDwmS) {
            PROBE_BEGIN("p4.gfx.dwm.SetWindowAttribute.bogus_hwnd");
                DWORD v = 1; _ret = (uint32_t)pDwmS((HWND)g_bogus_h, 2, &v, sizeof v);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwm.SetWindowAttribute.bad_attr");
                DWORD v = 1; _ret = (uint32_t)pDwmS(GetDesktopWindow(), 9999, &v, sizeof v);
            PROBE_END();
        }
        if (pDwmE) {
            PROBE_BEGIN("p4.gfx.dwm.ExtendFrame.bogus_hwnd");
                int m[4] = {0,0,0,0}; _ret = (uint32_t)pDwmE((HWND)g_bogus_h, m);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dwm.ExtendFrame.null_margins");
                _ret = (uint32_t)pDwmE(GetDesktopWindow(), NULL);
            PROBE_END();
        }

        /* OpenGL (opengl32.dll) */
        typedef HGLRC (WINAPI *fn_wglCreateContext)(HDC);
        typedef BOOL (WINAPI *fn_wglDeleteContext)(HGLRC);
        typedef BOOL (WINAPI *fn_wglMakeCurrent)(HDC, HGLRC);
        typedef PROC (WINAPI *fn_wglGetProcAddress)(LPCSTR);
        typedef BOOL (WINAPI *fn_wglShareLists)(HGLRC, HGLRC);
        fn_wglCreateContext pWglC = (fn_wglCreateContext)gpa("opengl32.dll", "wglCreateContext");
        fn_wglDeleteContext pWglD = (fn_wglDeleteContext)gpa("opengl32.dll", "wglDeleteContext");
        fn_wglMakeCurrent pWglM = (fn_wglMakeCurrent)gpa("opengl32.dll", "wglMakeCurrent");
        fn_wglGetProcAddress pWglP = (fn_wglGetProcAddress)gpa("opengl32.dll", "wglGetProcAddress");
        fn_wglShareLists pWglS = (fn_wglShareLists)gpa("opengl32.dll", "wglShareLists");
        if (pWglC) {
            PROBE_BEGIN("p4.gfx.wgl.CreateContext.null");
                HGLRC r = pWglC(NULL); _ret = r != NULL ? 1u : 0u; if (r && pWglD) pWglD(r);
            PROBE_END();
        }
        if (pWglD) {
            PROBE_BEGIN("p4.gfx.wgl.DeleteContext.null");
                _ret = (uint32_t)pWglD(NULL);
            PROBE_END();
        }
        if (pWglM) {
            PROBE_BEGIN("p4.gfx.wgl.MakeCurrent.null_bogus");
                _ret = (uint32_t)pWglM(NULL, (HGLRC)g_bogus_h);
            PROBE_END();
        }
        if (pWglP) {
            PROBE_BEGIN("p4.gfx.wgl.GetProcAddress.null");
                _ret = pWglP(NULL) != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p4.gfx.wgl.GetProcAddress.empty");
                _ret = pWglP("") != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p4.gfx.wgl.GetProcAddress.unknown");
                _ret = pWglP("__no_such_gl_fn__") != NULL ? 1u : 0u;
            PROBE_END();
        }
        if (pWglS) {
            PROBE_BEGIN("p4.gfx.wgl.ShareLists.null_null");
                _ret = (uint32_t)pWglS(NULL, NULL);
            PROBE_END();
        }

        /* DDraw, DXCore, DComp */
        static const GUID k_iid_dd7    = { 0x15e65ec0, 0x3b9c, 0x11d2, {0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b} };
        static const GUID k_iid_dxcore = { 0x78ee5945, 0xc36e, 0x4b13, {0xa6,0x69,0x00,0x5d,0xd1,0x1c,0x0f,0x06} };
        static const GUID k_iid_dcomp  = { 0xc37ea93a, 0xe7aa, 0x450d, {0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3} };
        typedef HRESULT (WINAPI *fn_DirectDrawCreate)(GUID *, void **, void *);
        typedef HRESULT (WINAPI *fn_DirectDrawCreateEx)(GUID *, void **, const GUID *, void *);
        typedef HRESULT (WINAPI *fn_DXCoreCreate)(const GUID *, void **);
        typedef HRESULT (WINAPI *fn_DCompCreate)(void *, const GUID *, void **);
        fn_DirectDrawCreate pDD = (fn_DirectDrawCreate)gpa("ddraw.dll", "DirectDrawCreate");
        fn_DirectDrawCreateEx pDDEx = (fn_DirectDrawCreateEx)gpa("ddraw.dll", "DirectDrawCreateEx");
        fn_DXCoreCreate pDXC = (fn_DXCoreCreate)gpa("dxcore.dll", "DXCoreCreateAdapterFactory");
        fn_DCompCreate pDComp = (fn_DCompCreate)gpa("dcomp.dll", "DCompositionCreateDevice");
        if (pDD) {
            PROBE_BEGIN("p4.gfx.ddraw.Create.null_out");
                _ret = (uint32_t)pDD(NULL, NULL, NULL);
            PROBE_END();
        }
        if (pDDEx) {
            PROBE_BEGIN("p4.gfx.ddraw.CreateEx.bad_iid");
                void *d = NULL; _ret = (uint32_t)pDDEx(NULL, &d, &k_bogus_iid, NULL); COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.ddraw.CreateEx.null_out");
                _ret = (uint32_t)pDDEx(NULL, NULL, &k_iid_dd7, NULL);
            PROBE_END();
        }
        if (pDXC) {
            PROBE_BEGIN("p4.gfx.dxcore.CreateAdapterFactory.bad_iid");
                void *f = NULL; _ret = (uint32_t)pDXC(&k_bogus_iid, &f); COM_REL(f);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dxcore.CreateAdapterFactory.null_out");
                _ret = (uint32_t)pDXC(&k_iid_dxcore, NULL);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dxcore.CreateAdapterFactory.valid");
                void *f = NULL; _ret = (uint32_t)pDXC(&k_iid_dxcore, &f); COM_REL(f);
            PROBE_END();
        }
        if (pDComp) {
            PROBE_BEGIN("p4.gfx.dcomp.CreateDevice.bad_iid");
                void *d = NULL; _ret = (uint32_t)pDComp(NULL, &k_bogus_iid, &d); COM_REL(d);
            PROBE_END();
            PROBE_BEGIN("p4.gfx.dcomp.CreateDevice.null_out");
                _ret = (uint32_t)pDComp(NULL, &k_iid_dcomp, NULL);
            PROBE_END();
        }
    }
    #undef COM_REL
    #undef COM_VTBL
}

/* =========================================================================
 * Pass 5: Media/Audio/Input, Crypto/Security/SSPI, Net/HTTP/URL/RPC,
 *         Shell/Shlwapi/OleAut32/Version/ComCtl32 (220 probes, p5.*)
 * ========================================================================= */
#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} P5_WAVEFORMATEX;
typedef struct {
    UINT wType;
    union {
        DWORD ms;
        DWORD sample;
        DWORD cb;
        DWORD ticks;
        BYTE  pad[8];
    } u;
} P5_MMTIME;
#pragma pack(pop)

static void probe_pass5_media_sec_net_shell(void)
{
    #define P5_VTBL(p) (*(void ** const *)(p))
    #define P5_REL(p)  do { if (p) { ((ULONG (WINAPI *)(void *))P5_VTBL(p)[2])(p); (p) = NULL; } } while (0)

    static const GUID k_bogus_guid = { 0xdeadbeef, 0x1234, 0x5678, {0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44} };
    static const GUID k_mf_key1    = { 0x11223344, 0x5566, 0x7788, {0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01} };
    static const GUID k_iid_di8w   = { 0xbf798031, 0x483a, 0x4da2, {0xaa,0x99,0x5d,0x64,0xed,0x36,0x97,0x00} };
    static const GUID k_iid_ei     = { 0x1cf2b120, 0x547d, 0x101b, {0x8e,0x65,0x08,0x00,0x2b,0x2b,0xd1,0x19} };

    typedef void (WINAPI *fn_CoTaskMemFree)(void *);
    typedef void (WINAPI *fn_SysFreeString)(WCHAR *);
    fn_CoTaskMemFree pCoFree = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");
    fn_SysFreeString pSysFree = (fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");

    /* ---------------------------------------------------------------------
     * 1. Audio / Multimedia / Input: winmm, dsound, mfplat, xinput1_4, dinput8
     * --------------------------------------------------------------------- */
    {
        /* winmm.dll */
        typedef UINT   (WINAPI *fn_waveOutOpen)(void **, UINT, const P5_WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
        typedef UINT   (WINAPI *fn_waveOutClose)(void *);
        typedef UINT   (WINAPI *fn_waveOutReset)(void *);
        typedef UINT   (WINAPI *fn_waveOutGetPosition)(void *, P5_MMTIME *, UINT);
        typedef UINT   (WINAPI *fn_midiOutOpen)(void **, UINT, DWORD_PTR, DWORD_PTR, DWORD);
        typedef UINT   (WINAPI *fn_timeBeginPeriod)(UINT);
        typedef UINT   (WINAPI *fn_timeEndPeriod)(UINT);
        typedef void * (WINAPI *fn_mmioOpenW)(LPWSTR, void *, DWORD);
        typedef DWORD  (WINAPI *fn_mciSendStringW)(LPCWSTR, LPWSTR, UINT, HWND);

        fn_waveOutOpen        pWoOpen  = (fn_waveOutOpen)gpa("winmm.dll", "waveOutOpen");
        fn_waveOutClose       pWoClose = (fn_waveOutClose)gpa("winmm.dll", "waveOutClose");
        fn_waveOutReset       pWoReset = (fn_waveOutReset)gpa("winmm.dll", "waveOutReset");
        fn_waveOutGetPosition pWoPos   = (fn_waveOutGetPosition)gpa("winmm.dll", "waveOutGetPosition");
        fn_midiOutOpen        pMoOpen  = (fn_midiOutOpen)gpa("winmm.dll", "midiOutOpen");
        fn_timeBeginPeriod    pTimeBeg = (fn_timeBeginPeriod)gpa("winmm.dll", "timeBeginPeriod");
        fn_timeEndPeriod      pTimeEnd = (fn_timeEndPeriod)gpa("winmm.dll", "timeEndPeriod");
        fn_mmioOpenW          pMmioOp  = (fn_mmioOpenW)gpa("winmm.dll", "mmioOpenW");
        fn_mciSendStringW     pMciSend = (fn_mciSendStringW)gpa("winmm.dll", "mciSendStringW");

        if (pWoOpen) {
            P5_WAVEFORMATEX ok_wfx = { 1, 2, 44100, 176400, 4, 16, 0 };
            P5_WAVEFORMATEX bad_wfx = { 1, 0, 0, 0, 0, 0, 0 };
            PROBE_BEGIN("p5.media.winmm.waveOutOpen.null_out");
                _ret = pWoOpen(NULL, 0xFFFFFFFFu, &ok_wfx, 0, 0, 0);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutOpen.null_wfx");
                void *h = NULL; _ret = pWoOpen(&h, 0xFFFFFFFFu, NULL, 0, 0, 0);
                if (h && pWoClose) pWoClose(h);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutOpen.bad_dev_999");
                void *h = NULL; _ret = pWoOpen(&h, 999u, &ok_wfx, 0, 0, 0);
                if (h && pWoClose) pWoClose(h);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutOpen.null_out_bad_dev");
                _ret = pWoOpen(NULL, 999u, &ok_wfx, 0, 0, 0);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutOpen.bad_format");
                void *h = NULL; _ret = pWoOpen(&h, 0xFFFFFFFFu, &bad_wfx, 0, 0, 0);
                if (h && pWoClose) pWoClose(h);
            PROBE_END();
        }
        if (pWoClose) {
            PROBE_BEGIN("p5.media.winmm.waveOutClose.null");
                _ret = pWoClose(NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutClose.bogus");
                _ret = pWoClose((void *)g_bogus_h);
            PROBE_END();
        }
        if (pWoReset) {
            PROBE_BEGIN("p5.media.winmm.waveOutReset.null");
                _ret = pWoReset(NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutReset.bogus");
                _ret = pWoReset((void *)g_bogus_h);
            PROBE_END();
        }
        if (pWoPos) {
            P5_MMTIME mmt; memset(&mmt, 0, sizeof mmt); mmt.wType = 1;
            PROBE_BEGIN("p5.media.winmm.waveOutGetPosition.null_h");
                _ret = pWoPos(NULL, &mmt, (UINT)sizeof mmt);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutGetPosition.bogus_h");
                _ret = pWoPos((void *)g_bogus_h, &mmt, (UINT)sizeof mmt);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.waveOutGetPosition.null_mmt");
                _ret = pWoPos(NULL, NULL, 0);
            PROBE_END();
        }
        if (pMoOpen) {
            PROBE_BEGIN("p5.media.winmm.midiOutOpen.bad_dev_999");
                void *h = NULL; _ret = pMoOpen(&h, 999u, 0, 0, 0);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.midiOutOpen.null_out");
                _ret = pMoOpen(NULL, 999u, 0, 0, 0);
            PROBE_END();
        }
        if (pTimeBeg && pTimeEnd) {
            PROBE_BEGIN("p5.media.winmm.timeBeginPeriod.0");
                _ret = pTimeBeg(0);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.timeEndPeriod.0");
                _ret = pTimeEnd(0);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.timeBeginPeriod.1");
                _ret = pTimeBeg(1);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.timeEndPeriod.1");
                _ret = pTimeEnd(1);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.timeBeginPeriod.9999");
                _ret = pTimeBeg(9999);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.timeEndPeriod.9999");
                _ret = pTimeEnd(9999);
            PROBE_END();
        }
        if (pMmioOp) {
            WCHAR nf[] = L"C:\\__nonexistent_tt_mmio_999__.wav";
            PROBE_BEGIN("p5.media.winmm.mmioOpenW.not_found");
                void *h = pMmioOp(nf, NULL, 0); _ret = h != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.mmioOpenW.null");
                void *h = pMmioOp(NULL, NULL, 0); _ret = h != NULL ? 1u : 0u;
            PROBE_END();
        }
        if (pMciSend) {
            PROBE_BEGIN("p5.media.winmm.mciSendStringW.invalid_cmd");
                _ret = pMciSend(L"__invalid_mci_cmd_tt__", NULL, 0, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.winmm.mciSendStringW.empty");
                _ret = pMciSend(L"", NULL, 0, NULL);
            PROBE_END();
        }

        /* dsound.dll */
        typedef HRESULT (WINAPI *fn_DSCreate)(const GUID *, void **, void *);
        fn_DSCreate pDsC  = (fn_DSCreate)gpa("dsound.dll", "DirectSoundCreate");
        fn_DSCreate pDsC8 = (fn_DSCreate)gpa("dsound.dll", "DirectSoundCreate8");
        fn_DSCreate pDsc8 = (fn_DSCreate)gpa("dsound.dll", "DirectSoundCaptureCreate8");
        if (pDsC) {
            PROBE_BEGIN("p5.media.dsound.Create.null_out");
                _ret = (uint32_t)pDsC(NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.dsound.Create.bogus_guid");
                void *d = NULL; _ret = (uint32_t)pDsC(&k_bogus_guid, &d, NULL); P5_REL(d);
            PROBE_END();
        }
        if (pDsC8) {
            PROBE_BEGIN("p5.media.dsound.Create8.null_out");
                _ret = (uint32_t)pDsC8(NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.dsound.Create8.bogus_guid");
                void *d = NULL; _ret = (uint32_t)pDsC8(&k_bogus_guid, &d, NULL); P5_REL(d);
            PROBE_END();
        }
        if (pDsc8) {
            PROBE_BEGIN("p5.media.dsound.CaptureCreate8.null_out");
                _ret = (uint32_t)pDsc8(NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.dsound.CaptureCreate8.bogus_guid");
                void *d = NULL; _ret = (uint32_t)pDsc8(&k_bogus_guid, &d, NULL); P5_REL(d);
            PROBE_END();
        }

        /* mfplat.dll */
        typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_MFShutdown)(void);
        typedef HRESULT (WINAPI *fn_MFCreateAttributes)(void **, UINT32);
        typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, void **);
        typedef HRESULT (WINAPI *fn_MFCreateSample)(void **);
        typedef HRESULT (WINAPI *fn_MFCreateMediaType)(void **);

        fn_MFStartup            pMfStart = (fn_MFStartup)gpa("mfplat.dll", "MFStartup");
        fn_MFShutdown           pMfShut  = (fn_MFShutdown)gpa("mfplat.dll", "MFShutdown");
        fn_MFCreateAttributes   pMfAttr  = (fn_MFCreateAttributes)gpa("mfplat.dll", "MFCreateAttributes");
        fn_MFCreateMemoryBuffer pMfBuf   = (fn_MFCreateMemoryBuffer)gpa("mfplat.dll", "MFCreateMemoryBuffer");
        fn_MFCreateSample       pMfSamp  = (fn_MFCreateSample)gpa("mfplat.dll", "MFCreateSample");
        fn_MFCreateMediaType    pMfMt    = (fn_MFCreateMediaType)gpa("mfplat.dll", "MFCreateMediaType");

        if (pMfStart && pMfShut) {
            volatile int mf_up = 0;
            PROBE_BEGIN("p5.media.mfplat.MFStartup.bad_version");
                _ret = (uint32_t)pMfStart(0x9999u, 0);
            PROBE_END();
            PROBE_BEGIN("p5.media.mfplat.MFStartup.valid");
                HRESULT hr = pMfStart(0x00020070u, 0);
                _ret = (uint32_t)hr;
                if (SUCCEEDED(hr)) mf_up = 1;
            PROBE_END();

            if (pMfAttr) {
                void * volatile attr = NULL;
                PROBE_BEGIN("p5.media.mfplat.CreateAttributes.null_out");
                    _ret = (uint32_t)pMfAttr(NULL, 0);
                PROBE_END();
                PROBE_BEGIN("p5.media.mfplat.CreateAttributes.valid");
                    void *a = NULL; HRESULT hr = pMfAttr(&a, 4);
                    _ret = (uint32_t)hr; attr = a;
                PROBE_END();
                if (attr) {
                    /* IMFAttributes vtbl: [7]=GetUINT32 [10]=GetGUID [11]=GetStringLength [19]=DeleteItem [21]=SetUINT32 [30]=GetCount */
                    typedef HRESULT (WINAPI *fn_GetU32)(void *, const GUID *, UINT32 *);
                    typedef HRESULT (WINAPI *fn_SetU32)(void *, const GUID *, UINT32);
                    typedef HRESULT (WINAPI *fn_GetStrLen)(void *, const GUID *, UINT32 *);
                    typedef HRESULT (WINAPI *fn_DelItem)(void *, const GUID *);
                    typedef HRESULT (WINAPI *fn_GetCnt)(void *, UINT32 *);
                    PROBE_BEGIN("p5.media.mfplat.Attributes.GetUINT32.missing");
                        UINT32 v = 0; _ret = (uint32_t)((fn_GetU32)P5_VTBL(attr)[7])(attr, &k_bogus_guid, &v);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.GetUINT32.null_out");
                        _ret = (uint32_t)((fn_GetU32)P5_VTBL(attr)[7])(attr, &k_bogus_guid, NULL);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.SetUINT32.valid");
                        _ret = (uint32_t)((fn_SetU32)P5_VTBL(attr)[21])(attr, &k_mf_key1, 0x12345678u);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.GetUINT32.hit");
                        UINT32 v = 0; _ret = (uint32_t)((fn_GetU32)P5_VTBL(attr)[7])(attr, &k_mf_key1, &v);
                        snprintf(_extra, sizeof _extra, "v=0x%08x", (unsigned)v);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.GetStringLength.missing");
                        UINT32 len = 0; _ret = (uint32_t)((fn_GetStrLen)P5_VTBL(attr)[11])(attr, &k_bogus_guid, &len);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.GetStringLength.wrong_type");
                        UINT32 len = 0; _ret = (uint32_t)((fn_GetStrLen)P5_VTBL(attr)[11])(attr, &k_mf_key1, &len);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.GetCount");
                        UINT32 c = 0; _ret = (uint32_t)((fn_GetCnt)P5_VTBL(attr)[30])(attr, &c);
                        snprintf(_extra, sizeof _extra, "cnt=%u", (unsigned)c);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Attributes.DeleteItem");
                        _ret = (uint32_t)((fn_DelItem)P5_VTBL(attr)[19])(attr, &k_mf_key1);
                    PROBE_END();
                    void *a = attr; P5_REL(a); attr = NULL;
                }
            }

            void * volatile mbuf = NULL;
            if (pMfBuf) {
                PROBE_BEGIN("p5.media.mfplat.CreateMemoryBuffer.null_out");
                    _ret = (uint32_t)pMfBuf(64, NULL);
                PROBE_END();
                PROBE_BEGIN("p5.media.mfplat.CreateMemoryBuffer.valid");
                    void *b = NULL; HRESULT hr = pMfBuf(64, &b);
                    _ret = (uint32_t)hr; mbuf = b;
                PROBE_END();
                if (mbuf) {
                    /* IMFMediaBuffer vtbl: [3]=Lock [4]=Unlock [5]=GetCurrentLength [6]=SetCurrentLength [7]=GetMaxLength */
                    typedef HRESULT (WINAPI *fn_Lock)(void *, BYTE **, DWORD *, DWORD *);
                    typedef HRESULT (WINAPI *fn_Unlock)(void *);
                    typedef HRESULT (WINAPI *fn_GetLen)(void *, DWORD *);
                    typedef HRESULT (WINAPI *fn_SetLen)(void *, DWORD);
                    PROBE_BEGIN("p5.media.mfplat.MemBuf.GetMaxLength");
                        DWORD ml = 0; _ret = (uint32_t)((fn_GetLen)P5_VTBL(mbuf)[7])(mbuf, &ml);
                        snprintf(_extra, sizeof _extra, "max=%lu", (unsigned long)ml);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.MemBuf.SetCurrentLength.overflow");
                        _ret = (uint32_t)((fn_SetLen)P5_VTBL(mbuf)[6])(mbuf, 65u);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.MemBuf.SetCurrentLength.valid");
                        _ret = (uint32_t)((fn_SetLen)P5_VTBL(mbuf)[6])(mbuf, 16u);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.MemBuf.Lock.null_ptr");
                        DWORD ml = 0, cl = 0; _ret = (uint32_t)((fn_Lock)P5_VTBL(mbuf)[3])(mbuf, NULL, &ml, &cl);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.MemBuf.Lock.valid");
                        BYTE *p = NULL; DWORD ml = 0, cl = 0;
                        _ret = (uint32_t)((fn_Lock)P5_VTBL(mbuf)[3])(mbuf, &p, &ml, &cl);
                        snprintf(_extra, sizeof _extra, "nonnull=%d max=%lu cur=%lu", p != NULL ? 1 : 0, (unsigned long)ml, (unsigned long)cl);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.MemBuf.Unlock");
                        _ret = (uint32_t)((fn_Unlock)P5_VTBL(mbuf)[4])(mbuf);
                    PROBE_END();
                }
            }

            if (pMfSamp) {
                void * volatile samp = NULL;
                PROBE_BEGIN("p5.media.mfplat.CreateSample.null_out");
                    _ret = (uint32_t)pMfSamp(NULL);
                PROBE_END();
                PROBE_BEGIN("p5.media.mfplat.CreateSample.valid");
                    void *s = NULL; HRESULT hr = pMfSamp(&s);
                    _ret = (uint32_t)hr; samp = s;
                PROBE_END();
                if (samp) {
                    /* IMFSample vtbl: [35]=GetSampleTime [39]=GetBufferCount [40]=GetBufferByIndex [42]=AddBuffer [45]=GetTotalLength */
                    typedef HRESULT (WINAPI *fn_GetTime)(void *, LONGLONG *);
                    typedef HRESULT (WINAPI *fn_GetBCnt)(void *, DWORD *);
                    typedef HRESULT (WINAPI *fn_GetBufIdx)(void *, DWORD, void **);
                    typedef HRESULT (WINAPI *fn_AddBuf)(void *, void *);
                    typedef HRESULT (WINAPI *fn_GetTot)(void *, DWORD *);
                    PROBE_BEGIN("p5.media.mfplat.Sample.GetSampleTime.unset");
                        LONGLONG t = 0; _ret = (uint32_t)((fn_GetTime)P5_VTBL(samp)[35])(samp, &t);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.Sample.GetBufferByIndex.empty");
                        void *b = NULL; _ret = (uint32_t)((fn_GetBufIdx)P5_VTBL(samp)[40])(samp, 0, &b); P5_REL(b);
                    PROBE_END();
                    if (mbuf) {
                        PROBE_BEGIN("p5.media.mfplat.Sample.AddBuffer.valid");
                            _ret = (uint32_t)((fn_AddBuf)P5_VTBL(samp)[42])(samp, mbuf);
                        PROBE_END();
                        PROBE_BEGIN("p5.media.mfplat.Sample.GetBufferCount");
                            DWORD c = 0; _ret = (uint32_t)((fn_GetBCnt)P5_VTBL(samp)[39])(samp, &c);
                            snprintf(_extra, sizeof _extra, "cnt=%lu", (unsigned long)c);
                        PROBE_END();
                        PROBE_BEGIN("p5.media.mfplat.Sample.GetTotalLength");
                            DWORD tl = 0; _ret = (uint32_t)((fn_GetTot)P5_VTBL(samp)[45])(samp, &tl);
                            snprintf(_extra, sizeof _extra, "len=%lu", (unsigned long)tl);
                        PROBE_END();
                    }
                    void *s = samp; P5_REL(s); samp = NULL;
                }
            }
            if (mbuf) { void *b = mbuf; P5_REL(b); mbuf = NULL; }

            if (pMfMt) {
                void * volatile mt = NULL;
                PROBE_BEGIN("p5.media.mfplat.CreateMediaType.null_out");
                    _ret = (uint32_t)pMfMt(NULL);
                PROBE_END();
                PROBE_BEGIN("p5.media.mfplat.CreateMediaType.valid");
                    void *m = NULL; HRESULT hr = pMfMt(&m);
                    _ret = (uint32_t)hr; mt = m;
                PROBE_END();
                if (mt) {
                    /* IMFMediaType vtbl: [10]=GetGUID [33]=GetMajorType */
                    typedef HRESULT (WINAPI *fn_GetGuid)(void *, const GUID *, GUID *);
                    typedef HRESULT (WINAPI *fn_GetMaj)(void *, GUID *);
                    PROBE_BEGIN("p5.media.mfplat.MediaType.GetGUID.missing");
                        GUID g; memset(&g, 0, sizeof g);
                        _ret = (uint32_t)((fn_GetGuid)P5_VTBL(mt)[10])(mt, &k_bogus_guid, &g);
                    PROBE_END();
                    PROBE_BEGIN("p5.media.mfplat.MediaType.GetMajorType.unset");
                        GUID g; memset(&g, 0, sizeof g);
                        _ret = (uint32_t)((fn_GetMaj)P5_VTBL(mt)[33])(mt, &g);
                    PROBE_END();
                    void *m = mt; P5_REL(m); mt = NULL;
                }
            }

            if (mf_up) {
                PROBE_BEGIN("p5.media.mfplat.MFShutdown");
                    _ret = (uint32_t)pMfShut();
                PROBE_END();
            }
        }

        /* xinput1_4.dll */
        typedef struct {
            DWORD dwPacketNumber;
            WORD  wButtons;
            BYTE  bLeftTrigger;
            BYTE  bRightTrigger;
            SHORT sThumbLX, sThumbLY, sThumbRX, sThumbRY;
        } P5_XINPUT_STATE;
        typedef struct {
            WORD wLeftMotorSpeed;
            WORD wRightMotorSpeed;
        } P5_XINPUT_VIBRATION;
        typedef struct {
            BYTE Type;
            BYTE SubType;
            WORD Flags;
            WORD wButtons;
            BYTE bLeftTrigger, bRightTrigger;
            SHORT sThumbLX, sThumbLY, sThumbRX, sThumbRY;
            P5_XINPUT_VIBRATION Vibration;
        } P5_XINPUT_CAPABILITIES;

        typedef DWORD (WINAPI *fn_XInputGetState)(DWORD, P5_XINPUT_STATE *);
        typedef DWORD (WINAPI *fn_XInputGetCaps)(DWORD, DWORD, P5_XINPUT_CAPABILITIES *);
        typedef DWORD (WINAPI *fn_XInputSetState)(DWORD, P5_XINPUT_VIBRATION *);
        fn_XInputGetState pXiGet = (fn_XInputGetState)gpa("xinput1_4.dll", "XInputGetState");
        fn_XInputGetCaps  pXiCap = (fn_XInputGetCaps)gpa("xinput1_4.dll", "XInputGetCapabilities");
        fn_XInputSetState pXiSet = (fn_XInputSetState)gpa("xinput1_4.dll", "XInputSetState");
        if (pXiGet) {
            P5_XINPUT_STATE st; memset(&st, 0, sizeof st);
            PROBE_BEGIN("p5.media.xinput.GetState.bad_idx_4");
                _ret = pXiGet(4, &st);
            PROBE_END();
            PROBE_BEGIN("p5.media.xinput.GetState.idx_0_disconn");
                _ret = pXiGet(0, &st);
            PROBE_END();
            PROBE_BEGIN("p5.media.xinput.GetState.null_state");
                _ret = pXiGet(0, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.xinput.GetState.bad_idx_null");
                _ret = pXiGet(4, NULL);
            PROBE_END();
        }
        if (pXiCap) {
            P5_XINPUT_CAPABILITIES cap; memset(&cap, 0, sizeof cap);
            PROBE_BEGIN("p5.media.xinput.GetCapabilities.bad_idx_4");
                _ret = pXiCap(4, 0, &cap);
            PROBE_END();
            PROBE_BEGIN("p5.media.xinput.GetCapabilities.bad_flags");
                _ret = pXiCap(0, 0xFFu, &cap);
            PROBE_END();
            PROBE_BEGIN("p5.media.xinput.GetCapabilities.null_out");
                _ret = pXiCap(0, 0, NULL);
            PROBE_END();
        }
        if (pXiSet) {
            P5_XINPUT_VIBRATION vib = { 0, 0 };
            PROBE_BEGIN("p5.media.xinput.SetState.bad_idx_4");
                _ret = pXiSet(4, &vib);
            PROBE_END();
            PROBE_BEGIN("p5.media.xinput.SetState.null_vib");
                _ret = pXiSet(0, NULL);
            PROBE_END();
        }

        /* dinput8.dll */
        typedef HRESULT (WINAPI *fn_DirectInput8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
        fn_DirectInput8Create pDi8 = (fn_DirectInput8Create)gpa("dinput8.dll", "DirectInput8Create");
        if (pDi8) {
            HINSTANCE hi = GetModuleHandleA(NULL);
            PROBE_BEGIN("p5.media.dinput8.Create.null_out");
                _ret = (uint32_t)pDi8(hi, 0x0800u, &k_iid_di8w, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.media.dinput8.Create.bad_version_0");
                void *d = NULL; _ret = (uint32_t)pDi8(hi, 0u, &k_iid_di8w, &d, NULL); P5_REL(d);
            PROBE_END();
            PROBE_BEGIN("p5.media.dinput8.Create.bad_iid");
                void *d = NULL; _ret = (uint32_t)pDi8(hi, 0x0800u, &k_bogus_guid, &d, NULL); P5_REL(d);
            PROBE_END();
            PROBE_BEGIN("p5.media.dinput8.Create.null_hinst");
                void *d = NULL; _ret = (uint32_t)pDi8(NULL, 0x0800u, &k_iid_di8w, &d, NULL); P5_REL(d);
            PROBE_END();
        }
    }

    /* ---------------------------------------------------------------------
     * 2. Crypto / Security / SChannel: crypt32, bcrypt, secur32
     * --------------------------------------------------------------------- */
    {
        typedef struct { DWORD cbData; BYTE *pbData; } P5_DATA_BLOB;

        /* crypt32.dll */
        typedef void * (WINAPI *fn_CertOpenStore)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL   (WINAPI *fn_CertCloseStore)(void *, DWORD);
        typedef void * (WINAPI *fn_CertCreateCertCtx)(DWORD, const BYTE *, DWORD);
        typedef BOOL   (WINAPI *fn_CertFreeCertCtx)(const void *);
        typedef void * (WINAPI *fn_CertFindCert)(void *, DWORD, DWORD, DWORD, const void *, const void *);
        typedef BOOL   (WINAPI *fn_CryptProtectData)(P5_DATA_BLOB *, LPCWSTR, P5_DATA_BLOB *, void *, void *, DWORD, P5_DATA_BLOB *);
        typedef BOOL   (WINAPI *fn_CryptUnprotectData)(P5_DATA_BLOB *, LPWSTR *, P5_DATA_BLOB *, void *, void *, DWORD, P5_DATA_BLOB *);
        typedef BOOL   (WINAPI *fn_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
        typedef BOOL   (WINAPI *fn_CryptDecodeObjectEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);

        fn_CertOpenStore        pCos  = (fn_CertOpenStore)gpa("crypt32.dll", "CertOpenStore");
        fn_CertCloseStore       pCcs  = (fn_CertCloseStore)gpa("crypt32.dll", "CertCloseStore");
        fn_CertCreateCertCtx    pCccc = (fn_CertCreateCertCtx)gpa("crypt32.dll", "CertCreateCertificateContext");
        fn_CertFreeCertCtx      pCfcc = (fn_CertFreeCertCtx)gpa("crypt32.dll", "CertFreeCertificateContext");
        fn_CertFindCert         pCfcs = (fn_CertFindCert)gpa("crypt32.dll", "CertFindCertificateInStore");
        fn_CryptProtectData     pCpd  = (fn_CryptProtectData)gpa("crypt32.dll", "CryptProtectData");
        fn_CryptUnprotectData   pCud  = (fn_CryptUnprotectData)gpa("crypt32.dll", "CryptUnprotectData");
        fn_CryptBinaryToStringW pCb2s = (fn_CryptBinaryToStringW)gpa("crypt32.dll", "CryptBinaryToStringW");
        fn_CryptDecodeObjectEx  pCdoe = (fn_CryptDecodeObjectEx)gpa("crypt32.dll", "CryptDecodeObjectEx");

        static const BYTE k_garbage[8] = { 0xFF, 0xFE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };

        if (pCos) {
            PROBE_BEGIN("p5.sec.crypt32.CertOpenStore.bad_prov_999");
                void *s = pCos((LPCSTR)(uintptr_t)999, 0, 0, 0, NULL);
                _ret = s != NULL ? 1u : 0u;
                if (s && pCcs) pCcs(s, 0);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CertOpenStore.null_prov");
                void *s = pCos(NULL, 0, 0, 0, NULL);
                _ret = s != NULL ? 1u : 0u;
                if (s && pCcs) pCcs(s, 0);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CertOpenStore.memory_ok");
                void *s = pCos((LPCSTR)(uintptr_t)2 /*CERT_STORE_PROV_MEMORY*/, 0, 0, 0, NULL);
                _ret = s != NULL ? 1u : 0u;
                if (s && pCcs) pCcs(s, 0);
            PROBE_END();
        }
        if (pCccc) {
            PROBE_BEGIN("p5.sec.crypt32.CertCreateCertCtx.bad_enc_0");
                void *c = pCccc(0, k_garbage, sizeof k_garbage);
                _ret = c != NULL ? 1u : 0u;
                if (c && pCfcc) pCfcc(c);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CertCreateCertCtx.garbage_der");
                void *c = pCccc(1 /*X509_ASN_ENCODING*/, k_garbage, sizeof k_garbage);
                _ret = c != NULL ? 1u : 0u;
                if (c && pCfcc) pCfcc(c);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CertCreateCertCtx.null_empty");
                void *c = pCccc(1, NULL, 0);
                _ret = c != NULL ? 1u : 0u;
                if (c && pCfcc) pCfcc(c);
            PROBE_END();
        }
        if (pCfcs) {
            PROBE_BEGIN("p5.sec.crypt32.CertFindCertInStore.null_store");
                void *c = pCfcs(NULL, 1, 0, 0, NULL, NULL);
                _ret = c != NULL ? 1u : 0u;
                if (c && pCfcc) pCfcc(c);
            PROBE_END();
        }
        if (pCpd) {
            BYTE dat[4] = { 1, 2, 3, 4 };
            P5_DATA_BLOB inb = { 4, dat }, outb = { 0, NULL };
            PROBE_BEGIN("p5.sec.crypt32.CryptProtectData.null_in");
                _ret = (uint32_t)pCpd(NULL, NULL, NULL, NULL, NULL, 1 /*UI_FORBIDDEN*/, &outb);
                if (outb.pbData) { LocalFree(outb.pbData); outb.pbData = NULL; }
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CryptProtectData.null_out");
                _ret = (uint32_t)pCpd(&inb, NULL, NULL, NULL, NULL, 1, NULL);
            PROBE_END();
        }
        if (pCud) {
            BYTE gb[8] = { 0xFF, 0xFE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
            P5_DATA_BLOB inb = { 8, gb }, outb = { 0, NULL };
            PROBE_BEGIN("p5.sec.crypt32.CryptUnprotectData.null_in");
                _ret = (uint32_t)pCud(NULL, NULL, NULL, NULL, NULL, 1, &outb);
                if (outb.pbData) { LocalFree(outb.pbData); outb.pbData = NULL; }
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CryptUnprotectData.null_out");
                _ret = (uint32_t)pCud(&inb, NULL, NULL, NULL, NULL, 1, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CryptUnprotectData.garbage");
                _ret = (uint32_t)pCud(&inb, NULL, NULL, NULL, NULL, 1, &outb);
                if (outb.pbData) { LocalFree(outb.pbData); outb.pbData = NULL; }
            PROBE_END();
        }
        if (pCb2s) {
            static const BYTE bin[4] = { 0, 1, 2, 3 };
            PROBE_BEGIN("p5.sec.crypt32.CryptBinaryToStringW.bad_flags");
                WCHAR b[32]; DWORD cch = 32;
                _ret = (uint32_t)pCb2s(bin, 4, 0xFFFFu, b, &cch);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CryptBinaryToStringW.small_buf");
                WCHAR b[2]; DWORD cch = 2;
                _ret = (uint32_t)pCb2s(bin, 4, 1 /*BASE64*/, b, &cch);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CryptBinaryToStringW.base64_nocrlf");
                WCHAR b[32]; DWORD cch = 32;
                _ret = (uint32_t)pCb2s(bin, 4, 0x40000001u /*BASE64|NOCRLF*/, b, &cch);
                snprintf(_extra, sizeof _extra, "cch=%lu eq=%d", (unsigned long)cch, wcscmp(b, L"AAECAw==") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pCdoe) {
            PROBE_BEGIN("p5.sec.crypt32.CryptDecodeObjectEx.bad_struct");
                DWORD cb = 0;
                _ret = (uint32_t)pCdoe(1, (LPCSTR)(uintptr_t)9999, k_garbage, sizeof k_garbage, 0, NULL, NULL, &cb);
            PROBE_END();
            PROBE_BEGIN("p5.sec.crypt32.CryptDecodeObjectEx.garbage_der");
                DWORD cb = 0;
                _ret = (uint32_t)pCdoe(1, (LPCSTR)(uintptr_t)1 /*X509_CERT*/, k_garbage, sizeof k_garbage, 0, NULL, NULL, &cb);
            PROBE_END();
        }

        /* bcrypt.dll */
        typedef NTSTATUS (WINAPI *fn_BCryptOpenAlg)(void **, LPCWSTR, LPCWSTR, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptCloseAlg)(void *, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptCreateHash)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptHashData)(void *, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptFinishHash)(void *, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptDestroyHash)(void *);
        typedef NTSTATUS (WINAPI *fn_BCryptGenSymKey)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *fn_BCryptDestroyKey)(void *);

        fn_BCryptOpenAlg     pBcOpen  = (fn_BCryptOpenAlg)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
        fn_BCryptCloseAlg    pBcClose = (fn_BCryptCloseAlg)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
        fn_BCryptCreateHash  pBcChash = (fn_BCryptCreateHash)gpa("bcrypt.dll", "BCryptCreateHash");
        fn_BCryptHashData    pBcHdata = (fn_BCryptHashData)gpa("bcrypt.dll", "BCryptHashData");
        fn_BCryptFinishHash  pBcFhash = (fn_BCryptFinishHash)gpa("bcrypt.dll", "BCryptFinishHash");
        fn_BCryptDestroyHash pBcDhash = (fn_BCryptDestroyHash)gpa("bcrypt.dll", "BCryptDestroyHash");
        fn_BCryptGenSymKey   pBcGkey  = (fn_BCryptGenSymKey)gpa("bcrypt.dll", "BCryptGenerateSymmetricKey");
        fn_BCryptDestroyKey  pBcDkey  = (fn_BCryptDestroyKey)gpa("bcrypt.dll", "BCryptDestroyKey");

        if (pBcOpen && pBcClose) {
            PROBE_BEGIN("p5.sec.bcrypt.OpenAlg.unknown");
                void *a = NULL; _ret = (uint32_t)pBcOpen(&a, L"__NoSuchAlg__", NULL, 0);
                if (a) pBcClose(a, 0);
            PROBE_END();
            PROBE_BEGIN("p5.sec.bcrypt.OpenAlg.null_out");
                _ret = (uint32_t)pBcOpen(NULL, L"SHA256", NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p5.sec.bcrypt.CloseAlg.bogus");
                _ret = (uint32_t)pBcClose((void *)g_bogus_h, 0);
            PROBE_END();
            PROBE_BEGIN("p5.sec.bcrypt.CloseAlg.null");
                _ret = (uint32_t)pBcClose(NULL, 0);
            PROBE_END();

            void * volatile hSha = NULL;
            PROBE_BEGIN("p5.sec.bcrypt.OpenAlg.sha256");
                void *a = NULL; _ret = (uint32_t)pBcOpen(&a, L"SHA256", NULL, 0); hSha = a;
            PROBE_END();
            if (hSha && pBcChash && pBcHdata && pBcFhash && pBcDhash) {
                void * volatile hHash = NULL;
                PROBE_BEGIN("p5.sec.bcrypt.CreateHash.sha256");
                    void *h = NULL; _ret = (uint32_t)pBcChash(hSha, &h, NULL, 0, NULL, 0, 0); hHash = h;
                PROBE_END();
                if (hHash) {
                    BYTE msg[3] = { 'a', 'b', 'c' };
                    BYTE dig[32]; memset(dig, 0, sizeof dig);
                    PROBE_BEGIN("p5.sec.bcrypt.HashData.abc");
                        _ret = (uint32_t)pBcHdata(hHash, msg, 3, 0);
                    PROBE_END();
                    PROBE_BEGIN("p5.sec.bcrypt.FinishHash.wrong_len_16");
                        _ret = (uint32_t)pBcFhash(hHash, dig, 16, 0);
                    PROBE_END();
                    PROBE_BEGIN("p5.sec.bcrypt.FinishHash.exact_32");
                        _ret = (uint32_t)pBcFhash(hHash, dig, 32, 0);
                        uint32_t head = ((uint32_t)dig[0] << 24) | ((uint32_t)dig[1] << 16) |
                                        ((uint32_t)dig[2] << 8)  | (uint32_t)dig[3];
                        snprintf(_extra, sizeof _extra, "head=0x%08x", (unsigned)head);
                    PROBE_END();
                    PROBE_BEGIN("p5.sec.bcrypt.DestroyHash");
                        _ret = (uint32_t)pBcDhash(hHash);
                    PROBE_END();
                }
                pBcClose(hSha, 0);
            }

            void *hAes = NULL;
            if (pBcGkey && pBcDkey && pBcOpen(&hAes, L"AES", NULL, 0) == 0 && hAes) {
                BYTE k5[5] = { 1, 2, 3, 4, 5 };
                BYTE k16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
                PROBE_BEGIN("p5.sec.bcrypt.GenSymKey.aes_bad_len_5");
                    void *k = NULL; _ret = (uint32_t)pBcGkey(hAes, &k, NULL, 0, k5, 5, 0);
                    if (k) pBcDkey(k);
                PROBE_END();
                PROBE_BEGIN("p5.sec.bcrypt.GenSymKey.aes_ok_16");
                    void *k = NULL; _ret = (uint32_t)pBcGkey(hAes, &k, NULL, 0, k16, 16, 0);
                    if (k) pBcDkey(k);
                PROBE_END();
                pBcClose(hAes, 0);
            }
        }

        /* secur32.dll */
        typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } P5_SEC_HANDLE;
        typedef LONG (WINAPI *fn_AcqCredW)(LPWSTR, LPWSTR, ULONG, void *, void *, void *, void *, P5_SEC_HANDLE *, LARGE_INTEGER *);
        typedef LONG (WINAPI *fn_QueryPkgW)(LPWSTR, void **);
        typedef LONG (WINAPI *fn_FreeCtxBuf)(void *);
        fn_AcqCredW   pAcqCred = (fn_AcqCredW)gpa("secur32.dll", "AcquireCredentialsHandleW");
        fn_QueryPkgW  pQryPkg  = (fn_QueryPkgW)gpa("secur32.dll", "QuerySecurityPackageInfoW");
        fn_FreeCtxBuf pFreeCtx = (fn_FreeCtxBuf)gpa("secur32.dll", "FreeContextBuffer");
        if (pAcqCred) {
            WCHAR badpkg[] = L"__NoSuchPkg__";
            P5_SEC_HANDLE cred = { 0, 0 }; LARGE_INTEGER exp; exp.QuadPart = 0;
            PROBE_BEGIN("p5.sec.secur32.AcqCredW.unknown_pkg");
                _ret = (uint32_t)pAcqCred(NULL, badpkg, 3 /*SECPKG_CRED_BOTH*/, NULL, NULL, NULL, NULL, &cred, &exp);
            PROBE_END();
            PROBE_BEGIN("p5.sec.secur32.AcqCredW.null_pkg");
                _ret = (uint32_t)pAcqCred(NULL, NULL, 3, NULL, NULL, NULL, NULL, &cred, &exp);
            PROBE_END();
        }
        if (pQryPkg) {
            WCHAR badpkg[] = L"__NoSuchPkg__";
            WCHAR neg[] = L"Negotiate";
            PROBE_BEGIN("p5.sec.secur32.QueryPkgInfoW.unknown");
                void *pi = NULL; _ret = (uint32_t)pQryPkg(badpkg, &pi);
                if (pi && pFreeCtx) pFreeCtx(pi);
            PROBE_END();
            PROBE_BEGIN("p5.sec.secur32.QueryPkgInfoW.null");
                void *pi = NULL; _ret = (uint32_t)pQryPkg(NULL, &pi);
                if (pi && pFreeCtx) pFreeCtx(pi);
            PROBE_END();
            void * volatile neg_info = NULL;
            PROBE_BEGIN("p5.sec.secur32.QueryPkgInfoW.negotiate");
                void *pi = NULL; _ret = (uint32_t)pQryPkg(neg, &pi); neg_info = pi;
                snprintf(_extra, sizeof _extra, "nonnull=%d", pi != NULL ? 1 : 0);
            PROBE_END();
            if (neg_info && pFreeCtx) {
                PROBE_BEGIN("p5.sec.secur32.FreeContextBuffer.valid");
                    _ret = (uint32_t)pFreeCtx(neg_info);
                PROBE_END();
            }
        }
        if (pFreeCtx) {
            PROBE_BEGIN("p5.sec.secur32.FreeContextBuffer.null");
                _ret = (uint32_t)pFreeCtx(NULL);
            PROBE_END();
        }
    }

    /* ---------------------------------------------------------------------
     * 3. Networking / HTTP / URL / RPC: wininet, winhttp, urlmon, rpcrt4
     * --------------------------------------------------------------------- */
    {
        typedef struct {
            DWORD  dwStructSize;
            LPWSTR lpszScheme;
            DWORD  dwSchemeLength;
            int    nScheme;
            LPWSTR lpszHostName;
            DWORD  dwHostNameLength;
            WORD   nPort;
            LPWSTR lpszUserName;
            DWORD  dwUserNameLength;
            LPWSTR lpszPassword;
            DWORD  dwPasswordLength;
            LPWSTR lpszUrlPath;
            DWORD  dwUrlPathLength;
            LPWSTR lpszExtraInfo;
            DWORD  dwExtraInfoLength;
        } P5_URL_COMPONENTSW;

        /* wininet.dll */
        typedef BOOL   (WINAPI *fn_InternetCrackUrlW)(LPCWSTR, DWORD, DWORD, P5_URL_COMPONENTSW *);
        typedef BOOL   (WINAPI *fn_InternetCanonUrlW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        typedef void * (WINAPI *fn_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void * (WINAPI *fn_InternetConnectW)(void *, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
        typedef BOOL   (WINAPI *fn_InternetCloseH)(void *);

        fn_InternetCrackUrlW pInCrack = (fn_InternetCrackUrlW)gpa("wininet.dll", "InternetCrackUrlW");
        fn_InternetCanonUrlW pInCanon = (fn_InternetCanonUrlW)gpa("wininet.dll", "InternetCanonicalizeUrlW");
        fn_InternetOpenW     pInOpen  = (fn_InternetOpenW)gpa("wininet.dll", "InternetOpenW");
        fn_InternetConnectW  pInConn  = (fn_InternetConnectW)gpa("wininet.dll", "InternetConnectW");
        fn_InternetCloseH    pInClose = (fn_InternetCloseH)gpa("wininet.dll", "InternetCloseHandle");

        if (pInCrack) {
            PROBE_BEGIN("p5.net.wininet.CrackUrlW.bad_url");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.dwHostNameLength = 1; uc.dwUrlPathLength = 1;
                _ret = (uint32_t)pInCrack(L"not_a_url", 0, 0, &uc);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CrackUrlW.empty");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.dwHostNameLength = 1;
                _ret = (uint32_t)pInCrack(L"", 0, 0, &uc);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CrackUrlW.small_buf");
                WCHAR host[2]; P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.lpszHostName = host; uc.dwHostNameLength = 2;
                _ret = (uint32_t)pInCrack(L"https://example.com:8443/a/b?q=1", 0, 0, &uc);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CrackUrlW.bad_size");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = 4;
                _ret = (uint32_t)pInCrack(L"https://example.com/", 0, 0, &uc);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CrackUrlW.valid");
                WCHAR host[64] = {0}, path[64] = {0};
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.lpszHostName = host; uc.dwHostNameLength = 64;
                uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 64;
                _ret = (uint32_t)pInCrack(L"https://example.com:8443/a/b?q=1", 0, 0, &uc);
                snprintf(_extra, sizeof _extra, "scheme=%d port=%u host_ok=%d", uc.nScheme, (unsigned)uc.nPort, wcscmp(host, L"example.com") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pInCanon) {
            PROBE_BEGIN("p5.net.wininet.CanonUrlW.small_buf");
                WCHAR b[4]; DWORD cch = 4;
                _ret = (uint32_t)pInCanon(L"http://example.com/a b", b, &cch, 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CanonUrlW.bad_flags");
                WCHAR b[128]; DWORD cch = 128;
                _ret = (uint32_t)pInCanon(L"http://example.com/a", b, &cch, 0xFFFF0000u);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CanonUrlW.valid");
                WCHAR b[128] = {0}; DWORD cch = 128;
                _ret = (uint32_t)pInCanon(L"http://example.com/a b", b, &cch, 0);
                snprintf(_extra, sizeof _extra, "len=%lu", (unsigned long)cch);
            PROBE_END();
        }
        if (pInOpen && pInConn && pInClose) {
            void * volatile hi = NULL;
            PROBE_BEGIN("p5.net.wininet.OpenW.direct");
                void *h = pInOpen(L"tt-oracle", 1 /*INTERNET_OPEN_TYPE_DIRECT*/, NULL, NULL, 0);
                hi = h; _ret = h != NULL ? 1u : 0u;
            PROBE_END();
            if (hi) {
                PROBE_BEGIN("p5.net.wininet.ConnectW.empty_server");
                    void *c = pInConn(hi, L"", 80, NULL, NULL, 3 /*HTTP*/, 0, 0);
                    _ret = c != NULL ? 1u : 0u;
                    if (c) pInClose(c);
                PROBE_END();
                PROBE_BEGIN("p5.net.wininet.ConnectW.bad_service");
                    void *c = pInConn(hi, L"example.com", 80, NULL, NULL, 99u, 0, 0);
                    _ret = c != NULL ? 1u : 0u;
                    if (c) pInClose(c);
                PROBE_END();
                PROBE_BEGIN("p5.net.wininet.CloseHandle.valid");
                    _ret = (uint32_t)pInClose(hi);
                PROBE_END();
            }
            PROBE_BEGIN("p5.net.wininet.ConnectW.null_hinet");
                void *c = pInConn(NULL, L"example.com", 80, NULL, NULL, 3, 0, 0);
                _ret = c != NULL ? 1u : 0u;
                if (c) pInClose(c);
            PROBE_END();
            PROBE_BEGIN("p5.net.wininet.CloseHandle.bogus");
                _ret = (uint32_t)pInClose((void *)g_bogus_h);
            PROBE_END();
        }

        /* winhttp.dll */
        typedef BOOL (WINAPI *fn_WinHttpCrackUrl)(LPCWSTR, DWORD, DWORD, P5_URL_COMPONENTSW *);
        typedef BOOL (WINAPI *fn_WinHttpCreateUrl)(P5_URL_COMPONENTSW *, DWORD, LPWSTR, DWORD *);
        typedef BOOL (WINAPI *fn_WinHttpQueryOpt)(void *, DWORD, void *, DWORD *);
        typedef BOOL (WINAPI *fn_WinHttpSetOpt)(void *, DWORD, void *, DWORD);
        typedef BOOL (WINAPI *fn_WinHttpAddHdrs)(void *, LPCWSTR, DWORD, DWORD);

        fn_WinHttpCrackUrl pWhCrack = (fn_WinHttpCrackUrl)gpa("winhttp.dll", "WinHttpCrackUrl");
        fn_WinHttpCreateUrl pWhCrt  = (fn_WinHttpCreateUrl)gpa("winhttp.dll", "WinHttpCreateUrl");
        fn_WinHttpQueryOpt pWhQopt  = (fn_WinHttpQueryOpt)gpa("winhttp.dll", "WinHttpQueryOption");
        fn_WinHttpSetOpt   pWhSopt  = (fn_WinHttpSetOpt)gpa("winhttp.dll", "WinHttpSetOption");
        fn_WinHttpAddHdrs  pWhHdrs  = (fn_WinHttpAddHdrs)gpa("winhttp.dll", "WinHttpAddRequestHeaders");

        if (pWhCrack) {
            PROBE_BEGIN("p5.net.winhttp.CrackUrl.valid");
                WCHAR host[64] = {0};
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.lpszHostName = host; uc.dwHostNameLength = 64;
                _ret = (uint32_t)pWhCrack(L"https://example.com:8443/p?q=1", 0, 0, &uc);
                snprintf(_extra, sizeof _extra, "scheme=%d port=%u host_ok=%d", uc.nScheme, (unsigned)uc.nPort, wcscmp(host, L"example.com") == 0 ? 1 : 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.winhttp.CrackUrl.bad_scheme");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.dwHostNameLength = (DWORD)-1;
                _ret = (uint32_t)pWhCrack(L"bogus://example.com/", 0, 0, &uc);
            PROBE_END();
            PROBE_BEGIN("p5.net.winhttp.CrackUrl.empty");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                uc.dwHostNameLength = (DWORD)-1;
                _ret = (uint32_t)pWhCrack(L"", 0, 0, &uc);
            PROBE_END();
            PROBE_BEGIN("p5.net.winhttp.CrackUrl.bad_size");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = 4;
                _ret = (uint32_t)pWhCrack(L"https://example.com/", 0, 0, &uc);
            PROBE_END();
        }
        if (pWhCrt) {
            PROBE_BEGIN("p5.net.winhttp.CreateUrl.bad_size");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = 4;
                WCHAR b[64]; DWORD cch = 64;
                _ret = (uint32_t)pWhCrt(&uc, 0, b, &cch);
            PROBE_END();
            PROBE_BEGIN("p5.net.winhttp.CreateUrl.empty_struct");
                P5_URL_COMPONENTSW uc; memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc;
                WCHAR b[64]; DWORD cch = 64;
                _ret = (uint32_t)pWhCrt(&uc, 0, b, &cch);
            PROBE_END();
        }
        if (pWhQopt) {
            PROBE_BEGIN("p5.net.winhttp.QueryOption.bogus");
                DWORD v = 0, cb = sizeof v;
                _ret = (uint32_t)pWhQopt((void *)g_bogus_h, 31 /*SECURITY_FLAGS*/, &v, &cb);
            PROBE_END();
        }
        if (pWhSopt) {
            PROBE_BEGIN("p5.net.winhttp.SetOption.bogus");
                DWORD v = 0;
                _ret = (uint32_t)pWhSopt((void *)g_bogus_h, 31, &v, sizeof v);
            PROBE_END();
        }
        if (pWhHdrs) {
            PROBE_BEGIN("p5.net.winhttp.AddRequestHeaders.bogus");
                _ret = (uint32_t)pWhHdrs((void *)g_bogus_h, L"X-Test: 1\r\n", (DWORD)-1, 0x20000000u);
            PROBE_END();
        }

        /* urlmon.dll */
        typedef HRESULT (WINAPI *fn_CoInternetParseUrl)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_FindMimeFromData)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
        typedef HRESULT (WINAPI *fn_CreateUriWithFrag)(LPCWSTR, LPCWSTR, DWORD, DWORD_PTR, void **);

        fn_CoInternetParseUrl pParseUrl = (fn_CoInternetParseUrl)gpa("urlmon.dll", "CoInternetParseUrl");
        fn_FindMimeFromData   pFindMime = (fn_FindMimeFromData)gpa("urlmon.dll", "FindMimeFromData");
        fn_CreateUriWithFrag  pUriFrag  = (fn_CreateUriWithFrag)gpa("urlmon.dll", "CreateUriWithFragment");

        if (pParseUrl) {
            PROBE_BEGIN("p5.net.urlmon.ParseUrl.bad_action");
                WCHAR b[128] = {0}; DWORD cch = 0;
                _ret = (uint32_t)pParseUrl(L"http://example.com/a", 9999u, 0, b, 128, &cch, 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.ParseUrl.bad_url");
                WCHAR b[128] = {0}; DWORD cch = 0;
                _ret = (uint32_t)pParseUrl(L"not_a_url", 1 /*PARSE_CANONICALIZE*/, 0, b, 128, &cch, 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.ParseUrl.canonicalize");
                WCHAR b[128] = {0}; DWORD cch = 0;
                _ret = (uint32_t)pParseUrl(L"http://example.com/a/../b", 1, 0, b, 128, &cch, 0);
                snprintf(_extra, sizeof _extra, "cch=%lu eq=%d", (unsigned long)cch, wcscmp(b, L"http://example.com/b") == 0 ? 1 : 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.ParseUrl.schema");
                WCHAR b[64] = {0}; DWORD cch = 0;
                _ret = (uint32_t)pParseUrl(L"https://example.com/a", 13 /*PARSE_SCHEMA*/, 0, b, 64, &cch, 0);
                snprintf(_extra, sizeof _extra, "cch=%lu eq=%d", (unsigned long)cch, wcscmp(b, L"https") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pFindMime) {
            char k_html[] = "<html><body>hello</body></html>";
            char k_txt[]  = "hello plain text world";
            PROBE_BEGIN("p5.net.urlmon.FindMime.null_out");
                _ret = (uint32_t)pFindMime(NULL, NULL, k_html, (DWORD)(sizeof k_html - 1), NULL, 0, NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.FindMime.html_sniff");
                LPWSTR m = NULL;
                _ret = (uint32_t)pFindMime(NULL, NULL, k_html, (DWORD)(sizeof k_html - 1), NULL, 0, &m, 0);
                snprintf(_extra, sizeof _extra, "html=%d", (m && wcscmp(m, L"text/html") == 0) ? 1 : 0);
                if (m && pCoFree) pCoFree(m);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.FindMime.plain_text");
                LPWSTR m = NULL;
                _ret = (uint32_t)pFindMime(NULL, NULL, k_txt, (DWORD)(sizeof k_txt - 1), NULL, 0, &m, 0);
                snprintf(_extra, sizeof _extra, "plain=%d", (m && wcscmp(m, L"text/plain") == 0) ? 1 : 0);
                if (m && pCoFree) pCoFree(m);
            PROBE_END();
        }
        if (pUriFrag) {
            PROBE_BEGIN("p5.net.urlmon.CreateUriWithFrag.existing_hash");
                void *u = NULL; _ret = (uint32_t)pUriFrag(L"http://example.com/p#old", L"new", 0, 0, &u); P5_REL(u);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.CreateUriWithFrag.nofrag_flag");
                void *u = NULL; _ret = (uint32_t)pUriFrag(L"http://example.com/p", L"frag", 0x8u /*Uri_CREATE_NOFRAG*/, 0, &u); P5_REL(u);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.CreateUriWithFrag.null_out");
                _ret = (uint32_t)pUriFrag(L"http://example.com/p", L"frag", 0, 0, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.net.urlmon.CreateUriWithFrag.valid");
                void *u = NULL; _ret = (uint32_t)pUriFrag(L"http://example.com/p", L"frag", 0, 0, &u);
                snprintf(_extra, sizeof _extra, "nonnull=%d", u != NULL ? 1 : 0);
                P5_REL(u);
            PROBE_END();
        }

        /* rpcrt4.dll */
        typedef LONG (WINAPI *fn_UuidFromStringW)(unsigned short *, GUID *);
        typedef LONG (WINAPI *fn_UuidToStringW)(const GUID *, unsigned short **);
        typedef LONG (WINAPI *fn_RpcStringFreeW)(unsigned short **);
        typedef int  (WINAPI *fn_UuidCompare)(GUID *, GUID *, LONG *);
        typedef int  (WINAPI *fn_UuidIsNil)(GUID *, LONG *);

        fn_UuidFromStringW pUfs = (fn_UuidFromStringW)gpa("rpcrt4.dll", "UuidFromStringW");
        fn_UuidToStringW   pUts = (fn_UuidToStringW)gpa("rpcrt4.dll", "UuidToStringW");
        fn_RpcStringFreeW  pRsf = (fn_RpcStringFreeW)gpa("rpcrt4.dll", "RpcStringFreeW");
        fn_UuidCompare     pUcm = (fn_UuidCompare)gpa("rpcrt4.dll", "UuidCompare");
        fn_UuidIsNil       pUin = (fn_UuidIsNil)gpa("rpcrt4.dll", "UuidIsNil");

        GUID u1 = { 0x12345678, 0x1234, 0x1234, {0x12,0x34,0x12,0x34,0x56,0x78,0x9a,0xbc} };
        GUID u2 = { 0x22345678, 0x1234, 0x1234, {0x12,0x34,0x12,0x34,0x56,0x78,0x9a,0xbc} };
        GUID unil; memset(&unil, 0, sizeof unil);

        if (pUfs) {
            WCHAR good_s[] = L"12345678-1234-1234-1234-123456789abc";
            WCHAR bad_s[]  = L"not-a-valid-uuid";
            PROBE_BEGIN("p5.net.rpcrt4.UuidFromStringW.valid");
                GUID g; memset(&g, 0, sizeof g);
                _ret = (uint32_t)pUfs((unsigned short *)good_s, &g);
                snprintf(_extra, sizeof _extra, "eq=%d", memcmp(&g, &u1, sizeof g) == 0 ? 1 : 0);
            PROBE_END();
            PROBE_BEGIN("p5.net.rpcrt4.UuidFromStringW.bad_str");
                GUID g; _ret = (uint32_t)pUfs((unsigned short *)bad_s, &g);
            PROBE_END();
            PROBE_BEGIN("p5.net.rpcrt4.UuidFromStringW.null_str");
                GUID g = u1; _ret = (uint32_t)pUfs(NULL, &g);
                snprintf(_extra, sizeof _extra, "nil=%d", memcmp(&g, &unil, sizeof g) == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pUts && pRsf) {
            PROBE_BEGIN("p5.net.rpcrt4.UuidToStringW.valid");
                unsigned short *s = NULL;
                _ret = (uint32_t)pUts(&u1, &s);
                snprintf(_extra, sizeof _extra, "eq=%d", (s && wcscmp((const WCHAR *)s, L"12345678-1234-1234-1234-123456789abc") == 0) ? 1 : 0);
                if (s) pRsf(&s);
            PROBE_END();
        }
        if (pUcm) {
            PROBE_BEGIN("p5.net.rpcrt4.UuidCompare.eq");
                LONG st = -1; int r = pUcm(&u1, &u1, &st);
                _ret = (uint32_t)r; snprintf(_extra, sizeof _extra, "st=%ld", (long)st);
            PROBE_END();
            PROBE_BEGIN("p5.net.rpcrt4.UuidCompare.lt");
                LONG st = -1; int r = pUcm(&u1, &u2, &st);
                _ret = (uint32_t)r; snprintf(_extra, sizeof _extra, "st=%ld", (long)st);
            PROBE_END();
            PROBE_BEGIN("p5.net.rpcrt4.UuidCompare.null_first");
                LONG st = -1; int r = pUcm(NULL, &u1, &st);
                _ret = (uint32_t)r; snprintf(_extra, sizeof _extra, "st=%ld", (long)st);
            PROBE_END();
        }
        if (pUin) {
            PROBE_BEGIN("p5.net.rpcrt4.UuidIsNil.nil");
                LONG st = -1; _ret = (uint32_t)pUin(&unil, &st);
                snprintf(_extra, sizeof _extra, "st=%ld", (long)st);
            PROBE_END();
            PROBE_BEGIN("p5.net.rpcrt4.UuidIsNil.non_nil");
                LONG st = -1; _ret = (uint32_t)pUin(&u1, &st);
                snprintf(_extra, sizeof _extra, "st=%ld", (long)st);
            PROBE_END();
            PROBE_BEGIN("p5.net.rpcrt4.UuidIsNil.null");
                LONG st = -1; _ret = (uint32_t)pUin(NULL, &st);
                snprintf(_extra, sizeof _extra, "st=%ld", (long)st);
            PROBE_END();
        }
    }

    /* ---------------------------------------------------------------------
     * 4. Shell / Shlwapi / OleAut32 / Version / ComCtl32
     * --------------------------------------------------------------------- */
    {
        /* shell32.dll */
        typedef struct {
            DWORD cbSize;
            ULONG fMask;
            HWND hwnd;
            LPCWSTR lpVerb;
            LPCWSTR lpFile;
            LPCWSTR lpParameters;
            LPCWSTR lpDirectory;
            int nShow;
            HINSTANCE hInstApp;
            void *lpIDList;
            LPCWSTR lpClass;
            HKEY hkeyClass;
            DWORD dwHotKey;
            HANDLE hIcon;
            HANDLE hProcess;
        } P5_SHELLEXECUTEINFOW;

        typedef HRESULT (WINAPI *fn_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
        typedef HRESULT (WINAPI *fn_SHParseDisplayName)(LPCWSTR, void *, void **, ULONG, ULONG *);
        typedef BOOL    (WINAPI *fn_ShellExecuteExW)(P5_SHELLEXECUTEINFOW *);
        typedef int     (WINAPI *fn_SHFileOperationW)(void *);

        fn_SHGetFolderPathW   pShGfp = (fn_SHGetFolderPathW)gpa("shell32.dll", "SHGetFolderPathW");
        fn_SHParseDisplayName pShPdn = (fn_SHParseDisplayName)gpa("shell32.dll", "SHParseDisplayName");
        fn_ShellExecuteExW    pShEx  = (fn_ShellExecuteExW)gpa("shell32.dll", "ShellExecuteExW");
        fn_SHFileOperationW   pShFop = (fn_SHFileOperationW)gpa("shell32.dll", "SHFileOperationW");

        if (pShGfp) {
            PROBE_BEGIN("p5.shell.shell32.GetFolderPathW.bad_csidl");
                WCHAR b[MAX_PATH] = {0}; _ret = (uint32_t)pShGfp(NULL, 0x7FFF, NULL, 0, b);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shell32.GetFolderPathW.null_out");
                _ret = (uint32_t)pShGfp(NULL, 0x0024 /*CSIDL_WINDOWS*/, NULL, 0, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shell32.GetFolderPathW.windows_ok");
                WCHAR b[MAX_PATH] = {0}; _ret = (uint32_t)pShGfp(NULL, 0x0024, NULL, 0, b);
                snprintf(_extra, sizeof _extra, "nonempty=%d", b[0] != 0 ? 1 : 0);
            PROBE_END();
        }
        if (pShPdn) {
            PROBE_BEGIN("p5.shell.shell32.ParseDisplayName.bad_path");
                void *pidl = NULL; _ret = (uint32_t)pShPdn(L"C:\\__nonexistent_tt_shell_999__", NULL, &pidl, 0, NULL);
                if (pidl && pCoFree) pCoFree(pidl);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shell32.ParseDisplayName.null_out");
                _ret = (uint32_t)pShPdn(L"C:\\", NULL, NULL, 0, NULL);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shell32.ParseDisplayName.null_name");
                void *pidl = NULL; _ret = (uint32_t)pShPdn(NULL, NULL, &pidl, 0, NULL);
                if (pidl && pCoFree) pCoFree(pidl);
            PROBE_END();
        }
        if (pShEx) {
            PROBE_BEGIN("p5.shell.shell32.ShellExecuteExW.bad_cbSize");
                P5_SHELLEXECUTEINFOW sei; memset(&sei, 0, sizeof sei); sei.cbSize = 4;
                _ret = (uint32_t)pShEx(&sei);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shell32.ShellExecuteExW.null");
                _ret = (uint32_t)pShEx(NULL);
            PROBE_END();
        }
        if (pShFop) {
            PROBE_BEGIN("p5.shell.shell32.SHFileOperationW.null");
                _ret = (uint32_t)pShFop(NULL);
            PROBE_END();
        }

        /* shlwapi.dll */
        typedef struct {
            LPWSTR         pwcsName;
            DWORD          type;
            ULARGE_INTEGER cbSize;
            FILETIME       mtime;
            FILETIME       ctime;
            FILETIME       atime;
            DWORD          grfMode;
            DWORD          grfLocksSupported;
            GUID           clsid;
            DWORD          grfStateBits;
            DWORD          reserved;
        } P5_STATSTG;

        typedef BOOL    (WINAPI *fn_PathIsRelativeW)(LPCWSTR);
        typedef LPWSTR  (WINAPI *fn_PathCombineW)(LPWSTR, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *fn_UrlCanonicalizeW)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        typedef int     (WINAPI *fn_StrCmpLogicalW)(LPCWSTR, LPCWSTR);
        typedef void *  (WINAPI *fn_SHCreateMemStream)(const BYTE *, UINT);

        fn_PathIsRelativeW  pPathRel = (fn_PathIsRelativeW)gpa("shlwapi.dll", "PathIsRelativeW");
        fn_PathCombineW     pPathCmb = (fn_PathCombineW)gpa("shlwapi.dll", "PathCombineW");
        fn_UrlCanonicalizeW pUrlCan  = (fn_UrlCanonicalizeW)gpa("shlwapi.dll", "UrlCanonicalizeW");
        fn_StrCmpLogicalW   pStrLog  = (fn_StrCmpLogicalW)gpa("shlwapi.dll", "StrCmpLogicalW");
        fn_SHCreateMemStream pMemStm = (fn_SHCreateMemStream)gpa("shlwapi.dll", "SHCreateMemStream");

        if (pPathRel) {
            PROBE_BEGIN("p5.shell.shlwapi.PathIsRelativeW.rel");
                _ret = (uint32_t)pPathRel(L"foo\\bar");
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.PathIsRelativeW.abs");
                _ret = (uint32_t)pPathRel(L"C:\\foo\\bar");
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.PathIsRelativeW.null");
                _ret = (uint32_t)pPathRel(NULL);
            PROBE_END();
        }
        if (pPathCmb) {
            PROBE_BEGIN("p5.shell.shlwapi.PathCombineW.null_dst");
                _ret = pPathCmb(NULL, L"C:\\a", L"b") != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.PathCombineW.null_both");
                WCHAR b[MAX_PATH] = {0}; _ret = pPathCmb(b, NULL, NULL) != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.PathCombineW.valid");
                WCHAR b[MAX_PATH] = {0}; LPWSTR r = pPathCmb(b, L"C:\\a", L"b");
                _ret = r != NULL ? 1u : 0u;
                snprintf(_extra, sizeof _extra, "eq=%d", wcscmp(b, L"C:\\a\\b") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pUrlCan) {
            PROBE_BEGIN("p5.shell.shlwapi.UrlCanonicalizeW.small_buf");
                WCHAR b[4]; DWORD cch = 4;
                _ret = (uint32_t)pUrlCan(L"http://example.com/a/../b", b, &cch, 0);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.UrlCanonicalizeW.null_url");
                WCHAR b[64]; DWORD cch = 64;
                _ret = (uint32_t)pUrlCan(NULL, b, &cch, 0);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.UrlCanonicalizeW.bad_flags");
                WCHAR b[128]; DWORD cch = 128;
                _ret = (uint32_t)pUrlCan(L"http://example.com/a", b, &cch, 0xFFFF0000u);
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.UrlCanonicalizeW.valid");
                WCHAR b[128] = {0}; DWORD cch = 128;
                _ret = (uint32_t)pUrlCan(L"http://example.com/a/../b", b, &cch, 0);
                snprintf(_extra, sizeof _extra, "cch=%lu eq=%d", (unsigned long)cch, wcscmp(b, L"http://example.com/b") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pStrLog) {
            PROBE_BEGIN("p5.shell.shlwapi.StrCmpLogicalW.a2_a10");
                int r = pStrLog(L"a2", L"a10"); _ret = (uint32_t)(r < 0 ? -1 : (r > 0 ? 1 : 0));
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.StrCmpLogicalW.a10_a2");
                int r = pStrLog(L"a10", L"a2"); _ret = (uint32_t)(r < 0 ? -1 : (r > 0 ? 1 : 0));
            PROBE_END();
            PROBE_BEGIN("p5.shell.shlwapi.StrCmpLogicalW.a02_a2");
                int r = pStrLog(L"a02", L"a2"); _ret = (uint32_t)(r < 0 ? -1 : (r > 0 ? 1 : 0));
            PROBE_END();
        }
        if (pMemStm) {
            void * volatile stm = NULL;
            PROBE_BEGIN("p5.shell.shlwapi.SHCreateMemStream.valid");
                void *s = pMemStm((const BYTE *)"abcdef", 6); stm = s;
                _ret = s != NULL ? 1u : 0u;
            PROBE_END();
            if (stm) {
                /* IStream vtbl: [3]=Read [5]=Seek [12]=Stat */
                typedef HRESULT (WINAPI *fn_StmRead)(void *, void *, ULONG, ULONG *);
                typedef HRESULT (WINAPI *fn_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
                typedef HRESULT (WINAPI *fn_StmStat)(void *, P5_STATSTG *, DWORD);
                PROBE_BEGIN("p5.shell.shlwapi.MemStream.Read.4");
                    char b[8] = {0}; ULONG rd = 0;
                    _ret = (uint32_t)((fn_StmRead)P5_VTBL(stm)[3])(stm, b, 4, &rd);
                    snprintf(_extra, sizeof _extra, "rd=%lu eq=%d", (unsigned long)rd, memcmp(b, "abcd", 4) == 0 ? 1 : 0);
                PROBE_END();
                PROBE_BEGIN("p5.shell.shlwapi.MemStream.Read.past_eof");
                    char b[16] = {0}; ULONG rd = 0;
                    _ret = (uint32_t)((fn_StmRead)P5_VTBL(stm)[3])(stm, b, 10, &rd);
                    snprintf(_extra, sizeof _extra, "rd=%lu eq=%d", (unsigned long)rd, memcmp(b, "ef", 2) == 0 ? 1 : 0);
                PROBE_END();
                PROBE_BEGIN("p5.shell.shlwapi.MemStream.Seek.negative");
                    LARGE_INTEGER mv; mv.QuadPart = -1; ULARGE_INTEGER pos; pos.QuadPart = 99;
                    _ret = (uint32_t)((fn_StmSeek)P5_VTBL(stm)[5])(stm, mv, 0 /*SET*/, &pos);
                PROBE_END();
                PROBE_BEGIN("p5.shell.shlwapi.MemStream.Seek.valid_2");
                    LARGE_INTEGER mv; mv.QuadPart = 2; ULARGE_INTEGER pos; pos.QuadPart = 99;
                    _ret = (uint32_t)((fn_StmSeek)P5_VTBL(stm)[5])(stm, mv, 0, &pos);
                    snprintf(_extra, sizeof _extra, "pos=%llu", (unsigned long long)pos.QuadPart);
                PROBE_END();
                PROBE_BEGIN("p5.shell.shlwapi.MemStream.Stat.valid");
                    P5_STATSTG st; memset(&st, 0, sizeof st);
                    _ret = (uint32_t)((fn_StmStat)P5_VTBL(stm)[12])(stm, &st, 1 /*STATFLAG_NONAME*/);
                    snprintf(_extra, sizeof _extra, "sz=%llu type=%lu", (unsigned long long)st.cbSize.QuadPart, (unsigned long)st.type);
                PROBE_END();
                PROBE_BEGIN("p5.shell.shlwapi.MemStream.Stat.null");
                    _ret = (uint32_t)((fn_StmStat)P5_VTBL(stm)[12])(stm, NULL, 1);
                PROBE_END();
                void *s = stm; P5_REL(s); stm = NULL;
            }
        }

        /* oleaut32.dll */
        typedef struct {
            WORD vt;
            WORD r1, r2, r3;
            union {
                LONGLONG llVal;
                void *byref;
                struct { void *pvRecord; void *pRecInfo; } rec;
            } u;
        } P5_VARIANT;

        typedef void *  (WINAPI *fn_SaCreateVec)(WORD, LONG, ULONG);
        typedef HRESULT (WINAPI *fn_SaDestroy)(void *);
        typedef UINT    (WINAPI *fn_SaGetDim)(void *);
        typedef HRESULT (WINAPI *fn_SaGetBound)(void *, UINT, LONG *);
        typedef HRESULT (WINAPI *fn_VarCopy)(P5_VARIANT *, const P5_VARIANT *);
        typedef HRESULT (WINAPI *fn_CreateErrInfo)(void **);
        typedef HRESULT (WINAPI *fn_SetErrInfo)(ULONG, void *);
        typedef HRESULT (WINAPI *fn_GetErrInfo)(ULONG, void **);

        fn_SaCreateVec   pSaVec = (fn_SaCreateVec)gpa("oleaut32.dll", "SafeArrayCreateVector");
        fn_SaDestroy     pSaDes = (fn_SaDestroy)gpa("oleaut32.dll", "SafeArrayDestroy");
        fn_SaGetDim      pSaDim = (fn_SaGetDim)gpa("oleaut32.dll", "SafeArrayGetDim");
        fn_SaGetBound    pSaLb  = (fn_SaGetBound)gpa("oleaut32.dll", "SafeArrayGetLBound");
        fn_SaGetBound    pSaUb  = (fn_SaGetBound)gpa("oleaut32.dll", "SafeArrayGetUBound");
        fn_VarCopy       pVarCp = (fn_VarCopy)gpa("oleaut32.dll", "VariantCopy");
        fn_VarCopy       pVarCi = (fn_VarCopy)gpa("oleaut32.dll", "VariantCopyInd");
        fn_CreateErrInfo pCrEi  = (fn_CreateErrInfo)gpa("oleaut32.dll", "CreateErrorInfo");
        fn_SetErrInfo    pSetEi = (fn_SetErrInfo)gpa("oleaut32.dll", "SetErrorInfo");
        fn_GetErrInfo    pGetEi = (fn_GetErrInfo)gpa("oleaut32.dll", "GetErrorInfo");

        if (pSaVec && pSaDes && pSaDim && pSaLb && pSaUb) {
            PROBE_BEGIN("p5.shell.oleaut32.SafeArrayCreateVec.bad_vt");
                void *sa = pSaVec(0x7FFFu, 0, 4); _ret = sa != NULL ? 1u : 0u;
                if (sa) pSaDes(sa);
            PROBE_END();
            PROBE_BEGIN("p5.shell.oleaut32.SafeArrayCreateVec.neg_count");
                void *sa = pSaVec(3 /*VT_I4*/, 0, (ULONG)-1); _ret = sa != NULL ? 1u : 0u;
                if (sa) pSaDes(sa);
            PROBE_END();
            void * volatile sa = NULL;
            PROBE_BEGIN("p5.shell.oleaut32.SafeArrayCreateVec.valid");
                void *a = pSaVec(3, 5, 10); sa = a; _ret = a != NULL ? 1u : 0u;
            PROBE_END();
            if (sa) {
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetDim.valid");
                    _ret = pSaDim(sa);
                PROBE_END();
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetLBound.dim1");
                    LONG lb = 0; _ret = (uint32_t)pSaLb(sa, 1, &lb);
                    snprintf(_extra, sizeof _extra, "lb=%ld", (long)lb);
                PROBE_END();
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetUBound.dim1");
                    LONG ub = 0; _ret = (uint32_t)pSaUb(sa, 1, &ub);
                    snprintf(_extra, sizeof _extra, "ub=%ld", (long)ub);
                PROBE_END();
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetLBound.dim0");
                    LONG lb = 0; _ret = (uint32_t)pSaLb(sa, 0, &lb);
                PROBE_END();
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetLBound.dim99");
                    LONG lb = 0; _ret = (uint32_t)pSaLb(sa, 99, &lb);
                PROBE_END();
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetUBound.dim0");
                    LONG ub = 0; _ret = (uint32_t)pSaUb(sa, 0, &ub);
                PROBE_END();
                PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetUBound.dim99");
                    LONG ub = 0; _ret = (uint32_t)pSaUb(sa, 99, &ub);
                PROBE_END();
                pSaDes(sa); sa = NULL;
            }
            PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetDim.null");
                _ret = pSaDim(NULL);
            PROBE_END();
            PROBE_BEGIN("p5.shell.oleaut32.SafeArrayGetLBound.null_sa");
                LONG lb = 0; _ret = (uint32_t)pSaLb(NULL, 1, &lb);
            PROBE_END();
        }
        if (pVarCp && pVarCi) {
            P5_VARIANT dst, src;
            PROBE_BEGIN("p5.shell.oleaut32.VariantCopy.bad_vt");
                memset(&dst, 0, sizeof dst); memset(&src, 0, sizeof src); src.vt = 0x7FFFu;
                _ret = (uint32_t)pVarCp(&dst, &src);
            PROBE_END();
            PROBE_BEGIN("p5.shell.oleaut32.VariantCopy.null_dst");
                memset(&src, 0, sizeof src); src.vt = 3;
                _ret = (uint32_t)pVarCp(NULL, &src);
            PROBE_END();
            PROBE_BEGIN("p5.shell.oleaut32.VariantCopyInd.bad_vt");
                memset(&dst, 0, sizeof dst); memset(&src, 0, sizeof src); src.vt = 0x0FFFu;
                _ret = (uint32_t)pVarCi(&dst, &src);
            PROBE_END();
            PROBE_BEGIN("p5.shell.oleaut32.VariantCopyInd.byref_bad_vt");
                int dummy = 0;
                memset(&dst, 0, sizeof dst); memset(&src, 0, sizeof src);
                src.vt = 0x4000u | 0x0FFFu; src.u.byref = &dummy;
                _ret = (uint32_t)pVarCi(&dst, &src);
            PROBE_END();
        }
        if (pCrEi && pSetEi && pGetEi) {
            PROBE_BEGIN("p5.shell.oleaut32.CreateErrorInfo.null");
                _ret = (uint32_t)pCrEi(NULL);
            PROBE_END();
            void * volatile cei = NULL;
            PROBE_BEGIN("p5.shell.oleaut32.CreateErrorInfo.valid");
                void *c = NULL; _ret = (uint32_t)pCrEi(&c); cei = c;
            PROBE_END();
            if (cei) {
                /* ICreateErrorInfo: [0]=QI [4]=SetSource [5]=SetDescription */
                /* IErrorInfo:       [5]=GetDescription */
                typedef HRESULT (WINAPI *fn_Qi)(void *, const GUID *, void **);
                typedef HRESULT (WINAPI *fn_SetStr)(void *, LPWSTR);
                typedef HRESULT (WINAPI *fn_GetStr)(void *, WCHAR **);
                WCHAR src_w[]  = L"tt.src";
                WCHAR desc_w[] = L"tt.desc";
                ((fn_SetStr)P5_VTBL(cei)[4])(cei, src_w);
                ((fn_SetStr)P5_VTBL(cei)[5])(cei, desc_w);
                void *ei = NULL;
                if (SUCCEEDED(((fn_Qi)P5_VTBL(cei)[0])(cei, &k_iid_ei, &ei)) && ei) {
                    PROBE_BEGIN("p5.shell.oleaut32.SetErrorInfo.bad_rsvd");
                        _ret = (uint32_t)pSetEi(1, ei);
                    PROBE_END();
                    PROBE_BEGIN("p5.shell.oleaut32.SetErrorInfo.valid");
                        _ret = (uint32_t)pSetEi(0, ei);
                    PROBE_END();
                    PROBE_BEGIN("p5.shell.oleaut32.GetErrorInfo.bad_rsvd");
                        void *g = NULL; _ret = (uint32_t)pGetEi(1, &g); P5_REL(g);
                    PROBE_END();
                    PROBE_BEGIN("p5.shell.oleaut32.GetErrorInfo.null_out");
                        _ret = (uint32_t)pGetEi(0, NULL);
                    PROBE_END();
                    PROBE_BEGIN("p5.shell.oleaut32.GetErrorInfo.hit");
                        void *g = NULL; _ret = (uint32_t)pGetEi(0, &g);
                        int eq = 0;
                        if (g) {
                            WCHAR *bs = NULL;
                            if (SUCCEEDED(((fn_GetStr)P5_VTBL(g)[5])(g, &bs)) && bs) {
                                eq = wcscmp(bs, L"tt.desc") == 0 ? 1 : 0;
                                if (pSysFree) pSysFree(bs);
                            }
                            P5_REL(g);
                        }
                        snprintf(_extra, sizeof _extra, "desc_eq=%d", eq);
                    PROBE_END();
                    PROBE_BEGIN("p5.shell.oleaut32.GetErrorInfo.cleared");
                        void *g = NULL; _ret = (uint32_t)pGetEi(0, &g); P5_REL(g);
                    PROBE_END();
                    void *e = ei; P5_REL(e); ei = NULL;
                }
                void *c = cei; P5_REL(c); cei = NULL;
            }
        }

        /* version.dll */
        typedef DWORD (WINAPI *fn_GetFileVerSizeW)(LPCWSTR, DWORD *);
        typedef BOOL  (WINAPI *fn_VerQueryValueW)(const void *, LPCWSTR, void **, UINT *);
        fn_GetFileVerSizeW pVerSz = (fn_GetFileVerSizeW)gpa("version.dll", "GetFileVersionInfoSizeW");
        fn_VerQueryValueW  pVerQv = (fn_VerQueryValueW)gpa("version.dll", "VerQueryValueW");
        if (pVerSz) {
            PROBE_BEGIN("p5.shell.version.GetFileVerSizeW.not_found");
                DWORD h = 1; _ret = pVerSz(L"C:\\__nonexistent_tt_ver_999__.dll", &h);
            PROBE_END();
            PROBE_BEGIN("p5.shell.version.GetFileVerSizeW.null");
                DWORD h = 1; _ret = pVerSz(NULL, &h);
            PROBE_END();
            PROBE_BEGIN("p5.shell.version.GetFileVerSizeW.empty");
                DWORD h = 1; _ret = pVerSz(L"", &h);
            PROBE_END();
        }
        if (pVerQv) {
            static const BYTE zblk[64] = {0};
            PROBE_BEGIN("p5.shell.version.VerQueryValueW.null_block");
                void *p = NULL; UINT l = 0; _ret = (uint32_t)pVerQv(NULL, L"\\", &p, &l);
            PROBE_END();
            PROBE_BEGIN("p5.shell.version.VerQueryValueW.null_sub");
                void *p = NULL; UINT l = 0; _ret = (uint32_t)pVerQv(zblk, NULL, &p, &l);
            PROBE_END();
            PROBE_BEGIN("p5.shell.version.VerQueryValueW.zero_block");
                void *p = NULL; UINT l = 0; _ret = (uint32_t)pVerQv(zblk, L"\\", &p, &l);
            PROBE_END();
        }

        /* comctl32.dll */
        typedef struct { DWORD dwSize; DWORD dwICC; } P5_ICC;
        typedef BOOL (WINAPI *fn_InitCCEx)(const P5_ICC *);
        typedef int  (WINAPI *fn_IlGetCount)(void *);
        typedef BOOL (WINAPI *fn_IlDestroy)(void *);
        typedef int  (WINAPI *fn_IlAdd)(void *, HBITMAP, HBITMAP);

        fn_InitCCEx  pIcc  = (fn_InitCCEx)gpa("comctl32.dll", "InitCommonControlsEx");
        fn_IlGetCount pIlC = (fn_IlGetCount)gpa("comctl32.dll", "ImageList_GetImageCount");
        fn_IlDestroy pIlD  = (fn_IlDestroy)gpa("comctl32.dll", "ImageList_Destroy");
        fn_IlAdd     pIlA  = (fn_IlAdd)gpa("comctl32.dll", "ImageList_Add");

        if (pIcc) {
            PROBE_BEGIN("p5.shell.comctl32.InitCommonControlsEx.null");
                _ret = (uint32_t)pIcc(NULL);
            PROBE_END();
            PROBE_BEGIN("p5.shell.comctl32.InitCommonControlsEx.bad_size");
                P5_ICC icc = { 4, 4 }; _ret = (uint32_t)pIcc(&icc);
            PROBE_END();
            PROBE_BEGIN("p5.shell.comctl32.InitCommonControlsEx.valid");
                P5_ICC icc = { sizeof icc, 4 /*ICC_BAR_CLASSES*/ }; _ret = (uint32_t)pIcc(&icc);
            PROBE_END();
        }
        if (pIlC) {
            PROBE_BEGIN("p5.shell.comctl32.ImageList_GetImageCount.null");
                _ret = (uint32_t)pIlC(NULL);
            PROBE_END();
        }
        if (pIlD) {
            PROBE_BEGIN("p5.shell.comctl32.ImageList_Destroy.null");
                _ret = (uint32_t)pIlD(NULL);
            PROBE_END();
        }
        if (pIlA) {
            PROBE_BEGIN("p5.shell.comctl32.ImageList_Add.null");
                _ret = (uint32_t)pIlA(NULL, NULL, NULL);
            PROBE_END();
        }
    }

    #undef P5_REL
    #undef P5_VTBL
}

/* =========================================================================
 * Pass 6: CRT/UCRT/VCRuntime, OLE/COM/Scripting/XML/WinRT,
 *         UI/Controls/Dialogs/Input, System/Hardware/Admin,
 *         WASAPI/XAudio2/MFReadWrite/DShow/Avrt (~260 probes, p6.*)
 * ========================================================================= */
static int p6_call_vsnprintf(int (__cdecl *fn)(char *, size_t, const char *, va_list),
                             char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = fn(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

static void __cdecl p6_noop_iph(const WCHAR *e, const WCHAR *fn, const WCHAR *f, unsigned l, uintptr_t r)
{
    (void)e; (void)fn; (void)f; (void)l; (void)r;
}

static void probe_pass6_crt_com_ui_sys_media(void)
{
    #define P6_VTBL(p) (*(void ** const *)(p))
    #define P6_REL(p)  do { if (p) { ((ULONG (WINAPI *)(void *))P6_VTBL(p)[2])(p); (p) = NULL; } } while (0)

    typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *fn_CoTaskMemFree)(void *);
    typedef WCHAR * (WINAPI *fn_SysAllocString)(LPCWSTR);
    typedef void    (WINAPI *fn_SysFreeString)(WCHAR *);

    fn_CoCreateInstance pCoCI    = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
    fn_CoTaskMemFree    pCoFree  = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");
    fn_SysAllocString   pSysAlloc = (fn_SysAllocString)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFreeString    pSysFree  = (fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");

    /* ---------------------------------------------------------------------
     * 1. CRT / UCRT / VCRuntime: ucrtbase.dll, msvcrt.dll, vcruntime140.dll
     * --------------------------------------------------------------------- */
    {
        typedef int    (__cdecl *fn_wopen)(const WCHAR *, int, int);
        typedef int    (__cdecl *fn_close)(int);
        typedef int    (__cdecl *fn_wfopen_s)(void **, const WCHAR *, const WCHAR *);
        typedef int    (__cdecl *fn_fopen_s)(void **, const char *, const char *);
        typedef int    (__cdecl *fn_fclose)(void *);
        typedef int    (__cdecl *fn_memcpy_s)(void *, size_t, const void *, size_t);
        typedef int    (__cdecl *fn_strcpy_s)(char *, size_t, const char *);
        typedef int    (__cdecl *fn_wcscpy_s)(WCHAR *, size_t, const WCHAR *);
        typedef int    (__cdecl *fn_strncpy_s)(char *, size_t, const char *, size_t);
        typedef long   (__cdecl *fn_strtol)(const char *, char **, int);
        typedef long   (__cdecl *fn_wcstol)(const WCHAR *, WCHAR **, int);
        typedef double (__cdecl *fn_strtod)(const char *, char **);
        typedef int    (__cdecl *fn_waccess_s)(const WCHAR *, int);
        typedef int    (__cdecl *fn_wstat64)(const WCHAR *, void *);
        typedef int    (__cdecl *fn_mkdir)(const char *);
        typedef int    (__cdecl *fn_rmdir)(const char *);
        typedef int    (__cdecl *fn_strerror_s)(char *, size_t, int);
        typedef int    (__cdecl *fn_set_errno)(int);
        typedef int    (__cdecl *fn_get_errno)(int *);
        typedef char * (__cdecl *fn_setlocale)(int, const char *);
        typedef int    (__cdecl *fn_dbl_pred)(double);
        typedef int64_t (__cdecl *fn_mktime64)(void *);
        typedef int    (__cdecl *fn_gmtime64_s)(void *, const int64_t *);
        typedef void   (__cdecl *fn_iph)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
        typedef fn_iph (__cdecl *fn_set_iph)(fn_iph);

        fn_set_iph    pSetIph = (fn_set_iph)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
        fn_iph volatile prev_iph = pSetIph ? pSetIph(p6_noop_iph) : NULL;

        fn_wopen      pWopen  = (fn_wopen)gpa("ucrtbase.dll", "_wopen");
        fn_close      pClose  = (fn_close)gpa("ucrtbase.dll", "_close");
        fn_wfopen_s   pWfopen = (fn_wfopen_s)gpa("ucrtbase.dll", "_wfopen_s");
        fn_fopen_s    pFopen  = (fn_fopen_s)gpa("ucrtbase.dll", "fopen_s");
        fn_fclose     pFclose = (fn_fclose)gpa("ucrtbase.dll", "fclose");
        fn_memcpy_s   pMcpys  = (fn_memcpy_s)gpa("ucrtbase.dll", "memcpy_s");
        fn_strcpy_s   pScpys  = (fn_strcpy_s)gpa("ucrtbase.dll", "strcpy_s");
        fn_wcscpy_s   pWcpys  = (fn_wcscpy_s)gpa("ucrtbase.dll", "wcscpy_s");
        fn_strncpy_s  pSncpys = (fn_strncpy_s)gpa("ucrtbase.dll", "strncpy_s");
        fn_strtol     pStrtol = (fn_strtol)gpa("ucrtbase.dll", "strtol");
        fn_wcstol     pWcstol = (fn_wcstol)gpa("ucrtbase.dll", "wcstol");
        fn_strtod     pStrtod = (fn_strtod)gpa("ucrtbase.dll", "strtod");
        fn_waccess_s  pWacc   = (fn_waccess_s)gpa("ucrtbase.dll", "_waccess_s");
        fn_wstat64    pWstat  = (fn_wstat64)gpa("ucrtbase.dll", "_wstat64");
        fn_mkdir      pMkdir  = (fn_mkdir)gpa("ucrtbase.dll", "_mkdir");
        fn_rmdir      pRmdir  = (fn_rmdir)gpa("ucrtbase.dll", "_rmdir");
        fn_strerror_s pSterr  = (fn_strerror_s)gpa("ucrtbase.dll", "strerror_s");
        fn_set_errno  pSetE   = (fn_set_errno)gpa("ucrtbase.dll", "_set_errno");
        fn_get_errno  pGetE   = (fn_get_errno)gpa("ucrtbase.dll", "_get_errno");
        fn_setlocale  pSetLoc = (fn_setlocale)gpa("ucrtbase.dll", "setlocale");
        fn_dbl_pred   pIsnan  = (fn_dbl_pred)gpa("ucrtbase.dll", "_isnan");
        fn_dbl_pred   pFinite = (fn_dbl_pred)gpa("ucrtbase.dll", "_finite");
        fn_mktime64   pMktime = (fn_mktime64)gpa("ucrtbase.dll", "_mktime64");
        fn_gmtime64_s pGmtime = (fn_gmtime64_s)gpa("ucrtbase.dll", "_gmtime64_s");

        if (pWopen && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt._wopen.not_found");
                pSetE(0); int fd = pWopen(L"C:\\__no_such_tt_file_6__.dat", 0, 0);
                int e = 0; pGetE(&e); _ret = (uint32_t)fd;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
                if (fd >= 0 && pClose) pClose(fd);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._wopen.empty");
                pSetE(0); int fd = pWopen(L"", 0, 0);
                int e = 0; pGetE(&e); _ret = (uint32_t)fd;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
                if (fd >= 0 && pClose) pClose(fd);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._wopen.null");
                pSetE(0); int fd = pWopen(NULL, 0, 0);
                int e = 0; pGetE(&e); _ret = (uint32_t)fd;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
                if (fd >= 0 && pClose) pClose(fd);
            PROBE_END();
        }
        if (pWfopen && pFclose) {
            PROBE_BEGIN("p6.crt.ucrt._wfopen_s.not_found");
                void *f = NULL; _ret = (uint32_t)pWfopen(&f, L"C:\\__no_such_tt_6__.dat", L"rb");
                if (f) pFclose(f);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._wfopen_s.empty");
                void *f = NULL; _ret = (uint32_t)pWfopen(&f, L"", L"rb");
                if (f) pFclose(f);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._wfopen_s.bad_mode");
                void *f = NULL; _ret = (uint32_t)pWfopen(&f, g_tmp_file, L"z");
                if (f) pFclose(f);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._wfopen_s.null_out");
                _ret = (uint32_t)pWfopen(NULL, g_tmp_file, L"rb");
            PROBE_END();
        }
        if (pFopen && pFclose) {
            PROBE_BEGIN("p6.crt.ucrt.fopen_s.null_out");
                _ret = (uint32_t)pFopen(NULL, "C:\\__no_such_tt_6__.dat", "rb");
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.fopen_s.null_name");
                void *f = NULL; _ret = (uint32_t)pFopen(&f, NULL, "rb");
                if (f) pFclose(f);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.fopen_s.not_found");
                void *f = NULL; _ret = (uint32_t)pFopen(&f, "C:\\__no_such_tt_6__.dat", "rb");
                if (f) pFclose(f);
            PROBE_END();
        }
        if (pMcpys) {
            char dst[4] = {0}, src[8] = "abcdefg";
            PROBE_BEGIN("p6.crt.ucrt.memcpy_s.too_small");
                _ret = (uint32_t)pMcpys(dst, 4, src, 6);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.memcpy_s.null_dst");
                _ret = (uint32_t)pMcpys(NULL, 4, src, 4);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.memcpy_s.null_src");
                _ret = (uint32_t)pMcpys(dst, 4, NULL, 4);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.memcpy_s.ok");
                _ret = (uint32_t)pMcpys(dst, 4, src, 4);
                snprintf(_extra, sizeof _extra, "eq=%d", memcmp(dst, "abcd", 4) == 0 ? 1 : 0);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.memcpy_s.zero_cnt");
                _ret = (uint32_t)pMcpys(dst, 4, NULL, 0);
            PROBE_END();
        }
        if (pScpys) {
            char dst[4] = {0};
            PROBE_BEGIN("p6.crt.ucrt.strcpy_s.too_small");
                _ret = (uint32_t)pScpys(dst, 4, "abcdef");
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strcpy_s.null_dst");
                _ret = (uint32_t)pScpys(NULL, 4, "ab");
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strcpy_s.null_src");
                _ret = (uint32_t)pScpys(dst, 4, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strcpy_s.ok");
                _ret = (uint32_t)pScpys(dst, 4, "abc");
                snprintf(_extra, sizeof _extra, "eq=%d", strcmp(dst, "abc") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pWcpys) {
            WCHAR dst[4] = {0};
            PROBE_BEGIN("p6.crt.ucrt.wcscpy_s.too_small");
                _ret = (uint32_t)pWcpys(dst, 4, L"abcdef");
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.wcscpy_s.null_dst");
                _ret = (uint32_t)pWcpys(NULL, 4, L"ab");
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.wcscpy_s.ok");
                _ret = (uint32_t)pWcpys(dst, 4, L"abc");
                snprintf(_extra, sizeof _extra, "eq=%d", wcscmp(dst, L"abc") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pSncpys) {
            char dst[4] = {0};
            PROBE_BEGIN("p6.crt.ucrt.strncpy_s.too_small");
                _ret = (uint32_t)pSncpys(dst, 4, "abcdef", 5);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strncpy_s.ok");
                _ret = (uint32_t)pSncpys(dst, 4, "abcdef", 3);
                snprintf(_extra, sizeof _extra, "eq=%d", strcmp(dst, "abc") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pStrtol && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt.strtol.overflow");
                pSetE(0); char *ep = NULL; long v = pStrtol("99999999999999999999", &ep, 10);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strtol.bad_base");
                pSetE(0); char *ep = NULL; long v = pStrtol("123", &ep, 99);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strtol.hex_ok");
                pSetE(0); char *ep = NULL; long v = pStrtol("0x1aF", &ep, 0);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strtol.oct_ok");
                pSetE(0); char *ep = NULL; long v = pStrtol("0755", &ep, 0);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strtol.trailing");
                pSetE(0); char *ep = NULL; long v = pStrtol("42xyz", &ep, 10);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d ch=%c", e, ep ? *ep : '?');
            PROBE_END();
        }
        if (pWcstol && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt.wcstol.overflow");
                pSetE(0); WCHAR *ep = NULL; long v = pWcstol(L"99999999999999999999", &ep, 10);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.wcstol.bad_base");
                pSetE(0); WCHAR *ep = NULL; long v = pWcstol(L"123", &ep, 1);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.wcstol.hex_ok");
                pSetE(0); WCHAR *ep = NULL; long v = pWcstol(L"0x2b", &ep, 0);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.wcstol.neg_dec");
                pSetE(0); WCHAR *ep = NULL; long v = pWcstol(L"-17", &ep, 10);
                int e = 0; pGetE(&e); _ret = (uint32_t)v;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
        }
        if (pStrtod && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt.strtod.overflow");
                pSetE(0); char *ep = NULL; double v = pStrtod("1e9999", &ep);
                int e = 0; pGetE(&e); _ret = (v > 1e300) ? 1u : 0u;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strtod.ok");
                pSetE(0); char *ep = NULL; double v = pStrtod("3.25", &ep);
                int e = 0; pGetE(&e); _ret = (v == 3.25) ? 1u : 0u;
                snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
        }
        if (pWacc) {
            PROBE_BEGIN("p6.crt.ucrt._waccess_s.not_found");
                _ret = (uint32_t)pWacc(L"C:\\__no_such_tt_acc_6__", 0);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._waccess_s.bad_mode");
                _ret = (uint32_t)pWacc(g_tmp_file, 0xFF);
            PROBE_END();
        }
        if (pWstat && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt._wstat64.not_found");
                BYTE st[128]; memset(st, 0, sizeof st); pSetE(0);
                _ret = (uint32_t)pWstat(L"C:\\__no_such_tt_stat_6__", st);
                int e = 0; pGetE(&e); snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
        }
        if (pMkdir && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt._mkdir.empty");
                pSetE(0); _ret = (uint32_t)pMkdir("");
                int e = 0; pGetE(&e); snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
        }
        if (pRmdir && pGetE && pSetE) {
            PROBE_BEGIN("p6.crt.ucrt._rmdir.missing");
                pSetE(0); _ret = (uint32_t)pRmdir("C:\\__no_such_tt_dir_6__");
                int e = 0; pGetE(&e); snprintf(_extra, sizeof _extra, "errno=%d", e);
            PROBE_END();
        }
        if (pSterr) {
            PROBE_BEGIN("p6.crt.ucrt.strerror_s.small_buf");
                char b[2] = {0}; _ret = (uint32_t)pSterr(b, 2, 2 /*ENOENT*/);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.strerror_s.ok");
                char b[64] = {0}; _ret = (uint32_t)pSterr(b, sizeof b, 2);
                snprintf(_extra, sizeof _extra, "nonempty=%d", b[0] != 0 ? 1 : 0);
            PROBE_END();
        }
        if (pSetE && pGetE) {
            PROBE_BEGIN("p6.crt.ucrt.errno.roundtrip");
                pSetE(22); int e = 0; _ret = (uint32_t)pGetE(&e);
                snprintf(_extra, sizeof _extra, "e=%d", e);
                pSetE(0);
            PROBE_END();
        }
        if (pSetLoc) {
            PROBE_BEGIN("p6.crt.ucrt.setlocale.bad");
                char *r = pSetLoc(0, "__no_such_locale_tt__"); _ret = r != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt.setlocale.c");
                char *r = pSetLoc(0, "C"); _ret = (r && strcmp(r, "C") == 0) ? 1u : 0u;
            PROBE_END();
        }
        if (pIsnan && pFinite) {
            union { uint64_t u; double d; } u_nan = { 0x7FF8000000000000ULL };
            union { uint64_t u; double d; } u_inf = { 0x7FF0000000000000ULL };
            PROBE_BEGIN("p6.crt.ucrt._isnan.nan");
                _ret = pIsnan(u_nan.d) != 0 ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._isnan.inf");
                _ret = pIsnan(u_inf.d) != 0 ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._finite.inf");
                _ret = pFinite(u_inf.d) != 0 ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._finite.normal");
                _ret = pFinite(1.5) != 0 ? 1u : 0u;
            PROBE_END();
        }
        if (pMktime) {
            int tm_bad[9] = { 0, 0, 0, 1, 0, 10, 0, 0, 0 }; /* year 1910 -> before 1970 */
            PROBE_BEGIN("p6.crt.ucrt._mktime64.before_1970");
                int64_t t = pMktime(tm_bad); _ret = (t == -1) ? 0xFFFFFFFFu : 0u;
            PROBE_END();
        }
        if (pGmtime) {
            int tm_out[9] = {0};
            PROBE_BEGIN("p6.crt.ucrt._gmtime64_s.negative");
                int64_t t = -1; _ret = (uint32_t)pGmtime(tm_out, &t);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._gmtime64_s.epoch_0");
                int64_t t = 0; _ret = (uint32_t)pGmtime(tm_out, &t);
                snprintf(_extra, sizeof _extra, "yr=%d m=%d d=%d", tm_out[5], tm_out[4], tm_out[3]);
            PROBE_END();
            PROBE_BEGIN("p6.crt.ucrt._gmtime64_s.null_out");
                int64_t t = 0; _ret = (uint32_t)pGmtime(NULL, &t);
            PROBE_END();
        }
        if (pSetIph) pSetIph(prev_iph);

        /* msvcrt.dll */
        typedef int (__cdecl *fn_vsnprintf)(char *, size_t, const char *, va_list);
        typedef int (__cdecl *fn_snprintf)(char *, size_t, const char *, ...);
        typedef int (__cdecl *fn_snwprintf)(WCHAR *, size_t, const WCHAR *, ...);
        typedef int (__cdecl *fn_swprintf_old)(WCHAR *, const WCHAR *, ...);

        fn_vsnprintf   pVsn   = (fn_vsnprintf)gpa("msvcrt.dll", "_vsnprintf");
        fn_snprintf    pSn    = (fn_snprintf)gpa("msvcrt.dll", "_snprintf");
        fn_snwprintf   pSnw   = (fn_snwprintf)gpa("msvcrt.dll", "_snwprintf");
        fn_swprintf_old pSwp  = (fn_swprintf_old)gpa("msvcrt.dll", "swprintf");

        if (pVsn) {
            PROBE_BEGIN("p6.crt.msvcrt._vsnprintf.trunc");
                char b[4] = {0}; _ret = (uint32_t)p6_call_vsnprintf(pVsn, b, 4, "%s", "abcdef");
            PROBE_END();
            PROBE_BEGIN("p6.crt.msvcrt._vsnprintf.ok");
                char b[16] = {0}; _ret = (uint32_t)p6_call_vsnprintf(pVsn, b, 16, "%d", 42);
                snprintf(_extra, sizeof _extra, "eq=%d", strcmp(b, "42") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pSn) {
            PROBE_BEGIN("p6.crt.msvcrt._snprintf.trunc");
                char b[4] = {0}; _ret = (uint32_t)pSn(b, 4, "%s", "abcdef");
            PROBE_END();
            PROBE_BEGIN("p6.crt.msvcrt._snprintf.ok");
                char b[16] = {0}; _ret = (uint32_t)pSn(b, 16, "%x", 0xab);
                snprintf(_extra, sizeof _extra, "eq=%d", strcmp(b, "ab") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pSnw) {
            PROBE_BEGIN("p6.crt.msvcrt._snwprintf.trunc");
                WCHAR b[4] = {0}; _ret = (uint32_t)pSnw(b, 4, L"%ls", L"abcdef");
            PROBE_END();
            PROBE_BEGIN("p6.crt.msvcrt._snwprintf.ok");
                WCHAR b[16] = {0}; _ret = (uint32_t)pSnw(b, 16, L"%d", 7);
                snprintf(_extra, sizeof _extra, "eq=%d", wcscmp(b, L"7") == 0 ? 1 : 0);
            PROBE_END();
        }
        if (pSwp) {
            PROBE_BEGIN("p6.crt.msvcrt.swprintf.ok");
                WCHAR b[16] = {0}; _ret = (uint32_t)pSwp(b, L"%ls", L"hi");
                snprintf(_extra, sizeof _extra, "eq=%d", wcscmp(b, L"hi") == 0 ? 1 : 0);
            PROBE_END();
        }

        /* vcruntime140.dll */
        {
            typedef struct { void *undecorated; char decorated[16]; } P6_TI_DATA;
            typedef int    (__cdecl *fn_ti_cmp)(const P6_TI_DATA *, const P6_TI_DATA *);
            typedef void * (__cdecl *fn_memchr)(const void *, int, size_t);
            typedef int    (__cdecl *fn_memcmp)(const void *, const void *, size_t);
            typedef char * (__cdecl *fn_strstr)(const char *, const char *);

            void *pEh = gpa("vcruntime140.dll",
#ifdef _WIN64
                            "__C_specific_handler"
#else
                            "_except_handler4_common"
#endif
                            );
            fn_ti_cmp pTiCmp = (fn_ti_cmp)gpa("vcruntime140.dll", "__std_type_info_compare");
            fn_memchr pMchr  = (fn_memchr)gpa("vcruntime140.dll", "memchr");
            fn_memcmp pMcmp  = (fn_memcmp)gpa("vcruntime140.dll", "memcmp");
            fn_strstr pSstr  = (fn_strstr)gpa("vcruntime140.dll", "strstr");

            PROBE_BEGIN("p6.crt.vcruntime.eh_export");
                _ret = pEh != NULL ? 1u : 0u;
            PROBE_END();
            if (pTiCmp) {
                P6_TI_DATA t1 = { NULL, ".H" }, t2 = { NULL, ".H" }, t3 = { NULL, ".N" };
                PROBE_BEGIN("p6.crt.vcruntime.ti_compare.eq");
                    _ret = (uint32_t)pTiCmp(&t1, &t2);
                PROBE_END();
                PROBE_BEGIN("p6.crt.vcruntime.ti_compare.ne");
                    int r = pTiCmp(&t1, &t3); _ret = (uint32_t)(r < 0 ? -1 : (r > 0 ? 1 : 0));
                PROBE_END();
            }
            if (pMchr) {
                static const char s[] = "abc\0def";
                PROBE_BEGIN("p6.crt.vcruntime.memchr.past_nul");
                    void *p = pMchr(s, 'd', 7); _ret = p ? (uint32_t)((const char *)p - s) : 0xFFFFFFFFu;
                PROBE_END();
                PROBE_BEGIN("p6.crt.vcruntime.memchr.zero_len");
                    _ret = pMchr(s, 'a', 0) != NULL ? 1u : 0u;
                PROBE_END();
            }
            if (pMcmp) {
                PROBE_BEGIN("p6.crt.vcruntime.memcmp.unsigned");
                    static const BYTE a[2] = { 0x01, 0x80 }, b[2] = { 0x01, 0x7F };
                    int r = pMcmp(a, b, 2); _ret = (uint32_t)(r > 0 ? 1 : (r < 0 ? -1 : 0));
                PROBE_END();
            }
            if (pSstr) {
                PROBE_BEGIN("p6.crt.vcruntime.strstr.empty_needle");
                    const char *h = "abc"; char *p = pSstr(h, "");
                    _ret = (p == h) ? 1u : 0u;
                PROBE_END();
                PROBE_BEGIN("p6.crt.vcruntime.strstr.miss");
                    _ret = pSstr("abcdef", "xyz") != NULL ? 1u : 0u;
                PROBE_END();
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 2. OLE / COM / Scripting / XML / WinRT: ole32, oleaut32, msxml6, vbscript, combase
     * --------------------------------------------------------------------- */
    {
        /* ole32.dll: Storage / Moniker / BindCtx / Marshal */
        typedef HRESULT (WINAPI *fn_StgCreateDocfile)(LPCWSTR, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *fn_StgOpenStorage)(LPCWSTR, void *, DWORD, void *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_CreateFileMoniker)(LPCWSTR, void **);
        typedef HRESULT (WINAPI *fn_CreateItemMoniker)(LPCWSTR, LPCWSTR, void **);
        typedef HRESULT (WINAPI *fn_CreateBindCtx)(DWORD, void **);
        typedef HRESULT (WINAPI *fn_CoMarshalIT)(const GUID *, void *, void **);

        fn_StgCreateDocfile pStgCrt = (fn_StgCreateDocfile)gpa("ole32.dll", "StgCreateDocfile");
        fn_StgOpenStorage   pStgOpn = (fn_StgOpenStorage)gpa("ole32.dll", "StgOpenStorage");
        fn_CreateFileMoniker pCfm   = (fn_CreateFileMoniker)gpa("ole32.dll", "CreateFileMoniker");
        fn_CreateItemMoniker pCim   = (fn_CreateItemMoniker)gpa("ole32.dll", "CreateItemMoniker");
        fn_CreateBindCtx     pCbc   = (fn_CreateBindCtx)gpa("ole32.dll", "CreateBindCtx");
        fn_CoMarshalIT       pCmit  = (fn_CoMarshalIT)gpa("ole32.dll", "CoMarshalInterThreadInterfaceInStream");

        WCHAR stg_path[MAX_PATH];
        swprintf(stg_path, MAX_PATH, L"%ls\\tt_oracle_stg_%lu.stg", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(stg_path);

        if (pStgCrt) {
            PROBE_BEGIN("p6.com.ole32.StgCreateDocfile.null_out");
                _ret = (uint32_t)pStgCrt(stg_path, 0x00001012u /*CREATE|READWRITE|SHARE_EXCLUSIVE*/, 0, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.StgCreateDocfile.bad_flag");
                void *s = NULL; _ret = (uint32_t)pStgCrt(stg_path, 0xFFFFFFFFu, 0, &s); P6_REL(s);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.StgCreateDocfile.null_name_del");
                void *s = NULL; _ret = (uint32_t)pStgCrt(NULL, 0x04001012u /*DELONREL|CREATE|RW|EXCL*/, 0, &s); P6_REL(s);
            PROBE_END();
            void * volatile stg = NULL;
            PROBE_BEGIN("p6.com.ole32.StgCreateDocfile.valid");
                void *s = NULL; _ret = (uint32_t)pStgCrt(stg_path, 0x00001012u, 0, &s); stg = s;
            PROBE_END();
            if (stg) {
                /* IStorage vtbl: [3]=CreateStream [4]=OpenStream [12]=DestroyElement [17]=Stat */
                typedef HRESULT (WINAPI *fn_CrtStm)(void *, LPCWSTR, DWORD, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *fn_OpnStm)(void *, LPCWSTR, void *, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *fn_DelEl)(void *, LPCWSTR);
                typedef HRESULT (WINAPI *fn_StgStat)(void *, void *, DWORD);
                PROBE_BEGIN("p6.com.ole32.IStorage.CreateStream.valid");
                    void *stm = NULL; _ret = (uint32_t)((fn_CrtStm)P6_VTBL(stg)[3])(stg, L"S1", 0x1012u, 0, 0, &stm); P6_REL(stm);
                PROBE_END();
                PROBE_BEGIN("p6.com.ole32.IStorage.CreateStream.bad_flag");
                    void *stm = NULL; _ret = (uint32_t)((fn_CrtStm)P6_VTBL(stg)[3])(stg, L"S2", 0xFFFFFFFFu, 0, 0, &stm); P6_REL(stm);
                PROBE_END();
                PROBE_BEGIN("p6.com.ole32.IStorage.OpenStream.missing");
                    void *stm = NULL; _ret = (uint32_t)((fn_OpnStm)P6_VTBL(stg)[4])(stg, L"NoSuch", NULL, 0x10u, 0, &stm); P6_REL(stm);
                PROBE_END();
                PROBE_BEGIN("p6.com.ole32.IStorage.DestroyElement.missing");
                    _ret = (uint32_t)((fn_DelEl)P6_VTBL(stg)[12])(stg, L"NoSuch");
                PROBE_END();
                PROBE_BEGIN("p6.com.ole32.IStorage.Stat.noname");
                    BYTE stbuf[96]; memset(stbuf, 0, sizeof stbuf);
                    _ret = (uint32_t)((fn_StgStat)P6_VTBL(stg)[17])(stg, stbuf, 1 /*STATFLAG_NONAME*/);
                PROBE_END();
                void *s = stg; P6_REL(s); stg = NULL;
            }
            DeleteFileW(stg_path);
        }
        if (pStgOpn) {
            PROBE_BEGIN("p6.com.ole32.StgOpenStorage.missing");
                void *s = NULL; _ret = (uint32_t)pStgOpn(L"C:\\__no_such_tt_6__.stg", NULL, 0x10u, NULL, 0, &s); P6_REL(s);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.StgOpenStorage.bad_flag");
                void *s = NULL; _ret = (uint32_t)pStgOpn(L"C:\\__no_such_tt_6__.stg", NULL, 0xFFFFFFFFu, NULL, 0, &s); P6_REL(s);
            PROBE_END();
        }
        void * volatile bc = NULL;
        if (pCbc) {
            PROBE_BEGIN("p6.com.ole32.CreateBindCtx.bad_rsvd");
                void *b = NULL; _ret = (uint32_t)pCbc(1, &b); P6_REL(b);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.CreateBindCtx.null_out");
                _ret = (uint32_t)pCbc(0, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.CreateBindCtx.valid");
                void *b = NULL; _ret = (uint32_t)pCbc(0, &b); bc = b;
            PROBE_END();
        }
        if (pCfm) {
            PROBE_BEGIN("p6.com.ole32.CreateFileMoniker.empty");
                void *m = NULL; _ret = (uint32_t)pCfm(L"", &m); P6_REL(m);
            PROBE_END();
            void * volatile mk = NULL;
            PROBE_BEGIN("p6.com.ole32.CreateFileMoniker.valid");
                void *m = NULL; _ret = (uint32_t)pCfm(L"C:\\tt_moniker_test.txt", &m); mk = m;
            PROBE_END();
            if (mk && bc) {
                /* IMoniker vtbl: [20]=GetDisplayName */
                typedef HRESULT (WINAPI *fn_GetDisp)(void *, void *, void *, LPWSTR *);
                PROBE_BEGIN("p6.com.ole32.IMoniker.GetDisplayName");
                    LPWSTR dn = NULL;
                    _ret = (uint32_t)((fn_GetDisp)P6_VTBL(mk)[20])(mk, bc, NULL, &dn);
                    snprintf(_extra, sizeof _extra, "eq=%d", (dn && wcscmp(dn, L"C:\\tt_moniker_test.txt") == 0) ? 1 : 0);
                    if (dn && pCoFree) pCoFree(dn);
                PROBE_END();
            }
            if (mk) { void *m = mk; P6_REL(m); mk = NULL; }
        }
        if (pCim) {
            PROBE_BEGIN("p6.com.ole32.CreateItemMoniker.null_out");
                _ret = (uint32_t)pCim(L"!", L"item", NULL);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.CreateItemMoniker.null_delim");
                void *m = NULL; _ret = (uint32_t)pCim(NULL, L"item", &m); P6_REL(m);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.CreateItemMoniker.valid");
                void *m = NULL; _ret = (uint32_t)pCim(L"!", L"item", &m); P6_REL(m);
            PROBE_END();
        }
        if (pCmit) {
            static const GUID k_iunk = { 0, 0, 0, {0xc0,0,0,0,0,0,0,0x46} };
            PROBE_BEGIN("p6.com.ole32.CoMarshalIT.null_unk");
                void *s = NULL; _ret = (uint32_t)pCmit(&k_iunk, NULL, &s); P6_REL(s);
            PROBE_END();
            PROBE_BEGIN("p6.com.ole32.CoMarshalIT.null_out");
                _ret = (uint32_t)pCmit(&k_iunk, bc, NULL);
            PROBE_END();
        }
        if (bc) { void *b = bc; P6_REL(b); bc = NULL; }

        /* oleaut32.dll: DECIMAL, CY, VariantTime, TypeLib, SysAllocStringByteLen */
        typedef struct { USHORT wReserved; BYTE scale; BYTE sign; ULONG Hi32; ULONG Lo32; ULONG Mid32; } P6_DECIMAL;
        typedef HRESULT (WINAPI *fn_VarDecFromI4)(LONG, P6_DECIMAL *);
        typedef HRESULT (WINAPI *fn_VarDecBin)(P6_DECIMAL *, P6_DECIMAL *, P6_DECIMAL *);
        typedef HRESULT (WINAPI *fn_VarCyFromR8)(double, LONGLONG *);
        typedef INT     (WINAPI *fn_StToVt)(SYSTEMTIME *, double *);
        typedef INT     (WINAPI *fn_VtToSt)(double, SYSTEMTIME *);
        typedef HRESULT (WINAPI *fn_LoadTypeLib)(LPCWSTR, void **);
        typedef HRESULT (WINAPI *fn_CreateDispTI)(void *, LCID, void **);
        typedef WCHAR * (WINAPI *fn_SysAllocByteLen)(LPCSTR, UINT);
        typedef UINT    (WINAPI *fn_SysStrByteLen)(WCHAR *);

        fn_VarDecFromI4   pDecI4  = (fn_VarDecFromI4)gpa("oleaut32.dll", "VarDecFromI4");
        fn_VarDecBin      pDecAdd = (fn_VarDecBin)gpa("oleaut32.dll", "VarDecAdd");
        fn_VarDecBin      pDecDiv = (fn_VarDecBin)gpa("oleaut32.dll", "VarDecDiv");
        fn_VarCyFromR8    pCyR8   = (fn_VarCyFromR8)gpa("oleaut32.dll", "VarCyFromR8");
        fn_StToVt         pStVt   = (fn_StToVt)gpa("oleaut32.dll", "SystemTimeToVariantTime");
        fn_VtToSt         pVtSt   = (fn_VtToSt)gpa("oleaut32.dll", "VariantTimeToSystemTime");
        fn_LoadTypeLib    pLtl    = (fn_LoadTypeLib)gpa("oleaut32.dll", "LoadTypeLib");
        fn_CreateDispTI   pCdti   = (fn_CreateDispTI)gpa("oleaut32.dll", "CreateDispTypeInfo");
        fn_SysAllocByteLen pSabl  = (fn_SysAllocByteLen)gpa("oleaut32.dll", "SysAllocStringByteLen");
        fn_SysStrByteLen  pSsbl   = (fn_SysStrByteLen)gpa("oleaut32.dll", "SysStringByteLen");

        if (pDecI4 && pDecAdd && pDecDiv) {
            P6_DECIMAL d10, d2, d0, dr;
            memset(&d10, 0, sizeof d10); memset(&d2, 0, sizeof d2);
            memset(&d0, 0, sizeof d0);  memset(&dr, 0, sizeof dr);
            PROBE_BEGIN("p6.com.oleaut32.VarDecFromI4.ok");
                _ret = (uint32_t)pDecI4(10, &d10);
                pDecI4(2, &d2); pDecI4(0, &d0);
                snprintf(_extra, sizeof _extra, "lo=%lu", (unsigned long)d10.Lo32);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.VarDecAdd.ok");
                _ret = (uint32_t)pDecAdd(&d10, &d2, &dr);
                snprintf(_extra, sizeof _extra, "lo=%lu", (unsigned long)dr.Lo32);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.VarDecDiv.ok");
                _ret = (uint32_t)pDecDiv(&d10, &d2, &dr);
                snprintf(_extra, sizeof _extra, "lo=%lu", (unsigned long)dr.Lo32);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.VarDecDiv.div_zero");
                _ret = (uint32_t)pDecDiv(&d10, &d0, &dr);
            PROBE_END();
        }
        if (pCyR8) {
            PROBE_BEGIN("p6.com.oleaut32.VarCyFromR8.overflow");
                LONGLONG cy = 0; _ret = (uint32_t)pCyR8(1e20, &cy);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.VarCyFromR8.ok");
                LONGLONG cy = 0; _ret = (uint32_t)pCyR8(12.34, &cy);
                snprintf(_extra, sizeof _extra, "cy=%lld", (long long)cy);
            PROBE_END();
        }
        if (pStVt && pVtSt) {
            SYSTEMTIME st_bad; memset(&st_bad, 0, sizeof st_bad);
            st_bad.wYear = 2020; st_bad.wMonth = 13; st_bad.wDay = 40;
            SYSTEMTIME st_ok; memset(&st_ok, 0, sizeof st_ok);
            st_ok.wYear = 2000; st_ok.wMonth = 1; st_ok.wDay = 1;
            PROBE_BEGIN("p6.com.oleaut32.SysTimeToVarTime.invalid");
                double vt = 0; _ret = (uint32_t)pStVt(&st_bad, &vt);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.SysTimeToVarTime.valid");
                double vt = 0; _ret = (uint32_t)pStVt(&st_ok, &vt);
                snprintf(_extra, sizeof _extra, "day=%d", (int)vt);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.VarTimeToSysTime.invalid");
                SYSTEMTIME o; memset(&o, 0, sizeof o); _ret = (uint32_t)pVtSt(99999999.0, &o);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.VarTimeToSysTime.valid");
                SYSTEMTIME o; memset(&o, 0, sizeof o); _ret = (uint32_t)pVtSt(36526.0, &o);
                snprintf(_extra, sizeof _extra, "y=%u m=%u d=%u", (unsigned)o.wYear, (unsigned)o.wMonth, (unsigned)o.wDay);
            PROBE_END();
        }
        if (pLtl) {
            PROBE_BEGIN("p6.com.oleaut32.LoadTypeLib.not_found");
                void *tl = NULL; _ret = (uint32_t)pLtl(L"C:\\__no_such_tt_6__.tlb", &tl); P6_REL(tl);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.LoadTypeLib.null");
                void *tl = NULL; _ret = (uint32_t)pLtl(NULL, &tl); P6_REL(tl);
            PROBE_END();
        }
        if (pCdti) {
            PROBE_BEGIN("p6.com.oleaut32.CreateDispTypeInfo.null_idata");
                void *ti = NULL; _ret = (uint32_t)pCdti(NULL, 0, &ti); P6_REL(ti);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.CreateDispTypeInfo.null_out");
                _ret = (uint32_t)pCdti(NULL, 0, NULL);
            PROBE_END();
        }
        if (pSabl && pSsbl && pSysFree) {
            PROBE_BEGIN("p6.com.oleaut32.SysAllocStringByteLen.odd_5");
                WCHAR *b = pSabl("abcde", 5);
                _ret = b ? pSsbl(b) : 0xFFFFFFFFu;
                if (b) pSysFree(b);
            PROBE_END();
            PROBE_BEGIN("p6.com.oleaut32.SysStringByteLen.null");
                _ret = pSsbl(NULL);
            PROBE_END();
        }

        /* msxml6: CLSID_DOMDocument60 + IID_IXMLDOMDocument2 */
        if (pCoCI && pSysAlloc && pSysFree) {
            static const GUID k_clsid_dom60 = { 0x88d96a05, 0xf192, 0x11d4, {0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5} };
            static const GUID k_iid_dom2    = { 0x2933bf95, 0x7b36, 0x11d2, {0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60} };
            void * volatile doc = NULL;
            PROBE_BEGIN("p6.com.msxml6.CoCreate.DOMDocument60");
                void *d = NULL; _ret = (uint32_t)pCoCI(&k_clsid_dom60, NULL, 1 /*INPROC*/, &k_iid_dom2, &d); doc = d;
            PROBE_END();
            if (doc) {
                /* IXMLDOMDocument2 vtbl: [37]=selectSingleNode [65]=loadXML */
                typedef HRESULT (WINAPI *fn_LoadXml)(void *, WCHAR *, SHORT *);
                typedef HRESULT (WINAPI *fn_SelNode)(void *, WCHAR *, void **);
                WCHAR *xml_bad = pSysAlloc(L"<a");
                WCHAR *xml_ok  = pSysAlloc(L"<a x=\"1\"/>");
                WCHAR *q_hit   = pSysAlloc(L"//a");
                WCHAR *q_miss  = pSysAlloc(L"//nope");
                PROBE_BEGIN("p6.com.msxml6.loadXML.malformed");
                    SHORT ok = -1; _ret = (uint32_t)((fn_LoadXml)P6_VTBL(doc)[65])(doc, xml_bad, &ok);
                    snprintf(_extra, sizeof _extra, "ok=%d", (int)ok);
                PROBE_END();
                PROBE_BEGIN("p6.com.msxml6.loadXML.valid");
                    SHORT ok = 0; _ret = (uint32_t)((fn_LoadXml)P6_VTBL(doc)[65])(doc, xml_ok, &ok);
                    snprintf(_extra, sizeof _extra, "ok=%d", (int)ok);
                PROBE_END();
                PROBE_BEGIN("p6.com.msxml6.selectSingleNode.hit");
                    void *n = NULL; _ret = (uint32_t)((fn_SelNode)P6_VTBL(doc)[37])(doc, q_hit, &n);
                    snprintf(_extra, sizeof _extra, "nonnull=%d", n != NULL ? 1 : 0);
                    P6_REL(n);
                PROBE_END();
                PROBE_BEGIN("p6.com.msxml6.selectSingleNode.miss");
                    void *n = NULL; _ret = (uint32_t)((fn_SelNode)P6_VTBL(doc)[37])(doc, q_miss, &n);
                    snprintf(_extra, sizeof _extra, "nonnull=%d", n != NULL ? 1 : 0);
                    P6_REL(n);
                PROBE_END();
                if (xml_bad) pSysFree(xml_bad);
                if (xml_ok)  pSysFree(xml_ok);
                if (q_hit)   pSysFree(q_hit);
                if (q_miss)  pSysFree(q_miss);
                void *d = doc; P6_REL(d); doc = NULL;
            }
        }

        /* vbscript: CLSID_VBScript + IID_IActiveScript */
        if (pCoCI) {
            static const GUID k_clsid_vbs = { 0xb54f3741, 0x5b07, 0x11cf, {0xa4,0xb0,0x00,0xaa,0x00,0x4a,0x55,0xe8} };
            static const GUID k_iid_as    = { 0xbb1a2ae1, 0xa4f9, 0x11cf, {0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64} };
            void * volatile scr = NULL;
            PROBE_BEGIN("p6.com.vbscript.CoCreate.VBScript");
                void *s = NULL; _ret = (uint32_t)pCoCI(&k_clsid_vbs, NULL, 1, &k_iid_as, &s); scr = s;
            PROBE_END();
            if (scr) {
                /* IActiveScript vtbl: [5]=SetScriptState [6]=GetScriptState [7]=Close */
                typedef HRESULT (WINAPI *fn_SetSS)(void *, DWORD);
                typedef HRESULT (WINAPI *fn_GetSS)(void *, DWORD *);
                typedef HRESULT (WINAPI *fn_Close)(void *);
                PROBE_BEGIN("p6.com.vbscript.GetScriptState.init");
                    DWORD st = 99; _ret = (uint32_t)((fn_GetSS)P6_VTBL(scr)[6])(scr, &st);
                    snprintf(_extra, sizeof _extra, "st=%lu", (unsigned long)st);
                PROBE_END();
                PROBE_BEGIN("p6.com.vbscript.SetScriptState.no_site");
                    _ret = (uint32_t)((fn_SetSS)P6_VTBL(scr)[5])(scr, 1 /*SCRIPTSTATE_STARTED*/);
                PROBE_END();
                PROBE_BEGIN("p6.com.vbscript.Close");
                    _ret = (uint32_t)((fn_Close)P6_VTBL(scr)[7])(scr);
                PROBE_END();
                void *s = scr; P6_REL(s); scr = NULL;
            }
        }

        /* combase.dll: WinRT HSTRING + Ro* */
        typedef HRESULT (WINAPI *fn_WinCrtStr)(LPCWSTR, UINT32, void **);
        typedef LPCWSTR (WINAPI *fn_WinGetBuf)(void *, UINT32 *);
        typedef HRESULT (WINAPI *fn_WinDelStr)(void *);
        typedef HRESULT (WINAPI *fn_RoInit)(int);
        typedef void    (WINAPI *fn_RoUninit)(void);
        typedef HRESULT (WINAPI *fn_RoGetAF)(void *, const GUID *, void **);

        fn_WinCrtStr pWcs  = (fn_WinCrtStr)gpa("combase.dll", "WindowsCreateString");
        fn_WinGetBuf pWgb  = (fn_WinGetBuf)gpa("combase.dll", "WindowsGetStringRawBuffer");
        fn_WinDelStr pWds  = (fn_WinDelStr)gpa("combase.dll", "WindowsDeleteString");
        fn_RoInit    pRoI  = (fn_RoInit)gpa("combase.dll", "RoInitialize");
        fn_RoUninit  pRoU  = (fn_RoUninit)gpa("combase.dll", "RoUninitialize");
        fn_RoGetAF   pRoAf = (fn_RoGetAF)gpa("combase.dll", "RoGetActivationFactory");

        if (pWcs && pWgb && pWds) {
            PROBE_BEGIN("p6.com.combase.WinCreateString.null_len5");
                void *hs = NULL; _ret = (uint32_t)pWcs(NULL, 5, &hs);
                if (hs) pWds(hs);
            PROBE_END();
            PROBE_BEGIN("p6.com.combase.WinCreateString.len0");
                void *hs = (void *)0x1; _ret = (uint32_t)pWcs(L"", 0, &hs);
                snprintf(_extra, sizeof _extra, "null=%d", hs == NULL ? 1 : 0);
                if (hs) pWds(hs);
            PROBE_END();
            PROBE_BEGIN("p6.com.combase.WinCreateString.valid");
                void *hs = NULL; _ret = (uint32_t)pWcs(L"hello", 5, &hs);
                UINT32 len = 99; LPCWSTR p = pWgb(hs, &len);
                snprintf(_extra, sizeof _extra, "len=%u eq=%d", (unsigned)len, (p && wcscmp(p, L"hello") == 0) ? 1 : 0);
                if (hs) pWds(hs);
            PROBE_END();
            PROBE_BEGIN("p6.com.combase.WinGetStringRawBuf.null");
                UINT32 len = 99; LPCWSTR p = pWgb(NULL, &len);
                _ret = (p && p[0] == 0) ? 1u : 0u;
                snprintf(_extra, sizeof _extra, "len=%u", (unsigned)len);
            PROBE_END();
            PROBE_BEGIN("p6.com.combase.WinDeleteString.null");
                _ret = (uint32_t)pWds(NULL);
            PROBE_END();
        }
        if (pRoI && pRoU) {
            PROBE_BEGIN("p6.com.combase.RoInitialize.sta_on_mta");
                _ret = (uint32_t)pRoI(0 /*RO_INIT_SINGLETHREADED*/);
            PROBE_END();
            PROBE_BEGIN("p6.com.combase.RoInitialize.mta");
                HRESULT hr = pRoI(1 /*RO_INIT_MULTITHREADED*/);
                _ret = (uint32_t)hr;
                if (SUCCEEDED(hr)) pRoU();
            PROBE_END();
        }
        if (pRoAf && pWcs && pWds) {
            static const GUID k_iunk = { 0, 0, 0, {0xc0,0,0,0,0,0,0,0x46} };
            void *hs = NULL;
            if (SUCCEEDED(pWcs(L"Windows.NoSuch.FakeClass6", 25, &hs)) && hs) {
                PROBE_BEGIN("p6.com.combase.RoGetActFactory.unknown");
                    void *f = NULL; _ret = (uint32_t)pRoAf(hs, &k_iunk, &f); P6_REL(f);
                PROBE_END();
                PROBE_BEGIN("p6.com.combase.RoGetActFactory.null_out");
                    _ret = (uint32_t)pRoAf(hs, &k_iunk, NULL);
                PROBE_END();
                pWds(hs);
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 3. UI / Controls / Dialogs / Input: user32, imm32, comctl32, comdlg32, uxtheme, riched20
     * --------------------------------------------------------------------- */
    {
        /* user32: Menu, ScrollInfo, RawInput, Keyboard, SystemMetrics */
        HMENU hm = CreateMenu();
        if (hm) {
            PROBE_BEGIN("p6.ui.user32.AppendMenuW.valid");
                _ret = (uint32_t)AppendMenuW(hm, MF_STRING, 101, L"Item1");
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.GetMenuItemCount.1");
                _ret = (uint32_t)GetMenuItemCount(hm);
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.GetMenuItemInfoW.missing_pos");
                MENUITEMINFOW mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_ID;
                _ret = (uint32_t)GetMenuItemInfoW(hm, 99, TRUE, &mi);
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.GetMenuItemInfoW.bad_cbSize");
                MENUITEMINFOW mi; memset(&mi, 0, sizeof mi); mi.cbSize = 4; mi.fMask = MIIM_ID;
                _ret = (uint32_t)GetMenuItemInfoW(hm, 0, TRUE, &mi);
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.GetMenuItemInfoW.valid");
                MENUITEMINFOW mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_ID;
                _ret = (uint32_t)GetMenuItemInfoW(hm, 0, TRUE, &mi);
                snprintf(_extra, sizeof _extra, "id=%u", (unsigned)mi.wID);
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.DestroyMenu.valid");
                _ret = (uint32_t)DestroyMenu(hm);
            PROBE_END();
        }
        PROBE_BEGIN("p6.ui.user32.DestroyMenu.bogus");
            _ret = (uint32_t)DestroyMenu((HMENU)g_bogus_h);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.GetMenuItemCount.null");
            _ret = (uint32_t)GetMenuItemCount(NULL);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.GetScrollInfo.bogus_hwnd");
            SCROLLINFO si; memset(&si, 0, sizeof si); si.cbSize = sizeof si; si.fMask = SIF_ALL;
            _ret = (uint32_t)GetScrollInfo((HWND)g_bogus_h, SB_VERT, &si);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.GetScrollInfo.bad_cbSize");
            SCROLLINFO si; memset(&si, 0, sizeof si); si.cbSize = 4; si.fMask = SIF_ALL;
            _ret = (uint32_t)GetScrollInfo(GetDesktopWindow(), SB_VERT, &si);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.SetScrollInfo.bogus_hwnd");
            SCROLLINFO si; memset(&si, 0, sizeof si); si.cbSize = sizeof si; si.fMask = SIF_POS;
            _ret = (uint32_t)SetScrollInfo((HWND)g_bogus_h, SB_VERT, &si, FALSE);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.SetScrollInfo.bad_cbSize");
            SCROLLINFO si; memset(&si, 0, sizeof si); si.cbSize = 4; si.fMask = SIF_POS;
            _ret = (uint32_t)SetScrollInfo(GetDesktopWindow(), SB_VERT, &si, FALSE);
        PROBE_END();

        typedef UINT (WINAPI *fn_GetRawDevList)(void *, UINT *, UINT);
        typedef UINT (WINAPI *fn_GetRawData)(void *, UINT, void *, UINT *, UINT);
        typedef BOOL (WINAPI *fn_RegRawDevs)(const void *, UINT, UINT);
        fn_GetRawDevList pRdl = (fn_GetRawDevList)gpa("user32.dll", "GetRawInputDeviceList");
        fn_GetRawData    pRdt = (fn_GetRawData)gpa("user32.dll", "GetRawInputData");
        fn_RegRawDevs    pRrg = (fn_RegRawDevs)gpa("user32.dll", "RegisterRawInputDevices");
        if (pRdl) {
            PROBE_BEGIN("p6.ui.user32.GetRawInputDevList.bad_cbSize");
                UINT n = 0; _ret = pRdl(NULL, &n, 4);
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.GetRawInputDevList.null_cnt");
                _ret = pRdl(NULL, NULL, sizeof(RAWINPUTDEVICELIST));
            PROBE_END();
        }
        if (pRdt) {
            PROBE_BEGIN("p6.ui.user32.GetRawInputData.null_h");
                UINT sz = 0; _ret = pRdt(NULL, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER));
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.GetRawInputData.bad_cbSize");
                UINT sz = 0; _ret = pRdt(NULL, RID_INPUT, NULL, &sz, 4);
            PROBE_END();
        }
        if (pRrg) {
            PROBE_BEGIN("p6.ui.user32.RegRawInputDevs.null");
                _ret = (uint32_t)pRrg(NULL, 1, sizeof(RAWINPUTDEVICE));
            PROBE_END();
            PROBE_BEGIN("p6.ui.user32.RegRawInputDevs.bad_cbSize");
                RAWINPUTDEVICE d; memset(&d, 0, sizeof d);
                _ret = (uint32_t)pRrg(&d, 1, 4);
            PROBE_END();
        }
        PROBE_BEGIN("p6.ui.user32.GetKeyboardLayoutNameW");
            WCHAR kln[16] = {0}; _ret = (uint32_t)GetKeyboardLayoutNameW(kln);
            snprintf(_extra, sizeof _extra, "len=%u", (unsigned)wcslen(kln));
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.MapVirtualKeyW.vk_a");
            _ret = MapVirtualKeyW('A', 0 /*MAPVK_VK_TO_VSC*/);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.MapVirtualKeyW.bad_type");
            _ret = MapVirtualKeyW('A', 99u);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.GetSystemMetrics.neg_999");
            _ret = (uint32_t)GetSystemMetrics(-999);
        PROBE_END();
        PROBE_BEGIN("p6.ui.user32.GetSystemMetrics.pos_9999");
            _ret = (uint32_t)GetSystemMetrics(9999);
        PROBE_END();

        /* imm32.dll */
        typedef void * (WINAPI *fn_ImmGetContext)(HWND);
        typedef BOOL   (WINAPI *fn_ImmReleaseContext)(HWND, void *);
        typedef void * (WINAPI *fn_ImmCreateContext)(void);
        typedef BOOL   (WINAPI *fn_ImmGetOpenStatus)(void *);
        typedef BOOL   (WINAPI *fn_ImmDestroyContext)(void *);
        typedef LONG   (WINAPI *fn_ImmGetCompStrW)(void *, DWORD, void *, DWORD);

        fn_ImmGetContext     pImmG = (fn_ImmGetContext)gpa("imm32.dll", "ImmGetContext");
        fn_ImmReleaseContext pImmR = (fn_ImmReleaseContext)gpa("imm32.dll", "ImmReleaseContext");
        fn_ImmCreateContext  pImmC = (fn_ImmCreateContext)gpa("imm32.dll", "ImmCreateContext");
        fn_ImmGetOpenStatus  pImmO = (fn_ImmGetOpenStatus)gpa("imm32.dll", "ImmGetOpenStatus");
        fn_ImmDestroyContext pImmD = (fn_ImmDestroyContext)gpa("imm32.dll", "ImmDestroyContext");
        fn_ImmGetCompStrW    pImmS = (fn_ImmGetCompStrW)gpa("imm32.dll", "ImmGetCompositionStringW");

        if (pImmG) {
            PROBE_BEGIN("p6.ui.imm32.GetContext.null");
                _ret = pImmG(NULL) != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p6.ui.imm32.GetContext.bogus");
                _ret = pImmG((HWND)g_bogus_h) != NULL ? 1u : 0u;
            PROBE_END();
        }
        if (pImmR) {
            PROBE_BEGIN("p6.ui.imm32.ReleaseContext.null_null");
                _ret = (uint32_t)pImmR(NULL, NULL);
            PROBE_END();
        }
        if (pImmC && pImmO && pImmD) {
            void * volatile himc = NULL;
            PROBE_BEGIN("p6.ui.imm32.CreateContext");
                void *h = pImmC(); himc = h; _ret = h != NULL ? 1u : 0u;
            PROBE_END();
            if (himc) {
                PROBE_BEGIN("p6.ui.imm32.GetOpenStatus.fresh");
                    _ret = (uint32_t)pImmO(himc);
                PROBE_END();
                PROBE_BEGIN("p6.ui.imm32.DestroyContext.valid");
                    _ret = (uint32_t)pImmD(himc);
                PROBE_END();
            }
            PROBE_BEGIN("p6.ui.imm32.DestroyContext.null");
                _ret = (uint32_t)pImmD(NULL);
            PROBE_END();
        }
        if (pImmS) {
            PROBE_BEGIN("p6.ui.imm32.GetCompStringW.null");
                WCHAR b[16]; _ret = (uint32_t)pImmS(NULL, 8 /*GCS_COMPSTR*/, b, sizeof b);
            PROBE_END();
        }

        /* comctl32.dll controls: SysListView32, SysTreeView32, SysTabControl32 */
        {
            typedef struct { DWORD dwSize; DWORD dwICC; } P6_ICC;
            typedef BOOL (WINAPI *fn_Icc)(const P6_ICC *);
            fn_Icc pIcc = (fn_Icc)gpa("comctl32.dll", "InitCommonControlsEx");
            if (pIcc) { P6_ICC icc = { sizeof icc, 0x0000000Bu /*LV|TV|TAB*/ }; pIcc(&icc); }

            HWND hlv = CreateWindowExW(0, L"SysListView32", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
            PROBE_BEGIN("p6.ui.comctl32.ListView.create");
                _ret = hlv != NULL ? 1u : 0u;
            PROBE_END();
            if (hlv) {
                BYTE lvi[96]; memset(lvi, 0, sizeof lvi);
                PROBE_BEGIN("p6.ui.comctl32.ListView.get_count");
                    _ret = (uint32_t)SendMessageW(hlv, 0x1004 /*LVM_GETITEMCOUNT*/, 0, 0);
                PROBE_END();
                PROBE_BEGIN("p6.ui.comctl32.ListView.get_item_oob");
                    _ret = (uint32_t)SendMessageW(hlv, 0x104B /*LVM_GETITEMW*/, 0, (LPARAM)lvi);
                PROBE_END();
                PROBE_BEGIN("p6.ui.comctl32.ListView.del_item_oob");
                    _ret = (uint32_t)SendMessageW(hlv, 0x1008 /*LVM_DELETEITEM*/, 5, 0);
                PROBE_END();
                DestroyWindow(hlv);
            }
            HWND htv = CreateWindowExW(0, L"SysTreeView32", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
            PROBE_BEGIN("p6.ui.comctl32.TreeView.get_count");
                _ret = htv ? (uint32_t)SendMessageW(htv, 0x1105 /*TVM_GETCOUNT*/, 0, 0) : 0xFFFFFFFFu;
                if (htv) DestroyWindow(htv);
            PROBE_END();
            HWND htb = CreateWindowExW(0, L"SysTabControl32", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
            PROBE_BEGIN("p6.ui.comctl32.TabControl.get_count");
                _ret = htb ? (uint32_t)SendMessageW(htb, 0x1304 /*TCM_GETITEMCOUNT*/, 0, 0) : 0xFFFFFFFFu;
                if (htb) DestroyWindow(htb);
            PROBE_END();
        }

        /* comdlg32.dll (non-interactive NULL-arg probes only!) */
        typedef BOOL  (WINAPI *fn_DlgPtr)(void *);
        typedef DWORD (WINAPI *fn_CommDlgErr)(void);
        fn_DlgPtr    pOfn = (fn_DlgPtr)gpa("comdlg32.dll", "GetOpenFileNameW");
        fn_DlgPtr    pChc = (fn_DlgPtr)gpa("comdlg32.dll", "ChooseColorW");
        fn_DlgPtr    pChf = (fn_DlgPtr)gpa("comdlg32.dll", "ChooseFontW");
        fn_CommDlgErr pCde = (fn_CommDlgErr)gpa("comdlg32.dll", "CommDlgExtendedError");
        if (pOfn && pCde) {
            PROBE_BEGIN("p6.ui.comdlg32.GetOpenFileNameW.null");
                _ret = (uint32_t)pOfn(NULL);
                snprintf(_extra, sizeof _extra, "cderr=0x%lx", (unsigned long)pCde());
            PROBE_END();
        }
        if (pChc && pCde) {
            PROBE_BEGIN("p6.ui.comdlg32.ChooseColorW.null");
                _ret = (uint32_t)pChc(NULL);
                snprintf(_extra, sizeof _extra, "cderr=0x%lx", (unsigned long)pCde());
            PROBE_END();
        }
        if (pChf && pCde) {
            PROBE_BEGIN("p6.ui.comdlg32.ChooseFontW.null");
                _ret = (uint32_t)pChf(NULL);
                snprintf(_extra, sizeof _extra, "cderr=0x%lx", (unsigned long)pCde());
            PROBE_END();
        }

        /* uxtheme.dll */
        typedef void *  (WINAPI *fn_OpenTheme)(HWND, LPCWSTR);
        typedef HRESULT (WINAPI *fn_CloseTheme)(void *);
        typedef HRESULT (WINAPI *fn_GetThemePartSz)(void *, HDC, int, int, RECT *, int, SIZE *);
        typedef BOOL    (WINAPI *fn_ThemeBool)(void);
        fn_OpenTheme     pOpTh = (fn_OpenTheme)gpa("uxtheme.dll", "OpenThemeData");
        fn_CloseTheme    pClTh = (fn_CloseTheme)gpa("uxtheme.dll", "CloseThemeData");
        fn_GetThemePartSz pGtps = (fn_GetThemePartSz)gpa("uxtheme.dll", "GetThemePartSize");
        fn_ThemeBool     pIsTa = (fn_ThemeBool)gpa("uxtheme.dll", "IsThemeActive");
        fn_ThemeBool     pIsAt = (fn_ThemeBool)gpa("uxtheme.dll", "IsAppThemed");
        if (pOpTh) {
            PROBE_BEGIN("p6.ui.uxtheme.OpenThemeData.null_hwnd");
                void *t = pOpTh(NULL, L"Button"); _ret = t != NULL ? 1u : 0u;
                if (t && pClTh) pClTh(t);
            PROBE_END();
        }
        if (pClTh) {
            PROBE_BEGIN("p6.ui.uxtheme.CloseThemeData.null");
                _ret = (uint32_t)pClTh(NULL);
            PROBE_END();
        }
        if (pGtps) {
            PROBE_BEGIN("p6.ui.uxtheme.GetThemePartSize.null");
                SIZE sz = {0, 0}; _ret = (uint32_t)pGtps(NULL, NULL, 1, 1, NULL, 1, &sz);
            PROBE_END();
        }
        if (pIsTa) {
            PROBE_BEGIN("p6.ui.uxtheme.IsThemeActive");
                _ret = (uint32_t)pIsTa();
            PROBE_END();
        }
        if (pIsAt) {
            PROBE_BEGIN("p6.ui.uxtheme.IsAppThemed");
                _ret = (uint32_t)pIsAt();
            PROBE_END();
        }

        /* riched20.dll */
        {
            void *pCts = gpa("riched20.dll", "CreateTextServices");
            PROBE_BEGIN("p6.ui.riched20.CreateTextServices.export");
                _ret = pCts != NULL ? 1u : 0u;
            PROBE_END();
            HWND hre = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
            PROBE_BEGIN("p6.ui.riched20.RichEdit20W.create");
                _ret = hre != NULL ? 1u : 0u;
            PROBE_END();
            if (hre) {
                PROBE_BEGIN("p6.ui.riched20.RichEdit20W.gettextlen");
                    _ret = (uint32_t)SendMessageW(hre, WM_GETTEXTLENGTH, 0, 0);
                PROBE_END();
                DestroyWindow(hre);
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 4. System / Hardware / Crypto / Admin:
     *    setupapi, cfgmgr32, hid, powrprof, wtsapi32, netapi32, wintrust,
     *    ncrypt, dbghelp, psapi, wevtapi, wbemprox, msi, cabinet, propsys
     * --------------------------------------------------------------------- */
    {
        /* setupapi.dll */
        typedef struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } P6_SP_DEVINFO;
        typedef HANDLE (WINAPI *fn_SdCrtList)(const GUID *, HWND);
        typedef BOOL   (WINAPI *fn_SdEnum)(HANDLE, DWORD, P6_SP_DEVINFO *);
        typedef BOOL   (WINAPI *fn_SdDest)(HANDLE);
        typedef HANDLE (WINAPI *fn_SdClassDevsW)(const GUID *, LPCWSTR, HWND, DWORD);

        fn_SdCrtList   pSdCrt = (fn_SdCrtList)gpa("setupapi.dll", "SetupDiCreateDeviceInfoList");
        fn_SdEnum      pSdEnm = (fn_SdEnum)gpa("setupapi.dll", "SetupDiEnumDeviceInfo");
        fn_SdDest      pSdDes = (fn_SdDest)gpa("setupapi.dll", "SetupDiDestroyDeviceInfoList");
        fn_SdClassDevsW pSdGd = (fn_SdClassDevsW)gpa("setupapi.dll", "SetupDiGetClassDevsW");
        if (pSdCrt && pSdEnm && pSdDes) {
            HANDLE volatile hdi = INVALID_HANDLE_VALUE;
            PROBE_BEGIN("p6.sys.setupapi.CreateDevInfoList");
                HANDLE h = pSdCrt(NULL, NULL); hdi = h; _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            PROBE_END();
            if (hdi != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p6.sys.setupapi.EnumDevInfo.empty");
                    P6_SP_DEVINFO di; memset(&di, 0, sizeof di); di.cbSize = sizeof di;
                    _ret = (uint32_t)pSdEnm(hdi, 0, &di);
                PROBE_END();
                PROBE_BEGIN("p6.sys.setupapi.EnumDevInfo.bad_cbSize");
                    P6_SP_DEVINFO di; memset(&di, 0, sizeof di); di.cbSize = 4;
                    _ret = (uint32_t)pSdEnm(hdi, 0, &di);
                PROBE_END();
                pSdDes(hdi);
            }
            PROBE_BEGIN("p6.sys.setupapi.DestroyDevInfoList.invalid");
                _ret = (uint32_t)pSdDes(INVALID_HANDLE_VALUE);
            PROBE_END();
        }
        if (pSdGd && pSdDes) {
            PROBE_BEGIN("p6.sys.setupapi.GetClassDevsW.bad_flags");
                HANDLE h = pSdGd(NULL, NULL, NULL, 0xFFFF0000u);
                _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
                if (h != INVALID_HANDLE_VALUE) pSdDes(h);
            PROBE_END();
        }

        /* cfgmgr32.dll */
        typedef DWORD (WINAPI *fn_CmLocateW)(DWORD *, LPWSTR, ULONG);
        typedef DWORD (WINAPI *fn_CmParent)(DWORD *, DWORD, ULONG);
        fn_CmLocateW pCmLoc = (fn_CmLocateW)gpa("cfgmgr32.dll", "CM_Locate_DevNodeW");
        fn_CmParent  pCmPar = (fn_CmParent)gpa("cfgmgr32.dll", "CM_Get_Parent");
        if (pCmLoc) {
            WCHAR bad_id[] = L"ROOT\\__NO_SUCH_DEV_6__\\0000";
            PROBE_BEGIN("p6.sys.cfgmgr32.LocateDevNodeW.bad_id");
                DWORD dn = 0; _ret = pCmLoc(&dn, bad_id, 0);
            PROBE_END();
            PROBE_BEGIN("p6.sys.cfgmgr32.LocateDevNodeW.bad_flags");
                DWORD dn = 0; _ret = pCmLoc(&dn, NULL, 0xFFFFu);
            PROBE_END();
        }
        if (pCmPar) {
            PROBE_BEGIN("p6.sys.cfgmgr32.GetParent.bad_devinst");
                DWORD p = 0; _ret = pCmPar(&p, 0xFFFFFFFFu, 0);
            PROBE_END();
        }

        /* hid.dll */
        typedef struct { ULONG Size; USHORT VendorID; USHORT ProductID; USHORT VersionNumber; } P6_HIDD_ATTR;
        typedef void     (WINAPI *fn_HidGuid)(GUID *);
        typedef BOOLEAN  (WINAPI *fn_HidAttr)(HANDLE, P6_HIDD_ATTR *);
        typedef NTSTATUS (WINAPI *fn_HidCaps)(void *, void *);
        fn_HidGuid pHidG = (fn_HidGuid)gpa("hid.dll", "HidD_GetHidGuid");
        fn_HidAttr pHidA = (fn_HidAttr)gpa("hid.dll", "HidD_GetAttributes");
        fn_HidCaps pHidC = (fn_HidCaps)gpa("hid.dll", "HidP_GetCaps");
        if (pHidG) {
            PROBE_BEGIN("p6.sys.hid.GetHidGuid");
                GUID g; memset(&g, 0, sizeof g); pHidG(&g);
                _ret = (g.Data1 == 0x4d1e55b2u) ? 1u : 0u;
            PROBE_END();
        }
        if (pHidA) {
            PROBE_BEGIN("p6.sys.hid.GetAttributes.invalid_h");
                P6_HIDD_ATTR a; memset(&a, 0, sizeof a); a.Size = sizeof a;
                _ret = (uint32_t)pHidA(INVALID_HANDLE_VALUE, &a);
            PROBE_END();
            PROBE_BEGIN("p6.sys.hid.GetAttributes.bad_size");
                P6_HIDD_ATTR a; memset(&a, 0, sizeof a); a.Size = 2;
                _ret = (uint32_t)pHidA(INVALID_HANDLE_VALUE, &a);
            PROBE_END();
        }
        if (pHidC) {
            PROBE_BEGIN("p6.sys.hid.HidP_GetCaps.null_ppd");
                BYTE caps[128]; memset(caps, 0, sizeof caps);
                _ret = (uint32_t)pHidC(NULL, caps);
            PROBE_END();
        }

        /* powrprof.dll */
        typedef NTSTATUS (WINAPI *fn_CallNtPow)(int, void *, ULONG, void *, ULONG);
        typedef DWORD    (WINAPI *fn_PowActive)(HKEY, GUID **);
        fn_CallNtPow pNtPow = (fn_CallNtPow)gpa("powrprof.dll", "CallNtPowerInformation");
        fn_PowActive pPowAc = (fn_PowActive)gpa("powrprof.dll", "PowerGetActiveScheme");
        if (pNtPow) {
            PROBE_BEGIN("p6.sys.powrprof.CallNtPowerInfo.bad_level");
                BYTE b[64]; _ret = (uint32_t)pNtPow(99, NULL, 0, b, sizeof b);
            PROBE_END();
            PROBE_BEGIN("p6.sys.powrprof.CallNtPowerInfo.small_buf");
                BYTE b[1]; _ret = (uint32_t)pNtPow(4 /*SystemPowerCapabilities*/, NULL, 0, b, 1);
            PROBE_END();
        }
        if (pPowAc) {
            PROBE_BEGIN("p6.sys.powrprof.PowerGetActiveScheme.null_out");
                _ret = pPowAc(NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.sys.powrprof.PowerGetActiveScheme.valid");
                GUID *g = NULL; _ret = pPowAc(NULL, &g);
                snprintf(_extra, sizeof _extra, "nonnull=%d", g != NULL ? 1 : 0);
                if (g) LocalFree(g);
            PROBE_END();
        }

        /* wtsapi32.dll */
        typedef BOOL (WINAPI *fn_WtsQueryW)(HANDLE, DWORD, int, LPWSTR *, DWORD *);
        typedef void (WINAPI *fn_WtsFree)(void *);
        fn_WtsQueryW pWtsQ = (fn_WtsQueryW)gpa("wtsapi32.dll", "WTSQuerySessionInformationW");
        fn_WtsFree   pWtsF = (fn_WtsFree)gpa("wtsapi32.dll", "WTSFreeMemory");
        if (pWtsQ && pWtsF) {
            PROBE_BEGIN("p6.sys.wtsapi32.QuerySessionW.bad_sess");
                LPWSTR p = NULL; DWORD nb = 0;
                _ret = (uint32_t)pWtsQ(NULL, 999999u, 5 /*WTSUserName*/, &p, &nb);
                if (p) pWtsF(p);
            PROBE_END();
            PROBE_BEGIN("p6.sys.wtsapi32.QuerySessionW.bad_class");
                LPWSTR p = NULL; DWORD nb = 0;
                _ret = (uint32_t)pWtsQ(NULL, (DWORD)-1, 999, &p, &nb);
                if (p) pWtsF(p);
            PROBE_END();
        }
        if (pWtsF) {
            PROBE_BEGIN("p6.sys.wtsapi32.WTSFreeMemory.null");
                pWtsF(NULL); _ret = 1u;
            PROBE_END();
        }

        /* netapi32.dll */
        typedef DWORD (WINAPI *fn_NetAlloc)(DWORD, void **);
        typedef DWORD (WINAPI *fn_NetSize)(void *, DWORD *);
        typedef DWORD (WINAPI *fn_NetFree)(void *);
        fn_NetAlloc pNetA = (fn_NetAlloc)gpa("netapi32.dll", "NetApiBufferAllocate");
        fn_NetSize  pNetS = (fn_NetSize)gpa("netapi32.dll", "NetApiBufferSize");
        fn_NetFree  pNetF = (fn_NetFree)gpa("netapi32.dll", "NetApiBufferFree");
        if (pNetA && pNetS && pNetF) {
            void * volatile nb = NULL;
            PROBE_BEGIN("p6.sys.netapi32.BufferAllocate.64");
                void *p = NULL; _ret = pNetA(64, &p); nb = p;
            PROBE_END();
            if (nb) {
                PROBE_BEGIN("p6.sys.netapi32.BufferSize.64");
                    DWORD sz = 0; _ret = pNetS(nb, &sz);
                    snprintf(_extra, sizeof _extra, "sz=%lu", (unsigned long)sz);
                PROBE_END();
                PROBE_BEGIN("p6.sys.netapi32.BufferFree.valid");
                    _ret = pNetF(nb);
                PROBE_END();
            }
            PROBE_BEGIN("p6.sys.netapi32.BufferAllocate.null_out");
                _ret = pNetA(64, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.sys.netapi32.BufferFree.null");
                _ret = pNetF(NULL);
            PROBE_END();
        }

        /* wintrust.dll */
        typedef LONG (WINAPI *fn_WinVerifyTrust)(HWND, GUID *, void *);
        fn_WinVerifyTrust pWvt = (fn_WinVerifyTrust)gpa("wintrust.dll", "WinVerifyTrust");
        if (pWvt) {
            GUID bogus_act = { 0x11112222, 0x3333, 0x4444, {0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc} };
            PROBE_BEGIN("p6.sys.wintrust.WinVerifyTrust.null_both");
                _ret = (uint32_t)pWvt(NULL, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.sys.wintrust.WinVerifyTrust.bogus_action");
                _ret = (uint32_t)pWvt(NULL, &bogus_act, NULL);
            PROBE_END();
        }

        /* ncrypt.dll */
        typedef LONG (WINAPI *fn_NcOpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
        typedef LONG (WINAPI *fn_NcOpenKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, DWORD, DWORD);
        typedef LONG (WINAPI *fn_NcFreeObj)(ULONG_PTR);
        fn_NcOpenProv pNcOp = (fn_NcOpenProv)gpa("ncrypt.dll", "NCryptOpenStorageProvider");
        fn_NcOpenKey  pNcOk = (fn_NcOpenKey)gpa("ncrypt.dll", "NCryptOpenKey");
        fn_NcFreeObj  pNcFr = (fn_NcFreeObj)gpa("ncrypt.dll", "NCryptFreeObject");
        if (pNcOp && pNcOk && pNcFr) {
            volatile ULONG_PTR prov = 0;
            PROBE_BEGIN("p6.sys.ncrypt.OpenStorageProv.ms_ksp");
                ULONG_PTR h = 0; _ret = (uint32_t)pNcOp(&h, L"Microsoft Software Key Storage Provider", 0);
                prov = h;
            PROBE_END();
            if (prov) {
                PROBE_BEGIN("p6.sys.ncrypt.OpenKey.missing");
                    ULONG_PTR kh = 0; _ret = (uint32_t)pNcOk(prov, &kh, L"__NoSuchTTKey6__", 0, 0);
                    if (kh) pNcFr(kh);
                PROBE_END();
                PROBE_BEGIN("p6.sys.ncrypt.FreeObject.valid");
                    _ret = (uint32_t)pNcFr(prov);
                PROBE_END();
            }
            PROBE_BEGIN("p6.sys.ncrypt.FreeObject.zero");
                _ret = (uint32_t)pNcFr(0);
            PROBE_END();
        }

        /* dbghelp.dll */
        typedef BOOL   (WINAPI *fn_SymInit)(HANDLE, LPCSTR, BOOL);
        typedef BOOL   (WINAPI *fn_SymClean)(HANDLE);
        typedef BOOL   (WINAPI *fn_SymFromAddr)(HANDLE, uint64_t, uint64_t *, void *);
        typedef void * (WINAPI *fn_ImgNtHdr)(void *);
        typedef void * (WINAPI *fn_ImgRva)(void *, void *, ULONG, void **);
        fn_SymInit     pSymI = (fn_SymInit)gpa("dbghelp.dll", "SymInitialize");
        fn_SymClean    pSymC = (fn_SymClean)gpa("dbghelp.dll", "SymCleanup");
        fn_SymFromAddr pSymA = (fn_SymFromAddr)gpa("dbghelp.dll", "SymFromAddr");
        fn_ImgNtHdr    pImgN = (fn_ImgNtHdr)gpa("dbghelp.dll", "ImageNtHeader");
        fn_ImgRva      pImgR = (fn_ImgRva)gpa("dbghelp.dll", "ImageRvaToVa");
        if (pSymI && pSymC) {
            PROBE_BEGIN("p6.sys.dbghelp.SymInitialize.bogus");
                _ret = (uint32_t)pSymI(g_bogus_h, NULL, TRUE);
                if (_ret) pSymC(g_bogus_h);
            PROBE_END();
            PROBE_BEGIN("p6.sys.dbghelp.SymCleanup.bogus");
                _ret = (uint32_t)pSymC(g_bogus_h);
            PROBE_END();
        }
        if (pSymA) {
            PROBE_BEGIN("p6.sys.dbghelp.SymFromAddr.uninit");
                struct { ULONG sz; BYTE pad[128]; } si; memset(&si, 0, sizeof si); si.sz = 88;
                uint64_t disp = 0;
                _ret = (uint32_t)pSymA(g_bogus_h, 0x1000, &disp, &si);
            PROBE_END();
        }
        if (pImgN) {
            PROBE_BEGIN("p6.sys.dbghelp.ImageNtHeader.null");
                _ret = pImgN(NULL) != NULL ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p6.sys.dbghelp.ImageNtHeader.self");
                _ret = pImgN(GetModuleHandleA(NULL)) != NULL ? 1u : 0u;
            PROBE_END();
        }
        if (pImgR) {
            PROBE_BEGIN("p6.sys.dbghelp.ImageRvaToVa.null");
                _ret = pImgR(NULL, NULL, 0, NULL) != NULL ? 1u : 0u;
            PROBE_END();
        }

        /* psapi.dll */
        typedef struct {
            DWORD cb, PageFaultCount;
            SIZE_T PeakWS, WS, QuotaPeakPP, QuotaPP, QuotaPeakNPP, QuotaNPP, Pagefile, PeakPagefile;
        } P6_PMC;
        typedef struct { void *Base; DWORD Size; void *Entry; } P6_MODINFO;
        typedef BOOL (WINAPI *fn_GetPmi)(HANDLE, P6_PMC *, DWORD);
        typedef BOOL (WINAPI *fn_GetModI)(HANDLE, HMODULE, P6_MODINFO *, DWORD);
        typedef BOOL (WINAPI *fn_EnumMod)(HANDLE, HMODULE *, DWORD, DWORD *);
        fn_GetPmi  pPmi  = (fn_GetPmi)gpa("psapi.dll", "GetProcessMemoryInfo");
        fn_GetModI pModI = (fn_GetModI)gpa("psapi.dll", "GetModuleInformation");
        fn_EnumMod pEnmM = (fn_EnumMod)gpa("psapi.dll", "EnumProcessModules");
        if (pPmi) {
            PROBE_BEGIN("p6.sys.psapi.GetProcMemInfo.bogus_h");
                P6_PMC pmc; memset(&pmc, 0, sizeof pmc); pmc.cb = sizeof pmc;
                _ret = (uint32_t)pPmi(g_bogus_h, &pmc, sizeof pmc);
            PROBE_END();
            PROBE_BEGIN("p6.sys.psapi.GetProcMemInfo.bad_cb");
                P6_PMC pmc; memset(&pmc, 0, sizeof pmc); pmc.cb = 4;
                _ret = (uint32_t)pPmi(GetCurrentProcess(), &pmc, 4);
            PROBE_END();
        }
        if (pModI) {
            PROBE_BEGIN("p6.sys.psapi.GetModInfo.bogus_h");
                P6_MODINFO mi; memset(&mi, 0, sizeof mi);
                _ret = (uint32_t)pModI(g_bogus_h, GetModuleHandleA(NULL), &mi, sizeof mi);
            PROBE_END();
            PROBE_BEGIN("p6.sys.psapi.GetModInfo.bad_cb");
                P6_MODINFO mi; memset(&mi, 0, sizeof mi);
                _ret = (uint32_t)pModI(GetCurrentProcess(), GetModuleHandleA(NULL), &mi, 4);
            PROBE_END();
        }
        if (pEnmM) {
            PROBE_BEGIN("p6.sys.psapi.EnumProcModules.bogus_h");
                HMODULE ms[4]; DWORD need = 0;
                _ret = (uint32_t)pEnmM(g_bogus_h, ms, sizeof ms, &need);
            PROBE_END();
            PROBE_BEGIN("p6.sys.psapi.EnumProcModules.null_needed");
                HMODULE ms[4];
                _ret = (uint32_t)pEnmM(GetCurrentProcess(), ms, sizeof ms, NULL);
            PROBE_END();
        }

        /* wevtapi.dll */
        typedef HANDLE (WINAPI *fn_EvtOpenCh)(HANDLE, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *fn_EvtClose)(HANDLE);
        fn_EvtOpenCh pEvtO = (fn_EvtOpenCh)gpa("wevtapi.dll", "EvtOpenChannelConfig");
        fn_EvtClose  pEvtC = (fn_EvtClose)gpa("wevtapi.dll", "EvtClose");
        if (pEvtO && pEvtC) {
            PROBE_BEGIN("p6.sys.wevtapi.OpenChannelCfg.missing");
                HANDLE h = pEvtO(NULL, L"__NoSuchTTChannel6__", 0); _ret = h != NULL ? 1u : 0u;
                if (h) pEvtC(h);
            PROBE_END();
            PROBE_BEGIN("p6.sys.wevtapi.OpenChannelCfg.null");
                HANDLE h = pEvtO(NULL, NULL, 0); _ret = h != NULL ? 1u : 0u;
                if (h) pEvtC(h);
            PROBE_END();
            PROBE_BEGIN("p6.sys.wevtapi.EvtClose.null");
                _ret = (uint32_t)pEvtC(NULL);
            PROBE_END();
        }

        /* wbemprox.dll: CLSID_WbemLocator + IID_IWbemLocator */
        if (pCoCI && pSysAlloc && pSysFree) {
            static const GUID k_clsid_wbem = { 0x4590f811, 0x1d3a, 0x11d0, {0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
            static const GUID k_iid_wbem   = { 0xdc12a687, 0x737f, 0x11cf, {0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
            void * volatile loc = NULL;
            PROBE_BEGIN("p6.sys.wbemprox.CoCreate.WbemLocator");
                void *l = NULL; _ret = (uint32_t)pCoCI(&k_clsid_wbem, NULL, 1, &k_iid_wbem, &l); loc = l;
            PROBE_END();
            if (loc) {
                /* IWbemLocator vtbl: [3]=ConnectServer */
                typedef HRESULT (WINAPI *fn_ConnSrv)(void *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, LONG, WCHAR *, void *, void **);
                WCHAR *ns = pSysAlloc(L"ROOT\\__NoSuchTTNS6__");
                PROBE_BEGIN("p6.sys.wbemprox.ConnectServer.bad_ns");
                    void *svc = NULL;
                    _ret = (uint32_t)((fn_ConnSrv)P6_VTBL(loc)[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
                    P6_REL(svc);
                PROBE_END();
                if (ns) pSysFree(ns);
                void *l = loc; P6_REL(l); loc = NULL;
            }
        }

        /* msi.dll */
        typedef UINT (WINAPI *fn_MsiOpenDbW)(LPCWSTR, LPCWSTR, ULONG *);
        typedef UINT (WINAPI *fn_MsiOpenViewW)(ULONG, LPCWSTR, ULONG *);
        typedef UINT (WINAPI *fn_MsiViewExec)(ULONG, ULONG);
        typedef UINT (WINAPI *fn_MsiViewFetch)(ULONG, ULONG *);
        typedef UINT (WINAPI *fn_MsiClose)(ULONG);

        fn_MsiOpenDbW   pMsiDb  = (fn_MsiOpenDbW)gpa("msi.dll", "MsiOpenDatabaseW");
        fn_MsiOpenViewW pMsiVw  = (fn_MsiOpenViewW)gpa("msi.dll", "MsiDatabaseOpenViewW");
        fn_MsiViewExec  pMsiEx  = (fn_MsiViewExec)gpa("msi.dll", "MsiViewExecute");
        fn_MsiViewFetch pMsiFt  = (fn_MsiViewFetch)gpa("msi.dll", "MsiViewFetch");
        fn_MsiClose     pMsiCl  = (fn_MsiClose)gpa("msi.dll", "MsiCloseHandle");

        if (pMsiDb && pMsiVw && pMsiEx && pMsiFt && pMsiCl) {
            WCHAR msi_path[MAX_PATH];
            swprintf(msi_path, MAX_PATH, L"%ls\\tt_oracle_msi_%lu.msi", g_tmp_dir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(msi_path);

            PROBE_BEGIN("p6.sys.msi.OpenDatabaseW.not_found");
                ULONG db = 0; _ret = pMsiDb(L"C:\\__no_such_tt_6__.msi", (LPCWSTR)(uintptr_t)0 /*READONLY*/, &db);
                if (db) pMsiCl(db);
            PROBE_END();
            volatile ULONG hdb = 0;
            PROBE_BEGIN("p6.sys.msi.OpenDatabaseW.create_direct");
                ULONG db = 0; _ret = pMsiDb(msi_path, (LPCWSTR)(uintptr_t)4 /*MSIDBOPEN_CREATEDIRECT*/, &db);
                hdb = db;
            PROBE_END();
            if (hdb) {
                PROBE_BEGIN("p6.sys.msi.OpenViewW.bad_sql");
                    ULONG vw = 0; _ret = pMsiVw(hdb, L"NOT VALID SQL ???", &vw);
                    if (vw) pMsiCl(vw);
                PROBE_END();
                volatile ULONG hvw_c = 0;
                PROBE_BEGIN("p6.sys.msi.OpenViewW.create_table");
                    ULONG vw = 0; _ret = pMsiVw(hdb, L"CREATE TABLE `T1` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)", &vw);
                    hvw_c = vw;
                PROBE_END();
                if (hvw_c) {
                    PROBE_BEGIN("p6.sys.msi.ViewExecute.create_table");
                        _ret = pMsiEx(hvw_c, 0);
                    PROBE_END();
                    pMsiCl(hvw_c);
                }
                volatile ULONG hvw_s = 0;
                PROBE_BEGIN("p6.sys.msi.OpenViewW.select");
                    ULONG vw = 0; _ret = pMsiVw(hdb, L"SELECT `K` FROM `T1`", &vw);
                    hvw_s = vw;
                PROBE_END();
                if (hvw_s) {
                    PROBE_BEGIN("p6.sys.msi.ViewExecute.select");
                        _ret = pMsiEx(hvw_s, 0);
                    PROBE_END();
                    PROBE_BEGIN("p6.sys.msi.ViewFetch.empty");
                        ULONG rec = 0; _ret = pMsiFt(hvw_s, &rec);
                        if (rec) pMsiCl(rec);
                    PROBE_END();
                    pMsiCl(hvw_s);
                }
                pMsiCl(hdb);
            }
            DeleteFileW(msi_path);
            PROBE_BEGIN("p6.sys.msi.CloseHandle.bogus");
                _ret = pMsiCl(0xdeadbeefu);
            PROBE_END();
        }

        /* cabinet.dll (DIAMONDAPI = __cdecl!) */
        typedef void * (__cdecl *fn_FdiCreate)(void *, void *, void *, void *, void *, void *, void *, int, void *);
        typedef BOOL   (__cdecl *fn_FdiDestroy)(void *);
        fn_FdiCreate  pFdiC = (fn_FdiCreate)gpa("cabinet.dll", "FDICreate");
        fn_FdiDestroy pFdiD = (fn_FdiDestroy)gpa("cabinet.dll", "FDIDestroy");
        if (pFdiC) {
            PROBE_BEGIN("p6.sys.cabinet.FDICreate.null_cbs");
                int erf[3] = {0, 0, 0};
                void *h = pFdiC(NULL, NULL, NULL, NULL, NULL, NULL, NULL, -1, erf);
                _ret = h != NULL ? 1u : 0u;
                if (h && pFdiD) pFdiD(h);
            PROBE_END();
        }
        if (pFdiD) {
            PROBE_BEGIN("p6.sys.cabinet.FDIDestroy.null");
                _ret = (uint32_t)pFdiD(NULL);
            PROBE_END();
        }

        /* propsys.dll + ole32!PropVariantClear */
        typedef struct { GUID fmtid; DWORD pid; } P6_PROPKEY;
        typedef struct { WORD vt, r1, r2, r3; union { LONGLONG ll; void *p; struct { ULONG c; void *p; } v; } u; } P6_PROPVAR;
        typedef HRESULT (WINAPI *fn_PsKeyFromName)(LPCWSTR, P6_PROPKEY *);
        typedef HRESULT (WINAPI *fn_InitPvStrVec)(const LPCWSTR *, ULONG, P6_PROPVAR *);
        typedef HRESULT (WINAPI *fn_PvClear)(P6_PROPVAR *);

        fn_PsKeyFromName pPsKey = (fn_PsKeyFromName)gpa("propsys.dll", "PSGetPropertyKeyFromName");
        fn_InitPvStrVec  pPvVec = (fn_InitPvStrVec)gpa("propsys.dll", "InitPropVariantFromStringVector");
        fn_PvClear       pPvClr = (fn_PvClear)gpa("ole32.dll", "PropVariantClear");

        if (pPsKey) {
            PROBE_BEGIN("p6.sys.propsys.GetPropKey.title");
                P6_PROPKEY pk; memset(&pk, 0, sizeof pk);
                _ret = (uint32_t)pPsKey(L"System.Title", &pk);
                snprintf(_extra, sizeof _extra, "pid=%lu", (unsigned long)pk.pid);
            PROBE_END();
            PROBE_BEGIN("p6.sys.propsys.GetPropKey.unknown");
                P6_PROPKEY pk; memset(&pk, 0, sizeof pk);
                _ret = (uint32_t)pPsKey(L"System.__NoSuchProp6__", &pk);
            PROBE_END();
            PROBE_BEGIN("p6.sys.propsys.GetPropKey.null_out");
                _ret = (uint32_t)pPsKey(L"System.Title", NULL);
            PROBE_END();
            PROBE_BEGIN("p6.sys.propsys.GetPropKey.null_name");
                P6_PROPKEY pk; memset(&pk, 0, sizeof pk);
                _ret = (uint32_t)pPsKey(NULL, &pk);
            PROBE_END();
        }
        if (pPvClr) {
            PROBE_BEGIN("p6.sys.propsys.PropVariantClear.empty");
                P6_PROPVAR pv; memset(&pv, 0, sizeof pv);
                _ret = (uint32_t)pPvClr(&pv);
            PROBE_END();
            PROBE_BEGIN("p6.sys.propsys.PropVariantClear.null");
                _ret = (uint32_t)pPvClr(NULL);
            PROBE_END();
            if (pPvVec) {
                PROBE_BEGIN("p6.sys.propsys.InitPropVarStrVec.valid");
                    LPCWSTR arr[1] = { L"hello" };
                    P6_PROPVAR pv; memset(&pv, 0, sizeof pv);
                    _ret = (uint32_t)pPvVec(arr, 1, &pv);
                    snprintf(_extra, sizeof _extra, "vt=0x%x", (unsigned)pv.vt);
                    pPvClr(&pv);
                PROBE_END();
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 5. Audio / Media Deeper Runtime: WASAPI, xaudio2_9, mfreadwrite, dshow, avrt
     * --------------------------------------------------------------------- */
    {
        /* WASAPI: CLSID_MMDeviceEnumerator + IID_IMMDeviceEnumerator */
        if (pCoCI) {
            static const GUID k_clsid_mmdev = { 0xbcde0395, 0xe52f, 0x467c, {0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e} };
            static const GUID k_iid_mmdev   = { 0xa95664d2, 0x9614, 0x4f35, {0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6} };
            void * volatile mmde = NULL;
            PROBE_BEGIN("p6.media.wasapi.CoCreate.MMDevEnum");
                void *m = NULL; _ret = (uint32_t)pCoCI(&k_clsid_mmdev, NULL, 1, &k_iid_mmdev, &m); mmde = m;
            PROBE_END();
            if (mmde) {
                /* IMMDeviceEnumerator vtbl: [4]=GetDefaultAudioEndpoint [5]=GetDevice */
                typedef HRESULT (WINAPI *fn_GetDefEp)(void *, int, int, void **);
                typedef HRESULT (WINAPI *fn_GetDev)(void *, LPCWSTR, void **);
                PROBE_BEGIN("p6.media.wasapi.GetDevice.missing");
                    void *d = NULL; _ret = (uint32_t)((fn_GetDev)P6_VTBL(mmde)[5])(mmde, L"__no_such_dev_6__", &d); P6_REL(d);
                PROBE_END();
                PROBE_BEGIN("p6.media.wasapi.GetDevice.null_id");
                    void *d = NULL; _ret = (uint32_t)((fn_GetDev)P6_VTBL(mmde)[5])(mmde, NULL, &d); P6_REL(d);
                PROBE_END();
                PROBE_BEGIN("p6.media.wasapi.GetDefaultEndpoint.bad_flow");
                    void *d = NULL; _ret = (uint32_t)((fn_GetDefEp)P6_VTBL(mmde)[4])(mmde, 99, 0, &d); P6_REL(d);
                PROBE_END();
                PROBE_BEGIN("p6.media.wasapi.GetDefaultEndpoint.bad_role");
                    void *d = NULL; _ret = (uint32_t)((fn_GetDefEp)P6_VTBL(mmde)[4])(mmde, 0, 99, &d); P6_REL(d);
                PROBE_END();
                void *m = mmde; P6_REL(m); mmde = NULL;
            }
        }

        /* xaudio2_9.dll */
        typedef HRESULT (WINAPI *fn_XAudio2Create)(void **, UINT32, UINT32);
        fn_XAudio2Create pXa2 = (fn_XAudio2Create)gpa("xaudio2_9.dll", "XAudio2Create");
        if (pXa2) {
            PROBE_BEGIN("p6.media.xaudio2.Create.null_out");
                _ret = (uint32_t)pXa2(NULL, 0, 1u);
            PROBE_END();
            PROBE_BEGIN("p6.media.xaudio2.Create.bad_flags");
                void *x = NULL; _ret = (uint32_t)pXa2(&x, 0xFFFFu, 1u); P6_REL(x);
            PROBE_END();
            PROBE_BEGIN("p6.media.xaudio2.Create.bad_proc_0");
                void *x = NULL; _ret = (uint32_t)pXa2(&x, 0, 0u); P6_REL(x);
            PROBE_END();
            void * volatile xa = NULL;
            PROBE_BEGIN("p6.media.xaudio2.Create.valid");
                void *x = NULL; _ret = (uint32_t)pXa2(&x, 0, 1u); xa = x;
            PROBE_END();
            if (xa) {
                /* IXAudio2 vtbl: [5]=CreateSourceVoice */
                typedef HRESULT (WINAPI *fn_CrtSrcV)(void *, void **, const void *, UINT32, float, void *, const void *, const void *);
                PROBE_BEGIN("p6.media.xaudio2.CreateSourceVoice.null_fmt");
                    void *sv = NULL;
                    _ret = (uint32_t)((fn_CrtSrcV)P6_VTBL(xa)[5])(xa, &sv, NULL, 0, 2.0f, NULL, NULL, NULL);
                PROBE_END();
                void *x = xa; P6_REL(x); xa = NULL;
            }
        }

        /* mfreadwrite.dll */
        typedef HRESULT (WINAPI *fn_MfStart6)(ULONG, DWORD);
        typedef HRESULT (WINAPI *fn_MfShut6)(void);
        typedef HRESULT (WINAPI *fn_MfReaderUrl)(LPCWSTR, void *, void **);
        fn_MfStart6    pMfS6 = (fn_MfStart6)gpa("mfplat.dll", "MFStartup");
        fn_MfShut6     pMfE6 = (fn_MfShut6)gpa("mfplat.dll", "MFShutdown");
        fn_MfReaderUrl pMfRd = (fn_MfReaderUrl)gpa("mfreadwrite.dll", "MFCreateSourceReaderFromURL");
        if (pMfRd) {
            volatile int mf6_up = (pMfS6 && SUCCEEDED(pMfS6(0x00020070u, 0))) ? 1 : 0;
            PROBE_BEGIN("p6.media.mfreadwrite.FromURL.missing");
                void *r = NULL; _ret = (uint32_t)pMfRd(L"C:\\__no_such_media_6__.mp4", NULL, &r); P6_REL(r);
            PROBE_END();
            PROBE_BEGIN("p6.media.mfreadwrite.FromURL.null_out");
                _ret = (uint32_t)pMfRd(L"C:\\__no_such_media_6__.mp4", NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p6.media.mfreadwrite.FromURL.null_url");
                void *r = NULL; _ret = (uint32_t)pMfRd(NULL, NULL, &r); P6_REL(r);
            PROBE_END();
            if (mf6_up && pMfE6) pMfE6();
        }

        /* dshow (quartz.dll): CLSID_FilterGraph + IID_IGraphBuilder */
        if (pCoCI) {
            static const GUID k_clsid_fg = { 0xe436ebb3, 0x524f, 0x11ce, {0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70} };
            static const GUID k_iid_gb   = { 0x56a868a9, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70} };
            void * volatile gb = NULL;
            PROBE_BEGIN("p6.media.dshow.CoCreate.FilterGraph");
                void *g = NULL; _ret = (uint32_t)pCoCI(&k_clsid_fg, NULL, 1, &k_iid_gb, &g); gb = g;
            PROBE_END();
            if (gb) {
                /* IGraphBuilder vtbl: [6]=FindFilterByName [13]=RenderFile */
                typedef HRESULT (WINAPI *fn_FindFlt)(void *, LPCWSTR, void **);
                typedef HRESULT (WINAPI *fn_RenderF)(void *, LPCWSTR, LPCWSTR);
                PROBE_BEGIN("p6.media.dshow.RenderFile.missing");
                    _ret = (uint32_t)((fn_RenderF)P6_VTBL(gb)[13])(gb, L"C:\\__no_such_media_6__.mp4", NULL);
                PROBE_END();
                PROBE_BEGIN("p6.media.dshow.RenderFile.null");
                    _ret = (uint32_t)((fn_RenderF)P6_VTBL(gb)[13])(gb, NULL, NULL);
                PROBE_END();
                PROBE_BEGIN("p6.media.dshow.FindFilterByName.missing");
                    void *f = NULL; _ret = (uint32_t)((fn_FindFlt)P6_VTBL(gb)[6])(gb, L"__none_6__", &f); P6_REL(f);
                PROBE_END();
                PROBE_BEGIN("p6.media.dshow.FindFilterByName.null_out");
                    _ret = (uint32_t)((fn_FindFlt)P6_VTBL(gb)[6])(gb, L"__none_6__", NULL);
                PROBE_END();
                void *g = gb; P6_REL(g); gb = NULL;
            }
        }

        /* avrt.dll */
        typedef HANDLE (WINAPI *fn_AvSetMmW)(LPCWSTR, DWORD *);
        typedef BOOL   (WINAPI *fn_AvRevMm)(HANDLE);
        fn_AvSetMmW pAvS = (fn_AvSetMmW)gpa("avrt.dll", "AvSetMmThreadCharacteristicsW");
        fn_AvRevMm  pAvR = (fn_AvRevMm)gpa("avrt.dll", "AvRevertMmThreadCharacteristics");
        if (pAvS && pAvR) {
            PROBE_BEGIN("p6.media.avrt.SetMmThreadW.unknown_task");
                DWORD idx = 0; HANDLE h = pAvS(L"__NoSuchTTTask6__", &idx);
                _ret = h != NULL ? 1u : 0u;
                if (h) pAvR(h);
            PROBE_END();
            PROBE_BEGIN("p6.media.avrt.SetMmThreadW.null_task");
                DWORD idx = 0; HANDLE h = pAvS(NULL, &idx);
                _ret = h != NULL ? 1u : 0u;
                if (h) pAvR(h);
            PROBE_END();
            PROBE_BEGIN("p6.media.avrt.SetMmThreadW.null_idx");
                HANDLE h = pAvS(L"Audio", NULL);
                _ret = h != NULL ? 1u : 0u;
                if (h) pAvR(h);
            PROBE_END();
            PROBE_BEGIN("p6.media.avrt.RevertMmThread.null");
                _ret = (uint32_t)pAvR(NULL);
            PROBE_END();
        }
    }

    #undef P6_REL
    #undef P6_VTBL
}

/* ============================================================================
 * Pass 7: Systemic Real-Game & Core-NT Edge Cases (~500 dual-arch probes)
 * ============================================================================ */

typedef struct _P7_OBJ_BASIC_INFO {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} P7_OBJ_BASIC_INFO;

typedef NTSTATUS (NTAPI *fn_p7_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p7_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_p7_NtClose)(HANDLE);

static int p7_run_child_mode(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--p7-child") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            WaitForSingleObject(ev, 15000);
            CloseHandle(ev);
        }
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--p7-inh") == 0) {
        fn_p7_NtQueryObject pQO = (fn_p7_NtQueryObject)gpa("ntdll.dll", "NtQueryObject");
        unsigned mask = 0;
        for (int i = 2; i < argc && (i - 2) < 16; i++) {
            uintptr_t hv = (uintptr_t)strtoull(argv[i], NULL, 16);
            HANDLE h = (HANDLE)hv;
            P7_OBJ_BASIC_INFO obi;
            ULONG rl = 0;
            memset(&obi, 0, sizeof(obi));
            if (pQO && pQO(h, 0, &obi, (ULONG)sizeof(obi), &rl) == 0)
                mask |= (1u << (i - 2));
        }
        return (int)mask;
    }
    return -1;
}

#if defined(__GNUC__) && !defined(__clang__)
#define P7_NOINLINE __attribute__((noinline))
#else
#define P7_NOINLINE
#endif

static P7_NOINLINE void probe_pass7_dup_inherit(void)
{
    fn_p7_NtQueryObject pQO = (fn_p7_NtQueryObject)gpa("ntdll.dll", "NtQueryObject");
    fn_p7_NtDuplicateObject pNtDup = (fn_p7_NtDuplicateObject)gpa("ntdll.dll", "NtDuplicateObject");
    fn_p7_NtClose pNtClose = (fn_p7_NtClose)gpa("ntdll.dll", "NtClose");
    HANDLE cur = GetCurrentProcess();

    WCHAR self_path[MAX_PATH];
    DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    if (spl == 0 || spl >= MAX_PATH) return;

    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "Local\\tt_p7_stop_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hStop = CreateEventA(NULL, TRUE, FALSE, ev_name);
    if (!hStop) return;

    WCHAR cmd[MAX_PATH + 128];
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p7-child %hs", self_path, ev_name);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);

    PROBE_BEGIN("p7.dup.spawn_child");
        _ret = spawned ? 1u : 0u;
    PROBE_END();

    if (spawned) {
        /* Prepare 15 kernel object handles across all major NT object types */
        HANDLE hThrReal = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId());
        HANDLE hProcReal = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
        HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hMtx = CreateMutexW(NULL, FALSE, NULL);
        HANDLE hSem = CreateSemaphoreW(NULL, 1, 4, NULL);
        HANDLE hTmr = CreateWaitableTimerW(NULL, TRUE, NULL);
        HANDLE hFile = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        WCHAR p7_pipe_name[128];
        swprintf(p7_pipe_name, 128, L"\\\\.\\pipe\\tt_p7_dup_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE hPipe = CreateNamedPipeW(p7_pipe_name, PIPE_ACCESS_DUPLEX,
                                        PIPE_TYPE_BYTE | PIPE_WAIT, 2, 1024, 1024, 0, NULL);
        HANDLE hSec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        HANDLE hJob = CreateJobObjectW(NULL, NULL);
        HANDLE hIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE hTok = NULL;
        OpenProcessToken(cur, TOKEN_DUPLICATE | TOKEN_QUERY, &hTok);
        HKEY hKey = NULL;
        RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hKey);

        struct { const char *name; HANDLE h; int test_close_src; } objs[] = {
            { "thread_real",   hThrReal,               0 },
            { "thread_pseudo", GetCurrentThread(),     1 },
            { "proc_real",     hProcReal,              0 },
            { "proc_pseudo",   cur,                    1 },
            { "event",         hEv,                    1 },
            { "mutex",         hMtx,                   0 },
            { "semaphore",     hSem,                   0 },
            { "timer",         hTmr,                   0 },
            { "file",          hFile,                  1 },
            { "namedpipe",     hPipe,                  0 },
            { "section",       hSec,                   1 },
            { "job",           hJob,                   0 },
            { "iocp",          hIocp,                  0 },
            { "token",         hTok,                   1 },
            { "regkey",        (HANDLE)hKey,           1 },
        };

        for (volatile size_t i = 0; i < sizeof(objs) / sizeof(objs[0]); i++) {
            HANDLE volatile dup_child = NULL;
            char id1[80], id2[80], id3[80];
            snprintf(id1, sizeof(id1), "p7.dup.to_child.%s", objs[i].name);
            snprintf(id2, sizeof(id2), "p7.dup.from_child.%s", objs[i].name);
            snprintf(id3, sizeof(id3), "p7.dup.close_remote.%s", objs[i].name);

            PROBE_BEGIN(id1);
                HANDLE out = NULL;
                BOOL ok = DuplicateHandle(cur, objs[i].h, pi.hProcess, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
                _ret = ok ? 1u : 0u;
                dup_child = out;
                snprintf(_extra, sizeof(_extra), "nz=%d", out != NULL ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN(id2);
                HANDLE back = NULL;
                BOOL ok = DuplicateHandle(pi.hProcess, dup_child, cur, &back, 0, FALSE, DUPLICATE_SAME_ACCESS);
                _ret = ok ? 1u : 0u;
                NTSTATUS qst = (NTSTATUS)0xFFFFFFFFu;
                BOOL cl = FALSE;
                if (ok && back) {
                    P7_OBJ_BASIC_INFO obi;
                    ULONG rl = 0;
                    memset(&obi, 0, sizeof(obi));
                    if (pQO) qst = pQO(back, 0, &obi, (ULONG)sizeof(obi), &rl);
                    cl = CloseHandle(back);
                }
                snprintf(_extra, sizeof(_extra), "q=0x%lx cl=%d", (unsigned long)(uint32_t)qst, cl ? 1 : 0);
            PROBE_END();

            if (objs[i].test_close_src) {
                PROBE_BEGIN(id3);
                    BOOL ok1 = DuplicateHandle(pi.hProcess, dup_child, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
                    BOOL ok2 = DuplicateHandle(pi.hProcess, dup_child, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
                    DWORD g2 = GetLastError();
                    _ret = ok1 ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "second=%d g2=0x%lx", ok2 ? 1 : 0, (unsigned long)g2);
                PROBE_END();
            } else if (dup_child) {
                DuplicateHandle(pi.hProcess, dup_child, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            }
        }

        /* Duplicate child's thread & process handles into child and back */
        PROBE_BEGIN("p7.dup.child_thread_roundtrip");
            HANDLE h1 = NULL, h2 = NULL;
            BOOL ok1 = DuplicateHandle(cur, pi.hThread, pi.hProcess, &h1, 0, FALSE, DUPLICATE_SAME_ACCESS);
            BOOL ok2 = ok1 ? DuplicateHandle(pi.hProcess, h1, cur, &h2, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) : FALSE;
            _ret = (ok1 && ok2 && h2 != NULL) ? 1u : 0u;
            if (h2) CloseHandle(h2);
        PROBE_END();

        /* Predefined HKEY_CURRENT_USER pseudo-handle cannot be duplicated */
        PROBE_BEGIN("p7.dup.predef_hkcu");
            HANDLE out = NULL;
            _ret = DuplicateHandle(cur, (HANDLE)HKEY_CURRENT_USER, pi.hProcess, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) ? 1u : 0u;
            if (out) DuplicateHandle(pi.hProcess, out, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
        PROBE_END();

        /* NtDuplicateObject edge cases */
        if (pNtDup && pNtClose) {
            PROBE_BEGIN("p7.dup.nt.null_dst_proc_same_access");
                HANDLE out = (HANDLE)(uintptr_t)0x1234u;
                _ret = (uint32_t)pNtDup(cur, hEv, NULL, &out, 0, 0, DUPLICATE_SAME_ACCESS);
            PROBE_END();

            PROBE_BEGIN("p7.dup.nt.close_source_null_dst");
                HANDLE tmp = CreateEventW(NULL, FALSE, FALSE, NULL);
                NTSTATUS st1 = pNtDup(cur, tmp, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
                NTSTATUS st2 = pNtClose(tmp);
                _ret = (uint32_t)st1;
                snprintf(_extra, sizeof(_extra), "close2=0x%lx", (unsigned long)(uint32_t)st2);
            PROBE_END();

            PROBE_BEGIN("p7.dup.nt.bogus_src_proc");
                HANDLE out = NULL;
                _ret = (uint32_t)pNtDup(g_bogus_h, hEv, cur, &out, 0, 0, DUPLICATE_SAME_ACCESS);
            PROBE_END();

            PROBE_BEGIN("p7.dup.nt.bogus_dst_proc");
                HANDLE out = NULL;
                _ret = (uint32_t)pNtDup(cur, hEv, g_bogus_h, &out, 0, 0, DUPLICATE_SAME_ACCESS);
            PROBE_END();

            PROBE_BEGIN("p7.dup.nt.bogus_src_handle");
                HANDLE out = NULL;
                _ret = (uint32_t)pNtDup(cur, g_bogus_h, pi.hProcess, &out, 0, 0, DUPLICATE_SAME_ACCESS);
            PROBE_END();

            PROBE_BEGIN("p7.dup.nt.null_target_handle_valid_dst");
                _ret = (uint32_t)pNtDup(cur, hEv, pi.hProcess, NULL, 0, 0, DUPLICATE_SAME_ACCESS);
            PROBE_END();

            PROBE_BEGIN("p7.dup.nt.self_pseudo_thread");
                HANDLE out = NULL;
                NTSTATUS st = pNtDup(cur, GetCurrentThread(), cur, &out, 0, 0, DUPLICATE_SAME_ACCESS);
                _ret = (uint32_t)st;
                int real_h = (out != NULL && out != GetCurrentThread()) ? 1 : 0;
                if (out && out != GetCurrentThread()) CloseHandle(out);
                snprintf(_extra, sizeof(_extra), "real=%d", real_h);
            PROBE_END();
        }

        if (hThrReal) CloseHandle(hThrReal);
        if (hProcReal) CloseHandle(hProcReal);
        if (hEv) CloseHandle(hEv);
        if (hMtx) CloseHandle(hMtx);
        if (hSem) CloseHandle(hSem);
        if (hTmr) CloseHandle(hTmr);
        if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
        if (hPipe != INVALID_HANDLE_VALUE) CloseHandle(hPipe);
        if (hSec) CloseHandle(hSec);
        if (hJob) CloseHandle(hJob);
        if (hIocp) CloseHandle(hIocp);
        if (hTok) CloseHandle(hTok);
        if (hKey) RegCloseKey(hKey);

        SetEvent(hStop);
        if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, 99);
            WaitForSingleObject(pi.hProcess, 2000);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hStop);

    /* Handle inheritance matrix: 8 inheritable objects + 1 non-inheritable control */
    {
        SECURITY_ATTRIBUTES sa_inh = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
        HANDLE ih[9];
        const char *inames[9] = {
            "event", "mutex", "semaphore", "timer", "file", "pipe_rd", "section", "job", "non_inh_event"
        };
        HANDLE hPipeWr = NULL;
        ih[0] = CreateEventW(&sa_inh, TRUE, FALSE, NULL);
        ih[1] = CreateMutexW(&sa_inh, FALSE, NULL);
        ih[2] = CreateSemaphoreW(&sa_inh, 1, 2, NULL);
        ih[3] = CreateWaitableTimerW(&sa_inh, TRUE, NULL);
        ih[4] = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            &sa_inh, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        ih[5] = NULL;
        CreatePipe(&ih[5], &hPipeWr, &sa_inh, 0);
        ih[6] = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_inh, PAGE_READWRITE, 0, 4096, NULL);
        ih[7] = CreateJobObjectW(&sa_inh, NULL);
        ih[8] = CreateEventW(NULL, TRUE, FALSE, NULL); /* NOT inheritable */

        WCHAR icmd[MAX_PATH + 256];
        int pos = swprintf(icmd, MAX_PATH + 256, L"\"%ls\" --p7-inh", self_path);
        for (int i = 0; i < 9; i++) {
            pos += swprintf(icmd + pos, (MAX_PATH + 256) - pos, L" %llx",
                            (unsigned long long)(uintptr_t)ih[i]);
        }

        /* bInheritHandles = TRUE */
        DWORD volatile mask_true = 0xFFFFFFFFu;
        PROBE_BEGIN("p7.dup.inherit.true_mask");
            STARTUPINFOW si2;
            PROCESS_INFORMATION pi2;
            memset(&si2, 0, sizeof(si2));
            si2.cb = sizeof(si2);
            memset(&pi2, 0, sizeof(pi2));
            if (CreateProcessW(NULL, icmd, NULL, NULL, TRUE, 0, NULL, NULL, &si2, &pi2)) {
                WaitForSingleObject(pi2.hProcess, 5000);
                DWORD ec = 0xFFFFFFFFu;
                GetExitCodeProcess(pi2.hProcess, &ec);
                mask_true = ec;
                _ret = ec;
                CloseHandle(pi2.hThread);
                CloseHandle(pi2.hProcess);
            } else {
                _ret = 0xFFFFFFFFu;
            }
        PROBE_END();

        for (volatile int i = 0; i < 9; i++) {
            char id[64];
            snprintf(id, sizeof(id), "p7.dup.inherit.type.%s", inames[i]);
            PROBE_BEGIN(id);
                _ret = (mask_true != 0xFFFFFFFFu && (mask_true & (1u << i))) ? 1u : 0u;
            PROBE_END();
        }

        /* bInheritHandles = FALSE: NONE should be inherited */
        PROBE_BEGIN("p7.dup.inherit.false_mask");
            WCHAR icmd2[MAX_PATH + 128];
            swprintf(icmd2, MAX_PATH + 128, L"\"%ls\" --p7-inh %llx %llx",
                     self_path,
                     (unsigned long long)(uintptr_t)ih[0],
                     (unsigned long long)(uintptr_t)ih[4]);
            STARTUPINFOW si3;
            PROCESS_INFORMATION pi3;
            memset(&si3, 0, sizeof(si3));
            si3.cb = sizeof(si3);
            memset(&pi3, 0, sizeof(pi3));
            if (CreateProcessW(NULL, icmd2, NULL, NULL, FALSE, 0, NULL, NULL, &si3, &pi3)) {
                WaitForSingleObject(pi3.hProcess, 5000);
                DWORD ec = 0xFFFFFFFFu;
                GetExitCodeProcess(pi3.hProcess, &ec);
                _ret = ec;
                CloseHandle(pi3.hThread);
                CloseHandle(pi3.hProcess);
            } else {
                _ret = 0xFFFFFFFFu;
            }
        PROBE_END();

        for (int i = 0; i < 9; i++) {
            if (ih[i] && ih[i] != INVALID_HANDLE_VALUE) CloseHandle(ih[i]);
        }
        if (hPipeWr) CloseHandle(hPipeWr);
    }
}

/* ============================================================================
 * Pass 7.2: NtQuery/SetInformation* & NtQuerySystemInformation Precedence Matrix
 * ============================================================================ */

static const char *p7_rl_fmt(ULONG rl, int is_var, char *buf, size_t n)
{
    if (rl == 0xCAFEBABEu) return "rl=UNCHANGED";
    if (rl == 0) return "rl=0";
    if (is_var) return "rl=GT0";
    snprintf(buf, n, "rl=0x%lx", (unsigned long)rl);
    return buf;
}

static DWORD WINAPI p7_dummy_thread_fn(LPVOID arg)
{
    return (DWORD)(uintptr_t)arg;
}

static P7_NOINLINE void probe_pass7_ntinfo_precedence(void)
{
    typedef NTSTATUS (NTAPI *fn_QIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIT)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_QIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIP)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_QObj)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QIF)(HANDLE, TT_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_QITok)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QSI)(ULONG, PVOID, ULONG, PULONG);

    fn_QIT   pQIT   = (fn_QIT)gpa("ntdll.dll", "NtQueryInformationThread");
    fn_SIT   pSIT   = (fn_SIT)gpa("ntdll.dll", "NtSetInformationThread");
    fn_QIP   pQIP   = (fn_QIP)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_SIP   pSIP   = (fn_SIP)gpa("ntdll.dll", "NtSetInformationProcess");
    fn_QObj  pQObj  = (fn_QObj)gpa("ntdll.dll", "NtQueryObject");
    fn_QIF   pQIF   = (fn_QIF)gpa("ntdll.dll", "NtQueryInformationFile");
    fn_QITok pQITok = (fn_QITok)gpa("ntdll.dll", "NtQueryInformationToken");
    fn_QSI   pQSI   = (fn_QSI)gpa("ntdll.dll", "NtQuerySystemInformation");

    unsigned char buf[512];
    void *bad_ptr = (void *)(uintptr_t)0x1234u;
    HANDLE cur_t = GetCurrentThread();
    HANDLE cur_p = GetCurrentProcess();

    /* 1. NtQueryInformationThread */
    if (pQIT) {
        static const ULONG qit_cls[] = { 0, 1, 9, 12, 17, 20, 23, 0xFFFF };
        for (volatile size_t i = 0; i < sizeof(qit_cls) / sizeof(qit_cls[0]); i++) {
            ULONG c = qit_cls[i];
            char id[80], rlb[32];

            snprintf(id, sizeof(id), "p7.ntinfo.qit.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIT(g_bogus_h, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qit.c%lu.valid_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIT(cur_t, c, NULL, 0, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qit.c%lu.valid_badptr", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIT(cur_t, c, bad_ptr, 64, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qit.c%lu.valid_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIT(cur_t, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
            PROBE_END();
        }
    }

    /* 2. NtSetInformationThread (use a dummy suspended thread so cls=17 never touches main thread) */
    if (pSIT) {
        HANDLE hDum = CreateThread(NULL, 0, p7_dummy_thread_fn, NULL, CREATE_SUSPENDED, NULL);
        static const ULONG sit_cls[] = { 0, 17, 0xFFFF };
        for (volatile size_t i = 0; i < sizeof(sit_cls) / sizeof(sit_cls[0]); i++) {
            ULONG c = sit_cls[i];
            char id[80];
            memset(buf, 0, 64);

            snprintf(id, sizeof(id), "p7.ntinfo.sit.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                _ret = (uint32_t)pSIT(g_bogus_h, c, buf, 3);
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.sit.c%lu.bogus_h_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                _ret = (uint32_t)pSIT(g_bogus_h, c, NULL, 0);
            PROBE_END();

            if (hDum) {
                snprintf(id, sizeof(id), "p7.ntinfo.sit.c%lu.valid_wlen", (unsigned long)c);
                PROBE_BEGIN(id);
                    _ret = (uint32_t)pSIT(hDum, c, buf, 3);
                PROBE_END();

                snprintf(id, sizeof(id), "p7.ntinfo.sit.c%lu.valid_badptr", (unsigned long)c);
                PROBE_BEGIN(id);
                    _ret = (uint32_t)pSIT(hDum, c, bad_ptr, 4);
                PROBE_END();
            }
        }
        if (hDum) {
            PROBE_BEGIN("p7.ntinfo.sit.c17.valid_null0");
                _ret = (uint32_t)pSIT(hDum, 17, NULL, 0);
            PROBE_END();
            PROBE_BEGIN("p7.ntinfo.sit.c17.valid_len4");
                ULONG z = 0;
                _ret = (uint32_t)pSIT(hDum, 17, &z, 4);
            PROBE_END();
            ResumeThread(hDum);
            WaitForSingleObject(hDum, 3000);
            CloseHandle(hDum);
        }
    }

    /* 3. NtQueryInformationProcess */
    if (pQIP) {
        static const struct { ULONG c; int is_var; } qip_cls[] = {
            { 0, 0 }, { 7, 0 }, { 26, 0 }, { 27, 1 }, { 29, 0 }, { 30, 0 }, { 31, 0 }, { 36, 0 }, { 0xFFFF, 0 }
        };
        for (volatile size_t i = 0; i < sizeof(qip_cls) / sizeof(qip_cls[0]); i++) {
            ULONG c = qip_cls[i].c;
            int iv = qip_cls[i].is_var;
            char id[80], rlb[32];

            snprintf(id, sizeof(id), "p7.ntinfo.qip.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIP(g_bogus_h, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qip.c%lu.valid_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIP(cur_p, c, NULL, 0, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qip.c%lu.valid_badptr", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIP(cur_p, c, bad_ptr, 64, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qip.c%lu.valid_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIP(cur_p, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();
        }
    }

    /* 4. NtSetInformationProcess */
    if (pSIP) {
        static const ULONG sip_cls[] = { 0, 29, 0xFFFF };
        for (volatile size_t i = 0; i < sizeof(sip_cls) / sizeof(sip_cls[0]); i++) {
            ULONG c = sip_cls[i];
            char id[80];
            memset(buf, 0, 64);

            snprintf(id, sizeof(id), "p7.ntinfo.sip.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                _ret = (uint32_t)pSIP(g_bogus_h, c, buf, 3);
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.sip.c%lu.valid_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                _ret = (uint32_t)pSIP(cur_p, c, buf, 3);
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.sip.c%lu.valid_badptr", (unsigned long)c);
            PROBE_BEGIN(id);
                _ret = (uint32_t)pSIP(cur_p, c, bad_ptr, 4);
            PROBE_END();
        }
    }

    /* 5. NtQueryObject */
    if (pQObj) {
        HANDLE hEv = CreateEventW(NULL, FALSE, FALSE, NULL);
        static const struct { ULONG c; int is_var; } qo_cls[] = {
            { 0, 0 }, { 1, 1 }, { 2, 1 }, { 0xFFFF, 0 }
        };
        for (volatile size_t i = 0; i < sizeof(qo_cls) / sizeof(qo_cls[0]); i++) {
            ULONG c = qo_cls[i].c;
            int iv = qo_cls[i].is_var;
            char id[80], rlb[32];

            snprintf(id, sizeof(id), "p7.ntinfo.qobj.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQObj(g_bogus_h, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qobj.c%lu.valid_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQObj(hEv, c, NULL, 0, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qobj.c%lu.valid_badptr", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQObj(hEv, c, bad_ptr, 64, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qobj.c%lu.valid_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQObj(hEv, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();
        }
        if (hEv) CloseHandle(hEv);
    }

    /* 6. NtQueryInformationFile */
    if (pQIF) {
        HANDLE hF = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        static const ULONG qif_cls[] = { 4, 5, 9, 14, 0xFFFF };
        for (volatile size_t i = 0; i < sizeof(qif_cls) / sizeof(qif_cls[0]); i++) {
            ULONG c = qif_cls[i];
            char id[80];

            snprintf(id, sizeof(id), "p7.ntinfo.qif.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                TT_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (NTSTATUS)0xCAFEBABEu;
                iosb.Information = 0xCAFEu;
                _ret = (uint32_t)pQIF(g_bogus_h, &iosb, buf, 3, c);
                snprintf(_extra, sizeof(_extra), "ios=%s",
                         iosb.u.Status == (NTSTATUS)0xCAFEBABEu ? "UNCH" : "MOD");
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qif.c%lu.valid_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                TT_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (NTSTATUS)0xCAFEBABEu;
                iosb.Information = 0xCAFEu;
                _ret = (uint32_t)pQIF(hF, &iosb, NULL, 0, c);
                snprintf(_extra, sizeof(_extra), "ios=%s",
                         iosb.u.Status == (NTSTATUS)0xCAFEBABEu ? "UNCH" : "MOD");
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qif.c%lu.valid_badptr", (unsigned long)c);
            PROBE_BEGIN(id);
                TT_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (NTSTATUS)0xCAFEBABEu;
                iosb.Information = 0xCAFEu;
                _ret = (uint32_t)pQIF(hF, &iosb, bad_ptr, 64, c);
                snprintf(_extra, sizeof(_extra), "ios=%s",
                         iosb.u.Status == (NTSTATUS)0xCAFEBABEu ? "UNCH" : "MOD");
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qif.c%lu.valid_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                TT_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (NTSTATUS)0xCAFEBABEu;
                iosb.Information = 0xCAFEu;
                _ret = (uint32_t)pQIF(hF, &iosb, buf, 3, c);
                snprintf(_extra, sizeof(_extra), "ios=%s",
                         iosb.u.Status == (NTSTATUS)0xCAFEBABEu ? "UNCH" : "MOD");
            PROBE_END();
        }
        PROBE_BEGIN("p7.ntinfo.qif.c5.null_iosb");
            _ret = (uint32_t)pQIF(hF, NULL, buf, 64, 5);
        PROBE_END();
        if (hF != INVALID_HANDLE_VALUE) CloseHandle(hF);
    }

    /* 7. NtQueryInformationToken */
    if (pQITok) {
        HANDLE hTok = NULL;
        OpenProcessToken(cur_p, TOKEN_QUERY, &hTok);
        static const struct { ULONG c; int is_var; } qtok_cls[] = {
            { 1, 1 }, { 8, 0 }, { 18, 0 }, { 20, 0 }, { 0xFFFF, 0 }
        };
        for (volatile size_t i = 0; i < sizeof(qtok_cls) / sizeof(qtok_cls[0]); i++) {
            ULONG c = qtok_cls[i].c;
            int iv = qtok_cls[i].is_var;
            char id[80], rlb[32];

            snprintf(id, sizeof(id), "p7.ntinfo.qtok.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQITok(g_bogus_h, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            if (hTok) {
                snprintf(id, sizeof(id), "p7.ntinfo.qtok.c%lu.valid_null0", (unsigned long)c);
                PROBE_BEGIN(id);
                    ULONG rl = 0xCAFEBABEu;
                    _ret = (uint32_t)pQITok(hTok, c, NULL, 0, &rl);
                    snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
                PROBE_END();

                snprintf(id, sizeof(id), "p7.ntinfo.qtok.c%lu.valid_badptr", (unsigned long)c);
                PROBE_BEGIN(id);
                    ULONG rl = 0xCAFEBABEu;
                    _ret = (uint32_t)pQITok(hTok, c, bad_ptr, 64, &rl);
                    snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
                PROBE_END();

                snprintf(id, sizeof(id), "p7.ntinfo.qtok.c%lu.valid_wlen", (unsigned long)c);
                PROBE_BEGIN(id);
                    ULONG rl = 0xCAFEBABEu;
                    _ret = (uint32_t)pQITok(hTok, c, buf, 3, &rl);
                    snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
                PROBE_END();
            }
        }
        if (hTok) CloseHandle(hTok);
    }

    /* 8. NtQuerySystemInformation */
    if (pQSI) {
        static const struct { ULONG c; int is_var; } qsi_cls[] = {
            { 0, 0 }, { 2, 0 }, { 5, 1 }, { 11, 1 }, { 35, 0 },
            { 64, 1 }, { 103, 0 }, { 140, 1 }, { 159, 1 }, { 0xFFFF, 0 }
        };
        for (volatile size_t i = 0; i < sizeof(qsi_cls) / sizeof(qsi_cls[0]); i++) {
            ULONG c = qsi_cls[i].c;
            int iv = qsi_cls[i].is_var;
            char id[80], rlb[32];

            snprintf(id, sizeof(id), "p7.ntinfo.qsi.c%lu.null0", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQSI(c, NULL, 0, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qsi.c%lu.wlen3", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQSI(c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();

            snprintf(id, sizeof(id), "p7.ntinfo.qsi.c%lu.badptr64", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQSI(c, bad_ptr, 64, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, iv, rlb, sizeof(rlb)));
            PROBE_END();
        }
    }
}

/* ============================================================================
 * Pass 7.3: GetThreadContext / SetThreadContext Sentinel & NtCreateThreadEx
 * ============================================================================ */

static int p7_is_sentinel(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) {
        if (b[i] != 0xA5u) return 0;
    }
    return 1;
}

static void p7_ctx_groups(const CONTEXT *c, int *g_ctrl, int *g_int, int *g_seg, int *g_dbg, int *g_fp)
{
#ifdef _WIN64
    *g_ctrl = p7_is_sentinel(&c->Rip, sizeof(c->Rip)) && p7_is_sentinel(&c->Rsp, sizeof(c->Rsp));
    *g_int  = p7_is_sentinel(&c->Rax, sizeof(c->Rax)) && p7_is_sentinel(&c->Rbx, sizeof(c->Rbx));
    *g_seg  = p7_is_sentinel(&c->SegDs, sizeof(c->SegDs)) && p7_is_sentinel(&c->SegEs, sizeof(c->SegEs));
    *g_dbg  = p7_is_sentinel(&c->Dr0, sizeof(c->Dr0)) && p7_is_sentinel(&c->Dr7, sizeof(c->Dr7));
    *g_fp   = p7_is_sentinel(&c->Xmm0, sizeof(c->Xmm0)) && p7_is_sentinel(&c->FltSave.ControlWord, 2);
#else
    *g_ctrl = p7_is_sentinel(&c->Eip, sizeof(c->Eip)) && p7_is_sentinel(&c->Esp, sizeof(c->Esp));
    *g_int  = p7_is_sentinel(&c->Eax, sizeof(c->Eax)) && p7_is_sentinel(&c->Ebx, sizeof(c->Ebx));
    *g_seg  = p7_is_sentinel(&c->SegDs, sizeof(c->SegDs)) && p7_is_sentinel(&c->SegEs, sizeof(c->SegEs));
    *g_dbg  = p7_is_sentinel(&c->Dr0, sizeof(c->Dr0)) && p7_is_sentinel(&c->Dr7, sizeof(c->Dr7));
    *g_fp   = p7_is_sentinel(&c->FloatSave.ControlWord, sizeof(c->FloatSave.ControlWord));
#endif
}

static DWORD WINAPI p7_ctx_worker(LPVOID arg)
{
    return (DWORD)(uintptr_t)arg;
}

static P7_NOINLINE void probe_pass7_context_thread(void)
{
    typedef NTSTATUS (NTAPI *fn_NtCreateThreadEx)(
        PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    fn_NtCreateThreadEx pCreateThrEx = (fn_NtCreateThreadEx)gpa("ntdll.dll", "NtCreateThreadEx");

    unsigned char raw_ctx[sizeof(CONTEXT) + 64];
    CONTEXT *ctx = (CONTEXT *)(((uintptr_t)raw_ctx + 15u) & ~(uintptr_t)15u);

    /* 1. GetThreadContext sentinel preservation per flag group on a suspended thread */
    HANDLE hSusp = CreateThread(NULL, 0, p7_ctx_worker, (LPVOID)(uintptr_t)0x2468u, CREATE_SUSPENDED, NULL);
    if (hSusp) {
        static const struct { const char *name; DWORD flags; } ftests[] = {
            { "debug_regs",     CONTEXT_DEBUG_REGISTERS },
            { "control",        CONTEXT_CONTROL },
            { "integer",        CONTEXT_INTEGER },
            { "floating_point", CONTEXT_FLOATING_POINT },
            { "segments",       CONTEXT_SEGMENTS },
        };
        for (volatile size_t i = 0; i < sizeof(ftests) / sizeof(ftests[0]); i++) {
            char id[64];
            snprintf(id, sizeof(id), "p7.ctx.get.sentinel.%s", ftests[i].name);
            PROBE_BEGIN(id);
                memset(ctx, 0xA5, sizeof(CONTEXT));
                ctx->ContextFlags = ftests[i].flags;
                BOOL ok = GetThreadContext(hSusp, ctx);
                _ret = ok ? 1u : 0u;
                int gc = 0, gi = 0, gs = 0, gd = 0, gf = 0;
                p7_ctx_groups(ctx, &gc, &gi, &gs, &gd, &gf);
                snprintf(_extra, sizeof(_extra), "c=%d i=%d s=%d d=%d f=%d", gc, gi, gs, gd, gf);
            PROBE_END();
        }

        /* SetThreadContext integer + debug register roundtrip on suspended thread */
        PROBE_BEGIN("p7.ctx.set_get.integer_roundtrip");
            memset(ctx, 0, sizeof(CONTEXT));
            ctx->ContextFlags = CONTEXT_INTEGER;
            BOOL ok1 = GetThreadContext(hSusp, ctx);
#ifdef _WIN64
            ctx->Rbx = 0x1122334455667788ULL;
#else
            ctx->Ebx = 0x11223344u;
#endif
            BOOL ok2 = ok1 ? SetThreadContext(hSusp, ctx) : FALSE;
            memset(ctx, 0xA5, sizeof(CONTEXT));
            ctx->ContextFlags = CONTEXT_INTEGER;
            BOOL ok3 = ok2 ? GetThreadContext(hSusp, ctx) : FALSE;
#ifdef _WIN64
            int match = (ok3 && ctx->Rbx == 0x1122334455667788ULL) ? 1 : 0;
#else
            int match = (ok3 && ctx->Ebx == 0x11223344u) ? 1 : 0;
#endif
            _ret = (ok1 && ok2 && ok3) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "match=%d", match);
        PROBE_END();

        PROBE_BEGIN("p7.ctx.set_get.dr0_roundtrip");
            memset(ctx, 0, sizeof(CONTEXT));
            ctx->ContextFlags = CONTEXT_DEBUG_REGISTERS;
            ctx->Dr0 = (uintptr_t)0x00401000u;
            ctx->Dr7 = 0x00000401u;
            BOOL ok1 = SetThreadContext(hSusp, ctx);
            memset(ctx, 0xA5, sizeof(CONTEXT));
            ctx->ContextFlags = CONTEXT_DEBUG_REGISTERS;
            BOOL ok2 = ok1 ? GetThreadContext(hSusp, ctx) : FALSE;
            int dr0_ok = (ok2 && ctx->Dr0 == (uintptr_t)0x00401000u) ? 1 : 0;
            int dr7_l0 = (ok2 && (ctx->Dr7 & 1u)) ? 1 : 0;
            /* Clear debug regs before resuming */
            ctx->Dr0 = 0; ctx->Dr7 = 0;
            SetThreadContext(hSusp, ctx);
            _ret = (ok1 && ok2) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "dr0=%d l0=%d", dr0_ok, dr7_l0);
        PROBE_END();

        /* Restore clean arg & finish hSusp */
        ResumeThread(hSusp);
        WaitForSingleObject(hSusp, 3000);
        CloseHandle(hSusp);
    }

    /* Error cases for GetThreadContext / SetThreadContext */
    PROBE_BEGIN("p7.ctx.get.bogus_handle");
        memset(ctx, 0, sizeof(CONTEXT));
        ctx->ContextFlags = CONTEXT_CONTROL;
        _ret = GetThreadContext(g_bogus_h, ctx) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p7.ctx.get.null_ctx");
        _ret = GetThreadContext(GetCurrentThread(), NULL) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p7.ctx.set.bogus_handle");
        memset(ctx, 0, sizeof(CONTEXT));
        ctx->ContextFlags = CONTEXT_INTEGER;
        _ret = SetThreadContext(g_bogus_h, ctx) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p7.ctx.set.null_ctx");
        _ret = SetThreadContext(GetCurrentThread(), NULL) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p7.ctx.get.current_thread");
        memset(ctx, 0, sizeof(CONTEXT));
        ctx->ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        _ret = GetThreadContext(GetCurrentThread(), ctx) ? 1u : 0u;
    PROBE_END();

    /* 2. NtCreateThreadEx(CREATE_SUSPENDED) lifecycle: arg=NULL, arg=non-NULL, SetThreadContext arg hijack */
    if (pCreateThrEx) {
        /* arg = NULL */
        HANDLE volatile ht1 = NULL;
        PROBE_BEGIN("p7.ctx.ntcreatethreadex.susp_null_arg");
            HANDLE h = NULL;
            NTSTATUS st = pCreateThrEx(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                       (PVOID)(uintptr_t)p7_ctx_worker, NULL, 1u /*SUSPENDED*/, 0, 0, 0, NULL);
            _ret = (uint32_t)st;
            ht1 = h;
            snprintf(_extra, sizeof(_extra), "nz=%d", h != NULL ? 1 : 0);
        PROBE_END();

        if (ht1) {
            PROBE_BEGIN("p7.ctx.ntcreatethreadex.null_arg_init_ctx");
                memset(ctx, 0, sizeof(CONTEXT));
                ctx->ContextFlags = CONTEXT_FULL;
                BOOL ok = GetThreadContext(ht1, ctx);
                _ret = ok ? 1u : 0u;
#ifdef _WIN64
                int start_ok = (ctx->Rcx == (uintptr_t)p7_ctx_worker) ? 1 : 0;
                int arg_ok   = (ctx->Rdx == 0) ? 1 : 0;
#else
                int start_ok = (ctx->Eax == (uintptr_t)p7_ctx_worker) ? 1 : 0;
                int arg_ok   = (ctx->Ebx == 0) ? 1 : 0;
#endif
                snprintf(_extra, sizeof(_extra), "start=%d arg0=%d", start_ok, arg_ok);
            PROBE_END();

            PROBE_BEGIN("p7.ctx.ntcreatethreadex.resume_exit_null");
                DWORD prev1 = ResumeThread(ht1);
                DWORD prev2 = ResumeThread(ht1);
                DWORD wr = WaitForSingleObject(ht1, 3000);
                DWORD ec = 0xFFFFFFFFu;
                GetExitCodeThread(ht1, &ec);
                _ret = ec;
                snprintf(_extra, sizeof(_extra), "p1=%lu p2=%lu w=%lu",
                         (unsigned long)prev1, (unsigned long)prev2, (unsigned long)wr);
            PROBE_END();
            CloseHandle(ht1);
        }

        /* arg = 0x13572468, then override arg register via SetThreadContext -> 0x4242 before Resume */
        HANDLE volatile ht2 = NULL;
        PROBE_BEGIN("p7.ctx.ntcreatethreadex.susp_nonnull_arg");
            HANDLE h = NULL;
            NTSTATUS st = pCreateThrEx(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                       (PVOID)(uintptr_t)p7_ctx_worker, (PVOID)(uintptr_t)0x13572468u,
                                       1u /*SUSPENDED*/, 0, 0, 0, NULL);
            _ret = (uint32_t)st;
            ht2 = h;
        PROBE_END();

        if (ht2) {
            PROBE_BEGIN("p7.ctx.ntcreatethreadex.nonnull_init_and_hijack");
                memset(ctx, 0, sizeof(CONTEXT));
                ctx->ContextFlags = CONTEXT_FULL;
                BOOL ok1 = GetThreadContext(ht2, ctx);
#ifdef _WIN64
                int init_ok = (ok1 && ctx->Rcx == (uintptr_t)p7_ctx_worker && ctx->Rdx == 0x13572468u) ? 1 : 0;
                ctx->Rdx = 0x4242u;
#else
                int init_ok = (ok1 && ctx->Eax == (uintptr_t)p7_ctx_worker && ctx->Ebx == 0x13572468u) ? 1 : 0;
                ctx->Ebx = 0x4242u;
#endif
                BOOL ok2 = ok1 ? SetThreadContext(ht2, ctx) : FALSE;
                ResumeThread(ht2);
                WaitForSingleObject(ht2, 3000);
                DWORD ec = 0xFFFFFFFFu;
                GetExitCodeThread(ht2, &ec);
                _ret = ec;
                snprintf(_extra, sizeof(_extra), "init=%d set=%d", init_ok, ok2 ? 1 : 0);
            PROBE_END();
            CloseHandle(ht2);
        }

        /* NtCreateThreadEx error cases */
        PROBE_BEGIN("p7.ctx.ntcreatethreadex.null_out");
            _ret = (uint32_t)pCreateThrEx(NULL, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                          (PVOID)(uintptr_t)p7_ctx_worker, NULL, 1u, 0, 0, 0, NULL);
        PROBE_END();

        PROBE_BEGIN("p7.ctx.ntcreatethreadex.bogus_proc");
            HANDLE h = NULL;
            _ret = (uint32_t)pCreateThrEx(&h, THREAD_ALL_ACCESS, NULL, g_bogus_h,
                                          (PVOID)(uintptr_t)p7_ctx_worker, NULL, 1u, 0, 0, 0, NULL);
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p7.ctx.ntcreatethreadex.bad_flags");
            HANDLE h = NULL;
            _ret = (uint32_t)pCreateThrEx(&h, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                          (PVOID)(uintptr_t)p7_ctx_worker, NULL, 0xFFFFFFFFu, 0, 0, 0, NULL);
            if (h) { TerminateThread(h, 0); CloseHandle(h); }
        PROBE_END();
    }
}

/* ============================================================================
 * Pass 7.4: Exceptions, PAGE_GUARD, PAGE_NOACCESS, HWBPs/TF, VCH, InstrCallback
 * ============================================================================ */

static volatile int g_p7_exc_mode = 0;
static volatile DWORD g_p7_exc_tid = 0;
static volatile DWORD g_p7_exc_code = 0;
static volatile DWORD g_p7_exc_count = 0;
static volatile ULONG_PTR g_p7_exc_rw = 0;
static volatile int g_p7_exc_addr_ok = 0;
static volatile int g_p7_exc_dr6_bit = 0;
static volatile int g_p7_exc_bt_ok = 0;
static volatile int g_p7_vch_count = 0;
static volatile unsigned g_p7_veh_ord_seq = 0;
static void * volatile g_p7_exc_page = NULL;
static volatile DWORD g_p7_watch_var = 0;
static volatile HANDLE g_p7_hw_ready = NULL;
static volatile HANDLE g_p7_hw_go = NULL;

typedef USHORT (WINAPI *fn_p7_CaptureBT)(ULONG, ULONG, PVOID *, PULONG);
static fn_p7_CaptureBT g_p7_capture_bt = NULL;

static LONG CALLBACK p7_exc_veh(EXCEPTION_POINTERS *ep)
{
    int mode = g_p7_exc_mode;
    if (!mode) return EXCEPTION_CONTINUE_SEARCH;
    if (g_p7_exc_tid && GetCurrentThreadId() != g_p7_exc_tid)
        return EXCEPTION_CONTINUE_SEARCH;

    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (mode == 1 && code == STATUS_GUARD_PAGE_VIOLATION) {
        g_p7_exc_count++;
        g_p7_exc_code = code;
        if (ep->ExceptionRecord->NumberParameters >= 2) {
            g_p7_exc_rw = ep->ExceptionRecord->ExceptionInformation[0];
            g_p7_exc_addr_ok = ((void *)ep->ExceptionRecord->ExceptionInformation[1] == g_p7_exc_page) ? 1 : 0;
        }
        if (g_p7_capture_bt) {
            PVOID frames[16];
            USHORT n = g_p7_capture_bt(0, 16, frames, NULL);
            g_p7_exc_bt_ok = (n >= 2) ? 1 : 0;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (mode == 2 && code == STATUS_ACCESS_VIOLATION) {
        g_p7_exc_count++;
        g_p7_exc_code = code;
        if (ep->ExceptionRecord->NumberParameters >= 2) {
            g_p7_exc_rw = ep->ExceptionRecord->ExceptionInformation[0];
            g_p7_exc_addr_ok = ((void *)ep->ExceptionRecord->ExceptionInformation[1] == g_p7_exc_page) ? 1 : 0;
        }
        DWORD oldp = 0;
        VirtualProtect(g_p7_exc_page, 4096, PAGE_EXECUTE_READWRITE, &oldp);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (mode == 3 && code == STATUS_SINGLE_STEP) {
        g_p7_exc_count++;
        g_p7_exc_code = code;
        g_p7_exc_dr6_bit = (ep->ContextRecord->Dr6 & 0x4000u) ? 1 : 0; /* BS */
        ep->ContextRecord->EFlags &= ~0x100u; /* clear TF */
        ep->ContextRecord->Dr6 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (mode == 4 && code == STATUS_SINGLE_STEP) {
        g_p7_exc_count++;
        g_p7_exc_code = code;
        g_p7_exc_dr6_bit = (ep->ContextRecord->Dr6 & 0x1u) ? 1 : 0; /* B0 */
        ep->ContextRecord->Dr7 = 0;
        ep->ContextRecord->Dr6 = 0;
        ep->ContextRecord->EFlags |= 0x10000u; /* RF */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (mode == 5 && code == 0xE0000042u) {
        g_p7_exc_count++;
        g_p7_exc_code = code;
        if (ep->ExceptionRecord->NumberParameters >= 2) {
            g_p7_exc_rw = ep->ExceptionRecord->ExceptionInformation[0];
            g_p7_exc_addr_ok = (ep->ExceptionRecord->ExceptionInformation[1] == 0x5678u) ? 1 : 0;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK p7_exc_vch(EXCEPTION_POINTERS *ep)
{
    if (g_p7_exc_mode == 1 && ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION)
        g_p7_vch_count++;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK p7_veh_ord1(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0000043u)
        g_p7_veh_ord_seq = g_p7_veh_ord_seq * 10u + 1u;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK p7_veh_ord2(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0000043u)
        g_p7_veh_ord_seq = g_p7_veh_ord_seq * 10u + 2u;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK p7_veh_ord3(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0000043u) {
        g_p7_veh_ord_seq = g_p7_veh_ord_seq * 10u + 3u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void p7_bp_target(void)
{
    g_p7_watch_var = 0x7777u;
}

static DWORD WINAPI p7_hw_watch_thread(LPVOID mode_arg)
{
    int kind = (int)(uintptr_t)mode_arg;
    SetEvent(g_p7_hw_ready);
    WaitForSingleObject(g_p7_hw_go, 3000);
    if (kind == 1) {
        g_p7_watch_var = 0x12345678u;
    } else if (kind == 2) {
        void (*volatile fn)(void) = p7_bp_target;
        fn();
    }
    return 0;
}

static LONG WINAPI p7_dummy_uef(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static P7_NOINLINE void probe_pass7_exceptions(void)
{
    typedef PVOID (WINAPI *fn_AddVCH)(ULONG, PVECTORED_EXCEPTION_HANDLER);
    typedef ULONG (WINAPI *fn_RemVCH)(PVOID);
    typedef NTSTATUS (NTAPI *fn_SIP)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_Yield)(void);

    fn_AddVCH pAddVCH = (fn_AddVCH)gpa("ntdll.dll", "RtlAddVectoredContinueHandler");
    fn_RemVCH pRemVCH = (fn_RemVCH)gpa("ntdll.dll", "RtlRemoveVectoredContinueHandler");
    g_p7_capture_bt   = (fn_p7_CaptureBT)gpa("ntdll.dll", "RtlCaptureStackBackTrace");

    PVOID hVeh = AddVectoredExceptionHandler(1, p7_exc_veh);
    PVOID hVch = pAddVCH ? pAddVCH(1, p7_exc_vch) : NULL;

    /* 1. PAGE_GUARD one-shot auto-clear (read + second read + write) + VCH + BackTrace */
    {
        volatile DWORD *pg = (volatile DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pg) {
            *pg = 0xA1B2C3D4u;
            DWORD oldp = 0;
            VirtualProtect((void *)pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);

            PROBE_BEGIN("p7.exc.page_guard.read_oneshot");
                g_p7_exc_tid = GetCurrentThreadId();
                g_p7_exc_page = (void *)pg;
                g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_rw = 99;
                g_p7_exc_addr_ok = 0; g_p7_exc_bt_ok = 0; g_p7_vch_count = 0;
                g_p7_exc_mode = 1;
                DWORD v1 = *pg;
                DWORD v2 = *pg; /* second read must NOT fault */
                g_p7_exc_mode = 0;
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                VirtualQuery((void *)pg, &mbi, sizeof(mbi));
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu rw=%lu addr=%d v=%d prot=0x%lx bt=%d vch=%d",
                         (unsigned long)g_p7_exc_count, (unsigned long)g_p7_exc_rw,
                         g_p7_exc_addr_ok, (v1 == 0xA1B2C3D4u && v2 == 0xA1B2C3D4u) ? 1 : 0,
                         (unsigned long)mbi.Protect, g_p7_exc_bt_ok, g_p7_vch_count);
            PROBE_END();

            VirtualProtect((void *)pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            PROBE_BEGIN("p7.exc.page_guard.write_oneshot");
                g_p7_exc_tid = GetCurrentThreadId();
                g_p7_exc_page = (void *)pg;
                g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_rw = 99; g_p7_exc_addr_ok = 0;
                g_p7_exc_mode = 1;
                *pg = 0x55667788u;
                *pg = 0x99AABBCCu; /* second write must NOT fault */
                g_p7_exc_mode = 0;
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu rw=%lu addr=%d v=%d",
                         (unsigned long)g_p7_exc_count, (unsigned long)g_p7_exc_rw,
                         g_p7_exc_addr_ok, (*pg == 0x99AABBCCu) ? 1 : 0);
            PROBE_END();

            VirtualFree((void *)pg, 0, MEM_RELEASE);
        }
    }

    /* 2. PAGE_NOACCESS read/write/exec AV on MEM_PRIVATE and MEM_MAPPED */
    {
        unsigned char * volatile priv = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        HANDLE volatile hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
        unsigned char * volatile mapp = hMap ? (unsigned char *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, 4096) : NULL;

        struct { const char *tag; unsigned char *p; } pages[2] = {
            { "priv", priv },
            { "mapped", mapp },
        };
        for (volatile int i = 0; i < 2; i++) {
            if (!pages[i].p) continue;
            pages[i].p[0] = 0xC3u; /* ret */
            DWORD oldp = 0;
            char id[64];

            /* READ */
            VirtualProtect(pages[i].p, 4096, PAGE_NOACCESS, &oldp);
            snprintf(id, sizeof(id), "p7.exc.noaccess.%s.read", pages[i].tag);
            PROBE_BEGIN(id);
                g_p7_exc_tid = GetCurrentThreadId();
                g_p7_exc_page = pages[i].p;
                g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_rw = 99; g_p7_exc_addr_ok = 0;
                g_p7_exc_mode = 2;
                volatile unsigned char b = *(volatile unsigned char *)pages[i].p;
                g_p7_exc_mode = 0;
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu rw=%lu addr=%d b=0x%x",
                         (unsigned long)g_p7_exc_count, (unsigned long)g_p7_exc_rw,
                         g_p7_exc_addr_ok, (unsigned)b);
            PROBE_END();

            /* WRITE */
            VirtualProtect(pages[i].p, 4096, PAGE_NOACCESS, &oldp);
            snprintf(id, sizeof(id), "p7.exc.noaccess.%s.write", pages[i].tag);
            PROBE_BEGIN(id);
                g_p7_exc_tid = GetCurrentThreadId();
                g_p7_exc_page = pages[i].p;
                g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_rw = 99; g_p7_exc_addr_ok = 0;
                g_p7_exc_mode = 2;
                *(volatile unsigned char *)pages[i].p = 0xC3u;
                g_p7_exc_mode = 0;
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu rw=%lu addr=%d",
                         (unsigned long)g_p7_exc_count, (unsigned long)g_p7_exc_rw, g_p7_exc_addr_ok);
            PROBE_END();

            /* EXEC */
            VirtualProtect(pages[i].p, 4096, PAGE_NOACCESS, &oldp);
            snprintf(id, sizeof(id), "p7.exc.noaccess.%s.exec", pages[i].tag);
            PROBE_BEGIN(id);
                g_p7_exc_tid = GetCurrentThreadId();
                g_p7_exc_page = pages[i].p;
                g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_rw = 99; g_p7_exc_addr_ok = 0;
                g_p7_exc_mode = 2;
                void (*volatile fn)(void) = (void (*)(void))(uintptr_t)pages[i].p;
                fn();
                g_p7_exc_mode = 0;
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu rw=%lu addr=%d",
                         (unsigned long)g_p7_exc_count, (unsigned long)g_p7_exc_rw, g_p7_exc_addr_ok);
            PROBE_END();
        }
        if (mapp) UnmapViewOfFile(mapp);
        if (hMap) CloseHandle(hMap);
        if (priv) VirtualFree(priv, 0, MEM_RELEASE);
    }

    /* 3. TF Single-Step & DR0/DR7 HWBP (data-write and exec) via suspended helper thread */
    {
        unsigned char raw_ctx[sizeof(CONTEXT) + 64];
        CONTEXT *ctx = (CONTEXT *)(((uintptr_t)raw_ctx + 15u) & ~(uintptr_t)15u);

        /* TF single-step */
        PROBE_BEGIN("p7.exc.tf_single_step");
            DWORD tid = 0;
            HANDLE ht = CreateThread(NULL, 0, p7_dummy_thread_fn, NULL, CREATE_SUSPENDED, &tid);
            if (ht) {
                memset(ctx, 0, sizeof(CONTEXT));
                ctx->ContextFlags = CONTEXT_CONTROL;
                GetThreadContext(ht, ctx);
                ctx->EFlags |= 0x100u; /* TF */
                SetThreadContext(ht, ctx);
                g_p7_exc_tid = tid;
                g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_dr6_bit = 0;
                g_p7_exc_mode = 3;
                ResumeThread(ht);
                WaitForSingleObject(ht, 3000);
                g_p7_exc_mode = 0;
                g_p7_exc_tid = 0;
                CloseHandle(ht);
            }
            _ret = g_p7_exc_code;
            snprintf(_extra, sizeof(_extra), "cnt=%lu bs=%d",
                     (unsigned long)g_p7_exc_count, g_p7_exc_dr6_bit);
        PROBE_END();

        /* DR0/DR7 data-write HWBP */
        g_p7_hw_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_p7_hw_go    = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (g_p7_hw_ready && g_p7_hw_go) {
            PROBE_BEGIN("p7.exc.hwbp.dr0_write");
                DWORD tid = 0;
                ResetEvent(g_p7_hw_ready); ResetEvent(g_p7_hw_go);
                g_p7_watch_var = 0;
                HANDLE ht = CreateThread(NULL, 0, p7_hw_watch_thread, (LPVOID)1, 0, &tid);
                if (ht) {
                    WaitForSingleObject(g_p7_hw_ready, 2000);
                    SuspendThread(ht);
                    memset(ctx, 0, sizeof(CONTEXT));
                    ctx->ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    ctx->Dr0 = (uintptr_t)&g_p7_watch_var;
                    ctx->Dr6 = 0;
                    ctx->Dr7 = 0x000D0001u; /* L0=1, write(01), 4-byte(11) */
                    SetThreadContext(ht, ctx);
                    g_p7_exc_tid = tid;
                    g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_dr6_bit = 0;
                    g_p7_exc_mode = 4;
                    ResumeThread(ht);
                    SetEvent(g_p7_hw_go);
                    WaitForSingleObject(ht, 3000);
                    g_p7_exc_mode = 0;
                    g_p7_exc_tid = 0;
                    CloseHandle(ht);
                }
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu b0=%d val=%d",
                         (unsigned long)g_p7_exc_count, g_p7_exc_dr6_bit,
                         g_p7_watch_var == 0x12345678u ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p7.exc.hwbp.dr0_exec");
                DWORD tid = 0;
                ResetEvent(g_p7_hw_ready); ResetEvent(g_p7_hw_go);
                g_p7_watch_var = 0;
                HANDLE ht = CreateThread(NULL, 0, p7_hw_watch_thread, (LPVOID)2, 0, &tid);
                if (ht) {
                    WaitForSingleObject(g_p7_hw_ready, 2000);
                    SuspendThread(ht);
                    memset(ctx, 0, sizeof(CONTEXT));
                    ctx->ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    ctx->Dr0 = (uintptr_t)p7_bp_target;
                    ctx->Dr6 = 0;
                    ctx->Dr7 = 0x00000001u; /* L0=1, exec(00), 1-byte(00) */
                    SetThreadContext(ht, ctx);
                    g_p7_exc_tid = tid;
                    g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_dr6_bit = 0;
                    g_p7_exc_mode = 4;
                    ResumeThread(ht);
                    SetEvent(g_p7_hw_go);
                    WaitForSingleObject(ht, 3000);
                    g_p7_exc_mode = 0;
                    g_p7_exc_tid = 0;
                    CloseHandle(ht);
                }
                _ret = g_p7_exc_code;
                snprintf(_extra, sizeof(_extra), "cnt=%lu b0=%d ran=%d",
                         (unsigned long)g_p7_exc_count, g_p7_exc_dr6_bit,
                         g_p7_watch_var == 0x7777u ? 1 : 0);
            PROBE_END();
        }
        if (g_p7_hw_ready) { CloseHandle(g_p7_hw_ready); g_p7_hw_ready = NULL; }
        if (g_p7_hw_go)    { CloseHandle(g_p7_hw_go);    g_p7_hw_go = NULL; }
    }

    /* 4. RaiseException + VEH ordering (First=1 vs First=0) + SetUnhandledExceptionFilter */
    PROBE_BEGIN("p7.exc.raise_and_veh_continue");
        ULONG_PTR args[2] = { 0x1234u, 0x5678u };
        g_p7_exc_tid = GetCurrentThreadId();
        g_p7_exc_code = 0; g_p7_exc_count = 0; g_p7_exc_rw = 0; g_p7_exc_addr_ok = 0;
        g_p7_exc_mode = 5;
        RaiseException(0xE0000042u, 0, 2, args);
        g_p7_exc_mode = 0;
        _ret = g_p7_exc_code;
        snprintf(_extra, sizeof(_extra), "cnt=%lu a0=0x%lx a1ok=%d",
                 (unsigned long)g_p7_exc_count, (unsigned long)g_p7_exc_rw, g_p7_exc_addr_ok);
    PROBE_END();

    PROBE_BEGIN("p7.exc.veh.order_first_vs_last");
        PVOID h1 = AddVectoredExceptionHandler(0, p7_veh_ord1);
        PVOID h2 = AddVectoredExceptionHandler(1, p7_veh_ord2);
        PVOID h3 = AddVectoredExceptionHandler(0, p7_veh_ord3);
        g_p7_veh_ord_seq = 0;
        RaiseException(0xE0000043u, 0, 0, NULL);
        if (h3) RemoveVectoredExceptionHandler(h3);
        if (h2) RemoveVectoredExceptionHandler(h2);
        if (h1) RemoveVectoredExceptionHandler(h1);
        _ret = g_p7_veh_ord_seq; /* expected 213 */
    PROBE_END();

    PROBE_BEGIN("p7.exc.uef.swap_restore");
        LPTOP_LEVEL_EXCEPTION_FILTER prev1 = SetUnhandledExceptionFilter(p7_dummy_uef);
        LPTOP_LEVEL_EXCEPTION_FILTER prev2 = SetUnhandledExceptionFilter(prev1);
        _ret = (prev2 == p7_dummy_uef) ? 1u : 0u;
    PROBE_END();

    if (hVch && pRemVCH) pRemVCH(hVch);
    if (hVeh) RemoveVectoredExceptionHandler(hVeh);

    /* 5. ProcessInstrumentationCallback (cls=40) */
    {
        fn_SIP pSIP = (fn_SIP)gpa("ntdll.dll", "NtSetInformationProcess");
        fn_Yield pYield = (fn_Yield)gpa("ntdll.dll", "NtYieldExecution");
        (void)pYield;
        if (pSIP) {
            typedef struct _P7_INSTR_CB {
                ULONG Version;
                ULONG Reserved;
                PVOID Callback;
            } P7_INSTR_CB;

            PROBE_BEGIN("p7.exc.instr_cb.wrong_len");
                ULONG x = 0;
                _ret = (uint32_t)pSIP(GetCurrentProcess(), 40, &x, 4);
            PROBE_END();

            PROBE_BEGIN("p7.exc.instr_cb.bogus_proc");
                P7_INSTR_CB ic = { 0, 0, NULL };
                _ret = (uint32_t)pSIP(g_bogus_h, 40, &ic, (ULONG)sizeof(ic));
            PROBE_END();

            PROBE_BEGIN("p7.exc.instr_cb.clear_null");
                P7_INSTR_CB ic = { 0, 0, NULL };
                _ret = (uint32_t)pSIP(GetCurrentProcess(), 40, &ic, (ULONG)sizeof(ic));
            PROBE_END();

#ifdef _WIN64
            PROBE_BEGIN("p7.exc.instr_cb.install_and_fire");
                unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (stub) {
                    /* mov byte ptr [rip+3], 1 (C6 05 03 00 00 00 01); jmp r10 (41 FF E2); flag byte (00) */
                    static const unsigned char code[] = {
                        0xC6, 0x05, 0x03, 0x00, 0x00, 0x00, 0x01,
                        0x41, 0xFF, 0xE2,
                        0x00
                    };
                    memcpy(stub, code, sizeof(code));
                    P7_INSTR_CB ic = { 0, 0, stub };
                    P7_INSTR_CB clr = { 0, 0, NULL };
                    NTSTATUS st1 = pSIP(GetCurrentProcess(), 40, &ic, (ULONG)sizeof(ic));
                    if (st1 == 0 && pYield) pYield();
                    NTSTATUS st2 = pSIP(GetCurrentProcess(), 40, &clr, (ULONG)sizeof(clr));
                    int fired = (stub[10] != 0) ? 1 : 0;
                    VirtualFree(stub, 0, MEM_RELEASE);
                    _ret = (uint32_t)st1;
                    snprintf(_extra, sizeof(_extra), "fired=%d clr=0x%lx", fired, (unsigned long)(uint32_t)st2);
                }
            PROBE_END();
#else
            /* On x86/WOW64, test raw pointer length (4 bytes) vs struct length (12 bytes) with NULL callback */
            PROBE_BEGIN("p7.exc.instr_cb.x86_ptr_null");
                PVOID cb = NULL;
                _ret = (uint32_t)pSIP(GetCurrentProcess(), 40, &cb, (ULONG)sizeof(cb));
            PROBE_END();
#endif
        }
    }
}

/* ============================================================================
 * Pass 7.5: Async I/O, OVERLAPPED::Internal, IOCP, Skip-on-Success, APCs
 * ============================================================================ */

static volatile unsigned g_p7_apc_seq = 0;
static volatile unsigned g_p7_apc_cnt = 0;

static VOID CALLBACK p7_apc_cb(ULONG_PTR param)
{
    g_p7_apc_cnt++;
    g_p7_apc_seq = (g_p7_apc_seq << 4) | (unsigned)(param & 0xFu);
}

static P7_NOINLINE void probe_pass7_async_io_apc(void)
{
    typedef BOOL (WINAPI *fn_CancelIoEx)(HANDLE, LPOVERLAPPED);
    typedef BOOL (WINAPI *fn_SetFileCompModes)(HANDLE, UCHAR);
    typedef BOOL (WINAPI *fn_GQCSEx)(HANDLE, LPOVERLAPPED_ENTRY, ULONG, PULONG, DWORD, BOOL);
    typedef NTSTATUS (NTAPI *fn_NtTestAlert)(void);
    typedef NTSTATUS (NTAPI *fn_NtAlertThread)(HANDLE);

    fn_CancelIoEx        pCancelIoEx   = (fn_CancelIoEx)gpa("kernel32.dll", "CancelIoEx");
    fn_SetFileCompModes  pSetCompModes = (fn_SetFileCompModes)gpa("kernel32.dll", "SetFileCompletionNotificationModes");
    fn_GQCSEx            pGQCSEx       = (fn_GQCSEx)gpa("kernel32.dll", "GetQueuedCompletionStatusEx");
    fn_NtTestAlert       pTestAlert    = (fn_NtTestAlert)gpa("ntdll.dll", "NtTestAlert");
    fn_NtAlertThread     pAlertThread  = (fn_NtAlertThread)gpa("ntdll.dll", "NtAlertThread");

    /* 1. Overlapped Named Pipe: OVERLAPPED::Internal pending -> complete, CancelIoEx, Skip-on-Success IOCP */
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_p7_io_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   2, 4096, 4096, 0, NULL);
    HANDLE hCli = INVALID_HANDLE_VALUE;
    if (hSrv != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovc;
        memset(&ovc, 0, sizeof(ovc));
        ovc.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ConnectNamedPipe(hSrv, &ovc);
        hCli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (ovc.hEvent) {
            WaitForSingleObject(ovc.hEvent, 2000);
            CloseHandle(ovc.hEvent);
        }
    }

    if (hSrv != INVALID_HANDLE_VALUE && hCli != INVALID_HANDLE_VALUE) {
        HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
        char rbuf[64];

        /* Async ReadFile -> PENDING -> client writes -> STATUS_SUCCESS */
        PROBE_BEGIN("p7.io.ov.pending_to_complete");
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = hEv;
            ResetEvent(hEv);
            DWORD nr = 0;
            BOOL r1 = ReadFile(hSrv, rbuf, 16, &nr, &ov);
            DWORD g1 = GetLastError();
            ULONG_PTR int_pend = ov.Internal;
            DWORD n_inc = 0;
            BOOL gor1 = GetOverlappedResult(hSrv, &ov, &n_inc, FALSE);
            DWORD g_inc = GetLastError();
            /* Now write 12 bytes from client */
            DWORD nw = 0;
            OVERLAPPED ovw;
            memset(&ovw, 0, sizeof(ovw));
            ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            WriteFile(hCli, "0123456789AB", 12, &nw, &ovw);
            GetOverlappedResult(hCli, &ovw, &nw, TRUE);
            if (ovw.hEvent) CloseHandle(ovw.hEvent);
            WaitForSingleObject(hEv, 2000);
            DWORD n_done = 0;
            BOOL gor2 = GetOverlappedResult(hSrv, &ov, &n_done, FALSE);
            ULONG_PTR int_done = ov.Internal;
            ULONG_PTR ih_done = ov.InternalHigh;
            _ret = (r1 == 0 && g1 == ERROR_IO_PENDING && gor1 == 0 && gor2 == 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ip=0x%lx gi=0x%lx id=0x%lx ih=%lu nd=%lu",
                     (unsigned long)int_pend, (unsigned long)g_inc,
                     (unsigned long)int_done, (unsigned long)ih_done, (unsigned long)n_done);
        PROBE_END();

        /* CancelIoEx on pending overlapped ReadFile */
        if (pCancelIoEx) {
            PROBE_BEGIN("p7.io.cancelioex.pending");
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = hEv;
                ResetEvent(hEv);
                DWORD nr = 0;
                ReadFile(hSrv, rbuf, 16, &nr, &ov);
                BOOL cok = pCancelIoEx(hSrv, &ov);
                WaitForSingleObject(hEv, 2000);
                DWORD nd = 0;
                BOOL gor = GetOverlappedResult(hSrv, &ov, &nd, FALSE);
                DWORD g_ab = GetLastError();
                _ret = cok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "int=0x%lx gor=%d g=0x%lx",
                         (unsigned long)(uint32_t)ov.Internal, gor ? 1 : 0, (unsigned long)g_ab);
            PROBE_END();

            PROBE_BEGIN("p7.io.cancelioex.none_pending");
                _ret = pCancelIoEx(hSrv, NULL) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p7.io.cancelioex.bogus_handle");
                _ret = pCancelIoEx(g_bogus_h, NULL) ? 1u : 0u;
            PROBE_END();
        }

        PROBE_BEGIN("p7.io.cancelio.bogus_handle");
            _ret = CancelIo(g_bogus_h) ? 1u : 0u;
        PROBE_END();

        /* IOCP association + FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
        HANDLE hIocp = CreateIoCompletionPort(hSrv, NULL, 0x4242u, 1);
        if (hIocp) {
            /* Default mode: synchronous ReadFile STILL posts IOCP completion */
            PROBE_BEGIN("p7.io.iocp.sync_read_posts_default");
                DWORD nw = 0;
                OVERLAPPED ovw; memset(&ovw, 0, sizeof(ovw));
                ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                WriteFile(hCli, "ABCDEFGH", 8, &nw, &ovw);
                GetOverlappedResult(hCli, &ovw, &nw, TRUE);
                if (ovw.hEvent) CloseHandle(ovw.hEvent);
                Sleep(10);
                OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                DWORD nr = 0;
                BOOL r = ReadFile(hSrv, rbuf, 8, &nr, &ov);
                DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
                BOOL q = GetQueuedCompletionStatus(hIocp, &bytes, &key, &pov, 500);
                _ret = q ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "r=%d b=%lu k=0x%lx ov=%d",
                         r ? 1 : 0, (unsigned long)bytes, (unsigned long)key, pov == &ov ? 1 : 0);
            PROBE_END();

            if (pSetCompModes) {
                PROBE_BEGIN("p7.io.skip_on_success.set_valid");
                    _ret = pSetCompModes(hSrv, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p7.io.skip_on_success.sync_skips_iocp");
                    DWORD nw = 0;
                    OVERLAPPED ovw; memset(&ovw, 0, sizeof(ovw));
                    ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    WriteFile(hCli, "IJKLMNOP", 8, &nw, &ovw);
                    GetOverlappedResult(hCli, &ovw, &nw, TRUE);
                    if (ovw.hEvent) CloseHandle(ovw.hEvent);
                    Sleep(10);
                    OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                    DWORD nr = 0;
                    BOOL r = ReadFile(hSrv, rbuf, 8, &nr, &ov);
                    DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
                    BOOL q = GetQueuedCompletionStatus(hIocp, &bytes, &key, &pov, 50);
                    DWORD gq = GetLastError();
                    _ret = (r == 1 && q == 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "r=%d q=%d gq=0x%lx nr=%lu",
                             r ? 1 : 0, q ? 1 : 0, (unsigned long)gq, (unsigned long)nr);
                PROBE_END();

                PROBE_BEGIN("p7.io.skip_on_success.async_still_posts_iocp");
                    OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                    DWORD nr = 0;
                    BOOL r = ReadFile(hSrv, rbuf, 8, &nr, &ov);
                    DWORD gr = GetLastError();
                    DWORD nw = 0;
                    OVERLAPPED ovw; memset(&ovw, 0, sizeof(ovw));
                    ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    WriteFile(hCli, "QRSTUVWX", 8, &nw, &ovw);
                    GetOverlappedResult(hCli, &ovw, &nw, TRUE);
                    if (ovw.hEvent) CloseHandle(ovw.hEvent);
                    DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
                    BOOL q = GetQueuedCompletionStatus(hIocp, &bytes, &key, &pov, 2000);
                    _ret = q ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "r=%d gr=0x%lx b=%lu k=0x%lx",
                             r ? 1 : 0, (unsigned long)gr, (unsigned long)bytes, (unsigned long)key);
                PROBE_END();

                PROBE_BEGIN("p7.io.skip_on_success.bogus_handle");
                    _ret = pSetCompModes(g_bogus_h, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p7.io.skip_on_success.bad_flags");
                    _ret = pSetCompModes(hSrv, 0xFFu) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p7.io.skip_on_success.sync_file");
                    HANDLE hf = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    _ret = pSetCompModes(hf, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) ? 1u : 0u;
                    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                PROBE_END();
            }

            /* PostQueuedCompletionStatus + GetQueuedCompletionStatusEx */
            PROBE_BEGIN("p7.io.iocp.post_and_get");
                BOOL p = PostQueuedCompletionStatus(hIocp, 77, 0x9999u, (LPOVERLAPPED)(uintptr_t)0x1230u);
                DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ovp = NULL;
                BOOL g = GetQueuedCompletionStatus(hIocp, &b, &k, &ovp, 500);
                _ret = (p && g) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "b=%lu k=0x%lx ov=0x%lx",
                         (unsigned long)b, (unsigned long)k, (unsigned long)(uintptr_t)ovp);
            PROBE_END();

            if (pGQCSEx) {
                PROBE_BEGIN("p7.io.iocp.gqcsex.empty_timeout0");
                    OVERLAPPED_ENTRY ent[2];
                    ULONG rem = 99;
                    _ret = pGQCSEx(hIocp, ent, 2, &rem, 0, FALSE) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "rem=%lu", (unsigned long)rem);
                PROBE_END();

                PROBE_BEGIN("p7.io.iocp.gqcsex.zero_count");
                    OVERLAPPED_ENTRY ent[1];
                    ULONG rem = 99;
                    _ret = pGQCSEx(hIocp, ent, 0, &rem, 0, FALSE) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p7.io.iocp.gqcsex.batch2");
                    PostQueuedCompletionStatus(hIocp, 11, 0xA1u, NULL);
                    PostQueuedCompletionStatus(hIocp, 22, 0xA2u, NULL);
                    OVERLAPPED_ENTRY ent[4];
                    ULONG rem = 0;
                    BOOL ok = pGQCSEx(hIocp, ent, 4, &rem, 500, FALSE);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "rem=%lu b0=%lu",
                             (unsigned long)rem, rem >= 1 ? (unsigned long)ent[0].dwNumberOfBytesTransferred : 0ul);
                PROBE_END();
            }

            CloseHandle(hIocp);
        }
        if (hEv) CloseHandle(hEv);
    }
    if (hCli != INVALID_HANDLE_VALUE) CloseHandle(hCli);
    if (hSrv != INVALID_HANDLE_VALUE) CloseHandle(hSrv);

    /* 2. APCs: QueueUserAPC + SleepEx(0, FALSE/TRUE) + NtTestAlert + NtAlertThread */
    PROBE_BEGIN("p7.io.apc.sleepex_non_alertable_vs_alertable");
        g_p7_apc_cnt = 0; g_p7_apc_seq = 0;
        DWORD q1 = QueueUserAPC(p7_apc_cb, GetCurrentThread(), 1);
        DWORD q2 = QueueUserAPC(p7_apc_cb, GetCurrentThread(), 2);
        DWORD s_no = SleepEx(0, FALSE);
        unsigned cnt_after_no = g_p7_apc_cnt;
        DWORD s_yes = SleepEx(0, TRUE);
        unsigned cnt_after_yes = g_p7_apc_cnt;
        unsigned seq = g_p7_apc_seq;
        DWORD s_empty = SleepEx(0, TRUE);
        _ret = (q1 != 0 && q2 != 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "no=%lu/%u yes=0x%lx/%u seq=0x%x emp=%lu",
                 (unsigned long)s_no, cnt_after_no, (unsigned long)s_yes, cnt_after_yes,
                 seq, (unsigned long)s_empty);
    PROBE_END();

    PROBE_BEGIN("p7.io.apc.queue_bogus_thread");
        _ret = QueueUserAPC(p7_apc_cb, g_bogus_h, 1);
    PROBE_END();

    PROBE_BEGIN("p7.io.apc.queue_exited_thread");
        HANDLE ht = CreateThread(NULL, 0, p7_dummy_thread_fn, NULL, 0, NULL);
        if (ht) {
            WaitForSingleObject(ht, 3000);
            _ret = QueueUserAPC(p7_apc_cb, ht, 1);
            CloseHandle(ht);
        }
    PROBE_END();

    if (pTestAlert && pAlertThread) {
        PROBE_BEGIN("p7.io.apc.nttestalert_delivers_apc");
            g_p7_apc_cnt = 0; g_p7_apc_seq = 0;
            QueueUserAPC(p7_apc_cb, GetCurrentThread(), 5);
            NTSTATUS st = pTestAlert();
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "cnt=%u seq=0x%x", g_p7_apc_cnt, g_p7_apc_seq);
        PROBE_END();

        PROBE_BEGIN("p7.io.apc.ntalertthread_then_testalert");
            NTSTATUS sa = pAlertThread(GetCurrentThread());
            NTSTATUS st1 = pTestAlert();
            NTSTATUS st2 = pTestAlert();
            _ret = (uint32_t)st1;
            snprintf(_extra, sizeof(_extra), "a=0x%lx st2=0x%lx",
                     (unsigned long)(uint32_t)sa, (unsigned long)(uint32_t)st2);
        PROBE_END();

        PROBE_BEGIN("p7.io.apc.ntalertthread_then_waitex");
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            pAlertThread(GetCurrentThread());
            DWORD wr = WaitForSingleObjectEx(ev, 50, TRUE);
            /* Drain alert state in case WaitForSingleObjectEx didn't consume it */
            pTestAlert();
            if (ev) CloseHandle(ev);
            _ret = wr;
        PROBE_END();

        PROBE_BEGIN("p7.io.apc.ntalertthread_bogus");
            _ret = (uint32_t)pAlertThread(g_bogus_h);
        PROBE_END();
    }
}

/* ============================================================================
 * Pass 7.6: Virtual Memory, Sections CoW, NtUnmapViewOfSection, Export MEM_IMAGE
 * ============================================================================ */

static P7_NOINLINE void probe_pass7_vm_sections_exports(void)
{
    typedef NTSTATUS (NTAPI *fn_NtUnmap)(HANDLE, PVOID);
    typedef DWORD (WINAPI *fn_GetMappedFileNameW)(HANDLE, LPVOID, LPWSTR, DWORD);

    fn_NtUnmap pNtUnmap = (fn_NtUnmap)gpa("ntdll.dll", "NtUnmapViewOfSection");
    fn_GetMappedFileNameW pGetMapName = (fn_GetMappedFileNameW)gpa("kernel32.dll", "K32GetMappedFileNameW");
    if (!pGetMapName) pGetMapName = (fn_GetMappedFileNameW)gpa("psapi.dll", "GetMappedFileNameW");
    HANDLE cur = GetCurrentProcess();

    /* 1. MEM_PRIVATE reserve -> commit VirtualQuery Protect vs AllocationProtect */
    {
        void *base = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
        if (base) {
            PROBE_BEGIN("p7.vm.priv.reserve_vq");
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                SIZE_T r = VirtualQuery(base, &mbi, sizeof(mbi));
                _ret = r != 0 ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "st=0x%lx ty=0x%lx p=0x%lx ap=0x%lx",
                         (unsigned long)mbi.State, (unsigned long)mbi.Type,
                         (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
            PROBE_END();

            VirtualAlloc(base, 4096, MEM_COMMIT, PAGE_READONLY);
            PROBE_BEGIN("p7.vm.priv.commit_ro_vq");
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                SIZE_T r = VirtualQuery(base, &mbi, sizeof(mbi));
                _ret = r != 0 ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "st=0x%lx ty=0x%lx p=0x%lx ap=0x%lx",
                         (unsigned long)mbi.State, (unsigned long)mbi.Type,
                         (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
            PROBE_END();

            if (pNtUnmap) {
                PROBE_BEGIN("p7.vm.ntunmap.mem_private");
                    _ret = (uint32_t)pNtUnmap(cur, base);
                PROBE_END();
            }
            PROBE_BEGIN("p7.vm.unmapview.mem_private");
                _ret = UnmapViewOfFile(base) ? 1u : 0u;
            PROBE_END();

            VirtualFree(base, 0, MEM_RELEASE);
        }
    }

    /* 2. Pagefile Section PAGE_WRITECOPY CoW transition */
    {
        HANDLE volatile hSec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        if (hSec) {
            volatile DWORD * volatile vA = (volatile DWORD *)MapViewOfFile(hSec, FILE_MAP_WRITE, 0, 0, 4096);
            volatile DWORD * volatile vB = (volatile DWORD *)MapViewOfFile(hSec, FILE_MAP_COPY, 0, 0, 4096);
            if (vA && vB) {
                *vA = 0x11223344u;
                PROBE_BEGIN("p7.vm.cow.pagefile_before_write");
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof(mbi));
                    SIZE_T r = VirtualQuery((void *)vB, &mbi, sizeof(mbi));
                    _ret = (r != 0 && *vB == 0x11223344u) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ty=0x%lx p=0x%lx ap=0x%lx",
                             (unsigned long)mbi.Type, (unsigned long)mbi.Protect,
                             (unsigned long)mbi.AllocationProtect);
                PROBE_END();

                *vB = 0x55667788u;
                PROBE_BEGIN("p7.vm.cow.pagefile_after_write");
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof(mbi));
                    SIZE_T r = VirtualQuery((void *)vB, &mbi, sizeof(mbi));
                    int isolated = (*vA == 0x11223344u && *vB == 0x55667788u) ? 1 : 0;
                    _ret = (r != 0 && isolated) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ty=0x%lx p=0x%lx ap=0x%lx iso=%d",
                             (unsigned long)mbi.Type, (unsigned long)mbi.Protect,
                             (unsigned long)mbi.AllocationProtect, isolated);
                PROBE_END();
            }
            if (vB) UnmapViewOfFile((void *)vB);
            if (vA) {
                if (pNtUnmap) {
                    /* Unmap with unaligned interior offset! */
                    PROBE_BEGIN("p7.vm.ntunmap.unaligned_interior");
                        _ret = (uint32_t)pNtUnmap(cur, (char *)vA + 0x123);
                    PROBE_END();
                } else {
                    UnmapViewOfFile((void *)vA);
                }
            }
            CloseHandle(hSec);
        }
    }

    /* 3. File-backed Section CoW */
    {
        HANDLE volatile hF = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE volatile hMap = (hF != INVALID_HANDLE_VALUE)
            ? CreateFileMappingW(hF, NULL, PAGE_READONLY, 0, 0, NULL) : NULL;
        volatile unsigned char * volatile v = hMap
            ? (volatile unsigned char *)MapViewOfFile(hMap, FILE_MAP_COPY, 0, 0, 0) : NULL;
        PROBE_BEGIN("p7.vm.cow.file_before_write");
            if (v) {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                VirtualQuery((void *)v, &mbi, sizeof(mbi));
                _ret = (*v == 'h') ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "ty=0x%lx p=0x%lx ap=0x%lx",
                         (unsigned long)mbi.Type, (unsigned long)mbi.Protect,
                         (unsigned long)mbi.AllocationProtect);
            } else {
                _ret = 0;
            }
        PROBE_END();

        PROBE_BEGIN("p7.vm.cow.file_after_write");
            if (v) {
                *v = 'X';
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                VirtualQuery((void *)v, &mbi, sizeof(mbi));
                _ret = (*v == 'X') ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "ty=0x%lx p=0x%lx ap=0x%lx",
                         (unsigned long)mbi.Type, (unsigned long)mbi.Protect,
                         (unsigned long)mbi.AllocationProtect);
            } else {
                _ret = 0;
            }
        PROBE_END();
        if (v) UnmapViewOfFile((void *)v);
        if (hMap) CloseHandle(hMap);
        if (hF != INVALID_HANDLE_VALUE) CloseHandle(hF);
    }

    /* 4. NtUnmapViewOfSection & UnmapViewOfFile error cases */
    if (pNtUnmap) {
        PROBE_BEGIN("p7.vm.ntunmap.null");
            _ret = (uint32_t)pNtUnmap(cur, NULL);
        PROBE_END();
        PROBE_BEGIN("p7.vm.ntunmap.unmapped_addr");
            _ret = (uint32_t)pNtUnmap(cur, (PVOID)(uintptr_t)0x12345u);
        PROBE_END();
        PROBE_BEGIN("p7.vm.ntunmap.bogus_proc");
            _ret = (uint32_t)pNtUnmap(g_bogus_h, (PVOID)(uintptr_t)0x10000u);
        PROBE_END();
    }
    PROBE_BEGIN("p7.vm.unmapview.null");
        _ret = UnmapViewOfFile(NULL) ? 1u : 0u;
    PROBE_END();

    /* 5. Core DLL export VirtualQuery (MEM_IMAGE) + follow immediate FF 25 / E9 thunk + GetMappedFileNameW */
    {
        static const struct { const char *dll; const char *fn; const char *tag; } exps[] = {
            { "ntdll.dll",      "NtClose",        "ntdll_NtClose" },
            { "ntdll.dll",      "RtlAllocateHeap","ntdll_RtlAllocateHeap" },
            { "kernel32.dll",   "CreateFileW",    "k32_CreateFileW" },
            { "kernel32.dll",   "VirtualAlloc",   "k32_VirtualAlloc" },
            { "kernelbase.dll", "GetLastError",   "kbase_GetLastError" },
            { "user32.dll",     "GetMessageW",    "u32_GetMessageW" },
            { "advapi32.dll",   "RegOpenKeyExW",  "adv_RegOpenKeyExW" },
        };
        for (volatile size_t i = 0; i < sizeof(exps) / sizeof(exps[0]); i++) {
            void *addr = gpa(exps[i].dll, exps[i].fn);
            char id[80];
            snprintf(id, sizeof(id), "p7.vm.export_img.%s", exps[i].tag);
            PROBE_BEGIN(id);
                if (!addr) {
                    _ret = 0;
                } else {
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof(mbi));
                    SIZE_T r1 = VirtualQuery(addr, &mbi, sizeof(mbi));
                    int img1 = (r1 != 0 && mbi.Type == MEM_IMAGE && mbi.State == MEM_COMMIT) ? 1 : 0;
                    int exec1 = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ? 1 : 0;
                    WCHAR mf1[MAX_PATH];
                    DWORD mn1 = pGetMapName ? pGetMapName(cur, addr, mf1, MAX_PATH) : 0;

                    /* Follow one immediate jump thunk (FF 25 / 48 FF 25 / E9) if present */
                    const unsigned char *b = (const unsigned char *)addr;
                    void *tgt = addr;
                    if (b[0] == 0xE9u) {
                        int32_t rel = 0;
                        memcpy(&rel, b + 1, 4);
                        tgt = (void *)((uintptr_t)addr + 5u + (intptr_t)rel);
                    } else if (b[0] == 0xFFu && b[1] == 0x25u) {
#ifdef _WIN64
                        int32_t rel = 0;
                        memcpy(&rel, b + 2, 4);
                        uintptr_t slot = (uintptr_t)addr + 6u + (intptr_t)rel;
                        uintptr_t dst = 0;
                        memcpy(&dst, (const void *)slot, sizeof(dst));
                        tgt = (void *)dst;
#else
                        uint32_t abs_slot = 0;
                        memcpy(&abs_slot, b + 2, 4);
                        uintptr_t dst = 0;
                        memcpy(&dst, (const void *)(uintptr_t)abs_slot, sizeof(dst));
                        tgt = (void *)dst;
#endif
                    } else if (sizeof(void *) == 8 && b[0] == 0x48u && b[1] == 0xFFu && b[2] == 0x25u) {
                        int32_t rel = 0;
                        memcpy(&rel, b + 3, 4);
                        uintptr_t slot = (uintptr_t)addr + 7u + (intptr_t)rel;
                        uintptr_t dst = 0;
                        memcpy(&dst, (const void *)slot, sizeof(dst));
                        tgt = (void *)dst;
                    }
                    MEMORY_BASIC_INFORMATION mbi2;
                    memset(&mbi2, 0, sizeof(mbi2));
                    SIZE_T r2 = VirtualQuery(tgt, &mbi2, sizeof(mbi2));
                    int img2 = (r2 != 0 && mbi2.Type == MEM_IMAGE && mbi2.State == MEM_COMMIT) ? 1 : 0;
                    int exec2 = (mbi2.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ? 1 : 0;
                    WCHAR mf2[MAX_PATH];
                    DWORD mn2 = pGetMapName ? pGetMapName(cur, tgt, mf2, MAX_PATH) : 0;

                    _ret = (img1 && exec1 && img2 && exec2) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "i1=%d e1=%d m1=%d i2=%d e2=%d m2=%d",
                             img1, exec1, mn1 > 0 ? 1 : 0, img2, exec2, mn2 > 0 ? 1 : 0);
                }
            PROBE_END();
        }

        PROBE_BEGIN("p7.vm.export_img.ntdll_base_hdr");
            HMODULE hm = GetModuleHandleW(L"ntdll.dll");
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            SIZE_T r = VirtualQuery(hm, &mbi, sizeof(mbi));
            _ret = (r != 0 && mbi.Type == MEM_IMAGE) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "p=0x%lx ap=0x%lx",
                     (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();
    }
}

/* ============================================================================
 * Pass 7.7: WMI, WinVerifyTrust/CryptQueryObject, NT Namespace, Loader/FLS, Pipe/WinSock
 * ============================================================================ */

typedef struct _P7_VARIANT {
    WORD vt;
    WORD r1, r2, r3;
    union {
        LONG lVal;
        ULONG ulVal;
        WCHAR *bstrVal;
        uint64_t ullVal;
    } u;
    uint64_t pad;
} P7_VARIANT;

typedef struct _P7_WT_FILE_INFO {
    DWORD cbStruct;
    LPCWSTR pcwszFilePath;
    HANDLE hFile;
    GUID *pgKnownSubject;
} P7_WT_FILE_INFO;

typedef struct _P7_WT_DATA {
    DWORD cbStruct;
    LPVOID pPolicyCallbackData;
    LPVOID pSIPClientData;
    DWORD dwUIChoice;
    DWORD fdwRevocationChecks;
    DWORD dwUnionChoice;
    P7_WT_FILE_INFO *pFile;
    DWORD dwStateAction;
    HANDLE hWVTStateData;
    WCHAR *pwszURLReference;
    DWORD dwProvFlags;
    DWORD dwUIContext;
    LPVOID pSignatureSettings;
} P7_WT_DATA;

typedef struct _P7_LDR_DLL_NOTIF_DATA {
    ULONG Flags;
    const TT_UNICODE_STRING *FullDllName;
    const TT_UNICODE_STRING *BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} P7_LDR_DLL_NOTIF_DATA;

typedef struct _P7_WSANETWORKEVENTS {
    LONG lNetworkEvents;
    int iErrorCode[10];
} P7_WSANETWORKEVENTS;

typedef struct _P7_SOCKADDR_IN {
    short sin_family;
    unsigned short sin_port;
    uint32_t sin_addr;
    char sin_zero[8];
} P7_SOCKADDR_IN;

static volatile unsigned g_p7_ldr_loaded = 0;
static volatile unsigned g_p7_ldr_unloaded = 0;

static VOID NTAPI p7_ldr_notif_cb(ULONG reason, const P7_LDR_DLL_NOTIF_DATA *data, PVOID ctx)
{
    (void)data; (void)ctx;
    if (reason == 1) g_p7_ldr_loaded++;
    else if (reason == 2) g_p7_ldr_unloaded++;
}

static volatile unsigned g_p7_fls_seq = 0;
static volatile unsigned g_p7_fls_cnt = 0;

static VOID WINAPI p7_fls_cb1(PVOID data)
{
    g_p7_fls_cnt++;
    g_p7_fls_seq = (g_p7_fls_seq << 4) | ((unsigned)(uintptr_t)data & 0xFu);
}
static VOID WINAPI p7_fls_cb2(PVOID data)
{
    g_p7_fls_cnt++;
    g_p7_fls_seq = (g_p7_fls_seq << 4) | ((unsigned)(uintptr_t)data & 0xFu);
}

typedef struct _P7_FLS_ARGS {
    DWORD s1;
    DWORD s2;
    BOOL (WINAPI *pSet)(DWORD, PVOID);
} P7_FLS_ARGS;

static DWORD WINAPI p7_fls_worker(LPVOID arg)
{
    P7_FLS_ARGS *a = (P7_FLS_ARGS *)arg;
    a->pSet(a->s1, (PVOID)(uintptr_t)1u);
    a->pSet(a->s2, (PVOID)(uintptr_t)2u);
    return 0;
}

static int p7_wmi_path_exists(const WCHAR *raw, const WCHAR *windir)
{
    if (!raw || !raw[0]) return 0;
    WCHAR tmp[MAX_PATH * 2];
    const WCHAR *p = raw;
    while (*p == L' ') p++;
    if (*p == L'"') {
        p++;
        size_t j = 0;
        while (*p && *p != L'"' && j + 1 < MAX_PATH * 2) tmp[j++] = *p++;
        tmp[j] = 0;
    } else {
        /* Copy up to .exe/.sys/.dll end or full string */
        size_t j = 0;
        while (*p && j + 1 < MAX_PATH * 2) tmp[j++] = *p++;
        tmp[j] = 0;
        /* Trim args after .exe / .sys / .dll if space follows */
        WCHAR *sp = wcschr(tmp, L' ');
        if (sp && GetFileAttributesW(tmp) == INVALID_FILE_ATTRIBUTES) {
            *sp = 0;
        }
    }
    WCHAR norm[MAX_PATH * 2];
    if (_wcsnicmp(tmp, L"\\SystemRoot\\", 12) == 0) {
        swprintf(norm, MAX_PATH * 2, L"%ls\\%ls", windir, tmp + 12);
    } else if (_wcsnicmp(tmp, L"\\??\\", 4) == 0) {
        wcsncpy(norm, tmp + 4, MAX_PATH * 2 - 1);
        norm[MAX_PATH * 2 - 1] = 0;
    } else if (_wcsnicmp(tmp, L"system32\\", 9) == 0) {
        swprintf(norm, MAX_PATH * 2, L"%ls\\%ls", windir, tmp);
    } else {
        wcsncpy(norm, tmp, MAX_PATH * 2 - 1);
        norm[MAX_PATH * 2 - 1] = 0;
    }
    return GetFileAttributesW(norm) != INVALID_FILE_ATTRIBUTES ? 1 : 0;
}

static P7_NOINLINE void probe_pass7_sys_wmi_ns_ldr_net(void)
{
    #define P7_VTBL(o) (*(void ***)(o))
    #define P7_REL(o) do { if (o) { ((ULONG (WINAPI *)(void *))P7_VTBL(o)[2])(o); (o) = NULL; } } while (0)

    WCHAR windir[MAX_PATH];
    GetWindowsDirectoryW(windir, MAX_PATH);

    /* 1. WMI: Win32_SystemDriver, Win32_Service, Win32_Process + cross-check with NtQuerySystemInformation(5) */
    {
        typedef HRESULT (WINAPI *fn_CoInitEx)(LPVOID, DWORD);
        typedef HRESULT (WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_CoSetProxy)(void *, DWORD, DWORD, WCHAR *, DWORD, DWORD, void *, DWORD);
        typedef WCHAR  *(WINAPI *fn_SysAlloc)(const WCHAR *);
        typedef void    (WINAPI *fn_SysFree)(WCHAR *);
        typedef HRESULT (WINAPI *fn_VarClear)(P7_VARIANT *);

        fn_CoInitEx   pCoInit = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
        fn_CoCI       pCoCI   = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");
        fn_CoSetProxy pCoSetP = (fn_CoSetProxy)gpa("ole32.dll", "CoSetProxyBlanket");
        fn_SysAlloc   pSysA   = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
        fn_SysFree    pSysF   = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
        fn_VarClear   pVarClr = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");

        if (pCoInit) pCoInit(NULL, 0 /*COINIT_MULTITHREADED*/);
        if (pCoCI && pSysA && pSysF && pVarClr) {
            static const GUID k_clsid_wbem = { 0x4590f811, 0x1d3a, 0x11d0, {0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
            static const GUID k_iid_wbem   = { 0xdc12a687, 0x737f, 0x11cf, {0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24} };
            typedef HRESULT (WINAPI *fn_ConnSrv)(void *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, LONG, WCHAR *, void *, void **);
            typedef HRESULT (WINAPI *fn_ExecQ)(void *, WCHAR *, WCHAR *, LONG, void *, void **);
            typedef HRESULT (WINAPI *fn_EnumNext)(void *, LONG, ULONG, void **, ULONG *);
            typedef HRESULT (WINAPI *fn_ObjGet)(void *, LPCWSTR, LONG, P7_VARIANT *, LONG *, LONG *);

            void *loc = NULL;
            void * volatile svc = NULL;
            if (SUCCEEDED(pCoCI(&k_clsid_wbem, NULL, 1, &k_iid_wbem, &loc)) && loc) {
                WCHAR *ns = pSysA(L"ROOT\\CIMV2");
                PROBE_BEGIN("p7.sys.wmi.connect_cimv2");
                    void *s = NULL;
                    _ret = (uint32_t)((fn_ConnSrv)P7_VTBL(loc)[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &s);
                    svc = s;
                PROBE_END();
                if (ns) pSysF(ns);
                P7_REL(loc);
            }

            if (svc) {
                if (pCoSetP) pCoSetP(svc, 10 /*WINNT*/, 0, NULL, 3 /*CALL*/, 3 /*IMPERSONATE*/, NULL, 0);
                WCHAR *wql = pSysA(L"WQL");

                /* Win32_SystemDriver */
                PROBE_BEGIN("p7.sys.wmi.Win32_SystemDriver");
                    WCHAR *q = pSysA(L"SELECT Name, State, PathName FROM Win32_SystemDriver");
                    void *en = NULL;
                    HRESULT hr = ((fn_ExecQ)P7_VTBL(svc)[20])(svc, wql, q, 0x30 /*FWD|RET_IMM*/, NULL, &en);
                    int rows = 0, running = 0, run_exist = 0;
                    if (SUCCEEDED(hr) && en) {
                        for (int k = 0; k < 40; k++) {
                            void *obj = NULL; ULONG got = 0;
                            HRESULT hn = ((fn_EnumNext)P7_VTBL(en)[4])(en, 5000, 1, &obj, &got);
                            if (hn != 0 || got == 0 || !obj) break;
                            rows++;
                            P7_VARIANT vs, vp;
                            memset(&vs, 0, sizeof(vs)); memset(&vp, 0, sizeof(vp));
                            ((fn_ObjGet)P7_VTBL(obj)[4])(obj, L"State", 0, &vs, NULL, NULL);
                            ((fn_ObjGet)P7_VTBL(obj)[4])(obj, L"PathName", 0, &vp, NULL, NULL);
                            if (vs.vt == 8 && vs.u.bstrVal && _wcsicmp(vs.u.bstrVal, L"Running") == 0) {
                                running++;
                                if (vp.vt == 8 && vp.u.bstrVal && p7_wmi_path_exists(vp.u.bstrVal, windir))
                                    run_exist++;
                            }
                            pVarClr(&vs); pVarClr(&vp);
                            P7_REL(obj);
                        }
                        P7_REL(en);
                    }
                    if (q) pSysF(q);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "rows=%d run=%d exist=%d",
                             rows > 0 ? 1 : 0, running > 0 ? 1 : 0, run_exist > 0 ? 1 : 0);
                PROBE_END();

                /* Win32_Service */
                PROBE_BEGIN("p7.sys.wmi.Win32_Service");
                    WCHAR *q = pSysA(L"SELECT Name, State, PathName FROM Win32_Service");
                    void *en = NULL;
                    HRESULT hr = ((fn_ExecQ)P7_VTBL(svc)[20])(svc, wql, q, 0x30, NULL, &en);
                    int rows = 0, running = 0, run_exist = 0;
                    if (SUCCEEDED(hr) && en) {
                        for (int k = 0; k < 60; k++) {
                            void *obj = NULL; ULONG got = 0;
                            HRESULT hn = ((fn_EnumNext)P7_VTBL(en)[4])(en, 5000, 1, &obj, &got);
                            if (hn != 0 || got == 0 || !obj) break;
                            rows++;
                            P7_VARIANT vs, vp;
                            memset(&vs, 0, sizeof(vs)); memset(&vp, 0, sizeof(vp));
                            ((fn_ObjGet)P7_VTBL(obj)[4])(obj, L"State", 0, &vs, NULL, NULL);
                            ((fn_ObjGet)P7_VTBL(obj)[4])(obj, L"PathName", 0, &vp, NULL, NULL);
                            if (vs.vt == 8 && vs.u.bstrVal && _wcsicmp(vs.u.bstrVal, L"Running") == 0) {
                                running++;
                                if (vp.vt == 8 && vp.u.bstrVal && p7_wmi_path_exists(vp.u.bstrVal, windir))
                                    run_exist++;
                            }
                            pVarClr(&vs); pVarClr(&vp);
                            P7_REL(obj);
                        }
                        P7_REL(en);
                    }
                    if (q) pSysF(q);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "rows=%d run=%d exist=%d",
                             rows > 0 ? 1 : 0, running > 0 ? 1 : 0, run_exist > 0 ? 1 : 0);
                PROBE_END();

                /* Win32_Process: locate our own PID, verify ExecutablePath is a valid MZ PE */
                PROBE_BEGIN("p7.sys.wmi.Win32_Process.self_pe");
                    WCHAR qbuf[128];
                    swprintf(qbuf, 128, L"SELECT ProcessId, Name, ExecutablePath FROM Win32_Process WHERE ProcessId = %lu",
                             (unsigned long)GetCurrentProcessId());
                    WCHAR *q = pSysA(qbuf);
                    void *en = NULL;
                    HRESULT hr = ((fn_ExecQ)P7_VTBL(svc)[20])(svc, wql, q, 0x30, NULL, &en);
                    int found = 0, path_ok = 0, mz_ok = 0;
                    if (SUCCEEDED(hr) && en) {
                        void *obj = NULL; ULONG got = 0;
                        if (((fn_EnumNext)P7_VTBL(en)[4])(en, 5000, 1, &obj, &got) == 0 && got == 1 && obj) {
                            found = 1;
                            P7_VARIANT vp;
                            memset(&vp, 0, sizeof(vp));
                            ((fn_ObjGet)P7_VTBL(obj)[4])(obj, L"ExecutablePath", 0, &vp, NULL, NULL);
                            if (vp.vt == 8 && vp.u.bstrVal && vp.u.bstrVal[0]) {
                                HANDLE hf = CreateFileW(vp.u.bstrVal, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                                if (hf != INVALID_HANDLE_VALUE) {
                                    path_ok = 1;
                                    char hdr[2] = { 0, 0 };
                                    DWORD rd = 0;
                                    if (ReadFile(hf, hdr, 2, &rd, NULL) && rd == 2 && hdr[0] == 'M' && hdr[1] == 'Z')
                                        mz_ok = 1;
                                    CloseHandle(hf);
                                }
                            }
                            pVarClr(&vp);
                            P7_REL(obj);
                        }
                        P7_REL(en);
                    }
                    if (q) pSysF(q);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "found=%d path=%d mz=%d", found, path_ok, mz_ok);
                PROBE_END();

                if (wql) pSysF(wql);
                void *s = svc; P7_REL(s); svc = NULL;
            }
        }
    }

    /* Cross-check our own PID in NtQuerySystemInformation(5) SystemProcessInformation */
    {
        typedef NTSTATUS (NTAPI *fn_QSI)(ULONG, PVOID, ULONG, PULONG);
        fn_QSI pQSI = (fn_QSI)gpa("ntdll.dll", "NtQuerySystemInformation");
        if (pQSI) {
            PROBE_BEGIN("p7.sys.qsi5.self_pid_present");
                ULONG sz = 256 * 1024;
                unsigned char *buf = NULL;
                NTSTATUS st = (NTSTATUS)0xC0000004u;
                for (int tries = 0; tries < 5; tries++) {
                    buf = (unsigned char *)malloc(sz);
                    if (!buf) break;
                    ULONG rl = 0;
                    st = pQSI(5, buf, sz, &rl);
                    if (st == 0) break;
                    free(buf); buf = NULL;
                    if ((uint32_t)st != 0xC0000004u) break;
                    sz = (rl > sz) ? (rl + 65536) : (sz * 2);
                }
                int found = 0;
                if (st == 0 && buf) {
                    uintptr_t my_pid = (uintptr_t)GetCurrentProcessId();
                    size_t off = 0;
                    /* UniqueProcessId is at offset 0x50 on x64, 0x44 on x86 */
                    size_t pid_off = (sizeof(void *) == 8) ? 0x50u : 0x44u;
                    for (int guard = 0; guard < 10000; guard++) {
                        ULONG next = 0;
                        uintptr_t pid = 0;
                        memcpy(&next, buf + off, 4);
                        memcpy(&pid, buf + off + pid_off, sizeof(pid));
                        if (pid == my_pid) { found = 1; break; }
                        if (next == 0) break;
                        off += next;
                    }
                    free(buf);
                }
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "found=%d", found);
            PROBE_END();
        }
    }

    /* 2. WinVerifyTrust & CryptQueryObject on ntdll.dll, kernel32.dll, missing, unsigned temp file */
    {
        typedef LONG (WINAPI *fn_WVT)(HWND, GUID *, LPVOID);
        typedef BOOL (WINAPI *fn_CQO)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, HANDLE *, HANDLE *, const void **);
        typedef BOOL (WINAPI *fn_CertCloseStore)(HANDLE, DWORD);
        typedef BOOL (WINAPI *fn_CryptMsgClose)(HANDLE);

        fn_WVT            pWVT  = (fn_WVT)gpa("wintrust.dll", "WinVerifyTrust");
        fn_CQO            pCQO  = (fn_CQO)gpa("crypt32.dll", "CryptQueryObject");
        fn_CertCloseStore pCCS  = (fn_CertCloseStore)gpa("crypt32.dll", "CertCloseStore");
        fn_CryptMsgClose  pCMC  = (fn_CryptMsgClose)gpa("crypt32.dll", "CryptMsgClose");

        WCHAR p_ntdll[MAX_PATH], p_k32[MAX_PATH];
        swprintf(p_ntdll, MAX_PATH, L"%ls\\System32\\ntdll.dll", windir);
        swprintf(p_k32,   MAX_PATH, L"%ls\\System32\\kernel32.dll", windir);
        static const WCHAR p_miss[] = L"C:\\__no_such_p7_file__.dll";

        struct { const char *tag; const WCHAR *path; } files[4] = {
            { "ntdll",    p_ntdll },
            { "kernel32", p_k32 },
            { "missing",  p_miss },
            { "unsigned", g_tmp_file },
        };

        if (pWVT) {
            GUID act = { 0x00aac56b, 0xcd44, 0x11d0, {0x8c,0xc2,0x00,0xc0,0x4f,0xc2,0x95,0xee} };
            for (volatile int i = 0; i < 4; i++) {
                char id[64];
                snprintf(id, sizeof(id), "p7.sys.wvt.%s", files[i].tag);
                PROBE_BEGIN(id);
                    P7_WT_FILE_INFO fi;
                    memset(&fi, 0, sizeof(fi));
                    fi.cbStruct = sizeof(fi);
                    fi.pcwszFilePath = files[i].path;
                    P7_WT_DATA wd;
                    memset(&wd, 0, sizeof(wd));
                    wd.cbStruct = sizeof(wd);
                    wd.dwUIChoice = 2; /* WTD_UI_NONE */
                    wd.fdwRevocationChecks = 0; /* WTD_REVOKE_NONE */
                    wd.dwUnionChoice = 1; /* WTD_CHOICE_FILE */
                    wd.pFile = &fi;
                    wd.dwStateAction = 0; /* WTD_STATEACTION_IGNORE */
                    wd.dwProvFlags = 0x1000u; /* WTD_CACHE_ONLY_URL_RETRIEVAL */
                    _ret = (uint32_t)pWVT(INVALID_HANDLE_VALUE, &act, &wd);
                PROBE_END();
            }
        }

        if (pCQO) {
            for (volatile int i = 0; i < 4; i++) {
                char id[64];
                snprintf(id, sizeof(id), "p7.sys.cqo.%s", files[i].tag);
                PROBE_BEGIN(id);
                    DWORD enc = 0, content = 0, fmt = 0;
                    HANDLE hStore = NULL, hMsg = NULL;
                    BOOL ok = pCQO(1 /*CERT_QUERY_OBJECT_FILE*/, files[i].path,
                                   0x3FFFu /*ALL*/, 0xEu /*ALL*/, 0,
                                   &enc, &content, &fmt, &hStore, &hMsg, NULL);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "c=%lu f=%lu", (unsigned long)content, (unsigned long)fmt);
                    if (hStore && pCCS) pCCS(hStore, 0);
                    if (hMsg && pCMC) pCMC(hMsg);
                PROBE_END();
            }
        }
    }

    /* 3. NT Object Namespace & Path APIs */
    {
        typedef NTSTATUS (NTAPI *fn_OpenDir)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
        typedef NTSTATUS (NTAPI *fn_QueryDir)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
        typedef NTSTATUS (NTAPI *fn_OpenSym)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
        typedef NTSTATUS (NTAPI *fn_QuerySym)(HANDLE, TT_UNICODE_STRING *, PULONG);
        typedef DWORD (WINAPI *fn_GetFinalPathW)(HANDLE, LPWSTR, DWORD, DWORD);

        fn_OpenDir       pOpenDir  = (fn_OpenDir)gpa("ntdll.dll", "NtOpenDirectoryObject");
        fn_QueryDir      pQueryDir = (fn_QueryDir)gpa("ntdll.dll", "NtQueryDirectoryObject");
        fn_OpenSym       pOpenSym  = (fn_OpenSym)gpa("ntdll.dll", "NtOpenSymbolicLinkObject");
        fn_QuerySym      pQuerySym = (fn_QuerySym)gpa("ntdll.dll", "NtQuerySymbolicLinkObject");
        fn_GetFinalPathW pFinalW   = (fn_GetFinalPathW)gpa("kernel32.dll", "GetFinalPathNameByHandleW");

        if (pOpenDir && pQueryDir) {
            /* Create a named event so \BaseNamedObjects is guaranteed non-empty */
            WCHAR nev[64];
            swprintf(nev, 64, L"tt_p7_ns_ev_%lu", (unsigned long)GetCurrentProcessId());
            HANDLE hNev = CreateEventW(NULL, FALSE, FALSE, nev);

            static const struct { const char *tag; const WCHAR *path; } dirs[] = {
                { "BaseNamedObjects", L"\\BaseNamedObjects" },
                { "DosDevices",       L"\\??" },
                { "missing",          L"\\__NoSuchDir_P7__" },
            };
            for (volatile size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
                char id[64];
                snprintf(id, sizeof(id), "p7.ns.opendir.%s", dirs[i].tag);
                HANDLE volatile hd = NULL;
                PROBE_BEGIN(id);
                    TT_UNICODE_STRING us;
                    us.Buffer = (PWSTR)dirs[i].path;
                    us.Length = (USHORT)(wcslen(dirs[i].path) * sizeof(WCHAR));
                    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
                    TT_OBJECT_ATTRIBUTES oa;
                    memset(&oa, 0, sizeof(oa));
                    oa.Length = sizeof(oa);
                    oa.ObjectName = &us;
                    oa.Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */
                    HANDLE h = NULL;
                    _ret = (uint32_t)pOpenDir(&h, 0x0001u /*DIRECTORY_QUERY*/, &oa);
                    hd = h;
                PROBE_END();

                if (hd) {
                    snprintf(id, sizeof(id), "p7.ns.querydir.%s.single", dirs[i].tag);
                    PROBE_BEGIN(id);
                        unsigned char qbuf[1024];
                        ULONG ctx = 0, rl = 0;
                        NTSTATUS st = pQueryDir(hd, qbuf, sizeof(qbuf), TRUE, TRUE, &ctx, &rl);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0 ? 1 : 0);
                    PROBE_END();

                    snprintf(id, sizeof(id), "p7.ns.querydir.%s.small", dirs[i].tag);
                    PROBE_BEGIN(id);
                        unsigned char qbuf[4];
                        ULONG ctx = 0, rl = 0;
                        _ret = (uint32_t)pQueryDir(hd, qbuf, 4, TRUE, TRUE, &ctx, &rl);
                    PROBE_END();

                    CloseHandle(hd);
                }
            }
            PROBE_BEGIN("p7.ns.querydir.bogus_handle");
                unsigned char qbuf[256];
                ULONG ctx = 0, rl = 0;
                _ret = (uint32_t)pQueryDir(g_bogus_h, qbuf, sizeof(qbuf), TRUE, TRUE, &ctx, &rl);
            PROBE_END();

            if (hNev) CloseHandle(hNev);
        }

        if (pOpenSym && pQuerySym) {
            HANDLE volatile hs = NULL;
            PROBE_BEGIN("p7.ns.opensym.C_drive");
                static const WCHAR p[] = L"\\??\\C:";
                TT_UNICODE_STRING us = { (USHORT)(6 * sizeof(WCHAR)), (USHORT)(7 * sizeof(WCHAR)), (PWSTR)p };
                TT_OBJECT_ATTRIBUTES oa;
                memset(&oa, 0, sizeof(oa));
                oa.Length = sizeof(oa);
                oa.ObjectName = &us;
                oa.Attributes = 0x40u;
                HANDLE h = NULL;
                _ret = (uint32_t)pOpenSym(&h, 0x0001u /*SYMBOLIC_LINK_QUERY*/, &oa);
                hs = h;
            PROBE_END();

            if (hs) {
                PROBE_BEGIN("p7.ns.querysym.C_drive.valid");
                    WCHAR tbuf[256];
                    TT_UNICODE_STRING tgt = { 0, sizeof(tbuf), tbuf };
                    ULONG rl = 0;
                    NTSTATUS st = pQuerySym(hs, &tgt, &rl);
                    _ret = (uint32_t)st;
                    int has_dev = (st == 0 && tgt.Length >= 16 && _wcsnicmp(tbuf, L"\\Device\\", 8) == 0) ? 1 : 0;
                    snprintf(_extra, sizeof(_extra), "dev=%d rl_gt0=%d", has_dev, rl > 0 ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.ns.querysym.C_drive.small");
                    WCHAR tbuf[2];
                    TT_UNICODE_STRING tgt = { 0, sizeof(tbuf), tbuf };
                    ULONG rl = 0;
                    NTSTATUS st = pQuerySym(hs, &tgt, &rl);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0 ? 1 : 0);
                PROBE_END();

                CloseHandle(hs);
            }

            PROBE_BEGIN("p7.ns.opensym.missing");
                static const WCHAR p[] = L"\\??\\__NoSymP7__:";
                TT_UNICODE_STRING us = { (USHORT)(wcslen(p) * sizeof(WCHAR)), (USHORT)((wcslen(p) + 1) * sizeof(WCHAR)), (PWSTR)p };
                TT_OBJECT_ATTRIBUTES oa;
                memset(&oa, 0, sizeof(oa));
                oa.Length = sizeof(oa);
                oa.ObjectName = &us;
                oa.Attributes = 0x40u;
                HANDLE h = NULL;
                _ret = (uint32_t)pOpenSym(&h, 0x0001u, &oa);
                if (h) CloseHandle(h);
            PROBE_END();
        }

        /* QueryDosDeviceW */
        PROBE_BEGIN("p7.ns.querydosdev.C_valid");
            WCHAR dbuf[512];
            DWORD n = QueryDosDeviceW(L"C:", dbuf, 512);
            _ret = n > 0 ? 1u : 0u;
            int has_dev = (n > 8 && _wcsnicmp(dbuf, L"\\Device\\", 8) == 0) ? 1 : 0;
            snprintf(_extra, sizeof(_extra), "dev=%d", has_dev);
        PROBE_END();

        PROBE_BEGIN("p7.ns.querydosdev.C_small");
            WCHAR dbuf[2];
            _ret = QueryDosDeviceW(L"C:", dbuf, 2);
        PROBE_END();

        PROBE_BEGIN("p7.ns.querydosdev.missing");
            WCHAR dbuf[256];
            _ret = QueryDosDeviceW(L"__NoDevP7__:", dbuf, 256);
        PROBE_END();

        /* GetFinalPathNameByHandleW */
        if (pFinalW) {
            HANDLE hf = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p7.ns.finalpath.dos");
                    WCHAR fp[MAX_PATH * 2];
                    DWORD n = pFinalW(hf, fp, MAX_PATH * 2, 0 /*VOLUME_NAME_DOS*/);
                    _ret = n > 0 ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pfx=%d", (n >= 4 && wcsncmp(fp, L"\\\\?\\", 4) == 0) ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.ns.finalpath.nt");
                    WCHAR fp[MAX_PATH * 2];
                    DWORD n = pFinalW(hf, fp, MAX_PATH * 2, 2 /*VOLUME_NAME_NT*/);
                    _ret = n > 0 ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pfx=%d", (n >= 8 && _wcsnicmp(fp, L"\\Device\\", 8) == 0) ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.ns.finalpath.guid");
                    WCHAR fp[MAX_PATH * 2];
                    DWORD n = pFinalW(hf, fp, MAX_PATH * 2, 1 /*VOLUME_NAME_GUID*/);
                    _ret = n > 0 ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pfx=%d", (n >= 11 && _wcsnicmp(fp, L"\\\\?\\Volume{", 11) == 0) ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.ns.finalpath.none");
                    WCHAR fp[MAX_PATH * 2];
                    DWORD n = pFinalW(hf, fp, MAX_PATH * 2, 4 /*VOLUME_NAME_NONE*/);
                    _ret = n > 0 ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pfx=%d", (n >= 1 && fp[0] == L'\\') ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.ns.finalpath.small_buf");
                    WCHAR fp[2];
                    DWORD n = pFinalW(hf, fp, 2, 0);
                    _ret = n > 2 ? 1u : 0u;
                PROBE_END();

                CloseHandle(hf);
            }
            PROBE_BEGIN("p7.ns.finalpath.bogus_handle");
                WCHAR fp[MAX_PATH];
                _ret = pFinalW(g_bogus_h, fp, MAX_PATH, 0);
            PROBE_END();
        }
    }

    /* 4. Loader / PEB / TLS / FLS */
    {
        typedef NTSTATUS (NTAPI *fn_LdrFindEntry)(PVOID, PVOID *);
        typedef NTSTATUS (NTAPI *fn_LdrRegNotif)(ULONG, VOID (NTAPI *)(ULONG, const P7_LDR_DLL_NOTIF_DATA *, PVOID), PVOID, PVOID *);
        typedef NTSTATUS (NTAPI *fn_LdrUnregNotif)(PVOID);
        typedef PVOID    (NTAPI *fn_RtlPcToFileHeader)(PVOID, PVOID *);
        typedef DWORD    (WINAPI *fn_FlsAlloc)(PFLS_CALLBACK_FUNCTION);
        typedef BOOL     (WINAPI *fn_FlsSetValue)(DWORD, PVOID);
        typedef PVOID    (WINAPI *fn_FlsGetValue)(DWORD);
        typedef BOOL     (WINAPI *fn_FlsFree)(DWORD);

        fn_LdrFindEntry      pLdrFind   = (fn_LdrFindEntry)gpa("ntdll.dll", "LdrFindEntryForAddress");
        fn_LdrRegNotif       pLdrReg    = (fn_LdrRegNotif)gpa("ntdll.dll", "LdrRegisterDllNotification");
        fn_LdrUnregNotif     pLdrUnreg  = (fn_LdrUnregNotif)gpa("ntdll.dll", "LdrUnregisterDllNotification");
        fn_RtlPcToFileHeader pPcToHdr   = (fn_RtlPcToFileHeader)gpa("ntdll.dll", "RtlPcToFileHeader");
        fn_FlsAlloc          pFlsAlloc  = (fn_FlsAlloc)gpa("kernel32.dll", "FlsAlloc");
        fn_FlsSetValue       pFlsSet    = (fn_FlsSetValue)gpa("kernel32.dll", "FlsSetValue");
        fn_FlsGetValue       pFlsGet    = (fn_FlsGetValue)gpa("kernel32.dll", "FlsGetValue");
        fn_FlsFree           pFlsFree   = (fn_FlsFree)gpa("kernel32.dll", "FlsFree");

        if (pLdrFind) {
            PROBE_BEGIN("p7.ldr.find_entry.ntdll");
                PVOID ent = NULL;
                _ret = (uint32_t)pLdrFind(GetModuleHandleW(L"ntdll.dll"), &ent);
                snprintf(_extra, sizeof(_extra), "nz=%d", ent != NULL ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p7.ldr.find_entry.invalid_addr");
                PVOID ent = (PVOID)(uintptr_t)1u;
                _ret = (uint32_t)pLdrFind((PVOID)(uintptr_t)0x1234u, &ent);
            PROBE_END();
        }

        if (pLdrReg && pLdrUnreg) {
            PROBE_BEGIN("p7.ldr.notif.load_unload_dll");
                PVOID cookie = NULL;
                g_p7_ldr_loaded = 0; g_p7_ldr_unloaded = 0;
                NTSTATUS st1 = pLdrReg(0, p7_ldr_notif_cb, NULL, &cookie);
                HMODULE hm = LoadLibraryW(L"lz32.dll");
                if (hm) FreeLibrary(hm);
                NTSTATUS st2 = cookie ? pLdrUnreg(cookie) : (NTSTATUS)0xFFFFFFFFu;
                _ret = (uint32_t)st1;
                snprintf(_extra, sizeof(_extra), "ld=%d ul=%d unreg=0x%lx",
                         g_p7_ldr_loaded > 0 ? 1 : 0, g_p7_ldr_unloaded > 0 ? 1 : 0,
                         (unsigned long)(uint32_t)st2);
            PROBE_END();

            PROBE_BEGIN("p7.ldr.notif.bad_flags");
                PVOID cookie = NULL;
                _ret = (uint32_t)pLdrReg(1, p7_ldr_notif_cb, NULL, &cookie);
                if (cookie) pLdrUnreg(cookie);
            PROBE_END();

            PROBE_BEGIN("p7.ldr.notif.null_cookie");
                _ret = (uint32_t)pLdrReg(0, p7_ldr_notif_cb, NULL, NULL);
            PROBE_END();

            PROBE_BEGIN("p7.ldr.notif.unreg_null");
                _ret = (uint32_t)pLdrUnreg(NULL);
            PROBE_END();
        }

        PROBE_BEGIN("p7.ldr.getmodex.from_addr_self");
            HMODULE hm = NULL;
            BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                         (LPCWSTR)(uintptr_t)gpa, &hm);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "eq=%d", hm == GetModuleHandleW(NULL) ? 1 : 0);
        PROBE_END();

        PROBE_BEGIN("p7.ldr.getmodex.from_addr_invalid");
            HMODULE hm = (HMODULE)(uintptr_t)1u;
            _ret = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCWSTR)(uintptr_t)0x1234u, &hm) ? 1u : 0u;
        PROBE_END();

        if (pPcToHdr) {
            PROBE_BEGIN("p7.ldr.pctofilehdr.self");
                PVOID base = NULL;
                PVOID r = pPcToHdr((PVOID)(uintptr_t)gpa, &base);
                HMODULE self = GetModuleHandleW(NULL);
                _ret = (r == self && base == self) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p7.ldr.pctofilehdr.invalid");
                PVOID base = (PVOID)(uintptr_t)1u;
                PVOID r = pPcToHdr((PVOID)(uintptr_t)0x1234u, &base);
                _ret = (r == NULL && base == NULL) ? 1u : 0u;
            PROBE_END();
        }

        /* FLS destructor ordering on thread exit & FlsFree */
        if (pFlsAlloc && pFlsSet && pFlsGet && pFlsFree) {
            PROBE_BEGIN("p7.ldr.fls.thread_exit_destructor_order");
                g_p7_fls_cnt = 0; g_p7_fls_seq = 0;
                DWORD s1 = pFlsAlloc(p7_fls_cb1);
                DWORD s2 = pFlsAlloc(p7_fls_cb2);
                if (s1 != FLS_OUT_OF_INDEXES && s2 != FLS_OUT_OF_INDEXES) {
                    P7_FLS_ARGS fa = { s1, s2, pFlsSet };
                    HANDLE ht = CreateThread(NULL, 0, p7_fls_worker, &fa, 0, NULL);
                    if (ht) {
                        WaitForSingleObject(ht, 3000);
                        CloseHandle(ht);
                    }
                    unsigned exit_cnt = g_p7_fls_cnt;
                    unsigned exit_seq = g_p7_fls_seq;
                    /* Set on current thread, then FlsFree should invoke callback */
                    g_p7_fls_cnt = 0; g_p7_fls_seq = 0;
                    pFlsSet(s1, (PVOID)(uintptr_t)3u);
                    pFlsFree(s1);
                    pFlsFree(s2);
                    _ret = (exit_cnt == 2) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ec=%u eseq=0x%x fc=%u fseq=0x%x",
                             exit_cnt, exit_seq, g_p7_fls_cnt, g_p7_fls_seq);
                }
            PROBE_END();
        }

        PROBE_BEGIN("p7.ldr.tls.get_valid_sets_gle0");
            DWORD idx = TlsAlloc();
            if (idx != TLS_OUT_OF_INDEXES) {
                TlsSetValue(idx, (LPVOID)(uintptr_t)0xABCDu);
                SetLastError(GLE_SENTINEL);
                LPVOID v = TlsGetValue(idx);
                _ret = (v == (LPVOID)(uintptr_t)0xABCDu) ? 1u : 0u;
                TlsFree(idx);
            }
        PROBE_END();

        PROBE_BEGIN("p7.ldr.tls.get_invalid_index");
            _ret = (TlsGetValue(0xFFFFu) == NULL) ? 0u : 1u;
        PROBE_END();
    }

    /* 5. Named Pipe (PeekNamedPipe, GetNamedPipeClient/ServerProcessId) & WinSock AFD */
    {
        typedef BOOL (WINAPI *fn_GetPipePid)(HANDLE, PULONG);
        fn_GetPipePid pCliPid = (fn_GetPipePid)gpa("kernel32.dll", "GetNamedPipeClientProcessId");
        fn_GetPipePid pSrvPid = (fn_GetPipePid)gpa("kernel32.dll", "GetNamedPipeServerProcessId");

        /* Message-mode pipe + PeekNamedPipe + Client/Server PID */
        WCHAR mpname[128];
        swprintf(mpname, 128, L"\\\\.\\pipe\\tt_p7_msg_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE volatile hMS = CreateNamedPipeW(mpname, PIPE_ACCESS_DUPLEX,
                                      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                      2, 4096, 4096, 0, NULL);
        HANDLE volatile hMC = INVALID_HANDLE_VALUE;
        if (hMS != INVALID_HANDLE_VALUE) {
            hMC = CreateFileW(mpname, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (hMS != INVALID_HANDLE_VALUE && hMC != INVALID_HANDLE_VALUE) {
            PROBE_BEGIN("p7.net.pipe.peek_empty");
                char b[16]; DWORD rd = 99, av = 99, lf = 99;
                _ret = PeekNamedPipe(hMS, b, sizeof(b), &rd, &av, &lf) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rd=%lu av=%lu lf=%lu",
                         (unsigned long)rd, (unsigned long)av, (unsigned long)lf);
            PROBE_END();

            PROBE_BEGIN("p7.net.pipe.peek_msg_partial");
                DWORD nw = 0;
                WriteFile(hMC, "0123456789", 10, &nw, NULL);
                char b[4]; DWORD rd = 0, av = 0, lf = 0;
                BOOL ok1 = PeekNamedPipe(hMS, b, 4, &rd, &av, &lf);
                /* Second peek must still see all 10 bytes (not consumed) */
                DWORD rd2 = 0, av2 = 0, lf2 = 0;
                BOOL ok2 = PeekNamedPipe(hMS, b, 4, &rd2, &av2, &lf2);
                _ret = (ok1 && ok2) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rd=%lu av=%lu lf=%lu av2=%lu",
                         (unsigned long)rd, (unsigned long)av, (unsigned long)lf, (unsigned long)av2);
            PROBE_END();

            if (pCliPid && pSrvPid) {
                ULONG my_pid = GetCurrentProcessId();
                PROBE_BEGIN("p7.net.pipe.client_pid");
                    ULONG pid = 0;
                    _ret = pCliPid(hMS, &pid) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "eq=%d", pid == my_pid ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.net.pipe.server_pid");
                    ULONG pid = 0;
                    _ret = pSrvPid(hMC, &pid) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "eq=%d", pid == my_pid ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p7.net.pipe.client_pid_bogus");
                    ULONG pid = 0;
                    _ret = pCliPid(g_bogus_h, &pid) ? 1u : 0u;
                PROBE_END();
            }

            /* Drain message, close client, test broken pipe PeekNamedPipe */
            {
                char drain[16]; DWORD dr = 0;
                ReadFile(hMS, drain, sizeof(drain), &dr, NULL);
            }
            CloseHandle(hMC); hMC = INVALID_HANDLE_VALUE;

            PROBE_BEGIN("p7.net.pipe.peek_broken");
                char b[16]; DWORD rd = 0, av = 0, lf = 0;
                _ret = PeekNamedPipe(hMS, b, sizeof(b), &rd, &av, &lf) ? 1u : 0u;
            PROBE_END();
        }
        if (hMC != INVALID_HANDLE_VALUE) CloseHandle(hMC);
        if (hMS != INVALID_HANDLE_VALUE) CloseHandle(hMS);

        PROBE_BEGIN("p7.net.pipe.peek_bogus");
            DWORD av = 0;
            _ret = PeekNamedPipe(g_bogus_h, NULL, 0, NULL, &av, NULL) ? 1u : 0u;
        PROBE_END();

        /* WinSock AFD: WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) + WSAEventSelect + WSAEnumNetworkEvents */
        typedef int (WINAPI *fn_WSAStartup)(WORD, void *);
        typedef int (WINAPI *fn_WSACleanup)(void);
        typedef int (WINAPI *fn_WSAGLE)(void);
        typedef uintptr_t (WINAPI *fn_socket)(int, int, int);
        typedef int (WINAPI *fn_closesocket)(uintptr_t);
        typedef int (WINAPI *fn_bind)(uintptr_t, const void *, int);
        typedef int (WINAPI *fn_listen)(uintptr_t, int);
        typedef int (WINAPI *fn_getsockname)(uintptr_t, void *, int *);
        typedef int (WINAPI *fn_connect)(uintptr_t, const void *, int);
        typedef uintptr_t (WINAPI *fn_accept)(uintptr_t, void *, int *);
        typedef int (WINAPI *fn_send)(uintptr_t, const char *, int, int);
        typedef int (WINAPI *fn_WSAIoctl)(uintptr_t, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPVOID, LPVOID);
        typedef HANDLE (WINAPI *fn_WSACreateEvent)(void);
        typedef BOOL (WINAPI *fn_WSACloseEvent)(HANDLE);
        typedef int (WINAPI *fn_WSAEventSelect)(uintptr_t, HANDLE, LONG);
        typedef int (WINAPI *fn_WSAEnumNetEv)(uintptr_t, HANDLE, P7_WSANETWORKEVENTS *);
        typedef DWORD (WINAPI *fn_WSAWaitEv)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);

        fn_WSAStartup    pWStart = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
        fn_WSACleanup    pWClean = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
        fn_WSAGLE        pWGLE   = (fn_WSAGLE)gpa("ws2_32.dll", "WSAGetLastError");
        fn_socket        pSock   = (fn_socket)gpa("ws2_32.dll", "socket");
        fn_closesocket   pCloseS = (fn_closesocket)gpa("ws2_32.dll", "closesocket");
        fn_bind          pBind   = (fn_bind)gpa("ws2_32.dll", "bind");
        fn_listen        pListen = (fn_listen)gpa("ws2_32.dll", "listen");
        fn_getsockname   pGSN    = (fn_getsockname)gpa("ws2_32.dll", "getsockname");
        fn_connect       pConn   = (fn_connect)gpa("ws2_32.dll", "connect");
        fn_accept        pAcc    = (fn_accept)gpa("ws2_32.dll", "accept");
        fn_send          pSend   = (fn_send)gpa("ws2_32.dll", "send");
        fn_WSAIoctl      pIoctl  = (fn_WSAIoctl)gpa("ws2_32.dll", "WSAIoctl");
        fn_WSACreateEvent pWCEv  = (fn_WSACreateEvent)gpa("ws2_32.dll", "WSACreateEvent");
        fn_WSACloseEvent pWClEv  = (fn_WSACloseEvent)gpa("ws2_32.dll", "WSACloseEvent");
        fn_WSAEventSelect pWESel = (fn_WSAEventSelect)gpa("ws2_32.dll", "WSAEventSelect");
        fn_WSAEnumNetEv  pWEEnum = (fn_WSAEnumNetEv)gpa("ws2_32.dll", "WSAEnumNetworkEvents");
        fn_WSAWaitEv     pWWait  = (fn_WSAWaitEv)gpa("ws2_32.dll", "WSAWaitForMultipleEvents");

        if (pWStart && pWClean && pWGLE && pSock && pCloseS) {
            unsigned char wd[512];
            memset(wd, 0, sizeof(wd));
            if (pWStart(0x0202, wd) == 0) {
                volatile uintptr_t s = pSock(2 /*AF_INET*/, 1 /*SOCK_STREAM*/, 6 /*IPPROTO_TCP*/);
                if (s != ~(uintptr_t)0 && pIoctl) {
                    static const struct { const char *name; GUID g; } ext_guids[] = {
                        { "ConnectEx",  { 0x25a207b9, 0xddf3, 0x4660, {0x8e,0xe9,0x76,0xe5,0x8c,0x74,0x06,0x3e} } },
                        { "AcceptEx",   { 0xb5367df1, 0xcbac, 0x11cf, {0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92} } },
                        { "WSARecvMsg", { 0xf689d7c8, 0x6f1f, 0x436b, {0x8a,0x53,0xe5,0x4f,0xe3,0x51,0xc3,0x22} } },
                        { "GetAccAddrs",{ 0xb5367df2, 0xcbac, 0x11cf, {0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92} } },
                    };
                    for (volatile size_t i = 0; i < sizeof(ext_guids) / sizeof(ext_guids[0]); i++) {
                        char id[64];
                        snprintf(id, sizeof(id), "p7.net.wsaioctl.ext.%s", ext_guids[i].name);
                        PROBE_BEGIN(id);
                            GUID g = ext_guids[i].g;
                            void *pfn = NULL;
                            DWORD cb = 0;
                            int r = pIoctl(s, 0xC8000006u /*SIO_GET_EXTENSION_FUNCTION_POINTER*/,
                                           &g, sizeof(g), &pfn, sizeof(pfn), &cb, NULL, NULL);
                            _ret = (uint32_t)r;
                            snprintf(_extra, sizeof(_extra), "nz=%d cb=%lu", pfn != NULL ? 1 : 0, (unsigned long)cb);
                        PROBE_END();
                    }

                    PROBE_BEGIN("p7.net.wsaioctl.ext.bogus_guid");
                        GUID g = { 0x11112222, 0x3333, 0x4444, {0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC} };
                        void *pfn = NULL; DWORD cb = 0;
                        int r = pIoctl(s, 0xC8000006u, &g, sizeof(g), &pfn, sizeof(pfn), &cb, NULL, NULL);
                        _ret = (uint32_t)r;
                        snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
                    PROBE_END();

                    PROBE_BEGIN("p7.net.wsaioctl.ext.small_outbuf");
                        GUID g = ext_guids[0].g;
                        char tiny[2]; DWORD cb = 0;
                        int r = pIoctl(s, 0xC8000006u, &g, sizeof(g), tiny, 2, &cb, NULL, NULL);
                        _ret = (uint32_t)r;
                        snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
                    PROBE_END();
                }

                /* WSAEventSelect + WSAEnumNetworkEvents on TCP loopback */
                if (s != ~(uintptr_t)0 && pBind && pListen && pGSN && pConn && pAcc && pSend && pWCEv && pWClEv && pWESel && pWEEnum && pWWait) {
                    P7_SOCKADDR_IN sa;
                    memset(&sa, 0, sizeof(sa));
                    sa.sin_family = 2; /* AF_INET */
                    sa.sin_addr = 0x0100007Fu; /* 127.0.0.1 in network byte order */
                    sa.sin_port = 0;
                    if (pBind(s, &sa, sizeof(sa)) == 0 && pListen(s, 4) == 0) {
                        int salen = sizeof(sa);
                        pGSN(s, &sa, &salen);
                        HANDLE evL = pWCEv();
                        HANDLE evA = pWCEv();
                        PROBE_BEGIN("p7.net.wsa.eventselect_accept_read_close");
                            int r1 = pWESel(s, evL, 0x08 /*FD_ACCEPT*/);
                            uintptr_t c = pSock(2, 1, 6);
                            pConn(c, &sa, sizeof(sa));
                            DWORD w1 = pWWait(1, &evL, FALSE, 2000, FALSE);
                            P7_WSANETWORKEVENTS ne1;
                            memset(&ne1, 0, sizeof(ne1));
                            int e1 = pWEEnum(s, evL, &ne1);
                            uintptr_t a = pAcc(s, NULL, NULL);
                            int r2 = (a != ~(uintptr_t)0) ? pWESel(a, evA, 0x21 /*FD_READ|FD_CLOSE*/) : -1;
                            pSend(c, "PING", 4, 0);
                            pCloseS(c);
                            DWORD w2 = pWWait(1, &evA, FALSE, 2000, FALSE);
                            P7_WSANETWORKEVENTS ne2;
                            memset(&ne2, 0, sizeof(ne2));
                            int e2 = (a != ~(uintptr_t)0) ? pWEEnum(a, evA, &ne2) : -1;
                            if (a != ~(uintptr_t)0) pCloseS(a);
                            _ret = (r1 == 0 && e1 == 0 && r2 == 0 && e2 == 0) ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "w1=%lu acc=%d err=%d w2=%lu rd=%d",
                                     (unsigned long)w1, (ne1.lNetworkEvents & 0x08) ? 1 : 0,
                                     ne1.iErrorCode[3], (unsigned long)w2,
                                     (ne2.lNetworkEvents & 0x01) ? 1 : 0);
                        PROBE_END();

                        PROBE_BEGIN("p7.net.wsa.eventselect_invalid_sock");
                            _ret = (uint32_t)pWESel(~(uintptr_t)0, evL, 0x01);
                            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
                        PROBE_END();

                        PROBE_BEGIN("p7.net.wsa.enumnetev_invalid_sock");
                            P7_WSANETWORKEVENTS ne;
                            _ret = (uint32_t)pWEEnum(~(uintptr_t)0, evL, &ne);
                            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
                        PROBE_END();

                        PROBE_BEGIN("p7.net.wsa.enumnetev_null_out");
                            _ret = (uint32_t)pWEEnum(s, NULL, NULL);
                            snprintf(_extra, sizeof(_extra), "wsa=%d", pWGLE());
                        PROBE_END();

                        pWClEv(evL);
                        pWClEv(evA);
                    }
                }
                if (s != ~(uintptr_t)0) pCloseS(s);
                pWClean();
            }
        }
    }

    #undef P7_REL
    #undef P7_VTBL
}

static volatile DWORD g_p7_ioex_err = 0xFFFFFFFFu;
static volatile DWORD g_p7_ioex_bytes = 0;

static VOID CALLBACK p7_ioex_comp(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_p7_ioex_err = err;
    g_p7_ioex_bytes = bytes;
}

static P7_NOINLINE void probe_pass7_deep_extras(void)
{
    typedef NTSTATUS (NTAPI *fn_QIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QSI)(ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_SIF)(HANDLE, TT_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_QVIF)(HANDLE, TT_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_QSec)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_QVM)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_AllocVM)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *fn_FreeVM)(HANDLE, PVOID *, PSIZE_T, ULONG);
    typedef NTSTATUS (NTAPI *fn_SuspThr)(HANDLE, PULONG);
    typedef NTSTATUS (NTAPI *fn_ResThr)(HANDLE, PULONG);
    typedef NTSTATUS (NTAPI *fn_Wait1)(HANDLE, BOOLEAN, PLARGE_INTEGER);
    typedef NTSTATUS (NTAPI *fn_WaitN)(ULONG, const HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
    typedef NTSTATUS (NTAPI *fn_OpenSec)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef BOOL     (WINAPI *fn_CompareObj)(HANDLE, HANDLE);

    fn_QIT        pQIT   = (fn_QIT)gpa("ntdll.dll", "NtQueryInformationThread");
    fn_QIP        pQIP   = (fn_QIP)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_QSI        pQSI   = (fn_QSI)gpa("ntdll.dll", "NtQuerySystemInformation");
    fn_SIF        pSIF   = (fn_SIF)gpa("ntdll.dll", "NtSetInformationFile");
    fn_QVIF       pQVIF  = (fn_QVIF)gpa("ntdll.dll", "NtQueryVolumeInformationFile");
    fn_QSec       pQSec  = (fn_QSec)gpa("ntdll.dll", "NtQuerySection");
    fn_QVM        pQVM   = (fn_QVM)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_AllocVM    pAVM   = (fn_AllocVM)gpa("ntdll.dll", "NtAllocateVirtualMemory");
    fn_FreeVM     pFVM   = (fn_FreeVM)gpa("ntdll.dll", "NtFreeVirtualMemory");
    fn_SuspThr    pSusp  = (fn_SuspThr)gpa("ntdll.dll", "NtSuspendThread");
    fn_ResThr     pRes   = (fn_ResThr)gpa("ntdll.dll", "NtResumeThread");
    fn_Wait1      pW1    = (fn_Wait1)gpa("ntdll.dll", "NtWaitForSingleObject");
    fn_WaitN      pWN    = (fn_WaitN)gpa("ntdll.dll", "NtWaitForMultipleObjects");
    fn_OpenSec    pOSec  = (fn_OpenSec)gpa("ntdll.dll", "NtOpenSection");
    fn_CompareObj pCmpH  = (fn_CompareObj)gpa("kernelbase.dll", "CompareObjectHandles");

    unsigned char buf[512];
    void *bad_ptr = (void *)(uintptr_t)0x1234u;
    HANDLE cur_p = GetCurrentProcess();
    HANDLE cur_t = GetCurrentThread();
    char rlb[32];

    /* A. Extra NtQueryInformationThread/Process bogus_h+NULL+0 precedence + valid invariant checks */
    if (pQIT) {
        static const ULONG cls[] = { 0, 1, 9, 12, 17, 20, 23, 0xFFFF };
        for (volatile size_t i = 0; i < sizeof(cls) / sizeof(cls[0]); i++) {
            ULONG c = cls[i];
            char id[80];
            snprintf(id, sizeof(id), "p7.ntinfo.qit.c%lu.bogus_h_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIT(g_bogus_h, c, NULL, 0, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
            PROBE_END();
        }
        PROBE_BEGIN("p7.ntinfo.qit.c0.valid_basic");
            ULONG rl = 0;
            memset(buf, 0, sizeof(buf));
            ULONG sz = (sizeof(void *) == 8) ? 48u : 28u;
            NTSTATUS st = pQIT(cur_t, 0, buf, sz, &rl);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qit.c17.valid_hide_query");
            ULONG rl = 0; BOOLEAN v = 0xFF;
            NTSTATUS st = pQIT(cur_t, 17, &v, 1, &rl);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "v=%u rl=%lu", (unsigned)v, (unsigned long)rl);
        PROBE_END();
    }

    if (pQIP) {
        static const ULONG cls[] = { 0, 7, 26, 27, 29, 30, 31, 36, 0xFFFF };
        for (volatile size_t i = 0; i < sizeof(cls) / sizeof(cls[0]); i++) {
            ULONG c = cls[i];
            char id[80];
            snprintf(id, sizeof(id), "p7.ntinfo.qip.c%lu.bogus_h_null0", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQIP(g_bogus_h, c, NULL, 0, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, (c == 27), rlb, sizeof(rlb)));
            PROBE_END();
        }
        /* Valid invariant queries */
        PROBE_BEGIN("p7.ntinfo.qip.c7.valid_debugport");
            uintptr_t dp = 0xDEADu; ULONG rl = 0;
            _ret = (uint32_t)pQIP(cur_p, 7, &dp, (ULONG)sizeof(dp), &rl);
            snprintf(_extra, sizeof(_extra), "dp0=%d rl=%lu", dp == 0 ? 1 : 0, (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qip.c26.valid_wow64");
            uintptr_t w64 = 0xDEADu; ULONG rl = 0;
            _ret = (uint32_t)pQIP(cur_p, 26, &w64, (ULONG)sizeof(w64), &rl);
            snprintf(_extra, sizeof(_extra), "nz=%d rl=%lu", w64 != 0 ? 1 : 0, (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qip.c29.valid_breakonterm");
            ULONG bot = 99, rl = 0;
            _ret = (uint32_t)pQIP(cur_p, 29, &bot, 4, &rl);
            snprintf(_extra, sizeof(_extra), "v=%lu rl=%lu", (unsigned long)bot, (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qip.c30.valid_debugobj");
            HANDLE dbg = NULL; ULONG rl = 0;
            _ret = (uint32_t)pQIP(cur_p, 30, &dbg, (ULONG)sizeof(dbg), &rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qip.c31.valid_debugflags");
            ULONG df = 99, rl = 0;
            _ret = (uint32_t)pQIP(cur_p, 31, &df, 4, &rl);
            snprintf(_extra, sizeof(_extra), "v=%lu rl=%lu", (unsigned long)df, (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qip.c36.valid_cookie");
            ULONG ck = 0, rl = 0;
            _ret = (uint32_t)pQIP(cur_p, 36, &ck, 4, &rl);
            snprintf(_extra, sizeof(_extra), "nz=%d rl=%lu", ck != 0 ? 1 : 0, (unsigned long)rl);
        PROBE_END();
    }

    /* B. NtQuerySystemInformation fixed-size valid calls & len=64 variable calls */
    if (pQSI) {
        PROBE_BEGIN("p7.ntinfo.qsi.c0.valid_basic");
            ULONG rl = 0; memset(buf, 0, sizeof(buf));
            ULONG sz = (sizeof(void *) == 8) ? 64u : 44u;
            _ret = (uint32_t)pQSI(0, buf, sz, &rl);
            snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qsi.c2.valid_perf");
            ULONG rl = 0; memset(buf, 0, sizeof(buf));
            _ret = (uint32_t)pQSI(2, buf, 344, &rl);
            snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0 ? 1 : 0);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qsi.c35.valid_kdbg");
            ULONG rl = 0; unsigned char kd[2] = { 0xFF, 0xFF };
            _ret = (uint32_t)pQSI(35, kd, 2, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qsi.c103.valid_ci");
            ULONG rl = 0; ULONG ci[2] = { 8, 0 };
            _ret = (uint32_t)pQSI(103, ci, 8, &rl);
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();
        static const ULONG vcls[] = { 5, 11, 64 };
        for (volatile size_t i = 0; i < 3; i++) {
            ULONG c = vcls[i];
            char id[64];
            snprintf(id, sizeof(id), "p7.ntinfo.qsi.c%lu.small64", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQSI(c, buf, 64, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 1, rlb, sizeof(rlb)));
            PROBE_END();
        }
        PROBE_BEGIN("p7.ntinfo.qsi.c0.null_retlen");
            ULONG sz = (sizeof(void *) == 8) ? 64u : 44u;
            _ret = (uint32_t)pQSI(0, buf, sz, NULL);
        PROBE_END();
        PROBE_BEGIN("p7.ntinfo.qsi.c65535.null_retlen");
            _ret = (uint32_t)pQSI(0xFFFF, buf, 64, NULL);
        PROBE_END();
    }

    /* C. NtSetInformationFile, NtQueryVolumeInformationFile, NtQuerySection precedence */
    {
        HANDLE volatile hf = CreateFileW(g_tmp_file, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        if (pSIF && hf != INVALID_HANDLE_VALUE) {
            PROBE_BEGIN("p7.ntinfo.sif.c14.bogus_h_wlen");
                TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                _ret = (uint32_t)pSIF(g_bogus_h, &iosb, buf, 3, 14);
            PROBE_END();
            PROBE_BEGIN("p7.ntinfo.sif.c14.valid_wlen");
                TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                _ret = (uint32_t)pSIF(hf, &iosb, buf, 3, 14);
            PROBE_END();
            PROBE_BEGIN("p7.ntinfo.sif.c14.valid_badptr");
                TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                _ret = (uint32_t)pSIF(hf, &iosb, bad_ptr, 8, 14);
            PROBE_END();
            PROBE_BEGIN("p7.ntinfo.sif.c14.null_iosb");
                LARGE_INTEGER z; z.QuadPart = 0;
                _ret = (uint32_t)pSIF(hf, NULL, &z, 8, 14);
            PROBE_END();
            PROBE_BEGIN("p7.ntinfo.sif.c65535.valid");
                TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                _ret = (uint32_t)pSIF(hf, &iosb, buf, 16, 0xFFFF);
            PROBE_END();
            PROBE_BEGIN("p7.ntinfo.sif.c65535.bogus_h");
                TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                _ret = (uint32_t)pSIF(g_bogus_h, &iosb, buf, 16, 0xFFFF);
            PROBE_END();
        }
        if (pQVIF && hf != INVALID_HANDLE_VALUE) {
            static const ULONG vqcls[] = { 1, 5, 0xFFFF };
            for (volatile size_t i = 0; i < 3; i++) {
                ULONG c = vqcls[i];
                char id[64];
                snprintf(id, sizeof(id), "p7.ntinfo.qvif.c%lu.bogus_h_wlen", (unsigned long)c);
                PROBE_BEGIN(id);
                    TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                    _ret = (uint32_t)pQVIF(g_bogus_h, &iosb, buf, 3, c);
                PROBE_END();
                snprintf(id, sizeof(id), "p7.ntinfo.qvif.c%lu.valid_wlen", (unsigned long)c);
                PROBE_BEGIN(id);
                    TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                    _ret = (uint32_t)pQVIF(hf, &iosb, buf, 3, c);
                PROBE_END();
                snprintf(id, sizeof(id), "p7.ntinfo.qvif.c%lu.valid_badptr", (unsigned long)c);
                PROBE_BEGIN(id);
                    TT_IO_STATUS_BLOCK iosb = { {0}, 0 };
                    _ret = (uint32_t)pQVIF(hf, &iosb, bad_ptr, 64, c);
                PROBE_END();
            }
        }
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    if (pQSec) {
        HANDLE volatile hs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, NULL);
        static const ULONG scls[] = { 0, 1, 0xFFFF };
        for (volatile size_t i = 0; i < 3; i++) {
            ULONG c = scls[i];
            char id[64];
            snprintf(id, sizeof(id), "p7.ntinfo.qsec.c%lu.bogus_h_wlen", (unsigned long)c);
            PROBE_BEGIN(id);
                ULONG rl = 0xCAFEBABEu;
                _ret = (uint32_t)pQSec(g_bogus_h, c, buf, 3, &rl);
                snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
            PROBE_END();
            if (hs) {
                snprintf(id, sizeof(id), "p7.ntinfo.qsec.c%lu.valid_wlen", (unsigned long)c);
                PROBE_BEGIN(id);
                    ULONG rl = 0xCAFEBABEu;
                    _ret = (uint32_t)pQSec(hs, c, buf, 3, &rl);
                    snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
                PROBE_END();
                snprintf(id, sizeof(id), "p7.ntinfo.qsec.c%lu.valid_badptr", (unsigned long)c);
                PROBE_BEGIN(id);
                    ULONG rl = 0xCAFEBABEu;
                    _ret = (uint32_t)pQSec(hs, c, bad_ptr, 64, &rl);
                    snprintf(_extra, sizeof(_extra), "%s", p7_rl_fmt(rl, 0, rlb, sizeof(rlb)));
                PROBE_END();
            }
        }
        if (hs) {
            PROBE_BEGIN("p7.ntinfo.qsec.c0.valid_ok");
                ULONG rl = 0; memset(buf, 0, 64);
                _ret = (uint32_t)pQSec(hs, 0, buf, 64, &rl);
                snprintf(_extra, sizeof(_extra), "rl=0x%lx", (unsigned long)rl);
            PROBE_END();
            CloseHandle(hs);
        }
    }

    /* D. VirtualProtect / NtQueryVirtualMemory / NtAllocateVirtualMemory / NtFreeVirtualMemory */
    {
        void * volatile rsv = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
        void * volatile cmt = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        PROBE_BEGIN("p7.vm.vprotect.reserved_uncommitted");
            DWORD oldp = 0;
            _ret = VirtualProtect(rsv, 4096, PAGE_READONLY, &oldp) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p7.vm.vprotect.invalid_prot0");
            DWORD oldp = 0;
            _ret = VirtualProtect(cmt, 4096, 0, &oldp) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p7.vm.vprotect.invalid_prot_bits");
            DWORD oldp = 0;
            _ret = VirtualProtect(cmt, 4096, 0x12345u, &oldp) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p7.vm.vprotect.null_oldprot");
            _ret = VirtualProtect(cmt, 4096, PAGE_READONLY, NULL) ? 1u : 0u;
        PROBE_END();

        if (pQVM) {
            PROBE_BEGIN("p7.vm.ntqvm.c2.ntdll_mapped_name");
                SIZE_T rl = 0;
                memset(buf, 0, sizeof(buf));
                NTSTATUS st = pQVM(cur_p, GetModuleHandleW(L"ntdll.dll"), 2 /*MemoryMappedFilenameInformation*/,
                                   buf, sizeof(buf), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0 ? 1 : 0);
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntqvm.c2.mem_private");
                SIZE_T rl = 0;
                _ret = (uint32_t)pQVM(cur_p, cmt, 2, buf, sizeof(buf), &rl);
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntqvm.c2.small_buf");
                SIZE_T rl = 0;
                NTSTATUS st = pQVM(cur_p, GetModuleHandleW(L"ntdll.dll"), 2, buf, 4, &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0 ? 1 : 0);
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntqvm.c0.bogus_proc");
                SIZE_T rl = 0;
                _ret = (uint32_t)pQVM(g_bogus_h, cmt, 0, buf, 64, &rl);
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntqvm.c65535.bad_cls");
                SIZE_T rl = 0;
                _ret = (uint32_t)pQVM(cur_p, cmt, 0xFFFF, buf, 64, &rl);
            PROBE_END();
        }
        if (pAVM && pFVM) {
            PROBE_BEGIN("p7.vm.ntalloc.zero_size");
                PVOID b = NULL; SIZE_T sz = 0;
                _ret = (uint32_t)pAVM(cur_p, &b, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (b) { SIZE_T f = 0; pFVM(cur_p, &b, &f, MEM_RELEASE); }
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntalloc.bad_type");
                PVOID b = NULL; SIZE_T sz = 4096;
                _ret = (uint32_t)pAVM(cur_p, &b, 0, &sz, 0x1234u, PAGE_READWRITE);
                if (b) { SIZE_T f = 0; pFVM(cur_p, &b, &f, MEM_RELEASE); }
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntfree.release_nonzero_size");
                PVOID b = NULL; SIZE_T sz = 4096;
                if (pAVM(cur_p, &b, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0) {
                    SIZE_T bad_sz = 4096;
                    _ret = (uint32_t)pFVM(cur_p, &b, &bad_sz, MEM_RELEASE);
                    SIZE_T f = 0; pFVM(cur_p, &b, &f, MEM_RELEASE);
                }
            PROBE_END();
            PROBE_BEGIN("p7.vm.ntfree.bogus_type");
                PVOID b = cmt; SIZE_T sz = 0;
                _ret = (uint32_t)pFVM(cur_p, &b, &sz, 0);
            PROBE_END();
        }
        if (cmt) VirtualFree(cmt, 0, MEM_RELEASE);
        if (rsv) VirtualFree(rsv, 0, MEM_RELEASE);
    }

    /* E. Handle Information, CompareObjectHandles, NtSuspendThread/NtResumeThread, NtWait*, ReadFileEx */
    {
        HANDLE volatile ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE volatile ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev1_dup = NULL;
        DuplicateHandle(cur_p, ev1, cur_p, &ev1_dup, 0, FALSE, DUPLICATE_SAME_ACCESS);

        PROBE_BEGIN("p7.dup.handle_info.set_get_inherit");
            DWORD f0 = 99, f1 = 99;
            BOOL g0 = GetHandleInformation(ev1, &f0);
            BOOL s1 = SetHandleInformation(ev1, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            BOOL g1 = GetHandleInformation(ev1, &f1);
            SetHandleInformation(ev1, HANDLE_FLAG_INHERIT, 0);
            _ret = (g0 && s1 && g1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "f0=0x%lx f1=0x%lx", (unsigned long)f0, (unsigned long)f1);
        PROBE_END();

        PROBE_BEGIN("p7.dup.handle_info.bogus_handle");
            DWORD f = 0;
            _ret = GetHandleInformation(g_bogus_h, &f) ? 1u : 0u;
        PROBE_END();

        if (pCmpH) {
            PROBE_BEGIN("p7.dup.compare_handles.same_dup");
                _ret = pCmpH(ev1, ev1_dup) ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p7.dup.compare_handles.diff_objs");
                _ret = pCmpH(ev1, ev2) ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p7.dup.compare_handles.bogus");
                _ret = pCmpH(ev1, g_bogus_h) ? 1u : 0u;
            PROBE_END();
        }

        if (pW1 && pWN) {
            PROBE_BEGIN("p7.io.ntwait1.bogus_handle");
                LARGE_INTEGER t; t.QuadPart = 0;
                _ret = (uint32_t)pW1(g_bogus_h, FALSE, &t);
            PROBE_END();
            PROBE_BEGIN("p7.io.ntwait1.alertable_apc");
                g_p7_apc_cnt = 0; g_p7_apc_seq = 0;
                QueueUserAPC(p7_apc_cb, cur_t, 7);
                LARGE_INTEGER t; t.QuadPart = -100000; /* 10ms */
                NTSTATUS st = pW1(ev1, TRUE, &t);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "cnt=%u seq=0x%x", g_p7_apc_cnt, g_p7_apc_seq);
            PROBE_END();
            PROBE_BEGIN("p7.io.ntwaitn.zero_count");
                HANDLE hs[1] = { ev1 };
                LARGE_INTEGER t; t.QuadPart = 0;
                _ret = (uint32_t)pWN(0, hs, 1, FALSE, &t);
            PROBE_END();
            PROBE_BEGIN("p7.io.ntwaitn.too_many_65");
                HANDLE hs[65];
                for (int k = 0; k < 65; k++) hs[k] = ev1;
                LARGE_INTEGER t; t.QuadPart = 0;
                _ret = (uint32_t)pWN(65, hs, 1, FALSE, &t);
            PROBE_END();
            PROBE_BEGIN("p7.io.ntwaitn.null_handles");
                LARGE_INTEGER t; t.QuadPart = 0;
                _ret = (uint32_t)pWN(1, NULL, 1, FALSE, &t);
            PROBE_END();
        }

        /* ReadFileEx completion routine via SleepEx(0, TRUE) */
        PROBE_BEGIN("p7.io.readfileex.completion_routine");
            HANDLE hf = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                char fb[16]; OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                g_p7_ioex_err = 0xFFFFFFFFu; g_p7_ioex_bytes = 0;
                BOOL ok = ReadFileEx(hf, fb, 5, &ov, p7_ioex_comp);
                DWORD sw = SleepEx(1000, TRUE);
                CloseHandle(hf);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "sw=0x%lx err=%lu b=%lu",
                         (unsigned long)sw, (unsigned long)g_p7_ioex_err, (unsigned long)g_p7_ioex_bytes);
            }
        PROBE_END();

        if (ev1_dup) CloseHandle(ev1_dup);
        if (ev1) CloseHandle(ev1);
        if (ev2) CloseHandle(ev2);
    }

    /* F. NtSuspendThread / NtResumeThread counts + KnownDlls NtOpenSection */
    if (pSusp && pRes) {
        PROBE_BEGIN("p7.ctx.ntsuspend.bogus");
            ULONG prev = 99;
            _ret = (uint32_t)pSusp(g_bogus_h, &prev);
        PROBE_END();
        PROBE_BEGIN("p7.ctx.ntresume.bogus");
            ULONG prev = 99;
            _ret = (uint32_t)pRes(g_bogus_h, &prev);
        PROBE_END();
        PROBE_BEGIN("p7.ctx.ntsuspend_resume.double_count");
            HANDLE ht = CreateThread(NULL, 0, p7_dummy_thread_fn, NULL, CREATE_SUSPENDED, NULL);
            if (ht) {
                ULONG p1 = 99, p2 = 99, p3 = 99, p4 = 99;
                NTSTATUS s1 = pSusp(ht, &p1);
                NTSTATUS s2 = pRes(ht, &p2);
                NTSTATUS s3 = pRes(ht, &p3);
                NTSTATUS s4 = pRes(ht, &p4);
                WaitForSingleObject(ht, 3000);
                CloseHandle(ht);
                _ret = (s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p=%lu,%lu,%lu,%lu",
                         (unsigned long)p1, (unsigned long)p2, (unsigned long)p3, (unsigned long)p4);
            }
        PROBE_END();
    }

    if (pOSec) {
        static const struct { const char *tag; const WCHAR *path; } secs[] = {
            { "knowndlls_ntdll",   L"\\KnownDlls\\ntdll.dll" },
            { "knowndlls_k32",     L"\\KnownDlls\\kernel32.dll" },
            { "missing_sec",       L"\\BaseNamedObjects\\__NoSecP7__" },
        };
        for (volatile size_t i = 0; i < 3; i++) {
            char id[64];
            snprintf(id, sizeof(id), "p7.ns.opensec.%s", secs[i].tag);
            PROBE_BEGIN(id);
                TT_UNICODE_STRING us;
                us.Buffer = (PWSTR)secs[i].path;
                us.Length = (USHORT)(wcslen(secs[i].path) * sizeof(WCHAR));
                us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
                TT_OBJECT_ATTRIBUTES oa;
                memset(&oa, 0, sizeof(oa));
                oa.Length = sizeof(oa);
                oa.ObjectName = &us;
                oa.Attributes = 0x40u;
                HANDLE h = NULL;
                _ret = (uint32_t)pOSec(&h, 0x0001u /*SECTION_QUERY*/, &oa);
                if (h) CloseHandle(h);
            PROBE_END();
        }
    }

    /* G. Extra Named Pipe state/info + WinSock ext GUIDs & getsockopt */
    {
        WCHAR pn[128];
        swprintf(pn, 128, L"\\\\.\\pipe\\tt_p7_st_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE volatile hs = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                     2, 2048, 2048, 0, NULL);
        HANDLE volatile hc = (hs != INVALID_HANDLE_VALUE)
            ? CreateFileW(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
            : INVALID_HANDLE_VALUE;
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            PROBE_BEGIN("p7.net.pipe.get_info_srv");
                DWORD fl = 0, ob = 0, ib = 0, mi = 0;
                _ret = GetNamedPipeInfo(hs, &fl, &ob, &ib, &mi) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "fl=0x%lx mi=%lu", (unsigned long)fl, (unsigned long)mi);
            PROBE_END();
            PROBE_BEGIN("p7.net.pipe.get_info_cli");
                DWORD fl = 0, ob = 0, ib = 0, mi = 0;
                _ret = GetNamedPipeInfo(hc, &fl, &ob, &ib, &mi) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "fl=0x%lx", (unsigned long)fl);
            PROBE_END();
            PROBE_BEGIN("p7.net.pipe.set_get_state");
                DWORD mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
                BOOL s = SetNamedPipeHandleState(hc, &mode, NULL, NULL);
                DWORD st = 0, ci = 0;
                BOOL g = GetNamedPipeHandleStateW(hc, &st, &ci, NULL, NULL, NULL, 0);
                _ret = (s && g) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "st=0x%lx ci=%lu", (unsigned long)st, (unsigned long)ci);
            PROBE_END();
        }
        PROBE_BEGIN("p7.net.pipe.set_state_bogus");
            DWORD mode = PIPE_NOWAIT;
            _ret = SetNamedPipeHandleState(g_bogus_h, &mode, NULL, NULL) ? 1u : 0u;
        PROBE_END();
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

        typedef int (WINAPI *fn_WSAStartup)(WORD, void *);
        typedef int (WINAPI *fn_WSACleanup)(void);
        typedef uintptr_t (WINAPI *fn_socket)(int, int, int);
        typedef int (WINAPI *fn_closesocket)(uintptr_t);
        typedef int (WINAPI *fn_getsockopt)(uintptr_t, int, int, char *, int *);
        typedef int (WINAPI *fn_bind)(uintptr_t, const void *, int);
        typedef int (WINAPI *fn_listen)(uintptr_t, int);
        typedef int (WINAPI *fn_WSAIoctl)(uintptr_t, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPVOID, LPVOID);

        fn_WSAStartup  pWStart = (fn_WSAStartup)gpa("ws2_32.dll", "WSAStartup");
        fn_WSACleanup  pWClean = (fn_WSACleanup)gpa("ws2_32.dll", "WSACleanup");
        fn_socket      pSock   = (fn_socket)gpa("ws2_32.dll", "socket");
        fn_closesocket pCloseS = (fn_closesocket)gpa("ws2_32.dll", "closesocket");
        fn_getsockopt  pGSO    = (fn_getsockopt)gpa("ws2_32.dll", "getsockopt");
        fn_bind        pBind   = (fn_bind)gpa("ws2_32.dll", "bind");
        fn_listen      pListen = (fn_listen)gpa("ws2_32.dll", "listen");
        fn_WSAIoctl    pIoctl  = (fn_WSAIoctl)gpa("ws2_32.dll", "WSAIoctl");

        if (pWStart && pWClean && pSock && pCloseS) {
            unsigned char wd[512]; memset(wd, 0, sizeof(wd));
            if (pWStart(0x0202, wd) == 0) {
                volatile uintptr_t s = pSock(2, 1, 6);
                if (s != ~(uintptr_t)0 && pIoctl) {
                    static const struct { const char *name; GUID g; } more_guids[] = {
                        { "DisconnectEx", { 0x7fda2e11, 0x8630, 0x436f, {0xa0,0x31,0xf5,0x36,0xa6,0xee,0xc1,0x57} } },
                        { "TransmitFile", { 0xb5367df0, 0xcbac, 0x11cf, {0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92} } },
                        { "WSASendMsg",   { 0xa441e712, 0x754f, 0x43ca, {0x84,0xa7,0x0d,0xee,0x44,0xcf,0x60,0x6d} } },
                    };
                    for (volatile size_t i = 0; i < 3; i++) {
                        char id[64];
                        snprintf(id, sizeof(id), "p7.net.wsaioctl.ext.%s", more_guids[i].name);
                        PROBE_BEGIN(id);
                            GUID g = more_guids[i].g;
                            void *pfn = NULL; DWORD cb = 0;
                            int r = pIoctl(s, 0xC8000006u, &g, sizeof(g), &pfn, sizeof(pfn), &cb, NULL, NULL);
                            _ret = (uint32_t)r;
                            snprintf(_extra, sizeof(_extra), "nz=%d cb=%lu", pfn != NULL ? 1 : 0, (unsigned long)cb);
                        PROBE_END();
                    }
                }
                if (s != ~(uintptr_t)0 && pGSO && pBind && pListen) {
                    PROBE_BEGIN("p7.net.wsa.gso_type_and_acceptconn_pre");
                        int ty = 0, ac = 99, len = sizeof(int);
                        int r1 = pGSO(s, 0xFFFF /*SOL_SOCKET*/, 0x1008 /*SO_TYPE*/, (char *)&ty, &len);
                        len = sizeof(int);
                        int r2 = pGSO(s, 0xFFFF, 0x0002 /*SO_ACCEPTCONN*/, (char *)&ac, &len);
                        _ret = (r1 == 0 && r2 == 0) ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "ty=%d ac=%d", ty, ac);
                    PROBE_END();

                    P7_SOCKADDR_IN sa; memset(&sa, 0, sizeof(sa));
                    sa.sin_family = 2; sa.sin_addr = 0x0100007Fu; sa.sin_port = 0;
                    pBind(s, &sa, sizeof(sa));
                    pListen(s, 2);
                    PROBE_BEGIN("p7.net.wsa.gso_acceptconn_listening");
                        int ac = 0, len = sizeof(int);
                        int r = pGSO(s, 0xFFFF, 0x0002 /*SO_ACCEPTCONN*/, (char *)&ac, &len);
                        _ret = (uint32_t)r;
                        snprintf(_extra, sizeof(_extra), "ac=%d", ac);
                    PROBE_END();
                }
                if (s != ~(uintptr_t)0) pCloseS(s);
                pWClean();
            }
        }
    }
}

/* ============================================================================
 * Pass 8: Core-DLL Surface/Constants, Process/Jobs/Sync/TP/Security, NTFS/Registry
 * ============================================================================ */

static int p8_run_child_mode(int argc, char **argv)
{
    /* --p8-wait-exit <event_name> <exit_code> */
    if (argc >= 4 && strcmp(argv[1], "--p8-wait-exit") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            WaitForSingleObject(ev, 15000);
            CloseHandle(ev);
        }
        return atoi(argv[3]);
    }
    /* --p8-argv <test-args...>: verify OS GetCommandLineW + CommandLineToArgvW round-trip */
    if (argc >= 2 && strcmp(argv[1], "--p8-argv") == 0) {
        typedef LPWSTR *(WINAPI *fn_CmdToArgvW)(LPCWSTR, int *);
        fn_CmdToArgvW pCmdToArgv = (fn_CmdToArgvW)gpa("shell32.dll", "CommandLineToArgvW");
        if (!pCmdToArgv) return 0xFF;
        int wargc = 0;
        LPWSTR *wargv = pCmdToArgv(GetCommandLineW(), &wargc);
        if (!wargv) return 0xFE;
        /* Expected args after --p8-argv:
         * [2]=L"hello world" [3]=L"a\"b" [4]=L"a\\b c" [5]=L"a\\\"b" [6]=L"" [7]=L"a\\\\b" */
        static const WCHAR *exp[] = {
            L"hello world", L"a\"b", L"a\\b c", L"a\\\"b", L"", L"a\\\\b"
        };
        int mask = 0;
        if (wargc == 8) mask |= 1;
        for (int i = 0; i < 6 && (i + 2) < wargc; i++) {
            if (wcscmp(wargv[i + 2], exp[i]) == 0) mask |= (1 << (i + 1));
        }
        LocalFree(wargv);
        return mask; /* 0x7F when all 7 checks match */
    }
    return -1;
}

static P7_NOINLINE void p8_sweep_dll(const char *id, const char *dll, const char *const *fns, size_t n, int check_ssn)
{
    PROBE_BEGIN(id);
        HMODULE hm = GetModuleHandleA(dll);
        if (!hm) hm = LoadLibraryA(dll);
        if (!hm) {
            _ret = (1u << n) - 1u;
            snprintf(_extra, sizeof(_extra), "loaded=0");
        } else {
            unsigned miss = 0, img_miss = 0, ssn_miss = 0;
            unsigned pcnt = 0, icnt = 0, scnt = 0;
            for (size_t i = 0; i < n; i++) {
                void *addr = (void *)(uintptr_t)GetProcAddress(hm, fns[i]);
                if (!addr) {
                    miss |= (1u << i);
                    continue;
                }
                pcnt++;
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQuery(addr, &mbi, sizeof(mbi)) && mbi.Type == MEM_IMAGE && mbi.State == MEM_COMMIT) {
                    icnt++;
                } else {
                    img_miss |= (1u << i);
                }
                if (check_ssn) {
                    const unsigned char *b = (const unsigned char *)addr;
#ifdef _WIN64
                    int ok = (b[0] == 0x4Cu && b[1] == 0x8Bu && b[2] == 0xD1u && b[3] == 0xB8u);
#else
                    int ok = (b[0] == 0xB8u);
#endif
                    if (ok) scnt++;
                    else ssn_miss |= (1u << i);
                }
            }
            _ret = miss;
            if (check_ssn) {
                snprintf(_extra, sizeof(_extra), "p=%u/%u img=%u ssn=%u im=0x%x sm=0x%x",
                         pcnt, (unsigned)n, icnt, scnt, img_miss, ssn_miss);
            } else {
                snprintf(_extra, sizeof(_extra), "p=%u/%u img=%u im=0x%x",
                         pcnt, (unsigned)n, icnt, img_miss);
            }
        }
    PROBE_END();
}

static P7_NOINLINE void probe_pass8_surface(void)
{
    /* 1. Core DLL export & ntdll SSN-prologue sweeper (28 groups, 444 exports across 22 DLLs) */
    static const char *const f_nt_obj[16] = {
        "NtClose", "NtDuplicateObject", "NtQueryObject", "NtSetInformationObject",
        "NtWaitForSingleObject", "NtWaitForMultipleObjects", "NtSignalAndWaitForSingleObject", "NtCreateEvent",
        "NtOpenEvent", "NtSetEvent", "NtResetEvent", "NtClearEvent",
        "NtPulseEvent", "NtQueryEvent", "NtCreateMutant", "NtReleaseMutant"
    };
    static const char *const f_nt_sync[16] = {
        "NtCreateSemaphore", "NtReleaseSemaphore", "NtCreateTimer", "NtSetTimer",
        "NtCancelTimer", "NtCreateIoCompletion", "NtSetIoCompletion", "NtRemoveIoCompletion",
        "NtCreateKeyedEvent", "NtWaitForKeyedEvent", "NtReleaseKeyedEvent", "NtOpenProcess",
        "NtOpenThread", "NtTerminateProcess", "NtSuspendThread", "NtResumeThread"
    };
    static const char *const f_nt_vmfile[16] = {
        "NtAllocateVirtualMemory", "NtFreeVirtualMemory", "NtProtectVirtualMemory", "NtQueryVirtualMemory",
        "NtCreateSection", "NtOpenSection", "NtMapViewOfSection", "NtUnmapViewOfSection",
        "NtCreateFile", "NtOpenFile", "NtReadFile", "NtWriteFile",
        "NtQueryInformationFile", "NtSetInformationFile", "NtDeviceIoControlFile", "NtFsControlFile"
    };
    static const char *const f_nt_reginfo[16] = {
        "NtCreateKey", "NtOpenKey", "NtOpenKeyEx", "NtQueryKey",
        "NtQueryValueKey", "NtSetValueKey", "NtEnumerateKey", "NtEnumerateValueKey",
        "NtDeleteKey", "NtDeleteValueKey", "NtQuerySystemInformation", "NtQueryInformationProcess",
        "NtQueryInformationThread", "NtOpenProcessToken", "NtQueryInformationToken", "NtDelayExecution"
    };
    static const char *const f_zw_core[16] = {
        "ZwClose", "ZwAllocateVirtualMemory", "ZwFreeVirtualMemory", "ZwProtectVirtualMemory",
        "ZwQueryVirtualMemory", "ZwCreateSection", "ZwMapViewOfSection", "ZwUnmapViewOfSection",
        "ZwCreateFile", "ZwOpenFile", "ZwReadFile", "ZwWriteFile",
        "ZwWaitForSingleObject", "ZwDuplicateObject", "ZwQuerySystemInformation", "ZwOpenKey"
    };
    static const char *const f_nt_rtl[16] = {
        "RtlInitUnicodeString", "RtlFreeUnicodeString", "RtlAnsiStringToUnicodeString", "RtlUnicodeStringToAnsiString",
        "RtlNtStatusToDosError", "RtlGetLastWin32Error", "RtlSetLastWin32Error", "RtlAllocateHeap",
        "RtlFreeHeap", "RtlReAllocateHeap", "RtlSizeHeap", "RtlEnterCriticalSection",
        "RtlLeaveCriticalSection", "RtlInitializeSRWLock", "RtlAcquireSRWLockExclusive", "RtlReleaseSRWLockExclusive"
    };
    static const char *const f_nt_ldr[16] = {
        "LdrLoadDll", "LdrUnloadDll", "LdrGetDllHandle", "LdrGetProcedureAddress",
        "LdrRegisterDllNotification", "LdrUnregisterDllNotification", "RtlAddVectoredExceptionHandler", "RtlRemoveVectoredExceptionHandler",
        "RtlCaptureStackBackTrace", "RtlCaptureContext", "RtlDosPathNameToNtPathName_U_WithStatus", "RtlGetVersion",
        "RtlVerifyVersionInfo", "RtlCreateUserThread", "RtlExitUserThread", "RtlExitUserProcess"
    };
    static const char *const f_k32[16] = {
        "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
        "VirtualAlloc", "VirtualFree", "VirtualProtect", "VirtualQuery",
        "CreateProcessW", "CreateThread", "WaitForSingleObject", "WaitForMultipleObjects",
        "CreateJobObjectW", "CreateIoCompletionPort", "InitializeProcThreadAttributeList", "CreateThreadpoolWork"
    };
    static const char *const f_kbase[16] = {
        "CreateFileW", "GetLastError", "SetLastError", "VirtualAlloc",
        "VirtualQuery", "WaitForSingleObjectEx", "WaitOnAddress", "WakeByAddressSingle",
        "WakeByAddressAll", "GetFileInformationByHandleEx", "SetFileInformationByHandle", "RegOpenKeyExW",
        "RegGetValueW", "CompareObjectHandles", "GetSystemTimePreciseAsFileTime", "PathCchCombineEx"
    };
    static const char *const f_u32[16] = {
        "CreateWindowExW", "DestroyWindow", "DefWindowProcW", "RegisterClassExW",
        "GetMessageW", "PeekMessageW", "DispatchMessageW", "PostMessageW",
        "SendMessageW", "GetDC", "ReleaseDC", "GetSystemMetrics",
        "SystemParametersInfoW", "MsgWaitForMultipleObjectsEx", "GetClientRect", "SetWindowPos"
    };
    static const char *const f_g32[16] = {
        "CreateCompatibleDC", "DeleteDC", "CreateCompatibleBitmap", "CreateDIBSection",
        "SelectObject", "DeleteObject", "BitBlt", "StretchBlt",
        "GetDeviceCaps", "GetObjectW", "CreateFontIndirectW", "TextOutW",
        "GetTextExtentPoint32W", "CreateSolidBrush", "FillRgn", "GetStockObject"
    };
    static const char *const f_adv[16] = {
        "RegOpenKeyExW", "RegCreateKeyExW", "RegQueryValueExW", "RegSetValueExW",
        "RegDeleteKeyExW", "RegDeleteTreeW", "RegGetValueW", "RegNotifyChangeKeyValue",
        "OpenProcessToken", "DuplicateTokenEx", "GetTokenInformation", "AdjustTokenPrivileges",
        "CheckTokenMembership", "ConvertStringSecurityDescriptorToSecurityDescriptorW", "AccessCheck", "SetThreadToken"
    };
    static const char *const f_w32u[16] = {
        "NtUserGetDC", "NtUserCreateWindowEx", "NtUserDestroyWindow", "NtUserShowWindow",
        "NtUserPeekMessage", "NtUserGetMessage", "NtUserPostMessage", "NtUserSendInput",
        "NtUserGetAsyncKeyState", "NtUserGetKeyState", "NtUserGetForegroundWindow", "NtUserGetCursorPos",
        "NtGdiCreateCompatibleDC", "NtGdiDeleteObjectApp", "NtGdiCreateCompatibleBitmap", "NtGdiBitBlt"
    };
    static const char *const f_ole32[16] = {
        "CoInitializeEx", "CoUninitialize", "CoCreateInstance", "CoTaskMemAlloc",
        "CoTaskMemFree", "CoTaskMemRealloc", "CoCreateGuid", "StringFromGUID2",
        "CLSIDFromString", "IIDFromString", "CreateStreamOnHGlobal", "GetHGlobalFromStream",
        "OleInitialize", "OleUninitialize", "PropVariantClear", "CoGetClassObject"
    };
    static const char *const f_oleaut[16] = {
        "SysAllocString", "SysAllocStringLen", "SysFreeString", "SysStringLen",
        "SysStringByteLen", "VariantInit", "VariantClear", "VariantCopy",
        "VariantCopyInd", "VariantChangeType", "SafeArrayCreate", "SafeArrayDestroy",
        "SafeArrayAccessData", "SafeArrayUnaccessData", "LoadTypeLibEx", "DispGetIDsOfNames"
    };
    static const char *const f_rpc[16] = {
        "UuidCreate", "UuidCreateSequential", "UuidFromStringW", "UuidToStringW",
        "RpcStringFreeW", "UuidEqual", "UuidCompare", "UuidIsNil",
        "UuidHash", "RpcStringBindingComposeW", "RpcBindingFromStringBindingW", "RpcBindingFree",
        "NdrClientCall2", "I_RpcExceptionFilter", "RpcRaiseException", "RpcServerListen"
    };
    static const char *const f_ws2[16] = {
        "WSAStartup", "WSACleanup", "WSAGetLastError", "WSASetLastError",
        "socket", "closesocket", "bind", "listen",
        "accept", "connect", "send", "recv",
        "setsockopt", "getsockopt", "WSAIoctl", "getaddrinfo"
    };
    static const char *const f_crypt32[16] = {
        "CertOpenStore", "CertCloseStore", "CertOpenSystemStoreW", "CertCreateCertificateContext",
        "CertFreeCertificateContext", "CertEnumCertificatesInStore", "CertFindCertificateInStore", "CertVerifyCertificateChainPolicy",
        "CertGetCertificateChain", "CertFreeCertificateChain", "CryptProtectData", "CryptUnprotectData",
        "CryptStringToBinaryW", "CryptBinaryToStringW", "CryptDecodeObjectEx", "CryptQueryObject"
    };
    static const char *const f_bcrypt[16] = {
        "BCryptOpenAlgorithmProvider", "BCryptCloseAlgorithmProvider", "BCryptGetProperty", "BCryptSetProperty",
        "BCryptCreateHash", "BCryptHashData", "BCryptFinishHash", "BCryptDestroyHash",
        "BCryptGenRandom", "BCryptGenerateSymmetricKey", "BCryptDestroyKey", "BCryptEncrypt",
        "BCryptDecrypt", "BCryptDeriveKeyPBKDF2", "BCryptGenerateKeyPair", "BCryptFinalizeKeyPair"
    };
    static const char *const f_sec32[16] = {
        "AcquireCredentialsHandleW", "FreeCredentialsHandle", "InitializeSecurityContextW", "AcceptSecurityContext",
        "DeleteSecurityContext", "QueryContextAttributesW", "EncryptMessage", "DecryptMessage",
        "EnumerateSecurityPackagesW", "QuerySecurityPackageInfoW", "FreeContextBuffer", "GetUserNameExW",
        "GetComputerObjectNameW", "LsaConnectUntrusted", "LsaLookupAuthenticationPackage", "LsaDeregisterLogonProcess"
    };
    static const char *const f_sh32[16] = {
        "SHGetKnownFolderPath", "SHGetFolderPathW", "CommandLineToArgvW", "ShellExecuteW",
        "ShellExecuteExW", "SHFileOperationW", "SHGetFileInfoW", "SHBrowseForFolderW",
        "SHGetPathFromIDListW", "SHParseDisplayName", "ILFree", "SHGetSpecialFolderPathW",
        "Shell_NotifyIconW", "ExtractIconExW", "DragQueryFileW", "SHCreateItemFromParsingName"
    };
    static const char *const f_shlw[16] = {
        "PathFileExistsW", "PathFindFileNameW", "PathFindExtensionW", "PathRemoveFileSpecW",
        "PathCombineW", "PathCanonicalizeW", "PathIsRelativeW", "PathAppendW",
        "UrlCanonicalizeW", "UrlCombineW", "StrStrIW", "StrCmpIW",
        "SHCreateMemStream", "SHCreateStreamOnFileEx", "AssocQueryStringW", "HashData"
    };
    static const char *const f_comctl[16] = {
        "InitCommonControls", "InitCommonControlsEx", "ImageList_Create", "ImageList_Destroy",
        "ImageList_Add", "ImageList_GetImageCount", "ImageList_Draw", "CreateStatusWindowW",
        "CreateToolbarEx", "PropertySheetW", "CreatePropertySheetPageW", "DestroyPropertySheetPage",
        "SetWindowSubclass", "RemoveWindowSubclass", "DefSubclassProc", "DrawStatusTextW"
    };
    static const char *const f_ux[16] = {
        "OpenThemeData", "CloseThemeData", "DrawThemeBackground", "DrawThemeText",
        "GetThemePartSize", "GetThemeColor", "GetThemeInt", "GetThemeMetric",
        "GetThemeMargins", "GetThemeSysColor", "IsThemeActive", "IsAppThemed",
        "SetWindowTheme", "EnableThemeDialogTexture", "BufferedPaintInit", "BufferedPaintUnInit"
    };
    static const char *const f_ver[12] = {
        "GetFileVersionInfoW", "GetFileVersionInfoA", "GetFileVersionInfoSizeW", "GetFileVersionInfoSizeA",
        "GetFileVersionInfoExW", "GetFileVersionInfoExA", "GetFileVersionInfoSizeExW", "GetFileVersionInfoSizeExA",
        "VerQueryValueW", "VerQueryValueA", "VerFindFileW", "VerInstallFileW"
    };
    static const char *const f_psapi[16] = {
        "EnumProcesses", "EnumProcessModules", "EnumProcessModulesEx", "GetModuleBaseNameW",
        "GetModuleFileNameExW", "GetModuleInformation", "GetProcessMemoryInfo", "GetMappedFileNameW",
        "GetDeviceDriverBaseNameW", "EnumDeviceDrivers", "QueryWorkingSetEx", "EmptyWorkingSet",
        "GetPerformanceInfo", "GetProcessImageFileNameW", "InitializeProcessForWsWatch", "GetWsChanges"
    };
    static const char *const f_dbgh[16] = {
        "SymInitialize", "SymInitializeW", "SymCleanup", "SymSetOptions",
        "SymGetOptions", "SymFromAddr", "SymFromName", "SymGetLineFromAddr64",
        "SymLoadModuleExW", "SymUnloadModule64", "StackWalk64", "SymFunctionTableAccess64",
        "SymGetModuleBase64", "UnDecorateSymbolName", "MiniDumpWriteDump", "ImageNtHeader"
    };
    static const char *const f_ucrt[16] = {
        "malloc", "free", "calloc", "realloc",
        "memcpy", "memmove", "memset", "strlen",
        "wcslen", "strcmp", "strncmp", "strtol",
        "qsort", "bsearch", "fopen", "fclose"
    };

    p8_sweep_dll("p8.surf.dll.ntdll_nt_obj",     "ntdll.dll",      f_nt_obj,     16, 1);
    p8_sweep_dll("p8.surf.dll.ntdll_nt_sync",    "ntdll.dll",      f_nt_sync,    16, 1);
    p8_sweep_dll("p8.surf.dll.ntdll_nt_vmfile",  "ntdll.dll",      f_nt_vmfile,  16, 1);
    p8_sweep_dll("p8.surf.dll.ntdll_nt_reginfo", "ntdll.dll",      f_nt_reginfo, 16, 1);
    p8_sweep_dll("p8.surf.dll.ntdll_zw_core",    "ntdll.dll",      f_zw_core,    16, 1);
    p8_sweep_dll("p8.surf.dll.ntdll_rtl",        "ntdll.dll",      f_nt_rtl,     16, 0);
    p8_sweep_dll("p8.surf.dll.ntdll_ldr",        "ntdll.dll",      f_nt_ldr,     16, 0);
    p8_sweep_dll("p8.surf.dll.kernel32",         "kernel32.dll",   f_k32,        16, 0);
    p8_sweep_dll("p8.surf.dll.kernelbase",       "kernelbase.dll", f_kbase,      16, 0);
    p8_sweep_dll("p8.surf.dll.user32",           "user32.dll",     f_u32,        16, 0);
    p8_sweep_dll("p8.surf.dll.gdi32",            "gdi32.dll",      f_g32,        16, 0);
    p8_sweep_dll("p8.surf.dll.advapi32",         "advapi32.dll",   f_adv,        16, 0);
    p8_sweep_dll("p8.surf.dll.win32u",           "win32u.dll",     f_w32u,       16, 0);
    p8_sweep_dll("p8.surf.dll.ole32",            "ole32.dll",      f_ole32,      16, 0);
    p8_sweep_dll("p8.surf.dll.oleaut32",         "oleaut32.dll",   f_oleaut,     16, 0);
    p8_sweep_dll("p8.surf.dll.rpcrt4",           "rpcrt4.dll",     f_rpc,        16, 0);
    p8_sweep_dll("p8.surf.dll.ws2_32",           "ws2_32.dll",     f_ws2,        16, 0);
    p8_sweep_dll("p8.surf.dll.crypt32",          "crypt32.dll",    f_crypt32,    16, 0);
    p8_sweep_dll("p8.surf.dll.bcrypt",           "bcrypt.dll",     f_bcrypt,     16, 0);
    p8_sweep_dll("p8.surf.dll.secur32",          "secur32.dll",    f_sec32,      16, 0);
    p8_sweep_dll("p8.surf.dll.shell32",          "shell32.dll",    f_sh32,       16, 0);
    p8_sweep_dll("p8.surf.dll.shlwapi",          "shlwapi.dll",    f_shlw,       16, 0);
    p8_sweep_dll("p8.surf.dll.comctl32",         "comctl32.dll",   f_comctl,     16, 0);
    p8_sweep_dll("p8.surf.dll.uxtheme",          "uxtheme.dll",    f_ux,         16, 0);
    p8_sweep_dll("p8.surf.dll.version",          "version.dll",    f_ver,        12, 0);
    p8_sweep_dll("p8.surf.dll.psapi",            "psapi.dll",      f_psapi,      16, 0);
    p8_sweep_dll("p8.surf.dll.dbghelp",          "dbghelp.dll",    f_dbgh,       16, 0);
    p8_sweep_dll("p8.surf.dll.ucrtbase",         "ucrtbase.dll",   f_ucrt,       16, 0);

    /* 2. GetSystemMetrics sweep */
    {
        static const struct { const char *name; int idx; int pos_only; } sms[] = {
            { "cleanboot",      67,     0 },
            { "network",        63,     0 },
            { "slowmachine",    73,     0 },
            { "immenabled",     82,     0 },
            { "tabletpc",       86,     0 },
            { "mediacenter",    87,     0 },
            { "starter",        88,     0 },
            { "serverr2",       89,     0 },
            { "shuttingdown",   0x2000, 0 },
            { "digitizer",      94,     0 },
            { "maxtouches",     95,     0 },
            { "invalid_neg1",   -1,     0 },
            { "invalid_9999",   9999,   0 },
            { "cxscreen_pos",   0,      1 },
            { "cyscreen_pos",   1,      1 },
            { "cxicon_pos",     11,     1 },
            { "cyicon_pos",     12,     1 },
            { "cxsmicon_pos",   49,     1 },
            { "cysmicon_pos",   50,     1 },
            { "cxcursor_pos",   13,     1 },
            { "cycursor_pos",   14,     1 },
            { "cmonitors_pos",  80,     1 },
            { "cxdoubleclk_pos",36,     1 },
            { "cydoubleclk_pos",37,     1 },
            { "cxvscroll_pos",  2,      1 },
            { "mousepresent",   19,     0 },
            { "swapbutton",     23,     0 },
            { "debug",          22,     0 },
            { "dbcsenabled",    42,     0 },
            { "mideastenabled", 74,     0 },
            { "penwindows",     41,     0 },
            { "cxborder_pos",   5,      1 },
            { "cyborder_pos",   6,      1 },
            { "cxdlgframe_pos", 7,      1 },
            { "cycaption_pos",  4,      1 },
        };
        for (volatile size_t i = 0; i < sizeof(sms) / sizeof(sms[0]); i++) {
            char id[64];
            snprintf(id, sizeof(id), "p8.surf.sm.%s", sms[i].name);
            PROBE_BEGIN(id);
                int v = GetSystemMetrics(sms[i].idx);
                _ret = sms[i].pos_only ? (v > 0 ? 1u : 0u) : (uint32_t)v;
            PROBE_END();
        }
    }

    /* 3. IsProcessorFeaturePresent(PF_*) sweep */
    {
        static const struct { const char *name; DWORD pf; } pfs[] = {
            { "fp_errata",      0 },
            { "cx8",            2 },
            { "mmx",            3 },
            { "sse",            6 },
            { "rdtsc",          8 },
            { "sse2",           10 },
            { "nx",             12 },
            { "sse3",           13 },
            { "cx16",           14 },
            { "xsave",          17 },
            { "fastfail",       23 },
            { "sse4_1",         37 },
            { "sse4_2",         38 },
            { "invalid_99",     99 },
            { "invalid_255",    255 },
        };
        for (volatile size_t i = 0; i < sizeof(pfs) / sizeof(pfs[0]); i++) {
            char id[64];
            snprintf(id, sizeof(id), "p8.surf.pf.%s", pfs[i].name);
            PROBE_BEGIN(id);
                _ret = IsProcessorFeaturePresent(pfs[i].pf) ? 1u : 0u;
            PROBE_END();
        }
    }

    /* 4. SHGetKnownFolderPath sweep */
    {
        typedef HRESULT (WINAPI *fn_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, PWSTR *);
        typedef void    (WINAPI *fn_CoTaskMemFree)(LPVOID);
        fn_SHGetKnownFolderPath pKF = (fn_SHGetKnownFolderPath)gpa("shell32.dll", "SHGetKnownFolderPath");
        fn_CoTaskMemFree pFree = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");
        static const struct { const char *name; GUID g; } kfs[] = {
            { "windows",            {0xF38BF404,0x1D43,0x42F2,{0x93,0x05,0x67,0xDE,0x0B,0x28,0xFC,0x23}} },
            { "system",             {0x1AC14E77,0x02E7,0x4E5D,{0xB7,0x44,0x2E,0xB1,0xAE,0x51,0x98,0xB7}} },
            { "systemx86",          {0xD65231B0,0xB2F1,0x4857,{0xA4,0xCE,0xA8,0xE7,0xC6,0xEA,0x7D,0x27}} },
            { "programfiles",       {0x905E63B6,0xC1BF,0x494E,{0xB2,0x9C,0x65,0xB7,0x32,0xD3,0xD2,0x1A}} },
            { "programfilesx86",    {0x7C5A40EF,0xA0FB,0x4BFC,{0x87,0x4A,0xC0,0xF2,0xE0,0xB9,0xFA,0x8E}} },
            { "programfilescommon", {0xF7F1ED05,0x9F6D,0x47A2,{0xAA,0xAE,0x29,0xD3,0x17,0xC6,0xF0,0x66}} },
            { "programdata",        {0x62AB5D82,0xFDC1,0x4DC3,{0xA9,0xDD,0x07,0x0D,0x1D,0x49,0x5D,0x97}} },
            { "localappdata",       {0xF1B32785,0x6FBA,0x4FCF,{0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91}} },
            { "roamingappdata",     {0x3EB685DB,0x65F9,0x4CF6,{0xA0,0x3A,0xE3,0xEF,0x65,0x72,0x9F,0x3D}} },
            { "profile",            {0x5E6C858F,0x0E22,0x4760,{0x9A,0xFE,0xEA,0x33,0x17,0xB6,0x71,0x73}} },
            { "desktop",            {0xB4BFCC3A,0xDB2C,0x424C,{0xB0,0x29,0x7F,0xE9,0x9A,0x87,0xC6,0x41}} },
            { "documents",          {0xFDD39AD0,0x238F,0x46AF,{0xAD,0xB4,0x6C,0x85,0x48,0x03,0x69,0xC7}} },
            { "fonts",              {0xFD228CB7,0xAE11,0x4AE3,{0x86,0x4C,0x16,0xF3,0x91,0x0A,0xB8,0xFE}} },
            { "public",             {0xDFDF76A2,0xC82A,0x4D63,{0x90,0x6A,0x56,0x44,0xAC,0x45,0x73,0x85}} },
        };
        if (pKF) {
            for (volatile size_t i = 0; i < sizeof(kfs) / sizeof(kfs[0]); i++) {
                char id[64];
                snprintf(id, sizeof(id), "p8.surf.kf.%s", kfs[i].name);
                PROBE_BEGIN(id);
                    PWSTR p = NULL;
                    HRESULT hr = pKF(&kfs[i].g, 0, NULL, &p);
                    int ne = (p != NULL && p[0] != 0) ? 1 : 0;
                    int isdir = 0;
                    if (ne) {
                        DWORD a = GetFileAttributesW(p);
                        isdir = (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 1 : 0;
                    }
                    if (p && pFree) pFree(p);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "ne=%d dir=%d", ne, isdir);
                PROBE_END();
            }
            PROBE_BEGIN("p8.surf.kf.null_out");
                _ret = (uint32_t)pKF(&kfs[0].g, 0, NULL, NULL);
            PROBE_END();
            PROBE_BEGIN("p8.surf.kf.unknown_guid");
                GUID zg; memset(&zg, 0, sizeof(zg));
                PWSTR p = (PWSTR)(uintptr_t)0x1;
                _ret = (uint32_t)pKF(&zg, 0, NULL, &p);
                snprintf(_extra, sizeof(_extra), "p_null=%d", p == NULL ? 1 : 0);
            PROBE_END();
        }
    }

    /* 5. GetDeviceCaps & SystemParametersInfoW */
    {
        HDC volatile hdc = GetDC(NULL);
        PROBE_BEGIN("p8.surf.devcaps.bitspixel_pos");
            _ret = (GetDeviceCaps(hdc, 12 /*BITSPIXEL*/) > 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.planes");
            _ret = (uint32_t)GetDeviceCaps(hdc, 14 /*PLANES*/);
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.technology");
            _ret = (uint32_t)GetDeviceCaps(hdc, 2 /*TECHNOLOGY*/);
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.logpixelsx_pos");
            _ret = (GetDeviceCaps(hdc, 88 /*LOGPIXELSX*/) > 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.logpixelsy_pos");
            _ret = (GetDeviceCaps(hdc, 90 /*LOGPIXELSY*/) > 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.horzres_pos");
            _ret = (GetDeviceCaps(hdc, 8 /*HORZRES*/) > 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.vertres_pos");
            _ret = (GetDeviceCaps(hdc, 10 /*VERTRES*/) > 0) ? 1u : 0u;
        PROBE_END();
        if (hdc) ReleaseDC(NULL, hdc);

        PROBE_BEGIN("p8.surf.devcaps.null_dc");
            _ret = (uint32_t)GetDeviceCaps(NULL, 12);
        PROBE_END();
        PROBE_BEGIN("p8.surf.devcaps.bogus_dc");
            _ret = (uint32_t)GetDeviceCaps((HDC)g_bogus_h, 12);
        PROBE_END();

        {
            HDC volatile mdc = CreateCompatibleDC(NULL);
            PROBE_BEGIN("p8.surf.devcaps.memdc_technology");
                _ret = (uint32_t)GetDeviceCaps(mdc, 2 /*TECHNOLOGY*/);
            PROBE_END();
            PROBE_BEGIN("p8.surf.devcaps.memdc_planes");
                _ret = (uint32_t)GetDeviceCaps(mdc, 14 /*PLANES*/);
            PROBE_END();
            PROBE_BEGIN("p8.surf.devcaps.memdc_bitspixel_pos");
                _ret = (GetDeviceCaps(mdc, 12 /*BITSPIXEL*/) > 0) ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p8.surf.devcaps.memdc_rastercaps_nz");
                _ret = (GetDeviceCaps(mdc, 38 /*RASTERCAPS*/) != 0) ? 1u : 0u;
            PROBE_END();
            if (mdc) DeleteDC(mdc);
        }

        PROBE_BEGIN("p8.surf.spi.invalid_0");
            _ret = SystemParametersInfoW(0, 0, NULL, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.invalid_99999");
            _ret = SystemParametersInfoW(99999, 0, NULL, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.workarea_ok");
            RECT rc; memset(&rc, 0, sizeof(rc));
            BOOL ok = SystemParametersInfoW(SPI_GETWORKAREA, 0, &rc, 0);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "pos=%d", (rc.right > rc.left && rc.bottom > rc.top) ? 1 : 0);
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.workarea_null");
            _ret = SystemParametersInfoW(SPI_GETWORKAREA, 0, NULL, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.ncm_ok");
            NONCLIENTMETRICSW ncm; memset(&ncm, 0, sizeof(ncm));
            ncm.cbSize = sizeof(ncm);
            _ret = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.ncm_badsize");
            NONCLIENTMETRICSW ncm; memset(&ncm, 0, sizeof(ncm));
            ncm.cbSize = 4;
            _ret = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, 4, &ncm, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.ncm_null");
            _ret = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(NONCLIENTMETRICSW), NULL, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.highcontrast_ok");
            HIGHCONTRASTW hc; memset(&hc, 0, sizeof(hc));
            hc.cbSize = sizeof(hc);
            _ret = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) ? 1u : 0u;
        PROBE_END();
        PROBE_BEGIN("p8.surf.spi.highcontrast_badsize");
            HIGHCONTRASTW hc; memset(&hc, 0, sizeof(hc));
            hc.cbSize = 4;
            _ret = SystemParametersInfoW(SPI_GETHIGHCONTRAST, 4, &hc, 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.surf.spi.iconmetrics_ok");
            ICONMETRICSW im; memset(&im, 0, sizeof(im));
            im.cbSize = sizeof(im);
            _ret = SystemParametersInfoW(SPI_GETICONMETRICS, sizeof(im), &im, 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.surf.spi.iconmetrics_badsize");
            ICONMETRICSW im; memset(&im, 0, sizeof(im));
            im.cbSize = 4;
            _ret = SystemParametersInfoW(SPI_GETICONMETRICS, 4, &im, 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.surf.spi.iconmetrics_null");
            _ret = SystemParametersInfoW(SPI_GETICONMETRICS, sizeof(ICONMETRICSW), NULL, 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.surf.spi.minmetrics_ok");
            MINIMIZEDMETRICS mm; memset(&mm, 0, sizeof(mm));
            mm.cbSize = sizeof(mm);
            _ret = SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof(mm), &mm, 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.surf.spi.minmetrics_badsize");
            MINIMIZEDMETRICS mm; memset(&mm, 0, sizeof(mm));
            mm.cbSize = 4;
            _ret = SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, 4, &mm, 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.surf.spi.minmetrics_null");
            _ret = SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof(MINIMIZEDMETRICS), NULL, 0) ? 1u : 0u;
        PROBE_END();
    }
}

/* ---- Pass 8.2: Process, Jobs, Sync, Threadpool & Security/Tokens ---- */

typedef struct _P8_STARTUPINFOEXW {
    STARTUPINFOW StartupInfo;
    PVOID lpAttributeList;
} P8_STARTUPINFOEXW;

typedef struct _P8_JOB_ACCT {
    LARGE_INTEGER TotalUserTime;
    LARGE_INTEGER TotalKernelTime;
    LARGE_INTEGER ThisPeriodTotalUserTime;
    LARGE_INTEGER ThisPeriodTotalKernelTime;
    DWORD TotalPageFaultCount;
    DWORD TotalProcesses;
    DWORD ActiveProcesses;
    DWORD TotalTerminatedProcesses;
} P8_JOB_ACCT;

typedef struct _P8_JOB_BASIC_LIMIT {
    LARGE_INTEGER PerProcessUserTimeLimit;
    LARGE_INTEGER PerJobUserTimeLimit;
    DWORD LimitFlags;
    SIZE_T MinimumWorkingSetSize;
    SIZE_T MaximumWorkingSetSize;
    DWORD ActiveProcessLimit;
    ULONG_PTR Affinity;
    DWORD PriorityClass;
    DWORD SchedulingClass;
} P8_JOB_BASIC_LIMIT;

typedef struct _P8_IO_COUNTERS {
    ULONGLONG ReadOperationCount;
    ULONGLONG WriteOperationCount;
    ULONGLONG OtherOperationCount;
    ULONGLONG ReadTransferCount;
    ULONGLONG WriteTransferCount;
    ULONGLONG OtherTransferCount;
} P8_IO_COUNTERS;

typedef struct _P8_JOB_EXT_LIMIT {
    P8_JOB_BASIC_LIMIT BasicLimitInformation;
    P8_IO_COUNTERS IoInfo;
    SIZE_T ProcessMemoryLimit;
    SIZE_T JobMemoryLimit;
    SIZE_T PeakProcessMemoryUsed;
    SIZE_T PeakJobMemoryUsed;
} P8_JOB_EXT_LIMIT;

typedef struct _P8_JOB_PID_LIST {
    DWORD NumberOfAssignedProcesses;
    DWORD NumberOfProcessIdsInList;
    ULONG_PTR ProcessIdList[8];
} P8_JOB_PID_LIST;

typedef struct _P8_JOB_IOCP {
    PVOID CompletionKey;
    HANDLE CompletionPort;
} P8_JOB_IOCP;

typedef struct _P8_TP_CB_ENV {
    DWORD Version;
    PVOID Pool;
    PVOID CleanupGroup;
    void (WINAPI *CleanupGroupCancelCallback)(PVOID, PVOID);
    PVOID RaceDll;
    PVOID ActivationContext;
    void (WINAPI *FinalizationCallback)(PVOID, PVOID);
    union {
        DWORD Flags;
        struct { DWORD LongFunction : 1; DWORD Persistent : 1; DWORD Private : 30; } s;
    } u;
    DWORD CallbackPriority;
    DWORD Size;
} P8_TP_CB_ENV;

typedef struct _P8_ABANDON_ARG {
    HANDLE hMtx;
    HANDLE hReady;
} P8_ABANDON_ARG;

static DWORD WINAPI p8_abandon_mtx_thread(LPVOID p)
{
    P8_ABANDON_ARG *a = (P8_ABANDON_ARG *)p;
    WaitForSingleObject(a->hMtx, 5000);
    if (a->hReady) SetEvent(a->hReady);
    return 0; /* intentionally exit without releasing mutex */
}

typedef struct _P8_HOLD_MTX_ARG {
    HANDLE hMtx;
    HANDLE hAcquired;
    HANDLE hRelease;
} P8_HOLD_MTX_ARG;

static DWORD WINAPI p8_hold_mtx_thread(LPVOID p)
{
    P8_HOLD_MTX_ARG *a = (P8_HOLD_MTX_ARG *)p;
    WaitForSingleObject(a->hMtx, 5000);
    SetEvent(a->hAcquired);
    WaitForSingleObject(a->hRelease, 5000);
    ReleaseMutex(a->hMtx);
    return 0;
}

typedef struct _P8_CV_WAKE_ARG {
    CRITICAL_SECTION *cs;
    void **srw;
    void **cv;
    volatile LONG *pred;
    void (WINAPI *pAcqSrwEx)(void **);
    void (WINAPI *pRelSrwEx)(void **);
    void (WINAPI *pWake)(void **);
    HANDLE hGo;
} P8_CV_WAKE_ARG;

static DWORD WINAPI p8_cv_waker_thread(LPVOID p)
{
    P8_CV_WAKE_ARG *a = (P8_CV_WAKE_ARG *)p;
    WaitForSingleObject(a->hGo, 5000);
    Sleep(15);
    if (a->cs) {
        EnterCriticalSection(a->cs);
        *a->pred = 1;
        LeaveCriticalSection(a->cs);
    } else if (a->srw && a->pAcqSrwEx && a->pRelSrwEx) {
        a->pAcqSrwEx(a->srw);
        *a->pred = 1;
        a->pRelSrwEx(a->srw);
    }
    if (a->pWake) a->pWake(a->cv);
    return 0;
}

typedef struct _P8_WOA_ARG {
    volatile LONG *val;
    BOOL (WINAPI *pWaitOnAddr)(volatile void *, void *, SIZE_T, DWORD);
    void (WINAPI *pWake)(void *);
    HANDLE hReady;
    volatile LONG result;
} P8_WOA_ARG;

static DWORD WINAPI p8_woa_waker_thread(LPVOID p)
{
    P8_WOA_ARG *a = (P8_WOA_ARG *)p;
    Sleep(15);
    InterlockedExchange(a->val, 2);
    if (a->pWake) a->pWake((void *)a->val);
    return 0;
}

static DWORD WINAPI p8_woa_waiter_thread(LPVOID p)
{
    P8_WOA_ARG *a = (P8_WOA_ARG *)p;
    LONG und = 1;
    if (a->hReady) SetEvent(a->hReady);
    BOOL ok = a->pWaitOnAddr(a->val, &und, sizeof(LONG), 3000);
    a->result = ok ? 1 : 0;
    return 0;
}

typedef NTSTATUS (NTAPI *fn_p8_NtCreateKeyedEvent)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (NTAPI *fn_p8_NtWaitForKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_p8_NtReleaseKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);

typedef struct _P8_KE_ARG {
    fn_p8_NtReleaseKeyedEvent pRel;
    HANDLE hKE;
    PVOID key;
    NTSTATUS st;
} P8_KE_ARG;

static DWORD WINAPI p8_ke_release_thread(LPVOID p)
{
    P8_KE_ARG *a = (P8_KE_ARG *)p;
    LARGE_INTEGER t; t.QuadPart = -30000000LL; /* 3s */
    a->st = a->pRel(a->hKE, a->key, FALSE, &t);
    return 0;
}

static volatile LONG g_p8_tp_work_cnt = 0;
static volatile LONG g_p8_tp_timer_cnt = 0;
static volatile LONG g_p8_tp_wait_res = -1;
static volatile LONG g_p8_tp_cancel_cnt = 0;

static void WINAPI p8_tp_work_cb(PVOID inst, PVOID ctx, PVOID work)
{
    (void)inst; (void)work;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
    else InterlockedIncrement(&g_p8_tp_work_cnt);
}

static void WINAPI p8_tp_timer_cb(PVOID inst, PVOID ctx, PVOID timer)
{
    (void)inst; (void)ctx; (void)timer;
    InterlockedIncrement(&g_p8_tp_timer_cnt);
}

static void WINAPI p8_tp_wait_cb(PVOID inst, PVOID ctx, PVOID wait, ULONG res)
{
    (void)inst; (void)wait;
    InterlockedExchange(&g_p8_tp_wait_res, (LONG)res);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void WINAPI p8_tp_cancel_cb(PVOID obj_ctx, PVOID cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    InterlockedIncrement(&g_p8_tp_cancel_cnt);
}

static P7_NOINLINE void probe_pass8_proc_sync_sec(void)
{
    HANDLE cur_p = GetCurrentProcess();
    WCHAR self_path[MAX_PATH];
    DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    int has_self = (spl > 0 && spl < MAX_PATH);
    DWORD pid = GetCurrentProcessId();

    /* ---- A. CreateProcessW + PROC_THREAD_ATTRIBUTE_LIST + ExitCode + Cmdline ---- */
    {
        typedef BOOL (WINAPI *fn_InitPTAL)(PVOID, DWORD, DWORD, PSIZE_T);
        typedef BOOL (WINAPI *fn_UpdPTAL)(PVOID, DWORD, DWORD_PTR, PVOID, SIZE_T, PVOID, PSIZE_T);
        typedef void (WINAPI *fn_DelPTAL)(PVOID);
        typedef LPWSTR *(WINAPI *fn_CmdToArgvW)(LPCWSTR, int *);

        fn_InitPTAL pInit = (fn_InitPTAL)gpa("kernel32.dll", "InitializeProcThreadAttributeList");
        fn_UpdPTAL  pUpd  = (fn_UpdPTAL)gpa("kernel32.dll", "UpdateProcThreadAttribute");
        fn_DelPTAL  pDel  = (fn_DelPTAL)gpa("kernel32.dll", "DeleteProcThreadAttributeList");
        fn_CmdToArgvW pCmdToArgv = (fn_CmdToArgvW)gpa("shell32.dll", "CommandLineToArgvW");

        if (pInit && pUpd && pDel) {
            SIZE_T volatile cb1 = 0, cb2 = 0;
            PROBE_BEGIN("p8.proc.ptal.size_query_1");
                SIZE_T cb = 0;
                BOOL ok = pInit(NULL, 1, 0, &cb);
                cb1 = cb;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "pos=%d", cb > 0 ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.proc.ptal.size_query_2");
                SIZE_T cb = 0;
                BOOL ok = pInit(NULL, 2, 0, &cb);
                cb2 = cb;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "gt=%d", cb > cb1 ? 1 : 0);
            PROBE_END();
            (void)cb2;

            PROBE_BEGIN("p8.proc.ptal.size_query_bad_flags");
                SIZE_T cb = 0;
                _ret = pInit(NULL, 1, 1, &cb) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.proc.ptal.size_query_zero_cnt");
                SIZE_T cb = 0;
                BOOL ok = pInit(NULL, 0, 0, &cb);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "pos=%d", cb > 0 ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.proc.ptal.init_small_buf");
                unsigned char small_b[8];
                SIZE_T cb = 4;
                _ret = pInit(small_b, 1, 0, &cb) ? 1u : 0u;
            PROBE_END();

            if (cb1 > 0 && cb1 <= 4096) {
                unsigned char *buf = (unsigned char *)calloc(1, cb1);
                SIZE_T cb = cb1;
                PROBE_BEGIN("p8.proc.ptal.init_ok");
                    _ret = pInit(buf, 1, 0, &cb) ? 1u : 0u;
                PROBE_END();

                SECURITY_ATTRIBUTES sa_inh;
                memset(&sa_inh, 0, sizeof(sa_inh));
                sa_inh.nLength = sizeof(sa_inh);
                sa_inh.bInheritHandle = TRUE;
                HANDLE evA = CreateEventW(&sa_inh, TRUE, FALSE, NULL);
                HANDLE evB = CreateEventW(&sa_inh, TRUE, FALSE, NULL);
                HANDLE evN = CreateEventW(NULL, TRUE, FALSE, NULL);

                PROBE_BEGIN("p8.proc.ptal.update_bad_flags");
                    HANDLE hl[1] = { evA };
                    _ret = pUpd(buf, 1, 0x00020002u, hl, sizeof(hl), NULL, NULL) ? 1u : 0u;
                PROBE_END();

                /* Re-initialize fresh attribute list so a bad-flags accept cannot poison subsequent probes */
                pDel(buf);
                memset(buf, 0, cb1);
                cb = cb1;
                pInit(buf, 1, 0, &cb);

                PROBE_BEGIN("p8.proc.ptal.update_zero_sz");
                    HANDLE hl[1] = { evA };
                    _ret = pUpd(buf, 0, 0x00020002u, hl, 0, NULL, NULL) ? 1u : 0u;
                PROBE_END();

                pDel(buf);
                memset(buf, 0, cb1);
                cb = cb1;
                pInit(buf, 1, 0, &cb);

                HANDLE hl_a[1] = { evA };
                PROBE_BEGIN("p8.proc.ptal.update_ok");
                    _ret = pUpd(buf, 0, 0x00020002u, hl_a, sizeof(hl_a), NULL, NULL) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.proc.ptal.update_overflow_cnt");
                    HANDLE hl_b[1] = { evB };
                    _ret = pUpd(buf, 0, 0x00020002u, hl_b, sizeof(hl_b), NULL, NULL) ? 1u : 0u;
                PROBE_END();

                if (has_self && evA && evB) {
                    /* Inherit ONLY evA (not evB) via PROC_THREAD_ATTRIBUTE_HANDLE_LIST */
                    PROBE_BEGIN("p8.proc.ptal.handle_list_inherit_exact");
                        WCHAR cmd[MAX_PATH + 128];
                        swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p7-inh %llx %llx",
                                 self_path, (unsigned long long)(uintptr_t)evA, (unsigned long long)(uintptr_t)evB);
                        P8_STARTUPINFOEXW six;
                        memset(&six, 0, sizeof(six));
                        six.StartupInfo.cb = sizeof(six);
                        six.lpAttributeList = buf;
                        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
                        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0x00080000u, NULL, NULL, &six.StartupInfo, &pi);
                        DWORD ec = 0xFFFFFFFFu;
                        if (ok) {
                            WaitForSingleObject(pi.hProcess, 10000);
                            GetExitCodeProcess(pi.hProcess, &ec);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);
                        }
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "mask=0x%lx", (unsigned long)ec);
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();

                    /* bInheritHandles=FALSE with HANDLE_LIST must fail with 87 */
                    PROBE_BEGIN("p8.proc.ptal.handle_list_inherit_false_fail");
                        WCHAR cmd[MAX_PATH + 128];
                        swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p7-inh %llx",
                                 self_path, (unsigned long long)(uintptr_t)evA);
                        P8_STARTUPINFOEXW six;
                        memset(&six, 0, sizeof(six));
                        six.StartupInfo.cb = sizeof(six);
                        six.lpAttributeList = buf;
                        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
                        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0x00080000u, NULL, NULL, &six.StartupInfo, &pi);
                        if (ok) {
                            WaitForSingleObject(pi.hProcess, 5000);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);
                        }
                        _ret = ok ? 1u : 0u;
                    PROBE_END();
                }

                pDel(buf);
                memset(buf, 0, cb1);
                cb = cb1;
                if (has_self && evN && pInit(buf, 1, 0, &cb)) {
                    HANDLE hl_n[1] = { evN };
                    pUpd(buf, 0, 0x00020002u, hl_n, sizeof(hl_n), NULL, NULL);
                    PROBE_BEGIN("p8.proc.ptal.handle_list_noninherit_fail");
                        WCHAR cmd[MAX_PATH + 128];
                        swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p7-inh %llx",
                                 self_path, (unsigned long long)(uintptr_t)evN);
                        P8_STARTUPINFOEXW six;
                        memset(&six, 0, sizeof(six));
                        six.StartupInfo.cb = sizeof(six);
                        six.lpAttributeList = buf;
                        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
                        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0x00080000u, NULL, NULL, &six.StartupInfo, &pi);
                        if (ok) {
                            WaitForSingleObject(pi.hProcess, 5000);
                            CloseHandle(pi.hThread);
                            CloseHandle(pi.hProcess);
                        }
                        _ret = ok ? 1u : 0u;
                    PROBE_END();
                    pDel(buf);
                }

                if (evA) CloseHandle(evA);
                if (evB) CloseHandle(evB);
                if (evN) CloseHandle(evN);
                free(buf);
            }
        }

        /* GetExitCodeProcess: STILL_ACTIVE (259) -> exact 42 */
        if (has_self) {
            char evn[64];
            snprintf(evn, sizeof(evn), "Local\\tt_p8_ec_%lu", (unsigned long)pid);
            HANDLE hGo = CreateEventA(NULL, TRUE, FALSE, evn);
            WCHAR cmd[MAX_PATH + 128];
            swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p8-wait-exit %hs 42", self_path, evn);
            STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
            if (hGo && CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                PROBE_BEGIN("p8.proc.exitcode.still_active");
                    DWORD ec = 0;
                    BOOL ok = GetExitCodeProcess(pi.hProcess, &ec);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ec=%lu", (unsigned long)ec);
                PROBE_END();
                SetEvent(hGo);
                WaitForSingleObject(pi.hProcess, 10000);
                PROBE_BEGIN("p8.proc.exitcode.after_exit_42");
                    DWORD ec = 0;
                    BOOL ok = GetExitCodeProcess(pi.hProcess, &ec);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ec=%lu", (unsigned long)ec);
                PROBE_END();
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (hGo) CloseHandle(hGo);

            PROBE_BEGIN("p8.proc.exitcode.bogus_handle");
                DWORD ec = 0;
                _ret = GetExitCodeProcess(g_bogus_h, &ec) ? 1u : 0u;
            PROBE_END();

            /* CreateProcessW command-line quoting round-trip */
            PROBE_BEGIN("p8.proc.cmdline.child_roundtrip");
                WCHAR qcmd[MAX_PATH + 256];
                swprintf(qcmd, MAX_PATH + 256,
                         L"\"%ls\" --p8-argv \"hello world\" a\\\"b a\\\\\"b c\" a\\\\\\\"b \"\" a\\\\b",
                         self_path);
                STARTUPINFOW qsi; memset(&qsi, 0, sizeof(qsi)); qsi.cb = sizeof(qsi);
                PROCESS_INFORMATION qpi; memset(&qpi, 0, sizeof(qpi));
                BOOL ok = CreateProcessW(NULL, qcmd, NULL, NULL, FALSE, 0, NULL, NULL, &qsi, &qpi);
                DWORD ec = 0;
                if (ok) {
                    WaitForSingleObject(qpi.hProcess, 10000);
                    GetExitCodeProcess(qpi.hProcess, &ec);
                    CloseHandle(qpi.hThread);
                    CloseHandle(qpi.hProcess);
                }
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "mask=0x%lx", (unsigned long)ec);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }

        /* OpenProcess / OpenThread / CreateProcessW errors / Times / Priority */
        PROBE_BEGIN("p8.proc.open.self_query_limited");
            HANDLE h = OpenProcess(0x1000u /*PROCESS_QUERY_LIMITED_INFORMATION*/, FALSE, pid);
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.open.pid_zero");
            HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0);
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.open.bogus_pid");
            HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0x7FFFFFFCu);
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.open.zero_access");
            HANDLE h = OpenProcess(0, FALSE, pid);
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.openthread.self_ok");
            HANDLE h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.openthread.tid_zero");
            HANDLE h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, 0);
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.create.missing_exe");
            STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
            WCHAR cmd[64]; wcscpy(cmd, L"C:\\__NoSuchExeP8__.exe");
            _ret = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.create.detached_and_newconsole_87");
            STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
            WCHAR cmd[MAX_PATH + 16]; swprintf(cmd, MAX_PATH + 16, L"\"%ls\"", self_path);
            BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE,
                                     DETACHED_PROCESS | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
            if (ok) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            _ret = ok ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.times.self_ok");
            FILETIME c, e, k, u; memset(&c, 0, sizeof(c));
            BOOL ok = GetProcessTimes(cur_p, &c, &e, &k, &u);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnz=%d", (c.dwLowDateTime || c.dwHighDateTime) ? 1 : 0);
        PROBE_END();

        PROBE_BEGIN("p8.proc.times.bogus_handle");
            FILETIME c, e, k, u;
            _ret = GetProcessTimes(g_bogus_h, &c, &e, &k, &u) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.priority.get_self");
            DWORD pc = GetPriorityClass(cur_p);
            _ret = (pc != 0) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.priority.get_bogus");
            _ret = GetPriorityClass(g_bogus_h);
        PROBE_END();

        PROBE_BEGIN("p8.proc.priority.set_invalid_87");
            _ret = SetPriorityClass(cur_p, 0x12345678u) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.priority.set_bogus");
            _ret = SetPriorityClass(g_bogus_h, NORMAL_PRIORITY_CLASS) ? 1u : 0u;
        PROBE_END();

        if (pCmdToArgv) {
            static const struct { const char *tag; const WCHAR *line; int exp_c; const WCHAR *exp_a1; } qcases[] = {
                { "quoted_space",  L"prog \"hello world\"",    2, L"hello world" },
                { "escaped_q",     L"prog a\\\"b",             2, L"a\"b" },
                { "dbl_bs_q",      L"prog a\\\\\"b c\"",       2, L"a\\b c" },
                { "tri_bs_q",      L"prog a\\\\\\\"b",         2, L"a\\\"b" },
                { "bs_no_q",       L"prog a\\\\b",             2, L"a\\\\b" },
                { "empty_q",       L"prog \"\" x",             3, L"" },
                { "adj_dbl_q",     L"prog \"ab\"\"cd\"",       2, L"ab\"cd" },
            };
            for (volatile size_t i = 0; i < sizeof(qcases) / sizeof(qcases[0]); i++) {
                char id[64];
                snprintf(id, sizeof(id), "p8.proc.cmdline.%s", qcases[i].tag);
                PROBE_BEGIN(id);
                    int ac = 0;
                    LPWSTR *av = pCmdToArgv(qcases[i].line, &ac);
                    int ok = (av != NULL && ac == qcases[i].exp_c && wcscmp(av[1], qcases[i].exp_a1) == 0) ? 1 : 0;
                    if (av) LocalFree(av);
                    _ret = (uint32_t)ok;
                    snprintf(_extra, sizeof(_extra), "ac=%d", ac);
                PROBE_END();
            }
        }
    }

    /* ---- B. Job Objects ---- */
    {
        WCHAR jname[96];
        swprintf(jname, 96, L"Local\\tt_p8_job_%lu", (unsigned long)pid);

        HANDLE volatile hJobN = NULL;
        PROBE_BEGIN("p8.proc.job.create_named");
            hJobN = CreateJobObjectW(NULL, jname);
            _ret = hJobN ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.job.create_dup_name");
            HANDLE h2 = CreateJobObjectW(NULL, jname);
            _ret = h2 ? 1u : 0u;
            if (h2) CloseHandle(h2);
        PROBE_END();

        PROBE_BEGIN("p8.proc.job.open_existing");
            HANDLE ho = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jname);
            _ret = ho ? 1u : 0u;
            if (ho) CloseHandle(ho);
        PROBE_END();

        PROBE_BEGIN("p8.proc.job.open_missing");
            HANDLE ho = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, L"Local\\tt_p8_no_such_job");
            _ret = ho ? 1u : 0u;
            if (ho) CloseHandle(ho);
        PROBE_END();

        if (hJobN) CloseHandle(hJobN);

        PROBE_BEGIN("p8.proc.job.assign_bogus_job");
            _ret = AssignProcessToJobObject(g_bogus_h, cur_p) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.job.assign_bogus_proc");
            HANDLE hj = CreateJobObjectW(NULL, NULL);
            _ret = AssignProcessToJobObject(hj, g_bogus_h) ? 1u : 0u;
            if (hj) CloseHandle(hj);
        PROBE_END();

        PROBE_BEGIN("p8.proc.job.query_bogus");
            P8_JOB_ACCT ja; DWORD rl = 0;
            _ret = QueryInformationJobObject(g_bogus_h, (JOBOBJECTINFOCLASS)1, &ja, sizeof(ja), &rl) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.proc.job.terminate_bogus");
            _ret = TerminateJobObject(g_bogus_h, 1) ? 1u : 0u;
        PROBE_END();

        if (has_self) {
            HANDLE volatile hj1 = CreateJobObjectW(NULL, NULL);
            HANDLE volatile hj2 = CreateJobObjectW(NULL, NULL);
            HANDLE volatile iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);

            if (hj1 && hj2 && iocp) {
                PROBE_BEGIN("p8.proc.job.query_bad_class");
                    P8_JOB_ACCT ja; DWORD rl = 0;
                    _ret = QueryInformationJobObject(hj1, (JOBOBJECTINFOCLASS)999, &ja, sizeof(ja), &rl) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.proc.job.query_small_buf");
                    unsigned char sb[4]; DWORD rl = 0;
                    _ret = QueryInformationJobObject(hj1, (JOBOBJECTINFOCLASS)1, sb, sizeof(sb), &rl) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.proc.job.set_ext_limit_breakaway");
                    P8_JOB_EXT_LIMIT ex; memset(&ex, 0, sizeof(ex));
                    ex.BasicLimitInformation.LimitFlags = 0x00000800u /*BREAKAWAY_OK*/ | 0x00002000u /*KILL_ON_JOB_CLOSE*/;
                    BOOL s = SetInformationJobObject(hj1, (JOBOBJECTINFOCLASS)9, &ex, sizeof(ex));
                    P8_JOB_EXT_LIMIT ex2; memset(&ex2, 0, sizeof(ex2)); DWORD rl = 0;
                    BOOL q = QueryInformationJobObject(hj1, (JOBOBJECTINFOCLASS)9, &ex2, sizeof(ex2), &rl);
                    _ret = (s && q) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "fl=0x%lx", (unsigned long)ex2.BasicLimitInformation.LimitFlags);
                PROBE_END();

                PROBE_BEGIN("p8.proc.job.assoc_iocp");
                    P8_JOB_IOCP ji; ji.CompletionKey = (PVOID)(uintptr_t)0x1234u; ji.CompletionPort = iocp;
                    _ret = SetInformationJobObject(hj1, (JOBOBJECTINFOCLASS)7, &ji, sizeof(ji)) ? 1u : 0u;
                PROBE_END();

                /* Spawn suspended child, assign to hj1 AND nested hj2 */
                char evn[64];
                snprintf(evn, sizeof(evn), "Local\\tt_p8_job1_%lu", (unsigned long)pid);
                HANDLE hGo = CreateEventA(NULL, TRUE, FALSE, evn);
                WCHAR cmd[MAX_PATH + 128];
                swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p8-wait-exit %hs 19", self_path, evn);
                STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
                PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
                if (hGo && CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
                    PROBE_BEGIN("p8.proc.job.in_job_before");
                        BOOL in_j = TRUE;
                        BOOL ok = IsProcessInJob(pi.hProcess, hj1, &in_j);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "in=%d", in_j ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.proc.job.assign_ok");
                        _ret = AssignProcessToJobObject(hj1, pi.hProcess) ? 1u : 0u;
                    PROBE_END();

                    PROBE_BEGIN("p8.proc.job.in_job_after");
                        BOOL in_j = FALSE;
                        BOOL ok = IsProcessInJob(pi.hProcess, hj1, &in_j);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "in=%d", in_j ? 1 : 0);
                    PROBE_END();

                    /* Win8+ nested job assignment */
                    PROBE_BEGIN("p8.proc.job.assign_nested");
                        BOOL ok = AssignProcessToJobObject(hj2, pi.hProcess);
                        BOOL in1 = FALSE, in2 = FALSE;
                        IsProcessInJob(pi.hProcess, hj1, &in1);
                        IsProcessInJob(pi.hProcess, hj2, &in2);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "in1=%d in2=%d", in1 ? 1 : 0, in2 ? 1 : 0);
                    PROBE_END();

                    ResumeThread(pi.hThread);

                    PROBE_BEGIN("p8.proc.job.query_acct_active");
                        P8_JOB_ACCT ja; memset(&ja, 0, sizeof(ja)); DWORD rl = 0;
                        BOOL ok = QueryInformationJobObject(hj1, (JOBOBJECTINFOCLASS)1, &ja, sizeof(ja), &rl);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "tot=%lu act=%lu",
                                 (unsigned long)ja.TotalProcesses, (unsigned long)ja.ActiveProcesses);
                    PROBE_END();

                    PROBE_BEGIN("p8.proc.job.query_pidlist");
                        P8_JOB_PID_LIST pl; memset(&pl, 0, sizeof(pl)); DWORD rl = 0;
                        BOOL ok = QueryInformationJobObject(hj1, (JOBOBJECTINFOCLASS)3, &pl, sizeof(pl), &rl);
                        int match = (pl.NumberOfProcessIdsInList == 1 && pl.ProcessIdList[0] == (ULONG_PTR)pi.dwProcessId) ? 1 : 0;
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "na=%lu nl=%lu m=%d",
                                 (unsigned long)pl.NumberOfAssignedProcesses,
                                 (unsigned long)pl.NumberOfProcessIdsInList, match);
                    PROBE_END();

                    PROBE_BEGIN("p8.proc.job.iocp_new_process");
                        DWORD msg = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
                        BOOL ok = GetQueuedCompletionStatus(iocp, &msg, &key, &ov, 3000);
                        int pm = ((DWORD)(uintptr_t)ov == pi.dwProcessId) ? 1 : 0;
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "msg=%lu key=0x%llx pm=%d",
                                 (unsigned long)msg, (unsigned long long)key, pm);
                    PROBE_END();

                    SetEvent(hGo);
                    WaitForSingleObject(pi.hProcess, 10000);

                    PROBE_BEGIN("p8.proc.job.iocp_exit_and_zero");
                        DWORD m1 = 0, m2 = 0; ULONG_PTR k1 = 0, k2 = 0; LPOVERLAPPED o1 = NULL, o2 = NULL;
                        BOOL ok1 = GetQueuedCompletionStatus(iocp, &m1, &k1, &o1, 3000);
                        BOOL ok2 = GetQueuedCompletionStatus(iocp, &m2, &k2, &o2, 3000);
                        _ret = (ok1 && ok2) ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "m1=%lu m2=%lu k1=0x%llx",
                                 (unsigned long)m1, (unsigned long)m2, (unsigned long long)k1);
                    PROBE_END();

                    PROBE_BEGIN("p8.proc.job.query_acct_after_exit");
                        P8_JOB_ACCT ja; memset(&ja, 0, sizeof(ja)); DWORD rl = 0;
                        BOOL ok = QueryInformationJobObject(hj1, (JOBOBJECTINFOCLASS)1, &ja, sizeof(ja), &rl);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "tot=%lu act=%lu",
                                 (unsigned long)ja.TotalProcesses, (unsigned long)ja.ActiveProcesses);
                    PROBE_END();

                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
                if (hGo) CloseHandle(hGo);
            }
            if (iocp) CloseHandle(iocp);
            if (hj2) CloseHandle(hj2);
            if (hj1) CloseHandle(hj1);

            /* ACTIVE_PROCESS_LIMIT = 1 -> 2nd child rejected with ERROR_NOT_ENOUGH_QUOTA (1816) */
            {
                HANDLE hj_lim = CreateJobObjectW(NULL, NULL);
                P8_JOB_BASIC_LIMIT bl; memset(&bl, 0, sizeof(bl));
                bl.LimitFlags = 0x00000008u /*JOB_OBJECT_LIMIT_ACTIVE_PROCESS*/;
                bl.ActiveProcessLimit = 1;
                SetInformationJobObject(hj_lim, (JOBOBJECTINFOCLASS)2, &bl, sizeof(bl));
                char evn[64];
                snprintf(evn, sizeof(evn), "Local\\tt_p8_jlim_%lu", (unsigned long)pid);
                HANDLE hGo = CreateEventA(NULL, TRUE, FALSE, evn);
                WCHAR cmd[MAX_PATH + 128];
                swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p8-wait-exit %hs 0", self_path, evn);
                STARTUPINFOW si1, si2; memset(&si1, 0, sizeof(si1)); si1.cb = sizeof(si1);
                memset(&si2, 0, sizeof(si2)); si2.cb = sizeof(si2);
                PROCESS_INFORMATION pi1, pi2; memset(&pi1, 0, sizeof(pi1)); memset(&pi2, 0, sizeof(pi2));
                BOOL c1 = (hj_lim && hGo) ? CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si1, &pi1) : FALSE;
                BOOL c2 = c1 ? CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si2, &pi2) : FALSE;
                if (c1 && c2) {
                    AssignProcessToJobObject(hj_lim, pi1.hProcess);
                    PROBE_BEGIN("p8.proc.job.active_limit_exceeded");
                        _ret = AssignProcessToJobObject(hj_lim, pi2.hProcess) ? 1u : 0u;
                    PROBE_END();
                }
                if (hGo) SetEvent(hGo);
                if (c1) { ResumeThread(pi1.hThread); WaitForSingleObject(pi1.hProcess, 5000); CloseHandle(pi1.hThread); CloseHandle(pi1.hProcess); }
                if (c2) { ResumeThread(pi2.hThread); WaitForSingleObject(pi2.hProcess, 5000); CloseHandle(pi2.hThread); CloseHandle(pi2.hProcess); }
                if (hGo) CloseHandle(hGo);
                if (hj_lim) CloseHandle(hj_lim);
            }

            /* KILL_ON_JOB_CLOSE + TerminateJobObject */
            {
                HANDLE hj_k = CreateJobObjectW(NULL, NULL);
                P8_JOB_EXT_LIMIT ex; memset(&ex, 0, sizeof(ex));
                ex.BasicLimitInformation.LimitFlags = 0x00002000u /*KILL_ON_JOB_CLOSE*/;
                SetInformationJobObject(hj_k, (JOBOBJECTINFOCLASS)9, &ex, sizeof(ex));
                char evn[64];
                snprintf(evn, sizeof(evn), "Local\\tt_p8_jk_%lu", (unsigned long)pid);
                HANDLE hGo = CreateEventA(NULL, TRUE, FALSE, evn);
                WCHAR cmd[MAX_PATH + 128];
                swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p8-wait-exit %hs 0", self_path, evn);
                STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
                PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
                if (hj_k && hGo && CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
                    AssignProcessToJobObject(hj_k, pi.hProcess);
                    ResumeThread(pi.hThread);
                    PROBE_BEGIN("p8.proc.job.kill_on_close");
                        CloseHandle(hj_k);
                        hj_k = NULL;
                        DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                        _ret = w;
                    PROBE_END();
                    if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0) {
                        TerminateProcess(pi.hProcess, 1);
                        WaitForSingleObject(pi.hProcess, 2000);
                    }
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
                if (hGo) CloseHandle(hGo);
                if (hj_k) CloseHandle(hj_k);
            }
            {
                HANDLE hj_t = CreateJobObjectW(NULL, NULL);
                char evn[64];
                snprintf(evn, sizeof(evn), "Local\\tt_p8_jt_%lu", (unsigned long)pid);
                HANDLE hGo = CreateEventA(NULL, TRUE, FALSE, evn);
                WCHAR cmd[MAX_PATH + 128];
                swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --p8-wait-exit %hs 0", self_path, evn);
                STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
                PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
                if (hj_t && hGo && CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
                    AssignProcessToJobObject(hj_t, pi.hProcess);
                    ResumeThread(pi.hThread);
                    PROBE_BEGIN("p8.proc.job.terminate_exitcode");
                        BOOL ok = TerminateJobObject(hj_t, 77);
                        DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                        DWORD ec = 0;
                        GetExitCodeProcess(pi.hProcess, &ec);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "w=0x%lx ec=%lu", (unsigned long)w, (unsigned long)ec);
                    PROBE_END();
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
                if (hGo) CloseHandle(hGo);
                if (hj_t) CloseHandle(hj_t);
            }
        }
    }

    /* ---- C. Sync, Wait Semantics, SRWLOCK, CondVar, WaitOnAddress, KeyedEvent, Threadpool ---- */
    {
        HANDLE ev0 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev1 = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE ev2 = CreateEventW(NULL, TRUE, TRUE, NULL);

        PROBE_BEGIN("p8.sync.wfmo.waitall_dup_handle");
            HANDLE hs[2] = { ev1, ev1 };
            _ret = WaitForMultipleObjects(2, hs, TRUE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.waitany_dup_handle");
            HANDLE hs[2] = { ev1, ev1 };
            _ret = WaitForMultipleObjects(2, hs, FALSE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.zero_count");
            HANDLE hs[1] = { ev1 };
            _ret = WaitForMultipleObjects(0, hs, FALSE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.too_many_65");
            HANDLE hs[65];
            for (int k = 0; k < 65; k++) hs[k] = ev1;
            _ret = WaitForMultipleObjects(65, hs, FALSE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.null_handles");
            _ret = WaitForMultipleObjects(1, NULL, FALSE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.waitall_partial_timeout");
            HANDLE hs[2] = { ev0, ev1 };
            _ret = WaitForMultipleObjects(2, hs, TRUE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.waitall_both_sig");
            HANDLE hs[2] = { ev1, ev2 };
            _ret = WaitForMultipleObjects(2, hs, TRUE, 0);
        PROBE_END();

        PROBE_BEGIN("p8.sync.wfmo.waitany_idx1");
            HANDLE hs[2] = { ev0, ev1 };
            _ret = WaitForMultipleObjects(2, hs, FALSE, 0);
        PROBE_END();

        /* Abandoned mutex (single + multiple) */
        {
            HANDLE hm1 = CreateMutexW(NULL, FALSE, NULL);
            HANDLE hm2 = CreateMutexW(NULL, FALSE, NULL);
            P8_ABANDON_ARG a1 = { hm1, NULL };
            P8_ABANDON_ARG a2 = { hm2, NULL };
            HANDLE t1 = CreateThread(NULL, 0, p8_abandon_mtx_thread, &a1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, p8_abandon_mtx_thread, &a2, 0, NULL);
            if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }

            PROBE_BEGIN("p8.sync.mutex.abandoned_single");
                _ret = WaitForSingleObject(hm1, 1000);
            PROBE_END();

            PROBE_BEGIN("p8.sync.mutex.release_after_abandoned");
                _ret = ReleaseMutex(hm1) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sync.mutex.abandoned_multi_idx1");
                HANDLE hs[2] = { ev0, hm2 };
                _ret = WaitForMultipleObjects(2, hs, FALSE, 1000);
            PROBE_END();
            ReleaseMutex(hm2);

            /* ReleaseMutex by non-owner (unowned + owned by another live thread) */
            PROBE_BEGIN("p8.sync.mutex.release_unowned");
                _ret = ReleaseMutex(hm1) ? 1u : 0u;
            PROBE_END();

            HANDLE hAcq = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE hRel = CreateEventW(NULL, TRUE, FALSE, NULL);
            P8_HOLD_MTX_ARG ha = { hm1, hAcq, hRel };
            HANDLE th = CreateThread(NULL, 0, p8_hold_mtx_thread, &ha, 0, NULL);
            if (th) {
                WaitForSingleObject(hAcq, 5000);
                PROBE_BEGIN("p8.sync.mutex.release_other_owner");
                    _ret = ReleaseMutex(hm1) ? 1u : 0u;
                PROBE_END();
                SetEvent(hRel);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            if (hAcq) CloseHandle(hAcq);
            if (hRel) CloseHandle(hRel);

            PROBE_BEGIN("p8.sync.mutex.release_bogus");
                _ret = ReleaseMutex(g_bogus_h) ? 1u : 0u;
            PROBE_END();

            if (hm1) CloseHandle(hm1);
            if (hm2) CloseHandle(hm2);
        }

        /* Semaphore limits & error codes */
        {
            PROBE_BEGIN("p8.sync.sem.create_init_gt_max");
                HANDLE hs = CreateSemaphoreW(NULL, 3, 2, NULL);
                _ret = hs ? 1u : 0u;
                if (hs) CloseHandle(hs);
            PROBE_END();

            PROBE_BEGIN("p8.sync.sem.create_max_zero");
                HANDLE hs = CreateSemaphoreW(NULL, 0, 0, NULL);
                _ret = hs ? 1u : 0u;
                if (hs) CloseHandle(hs);
            PROBE_END();

            PROBE_BEGIN("p8.sync.sem.create_neg_init");
                HANDLE hs = CreateSemaphoreW(NULL, -1, 2, NULL);
                _ret = hs ? 1u : 0u;
                if (hs) CloseHandle(hs);
            PROBE_END();

            HANDLE hsem = CreateSemaphoreW(NULL, 1, 2, NULL);
            if (hsem) {
                PROBE_BEGIN("p8.sync.sem.release_over_max");
                    LONG prev = -1;
                    BOOL ok = ReleaseSemaphore(hsem, 2, &prev);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "prev=%ld", (long)prev);
                PROBE_END();

                PROBE_BEGIN("p8.sync.sem.release_zero");
                    _ret = ReleaseSemaphore(hsem, 0, NULL) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sync.sem.release_neg");
                    _ret = ReleaseSemaphore(hsem, -1, NULL) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sync.sem.release_ok");
                    LONG prev = -1;
                    BOOL ok = ReleaseSemaphore(hsem, 1, &prev);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "prev=%ld", (long)prev);
                PROBE_END();

                /* SignalObjectAndWait */
                HANDLE evSig = CreateEventW(NULL, TRUE, FALSE, NULL);
                PROBE_BEGIN("p8.sync.sigwait.ev_to_ev_ok");
                    DWORD w = SignalObjectAndWait(evSig, ev1, 0, FALSE);
                    DWORD chk = WaitForSingleObject(evSig, 0);
                    _ret = w;
                    snprintf(_extra, sizeof(_extra), "sig=%lu", (unsigned long)chk);
                PROBE_END();

                ResetEvent(evSig);
                PROBE_BEGIN("p8.sync.sigwait.ev_to_unsig_timeout");
                    DWORD w = SignalObjectAndWait(evSig, ev0, 0, FALSE);
                    DWORD chk = WaitForSingleObject(evSig, 0);
                    _ret = w;
                    snprintf(_extra, sizeof(_extra), "sig=%lu", (unsigned long)chk);
                PROBE_END();

                HANDLE hmU = CreateMutexW(NULL, FALSE, NULL);
                PROBE_BEGIN("p8.sync.sigwait.unowned_mutex");
                    _ret = SignalObjectAndWait(hmU, ev1, 0, FALSE);
                PROBE_END();

                PROBE_BEGIN("p8.sync.sigwait.sem_over_max");
                    _ret = SignalObjectAndWait(hsem, ev1, 0, FALSE);
                PROBE_END();

                PROBE_BEGIN("p8.sync.sigwait.bogus_sig");
                    _ret = SignalObjectAndWait(g_bogus_h, ev1, 0, FALSE);
                PROBE_END();

                PROBE_BEGIN("p8.sync.sigwait.bogus_wait");
                    _ret = SignalObjectAndWait(evSig, g_bogus_h, 0, FALSE);
                PROBE_END();

                if (hmU) CloseHandle(hmU);
                if (evSig) CloseHandle(evSig);
                CloseHandle(hsem);
            }
        }

        /* MsgWaitForMultipleObjectsEx */
        {
            MSG m;
            PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); /* ensure thread msg queue exists */
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

            PROBE_BEGIN("p8.sync.msgwait.empty_timeout");
                HANDLE hs[1] = { ev0 };
                _ret = MsgWaitForMultipleObjectsEx(1, hs, 0, QS_ALLEVENTS, 0);
            PROBE_END();

            PostThreadMessageW(GetCurrentThreadId(), WM_USER + 10, 1, 2);

            PROBE_BEGIN("p8.sync.msgwait.postmsg_match");
                HANDLE hs[1] = { ev0 };
                _ret = MsgWaitForMultipleObjectsEx(1, hs, 0, QS_POSTMESSAGE, 0);
            PROBE_END();

            PROBE_BEGIN("p8.sync.msgwait.qs_key_nomatch");
                HANDLE hs[1] = { ev0 };
                _ret = MsgWaitForMultipleObjectsEx(1, hs, 0, QS_KEY, 0);
            PROBE_END();

            PROBE_BEGIN("p8.sync.msgwait.allevents_match");
                HANDLE hs[1] = { ev0 };
                _ret = MsgWaitForMultipleObjectsEx(1, hs, 0, QS_ALLEVENTS, 0);
            PROBE_END();

            PROBE_BEGIN("p8.sync.msgwait.zero_handles_match");
                _ret = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, 0);
            PROBE_END();

            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
            PROBE_BEGIN("p8.sync.msgwait.after_drain_timeout");
                HANDLE hs[1] = { ev0 };
                _ret = MsgWaitForMultipleObjectsEx(1, hs, 0, QS_POSTMESSAGE, 0);
            PROBE_END();

            PROBE_BEGIN("p8.sync.msgwait.count_64_invalid");
                HANDLE hs[64];
                for (int k = 0; k < 64; k++) hs[k] = ev0;
                _ret = MsgWaitForMultipleObjectsEx(64, hs, 0, QS_ALLEVENTS, 0);
            PROBE_END();

            PROBE_BEGIN("p8.sync.msgwait.bad_flags");
                HANDLE hs[1] = { ev0 };
                _ret = MsgWaitForMultipleObjectsEx(1, hs, 0, QS_ALLEVENTS, 0xFFFFFFFFu);
            PROBE_END();
        }

        /* SRWLOCK & CONDITION_VARIABLE */
        {
            typedef void (WINAPI *fn_InitSRW)(void **);
            typedef BOOLEAN (WINAPI *fn_TrySRW)(void **);
            typedef void (WINAPI *fn_AcqRelSRW)(void **);
            typedef void (WINAPI *fn_InitCV)(void **);
            typedef BOOL (WINAPI *fn_SleepCVCS)(void **, CRITICAL_SECTION *, DWORD);
            typedef BOOL (WINAPI *fn_SleepCVSRW)(void **, void **, DWORD, ULONG);
            typedef void (WINAPI *fn_WakeCV)(void **);

            fn_InitSRW    pInitSrw  = (fn_InitSRW)gpa("kernel32.dll", "InitializeSRWLock");
            fn_TrySRW     pTryEx    = (fn_TrySRW)gpa("kernel32.dll", "TryAcquireSRWLockExclusive");
            fn_TrySRW     pTrySh    = (fn_TrySRW)gpa("kernel32.dll", "TryAcquireSRWLockShared");
            fn_AcqRelSRW  pAcqEx    = (fn_AcqRelSRW)gpa("kernel32.dll", "AcquireSRWLockExclusive");
            fn_AcqRelSRW  pRelEx    = (fn_AcqRelSRW)gpa("kernel32.dll", "ReleaseSRWLockExclusive");
            fn_AcqRelSRW  pRelSh    = (fn_AcqRelSRW)gpa("kernel32.dll", "ReleaseSRWLockShared");
            fn_InitCV     pInitCv   = (fn_InitCV)gpa("kernel32.dll", "InitializeConditionVariable");
            fn_SleepCVCS  pSlpCs    = (fn_SleepCVCS)gpa("kernel32.dll", "SleepConditionVariableCS");
            fn_SleepCVSRW pSlpSrw   = (fn_SleepCVSRW)gpa("kernel32.dll", "SleepConditionVariableSRW");
            fn_WakeCV     pWake1    = (fn_WakeCV)gpa("kernel32.dll", "WakeConditionVariable");
            fn_WakeCV     pWakeAll  = (fn_WakeCV)gpa("kernel32.dll", "WakeAllConditionVariable");

            if (pInitSrw && pTryEx && pTrySh && pRelEx && pRelSh) {
                void *srw = NULL;
                pInitSrw(&srw);
                PROBE_BEGIN("p8.sync.srw.try_ex_and_contention");
                    BOOLEAN e1 = pTryEx(&srw);
                    BOOLEAN e2 = pTryEx(&srw);
                    BOOLEAN s1 = pTrySh(&srw);
                    pRelEx(&srw);
                    _ret = (e1 && !e2 && !s1) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "e1=%d e2=%d s1=%d", e1 ? 1 : 0, e2 ? 1 : 0, s1 ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p8.sync.srw.try_sh_reentrant_and_ex_block");
                    BOOLEAN s1 = pTrySh(&srw);
                    BOOLEAN s2 = pTrySh(&srw);
                    BOOLEAN e1 = pTryEx(&srw);
                    pRelSh(&srw);
                    BOOLEAN e2 = pTryEx(&srw);
                    pRelSh(&srw);
                    BOOLEAN e3 = pTryEx(&srw);
                    if (e3) pRelEx(&srw);
                    _ret = (s1 && s2 && !e1 && !e2 && e3) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "s=%d%d e=%d%d%d",
                             s1 ? 1 : 0, s2 ? 1 : 0, e1 ? 1 : 0, e2 ? 1 : 0, e3 ? 1 : 0);
                PROBE_END();

                if (pInitCv && pSlpCs && pSlpSrw && pWake1 && pWakeAll && pAcqEx) {
                    void *cv = NULL;
                    pInitCv(&cv);
                    CRITICAL_SECTION cs;
                    InitializeCriticalSection(&cs);

                    PROBE_BEGIN("p8.sync.cv.sleep_cs_timeout");
                        EnterCriticalSection(&cs);
                        BOOL ok = pSlpCs(&cv, &cs, 10);
                        DWORD g = GetLastError();
                        LeaveCriticalSection(&cs);
                        SetLastError(g);
                        _ret = ok ? 1u : 0u;
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.cv.sleep_srw_ex_timeout");
                        pAcqEx(&srw);
                        BOOL ok = pSlpSrw(&cv, &srw, 10, 0);
                        DWORD g = GetLastError();
                        pRelEx(&srw);
                        SetLastError(g);
                        _ret = ok ? 1u : 0u;
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.cv.sleep_srw_sh_timeout");
                        pTrySh(&srw);
                        BOOL ok = pSlpSrw(&cv, &srw, 10, 1 /*SHARED*/);
                        DWORD g = GetLastError();
                        pRelSh(&srw);
                        SetLastError(g);
                        _ret = ok ? 1u : 0u;
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.cv.sleep_cs_wake");
                        volatile LONG pred = 0;
                        HANDLE hGo = CreateEventW(NULL, TRUE, FALSE, NULL);
                        P8_CV_WAKE_ARG wa = { &cs, NULL, &cv, &pred, NULL, NULL, pWake1, hGo };
                        HANDLE tw = CreateThread(NULL, 0, p8_cv_waker_thread, &wa, 0, NULL);
                        EnterCriticalSection(&cs);
                        SetEvent(hGo);
                        BOOL ok = TRUE;
                        while (!pred && ok) ok = pSlpCs(&cv, &cs, 3000);
                        LeaveCriticalSection(&cs);
                        if (tw) { WaitForSingleObject(tw, 3000); CloseHandle(tw); }
                        if (hGo) CloseHandle(hGo);
                        _ret = (ok && pred == 1) ? 1u : 0u;
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.cv.sleep_srw_wakeall");
                        volatile LONG pred = 0;
                        HANDLE hGo = CreateEventW(NULL, TRUE, FALSE, NULL);
                        P8_CV_WAKE_ARG wa = { NULL, &srw, &cv, &pred, pAcqEx, pRelEx, pWakeAll, hGo };
                        HANDLE tw = CreateThread(NULL, 0, p8_cv_waker_thread, &wa, 0, NULL);
                        pAcqEx(&srw);
                        SetEvent(hGo);
                        BOOL ok = TRUE;
                        while (!pred && ok) ok = pSlpSrw(&cv, &srw, 3000, 0);
                        pRelEx(&srw);
                        if (tw) { WaitForSingleObject(tw, 3000); CloseHandle(tw); }
                        if (hGo) CloseHandle(hGo);
                        _ret = (ok && pred == 1) ? 1u : 0u;
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();

                    DeleteCriticalSection(&cs);
                }
            }
        }

        /* WaitOnAddress / WakeByAddressSingle / WakeByAddressAll */
        {
            typedef BOOL (WINAPI *fn_WOA)(volatile void *, void *, SIZE_T, DWORD);
            typedef void (WINAPI *fn_WakeAddr)(void *);
            fn_WOA pWOA = (fn_WOA)gpa("kernelbase.dll", "WaitOnAddress");
            if (!pWOA) pWOA = (fn_WOA)gpa("api-ms-win-core-synch-l1-2-0.dll", "WaitOnAddress");
            fn_WakeAddr pW1 = (fn_WakeAddr)gpa("kernelbase.dll", "WakeByAddressSingle");
            if (!pW1) pW1 = (fn_WakeAddr)gpa("api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressSingle");
            fn_WakeAddr pWA = (fn_WakeAddr)gpa("kernelbase.dll", "WakeByAddressAll");
            if (!pWA) pWA = (fn_WakeAddr)gpa("api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressAll");

            if (pWOA && pW1 && pWA) {
                PROBE_BEGIN("p8.sync.woa.mismatch_immediate");
                    volatile LONG v = 5; LONG u = 6;
                    _ret = pWOA(&v, &u, sizeof(v), 1000) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sync.woa.timeout_10ms");
                    volatile LONG v = 5; LONG u = 5;
                    _ret = pWOA(&v, &u, sizeof(v), 10) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sync.woa.bad_size_16");
                    volatile uint64_t v[2] = { 1, 2 }; uint64_t u[2] = { 1, 2 };
                    _ret = pWOA(v, u, 16, 0) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sync.woa.wake_single");
                    volatile LONG v = 1; LONG u = 1;
                    P8_WOA_ARG wa = { &v, pWOA, pW1, NULL, 0 };
                    HANDLE tw = CreateThread(NULL, 0, p8_woa_waker_thread, &wa, 0, NULL);
                    BOOL ok = TRUE;
                    while (v == 1 && ok) ok = pWOA(&v, &u, sizeof(v), 3000);
                    if (tw) { WaitForSingleObject(tw, 3000); CloseHandle(tw); }
                    _ret = (ok && v == 2) ? 1u : 0u;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p8.sync.woa.wake_all_two");
                    volatile LONG v = 1;
                    HANDLE r1 = CreateEventW(NULL, TRUE, FALSE, NULL);
                    HANDLE r2 = CreateEventW(NULL, TRUE, FALSE, NULL);
                    P8_WOA_ARG a1 = { &v, pWOA, NULL, r1, 0 };
                    P8_WOA_ARG a2 = { &v, pWOA, NULL, r2, 0 };
                    HANDLE t1 = CreateThread(NULL, 0, p8_woa_waiter_thread, &a1, 0, NULL);
                    HANDLE t2 = CreateThread(NULL, 0, p8_woa_waiter_thread, &a2, 0, NULL);
                    WaitForSingleObject(r1, 3000);
                    WaitForSingleObject(r2, 3000);
                    Sleep(20);
                    InterlockedExchange(&v, 2);
                    pWA((void *)&v);
                    if (t1) { WaitForSingleObject(t1, 3000); CloseHandle(t1); }
                    if (t2) { WaitForSingleObject(t2, 3000); CloseHandle(t2); }
                    if (r1) CloseHandle(r1);
                    if (r2) CloseHandle(r2);
                    _ret = (a1.result == 1 && a2.result == 1) ? 1u : 0u;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }
        }

        /* NtCreateKeyedEvent / NtWaitForKeyedEvent / NtReleaseKeyedEvent */
        {
            fn_p8_NtCreateKeyedEvent  pCKE = (fn_p8_NtCreateKeyedEvent)gpa("ntdll.dll", "NtCreateKeyedEvent");
            fn_p8_NtWaitForKeyedEvent pWKE = (fn_p8_NtWaitForKeyedEvent)gpa("ntdll.dll", "NtWaitForKeyedEvent");
            fn_p8_NtReleaseKeyedEvent pRKE = (fn_p8_NtReleaseKeyedEvent)gpa("ntdll.dll", "NtReleaseKeyedEvent");
            if (pCKE && pWKE && pRKE) {
                HANDLE volatile hKE = NULL;
                PROBE_BEGIN("p8.sync.ke.create");
                    NTSTATUS st = pCKE((PHANDLE)&hKE, 0x001F0003u /*KEYEDEVENT_ALL_ACCESS*/, NULL, 0);
                    _ret = (uint32_t)st;
                PROBE_END();

                if (hKE) {
                    PROBE_BEGIN("p8.sync.ke.wait_odd_key");
                        LARGE_INTEGER t; t.QuadPart = 0;
                        _ret = (uint32_t)pWKE(hKE, (PVOID)(uintptr_t)1u, FALSE, &t);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.ke.release_odd_key");
                        LARGE_INTEGER t; t.QuadPart = 0;
                        _ret = (uint32_t)pRKE(hKE, (PVOID)(uintptr_t)1u, FALSE, &t);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.ke.wait_timeout");
                        LARGE_INTEGER t; t.QuadPart = -100000LL; /* 10ms */
                        _ret = (uint32_t)pWKE(hKE, (PVOID)(uintptr_t)0x100u, FALSE, &t);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.ke.release_timeout");
                        LARGE_INTEGER t; t.QuadPart = -100000LL;
                        _ret = (uint32_t)pRKE(hKE, (PVOID)(uintptr_t)0x100u, FALSE, &t);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.ke.wait_bogus_handle");
                        LARGE_INTEGER t; t.QuadPart = 0;
                        _ret = (uint32_t)pWKE(g_bogus_h, (PVOID)(uintptr_t)0x100u, FALSE, &t);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.ke.handshake_explicit");
                        P8_KE_ARG ka = { pRKE, hKE, (PVOID)(uintptr_t)0x200u, (NTSTATUS)-1 };
                        HANDLE tr = CreateThread(NULL, 0, p8_ke_release_thread, &ka, 0, NULL);
                        LARGE_INTEGER t; t.QuadPart = -30000000LL;
                        NTSTATUS ws = pWKE(hKE, (PVOID)(uintptr_t)0x200u, FALSE, &t);
                        if (tr) { WaitForSingleObject(tr, 3000); CloseHandle(tr); }
                        _ret = (uint32_t)ws;
                        snprintf(_extra, sizeof(_extra), "rel=0x%lx", (unsigned long)(uint32_t)ka.st);
                    PROBE_END();

                    PROBE_BEGIN("p8.sync.ke.handshake_default_null");
                        P8_KE_ARG ka = { pRKE, NULL, (PVOID)(uintptr_t)0x202u, (NTSTATUS)-1 };
                        HANDLE tr = CreateThread(NULL, 0, p8_ke_release_thread, &ka, 0, NULL);
                        LARGE_INTEGER t; t.QuadPart = -30000000LL;
                        NTSTATUS ws = pWKE(NULL, (PVOID)(uintptr_t)0x202u, FALSE, &t);
                        if (tr) { WaitForSingleObject(tr, 3000); CloseHandle(tr); }
                        _ret = (uint32_t)ws;
                        snprintf(_extra, sizeof(_extra), "rel=0x%lx", (unsigned long)(uint32_t)ka.st);
                    PROBE_END();

                    CloseHandle(hKE);
                }
            }
        }

        /* Threadpool: TP_WORK, TP_TIMER, TP_WAIT, TP_CLEANUP_GROUP */
        {
            typedef PVOID (WINAPI *fn_CreateTPWork)(void (WINAPI *)(PVOID, PVOID, PVOID), PVOID, P8_TP_CB_ENV *);
            typedef void  (WINAPI *fn_SubmitTPWork)(PVOID);
            typedef void  (WINAPI *fn_WaitTPWork)(PVOID, BOOL);
            typedef void  (WINAPI *fn_CloseTPWork)(PVOID);
            typedef PVOID (WINAPI *fn_CreateTPTimer)(void (WINAPI *)(PVOID, PVOID, PVOID), PVOID, P8_TP_CB_ENV *);
            typedef void  (WINAPI *fn_SetTPTimer)(PVOID, PFILETIME, DWORD, DWORD);
            typedef BOOL  (WINAPI *fn_IsTPTimerSet)(PVOID);
            typedef void  (WINAPI *fn_WaitTPTimer)(PVOID, BOOL);
            typedef void  (WINAPI *fn_CloseTPTimer)(PVOID);
            typedef PVOID (WINAPI *fn_CreateTPWait)(void (WINAPI *)(PVOID, PVOID, PVOID, ULONG), PVOID, P8_TP_CB_ENV *);
            typedef void  (WINAPI *fn_SetTPWait)(PVOID, HANDLE, PFILETIME);
            typedef void  (WINAPI *fn_WaitTPWait)(PVOID, BOOL);
            typedef void  (WINAPI *fn_CloseTPWait)(PVOID);
            typedef PVOID (WINAPI *fn_CreateTPCG)(void);
            typedef void  (WINAPI *fn_CloseTPCGMembers)(PVOID, BOOL, PVOID);
            typedef void  (WINAPI *fn_CloseTPCG)(PVOID);

            fn_CreateTPWork      pCrW   = (fn_CreateTPWork)gpa("kernel32.dll", "CreateThreadpoolWork");
            fn_SubmitTPWork      pSubW  = (fn_SubmitTPWork)gpa("kernel32.dll", "SubmitThreadpoolWork");
            fn_WaitTPWork        pWtW   = (fn_WaitTPWork)gpa("kernel32.dll", "WaitForThreadpoolWorkCallbacks");
            fn_CloseTPWork       pClW   = (fn_CloseTPWork)gpa("kernel32.dll", "CloseThreadpoolWork");
            fn_CreateTPTimer     pCrT   = (fn_CreateTPTimer)gpa("kernel32.dll", "CreateThreadpoolTimer");
            fn_SetTPTimer        pSetT  = (fn_SetTPTimer)gpa("kernel32.dll", "SetThreadpoolTimer");
            fn_IsTPTimerSet      pIsT   = (fn_IsTPTimerSet)gpa("kernel32.dll", "IsThreadpoolTimerSet");
            fn_WaitTPTimer       pWtT   = (fn_WaitTPTimer)gpa("kernel32.dll", "WaitForThreadpoolTimerCallbacks");
            fn_CloseTPTimer      pClT   = (fn_CloseTPTimer)gpa("kernel32.dll", "CloseThreadpoolTimer");
            fn_CreateTPWait      pCrWt  = (fn_CreateTPWait)gpa("kernel32.dll", "CreateThreadpoolWait");
            fn_SetTPWait         pSetWt = (fn_SetTPWait)gpa("kernel32.dll", "SetThreadpoolWait");
            fn_WaitTPWait        pWtWt  = (fn_WaitTPWait)gpa("kernel32.dll", "WaitForThreadpoolWaitCallbacks");
            fn_CloseTPWait       pClWt  = (fn_CloseTPWait)gpa("kernel32.dll", "CloseThreadpoolWait");
            fn_CreateTPCG        pCrCG  = (fn_CreateTPCG)gpa("kernel32.dll", "CreateThreadpoolCleanupGroup");
            fn_CloseTPCGMembers  pClCGM = (fn_CloseTPCGMembers)gpa("kernel32.dll", "CloseThreadpoolCleanupGroupMembers");
            fn_CloseTPCG         pClCG  = (fn_CloseTPCG)gpa("kernel32.dll", "CloseThreadpoolCleanupGroup");

            if (pCrW && pSubW && pWtW && pClW) {
                PROBE_BEGIN("p8.sync.tp.work_null_cb");
                    PVOID w = pCrW(NULL, NULL, NULL);
                    _ret = w ? 1u : 0u;
                    if (w) pClW(w);
                PROBE_END();

                PROBE_BEGIN("p8.sync.tp.work_submit3");
                    g_p8_tp_work_cnt = 0;
                    PVOID w = pCrW(p8_tp_work_cb, NULL, NULL);
                    if (w) {
                        pSubW(w); pSubW(w); pSubW(w);
                        pWtW(w, FALSE);
                        pClW(w);
                    }
                    _ret = (w != NULL && g_p8_tp_work_cnt == 3) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "cnt=%ld", (long)g_p8_tp_work_cnt);
                PROBE_END();
            }

            if (pCrT && pSetT && pIsT && pWtT && pClT) {
                PROBE_BEGIN("p8.sync.tp.timer_set_fire_clear");
                    g_p8_tp_timer_cnt = 0;
                    PVOID tm = pCrT(p8_tp_timer_cb, NULL, NULL);
                    BOOL s0 = FALSE, s1 = FALSE, s2 = FALSE;
                    if (tm) {
                        s0 = pIsT(tm);
                        LARGE_INTEGER li; li.QuadPart = -100000LL; /* 10ms */
                        FILETIME ft; ft.dwLowDateTime = li.LowPart; ft.dwHighDateTime = (DWORD)li.HighPart;
                        pSetT(tm, &ft, 0, 0);
                        s1 = pIsT(tm);
                        for (int k = 0; k < 200 && g_p8_tp_timer_cnt == 0; k++) Sleep(5);
                        pSetT(tm, NULL, 0, 0);
                        s2 = pIsT(tm);
                        pWtT(tm, TRUE);
                        pClT(tm);
                    }
                    _ret = (tm != NULL && !s0 && s1 && !s2 && g_p8_tp_timer_cnt == 1) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "s=%d%d%d cnt=%ld",
                             s0 ? 1 : 0, s1 ? 1 : 0, s2 ? 1 : 0, (long)g_p8_tp_timer_cnt);
                PROBE_END();
            }

            if (pCrWt && pSetWt && pWtWt && pClWt) {
                PROBE_BEGIN("p8.sync.tp.wait_signaled");
                    HANDLE evT = CreateEventW(NULL, TRUE, FALSE, NULL);
                    HANDLE evDone = CreateEventW(NULL, TRUE, FALSE, NULL);
                    g_p8_tp_wait_res = -1;
                    PVOID wt = pCrWt(p8_tp_wait_cb, (PVOID)evDone, NULL);
                    if (wt && evT && evDone) {
                        pSetWt(wt, evT, NULL);
                        SetEvent(evT);
                        WaitForSingleObject(evDone, 3000);
                        pWtWt(wt, FALSE);
                        pClWt(wt);
                    }
                    if (evDone) CloseHandle(evDone);
                    if (evT) CloseHandle(evT);
                    _ret = (uint32_t)g_p8_tp_wait_res;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p8.sync.tp.wait_timeout");
                    HANDLE evDone = CreateEventW(NULL, TRUE, FALSE, NULL);
                    g_p8_tp_wait_res = -1;
                    PVOID wt = pCrWt(p8_tp_wait_cb, (PVOID)evDone, NULL);
                    if (wt && evDone) {
                        LARGE_INTEGER li; li.QuadPart = -100000LL; /* 10ms */
                        FILETIME ft; ft.dwLowDateTime = li.LowPart; ft.dwHighDateTime = (DWORD)li.HighPart;
                        pSetWt(wt, ev0, &ft);
                        WaitForSingleObject(evDone, 3000);
                        pWtWt(wt, FALSE);
                        pClWt(wt);
                    }
                    if (evDone) CloseHandle(evDone);
                    _ret = (uint32_t)g_p8_tp_wait_res;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }

            if (pCrCG && pClCGM && pClCG && pCrW && pSubW) {
                PROBE_BEGIN("p8.sync.tp.cleanup_group");
                    PVOID cg = pCrCG();
                    P8_TP_CB_ENV env;
                    memset(&env, 0, sizeof(env));
                    env.Version = 3;
                    env.CleanupGroup = cg;
                    env.CleanupGroupCancelCallback = p8_tp_cancel_cb;
                    env.CallbackPriority = 1; /* TP_CALLBACK_PRIORITY_NORMAL */
                    env.Size = (DWORD)sizeof(env);
                    volatile LONG cg_cnt = 0;
                    g_p8_tp_cancel_cnt = 0;
                    PVOID w = pCrW(p8_tp_work_cb, (PVOID)&cg_cnt, &env);
                    if (w) pSubW(w);
                    if (cg) {
                        pClCGM(cg, FALSE, (PVOID)(uintptr_t)0x1);
                        pClCG(cg);
                    }
                    _ret = (cg != NULL && w != NULL && cg_cnt == 1) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "wcnt=%ld ccnt=%ld", (long)cg_cnt, (long)g_p8_tp_cancel_cnt);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }
        }

        /* WaitableTimer & Named Sync Objects */
        {
            WCHAR tname[96], ename[96];
            swprintf(tname, 96, L"Local\\tt_p8_tmr_%lu", (unsigned long)pid);
            swprintf(ename, 96, L"Local\\tt_p8_ev_%lu",  (unsigned long)pid);

            HANDLE volatile htmr = CreateWaitableTimerW(NULL, TRUE, tname);
            PROBE_BEGIN("p8.sync.timer.create_dup_183");
                HANDLE h2 = CreateWaitableTimerW(NULL, TRUE, tname);
                _ret = h2 ? 1u : 0u;
                if (h2) CloseHandle(h2);
            PROBE_END();

            PROBE_BEGIN("p8.sync.timer.open_existing");
                HANDLE ho = OpenWaitableTimerW(SYNCHRONIZE, FALSE, tname);
                _ret = ho ? 1u : 0u;
                if (ho) CloseHandle(ho);
            PROBE_END();

            PROBE_BEGIN("p8.sync.timer.open_missing");
                HANDLE ho = OpenWaitableTimerW(SYNCHRONIZE, FALSE, L"Local\\tt_p8_no_tmr");
                _ret = ho ? 1u : 0u;
                if (ho) CloseHandle(ho);
            PROBE_END();

            if (htmr) {
                PROBE_BEGIN("p8.sync.timer.set_rel_fire");
                    LARGE_INTEGER due; due.QuadPart = -100000LL; /* 10ms */
                    BOOL ok = SetWaitableTimer(htmr, &due, 0, NULL, NULL, FALSE);
                    DWORD w = ok ? WaitForSingleObject(htmr, 2000) : 0xFFFFFFFFu;
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "w=0x%lx", (unsigned long)w);
                PROBE_END();

                PROBE_BEGIN("p8.sync.timer.set_neg_period_87");
                    LARGE_INTEGER due; due.QuadPart = -100000LL;
                    _ret = SetWaitableTimer(htmr, &due, -1, NULL, NULL, FALSE) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sync.timer.cancel_ok");
                    _ret = CancelWaitableTimer(htmr) ? 1u : 0u;
                PROBE_END();

                CloseHandle(htmr);
            }

            PROBE_BEGIN("p8.sync.timer.set_bogus");
                LARGE_INTEGER due; due.QuadPart = -100000LL;
                _ret = SetWaitableTimer(g_bogus_h, &due, 0, NULL, NULL, FALSE) ? 1u : 0u;
            PROBE_END();

            HANDLE hevN = CreateEventW(NULL, TRUE, FALSE, ename);
            PROBE_BEGIN("p8.sync.event.create_dup_183");
                HANDLE h2 = CreateEventW(NULL, TRUE, FALSE, ename);
                _ret = h2 ? 1u : 0u;
                if (h2) CloseHandle(h2);
            PROBE_END();
            PROBE_BEGIN("p8.sync.event.open_existing");
                HANDLE ho = OpenEventW(SYNCHRONIZE, FALSE, ename);
                _ret = ho ? 1u : 0u;
                if (ho) CloseHandle(ho);
            PROBE_END();
            PROBE_BEGIN("p8.sync.event.open_missing");
                HANDLE ho = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\tt_p8_no_ev");
                _ret = ho ? 1u : 0u;
                if (ho) CloseHandle(ho);
            PROBE_END();
            PROBE_BEGIN("p8.sync.event.set_bogus");
                _ret = SetEvent(g_bogus_h) ? 1u : 0u;
            PROBE_END();
            PROBE_BEGIN("p8.sync.event.reset_bogus");
                _ret = ResetEvent(g_bogus_h) ? 1u : 0u;
            PROBE_END();
            if (hevN) CloseHandle(hevN);
        }

        if (ev0) CloseHandle(ev0);
        if (ev1) CloseHandle(ev1);
        if (ev2) CloseHandle(ev2);
    }

    /* ---- D. Security, Tokens, SDDL & AccessCheck ---- */
    {
        typedef BOOL (WINAPI *fn_CheckTokMem)(HANDLE, PSID, PBOOL);
        typedef BOOL (WINAPI *fn_ConvSDDL)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
        fn_CheckTokMem pChkMem = (fn_CheckTokMem)gpa("advapi32.dll", "CheckTokenMembership");
        fn_ConvSDDL    pSDDL   = (fn_ConvSDDL)gpa("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW");

        HANDLE volatile hTok = NULL;
        PROBE_BEGIN("p8.sec.tok.open_proc_ok");
            _ret = OpenProcessToken(cur_p, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES, (PHANDLE)&hTok) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.sec.tok.open_proc_bogus");
            HANDLE t = NULL;
            _ret = OpenProcessToken(g_bogus_h, TOKEN_QUERY, &t) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.sec.tok.open_thread_no_token");
            HANDLE t = NULL;
            _ret = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) ? 1u : 0u;
            if (t) CloseHandle(t);
        PROBE_END();

        HANDLE volatile hPri = NULL;
        HANDLE volatile hImp = NULL;

        if (hTok) {
            PROBE_BEGIN("p8.sec.tok.dup_primary");
                _ret = DuplicateTokenEx(hTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, (PHANDLE)&hPri) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.dup_impersonation");
                _ret = DuplicateTokenEx(hTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, (PHANDLE)&hImp) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.dup_bogus");
                HANDLE d = NULL;
                _ret = DuplicateTokenEx(g_bogus_h, TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &d) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.dup_bad_type");
                HANDLE d = NULL;
                _ret = DuplicateTokenEx(hTok, TOKEN_QUERY, NULL, SecurityImpersonation, (TOKEN_TYPE)99, &d) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.dup_bad_level");
                HANDLE d = NULL;
                _ret = DuplicateTokenEx(hTok, TOKEN_QUERY, NULL, (SECURITY_IMPERSONATION_LEVEL)99, TokenImpersonation, &d) ? 1u : 0u;
            PROBE_END();

            /* GetTokenInformation sweep across 13 classes */
            unsigned char tbuf[8192];
            DWORD rl = 0;

            PROBE_BEGIN("p8.sec.tok.info.user");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenUser, tbuf, sizeof(tbuf), &rl);
                TOKEN_USER *tu = (TOKEN_USER *)tbuf;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "sid=%d", (ok && IsValidSid(tu->User.Sid)) ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.groups_small");
                rl = 0;
                _ret = GetTokenInformation(hTok, TokenGroups, tbuf, 4, &rl) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.groups");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenGroups, tbuf, sizeof(tbuf), &rl);
                TOKEN_GROUPS *tg = (TOKEN_GROUPS *)tbuf;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nz=%d", (ok && tg->GroupCount > 0) ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.privileges_small");
                rl = 0;
                _ret = GetTokenInformation(hTok, TokenPrivileges, tbuf, 4, &rl) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.privileges");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenPrivileges, tbuf, sizeof(tbuf), &rl);
                TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)tbuf;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "nz=%d", (ok && tp->PrivilegeCount > 0) ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.owner");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenOwner, tbuf, sizeof(tbuf), &rl);
                TOKEN_OWNER *to = (TOKEN_OWNER *)tbuf;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "sid=%d", (ok && IsValidSid(to->Owner)) ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.primary_group");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenPrimaryGroup, tbuf, sizeof(tbuf), &rl);
                TOKEN_PRIMARY_GROUP *tpg = (TOKEN_PRIMARY_GROUP *)tbuf;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "sid=%d", (ok && IsValidSid(tpg->PrimaryGroup)) ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.default_dacl");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenDefaultDacl, tbuf, sizeof(tbuf), &rl);
                TOKEN_DEFAULT_DACL *td = (TOKEN_DEFAULT_DACL *)tbuf;
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "acl=%d", (ok && td->DefaultDacl && IsValidAcl(td->DefaultDacl)) ? 1 : 0);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.type_primary");
                DWORD tt = 0; rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenType, &tt, sizeof(tt), &rl);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tt=%lu rl=%lu", (unsigned long)tt, (unsigned long)rl);
            PROBE_END();

            if (hImp) {
                PROBE_BEGIN("p8.sec.tok.info.type_impersonation");
                    DWORD tt = 0; rl = 0;
                    BOOL ok = GetTokenInformation(hImp, TokenType, &tt, sizeof(tt), &rl);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "tt=%lu rl=%lu", (unsigned long)tt, (unsigned long)rl);
                PROBE_END();

                PROBE_BEGIN("p8.sec.tok.info.implevel_imp");
                    DWORD il = 0; rl = 0;
                    BOOL ok = GetTokenInformation(hImp, TokenImpersonationLevel, &il, sizeof(il), &rl);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "il=%lu", (unsigned long)il);
                PROBE_END();
            }

            PROBE_BEGIN("p8.sec.tok.info.implevel_on_primary");
                DWORD il = 0; rl = 0;
                _ret = GetTokenInformation(hTok, TokenImpersonationLevel, &il, sizeof(il), &rl) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.session_id");
                DWORD sid_val = 0; rl = 0;
                BOOL ok = GetTokenInformation(hTok, TokenSessionId, &sid_val, sizeof(sid_val), &rl);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.elevation_type");
                DWORD et = 0; rl = 0;
                BOOL ok = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)18, &et, sizeof(et), &rl);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rng=%d rl=%lu", (et >= 1 && et <= 3) ? 1 : 0, (unsigned long)rl);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.elevation");
                DWORD ev = 99; rl = 0;
                BOOL ok = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)20, &ev, sizeof(ev), &rl);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "bool=%d rl=%lu", (ev == 0 || ev == 1) ? 1 : 0, (unsigned long)rl);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.integrity_level");
                rl = 0;
                BOOL ok = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)25, tbuf, sizeof(tbuf), &rl);
                SID_AND_ATTRIBUTES *sa_l = (SID_AND_ATTRIBUTES *)tbuf;
                int valid = (ok && sa_l->Sid && IsValidSid(sa_l->Sid)) ? 1 : 0;
                DWORD auth5 = 0;
                if (valid) {
                    PSID_IDENTIFIER_AUTHORITY ia = GetSidIdentifierAuthority(sa_l->Sid);
                    auth5 = ia ? ia->Value[5] : 0;
                }
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d auth=%lu", valid, (unsigned long)auth5);
            PROBE_END();

            PROBE_BEGIN("p8.sec.tok.info.is_appcontainer");
                DWORD ac = 99; rl = 0;
                BOOL ok = GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)29, &ac, sizeof(ac), &rl);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "ac=%lu rl=%lu", (unsigned long)ac, (unsigned long)rl);
            PROBE_END();

            /* AdjustTokenPrivileges */
            if (hPri) {
                PROBE_BEGIN("p8.sec.tok.adjust_bogus_luid");
                    TOKEN_PRIVILEGES tp;
                    tp.PrivilegeCount = 1;
                    tp.Privileges[0].Luid.LowPart = 0x77777777u;
                    tp.Privileges[0].Luid.HighPart = 0;
                    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                    _ret = AdjustTokenPrivileges(hPri, FALSE, &tp, 0, NULL, NULL) ? 1u : 0u;
                PROBE_END();

                LUID tcb_luid;
                if (LookupPrivilegeValueW(NULL, L"SeTcbPrivilege", &tcb_luid)) {
                    PROBE_BEGIN("p8.sec.tok.adjust_not_held_tcb");
                        TOKEN_PRIVILEGES tp;
                        tp.PrivilegeCount = 1;
                        tp.Privileges[0].Luid = tcb_luid;
                        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                        _ret = AdjustTokenPrivileges(hPri, FALSE, &tp, 0, NULL, NULL) ? 1u : 0u;
                    PROBE_END();
                }

                LUID chg_luid;
                if (LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &chg_luid)) {
                    PROBE_BEGIN("p8.sec.tok.adjust_held_changenotify");
                        TOKEN_PRIVILEGES tp;
                        tp.PrivilegeCount = 1;
                        tp.Privileges[0].Luid = chg_luid;
                        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                        _ret = AdjustTokenPrivileges(hPri, FALSE, &tp, 0, NULL, NULL) ? 1u : 0u;
                    PROBE_END();
                }

                PROBE_BEGIN("p8.sec.tok.adjust_bogus_handle");
                    TOKEN_PRIVILEGES tp;
                    tp.PrivilegeCount = 1;
                    tp.Privileges[0].Luid.LowPart = 23;
                    tp.Privileges[0].Luid.HighPart = 0;
                    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                    _ret = AdjustTokenPrivileges(g_bogus_h, FALSE, &tp, 0, NULL, NULL) ? 1u : 0u;
                PROBE_END();
            }

            /* CheckTokenMembership */
            if (pChkMem) {
                SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
                PSID world_sid = NULL;
                if (AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid)) {
                    PROBE_BEGIN("p8.sec.tok.chkmem_null_world");
                        BOOL is_m = FALSE;
                        BOOL ok = pChkMem(NULL, world_sid, &is_m);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "m=%d", is_m ? 1 : 0);
                    PROBE_END();

                    if (hImp) {
                        PROBE_BEGIN("p8.sec.tok.chkmem_imp_world");
                            BOOL is_m = FALSE;
                            BOOL ok = pChkMem(hImp, world_sid, &is_m);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "m=%d", is_m ? 1 : 0);
                        PROBE_END();
                    }

                    if (hPri) {
                        PROBE_BEGIN("p8.sec.tok.chkmem_primary_fail");
                            BOOL is_m = FALSE;
                            _ret = pChkMem(hPri, world_sid, &is_m) ? 1u : 0u;
                        PROBE_END();
                    }

                    PROBE_BEGIN("p8.sec.tok.chkmem_null_sid");
                        BOOL is_m = FALSE;
                        _ret = pChkMem(NULL, NULL, &is_m) ? 1u : 0u;
                    PROBE_END();

                    FreeSid(world_sid);
                }
            }

            /* SDDL + AccessCheck */
            if (pSDDL) {
                PROBE_BEGIN("p8.sec.sddl.valid_dacl");
                    PSECURITY_DESCRIPTOR sd = NULL; ULONG sz = 0;
                    BOOL ok = pSDDL(L"D:(A;;GA;;;WD)", 1, &sd, &sz);
                    int v = (ok && sd && IsValidSecurityDescriptor(sd)) ? 1 : 0;
                    if (sd) LocalFree(sd);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "v=%d nz=%d", v, sz > 0 ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p8.sec.sddl.valid_full");
                    PSECURITY_DESCRIPTOR sd = NULL; ULONG sz = 0;
                    BOOL ok = pSDDL(L"O:WDG:WDD:(A;;GR;;;WD)", 1, &sd, &sz);
                    int v = (ok && sd && IsValidSecurityDescriptor(sd)) ? 1 : 0;
                    if (sd) LocalFree(sd);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "v=%d", v);
                PROBE_END();

                PROBE_BEGIN("p8.sec.sddl.invalid_syntax");
                    PSECURITY_DESCRIPTOR sd = NULL;
                    BOOL ok = pSDDL(L"NOT_A_VALID_SDDL", 1, &sd, NULL);
                    if (sd) LocalFree(sd);
                    _ret = ok ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.sddl.empty");
                    PSECURITY_DESCRIPTOR sd = NULL;
                    BOOL ok = pSDDL(L"", 1, &sd, NULL);
                    if (sd) LocalFree(sd);
                    _ret = ok ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.sddl.bad_revision");
                    PSECURITY_DESCRIPTOR sd = NULL;
                    BOOL ok = pSDDL(L"D:(A;;GA;;;WD)", 99, &sd, NULL);
                    if (sd) LocalFree(sd);
                    _ret = ok ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.sddl.null_str");
                    PSECURITY_DESCRIPTOR sd = NULL;
                    BOOL ok = pSDDL(NULL, 1, &sd, NULL);
                    if (sd) LocalFree(sd);
                    _ret = ok ? 1u : 0u;
                PROBE_END();

                if (hImp && hPri) {
                    PSECURITY_DESCRIPTOR sd_allow = NULL;
                    PSECURITY_DESCRIPTOR sd_noown = NULL;
                    PSECURITY_DESCRIPTOR sd_deny = NULL;
                    pSDDL(L"O:WDG:WDD:(A;;0x001F0001;;;WD)", 1, &sd_allow, NULL);
                    pSDDL(L"D:(A;;GA;;;WD)", 1, &sd_noown, NULL);
                    pSDDL(L"O:WDG:WDD:(D;;0x00000002;;;WD)(A;;0x00000003;;;WD)", 1, &sd_deny, NULL);
                    GENERIC_MAPPING gm = { 0x00020001u, 0x00020002u, 0x00020004u, 0x001F0007u };

                    if (sd_allow) {
                        PROBE_BEGIN("p8.sec.accesscheck.allow_ok");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = FALSE;
                            BOOL ok = AccessCheck(sd_allow, hImp, 0x00000001u, &gm, &ps, &psl, &gr, &st);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "st=%d gr=0x%lx", st ? 1 : 0, (unsigned long)gr);
                        PROBE_END();

                        PROBE_BEGIN("p8.sec.accesscheck.denied_bit");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = TRUE;
                            BOOL ok = AccessCheck(sd_allow, hImp, 0x00000002u, &gm, &ps, &psl, &gr, &st);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "st=%d gr=0x%lx", st ? 1 : 0, (unsigned long)gr);
                        PROBE_END();

                        PROBE_BEGIN("p8.sec.accesscheck.max_allowed");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = FALSE;
                            BOOL ok = AccessCheck(sd_allow, hImp, MAXIMUM_ALLOWED, &gm, &ps, &psl, &gr, &st);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "st=%d gr=0x%lx", st ? 1 : 0, (unsigned long)gr);
                        PROBE_END();

                        PROBE_BEGIN("p8.sec.accesscheck.primary_tok_fail");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = FALSE;
                            _ret = AccessCheck(sd_allow, hPri, 0x00000001u, &gm, &ps, &psl, &gr, &st) ? 1u : 0u;
                        PROBE_END();

                        LocalFree(sd_allow);
                    }
                    if (sd_noown) {
                        PROBE_BEGIN("p8.sec.accesscheck.no_owner_fail");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = FALSE;
                            _ret = AccessCheck(sd_noown, hImp, 0x00000001u, &gm, &ps, &psl, &gr, &st) ? 1u : 0u;
                        PROBE_END();
                        LocalFree(sd_noown);
                    }
                    if (sd_deny) {
                        PROBE_BEGIN("p8.sec.accesscheck.deny_ace_blocks");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = TRUE;
                            BOOL ok = AccessCheck(sd_deny, hImp, 0x00000002u, &gm, &ps, &psl, &gr, &st);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "st=%d", st ? 1 : 0);
                        PROBE_END();

                        PROBE_BEGIN("p8.sec.accesscheck.deny_ace_other_ok");
                            PRIVILEGE_SET ps; DWORD psl = sizeof(ps); DWORD gr = 0; BOOL st = FALSE;
                            BOOL ok = AccessCheck(sd_deny, hImp, 0x00000001u, &gm, &ps, &psl, &gr, &st);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "st=%d gr=0x%lx", st ? 1 : 0, (unsigned long)gr);
                        PROBE_END();
                        LocalFree(sd_deny);
                    }
                }
            }

            /* SetThreadToken / RevertToSelf */
            if (hImp && hPri) {
                PROBE_BEGIN("p8.sec.impersonate.set_primary_fail");
                    _ret = SetThreadToken(NULL, hPri) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.impersonate.set_imp_ok");
                    _ret = SetThreadToken(NULL, hImp) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.impersonate.open_thread_tok_ok");
                    HANDLE tt = NULL;
                    BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt);
                    _ret = ok ? 1u : 0u;
                    if (tt) CloseHandle(tt);
                PROBE_END();

                PROBE_BEGIN("p8.sec.impersonate.revert_to_self");
                    _ret = RevertToSelf() ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.impersonate.open_after_revert");
                    HANDLE tt = NULL;
                    BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt);
                    _ret = ok ? 1u : 0u;
                    if (tt) CloseHandle(tt);
                PROBE_END();
            }

            /* SID & Security Descriptor helpers */
            {
                typedef BOOL (WINAPI *fn_SidToStrW)(PSID, LPWSTR *);
                typedef BOOL (WINAPI *fn_StrToSidW)(LPCWSTR, PSID *);
                fn_SidToStrW pSid2Str = (fn_SidToStrW)gpa("advapi32.dll", "ConvertSidToStringSidW");
                fn_StrToSidW pStr2Sid = (fn_StrToSidW)gpa("advapi32.dll", "ConvertStringSidToSidW");

                SID_IDENTIFIER_AUTHORITY wa = SECURITY_WORLD_SID_AUTHORITY;
                SID_IDENTIFIER_AUTHORITY na = SECURITY_NT_AUTHORITY;
                PSID s_world = NULL, s_sys = NULL;
                AllocateAndInitializeSid(&wa, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &s_world);
                AllocateAndInitializeSid(&na, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &s_sys);

                if (s_world && s_sys) {
                    PROBE_BEGIN("p8.sec.sid.equal_same");
                        _ret = EqualSid(s_world, s_world) ? 1u : 0u;
                    PROBE_END();

                    PROBE_BEGIN("p8.sec.sid.equal_diff");
                        _ret = EqualSid(s_world, s_sys) ? 1u : 0u;
                    PROBE_END();

                    PROBE_BEGIN("p8.sec.sid.length_world");
                        _ret = GetLengthSid(s_world);
                    PROBE_END();

                    if (pSid2Str) {
                        PROBE_BEGIN("p8.sec.sid.to_str_world");
                            LPWSTR s = NULL;
                            BOOL ok = pSid2Str(s_world, &s);
                            int eq = (ok && s && wcscmp(s, L"S-1-1-0") == 0) ? 1 : 0;
                            if (s) LocalFree(s);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "eq=%d", eq);
                        PROBE_END();
                    }
                    if (pStr2Sid) {
                        PROBE_BEGIN("p8.sec.sid.from_str_wd");
                            PSID out = NULL;
                            BOOL ok = pStr2Sid(L"WD", &out);
                            int eq = (ok && out && EqualSid(out, s_world)) ? 1 : 0;
                            if (out) LocalFree(out);
                            _ret = ok ? 1u : 0u;
                            snprintf(_extra, sizeof(_extra), "eq=%d", eq);
                        PROBE_END();

                        PROBE_BEGIN("p8.sec.sid.from_str_invalid");
                            PSID out = NULL;
                            BOOL ok = pStr2Sid(L"NOT_A_SID", &out);
                            if (out) LocalFree(out);
                            _ret = ok ? 1u : 0u;
                        PROBE_END();
                    }

                    PROBE_BEGIN("p8.sec.sid.lookup_world");
                        WCHAR name[64], dom[64];
                        DWORD nl = 64, dl = 64;
                        SID_NAME_USE use = 0;
                        BOOL ok = LookupAccountSidW(NULL, s_world, name, &nl, dom, &dl, &use);
                        _ret = ok ? 1u : 0u;
                        snprintf(_extra, sizeof(_extra), "use=%d ne=%d", (int)use, (ok && nl > 0) ? 1 : 0);
                    PROBE_END();
                }
                if (s_world) FreeSid(s_world);
                if (s_sys) FreeSid(s_sys);

                PROBE_BEGIN("p8.sec.sd.init_rev1_ok");
                    SECURITY_DESCRIPTOR sd;
                    _ret = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.sec.sd.init_bad_rev_1305");
                    SECURITY_DESCRIPTOR sd;
                    _ret = InitializeSecurityDescriptor(&sd, 99) ? 1u : 0u;
                PROBE_END();
            }

            if (hImp) CloseHandle(hImp);
            if (hPri) CloseHandle(hPri);
            CloseHandle(hTok);
        }
    }
}

/* ---- Pass 8.3: NTFS / Filesystem & Registry Deep Semantics ---- */

typedef struct _P8_FILE_BASIC_INFO {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    DWORD FileAttributes;
} P8_FILE_BASIC_INFO;

typedef struct _P8_FILE_STANDARD_INFO {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    DWORD NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
} P8_FILE_STANDARD_INFO;

typedef struct _P8_FILE_NAME_INFO {
    DWORD FileNameLength;
    WCHAR FileName[260];
} P8_FILE_NAME_INFO;

typedef struct _P8_FILE_RENAME_INFO {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    DWORD FileNameLength;
    WCHAR FileName[260];
} P8_FILE_RENAME_INFO;

typedef struct _P8_FILE_DISPOSITION_INFO {
    BOOLEAN DeleteFile;
} P8_FILE_DISPOSITION_INFO;

typedef struct _P8_FILE_EOF_INFO {
    LARGE_INTEGER EndOfFile;
} P8_FILE_EOF_INFO;

typedef struct _P8_FILE_ATTR_TAG_INFO {
    DWORD FileAttributes;
    DWORD ReparseTag;
} P8_FILE_ATTR_TAG_INFO;

typedef struct _P8_FILE_ID_INFO {
    ULONGLONG VolumeSerialNumber;
    BYTE FileId[16];
} P8_FILE_ID_INFO;

static void p8_write_small_file(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, len, &w, NULL);
        CloseHandle(h);
    }
}

static P7_NOINLINE void probe_pass8_fs_reg(void)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR fdir[MAX_PATH];
    swprintf(fdir, MAX_PATH, L"%ls\\tt_p8_fs_%lu", g_tmp_dir, (unsigned long)pid);
    CreateDirectoryW(fdir, NULL);

    /* ---- A. CreateFileW Share-Mode Conflict Matrix (54 probes) ---- */
    {
        WCHAR sf[MAX_PATH];
        swprintf(sf, MAX_PATH, L"%ls\\share_mat.dat", fdir);
        p8_write_small_file(sf, "0123456789abcdef", 16);

        enum {
            SH0   = 0,
            SHR   = FILE_SHARE_READ,
            SHW   = FILE_SHARE_WRITE,
            SHD   = FILE_SHARE_DELETE,
            SHRW  = FILE_SHARE_READ | FILE_SHARE_WRITE,
            SHALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        };
        static const struct {
            const char *tag;
            DWORD a1, s1, a2, s2;
        } mat[] = {
            /* GENERIC_READ first */
            { "r_s0__r_s0",       GENERIC_READ,  SH0,   GENERIC_READ,  SH0 },
            { "r_s0__r_sr",       GENERIC_READ,  SH0,   GENERIC_READ,  SHR },
            { "r_s0__w_sall",     GENERIC_READ,  SH0,   GENERIC_WRITE, SHALL },
            { "r_s0__d_sall",     GENERIC_READ,  SH0,   DELETE,        SHALL },
            { "r_s0__attr_s0",    GENERIC_READ,  SH0,   FILE_READ_ATTRIBUTES, SH0 },
            { "r_sr__r_s0",       GENERIC_READ,  SHR,   GENERIC_READ,  SH0 },
            { "r_sr__r_sr",       GENERIC_READ,  SHR,   GENERIC_READ,  SHR },
            { "r_sr__r_srw",      GENERIC_READ,  SHR,   GENERIC_READ,  SHRW },
            { "r_sr__w_sr",       GENERIC_READ,  SHR,   GENERIC_WRITE, SHR },
            { "r_sr__d_sr",       GENERIC_READ,  SHR,   DELETE,        SHR },
            { "r_sw__r_sr",       GENERIC_READ,  SHW,   GENERIC_READ,  SHR },
            { "r_sw__w_s0",       GENERIC_READ,  SHW,   GENERIC_WRITE, SH0 },
            { "r_sw__w_sr",       GENERIC_READ,  SHW,   GENERIC_WRITE, SHR },
            { "r_sw__w_sw",       GENERIC_READ,  SHW,   GENERIC_WRITE, SHW },
            { "r_sd__d_sr",       GENERIC_READ,  SHD,   DELETE,        SHR },
            { "r_sd__d_sd",       GENERIC_READ,  SHD,   DELETE,        SHD },
            { "r_srw__r_sr",      GENERIC_READ,  SHRW,  GENERIC_READ,  SHR },
            { "r_srw__w_sr",      GENERIC_READ,  SHRW,  GENERIC_WRITE, SHR },
            { "r_srw__d_sr",      GENERIC_READ,  SHRW,  DELETE,        SHR },
            { "r_sall__r_sr",     GENERIC_READ,  SHALL, GENERIC_READ,  SHR },
            { "r_sall__w_sr",     GENERIC_READ,  SHALL, GENERIC_WRITE, SHR },
            { "r_sall__d_sr",     GENERIC_READ,  SHALL, DELETE,        SHR },
            /* GENERIC_WRITE first */
            { "w_s0__r_sall",     GENERIC_WRITE, SH0,   GENERIC_READ,  SHALL },
            { "w_s0__w_sall",     GENERIC_WRITE, SH0,   GENERIC_WRITE, SHALL },
            { "w_s0__d_sall",     GENERIC_WRITE, SH0,   DELETE,        SHALL },
            { "w_s0__attr_s0",    GENERIC_WRITE, SH0,   FILE_READ_ATTRIBUTES, SH0 },
            { "w_sr__r_s0",       GENERIC_WRITE, SHR,   GENERIC_READ,  SH0 },
            { "w_sr__r_sr",       GENERIC_WRITE, SHR,   GENERIC_READ,  SHR },
            { "w_sr__r_sw",       GENERIC_WRITE, SHR,   GENERIC_READ,  SHW },
            { "w_sr__w_sw",       GENERIC_WRITE, SHR,   GENERIC_WRITE, SHW },
            { "w_sw__w_s0",       GENERIC_WRITE, SHW,   GENERIC_WRITE, SH0 },
            { "w_sw__w_sw",       GENERIC_WRITE, SHW,   GENERIC_WRITE, SHW },
            { "w_sw__r_sw",       GENERIC_WRITE, SHW,   GENERIC_READ,  SHW },
            { "w_sd__d_sw",       GENERIC_WRITE, SHD,   DELETE,        SHW },
            { "w_sd__d_sd",       GENERIC_WRITE, SHD,   DELETE,        SHD },
            { "w_srw__r_sw",      GENERIC_WRITE, SHRW,  GENERIC_READ,  SHW },
            { "w_srw__w_sw",      GENERIC_WRITE, SHRW,  GENERIC_WRITE, SHW },
            { "w_srw__d_sw",      GENERIC_WRITE, SHRW,  DELETE,        SHW },
            { "w_sall__r_sw",     GENERIC_WRITE, SHALL, GENERIC_READ,  SHW },
            { "w_sall__w_sw",     GENERIC_WRITE, SHALL, GENERIC_WRITE, SHW },
            { "w_sall__d_sw",     GENERIC_WRITE, SHALL, DELETE,        SHW },
            /* DELETE first */
            { "d_s0__r_sall",     DELETE,        SH0,   GENERIC_READ,  SHALL },
            { "d_s0__d_sall",     DELETE,        SH0,   DELETE,        SHALL },
            { "d_s0__attr_s0",    DELETE,        SH0,   FILE_READ_ATTRIBUTES, SH0 },
            { "d_sr__r_sd",       DELETE,        SHR,   GENERIC_READ,  SHD },
            { "d_sr__r_sr",       DELETE,        SHR,   GENERIC_READ,  SHR },
            { "d_sw__w_sd",       DELETE,        SHW,   GENERIC_WRITE, SHD },
            { "d_sd__d_s0",       DELETE,        SHD,   DELETE,        SH0 },
            { "d_sd__d_sd",       DELETE,        SHD,   DELETE,        SHD },
            { "d_sd__r_sd",       DELETE,        SHD,   GENERIC_READ,  SHD },
            { "d_srw__r_sd",      DELETE,        SHRW,  GENERIC_READ,  SHD },
            { "d_srw__w_sd",      DELETE,        SHRW,  GENERIC_WRITE, SHD },
            { "d_sall__r_sd",     DELETE,        SHALL, GENERIC_READ,  SHD },
            { "d_sall__d_sd",     DELETE,        SHALL, DELETE,        SHD },
        };
        for (volatile size_t i = 0; i < sizeof(mat) / sizeof(mat[0]); i++) {
            HANDLE h1 = CreateFileW(sf, mat[i].a1, mat[i].s1, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            char id[64];
            snprintf(id, sizeof(id), "p8.fs.share.%s", mat[i].tag);
            PROBE_BEGIN(id);
                if (h1 == INVALID_HANDLE_VALUE) {
                    _ret = 0xEEu;
                } else {
                    HANDLE h2 = CreateFileW(sf, mat[i].a2, mat[i].s2, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    _ret = (h2 != INVALID_HANDLE_VALUE) ? 1u : 0u;
                    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
                }
            PROBE_END();
            if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        }
        DeleteFileW(sf);
    }

    /* ---- B. FILE_FLAG_DELETE_ON_CLOSE ---- */
    {
        WCHAR df1[MAX_PATH], df2[MAX_PATH];
        swprintf(df1, MAX_PATH, L"%ls\\doc_simple.tmp", fdir);
        swprintf(df2, MAX_PATH, L"%ls\\doc_shared.tmp", fdir);

        PROBE_BEGIN("p8.fs.doc.simple_disappears");
            HANDLE h = CreateFileW(df1, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
            DWORD a_open = (h != INVALID_HANDLE_VALUE) ? GetFileAttributesW(df1) : INVALID_FILE_ATTRIBUTES;
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            DWORD a_after = GetFileAttributesW(df1);
            _ret = (h != INVALID_HANDLE_VALUE && a_open != INVALID_FILE_ATTRIBUTES && a_after == INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
        PROBE_END();
        DeleteFileW(df1);

        HANDLE h1 = CreateFileW(df2, GENERIC_READ | GENERIC_WRITE | DELETE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            PROBE_BEGIN("p8.fs.doc.reopen_no_share_del_fails");
                HANDLE h2 = CreateFileW(df2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                _ret = (h2 != INVALID_HANDLE_VALUE) ? 1u : 0u;
                if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
            PROBE_END();

            HANDLE volatile h2 = INVALID_HANDLE_VALUE;
            PROBE_BEGIN("p8.fs.doc.reopen_with_share_del_ok");
                h2 = CreateFileW(df2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                _ret = (h2 != INVALID_HANDLE_VALUE) ? 1u : 0u;
            PROBE_END();

            CloseHandle(h1);
            h1 = INVALID_HANDLE_VALUE;

            if (h2 != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p8.fs.doc.delete_pending_reopen_denied");
                    HANDLE h3 = CreateFileW(df2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    _ret = (h3 != INVALID_HANDLE_VALUE) ? 1u : 0u;
                    if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
                PROBE_END();

                CloseHandle(h2);
                PROBE_BEGIN("p8.fs.doc.gone_after_last_close");
                    DWORD a = GetFileAttributesW(df2);
                    _ret = (a != INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
                PROBE_END();
            }
        }
        DeleteFileW(df2);
    }

    /* ---- C. SetFileInformationByHandle & GetFileInformationByHandleEx ---- */
    {
        typedef BOOL (WINAPI *fn_SetFInfo)(HANDLE, int, LPVOID, DWORD);
        typedef BOOL (WINAPI *fn_GetFInfo)(HANDLE, int, LPVOID, DWORD);
        fn_SetFInfo pSetFI = (fn_SetFInfo)gpa("kernel32.dll", "SetFileInformationByHandle");
        fn_GetFInfo pGetFI = (fn_GetFInfo)gpa("kernel32.dll", "GetFileInformationByHandleEx");

        if (pSetFI && pGetFI) {
            WCHAR fA[MAX_PATH], fB[MAX_PATH], fC[MAX_PATH], fD[MAX_PATH];
            swprintf(fA, MAX_PATH, L"%ls\\fi_a.txt", fdir);
            swprintf(fB, MAX_PATH, L"%ls\\fi_b.txt", fdir);
            swprintf(fC, MAX_PATH, L"%ls\\fi_c.txt", fdir);
            swprintf(fD, MAX_PATH, L"%ls\\fi_d.txt", fdir);
            p8_write_small_file(fA, "hello", 5);

            /* GetFileInformationByHandleEx on fA */
            HANDLE hf = CreateFileW(fA, GENERIC_READ | GENERIC_WRITE | DELETE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p8.fs.getfi.basic");
                    P8_FILE_BASIC_INFO bi; memset(&bi, 0, sizeof(bi));
                    BOOL ok = pGetFI(hf, 0, &bi, (DWORD)sizeof(bi));
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ts=%d attr=%d",
                             (bi.CreationTime.QuadPart != 0 && bi.LastWriteTime.QuadPart != 0) ? 1 : 0,
                             bi.FileAttributes != 0 ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.standard");
                    P8_FILE_STANDARD_INFO si; memset(&si, 0, sizeof(si));
                    BOOL ok = pGetFI(hf, 1, &si, (DWORD)sizeof(si));
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "eof=%lld nl=%lu dp=%d dir=%d",
                             (long long)si.EndOfFile.QuadPart, (unsigned long)si.NumberOfLinks,
                             si.DeletePending ? 1 : 0, si.Directory ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.name");
                    P8_FILE_NAME_INFO ni; memset(&ni, 0, sizeof(ni));
                    BOOL ok = pGetFI(hf, 2, &ni, (DWORD)sizeof(ni));
                    int has_fn = (ok && ni.FileNameLength >= 16 && wcsstr(ni.FileName, L"fi_a.txt") != NULL) ? 1 : 0;
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "has=%d", has_fn);
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.attr_tag");
                    P8_FILE_ATTR_TAG_INFO ati; memset(&ati, 0, sizeof(ati));
                    BOOL ok = pGetFI(hf, 9, &ati, (DWORD)sizeof(ati));
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "tag=0x%lx", (unsigned long)ati.ReparseTag);
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.file_id");
                    P8_FILE_ID_INFO idi; memset(&idi, 0, sizeof(idi));
                    BOOL ok = pGetFI(hf, 18, &idi, (DWORD)sizeof(idi));
                    int id_nz = 0;
                    for (int k = 0; k < 16; k++) if (idi.FileId[k]) id_nz = 1;
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "vol=%d id=%d", idi.VolumeSerialNumber != 0 ? 1 : 0, id_nz);
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.basic_small_buf");
                    unsigned char sb[4];
                    _ret = pGetFI(hf, 0, sb, 4) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.name_small_buf");
                    unsigned char sb[8];
                    _ret = pGetFI(hf, 2, sb, 8) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.bad_class");
                    unsigned char sb[64];
                    _ret = pGetFI(hf, 99, sb, sizeof(sb)) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.getfi.bogus_handle");
                    P8_FILE_STANDARD_INFO si;
                    _ret = pGetFI(g_bogus_h, 1, &si, (DWORD)sizeof(si)) ? 1u : 0u;
                PROBE_END();

                /* SetFileInformationByHandle: FileBasicInfo (set/clear READONLY) */
                PROBE_BEGIN("p8.fs.setfi.basic_readonly_toggle");
                    P8_FILE_BASIC_INFO bi; memset(&bi, 0, sizeof(bi));
                    bi.FileAttributes = FILE_ATTRIBUTE_READONLY;
                    BOOL s1 = pSetFI(hf, 0, &bi, (DWORD)sizeof(bi));
                    DWORD a1 = GetFileAttributesW(fA);
                    bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
                    BOOL s2 = pSetFI(hf, 0, &bi, (DWORD)sizeof(bi));
                    DWORD a2 = GetFileAttributesW(fA);
                    _ret = (s1 && s2) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "ro1=%d ro2=%d",
                             (a1 & FILE_ATTRIBUTE_READONLY) ? 1 : 0,
                             (a2 & FILE_ATTRIBUTE_READONLY) ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.basic_small_buf");
                    unsigned char sb[4]; memset(sb, 0, sizeof(sb));
                    _ret = pSetFI(hf, 0, sb, 4) ? 1u : 0u;
                PROBE_END();

                /* FileEndOfFileInfo: extend 128, truncate 3, negative -1 */
                PROBE_BEGIN("p8.fs.setfi.eof_extend_128");
                    P8_FILE_EOF_INFO eof; eof.EndOfFile.QuadPart = 128;
                    BOOL ok = pSetFI(hf, 6, &eof, (DWORD)sizeof(eof));
                    LARGE_INTEGER sz; sz.QuadPart = 0; GetFileSizeEx(hf, &sz);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "sz=%lld", (long long)sz.QuadPart);
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.eof_trunc_3");
                    P8_FILE_EOF_INFO eof; eof.EndOfFile.QuadPart = 3;
                    BOOL ok = pSetFI(hf, 6, &eof, (DWORD)sizeof(eof));
                    LARGE_INTEGER sz; sz.QuadPart = 0; GetFileSizeEx(hf, &sz);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "sz=%lld", (long long)sz.QuadPart);
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.eof_negative");
                    P8_FILE_EOF_INFO eof; eof.EndOfFile.QuadPart = -1;
                    _ret = pSetFI(hf, 6, &eof, (DWORD)sizeof(eof)) ? 1u : 0u;
                PROBE_END();

                /* FileRenameInfo: fA -> fB (replace=0), then fB -> fC (replace=0 fails 183, replace=1 ok) */
                DeleteFileW(fB);
                p8_write_small_file(fC, "oldc", 4);
                PROBE_BEGIN("p8.fs.setfi.rename_new_ok");
                    P8_FILE_RENAME_INFO ri; memset(&ri, 0, sizeof(ri));
                    ri.ReplaceIfExists = FALSE;
                    ri.FileNameLength = (DWORD)(wcslen(fB) * sizeof(WCHAR));
                    wcscpy(ri.FileName, fB);
                    BOOL ok = pSetFI(hf, 3, &ri, (DWORD)(offsetof(P8_FILE_RENAME_INFO, FileName) + ri.FileNameLength + sizeof(WCHAR)));
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "a=%d b=%d",
                             GetFileAttributesW(fA) != INVALID_FILE_ATTRIBUTES ? 1 : 0,
                             GetFileAttributesW(fB) != INVALID_FILE_ATTRIBUTES ? 1 : 0);
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.rename_exists_noreplace_fail");
                    P8_FILE_RENAME_INFO ri; memset(&ri, 0, sizeof(ri));
                    ri.ReplaceIfExists = FALSE;
                    ri.FileNameLength = (DWORD)(wcslen(fC) * sizeof(WCHAR));
                    wcscpy(ri.FileName, fC);
                    _ret = pSetFI(hf, 3, &ri, (DWORD)(offsetof(P8_FILE_RENAME_INFO, FileName) + ri.FileNameLength + sizeof(WCHAR))) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.rename_exists_replace_ok");
                    P8_FILE_RENAME_INFO ri; memset(&ri, 0, sizeof(ri));
                    ri.ReplaceIfExists = TRUE;
                    ri.FileNameLength = (DWORD)(wcslen(fC) * sizeof(WCHAR));
                    wcscpy(ri.FileName, fC);
                    BOOL ok = pSetFI(hf, 3, &ri, (DWORD)(offsetof(P8_FILE_RENAME_INFO, FileName) + ri.FileNameLength + sizeof(WCHAR)));
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "b=%d c=%d",
                             GetFileAttributesW(fB) != INVALID_FILE_ATTRIBUTES ? 1 : 0,
                             GetFileAttributesW(fC) != INVALID_FILE_ATTRIBUTES ? 1 : 0);
                PROBE_END();

                /* FileDispositionInfo: set then unset -> survives! */
                PROBE_BEGIN("p8.fs.setfi.disp_set_and_unset_survives");
                    P8_FILE_DISPOSITION_INFO di;
                    di.DeleteFile = TRUE;
                    BOOL s1 = pSetFI(hf, 4, &di, (DWORD)sizeof(di));
                    di.DeleteFile = FALSE;
                    BOOL s2 = pSetFI(hf, 4, &di, (DWORD)sizeof(di));
                    CloseHandle(hf);
                    hf = INVALID_HANDLE_VALUE;
                    DWORD a = GetFileAttributesW(fC);
                    _ret = (s1 && s2 && a != INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
                PROBE_END();
            }

            /* FileDispositionInfo: set TRUE + close -> deleted! */
            p8_write_small_file(fD, "delme", 5);
            PROBE_BEGIN("p8.fs.setfi.disp_delete_on_close");
                HANDLE hd = CreateFileW(fD, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                BOOL s = FALSE;
                if (hd != INVALID_HANDLE_VALUE) {
                    P8_FILE_DISPOSITION_INFO di; di.DeleteFile = TRUE;
                    s = pSetFI(hd, 4, &di, (DWORD)sizeof(di));
                    CloseHandle(hd);
                }
                DWORD a = GetFileAttributesW(fD);
                _ret = (s && a == INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
            PROBE_END();

            /* Permission failures on read-only handle + read-only file */
            HANDLE hro = CreateFileW(fC, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hro != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p8.fs.setfi.eof_readonly_handle_denied");
                    P8_FILE_EOF_INFO eof; eof.EndOfFile.QuadPart = 10;
                    _ret = pSetFI(hro, 6, &eof, (DWORD)sizeof(eof)) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.disp_no_delete_access");
                    P8_FILE_DISPOSITION_INFO di; di.DeleteFile = TRUE;
                    _ret = pSetFI(hro, 4, &di, (DWORD)sizeof(di)) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.setfi.rename_no_delete_access");
                    P8_FILE_RENAME_INFO ri; memset(&ri, 0, sizeof(ri));
                    ri.ReplaceIfExists = TRUE;
                    ri.FileNameLength = (DWORD)(wcslen(fD) * sizeof(WCHAR));
                    wcscpy(ri.FileName, fD);
                    _ret = pSetFI(hro, 3, &ri, (DWORD)(offsetof(P8_FILE_RENAME_INFO, FileName) + ri.FileNameLength + sizeof(WCHAR))) ? 1u : 0u;
                PROBE_END();

                CloseHandle(hro);
            }

            SetFileAttributesW(fC, FILE_ATTRIBUTE_READONLY);
            HANDLE hdro = CreateFileW(fC, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hdro != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p8.fs.setfi.disp_readonly_file_denied");
                    P8_FILE_DISPOSITION_INFO di; di.DeleteFile = TRUE;
                    _ret = pSetFI(hdro, 4, &di, (DWORD)sizeof(di)) ? 1u : 0u;
                PROBE_END();
                CloseHandle(hdro);
            }
            SetFileAttributesW(fC, FILE_ATTRIBUTE_NORMAL);

            PROBE_BEGIN("p8.fs.setfi.bogus_handle");
                P8_FILE_EOF_INFO eof; eof.EndOfFile.QuadPart = 1;
                _ret = pSetFI(g_bogus_h, 6, &eof, (DWORD)sizeof(eof)) ? 1u : 0u;
            PROBE_END();

            DeleteFileW(fA); DeleteFileW(fB); DeleteFileW(fC); DeleteFileW(fD);
        }
    }

    /* ---- D. LockFileEx / UnlockFileEx ---- */
    {
        WCHAR lf[MAX_PATH];
        swprintf(lf, MAX_PATH, L"%ls\\lock_test.dat", fdir);
        p8_write_small_file(lf, "0123456789012345678901234567890123456789", 40);

        HANDLE h1 = CreateFileW(lf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileW(lf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            PROBE_BEGIN("p8.fs.lock.shared_h1_ok");
                _ret = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.shared_h2_compatible");
                _ret = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.excl_h2_conflicts_shared");
                _ret = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov) ? 1u : 0u;
            PROBE_END();

            UnlockFileEx(h1, 0, 10, 0, &ov);
            UnlockFileEx(h2, 0, 10, 0, &ov);

            /* Exclusive lock [10..20) on h1 */
            ov.Offset = 10;
            PROBE_BEGIN("p8.fs.lock.excl_h1_10_20");
                _ret = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.partial_overlap_shared_fail");
                OVERLAPPED o2; memset(&o2, 0, sizeof(o2)); o2.Offset = 15;
                _ret = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o2) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.partial_overlap_excl_fail");
                OVERLAPPED o2; memset(&o2, 0, sizeof(o2)); o2.Offset = 15;
                _ret = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o2) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.adjacent_20_30_ok");
                OVERLAPPED o2; memset(&o2, 0, sizeof(o2)); o2.Offset = 20;
                BOOL ok = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &o2);
                if (ok) UnlockFileEx(h2, 0, 10, 0, &o2);
                _ret = ok ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.read_h2_blocked_33");
                SetFilePointer(h2, 12, NULL, FILE_BEGIN);
                char rb[4]; DWORD br = 0;
                _ret = ReadFile(h2, rb, 4, &br, NULL) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.write_h2_blocked_33");
                SetFilePointer(h2, 12, NULL, FILE_BEGIN);
                DWORD bw = 0;
                _ret = WriteFile(h2, "abcd", 4, &bw, NULL) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.read_h1_owner_ok");
                SetFilePointer(h1, 12, NULL, FILE_BEGIN);
                char rb[4]; DWORD br = 0;
                BOOL ok = ReadFile(h1, rb, 4, &br, NULL);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "br=%lu", (unsigned long)br);
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.unlock_unmatched_158");
                OVERLAPPED o3; memset(&o3, 0, sizeof(o3)); o3.Offset = 100;
                _ret = UnlockFileEx(h1, 0, 10, 0, &o3) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.unlock_partial_158");
                OVERLAPPED o3; memset(&o3, 0, sizeof(o3)); o3.Offset = 10;
                _ret = UnlockFileEx(h1, 0, 5, 0, &o3) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.lock.unlock_exact_and_relock");
                BOOL u = UnlockFileEx(h1, 0, 10, 0, &ov);
                BOOL r = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov);
                if (r) UnlockFileEx(h2, 0, 10, 0, &ov);
                _ret = (u && r) ? 1u : 0u;
            PROBE_END();
        }
        PROBE_BEGIN("p8.fs.lock.bogus_handle");
            OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
            _ret = LockFileEx(g_bogus_h, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &ov) ? 1u : 0u;
        PROBE_END();
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(lf);
    }

    /* ---- E. CreateHardLinkW ---- */
    {
        WCHAR hl_src[MAX_PATH], hl_dst[MAX_PATH], hl_miss[MAX_PATH], hl_dst2[MAX_PATH];
        swprintf(hl_src,  MAX_PATH, L"%ls\\hl_src.txt", fdir);
        swprintf(hl_dst,  MAX_PATH, L"%ls\\hl_dst.txt", fdir);
        swprintf(hl_miss, MAX_PATH, L"%ls\\hl_no_such.txt", fdir);
        swprintf(hl_dst2, MAX_PATH, L"%ls\\hl_dst2.txt", fdir);
        p8_write_small_file(hl_src, "hardlink!", 9);

        PROBE_BEGIN("p8.fs.hardlink.create_nlinks_2");
            BOOL ok = CreateHardLinkW(hl_dst, hl_src, NULL);
            DWORD nl = 0;
            HANDLE h = CreateFileW(hl_dst, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                BY_HANDLE_FILE_INFORMATION bhfi;
                if (GetFileInformationByHandle(h, &bhfi)) nl = bhfi.nNumberOfLinks;
                CloseHandle(h);
            }
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nl=%lu", (unsigned long)nl);
        PROBE_END();

        PROBE_BEGIN("p8.fs.hardlink.exists_183");
            _ret = CreateHardLinkW(hl_dst, hl_src, NULL) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.fs.hardlink.missing_src_2");
            _ret = CreateHardLinkW(hl_dst2, hl_miss, NULL) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.fs.hardlink.dir_src_5");
            _ret = CreateHardLinkW(hl_dst2, fdir, NULL) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.fs.hardlink.delete_src_leaves_dst_nl1");
            DeleteFileW(hl_src);
            DWORD nl = 0;
            char rb[16]; DWORD br = 0;
            memset(rb, 0, sizeof(rb));
            HANDLE h = CreateFileW(hl_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                BY_HANDLE_FILE_INFORMATION bhfi;
                if (GetFileInformationByHandle(h, &bhfi)) nl = bhfi.nNumberOfLinks;
                ReadFile(h, rb, 9, &br, NULL);
                CloseHandle(h);
            }
            _ret = (nl == 1 && br == 9 && memcmp(rb, "hardlink!", 9) == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "nl=%lu", (unsigned long)nl);
        PROBE_END();

        DeleteFileW(hl_src); DeleteFileW(hl_dst); DeleteFileW(hl_dst2);
    }

    /* ---- F. \\?\ Extended Path, NUL, Volume, DiskFreeSpace, FindFirstFileExW, Dir/Move/Copy/Seek ---- */
    {
        WCHAR f_ext[MAX_PATH], ext_p[MAX_PATH + 16];
        swprintf(f_ext, MAX_PATH, L"%ls\\ext_read.txt", fdir);
        p8_write_small_file(f_ext, "hello", 5);
        swprintf(ext_p, MAX_PATH + 16, L"\\\\?\\%ls", f_ext);

        PROBE_BEGIN("p8.fs.path.ext_open_read");
            HANDLE h = CreateFileW(ext_p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            char rb[16]; DWORD br = 0; memset(rb, 0, sizeof(rb));
            if (h != INVALID_HANDLE_VALUE) {
                ReadFile(h, rb, 5, &br, NULL);
                CloseHandle(h);
            }
            _ret = (h != INVALID_HANDLE_VALUE && br == 5 && memcmp(rb, "hello", 5) == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p8.fs.path.ext_getattr");
            DWORD a = GetFileAttributesW(ext_p);
            _ret = (a != INVALID_FILE_ATTRIBUTES) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.fs.nul.open_rw_type");
            HANDLE h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD ft = 0, bw = 0, br = 99;
            BOOL wok = FALSE, rok = FALSE;
            char rb[8];
            if (h != INVALID_HANDLE_VALUE) {
                ft = GetFileType(h);
                wok = WriteFile(h, "hello", 5, &bw, NULL);
                rok = ReadFile(h, rb, 5, &br, NULL);
                CloseHandle(h);
            }
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ft=%lu w=%d,%lu r=%d,%lu",
                     (unsigned long)ft, wok ? 1 : 0, (unsigned long)bw, rok ? 1 : 0, (unsigned long)br);
        PROBE_END();

        PROBE_BEGIN("p8.fs.nul.dev_prefix_open");
            HANDLE h = CreateFileW(L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD ft = (h != INVALID_HANDLE_VALUE) ? GetFileType(h) : 0;
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ft=%lu", (unsigned long)ft);
        PROBE_END();

        WCHAR root_p[8];
        root_p[0] = g_tmp_dir[0]; root_p[1] = L':'; root_p[2] = L'\\'; root_p[3] = 0;
        PROBE_BEGIN("p8.fs.vol.info_root_ok");
            WCHAR vn[64], fsn[64]; DWORD ser = 0, mc = 0, fl = 0;
            vn[0] = 0; fsn[0] = 0;
            BOOL ok = GetVolumeInformationW(root_p, vn, 64, &ser, &mc, &fl, fsn, 64);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "mc=%lu fsne=%d", (unsigned long)mc, fsn[0] != 0 ? 1 : 0);
        PROBE_END();

        WCHAR nonroot_p[MAX_PATH + 4];
        swprintf(nonroot_p, MAX_PATH + 4, L"%ls\\", fdir);
        PROBE_BEGIN("p8.fs.vol.info_nonroot_144");
            WCHAR vn[64], fsn[64]; DWORD ser = 0, mc = 0, fl = 0;
            _ret = GetVolumeInformationW(nonroot_p, vn, 64, &ser, &mc, &fl, fsn, 64) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p8.fs.disk.free_space_ok");
            ULARGE_INTEGER av, tot, fr;
            av.QuadPart = tot.QuadPart = fr.QuadPart = 0;
            BOOL ok = GetDiskFreeSpaceExW(fdir, &av, &tot, &fr);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "sane=%d", (tot.QuadPart > 0 && fr.QuadPart <= tot.QuadPart && av.QuadPart <= tot.QuadPart) ? 1 : 0);
        PROBE_END();

        WCHAR miss_d[MAX_PATH];
        swprintf(miss_d, MAX_PATH, L"%ls\\__NoDirP8__", fdir);
        PROBE_BEGIN("p8.fs.disk.free_space_missing_3");
            ULARGE_INTEGER av, tot, fr;
            _ret = GetDiskFreeSpaceExW(miss_d, &av, &tot, &fr) ? 1u : 0u;
        PROBE_END();

        /* FindFirstFileExW */
        WCHAR pat_md[MAX_PATH], pat_mf[MAX_PATH];
        swprintf(pat_md, MAX_PATH, L"%ls\\__NoDirP8__\\*", fdir);
        swprintf(pat_mf, MAX_PATH, L"%ls\\__NoFileP8__.txt", fdir);

        PROBE_BEGIN("p8.fs.find.missing_dir_3");
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileExW(pat_md, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) FindClose(h);
        PROBE_END();

        PROBE_BEGIN("p8.fs.find.missing_file_2");
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileExW(pat_mf, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) FindClose(h);
        PROBE_END();

        PROBE_BEGIN("p8.fs.find.existing_basic");
            WIN32_FIND_DATAW fd; memset(&fd, 0, sizeof(fd));
            HANDLE h = FindFirstFileExW(f_ext, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
            int ok = (h != INVALID_HANDLE_VALUE && fd.nFileSizeLow == 5 && fd.cAlternateFileName[0] == 0) ? 1 : 0;
            if (h != INVALID_HANDLE_VALUE) FindClose(h);
            _ret = (uint32_t)ok;
        PROBE_END();

        PROBE_BEGIN("p8.fs.find.bad_info_level");
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileExW(f_ext, (FINDEX_INFO_LEVELS)99, &fd, FindExSearchNameMatch, NULL, 0);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) FindClose(h);
        PROBE_END();

        PROBE_BEGIN("p8.fs.find.bad_search_op");
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileExW(f_ext, FindExInfoStandard, &fd, (FINDEX_SEARCH_OPS)99, NULL, 0);
            _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
            if (h != INVALID_HANDLE_VALUE) FindClose(h);
        PROBE_END();

        /* CreateDirectoryW / RemoveDirectoryW */
        {
            WCHAR d1[MAX_PATH], d_sub[MAX_PATH], d_mp[MAX_PATH], d_miss[MAX_PATH];
            swprintf(d1,     MAX_PATH, L"%ls\\dir1", fdir);
            swprintf(d_sub,  MAX_PATH, L"%ls\\dir1\\child", fdir);
            swprintf(d_mp,   MAX_PATH, L"%ls\\__NoParentP8__\\x", fdir);
            swprintf(d_miss, MAX_PATH, L"%ls\\__NoDirRemP8__", fdir);

            PROBE_BEGIN("p8.fs.dir.create_ok");
                _ret = CreateDirectoryW(d1, NULL) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.dir.create_exists_183");
                _ret = CreateDirectoryW(d1, NULL) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.dir.create_missing_parent_3");
                _ret = CreateDirectoryW(d_mp, NULL) ? 1u : 0u;
            PROBE_END();

            CreateDirectoryW(d_sub, NULL);
            PROBE_BEGIN("p8.fs.dir.remove_nonempty_145");
                _ret = RemoveDirectoryW(d1) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.dir.remove_missing_2");
                _ret = RemoveDirectoryW(d_miss) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.dir.remove_file_267");
                _ret = RemoveDirectoryW(f_ext) ? 1u : 0u;
            PROBE_END();

            RemoveDirectoryW(d_sub);
            RemoveDirectoryW(d1);
        }

        /* MoveFileExW & CopyFileW */
        {
            WCHAR m1[MAX_PATH], m2[MAX_PATH], m3[MAX_PATH], m_miss[MAX_PATH], m_baddst[MAX_PATH];
            swprintf(m1,       MAX_PATH, L"%ls\\mv1.txt", fdir);
            swprintf(m2,       MAX_PATH, L"%ls\\mv2.txt", fdir);
            swprintf(m3,       MAX_PATH, L"%ls\\mv3.txt", fdir);
            swprintf(m_miss,   MAX_PATH, L"%ls\\mv_no.txt", fdir);
            swprintf(m_baddst, MAX_PATH, L"%ls\\__NoMvDir__\\x.txt", fdir);
            p8_write_small_file(m1, "mvdata", 6);
            p8_write_small_file(m3, "olddst", 6);

            PROBE_BEGIN("p8.fs.move.new_ok");
                _ret = MoveFileExW(m1, m2, 0) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.move.exists_noreplace_183");
                _ret = MoveFileExW(m2, m3, 0) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.move.exists_replace_ok");
                _ret = MoveFileExW(m2, m3, MOVEFILE_REPLACE_EXISTING) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.move.missing_src_2");
                _ret = MoveFileExW(m_miss, m2, 0) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.move.missing_dst_dir_3");
                _ret = MoveFileExW(m3, m_baddst, 0) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.copy.new_ok");
                _ret = CopyFileW(m3, m2, TRUE) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.copy.fail_if_exists_80");
                _ret = CopyFileW(m3, m2, TRUE) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.copy.overwrite_ok");
                _ret = CopyFileW(m3, m2, FALSE) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p8.fs.copy.missing_src_2");
                _ret = CopyFileW(m_miss, m1, FALSE) ? 1u : 0u;
            PROBE_END();

            DeleteFileW(m1); DeleteFileW(m2); DeleteFileW(m3);
        }

        /* SetFilePointerEx */
        {
            HANDLE hs = CreateFileW(f_ext, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hs != INVALID_HANDLE_VALUE) {
                PROBE_BEGIN("p8.fs.seek.begin_2");
                    LARGE_INTEGER mv, np; mv.QuadPart = 2; np.QuadPart = -1;
                    BOOL ok = SetFilePointerEx(hs, mv, &np, FILE_BEGIN);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pos=%lld", (long long)np.QuadPart);
                PROBE_END();

                PROBE_BEGIN("p8.fs.seek.current_plus_2");
                    LARGE_INTEGER mv, np; mv.QuadPart = 2; np.QuadPart = -1;
                    BOOL ok = SetFilePointerEx(hs, mv, &np, FILE_CURRENT);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pos=%lld", (long long)np.QuadPart);
                PROBE_END();

                PROBE_BEGIN("p8.fs.seek.end_minus_1");
                    LARGE_INTEGER mv, np; mv.QuadPart = -1; np.QuadPart = -1;
                    BOOL ok = SetFilePointerEx(hs, mv, &np, FILE_END);
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pos=%lld", (long long)np.QuadPart);
                PROBE_END();

                PROBE_BEGIN("p8.fs.seek.negative_before_0_131");
                    LARGE_INTEGER mv, np; mv.QuadPart = -10; np.QuadPart = -1;
                    _ret = SetFilePointerEx(hs, mv, &np, FILE_BEGIN) ? 1u : 0u;
                PROBE_END();

                PROBE_BEGIN("p8.fs.seek.bad_method_87");
                    LARGE_INTEGER mv, np; mv.QuadPart = 0; np.QuadPart = -1;
                    _ret = SetFilePointerEx(hs, mv, &np, 99) ? 1u : 0u;
                PROBE_END();

                CloseHandle(hs);
            }
            PROBE_BEGIN("p8.fs.seek.bogus_handle");
                LARGE_INTEGER mv, np; mv.QuadPart = 0;
                _ret = SetFilePointerEx(g_bogus_h, mv, &np, FILE_BEGIN) ? 1u : 0u;
            PROBE_END();
        }

        DeleteFileW(f_ext);
    }
    RemoveDirectoryW(fdir);

    /* ---- G. Registry Deep Semantics ---- */
    {
        typedef LSTATUS (WINAPI *fn_RegDeleteTreeW)(HKEY, LPCWSTR);
        typedef LSTATUS (WINAPI *fn_RegGetValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
        typedef LSTATUS (WINAPI *fn_RegDeleteKeyExW)(HKEY, LPCWSTR, REGSAM, DWORD);
        typedef NTSTATUS (NTAPI *fn_NtQueryKey)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        typedef NTSTATUS (NTAPI *fn_NtEnumKey)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
        typedef NTSTATUS (NTAPI *fn_NtEnumValKey)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);

        fn_RegDeleteTreeW  pDelTree = (fn_RegDeleteTreeW)gpa("advapi32.dll", "RegDeleteTreeW");
        fn_RegGetValueW    pGetVal  = (fn_RegGetValueW)gpa("advapi32.dll", "RegGetValueW");
        fn_RegDeleteKeyExW pDelEx   = (fn_RegDeleteKeyExW)gpa("advapi32.dll", "RegDeleteKeyExW");
        fn_NtQueryKey      pNtQK    = (fn_NtQueryKey)gpa("ntdll.dll", "NtQueryKey");
        fn_NtEnumKey       pNtEK    = (fn_NtEnumKey)gpa("ntdll.dll", "NtEnumerateKey");
        fn_NtEnumValKey    pNtEVK   = (fn_NtEnumValKey)gpa("ntdll.dll", "NtEnumerateValueKey");

        WCHAR base_sub[128];
        swprintf(base_sub, 128, L"Software\\TitaniaOracleP8_%lu", (unsigned long)pid);
        if (pDelTree) pDelTree(HKEY_CURRENT_USER, base_sub);

        HKEY volatile hBase = NULL;
        PROBE_BEGIN("p8.reg.create.disp_new");
            DWORD disp = 0;
            LSTATUS st = RegCreateKeyExW(HKEY_CURRENT_USER, base_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, (PHKEY)&hBase, &disp);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "disp=%lu", (unsigned long)disp);
        PROBE_END();

        PROBE_BEGIN("p8.reg.create.disp_existing");
            HKEY hk = NULL; DWORD disp = 0;
            LSTATUS st = RegCreateKeyExW(HKEY_CURRENT_USER, base_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp);
            if (hk) RegCloseKey(hk);
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "disp=%lu", (unsigned long)disp);
        PROBE_END();

        if (hBase) {
            /* REG_OPTION_VOLATILE */
            HKEY volatile hVol = NULL;
            PROBE_BEGIN("p8.reg.volatile.create_parent");
                DWORD disp = 0;
                LSTATUS st = RegCreateKeyExW(hBase, L"VolParent", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, (PHKEY)&hVol, &disp);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "disp=%lu", (unsigned long)disp);
            PROBE_END();

            if (hVol) {
                PROBE_BEGIN("p8.reg.volatile.nonvol_child_1021");
                    HKEY hc = NULL; DWORD disp = 0;
                    LSTATUS st = RegCreateKeyExW(hVol, L"BadChild", 0, NULL, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL, &hc, &disp);
                    if (hc) RegCloseKey(hc);
                    _ret = (uint32_t)st;
                PROBE_END();

                PROBE_BEGIN("p8.reg.volatile.vol_child_ok");
                    HKEY hc = NULL; DWORD disp = 0;
                    LSTATUS st = RegCreateKeyExW(hVol, L"GoodChild", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hc, &disp);
                    if (hc) RegCloseKey(hc);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "disp=%lu", (unsigned long)disp);
                PROBE_END();

                RegCloseKey(hVol);
            }

            /* RegDeleteKeyExW non-empty (5) vs RegDeleteTreeW (0) */
            {
                HKEY hDelP = NULL, hDelC = NULL;
                RegCreateKeyExW(hBase, L"DelParent", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDelP, NULL);
                if (hDelP) {
                    RegCreateKeyExW(hDelP, L"DelChild", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDelC, NULL);
                    if (hDelC) RegCloseKey(hDelC);
                    RegCloseKey(hDelP);
                }

                if (pDelEx) {
                    PROBE_BEGIN("p8.reg.delkeyex.nonempty_5");
                        _ret = (uint32_t)pDelEx(hBase, L"DelParent", 0, 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.delkeyex.missing_2");
                        _ret = (uint32_t)pDelEx(hBase, L"NoSuchKeyP8", 0, 0);
                    PROBE_END();
                }

                if (pDelTree) {
                    PROBE_BEGIN("p8.reg.deltree.nonempty_ok");
                        LSTATUS st = pDelTree(hBase, L"DelParent");
                        HKEY chk = NULL;
                        LSTATUS st2 = RegOpenKeyExW(hBase, L"DelParent", 0, KEY_READ, &chk);
                        if (chk) RegCloseKey(chk);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "after=%ld", (long)st2);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.deltree.missing_2");
                        _ret = (uint32_t)pDelTree(hBase, L"NoSuchKeyP8");
                    PROBE_END();
                }

                HKEY hLeaf = NULL;
                RegCreateKeyExW(hBase, L"LeafKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hLeaf, NULL);
                if (hLeaf) RegCloseKey(hLeaf);
                if (pDelEx) {
                    PROBE_BEGIN("p8.reg.delkeyex.leaf_ok");
                        _ret = (uint32_t)pDelEx(hBase, L"LeafKey", 0, 0);
                    PROBE_END();
                }
            }

            /* Values for RegGetValueW & RegQueryValueExW */
            {
                const WCHAR sz_v[] = L"hello";
                const WCHAR exp_v[] = L"%SystemRoot%\\x";
                DWORD dw_v = 0x12345678u;
                const WCHAR msz_v[] = L"one\0two\0";
                const BYTE bin_v[4] = { 1, 2, 3, 4 };
                RegSetValueExW(hBase, L"v_sz",  0, REG_SZ,        (const BYTE *)sz_v,  sizeof(sz_v));
                RegSetValueExW(hBase, L"v_exp", 0, REG_EXPAND_SZ, (const BYTE *)exp_v, sizeof(exp_v));
                RegSetValueExW(hBase, L"v_dw",  0, REG_DWORD,     (const BYTE *)&dw_v, sizeof(dw_v));
                RegSetValueExW(hBase, L"v_msz", 0, REG_MULTI_SZ,  (const BYTE *)msz_v, sizeof(msz_v));
                RegSetValueExW(hBase, L"v_bin", 0, REG_BINARY,    bin_v,               sizeof(bin_v));

                if (pGetVal) {
                    PROBE_BEGIN("p8.reg.getval.sz_ok");
                        WCHAR b[32]; DWORD ty = 0, cb = sizeof(b);
                        LSTATUS st = pGetVal(hBase, NULL, L"v_sz", 0x00000002u /*RRF_RT_REG_SZ*/, &ty, b, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu eq=%d", (unsigned long)ty, (unsigned long)cb, wcscmp(b, L"hello") == 0 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.sz_as_dword_1630");
                        DWORD out = 0, cb = sizeof(out);
                        _ret = (uint32_t)pGetVal(hBase, NULL, L"v_sz", 0x00000010u /*RRF_RT_REG_DWORD*/, NULL, &out, &cb);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.dword_ok");
                        DWORD out = 0, ty = 0, cb = sizeof(out);
                        LSTATUS st = pGetVal(hBase, NULL, L"v_dw", 0x00000010u, &ty, &out, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "ty=%lu v=0x%lx", (unsigned long)ty, (unsigned long)out);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.dword_as_sz_1630");
                        WCHAR b[32]; DWORD cb = sizeof(b);
                        _ret = (uint32_t)pGetVal(hBase, NULL, L"v_dw", 0x00000002u, NULL, b, &cb);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.expand_auto");
                        WCHAR b[260]; DWORD ty = 0, cb = sizeof(b); b[0] = 0;
                        LSTATUS st = pGetVal(hBase, NULL, L"v_exp", 0x00000002u /*RRF_RT_REG_SZ*/, &ty, b, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "ty=%lu exp=%d", (unsigned long)ty, (b[0] != 0 && b[0] != L'%') ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.expand_noexpand");
                        WCHAR b[260]; DWORD ty = 0, cb = sizeof(b); b[0] = 0;
                        LSTATUS st = pGetVal(hBase, NULL, L"v_exp", 0x00000004u | 0x10000000u /*RRF_RT_REG_EXPAND_SZ|RRF_NOEXPAND*/, &ty, b, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "ty=%lu raw=%d", (unsigned long)ty, wcscmp(b, exp_v) == 0 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.expand_without_noexpand_87");
                        WCHAR b[260]; DWORD cb = sizeof(b);
                        _ret = (uint32_t)pGetVal(hBase, NULL, L"v_exp", 0x00000004u /*RRF_RT_REG_EXPAND_SZ*/, NULL, b, &cb);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.multi_sz_ok");
                        WCHAR b[32]; DWORD ty = 0, cb = sizeof(b);
                        LSTATUS st = pGetVal(hBase, NULL, L"v_msz", 0x00000020u /*RRF_RT_REG_MULTI_SZ*/, &ty, b, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu eq=%d",
                                 (unsigned long)ty, (unsigned long)cb, memcmp(b, msz_v, sizeof(msz_v)) == 0 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.binary_ok");
                        BYTE b[16]; DWORD ty = 0, cb = sizeof(b);
                        LSTATUS st = pGetVal(hBase, NULL, L"v_bin", 0x00000008u /*RRF_RT_REG_BINARY*/, &ty, b, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu eq=%d",
                                 (unsigned long)ty, (unsigned long)cb, memcmp(b, bin_v, 4) == 0 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.small_buf_zeroonfail");
                        BYTE b[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
                        DWORD cb = 4;
                        LSTATUS st = pGetVal(hBase, NULL, L"v_sz", 0x00000002u | 0x20000000u /*RRF_ZEROONFAILURE*/, NULL, b, &cb);
                        int z = (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0) ? 1 : 0;
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "cb=%lu z=%d", (unsigned long)cb, z);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.getval.missing_2");
                        WCHAR b[16]; DWORD cb = sizeof(b);
                        _ret = (uint32_t)pGetVal(hBase, NULL, L"v_missing", 0x0000FFFFu, NULL, b, &cb);
                    PROBE_END();
                }

                /* RegQueryValueExW small-buffer exact lpcbData */
                PROBE_BEGIN("p8.reg.qve.sz_cb0_234");
                    BYTE b[4]; DWORD ty = 0, cb = 0;
                    LSTATUS st = RegQueryValueExW(hBase, L"v_sz", NULL, &ty, b, &cb);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu", (unsigned long)ty, (unsigned long)cb);
                PROBE_END();

                PROBE_BEGIN("p8.reg.qve.sz_cb4_234");
                    BYTE b[4]; DWORD ty = 0, cb = 4;
                    LSTATUS st = RegQueryValueExW(hBase, L"v_sz", NULL, &ty, b, &cb);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu", (unsigned long)ty, (unsigned long)cb);
                PROBE_END();

                PROBE_BEGIN("p8.reg.qve.sz_null_data_0");
                    DWORD ty = 0, cb = 0;
                    LSTATUS st = RegQueryValueExW(hBase, L"v_sz", NULL, &ty, NULL, &cb);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu", (unsigned long)ty, (unsigned long)cb);
                PROBE_END();

                PROBE_BEGIN("p8.reg.qve.dw_cb2_234");
                    BYTE b[2]; DWORD ty = 0, cb = 2;
                    LSTATUS st = RegQueryValueExW(hBase, L"v_dw", NULL, &ty, b, &cb);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu", (unsigned long)ty, (unsigned long)cb);
                PROBE_END();

                PROBE_BEGIN("p8.reg.qve.msz_cb4_234");
                    BYTE b[4]; DWORD ty = 0, cb = 4;
                    LSTATUS st = RegQueryValueExW(hBase, L"v_msz", NULL, &ty, b, &cb);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "ty=%lu cb=%lu", (unsigned long)ty, (unsigned long)cb);
                PROBE_END();

                PROBE_BEGIN("p8.reg.qve.missing_2");
                    BYTE b[16]; DWORD cb = sizeof(b);
                    _ret = (uint32_t)RegQueryValueExW(hBase, L"v_missing", NULL, NULL, b, &cb);
                PROBE_END();
            }

            /* RegNotifyChangeKeyValue async event */
            {
                HKEY hNot = NULL;
                RegCreateKeyExW(hBase, L"NotifyKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hNot, NULL);
                if (hNot) {
                    PROBE_BEGIN("p8.reg.notify.async_null_event_87");
                        _ret = (uint32_t)RegNotifyChangeKeyValue(hNot, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, TRUE);
                    PROBE_END();

                    HANDLE evN = CreateEventW(NULL, TRUE, FALSE, NULL);
                    if (evN) {
                        PROBE_BEGIN("p8.reg.notify.async_value_write");
                            LSTATUS st = RegNotifyChangeKeyValue(hNot, FALSE, REG_NOTIFY_CHANGE_LAST_SET, evN, TRUE);
                            DWORD w0 = WaitForSingleObject(evN, 0);
                            DWORD v = 1;
                            RegSetValueExW(hNot, L"n1", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
                            DWORD w1 = WaitForSingleObject(evN, 2000);
                            _ret = (uint32_t)st;
                            snprintf(_extra, sizeof(_extra), "w0=%lu w1=%lu", (unsigned long)w0, (unsigned long)w1);
                        PROBE_END();

                        ResetEvent(evN);
                        PROBE_BEGIN("p8.reg.notify.async_subkey_create");
                            LSTATUS st = RegNotifyChangeKeyValue(hNot, FALSE, REG_NOTIFY_CHANGE_NAME, evN, TRUE);
                            HKEY hSub = NULL;
                            RegCreateKeyExW(hNot, L"SubN", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSub, NULL);
                            if (hSub) RegCloseKey(hSub);
                            DWORD w1 = WaitForSingleObject(evN, 2000);
                            _ret = (uint32_t)st;
                            snprintf(_extra, sizeof(_extra), "w1=%lu", (unsigned long)w1);
                        PROBE_END();

                        ResetEvent(evN);
                        PROBE_BEGIN("p8.reg.notify.close_signals_event");
                            LSTATUS st = RegNotifyChangeKeyValue(hNot, FALSE, REG_NOTIFY_CHANGE_LAST_SET, evN, TRUE);
                            RegCloseKey(hNot);
                            hNot = NULL;
                            DWORD w1 = WaitForSingleObject(evN, 2000);
                            _ret = (uint32_t)st;
                            snprintf(_extra, sizeof(_extra), "w1=%lu", (unsigned long)w1);
                        PROBE_END();

                        CloseHandle(evN);
                    }
                    if (hNot) RegCloseKey(hNot);
                }
            }

            /* KEY_WOW64_64KEY / KEY_WOW64_32KEY */
            {
                PROBE_BEGIN("p8.reg.wow64.hklm_64");
                    HKEY hk = NULL;
                    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ | KEY_WOW64_64KEY, &hk);
                    if (hk) RegCloseKey(hk);
                    _ret = (uint32_t)st;
                PROBE_END();

                PROBE_BEGIN("p8.reg.wow64.hklm_32");
                    HKEY hk = NULL;
                    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ | KEY_WOW64_32KEY, &hk);
                    if (hk) RegCloseKey(hk);
                    _ret = (uint32_t)st;
                PROBE_END();

                PROBE_BEGIN("p8.reg.wow64.hklm_both_87");
                    HKEY hk = NULL;
                    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ | KEY_WOW64_64KEY | KEY_WOW64_32KEY, &hk);
                    if (hk) RegCloseKey(hk);
                    _ret = (uint32_t)st;
                PROBE_END();

                PROBE_BEGIN("p8.reg.wow64.hkcu_shared_64_to_32");
                    WCHAR wp[160];
                    swprintf(wp, 160, L"%ls\\WowShared", base_sub);
                    HKEY h64 = NULL, h32 = NULL;
                    LSTATUS s1 = RegCreateKeyExW(HKEY_CURRENT_USER, wp, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &h64, NULL);
                    LSTATUS s2 = RegOpenKeyExW(HKEY_CURRENT_USER, wp, 0, KEY_READ | KEY_WOW64_32KEY, &h32);
                    if (h32) RegCloseKey(h32);
                    if (h64) RegCloseKey(h64);
                    _ret = (uint32_t)(s1 == 0 ? s2 : s1);
                PROBE_END();
            }

            /* NtQueryKey / NtEnumerateKey / NtEnumerateValueKey exact status & ResultLength */
            if (pNtQK && pNtEK && pNtEVK) {
                HKEY hFix = NULL, hSubA = NULL;
                RegCreateKeyExW(hBase, L"FixedKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hFix, NULL);
                if (hFix) {
                    RegCreateKeyExW(hFix, L"SubA", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSubA, NULL);
                    if (hSubA) RegCloseKey(hSubA);
                    DWORD v = 0x42u;
                    RegSetValueExW(hFix, L"ValA", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));

                    unsigned char nb[512];
                    ULONG rl = 0;

                    /* NtQueryKey */
                    PROBE_BEGIN("p8.reg.ntqk.basic_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 0, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.basic_len16");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 0, nb, 16, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.basic_full");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 0, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.node_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 1, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.node_len24");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 1, nb, 24, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.node_full");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 1, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.full_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 2, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.full_ok");
                        rl = 0; memset(nb, 0, sizeof(nb));
                        NTSTATUS st = pNtQK((HANDLE)hFix, 2, nb, sizeof(nb), &rl);
                        ULONG sub_k = 0, vals = 0;
                        memcpy(&sub_k, nb + 20, 4);
                        memcpy(&vals, nb + 32, 4);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "rl=%lu sk=%lu vc=%lu", (unsigned long)rl, (unsigned long)sub_k, (unsigned long)vals);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.name_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 3, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "gt4=%d", rl > 4 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.name_len8");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 3, nb, 8, &rl);
                        snprintf(_extra, sizeof(_extra), "gt8=%d", rl > 8 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.name_full");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 3, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "gt16=%d", rl > 16 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.bad_class");
                        rl = 0;
                        _ret = (uint32_t)pNtQK((HANDLE)hFix, 99, nb, sizeof(nb), &rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntqk.bogus_handle");
                        rl = 0;
                        _ret = (uint32_t)pNtQK(g_bogus_h, 0, nb, sizeof(nb), &rl);
                    PROBE_END();

                    /* NtEnumerateKey */
                    PROBE_BEGIN("p8.reg.ntek.basic_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 0, 0, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.basic_len16");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 0, 0, nb, 16, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.basic_full");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 0, 0, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.node_full");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 0, 1, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.full_ok");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 0, 2, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.idx1_nomore");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 1, 0, nb, sizeof(nb), &rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.bad_class");
                        rl = 0;
                        _ret = (uint32_t)pNtEK((HANDLE)hFix, 0, 99, nb, sizeof(nb), &rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntek.bogus_handle");
                        rl = 0;
                        _ret = (uint32_t)pNtEK(g_bogus_h, 0, 0, nb, sizeof(nb), &rl);
                    PROBE_END();

                    /* NtEnumerateValueKey */
                    PROBE_BEGIN("p8.reg.ntevk.basic_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 0, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.basic_len12");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 0, nb, 12, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.basic_full");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 0, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.full_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 1, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.full_len20");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 1, nb, 20, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.full_ok");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 1, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.partial_len0");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 2, nb, 0, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.partial_len12");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 2, nb, 12, &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.partial_full");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 2, nb, sizeof(nb), &rl);
                        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.idx1_nomore");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 1, 0, nb, sizeof(nb), &rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.bad_class");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK((HANDLE)hFix, 0, 99, nb, sizeof(nb), &rl);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.ntevk.bogus_handle");
                        rl = 0;
                        _ret = (uint32_t)pNtEVK(g_bogus_h, 0, 0, nb, sizeof(nb), &rl);
                    PROBE_END();

                    /* Win32 RegQueryInfoKeyW / RegEnumKeyExW / RegEnumValueW on FixedKey */
                    PROBE_BEGIN("p8.reg.qinfo.fixedkey");
                        DWORD sk = 0, msk = 0, vc = 0, mvn = 0, mvd = 0;
                        LSTATUS st = RegQueryInfoKeyW(hFix, NULL, NULL, NULL, &sk, &msk, NULL, &vc, &mvn, &mvd, NULL, NULL);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "sk=%lu msk=%lu vc=%lu mvn=%lu mvd=%lu",
                                 (unsigned long)sk, (unsigned long)msk, (unsigned long)vc,
                                 (unsigned long)mvn, (unsigned long)mvd);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.enumk.idx0_ok");
                        WCHAR kn[32]; DWORD cch = 32;
                        LSTATUS st = RegEnumKeyExW(hFix, 0, kn, &cch, NULL, NULL, NULL, NULL);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "cch=%lu eq=%d", (unsigned long)cch, wcscmp(kn, L"SubA") == 0 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.enumk.idx0_small_buf_234");
                        WCHAR kn[2]; DWORD cch = 2;
                        _ret = (uint32_t)RegEnumKeyExW(hFix, 0, kn, &cch, NULL, NULL, NULL, NULL);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.enumk.idx1_259");
                        WCHAR kn[32]; DWORD cch = 32;
                        _ret = (uint32_t)RegEnumKeyExW(hFix, 1, kn, &cch, NULL, NULL, NULL, NULL);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.enumv.idx0_ok");
                        WCHAR vn[32]; DWORD cch = 32, ty = 0, cb = 4, dv = 0;
                        LSTATUS st = RegEnumValueW(hFix, 0, vn, &cch, NULL, &ty, (LPBYTE)&dv, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "cch=%lu ty=%lu dv=0x%lx eq=%d",
                                 (unsigned long)cch, (unsigned long)ty, (unsigned long)dv,
                                 wcscmp(vn, L"ValA") == 0 ? 1 : 0);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.enumv.idx0_small_data_234");
                        WCHAR vn[32]; DWORD cch = 32, ty = 0, cb = 2; BYTE db[2];
                        LSTATUS st = RegEnumValueW(hFix, 0, vn, &cch, NULL, &ty, db, &cb);
                        _ret = (uint32_t)st;
                        snprintf(_extra, sizeof(_extra), "cb=%lu", (unsigned long)cb);
                    PROBE_END();

                    PROBE_BEGIN("p8.reg.enumv.idx1_259");
                        WCHAR vn[32]; DWORD cch = 32;
                        _ret = (uint32_t)RegEnumValueW(hFix, 1, vn, &cch, NULL, NULL, NULL, NULL);
                    PROBE_END();

                    RegCloseKey(hFix);
                }
            }

            RegCloseKey(hBase);
        }

        if (pDelTree) pDelTree(HKEY_CURRENT_USER, base_sub);
    }
}

int main(int argc, char **argv)
{
    int child_rc = p7_run_child_mode(argc, argv);
    if (child_rc >= 0) return child_rc;
    child_rc = p8_run_child_mode(argc, argv);
    if (child_rc >= 0) return child_rc;
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, oracle_veh);
#endif
    /* Prepare deterministic temp directory & file */
    GetTempPathW(MAX_PATH, g_tmp_dir);
    size_t tl = wcslen(g_tmp_dir);
    if (tl > 0 && g_tmp_dir[tl - 1] == L'\\') g_tmp_dir[tl - 1] = 0;
    swprintf(g_tmp_file, MAX_PATH, L"%ls\\tt_oracle_tmp_%lu.txt", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    {
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(h, "hello", 5, &w, NULL); CloseHandle(h);
        }
    }
    {
        HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_closed_h = e;
        CloseHandle(e);
    }

    printf("# errcode_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));
    probe_ntdll();
    probe_kernel32();
    probe_advapi32();
    probe_user32_gdi32();
    probe_com_rpc();
    probe_net();
    probe_crypto();
    probe_misc_core();
    probe_weird_windows();
    probe_pass2_kernel();
    probe_pass2_reg_sec_crypto();
    probe_pass2_ui_gdi_gfx();
    probe_pass2_com_shell_net_crt();
    probe_pass3_syscalls_abi();
    probe_pass3_ordinals();
    probe_pass3_ntdll_deep();
    probe_pass3_kernel32_deep();
    probe_pass3_advapi_user_gdi();
    probe_pass3_com_shell_net_dx();
    probe_pass4_graphics();
    probe_pass5_media_sec_net_shell();
    probe_pass6_crt_com_ui_sys_media();
    probe_pass7_dup_inherit();
    probe_pass7_ntinfo_precedence();
    probe_pass7_context_thread();
    probe_pass7_exceptions();
    probe_pass7_async_io_apc();
    probe_pass7_vm_sections_exports();
    probe_pass7_sys_wmi_ns_ldr_net();
    probe_pass7_deep_extras();
    probe_pass8_surface();
    probe_pass8_proc_sync_sec();
    probe_pass8_fs_reg();

    DeleteFileW(g_tmp_file);
    return 0;
}
