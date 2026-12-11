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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _MSC_VER
#include <setjmp.h>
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
    return (void *)GetProcAddress(m, fn);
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

int main(void)
{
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

    DeleteFileW(g_tmp_file);
    return 0;
}
