/* Wave 957: Win11 10.0.26100 Oracle Passes 1-30 NT/SEH/Process/CRT residual parity:
 * 1. NtGetNextThread rejects flags=1 with STATUS_INVALID_PARAMETER (NtGetNextProcess still allows flags=1).
 * 2. UpdateProcThreadAttribute checks list capacity (ERROR_GEN_FAILURE) before duplicate attribute (ERROR_OBJECT_NAME_EXISTS).
 * 3. GetHandleContext / SetHandleContext exported on i386 only (ERROR_PROC_NOT_FOUND on x64).
 * 4. NtContinueEx & NtMapViewOfSectionEx / NtAllocateVirtualMemoryEx / MapViewOfFile3 / VirtualAlloc2 enforce
 *    8-byte alignment on KCONTINUE_ARGUMENT and MEM_EXTENDED_PARAMETER (STATUS_DATATYPE_MISALIGNMENT).
 * 5. CRT _wstat64 / _stat64 / _wstat32 / _stat32 / _wstat32i64 / _wstat64i32 (ucrtbase + msvcrt) on DOS devices
 *    ("NUL", "C:\\NUL") return 0 with mode 020000 and size 0 while rejecting "NUL\\" and missing parent dirs.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS               ((NTSTATUS_)0x00000000)
#define ST_DATATYPE_MISALIGNMENT ((NTSTATUS_)0x80000002)
#define ST_INVALID_PARAMETER     ((NTSTATUS_)0xC000000D)

typedef NTSTATUS_ (WINAPI *fn_NtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtGetNextProcess)(HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtContinueEx)(PCONTEXT, PVOID);
typedef NTSTATUS_ (WINAPI *fn_NtMapViewOfSectionEx)(HANDLE, HANDLE, PVOID *, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtAllocateVirtualMemoryEx)(HANDLE, PVOID *, PSIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef PVOID     (WINAPI *fn_MapViewOfFile3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef PVOID     (WINAPI *fn_VirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, PVOID, ULONG);

typedef struct {
    ULONG ContinueType;
    ULONG ContinueFlags;
    ULONGLONG Reserved[2];
} W957_KCONT_ARG;

typedef struct {
    ULONGLONG TypeAndReserved;
    union {
        ULONGLONG ULong64;
        PVOID Pointer;
        SIZE_T Size;
        HANDLE Handle;
        ULONG ULong;
    } u;
} W957_EXT_PARAM;

typedef struct { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int64_t size, atime, mtime, ctime; } W957_STAT64;
typedef struct { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int32_t size, atime, mtime, ctime; } W957_STAT32;
typedef struct { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int64_t size; int32_t atime, mtime, ctime; } W957_STAT32I64;
typedef struct { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int32_t size; int64_t atime, mtime, ctime; } W957_STAT64I32;

static void test_get_next_thread_flags(HMODULE nt)
{
    fn_NtGetNextThread pGNT = (fn_NtGetNextThread)(void *)GetProcAddress(nt, "NtGetNextThread");
    fn_NtGetNextProcess pGNP = (fn_NtGetNextProcess)(void *)GetProcAddress(nt, "NtGetNextProcess");
    CHK(pGNT && pGNP, "NtGetNextThread/Process exports");
    if (!pGNT || !pGNP) return;

    HANDLE h0 = NULL;
    NTSTATUS_ st0 = pGNT(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &h0);
    CHK(st0 == ST_SUCCESS && h0 != NULL, "NtGetNextThread flags=0 st=0x%lx h=%p", (unsigned long)st0, h0);
    if (h0) CloseHandle(h0);

    HANDLE h1 = (HANDLE)(uintptr_t)0xDEADu;
    NTSTATUS_ st1 = pGNT(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 1, &h1);
    CHK(st1 == ST_INVALID_PARAMETER && h1 == NULL, "NtGetNextThread flags=1 st=0x%lx h=%p", (unsigned long)st1, h1);

    HANDLE h2 = (HANDLE)(uintptr_t)0xDEADu;
    NTSTATUS_ st2 = pGNT(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 2, &h2);
    CHK(st2 == ST_INVALID_PARAMETER && h2 == NULL, "NtGetNextThread flags=2 st=0x%lx h=%p", (unsigned long)st2, h2);

    /* NtGetNextProcess still accepts flags=1 (reversed) and rejects flags=2 */
    HANDLE p1 = NULL;
    NTSTATUS_ sp1 = pGNP(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 1, &p1);
    CHK(sp1 == ST_SUCCESS && p1 != NULL, "NtGetNextProcess flags=1 st=0x%lx", (unsigned long)sp1);
    if (p1) CloseHandle(p1);

    HANDLE p2 = (HANDLE)(uintptr_t)0xDEADu;
    NTSTATUS_ sp2 = pGNP(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 2, &p2);
    CHK(sp2 == ST_INVALID_PARAMETER && p2 == NULL, "NtGetNextProcess flags=2 st=0x%lx h=%p", (unsigned long)sp2, p2);
}

static void test_ptal_overflow_precedence(void)
{
    HANDLE evA = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE evB = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHK(evA && evB, "CreateEventW");
    if (!evA || !evB) return;

    /* Count=1 list: second update with same attribute hits capacity (ERROR_GEN_FAILURE) before duplicate check */
    SIZE_T cb = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &cb);
    LPPROC_THREAD_ATTRIBUTE_LIST list1 = (LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1, cb);
    CHK(list1 && InitializeProcThreadAttributeList(list1, 1, 0, &cb), "init count=1");
    if (list1) {
        HANDLE ha[1] = { evA }, hb[1] = { evB };
        CHK(UpdateProcThreadAttribute(list1, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, ha, sizeof ha, NULL, NULL), "update 1/1");
        SetLastError(0);
        BOOL ok2 = UpdateProcThreadAttribute(list1, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, hb, sizeof hb, NULL, NULL);
        DWORD gle2 = GetLastError();
        CHK(!ok2 && gle2 == ERROR_GEN_FAILURE, "overflow duplicate gle=%lu want %lu", (unsigned long)gle2, (unsigned long)ERROR_GEN_FAILURE);
        DeleteProcThreadAttributeList(list1);
        free(list1);
    }

    /* Count=2 list: duplicate while not full still returns ERROR_OBJECT_NAME_EXISTS (698) */
    cb = 0;
    InitializeProcThreadAttributeList(NULL, 2, 0, &cb);
    LPPROC_THREAD_ATTRIBUTE_LIST list2 = (LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1, cb);
    CHK(list2 && InitializeProcThreadAttributeList(list2, 2, 0, &cb), "init count=2");
    if (list2) {
        HANDLE ha[1] = { evA }, hb[1] = { evB };
        CHK(UpdateProcThreadAttribute(list2, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, ha, sizeof ha, NULL, NULL), "update 1/2");
        SetLastError(0);
        BOOL ok2 = UpdateProcThreadAttribute(list2, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, hb, sizeof hb, NULL, NULL);
        DWORD gle2 = GetLastError();
        CHK(!ok2 && gle2 == 698u /* ERROR_OBJECT_NAME_EXISTS */, "non-full duplicate gle=%lu want 698", (unsigned long)gle2);
        DeleteProcThreadAttributeList(list2);
        free(list2);
    }

    CloseHandle(evA);
    CloseHandle(evB);
}

static void test_handle_context_arch(HMODULE k32)
{
    SetLastError(0);
    FARPROC pGHC = GetProcAddress(k32, "GetHandleContext");
    DWORD gle_g = GetLastError();
    SetLastError(0);
    FARPROC pSHC = GetProcAddress(k32, "SetHandleContext");
    DWORD gle_s = GetLastError();
#ifdef _WIN64
    CHK(pGHC == NULL && gle_g == ERROR_PROC_NOT_FOUND, "x64 GetHandleContext p=%p gle=%lu", (void *)pGHC, (unsigned long)gle_g);
    CHK(pSHC == NULL && gle_s == ERROR_PROC_NOT_FOUND, "x64 SetHandleContext p=%p gle=%lu", (void *)pSHC, (unsigned long)gle_s);
#else
    CHK(pGHC != NULL && pSHC != NULL, "x86 Get/SetHandleContext exported");
    if (pGHC && pSHC) {
        typedef DWORD (WINAPI *fn_GHC)(HANDLE);
        typedef BOOL  (WINAPI *fn_SHC)(HANDLE, DWORD);
        SetLastError(0);
        BOOL s = ((fn_SHC)(void *)pSHC)(GetCurrentProcess(), 1u);
        DWORD sgle = GetLastError();
        SetLastError(0);
        DWORD g = ((fn_GHC)(void *)pGHC)(GetCurrentProcess());
        DWORD ggle = GetLastError();
        CHK(!s && sgle == ERROR_CALL_NOT_IMPLEMENTED && g == 0 && ggle == ERROR_CALL_NOT_IMPLEMENTED,
            "x86 HandleContext s=%d/%lu g=%lu/%lu", s, (unsigned long)sgle, (unsigned long)g, (unsigned long)ggle);
    }
#endif
}

static void test_alignment_probes(HMODULE nt)
{
    fn_NtContinueEx pContEx = (fn_NtContinueEx)(void *)GetProcAddress(nt, "NtContinueEx");
    fn_NtMapViewOfSectionEx pMapEx = (fn_NtMapViewOfSectionEx)(void *)GetProcAddress(nt, "NtMapViewOfSectionEx");
    fn_NtAllocateVirtualMemoryEx pAllocEx = (fn_NtAllocateVirtualMemoryEx)(void *)GetProcAddress(nt, "NtAllocateVirtualMemoryEx");
    fn_NtUnmapViewOfSection pUnmap = (fn_NtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    fn_MapViewOfFile3 pMV3 = kb ? (fn_MapViewOfFile3)(void *)GetProcAddress(kb, "MapViewOfFile3") : NULL;
    fn_VirtualAlloc2 pVA2 = kb ? (fn_VirtualAlloc2)(void *)GetProcAddress(kb, "VirtualAlloc2") : NULL;

    /* 1. NtContinueEx pointer-alignment on KCONTINUE_ARGUMENT (Win11 26100 RUN28 JY.2 / p68 sweep446:
     *    8-byte aligned on x64, 4-byte aligned on x86; CONTEXT 16-byte aligned on both). */
    if (pContEx) {
        CONTEXT ctx __attribute__((aligned(16)));
        memset(&ctx, 0, sizeof ctx);
        unsigned char raw[sizeof(W957_KCONT_ARG) + 16];
        memset(raw, 0, sizeof raw);
        uintptr_t base = ((uintptr_t)raw + 7u) & ~(uintptr_t)7u;
        W957_KCONT_ARG *aligned = (W957_KCONT_ARG *)base;
        W957_KCONT_ARG *misaligned4 = (W957_KCONT_ARG *)(base + 4u);

        aligned->ContinueType = 99u; aligned->ContinueFlags = 0u;
        NTSTATUS_ st_a = pContEx(&ctx, aligned);
        CHK(st_a == ST_INVALID_PARAMETER, "NtContinueEx aligned bad_type st=0x%lx", (unsigned long)st_a);

        memcpy(misaligned4, aligned, sizeof *aligned);
        NTSTATUS_ st_m = pContEx(&ctx, misaligned4);
#ifdef _WIN64
        CHK(st_m == ST_DATATYPE_MISALIGNMENT, "NtContinueEx misaligned ka st=0x%lx", (unsigned long)st_m);
#else
        CHK(st_m == ST_INVALID_PARAMETER, "NtContinueEx x86 4B-aligned ka st=0x%lx", (unsigned long)st_m);
        W957_KCONT_ARG *misaligned2 = (W957_KCONT_ARG *)(base + 2u);
        memcpy(misaligned2, aligned, sizeof *aligned);
        NTSTATUS_ st_m2 = pContEx(&ctx, misaligned2);
        CHK(st_m2 == ST_DATATYPE_MISALIGNMENT, "NtContinueEx x86 2B-aligned ka st=0x%lx", (unsigned long)st_m2);
#endif
    }

    /* 2. NtMapViewOfSectionEx / NtAllocateVirtualMemoryEx / MapViewOfFile3 / VirtualAlloc2 8-byte alignment on MEM_EXTENDED_PARAMETER */
    HANDLE hSec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
    CHK(hSec != NULL, "CreateFileMappingW");
    if (hSec) {
        unsigned char raw[sizeof(W957_EXT_PARAM) + 16];
        memset(raw, 0, sizeof raw);
        uintptr_t base = ((uintptr_t)raw + 7u) & ~(uintptr_t)7u;
        W957_EXT_PARAM *ep_aligned = (W957_EXT_PARAM *)base;
        W957_EXT_PARAM *ep_misaligned = (W957_EXT_PARAM *)(base + 4u);

        if (pMapEx) {
            PVOID vb = NULL; SIZE_T vsz = 65536;
            NTSTATUS_ st_a = pMapEx(hSec, GetCurrentProcess(), &vb, NULL, &vsz, 0, PAGE_READWRITE, ep_aligned, 1);
            if (st_a == 0 && vb && pUnmap) pUnmap(GetCurrentProcess(), vb);
            CHK(st_a == ST_INVALID_PARAMETER, "NtMapViewOfSectionEx aligned invalid type st=0x%lx", (unsigned long)st_a);

            vb = NULL; vsz = 65536;
            NTSTATUS_ st_m = pMapEx(hSec, GetCurrentProcess(), &vb, NULL, &vsz, 0, PAGE_READWRITE, ep_misaligned, 1);
            if (st_m == 0 && vb && pUnmap) pUnmap(GetCurrentProcess(), vb);
            CHK(st_m == ST_DATATYPE_MISALIGNMENT, "NtMapViewOfSectionEx misaligned ep st=0x%lx", (unsigned long)st_m);
        }
        if (pAllocEx) {
            PVOID ab = NULL; SIZE_T asz = 65536;
            NTSTATUS_ st_m = pAllocEx(GetCurrentProcess(), &ab, &asz, MEM_RESERVE, PAGE_READWRITE, ep_misaligned, 1);
            if (st_m == 0 && ab) VirtualFree(ab, 0, MEM_RELEASE);
            CHK(st_m == ST_DATATYPE_MISALIGNMENT, "NtAllocateVirtualMemoryEx misaligned ep st=0x%lx", (unsigned long)st_m);
        }
        if (pMV3) {
            SetLastError(0);
            PVOID v = pMV3(hSec, GetCurrentProcess(), NULL, 0, 65536, 0, PAGE_READWRITE, ep_misaligned, 1);
            DWORD gle = GetLastError();
            if (v) UnmapViewOfFile(v);
            CHK(v == NULL && gle == ERROR_NOACCESS, "MapViewOfFile3 misaligned ep v=%p gle=%lu", v, (unsigned long)gle);
        }
        if (pVA2) {
            SetLastError(0);
            PVOID v = pVA2(GetCurrentProcess(), NULL, 65536, MEM_RESERVE, PAGE_READWRITE, ep_misaligned, 1);
            DWORD gle = GetLastError();
            if (v) VirtualFree(v, 0, MEM_RELEASE);
            CHK(v == NULL && gle == ERROR_NOACCESS, "VirtualAlloc2 misaligned ep v=%p gle=%lu", v, (unsigned long)gle);
        }
        CloseHandle(hSec);
    }
    if (kb) FreeLibrary(kb);
}

static void check_crt_stat_dll(const char *dll_name)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHK(m != NULL, "LoadLibrary(%s)", dll_name);
    if (!m) return;

    typedef int *(__cdecl *fn_errno)(void);
    typedef int (__cdecl *fn_wstat64)(const WCHAR *, W957_STAT64 *);
    typedef int (__cdecl *fn_stat64)(const char *, W957_STAT64 *);
    typedef int (__cdecl *fn_wstat32)(const WCHAR *, W957_STAT32 *);
    typedef int (__cdecl *fn_stat32)(const char *, W957_STAT32 *);
    typedef int (__cdecl *fn_wstat32i64)(const WCHAR *, W957_STAT32I64 *);
    typedef int (__cdecl *fn_wstat64i32)(const WCHAR *, W957_STAT64I32 *);

    fn_errno pErr = (fn_errno)(void *)GetProcAddress(m, "_errno");
    fn_wstat64 pW64 = (fn_wstat64)(void *)GetProcAddress(m, "_wstat64");
    fn_stat64 pA64 = (fn_stat64)(void *)GetProcAddress(m, "_stat64");
    fn_wstat32 pW32 = (fn_wstat32)(void *)GetProcAddress(m, "_wstat32");
    fn_stat32 pA32 = (fn_stat32)(void *)GetProcAddress(m, "_stat32");
    fn_wstat32i64 pW32i64 = (fn_wstat32i64)(void *)GetProcAddress(m, "_wstat32i64");
    fn_wstat64i32 pW64i32 = (fn_wstat64i32)(void *)GetProcAddress(m, "_wstat64i32");
    CHK(pErr && pW64 && pA64 && pW32 && pA32 && pW32i64 && pW64i32, "%s stat exports", dll_name);
    if (!pErr || !pW64 || !pA64 || !pW32 || !pA32 || !pW32i64 || !pW64i32) { FreeLibrary(m); return; }

    const unsigned short want_mode = !strcmp(dll_name, "ucrtbase.dll") ? 0x2000 : 0x81B6;

    W957_STAT64 s64;
    memset(&s64, 0xCC, sizeof s64);
    *pErr() = 0;
    int r = pW64(L"NUL", &s64);
    CHK(r == 0 && *pErr() == 0 && s64.mode == want_mode && s64.size == 0 && s64.nlink == 1,
        "%s _wstat64(NUL) r=%d errno=%d mode=0%o size=%lld", dll_name, r, *pErr(), s64.mode, (long long)s64.size);

    memset(&s64, 0xCC, sizeof s64);
    *pErr() = 0;
    r = pA64("NUL", &s64);
    CHK(r == 0 && *pErr() == 0 && s64.mode == want_mode && s64.size == 0,
        "%s _stat64(NUL) r=%d errno=%d mode=0%o", dll_name, r, *pErr(), s64.mode);

    memset(&s64, 0xCC, sizeof s64);
    *pErr() = 0;
    r = pW64(L"C:\\NUL", &s64);
    CHK(r == 0 && *pErr() == 0 && s64.mode == want_mode && s64.dev == 2 && s64.rdev == 2,
        "%s _wstat64(C:\\NUL) r=%d errno=%d mode=0%o dev=%u", dll_name, r, *pErr(), s64.mode, s64.dev);

    memset(&s64, 0, sizeof s64);
    *pErr() = 0;
    r = pW64(L"NUL\\", &s64);
    CHK(r == -1 && *pErr() == ENOENT, "%s _wstat64(NUL\\) r=%d errno=%d", dll_name, r, *pErr());

    memset(&s64, 0, sizeof s64);
    *pErr() = 0;
    r = pW64(L"C:\\tt_w957_no_such_dir\\NUL", &s64);
    CHK(r == -1 && *pErr() == ENOENT, "%s _wstat64(missing\\NUL) r=%d errno=%d", dll_name, r, *pErr());

    W957_STAT32 s32;
    memset(&s32, 0xCC, sizeof s32); *pErr() = 0;
    r = pW32(L"NUL", &s32);
    CHK(r == 0 && *pErr() == 0 && s32.mode == want_mode && s32.size == 0, "%s _wstat32(NUL) r=%d mode=0%o", dll_name, r, s32.mode);

    memset(&s32, 0xCC, sizeof s32); *pErr() = 0;
    r = pA32("NUL", &s32);
    CHK(r == 0 && *pErr() == 0 && s32.mode == want_mode && s32.size == 0, "%s _stat32(NUL) r=%d mode=0%o", dll_name, r, s32.mode);

    W957_STAT32I64 s32i64;
    memset(&s32i64, 0xCC, sizeof s32i64); *pErr() = 0;
    r = pW32i64(L"NUL", &s32i64);
    CHK(r == 0 && *pErr() == 0 && s32i64.mode == want_mode && s32i64.size == 0, "%s _wstat32i64(NUL) r=%d mode=0%o", dll_name, r, s32i64.mode);

    W957_STAT64I32 s64i32;
    memset(&s64i32, 0xCC, sizeof s64i32); *pErr() = 0;
    r = pW64i32(L"NUL", &s64i32);
    CHK(r == 0 && *pErr() == 0 && s64i32.mode == want_mode && s64i32.size == 0, "%s _wstat64i32(NUL) r=%d mode=0%o", dll_name, r, s64i32.mode);

    FreeLibrary(m);
}

static void test_crt_stat_nul(void)
{
    check_crt_stat_dll("ucrtbase.dll");
    check_crt_stat_dll("msvcrt.dll");

    /* Win32 GetFileAttributesExW(L"NUL") must still reject DOS devices */
    WIN32_FILE_ATTRIBUTE_DATA fad;
    SetLastError(0);
    BOOL ok = GetFileAttributesExW(L"NUL", GetFileExInfoStandard, &fad);
    CHK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetFileAttributesExW(NUL) ok=%d gle=%lu", ok, (unsigned long)GetLastError());
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHK(nt && k32, "ntdll/kernel32 handles");

    test_get_next_thread_flags(nt);
    test_ptal_overflow_precedence();
    test_handle_context_arch(k32);
    test_alignment_probes(nt);
    test_crt_stat_nul();

    if (g_fails) {
        printf("WAVE_957 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_957 OK\n");
    return 0;
}
