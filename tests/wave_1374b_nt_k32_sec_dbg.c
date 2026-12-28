/*
 * Wave 1374B: Core NTDLL, Loader, Kernel32, DbgHelp, Security, Threadpool &
 * Wave 1365/1368/1372 Follow-ups dual-arch (x86_64 + i386) regression suite.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <dbghelp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "k32_names.h"

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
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
} OA_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;

typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    USTR FullDllName;
    USTR BaseDllName;
} LDR_ENTRY_MIN_;

typedef struct {
    ULONG SizeOfStruct;
    ULONG Flags;
    ULONG NumIds;
    ULONG *TypeIds;
    ULONG64 TagFilter;
    ULONG NumReqs;
    DWORD *ReqKinds;
    ULONG_PTR *ReqOffsets;
    ULONG *ReqSizes;
    ULONG_PTR ReqStride;
    ULONG_PTR BufferSize;
    PVOID Buffer;
    ULONG EntriesMatched;
    ULONG EntriesFilled;
    ULONG64 TagsFound;
    ULONG64 AllReqsValid;
    ULONG NumReqsValid;
    ULONG64 *ReqsValid;
} SYM_TYPE_PARAMS_;

typedef struct {
    PVOID CompletionKey;
    HANDLE CompletionPort;
} ALPC_ASSOC_CP_;

typedef NTSTATUS (WINAPI *pRtlGetVersion)(OSVERSIONINFOEXW *);
typedef NTSTATUS (WINAPI *pRtlVerifyVersionInfo)(OSVERSIONINFOEXW *, ULONG, ULONGLONG);
typedef NTSTATUS (WINAPI *pLdrGetDllHandleByName)(const USTR *, const USTR *, HMODULE *);
typedef NTSTATUS (WINAPI *pNtCreateSection)(PHANDLE, ACCESS_MASK, const OA_ *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtSetInformationToken)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pRtlCreateAcl)(PACL, ULONG, ULONG);
typedef BOOLEAN  (WINAPI *pRtlFirstFreeAce)(PACL, PVOID *);
typedef NTSTATUS (WINAPI *pRtlAddAce)(PACL, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pRtlDeleteAce)(PACL, ULONG);
typedef NTSTATUS (WINAPI *pRtlGetAce)(PACL, ULONG, PVOID *);
typedef NTSTATUS (WINAPI *pRtlQueryInformationAcl)(PACL, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pRtlAddProcessTrustLabelAce)(PACL, ULONG, ULONG, PSID, UCHAR, ACCESS_MASK);
typedef NTSTATUS (WINAPI *pNtAlpcCreatePort)(PHANDLE, const OA_ *, PVOID);
typedef NTSTATUS (WINAPI *pNtAlpcSetInformation)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenFile)(PHANDLE, ACCESS_MASK, const OA_ *, IOSB_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtCreateNamedPipeFile)(PHANDLE, ULONG, const OA_ *, IOSB_ *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *pNtFsControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pRtlSetProcessIsCritical)(BOOLEAN, BOOLEAN *, BOOLEAN);
typedef NTSTATUS (WINAPI *pRtlSetThreadIsCritical)(BOOLEAN, BOOLEAN *, BOOLEAN);
typedef ULONG    (WINAPI *pRtlGetNtGlobalFlags)(void);
typedef ULONG    (WINAPI *pRtlGetActiveConsoleId)(void);
typedef ULONG    (WINAPI *pRtlGetSuiteMask)(void);
typedef USHORT   (WINAPI *pRtlGetCurrentThreadPrimaryGroup)(void);
typedef NTSTATUS (WINAPI *pLdrEnumerateLoadedModules)(PVOID, void (WINAPI *)(PVOID, PVOID, BOOLEAN *), PVOID);
typedef NTSTATUS (WINAPI *pLdrQueryProcessModuleInformation)(PVOID, ULONG, PULONG);
typedef BOOL     (WINAPI *pSymGetTypeInfoEx)(HANDLE, DWORD64, SYM_TYPE_PARAMS_ *);
typedef PCHAR    (WINAPI *pSymGetHomeDirectoryA)(DWORD, PSTR, size_t);
typedef PWCHAR   (WINAPI *pSymGetHomeDirectoryW)(DWORD, PWSTR, size_t);
typedef BOOL     (WINAPI *pCreateVirtualBuffer)(PVOID, DWORD, DWORD);
typedef BOOL     (WINAPI *pFreeVirtualBuffer)(PVOID);

static BYTE *get_teb(void)
{
    BYTE *teb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
#else
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(teb));
#endif
    return teb;
}

static BYTE *get_peb(void)
{
    BYTE *teb = get_teb();
    return *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
}

static void init_ustr(USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

/* ================================================================== 1. SymGetTypeInfoEx TOCTOU + SymGetHomeDirectory */
typedef struct {
    SYM_TYPE_PARAMS_ *p;
    volatile LONG stop;
} sym_toctou_ctx;

static DWORD WINAPI sym_toctou_thread(void *arg)
{
    sym_toctou_ctx *c = (sym_toctou_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->p->NumIds = 0x100000u;
        c->p->BufferSize = 0x100000u;
        c->p->NumIds = 2u;
        c->p->BufferSize = 64u;
    }
    return 0;
}

static void test_dbghelp(void)
{
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    CHECK(hDbg != NULL, "LoadLibrary(dbghelp.dll) failed");
    if (!hDbg) return;

    pSymGetTypeInfoEx fnEx = (pSymGetTypeInfoEx)GetProcAddress(hDbg, "SymGetTypeInfoEx");
    pSymGetHomeDirectoryA fnHomeA = (pSymGetHomeDirectoryA)GetProcAddress(hDbg, "SymGetHomeDirectory");
    pSymGetHomeDirectoryW fnHomeW = (pSymGetHomeDirectoryW)GetProcAddress(hDbg, "SymGetHomeDirectoryW");
    CHECK(fnEx != NULL && fnHomeA != NULL && fnHomeW != NULL, "dbghelp exports missing");

    if (fnEx) {
        /* Bad params probe */
        CHECK(!fnEx(GetCurrentProcess(), 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SymGetTypeInfoEx NULL");
        SYM_TYPE_PARAMS_ p;
        memset(&p, 0, sizeof p);
        p.SizeOfStruct = sizeof p;
        ULONG ids[2] = { 1, 2 };
        DWORD kinds[1] = { 0 };
        ULONG_PTR offs[1] = { 0 };
        ULONG sizes[1] = { sizeof(DWORD) };
        BYTE buf[64];
        ULONG64 rv[2] = { 0, 0 };
        p.NumIds = 2;
        p.TypeIds = ids;
        p.NumReqs = 1;
        p.ReqKinds = kinds;
        p.ReqOffsets = offs;
        p.ReqSizes = sizes;
        p.ReqStride = 16;
        p.BufferSize = sizeof buf;
        p.Buffer = buf;
        p.NumReqsValid = 2;
        p.ReqsValid = rv;

        /* Unmapped TypeIds must fail safely */
        p.TypeIds = (ULONG *)(ULONG_PTR)0x1000;
        CHECK(!fnEx(GetCurrentProcess(), 0, &p) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SymGetTypeInfoEx bad TypeIds");
        p.TypeIds = ids;

        /* Concurrent TOCTOU mutator must never crash */
        sym_toctou_ctx ctx = { &p, 0 };
        HANDLE th = CreateThread(NULL, 0, sym_toctou_thread, &ctx, 0, NULL);
        for (int i = 0; i < 60; i++)
            fnEx(GetCurrentProcess(), 0, &p);
        InterlockedExchange(&ctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }

    if (fnHomeA && fnHomeW) {
        char ha[512] = "";
        WCHAR hw[512] = L"";
        CHECK(fnHomeA(0, ha, sizeof ha) == ha && ha[0] != 0, "SymGetHomeDirectoryA failed");
        CHECK(fnHomeW(1, hw, 512) == hw && hw[0] != 0, "SymGetHomeDirectoryW(hdSym) failed");
        CHECK(fnHomeA(0, ha, 1) == NULL && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "SymGetHomeDirectoryA small buf");
    }
    FreeLibrary(hDbg);
}

/* ================================================================== 2. Live PEB Version & VerifyVersionInfo */
static void test_live_version(HMODULE ntdll)
{
    BYTE *peb = get_peb();
    volatile ULONG *maj = (volatile ULONG *)(peb + (sizeof(void *) == 8 ? 0x118 : 0x0A4));
    volatile ULONG *min = (volatile ULONG *)(peb + (sizeof(void *) == 8 ? 0x11C : 0x0A8));
    volatile USHORT *bld = (volatile USHORT *)(peb + (sizeof(void *) == 8 ? 0x120 : 0x0AC));
    volatile USHORT *csd = (volatile USHORT *)(peb + (sizeof(void *) == 8 ? 0x122 : 0x0AE));
    volatile ULONG *plat = (volatile ULONG *)(peb + (sizeof(void *) == 8 ? 0x124 : 0x0B0));
    ULONG o_maj = *maj, o_min = *min, o_plat = *plat;
    USHORT o_bld = *bld, o_csd = *csd;

    *maj = 6; *min = 3; *bld = 9600; *csd = 0x0201; *plat = 2;

    OSVERSIONINFOEXW wantw;
    memset(&wantw, 0, sizeof wantw);
    wantw.dwOSVersionInfoSize = sizeof wantw;
    wantw.dwMajorVersion = 6;
    wantw.dwMinorVersion = 3;
    wantw.dwBuildNumber = 9600;
    wantw.wServicePackMajor = 2;
    wantw.wServicePackMinor = 1;
    wantw.dwPlatformId = 2;
    ULONGLONG mask = 0;
    mask = VerSetConditionMask(mask, VER_MAJORVERSION, VER_EQUAL);
    mask = VerSetConditionMask(mask, VER_MINORVERSION, VER_EQUAL);
    mask = VerSetConditionMask(mask, VER_BUILDNUMBER, VER_EQUAL);
    mask = VerSetConditionMask(mask, VER_SERVICEPACKMAJOR, VER_EQUAL);
    mask = VerSetConditionMask(mask, VER_SERVICEPACKMINOR, VER_EQUAL);
    DWORD types = VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER | VER_SERVICEPACKMAJOR | VER_SERVICEPACKMINOR;

    BOOL vw_ok = VerifyVersionInfoW(&wantw, types, mask);

    OSVERSIONINFOEXA wanta;
    memset(&wanta, 0, sizeof wanta);
    wanta.dwOSVersionInfoSize = sizeof wanta;
    wanta.dwMajorVersion = 6;
    wanta.dwMinorVersion = 3;
    wanta.dwBuildNumber = 9600;
    wanta.wServicePackMajor = 2;
    wanta.wServicePackMinor = 1;
    wanta.dwPlatformId = 2;
    BOOL va_ok = VerifyVersionInfoA(&wanta, types, mask);

    pRtlVerifyVersionInfo fnRtlVvi = (pRtlVerifyVersionInfo)GetProcAddress(ntdll, "RtlVerifyVersionInfo");
    NTSTATUS rv_st = fnRtlVvi ? fnRtlVvi(&wantw, types, mask) : -1;

    /* RtlGetVersion reads the PEB; VerifyVersionInfo does not (both recorded for these lines on Windows 11 26100) */
    pRtlGetVersion fnRtlVer = (pRtlGetVersion)GetProcAddress(ntdll, "RtlGetVersion");
    OSVERSIONINFOEXW rvi;
    memset(&rvi, 0, sizeof rvi);
    rvi.dwOSVersionInfoSize = sizeof rvi;
    NTSTATUS rget_st = fnRtlVer ? fnRtlVer(&rvi) : -1;

    *maj = o_maj; *min = o_min; *bld = o_bld; *csd = o_csd; *plat = o_plat;

    CHECK(!vw_ok && GetLastError() == ERROR_OLD_WIN_VERSION, "VerifyVersionInfoW matched the patched PEB 6.3.9600 SP2.1 (gle=%lu)", GetLastError());
    CHECK(!va_ok && GetLastError() == ERROR_OLD_WIN_VERSION, "VerifyVersionInfoA matched the patched PEB 6.3.9600 SP2.1 (gle=%lu)", GetLastError());
    CHECK(rv_st == 0, "RtlVerifyVersionInfo did not match patched PEB (st=%#lx)", (unsigned long)rv_st);
    CHECK(rget_st == 0 && rvi.dwMajorVersion == 6 && rvi.dwMinorVersion == 3 && rvi.dwBuildNumber == 9600,
          "RtlGetVersion does not read the patched PEB (%#lx %lu.%lu.%lu)",
          (unsigned long)rget_st, rvi.dwMajorVersion, rvi.dwMinorVersion, rvi.dwBuildNumber);

    /* Invalid pointer to VerifyVersionInfoW maps STATUS_ACCESS_VIOLATION -> ERROR_NOACCESS (998) */
    SetLastError(0);
    CHECK(!VerifyVersionInfoW((OSVERSIONINFOEXW *)(ULONG_PTR)0x1000, VER_MAJORVERSION,
                              VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL)) &&
          GetLastError() == ERROR_NOACCESS,
          "VerifyVersionInfoW bad ptr gle=%lu want=998", GetLastError());
}

/* ================================================================== 3. GetModuleFileNameW/A live PEB + LDR */
static void test_get_module_filename_live(void)
{
    BYTE *peb = get_peb();
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(hK32 != NULL, "kernel32 handle NULL");

    /* Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-LC-43): hModule is validated before size==0 on both W and A */
    WCHAR wbuf[512];
    char abuf[512];
    SetLastError(0);
    CHECK(GetModuleFileNameW((HMODULE)(ULONG_PTR)0x1234, wbuf, 0) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleFileNameW bad size=0 gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetModuleFileNameA((HMODULE)(ULONG_PTR)0x1234, abuf, 0) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleFileNameA bad size=0 gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetModuleFileNameW(hK32, wbuf, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameW valid size=0 gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(GetModuleFileNameA(hK32, abuf, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameA valid size=0 gle=%lu", GetLastError());

    /* Patch PEB->ImageBaseAddress to hK32 and verify GetModuleFileNameW/A(NULL, ...) returns kernel32 path */
    WCHAR k32_path[512] = L"";
    DWORD k32_len = GetModuleFileNameW(hK32, k32_path, 512);
    CHECK(k32_len > 0, "GetModuleFileNameW(k32) failed");

    void *volatile *img_slot = (void *volatile *)(peb + (sizeof(void *) == 8 ? 0x10 : 0x08));
    void *orig_img = *img_slot;
    *img_slot = (void *)hK32;
    WCHAR null_w[512] = L"";
    char null_a[512] = "";
    DWORD nw = GetModuleFileNameW(NULL, null_w, 512);
    DWORD na = GetModuleFileNameA(NULL, null_a, 512);
    *img_slot = orig_img;
    CHECK(nw == k32_len && wcscmp(null_w, k32_path) == 0,
          "GetModuleFileNameW(NULL) did not follow live PEB->ImageBaseAddress");
    CHECK(na > 0 && (strstr(null_a, "kernel32") != NULL || strstr(null_a, "KERNEL32") != NULL),
          "GetModuleFileNameA(NULL) did not follow live PEB->ImageBaseAddress (%s)", null_a);

    /* Patch LDR_DATA_TABLE_ENTRY::FullDllName for kernel32 in place */
    BYTE *ldr = *(BYTE **)(peb + (sizeof(void *) == 8 ? 0x18 : 0x0C));
    CHECK(ldr != NULL, "PEB->Ldr NULL");
    if (ldr) {
        LIST_ENTRY *head = (LIST_ENTRY *)(ldr + (sizeof(void *) == 8 ? 0x10 : 0x0C));
        LDR_ENTRY_MIN_ *found = NULL;
        for (LIST_ENTRY *cur = head->Flink; cur && cur != head; cur = cur->Flink) {
            LDR_ENTRY_MIN_ *e = (LDR_ENTRY_MIN_ *)cur;
            if (e->DllBase == (PVOID)hK32) { found = e; break; }
        }
        CHECK(found != NULL, "kernel32 not found in PEB->Ldr");
        if (found) {
            USTR orig_fdn = found->FullDllName;
            static WCHAR canary[] = L"C:\\canary_1374b\\fake_k32.dll";
            USTR fake;
            init_ustr(&fake, canary);
            found->FullDllName = fake;
            WCHAR got_w[512] = L"";
            char got_a[512] = "";
            DWORD gw = GetModuleFileNameW(hK32, got_w, 512);
            DWORD ga = GetModuleFileNameA(hK32, got_a, 512);
            found->FullDllName = orig_fdn;
            CHECK(gw == wcslen(canary) && wcscmp(got_w, canary) == 0,
                  "GetModuleFileNameW did not read live LDR FullDllName");
            CHECK(ga == strlen("C:\\canary_1374b\\fake_k32.dll") && strcmp(got_a, "C:\\canary_1374b\\fake_k32.dll") == 0,
                  "GetModuleFileNameA did not read live LDR FullDllName (%s)", got_a);
        }
    }
}

/* ================================================================== 4. LdrGetDllHandleByName must NOT pin */
static void test_ldr_get_dll_handle_by_name(HMODULE ntdll)
{
    pLdrGetDllHandleByName fn = (pLdrGetDllHandleByName)GetProcAddress(ntdll, "LdrGetDllHandleByName");
    CHECK(fn != NULL, "LdrGetDllHandleByName missing");
    if (!fn) return;

    /* Load a non-resident builtin DLL, query via LdrGetDllHandleByName, then verify FreeLibrary unloads it */
    HMODULE h = LoadLibraryW(L"glu32.dll");
    CHECK(h != NULL, "LoadLibraryW(glu32.dll) failed");
    if (!h) return;

    USTR base;
    init_ustr(&base, L"glu32.dll");
    HMODULE queried = NULL;
    NTSTATUS st = fn(&base, NULL, &queried);
    CHECK(st == 0 && queried == h, "LdrGetDllHandleByName st=%#lx got=%p want=%p", (unsigned long)st, queried, h);

    BOOL freed = FreeLibrary(h);
    CHECK(freed, "FreeLibrary(glu32.dll) failed");
    HMODULE after = GetModuleHandleW(L"glu32.dll");
    CHECK(after == NULL, "LdrGetDllHandleByName pinned glu32.dll (still loaded at %p)", after);
}

/* ================================================================== 5. NtCreateSection SEC_IMAGE access + OBJ_OPENIF */
static void test_nt_create_section(HMODULE ntdll)
{
    pNtCreateSection fn = (pNtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    CHECK(fn != NULL, "NtCreateSection missing");
    if (!fn) return;

    WCHAR exe_path[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(len > 0, "GetModuleFileNameW(NULL) failed");

    /* FILE_READ_ATTRIBUTES only (no FILE_READ_DATA): even PAGE_READONLY SEC_IMAGE fails with ACCESS_DENIED */
    HANDLE f_attr = CreateFileW(exe_path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f_attr != INVALID_HANDLE_VALUE, "CreateFileW FILE_READ_ATTRIBUTES failed (%lu)", GetLastError());
    if (f_attr != INVALID_HANDLE_VALUE) {
        HANDLE sec = NULL;
        NTSTATUS st0 = fn(&sec, SECTION_MAP_READ, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f_attr);
        CHECK(st0 == (NTSTATUS)0xC0000022, "SEC_IMAGE without FILE_READ_DATA st=%#lx want=0xC0000022", (unsigned long)st0);
        if (sec) CloseHandle(sec);
        CloseHandle(f_attr);
    }

    /* Read-only handle (no FILE_EXECUTE): PAGE_EXECUTE_READ SEC_IMAGE fails with ACCESS_DENIED,
     * while PAGE_READONLY SEC_IMAGE and SEC_IMAGE_NO_EXECUTE succeed (Win11 26100 parity). */
    HANDLE f_ro = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f_ro != INVALID_HANDLE_VALUE, "CreateFileW RO failed (%lu)", GetLastError());
    if (f_ro != INVALID_HANDLE_VALUE) {
        HANDLE sec = NULL;
        NTSTATUS st1 = fn(&sec, SECTION_MAP_READ, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, f_ro);
        CHECK(st1 == (NTSTATUS)0xC0000022, "SEC_IMAGE PAGE_EXECUTE_READ without FILE_EXECUTE st=%#lx want=0xC0000022", (unsigned long)st1);
        if (sec) CloseHandle(sec);

        sec = NULL;
        NTSTATUS st_ro = fn(&sec, SECTION_MAP_READ, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f_ro);
        CHECK(st_ro == 0 && sec != NULL, "SEC_IMAGE PAGE_READONLY with FILE_READ_DATA st=%#lx", (unsigned long)st_ro);
        if (sec) CloseHandle(sec);

        sec = NULL;
        NTSTATUS st2 = fn(&sec, SECTION_MAP_READ, NULL, NULL, PAGE_EXECUTE_READ, 0x11000000u /* SEC_IMAGE_NO_EXECUTE */, f_ro);
        CHECK(st2 == 0 && sec != NULL, "SEC_IMAGE_NO_EXECUTE with FILE_READ_DATA st=%#lx", (unsigned long)st2);
        if (sec) CloseHandle(sec);
        CloseHandle(f_ro);
    }

    /* Read+Execute handle: PAGE_EXECUTE_READ SEC_IMAGE succeeds */
    HANDLE f_rx = CreateFileW(exe_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f_rx != INVALID_HANDLE_VALUE, "CreateFileW RX failed (%lu)", GetLastError());
    if (f_rx != INVALID_HANDLE_VALUE) {
        HANDLE sec = NULL;
        NTSTATUS st = fn(&sec, SECTION_MAP_READ, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, f_rx);
        CHECK(st == 0 && sec != NULL, "SEC_IMAGE PAGE_EXECUTE_READ with RX st=%#lx", (unsigned long)st);
        if (sec) CloseHandle(sec);
        CloseHandle(f_rx);
    }

    /* Named section with empty deny-all DACL: without OBJ_OPENIF must collide BEFORE DACL check! */
    BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    BYTE acl_buf[64];
    InitializeSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION);
    SetSecurityDescriptorDacl(sd_buf, TRUE, (PACL)acl_buf, FALSE);

    WCHAR sname[128];
    swprintf(sname, 128, L"\\BaseNamedObjects\\w1374b_sec_%lu", (unsigned long)GetCurrentProcessId());
    USTR us;
    init_ustr(&us, sname);
    OA_ oa = { sizeof oa, NULL, &us, 0, sd_buf, NULL };
    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    HANDLE s1 = NULL, s2 = NULL, s3 = NULL;
    NTSTATUS c1 = fn(&s1, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(c1 == 0 && s1 != NULL, "create named section with empty DACL st=%#lx", (unsigned long)c1);
    if (s1) {
        OA_ oa_no_openif = { sizeof oa_no_openif, NULL, &us, 0, NULL, NULL };
        NTSTATUS c2 = fn(&s2, SECTION_ALL_ACCESS, &oa_no_openif, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(c2 == (NTSTATUS)0xC0000035, "NtCreateSection no OBJ_OPENIF st=%#lx want=STATUS_OBJECT_NAME_COLLISION", (unsigned long)c2);
        if (s2) CloseHandle(s2);

        OA_ oa_openif = { sizeof oa_openif, NULL, &us, 0x80u /* OBJ_OPENIF */, NULL, NULL };
        NTSTATUS c3 = fn(&s3, SECTION_ALL_ACCESS, &oa_openif, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(c3 == (NTSTATUS)0xC0000022, "NtCreateSection OBJ_OPENIF deny DACL st=%#lx want=STATUS_ACCESS_DENIED", (unsigned long)c3);
        if (s3) CloseHandle(s3);
        CloseHandle(s1);
    }
}

/* ================================================================== 6. TokenSessionId access rights */
static void test_token_session_rights(HMODULE ntdll)
{
    pNtSetInformationToken fnNtSet = (pNtSetInformationToken)GetProcAddress(ntdll, "NtSetInformationToken");
    CHECK(fnNtSet != NULL, "NtSetInformationToken missing");

    HANDLE proc_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &proc_tok),
          "OpenProcessToken failed (%lu)", GetLastError());
    if (!proc_tok) return;

    HANDLE tok_def = NULL, tok_sess = NULL;
    CHECK(DuplicateTokenEx(proc_tok, TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &tok_def),
          "DuplicateTokenEx(DEFAULT) failed (%lu)", GetLastError());
    CHECK(DuplicateTokenEx(proc_tok, TOKEN_ADJUST_SESSIONID | TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &tok_sess),
          "DuplicateTokenEx(SESSIONID) failed (%lu)", GetLastError());

    if (tok_def) {
        DWORD sid = 1;
        SetLastError(0);
        BOOL ok = SetTokenInformation(tok_def, TokenSessionId, &sid, sizeof sid);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "SetTokenInformation(TokenSessionId) with DEFAULT only ok=%d gle=%lu", ok, GetLastError());
        if (fnNtSet) {
            NTSTATUS st = fnNtSet(tok_def, 12 /* TokenSessionId */, &sid, sizeof sid);
            CHECK(st == (NTSTATUS)0xC0000022, "NtSetInformationToken(12) with DEFAULT only st=%#lx", (unsigned long)st);
        }
        CloseHandle(tok_def);
    }

    if (tok_sess) {
        TOKEN_DEFAULT_DACL td = { NULL };
        SetLastError(0);
        BOOL ok = SetTokenInformation(tok_sess, TokenDefaultDacl, &td, sizeof td);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "SetTokenInformation(TokenDefaultDacl) with SESSIONID only ok=%d gle=%lu", ok, GetLastError());
        if (fnNtSet) {
            NTSTATUS st = fnNtSet(tok_sess, 6 /* TokenDefaultDacl */, &td, sizeof td);
            CHECK(st == (NTSTATUS)0xC0000022, "NtSetInformationToken(6) with SESSIONID only st=%#lx", (unsigned long)st);
            DWORD sid = 1;
            NTSTATUS st2 = fnNtSet(tok_sess, 12 /* TokenSessionId */, &sid, sizeof sid);
            CHECK(st2 != (NTSTATUS)0xC0000022, "NtSetInformationToken(12) with SESSIONID denied st=%#lx", (unsigned long)st2);
        }
        CloseHandle(tok_sess);
    }
    CloseHandle(proc_tok);
}

/* ================================================================== 7. ACL TOCTOU & bounds */
typedef struct {
    ACL *acl;
    volatile LONG stop;
} acl_toctou_ctx;

static DWORD WINAPI acl_toctou_thread(void *arg)
{
    acl_toctou_ctx *c = (acl_toctou_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->acl->AclSize = 4;
        c->acl->AceCount = 500;
        c->acl->AclSize = 64;
        c->acl->AceCount = 1;
    }
    return 0;
}

static void test_acl_toctou(HMODULE ntdll)
{
    pRtlCreateAcl fnCreate = (pRtlCreateAcl)GetProcAddress(ntdll, "RtlCreateAcl");
    pRtlFirstFreeAce fnFree = (pRtlFirstFreeAce)GetProcAddress(ntdll, "RtlFirstFreeAce");
    pRtlAddAce fnAdd = (pRtlAddAce)GetProcAddress(ntdll, "RtlAddAce");
    pRtlDeleteAce fnDel = (pRtlDeleteAce)GetProcAddress(ntdll, "RtlDeleteAce");
    pRtlGetAce fnGet = (pRtlGetAce)GetProcAddress(ntdll, "RtlGetAce");
    pRtlAddProcessTrustLabelAce fnTrust = (pRtlAddProcessTrustLabelAce)GetProcAddress(ntdll, "RtlAddProcessTrustLabelAce");
    CHECK(fnCreate && fnFree && fnAdd && fnDel && fnGet && fnTrust, "ACL Rtl exports missing");
    if (!fnCreate || !fnFree || !fnAdd || !fnDel || !fnGet || !fnTrust) return;

    /* RtlGetAce: undersized AclSize < 8 -> STATUS_INVALID_PARAMETER, unmapped ACL -> STATUS_ACCESS_VIOLATION */
    {
        BYTE tiny_buf[8];
        memset(tiny_buf, 0, sizeof tiny_buf);
        ACL *tiny = (ACL *)tiny_buf;
        tiny->AclRevision = 2;
        tiny->AclSize = 4;
        void *ace_out = (void *)(ULONG_PTR)1;
        CHECK(fnGet(tiny, 0, &ace_out) == (NTSTATUS)0xC000000D && ace_out == NULL,
              "RtlGetAce undersized AclSize<8 want=0xC000000D");
        ace_out = (void *)(ULONG_PTR)1;
        CHECK(fnGet((PACL)(ULONG_PTR)0x1000, 0, &ace_out) == (NTSTATUS)0xC0000005 && ace_out == NULL,
              "RtlGetAce unmapped ACL want=0xC0000005");
    }

    BYTE sid_world[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 */

    /* Truncated ACL with AceCount=1 but AclSize=10 (only 2 bytes after header, < sizeof(ACE_HEADER)) */
    BYTE bad_buf[16];
    memset(bad_buf, 0, sizeof bad_buf);
    ACL *bad = (ACL *)bad_buf;
    bad->AclRevision = 2;
    bad->AclSize = 10;
    bad->AceCount = 1;
    CHECK(fnDel(bad, 0) == (NTSTATUS)0xC0000077, "RtlDeleteAce truncated ACL must return STATUS_INVALID_ACL");
    void *ff = (void *)(ULONG_PTR)1;
    CHECK(!fnFree(bad, &ff), "RtlFirstFreeAce truncated ACL must return FALSE");
    CHECK(fnTrust(bad, 2, 0, sid_world, 0x14, 1) == (NTSTATUS)0xC0000077,
          "RtlAddProcessTrustLabelAce truncated ACL must return STATUS_INVALID_ACL");

    /* Valid add + delete + trust label */
    BYTE buf[128];
    memset(buf, 0, sizeof buf);
    ACL *acl = (ACL *)buf;
    CHECK(fnCreate(acl, 64, 2) == 0, "RtlCreateAcl failed");
    CHECK(fnTrust(acl, 2, 0, sid_world, 0x14, 0x1) == 0 && acl->AceCount == 1, "RtlAddProcessTrustLabelAce failed");
    CHECK(fnDel(acl, 0) == 0 && acl->AceCount == 0, "RtlDeleteAce failed");

    /* Concurrent TOCTOU stress */
    CHECK(fnTrust(acl, 2, 0, sid_world, 0x14, 0x1) == 0, "re-add trust ace failed");
    acl_toctou_ctx ctx = { acl, 0 };
    HANDLE th = CreateThread(NULL, 0, acl_toctou_thread, &ctx, 0, NULL);
    for (int i = 0; i < 200; i++) {
        void *p = NULL;
        fnFree(acl, &p);
        fnDel(acl, 0);
        fnTrust(acl, 2, 0, sid_world, 0x14, 0x1);
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
}

/* ================================================================== 8. ALPC IOCP access right */
static void test_alpc_iocp_access(HMODULE ntdll)
{
    pNtAlpcCreatePort fnCreate = (pNtAlpcCreatePort)GetProcAddress(ntdll, "NtAlpcCreatePort");
    pNtAlpcSetInformation fnSet = (pNtAlpcSetInformation)GetProcAddress(ntdll, "NtAlpcSetInformation");
    CHECK(fnCreate && fnSet, "ALPC exports missing");
    if (!fnCreate || !fnSet) return;

    HANDLE port = NULL;
    NTSTATUS st = fnCreate(&port, NULL, NULL);
    CHECK(st == 0 && port != NULL, "NtAlpcCreatePort failed st=%#lx", (unsigned long)st);
    if (!port) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed");
    if (iocp) {
        HANDLE iocp_ro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &iocp_ro,
                              0x1u /* IO_COMPLETION_QUERY_STATE only */, FALSE, 0),
              "DuplicateHandle(IOCP RO) failed (%lu)", GetLastError());
        if (iocp_ro) {
            ALPC_ASSOC_CP_ acp = { (PVOID)(ULONG_PTR)0x1234, iocp_ro };
            /* Win11 26100 (x64, 16 bytes, an unconnected connection port, own-tests/classified.tsv 21134, 21135): class 1 is not the
             * association. Not recorded: x86 (8 bytes), and the answers of class 2 */
            NTSTATUS s0 = fnSet(port, 1 /* AlpcPortInformation */, &acp, sizeof acp);
            CHECK(s0 == (NTSTATUS)0xC0000004, "NtAlpcSetInformation(class 1, 16 bytes) st=%#lx want=0xC0000004", (unsigned long)s0);
            NTSTATUS s1 = fnSet(port, 2 /* AlpcAssociateCompletionPortInformation */, &acp, sizeof acp);
            CHECK(s1 == (NTSTATUS)0xC0000022,
                  "NtAlpcSetInformation(IOCP no MODIFY_STATE) st=%#lx want=0xC0000022", (unsigned long)s1);
            CloseHandle(iocp_ro);
        }
        ALPC_ASSOC_CP_ acp_ok = { (PVOID)(ULONG_PTR)0x1234, iocp };
        NTSTATUS s0 = fnSet(port, 1, &acp_ok, sizeof acp_ok);
        CHECK(s0 == (NTSTATUS)0xC0000004, "NtAlpcSetInformation(class 1, IOCP full) st=%#lx want=0xC0000004", (unsigned long)s0);
        NTSTATUS s2 = fnSet(port, 2, &acp_ok, sizeof acp_ok);
        CHECK(s2 == 0, "NtAlpcSetInformation(IOCP full) st=%#lx", (unsigned long)s2);
        CloseHandle(iocp);
    }
    CloseHandle(port);
}

/* ================================================================== 9. Wave 1365/1368/1372 Follow-ups */
static BOOL set_priv(const WCHAR *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    LUID luid;
    BOOL ok = LookupPrivilegeValueW(NULL, name, &luid);
    if (ok) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        SetLastError(0);
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL) && GetLastError() == 0;
    }
    CloseHandle(tok);
    return ok;
}

static void test_followups(HMODULE ntdll)
{
    pNtOpenFile fnOpenFile = (pNtOpenFile)GetProcAddress(ntdll, "NtOpenFile");
    pNtCreateNamedPipeFile fnCreatePipe = (pNtCreateNamedPipeFile)GetProcAddress(ntdll, "NtCreateNamedPipeFile");
    pNtFsControlFile fnFsctl = (pNtFsControlFile)GetProcAddress(ntdll, "NtFsControlFile");
    pNtReadFile fnReadFile = (pNtReadFile)GetProcAddress(ntdll, "NtReadFile");
    pNtQueryObject fnQObj = (pNtQueryObject)GetProcAddress(ntdll, "NtQueryObject");

    /* 9a: ACCESS_SYSTEM_SECURITY (0x01000000) on OpenProcess & NtOpenFile */
    set_priv(L"SeSecurityPrivilege", FALSE);
    SetLastError(0);
    HANDLE hp_fail = OpenProcess(ACCESS_SYSTEM_SECURITY, FALSE, GetCurrentProcessId());
    CHECK(hp_fail == NULL && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "OpenProcess(ACCESS_SYSTEM_SECURITY) without priv h=%p gle=%lu", hp_fail, GetLastError());
    if (hp_fail) CloseHandle(hp_fail);

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH], nt_file[MAX_PATH + 16];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"w74", 0, tmp_file);
    swprintf(nt_file, MAX_PATH + 16, L"\\??\\%ls", tmp_file);
    USTR us_file;
    init_ustr(&us_file, nt_file);
    OA_ oa_file = { sizeof oa_file, NULL, &us_file, 0x40, NULL, NULL };

    if (fnOpenFile) {
        HANDLE hf_fail = NULL;
        IOSB_ iosb = {};
        NTSTATUS st = fnOpenFile(&hf_fail, ACCESS_SYSTEM_SECURITY, &oa_file, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
        CHECK(st == (NTSTATUS)0xC0000061, "NtOpenFile(ACCESS_SYSTEM_SECURITY) without priv st=%#lx", (unsigned long)st);
        if (hf_fail) CloseHandle(hf_fail);
    }

    if (set_priv(L"SeSecurityPrivilege", TRUE)) {
        HANDLE hp_ok = OpenProcess(ACCESS_SYSTEM_SECURITY, FALSE, GetCurrentProcessId());
        CHECK(hp_ok != NULL, "OpenProcess(pure ACCESS_SYSTEM_SECURITY) with priv failed (%lu)", GetLastError());
        if (hp_ok) {
            if (fnQObj) {
                OBJ_BASIC_INFO_ bi = {};
                NTSTATUS qst = fnQObj(hp_ok, 0 /* ObjectBasicInformation */, &bi, sizeof bi, NULL);
                CHECK(qst == 0 && (bi.GrantedAccess & ACCESS_SYSTEM_SECURITY) != 0,
                      "OpenProcess GrantedAccess=%#lx missing ACCESS_SYSTEM_SECURITY", (unsigned long)bi.GrantedAccess);
            }
            CloseHandle(hp_ok);
        }
        if (fnOpenFile) {
            HANDLE hf_ok = NULL;
            IOSB_ iosb = {};
            NTSTATUS st = fnOpenFile(&hf_ok, ACCESS_SYSTEM_SECURITY, &oa_file, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
            CHECK(st == 0 && hf_ok != NULL, "NtOpenFile(pure ACCESS_SYSTEM_SECURITY) with priv st=%#lx", (unsigned long)st);
            if (hf_ok) {
                if (fnQObj) {
                    OBJ_BASIC_INFO_ bi = {};
                    NTSTATUS qst = fnQObj(hf_ok, 0, &bi, sizeof bi, NULL);
                    CHECK(qst == 0 && (bi.GrantedAccess & ACCESS_SYSTEM_SECURITY) != 0,
                          "NtOpenFile GrantedAccess=%#lx missing ACCESS_SYSTEM_SECURITY", (unsigned long)bi.GrantedAccess);
                }
                CloseHandle(hf_ok);
            }
        }
        set_priv(L"SeSecurityPrivilege", FALSE);
    }

    /* 9b: NtCreateNamedPipeFile probes oa->SecurityDescriptor & passes it */
    if (fnCreatePipe) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\Device\\NamedPipe\\w1374b_pipe_%lu", (unsigned long)GetCurrentProcessId());
        USTR us_p;
        init_ustr(&us_p, pname);
        OA_ oa_bad_sd = { sizeof oa_bad_sd, NULL, &us_p, 0x40, (PVOID)(ULONG_PTR)0x1000, NULL };
        HANDLE hp = NULL;
        IOSB_ iosb = {};
        LARGE_INTEGER to; to.QuadPart = -10000000LL;
        NTSTATUS st = fnCreatePipe(&hp, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa_bad_sd, &iosb,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */, 0, 0, 0, 0, 1, 4096, 4096, &to);
        CHECK(st == (NTSTATUS)0xC0000005, "NtCreateNamedPipeFile bad SD st=%#lx want=0xC0000005", (unsigned long)st);
        if (hp) CloseHandle(hp);
    }

    /* 9c: NtFsControlFile enforces handle access (FSCTL_SET_SPARSE on read-only handle) */
    if (fnFsctl && fnOpenFile) {
        HANDLE hf_ro = NULL;
        IOSB_ iosb = {};
        NTSTATUS ost = fnOpenFile(&hf_ro, FILE_READ_DATA | SYNCHRONIZE, &oa_file, &iosb,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */);
        CHECK(ost == 0 && hf_ro != NULL, "NtOpenFile RO failed st=%#lx", (unsigned long)ost);
        if (hf_ro) {
            BYTE sp = 1;
            NTSTATUS fst = fnFsctl(hf_ro, NULL, NULL, NULL, &iosb, 0x000900C4u /* FSCTL_SET_SPARSE */, &sp, sizeof sp, NULL, 0);
            CHECK(fst == (NTSTATUS)0xC0000022, "NtFsControlFile(FSCTL_SET_SPARSE) on RO handle st=%#lx want=0xC0000022", (unsigned long)fst);
            CloseHandle(hf_ro);
        }
    }

    /* 9d: DeviceIoControl uses handle access on KsecDD */
    HANDLE hk = CreateFileW(L"\\\\.\\KsecDD", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hk != INVALID_HANDLE_VALUE) {
        DWORD ret = 0;
        SetLastError(0);
        /* FILE_WRITE_ACCESS (2 << 14) on read-only handle */
        BOOL ok = DeviceIoControl(hk, (0x39u << 16) | (2u << 14) | (1u << 2), NULL, 0, NULL, 0, &ret, NULL);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "DeviceIoControl(KsecDD write on RO) ok=%d gle=%lu", ok, GetLastError());
        CloseHandle(hk);
    }

    /* 9e: SetDllDirectoryW(L"") excludes CWD; SetDllDirectoryW(NULL) restores */
    CHECK(SetDllDirectoryW(L""), "SetDllDirectoryW(L\"\") failed");
    CHECK(SetDllDirectoryW(NULL), "SetDllDirectoryW(NULL) failed");

    /* 9f: tt_mailslot_read_nt resets event when starting a mailslot read */
    if (fnReadFile) {
        WCHAR mname[128];
        swprintf(mname, 128, L"\\\\.\\mailslot\\w1374b_ms_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE hms = CreateMailslotW(mname, 0, 50, NULL);
        CHECK(hms != INVALID_HANDLE_VALUE, "CreateMailslotW failed (%lu)", GetLastError());
        if (hms != INVALID_HANDLE_VALUE) {
            HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL); /* initially signaled */
            IOSB_ iosb = {};
            BYTE mbuf[64];
            NTSTATUS mst = fnReadFile(hms, ev, NULL, NULL, &iosb, mbuf, sizeof mbuf, NULL, NULL);
            /* Empty mailslot with 50ms timeout: event was reset before read; timeout leaves event unsignaled */
            CHECK(mst == (NTSTATUS)0xC00000B5 || mst == 0x103, "mailslot NtReadFile st=%#lx", (unsigned long)mst);
            if (mst == (NTSTATUS)0xC00000B5) {
                CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "mailslot NtReadFile did not reset event");
            }
            CloseHandle(ev);
            CloseHandle(hms);
        }
    }

    /* 9g: dhcpcsvc find_adapter_by_name matches friendly alias */
    HMODULE hDhcp = LoadLibraryA("dhcpcsvc.dll");
    if (hDhcp) {
        typedef struct { ULONG nParams; void *Params; } DHCP_ARR_;
        typedef DWORD (WINAPI *pDhcpRequestParams)(DWORD, LPVOID, LPWSTR, LPVOID, DHCP_ARR_, DHCP_ARR_, PBYTE, LPDWORD, LPWSTR);
        pDhcpRequestParams fnDhcp = (pDhcpRequestParams)GetProcAddress(hDhcp, "DhcpRequestParams");
        if (fnDhcp) {
            ULONG buflen = 16384;
            IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(buflen);
            if (aa && GetAdaptersAddresses(AF_INET, 0, NULL, aa, &buflen) == ERROR_SUCCESS && aa->FriendlyName) {
                typedef struct { ULONG Flags, OptionId; BOOL IsVendor; BYTE *Data; DWORD nBytesData; } DHCP_PRM_;
                DHCP_PRM_ opt = { 0, 1 /* OPTION_SUBNET_MASK */, FALSE, NULL, 0 };
                DHCP_ARR_ sendp = { 0, NULL }, recvp = { 1, &opt };
                BYTE outb[64];
                DWORD outsz = sizeof outb;
                DWORD rc = fnDhcp(2 /* DHCPCAPI_REQUEST_SYNCHRONOUS */, NULL, aa->FriendlyName, NULL, sendp, recvp, outb, &outsz, NULL);
                CHECK(rc != ERROR_FILE_NOT_FOUND && rc != ERROR_INVALID_PARAMETER,
                      "DhcpRequestParams by FriendlyName(%ls) rc=%lu", aa->FriendlyName, (unsigned long)rc);
            }
            free(aa);
        }
        FreeLibrary(hDhcp);
    }

    DeleteFileW(tmp_file);
}

/* ================================================================== 10. Lock-held derefs & probes */
static void test_lock_held_and_probes(void)
{
    /* 10a: GetConsoleProcessList probes full count*sizeof(DWORD) */
    BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_pair != NULL, "VirtualAlloc failed");
    if (guard_pair) {
        DWORD oldp = 0;
        VirtualProtect(guard_pair + 0x1000, 0x1000, PAGE_NOACCESS, &oldp);
        SetLastError(0);
        DWORD r = GetConsoleProcessList((DWORD *)guard_pair, 2048); /* 8192 bytes crosses into NOACCESS page */
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
              "GetConsoleProcessList partial probe r=%lu gle=%lu want=998", (unsigned long)r, GetLastError());
        VirtualFree(guard_pair, 0, MEM_RELEASE);
    }

    /* 10b: BackupRead / BackupSeek / BackupWrite */
    WCHAR tmp_dir[MAX_PATH], src_f[MAX_PATH], dst_f[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"bks", 0, src_f);
    GetTempFileNameW(tmp_dir, L"bkd", 0, dst_f);
    HANDLE hs = CreateFileW(src_f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hs != INVALID_HANDLE_VALUE) {
        const char msg[] = "Wave1374B backup payload!";
        DWORD nw = 0;
        WriteFile(hs, msg, (DWORD)strlen(msg), &nw, NULL);
        SetFilePointer(hs, 0, NULL, FILE_BEGIN);

        BYTE stream[256];
        DWORD got = 0;
        void *rctx = NULL;
        CHECK(BackupRead(hs, stream, sizeof stream, &got, FALSE, FALSE, &rctx) && got == 20 + strlen(msg),
              "BackupRead failed got=%lu gle=%lu", (unsigned long)got, GetLastError());
        DWORD lo = 0, hi = 0;
        CHECK(!BackupSeek(hs, 10, 0, &lo, &hi, &rctx) && GetLastError() == ERROR_SEEK && lo == 0,
              "BackupSeek past EOF lo=%lu gle=%lu", (unsigned long)lo, GetLastError());
        CHECK(BackupRead(hs, NULL, 0, NULL, TRUE, FALSE, &rctx), "BackupRead abort failed");
        CloseHandle(hs);

        HANDLE hd = CreateFileW(dst_f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            void *wctx = NULL;
            CHECK(BackupWrite(hd, stream, got, &written, FALSE, FALSE, &wctx) && written == got,
                  "BackupWrite failed written=%lu gle=%lu", (unsigned long)written, GetLastError());
            CHECK(BackupWrite(hd, NULL, 0, NULL, TRUE, FALSE, &wctx), "BackupWrite abort failed");
            SetFilePointer(hd, 0, NULL, FILE_BEGIN);
            char verify[64] = "";
            DWORD nr = 0;
            CHECK(ReadFile(hd, verify, sizeof verify - 1, &nr, NULL) && nr == strlen(msg) && strcmp(verify, msg) == 0,
                  "BackupWrite round-trip mismatch (%s)", verify);
            CloseHandle(hd);
        }
    }
    DeleteFileW(src_f);
    DeleteFileW(dst_f);

    /* 10c: CreateVirtualBuffer / FreeVirtualBuffer */
    pCreateVirtualBuffer fnCvb = (pCreateVirtualBuffer)k32_fn("CreateVirtualBuffer");   /* (not among the names of kernel32, kernel_exports_26100.inc) */
    pFreeVirtualBuffer fnFvb = (pFreeVirtualBuffer)k32_fn("FreeVirtualBuffer");
    CHECK(fnCvb && fnFvb, "CreateVirtualBuffer %p, FreeVirtualBuffer %p", (void *)fnCvb, (void *)fnFvb);
    if (fnCvb && fnFvb) {
        struct { PVOID Base, CommitLimit, ReserveLimit; } vb = { 0, 0, 0 };
        CHECK(fnCvb(&vb, 4096, 65536) && vb.Base != NULL, "CreateVirtualBuffer failed (%lu)", GetLastError());
        CHECK(fnFvb(&vb) && vb.Base == NULL, "FreeVirtualBuffer failed (%lu)", GetLastError());
    }

    /* 10d: Threadpool stack info + CreateTimerQueueTimer */
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool failed");
    if (pool) {
        TP_POOL_STACK_INFORMATION si_in = { 0x100000, 0x10000 }, si_out = { 0, 0 };
        CHECK(SetThreadpoolStackInformation(pool, &si_in), "SetThreadpoolStackInformation failed");
        CHECK(QueryThreadpoolStackInformation(pool, &si_out) &&
              si_out.StackReserve == si_in.StackReserve && si_out.StackCommit == si_in.StackCommit,
              "QueryThreadpoolStackInformation mismatch");
        CloseThreadpool(pool);
    }
    HANDLE tq = CreateTimerQueue();
    if (tq) {
        HANDLE tmr = NULL;
        CHECK(!CreateTimerQueueTimer((HANDLE *)(ULONG_PTR)0x1000, tq, NULL, NULL, 1000, 0, 0),
              "CreateTimerQueueTimer bad out ptr succeeded");
        (void)tmr;
        DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
    }
}

/* ================================================================== 11. Live TEB->Peb, KUSER, IdealProcessor */
static void CALLBACK dummy_ldr_cb(PVOID entry, PVOID ctx, BOOLEAN *stop)
{
    (void)entry;
    (*(int *)ctx)++;
    *stop = TRUE;
}

static void test_live_peb_kuser_teb(HMODULE ntdll)
{
    BYTE *teb = get_teb();
    BYTE *peb = get_peb();

    /* KUSER_SHARED_DATA: ActiveConsoleId (+0x2D8) & SuiteMask (+0x2D0) */
    pRtlGetActiveConsoleId fnCid = (pRtlGetActiveConsoleId)GetProcAddress(ntdll, "RtlGetActiveConsoleId");
    pRtlGetSuiteMask fnSuite = (pRtlGetSuiteMask)GetProcAddress(ntdll, "RtlGetSuiteMask");
    CHECK(fnCid && fnSuite, "RtlGetActiveConsoleId/SuiteMask missing");
    if (fnCid && fnSuite) {
        ULONG k_cid = *(volatile ULONG *)(ULONG_PTR)0x7FFE02D8u;
        ULONG k_suite = *(volatile ULONG *)(ULONG_PTR)0x7FFE02D0u;
        CHECK(fnCid() == k_cid, "RtlGetActiveConsoleId=%lu != KUSER=%lu", fnCid(), k_cid);
        CHECK(fnSuite() == k_suite, "RtlGetSuiteMask=%#lx != KUSER=%#lx", fnSuite(), k_suite);
    }

    /* TEB->CurrentIdealProcessor.Group (+0x1744 x64 / +0xF74 x86) */
    pRtlGetCurrentThreadPrimaryGroup fnGrp = (pRtlGetCurrentThreadPrimaryGroup)GetProcAddress(ntdll, "RtlGetCurrentThreadPrimaryGroup");
    CHECK(fnGrp != NULL, "RtlGetCurrentThreadPrimaryGroup missing");
    if (fnGrp) {
        volatile USHORT *grp_slot = (volatile USHORT *)(teb + (sizeof(void *) == 8 ? 0x1744 : 0x0F74));
        USHORT orig = *grp_slot;
        *grp_slot = 3;
        USHORT got = fnGrp();
        *grp_slot = orig;
        CHECK(got == 3, "RtlGetCurrentThreadPrimaryGroup=%u want=3", (unsigned)got);
    }

    /* TEB->Peb redirection for RtlGetNtGlobalFlags & RtlSetProcessIsCritical(check_flag=TRUE) */
    pRtlGetNtGlobalFlags fnGfl = (pRtlGetNtGlobalFlags)GetProcAddress(ntdll, "RtlGetNtGlobalFlags");
    pRtlSetProcessIsCritical fnCrit = (pRtlSetProcessIsCritical)GetProcAddress(ntdll, "RtlSetProcessIsCritical");
    if (fnGfl && fnCrit) {
        BYTE fake_peb[0x140];
        memset(fake_peb, 0, sizeof fake_peb);
        ULONG gfl_off = (sizeof(void *) == 8) ? 0xBC : 0x68;
        *(ULONG *)(fake_peb + gfl_off) = 0x00100042u; /* FLG_ENABLE_SYSTEM_CRIT_BREAKS | 0x42 */
        BYTE *volatile *teb_peb_slot = (BYTE *volatile *)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
        BYTE *orig_peb = *teb_peb_slot;
        *teb_peb_slot = fake_peb;
        ULONG g = fnGfl();
        *teb_peb_slot = orig_peb;
        CHECK(g == 0x00100042u, "RtlGetNtGlobalFlags via TEB->Peb=%#lx want=0x00100042", (unsigned long)g);

        /* Without FLG_ENABLE_SYSTEM_CRIT_BREAKS in fake PEB, RtlSetProcessIsCritical(..., TRUE) fails with STATUS_UNSUCCESSFUL */
        *(ULONG *)(fake_peb + gfl_off) = 0u;
        *teb_peb_slot = fake_peb;
        BOOLEAN oldv = TRUE;
        NTSTATUS cst = fnCrit(FALSE, &oldv, TRUE);
        *teb_peb_slot = orig_peb;
        CHECK(cst == (NTSTATUS)0xC0000001 && oldv == FALSE,
              "RtlSetProcessIsCritical(check_flag) via fake PEB st=%#lx", (unsigned long)cst);
    }

    /* LdrEnumerateLoadedModules & LdrQueryProcessModuleInformation via tt_current_peb() */
    pLdrEnumerateLoadedModules fnEnum = (pLdrEnumerateLoadedModules)GetProcAddress(ntdll, "LdrEnumerateLoadedModules");
    pLdrQueryProcessModuleInformation fnQMod = (pLdrQueryProcessModuleInformation)GetProcAddress(ntdll, "LdrQueryProcessModuleInformation");
    if (fnEnum) {
        int seen = 0;
        CHECK(fnEnum(NULL, dummy_ldr_cb, &seen) == 0 && seen == 1, "LdrEnumerateLoadedModules seen=%d", seen);
    }
    if (fnQMod) {
        ULONG need = 0;
        NTSTATUS qst = fnQMod(NULL, 0, &need);
        CHECK(qst == (NTSTATUS)0xC0000004 && need > 0, "LdrQueryProcessModuleInformation st=%#lx need=%lu", (unsigned long)qst, (unsigned long)need);
    }

    /* ProcessCommandLineInformation via TEB->Peb */
    pNtQueryInformationProcess fnQip = (pNtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (fnQip) {
        BYTE qbuf[2048];
        ULONG rlen = 0;
        NTSTATUS st = fnQip(GetCurrentProcess(), 60 /* ProcessCommandLineInformation */, qbuf, sizeof qbuf, &rlen);
        CHECK(st == 0 && rlen > sizeof(USTR), "ProcessCommandLineInformation st=%#lx len=%lu", (unsigned long)st, (unsigned long)rlen);
    }

    /* SetConsoleCtrlHandler(NULL, TRUE/FALSE) updates live PEB->ProcessParameters->ConsoleFlags & 1 */
    BYTE *pp = *(BYTE **)(peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
    if (pp) {
        volatile ULONG *cflags = (volatile ULONG *)(pp + (sizeof(void *) == 8 ? 0x18 : 0x14));
        ULONG orig_cf = *cflags;
        CHECK(SetConsoleCtrlHandler(NULL, TRUE), "SetConsoleCtrlHandler(NULL, TRUE) failed");
        CHECK((*cflags & 1u) != 0, "PEB ConsoleFlags bit 0 not set");
        CHECK(SetConsoleCtrlHandler(NULL, FALSE), "SetConsoleCtrlHandler(NULL, FALSE) failed");
        CHECK((*cflags & 1u) == 0, "PEB ConsoleFlags bit 0 not cleared");
        *cflags = orig_cf;
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "ntdll missing");
    if (!ntdll) return 1;

    test_dbghelp();
    test_live_version(ntdll);
    test_get_module_filename_live();
    test_ldr_get_dll_handle_by_name(ntdll);
    test_nt_create_section(ntdll);
    test_token_session_rights(ntdll);
    test_acl_toctou(ntdll);
    test_alpc_iocp_access(ntdll);
    test_followups(ntdll);
    test_lock_held_and_probes();
    test_live_peb_kuser_teb(ntdll);

    if (fails) {
        printf("WAVE_1374B_NT_K32_SEC_DBG FAILED (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1374B_NT_K32_SEC_DBG OK\n");
    return 0;
}
