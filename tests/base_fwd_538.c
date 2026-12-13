/*
 * Topic 538 (W-FWD) regression test: Base-Library Loader/Forwarder Foundation + sechost 100% + Post-535/536 Hygiene:
 *   1. Cross-DLL kernelbase forwards (ntdsapi 7 Ds*, wininet 4 InternetTime*, shell32 SHCoCreateInstance,
 *      msvcrt 15 CRT/MinWin): resolve inside kernelbase.dll's PE image (NOT raw host ELF pointers),
 *      do NOT leak into kernel32.dll, and do NOT leak unrelated exports from those source DLLs.
 *   2. kernelbase_only.inc hygiene: existing kernel32 exports (GetProcessDefaultCpuSets, GetThreadInformation,
 *      PssWalkSnapshot, OfferVirtualMemory, SetThreadpoolWaitEx, etc.) remain visible on kernel32.dll,
 *      and GetProcAddress resolves in-image on both kernelbase.dll and kernel32.dll.
 *   3. sechost.dll 100%: real SetLocalRpcServerInterfaceSecurity, SetLocalRpcServerProtseqSecurity,
 *      EnumerateIdentityProviders + ReleaseIdentityProviderEnumContext (valid + invalid/NULL/double-free).
 *   4. NtReadFile & NtWriteFile IO_STATUS_BLOCK alignment probing: misaligned IOSB returns
 *      STATUS_DATATYPE_MISALIGNMENT (0x80000002), NULL IOSB returns STATUS_ACCESS_VIOLATION (0xC0000005),
 *      wrong-type handle preserves handle-before-probe STATUS_OBJECT_TYPE_MISMATCH (0xC0000024).
 *   5. Win11 24H2 API-sets bumped in apiset_schema.inc load cleanly via LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32):
 *      api-ms-win-core-file-l1-2-4, api-ms-win-core-processthreads-l1-1-4,
 *      api-ms-win-core-wow64-l1-1-2, api-ms-win-core-xstate-l2-1-1.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IOSB_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS)0x80000002)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

static int in_module_image(HMODULE mod, FARPROC p)
{
    if (!mod || !p) return 0;
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    uintptr_t lo = (uintptr_t)b;
    uintptr_t hi = lo + nt->OptionalHeader.SizeOfImage;
    uintptr_t a = (uintptr_t)p;
    return a >= lo && a < hi;
}

static int g_initterm_hits;
static void __cdecl test_init_cb1(void) { g_initterm_hits += 1; }
static void __cdecl test_init_cb2(void) { g_initterm_hits += 10; }

static void test_kernelbase_cross_dll_forwards(void)
{
    printf("1. kernelbase cross-DLL forwards (in-image, zero k32/group leakage)\n");
    HMODULE hKB = GetModuleHandleA("kernelbase.dll");
    if (!hKB) hKB = LoadLibraryA("kernelbase.dll");
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    CHECK(hKB != NULL && hK32 != NULL, "load kernelbase/kernel32");
    if (!hKB || !hK32) return;

    static const char *const kForwards[] = {
        /* ntdsapi (7) */
        "DsCrackNamesW", "DsFreeDomainControllerInfoW", "DsFreeNameResultW",
        "DsFreePasswordCredentials", "DsGetDomainControllerInfoW",
        "DsMakePasswordCredentialsW", "DsUnBindW",
        /* wininet (4) */
        "InternetTimeFromSystemTimeA", "InternetTimeFromSystemTimeW",
        "InternetTimeToSystemTimeA", "InternetTimeToSystemTimeW",
        /* shell32 (2) */
        "CommandLineToArgvW", "SHCoCreateInstance",
        /* msvcrt (15) */
        "__wgetmainargs", "_amsg_exit", "_c_exit", "_cexit", "_exit",
        "_initterm", "_initterm_e", "_invalid_parameter", "_onexit",
        "_purecall", "_time64", "atexit", "exit", "time", "wprintf",
    };
    for (size_t i = 0; i < sizeof(kForwards) / sizeof(kForwards[0]); i++) {
        FARPROC pKB = GetProcAddress(hKB, kForwards[i]);
        FARPROC pK32 = GetProcAddress(hK32, kForwards[i]);
        CHECK(pKB != NULL, "kernelbase!%s missing", kForwards[i]);
        CHECK(in_module_image(hKB, pKB), "kernelbase!%s (%p) not inside kernelbase image", kForwards[i], (void *)pKB);
        CHECK(pK32 == NULL, "kernel32!%s leaked (%p)", kForwards[i], (void *)pK32);
    }

    /* Negative group-leak checks: unrelated exports from source DLLs must NOT appear in kernelbase */
    static const char *const kNoLeak[] = {
        "InternetOpenW", "InternetConnectW", "ShellExecuteW", "SHBrowseForFolderW",
        "DsBindW", "malloc", "free", "printf", "GetKeyState",
    };
    for (size_t i = 0; i < sizeof(kNoLeak) / sizeof(kNoLeak[0]); i++) {
        FARPROC p = GetProcAddress(hKB, kNoLeak[i]);
        CHECK(p == NULL, "kernelbase!%s unexpectedly resolved (%p)", kNoLeak[i], (void *)p);
    }

    /* Functional smoke tests through kernelbase thunks */
    BOOL (WINAPI *pTimeToStrW)(const SYSTEMTIME *, DWORD, LPWSTR, DWORD) =
        (void *)GetProcAddress(hKB, "InternetTimeFromSystemTimeW");
    BOOL (WINAPI *pStrToTimeW)(LPCWSTR, SYSTEMTIME *, DWORD) =
        (void *)GetProcAddress(hKB, "InternetTimeToSystemTimeW");
    if (pTimeToStrW && pStrToTimeW) {
        SYSTEMTIME st = { 2025, 3, 6, 15, 12, 34, 56, 0 };
        WCHAR buf[128] = {0};
        CHECK(pTimeToStrW(&st, 0, buf, sizeof(buf)), "InternetTimeFromSystemTimeW failed");
        SYSTEMTIME parsed = {0};
        CHECK(pStrToTimeW(buf, &parsed, 0), "InternetTimeToSystemTimeW failed");
        CHECK(parsed.wYear == 2025 && parsed.wMonth == 3 && parsed.wDay == 15 &&
              parsed.wHour == 12 && parsed.wMinute == 34 && parsed.wSecond == 56,
              "round-trip %04u-%02u-%02u %02u:%02u:%02u",
              parsed.wYear, parsed.wMonth, parsed.wDay, parsed.wHour, parsed.wMinute, parsed.wSecond);
    }

    DWORD (WINAPI *pDsMakeCred)(LPCWSTR, LPCWSTR, LPCWSTR, void **) =
        (void *)GetProcAddress(hKB, "DsMakePasswordCredentialsW");
    void (WINAPI *pDsFreeCred)(void *) =
        (void *)GetProcAddress(hKB, "DsFreePasswordCredentials");
    if (pDsMakeCred && pDsFreeCred) {
        void *cred = NULL;
        DWORD rc = pDsMakeCred(L"user", L"DOMAIN", L"pass", &cred);
        CHECK(rc == ERROR_SUCCESS && cred != NULL, "DsMakePasswordCredentialsW rc=%lu", (unsigned long)rc);
        if (cred) pDsFreeCred(cred);
    }

    void (__cdecl *pInitterm)(void (__cdecl **)(void), void (__cdecl **)(void)) =
        (void *)GetProcAddress(hKB, "_initterm");
    if (pInitterm) {
        void (__cdecl *cbs[3])(void) = { test_init_cb1, NULL, test_init_cb2 };
        g_initterm_hits = 0;
        pInitterm(cbs, cbs + 3);
        CHECK(g_initterm_hits == 11, "_initterm hits=%d", g_initterm_hits);
    }

    int64_t (__cdecl *pTime64)(int64_t *) = (void *)GetProcAddress(hKB, "_time64");
    if (pTime64) {
        int64_t out = 0;
        int64_t t = pTime64(&out);
        CHECK(t > 1500000000LL && out == t, "_time64 t=%lld out=%lld", (long long)t, (long long)out);
    }

    HRESULT (WINAPI *pSHCoCreate)(LPCWSTR, const CLSID *, void *, REFIID, void **) =
        (void *)GetProcAddress(hKB, "SHCoCreateInstance");
    if (pSHCoCreate) {
        GUID zero = {0};
        HRESULT hr = pSHCoCreate(NULL, &zero, NULL, &zero, NULL);
        CHECK(FAILED(hr), "SHCoCreateInstance(NULL ppv) hr=%#lx", (unsigned long)hr);
    }

    /* kernelbase_only.inc hygiene: real kernel32 exports remain visible on kernel32 */
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    static const char *const kK32MustKeep[] = {
        "GetProcAddress", "GetProcessDefaultCpuSets", "GetThreadInformation",
        "GetThreadSelectedCpuSets", "OfferVirtualMemory", "ReclaimVirtualMemory",
        "PssWalkSnapshot", "SetThreadpoolWaitEx",
    };
    for (size_t i = 0; i < sizeof(kK32MustKeep) / sizeof(kK32MustKeep[0]); i++) {
        FARPROC p = GetProcAddress(hK32, kK32MustKeep[i]);
        CHECK(in_module_image(hK32, p) || in_module_image(hKB, p) || in_module_image(hNt, p),
              "kernel32!%s missing or out-of-image (%p)", kK32MustKeep[i], (void *)p);
    }
    CHECK(in_module_image(hKB, GetProcAddress(hKB, "GetProcAddress")), "kernelbase!GetProcAddress");
}

static void test_sechost_apis(void)
{
    printf("2. sechost SetLocalRpcServer* & IdentityProviderEnumContext\n");
    HMODULE hSec = LoadLibraryA("sechost.dll");
    CHECK(hSec != NULL, "load sechost.dll");
    if (!hSec) return;

    DWORD (WINAPI *pSetIfSec)(void *, void *, DWORD) =
        (void *)GetProcAddress(hSec, "SetLocalRpcServerInterfaceSecurity");
    DWORD (WINAPI *pSetPsSec)(LPCWSTR, LPCWSTR, void *, DWORD) =
        (void *)GetProcAddress(hSec, "SetLocalRpcServerProtseqSecurity");
    DWORD (WINAPI *pEnumIdp)(DWORD, void **, void **) =
        (void *)GetProcAddress(hSec, "EnumerateIdentityProviders");
    DWORD (WINAPI *pRelIdp)(void *) =
        (void *)GetProcAddress(hSec, "ReleaseIdentityProviderEnumContext");
    CHECK(pSetIfSec && pSetPsSec && pEnumIdp && pRelIdp, "resolve sechost exports");
    if (!pSetIfSec || !pSetPsSec || !pEnumIdp || !pRelIdp) return;

    /* Prepare valid absolute and self-relative SDs + invalid SD */
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "init abs SD");
    BYTE rel_sd[128] = {0};
    DWORD rel_len = sizeof(rel_sd);
    CHECK(MakeSelfRelativeSD(&abs_sd, rel_sd, &rel_len), "make self-relative SD");
    BYTE bad_sd[40];
    memset(bad_sd, 0, sizeof(bad_sd));
    bad_sd[0] = 99; /* invalid Revision */

    DWORD fake_if[8] = { sizeof(fake_if), 0 };

    /* SetLocalRpcServerInterfaceSecurity */
    CHECK(pSetIfSec(NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "if_spec=NULL");
    CHECK(pSetIfSec((void *)(uintptr_t)0x1234, NULL, 0) == ERROR_INVALID_PARAMETER, "if_spec=bad");
    CHECK(pSetIfSec(fake_if, NULL, 0) == ERROR_SUCCESS, "if_spec valid, sd=NULL");
    /* Minor #4: absolute SD must not clobber thread LastError with ERROR_INSUFFICIENT_BUFFER */
    SetLastError(0x13572468u);
    CHECK(pSetIfSec(fake_if, &abs_sd, 0) == ERROR_SUCCESS, "if_spec valid, abs SD");
    CHECK(GetLastError() == 0x13572468u, "LastError clobbered=%#lx", (unsigned long)GetLastError());
    CHECK(pSetIfSec(fake_if, rel_sd, 1) == ERROR_SUCCESS, "if_spec valid, rel SD");
    CHECK(pSetIfSec(fake_if, (void *)(uintptr_t)0x1234, 0) == ERROR_INVALID_SECURITY_DESCR, "sd=bad ptr");
    CHECK(pSetIfSec(fake_if, bad_sd, 0) == ERROR_INVALID_SECURITY_DESCR, "sd=bad rev");

    /* C1 regression: self-relative SD with unmapped interior page between header and SID must reject cleanly */
    BYTE *gap_pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gap_pages != NULL, "VirtualAlloc 3 pages for C1");
    if (gap_pages) {
        static const BYTE kSysSid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
        memset(gap_pages, 0, 4096);
        gap_pages[0] = 1; /* Revision */
        *(WORD *)(gap_pages + 2) = 0x8000; /* SE_SELF_RELATIVE */
        *(DWORD *)(gap_pages + 4) = 0x2000; /* Owner offset on page 2 */
        memcpy(gap_pages + 0x2000, kSysSid, sizeof(kSysSid));
        DWORD old_prot = 0;
        CHECK(VirtualProtect(gap_pages + 0x1000, 4096, PAGE_NOACCESS, &old_prot), "PAGE_NOACCESS interior page");
        CHECK(pSetIfSec(fake_if, gap_pages, 0) == ERROR_INVALID_SECURITY_DESCR, "C1 gap self-relative SD");
        VirtualFree(gap_pages, 0, MEM_RELEASE);
    }

    /* C2 + Minor #6 regression: absolute SD with Control=0 and bogus Sacl/Dacl must not crash */
    SECURITY_DESCRIPTOR bogus_abs_sd;
    memset(&bogus_abs_sd, 0, sizeof(bogus_abs_sd));
    bogus_abs_sd.Revision = SECURITY_DESCRIPTOR_REVISION;
    bogus_abs_sd.Control = 0; /* neither SE_SACL_PRESENT nor SE_DACL_PRESENT */
    bogus_abs_sd.Sacl = (PACL)(uintptr_t)0xDEADBEEFu;
    bogus_abs_sd.Dacl = (PACL)(uintptr_t)0xCAFEBABEu;
    SetLastError(0x24681357u);
    CHECK(pSetIfSec(fake_if, &bogus_abs_sd, 0) == ERROR_SUCCESS, "C2 bogus Sacl/Dacl with Control=0");
    CHECK(GetLastError() == 0x24681357u, "C2 LastError preserved=%#lx", (unsigned long)GetLastError());
    BYTE rel_from_bogus[64] = {0};
    DWORD rel_bogus_len = sizeof(rel_from_bogus);
    CHECK(MakeSelfRelativeSD(&bogus_abs_sd, rel_from_bogus, &rel_bogus_len), "Minor #6 MakeSelfRelativeSD Control=0");

    /* SetLocalRpcServerProtseqSecurity */
    CHECK(pSetPsSec(NULL, NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "protseq=NULL");
    CHECK(pSetPsSec(L"", NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "protseq=empty");
    CHECK(pSetPsSec((LPCWSTR)(uintptr_t)0x1234, NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "protseq=bad");
    CHECK(pSetPsSec(L"bogus_proto", NULL, NULL, 0) == RPC_S_PROTSEQ_NOT_SUPPORTED, "protseq=bogus");
    CHECK(pSetPsSec(L"ncalrpc", NULL, NULL, 0) == ERROR_SUCCESS, "ncalrpc NULL ep/sd");
    CHECK(pSetPsSec(L"NCALRPC", L"test_ep_538", &abs_sd, 0) == ERROR_SUCCESS, "NCALRPC + ep + abs SD");
    CHECK(pSetPsSec(L"ncalrpc", L"test_ep_538", rel_sd, 0) == ERROR_SUCCESS, "ncalrpc + ep + rel SD");
    CHECK(pSetPsSec(L"ncalrpc", (LPCWSTR)(uintptr_t)0x1234, NULL, 0) == ERROR_INVALID_PARAMETER, "ep=bad");
    CHECK(pSetPsSec(L"ncalrpc", L"test_ep_538", bad_sd, 0) == ERROR_INVALID_SECURITY_DESCR, "protseq bad SD");

    /* EnumerateIdentityProviders + ReleaseIdentityProviderEnumContext */
    CHECK(pRelIdp(NULL) == ERROR_INVALID_PARAMETER, "release(NULL)");
    CHECK(pRelIdp((void *)(uintptr_t)0x12345678) == ERROR_INVALID_HANDLE, "release(bogus)");

    void *ctx = NULL, *info = (void *)(uintptr_t)0x1;
    CHECK(pEnumIdp(0, NULL, &info) == ERROR_INVALID_PARAMETER, "enum(NULL ctx)");
    CHECK(pEnumIdp(0, &ctx, NULL) == ERROR_INVALID_PARAMETER, "enum(NULL info)");

    DWORD erc = pEnumIdp(0, &ctx, &info);
    CHECK(erc == ERROR_NO_MORE_ITEMS && info == NULL && ctx != NULL,
          "first enum rc=%lu ctx=%p info=%p", (unsigned long)erc, ctx, info);
    if (ctx) {
        CHECK(pEnumIdp(0, &ctx, &info) == ERROR_NO_MORE_ITEMS, "second enum on live ctx");
        CHECK(pRelIdp(ctx) == ERROR_SUCCESS, "release valid ctx");
        CHECK(pRelIdp(ctx) == ERROR_INVALID_HANDLE, "double release ctx");
        CHECK(pEnumIdp(0, &ctx, &info) == ERROR_INVALID_HANDLE, "enum on released ctx");
    }
}

static void test_nt_file_iosb_alignment(void)
{
    printf("3. NtReadFile / NtWriteFile IO_STATUS_BLOCK alignment probing\n");
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "ntdll");
    if (!hNt) return;

    NTSTATUS (WINAPI *pNtWriteFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *) =
        (void *)GetProcAddress(hNt, "NtWriteFile");
    NTSTATUS (WINAPI *pNtReadFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, LARGE_INTEGER *, ULONG *) =
        (void *)GetProcAddress(hNt, "NtReadFile");
    CHECK(pNtWriteFile && pNtReadFile, "resolve NtReadFile/NtWriteFile");
    if (!pNtWriteFile || !pNtReadFile) return;

    WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"t53", 0, tmp_file) != 0, "GetTempFileNameW");

    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE raw_iosb[sizeof(IOSB_) + 8];
        memset(raw_iosb, 0, sizeof(raw_iosb));
        IOSB_ *misaligned = (IOSB_ *)(raw_iosb + 1);
        IOSB_ aligned = {0};
        const char payload[] = "titania538";
        char rbuf[32] = {0};
        LARGE_INTEGER zero = {{0}};

        /* Handle-before-probe preserved on wrong-type pseudo-handle */
        NTSTATUS st = pNtWriteFile((HANDLE)(intptr_t)-1, NULL, NULL, NULL, misaligned, payload, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_OBJECT_TYPE_MISMATCH, "NtWriteFile(-1, misalign) st=%#lx", (unsigned long)st);
        st = pNtReadFile((HANDLE)(intptr_t)-1, NULL, NULL, NULL, misaligned, rbuf, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_OBJECT_TYPE_MISMATCH, "NtReadFile(-1, misalign) st=%#lx", (unsigned long)st);

        /* Valid file handle + misaligned IOSB -> STATUS_DATATYPE_MISALIGNMENT (0x80000002) */
        st = pNtWriteFile(hf, NULL, NULL, NULL, misaligned, payload, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_DATATYPE_MISALIGN, "NtWriteFile(misalign) st=%#lx", (unsigned long)st);
        st = pNtReadFile(hf, NULL, NULL, NULL, misaligned, rbuf, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_DATATYPE_MISALIGN, "NtReadFile(misalign) st=%#lx", (unsigned long)st);

        /* Valid file handle + NULL IOSB -> STATUS_ACCESS_VIOLATION (0xC0000005) */
        st = pNtWriteFile(hf, NULL, NULL, NULL, NULL, payload, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_ACCESS_VIOLATION, "NtWriteFile(NULL iosb) st=%#lx", (unsigned long)st);
        st = pNtReadFile(hf, NULL, NULL, NULL, NULL, rbuf, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_ACCESS_VIOLATION, "NtReadFile(NULL iosb) st=%#lx", (unsigned long)st);

        /* Valid aligned IOSB round-trip succeeds */
        st = pNtWriteFile(hf, NULL, NULL, NULL, &aligned, payload, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_SUCCESS && aligned.Information == sizeof(payload) - 1,
              "NtWriteFile(aligned) st=%#lx info=%lu", (unsigned long)st, (unsigned long)aligned.Information);
        memset(&aligned, 0, sizeof(aligned));
        st = pNtReadFile(hf, NULL, NULL, NULL, &aligned, rbuf, sizeof(payload) - 1, &zero, NULL);
        CHECK(st == ST_SUCCESS && aligned.Information == sizeof(payload) - 1 && !memcmp(rbuf, payload, sizeof(payload) - 1),
              "NtReadFile(aligned) st=%#lx info=%lu", (unsigned long)st, (unsigned long)aligned.Information);

        CloseHandle(hf);
    }
    DeleteFileW(tmp_file);
}

static void test_win11_apisets(void)
{
    printf("4. Win11 24H2 API-sets (file-l1-2-4, processthreads-l1-1-4, wow64-l1-1-2, xstate-l2-1-1)\n");
    struct {
        const WCHAR *dll;
        const char *sym1;
        const char *sym2;
    } cases[] = {
        { L"api-ms-win-core-file-l1-2-4.dll",           "GetTempPath2W",                         "ReadDirectoryChangesExW" },
        { L"api-ms-win-core-processthreads-l1-1-4.dll", "SetProcessDynamicEHContinuationTargets", "SetProcessDynamicEnforcedCetCompatibleRanges" },
        { L"api-ms-win-core-wow64-l1-1-2.dll",          "IsWow64Process2",                       "IsWow64GuestMachineSupported" },
        { L"api-ms-win-core-xstate-l2-1-1.dll",         "InitializeContext2",                    "LocateXStateFeature" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HMODULE h = LoadLibraryExW(cases[i].dll, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        CHECK(h != NULL, "LoadLibraryExW(%ls) failed err=%lu", cases[i].dll, (unsigned long)GetLastError());
        if (h) {
            CHECK(GetProcAddress(h, cases[i].sym1) != NULL, "%ls!%s missing", cases[i].dll, cases[i].sym1);
            CHECK(GetProcAddress(h, cases[i].sym2) != NULL, "%ls!%s missing", cases[i].dll, cases[i].sym2);
            FreeLibrary(h);
        }
    }
    /* Unimplemented revisions must still be rejected */
    HMODULE bad1 = LoadLibraryExW(L"api-ms-win-core-file-l1-2-9.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(bad1 == NULL, "api-ms-win-core-file-l1-2-9 unexpectedly loaded");
    if (bad1) FreeLibrary(bad1);
    HMODULE bad2 = LoadLibraryExW(L"api-ms-win-core-processthreads-l1-1-9.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(bad2 == NULL, "api-ms-win-core-processthreads-l1-1-9 unexpectedly loaded");
    if (bad2) FreeLibrary(bad2);
}

int main(void)
{
    test_kernelbase_cross_dll_forwards();
    test_sechost_apis();
    test_nt_file_iosb_alignment();
    test_win11_apisets();
    if (fails) {
        printf("BASE_FWD_538 FAILED (%d)\n", fails);
        return 1;
    }
    printf("BASE_FWD_538 OK\n");
    return 0;
}
