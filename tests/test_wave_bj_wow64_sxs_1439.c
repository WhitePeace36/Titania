/*
 * Wave BJ (1439) regression test:
 *  - Win11 26100 64->32 WoW64 NtQueryInformationProcess(ProcessBasicInformation) returns PEB64
 *    (matching TEB64.Peb = PEB32 - 0x1000) while ProcessWow64Information returns PEB32, with full
 *    RUPP64/RUPP32 parity, OpenProcess handle parity, BeingDebugged on both PEBs, and exited-child
 *    PEB64 preservation.
 *  - Sibling 1 (i386): NtWow64QueryInformationProcess64(ProcessBasicInformation) on remote 32-bit
 *    child & OpenProcess handle returns PEB64 (PEB32 - 0x1000) with readable RUPP64.
 *  - Sibling 2 (both arches): NtCreateUserProcess for a 32-bit image sets PebAddressWow64 = PEB32,
 *    PebAddressNative = PEB64 (PEB32 - 0x1000), and (x64) PS_ATTRIBUTE_TEB_ADDRESS = TEB64.
 *  - SxS Win11 26100 parity: ACTCTX_SECTION_KEYED_DATA min cbSize & missing non-optional dependency
 *    failing CreateActCtxA with ERROR_SXS_CANT_GEN_ACTCTX (14001).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    ULONG pad;
    uint64_t Buffer;
} USTR64;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    uint32_t Buffer;
} USTR32;

typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    uint64_t ConsoleHandle;
    ULONG ConsoleFlags, pad0;
    uint64_t StdInput, StdOutput, StdError;
    USTR64 CurrentDirectoryPath;
    uint64_t CurrentDirectoryHandle;
    USTR64 DllPath, ImagePathName, CommandLine;
    uint64_t Environment;
    ULONG StartingX, StartingY, CountX, CountY;
    ULONG CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
    ULONG pad1;
    USTR64 WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    BYTE CurrentDirectores[32 * 24];
    uint64_t EnvironmentSize;
    uint64_t EnvironmentVersion;
    uint64_t PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
} RUPP64;

typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    uint32_t ConsoleHandle;
    ULONG ConsoleFlags;
    uint32_t StdInput, StdOutput, StdError;
    USTR32 CurrentDirectoryPath;
    uint32_t CurrentDirectoryHandle;
    USTR32 DllPath, ImagePathName, CommandLine;
    uint32_t Environment;
    ULONG StartingX, StartingY, CountX, CountY;
    ULONG CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
    USTR32 WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    BYTE CurrentDirectores[32 * 16];
    uint32_t EnvironmentSize;
    uint32_t EnvironmentVersion;
    uint32_t PackageDependencyData;
    ULONG ProcessGroupId;
    ULONG LoaderThreads;
} RUPP32;

_Static_assert(offsetof(RUPP64, ImagePathName) == 0x60, "RUPP64.ImagePathName");
_Static_assert(offsetof(RUPP64, WindowTitle) == 0xB0, "RUPP64.WindowTitle");
_Static_assert(offsetof(RUPP64, EnvironmentSize) == 0x3F0, "RUPP64.EnvironmentSize");
_Static_assert(sizeof(RUPP64) == 0x410, "RUPP64.size");

typedef struct {
    LONG ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_NATIVE;

typedef struct {
    LONG ExitStatus;
    ULONG pad0;
    uint64_t PebBaseAddress;
    uint64_t AffinityMask;
    LONG BasePriority;
    ULONG pad1;
    uint64_t UniqueProcessId;
    uint64_t InheritedFromUniqueProcessId;
} PBI64_T;
_Static_assert(sizeof(PBI64_T) == 48, "PBI64_T.size");

typedef struct {
    LONG ExitStatus;
    void *TebBaseAddress;
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} TBI_NATIVE;

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_UP;

typedef struct {
    SIZE_T Size;
    ULONG State;
    union {
        struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
        struct {
            ULONG OutputFlags;
            HANDLE FileHandle;
            HANDLE SectionHandle;
            ULONGLONG UserProcessParametersNative;
            ULONG UserProcessParametersWow64;
            ULONG CurrentParameterFlags;
            ULONGLONG PebAddressNative;
            ULONG PebAddressWow64;
            ULONGLONG ManifestAddress;
            ULONG ManifestSize;
        } SuccessState;
    };
} PS_CI_UP;
_Static_assert(sizeof(PS_CI_UP) == (sizeof(void *) == 8 ? 88 : 72), "PS_CI_UP size");

typedef struct {
    ULONG_PTR Attribute;
    SIZE_T Size;
    union { ULONG_PTR Value; void *ValuePtr; };
    SIZE_T *ReturnLength;
} PS_ATTR_UP;

typedef struct { SIZE_T TotalLength; PS_ATTR_UP Attributes[4]; } PS_AL4_UP;

typedef LONG (WINAPI *fn_NtQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NtQIT)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NtWow64QIP64)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NtWow64RVM64)(HANDLE, uint64_t, void *, uint64_t, uint64_t *);
typedef LONG (WINAPI *fn_RtlCreateParamsEx)(void **, const US_UP *, const US_UP *, const US_UP *, const US_UP *,
                                            void *, const US_UP *, const US_UP *, const US_UP *, const US_UP *, ULONG);
typedef LONG (WINAPI *fn_RtlDestroyParams)(void *);
typedef LONG (WINAPI *fn_NtCreateUserProcess)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, const void *, const void *,
                                              ULONG, ULONG, void *, PS_CI_UP *, void *);
typedef BOOL (WINAPI *fn_Wow64Disable)(void **);
typedef BOOL (WINAPI *fn_Wow64Revert)(void *);

static void check_rupp_pair(const char *tag, uint64_t r64_addr, const RUPP64 *r64, uint32_t r32_addr, const RUPP32 *r32)
{
    CHECK(r64_addr != 0 && r32_addr != 0 && r64_addr != (uint64_t)r32_addr,
          "%s: distinct RUPP64=0x%llx RUPP32=0x%lx", tag, (unsigned long long)r64_addr, (unsigned long)r32_addr);
    CHECK(r64->Length >= sizeof(RUPP64), "%s: RUPP64.Length=%lu", tag, (unsigned long)r64->Length);
    CHECK(r32->Length >= sizeof(RUPP32), "%s: RUPP32.Length=%lu", tag, (unsigned long)r32->Length);

#define CHK_STR(field) do { \
    CHECK(r64->field.Buffer >= r64_addr && r64->field.Buffer < r64_addr + r64->Length, \
          "%s: RUPP64.%s ptr 0x%llx not in [0x%llx, 0x%llx)", tag, #field, \
          (unsigned long long)r64->field.Buffer, (unsigned long long)r64_addr, \
          (unsigned long long)(r64_addr + r64->Length)); \
    CHECK(r32->field.Buffer >= r32_addr && r32->field.Buffer < r32_addr + r32->Length, \
          "%s: RUPP32.%s ptr 0x%lx not in [0x%lx, 0x%lx)", tag, #field, \
          (unsigned long)r32->field.Buffer, (unsigned long)r32_addr, \
          (unsigned long)(r32_addr + r32->Length)); \
    CHECK(r32->field.Length == r64->field.Length, "%s: %s Length 32=%u vs 64=%u", \
          tag, #field, (unsigned)r32->field.Length, (unsigned)r64->field.Length); \
} while (0)

    CHK_STR(ImagePathName);
    CHK_STR(CommandLine);
    CHK_STR(WindowTitle);
    CHK_STR(DesktopInfo);
    CHK_STR(ShellInfo);
#undef CHK_STR

    CHECK(r32->EnvironmentSize > 0 && (uint64_t)r32->EnvironmentSize == r64->EnvironmentSize,
          "%s: EnvironmentSize 32=%lu vs 64=%llu", tag,
          (unsigned long)r32->EnvironmentSize, (unsigned long long)r64->EnvironmentSize);
}

#ifdef _WIN64
static void test_x64_wow64_child(HMODULE nt)
{
    fn_NtQIP pQIP = (fn_NtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_NtQIT pQIT = (fn_NtQIT)GetProcAddress(nt, "NtQueryInformationThread");
    fn_RtlCreateParamsEx pCreateParams = (fn_RtlCreateParamsEx)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    fn_RtlDestroyParams pDestroyParams = (fn_RtlDestroyParams)GetProcAddress(nt, "RtlDestroyProcessParameters");
    fn_NtCreateUserProcess pNtCUP = (fn_NtCreateUserProcess)GetProcAddress(nt, "NtCreateUserProcess");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_Wow64Disable pDisable = (fn_Wow64Disable)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
    fn_Wow64Revert pRevert = (fn_Wow64Revert)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");

    CHECK(pQIP && pQIT && pCreateParams && pDestroyParams && pNtCUP, "resolved ntdll exports");
    if (!pQIP || !pQIT) return;

    void *redir = NULL;
    BOOL redir_off = pDisable ? pDisable(&redir) : FALSE;

    /* 1. CreateProcessA on 32-bit syswow64\msinfo32.exe (CREATE_SUSPENDED) */
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA("C:\\windows\\syswow64\\msinfo32.exe", NULL, NULL, NULL,
                             FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA syswow64\\msinfo32.exe failed gle=%lu", GetLastError());
    if (ok) {
        TBI_NATIVE tbi;
        memset(&tbi, 0xcc, sizeof tbi);
        LONG st = pQIT(pi.hThread, 0 /* ThreadBasicInformation */, &tbi, sizeof tbi, NULL);
        CHECK(st == 0 && tbi.TebBaseAddress != NULL, "ThreadBasicInformation st=0x%lx teb=%p", (unsigned long)st, tbi.TebBaseAddress);

        BYTE teb64[0x1820], teb32[0x1000];
        SIZE_T got = 0;
        memset(teb64, 0, sizeof teb64);
        memset(teb32, 0, sizeof teb32);
        CHECK(ReadProcessMemory(pi.hProcess, tbi.TebBaseAddress, teb64, sizeof teb64, &got) && got == sizeof teb64,
              "RPM teb64 got=%llu", (unsigned long long)got);

        uint64_t teb64_self = 0, teb64_exc = 0, teb64_peb = 0;
        int32_t wow_off = 0;
        memcpy(&teb64_exc, teb64 + 0x00, 8);
        memcpy(&teb64_self, teb64 + 0x30, 8);
        memcpy(&teb64_peb, teb64 + 0x60, 8);
        memcpy(&wow_off, teb64 + 0x180C, 4);
        CHECK(teb64_self == (uint64_t)(uintptr_t)tbi.TebBaseAddress, "TEB64.Self mismatch");
        CHECK(wow_off == 0x2000, "TEB64.WowTebOffset=%d", (int)wow_off);
        CHECK(teb64_exc == (uint64_t)(uintptr_t)tbi.TebBaseAddress + 0x2000, "TEB64.ExceptionList != teb64+0x2000");

        CHECK(ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)teb64_exc, teb32, sizeof teb32, &got) && got == sizeof teb32,
              "RPM teb32 got=%llu", (unsigned long long)got);
        uint32_t teb32_peb = 0;
        memcpy(&teb32_peb, teb32 + 0x30, 4);
        CHECK((uint64_t)teb32_peb == teb64_peb + 0x1000,
              "TEB32.Peb=0x%lx != TEB64.Peb+0x1000=0x%llx",
              (unsigned long)teb32_peb, (unsigned long long)(teb64_peb + 0x1000));

        PBI_NATIVE pbi;
        memset(&pbi, 0xcc, sizeof pbi);
        st = pQIP(pi.hProcess, 0 /* ProcessBasicInformation */, &pbi, sizeof pbi, NULL);
        CHECK(st == 0, "PBI st=0x%lx", (unsigned long)st);
        CHECK((uint64_t)(uintptr_t)pbi.PebBaseAddress == teb64_peb,
              "PBI.PebBaseAddress=%p != TEB64.Peb=0x%llx", pbi.PebBaseAddress, (unsigned long long)teb64_peb);

        ULONG_PTR wow_peb = 0;
        st = pQIP(pi.hProcess, 26 /* ProcessWow64Information */, &wow_peb, sizeof wow_peb, NULL);
        CHECK(st == 0 && (uint64_t)wow_peb == (uint64_t)teb32_peb,
              "ProcessWow64Information st=0x%lx peb=0x%llx expected=0x%lx",
              (unsigned long)st, (unsigned long long)wow_peb, (unsigned long)teb32_peb);

        BYTE peb64[0x400], peb32[0x500];
        memset(peb64, 0, sizeof peb64);
        memset(peb32, 0, sizeof peb32);
        CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb64, sizeof peb64, &got) && got == sizeof peb64,
              "RPM peb64 got=%llu", (unsigned long long)got);
        CHECK(ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)teb32_peb, peb32, sizeof peb32, &got) && got == sizeof peb32,
              "RPM peb32 got=%llu", (unsigned long long)got);
        CHECK(peb64[2] == 0 && peb32[2] == 0, "initial BeingDebugged peb64=%u peb32=%u", peb64[2], peb32[2]);

        uint64_t rupp64_addr = 0;
        uint32_t rupp32_addr = 0;
        memcpy(&rupp64_addr, peb64 + 0x20, 8);
        memcpy(&rupp32_addr, peb32 + 0x10, 4);
        RUPP64 r64;
        RUPP32 r32;
        memset(&r64, 0, sizeof r64);
        memset(&r32, 0, sizeof r32);
        CHECK(rupp64_addr != 0 && ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)rupp64_addr, &r64, sizeof r64, &got) && got == sizeof r64,
              "RPM RUPP64 addr=0x%llx got=%llu", (unsigned long long)rupp64_addr, (unsigned long long)got);
        CHECK(rupp32_addr != 0 && ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)rupp32_addr, &r32, sizeof r32, &got) && got == sizeof r32,
              "RPM RUPP32 addr=0x%lx got=%llu", (unsigned long)rupp32_addr, (unsigned long long)got);
        check_rupp_pair("x64-createprocess", rupp64_addr, &r64, rupp32_addr, &r32);

        /* Resume so proclist registers, then verify OpenProcess(pid) also gets PEB64 via tt_process_peb path */
        ResumeThread(pi.hThread);
        WaitForInputIdle(pi.hProcess, 1000);

        HANDLE hopen = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pi.dwProcessId);
        CHECK(hopen != NULL, "OpenProcess(wow64 child) failed gle=%lu", GetLastError());
        if (hopen) {
            PBI_NATIVE pbi_open;
            memset(&pbi_open, 0, sizeof pbi_open);
            st = pQIP(hopen, 0, &pbi_open, sizeof pbi_open, NULL);
            CHECK(st == 0 && (uint64_t)(uintptr_t)pbi_open.PebBaseAddress == teb64_peb,
                  "OpenProcess PBI st=0x%lx peb=%p expected=0x%llx",
                  (unsigned long)st, pbi_open.PebBaseAddress, (unsigned long long)teb64_peb);
            ULONG_PTR wow_open = 0;
            st = pQIP(hopen, 26, &wow_open, sizeof wow_open, NULL);
            CHECK(st == 0 && (uint64_t)wow_open == (uint64_t)teb32_peb,
                  "OpenProcess Wow64Info st=0x%lx peb=0x%llx expected=0x%lx",
                  (unsigned long)st, (unsigned long long)wow_open, (unsigned long)teb32_peb);
            CloseHandle(hopen);
        }

        /* DebugActiveProcess sets BeingDebugged == 1 in BOTH PEB64 and PEB32 */
        BOOL dbg = DebugActiveProcess(pi.dwProcessId);
        CHECK(dbg, "DebugActiveProcess failed gle=%lu", GetLastError());
        if (dbg) {
            BYTE bd64 = 0, bd32 = 0;
            CHECK(ReadProcessMemory(pi.hProcess, (BYTE *)pbi.PebBaseAddress + 2, &bd64, 1, &got) && got == 1 && bd64 == 1,
                  "BeingDebugged in PEB64=%u", bd64);
            CHECK(ReadProcessMemory(pi.hProcess, (BYTE *)(uintptr_t)teb32_peb + 2, &bd32, 1, &got) && got == 1 && bd32 == 1,
                  "BeingDebugged in PEB32=%u", bd32);
        }

        /* Exited 32-bit child keeps consistent PEB64 on ProcessBasicInformation */
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        PBI_NATIVE pbi_dead;
        memset(&pbi_dead, 0, sizeof pbi_dead);
        st = pQIP(pi.hProcess, 0, &pbi_dead, sizeof pbi_dead, NULL);
        CHECK(st == 0 && (uint64_t)(uintptr_t)pbi_dead.PebBaseAddress == teb64_peb,
              "exited child PBI st=0x%lx peb=%p expected=0x%llx",
              (unsigned long)st, pbi_dead.PebBaseAddress, (unsigned long long)teb64_peb);

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 2. NtCreateUserProcess launching 32-bit WoW64 image: PebAddressNative=PEB64, PebAddressWow64=PEB32, out_teb=TEB64 */
    if (pCreateParams && pDestroyParams && pNtCUP) {
        WCHAR img_dos[] = L"C:\\windows\\syswow64\\msinfo32.exe";
        WCHAR img_nt[] = L"\\??\\C:\\windows\\syswow64\\msinfo32.exe";
        US_UP u_img = { (USHORT)(wcslen(img_dos) * 2), (USHORT)((wcslen(img_dos) + 1) * 2), img_dos };
        void *params = NULL;
        LONG st = pCreateParams(&params, &u_img, NULL, NULL, &u_img, NULL, NULL, NULL, NULL, NULL, 1);
        CHECK(st == 0 && params != NULL, "RtlCreateProcessParametersEx st=0x%lx", (unsigned long)st);
        if (params) {
            PS_CI_UP ci;
            memset(&ci, 0, sizeof ci);
            ci.Size = sizeof ci;
            void *teb_attr = NULL;
            SIZE_T teb_ret = 0;
            PS_AL4_UP al;
            memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005; /* PS_ATTRIBUTE_IMAGE_NAME */
            al.Attributes[0].Size = wcslen(img_nt) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = img_nt;
            al.Attributes[1].Attribute = 0x10004; /* PS_ATTRIBUTE_TEB_ADDRESS */
            al.Attributes[1].Size = sizeof teb_attr;
            al.Attributes[1].ValuePtr = &teb_attr;
            al.Attributes[1].ReturnLength = &teb_ret;

            HANDLE hp = NULL, ht = NULL;
            st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                        0, 1 /* THREAD_CREATE_FLAGS_CREATE_SUSPENDED */, params, &ci, &al);
            CHECK(st == 0 && hp && ht && ci.State == 6,
                  "NtCreateUserProcess(wow64) st=0x%lx state=%lu", (unsigned long)st, (unsigned long)ci.State);
            if (st == 0 && hp && ht) {
                CHECK(ci.SuccessState.PebAddressWow64 != 0, "PebAddressWow64=0");
                CHECK(ci.SuccessState.PebAddressNative == (ULONGLONG)ci.SuccessState.PebAddressWow64 - 0x1000,
                      "PebAddressNative=0x%llx != PebAddressWow64-0x1000=0x%llx",
                      (unsigned long long)ci.SuccessState.PebAddressNative,
                      (unsigned long long)((ULONGLONG)ci.SuccessState.PebAddressWow64 - 0x1000));
                PBI_NATIVE pbi;
                memset(&pbi, 0, sizeof pbi);
                CHECK(pQIP(hp, 0, &pbi, sizeof pbi, NULL) == 0 &&
                      (uint64_t)(uintptr_t)pbi.PebBaseAddress == ci.SuccessState.PebAddressNative,
                      "NtCUP PBI=%p != PebAddressNative=0x%llx",
                      pbi.PebBaseAddress, (unsigned long long)ci.SuccessState.PebAddressNative);
                ULONG_PTR wpeb = 0;
                CHECK(pQIP(hp, 26, &wpeb, sizeof wpeb, NULL) == 0 &&
                      (ULONG)wpeb == ci.SuccessState.PebAddressWow64,
                      "NtCUP Wow64Info=0x%lx != PebAddressWow64=0x%lx",
                      (unsigned long)wpeb, (unsigned long)ci.SuccessState.PebAddressWow64);
                TBI_NATIVE tbi;
                memset(&tbi, 0, sizeof tbi);
                CHECK(pQIT(ht, 0, &tbi, sizeof tbi, NULL) == 0 && teb_attr == tbi.TebBaseAddress,
                      "NtCUP out_teb=%p != TBI.TebBaseAddress=%p", teb_attr, tbi.TebBaseAddress);
                TerminateProcess(hp, 0);
                WaitForSingleObject(hp, 5000);
                CloseHandle(ht);
                CloseHandle(hp);
            }
            pDestroyParams(params);
        }
    }

    if (redir_off && pRevert) pRevert(redir);
}
#else
static void test_i386_remote_peb64(HMODULE nt)
{
    fn_NtQIP pQIP = (fn_NtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_NtWow64QIP64 pQIP64 = (fn_NtWow64QIP64)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
    fn_NtWow64RVM64 pRVM64 = (fn_NtWow64RVM64)GetProcAddress(nt, "NtWow64ReadVirtualMemory64");
    fn_RtlCreateParamsEx pCreateParams = (fn_RtlCreateParamsEx)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    fn_RtlDestroyParams pDestroyParams = (fn_RtlDestroyParams)GetProcAddress(nt, "RtlDestroyProcessParameters");
    fn_NtCreateUserProcess pNtCUP = (fn_NtCreateUserProcess)GetProcAddress(nt, "NtCreateUserProcess");

    CHECK(pQIP && pQIP64 && pRVM64, "resolved i386 ntdll wow64 exports");
    if (!pQIP || !pQIP64 || !pRVM64) return;

    char self_a[MAX_PATH] = "";
    WCHAR self_w[MAX_PATH] = L"";
    GetModuleFileNameA(NULL, self_a, MAX_PATH);
    GetModuleFileNameW(NULL, self_w, MAX_PATH);

    char cmd_a[MAX_PATH + 32];
    snprintf(cmd_a, sizeof cmd_a, "\"%s\" --child", self_a);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(self_a, cmd_a, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(self --child) failed gle=%lu", GetLastError());
    if (ok) {
        PBI_NATIVE pbi32;
        memset(&pbi32, 0, sizeof pbi32);
        LONG st = pQIP(pi.hProcess, 0, &pbi32, sizeof pbi32, NULL);
        CHECK(st == 0 && pbi32.PebBaseAddress != NULL, "i386 PBI st=0x%lx peb=%p", (unsigned long)st, pbi32.PebBaseAddress);

        ULONG_PTR wpeb = 0;
        st = pQIP(pi.hProcess, 26, &wpeb, sizeof wpeb, NULL);
        CHECK(st == 0 && wpeb == (ULONG_PTR)pbi32.PebBaseAddress,
              "i386 Wow64Info=0x%lx != PBI=%p", (unsigned long)wpeb, pbi32.PebBaseAddress);

        PBI64_T pbi64;
        memset(&pbi64, 0, sizeof pbi64);
        st = pQIP64(pi.hProcess, 0, &pbi64, sizeof pbi64, NULL);
        uint64_t expected_peb64 = (uint64_t)(uintptr_t)pbi32.PebBaseAddress - 0x1000ull;
        CHECK(st == 0 && pbi64.PebBaseAddress == expected_peb64,
              "NtWow64QIP64(remote 32) st=0x%lx peb64=0x%llx expected=0x%llx",
              (unsigned long)st, (unsigned long long)pbi64.PebBaseAddress, (unsigned long long)expected_peb64);

        BYTE peb64[0x400], peb32[0x500];
        uint64_t got64 = 0;
        SIZE_T got32 = 0;
        memset(peb64, 0, sizeof peb64);
        memset(peb32, 0, sizeof peb32);
        CHECK(pRVM64(pi.hProcess, pbi64.PebBaseAddress, peb64, sizeof peb64, &got64) == 0 && got64 == sizeof peb64,
              "NtWow64RVM64 peb64 got=%llu", (unsigned long long)got64);
        CHECK(ReadProcessMemory(pi.hProcess, pbi32.PebBaseAddress, peb32, sizeof peb32, &got32) && got32 == sizeof peb32,
              "RPM peb32 got=%lu", (unsigned long)got32);

        uint64_t rupp64_addr = 0;
        uint32_t rupp32_addr = 0;
        memcpy(&rupp64_addr, peb64 + 0x20, 8);
        memcpy(&rupp32_addr, peb32 + 0x10, 4);
        RUPP64 r64;
        RUPP32 r32;
        memset(&r64, 0, sizeof r64);
        memset(&r32, 0, sizeof r32);
        CHECK(rupp64_addr != 0 && pRVM64(pi.hProcess, rupp64_addr, &r64, sizeof r64, &got64) == 0 && got64 == sizeof r64,
              "NtWow64RVM64 RUPP64 addr=0x%llx got=%llu", (unsigned long long)rupp64_addr, (unsigned long long)got64);
        CHECK(rupp32_addr != 0 && ReadProcessMemory(pi.hProcess, (void *)(uintptr_t)rupp32_addr, &r32, sizeof r32, &got32) && got32 == sizeof r32,
              "RPM RUPP32 addr=0x%lx got=%lu", (unsigned long)rupp32_addr, (unsigned long)got32);
        check_rupp_pair("i386-remote-wow64", rupp64_addr, &r64, rupp32_addr, &r32);

        /* Resume child briefly (child sleeps 5s) so proclist registers, verify OpenProcess path too */
        ResumeThread(pi.hThread);
        Sleep(100);
        HANDLE hopen = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(hopen != NULL, "OpenProcess(i386 child) failed gle=%lu", GetLastError());
        if (hopen) {
            PBI64_T pbi64_open;
            memset(&pbi64_open, 0, sizeof pbi64_open);
            st = pQIP64(hopen, 0, &pbi64_open, sizeof pbi64_open, NULL);
            CHECK(st == 0 && pbi64_open.PebBaseAddress == expected_peb64,
                  "OpenProcess NtWow64QIP64 st=0x%lx peb64=0x%llx expected=0x%llx",
                  (unsigned long)st, (unsigned long long)pbi64_open.PebBaseAddress, (unsigned long long)expected_peb64);
            CloseHandle(hopen);
        }

        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 2. NtCreateUserProcess launching 32-bit self: PebAddressNative == PebAddressWow64 - 0x1000 */
    if (pCreateParams && pDestroyParams && pNtCUP) {
        WCHAR img_nt[MAX_PATH + 8];
        WCHAR cmd_w[MAX_PATH + 32];
        swprintf(img_nt, MAX_PATH + 8, L"\\??\\%ls", self_w);
        swprintf(cmd_w, MAX_PATH + 32, L"\"%ls\" --child", self_w);
        US_UP u_img = { (USHORT)(wcslen(self_w) * 2), (USHORT)((wcslen(self_w) + 1) * 2), self_w };
        US_UP u_cmd = { (USHORT)(wcslen(cmd_w) * 2), (USHORT)((wcslen(cmd_w) + 1) * 2), cmd_w };
        void *params = NULL;
        LONG st = pCreateParams(&params, &u_img, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1);
        CHECK(st == 0 && params != NULL, "i386 RtlCreateProcessParametersEx st=0x%lx", (unsigned long)st);
        if (params) {
            PS_CI_UP ci;
            memset(&ci, 0, sizeof ci);
            ci.Size = sizeof ci;
            PS_AL4_UP al;
            memset(&al, 0, sizeof al);
            al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_UP);
            al.Attributes[0].Attribute = 0x20005;
            al.Attributes[0].Size = wcslen(img_nt) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = img_nt;

            HANDLE hp = NULL, ht = NULL;
            st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                        0, 1 /* THREAD_CREATE_FLAGS_CREATE_SUSPENDED */, params, &ci, &al);
            CHECK(st == 0 && hp && ht && ci.State == 6,
                  "i386 NtCreateUserProcess st=0x%lx state=%lu", (unsigned long)st, (unsigned long)ci.State);
            if (st == 0 && hp && ht) {
                CHECK(ci.SuccessState.PebAddressWow64 != 0, "i386 PebAddressWow64=0");
                CHECK(ci.SuccessState.PebAddressNative == (ULONGLONG)ci.SuccessState.PebAddressWow64 - 0x1000,
                      "i386 PebAddressNative=0x%llx != PebAddressWow64-0x1000=0x%llx",
                      (unsigned long long)ci.SuccessState.PebAddressNative,
                      (unsigned long long)((ULONGLONG)ci.SuccessState.PebAddressWow64 - 0x1000));
                TerminateProcess(hp, 0);
                WaitForSingleObject(hp, 5000);
                CloseHandle(ht);
                CloseHandle(hp);
            }
            pDestroyParams(params);
        }
    }
}
#endif

static void test_sxs_win11_parity(void)
{
    /* Win11 26100 ACTCTX_SECTION_KEYED_DATA minimum cbSize = offsetof(ulAssemblyRosterIndex) (64B x64 / 36B i386) */
    ACTCTX_SECTION_KEYED_DATA kd;
    memset(&kd, 0x55, sizeof kd);
    kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, hActCtx);
    SetLastError(0xdeadbeef);
    BOOL ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"nosuch_wave_bj.dll", &kd);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "FindActCtxSectionStringW cbSize=%lu ok=%d gle=%lu", (unsigned long)kd.cbSize, ok, GetLastError());

    memset(&kd, 0x55, sizeof kd);
    kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, ulAssemblyRosterIndex);
    SetLastError(0xdeadbeef);
    ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"nosuch_wave_bj.dll", &kd);
    CHECK(!ok && GetLastError() == ERROR_SXS_KEY_NOT_FOUND && kd.ulAssemblyRosterIndex == 0x55555555u,
          "FindActCtxSectionStringW min cbSize=%lu ok=%d gle=%lu roster=0x%lx",
          (unsigned long)kd.cbSize, ok, GetLastError(), (unsigned long)kd.ulAssemblyRosterIndex);

    /* Missing non-optional dependency fails CreateActCtxA with ERROR_SXS_CANT_GEN_ACTCTX (14001) */
    char tmpdir[MAX_PATH] = "", mpath[MAX_PATH + 64] = "";
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(n > 0 && n < sizeof tmpdir, "GetTempPathA failed");
    if (n > 0 && n < sizeof tmpdir) {
        snprintf(mpath, sizeof mpath, "%swave_bj_missing_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
        FILE *f = fopen(mpath, "wb");
        CHECK(f != NULL, "create temp manifest %s", mpath);
        if (f) {
            static const char xml[] =
                "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
                "<dependency><dependentAssembly>"
                "<assemblyIdentity type=\"win32\" name=\"Titania.WaveBJ.Missing\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
                "</dependentAssembly></dependency></assembly>\n";
            fwrite(xml, 1, sizeof(xml) - 1, f);
            fclose(f);

            ACTCTXA ac;
            memset(&ac, 0, sizeof ac);
            ac.cbSize = sizeof ac;
            ac.lpSource = mpath;
            SetLastError(0xdeadbeef);
            HANDLE h = CreateActCtxA(&ac);
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001 /* ERROR_SXS_CANT_GEN_ACTCTX */,
                  "CreateActCtxA(missing dep) h=%p gle=%lu", h, GetLastError());
            if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
            DeleteFileA(mpath);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--child")) {
        Sleep(5000);
        return 0;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll handle");
    if (nt) {
#ifdef _WIN64
        test_x64_wow64_child(nt);
#else
        test_i386_remote_peb64(nt);
#endif
    }
    test_sxs_win11_parity();

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_BJ_WOW64_SXS_1439 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BJ_WOW64_SXS_1439 OK\n");
    return 0;
}
