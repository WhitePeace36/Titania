/*
 * Wave BN (1439) regression test:
 *  1. WoW64 PEB64->Ldr (PEB_LDR_DATA64 + main EXE LDR_DATA_TABLE_ENTRY64):
 *     - On x64 inspecting a 32-bit WoW64 child (syswow64\msinfo32.exe):
 *       * While CREATE_SUSPENDED: PEB64->Ldr == 0 and PEB32->Ldr == 0.
 *       * After ResumeThread: PEB64->Ldr != 0, PEB_LDR_DATA64 has Length==0x58, Initialized==1,
 *         valid 64-bit circular InLoadOrderModuleList / InMemoryOrderModuleList containing the
 *         main EXE LDR_DATA_TABLE_ENTRY64 (DllBase==PEB64.ImageBaseAddress, SizeOfImage>0,
 *         readable FullDllName/BaseDllName), and empty self-linked InInitializationOrderModuleList.
 *       * Toolhelp32 TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32 lists 64-bit WoW64 host modules + 32-bit
 *         modules cleanly with PEB64->Ldr non-NULL (fixing kernel32:toolhelp is_old_wow_pid false positive).
 *     - On i386 (WoW64):
 *       * Self PEB64->Ldr via NtWow64QueryInformationProcess64 + NtWow64ReadVirtualMemory64 has
 *         valid PEB_LDR_DATA64 and main EXE LDR_DATA_TABLE_ENTRY64 matching GetModuleHandleW(NULL).
 *       * Remote 32-bit child has PEB64->Ldr == 0 while CREATE_SUSPENDED and valid non-NULL
 *         PEB64->Ldr after ResumeThread.
 *  2. Debug object kill_on_exit==false early detach before tt_dbg_process_start (both arches):
 *     - CREATE_SUSPENDED | DEBUG_PROCESS + CloseHandle(debug, flags=0) + ResumeThread: child exits 0
 *       immediately without hanging 30s or exiting STATUS_DEBUGGER_INACTIVE.
 *     - Unsuspended DEBUG_PROCESS + immediate CloseHandle(debug, flags=0): child exits 0 immediately.
 *     - Control: DEBUG_KILL_ON_CLOSE (flags=1) + CloseHandle(debug) still terminates child with
 *       STATUS_DEBUGGER_INACTIVE (0xC0000354).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    uint64_t Flink;
    uint64_t Blink;
} LE64;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    ULONG pad;
    uint64_t Buffer;
} USTR64;

typedef struct {
    ULONG Length;
    BOOLEAN Initialized;
    BYTE pad0[3];
    uint64_t SsHandle;
    LE64 InLoadOrderModuleList;
    LE64 InMemoryOrderModuleList;
    LE64 InInitializationOrderModuleList;
    uint64_t EntryInProgress;
    BOOLEAN ShutdownInProgress;
    BYTE pad1[7];
    uint64_t ShutdownThreadId;
} PEB_LDR64;
_Static_assert(sizeof(PEB_LDR64) == 0x58, "PEB_LDR64 size");
_Static_assert(offsetof(PEB_LDR64, InLoadOrderModuleList) == 0x10, "PEB_LDR64.InLoadOrderModuleList");
_Static_assert(offsetof(PEB_LDR64, InMemoryOrderModuleList) == 0x20, "PEB_LDR64.InMemoryOrderModuleList");
_Static_assert(offsetof(PEB_LDR64, InInitializationOrderModuleList) == 0x30, "PEB_LDR64.InInitializationOrderModuleList");

typedef struct {
    LE64 InLoadOrderLinks;
    LE64 InMemoryOrderLinks;
    LE64 InInitializationOrderLinks;
    uint64_t DllBase;
    uint64_t EntryPoint;
    ULONG SizeOfImage;
    ULONG pad0;
    USTR64 FullDllName;
    USTR64 BaseDllName;
    ULONG Flags;
    USHORT LoadCount;
    USHORT TlsIndex;
    LE64 HashLinks;
    ULONG TimeDateStamp;
    ULONG pad1;
    uint64_t EntryPointActivationContext;
    uint64_t Lock;
    uint64_t DdagNode;
    LE64 NodeModuleLink;
    uint64_t LoadContext;
    uint64_t ParentDllBase;
    uint64_t SwitchBackContext;
    uint64_t BaseAddressIndexNode[3];
    uint64_t MappingInfoIndexNode[3];
    uint64_t OriginalBase;
    int64_t LoadTime;
    ULONG BaseNameHashValue;
    ULONG LoadReason;
    ULONG ImplicitPathOptions;
    ULONG ReferenceCount;
    ULONG DependentLoadFlags;
    BYTE SigningLevel;
    BYTE pad2[3];
} LDR_ENT64;
_Static_assert(sizeof(LDR_ENT64) == 0x120, "LDR_ENT64 size");
_Static_assert(offsetof(LDR_ENT64, DllBase) == 0x30, "LDR_ENT64.DllBase");
_Static_assert(offsetof(LDR_ENT64, FullDllName) == 0x48, "LDR_ENT64.FullDllName");
_Static_assert(offsetof(LDR_ENT64, BaseDllName) == 0x58, "LDR_ENT64.BaseDllName");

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
_Static_assert(sizeof(PBI64_T) == 48, "PBI64_T size");

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_T;

typedef LONG (WINAPI *fn_NtQIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NtWow64QIP64)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_NtWow64RVM64)(HANDLE, uint64_t, void *, uint64_t, uint64_t *);
typedef LONG (WINAPI *fn_NtCreateDebugObject)(HANDLE *, ACCESS_MASK, OA_T *, ULONG);
typedef LONG (WINAPI *fn_NtDebugActiveProcess)(HANDLE, HANDLE);
typedef void (WINAPI *fn_DbgUiSetThreadDebugObject)(HANDLE);
typedef BOOL (WINAPI *fn_Wow64Disable)(void **);
typedef BOOL (WINAPI *fn_Wow64Revert)(void *);

static int wstr_ends_ci(const WCHAR *hay, const WCHAR *suffix)
{
    size_t hl = wcslen(hay), sl = wcslen(suffix);
    if (hl < sl) return 0;
    return _wcsicmp(hay + hl - sl, suffix) == 0;
}

typedef int (*read64_fn)(HANDLE hp, uint64_t addr, void *buf, size_t len, void *ctx);

static void verify_peb64_ldr(const char *tag, HANDLE hp, uint64_t peb64_addr,
                             uint64_t expected_base, const WCHAR *expected_basename,
                             read64_fn rfn, void *rctx)
{
    BYTE peb64[0x40];
    memset(peb64, 0, sizeof peb64);
    CHECK(rfn(hp, peb64_addr, peb64, sizeof peb64, rctx), "%s: read PEB64 at 0x%llx",
          tag, (unsigned long long)peb64_addr);

    uint64_t img_base = 0, ldr64_addr = 0;
    memcpy(&img_base, peb64 + 0x10, 8);
    memcpy(&ldr64_addr, peb64 + 0x18, 8);
    CHECK(img_base != 0, "%s: PEB64.ImageBaseAddress == 0", tag);
    if (expected_base)
        CHECK(img_base == expected_base, "%s: PEB64.ImageBaseAddress=0x%llx != 0x%llx",
              tag, (unsigned long long)img_base, (unsigned long long)expected_base);
    CHECK(ldr64_addr != 0, "%s: PEB64.Ldr == 0", tag);
    if (!ldr64_addr) return;

    PEB_LDR64 ldr;
    memset(&ldr, 0, sizeof ldr);
    CHECK(rfn(hp, ldr64_addr, &ldr, sizeof ldr, rctx), "%s: read PEB_LDR64 at 0x%llx",
          tag, (unsigned long long)ldr64_addr);
    CHECK(ldr.Length == sizeof(PEB_LDR64), "%s: PEB_LDR64.Length=0x%lx", tag, (unsigned long)ldr.Length);
    CHECK(ldr.Initialized == 1, "%s: PEB_LDR64.Initialized=%u", tag, (unsigned)ldr.Initialized);

    uint64_t load_head = ldr64_addr + offsetof(PEB_LDR64, InLoadOrderModuleList);
    uint64_t mem_head  = ldr64_addr + offsetof(PEB_LDR64, InMemoryOrderModuleList);
    uint64_t init_head = ldr64_addr + offsetof(PEB_LDR64, InInitializationOrderModuleList);

    CHECK(ldr.InLoadOrderModuleList.Flink != 0 && ldr.InLoadOrderModuleList.Flink != load_head,
          "%s: InLoadOrderModuleList empty (Flink=0x%llx head=0x%llx)",
          tag, (unsigned long long)ldr.InLoadOrderModuleList.Flink, (unsigned long long)load_head);
    CHECK(ldr.InMemoryOrderModuleList.Flink != 0 && ldr.InMemoryOrderModuleList.Flink != mem_head,
          "%s: InMemoryOrderModuleList empty", tag);
    CHECK(ldr.InInitializationOrderModuleList.Flink == init_head &&
          ldr.InInitializationOrderModuleList.Blink == init_head,
          "%s: InInitializationOrderModuleList not self-linked", tag);

    uint64_t ent_addr = ldr.InLoadOrderModuleList.Flink;
    LDR_ENT64 ent;
    memset(&ent, 0, sizeof ent);
    CHECK(rfn(hp, ent_addr, &ent, sizeof ent, rctx), "%s: read LDR_ENT64 at 0x%llx",
          tag, (unsigned long long)ent_addr);
    CHECK(ent.InLoadOrderLinks.Flink == load_head && ent.InLoadOrderLinks.Blink == load_head,
          "%s: InLoadOrderLinks not circular back to head", tag);
    CHECK(ldr.InMemoryOrderModuleList.Flink == ent_addr + offsetof(LDR_ENT64, InMemoryOrderLinks),
          "%s: InMemoryOrderModuleList.Flink mismatch", tag);
    CHECK(ent.InMemoryOrderLinks.Flink == mem_head && ent.InMemoryOrderLinks.Blink == mem_head,
          "%s: InMemoryOrderLinks not circular back to head", tag);
    CHECK(ent.DllBase == img_base, "%s: ent.DllBase=0x%llx != img_base=0x%llx",
          tag, (unsigned long long)ent.DllBase, (unsigned long long)img_base);
    CHECK(ent.SizeOfImage > 0, "%s: ent.SizeOfImage == 0", tag);

    WCHAR base_name[260], full_name[520];
    memset(base_name, 0, sizeof base_name);
    memset(full_name, 0, sizeof full_name);
    CHECK(ent.BaseDllName.Length > 0 && ent.BaseDllName.Length < sizeof(base_name) - 2 && ent.BaseDllName.Buffer != 0,
          "%s: BaseDllName invalid len=%u buf=0x%llx",
          tag, (unsigned)ent.BaseDllName.Length, (unsigned long long)ent.BaseDllName.Buffer);
    if (ent.BaseDllName.Length > 0 && ent.BaseDllName.Length < sizeof(base_name) - 2 && ent.BaseDllName.Buffer) {
        CHECK(rfn(hp, ent.BaseDllName.Buffer, base_name, ent.BaseDllName.Length, rctx),
              "%s: read BaseDllName", tag);
        CHECK(_wcsicmp(base_name, expected_basename) == 0,
              "%s: BaseDllName='%ls' != '%ls'", tag, base_name, expected_basename);
    }
    CHECK(ent.FullDllName.Length > 0 && ent.FullDllName.Length < sizeof(full_name) - 2 && ent.FullDllName.Buffer != 0,
          "%s: FullDllName invalid len=%u buf=0x%llx",
          tag, (unsigned)ent.FullDllName.Length, (unsigned long long)ent.FullDllName.Buffer);
    if (ent.FullDllName.Length > 0 && ent.FullDllName.Length < sizeof(full_name) - 2 && ent.FullDllName.Buffer) {
        CHECK(rfn(hp, ent.FullDllName.Buffer, full_name, ent.FullDllName.Length, rctx),
              "%s: read FullDllName", tag);
        CHECK(wstr_ends_ci(full_name, expected_basename),
              "%s: FullDllName='%ls' does not end with '%ls'", tag, full_name, expected_basename);
    }
}

#ifdef _WIN64
static int rpm64_adapter(HANDLE hp, uint64_t addr, void *buf, size_t len, void *ctx)
{
    (void)ctx;
    SIZE_T got = 0;
    return ReadProcessMemory(hp, (const void *)(uintptr_t)addr, buf, len, &got) && got == len;
}

static void test_x64_wow64_peb64_ldr(HMODULE nt)
{
    fn_NtQIP pQIP = (fn_NtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_Wow64Disable pDisable = (fn_Wow64Disable)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
    fn_Wow64Revert pRevert = (fn_Wow64Revert)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");
    CHECK(pQIP != NULL, "NtQueryInformationProcess missing");
    if (!pQIP) return;

    void *redir = NULL;
    BOOL redir_off = pDisable ? pDisable(&redir) : FALSE;

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA("C:\\windows\\syswow64\\msinfo32.exe", NULL, NULL, NULL,
                             FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA syswow64\\msinfo32.exe failed gle=%lu", GetLastError());
    if (ok) {
        PBI_NATIVE pbi;
        memset(&pbi, 0, sizeof pbi);
        ULONG_PTR peb32 = 0;
        CHECK(pQIP(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL,
              "x64 PBI on WoW64 child failed");
        CHECK(pQIP(pi.hProcess, 26, &peb32, sizeof peb32, NULL) == 0 && peb32 != 0,
              "x64 Wow64Info on WoW64 child failed");
        uint64_t peb64_addr = (uint64_t)(uintptr_t)pbi.PebBaseAddress;
        CHECK(peb64_addr + 0x1000 == (uint64_t)peb32, "PEB64+0x1000 != PEB32");

        /* While CREATE_SUSPENDED, both PEB64->Ldr and PEB32->Ldr are NULL (Win11 parity) */
        uint64_t ldr64_susp = 0xdeadbeefULL;
        uint32_t ldr32_susp = 0xdeadbeefU;
        CHECK(rpm64_adapter(pi.hProcess, peb64_addr + 0x18, &ldr64_susp, sizeof ldr64_susp, NULL),
              "RPM suspended PEB64.Ldr");
        CHECK(rpm64_adapter(pi.hProcess, (uint64_t)peb32 + 0x0C, &ldr32_susp, sizeof ldr32_susp, NULL),
              "RPM suspended PEB32.Ldr");
        CHECK(ldr64_susp == 0 && ldr32_susp == 0,
              "suspended Ldr not zero: ldr64=0x%llx ldr32=0x%lx",
              (unsigned long long)ldr64_susp, (unsigned long)ldr32_susp);

        ResumeThread(pi.hThread);
        WaitForInputIdle(pi.hProcess, 1500);
        uint64_t ldr64_live = 0;
        for (int i = 0; i < 100 && !ldr64_live; i++) {
            if (rpm64_adapter(pi.hProcess, peb64_addr + 0x18, &ldr64_live, sizeof ldr64_live, NULL) && ldr64_live)
                break;
            Sleep(20);
        }
        verify_peb64_ldr("x64-wow64-live", pi.hProcess, peb64_addr, 0, L"msinfo32.exe", rpm64_adapter, NULL);

        /* Verify Toolhelp32 module snapshot sees expected 64-bit WoW64 host + 32-bit modules */
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pi.dwProcessId);
        CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot failed gle=%lu", GetLastError());
        if (snap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32 me;
            memset(&me, 0, sizeof me);
            me.dwSize = sizeof me;
            int found_nt64 = 0, found_wow64 = 0, found_exe = 0;
            if (Module32First(snap, &me)) {
                do {
                    if (!_stricmp(me.szModule, "ntdll.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20))
                        found_nt64++;
                    if (!_stricmp(me.szModule, "wow64.dll") && !_strnicmp(me.szExePath, "C:\\windows\\system32\\", 20))
                        found_wow64++;
                    if (!_stricmp(me.szModule, "msinfo32.exe"))
                        found_exe++;
                } while (Module32Next(snap, &me));
            }
            CHECK(found_nt64 == 1, "toolhelp system32 ntdll count=%d", found_nt64);
            CHECK(found_wow64 == 1, "toolhelp system32 wow64 count=%d", found_wow64);
            CHECK(found_exe == 2, "toolhelp msinfo32 count=%d (expected 2: 64-bit + 32-bit views)", found_exe);
            CloseHandle(snap);
        }

        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (redir_off && pRevert) pRevert(redir);
}
#else
static int wow64_rvm_adapter(HANDLE hp, uint64_t addr, void *buf, size_t len, void *ctx)
{
    fn_NtWow64RVM64 pRVM64 = (fn_NtWow64RVM64)ctx;
    uint64_t got = 0;
    return pRVM64(hp, addr, buf, (uint64_t)len, &got) == 0 && got == (uint64_t)len;
}

static void test_i386_wow64_peb64_ldr(HMODULE nt)
{
    fn_NtWow64QIP64 pQIP64 = (fn_NtWow64QIP64)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
    fn_NtWow64RVM64 pRVM64 = (fn_NtWow64RVM64)GetProcAddress(nt, "NtWow64ReadVirtualMemory64");
    CHECK(pQIP64 && pRVM64, "i386 NtWow64* exports missing");
    if (!pQIP64 || !pRVM64) return;

    /* 1. Self PEB64->Ldr */
    PBI64_T self_pbi;
    memset(&self_pbi, 0, sizeof self_pbi);
    CHECK(pQIP64(GetCurrentProcess(), 0, &self_pbi, sizeof self_pbi, NULL) == 0 && self_pbi.PebBaseAddress != 0,
          "i386 self NtWow64QIP64 failed");
    if (self_pbi.PebBaseAddress) {
        verify_peb64_ldr("i386-self", GetCurrentProcess(), self_pbi.PebBaseAddress,
                         (uint64_t)(uintptr_t)GetModuleHandleW(NULL), L"test_wave_bn_nt_k32_1439.exe",
                         wow64_rvm_adapter, (void *)pRVM64);
    }

    /* 2. Remote 32-bit child: PEB64->Ldr hidden while CREATE_SUSPENDED, restored after ResumeThread */
    char self_a[MAX_PATH] = "";
    GetModuleFileNameA(NULL, self_a, MAX_PATH);
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" --sleep", self_a);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(self_a, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    CHECK(ok, "i386 CreateProcessA --sleep failed gle=%lu", GetLastError());
    if (ok) {
        PBI64_T pbi64;
        memset(&pbi64, 0, sizeof pbi64);
        CHECK(pQIP64(pi.hProcess, 0, &pbi64, sizeof pbi64, NULL) == 0 && pbi64.PebBaseAddress != 0,
              "i386 child NtWow64QIP64 failed");
        if (pbi64.PebBaseAddress) {
            uint64_t ldr64_susp = 0xdeadbeefULL;
            CHECK(wow64_rvm_adapter(pi.hProcess, pbi64.PebBaseAddress + 0x18, &ldr64_susp, sizeof ldr64_susp, (void *)pRVM64),
                  "i386 read child suspended PEB64.Ldr");
            CHECK(ldr64_susp == 0, "i386 child suspended PEB64.Ldr=0x%llx != 0", (unsigned long long)ldr64_susp);

            ResumeThread(pi.hThread);
            uint64_t ldr64_live = 0;
            for (int i = 0; i < 100 && !ldr64_live; i++) {
                if (wow64_rvm_adapter(pi.hProcess, pbi64.PebBaseAddress + 0x18, &ldr64_live, sizeof ldr64_live, (void *)pRVM64) && ldr64_live)
                    break;
                Sleep(20);
            }
            verify_peb64_ldr("i386-child-live", pi.hProcess, pbi64.PebBaseAddress,
                             0, L"test_wave_bn_nt_k32_1439.exe", wow64_rvm_adapter, (void *)pRVM64);
        }
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}
#endif

static void test_debug_early_detach(HMODULE nt)
{
    fn_NtCreateDebugObject pNtCreateDbg = (fn_NtCreateDebugObject)GetProcAddress(nt, "NtCreateDebugObject");
    fn_NtDebugActiveProcess pNtDbgAttach = (fn_NtDebugActiveProcess)GetProcAddress(nt, "NtDebugActiveProcess");
    fn_DbgUiSetThreadDebugObject pSetDbg = (fn_DbgUiSetThreadDebugObject)GetProcAddress(nt, "DbgUiSetThreadDebugObject");
    CHECK(pNtCreateDbg && pNtDbgAttach && pSetDbg, "NtCreateDebugObject / NtDebugActiveProcess / DbgUiSetThreadDebugObject missing");
    if (!pNtCreateDbg || !pNtDbgAttach || !pSetDbg) return;

    char self_a[MAX_PATH] = "";
    GetModuleFileNameA(NULL, self_a, MAX_PATH);
    char cmd_exit0[MAX_PATH + 32], cmd_sleep[MAX_PATH + 32];
    snprintf(cmd_exit0, sizeof cmd_exit0, "\"%s\" --exit0", self_a);
    snprintf(cmd_sleep, sizeof cmd_sleep, "\"%s\" --sleep", self_a);

    OA_T oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;

    /* Case A: CREATE_SUSPENDED | DEBUG_PROCESS with kill_on_exit=0, close debug object BEFORE ResumeThread */
    {
        HANDLE dbg = NULL;
        LONG st = pNtCreateDbg(&dbg, 0x001F000Fu /* DEBUG_ALL_ACCESS */, &oa, 0);
        CHECK(st == 0 && dbg != NULL, "Case A NtCreateDebugObject st=0x%lx", (unsigned long)st);
        if (st == 0 && dbg) {
            pSetDbg(dbg);
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            BOOL ok = CreateProcessA(self_a, cmd_exit0, NULL, NULL, FALSE,
                                     DEBUG_PROCESS | CREATE_SUSPENDED, NULL, NULL, &si, &pi);
            CHECK(ok, "Case A CreateProcessA failed gle=%lu", GetLastError());
            CloseHandle(dbg);
            pSetDbg(NULL);
            if (ok) {
                ResumeThread(pi.hThread);
                DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                DWORD ec = 0xdeadbeefU;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0,
                      "Case A early-detach before ResumeThread hung/failed: wait=%lu ec=0x%lx",
                      (unsigned long)w, (unsigned long)ec);
                if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    /* Case B: Unsuspended DEBUG_PROCESS with kill_on_exit=0, immediate CloseHandle(dbg) (0ms delay) */
    for (int iter = 0; iter < 3; iter++) {
        HANDLE dbg = NULL;
        LONG st = pNtCreateDbg(&dbg, 0x001F000Fu, &oa, 0);
        CHECK(st == 0 && dbg != NULL, "Case B[%d] NtCreateDebugObject st=0x%lx", iter, (unsigned long)st);
        if (st == 0 && dbg) {
            pSetDbg(dbg);
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            BOOL ok = CreateProcessA(self_a, cmd_exit0, NULL, NULL, FALSE,
                                     DEBUG_PROCESS, NULL, NULL, &si, &pi);
            CHECK(ok, "Case B[%d] CreateProcessA failed gle=%lu", iter, GetLastError());
            CloseHandle(dbg);
            pSetDbg(NULL);
            if (ok) {
                DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                DWORD ec = 0xdeadbeefU;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0,
                      "Case B[%d] immediate close kill_on_exit=0: wait=%lu ec=0x%lx",
                      iter, (unsigned long)w, (unsigned long)ec);
                if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    /* Case C (control): DEBUG_KILL_ON_CLOSE (flags=1) still kills child with STATUS_DEBUGGER_INACTIVE */
    {
        HANDLE dbg = NULL;
        LONG st = pNtCreateDbg(&dbg, 0x001F000Fu, &oa, 1 /* DEBUG_KILL_ON_CLOSE */);
        CHECK(st == 0 && dbg != NULL, "Case C NtCreateDebugObject st=0x%lx", (unsigned long)st);
        if (st == 0 && dbg) {
            pSetDbg(dbg);
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            BOOL ok = CreateProcessA(self_a, cmd_sleep, NULL, NULL, FALSE,
                                     DEBUG_PROCESS | CREATE_SUSPENDED, NULL, NULL, &si, &pi);
            CHECK(ok, "Case C CreateProcessA failed gle=%lu", GetLastError());
            CloseHandle(dbg);
            pSetDbg(NULL);
            if (ok) {
                ResumeThread(pi.hThread);
                DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                DWORD ec = 0xdeadbeefU;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0xC0000354U /* STATUS_DEBUGGER_INACTIVE */,
                      "Case C DEBUG_KILL_ON_CLOSE control: wait=%lu ec=0x%lx",
                      (unsigned long)w, (unsigned long)ec);
                if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    /* Case D: CREATE_SUSPENDED | DEBUG_PROCESS (kill_on_exit=0) -> close dbg1 -> attach dbg2 -> ResumeThread:
     * dbg2 must receive exactly ONE CREATE_PROCESS_DEBUG_EVENT (no duplicate from tt_dbg_process_start) */
    {
        HANDLE dbg1 = NULL, dbg2 = NULL;
        LONG st1 = pNtCreateDbg(&dbg1, 0x001F000Fu, &oa, 0);
        LONG st2 = pNtCreateDbg(&dbg2, 0x001F000Fu, &oa, 0);
        CHECK(st1 == 0 && dbg1 && st2 == 0 && dbg2, "Case D NtCreateDebugObject st1=0x%lx st2=0x%lx",
              (unsigned long)st1, (unsigned long)st2);
        if (st1 == 0 && dbg1 && st2 == 0 && dbg2) {
            pSetDbg(dbg1);
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            BOOL ok = CreateProcessA(self_a, cmd_exit0, NULL, NULL, FALSE,
                                     DEBUG_PROCESS | CREATE_SUSPENDED, NULL, NULL, &si, &pi);
            CHECK(ok, "Case D CreateProcessA failed gle=%lu", GetLastError());
            CloseHandle(dbg1);
            pSetDbg(NULL);
            if (ok) {
                /* Retry briefly until dbg1's async DBGM_DETACH clears port_fd in the child */
                LONG ast = -1;
                for (int tries = 0; tries < 100; tries++) {
                    ast = pNtDbgAttach(pi.hProcess, dbg2);
                    if (ast == 0) break;
                    Sleep(10);
                }
                CHECK(ast == 0, "Case D NtDebugActiveProcess(dbg2) failed st=0x%lx", (unsigned long)ast);
                pSetDbg(dbg2);
                ResumeThread(pi.hThread);

                int create_proc_cnt = 0, exit_proc_cnt = 0;
                DWORD exit_ev_code = 0xdeadbeefU;
                DWORD start_ms = GetTickCount();
                while (GetTickCount() - start_ms < 5000) {
                    DEBUG_EVENT ev;
                    memset(&ev, 0, sizeof ev);
                    if (!WaitForDebugEvent(&ev, 500)) continue;
                    if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
                        create_proc_cnt++;
                        if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                    } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
                        if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                    } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                        exit_proc_cnt++;
                        exit_ev_code = ev.u.ExitProcess.dwExitCode;
                    }
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
                }
                CHECK(create_proc_cnt == 1, "Case D expected 1 CREATE_PROCESS_DEBUG_EVENT, got %d", create_proc_cnt);
                CHECK(exit_proc_cnt == 1 && exit_ev_code == 0,
                      "Case D expected EXIT_PROCESS code=0 (cnt=%d code=0x%lx)",
                      exit_proc_cnt, (unsigned long)exit_ev_code);

                DWORD w = WaitForSingleObject(pi.hProcess, 5000);
                DWORD ec = 0xdeadbeefU;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0,
                      "Case D child exit wait=%lu ec=0x%lx", (unsigned long)w, (unsigned long)ec);
                if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            pSetDbg(NULL);
            CloseHandle(dbg2);
        } else {
            if (dbg1) CloseHandle(dbg1);
            if (dbg2) CloseHandle(dbg2);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--exit0")) return 0;
    if (argc > 1 && !strcmp(argv[1], "--sleep")) {
        Sleep(10000);
        return 0;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll handle missing");
    if (nt) {
#ifdef _WIN64
        test_x64_wow64_peb64_ldr(nt);
#else
        test_i386_wow64_peb64_ldr(nt);
#endif
        test_debug_early_detach(nt);
    }

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_BN_NT_K32_1439 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BN_NT_K32_1439 OK\n");
    return 0;
}
