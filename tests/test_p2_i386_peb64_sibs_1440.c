/*
 * Dual-arch regression test for Phase 2 WOW64 PEB64 / RUPP64 / PEB_LDR_DATA64 / TEB64
 * shadow-mirror parity (#392) and i386 ntdll KiFastSystemCallRet export (#416).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQueryInformationThread)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtWow64QueryInformationProcess64)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtWow64ReadVirtualMemory64)(HANDLE, ULONGLONG, void *, ULONGLONG, ULONGLONG *);
typedef char (WINAPI *pRtlSetProcessPlaceholderCompatibilityMode)(char);
typedef void (WINAPI *pLdrShutdownProcess)(void);
typedef NTSTATUS (WINAPI *pNtTerminateProcess)(HANDLE, NTSTATUS);

typedef struct {
    ULONGLONG ExitStatus;
    ULONGLONG PebBaseAddress;
    ULONGLONG AffinityMask;
    ULONGLONG BasePriority;
    ULONGLONG UniqueProcessId;
    ULONGLONG InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION64_;

typedef struct {
    NTSTATUS ExitStatus;
    void *TebBaseAddress;
    ULONG_PTR UniqueProcess;
    ULONG_PTR UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} THREAD_BASIC_INFORMATION_;

static uint8_t *cur_teb(void)
{
    uint8_t *p = NULL;
#ifdef __x86_64__
    __asm__("mov %%gs:0x30, %0" : "=r"(p));
#else
    __asm__("mov %%fs:0x18, %0" : "=r"(p));
#endif
    return p;
}

static uint8_t *cur_peb(void)
{
    uint8_t *p = NULL;
#ifdef __x86_64__
    __asm__("mov %%gs:0x60, %0" : "=r"(p));
#else
    __asm__("mov %%fs:0x30, %0" : "=r"(p));
#endif
    return p;
}

#ifndef __x86_64__
static int read_mem64(pNtWow64ReadVirtualMemory64 fn, HANDLE proc, ULONGLONG addr, void *dst, size_t len)
{
    ULONGLONG done = 0;
    NTSTATUS st = fn(proc, addr, dst, (ULONGLONG)len, &done);
    return st == 0 && done == (ULONGLONG)len;
}

static LONG CALLBACK dummy_veh(PEXCEPTION_POINTERS ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    int ok;
    DWORD tid;
    uint64_t tib_ver;
    uint32_t lcid32, lcid64;
    uint64_t rcid_pid, rcid_tid;
    uint32_t gdi_pid, gdi_tid;
    uint16_t stf64;
    uint8_t ideal_num64;
    uint8_t ideal_num32;
} worker_teb_res;

static DWORD WINAPI worker_teb_proc(void *arg)
{
    worker_teb_res *r = (worker_teb_res *)arg;
    uint8_t *teb32 = cur_teb();
    uint8_t *teb64 = teb32 - 0x2000;
    r->tid = GetCurrentThreadId();
    r->tib_ver = *(const uint64_t *)(teb64 + 0x020);
    r->lcid32 = *(const uint32_t *)(teb32 + 0x0C4);
    r->lcid64 = *(const uint32_t *)(teb64 + 0x108);
    r->rcid_pid = *(const uint64_t *)(teb64 + 0x7D8);
    r->rcid_tid = *(const uint64_t *)(teb64 + 0x7E0);
    r->gdi_pid = *(const uint32_t *)(teb64 + 0x7F0);
    r->gdi_tid = *(const uint32_t *)(teb64 + 0x7F4);
    r->stf64 = *(const uint16_t *)(teb64 + 0x17EE);
    SetThreadIdealProcessor(GetCurrentThread(), 0);
    r->ideal_num32 = *(const uint8_t *)(teb32 + 0x0F74 + 2);
    r->ideal_num64 = *(const uint8_t *)(teb64 + 0x1744 + 2);
    r->ok = 1;
    return 0;
}

static int run_child_mode(const char *mode)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtWow64QueryInformationProcess64 qip64 =
        (pNtWow64QueryInformationProcess64)GetProcAddress(ntdll, "NtWow64QueryInformationProcess64");
    pNtWow64ReadVirtualMemory64 rvm64 =
        (pNtWow64ReadVirtualMemory64)GetProcAddress(ntdll, "NtWow64ReadVirtualMemory64");
    if (!qip64 || !rvm64) return 10;
    PROCESS_BASIC_INFORMATION64_ pbi64 = { 0 };
    if (qip64(GetCurrentProcess(), 0, &pbi64, sizeof(pbi64), NULL) != 0 || !pbi64.PebBaseAddress) return 11;
    ULONGLONG peb64 = pbi64.PebBaseAddress;
    uint8_t *peb32 = cur_peb();
    uint8_t *teb32 = cur_teb();
    uint8_t *teb64 = teb32 - 0x2000;

    if (!strcmp(mode, "--child-session0")) {
        uint32_t sid32 = *(const uint32_t *)(peb32 + 0x1D4);
        uint32_t sid64 = 0xDEADBEEFu;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x2C0, &sid64, sizeof(sid64))) return 12;
        if (sid32 != 0 || sid64 != 0) {
            fprintf(stderr, "child-session0 mismatch: sid32=%u sid64=%u\n", sid32, sid64);
            return 13;
        }
        return 0;
    }
    if (!strcmp(mode, "--child-topo")) {
        uint32_t ncpu32 = *(const uint32_t *)(peb32 + 0x064);
        uint32_t ncpu64 = 0;
        uint64_t aff64 = 0;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x0B8, &ncpu64, sizeof(ncpu64))) return 14;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x138, &aff64, sizeof(aff64))) return 15;
        if (ncpu32 != 2 || ncpu64 != 2 || aff64 != 0x3ULL) {
            fprintf(stderr, "child-topo mismatch: ncpu32=%u ncpu64=%u aff64=0x%llx\n",
                    ncpu32, ncpu64, (unsigned long long)aff64);
            return 16;
        }
        return 0;
    }
    if (!strcmp(mode, "--child-suspend")) {
        uint32_t lcid32 = *(const uint32_t *)(teb32 + 0x0C4);
        uint32_t lcid64 = *(const uint32_t *)(teb64 + 0x108);
        if (!lcid32 || lcid64 != lcid32) {
            fprintf(stderr, "child-suspend lcid mismatch: lcid32=0x%x lcid64=0x%x\n", lcid32, lcid64);
            return 17;
        }
        return 0;
    }
    if (!strcmp(mode, "--child-job")) {
        uint32_t cpf32 = *(const uint32_t *)(peb32 + 0x028);
        uint32_t cpf64 = 0;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x050, &cpf64, sizeof(cpf64))) return 18;
        if (!(cpf32 & 0x1u) || !(cpf64 & 0x1u) || (cpf64 & 0x2u)) {
            fprintf(stderr, "child-job cpf mismatch: cpf32=0x%x cpf64=0x%x\n", cpf32, cpf64);
            return 19;
        }
        return 0;
    }
    if (!strcmp(mode, "--child-shutdown")) {
        pLdrShutdownProcess fn_shut = (pLdrShutdownProcess)GetProcAddress(ntdll, "LdrShutdownProcess");
        pNtTerminateProcess fn_term = (pNtTerminateProcess)GetProcAddress(ntdll, "NtTerminateProcess");
        if (!fn_shut || !fn_term) return 20;
        ULONGLONG ldr64 = 0;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x018, &ldr64, sizeof(ldr64)) || !ldr64) return 21;
        uint8_t in_prog = 99;
        uint64_t shut_tid = 99;
        if (!read_mem64(rvm64, GetCurrentProcess(), ldr64 + 0x48, &in_prog, 1)) return 22;
        if (!read_mem64(rvm64, GetCurrentProcess(), ldr64 + 0x50, &shut_tid, 8)) return 23;
        if (in_prog != 0 || shut_tid != 0) return 24;
        fn_shut();
        if (!read_mem64(rvm64, GetCurrentProcess(), ldr64 + 0x48, &in_prog, 1)) return 25;
        if (!read_mem64(rvm64, GetCurrentProcess(), ldr64 + 0x50, &shut_tid, 8)) return 26;
        int rc = (in_prog == 1 && shut_tid == (uint64_t)GetCurrentThreadId()) ? 0 : 27;
        fn_term((HANDLE)(LONG_PTR)-1, rc);
        return rc;
    }
    if (!strcmp(mode, "--child-manifest")) {
        uint32_t maj64 = 0, min64 = 0;
        uint16_t bld64 = 0;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x118, &maj64, 4)) return 30;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x11C, &min64, 4)) return 31;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x120, &bld64, 2)) return 32;
        /* the manifest changes what GetVersionEx tells, not the PEB (recorded: q1440vers m.win81.PEB, m.win81.GetVersionExW) */
        if (maj64 != 10 || min64 != 0 || bld64 != 26100 || *(const uint32_t *)(peb32 + 0x0A4) != 10 ||
            *(const uint32_t *)(peb32 + 0x0A8) != 0 || *(const uint16_t *)(peb32 + 0x0AC) != 26100) {
            fprintf(stderr, "child-manifest mismatch: os=%u.%u.%u\n", maj64, min64, bld64);
            return 35;
        }
        OSVERSIONINFOW told = { sizeof told, 0, 0, 0, 0, { 0 } };
        if (!GetVersionExW(&told) || told.dwMajorVersion != 6 || told.dwMinorVersion != 3 || told.dwBuildNumber != 9600) return 36;
        return 0;
    }
    if (!strcmp(mode, "--check-env")) {
        uint32_t ncpu32 = *(const uint32_t *)(peb32 + 0x064);
        uint32_t ncpu64 = 0;
        uint64_t aff64 = 0;
        uint16_t acp64 = 0, oem64 = 0;
        uint64_t ansi_tbl64 = 0, oem_tbl64 = 0, case_tbl64 = 0;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x0B8, &ncpu64, 4)) return 40;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x138, &aff64, 8)) return 41;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x34C, &acp64, 2)) return 42;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x34E, &oem64, 2)) return 43;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x0A0, &ansi_tbl64, 8)) return 44;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x0A8, &oem_tbl64, 8)) return 45;
        if (!read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x0B0, &case_tbl64, 8)) return 46;
        if (ncpu32 != 2 || ncpu64 != 2 || aff64 != 0x3ULL || acp64 != 65001 || oem64 != 65001 ||
            ansi_tbl64 != (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x058) || !ansi_tbl64 ||
            oem_tbl64 != (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x05C) || !oem_tbl64 ||
            case_tbl64 != (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x060) || !case_tbl64) {
            fprintf(stderr, "check-env mismatch: ncpu=%u/%u aff64=0x%llx cp=%u/%u\n",
                    ncpu32, ncpu64, (unsigned long long)aff64, acp64, oem64);
            return 47;
        }
        printf("TEST_P2_I386_PEB64_SIBS_1440 ENV OK\n");
        return 0;
    }
    return 29;
}

static DWORD spawn_self(const char *arg, DWORD flags, const char *env_k, const char *env_v,
                        PROCESS_INFORMATION *pi_out)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    if (env_k) SetEnvironmentVariableA(env_k, env_v);
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi);
    if (env_k) SetEnvironmentVariableA(env_k, NULL);
    if (!ok) return 0xFFFFFFFFu;
    if (pi_out) {
        *pi_out = pi;
        return 0;
    }
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 0xFFFFFFFEu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

typedef struct {
    void *page;
    volatile LONG stop;
} race_prot_arg;

static DWORD WINAPI race_prot_proc(void *arg)
{
    race_prot_arg *a = (race_prot_arg *)arg;
    DWORD oldp = 0;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        VirtualProtect(a->page, 0x1000, (i & 1) ? PAGE_READWRITE : PAGE_NOACCESS, &oldp);
        SwitchToThread();
    }
    VirtualProtect(a->page, 0x1000, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_wow64_peb64_teb64(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHK(ntdll != NULL, "GetModuleHandle(ntdll)");

    /* #416: KiFastSystemCallRet on i386 ntdll must resolve inside ntdll image */
    void *kfscret = (void *)GetProcAddress(ntdll, "KiFastSystemCallRet");
    CHK(kfscret != NULL && (uintptr_t)kfscret > (uintptr_t)ntdll,
        "KiFastSystemCallRet=%p ntdll=%p", kfscret, (void *)ntdll);

    pNtQueryInformationProcess qip =
        (pNtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    pNtQueryInformationThread qit =
        (pNtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");
    pNtWow64QueryInformationProcess64 qip64 =
        (pNtWow64QueryInformationProcess64)GetProcAddress(ntdll, "NtWow64QueryInformationProcess64");
    pNtWow64ReadVirtualMemory64 rvm64 =
        (pNtWow64ReadVirtualMemory64)GetProcAddress(ntdll, "NtWow64ReadVirtualMemory64");
    pRtlSetProcessPlaceholderCompatibilityMode set_phcm =
        (pRtlSetProcessPlaceholderCompatibilityMode)GetProcAddress(ntdll, "RtlSetProcessPlaceholderCompatibilityMode");
    CHK(qip && qit && qip64 && rvm64 && set_phcm, "ntdll WOW64/PHCM exports missing");
    if (!qip || !qit || !qip64 || !rvm64 || !set_phcm) return;

    uint8_t *peb32 = cur_peb();
    uint8_t *teb32 = cur_teb();
    uint8_t *teb64 = teb32 - 0x2000;

    PROCESS_BASIC_INFORMATION64_ pbi64 = { 0 };
    NTSTATUS st = qip64(GetCurrentProcess(), 0, &pbi64, sizeof(pbi64), NULL);
    CHK(st == 0 && pbi64.PebBaseAddress != 0, "NtWow64QueryInformationProcess64 st=0x%lx peb64=0x%llx",
        (unsigned long)st, (unsigned long long)pbi64.PebBaseAddress);
    ULONG_PTR wow_peb32 = 0;
    st = qip(GetCurrentProcess(), 26 /* ProcessWow64Information */, &wow_peb32, sizeof(wow_peb32), NULL);
    CHK(st == 0 && wow_peb32 == (ULONG_PTR)peb32, "ProcessWow64Information=0x%lx peb32=%p",
        (unsigned long)wow_peb32, (void *)peb32);
    ULONGLONG peb64 = pbi64.PebBaseAddress;
    CHK(peb64 + 0x1000ULL == (ULONGLONG)(uintptr_t)peb32,
        "peb64=0x%llx peb32=%p", (unsigned long long)peb64, (void *)peb32);

    uint8_t p64[0x800];
    memset(p64, 0xCC, sizeof(p64));
    CHK(read_mem64(rvm64, GetCurrentProcess(), peb64, p64, sizeof(p64)), "NtWow64ReadVirtualMemory64(PEB64)");

    /* 1. PEB64 BitField (+0x003) & CrossProcessFlags (+0x050) */
    uint8_t bf32 = *(const uint8_t *)(peb32 + 0x003);
    uint8_t bf64 = *(const uint8_t *)(p64 + 0x003);
    CHK((bf64 & 0x80u) == 0x80u && (bf64 & 0x04u) == (bf32 & 0x04u),
        "PEB64.BitField=0x%02x PEB32.BitField=0x%02x", bf64, bf32);

    uint32_t cpf32 = *(const uint32_t *)(peb32 + 0x028);
    uint32_t cpf64 = *(const uint32_t *)(p64 + 0x050);
    CHK((cpf64 & 0x2u) == 0, "PEB64.CrossProcessFlags stuck INITIALIZING: 0x%x", cpf64);
    CHK((cpf32 & 0x2u) == 0, "PEB32.CrossProcessFlags stuck INITIALIZING: 0x%x", cpf32);

    /* Non-clobber check: VEH sets USING_VEH (0x4) in PEB32 ONLY, NOT PEB64 */
    void *veh = AddVectoredExceptionHandler(1, dummy_veh);
    CHK(veh != NULL, "AddVectoredExceptionHandler");
    uint32_t cpf32_veh = *(const uint32_t *)(peb32 + 0x028);
    uint32_t cpf64_veh = 0;
    CHK(read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x050, &cpf64_veh, 4), "read cpf64 after VEH");
    CHK((cpf32_veh & 0x4u) != 0, "PEB32 USING_VEH not set: 0x%x", cpf32_veh);
    CHK((cpf64_veh & 0x4u) == 0, "PEB64 USING_VEH must NOT be mirrored: 0x%x", cpf64_veh);
    RemoveVectoredExceptionHandler(veh);

    /* 2. PEB64 ApiSetMap (+0x068) */
    uint64_t apiset32 = (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x038);
    uint64_t apiset64 = *(const uint64_t *)(p64 + 0x068);
    uint32_t apiset_ver = 0;
    CHK(apiset64 != 0 && apiset64 == apiset32, "PEB64.ApiSetMap=0x%llx vs PEB32=0x%llx",
        (unsigned long long)apiset64, (unsigned long long)apiset32);
    CHK(read_mem64(rvm64, GetCurrentProcess(), apiset64, &apiset_ver, 4) && apiset_ver == 6,
        "ApiSetMap header version=%u", apiset_ver);

    /* 3. PEB64 ReadOnlySharedMemoryBase / StaticServerData / SysDefaultActCtx / CsrRO */
    uint64_t ro_base32 = (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x04C);
    uint64_t ro_stat32 = (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x054);
    uint64_t sys_actx32 = (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x200);
    uint64_t csr_ro32 = *(const uint64_t *)(peb32 + 0x248);
    uint64_t ro_base64 = *(const uint64_t *)(p64 + 0x088);
    uint64_t ro_stat64 = *(const uint64_t *)(p64 + 0x098);
    uint64_t sys_actx64 = *(const uint64_t *)(p64 + 0x308);
    uint64_t csr_ro64 = *(const uint64_t *)(p64 + 0x380);
    CHK(ro_base64 && ro_base64 == ro_base32, "ReadOnlySharedMemoryBase 0x%llx vs 0x%llx",
        (unsigned long long)ro_base64, (unsigned long long)ro_base32);
    CHK(ro_stat64 && ro_stat64 == ro_stat32, "ReadOnlyStaticServerData 0x%llx vs 0x%llx",
        (unsigned long long)ro_stat64, (unsigned long long)ro_stat32);
    CHK(sys_actx64 && sys_actx64 == sys_actx32, "SystemDefaultActivationContextData 0x%llx vs 0x%llx",
        (unsigned long long)sys_actx64, (unsigned long long)sys_actx32);
    CHK(csr_ro64 && csr_ro64 == csr_ro32, "CsrServerReadOnlySharedMemoryBase 0x%llx vs 0x%llx",
        (unsigned long long)csr_ro64, (unsigned long long)csr_ro32);
    uint32_t actx_magic = 0;
    CHK(read_mem64(rvm64, GetCurrentProcess(), sys_actx64, &actx_magic, 4) && actx_magic == 0x78746341u,
        "SysDefaultActCtx magic=0x%x", actx_magic);

    /* 4. PEB64 NLS codepage tables & active/OEM codepages */
    CHK(*(const uint64_t *)(p64 + 0x0A0) == (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x058) &&
        *(const uint64_t *)(p64 + 0x0A0) != 0, "AnsiCodePageData mismatch");
    CHK(*(const uint64_t *)(p64 + 0x0A8) == (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x05C) &&
        *(const uint64_t *)(p64 + 0x0A8) != 0, "OemCodePageData mismatch");
    CHK(*(const uint64_t *)(p64 + 0x0B0) == (uint64_t)(uintptr_t)*(void *const *)(peb32 + 0x060) &&
        *(const uint64_t *)(p64 + 0x0B0) != 0, "UnicodeCaseTableData mismatch");
    CHK(*(const uint16_t *)(p64 + 0x34C) == *(const uint16_t *)(peb32 + 0x228) &&
        *(const uint16_t *)(p64 + 0x34C) != 0, "ActiveCodePage mismatch");
    CHK(*(const uint16_t *)(p64 + 0x34E) == *(const uint16_t *)(peb32 + 0x22A) &&
        *(const uint16_t *)(p64 + 0x34E) != 0, "OemCodePage mismatch");

    /* 5. PEB64 OS version, ImageSubsystem, NumberOfProcessors, ActiveProcessAffinityMask, SessionId */
    CHK(*(const uint32_t *)(p64 + 0x118) == *(const uint32_t *)(peb32 + 0x0A4), "OSMajorVersion mismatch");
    CHK(*(const uint32_t *)(p64 + 0x11C) == *(const uint32_t *)(peb32 + 0x0A8), "OSMinorVersion mismatch");
    CHK(*(const uint16_t *)(p64 + 0x120) == *(const uint16_t *)(peb32 + 0x0AC), "OSBuildNumber mismatch");
    CHK(*(const uint32_t *)(p64 + 0x128) == *(const uint32_t *)(peb32 + 0x0B4) &&
        *(const uint32_t *)(p64 + 0x128) == 3u, "ImageSubsystem=%u", *(const uint32_t *)(p64 + 0x128));
    CHK(*(const uint32_t *)(p64 + 0x12C) == *(const uint32_t *)(peb32 + 0x0B8) &&
        *(const uint32_t *)(p64 + 0x12C) > 0u, "ImageSubsystemMajor=%u", *(const uint32_t *)(p64 + 0x12C));
    CHK(*(const uint32_t *)(p64 + 0x130) == *(const uint32_t *)(peb32 + 0x0BC),
        "ImageSubsystemMinor=%u", *(const uint32_t *)(p64 + 0x130));
    uint32_t ncpu32 = *(const uint32_t *)(peb32 + 0x064);
    uint32_t ncpu64 = *(const uint32_t *)(p64 + 0x0B8);
    uint32_t aff32 = *(const uint32_t *)(peb32 + 0x0C0);
    uint64_t aff64 = *(const uint64_t *)(p64 + 0x138);
    CHK(ncpu64 == ncpu32 && ncpu64 > 0, "NumberOfProcessors 64=%u 32=%u", ncpu64, ncpu32);
    CHK(aff64 != 0 && (uint32_t)aff64 == aff32, "ActiveProcessAffinityMask 64=0x%llx 32=0x%x",
        (unsigned long long)aff64, aff32);
    CHK(*(const uint32_t *)(p64 + 0x2C0) == *(const uint32_t *)(peb32 + 0x1D4), "SessionId mismatch");

    /* 6. Kernel-initialized scalars & self-linked TppWorkerpList */
    CHK(*(const int64_t *)(p64 + 0x0C0) == -25920000000000LL, "CriticalSectionTimeout");
    CHK(*(const uint64_t *)(p64 + 0x0C8) == 0x00100000ULL, "HeapSegmentReserve");
    CHK(*(const uint64_t *)(p64 + 0x0D0) == 0x00002000ULL, "HeapSegmentCommit");
    CHK(*(const uint64_t *)(p64 + 0x0D8) == 0x00010000ULL, "HeapDeCommitTotalFreeThreshold");
    CHK(*(const uint64_t *)(p64 + 0x0E0) == 0x00001000ULL, "HeapDeCommitFreeBlockThreshold");
    CHK(*(const uint32_t *)(p64 + 0x0EC) == 16u, "MaximumNumberOfHeaps=%u", *(const uint32_t *)(p64 + 0x0EC));
    CHK(*(const uint32_t *)(p64 + 0x108) == 0x14u, "GdiDCAttributeList=0x%x", *(const uint32_t *)(p64 + 0x108));
    uint64_t tpp_f = *(const uint64_t *)(p64 + 0x390);
    uint64_t tpp_b = *(const uint64_t *)(p64 + 0x398);
    CHK(tpp_f == peb64 + 0x390ULL && tpp_b == peb64 + 0x390ULL,
        "TppWorkerpList F=0x%llx B=0x%llx exp=0x%llx",
        (unsigned long long)tpp_f, (unsigned long long)tpp_b, (unsigned long long)(peb64 + 0x390ULL));

    /* 7. PlaceholderCompatibilityMode (+0x7B0) */
    char prev_phcm = set_phcm(1);
    uint8_t phcm64 = 0xFF;
    CHK(read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x7B0, &phcm64, 1) && phcm64 == 1 &&
        *(const uint8_t *)(peb32 + 0x468) == 1, "PHCM=1 peb64=%u peb32=%u", phcm64, *(const uint8_t *)(peb32 + 0x468));
    CHK(set_phcm(2) == 1, "PHCM prev==1");
    CHK(read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x7B0, &phcm64, 1) && phcm64 == 2, "PHCM=2 peb64=%u", phcm64);
    set_phcm(prev_phcm);
    CHK(read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x7B0, &phcm64, 1) && phcm64 == (uint8_t)prev_phcm,
        "PHCM restore peb64=%u", phcm64);

    /* 8. RUPP64 (+0x20): SetStdHandle, SetConsoleCtrlHandler, FreeConsole/AllocConsole */
    uint64_t rupp64 = *(const uint64_t *)(p64 + 0x020);
    CHK(rupp64 != 0, "PEB64.ProcessParameters");
    HANDLE orig_err = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE sentinel = (HANDLE)(uintptr_t)0x00001234u;
    CHK(SetStdHandle(STD_ERROR_HANDLE, sentinel), "SetStdHandle(sentinel)");
    uint64_t std_err64 = 0;
    CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x30, &std_err64, 8) &&
        std_err64 == (uint64_t)(uintptr_t)sentinel,
        "RUPP64.StdError=0x%llx exp=0x1234", (unsigned long long)std_err64);
    CHK(SetStdHandle(STD_ERROR_HANDLE, orig_err), "SetStdHandle(restore)");
    CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x30, &std_err64, 8) &&
        std_err64 == (uint64_t)(uintptr_t)orig_err,
        "RUPP64.StdError restore=0x%llx exp=0x%lx", (unsigned long long)std_err64, (unsigned long)(uintptr_t)orig_err);

    CHK(SetConsoleCtrlHandler(NULL, TRUE), "SetConsoleCtrlHandler(NULL, TRUE)");
    uint32_t cflags64 = 0;
    CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x18, &cflags64, 4) && (cflags64 & 1u) != 0,
        "RUPP64.ConsoleFlags set=0x%x", cflags64);
    CHK(SetConsoleCtrlHandler(NULL, FALSE), "SetConsoleCtrlHandler(NULL, FALSE)");
    CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x18, &cflags64, 4) && (cflags64 & 1u) == 0,
        "RUPP64.ConsoleFlags clear=0x%x", cflags64);

    /* 8b. Review #440 Findings 1 & 2: >4 GiB PEB64+0x20 sentinel must not truncate/corrupt 32-bit
     * guest memory, PAGE_NOACCESS PEB64+0x20 must not crash, and concurrent VirtualProtect toggle
     * during SetStdHandle/SetConsoleCtrlHandler must not trigger tt_host_fault_fatal. */
    {
        uint64_t *peb64_pp_slot = (uint64_t *)(uintptr_t)(peb64 + 0x020);
        uint64_t orig_rupp64 = *peb64_pp_slot;
        uint8_t *victim = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHK(victim != NULL, "VirtualAlloc(victim)");
        if (victim) {
            memset(victim, 0xA5, 0x1000);
            *peb64_pp_slot = 0x100000000ULL | (uint64_t)(uintptr_t)victim;
            CHK(SetStdHandle(STD_ERROR_HANDLE, sentinel), "SetStdHandle with >4G PEB64+0x20");
            CHK(SetConsoleCtrlHandler(NULL, TRUE), "SetConsoleCtrlHandler(TRUE) with >4G PEB64+0x20");
            CHK(SetEnvironmentVariableA("TT_PEB64_HI_TEST", "1"), "SetEnv with >4G PEB64+0x20");
            CHK(SetCurrentDirectoryA("."), "SetCwd with >4G PEB64+0x20");
            int untouched = 1;
            for (size_t i = 0; i < 0x1000; i++) {
                if (victim[i] != 0xA5) { untouched = 0; break; }
            }
            CHK(untouched, ">4 GiB PEB64+0x20 truncated and corrupted victim_buf!");

            DWORD oldp = 0;
            CHK(VirtualProtect(victim, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect(NOACCESS)");
            *peb64_pp_slot = (uint64_t)(uintptr_t)victim;
            CHK(SetStdHandle(STD_ERROR_HANDLE, orig_err), "SetStdHandle with NOACCESS PEB64+0x20");
            CHK(SetConsoleCtrlHandler(NULL, FALSE), "SetConsoleCtrlHandler(FALSE) with NOACCESS PEB64+0x20");
            CHK(SetEnvironmentVariableA("TT_PEB64_HI_TEST", NULL), "UnsetEnv with NOACCESS PEB64+0x20");

            /* Concurrent PAGE_NOACCESS/PAGE_READWRITE toggle during RUPP64 sync */
            VirtualProtect(victim, 0x1000, PAGE_READWRITE, &oldp);
            race_prot_arg ra = { victim, 0 };
            HANDLE rth = CreateThread(NULL, 0, race_prot_proc, &ra, 0, NULL);
            CHK(rth != NULL, "CreateThread(race_prot)");
            for (int i = 0; i < 400; i++) {
                SetStdHandle(STD_ERROR_HANDLE, orig_err);
                SetConsoleCtrlHandler(NULL, FALSE);
            }
            InterlockedExchange(&ra.stop, 1);
            if (rth) {
                WaitForSingleObject(rth, 5000);
                CloseHandle(rth);
            }

            *peb64_pp_slot = orig_rupp64;
            VirtualFree(victim, 0, MEM_RELEASE);
            CHK(SetStdHandle(STD_ERROR_HANDLE, orig_err), "restore orig_err after #440 test");
            CHK(read_mem64(rvm64, GetCurrentProcess(), orig_rupp64 + 0x30, &std_err64, 8) &&
                std_err64 == (uint64_t)(uintptr_t)orig_err, "orig RUPP64 sync resumed");
        }
    }

    FreeConsole();
    uint64_t conh64 = 0xDEADBEEFULL;
    CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x10, &conh64, 8) && conh64 == 0,
        "RUPP64.ConsoleHandle after FreeConsole=0x%llx", (unsigned long long)conh64);
    if (AllocConsole()) {
        CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x10, &conh64, 8) && conh64 == 0x3ULL,
            "RUPP64.ConsoleHandle after AllocConsole=0x%llx", (unsigned long long)conh64);
        uint8_t *rupp32 = *(uint8_t *const *)(peb32 + 0x010);
        uint64_t s_in64 = 0, s_out64 = 0;
        CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x20, &s_in64, 8) &&
            s_in64 == (uint64_t)(uintptr_t)*(void *const *)(rupp32 + 0x18), "RUPP64.StdInput after AllocConsole");
        CHK(read_mem64(rvm64, GetCurrentProcess(), rupp64 + 0x28, &s_out64, 8) &&
            s_out64 == (uint64_t)(uintptr_t)*(void *const *)(rupp32 + 0x1C), "RUPP64.StdOutput after AllocConsole");
    }

    /* 9. TEB64 companion (teb32 - 0x2000) */
    CHK(*(const int32_t *)(teb32 + 0xFDC) == -0x2000, "TEB32.WowTebOffset");
    CHK(*(const int32_t *)(teb64 + 0x180C) == 0x2000, "TEB64.WowTebOffset");
    CHK(*(const uint64_t *)(teb64 + 0x060) == peb64, "TEB64.Peb");
    CHK(*(const uint64_t *)(teb64 + 0x020) == 0x1E00ULL,
        "TEB64.NtTib.Version=0x%llx", (unsigned long long)*(const uint64_t *)(teb64 + 0x020));
    uint32_t lcid32 = *(const uint32_t *)(teb32 + 0x0C4);
    uint32_t lcid64 = *(const uint32_t *)(teb64 + 0x108);
    CHK(lcid64 != 0 && lcid64 == lcid32, "TEB64.CurrentLocale=0x%x vs TEB32=0x%x", lcid64, lcid32);
    DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
    CHK(*(const uint64_t *)(teb64 + 0x7D8) == (uint64_t)pid &&
        *(const uint64_t *)(teb64 + 0x7E0) == (uint64_t)tid,
        "TEB64.RealClientId=(%llu,%llu) exp=(%lu,%lu)",
        (unsigned long long)*(const uint64_t *)(teb64 + 0x7D8),
        (unsigned long long)*(const uint64_t *)(teb64 + 0x7E0),
        (unsigned long)pid, (unsigned long)tid);
    CHK(*(const uint32_t *)(teb64 + 0x7F0) == pid && *(const uint32_t *)(teb64 + 0x7F4) == tid,
        "TEB64.GdiClientPID/TID=(%u,%u)", *(const uint32_t *)(teb64 + 0x7F0), *(const uint32_t *)(teb64 + 0x7F4));
    uint16_t stf64 = *(const uint16_t *)(teb64 + 0x17EE);
    CHK((stf64 & 0x0400u) != 0 && (stf64 & 0x0020u) != 0,
        "TEB64.SameTebFlags=0x%04x (need INITIAL_THREAD|RAN_PROCESS_INIT)", stf64);

    if (ncpu64 > 1) {
        DWORD prev_cpu = SetThreadIdealProcessor(GetCurrentThread(), 1);
        CHK(prev_cpu != (DWORD)-1, "SetThreadIdealProcessor(1)");
        CHK(*(const uint16_t *)(teb64 + 0x1744) == 0 && *(const uint8_t *)(teb64 + 0x1746) == 1 &&
            *(const uint8_t *)(teb64 + 0x1747) == 0,
            "TEB64.CurrentIdealProcessor after Set(1)={%u,%u,%u}",
            *(const uint16_t *)(teb64 + 0x1744), *(const uint8_t *)(teb64 + 0x1746), *(const uint8_t *)(teb64 + 0x1747));
        PROCESSOR_NUMBER pn_set = { 0, 0, 0 }, pn_prev = { 9, 9, 9 };
        CHK(SetThreadIdealProcessorEx(GetCurrentThread(), &pn_set, &pn_prev) && pn_prev.Number == 1,
            "SetThreadIdealProcessorEx(0)");
        CHK(*(const uint8_t *)(teb64 + 0x1746) == 0, "TEB64.CurrentIdealProcessor restored");
    }

    worker_teb_res wr;
    memset(&wr, 0, sizeof(wr));
    HANDLE wth = CreateThread(NULL, 0, worker_teb_proc, &wr, 0, NULL);
    CHK(wth != NULL, "CreateThread(worker)");
    if (wth) {
        WaitForSingleObject(wth, 5000);
        CloseHandle(wth);
        CHK(wr.ok && wr.tib_ver == 0x1E00ULL && wr.lcid64 == wr.lcid32 && wr.lcid64 != 0,
            "worker TEB64 tib=0x%llx lcid=%x/%x", (unsigned long long)wr.tib_ver, wr.lcid64, wr.lcid32);
        CHK(wr.rcid_pid == (uint64_t)pid && wr.rcid_tid == (uint64_t)wr.tid &&
            wr.gdi_pid == pid && wr.gdi_tid == wr.tid,
            "worker TEB64 RealClientId/GdiClient mismatch");
        CHK((wr.stf64 & 0x0400u) == 0, "worker TEB64 must NOT set INITIAL_THREAD: 0x%04x", wr.stf64);
        CHK(wr.ideal_num64 == wr.ideal_num32, "worker TEB64 ideal cpu mismatch");
    }

    /* 10. Non-clobber invariants (#392 section 3) */
    CHK(*(const uint64_t *)(p64 + 0x058) == 0, "PEB64.KernelCallbackTable must stay 0");
    CHK(*(const uint64_t *)(p64 + 0x030) == 0, "PEB64.ProcessHeap must stay 0");
    CHK(*(const uint64_t *)(p64 + 0x038) == 0, "PEB64.FastPebLock must stay 0");
    CHK(*(const uint64_t *)(p64 + 0x078) == 0, "PEB64.TlsBitmap must stay 0");
    CHK(*(const uint64_t *)(p64 + 0x0F0) == 0, "PEB64.ProcessHeaps must stay 0");
    CHK(*(const uint64_t *)(p64 + 0x110) == 0, "PEB64.LoaderLock must stay 0");

    uint64_t tls1_before = *(const uint64_t *)(teb64 + 0x1480 + 8);
    DWORD tls_idx = TlsAlloc();
    CHK(tls_idx != TLS_OUT_OF_INDEXES, "TlsAlloc");
    if (tls_idx != TLS_OUT_OF_INDEXES) {
        uint64_t slot64_before = (tls_idx < 64) ? *(const uint64_t *)(teb64 + 0x1480 + tls_idx * 8) : 0;
        CHK(TlsSetValue(tls_idx, (void *)(uintptr_t)0x12345678u), "TlsSetValue");
        if (tls_idx < 64) {
            CHK(*(const uint64_t *)(teb64 + 0x1480 + tls_idx * 8) == slot64_before,
                "TEB64.TlsSlots[%lu] was clobbered!", (unsigned long)tls_idx);
        }
        CHK(*(const uint64_t *)(teb64 + 0x1480 + 8) == tls1_before,
            "TEB64.TlsSlots[1] (WOW64_TLS_CPURESERVED) was clobbered!");
        TlsFree(tls_idx);
    }
    SetLastError(0x55AA1234u);
    CHK(*(const uint32_t *)(teb64 + 0x068) == 0,
        "TEB64.LastErrorValue was clobbered: 0x%x", *(const uint32_t *)(teb64 + 0x068));

    /* 11. Subprocess checks: SessionId=0, PEB_LDR_DATA64 shutdown, manifest OS downgrade,
     * CREATE_SUSPENDED TEB64.CurrentLocale, and PEB_CPF_IN_JOB (self + child) */
    CHK(spawn_self("--child-session0", 0, "TITANIA_SERVICE", "peb64test", NULL) == 0, "child-session0");
    CHK(spawn_self("--child-shutdown", 0, NULL, NULL, NULL) == 0, "child-shutdown");

    /* Manifest child: Win8.1 compat OS version (6.3.9600 told, 10.0 in the PEB) + UTF-8 activeCodePage (65001) */
    {
        char self_exe[MAX_PATH], tdir[MAX_PATH], tmp_exe[MAX_PATH], tmp_man[MAX_PATH], mcmd[MAX_PATH + 64];
        GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));
        DWORD tlen = GetTempPathA(sizeof(tdir), tdir);
        CHK(tlen > 0 && tlen < sizeof(tdir) - 48, "GetTempPathA");
        snprintf(tmp_exe, sizeof(tmp_exe), "%speb64_man_%lu.exe", tdir, (unsigned long)GetCurrentProcessId());
        snprintf(tmp_man, sizeof(tmp_man), "%s.manifest", tmp_exe);
        static const char man_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\r\n"
            "    <application>\r\n"
            "      <supportedOS Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"/>\r\n"
            "    </application>\r\n"
            "  </compatibility>\r\n"
            "  <application xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n"
            "    <windowsSettings>\r\n"
            "      <activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">UTF-8</activeCodePage>\r\n"
            "    </windowsSettings>\r\n"
            "  </application>\r\n"
            "</assembly>\r\n";
        CHK(CopyFileA(self_exe, tmp_exe, FALSE), "CopyFileA(manifest child)");
        HANDLE hf = CreateFileA(tmp_man, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHK(hf != INVALID_HANDLE_VALUE, "CreateFileA(manifest)");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr_n = 0;
            WriteFile(hf, man_xml, (DWORD)(sizeof(man_xml) - 1), &wr_n, NULL);
            CloseHandle(hf);
        }
        snprintf(mcmd, sizeof(mcmd), "\"%s\" --child-manifest", tmp_exe);
        STARTUPINFOA msi;
        PROCESS_INFORMATION mpi;
        memset(&msi, 0, sizeof(msi));
        memset(&mpi, 0, sizeof(mpi));
        msi.cb = sizeof(msi);
        BOOL mok = CreateProcessA(NULL, mcmd, NULL, NULL, FALSE, 0, NULL, NULL, &msi, &mpi);
        CHK(mok, "CreateProcessA(child-manifest)");
        if (mok) {
            WaitForSingleObject(mpi.hProcess, 10000);
            DWORD ec = 0xFFFFFFFEu;
            GetExitCodeProcess(mpi.hProcess, &ec);
            CHK(ec == 0, "child-manifest exit=%lu", (unsigned long)ec);
            CloseHandle(mpi.hThread);
            CloseHandle(mpi.hProcess);
        }
        DeleteFileA(tmp_man);
        DeleteFileA(tmp_exe);
    }

    PROCESS_INFORMATION pi_susp = { 0 };
    CHK(spawn_self("--child-suspend", CREATE_SUSPENDED, NULL, NULL, &pi_susp) == 0, "spawn child-suspend");
    if (pi_susp.hProcess) {
        THREAD_BASIC_INFORMATION_ tbi = { 0 };
        NTSTATUS qst = qit(pi_susp.hThread, 0 /* ThreadBasicInformation */, &tbi, sizeof(tbi), NULL);
        CHK(qst == 0 && tbi.TebBaseAddress != NULL, "child-suspend ThreadBasicInformation st=0x%lx teb=%p",
            (unsigned long)qst, tbi.TebBaseAddress);
        if (qst == 0 && tbi.TebBaseAddress) {
            ULONGLONG child_teb64 = (ULONGLONG)(uintptr_t)tbi.TebBaseAddress - 0x2000ULL;
            uint32_t susp_lcid64 = 0xDEADBEEFu;
            CHK(read_mem64(rvm64, pi_susp.hProcess, child_teb64 + 0x108, &susp_lcid64, 4) && susp_lcid64 == 0,
                "CREATE_SUSPENDED child TEB64.CurrentLocale=0x%x (expected 0)", susp_lcid64);
        }
        ResumeThread(pi_susp.hThread);
        WaitForSingleObject(pi_susp.hProcess, 10000);
        DWORD ec = 0xFFFFFFFEu;
        GetExitCodeProcess(pi_susp.hProcess, &ec);
        CHK(ec == 0, "child-suspend exit=%lu", (unsigned long)ec);
        CloseHandle(pi_susp.hThread);
        CloseHandle(pi_susp.hProcess);
    }

    HANDLE job = CreateJobObjectA(NULL, NULL);
    CHK(job != NULL, "CreateJobObjectA");
    if (job) {
        CHK(AssignProcessToJobObject(job, GetCurrentProcess()), "AssignProcessToJobObject(self)");
        uint32_t cpf32_j = *(const uint32_t *)(peb32 + 0x028);
        uint32_t cpf64_j = 0;
        CHK(read_mem64(rvm64, GetCurrentProcess(), peb64 + 0x050, &cpf64_j, 4), "read cpf64 in job");
        CHK((cpf32_j & 0x1u) != 0 && (cpf64_j & 0x1u) != 0 && (cpf64_j & 0x2u) == 0,
            "PEB64.CrossProcessFlags in job: 32=0x%x 64=0x%x", cpf32_j, cpf64_j);
        CHK(spawn_self("--child-job", 0, NULL, NULL, NULL) == 0, "child-job");
        CloseHandle(job);
    }
}
#else
static void test_x64_native_sanity(void)
{
    uint8_t *peb = cur_peb();
    uint8_t *teb = cur_teb();
    CHK((*(const uint32_t *)(peb + 0x050) & 0x2u) == 0, "x64 PEB.CrossProcessFlags INITIALIZING cleared");
    CHK(*(void *const *)(peb + 0x068) != NULL, "x64 PEB.ApiSetMap non-NULL");
    CHK(*(const uint32_t *)(peb + 0x128) == 3u, "x64 PEB.ImageSubsystem==CUI");
    CHK(*(const uint64_t *)(peb + 0x138) != 0, "x64 PEB.ActiveProcessAffinityMask non-zero");
    CHK(*(const uint64_t *)(teb + 0x020) == 0x1E00ULL, "x64 TEB.NtTib.Version==0x1E00");
    CHK((*(const uint16_t *)(teb + 0x17EE) & 0x0420u) == 0x0420u, "x64 TEB.SameTebFlags INITIAL|RAN_INIT");
}
#endif

int main(int argc, char **argv)
{
#ifndef __x86_64__
    if (argc >= 2 && (!strncmp(argv[1], "--child-", 8) || !strcmp(argv[1], "--check-env")))
        return run_child_mode(argv[1]);
    test_wow64_peb64_teb64();
#else
    if (argc >= 2 && !strcmp(argv[1], "--check-env")) {
        uint8_t *peb = cur_peb();
        CHK(*(const uint32_t *)(peb + 0x0B8) == 2u, "x64 PROTON_CPU_TOPOLOGY ncpu==2");
        CHK(*(const uint64_t *)(peb + 0x138) == 0x3ULL, "x64 PROTON_CPU_TOPOLOGY aff==0x3");
        CHK(*(const uint16_t *)(peb + 0x34C) == 65001u && *(const uint16_t *)(peb + 0x34E) == 65001u,
            "x64 TITANIA_ACP=65001");
        if (g_fail) return 1;
        printf("TEST_P2_I386_PEB64_SIBS_1440 ENV OK\n");
        return 0;
    }
    test_x64_native_sanity();
#endif
    if (g_fail) {
        fprintf(stderr, "TEST_P2_I386_PEB64_SIBS_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_I386_PEB64_SIBS_1440 OK\n");
    return 0;
}
