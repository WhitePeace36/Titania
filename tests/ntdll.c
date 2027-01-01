/* ntdll system calls as libuv/Chromium/CRTs use them, checked against the Win32 view of the same objects. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include "own_exit.h"
#include <intrin.h>
#include <errno.h>
#include <io.h>
#include <direct.h>
#include <setjmp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#ifdef __i386__
/* i386 RtlCaptureContext reports the caller's caller (EBP chain, like Windows): the resume-after-capture tests
 * capture through this framed helper so a continue lands right after the call (noipa: callers assume a full clobber) */
__attribute__((noipa, optimize("no-omit-frame-pointer"))) static void capture_here(CONTEXT *c) { RtlCaptureContext(c); }
#define RtlCaptureContext capture_here
#endif

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
#define NT(name, ...) typedef NTSTATUS (WINAPI *name##_t)(__VA_ARGS__); static name##_t name
NT(NtCreateFile, HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
NT(NtWriteFile, HANDLE, HANDLE, void *, void *, IOSB *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
NT(NtQueryInformationFile, HANDLE, IOSB *, void *, ULONG, int);
NT(NtSetInformationFile, HANDLE, IOSB *, void *, ULONG, int);
NT(NtQueryVolumeInformationFile, HANDLE, IOSB *, void *, ULONG, int);
NT(NtQueryDirectoryFile, HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, USTR *, BOOLEAN);
NT(NtClose, HANDLE);
NT(NtQuerySystemInformation, int, void *, ULONG, ULONG *);
NT(NtQueryInformationProcess, HANDLE, int, void *, ULONG, ULONG *);
NT(NtQueryInformationThread, HANDLE, int, void *, ULONG, ULONG *);
NT(NtSetInformationThread, HANDLE, int, void *, ULONG);
NT(NtOpenKey, HANDLE *, ACCESS_MASK, OA *);
NT(NtQueryValueKey, HANDLE, USTR *, int, void *, ULONG, ULONG *);
NT(NtEnumerateValueKey, HANDLE, ULONG, int, void *, ULONG, ULONG *);
NT(NtEnumerateKey, HANDLE, ULONG, int, void *, ULONG, ULONG *);
NT(RtlFormatCurrentUserKeyPath, USTR *);
NT(NtCreateEvent, HANDLE *, ACCESS_MASK, OA *, int, BOOLEAN);
NT(NtSetEvent, HANDLE, LONG *);
NT(NtWaitForSingleObject, HANDLE, BOOLEAN, LARGE_INTEGER *);
NT(NtAllocateVirtualMemory, HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
NT(NtFreeVirtualMemory, HANDLE, void **, SIZE_T *, ULONG);
NT(NtQueryObject, HANDLE, int, void *, ULONG, ULONG *);
NT(NtRenameKey, HANDLE, USTR *);
NT(NtNotifyChangeKey, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
NT(NtQueryMultipleValueKey, HANDLE, void *, ULONG, void *, ULONG *, ULONG *);
NT(NtOpenKeyTransacted, HANDLE *, ACCESS_MASK, OA *, HANDLE);
NT(NtCreateKeyTransacted, HANDLE *, ACCESS_MASK, OA *, ULONG, USTR *, ULONG, HANDLE, ULONG *);
NT(NtSaveKey, HANDLE, HANDLE);
NT(NtRestoreKey, HANDLE, HANDLE, ULONG);
NT(NtLoadKey, OA *, OA *);
NT(NtUnloadKey, OA *);
typedef BOOLEAN (WINAPI *dos2nt_t)(const WCHAR *, USTR *, WCHAR **, void *); static dos2nt_t RtlDosPathNameToNtPathName_U;
typedef void (WINAPI *freeus_t)(USTR *); static freeus_t RtlFreeUnicodeString;

static void us(USTR *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; }
static void nt_path(WCHAR *out, const WCHAR *name) { WCHAR cwd[MAX_PATH]; GetCurrentDirectoryW(MAX_PATH, cwd); swprintf(out, 600, L"\\??\\%ls\\%ls", cwd, name); }
static void *ntfn(const char *n) { void *p = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), n); if (!p) { printf("FAIL missing ntdll!%s\n", n); fails++; } return p; }
#define NTF(ret, name, ...) typedef ret (WINAPI *name##_t2)(__VA_ARGS__); name##_t2 p##name = (name##_t2)ntfn(#name)

/* ---- synchronisation objects (src/ntdll_obj.cpp) ---- */
#define ST_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000)
#define ST_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define ST_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#define ST_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define ST_NAME_COLLISION ((NTSTATUS)0xC0000035)
#define ST_PATH_NOT_FOUND ((NTSTATUS)0xC000003A)
#define ST_PATH_SYNTAX_BAD ((NTSTATUS)0xC000003B)
typedef NTSTATUS (WINAPI *keyed_t)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
static keyed_t pWaitKeyed, pReleaseKeyed;
static volatile LONG keyed_progress;
static DWORD WINAPI keyed_late_release(void *arg)
{
    LARGE_INTEGER two_s; two_s.QuadPart = -20000000;
    Sleep(150);
    return (DWORD)pReleaseKeyed(arg, (void *)0x40, FALSE, &two_s);   /* 0 when it met the waiter */
}
static DWORD WINAPI keyed_thread(void *arg)
{
    HANDLE h = arg;
    for (ULONG_PTR i = 0; i < 10; i++) {
        NTSTATUS st = (i & 1) ? pWaitKeyed(h, (void *)(i * 2), FALSE, NULL) : pReleaseKeyed(h, (void *)(i * 2), FALSE, NULL);
        if (st != 0) { printf("FAIL keyed thread %u: %lx\n", (unsigned)i, (unsigned long)st); fails++; }
        InterlockedIncrement(&keyed_progress);
    }
    return 0;
}
typedef NTSTATUS (WINAPI *alert_t)(HANDLE);
typedef NTSTATUS (WINAPI *waitalert_t)(void *, LARGE_INTEGER *);
static alert_t pAlert; static waitalert_t pWaitAlert; static volatile LONG alert_result = -1;
static DWORD WINAPI alert_thread(void *arg)
{
    (void)arg;
    alert_result = pWaitAlert(NULL, NULL);   /* until the main thread alerts it */
    return 0;
}
/* ---- the Linux affinity Titania leaves alone (src/process.cpp apply_thread) ----
 * raw Linux syscalls from the program (run with TITANIA_SYSCALL_DISPATCH=0, run_tests.sh: otherwise a Windows system call): what taskset/gamemode would do */
typedef struct { unsigned long long w[16]; } linux_cpus;   /* 1024 CPUs */
static long long raw_sys3(long long n, long long a, long long b, long long c)
{
    long long r;
#ifdef _WIN64
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
#else
    long r32;
    __asm__ volatile("int $0x80" : "=a"(r32) : "a"((long)n), "b"((long)a), "c"((long)b), "d"((long)c) : "memory");
    r = r32;
#endif
    return r;
}
static int linux_getaff(linux_cpus *s) { memset(s, 0, sizeof *s); return raw_sys3(sizeof(void *) == 8 ? 204 : 242, 0, sizeof *s, (long long)(ULONG_PTR)s) > 0; }
static int linux_setaff(const linux_cpus *s) { return raw_sys3(sizeof(void *) == 8 ? 203 : 241, 0, sizeof *s, (long long)(ULONG_PTR)s) == 0; }
static int linux_nth_cpu(const linux_cpus *s, int n) { for (int c = 0; c < 1024; c++) if (s->w[c / 64] >> (c % 64) & 1 && n-- == 0) return c; return -1; }
static int linux_count(const linux_cpus *s) { int n = 0; for (int i = 0; i < 16; i++) n += __builtin_popcountll(s->w[i]); return n; }
static linux_cpus aff_init;
static DWORD aff_nproc;
static BOOL (WINAPI *aff_set_sets)(HANDLE, const ULONG *, ULONG);
static DWORD WINAPI aff_child(void *p)
{
    linux_cpus c; *(int *)p = linux_getaff(&c) && !memcmp(&c, &aff_init, sizeof c);
    return 0;
}
static DWORD WINAPI aff_thread(void *p)
{
    (void)p;
    linux_cpus c, one; memset(&one, 0, sizeof one);
    CHECK(linux_getaff(&c) && !memcmp(&c, &aff_init, sizeof c));
    int x = linux_nth_cpu(&aff_init, 1), y = linux_nth_cpu(&aff_init, 2);
    /* bug: every SetThreadPriority reset an affinity set from outside (taskset -p, gamemode) to all CPUs */
    one.w[x / 64] = 1ull << (x % 64);
    CHECK(linux_setaff(&one));
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL));
    CHECK(linux_getaff(&c) && !memcmp(&c, &one, sizeof c));
    /* a Windows mask pins it (logical processor 2 = the third CPU of the process) */
    CHECK(SetThreadAffinityMask(GetCurrentThread(), 4) != 0);
    memset(&one, 0, sizeof one); one.w[y / 64] = 1ull << (y % 64);
    CHECK(linux_getaff(&c) && !memcmp(&c, &one, sizeof c));
    /* bug: the system count followed the calling thread's affinity: a pinned thread saw 1 processor and could not
     * select the CPU sets of the others */
    SYSTEM_INFO si; GetSystemInfo(&si);
    CHECK(si.dwNumberOfProcessors == aff_nproc);
    ULONG last = 0x100 + aff_nproc - 1;
    CHECK(aff_set_sets(GetCurrentThread(), &last, 1));
    CHECK(linux_getaff(&c) && !memcmp(&c, &one, sizeof c));   /* disjoint from the hard mask: ignored */
    CHECK(aff_set_sets(GetCurrentThread(), NULL, 0));
    /* bug: a thread created by a pinned thread stayed on its creator's CPUs */
    int child_ok = 0; HANDLE ch = CreateThread(NULL, 0, aff_child, &child_ok, 0, NULL);
    CHECK(ch && WaitForSingleObject(ch, 5000) == WAIT_OBJECT_0 && child_ok); CloseHandle(ch);
    /* back to the process mask: the whole startup set again */
    DWORD_PTR pm, sm; CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm));
    CHECK(SetThreadAffinityMask(GetCurrentThread(), pm) == 4);
    CHECK(linux_getaff(&c) && !memcmp(&c, &aff_init, sizeof c));
    /* and then it is the outside's again */
    memset(&one, 0, sizeof one); one.w[x / 64] = 1ull << (x % 64);
    CHECK(linux_setaff(&one));
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST));
    CHECK(linux_getaff(&c) && !memcmp(&c, &one, sizeof c));
    return 0;
}
static void test_external_affinity(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    aff_set_sets = (void *)GetProcAddress(k, "SetThreadSelectedCpuSets");
    SYSTEM_INFO si; GetSystemInfo(&si); aff_nproc = si.dwNumberOfProcessors;
    if (!linux_getaff(&aff_init) || linux_count(&aff_init) < 3 || aff_nproc < 3 || !aff_set_sets) { printf("external affinity: skipped (needs 3 CPUs)\n"); return; }
    HANDLE t = CreateThread(NULL, 0, aff_thread, NULL, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); CloseHandle(t);
}

/* ---- system information classes, CPU sets (src/ntdll_sysinfo.cpp) ---- */
static void test_sysinfo(void)
{
    NTF(NTSTATUS, NtQuerySystemInformation, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQuerySystemInformationEx, int, void *, ULONG, void *, ULONG, ULONG *);
    NTF(NTSTATUS, RtlGetNativeSystemInformation, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtPowerInformation, int, void *, ULONG, void *, ULONG);
    HMODULE k = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *pGetSystemCpuSetInformation)(void *, ULONG, ULONG *, HANDLE, ULONG) = (void *)GetProcAddress(k, "GetSystemCpuSetInformation");
    BOOL (WINAPI *pSetThreadSelectedCpuSets)(HANDLE, const ULONG *, ULONG) = (void *)GetProcAddress(k, "SetThreadSelectedCpuSets");
    BOOL (WINAPI *pGetThreadSelectedCpuSets)(HANDLE, ULONG *, ULONG, ULONG *) = (void *)GetProcAddress(k, "GetThreadSelectedCpuSets");
    BOOL (WINAPI *pSetProcessDefaultCpuSets)(HANDLE, const ULONG *, ULONG) = (void *)GetProcAddress(k, "SetProcessDefaultCpuSets");
    BOOL (WINAPI *pGetProcessDefaultCpuSets)(HANDLE, ULONG *, ULONG, ULONG *) = (void *)GetProcAddress(k, "GetProcessDefaultCpuSets");
    CHECK(pGetSystemCpuSetInformation && pSetThreadSelectedCpuSets && pGetThreadSelectedCpuSets && pSetProcessDefaultCpuSets && pGetProcessDefaultCpuSets);
    if (!(pGetSystemCpuSetInformation && pSetThreadSelectedCpuSets && pGetThreadSelectedCpuSets && pSetProcessDefaultCpuSets && pGetProcessDefaultCpuSets)) return;   /* only for what this function needs: earlier failures must not hide later ones */
    SYSTEM_INFO si; GetSystemInfo(&si);
    ULONG ret = 0; BYTE buf[4096]; NTSTATUS st;

    /* SystemProcessorInformation: exact size; the architecture of the process' view */
    struct { USHORT arch, level, rev, maxp; ULONG feat; } pi;
    CHECK(pNtQuerySystemInformation(1, &pi, sizeof pi, &ret) == 0 && ret == 12);
    CHECK(pi.arch == si.wProcessorArchitecture && pi.level == si.wProcessorLevel && pi.rev == si.wProcessorRevision && pi.maxp == si.dwNumberOfProcessors);
    CHECK(pi.feat & 0x2000);                                                           /* KF_XMMI: SSE */
    {   /* the family with its extension, model << 8 | stepping (bug: GetSystemInfo gave the raw base family and signature) */
        int r[4]; __cpuid(r, 1);
        unsigned fam = (r[0] >> 8) & 0xF, model = (r[0] >> 4) & 0xF;
        if (fam == 0xF) fam += (r[0] >> 20) & 0xFF;
        if (fam >= 6) model |= ((r[0] >> 16) & 0xF) << 4;
        CHECK(si.wProcessorLevel == fam && si.wProcessorRevision == (model << 8 | (r[0] & 0xF)));
    }
    CHECK(pNtQuerySystemInformation(1, &pi, 8, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 12);
    CHECK(pNtQuerySystemInformation(1, buf, 16, &ret) == 0 && ret == 12);
    CHECK(pRtlGetNativeSystemInformation(1, &pi, sizeof pi, NULL) == 0 && pi.arch == 9 /* AMD64 */);
    CHECK(pNtQuerySystemInformation(63, &pi, sizeof pi, NULL) == 0 && pi.arch == 0 /* x86 */);
    /* SystemPerformanceInformation */
    /* bug: the structure was taken as 336 bytes (312 failed) with ContextSwitches at 320 and
     * NonPagedPoolUsage in NonPagedPoolFrees' place (winternl.h: 312, ContextSwitches at 296) */
    CHECK(pNtQuerySystemInformation(2, buf, 100, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0x178);
    memset(buf, 0, sizeof buf);
    CHECK(pNtQuerySystemInformation(2, buf, 312, &ret) == 0 && ret == 312 && *(ULONG *)(buf + 296) > 0);
    memset(buf, 0, sizeof buf);
    CHECK(pNtQuerySystemInformation(2, buf, 344, &ret) == 0 && ret == 344 && *(ULONG *)(buf + 296) > 0 && *(ULONG *)(buf + 320) == 0);
    MEMORYSTATUSEX ms = { sizeof ms }; GlobalMemoryStatusEx(&ms);
    /* bug: GlobalMemoryStatusEx did not check dwLength and told a 32-bit process the 64-bit address space;
     * ullAvailVirtual was a constant. Total is the process' user address space, available what is unmapped. */
    {
        SYSTEM_INFO si; GetSystemInfo(&si);
        ULONGLONG space = (ULONG_PTR)si.lpMaximumApplicationAddress + 1 - (ULONG_PTR)si.lpMinimumApplicationAddress;
        MEMORYSTATUSEX bad; memset(&bad, 0x55, sizeof bad);
        bad.dwLength = sizeof bad - 1; SetLastError(0xdeadbeef);
        CHECK(!GlobalMemoryStatusEx(&bad) && GetLastError() == ERROR_INVALID_PARAMETER && bad.ullTotalPhys == 0x5555555555555555ull);
        bad.dwLength = 0; SetLastError(0xdeadbeef);
        CHECK(!GlobalMemoryStatusEx(&bad) && GetLastError() == ERROR_INVALID_PARAMETER);
        bad.dwLength = sizeof(MEMORYSTATUS); SetLastError(0xdeadbeef);
        CHECK(!GlobalMemoryStatusEx(&bad) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(GlobalMemoryStatusEx(&ms) && ms.dwLength == sizeof ms && ms.dwMemoryLoad <= 100);
        CHECK(ms.ullTotalVirtual == space && ms.ullAvailVirtual > 0 && ms.ullAvailVirtual < ms.ullTotalVirtual && ms.ullAvailExtendedVirtual == 0);
        CHECK(ms.ullAvailPhys <= ms.ullTotalPhys && ms.ullAvailPageFile <= ms.ullTotalPageFile && ms.ullTotalPageFile >= ms.ullTotalPhys);
        /* a reservation shows in ullAvailVirtual at once (bug: on 32-bit the count was up to 50 ms old) */
        SIZE_T big = sizeof(void *) == 4 ? 0x10000000 : (SIZE_T)1 << 36;
        void *res = VirtualAlloc(NULL, big, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(res != NULL);
        MEMORYSTATUSEX after = { sizeof after };
        CHECK(GlobalMemoryStatusEx(&after) && after.ullTotalVirtual == ms.ullTotalVirtual);
        /* (every allocation lies inside the address space: tests/addrspace.c) */
        CHECK(res && (ULONG_PTR)res + big - 1 <= (ULONG_PTR)si.lpMaximumApplicationAddress);
        CHECK(after.ullAvailVirtual + big / 2 < ms.ullAvailVirtual);
        /* GlobalMemoryStatus: SIZE_T values; a 32-bit program that is not large-address-aware sees at most 2 GiB */
        MEMORYSTATUS old; memset(&old, 0, sizeof old);
        GlobalMemoryStatus(&old);
        CHECK(old.dwLength == sizeof old && old.dwMemoryLoad <= 100 && old.dwTotalVirtual == (SIZE_T)space && old.dwAvailVirtual > 0 && old.dwAvailVirtual < old.dwTotalVirtual);
        CHECK(old.dwAvailPhys <= old.dwTotalPhys && old.dwTotalPhys > 0);
        if (sizeof(void *) == 4 && space < 0x80000000u) CHECK(old.dwTotalPhys <= 0x7FFFFFFFu && old.dwAvailPhys <= 0x7FFFFFFFu && old.dwAvailVirtual <= 0x7FFFFFFFu);
        if (sizeof(void *) == 8) CHECK(old.dwTotalPhys == ms.ullTotalPhys);
        VirtualFree(res, 0, MEM_RELEASE);
    }
    ULONG avail = *(ULONG *)(buf + 32 + 12), commit = *(ULONG *)(buf + 32 + 16), limit = *(ULONG *)(buf + 32 + 20);
    /* no available page at all only when memory is nearly exhausted (a loaded machine on zram):
     * then GlobalMemoryStatusEx, a moment later, sees little available too */
    CHECK(*(LONGLONG *)buf > 0 && (avail > 0 || ms.ullAvailPhys < (64ull << 20)) && (ULONGLONG)avail * 4096 <= ms.ullTotalPhys && commit > 0 && limit >= commit);
    /* SystemTimeAdjustmentInformation */
    struct { ULONG adj, inc; BOOLEAN disabled; } ta;
    CHECK(pNtQuerySystemInformation(28, &ta, sizeof ta, &ret) == 0 && ta.inc == 156250 && ta.disabled == TRUE);
    CHECK(pNtQuerySystemInformation(28, &ta, 8, &ret) == ST_INFO_LENGTH_MISMATCH);
    /* SystemEmulationBasicInformation = SystemBasicInformation */
    BYTE b1[64], b2[64];
    CHECK(pNtQuerySystemInformation(0, b1, sizeof(void *) == 8 ? 64 : 44, NULL) == 0 && pNtQuerySystemInformation(62, b2, sizeof(void *) == 8 ? 64 : 44, NULL) == 0 &&
          !memcmp(b1, b2, sizeof(void *) == 8 ? 64 : 44));
    /* SystemLogicalProcessorInformation = GetLogicalProcessorInformation (x64; WoW64 returns STATUS_INVALID_INFO_CLASS) */
#ifdef _WIN64
    DWORD glen = 0; GetLogicalProcessorInformation(NULL, &glen);
    CHECK(pNtQuerySystemInformation(73, buf, 8, &ret) == ST_INFO_LENGTH_MISMATCH && ret == glen);
    CHECK(glen <= sizeof buf && pNtQuerySystemInformation(73, buf, sizeof buf, &ret) == 0 && ret == glen);
#else
    CHECK(pNtQuerySystemInformation(73, buf, 8, &ret) == (NTSTATUS)0xC0000003);
#endif
    /* SystemProcessIdInformation: our image as an NT path, the caller's buffer */
    struct { HANDLE pid; USTR name; } pid_info; WCHAR nb[MAX_PATH];
    pid_info.pid = (HANDLE)(ULONG_PTR)GetCurrentProcessId(); pid_info.name.Buffer = nb; pid_info.name.MaximumLength = 4; pid_info.name.Length = 0;
#ifdef _WIN64
    CHECK(pNtQuerySystemInformation(88, &pid_info, sizeof pid_info, &ret) == ST_INFO_LENGTH_MISMATCH && pid_info.name.MaximumLength > 4);
#else   /* WoW64 copies nothing back on failure (Win11 26100, sweep 56) */
    CHECK(pNtQuerySystemInformation(88, &pid_info, sizeof pid_info, &ret) == ST_INFO_LENGTH_MISMATCH && pid_info.name.MaximumLength == 4);
#endif
    pid_info.name.MaximumLength = sizeof nb;
    CHECK(pNtQuerySystemInformation(88, &pid_info, sizeof pid_info, &ret) == 0 && !wcsncmp(nb, L"\\Device\\", 8) && wcsstr(nb, L"ntdll.exe") &&
          pid_info.name.Length == wcslen(nb) * 2);
    pid_info.pid = (HANDLE)(ULONG_PTR)0x7FFFFFF0;
    pid_info.name.Length = 0;
    CHECK(pNtQuerySystemInformation(88, &pid_info, sizeof pid_info, &ret) == (NTSTATUS)0xC000000B);   /* STATUS_INVALID_CID */
#ifdef _WIN64
    CHECK(pNtQuerySystemInformation(88, &pid_info, 4, &ret) == ST_INFO_LENGTH_MISMATCH);
#else
    CHECK(pNtQuerySystemInformation(88, &pid_info, 4, &ret) == (NTSTATUS)0xC000000B);
#endif
    /* SystemBootEnvironmentInformation */
    struct { GUID id; ULONG fw; ULONGLONG flags; } be; memset(&be, 0, sizeof be);
    CHECK(pNtQuerySystemInformation(90, &be, sizeof be, &ret) == 0 && (be.fw == 1 || be.fw == 2) && be.id.Data1 | be.id.Data2);
    FIRMWARE_TYPE ft; typedef BOOL (WINAPI *gft_t)(FIRMWARE_TYPE *); gft_t pGetFirmwareType = (gft_t)GetProcAddress(k, "GetFirmwareType");
    CHECK(pGetFirmwareType && pGetFirmwareType(&ft) && (ULONG)ft == be.fw);
    {   /* EFI variables: a BIOS machine has none; reading needs a privilege a normal process lacks; writing is refused */
        BYTE v[64];
        DWORD (WINAPI *pGetFw)(const WCHAR *, const WCHAR *, void *, DWORD) = (void *)GetProcAddress(k, "GetFirmwareEnvironmentVariableW");
        DWORD (WINAPI *pGetFwA)(const char *, const char *, void *, DWORD) = (void *)GetProcAddress(k, "GetFirmwareEnvironmentVariableA");
        BOOL (WINAPI *pSetFw)(const WCHAR *, const WCHAR *, void *, DWORD) = (void *)GetProcAddress(k, "SetFirmwareEnvironmentVariableW");
        CHECK(pGetFw && pGetFwA && pSetFw);
        DWORD expect = be.fw == 1 ? ERROR_INVALID_FUNCTION : ERROR_PRIVILEGE_NOT_HELD;
        SetLastError(0); CHECK(pGetFw(L"", L"{00000000-0000-0000-0000-000000000000}", v, sizeof v) == 0 && GetLastError() == expect);
        SetLastError(0); CHECK(pGetFwA("SecureBoot", "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", v, sizeof v) == 0 && GetLastError() == expect);
        SetLastError(0); CHECK(!pSetFw(L"TT", L"{00000000-0000-0000-0000-000000000000}", v, 1) && GetLastError() == expect);
        BOOL (WINAPI *pSetFwA)(const char *, const char *, void *, DWORD) = (void *)GetProcAddress(k, "SetFirmwareEnvironmentVariableA");
        SetLastError(0); CHECK(pSetFwA && !pSetFwA("TT", "{00000000-0000-0000-0000-000000000000}", v, 1) && GetLastError() == expect);
        CHECK(!pGetFirmwareType(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* with SeSystemEnvironmentPrivilege enabled (an elevated token holds it): the variable itself */
        HANDLE tok; TOKEN_PRIVILEGES tp = { 1 };
        if (be.fw == 2 && OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok) &&
            LookupPrivilegeValueA(NULL, "SeSystemEnvironmentPrivilege", &tp.Privileges[0].Luid)) {
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == 0) {
                SetLastError(0xdead);
                DWORD n = pGetFwA("SecureBoot", "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", v, sizeof v);
                CHECK((n == 1 && v[0] <= 1) || (n == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND));
                CHECK(pGetFw(L"NoSuchVariable", L"{00000000-0000-0000-0000-000000000000}", v, sizeof v) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
                CHECK(pGetFw(L"x", L"not-a-guid", v, sizeof v) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
                CHECK(!pSetFw(L"TT", L"{00000000-0000-0000-0000-000000000000}", v, 1) && GetLastError() == ERROR_ACCESS_DENIED);
                tp.Privileges[0].Attributes = 0; AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
            }
            CloseHandle(tok);
        }
    }
    /* SystemSecureBootInformation: UEFI only */
    BYTE sb[2] = { 9, 9 };
    st = pNtQuerySystemInformation(145, sb, 2, &ret);
    CHECK(be.fw == 2 ? st == 0 && sb[1] == 1 && sb[0] <= 1 : st == ST_INVALID_INFO_CLASS);
    /* SystemFirmwareTableInformation: the RSMB provider through the request header */
    ULONG *fw = (ULONG *)buf; memset(buf, 0, 64);
    fw[0] = 0x52534D42 /* 'RSMB' */; fw[1] = 1 /* get */; fw[2] = 0; fw[3] = 0;
    st = pNtQuerySystemInformation(76, buf, 16, &ret);
    UINT smb = GetSystemFirmwareTable(0x52534D42, 0, NULL, 0);
    CHECK(st == (NTSTATUS)0xC0000023 && fw[3] == smb && ret == 16 + smb);
    BYTE *big = malloc(16 + smb); memcpy(big, buf, 16);
    CHECK(pNtQuerySystemInformation(76, big, 16 + smb, &ret) == 0 && ((ULONG *)big)[3] == smb && big[16 + 1] == 3 /* SMBIOS 3 */);
    free(big);
    fw[0] = 0x58585858; CHECK(pNtQuerySystemInformation(76, buf, 64, &ret) != 0);
    fw[0] = 0x52534D42; fw[1] = 7; CHECK(pNtQuerySystemInformation(76, buf, 64, &ret) == ST_INVALID_PARAMETER);
    CHECK(pNtQuerySystemInformation(76, buf, 8, &ret) == ST_INFO_LENGTH_MISMATCH);
    CHECK(pNtQuerySystemInformation(9999, buf, sizeof buf, &ret) == ST_INVALID_INFO_CLASS);

    /* NtQuerySystemInformationEx 107 = GetLogicalProcessorInformationEx */
    int rel = 0xFFFF; DWORD xlen = 0; GetLogicalProcessorInformationEx(RelationAll, NULL, &xlen);
    CHECK(pNtQuerySystemInformationEx(107, &rel, sizeof rel, buf, 8, &ret) == ST_INFO_LENGTH_MISMATCH && ret == xlen);
    CHECK(xlen <= sizeof buf && pNtQuerySystemInformationEx(107, &rel, sizeof rel, buf, sizeof buf, &ret) == 0 && ret == xlen);
    /* an unknown relationship: STATUS_UNSUCCESSFUL (GetLogicalProcessorInformationEx's ERROR_GEN_FAILURE), no length */
    ret = 5; rel = 99; CHECK(pNtQuerySystemInformationEx(107, &rel, sizeof rel, buf, sizeof buf, &ret) == (NTSTATUS)0xC0000001 && ret == 0);
    rel = 7; CHECK(pNtQuerySystemInformationEx(107, &rel, sizeof rel, buf, sizeof buf, &ret) == 0 && ret >= 8 && *(DWORD *)buf == 7);   /* RelationProcessorModule */
    CHECK(pNtQuerySystemInformationEx(107, NULL, 0, buf, sizeof buf, &ret) == ST_INVALID_PARAMETER);
    /* 181: supported architectures, zero-terminated */
    HANDLE self = GetCurrentProcess(); ULONG arch[4] = { 1, 1, 1, 1 };
    CHECK(pNtQuerySystemInformationEx(181, &self, sizeof self, arch, sizeof arch, &ret) == 0 && ret == 12 && arch[2] == 0);
    CHECK((arch[0] & 0xFFFF) == 0x8664 && (arch[0] & (1 << 18)) && (arch[1] & 0xFFFF) == 0x14C);
    CHECK(((arch[sizeof(void *) == 8 ? 0 : 1] >> 19) & 1) == 1);                     /* the process' own machine */
    CHECK(pNtQuerySystemInformationEx(181, &self, sizeof self, arch, 8, &ret) == (NTSTATUS)0xC0000023);
    HANDLE bad = (HANDLE)0xdead0;
    CHECK(pNtQuerySystemInformationEx(181, &bad, sizeof bad, arch, sizeof arch, &ret) == ST_INVALID_HANDLE);
    CHECK(pNtQuerySystemInformationEx(5, &self, sizeof self, arch, sizeof arch, &ret) == ST_INVALID_INFO_CLASS);

    /* CPU sets: one per logical processor, ids 0x100 + index */
    ULONG need = 0;
    CHECK(!pGetSystemCpuSetInformation(NULL, 0, &need, GetCurrentProcess(), 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 32 * si.dwNumberOfProcessors);
    CHECK(need <= sizeof buf && pGetSystemCpuSetInformation(buf, sizeof buf, &need, NULL, 0));
    for (DWORD i = 0; i < si.dwNumberOfProcessors && i * 32 < sizeof buf; i++) {
        BYTE *e = buf + 32 * i;
        CHECK(*(DWORD *)e == 32 && *(DWORD *)(e + 4) == 0 && *(DWORD *)(e + 8) == 0x100 + i && *(WORD *)(e + 12) == 0 && e[14] == i && e[15] <= i && e[16] <= i);
    }
    CHECK(!pGetSystemCpuSetInformation(buf, sizeof buf, &need, NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!pGetSystemCpuSetInformation(buf, sizeof buf, &need, (HANDLE)0xdead0, 0) && GetLastError() == ERROR_INVALID_HANDLE && need == 0);
    HANDLE cs = GetCurrentProcess();
    CHECK(pNtQuerySystemInformationEx(175, &cs, sizeof cs, buf, sizeof buf, &ret) == 0 && ret == 32 * si.dwNumberOfProcessors);
    ULONG ids[4], req = 99, one = 0x100;
    CHECK(pGetThreadSelectedCpuSets(GetCurrentThread(), ids, 4, &req) && req == 0);
    CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), &one, 1));
    CHECK(pGetThreadSelectedCpuSets(GetCurrentThread(), ids, 4, &req) && req == 1 && ids[0] == 0x100);
    CHECK(!pGetThreadSelectedCpuSets(GetCurrentThread(), ids, 0, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == 1);
    for (int i = 0; i < 20; i++) { Sleep(1); CHECK(GetCurrentProcessorNumber() == 0); }   /* it runs only there */
    CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), NULL, 0));
    CHECK(pGetThreadSelectedCpuSets(GetCurrentThread(), ids, 4, &req) && req == 0);
    ULONG badid = 0x100 + si.dwNumberOfProcessors;
    CHECK(!pSetThreadSelectedCpuSets(GetCurrentThread(), &badid, 1) && GetLastError() == 813 /* ERROR_CPU_SET_INVALID */);
    badid = 5; CHECK(!pSetThreadSelectedCpuSets(GetCurrentThread(), &badid, 1) && GetLastError() == 813);
    CHECK(!pSetProcessDefaultCpuSets(GetCurrentProcess(), &badid, 1) && GetLastError() == 813);
    CHECK(!pSetThreadSelectedCpuSets((HANDLE)0xdead0, &one, 1) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!pGetThreadSelectedCpuSets(GetCurrentThread(), ids, 4, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pSetProcessDefaultCpuSets(GetCurrentProcess(), &one, 1));
    CHECK(pGetProcessDefaultCpuSets(GetCurrentProcess(), ids, 4, &req) && req == 1 && ids[0] == 0x100);
    CHECK(pSetProcessDefaultCpuSets(GetCurrentProcess(), NULL, 0));
    CHECK(pGetProcessDefaultCpuSets(GetCurrentProcess(), ids, 4, &req) && req == 0);
    CHECK(!pSetProcessDefaultCpuSets(GetCurrentProcess(), NULL, 2) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* bug: CPU sets replaced the thread's hard affinity (SetThreadAffinityMask) and could move it to CPUs
     * outside it; they only narrow it, and a selection disjoint from it is ignored */
    if (si.dwNumberOfProcessors >= 3) {
        DWORD_PTR hard = 6, prev;   /* CPUs 1 and 2 */
        ULONG sel[2] = { 0x100, 0x101 }, cpu0 = 0x100;
        prev = SetThreadAffinityMask(GetCurrentThread(), hard);
        CHECK(prev != 0);
        CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), sel, 2));   /* {0,1} & {1,2} = {1} */
        for (int i = 0; i < 20; i++) { Sleep(1); CHECK(GetCurrentProcessorNumber() == 1); }
        CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), &cpu0, 1));   /* {0}: disjoint, the hard mask wins */
        for (int i = 0; i < 20; i++) { Sleep(1); DWORD c = GetCurrentProcessorNumber(); CHECK(c == 1 || c == 2); }
        CHECK(pSetProcessDefaultCpuSets(GetCurrentProcess(), &cpu0, 1));   /* the process default does not widen it either */
        CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), NULL, 0));
        for (int i = 0; i < 20; i++) { Sleep(1); DWORD c = GetCurrentProcessorNumber(); CHECK(c == 1 || c == 2); }
        CHECK(pSetProcessDefaultCpuSets(GetCurrentProcess(), NULL, 0));
        CHECK(SetThreadAffinityMask(GetCurrentThread(), prev) == hard);   /* the hard mask was kept as set */
        /* without a hard mask a selection applies */
        CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), &cpu0, 1));
        for (int i = 0; i < 10; i++) { Sleep(1); CHECK(GetCurrentProcessorNumber() == 0); }
        CHECK(pSetThreadSelectedCpuSets(GetCurrentThread(), NULL, 0));
    }

    /* NtPowerInformation (= CallNtPowerInformation): ProcessorInformation per CPU */
    CHECK(pNtPowerInformation(11, NULL, 0, buf, 4) == (NTSTATUS)0xC0000023);
    CHECK(pNtPowerInformation(11, NULL, 0, buf, sizeof buf) == 0 && *(ULONG *)(buf + 24) == 1 && *(ULONG *)(buf + 4) > 0);   /* Number of the 2nd, MaxMhz */
    CHECK(pNtPowerInformation(9999, NULL, 0, buf, sizeof buf) == ST_INVALID_PARAMETER);
    /* SystemPowerCapabilities: no output buffer or an input buffer is STATUS_INVALID_PARAMETER (Windows 10.0.26100) */
    CHECK(pNtPowerInformation(4, NULL, 0, NULL, 0) == ST_INVALID_PARAMETER);
    CHECK(pNtPowerInformation(4, buf, 4, buf, 76) == ST_INVALID_PARAMETER);
    CHECK(pNtPowerInformation(4, NULL, 0, buf, 4) == (NTSTATUS)0xC0000023);
    CHECK(pNtPowerInformation(11, buf, 4, buf, sizeof buf) == ST_INVALID_PARAMETER);
}

/* ---- sections and virtual memory (src/ntdll_vm.cpp) ---- */
typedef struct { DWORD64 Type; union { DWORD64 ULong64; void *Pointer; SIZE_T Size; HANDLE Handle; DWORD ULong; }; } EXTP;
typedef struct { void *Lowest, *Highest; SIZE_T Alignment; } AREQ;
/* The output handle of a failed create. x64: kept, but for a directory object 0 once the name is looked up. x86: WoW64 writes 0
 * after every failure but a wrong Length. Windows 11 26100, sweep264 q1440.out.*: every line of this table is recorded. */
static void test_failed_create_handles(void)
{
    NTF(NTSTATUS, NtCreateEvent, HANDLE *, ACCESS_MASK, OA *, int, BOOLEAN);
    NTF(NTSTATUS, NtCreateMutant, HANDLE *, ACCESS_MASK, OA *, BOOLEAN);
    NTF(NTSTATUS, NtCreateSemaphore, HANDLE *, ACCESS_MASK, OA *, LONG, LONG);
    NTF(NTSTATUS, NtCreateTimer, HANDLE *, ACCESS_MASK, OA *, int);
    NTF(NTSTATUS, NtCreateDirectoryObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtCreateSymbolicLinkObject, HANDLE *, ACCESS_MASK, OA *, USTR *);
    NTF(NTSTATUS, NtCreateSection, HANDLE *, ACCESS_MASK, OA *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    enum { EVENT, MUTANT, SEMAPHORE, TIMER, SYMLINK, SECTION, DIRECTORY, KINDS };
    static const char *const kinds[KINDS] = { "event", "mutant", "semaphore", "timer", "symlink", "section", "directory" };
    static const struct { const WCHAR *name; ULONG length, attributes; NTSTATUS st; } c[] = {
        { L"\\BaseNamedObjects\\tt_nt_out_first", sizeof(OA), 0, ST_NAME_COLLISION },
        { L"\\BaseNamedObjects\\tt_nt_out_other", sizeof(OA), 0, ST_TYPE_MISMATCH },
        { L"\\BaseNamedObjects\\tt_nt_no_dir\\x", sizeof(OA), 0, ST_PATH_NOT_FOUND },
        { L"tt_nt_out_x", sizeof(OA), 0, ST_PATH_SYNTAX_BAD },
        { L"\\BaseNamedObjects\\tt_nt_out_x", 0, 0, ST_INVALID_PARAMETER },
        { L"\\BaseNamedObjects\\tt_nt_out_x", sizeof(OA), 0x80000000u, ST_INVALID_PARAMETER },
    };
    for (int k = 0; k < KINDS; k++) {
        HANDLE first = NULL, other = NULL;
        for (int i = -2; i < (int)(sizeof c / sizeof *c); i++) {
            USTR n, target; us(&target, L"\\BaseNamedObjects"); us(&n, c[i < 0 ? i + 2 : i].name);
            OA oa = { i < 0 ? sizeof oa : c[i].length, NULL, &n, i < 0 ? 0 : c[i].attributes }; LARGE_INTEGER sz = { .QuadPart = 0x1000 };
            HANDLE h = (HANDLE)0xdead; NTSTATUS st;
            switch (i == -1 ? (k == EVENT ? MUTANT : EVENT) : k) {
            case EVENT: st = pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE); break;
            case MUTANT: st = pNtCreateMutant(&h, MUTANT_ALL_ACCESS, &oa, FALSE); break;
            case SEMAPHORE: st = pNtCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, &oa, 1, 2); break;
            case TIMER: st = pNtCreateTimer(&h, TIMER_ALL_ACCESS, &oa, 0); break;
            case SYMLINK: st = pNtCreateSymbolicLinkObject(&h, 0xF0001, &oa, &target); break;
            case SECTION: st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL); break;
            default: st = pNtCreateDirectoryObject(&h, 0xF000F, &oa); break;
            }
            if (i < 0) { CHECK(st == 0 && h != (HANDLE)0xdead); *(i == -2 ? &first : &other) = st ? NULL : h; continue; }
            const int zero = (sizeof(void *) == 8) ? k == DIRECTORY && c[i].st != ST_INVALID_PARAMETER : c[i].length != 0;
            const int ok = st == c[i].st && h == (zero ? NULL : (HANDLE)0xdead);
            if (!ok) printf("%s, case %d: %#lx (Windows %#lx), handle %p (Windows %s)\n", kinds[k], i, (unsigned long)st, (unsigned long)c[i].st, h, zero ? "0" : "kept");
            CHECK(ok);
            if (st == 0) CloseHandle(h);
        }
        if (first) CloseHandle(first);
        if (other) CloseHandle(other);
    }
}
static void test_sections(void)
{
    NTF(NTSTATUS, NtCreateSection, HANDLE *, ACCESS_MASK, OA *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    NTF(NTSTATUS, NtCreateSectionEx, HANDLE *, ACCESS_MASK, OA *, LARGE_INTEGER *, ULONG, ULONG, HANDLE, EXTP *, ULONG);
    NTF(NTSTATUS, NtOpenSection, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtMapViewOfSection, HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
    NTF(NTSTATUS, NtMapViewOfSectionEx, HANDLE, HANDLE, void **, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, EXTP *, ULONG);
    NTF(NTSTATUS, NtUnmapViewOfSection, HANDLE, void *);
    NTF(NTSTATUS, NtUnmapViewOfSectionEx, HANDLE, void *, ULONG);
    NTF(NTSTATUS, NtAreMappedFilesTheSame, void *, void *);
    NTF(NTSTATUS, NtAllocateVirtualMemoryEx, HANDLE, void **, SIZE_T *, ULONG, ULONG, EXTP *, ULONG);
    NTF(NTSTATUS, NtLockVirtualMemory, HANDLE, void **, SIZE_T *, ULONG);
    NTF(NTSTATUS, NtUnlockVirtualMemory, HANDLE, void **, SIZE_T *, ULONG);
    NTF(NTSTATUS, NtFlushVirtualMemory, HANDLE, void **, SIZE_T *, IOSB *);
    HMODULE k = GetModuleHandleA("kernel32.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");   /* MapViewOfFile3 and VirtualAlloc2 are kernelbase-only */
    void *(WINAPI *pMapViewOfFile3)(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, EXTP *, ULONG) = (void *)GetProcAddress(kb, "MapViewOfFile3");
    void *(WINAPI *pVirtualAlloc2)(HANDLE, void *, SIZE_T, ULONG, ULONG, EXTP *, ULONG) = (void *)GetProcAddress(kb, "VirtualAlloc2");
    void *(WINAPI *pMapViewOfFileExNuma)(HANDLE, DWORD, DWORD, DWORD, SIZE_T, void *, DWORD) = (void *)GetProcAddress(k, "MapViewOfFileExNuma");
    HANDLE (WINAPI *pCreateFileMappingFromApp)(HANDLE, void *, ULONG, ULONG64, const WCHAR *) = (void *)GetProcAddress(k, "CreateFileMappingFromApp");
    CHECK(pMapViewOfFile3 && pVirtualAlloc2 && pMapViewOfFileExNuma && pCreateFileMappingFromApp);
    if (!(pMapViewOfFile3 && pVirtualAlloc2 && pMapViewOfFileExNuma && pCreateFileMappingFromApp)) return;
    USTR name; OA oa = { sizeof oa, NULL, &name, 0 }; HANDLE s = NULL, s2 = NULL; LARGE_INTEGER sz; NTSTATUS st;
    HANDLE self = GetCurrentProcess();

    /* pagefile-backed, named */
    us(&name, L"\\BaseNamedObjects\\tt_nt_section");
    sz.QuadPart = 0x30000;
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, &oa, NULL, PAGE_READWRITE, SEC_COMMIT, NULL) == (NTSTATUS)0xC00000F2);   /* no size: STATUS_INVALID_PARAMETER_4 (bug: the STATUS_INVALID_PARAMETER_n values here were two too low, _3 was _1's 0xC00000EF) */
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, &oa, &sz, PAGE_NOACCESS, SEC_COMMIT, NULL) == (NTSTATUS)0xC0000045);
    /* PAGE_EXECUTE: image sections only (bug, review 240 L1: STATUS_INVALID_PARAMETER) */
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, &oa, &sz, PAGE_EXECUTE, SEC_COMMIT, NULL) == (NTSTATUS)0xC0000045);
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, 0, NULL) == (NTSTATUS)0xC00000F4);
    CHECK(pNtCreateSection(NULL, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == (NTSTATUS)0xC0000005);
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && s);
    CHECK(pNtCreateSection(&s2, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == ST_NAME_COLLISION);
    CHECK(pNtOpenSection(&s2, SECTION_MAP_READ, &oa) == 0);
    void *v = NULL; SIZE_T vs = 0; LARGE_INTEGER off; off.QuadPart = 0;
    CHECK(pNtMapViewOfSection(s, self, &v, 0, 0, &off, &vs, 1 /* ViewShare */, 0, PAGE_READWRITE) == 0 && v && vs == 0x30000 && !((ULONG_PTR)v & 0xFFFF));
    strcpy((char *)v + 0x10000, "through the section");
    void *v2 = NULL; SIZE_T vs2 = 0x1000; off.QuadPart = 0x10000;
    CHECK(pNtMapViewOfSection(s2, self, &v2, 0, 0, &off, &vs2, 2, 0, PAGE_READONLY) == 0 && vs2 == 0x1000 && !strcmp(v2, "through the section"));
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(v2, &mbi, sizeof mbi) && mbi.Type == MEM_MAPPED && mbi.Protect == PAGE_READONLY);
    void *v3 = NULL; SIZE_T vs3 = 0x1000;
    CHECK(pNtMapViewOfSection(s2, self, &v3, 0, 0, NULL, &vs3, 1, 0, PAGE_READWRITE) == ST_ACCESS_DENIED);   /* a SECTION_MAP_READ handle */
    off.QuadPart = 0x1000;
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC0000220);   /* STATUS_MAPPED_ALIGNMENT */
    off.QuadPart = 0x30000;
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC000001F);   /* STATUS_INVALID_VIEW_SIZE */
    off.QuadPart = 0x20000; vs3 = 0x20000;
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC000001F);   /* past the end */
    vs3 = 0;
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 3, 0, PAGE_READWRITE) == (NTSTATUS)0xC000000D);   /* Win11 26100: STATUS_INVALID_PARAMETER */
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_EXECUTE_READ) == (NTSTATUS)0xC000004E); /* STATUS_SECTION_PROTECTION */
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_NOACCESS) == 0 && v3);                  /* Win11 26100 allows PAGE_NOACCESS view */
    if (v3) { pNtUnmapViewOfSection(self, v3); v3 = NULL; } vs3 = 0;
    CHECK(pNtMapViewOfSection((HANDLE)0xdead0, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_READWRITE) == ST_INVALID_HANDLE);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(pNtMapViewOfSection(ev, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_READWRITE) == ST_TYPE_MISMATCH);
    CloseHandle(ev);
    /* a fixed address that is taken */
    v3 = v; vs3 = 0x10000; off.QuadPart = 0;
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, &off, &vs3, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC0000018);   /* STATUS_CONFLICTING_ADDRESSES */
    /* write-copy view: private changes */
    v3 = NULL; vs3 = 0;
    CHECK(pNtMapViewOfSection(s, self, &v3, 0, 0, NULL, &vs3, 1, 0, PAGE_WRITECOPY) == 0);
    ((char *)v3)[0x10000] = 'T';
    CHECK(((char *)v)[0x10000] == 't');
    /* unmapping from inside the view, then the address is no view any more */
    CHECK(pNtUnmapViewOfSection(self, (char *)v3 + 0x12345) == 0);
    CHECK(pNtUnmapViewOfSection(self, v3) == (NTSTATUS)0xC0000019);                       /* STATUS_NOT_MAPPED_VIEW */
    CHECK(pNtUnmapViewOfSection(self, &v3) == (NTSTATUS)0xC0000019);                      /* the stack */
    CHECK(pNtUnmapViewOfSectionEx(self, v2, 4) == ST_INVALID_PARAMETER);
    CHECK(pNtAreMappedFilesTheSame(v, v) == 0);
    CHECK(pNtAreMappedFilesTheSame((void *)GetModuleHandleA(NULL), (void *)GetModuleHandleA(NULL)) == 0);
    CHECK(pNtAreMappedFilesTheSame((void *)GetModuleHandleA(NULL), v) == (NTSTATUS)0xC00000D4);   /* STATUS_NOT_SAME_DEVICE */
    CHECK(pNtUnmapViewOfSectionEx(self, v2, 0) == 0);
    CHECK(pNtUnmapViewOfSection(self, v) == 0);
    CloseHandle(s2); CloseHandle(s);
    CHECK(pNtOpenSection(&s2, SECTION_MAP_READ, &oa) == ST_NAME_NOT_FOUND);

    /* file-backed */
    HANDLE f = CreateFileW(L"nt_section.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_COMMIT, f) == (NTSTATUS)0xC000011E);   /* empty file */
    DWORD w; WriteFile(f, "file data", 9, &w, NULL);
    sz.QuadPart = 0x2000;
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READONLY, SEC_COMMIT, f) == (NTSTATUS)0xC0000040);    /* STATUS_SECTION_TOO_BIG */
    /* SEC_IMAGE of a file that is no image: STATUS_INVALID_IMAGE_NOT_MZ (bug, review 75 F4: every SEC_IMAGE section
     * was STATUS_NOT_SUPPORTED while CreateFileMapping(SEC_IMAGE) worked) */
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f) == (NTSTATUS)0xC000012F);
    sz.QuadPart = 0x1000;
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READONLY, SEC_IMAGE, NULL) == (NTSTATUS)0xC0000020);   /* Win11 26100: STATUS_INVALID_FILE_FOR_SECTION */
    {   /* this program's file: a view laid out as an image, not at its preferred base (the module is there) */
        WCHAR self_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        HANDLE sf = CreateFileW(self_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE is = NULL;
        CHECK(pNtCreateSection(&is, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL, PAGE_READONLY, SEC_IMAGE, sf) == 0 && is);
        CloseHandle(sf);
        void *iv = NULL; SIZE_T ivs = 0;
        BYTE *mod = (BYTE *)GetModuleHandleW(NULL);
        IMAGE_NT_HEADERS *mnt = (IMAGE_NT_HEADERS *)(mod + ((IMAGE_DOS_HEADER *)mod)->e_lfanew);
        CHECK(pNtMapViewOfSection(is, self, &iv, 0, 0, NULL, &ivs, 1, 0, PAGE_READONLY) == (NTSTATUS)0x40000003);   /* STATUS_IMAGE_NOT_AT_BASE */
        CHECK(iv && iv != mod && ivs == ((mnt->OptionalHeader.SizeOfImage + 0xFFF) & ~0xFFFu));
        if (iv) {
            MEMORY_BASIC_INFORMATION imbi;
            CHECK(((IMAGE_DOS_HEADER *)iv)->e_magic == IMAGE_DOS_SIGNATURE);
            CHECK(VirtualQuery(iv, &imbi, sizeof imbi) && imbi.Type == MEM_IMAGE && imbi.AllocationBase == iv);
            CHECK(pNtUnmapViewOfSection(self, iv) == 0);
            CHECK(pNtUnmapViewOfSection(self, iv) == (NTSTATUS)0xC0000019);   /* STATUS_NOT_MAPPED_VIEW: gone */
        }
        CloseHandle(is);
        /* Bug (review 75 re-check R1): a PAGE_EXECUTE image section mapped with a PAGE_READWRITE view (the loader's
         * sequence) failed with STATUS_SECTION_PROTECTION; Windows maps it, each section with its own protection */
        sf = CreateFileW(self_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        is = NULL;
        CHECK(pNtCreateSection(&is, SECTION_ALL_ACCESS, NULL, NULL, PAGE_EXECUTE, SEC_IMAGE, sf) == 0 && is);
        CloseHandle(sf);
        iv = NULL; ivs = 0;
        CHECK(pNtMapViewOfSection(is, self, &iv, 0, 0, NULL, &ivs, 1, 0, PAGE_READWRITE) == (NTSTATUS)0x40000003);
        if (iv) {
            MEMORY_BASIC_INFORMATION imbi;
            CHECK(VirtualQuery(iv, &imbi, sizeof imbi) && imbi.Type == MEM_IMAGE && imbi.Protect == PAGE_READONLY);   /* the headers */
            IMAGE_SECTION_HEADER *ish = IMAGE_FIRST_SECTION(mnt);
            for (int k = 0; k < mnt->FileHeader.NumberOfSections; k++) {
                if (ish[k].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                    CHECK(VirtualQuery((BYTE *)iv + ish[k].VirtualAddress, &imbi, sizeof imbi) && imbi.Type == MEM_IMAGE &&
                          (imbi.Protect == PAGE_EXECUTE_READ || imbi.Protect == PAGE_EXECUTE_WRITECOPY || imbi.Protect == PAGE_EXECUTE_READWRITE));
                    break;
                }
            }
            CHECK(pNtUnmapViewOfSection(self, iv) == 0);
        }
        CloseHandle(is);
    }
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_COMMIT, (HANDLE)0xdead0) == ST_INVALID_HANDLE);
    {   /* a named section of a file: a second NtCreateSection of the name without OBJ_OPENIF collides (file or
         * pagefile), with OBJ_OPENIF it opens the first (review 244 L4d) */
        USTR fn; OA foa = { sizeof foa, NULL, &fn, 0 }; HANDLE fs = NULL, fs2 = (HANDLE)0xdead; LARGE_INTEGER one = { .QuadPart = 0x1000 };
        us(&fn, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_file_section");
        CHECK(pNtCreateSection(&fs, SECTION_ALL_ACCESS, &foa, NULL, PAGE_READONLY, SEC_COMMIT, f) == 0 && fs);
        /* Win11 26100: a failed NtCreateSection leaves *out untouched on x64 (windows-26100-x86_64.tsv ntdll:om:597,607), on x86
         * WoW64 writes 0 (sweep264 out.NtCreateSection.*, out.NtCreateSection(file).*: name_exists, name_of_another_type) */
        const HANDLE failed_out = (sizeof(void *) == 8) ? (HANDLE)0xdead : NULL;
        CHECK(pNtCreateSection(&fs2, SECTION_ALL_ACCESS, &foa, NULL, PAGE_READONLY, SEC_COMMIT, f) == ST_NAME_COLLISION && fs2 == failed_out);
        fs2 = (HANDLE)0xdead;
        CHECK(pNtCreateSection(&fs2, SECTION_ALL_ACCESS, &foa, &one, PAGE_READWRITE, SEC_COMMIT, NULL) == ST_NAME_COLLISION && fs2 == failed_out);
        foa.Attributes = 0x80;   /* OBJ_OPENIF */
        CHECK(pNtCreateSection(&fs2, SECTION_ALL_ACCESS, &foa, &one, PAGE_READWRITE, SEC_COMMIT, NULL) == ST_OBJECT_NAME_EXISTS && fs2 && fs2 != (HANDLE)0xdead && fs2 != fs);
        const char *fv = fs2 && fs2 != (HANDLE)0xdead ? (const char *)MapViewOfFile(fs2, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(fv && !memcmp(fv, "file data", 9));   /* the file's section, not a new pagefile one */
        if (fv) UnmapViewOfFile(fv);
        if (fs2 && fs2 != (HANDLE)0xdead) CloseHandle(fs2);
        CloseHandle(fs);
        /* Win11 26100 (sweep110 n0): NtOpenSection zeroes *out on entry (before failure) */
        foa.Attributes = 0; fs2 = (HANDLE)0xdead;
        CHECK(pNtOpenSection(&fs2, SECTION_MAP_READ, &foa) == ST_NAME_NOT_FOUND && fs2 == NULL);   /* gone with its last handle */
        /* another type's name: STATUS_OBJECT_TYPE_MISMATCH (review 244 L3: STATUS_INVALID_HANDLE) */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"tt_nt_section_event");
        CHECK(ev != NULL);
        us(&fn, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_section_event");
        fs2 = (HANDLE)0xdead;
        CHECK(pNtOpenSection(&fs2, SECTION_MAP_READ, &foa) == ST_TYPE_MISMATCH && fs2 == NULL);
        fs2 = (HANDLE)0xdead;
        CHECK(pNtCreateSection(&fs2, SECTION_ALL_ACCESS, &foa, NULL, PAGE_READONLY, SEC_COMMIT, f) == ST_TYPE_MISMATCH && fs2 == failed_out);
        fs2 = (HANDLE)0xdead;
        CHECK(pNtCreateSection(&fs2, SECTION_ALL_ACCESS, &foa, &one, PAGE_READWRITE, SEC_COMMIT, NULL) == ST_TYPE_MISMATCH && fs2 == failed_out);
        foa.Attributes = 0x80;   /* OBJ_OPENIF does not open another type */
        fs2 = (HANDLE)0xdead;
        CHECK(pNtCreateSection(&fs2, SECTION_ALL_ACCESS, &foa, &one, PAGE_READWRITE, SEC_COMMIT, NULL) == ST_TYPE_MISMATCH && fs2 == failed_out);
        CloseHandle(ev);
        /* and a section's name for an event: the event side already maps it (ntdll_obj.cpp) */
        us(&fn, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_file_section");
        foa.Attributes = 0;
        CHECK(pNtCreateSection(&fs, SECTION_ALL_ACCESS, &foa, NULL, PAGE_READONLY, SEC_COMMIT, f) == 0 && fs);
        SetLastError(0xdeadbeef);
        CHECK(!OpenEventW(SYNCHRONIZE, FALSE, L"tt_nt_file_section") && GetLastError() == ERROR_INVALID_HANDLE);
        CloseHandle(fs);
    }
    /* SEC_NO_CHANGE on NtMapViewOfSection (self-remapping: unmap + remap at same address) and NtCreateSection,
     * MEM_DIFFERENT_IMAGE_BASE_OK, and MAXIMUM_ALLOWED combined with standard rights */
    {
        NTF(NTSTATUS, NtProtectVirtualMemory, HANDLE, void **, SIZE_T *, ULONG, ULONG *);
        HANDLE ns = NULL; LARGE_INTEGER nsz = { .QuadPart = 0x10000 };
        CHECK(pNtCreateSection(&ns, MAXIMUM_ALLOWED | SYNCHRONIZE, NULL, &nsz, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL) == 0 && ns);
        void *nv = NULL; SIZE_T nvs = 0;
        CHECK(pNtMapViewOfSection(ns, self, &nv, 0, 0, NULL, &nvs, 2 /* ViewUnmap */, 0, PAGE_READWRITE) == 0 && nv);
        strcpy((char *)nv, "remapped");
        void *same = nv; nvs = 0;
        CHECK(pNtUnmapViewOfSection(self, same) == 0);
        CHECK(pNtMapViewOfSection(ns, self, &same, 0, 0, NULL, &nvs, 2, 0x00400000 /* SEC_NO_CHANGE */, PAGE_EXECUTE_READ) == 0 && same == nv);
        CHECK(!strcmp((char *)same, "remapped"));
        DWORD oldp = 0;
        SetLastError(0);
        CHECK(!VirtualProtect(same, 0x1000, PAGE_READWRITE, &oldp) && GetLastError() == ERROR_INVALID_PARAMETER);
        void *pb = same; SIZE_T ps = 0x1000; ULONG po = 0;
        CHECK(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READWRITE, &po) == (NTSTATUS)0xC0000045);   /* STATUS_INVALID_PAGE_PROTECTION */
        CHECK(pNtUnmapViewOfSection(self, same) == 0);
        /* MEM_DIFFERENT_IMAGE_BASE_OK accepted */
        nv = NULL; nvs = 0;
        CHECK(pNtMapViewOfSection(ns, self, &nv, 0, 0, NULL, &nvs, 2, 0x00800000 /* MEM_DIFFERENT_IMAGE_BASE_OK */, PAGE_READONLY) == 0 && nv);
        CHECK(pNtUnmapViewOfSection(self, nv) == 0);
        CloseHandle(ns);
        /* SEC_NO_CHANGE on NtCreateSection locks views mapped with alloc_type = 0 too */
        ns = NULL;
        CHECK(pNtCreateSection(&ns, SECTION_ALL_ACCESS, NULL, &nsz, PAGE_READWRITE, SEC_COMMIT | 0x00400000, NULL) == 0 && ns);
        nv = NULL; nvs = 0;
        CHECK(pNtMapViewOfSection(ns, self, &nv, 0, 0, NULL, &nvs, 2, 0, PAGE_READONLY) == 0 && nv);
        CHECK(!VirtualProtect(nv, 0x1000, PAGE_READWRITE, &oldp) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pNtUnmapViewOfSection(self, nv) == 0);
        CloseHandle(ns);
    }
    CHECK(pNtCreateSection(&s, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_COMMIT, f) == 0);
    v = NULL; vs = 0;
    CHECK(pNtMapViewOfSection(s, self, &v, 0, 0, NULL, &vs, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC000004E);   /* read-only section */
    CHECK(pNtMapViewOfSection(s, self, &v, 0, 0, NULL, &vs, 1, 0, PAGE_READONLY) == 0 && vs == 0x1000 && !memcmp(v, "file data", 9));
    void *v4 = pMapViewOfFile3(s, self, NULL, 0, 0, 0, PAGE_READONLY, NULL, 0);
    CHECK(v4 && !memcmp(v4, "file data", 9));
    /* NtAreMappedFilesTheSame as Windows answers it (kernel32 virtual.c tests): a data view matches only
     * itself. bug: two views of one section (same file) matched */
    const NTSTATUS NOT_SAME = (NTSTATUS)0xC00000D4, CONFLICT = (NTSTATUS)0xC0000018, BAD_ADDR = (NTSTATUS)0xC0000141;
    CHECK(pNtAreMappedFilesTheSame(v, v4) == NOT_SAME);
    CHECK(pNtAreMappedFilesTheSame(v, (char *)v + 30) == 0);
    CHECK(pNtAreMappedFilesTheSame(v4, v4) == 0);
    HANDLE s5 = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);   /* another section of the same file */
    void *v5 = s5 ? MapViewOfFile(s5, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(v5 && pNtAreMappedFilesTheSame(v, v5) == NOT_SAME && pNtAreMappedFilesTheSame(v5, v) == NOT_SAME);
    if (v5) UnmapViewOfFile(v5);
    if (s5) CloseHandle(s5);
    CHECK(pNtAreMappedFilesTheSame(v, NULL) == BAD_ADDR);
    CHECK(pNtAreMappedFilesTheSame(NULL, NULL) == BAD_ADDR);
    CHECK(pNtAreMappedFilesTheSame(NULL, v) == BAD_ADDR);
    void *hb = HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK(pNtAreMappedFilesTheSame(v, hb) == CONFLICT);
    void *pv = VirtualAlloc(NULL, 0x10000, MEM_COMMIT, PAGE_READWRITE), *rv = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(pNtAreMappedFilesTheSame(v, pv) == CONFLICT && pNtAreMappedFilesTheSame(pv, v) == CONFLICT);
    CHECK(pNtAreMappedFilesTheSame(v, rv) == CONFLICT);   /* reserved private memory is an allocation too */
    CHECK(pNtAreMappedFilesTheSame(pv, pv) == CONFLICT);
    /* NtFlushVirtualMemory: private memory is not a mapped view (STATUS_NOT_MAPPED_VIEW = 0xC0000019 on Win11 26100, #7078);
     * size 0 flushes to the end of the view. */
    SIZE_T fs = 0; void *fb = (char *)v + 0x10; IOSB io;
    CHECK(pNtFlushVirtualMemory(self, &fb, &fs, &io) == 0 && fb == v && fs == 0x1000);
    fb = pv; fs = 0x1000;
    CHECK(pNtFlushVirtualMemory(self, &fb, &fs, &io) == (NTSTATUS)0xC0000019 && fb == pv);
    SetLastError(0);
    CHECK(!FlushViewOfFile(pv, 0x1000) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(FlushViewOfFile(v, 0) && FlushViewOfFile((char *)v + 0x100, 0x10));
    VirtualFree(pv, 0, MEM_RELEASE); VirtualFree(rv, 0, MEM_RELEASE);
    fb = pv; fs = 0x1000;
    CHECK(pNtFlushVirtualMemory(self, &fb, &fs, &io) == (NTSTATUS)0xC0000019);   /* STATUS_NOT_MAPPED_VIEW: nothing there */
    SetLastError(0);
    CHECK(!FlushViewOfFile(pv, 0x1000) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(pNtAreMappedFilesTheSame(v, pv) == BAD_ADDR);   /* released */
    UnmapViewOfFile(v4); pNtUnmapViewOfSection(self, v);

    /* images: one image matches itself and data views of its file; a data view never matches an image.
     * bug: an image and a data view of its own file did not match */
    char *exe = (char *)GetModuleHandleA(NULL); void *k32 = GetModuleHandleA("kernel32.dll");
    CHECK(pNtAreMappedFilesTheSame(exe, exe + 0x1000) == 0);
    CHECK(pNtAreMappedFilesTheSame(exe, k32) == NOT_SAME && pNtAreMappedFilesTheSame(k32, exe) == NOT_SAME);
    CHECK(pNtAreMappedFilesTheSame(exe, NULL) == BAD_ADDR && pNtAreMappedFilesTheSame(NULL, exe) == BAD_ADDR);
    CHECK(pNtAreMappedFilesTheSame(exe, hb) == CONFLICT && pNtAreMappedFilesTheSame(hb, k32) == CONFLICT);
    CHECK(pNtAreMappedFilesTheSame(k32, (char *)k32 + 0x100) == 0);   /* a builtin DLL is one image too */
    HeapFree(GetProcessHeap(), 0, hb);
    WCHAR exe_path[MAX_PATH]; GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    HANDLE ef = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE es = ef != INVALID_HANDLE_VALUE ? CreateFileMappingW(ef, NULL, PAGE_READONLY, 0, 0, NULL) : NULL;
    void *exv = es ? MapViewOfFile(es, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(exv && !memcmp(exv, "MZ", 2));
    if (exv) {
        CHECK(pNtAreMappedFilesTheSame(exe, exv) == 0);
        CHECK(pNtAreMappedFilesTheSame(exe + 0x1000, (char *)exv + 0x200) == 0);
        CHECK(pNtAreMappedFilesTheSame(exv, exe) == NOT_SAME);
        CHECK(pNtAreMappedFilesTheSame(k32, exv) == NOT_SAME);
        UnmapViewOfFile(exv);
    }
    if (es) CloseHandle(es);
    if (ef != INVALID_HANDLE_VALUE) CloseHandle(ef);
    CloseHandle(s);
    CHECK(pMapViewOfFileExNuma(NULL, FILE_MAP_READ, 0, 0, 0, NULL, 5) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    /* Win11 26100 desktop (non-AppContainer) allows PAGE_EXECUTE_READWRITE in CreateFileMappingFromApp. */
    s = pCreateFileMappingFromApp(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0x1000, NULL);
    CHECK(s != NULL);
    if (s) CloseHandle(s);
    s = pCreateFileMappingFromApp(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0x1000, NULL);
    CHECK(s != NULL);
    /* MapViewOfFile3 / NtMapViewOfSectionEx take no alignment requirement, any value is invalid (Windows, ntdll
     * virtual.c tests). bug: a valid 1 MiB alignment was honoured */
    AREQ req = { NULL, NULL, 0x100000 }; EXTP ep; ep.Type = 1; ep.Pointer = &req;
    SetLastError(0);
    CHECK(pMapViewOfFile3(s, self, NULL, 0, 0, 0, PAGE_READWRITE, &ep, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    for (req.Alignment = 0x10000; req.Alignment; req.Alignment <<= 1) {
        void *mb = NULL; SIZE_T msz = 0x1000;
        CHECK(pNtMapViewOfSectionEx(s, self, &mb, NULL, &msz, 0, PAGE_READWRITE, &ep, 1) == ST_INVALID_PARAMETER && !mb);
    }
    req.Alignment = 0x3000;
    CHECK(pMapViewOfFile3(s, self, NULL, 0, 0, 0, PAGE_READWRITE, &ep, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    req.Alignment = 0; req.Lowest = (void *)0x20000000; req.Highest = (void *)0x2FFFFFFF;   /* a range alone is fine */
    v = pMapViewOfFile3(s, self, NULL, 0, 0, 0, PAGE_READWRITE, &ep, 1);
    CHECK(v >= (void *)0x20000000 && (ULONG_PTR)v + 0xFFF <= 0x2FFFFFFF);
    if (v) UnmapViewOfFile(v);
    CloseHandle(s); CloseHandle(f);

    /* VirtualAlloc2 placeholders. Bug: MEM_RESERVE_PLACEHOLDER was passed through as an ordinary reservation,
     * which could then neither be split (VirtualFree MEM_PRESERVE_PLACEHOLDER) nor replaced. The invalid
     * combinations fail as on Windows; the valid one must give a working placeholder or fail cleanly. */
    {
        void *ph;
        SetLastError(0xdeadbeef); ph = pVirtualAlloc2(NULL, NULL, 0x20000, MEM_RESERVE | 0x40000 /* MEM_RESERVE_PLACEHOLDER */, PAGE_READWRITE, NULL, 0);
        CHECK(!ph && GetLastError() == ERROR_INVALID_PARAMETER);                              /* a placeholder is PAGE_NOACCESS */
        SetLastError(0xdeadbeef); ph = pVirtualAlloc2(NULL, NULL, 0x20000, MEM_RESERVE | MEM_COMMIT | 0x40000, PAGE_NOACCESS, NULL, 0);
        CHECK(!ph && GetLastError() == ERROR_INVALID_PARAMETER);                              /* and never committed */
        SetLastError(0xdeadbeef); ph = pVirtualAlloc2(NULL, NULL, 0x20000, 0x40000, PAGE_NOACCESS, NULL, 0);
        CHECK(!ph && GetLastError() == ERROR_INVALID_PARAMETER);                              /* needs MEM_RESERVE */
        SetLastError(0xdeadbeef); ph = pVirtualAlloc2(NULL, NULL, 0x20000, MEM_RESERVE | MEM_COMMIT | 0x4000 /* MEM_REPLACE_PLACEHOLDER */, PAGE_READWRITE, NULL, 0);
        CHECK(!ph && GetLastError() == ERROR_INVALID_PARAMETER);                              /* replacing needs the placeholder's address */
        SetLastError(0xdeadbeef); ph = pVirtualAlloc2(NULL, NULL, 0x20000, MEM_RESERVE | 0x40000, PAGE_NOACCESS, NULL, 0);
        if (ph) {   /* then it is a real placeholder: split in two, replace the first half */
            CHECK(VirtualFree(ph, 0x10000, MEM_RELEASE | 2 /* MEM_PRESERVE_PLACEHOLDER */));
            void *r = pVirtualAlloc2(NULL, ph, 0x10000, MEM_RESERVE | MEM_COMMIT | 0x4000, PAGE_READWRITE, NULL, 0);
            CHECK(r == ph);
            if (r == ph) *(char *)r = 1;
            VirtualFree(ph, 0, MEM_RELEASE); VirtualFree((char *)ph + 0x10000, 0, MEM_RELEASE);
        } else CHECK(GetLastError() != 0xdeadbeef && GetLastError() != 0);
    }
    /* section views into placeholders (MapViewOfFile3 MEM_REPLACE_PLACEHOLDER), the VirtualAlloc2 documentation's
     * ring buffer: one section mapped twice into adjacent placeholders. Bug: STATUS_NOT_SUPPORTED, and
     * UnmapViewOfFile2(MEM_PRESERVE_PLACEHOLDER) ERROR_NOT_SUPPORTED */
    {
        BOOL (WINAPI *pUnmapViewOfFile2)(HANDLE, void *, ULONG) = (void *)GetProcAddress(kb, "UnmapViewOfFile2");
        HANDLE rs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
        BYTE *ph = pVirtualAlloc2(NULL, NULL, 0x20000, MEM_RESERVE | 0x40000, PAGE_NOACCESS, NULL, 0), *hi = ph + 0x10000;
        MEMORY_BASIC_INFORMATION mi;
        CHECK(rs && ph && pUnmapViewOfFile2);
        if (rs && ph && pUnmapViewOfFile2) {
            SetLastError(0xdeadbeef);   /* splitting past the end: ERROR_INVALID_PARAMETER (was ERROR_INVALID_ADDRESS) */
            CHECK(!VirtualFree(ph, 0x30000, MEM_RELEASE | 2) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(VirtualFree(ph, 0x10000, MEM_RELEASE | 2));
            SetLastError(0xdeadbeef);
            CHECK(!pMapViewOfFile3(rs, self, NULL, 0, 0x10000, 0x4000, PAGE_READWRITE, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);   /* the view must fill the placeholder */
            CHECK(!pMapViewOfFile3(rs, self, ph, 0, 0x1000, 0x4000, PAGE_READWRITE, NULL, 0) && GetLastError() == ERROR_INVALID_ADDRESS);
            SetLastError(0xdeadbeef);   /* and replace it explicitly */
            CHECK(!pMapViewOfFile3(rs, self, ph, 0, 0x10000, 0, PAGE_READWRITE, NULL, 0) && GetLastError() == ERROR_INVALID_ADDRESS);
            CHECK(pMapViewOfFile3(rs, self, ph, 0, 0x10000, 0x4000, PAGE_READWRITE, NULL, 0) == ph);
            CHECK(pMapViewOfFile3(rs, NULL, hi, 0, 0x10000, 0x4000, PAGE_READWRITE, NULL, 0) == hi);   /* NULL: this process */
            CHECK(VirtualQuery(ph, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.Type == MEM_MAPPED && mi.Protect == PAGE_READWRITE
                  && mi.AllocationBase == ph && mi.RegionSize == 0x10000);
            ph[16] = 0x77; hi[17] = 0x78;
            CHECK(hi[16] == 0x77 && ph[17] == 0x78);   /* the mirror */
            SetLastError(0xdeadbeef);
            CHECK(!VirtualFree(ph, 0x10000, MEM_RELEASE | 2) && GetLastError() == ERROR_INVALID_PARAMETER);   /* a view is no allocation */
            CHECK(pUnmapViewOfFile2(self, ph, 2));
            CHECK(VirtualQuery(ph, &mi, sizeof mi) && mi.State == MEM_RESERVE && mi.Type == MEM_PRIVATE && mi.AllocationProtect == PAGE_NOACCESS
                  && mi.AllocationBase == ph && mi.RegionSize == 0x10000);
            SetLastError(0xdeadbeef);
            CHECK(!pUnmapViewOfFile2(self, ph, 2) && GetLastError() == ERROR_INVALID_ADDRESS);   /* a placeholder, no view */
            CHECK(hi[16] == 0x77);   /* the other view stays */
            CHECK(pMapViewOfFile3(rs, self, ph, 0, 0x10000, 0x4000, PAGE_READWRITE, NULL, 0) == ph && ph[17] == 0x78);   /* again */
            CHECK(pNtUnmapViewOfSectionEx(self, ph + 0x100, 2) == 0);   /* any address in the view */
            CHECK(pUnmapViewOfFile2(self, hi, 0));   /* a plain unmap frees the placeholder's range */
            CHECK(VirtualQuery(hi, &mi, sizeof mi) && mi.State == MEM_FREE);
            CHECK(VirtualFree(ph, 0, MEM_RELEASE));
            BYTE *v = MapViewOfFile(rs, FILE_MAP_WRITE, 0, 0, 0);
            SetLastError(0xdeadbeef);   /* an ordinary view has no placeholder to keep */
            CHECK(v && !pUnmapViewOfFile2(self, v, 2) && GetLastError() == ERROR_INVALID_ADDRESS && v[16] == 0x77);
            if (v) UnmapViewOfFile(v);
        }
        if (rs) CloseHandle(rs);
    }
    /* NtAllocateVirtualMemoryEx / VirtualAlloc2: range and alignment */
    void *a = NULL; SIZE_T as = 0x5000;
    CHECK(pNtAllocateVirtualMemoryEx(self, &a, &as, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0) == 0 && a && as == 0x5000);
    VirtualFree(a, 0, MEM_RELEASE);
    req.Lowest = (void *)0x200000000ull; req.Highest = (void *)0x3FFFFFFFFull; req.Alignment = 0x200000;
    if (sizeof(void *) == 4) { req.Lowest = (void *)0x20000000; req.Highest = (void *)0x3FFFFFFF; }
    a = pVirtualAlloc2(NULL, NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1);
    CHECK(a && !((ULONG_PTR)a & 0x1FFFFF) && a >= req.Lowest && (char *)a + 0x10000 - 1 <= (char *)req.Highest);
    if (a) { *(int *)a = 5; VirtualFree(a, 0, MEM_RELEASE); }
    req.Highest = (void *)0x12345; a = (void *)1;
    CHECK(pVirtualAlloc2(NULL, NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &ep, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);   /* Highest must end a page */
    ep.Type = 77;
    CHECK(pVirtualAlloc2(NULL, NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &ep, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    {   /* address requirements as Windows checks them (ntdll virtual.c tests) */
        SYSTEM_INFO si; GetSystemInfo(&si);
        AREQ r = { NULL, NULL, 0 }; EXTP e2[2]; e2[0].Type = 1; e2[0].Pointer = &r; e2[1] = e2[0];
        void *b; SIZE_T bs;
#define ALLOC_EX(t, n) (b = NULL, bs = 0x10000, pNtAllocateVirtualMemoryEx(self, &b, &bs, t, PAGE_READWRITE, e2, n))
        /* bug: MemExtendedParameterInvalidType was accepted; a type twice was accepted */
        e2[0].Type = 0; CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER); e2[0].Type = 1;
        CHECK(ALLOC_EX(MEM_RESERVE, 2) == ST_INVALID_PARAMETER);
        /* bug: HighestEndingAddress had to end a 64 KiB unit; the end of a page is enough */
        r.Highest = (void *)(0x20001000 - 1); bs = 0x40000;
        b = NULL; bs = 0x40000;
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE, PAGE_READWRITE, e2, 1) == 0 && b && !((ULONG_PTR)b & 0xFFFF) && (ULONG_PTR)b + bs <= 0x20001000);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
        r.Highest = (void *)(0x20001000 - 2); CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);
        r.Highest = (void *)(0x20000800 - 1); CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);
        /* bug: limits beyond user space were accepted (and could place memory above it on 32-bit) */
        r.Highest = (char *)si.lpMaximumApplicationAddress + 0x1000; CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);
        r.Highest = si.lpMaximumApplicationAddress;
        CHECK(ALLOC_EX(MEM_RESERVE, 1) == 0 && b && (ULONG_PTR)b + bs - 1 <= (ULONG_PTR)si.lpMaximumApplicationAddress);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
        r.Highest = NULL; r.Lowest = (char *)si.lpMaximumApplicationAddress + 1; CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);
        r.Lowest = (void *)0x30000000; r.Highest = (void *)0x2FFFFFFF; CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);   /* Lowest above Highest */
        r.Lowest = (void *)0x20000000; r.Highest = (void *)0x1FFFFFFF; CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);   /* Highest not above Lowest */
        r.Lowest = (void *)0x20001000; r.Highest = NULL; CHECK(ALLOC_EX(MEM_RESERVE, 1) == ST_INVALID_PARAMETER);    /* Lowest: 64 KiB units */
        r.Lowest = (void *)0x20000000; r.Highest = (void *)0x2FFFFFFF;
        CHECK(ALLOC_EX(MEM_RESERVE, 1) == 0 && b >= (void *)0x20000000 && (ULONG_PTR)b + bs - 1 <= 0x2FFFFFFF);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
        /* bug: MEM_COMMIT without MEM_RESERVE ignored the requirements (it reserves too) */
        r.Alignment = 0x400000;
        CHECK(ALLOC_EX(MEM_COMMIT, 1) == 0 && b >= (void *)0x20000000 && (ULONG_PTR)b + bs - 1 <= 0x2FFFFFFF && !((ULONG_PTR)b & 0x3FFFFF));
        if (b) { MEMORY_BASIC_INFORMATION mi; CHECK(VirtualQuery(b, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.AllocationBase == b); *(int *)b = 1; VirtualFree(b, 0, MEM_RELEASE); }
        /* requirements on an existing allocation (a base) are invalid; so is an alignment that leaves no room */
        b = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE); bs = 0x1000;
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_COMMIT, PAGE_READWRITE, e2, 1) == ST_INVALID_PARAMETER);
        VirtualFree(b, 0, MEM_RELEASE);
        r.Lowest = NULL; r.Highest = (void *)(0x20001000 - 1); r.Alignment = 0x20000000;
        b = NULL; bs = 0x2000; CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE, PAGE_READWRITE, e2, 1) == (NTSTATUS)0xC0000017);   /* STATUS_NO_MEMORY */
        /* bug: an invalid protection with requirements was retried and reported as STATUS_NO_MEMORY */
        r.Highest = NULL; r.Alignment = 0;
        b = NULL; bs = 0x1000;
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE | MEM_COMMIT, PAGE_WRITECOPY, e2, 1) == (NTSTATUS)0xC0000045);   /* STATUS_INVALID_PAGE_PROTECTION */
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE | MEM_COMMIT, 0, NULL, 0) == (NTSTATUS)0xC0000045);
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS | PAGE_GUARD, NULL, 0) == (NTSTATUS)0xC0000045);
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_NOCACHE | PAGE_WRITECOMBINE, NULL, 0) == (NTSTATUS)0xC0000045);
        CHECK(pNtAllocateVirtualMemoryEx(self, &b, &bs, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD, NULL, 0) == 0 && b);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
        /* MapViewOfFile3 places views by the same rules; a view above Highest never happens */
        HANDLE ms = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
        r.Lowest = (void *)0x20000000; r.Highest = (void *)0x2FFFFFFF; r.Alignment = 0;
        void *mv = pMapViewOfFile3(ms, self, NULL, 0, 0, 0, PAGE_READWRITE, e2, 1);
        CHECK(mv >= (void *)0x20000000 && (ULONG_PTR)mv + 0x20000 - 1 <= 0x2FFFFFFF);
        if (mv) UnmapViewOfFile(mv);
        r.Highest = (char *)si.lpMaximumApplicationAddress + 0x1000;
        CHECK(pMapViewOfFile3(ms, self, NULL, 0, 0, 0, PAGE_READWRITE, e2, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        CloseHandle(ms);
#undef ALLOC_EX
    }
    a = NULL; as = 0x1000;
    CHECK(pNtAllocateVirtualMemoryEx(self, &a, &as, 0, PAGE_READWRITE, NULL, 0) == ST_INVALID_PARAMETER);
    CHECK(pNtAllocateVirtualMemoryEx(self, NULL, &as, MEM_COMMIT, PAGE_READWRITE, NULL, 0) == (NTSTATUS)0xC0000005);

    /* VirtualLock / VirtualUnlock: committed pages, mlock; unlocking unlocked pages fails */
    a = VirtualAlloc(NULL, 0x3000, MEM_RESERVE, PAGE_READWRITE);
    VirtualAlloc(a, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    CHECK(VirtualLock(a, 0x1000));
    CHECK(VirtualUnlock(a, 0x1000));
    CHECK(!VirtualUnlock(a, 0x1000) && GetLastError() == 158 /* ERROR_NOT_LOCKED */);
    SetLastError(0);
    CHECK(!VirtualLock((char *)a + 0x1000, 0x1000) && GetLastError() == ERROR_NOACCESS);   /* reserved only */
    void *lb = a; SIZE_T ls = 0x10;
    CHECK(pNtLockVirtualMemory(self, &lb, &ls, 1) == 0 && lb == a && ls == 0x1000);
    CHECK(pNtUnlockVirtualMemory(self, &lb, &ls, 1) == 0);
    CHECK(pNtLockVirtualMemory(self, &lb, &ls, 2) == (NTSTATUS)0xC0000061);               /* MAP_SYSTEM: STATUS_PRIVILEGE_NOT_HELD */
    CHECK(pNtLockVirtualMemory(self, &lb, &ls, 4) == ST_INVALID_PARAMETER);
    VirtualFree(a, 0, MEM_RELEASE);
    (void)st;
}

static void test_sync_objects(void)
{
    NTF(NTSTATUS, NtCreateEvent, HANDLE *, ACCESS_MASK, OA *, int, BOOLEAN);
    NTF(NTSTATUS, NtOpenEvent, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtSetEvent, HANDLE, LONG *);
    NTF(NTSTATUS, NtResetEvent, HANDLE, LONG *);
    NTF(NTSTATUS, NtClearEvent, HANDLE);
    NTF(NTSTATUS, NtPulseEvent, HANDLE, LONG *);
    NTF(NTSTATUS, NtSetEventBoostPriority, HANDLE);
    NTF(NTSTATUS, NtQueryEvent, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtCreateMutant, HANDLE *, ACCESS_MASK, OA *, BOOLEAN);
    NTF(NTSTATUS, NtOpenMutant, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtReleaseMutant, HANDLE, LONG *);
    NTF(NTSTATUS, NtQueryMutant, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtCreateSemaphore, HANDLE *, ACCESS_MASK, OA *, LONG, LONG);
    NTF(NTSTATUS, NtOpenSemaphore, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtReleaseSemaphore, HANDLE, LONG, LONG *);
    NTF(NTSTATUS, NtQuerySemaphore, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtCreateTimer, HANDLE *, ACCESS_MASK, OA *, int);
    NTF(NTSTATUS, NtOpenTimer, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtSetTimer, HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    NTF(NTSTATUS, NtCancelTimer, HANDLE, BOOLEAN *);
    NTF(NTSTATUS, NtQueryTimer, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtSignalAndWaitForSingleObject, HANDLE, HANDLE, BOOLEAN, LARGE_INTEGER *);
    NTF(NTSTATUS, NtCreateKeyedEvent, HANDLE *, ACCESS_MASK, OA *, ULONG);
    NTF(NTSTATUS, NtOpenKeyedEvent, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtWaitForKeyedEvent, HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
    NTF(NTSTATUS, NtReleaseKeyedEvent, HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
    NTF(NTSTATUS, NtAlertThreadByThreadId, HANDLE);
    NTF(NTSTATUS, NtWaitForAlertByThreadId, void *, LARGE_INTEGER *);
    NTF(NTSTATUS, NtOpenDirectoryObject, HANDLE *, ACCESS_MASK, OA *);
    typedef NTSTATUS (WINAPI *bgnod_t)(HANDLE *); bgnod_t pBaseGetNamedObjectDirectory = (bgnod_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "BaseGetNamedObjectDirectory");
    typedef HANDLE (WINAPI *owt_t)(DWORD, BOOL, const WCHAR *); owt_t pOpenWaitableTimerW = (owt_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "OpenWaitableTimerW");
    CHECK(pBaseGetNamedObjectDirectory && pOpenWaitableTimerW);
    if (!(pBaseGetNamedObjectDirectory && pOpenWaitableTimerW)) return;

    USTR name; OA oa = { sizeof oa, NULL, &name, 0 }; HANDLE h = NULL, h2 = NULL; LONG prev = 77; NTSTATUS st;
    struct { int type; LONG state; } ei;
    /* ---- events ---- */
    us(&name, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_event");
    CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 2, FALSE) == ST_INVALID_PARAMETER);       /* no such EVENT_TYPE */
    CHECK(pNtCreateEvent(NULL, EVENT_ALL_ACCESS, &oa, 0, FALSE) == (NTSTATUS)0xC0000005);
    SetLastError(0xdead);
    CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 1 /* SynchronizationEvent */, FALSE) == 0 && h);
    CHECK(GetLastError() == 0xdead);                                                            /* the last error stays */
    CHECK(pNtCreateEvent(&h2, EVENT_ALL_ACCESS, &oa, 1, FALSE) == ST_NAME_COLLISION);           /* exists, no OBJ_OPENIF */
    oa.Attributes = 0x80;   /* OBJ_OPENIF */
    CHECK(pNtCreateEvent(&h2, EVENT_ALL_ACCESS, &oa, 1, FALSE) == ST_OBJECT_NAME_EXISTS && h2 && h2 != h);
    CloseHandle(h2); h2 = NULL; oa.Attributes = 0;
    CHECK(pNtOpenEvent(&h2, EVENT_ALL_ACCESS, &oa) == 0 && h2);
    HANDLE k32 = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_nt_event");                          /* the same object for kernel32 */
    CHECK(k32 != NULL); CloseHandle(k32);
    memset(&ei, 0xcc, sizeof ei);
    CHECK(pNtQueryEvent(h, 0, &ei, sizeof ei, NULL) == 0 && ei.type == 1 && ei.state == 0);
    CHECK(pNtSetEvent(h2, &prev) == 0 && prev == 0);
    CHECK(pNtQueryEvent(h, 0, &ei, sizeof ei, NULL) == 0 && ei.state == 1);
    CHECK(pNtSetEvent(h, &prev) == 0 && prev == 1);
    CHECK(pNtResetEvent(h, &prev) == 0 && prev == 1);
    CHECK(pNtResetEvent(h, &prev) == 0 && prev == 0);
    CHECK(pNtPulseEvent(h, &prev) == 0 && prev == 0 && WaitForSingleObject(h, 0) == WAIT_TIMEOUT);   /* nobody waited: stays reset */
    CHECK(pNtSetEvent(h, NULL) == 0 && pNtPulseEvent(h, &prev) == 0 && prev == 1);
    CHECK(pNtSetEventBoostPriority(h) == 0 && WaitForSingleObject(h, 0) == WAIT_OBJECT_0);       /* auto-reset: the wait consumed it */
    CHECK(pNtSetEvent(h, NULL) == 0 && pNtClearEvent(h) == 0 && WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
    ULONG ret = 0;
    CHECK(pNtQueryEvent(h, 0, &ei, 4, &ret) == ST_INFO_LENGTH_MISMATCH);
    CHECK(pNtQueryEvent(h, 1, &ei, sizeof ei, &ret) == ST_INVALID_INFO_CLASS);
    CHECK(pNtQueryEvent((HANDLE)0xdead0, 0, &ei, sizeof ei, &ret) == ST_INVALID_HANDLE);
    CHECK(pNtSetEvent((HANDLE)0xdead0, NULL) == ST_INVALID_HANDLE);
    CloseHandle(h2); CloseHandle(h);
    CHECK(pNtOpenEvent(&h, EVENT_ALL_ACCESS, &oa) == ST_NAME_NOT_FOUND);                         /* gone with its last handle */
    CHECK(pNtOpenEvent(&h, EVENT_ALL_ACCESS, NULL) == ST_INVALID_PARAMETER);
    us(&name, L"tt_nt_event"); CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE) == ST_PATH_SYNTAX_BAD);   /* not absolute */
    us(&name, L"\\Foo\\tt_nt_event"); CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE) == ST_PATH_NOT_FOUND);
    us(&name, L"\\BaseNamedObjects\\a\\b"); CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE) == ST_PATH_NOT_FOUND);
    /* unnamed (no attributes, or an empty name) */
    CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, NULL, 0, TRUE) == 0 && WaitForSingleObject(h, 0) == WAIT_OBJECT_0 && WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
    CHECK(pNtQueryEvent(h, 0, &ei, sizeof ei, &ret) == 0 && ei.type == 0 && ei.state == 1 && ret == 8);
    CloseHandle(h);
    /* sessions and directory handles name the same objects */
    us(&name, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_ev2");
    CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE) == 0);
    HANDLE dir = NULL;
    CHECK(pBaseGetNamedObjectDirectory(&dir) == 0 && dir);
    OA rel = { sizeof rel, dir, &name, 0 }; us(&name, L"tt_nt_ev2");
    CHECK(pNtOpenEvent(&h2, EVENT_ALL_ACCESS, &rel) == 0);
    CHECK(pNtSetEvent(h2, NULL) == 0 && WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
    CloseHandle(h2);
    us(&name, L"\\tt_nt_ev2"); CHECK(pNtOpenEvent(&h2, EVENT_ALL_ACCESS, &rel) == ST_PATH_SYNTAX_BAD);   /* absolute under a root */
    rel.RootDirectory = h; us(&name, L"tt_nt_ev2"); CHECK(pNtOpenEvent(&h2, EVENT_ALL_ACCESS, &rel) == ST_TYPE_MISMATCH);   /* not a directory */
    us(&name, L"\\BaseNamedObjects"); HANDLE d2;
    CHECK(pNtOpenDirectoryObject(&d2, 0xF000F, &oa) == 0); CloseHandle(d2);
    us(&name, L"\\NoSuchDirectory"); CHECK(pNtOpenDirectoryObject(&d2, 0xF000F, &oa) == ST_NAME_NOT_FOUND);
    CloseHandle(h);
    /* \BaseNamedObjects is kernel32's Global\, \Sessions\1\BaseNamedObjects its session namespace; directory handles
     * remember which they are; NtQueryObject names the real directory; path components are case-sensitive without
     * OBJ_CASE_INSENSITIVE; \Sessions\2 does not exist (review 265 H1, L2, M1; Wine ntdll/tests/om.c) */
    {
        NTSTATUS (WINAPI *pQuery)(HANDLE, int, void *, ULONG, ULONG *) = ntfn("NtQueryObject");
        struct { USTR u; WCHAR text[128]; } ni; ULONG got;
        HANDLE g = NULL, g2 = NULL, k = NULL, sdir = NULL;
        us(&name, L"\\BaseNamedObjects\\tt_nt_glob");
        CHECK(pNtCreateEvent(&g, EVENT_ALL_ACCESS, &oa, 0, FALSE) == 0 && g);
        k = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Global\\tt_nt_glob");
        CHECK(k != NULL); if (k) CloseHandle(k);
        SetLastError(0xdeadbeef); CHECK(!OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_nt_glob") && GetLastError() == ERROR_FILE_NOT_FOUND);
        us(&name, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_glob");
        CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == ST_NAME_NOT_FOUND);
        us(&name, L"\\Sessions\\1\\BaseNamedObjects\\Global\\tt_nt_glob");   /* the session directory's Global link */
        CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == 0 && g2); if (g2) CloseHandle(g2);
        memset(&ni, 0, sizeof ni);
        CHECK(pQuery(g, 1, &ni, sizeof ni, &got) == 0 && ni.u.Length == wcslen(L"\\BaseNamedObjects\\tt_nt_glob") * 2 &&
              !memcmp(ni.u.Buffer, L"\\BaseNamedObjects\\tt_nt_glob", ni.u.Length));
        us(&name, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_sess");
        CHECK(pNtCreateEvent(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE) == 0);
        memset(&ni, 0, sizeof ni);
        CHECK(pQuery(h, 1, &ni, sizeof ni, &got) == 0 && ni.u.Length == wcslen(L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_sess") * 2 &&
              !memcmp(ni.u.Buffer, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_sess", ni.u.Length));
        us(&name, L"\\BaseNamedObjects\\tt_nt_sess");
        CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == ST_NAME_NOT_FOUND);
        k = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_nt_sess"); CHECK(k != NULL); if (k) CloseHandle(k);
        /* the global directory's handle: relative names are global ones */
        us(&name, L"\\BaseNamedObjects"); CHECK(pNtOpenDirectoryObject(&sdir, 0xF000F, &oa) == 0 && sdir);
        OA grel = { sizeof grel, sdir, &name, 0 };
        us(&name, L"tt_nt_glob"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &grel) == 0 && g2); if (g2) CloseHandle(g2);
        us(&name, L"tt_nt_sess"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &grel) == ST_NAME_NOT_FOUND);
        us(&name, L"Local\\tt_nt_glob"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &grel) == 0 && g2); if (g2) CloseHandle(g2);
        if (sdir) CloseHandle(sdir);
        OA srel = { sizeof srel, dir, &name, 0 };   /* the session's (BaseGetNamedObjectDirectory) */
        us(&name, L"tt_nt_glob"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &srel) == ST_NAME_NOT_FOUND);
        us(&name, L"tt_nt_sess"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &srel) == 0 && g2); if (g2) CloseHandle(g2);
        /* case */
        us(&name, L"\\BASENamedObjects\\tt_nt_glob"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == ST_PATH_NOT_FOUND);
        oa.Attributes = 0x40;   /* OBJ_CASE_INSENSITIVE: the path in any case (Titania: the object's name still exact) */
        CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == 0 && g2); if (g2) CloseHandle(g2);
        oa.Attributes = 0;
        us(&name, L"\\Sessions\\1\\BaseNamedObjects\\global\\tt_nt_glob"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == ST_PATH_NOT_FOUND);
        /* a session that does not exist */
        us(&name, L"\\Sessions\\2\\BaseNamedObjects\\tt_nt_glob"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == ST_PATH_NOT_FOUND);
        CHECK(pNtCreateEvent(&g2, EVENT_ALL_ACCESS, &oa, 0, FALSE) == ST_PATH_NOT_FOUND);
        us(&name, L"\\Sessions\\2\\BaseNamedObjects"); CHECK(pNtOpenDirectoryObject(&sdir, 0xF000F, &oa) == ST_PATH_NOT_FOUND);
        us(&name, L"\\Sessions\\01\\BaseNamedObjects\\tt_nt_sess"); CHECK(pNtOpenEvent(&g2, EVENT_ALL_ACCESS, &oa) == ST_PATH_NOT_FOUND);
        CloseHandle(h); CloseHandle(g);
    }

    /* ---- a NUL inside an object name is a character like any other (Wine ntdll/tests/om.c test_null_in_object_name).
     * Bug: names ended at the first NUL: "name" and "name\0" were one object, "na\0me" was "na". ---- */
    {
        static const WCHAR base[] = L"\\Sessions\\1\\BaseNamedObjects\\tt_nul_name";
        WCHAR mid[64]; memcpy(mid, base, sizeof base); mid[33] = 0;            /* ...\tt_n\0l_name */
        /* a real U+FFFF is a character too. Bug: NUL travelled as a bare U+FFFF inside Titania, so "name\xFFFF" and
         * "name\0" were one object and NtQueryObject returned a NUL for the U+FFFF. */
        static WCHAR ffff[] = L"\\Sessions\\1\\BaseNamedObjects\\tt_nul_name\xFFFF";
        USTR plain, term, inner, real;
        us(&real, ffff);
        us(&plain, base);
        term = plain; term.Length += 2;                                         /* the terminator counted in */
        inner = plain; inner.Buffer = mid;
        OA oplain = { sizeof oplain, NULL, &plain, 0 }, oterm = { sizeof oterm, NULL, &term, 0 }, oinner = { sizeof oinner, NULL, &inner, 0 }, oreal = { sizeof oreal, NULL, &real, 0 };
        NTSTATUS (WINAPI *pQueryObject)(HANDLE, int, void *, ULONG, ULONG *) = ntfn("NtQueryObject");
        for (int kind = 0; kind < 4; kind++) {   /* event, mutant, semaphore, keyed event */
            HANDLE hp = NULL, ht = NULL, hi = NULL, hr = NULL, ho = NULL;
            OA *oas[4] = { &oplain, &oterm, &oinner, &oreal }; HANDLE *hs3[4] = { &hp, &ht, &hi, &hr };
            for (int i = 0; i < 4; i++) {   /* four names, four objects, all alive at once */
                st = kind == 0 ? pNtCreateEvent(hs3[i], EVENT_ALL_ACCESS, oas[i], 0, FALSE) : kind == 1 ? pNtCreateMutant(hs3[i], MUTANT_ALL_ACCESS, oas[i], FALSE)
                   : kind == 2 ? pNtCreateSemaphore(hs3[i], SEMAPHORE_ALL_ACCESS, oas[i], 1, 2) : pNtCreateKeyedEvent(hs3[i], 0xF0003, oas[i], 0);
                CHECK(st == 0 && *hs3[i]);
            }
            for (int i = 0; i < 4; i++) {   /* each name opens its own object */
                st = kind == 0 ? pNtOpenEvent(&ho, EVENT_ALL_ACCESS, oas[i]) : kind == 1 ? pNtOpenMutant(&ho, MUTANT_ALL_ACCESS, oas[i])
                   : kind == 2 ? pNtOpenSemaphore(&ho, SEMAPHORE_ALL_ACCESS, oas[i]) : pNtOpenKeyedEvent(&ho, 0xF0003, oas[i]);
                CHECK(st == 0);
                if (st == 0 && kind == 0) {   /* the same object: a signal through one handle shows in the other, and in no other name's */
                    CHECK(pNtSetEvent(ho, NULL) == 0);
                    for (int k = 0; k < 4; k++) CHECK(WaitForSingleObject(*hs3[k], 0) == (k == i ? WAIT_OBJECT_0 : WAIT_TIMEOUT));
                    CHECK(ResetEvent(ho));
                }
                if (st == 0) {   /* NtQueryObject reports the name with its NULs */
                    struct { USTR u; WCHAR text[128]; } ni; ULONG got = 0;
                    memset(&ni, 0, sizeof ni);
                    CHECK(pQueryObject(ho, 1 /* ObjectNameInformation */, &ni, sizeof ni, &got) == 0);
                    USHORT want = (USHORT)(oas[i]->ObjectName->Length - sizeof L"\\BaseNamedObjects" + 2);   /* from the last component on */
                    CHECK(ni.u.Length >= want && !memcmp((char *)ni.u.Buffer + ni.u.Length - want, (char *)oas[i]->ObjectName->Buffer + oas[i]->ObjectName->Length - want, want));
                    CloseHandle(ho);
                }
            }
            CloseHandle(hr);
            CloseHandle(ht);   /* with "name\0" gone, "name" does not stand in for it */
            st = kind == 0 ? pNtOpenEvent(&ho, EVENT_ALL_ACCESS, &oterm) : kind == 1 ? pNtOpenMutant(&ho, MUTANT_ALL_ACCESS, &oterm)
               : kind == 2 ? pNtOpenSemaphore(&ho, SEMAPHORE_ALL_ACCESS, &oterm) : pNtOpenKeyedEvent(&ho, 0xF0003, &oterm);
            CHECK(st == ST_NAME_NOT_FOUND);
            if (kind == 0) {   /* kernel32 names are C strings: it finds the plain one only */
                HANDLE k32 = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_nul_name");
                CHECK(k32 != NULL && SetEvent(k32) && WaitForSingleObject(hp, 0) == WAIT_OBJECT_0 && WaitForSingleObject(hi, 0) == WAIT_TIMEOUT);
                if (k32) CloseHandle(k32);
                CHECK(!OpenEventW(EVENT_ALL_ACCESS, FALSE, L"tt_n") && GetLastError() == ERROR_FILE_NOT_FOUND);   /* "tt_n\0l_name" is not "tt_n" */
            }
            CloseHandle(hp); CloseHandle(hi);
        }
    }

    /* ---- mutants ---- */
    struct { LONG count; BOOLEAN mine, abandoned; } mi;
    us(&name, L"\\BaseNamedObjects\\tt_nt_mutant");
    CHECK(pNtCreateMutant(&h, MUTANT_ALL_ACCESS, &oa, TRUE) == 0);
    CHECK(pNtQueryMutant(h, 0, &mi, sizeof mi, &ret) == 0 && mi.count == 0 && mi.mine && !mi.abandoned && ret == 8);
    CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
    CHECK(pNtQueryMutant(h, 0, &mi, sizeof mi, NULL) == 0 && mi.count == -1);
    CHECK(pNtReleaseMutant(h, &prev) == 0 && prev == -1);
    CHECK(pNtReleaseMutant(h, &prev) == 0 && prev == 0);
    prev = 77; CHECK(pNtReleaseMutant(h, &prev) == (NTSTATUS)0xC0000046 && prev == 77);   /* STATUS_MUTANT_NOT_OWNED */
    CHECK(pNtQueryMutant(h, 0, &mi, sizeof mi, NULL) == 0 && mi.count == 1 && !mi.mine);
    CHECK(pNtQueryMutant(h, 0, &mi, 0, NULL) == ST_INFO_LENGTH_MISMATCH && pNtQueryMutant(h, 0x42, &mi, sizeof mi, NULL) == ST_INVALID_INFO_CLASS);
    CHECK(pNtOpenMutant(&h2, MUTANT_ALL_ACCESS, &oa) == 0); CloseHandle(h2);
    CHECK(pNtOpenEvent(&h2, EVENT_ALL_ACCESS, &oa) == ST_TYPE_MISMATCH);                       /* a mutant, not an event */
    CHECK(pNtCreateEvent(&h2, EVENT_ALL_ACCESS, &oa, 0, FALSE) == ST_TYPE_MISMATCH);
    CHECK(pNtSetEvent(h, NULL) == ST_TYPE_MISMATCH && pNtQueryEvent(h, 0, &ei, sizeof ei, NULL) == ST_TYPE_MISMATCH);
    CloseHandle(h);

    /* ---- semaphores ---- */
    LONG si[2];
    us(&name, L"\\BaseNamedObjects\\tt_nt_sem");
    CHECK(pNtCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, &oa, 3, 2) == ST_INVALID_PARAMETER);
    CHECK(pNtCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, &oa, 0, 0) == ST_INVALID_PARAMETER);
    CHECK(pNtCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, &oa, -1, 2) == ST_INVALID_PARAMETER);
    CHECK(pNtCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, &oa, 1, 3) == 0);
    CHECK(pNtQuerySemaphore(h, 0, si, sizeof si, &ret) == 0 && si[0] == 1 && si[1] == 3);
    CHECK(pNtReleaseSemaphore(h, 2, &prev) == 0 && prev == 1);
    prev = 77; CHECK(pNtReleaseSemaphore(h, 1, &prev) == (NTSTATUS)0xC0000047 && prev == 77);   /* STATUS_SEMAPHORE_LIMIT_EXCEEDED */
    CHECK(pNtReleaseSemaphore(h, 0, &prev) == ST_INVALID_PARAMETER);
    CHECK(pNtOpenSemaphore(&h2, SEMAPHORE_ALL_ACCESS, &oa) == 0);
    CHECK(WaitForSingleObject(h2, 0) == WAIT_OBJECT_0 && pNtQuerySemaphore(h, 0, si, sizeof si, NULL) == 0 && si[0] == 2);
    CHECK(pNtQuerySemaphore(h, 0, si, 4, NULL) == ST_INFO_LENGTH_MISMATCH);
    CloseHandle(h2); CloseHandle(h);

    /* ---- timers ---- */
    struct { LARGE_INTEGER left; BOOLEAN state; } ti;
    BOOLEAN bprev = 9;
    us(&name, L"\\Sessions\\1\\BaseNamedObjects\\tt_nt_timer");
    CHECK(pNtCreateTimer(&h, TIMER_ALL_ACCESS, &oa, 2) == (NTSTATUS)0xC00000F2);   /* _PARAMETER_4: golden ntdll.NtCreateTimer.bad_type */
    CHECK(pNtCreateTimer(&h, TIMER_ALL_ACCESS, &oa, 0 /* NotificationTimer */) == 0);
    CHECK(pNtQueryTimer(h, 0, &ti, sizeof ti, &ret) == 0 && ti.left.QuadPart < 0 && !ti.state && ret == 16);   /* never set: 0 - interrupt time */
    LARGE_INTEGER due; due.QuadPart = -50 * 10000;   /* 50 ms */
    CHECK(pNtSetTimer(h, &due, NULL, NULL, FALSE, 0, &bprev) == 0 && bprev == FALSE);
    CHECK(pNtQueryTimer(h, 0, &ti, sizeof ti, NULL) == 0 && ti.left.QuadPart > 0 && ti.left.QuadPart <= 50 * 10000 && !ti.state);
    CHECK(pNtOpenTimer(&h2, TIMER_ALL_ACCESS, &oa) == 0);
    HANDLE k32t = pOpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"tt_nt_timer");
    CHECK(k32t != NULL);
    CHECK(WaitForSingleObject(k32t, 2000) == WAIT_OBJECT_0);
    CHECK(pNtQueryTimer(h2, 0, &ti, sizeof ti, NULL) == 0 && ti.state && ti.left.QuadPart < 0);   /* expired: 0 - interrupt time (Win11 26100, q1440.timer.NtCreateTimer_0.fires) */
    CHECK(pNtSetTimer(h, &due, NULL, NULL, FALSE, 0, &bprev) == 0 && bprev == TRUE);   /* set resets it */
    CHECK(pNtCancelTimer(h, &bprev) == 0 && bprev == FALSE);
    CHECK(pNtQueryTimer(h, 0, &ti, sizeof ti, NULL) == 0 && ti.left.QuadPart < 0);   /* cancelled: the same */
    CHECK(pNtSetTimer(h, &due, NULL, NULL, FALSE, -1, NULL) == ST_INVALID_PARAMETER);
    CHECK(pNtSetTimer(h, &due, NULL, NULL, TRUE, 0, NULL) == (NTSTATUS)0x40000025);     /* STATUS_TIMER_RESUME_IGNORED */
    CHECK(pNtQueryTimer(h, 0, &ti, 8, NULL) == ST_INFO_LENGTH_MISMATCH);
    CHECK(pNtSetTimer((HANDLE)0xdead0, &due, NULL, NULL, FALSE, 0, NULL) == ST_INVALID_HANDLE);
    CHECK(pNtCancelTimer(GetCurrentThread(), NULL) == ST_TYPE_MISMATCH);
    /* kernel32 names: the timer's name belongs to a timer */
    SetLastError(0);
    CHECK(CreateEventW(NULL, FALSE, FALSE, L"tt_nt_timer") == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE t2 = CreateWaitableTimerW(NULL, FALSE, L"tt_nt_timer");
    CHECK(t2 && GetLastError() == ERROR_ALREADY_EXISTS); CloseHandle(t2);
    CHECK(pOpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"tt_no_such_timer") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(pOpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, L"tt_nt_evname");
    CHECK(pOpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"tt_nt_evname") == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(CreateWaitableTimerW(NULL, FALSE, L"tt_nt_evname") == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);
    CloseHandle(k32t); CloseHandle(h2); CloseHandle(h);
    CHECK(pOpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"tt_nt_timer") == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* ---- NtSignalAndWaitForSingleObject ---- */
    HANDLE e1 = CreateEventW(NULL, FALSE, FALSE, NULL), e2 = CreateEventW(NULL, TRUE, TRUE, NULL);
    LARGE_INTEGER zero; zero.QuadPart = 0;
    CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, &zero) == 0 && WaitForSingleObject(e1, 0) == WAIT_OBJECT_0);
    ResetEvent(e2);
    CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, &zero) == 0x102 /* STATUS_TIMEOUT */);
    HANDLE m = CreateMutexW(NULL, FALSE, NULL);
    CHECK(pNtSignalAndWaitForSingleObject(m, e2, FALSE, &zero) == (NTSTATUS)0xC0000046);       /* not owned */
    CHECK(pNtSignalAndWaitForSingleObject((HANDLE)0xdead0, e2, FALSE, &zero) == ST_INVALID_HANDLE);
    CloseHandle(m); CloseHandle(e1); CloseHandle(e2);

    /* ---- keyed events ---- */
    LARGE_INTEGER tmo; tmo.QuadPart = -100000;   /* 10 ms */
    us(&name, L"\\BaseNamedObjects\\tt_nt_keyed");
    CHECK(pNtCreateKeyedEvent(&h, 0xF0003, &oa, 1) == (NTSTATUS)0xC00000F2);
    CHECK(pNtCreateKeyedEvent(&h, 0xF0003 /* KEYEDEVENT_ALL_ACCESS */, &oa, 0) == 0);
    CHECK(pNtCreateKeyedEvent(&h2, 0xF0003, &oa, 0) == ST_NAME_COLLISION);
    CHECK(pNtWaitForKeyedEvent(h, (void *)255, FALSE, &tmo) == (NTSTATUS)0xC00000EF);          /* odd key: STATUS_INVALID_PARAMETER_1 */
    CHECK(pNtReleaseKeyedEvent(h, (void *)255, FALSE, &tmo) == (NTSTATUS)0xC00000EF);
    CHECK(pNtWaitForKeyedEvent(h, (void *)254, FALSE, &tmo) == 0x102 && pNtReleaseKeyedEvent(h, (void *)254, FALSE, &tmo) == 0x102);
    CHECK(pNtWaitForKeyedEvent(NULL, (void *)8, FALSE, &tmo) == 0x102);                          /* the process's own keyed event */
    CHECK(pNtWaitForKeyedEvent((HANDLE)0xdead0, (void *)8, FALSE, &tmo) == ST_INVALID_HANDLE);
    pWaitKeyed = pNtWaitForKeyedEvent; pReleaseKeyed = pNtReleaseKeyedEvent;
    CHECK(pNtOpenKeyedEvent(&h2, 0xF0003, &oa) == 0);
    HANDLE th = CreateThread(NULL, 0, keyed_thread, h2, 0, NULL);
    for (ULONG_PTR i = 0; i < 10; i++) {   /* the thread releases what this one waits for, and the other way round */
        st = (i & 1) ? pNtReleaseKeyedEvent(h, (void *)(i * 2), FALSE, NULL) : pNtWaitForKeyedEvent(h, (void *)(i * 2), FALSE, NULL);
        CHECK(st == 0);
    }
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && keyed_progress == 10);
    CloseHandle(th); CloseHandle(h2); CloseHandle(h);
    CHECK(pNtCreateKeyedEvent(&h, 1 /* KEYEDEVENT_WAIT */, &oa, 0) == 0);
    CHECK(pNtWaitForKeyedEvent(h, (void *)8, FALSE, &tmo) == 0x102 && pNtReleaseKeyedEvent(h, (void *)8, FALSE, &tmo) == ST_ACCESS_DENIED);
    CloseHandle(h);
    CHECK(pNtCreateKeyedEvent(&h, GENERIC_WRITE, &oa, 0) == 0);                                   /* GENERIC_WRITE: wake */
    CHECK(pNtWaitForKeyedEvent(h, (void *)8, FALSE, &tmo) == ST_ACCESS_DENIED && pNtReleaseKeyedEvent(h, (void *)8, FALSE, &tmo) == 0x102);
    CHECK(pNtCreateEvent(&h2, EVENT_ALL_ACCESS, &oa, 0, FALSE) == ST_TYPE_MISMATCH);              /* the name is a keyed event's */
    CloseHandle(h);
    /* bug: WaitForSingleObject on a keyed event handle returned WAIT_OBJECT_0 whatever its rights. Waiting
     * needs SYNCHRONIZE, which KEYEDEVENT_ALL_ACCESS and GENERIC_ALL do not include (Windows: ERROR_ACCESS_DENIED);
     * with it the keyed event counts as signaled (Wine ntdll/tests/sync.c test_keyed_events) */
    {
        NTSTATUS (WINAPI *pNtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *) = ntfn("NtWaitForSingleObject");
        NTSTATUS (WINAPI *pNtWaitForMultipleObjects)(ULONG, const HANDLE *, int, BOOLEAN, const LARGE_INTEGER *) = ntfn("NtWaitForMultipleObjects");
        LARGE_INTEGER z; z.QuadPart = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL), hs[2], dup = NULL;
        static const ACCESS_MASK denied[] = { 0xF0003 /* KEYEDEVENT_ALL_ACCESS */, GENERIC_ALL, GENERIC_READ, 1 /* KEYEDEVENT_WAIT */, 0 };
        for (unsigned i = 0; i < sizeof denied / sizeof denied[0]; i++) {
            CHECK(pNtCreateKeyedEvent(&h, denied[i], NULL, 0) == 0);
            SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(h, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0xdeadbeef); CHECK(WaitForSingleObjectEx(h, 100, TRUE) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0xdeadbeef); CHECK(WaitForSingleObject((HANDLE)((ULONG_PTR)h | 3), 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);   /* tag bits: the same handle */
            hs[0] = ev; hs[1] = h;
            SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, hs, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, hs, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);   /* checked before any object is looked at */
            SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(ev, h, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0xdeadbeef);
            CHECK(pNtWaitForSingleObject(h, FALSE, &z) == ST_ACCESS_DENIED && pNtWaitForMultipleObjects(2, hs, 1, FALSE, &z) == ST_ACCESS_DENIED);
            CHECK(pNtSignalAndWaitForSingleObject(ev, h, FALSE, &z) == ST_ACCESS_DENIED);
            CHECK(GetLastError() == 0xdeadbeef);                                                   /* Nt calls leave the last error alone */
            /* the keyed-event rights themselves are unchanged */
            st = pNtWaitForKeyedEvent(h, (void *)8, FALSE, &tmo);
            CHECK(st == (denied[i] == 0 ? ST_ACCESS_DENIED : 0x102));
            CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));   /* a same-access duplicate cannot wait either */
            SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(dup, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
            CloseHandle(dup);
            /* bug: a duplicate made with an explicit access mask lost the restriction and could be waited on */
            dup = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0xF0003, FALSE, 0));
            SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(dup, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pNtWaitForKeyedEvent(dup, (void *)8, FALSE, &tmo) == 0x102);                     /* the mask asked for: wait and wake */
            CloseHandle(dup); dup = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 2 /* KEYEDEVENT_WAKE */, FALSE, 0));
            CHECK(pNtWaitForKeyedEvent(dup, (void *)8, FALSE, &tmo) == ST_ACCESS_DENIED && pNtReleaseKeyedEvent(dup, (void *)8, FALSE, &tmo) == 0x102);
            CloseHandle(dup); dup = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0xF0003 | SYNCHRONIZE, FALSE, 0));
            CHECK(WaitForSingleObject(dup, 0) == WAIT_OBJECT_0);                                   /* with SYNCHRONIZE asked for it waits */
            CloseHandle(dup); CloseHandle(h);
        }
        static const ACCESS_MASK allowed[] = { 0xF0003 | SYNCHRONIZE, SYNCHRONIZE, GENERIC_ALL | SYNCHRONIZE };
        for (unsigned i = 0; i < sizeof allowed / sizeof allowed[0]; i++) {
            CHECK(pNtCreateKeyedEvent(&h, allowed[i], NULL, 0) == 0);
            CHECK(WaitForSingleObject(h, 1000) == WAIT_OBJECT_0 && WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
            hs[0] = h; hs[1] = ev;
            CHECK(WaitForMultipleObjects(2, hs, TRUE, 0) == WAIT_OBJECT_0 && pNtWaitForSingleObject(h, FALSE, &z) == 0);
            st = pNtReleaseKeyedEvent(h, (void *)8, FALSE, &tmo);
            CHECK(st == (allowed[i] == SYNCHRONIZE ? ST_ACCESS_DENIED : 0x102));
            CloseHandle(h);
        }
        /* the other failures of the Nt waits keep their own status and the caller's last error */
        SetLastError(0xdeadbeef);
        CHECK(pNtWaitForSingleObject((HANDLE)0xdead0, FALSE, &z) == ST_INVALID_HANDLE);
        hs[0] = ev; hs[1] = ev;
        CHECK(pNtWaitForMultipleObjects(2, hs, 0 /* WaitAll */, FALSE, &z) == (NTSTATUS)0xC0000030);   /* STATUS_INVALID_PARAMETER_MIX */
        CHECK(pNtWaitForMultipleObjects(0, hs, 1, FALSE, &z) == (NTSTATUS)0xC00000EF);                 /* STATUS_INVALID_PARAMETER_1 */
        CHECK(pNtWaitForMultipleObjects(65, hs, 1, FALSE, &z) == (NTSTATUS)0xC00000EF);
        CHECK(GetLastError() == 0xdeadbeef);
        CloseHandle(ev);
    }
    /* bug: a "forever" timeout (INT64_MIN has no positive counterpart; a far-future time overflowed the
     * nanosecond deadline) timed out at once. It waits for its partner. */
    {
        static const LONGLONG forever[] = { (LONGLONG)0x8000000000000000ull, -0x7FFFFFFFFFFFFFFFll, 0x7FFFFFFFFFFFFFFFll };
        CHECK(pNtCreateKeyedEvent(&h, 0xF0003, NULL, 0) == 0);
        for (unsigned i = 0; i < sizeof forever / sizeof forever[0]; i++) {
            LARGE_INTEGER f; f.QuadPart = forever[i];
            HANDLE rt = CreateThread(NULL, 0, keyed_late_release, h, 0, NULL);
            DWORD t0 = GetTickCount();
            CHECK(pNtWaitForKeyedEvent(h, (void *)0x40, FALSE, &f) == 0 && GetTickCount() - t0 >= 100);
            DWORD code = 1;
            CHECK(WaitForSingleObject(rt, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(rt, &code) && code == 0);
            CloseHandle(rt);
        }
        CloseHandle(h);
    }
    HANDLE plain = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(pNtWaitForKeyedEvent(plain, (void *)8, FALSE, &tmo) == ST_TYPE_MISMATCH);
    CHECK(pNtOpenKeyedEvent(&h2, 0xF0003, &oa) == ST_NAME_NOT_FOUND);
    CloseHandle(plain);

    /* ---- alert by thread id ---- */
    pAlert = pNtAlertThreadByThreadId; pWaitAlert = pNtWaitForAlertByThreadId;
    CHECK(pNtWaitForAlertByThreadId(NULL, &tmo) == 0x102);
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)GetCurrentThreadId()) == 0);
    CHECK(pNtWaitForAlertByThreadId(NULL, &tmo) == 0x101 /* STATUS_ALERTED: the earlier alert */);
    CHECK(pNtWaitForAlertByThreadId(NULL, &tmo) == 0x102);   /* consumed */
    DWORD tid = 0;
    th = CreateThread(NULL, 0, alert_thread, NULL, 0, &tid);
    Sleep(30);
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)tid) == 0);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && alert_result == 0x101);
    CloseHandle(th);
    CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)0x7FFFFFF0) == (NTSTATUS)0xC000000B);    /* STATUS_INVALID_CID */
}


/* ---- named create races: two creators of one name must get one object (bug: the lookup and the
 * creation were separate steps, so racing creators could each make their own object) ---- */
typedef NTSTATUS (WINAPI *ckeyed_t)(HANDLE *, ACCESS_MASK, OA *, ULONG);
static ckeyed_t race_ckeyed;
static HANDLE race_go;
static const WCHAR *race_name;
typedef struct { int kind; HANDLE h; NTSTATUS st; DWORD err; } race_slot;
static DWORD WINAPI race_thread(void *p)
{
    race_slot *r = p;
    WaitForSingleObject(race_go, INFINITE);
    if (r->kind == 0) {   /* NtCreateKeyedEvent with OBJ_OPENIF */
        USTR n; OA oa = { sizeof oa, NULL, &n, 0x80 /* OBJ_OPENIF */, NULL, NULL };
        us(&n, race_name);
        r->st = race_ckeyed(&r->h, 0xF0003, &oa, 0);
    } else {              /* CreateWaitableTimerW */
        r->h = CreateWaitableTimerW(NULL, TRUE, race_name);
        r->err = GetLastError();
    }
    return 0;
}
static void test_named_create_race(void)
{
    race_ckeyed = (ckeyed_t)ntfn("NtCreateKeyedEvent");
    enum { N = 4 };
    for (int kind = 0; kind < 2; kind++)
        for (int round = 0; round < 40; round++) {
            WCHAR nm[80];
            swprintf(nm, 80, kind ? L"tt_race_timer_%d" : L"\\BaseNamedObjects\\tt_race_keyed_%d", round);
            race_name = nm;
            race_go = CreateEventW(NULL, TRUE, FALSE, NULL);
            race_slot r[N]; HANDLE th[N];
            for (int i = 0; i < N; i++) { r[i].kind = kind; r[i].h = NULL; r[i].st = -1; r[i].err = 99; th[i] = CreateThread(NULL, 0, race_thread, &r[i], 0, NULL); }
            Sleep(1);
            SetEvent(race_go);
            WaitForMultipleObjects(N, th, TRUE, 5000);
            int created = 0, opened = 0;
            for (int i = 0; i < N; i++) {
                CHECK(r[i].h != NULL);
                if (kind == 0) { created += r[i].st == 0; opened += r[i].st == ST_OBJECT_NAME_EXISTS; }
                else { created += r[i].err == 0; opened += r[i].err == ERROR_ALREADY_EXISTS; }
            }
            CHECK(created == 1 && opened == N - 1);
            if (kind == 1) {   /* one object: setting the timer through one handle signals them all */
                LARGE_INTEGER due; due.QuadPart = -1;
                CHECK(SetWaitableTimer(r[0].h, &due, 0, NULL, NULL, FALSE));
                for (int i = 0; i < N; i++) CHECK(WaitForSingleObject(r[i].h, 2000) == WAIT_OBJECT_0);
            }
            for (int i = 0; i < N; i++) { CloseHandle(r[i].h); CloseHandle(th[i]); }
            CloseHandle(race_go);
        }
    /* after the last handle is closed the name is free again: a new creator makes a new object */
    HANDLE t = CreateWaitableTimerW(NULL, TRUE, L"tt_race_timer_0");
    CHECK(t && GetLastError() == 0);
    HANDLE t2 = CreateWaitableTimerW(NULL, TRUE, L"tt_race_timer_0");
    CHECK(t2 && GetLastError() == ERROR_ALREADY_EXISTS);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"tt_race_event_x");
    CHECK(!CreateWaitableTimerW(NULL, TRUE, L"tt_race_event_x") && GetLastError() == ERROR_INVALID_HANDLE);   /* another type's name */
    CloseHandle(ev); CloseHandle(t2); CloseHandle(t);
}

/* RtlGetDeviceFamilyInfoEnum: the version in 16-bit parts matching RtlGetVersion and the registry's UBR, the desktop
 * family; NULL outputs are skipped (bug: the export was missing and Chromium's setup.exe of the WebView2 runtime
 * stopped on a CHECK) */
static void test_device_family(void)
{
    typedef void (WINAPI *fam_t)(ULONGLONG *, DWORD *, DWORD *);
    typedef LONG (WINAPI *ver_t)(OSVERSIONINFOEXW *);
    fam_t fam = (fam_t)ntfn("RtlGetDeviceFamilyInfoEnum");
    ver_t ver = (ver_t)ntfn("RtlGetVersion");
    if (!fam || !ver) return;
    ULONGLONG uap = 0; DWORD family = 99, form = 99, ubr = 0, n = sizeof ubr;
    OSVERSIONINFOEXW v = { sizeof v };
    CHECK(ver(&v) == 0);
    fam(&uap, &family, &form);
    CHECK(family == 3 /* DEVICEFAMILYINFOENUM_DESKTOP */);
    CHECK(form == 0 /* DEVICEFAMILYDEVICEFORM_UNKNOWN */);
    CHECK((uap >> 48) == v.dwMajorVersion && (WORD)(uap >> 32) == v.dwMinorVersion && (WORD)(uap >> 16) == (WORD)v.dwBuildNumber);
    CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", RRF_RT_REG_DWORD, NULL, &ubr, &n) == ERROR_SUCCESS &&
          (WORD)uap == ubr);
    family = 99;
    fam(NULL, &family, NULL);   /* NULL outputs: the others are still written */
    CHECK(family == 3);
    uap = 0;
    fam(&uap, NULL, NULL);
    CHECK(uap >> 48 == 10);
    fam(NULL, NULL, NULL);
}

/* ---- Rtl path functions (src/rtl_path.cpp); expectations recorded from Windows (Wine's dlls/ntdll/tests/path.c),
 * where Windows versions differ the Windows 10 values ----
 * Bug: RtlDetermineDosPathNameType_U, RtlIsDosDeviceName_U, RtlGetFullPathName_U(Ex), the relative-name forms,
 * RtlGetCurrentDirectory_U, RtlSetCurrentDirectory_U and RtlDoesFileExists_U were missing (calls returned 0);
 * RtlDosPathNameToNtPathName_U and GetFullPathNameA/W kept trailing dots and spaces, turned device names into
 * paths, did not normalise "\\.\" paths, let ".." climb above a UNC share and ignored "=X:". */
typedef ULONG (WINAPI *rtl_type_t)(const WCHAR *);
typedef ULONG (WINAPI *rtl_full_t)(const WCHAR *, ULONG, WCHAR *, WCHAR **);
typedef NTSTATUS (WINAPI *rtl_fullex_t)(const WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG *);
typedef NTSTATUS (WINAPI *rtl_d2n_t)(const WCHAR *, USTR *, WCHAR **, void *);
typedef ULONG (WINAPI *rtl_getcd_t)(ULONG, WCHAR *);
typedef NTSTATUS (WINAPI *rtl_setcd_t)(USTR *);
typedef BOOLEAN (WINAPI *rtl_exists_t)(const WCHAR *);
/* Every Win32 file call and the C runtime take a device name as CreateFile does (one set of rules, rtl_path.cpp).
 * Bug (review 100 R3): only CreateFile had them; DeleteFile("Z:\dir\nul") deleted a host file named nul, MoveFile
 * renamed it, GetFileAttributes and FindFirstFile showed it, CreateDirectory made a directory of that name. The errors are
 * those of Windows 11 26100 (run4 sweep116 devnames, run6 sweep119 devfile). */
static DWORD host_size(const WCHAR *verbatim)
{
    WIN32_FILE_ATTRIBUTE_DATA ad;
    return GetFileAttributesExW(verbatim, GetFileExInfoStandard, &ad) ? ad.nFileSizeLow : (DWORD)-1;
}
static void test_device_names_everywhere(const WCHAR *tmp)
{
    WCHAR dir[MAX_PATH], nul[MAX_PATH], vnul[MAX_PATH], vcon[MAX_PATH], other[MAX_PATH], moved[MAX_PATH], old[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%lsttdev", tmp);
    CreateDirectoryW(dir, NULL);
    swprintf(nul, MAX_PATH, L"%ls\\nul", dir);
    swprintf(vnul, MAX_PATH, L"\\\\?\\%ls\\nul", dir); swprintf(vcon, MAX_PATH, L"\\\\?\\%ls\\con", dir);
    swprintf(other, MAX_PATH, L"%ls\\other", dir); swprintf(moved, MAX_PATH, L"%ls\\moved", dir);
    /* host files named nul and con, made through \\?\ (no device names there) */
    const WCHAR *mk[] = { vnul, vcon, other };
    for (int i = 0; i < 3; i++) {
        HANDLE h = CreateFileW(mk[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD n = 0;
        CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "keep", 4, &n, NULL) && n == 4);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    CHECK(host_size(vnul) == 4 && host_size(vcon) == 4);
    SetLastError(0xdeadbeef); CHECK(!DeleteFileW(nul) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!DeleteFileA("nul") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!MoveFileW(nul, moved) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!MoveFileExW(other, nul, MOVEFILE_REPLACE_EXISTING) && GetLastError() == ERROR_ALREADY_EXISTS);
    SetLastError(0xdeadbeef); CHECK(!MoveFileExW(nul, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(CopyFileW(other, nul, FALSE));                                         /* into the null device */
    SetLastError(0xdeadbeef); CHECK(CreateDirectoryW(nul, NULL) && GetLastError() == 0xdeadbeef && host_size(vnul) == 4);   /* TRUE, nothing made */
    SetLastError(0xdeadbeef); CHECK(!RemoveDirectoryW(nul) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!SetFileAttributesW(nul, FILE_ATTRIBUTE_HIDDEN) && GetLastError() == ERROR_INVALID_FUNCTION);
    CHECK(GetFileAttributesW(nul) == FILE_ATTRIBUTE_ARCHIVE && GetFileAttributesA("lpt1") == FILE_ATTRIBUTE_ARCHIVE);
    WIN32_FILE_ATTRIBUTE_DATA ad; memset(&ad, 0xCC, sizeof ad);
    SetLastError(0xdeadbeef);
    CHECK(!GetFileAttributesExW(nul, GetFileExInfoStandard, &ad) && GetLastError() == ERROR_INVALID_PARAMETER);   /* Win11 26100: NtQueryFullAttributesFile(\??\NUL) -> INVALID_PARAMETER */
    WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW(nul, &fd);
    CHECK(fh != INVALID_HANDLE_VALUE && !wcscmp(fd.cFileName, L"nul") && fd.dwFileAttributes == FILE_ATTRIBUTE_ARCHIVE && fd.nFileSizeLow == 0);
    SetLastError(0xdeadbeef); CHECK(fh != INVALID_HANDLE_VALUE && !FindNextFileW(fh, &fd) && GetLastError() == ERROR_NO_MORE_FILES);
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    WIN32_FIND_DATAA fda; fh = FindFirstFileA("lpt1", &fda);
    CHECK(fh != INVALID_HANDLE_VALUE && !strcmp(fda.cFileName, "lpt1"));
    if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
    /* in a directory that does not exist: ERROR_PATH_NOT_FOUND, as CreateFile */
    SetLastError(0xdeadbeef); CHECK(!DeleteFileW(L"C:\\no such dir\\nul") && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(GetFileAttributesW(L"C:\\no such dir\\nul") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(FindFirstFileW(L"C:\\no such dir\\nul", &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    /* bare names in the current directory, and the C runtime */
    GetCurrentDirectoryW(MAX_PATH, old);
    CHECK(SetCurrentDirectoryW(dir));
    SetLastError(0xdeadbeef); CHECK(!DeleteFileW(L"con") && GetLastError() == ERROR_ACCESS_DENIED);
    errno = 0; CHECK(_wremove(L"con") == -1 && errno == EACCES);
    errno = 0; _doserrno = 0; CHECK(_wunlink(nul) == -1 && errno == EINVAL && _doserrno == ERROR_INVALID_PARAMETER);
    errno = 0; _doserrno = 0; CHECK(_wrename(L"nul", L"moved") == -1 && errno == EINVAL && _doserrno == ERROR_INVALID_PARAMETER);
    errno = 0; _doserrno = 0; CHECK(_wrename(L"other", L"nul") == -1 && errno == EEXIST && _doserrno == ERROR_ALREADY_EXISTS);
    errno = 0; _doserrno = 0; CHECK(_waccess(L"nul", 0) == -1 && errno == EINVAL && _doserrno == ERROR_INVALID_PARAMETER);
    errno = 0; _doserrno = 0; CHECK(_wmkdir(nul) == 0 && errno == 0 && _doserrno == 0);
    errno = 0; _doserrno = 0; CHECK(_wrmdir(L"nul") == -1 && errno == EINVAL && _doserrno == ERROR_INVALID_PARAMETER);
    FILE *f = _wfopen(nul, L"w");                                                /* the null device too */
    CHECK(f && fputs("gone", f) >= 0);
    if (f) fclose(f);
    SetCurrentDirectoryW(old);
    CHECK(host_size(vnul) == 4 && host_size(vcon) == 4 && host_size(other) == 4); /* untouched */
    CHECK(GetFileAttributesW(moved) == INVALID_FILE_ATTRIBUTES);
    CHECK(DeleteFileW(vnul) && DeleteFileW(vcon) && DeleteFileW(other));            /* \\?\ names the files */
    CHECK(RemoveDirectoryW(dir));
}
static void test_rtl_path(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    rtl_type_t ptype = (rtl_type_t)GetProcAddress(nt, "RtlDetermineDosPathNameType_U");
    rtl_type_t isdev = (rtl_type_t)GetProcAddress(nt, "RtlIsDosDeviceName_U");
    rtl_full_t full = (rtl_full_t)GetProcAddress(nt, "RtlGetFullPathName_U");
    rtl_fullex_t fullex = (rtl_fullex_t)GetProcAddress(nt, "RtlGetFullPathName_UEx");
    rtl_d2n_t d2n = (rtl_d2n_t)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U_WithStatus");
    rtl_d2n_t d2rel = (rtl_d2n_t)GetProcAddress(nt, "RtlDosPathNameToRelativeNtPathName_U_WithStatus");
    rtl_getcd_t getcd = (rtl_getcd_t)GetProcAddress(nt, "RtlGetCurrentDirectory_U");
    rtl_setcd_t setcd = (rtl_setcd_t)GetProcAddress(nt, "RtlSetCurrentDirectory_U");
    rtl_exists_t exists = (rtl_exists_t)GetProcAddress(nt, "RtlDoesFileExists_U");
    CHECK(ptype && isdev && full && fullex && d2n && d2rel && getcd && setcd && exists);
    if (!(ptype && isdev && full && fullex && d2n && d2rel && getcd && setcd && exists)) return;

    static const struct { const WCHAR *p; ULONG t; } types[] = {
        { L"\\\\foo", 1 }, { L"//foo", 1 }, { L"\\/foo", 1 }, { L"/\\foo", 1 }, { L"\\\\", 1 }, { L"//", 1 },
        { L"c:\\foo", 2 }, { L"c:/foo", 2 }, { L"c://foo", 2 }, { L"c:\\", 2 }, { L"c:/", 2 },
        { L"c:foo", 3 }, { L"c:f\\oo", 3 }, { L"c:foo/bar", 3 }, { L"\\foo", 4 }, { L"/foo", 4 }, { L"\\", 4 }, { L"/", 4 },
        { L"foo", 5 }, { L"", 5 }, { L"\0:foo", 5 }, { L"\\\\.\\foo", 6 }, { L"//./foo", 6 }, { L"/\\./foo", 6 },
        { L"\\\\.foo", 1 }, { L"//.foo", 1 }, { L"\\\\.", 7 }, { L"//.", 7 }, { L"\\\\?\\foo", 6 }, { L"//?/foo", 6 },
        { L"/\\?/foo", 6 }, { L"\\\\?foo", 1 }, { L"//?foo", 1 }, { L"\\\\?", 7 }, { L"//?", 7 },
        { L"CONIN$", 5 }, { L"CONOUT$", 5 }, { L"CONERR$", 5 }, { L"\\\\.\\CONIN$", 6 }, { L"\\\\.\\CONOUT$", 6 },
    };
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++)
        if (ptype(types[i].p) != types[i].t) { printf("FAIL path type of %ls: %lu, want %lu\n", types[i].p, ptype(types[i].p), types[i].t); fails++; }

    static const struct { const WCHAR *p; WORD pos, len; } devs[] = {
        { L"\\\\.\\CON", 0, 0 }, { L"\\\\.\\con", 0, 0 }, { L"\\\\.\\CON2", 0, 0 }, { L"\\\\.\\CONIN$", 0, 0 }, { L"\\\\.\\CONOUT$", 0, 0 },
        { L"", 0, 0 }, { L"\\\\foo\\nul", 0, 0 }, { L"c:\\nul:", 6, 6 }, { L"c:\\nul\\", 0, 0 }, { L"c:\\nul\\foo", 0, 0 },
        /* Windows 11 (decision 25): after a drive or a directory only a bare NUL; a name with an extension or a stream
         * is a file (Wine's path.c marks these "fails on win11"). Bug (review 100 F9): Z:\src\aux.c and con.log were
         * devices, as on Windows 8-10, so such host files could not be reached. */
        { L"c:\\nul::", 6, 6 }, { L"c:\\nul::::::", 0, 0 }, { L"c:prn     ", 0, 0 }, { L"c:prn.......", 0, 0 }, { L"c:prn... ...", 0, 0 },
        { L"c:NUL  ....  ", 4, 6 }, { L"c: . . .", 0, 0 }, { L"c:", 0, 0 }, { L" . . . :", 0, 0 }, { L":", 0, 0 },
        { L"c:nul. . . :", 4, 6 }, { L"c:nul . . :", 4, 6 }, { L"c:nul0", 0, 0 }, { L"c:prn:aaa", 0, 0 }, { L"c:PRN:.txt", 0, 0 },
        { L"c:aux:.txt...", 0, 0 }, { L"c:prn:.txt:", 0, 0 }, { L"c:nul:aaa", 0, 0 }, { L"con:", 0, 6 }, { L"lpt1:", 0, 8 },
        { L"c:com5:", 0, 0 }, { L"CoM4:", 0, 8 }, { L"lpt9:", 0, 8 }, { L"c:\\lpt0.txt", 0, 0 }, { L"COM0", 0, 0 },
        { L"CONIN$", 0, 12 }, { L"CONOUT$", 0, 14 }, { L"CONERR$", 0, 0 }, { L"CON", 0, 6 }, { L"PIPE", 0, 0 },
        { L"\\??\\CONIN$", 0, 0 }, { L"\\??\\CONOUT$", 0, 0 }, { L"\\??\\CONERR$", 0, 0 }, { L"\\??\\CON", 0, 0 },
        { L"c:\\dir\\con.txt", 0, 0 }, { L"c:\\dir\\CoM1.log", 0, 0 }, { L"Z:\\src\\aux.c", 0, 0 }, { L"con.log", 0, 0 },
        { L"nul.dat", 0, 0 }, { L"prn.txt", 0, 0 }, { L"com1.cfg", 0, 0 }, { L"nul:aaa", 0, 0 }, { L"c:\\dir\\aux", 0, 0 },
        { L"c:\\dir\\nul", 14, 6 }, { L"c:nul", 4, 6 }, { L"NUL. .", 0, 6 }, { L"COM\x00b9", 0, 8 }, { L"lpt\x00b3:", 0, 8 },
        { L"c:\\dir\\com\x00b2", 0, 0 }, { L"COM\x00b4", 0, 0 },
    };
    for (size_t i = 0; i < sizeof devs / sizeof devs[0]; i++) {
        ULONG r = isdev(devs[i].p);
        if (r != MAKELONG(devs[i].len, devs[i].pos)) { printf("FAIL RtlIsDosDeviceName_U(%ls) = (%u,%u), want (%u,%u)\n", devs[i].p, HIWORD(r), LOWORD(r), devs[i].pos, devs[i].len); fails++; }
    }
    CHECK(isdev(NULL) == 0);   /* RtlDetermineDosPathNameType_U(NULL) raises an AV on Win11 (wave_1095) */

    WCHAR old[MAX_PATH], buf[MAX_PATH], *fp;
    GetCurrentDirectoryW(MAX_PATH, old);
    CHECK(SetCurrentDirectoryW(L"C:\\windows\\"));
    /* no name: buffer and file part untouched */
    wcscpy(buf, L"deadbeef"); fp = (WCHAR *)0xdeadbeef;
    CHECK(full(NULL, sizeof buf, buf, &fp) == 0 && !wcscmp(buf, L"deadbeef") && fp == (WCHAR *)0xdeadbeef);
    CHECK(full(L"", sizeof buf, buf, &fp) == 0 && !wcscmp(buf, L"deadbeef") && fp == (WCHAR *)0xdeadbeef);
    CHECK(full(L"   ", sizeof buf, buf, &fp) == 0);
    static const struct { const WCHAR *p, *r, *f; } fulls[] = {
        { L"c:/test", L"c:\\test", L"test" }, { L"c:/test/", L"c:\\test\\", NULL }, { L"c:/test     ", L"c:\\test", L"test" },
        { L"c:/test.", L"c:\\test", L"test" }, { L"c:/test  ....   ..   ", L"c:\\test", L"test" },
        { L"c:/test/  ....   ..   ", L"c:\\test\\", NULL }, { L"c:/test/..", L"c:\\", NULL }, { L"c:/test/.. ", L"c:\\test\\", NULL },
        { L"c:/TEST", L"c:\\TEST", L"TEST" }, { L"c:/test/file", L"c:\\test\\file", L"file" }, { L"c:/test./file", L"c:\\test\\file", L"file" },
        { L"c:/test.. /file", L"c:\\test.. \\file", L"file" }, { L"c:/test/././file", L"c:\\test\\file", L"file" },
        { L"c:/test\\.\\.\\file", L"c:\\test\\file", L"file" }, { L"c:/test/\\.\\.\\file", L"c:\\test\\file", L"file" },
        { L"c:/test\\\\.\\.\\file", L"c:\\test\\file", L"file" }, { L"c:/test\\test1\\..\\.\\file", L"c:\\test\\file", L"file" },
        { L"c:///test\\.\\.\\file//", L"c:\\test\\file\\", NULL }, { L"c:///test\\..\\file\\..\\//", L"c:\\", NULL },
        { L"c:/test../file", L"c:\\test.\\file", L"file" }, { L"c:\\test", L"c:\\test", L"test" }, { L"c:\\test\\*.", L"c:\\test\\*", L"*" },
        { L"c:\\test\\a*b.*", L"c:\\test\\a*b.*", L"a*b.*" }, { L"c:\\test\\a*b*.", L"c:\\test\\a*b*", L"a*b*" },
        { L"C:\\test", L"C:\\test", L"test" }, { L"c:/", L"c:\\", NULL }, { L"c:.", L"C:\\windows", L"windows" },
        { L"c:foo", L"C:\\windows\\foo", L"foo" }, { L"c:foo/bar", L"C:\\windows\\foo\\bar", L"bar" }, { L"c:./foo", L"C:\\windows\\foo", L"foo" },
        { L"\\foo", L"C:\\foo", L"foo" }, { L"foo", L"C:\\windows\\foo", L"foo" }, { L".", L"C:\\windows", L"windows" },
        { L"..", L"C:\\", NULL }, { L"...", L"C:\\windows\\", NULL }, { L"./foo", L"C:\\windows\\foo", L"foo" },
        { L"foo/..", L"C:\\windows", L"windows" }, { L"\\windows\\nul", L"\\\\.\\nul", NULL }, { L"C:\\nonexistent\\nul", L"\\\\.\\nul", NULL },
        { L"C:\\con\\con", L"C:\\con\\con", L"con" }, { L"Z:\\src\\aux.c", L"Z:\\src\\aux.c", L"aux.c" },
        { L"con.log", L"C:\\windows\\con.log", L"con.log" }, { L"c:\\dir\\nul", L"\\\\.\\nul", NULL },
        /* the server and share of a UNC name are its root: no file part (bug, review 100 F10: "share") */
        { L"\\\\server\\share", L"\\\\server\\share", NULL }, { L"\\\\server\\share\\x", L"\\\\server\\share\\x", L"x" }, { L"C:NUL.", L"\\\\.\\NUL", NULL }, { L"C:NUL", L"\\\\.\\NUL", NULL },
        { L"AUX", L"\\\\.\\AUX", NULL }, { L"COM1", L"\\\\.\\COM1", NULL }, { L"?<>*\"|:", L"C:\\windows\\?<>*\"|:", L"?<>*\"|:" },
        { L"\\\\foo", L"\\\\foo", NULL }, { L"//foo", L"\\\\foo", NULL }, { L"\\/foo", L"\\\\foo", NULL }, { L"//", L"\\\\", NULL },
        { L"//foo/", L"\\\\foo\\", NULL }, { L"//server/share/../x", L"\\\\server\\share\\x", L"x" },
        { L"//.", L"\\\\.\\", NULL }, { L"//./", L"\\\\.\\", NULL }, { L"//.//", L"\\\\.\\", NULL }, { L"//./foo", L"\\\\.\\foo", L"foo" },
        { L"//./foo/", L"\\\\.\\foo\\", NULL }, { L"//./foo/bar", L"\\\\.\\foo\\bar", L"bar" }, { L"//./foo/.", L"\\\\.\\foo", L"foo" },
        { L"//./foo/..", L"\\\\.\\", NULL }, { L"//?/", L"\\\\?\\", NULL }, { L"//?//", L"\\\\?\\", NULL }, { L"//?/foo", L"\\\\?\\foo", L"foo" },
        { L"//?/foo/", L"\\\\?\\foo\\", NULL }, { L"//?/foo/bar", L"\\\\?\\foo\\bar", L"bar" }, { L"//?/foo/.", L"\\\\?\\foo", L"foo" },
        { L"//?/foo/..", L"\\\\?\\", NULL }, { L"CONIN$", L"\\\\.\\CONIN$", NULL }, { L"CONOUT$", L"\\\\.\\CONOUT$", NULL },
        { L"\\??\\foo", L"C:\\??\\foo", L"foo" },
    };
    for (size_t i = 0; i < sizeof fulls / sizeof fulls[0]; i++) {
        fp = (WCHAR *)0xdeadbeef; buf[0] = 0;
        ULONG r = full(fulls[i].p, sizeof buf, buf, &fp);
        bool fok = fulls[i].f ? fp != (WCHAR *)0xdeadbeef && fp && !wcscmp(fp, fulls[i].f) : !fp;
        if (r != wcslen(fulls[i].r) * 2 || wcscmp(buf, fulls[i].r) || !fok) {
            printf("FAIL RtlGetFullPathName_U(%ls) = %lu '%ls' file '%ls', want '%ls' '%ls'\n", fulls[i].p, r, buf,
                   fp && fp != (WCHAR *)0xdeadbeef ? fp : L"(null)", fulls[i].r, fulls[i].f ? fulls[i].f : L"(null)");
            fails++;
        }
    }
    /* too small: the size needed with the NUL, the buffer untouched; exactly enough */
    wcscpy(buf, L"deadbeef");
    CHECK(full(L"c:/test/file", 24, buf, &fp) == 26 && !wcscmp(buf, L"deadbeef"));
    CHECK(full(L"c:/test/file", 26, buf, &fp) == 24 && !wcscmp(buf, L"c:\\test\\file") && fp == buf + 8);
    CHECK(full(L"COM1", 16, buf, NULL) == 18 && full(L"COM1", 18, buf, NULL) == 16 && !wcscmp(buf, L"\\\\.\\COM1"));
    CHECK(full(L"c:/test/file", 26, buf, NULL) == 24);   /* no file part pointer */
    /* another drive's current directory: "=X:" is used only if the directory exists on disk (Win11 26100 S126-RP-01), else root */
    CHECK(SetEnvironmentVariableW(L"=Q:", L"Q:\\games\\x"));
    CHECK(full(L"q:foo\\..\\bar", sizeof buf, buf, &fp) == wcslen(L"Q:\\bar") * 2 && !wcscmp(buf, L"Q:\\bar") && !wcscmp(fp, L"bar"));
    CHECK(DefineDosDeviceW(0, L"Q:", L"C:\\windows"));
    CHECK(SetEnvironmentVariableW(L"=Q:", L"Q:\\system32"));
    CHECK(full(L"q:foo\\..\\bar", sizeof buf, buf, &fp) == wcslen(L"Q:\\system32\\bar") * 2 && !wcscmp(buf, L"Q:\\system32\\bar") && !wcscmp(fp, L"bar"));
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", NULL));
    CHECK(SetEnvironmentVariableW(L"=Q:", NULL));
    CHECK(full(L"q:foo", sizeof buf, buf, &fp) == 12 && !wcscmp(buf, L"Q:\\foo"));
    CHECK(full(L"q:..", sizeof buf, buf, &fp) == 6 && !wcscmp(buf, L"Q:\\") && !fp);
    /* RtlGetFullPathName_UEx: a status and the size needed */
    ULONG need = 7;
    CHECK(fullex(L"c:/test/file", sizeof buf, buf, &fp, &need) == 0 && need == 24 && !wcscmp(buf, L"c:\\test\\file"));
    CHECK(fullex(L"c:/test/file", 20, buf, &fp, &need) == 0 && need == 26);   /* Win11 26100: STATUS_SUCCESS with required bytes */
    CHECK(fullex(L"", sizeof buf, buf, &fp, &need) == (NTSTATUS)0xC0000033 && need == 0);
    CHECK(fullex(NULL, sizeof buf, buf, &fp, NULL) == (NTSTATUS)0xC0000033);

    /* DOS -> NT names */
    static const struct { const WCHAR *dos, *nt; int fo; } d2ns[] = {
        { L"c:\\", L"\\??\\c:\\", -1 }, { L"c:\\test\\*.", L"\\??\\c:\\test\\*", 12 }, { L"c:/", L"\\??\\c:\\", -1 }, { L"c:/foo", L"\\??\\c:\\foo", 7 },
        { L"c:/foo.", L"\\??\\c:\\foo", 7 }, { L"c:/foo ", L"\\??\\c:\\foo", 7 }, { L"c:/foo . .", L"\\??\\c:\\foo", 7 }, { L"c:/foo.a", L"\\??\\c:\\foo.a", 7 },
        { L"c:/foo a", L"\\??\\c:\\foo a", 7 }, { L"c:/foo*", L"\\??\\c:\\foo*", 7 }, { L"c:/foo?a", L"\\??\\c:\\foo?a", 7 }, { L"c:/foo<", L"\\??\\c:\\foo<", 7 },
        { L"c:/foo/", L"\\??\\c:\\foo\\", -1 }, { L"c:/foo//", L"\\??\\c:\\foo\\", -1 }, { L"C:/foo/bar", L"\\??\\C:\\foo\\bar", 11 },
        { L"c:.", L"\\??\\C:\\windows", 7 }, { L"c:foo", L"\\??\\C:\\windows\\foo", 15 }, { L"c:foo/bar", L"\\??\\C:\\windows\\foo\\bar", 19 },
        { L"c:./foo", L"\\??\\C:\\windows\\foo", 15 }, { L"c:/./foo", L"\\??\\c:\\foo", 7 }, { L"c:/..", L"\\??\\c:\\", -1 }, { L"c:/foo/.", L"\\??\\c:\\foo", 7 },
        { L"c:/foo/./bar", L"\\??\\c:\\foo\\bar", 11 }, { L"c:/foo/../bar", L"\\??\\c:\\bar", 7 }, { L"\\foo", L"\\??\\C:\\foo", 7 },
        { L"foo", L"\\??\\C:\\windows\\foo", 15 }, { L".", L"\\??\\C:\\windows", 7 }, { L"./", L"\\??\\C:\\windows\\", -1 }, { L"..", L"\\??\\C:\\", -1 },
        { L"...", L"\\??\\C:\\windows\\", -1 }, { L"./foo", L"\\??\\C:\\windows\\foo", 15 }, { L"foo/..", L"\\??\\C:\\windows", 7 },
        { L"\\windows\\nul", L"\\??\\nul", -1 }, { L"C:NUL.", L"\\??\\NUL", -1 }, { L"C:NUL", L"\\??\\NUL", -1 }, { L"AUX", L"\\??\\AUX", -1 },
        { L"COM1", L"\\??\\COM1", -1 }, { L"?<>*\"|:", L"\\??\\C:\\windows\\?<>*\"|:", 15 }, { L"?:", L"\\??\\?:\\", -1 },
        { L"\\\\foo", L"\\??\\UNC\\foo", -1 }, { L"//foo", L"\\??\\UNC\\foo", -1 }, { L"\\/foo", L"\\??\\UNC\\foo", -1 }, { L"//", L"\\??\\UNC\\", -1 },
        { L"//foo/", L"\\??\\UNC\\foo\\", -1 }, { L"//srv/share/dir/f.txt", L"\\??\\UNC\\srv\\share\\dir\\f.txt", 22 },
        { L"//.", L"\\??\\", -1 }, { L"//./", L"\\??\\", -1 }, { L"//.//", L"\\??\\", -1 }, { L"//./foo", L"\\??\\foo", 4 }, { L"//./foo/", L"\\??\\foo\\", -1 },
        { L"//./foo/bar", L"\\??\\foo\\bar", 8 }, { L"//./foo/.", L"\\??\\foo", 4 }, { L"//./foo/..", L"\\??\\", -1 }, { L"//./foo. . ", L"\\??\\foo", 4 },
        { L"//?", L"\\??\\", -1 }, { L"//?/", L"\\??\\", -1 }, { L"//?//", L"\\??\\", -1 }, { L"//?/foo", L"\\??\\foo", 4 }, { L"//?/foo/bar", L"\\??\\foo\\bar", 8 },
        { L"//?/foo/..", L"\\??\\", -1 }, { L"//?/foo. . ", L"\\??\\foo", 4 }, { L"\\\\.", L"\\??\\", -1 }, { L"\\\\.\\", L"\\??\\", -1 },
        { L"\\\\.\\/", L"\\??\\", -1 }, { L"\\\\.\\foo", L"\\??\\foo", 4 }, { L"\\\\.\\foo/bar", L"\\??\\foo\\bar", 8 }, { L"\\\\.\\foo/..", L"\\??\\", -1 },
        { L"\\\\.\\foo. . ", L"\\??\\foo", 4 }, { L"\\\\.\\CON", L"\\??\\CON", 4 }, { L"\\\\.\\CONIN$", L"\\??\\CONIN$", 4 }, { L"\\\\.\\CONOUT$", L"\\??\\CONOUT$", 4 },
        { L"\\\\?", L"\\??\\", -1 }, { L"\\\\?\\", L"\\??\\", -1 }, { L"\\\\?\\/", L"\\??\\/", 4 }, { L"\\\\?\\foo", L"\\??\\foo", 4 },
        { L"\\\\?\\foo/", L"\\??\\foo/", 4 }, { L"\\\\?\\foo/bar", L"\\??\\foo/bar", 4 }, { L"\\\\?\\foo/..", L"\\??\\foo/..", 4 },
        { L"\\\\?\\\\", L"\\??\\\\", -1 }, { L"\\\\?\\\\\\", L"\\??\\\\\\", -1 }, { L"\\\\?\\foo\\", L"\\??\\foo\\", -1 }, { L"\\\\?\\foo\\bar", L"\\??\\foo\\bar", 8 },
        { L"\\\\?\\foo\\.", L"\\??\\foo\\.", 8 }, { L"\\\\?\\foo\\..", L"\\??\\foo\\..", 8 }, { L"\\\\?\\foo. . ", L"\\??\\foo. . ", 4 },
        { L"\\\\?\\C:\\x\\..\\y.", L"\\??\\C:\\x\\..\\y.", 12 },
        { L"\\??", L"\\??\\C:\\??", 7 }, { L"\\??\\", L"\\??\\C:\\??\\", -1 }, { L"\\??\\/", L"\\??\\/", 4 }, { L"\\??\\foo", L"\\??\\foo", 4 },
        { L"\\??\\foo/bar", L"\\??\\foo/bar", 4 }, { L"\\??\\\\", L"\\??\\\\", -1 }, { L"\\??\\foo\\", L"\\??\\foo\\", -1 }, { L"\\??\\foo\\..", L"\\??\\foo\\..", 8 },
        { L"\\??\\foo. . ", L"\\??\\foo. . ", 4 }, { L"CONIN$", L"\\??\\CONIN$", -1 }, { L"CONOUT$", L"\\??\\CONOUT$", -1 }, { L"cOnOuT$", L"\\??\\cOnOuT$", -1 },
        { L"CONERR$", L"\\??\\C:\\windows\\CONERR$", 15 },
    };
    USTR ntn;
    for (size_t i = 0; i < sizeof d2ns / sizeof d2ns[0]; i++) {
        fp = (WCHAR *)0xdeadbeef; memset(&ntn, 0, sizeof ntn);
        NTSTATUS st = d2n(d2ns[i].dos, &ntn, &fp, NULL);
        bool ok = st == 0 && ntn.Buffer && !wcscmp(ntn.Buffer, d2ns[i].nt) && ntn.Length == wcslen(d2ns[i].nt) * 2 && ntn.MaximumLength == ntn.Length + 2
                  && (d2ns[i].fo < 0 ? fp == NULL : fp == ntn.Buffer + d2ns[i].fo);
        if (!ok) { printf("FAIL RtlDosPathNameToNtPathName_U(%ls) = %lx '%ls' file %d, want '%ls' %d\n", d2ns[i].dos, st, st ? L"" : ntn.Buffer,
                          fp && fp != (WCHAR *)0xdeadbeef && !st ? (int)(fp - ntn.Buffer) : -1, d2ns[i].nt, d2ns[i].fo); fails++; }
        if (!st) RtlFreeUnicodeString(&ntn);
    }
    static const WCHAR *bad[] = { NULL, L"", L" ", L"C:\\nonexistent\\nul" };
    for (size_t i = 0; i < 4; i++) {
        CHECK(d2n(bad[i], &ntn, &fp, NULL) == (NTSTATUS)0xC0000033);
        CHECK(!RtlDosPathNameToNtPathName_U(bad[i], &ntn, &fp, NULL));
    }
    /* the relative form: no containing directory is given (all zero), the name is the full one */
    struct { USTR name; HANDLE dir; void *ref; } rel;
    memset(&rel, 0xCC, sizeof rel);
    CHECK(d2rel(L"foo", &ntn, NULL, &rel) == 0 && !wcscmp(ntn.Buffer, L"\\??\\C:\\windows\\foo") && !rel.name.Buffer && !rel.name.Length && !rel.dir && !rel.ref);
    RtlFreeUnicodeString(&ntn);
    struct { USTR dos; HANDLE h; } cd;
    memset(&cd, 0xCC, sizeof cd);
    CHECK(d2n(L"foo", &ntn, NULL, &cd) == 0 && !cd.dos.Buffer && !cd.h);
    RtlFreeUnicodeString(&ntn);

    /* GetFullPathNameW/A are RtlGetFullPathName_U (bug: "foo." stayed "foo.", COM1 became a path) */
    SetLastError(0xdeadbeef); wcscpy(buf, L"deadbeef"); fp = (WCHAR *)0xdeadbeef;
    CHECK(GetFullPathNameW(NULL, MAX_PATH, buf, &fp) == 0 && GetLastError() == ERROR_INVALID_NAME && !wcscmp(buf, L"deadbeef") && fp == (WCHAR *)0xdeadbeef);
    CHECK(GetFullPathNameW(L"", MAX_PATH, buf, &fp) == 0 && GetLastError() == ERROR_INVALID_NAME && fp == (WCHAR *)0xdeadbeef);
    CHECK(GetFullPathNameW(L"foo. .", MAX_PATH, buf, &fp) == 14 && !wcscmp(buf, L"C:\\windows\\foo") && !wcscmp(fp, L"foo"));
    CHECK(GetFullPathNameW(L"COM1", MAX_PATH, buf, &fp) == 8 && !wcscmp(buf, L"\\\\.\\COM1"));
    CHECK(GetFullPathNameW(L"foo", 14, buf, &fp) == 15);   /* too small: the characters needed with the NUL */
    CHECK(GetFullPathNameW(L"foo", 0, NULL, NULL) == 15);
    char abuf[MAX_PATH], *afp = NULL;
    SetLastError(0xdeadbeef);
    CHECK(GetFullPathNameA(NULL, MAX_PATH, abuf, &afp) == 0 && GetLastError() == ERROR_INVALID_NAME);
    CHECK(GetFullPathNameA("sub\\bar.txt.", MAX_PATH, abuf, &afp) == 22 && !strcmp(abuf, "C:\\windows\\sub\\bar.txt") && afp && !strcmp(afp, "bar.txt"));
    CHECK(GetFullPathNameA("c:\\dir\\nul.txt", MAX_PATH, abuf, &afp) == 14 && !strcmp(abuf, "c:\\dir\\nul.txt") && afp && !strcmp(afp, "nul.txt"));   /* Windows 11 */
    afp = (char *)1;
    CHECK(GetFullPathNameA("c:\\dir\\nul", MAX_PATH, abuf, &afp) == 7 && !strcmp(abuf, "\\\\.\\nul") && !afp);
    afp = (char *)1;
    CHECK(GetFullPathNameA("\\\\server\\share", MAX_PATH, abuf, &afp) == 14 && !afp);
    CHECK(GetFullPathNameA("foo", 3, abuf, NULL) == 15);

    /* the current directory */
    WCHAR cdb[MAX_PATH];
    CHECK(getcd(sizeof cdb, cdb) == 20 && !wcscmp(cdb, L"C:\\windows"));
    CHECK(getcd(20, cdb) == 22);
    USTR u; us(&u, L"C:\\windows\\system32\\");
    CHECK(setcd(&u) == 0 && GetCurrentDirectoryW(MAX_PATH, cdb) && !_wcsicmp(cdb, L"C:\\windows\\system32"));
    us(&u, L"C:\\no such dir");
    CHECK(setcd(&u) == (NTSTATUS)0xC0000034 && GetCurrentDirectoryW(MAX_PATH, cdb) && !_wcsicmp(cdb, L"C:\\windows\\system32"));
    CHECK(setcd(NULL) == (NTSTATUS)0xC000000D);
    us(&u, L"C:\\");
    CHECK(setcd(&u) == 0 && getcd(sizeof cdb, cdb) == 6 && !wcscmp(cdb, L"C:\\"));
    CHECK(exists(L"C:\\windows") && exists(L"\\windows") && !exists(L"C:\\no such file") && !exists(L"") && !exists(NULL));

    /* The CRT's _chdir records a drive's directory in "=X:", which "X:foo" uses once another drive is current;
     * SetCurrentDirectory alone does not (as on Windows). Bug (review 100 F10): nothing set "=X:". */
    int (__cdecl *crt_chdir)(const char *) = (int (__cdecl *)(const char *))GetProcAddress(LoadLibraryA("msvcrt.dll"), "_chdir");
    CHECK(crt_chdir != NULL);
    if (crt_chdir) {
        SetEnvironmentVariableW(L"=C:", NULL);
        CHECK(SetCurrentDirectoryW(L"C:\\windows\\system32") && SetCurrentDirectoryW(L"Z:\\"));
        CHECK(GetFullPathNameW(L"C:foo", MAX_PATH, buf, NULL) == 6 && !wcscmp(buf, L"C:\\foo"));   /* no "=C:" */
        CHECK(crt_chdir("C:\\windows\\system32") == 0 && GetEnvironmentVariableW(L"=C:", cdb, MAX_PATH) && !_wcsicmp(cdb, L"C:\\windows\\system32"));
        char *(__cdecl *crt_getcwd)(char *, int) = (char *(__cdecl *)(char *, int))GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_getcwd");
        CHECK(crt_getcwd && crt_getcwd(abuf, MAX_PATH) == abuf && !_stricmp(abuf, "C:\\windows\\system32"));   /* review 100 R5: SysWOW64 on i386 */
        CHECK(crt_chdir("Z:\\") == 0 && GetEnvironmentVariableW(L"=Z:", cdb, MAX_PATH) && !wcscmp(cdb, L"Z:\\"));
        CHECK(GetFullPathNameW(L"C:foo", MAX_PATH, buf, NULL) && !_wcsicmp(buf, L"C:\\windows\\system32\\foo"));
        CHECK(crt_chdir("C:\\no such dir") == -1 && GetEnvironmentVariableW(L"=C:", cdb, MAX_PATH) && !_wcsicmp(cdb, L"C:\\windows\\system32"));
        SetEnvironmentVariableW(L"=C:", NULL); SetEnvironmentVariableW(L"=Z:", NULL);
    }

    /* CreateFile follows the same device rules as GetFullPathName (decision 25). Bug: only a bare "NUL" was the null
     * device; "C:\windows\nul" and "nul:" made host files, while GetFullPathName named \\.\nul. */
    SetCurrentDirectoryW(old);
    WCHAR tmp[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmp);
    static const WCHAR *nuls[] = { L"NUL", L"nul:", L"C:\\windows\\nul", L"\\\\.\\NUL", L"Nul . ." };
    for (size_t i = 0; i < sizeof nuls / sizeof nuls[0]; i++) {
        HANDLE h = CreateFileW(nuls[i], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        DWORD n = 0, got = 7; char c;
        bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, "abc", 3, &n, NULL) && n == 3 && ReadFile(h, &c, 1, &got, NULL) && got == 0;
        if (!ok) { printf("FAIL CreateFile(%ls) is not the null device (err %lu)\n", nuls[i], GetLastError()); fails++; }
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    SetLastError(0xdeadbeef);
    CHECK(CreateFileW(L"C:\\no such dir\\nul", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(CreateFileW(L"PRN", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* names that are files on Windows 11: created in the directory, found by their full name, deleted */
    static const WCHAR *files[] = { L"con.log", L"aux.c", L"nul.txt", L"com1.cfg" };
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        swprintf(path, MAX_PATH + 32, L"%ls%ls", tmp, files[i]);
        HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD n = 0;
        bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, "abc", 3, &n, NULL) && n == 3;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        WIN32_FILE_ATTRIBUTE_DATA ad;
        ok = ok && GetFileAttributesExW(path, GetFileExInfoStandard, &ad) && ad.nFileSizeLow == 3 && GetFullPathNameW(path, MAX_PATH, buf, NULL) && !wcscmp(buf, path);
        if (!ok) { printf("FAIL %ls is no file of its own (err %lu)\n", path, GetLastError()); fails++; }
        DeleteFileW(path);
    }
    test_device_names_everywhere(tmp);
}

/* NtQueryAttributesFile / NtQueryFullAttributesFile: a file's attributes by name (bug: system calls without a builtin,
 * STATUS_NOT_IMPLEMENTED; protectors and launchers test for files with them) */
static void test_query_attributes(void)
{
    NTF(NTSTATUS, NtQueryAttributesFile, OA *, void *);
    NTF(NTSTATUS, NtQueryFullAttributesFile, OA *, void *);
    NTF(NTSTATUS, ZwQueryAttributesFile, OA *, void *);
    if (!pNtQueryAttributesFile || !pNtQueryFullAttributesFile || !pZwQueryAttributesFile) return;
    struct basic { LARGE_INTEGER Creation, Access, Write, Change; ULONG Attributes; ULONG pad; BYTE sentinel[8]; } b;
    struct full { LARGE_INTEGER Creation, Access, Write, Change, Alloc, Eof; ULONG Attributes, pad; BYTE sentinel[8]; } fl;
    WCHAR path[600]; USTR name; OA oa = { sizeof oa, NULL, &name, 0x40 /* OBJ_CASE_INSENSITIVE */ };
    CreateDirectoryW(L"qa dir", NULL);   /* a path with a space */
    HANDLE h = CreateFileW(L"qa dir\\a file.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "12345678", 8, &w, NULL) && w == 8);
    /* an open with no sharing at all does not stop it (FILE_READ_ATTRIBUTES takes part in no share check) */
    nt_path(path, L"qa dir\\a file.txt"); us(&name, path);
    memset(&b, 0xAB, sizeof b);
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0);
    CHECK(!(b.Attributes & FILE_ATTRIBUTE_DIRECTORY) && (b.Attributes & (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NORMAL)));
    CHECK(b.Write.QuadPart > 0 && b.Creation.QuadPart > 0 && b.Creation.QuadPart <= b.Write.QuadPart);
    CHECK(b.sentinel[0] == 0xAB && b.sentinel[7] == 0xAB);   /* 40 bytes written, not more */
    CloseHandle(h);
    memset(&fl, 0xAB, sizeof fl);
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0);
    CHECK(fl.Eof.QuadPart == 8 && fl.Attributes == b.Attributes && fl.Write.QuadPart >= b.Write.QuadPart);
    CHECK(fl.sentinel[0] == 0xAB && fl.sentinel[7] == 0xAB);   /* 56 bytes */
    CHECK(pZwQueryAttributesFile(&oa, &b) == 0);   /* the Zw name too */
    /* a directory, a drive root */
    nt_path(path, L"qa dir"); us(&name, path);
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0 && (b.Attributes & FILE_ATTRIBUTE_DIRECTORY));
    us(&name, L"\\??\\C:\\");
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0 && (fl.Attributes & FILE_ATTRIBUTE_DIRECTORY));
    /* missing: the file, a directory on the way; the output untouched */
    nt_path(path, L"qa dir\\no such file"); us(&name, path);
    memset(&b, 0xCD, sizeof b);
    CHECK(pNtQueryAttributesFile(&oa, &b) == (NTSTATUS)0xC0000034);   /* STATUS_OBJECT_NAME_NOT_FOUND */
    CHECK(b.Attributes == 0xCDCDCDCD && b.Write.QuadPart == (LONGLONG)0xCDCDCDCDCDCDCDCDull);
    nt_path(path, L"qa dir\\no such dir\\file"); us(&name, path);
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == (NTSTATUS)0xC000003A);   /* STATUS_OBJECT_PATH_NOT_FOUND */
    /* NULL arguments: STATUS_ACCESS_VIOLATION (Windows probes them) */
    nt_path(path, L"qa dir\\a file.txt"); us(&name, path);
    CHECK(pNtQueryAttributesFile(&oa, NULL) == (NTSTATUS)0xC0000005);
    CHECK(pNtQueryAttributesFile(NULL, &b) == (NTSTATUS)0xC0000005);
    CHECK(pNtQueryFullAttributesFile(&oa, NULL) == (NTSTATUS)0xC0000005);
    /* review 258 L3: bad, read-only and too short pointers are STATUS_ACCESS_VIOLATION too (they faulted), the output
     * untouched; a buffer that ends exactly at an inaccessible page is enough */
    CHECK(pNtQueryAttributesFile((OA *)(ULONG_PTR)8, &b) == (NTSTATUS)0xC0000005);
    CHECK(pNtQueryAttributesFile(&oa, (void *)(ULONG_PTR)8) == (NTSTATUS)0xC0000005);
    BYTE *pg = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp;
    CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp));
    if (pg) {
        memset(pg, 0xEE, 0x1000);
        CHECK(pNtQueryAttributesFile(&oa, pg + 0x1000 - 40) == 0 && ((ULONG *)(pg + 0x1000 - 8))[0] == FILE_ATTRIBUTE_ARCHIVE);
        CHECK(pNtQueryFullAttributesFile(&oa, pg + 0x1000 - 56) == 0 && *(LONGLONG *)(pg + 0x1000 - 16) == 8);
        memset(pg, 0xEE, 0x1000);
        CHECK(pNtQueryAttributesFile(&oa, pg + 0x1000 - 39) == (NTSTATUS)0xC0000005 && pg[0x1000 - 39] == 0xEE);
        CHECK(pNtQueryFullAttributesFile(&oa, pg + 0x1000 - 40) == (NTSTATUS)0xC0000005 && pg[0x1000 - 40] == 0xEE);
        CHECK(VirtualProtect(pg, 0x1000, PAGE_READONLY, &oldp));
        CHECK(pNtQueryAttributesFile(&oa, pg) == (NTSTATUS)0xC0000005 && pg[0] == 0xEE);
        OA *oa_end = (OA *)(pg + 0x1000 - sizeof(OA) + 1);   /* an OBJECT_ATTRIBUTES running into the inaccessible page */
        CHECK(pNtQueryAttributesFile(oa_end, &b) == (NTSTATUS)0xC0000005);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    /* review 258 L2: a directory has no size (EndOfFile and AllocationSize 0, not the host's 4096) */
    nt_path(path, L"qa dir"); us(&name, path);
    memset(&fl, 0xAB, sizeof fl);
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0 && (fl.Attributes & FILE_ATTRIBUTE_DIRECTORY) && fl.Eof.QuadPart == 0 && fl.Alloc.QuadPart == 0);
    HANDLE dh = CreateFileW(L"qa dir", FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    struct { LARGE_INTEGER Creation, Access, Write, Change, Alloc, Eof; ULONG Attributes, pad; } nf;
    IOSB qio;
    CHECK(dh != INVALID_HANDLE_VALUE && NtQueryInformationFile(dh, &qio, &nf, sizeof nf, 34 /* FileNetworkOpenInformation */) == 0 &&
          nf.Eof.QuadPart == 0 && nf.Alloc.QuadPart == 0);
    /* a name relative to RootDirectory; a trailing backslash after a file name is no name (STATUS_OBJECT_NAME_INVALID), after a directory it is */
    OA roa = { sizeof roa, dh, &name, 0x40 };
    us(&name, L"a file.txt");
    CHECK(pNtQueryFullAttributesFile(&roa, &fl) == 0 && fl.Eof.QuadPart == 8);
    us(&name, L"no such file");
    CHECK(pNtQueryFullAttributesFile(&roa, &fl) == (NTSTATUS)0xC0000034);
    CloseHandle(dh);
    nt_path(path, L"qa dir\\a file.txt\\"); us(&name, path);
    CHECK(pNtQueryAttributesFile(&oa, &b) == (NTSTATUS)0xC0000103);
    nt_path(path, L"qa dir\\"); us(&name, path);
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0 && (b.Attributes & FILE_ATTRIBUTE_DIRECTORY));
    /* review 258 L1: a delete-pending file is STATUS_DELETE_PENDING (was STATUS_ACCESS_DENIED), gone after the last close */
    nt_path(path, L"qa dir\\a file.txt"); us(&name, path);
    h = CreateFileW(L"qa dir\\a file.txt", DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    FILE_DISPOSITION_INFO di = { TRUE };
    CHECK(h != INVALID_HANDLE_VALUE && SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof di));
    memset(&b, 0xCD, sizeof b);
    CHECK(pNtQueryAttributesFile(&oa, &b) == (NTSTATUS)0xC0000056 && b.Attributes == 0xCDCDCDCD);
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == (NTSTATUS)0xC0000056);
    CloseHandle(h);
    CHECK(pNtQueryAttributesFile(&oa, &b) == (NTSTATUS)0xC0000034);
    DeleteFileW(L"qa dir\\a file.txt");
    RemoveDirectoryW(L"qa dir");
}
/* "qattr DIR" (run_tests.sh made DIR with host objects a Windows program cannot make): a FIFO answers without blocking
 * (review 258 L1: the open waited for a writer), a directory without read permission answers (the open failed with
 * STATUS_ACCESS_DENIED), a file symlink gives its target's attributes; a directory and a dangling symlink are reparse
 * points as on Windows (the name itself, not followed: bug, it was a missing name and a plain directory). Opened with
 * FILE_OPEN_REPARSE_POINT they are the link: FileAttributeTagInformation, FSCTL_GET_REPARSE_POINT (NtFsControlFile). */
static int query_attributes_host(const char *dir)
{
    NTF(NTSTATUS, NtQueryAttributesFile, OA *, void *);
    NTF(NTSTATUS, NtQueryFullAttributesFile, OA *, void *);
    if (!pNtQueryAttributesFile || !pNtQueryFullAttributesFile) return 1;
    struct { LARGE_INTEGER Creation, Access, Write, Change; ULONG Attributes, pad; } b;
    struct { LARGE_INTEGER Creation, Access, Write, Change, Alloc, Eof; ULONG Attributes, pad; } fl;
    WCHAR path[600]; USTR name; OA oa = { sizeof oa, NULL, &name, 0x40 };
#define QPATH(leaf) do { swprintf(path, 600, L"\\??\\%hs\\%ls", dir, leaf); for (WCHAR *q = path; *q; q++) if (*q == L'/') *q = L'\\'; us(&name, path); } while (0)
    QPATH(L"fifo");
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0 && !(b.Attributes & FILE_ATTRIBUTE_DIRECTORY));
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0 && fl.Eof.QuadPart == 0);
    QPATH(L"locked");
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0 && (b.Attributes & FILE_ATTRIBUTE_DIRECTORY));
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0 && fl.Eof.QuadPart == 0 && fl.Alloc.QuadPart == 0);
    QPATH(L"link");
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0 && fl.Eof.QuadPart == 5 && !(fl.Attributes & FILE_ATTRIBUTE_DIRECTORY));
    QPATH(L"dangling");
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0 && b.Attributes == 0x420);   /* ARCHIVE | REPARSE_POINT */
    CHECK(pNtQueryFullAttributesFile(&oa, &fl) == 0 && fl.Eof.QuadPart == 0 && fl.Attributes == 0x420);
    NTF(NTSTATUS, NtCreateFile, HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtQueryInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtFsControlFile, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtClose, HANDLE);
    if (!pNtCreateFile || !pNtQueryInformationFile || !pNtFsControlFile || !pNtClose) return 1;
    IOSB io; HANDLE h; ULONG tag[2]; BYTE rp[512];
    CHECK(pNtCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1 /* FILE_OPEN */, 0, NULL, 0) == (NTSTATUS)0xC0000034);   /* followed: nothing there */
    CHECK(pNtCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1, 0x200000 /* FILE_OPEN_REPARSE_POINT */, NULL, 0) == 0);
    if (h) {
        CHECK(pNtQueryInformationFile(h, &io, tag, sizeof tag, 35) == 0 && tag[0] == 0x420 && tag[1] == 0xA000000C);
        CHECK(pNtFsControlFile(h, NULL, NULL, NULL, &io, 0x900A8, NULL, 0, rp, 4) == (NTSTATUS)0xC0000023);   /* STATUS_BUFFER_TOO_SMALL: no header */
        CHECK(pNtFsControlFile(h, NULL, NULL, NULL, &io, 0x900A8, NULL, 0, rp, 27) == (NTSTATUS)0xC0000023);   /* under sizeof(REPARSE_GUID_DATA_BUFFER) (Win11) */
        CHECK(pNtFsControlFile(h, NULL, NULL, NULL, &io, 0x900A8, NULL, 0, rp, 28) == (NTSTATUS)0x80000005 && io.Information == 28);   /* BUFFER_OVERFLOW */
        CHECK(pNtFsControlFile(h, NULL, NULL, NULL, &io, 0x900A8, NULL, 0, rp, sizeof rp) == 0 && io.Information == 20 + 2 * 2 * 7 &&
              *(ULONG *)rp == 0xA000000C && *(USHORT *)(rp + 4) == 12 + 28 && *(ULONG *)(rp + 16) == 1 /* SYMLINK_FLAG_RELATIVE */ &&
              *(USHORT *)(rp + 14) == 14 && !memcmp(rp + 20, L"nowhere", 14) && !memcmp(rp + 20 + *(USHORT *)(rp + 8), L"nowhere", 14));
        pNtClose(h);
    }
    QPATH(L"dlink");
    CHECK(pNtQueryAttributesFile(&oa, &b) == 0 && b.Attributes == 0x410);   /* DIRECTORY | REPARSE_POINT (bug: 0x10, followed) */
    CHECK(pNtCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1, 0, NULL, 0) == 0);   /* followed: the target directory */
    if (h) {
        CHECK(pNtQueryInformationFile(h, &io, tag, sizeof tag, 35) == 0 && tag[0] == 0x10 && tag[1] == 0);
        CHECK(pNtFsControlFile(h, NULL, NULL, NULL, &io, 0x900A8, NULL, 0, rp, sizeof rp) == (NTSTATUS)0xC0000275);   /* NOT_A_REPARSE_POINT */
        pNtClose(h);
    }
    CHECK(pNtCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1, 0x200000, NULL, 0) == 0);
    if (h) {
        CHECK(pNtQueryInformationFile(h, &io, tag, sizeof tag, 35) == 0 && tag[0] == 0x410 && tag[1] == 0xA000000C);
        CHECK(pNtQueryInformationFile(h, &io, tag, 7, 35) == (NTSTATUS)0xC0000004);   /* INFO_LENGTH_MISMATCH */
        pNtClose(h);
    }
#undef QPATH
    printf(fails ? "NTDLL QATTR FAIL\n" : "NTDLL QATTR OK\n");
    return fails;
}

/* ---- ntdll!__chkstk (x64) / _chkstk & _alloca_probe (i386) ---- */
#ifdef _WIN64
typedef struct {
    void *fn;
    unsigned long long size;
    unsigned long long in_flags;
    unsigned long long rax, rcx, rdx, r8, r9, r10, r11, flags, sp_before, sp_after;
} chkstk64_state;

static __attribute__((noinline)) void run_chkstk64(chkstk64_state *s)
{
    __asm__ __volatile__(
        "pushfq\n\t"
        "andq $-0x08d6, (%%rsp)\n\t"
        "movq 16(%%rbx), %%rax\n\t"
        "orq %%rax, (%%rsp)\n\t"
        "popfq\n\t"
        "movq 8(%%rbx), %%rax\n\t"
        "movabs $0x1122334455667788, %%rcx\n\t"
        "movabs $0x99aabbccddeeff01, %%rdx\n\t"
        "movabs $0x0203040506070809, %%r8\n\t"
        "movabs $0x1020304050607080, %%r9\n\t"
        "movabs $0xa1b2c3d4e5f60718, %%r10\n\t"
        "movabs $0xf0e1d2c3b4a59687, %%r11\n\t"
        "movq %%rsp, 88(%%rbx)\n\t"
        "call *0(%%rbx)\n\t"
        "movq %%rsp, 96(%%rbx)\n\t"
        "pushfq\n\t"
        "movq %%rax, 24(%%rbx)\n\t"
        "movq %%rcx, 32(%%rbx)\n\t"
        "movq %%rdx, 40(%%rbx)\n\t"
        "movq %%r8,  48(%%rbx)\n\t"
        "movq %%r9,  56(%%rbx)\n\t"
        "movq %%r10, 64(%%rbx)\n\t"
        "movq %%r11, 72(%%rbx)\n\t"
        "popq 80(%%rbx)\n\t"
        :
        : "b"(s)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
}

static __attribute__((noinline)) void run_chkstk64_sp(chkstk64_state *s, void *custom_sp)
{
    __asm__ __volatile__(
        "movq %%rsp, %%r12\n\t"
        "movq %1, %%rsp\n\t"
        "pushfq\n\t"
        "andq $-0x08d6, (%%rsp)\n\t"
        "movq 16(%%rbx), %%rax\n\t"
        "orq %%rax, (%%rsp)\n\t"
        "popfq\n\t"
        "movq 8(%%rbx), %%rax\n\t"
        "movabs $0x1122334455667788, %%rcx\n\t"
        "movabs $0x99aabbccddeeff01, %%rdx\n\t"
        "movabs $0x0203040506070809, %%r8\n\t"
        "movabs $0x1020304050607080, %%r9\n\t"
        "movabs $0xa1b2c3d4e5f60718, %%r10\n\t"
        "movabs $0xf0e1d2c3b4a59687, %%r11\n\t"
        "movq %%rsp, 88(%%rbx)\n\t"
        "call *0(%%rbx)\n\t"
        "movq %%rsp, 96(%%rbx)\n\t"
        "pushfq\n\t"
        "movq %%rax, 24(%%rbx)\n\t"
        "movq %%rcx, 32(%%rbx)\n\t"
        "movq %%rdx, 40(%%rbx)\n\t"
        "movq %%r8,  48(%%rbx)\n\t"
        "movq %%r9,  56(%%rbx)\n\t"
        "movq %%r10, 64(%%rbx)\n\t"
        "movq %%r11, 72(%%rbx)\n\t"
        "popq 80(%%rbx)\n\t"
        "movq %%r12, %%rsp\n\t"
        :
        : "b"(s), "r"(custom_sp)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "cc", "memory");
}
#else
typedef struct {
    void *fn;
    unsigned int size;
    unsigned int in_flags;
    unsigned int eax, ecx, edx, flags, sp_before, sp_after;
} chkstk32_state;

static __attribute__((noinline)) void run_chkstk32(chkstk32_state *s)
{
    __asm__ __volatile__(
        "pushfl\n\t"
        "andl $-0x08d6, (%%esp)\n\t"
        "movl 8(%%esi), %%eax\n\t"
        "orl %%eax, (%%esp)\n\t"
        "popfl\n\t"
        "movl 4(%%esi), %%eax\n\t"
        "movl $0x11223344, %%ecx\n\t"
        "movl $0x55667788, %%edx\n\t"
        "movl %%esp, 28(%%esi)\n\t"
        "call *0(%%esi)\n\t"
        "movl %%esp, 32(%%esi)\n\t"
        "pushfl\n\t"
        "movl %%eax, 12(%%esi)\n\t"
        "movl %%ecx, 16(%%esi)\n\t"
        "movl %%edx, 20(%%esi)\n\t"
        "popl 24(%%esi)\n\t"
        "movl 28(%%esi), %%esp\n\t"
        :
        : "S"(s)
        : "eax", "ecx", "edx", "cc", "memory");
}

static __attribute__((noinline)) void run_chkstk32_sp(chkstk32_state *s, void *custom_sp)
{
    __asm__ __volatile__(
        "movl %%esp, %%edi\n\t"
        "movl %%ebx, %%esp\n\t"
        "pushfl\n\t"
        "andl $-0x08d6, (%%esp)\n\t"
        "movl 8(%%esi), %%eax\n\t"
        "orl %%eax, (%%esp)\n\t"
        "popfl\n\t"
        "movl 4(%%esi), %%eax\n\t"
        "movl $0x11223344, %%ecx\n\t"
        "movl $0x55667788, %%edx\n\t"
        "movl %%esp, 28(%%esi)\n\t"
        "call *0(%%esi)\n\t"
        "movl %%esp, 32(%%esi)\n\t"
        "pushfl\n\t"
        "movl %%eax, 12(%%esi)\n\t"
        "movl %%ecx, 16(%%esi)\n\t"
        "movl %%edx, 20(%%esi)\n\t"
        "popl 24(%%esi)\n\t"
        "movl %%edi, %%esp\n\t"
        :
        : "S"(s), "b"(custom_sp)
        : "eax", "ecx", "edx", "edi", "cc", "memory");
}
#endif

static __attribute__((noinline)) void fill_below_stack(void)
{
    unsigned char buf[0x16000];
    memset(buf, 0xA5, sizeof buf);
    __asm__ __volatile__("" : : "r"(buf) : "memory");
}

static DWORD WINAPI chkstk_worker(void *arg)
{
    (void)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    volatile int anchor = 0;
    uintptr_t sp_page = ((uintptr_t)&anchor) & ~(uintptr_t)0xFFF;
    unsigned char *p1 = (unsigned char *)(sp_page - 0x8000);
    unsigned char *p2 = (unsigned char *)(sp_page - 0x12000);
#ifdef _WIN64
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    void *fns[3] = { (void *)GetProcAddress(nt, "__chkstk"), (void *)GetProcAddress(k32, "__chkstk"),
                     kb ? (void *)GetProcAddress(kb, "__chkstk") : NULL };
    CHECK(fns[0] != NULL && fns[1] != NULL && (!kb || fns[2] != NULL));
    for (int f = 0; f < 3; f++) {
        if (!fns[f]) continue;
        unsigned long long sizes[] = { 0, 1, 123, 4096, 4104, 0x14000 };
        unsigned long long fls[] = { 0x08d5, 0 };
        for (size_t si = 0; si < sizeof sizes / sizeof sizes[0]; si++) {
            for (size_t fi = 0; fi < 2; fi++) {
                if (sizes[si] == 0x14000) {
                    fill_below_stack();
                    DWORD old1 = 0, old2 = 0;
                    MEMORY_BASIC_INFORMATION m1 = {0}, m2 = {0};
                    CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE | PAGE_GUARD, &old1));
                    CHECK(VirtualProtect(p2, 4096, PAGE_READWRITE | PAGE_GUARD, &old2));
                    CHECK(VirtualQuery(p1, &m1, sizeof m1) && (m1.Protect & PAGE_GUARD));
                    CHECK(VirtualQuery(p2, &m2, sizeof m2) && (m2.Protect & PAGE_GUARD));
                }
                chkstk64_state st;
                memset(&st, 0, sizeof st);
                st.fn = fns[f]; st.size = sizes[si]; st.in_flags = fls[fi];
                run_chkstk64(&st);
                CHECK(st.sp_before == st.sp_after);
                CHECK(st.rax == sizes[si]);
                CHECK(st.rcx == 0x1122334455667788ULL);
                CHECK(st.rdx == 0x99aabbccddeeff01ULL);
                CHECK(st.r8  == 0x0203040506070809ULL);
                CHECK(st.r9  == 0x1020304050607080ULL);
                CHECK(st.r10 == 0xa1b2c3d4e5f60718ULL);
                CHECK(st.r11 == 0xf0e1d2c3b4a59687ULL);
                CHECK((st.flags & 0x08d5ULL) == fls[fi]);
                if (sizes[si] == 0x14000) {
                    MEMORY_BASIC_INFORMATION m1 = {0}, m2 = {0};
                    CHECK(VirtualQuery(p1, &m1, sizeof m1) && !(m1.Protect & PAGE_GUARD));
                    CHECK(VirtualQuery(p2, &m2, sizeof m2) && !(m2.Protect & PAGE_GUARD));
                    int intact = 1;
                    for (int k = 0; k < 4096; k++) if (p1[k] != 0xA5 || p2[k] != 0xA5) { intact = 0; break; }
                    CHECK(intact);
                    DWORD old = 0;
                    VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
                    VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
                }
            }
        }
    }
    /* M1 (x64): retryable vm == 3 fault (SEC_RESERVE cross-view commit) during __chkstk retries transparently */
    {
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 16384, NULL);
        CHECK(hm != NULL);
        if (hm && fns[0]) {
            unsigned char *v1 = (unsigned char *)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 16384);
            unsigned char *v2 = (unsigned char *)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 16384);
            CHECK(v1 && v2);
            if (v1 && v2) {
                CHECK(VirtualAlloc(v1 + 8192, 8192, MEM_COMMIT, PAGE_READWRITE) != NULL);
                CHECK(VirtualAlloc(v2, 8192, MEM_COMMIT, PAGE_READWRITE) != NULL);
                v2[0] = 0x5A; v2[4096] = 0xA5;
                chkstk64_state st;
                memset(&st, 0, sizeof st);
                st.fn = fns[0]; st.size = 0x2000; st.in_flags = 0x0845;
                run_chkstk64_sp(&st, v1 + 16384 - 16);
                CHECK(st.sp_before == (unsigned long long)(uintptr_t)(v1 + 16384 - 16));
                CHECK(st.sp_after == st.sp_before);
                CHECK(st.rax == 0x2000ULL && (st.flags & 0x08d5ULL) == 0x0845ULL);
                CHECK(v1[4096] == 0xA5);
            }
            if (v2) UnmapViewOfFile(v2);
            if (v1) UnmapViewOfFile(v1);
            CloseHandle(hm);
        }
    }
#else
    (void)k32;
    void *fns[2] = { (void *)GetProcAddress(nt, "_chkstk"), (void *)GetProcAddress(nt, "_alloca_probe") };
    CHECK(fns[0] != NULL && fns[1] != NULL);
    for (int f = 0; f < 2; f++) {
        if (!fns[f]) continue;
        unsigned int sizes[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 20, 23, 24, 4096, 0x14000 };
        unsigned int fls[] = { 0x08d5, 0 };
        for (size_t si = 0; si < sizeof sizes / sizeof sizes[0]; si++) {
            for (size_t fi = 0; fi < 2; fi++) {
                if (sizes[si] == 0x14000) {
                    fill_below_stack();
                    DWORD old1 = 0, old2 = 0;
                    MEMORY_BASIC_INFORMATION m1 = {0}, m2 = {0};
                    CHECK(VirtualProtect(p1, 4096, PAGE_READWRITE | PAGE_GUARD, &old1));
                    CHECK(VirtualProtect(p2, 4096, PAGE_READWRITE | PAGE_GUARD, &old2));
                    CHECK(VirtualQuery(p1, &m1, sizeof m1) && (m1.Protect & PAGE_GUARD));
                    CHECK(VirtualQuery(p2, &m2, sizeof m2) && (m2.Protect & PAGE_GUARD));
                }
                chkstk32_state st;
                memset(&st, 0, sizeof st);
                st.fn = fns[f]; st.size = sizes[si]; st.in_flags = fls[fi];
                run_chkstk32(&st);
                CHECK(st.sp_before - st.sp_after == sizes[si]);
                CHECK(st.eax == sizes[si]);
                CHECK(st.ecx == 0x11223344u);
                CHECK(st.edx == 0x55667788u);
                CHECK((st.flags & 0x08d5u) == fls[fi]);
                if (sizes[si] == 0x14000) {
                    MEMORY_BASIC_INFORMATION m1 = {0}, m2 = {0};
                    CHECK(VirtualQuery(p1, &m1, sizeof m1) && !(m1.Protect & PAGE_GUARD));
                    CHECK(VirtualQuery(p2, &m2, sizeof m2) && !(m2.Protect & PAGE_GUARD));
                    DWORD old = 0;
                    VirtualProtect(p1, 4096, PAGE_READWRITE, &old);
                    VirtualProtect(p2, 4096, PAGE_READWRITE, &old);
                }
            }
        }
    }
    /* L5 (i386): size = 12 near a PAGE_GUARD page boundary must NOT touch target - 16 on the page below */
    {
        unsigned char *two = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL);
        if (two && fns[0]) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(two, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            void *sp_near = two + 4096 + 24;
            unsigned int out_eax = 0, out_ecx = 0, out_edx = 0, out_sp = 0;
            __asm__ __volatile__(
                "movl %%esp, %%edi\n\t"
                "movl %5, %%esp\n\t"
                "movl $12, %%eax\n\t"
                "movl $0x11223344, %%ecx\n\t"
                "movl $0x55667788, %%edx\n\t"
                "call *%4\n\t"
                "movl %%esp, %3\n\t"
                "movl %%edi, %%esp\n\t"
                : "=a"(out_eax), "=c"(out_ecx), "=d"(out_edx), "=r"(out_sp)
                : "r"(fns[0]), "r"(sp_near)
                : "edi", "cc", "memory");
            CHECK(out_eax == 12u && out_ecx == 0x11223344u && out_edx == 0x55667788u);
            CHECK(out_sp == (unsigned int)(uintptr_t)(two + 4096 + 12));
            MEMORY_BASIC_INFORMATION gm = {0};
            CHECK(VirtualQuery(two, &gm, sizeof gm) && (gm.Protect & PAGE_GUARD));
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }
    /* M1 (i386): retryable vm == 3 fault (SEC_RESERVE cross-view commit) + PAGE_GUARD during _chkstk
     * must retry transparently and adjust ESP to S - EAX (not unwind prematurely to unadjusted S). */
    {
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 16384, NULL);
        CHECK(hm != NULL);
        if (hm && fns[0]) {
            unsigned char *v1 = (unsigned char *)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 16384);
            unsigned char *v2 = (unsigned char *)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 16384);
            CHECK(v1 && v2);
            if (v1 && v2) {
                CHECK(VirtualAlloc(v1 + 8192, 8192, MEM_COMMIT, PAGE_READWRITE) != NULL);
                CHECK(VirtualAlloc(v2, 8192, MEM_COMMIT, PAGE_READWRITE) != NULL);
                chkstk32_state st;
                memset(&st, 0, sizeof st);
                st.fn = fns[0]; st.size = 0x2000; st.in_flags = 0x0845;
                run_chkstk32_sp(&st, v1 + 16384 - 16);
                CHECK(st.sp_before == (unsigned int)(uintptr_t)(v1 + 16384 - 16));
                CHECK(st.sp_after == (unsigned int)(uintptr_t)(v1 + 8192 - 16));
                CHECK(st.eax == 0x2000u && st.ecx == 0x11223344u && st.edx == 0x55667788u);
                CHECK((st.flags & 0x08d5u) == 0x0845u);
                DWORD oldp = 0;
                CHECK(VirtualProtect(v1 + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
                memset(&st, 0, sizeof st);
                st.fn = fns[0]; st.size = 0x2000; st.in_flags = 0x0081;
                run_chkstk32_sp(&st, v1 + 16384 - 16);
                CHECK(st.sp_after == (unsigned int)(uintptr_t)(v1 + 8192 - 16));
                CHECK(st.eax == 0x2000u && st.ecx == 0x11223344u && st.edx == 0x55667788u);
                CHECK((st.flags & 0x08d5u) == 0x0081u);
                MEMORY_BASIC_INFORMATION gm = {0};
                CHECK(VirtualQuery(v1 + 4096, &gm, sizeof gm) && !(gm.Protect & PAGE_GUARD));
            }
            if (v2) UnmapViewOfFile(v2);
            if (v1) UnmapViewOfFile(v1);
            CloseHandle(hm);
        }
    }
#endif
    return 0;
}

static volatile LONG chkstk_so_caught;
static volatile LONG chkstk_av_caught;
static volatile DWORD chkstk_last_code;
static volatile ULONG_PTR chkstk_last_addr;
static volatile ULONG_PTR chkstk_saved_r1;
static volatile ULONG_PTR chkstk_saved_r2;
static volatile ULONG_PTR chkstk_saved_r3;
static volatile ULONG_PTR chkstk_saved_sp;
static volatile DWORD chkstk_saved_fl;
static volatile ULONG_PTR chkstk_fault_op;
static volatile ULONG_PTR chkstk_fault_va;
static CONTEXT chkstk_so_ctx;
static void (*volatile chkstk_so_target)(void);
static void chkstk_so_recover(void) { ExitThread(0); }
static LONG CALLBACK chkstk_so_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != STATUS_STACK_OVERFLOW && code != STATUS_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    chkstk_last_code = code;
    chkstk_last_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
    chkstk_fault_op = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : ~(ULONG_PTR)0;
    chkstk_fault_va = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    if (code == STATUS_STACK_OVERFLOW) InterlockedIncrement(&chkstk_so_caught);
    else InterlockedIncrement(&chkstk_av_caught);
#ifdef _WIN64
    chkstk_saved_r1 = ep->ContextRecord->Rax;
    chkstk_saved_r2 = ep->ContextRecord->R10;
    chkstk_saved_r3 = ep->ContextRecord->R11;
    chkstk_saved_sp = ep->ContextRecord->Rsp;
    chkstk_saved_fl = ep->ContextRecord->EFlags;
    ep->ContextRecord->Rsp = (chkstk_so_ctx.Rsp & ~(ULONG_PTR)15) - 8;
    ep->ContextRecord->Rip = (ULONG_PTR)chkstk_so_target;
#else
    chkstk_saved_r1 = ep->ContextRecord->Eax;
    chkstk_saved_r2 = ep->ContextRecord->Ecx;
    chkstk_saved_r3 = ep->ContextRecord->Edx;
    chkstk_saved_sp = ep->ContextRecord->Esp;
    chkstk_saved_fl = ep->ContextRecord->EFlags;
    ep->ContextRecord->Esp = (chkstk_so_ctx.Esp & ~(ULONG_PTR)15) - 4;
    ep->ContextRecord->Eip = (ULONG_PTR)chkstk_so_target;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void chkstk_second_overflow_stage2(void)
{
    /* Second overflow without _resetstkoflw (unarmed stack_guard): must deliver STATUS_ACCESS_VIOLATION, not host SIGSEGV. */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    chkstk_so_target = chkstk_so_recover;
#ifdef _WIN64
    void *fn = (void *)GetProcAddress(nt, "__chkstk");
    chkstk64_state st; memset(&st, 0, sizeof st); st.fn = fn; st.size = ~0ULL;
    run_chkstk64(&st);
#else
    void *fn = (void *)GetProcAddress(nt, "_chkstk");
    chkstk32_state st; memset(&st, 0, sizeof st); st.fn = fn; st.size = 0xFFFFFFFFu;
    run_chkstk32(&st);
#endif
    ExitThread(2);
}

static DWORD WINAPI chkstk_overflow_worker(void *arg)
{
    int two_stage = (int)(intptr_t)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlCaptureContext(&chkstk_so_ctx);
    chkstk_so_target = two_stage ? chkstk_second_overflow_stage2 : chkstk_so_recover;
#ifdef _WIN64
    void *fn = (void *)GetProcAddress(nt, "__chkstk");
    if (!fn) return 3;
    chkstk64_state st;
    memset(&st, 0, sizeof st);
    st.fn = fn; st.size = ~0ULL;
    run_chkstk64(&st);
#else
    void *fn = (void *)GetProcAddress(nt, "_chkstk");
    if (!fn) return 3;
    chkstk32_state st;
    memset(&st, 0, sizeof st);
    st.fn = fn; st.size = 0xFFFFFFFFu;
    run_chkstk32(&st);
#endif
    return 2;
}

/* H1 Case 1: caller RSP/ESP within prologue push depth of TEB.StackLimit. */
static DWORD WINAPI chkstk_near_limit_worker(void *arg)
{
    size_t delta = (size_t)(uintptr_t)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlCaptureContext(&chkstk_so_ctx);
    chkstk_so_target = chkstk_so_recover;
    uintptr_t limit = (uintptr_t)((NT_TIB *)NtCurrentTeb())->StackLimit;
    /* On a Windows-layout growable VM stack (DeallocationStack well below initial StackLimit; Windows 11 26100 on x86,
     * too: q1440.place.*.thread_CreateThread), grow the guard down to the overflow threshold first so a 0x2000 probe
     * from StackLimit+delta triggers overflow. */
    uintptr_t dealloc = *(uintptr_t *)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C) /* DeallocationStack */);
    if (dealloc && limit > dealloc + 0x10000) {
        while (limit > dealloc + 0x9000) {
            uintptr_t prev = limit;
            (void)*(volatile char *)(limit - 0x1000);
            limit = (uintptr_t)((NT_TIB *)NtCurrentTeb())->StackLimit;
            if (limit >= prev) break;
        }
    }
    uintptr_t near_sp = limit + delta;
#ifdef _WIN64
    void *fn = (void *)GetProcAddress(nt, "__chkstk");
    if (!fn) return 3;
    __asm__ __volatile__(
        "movq %0, %%rsp\n\t"
        "movq $0x2000, %%rax\n\t"
        "movabs $0xaa11223344556677, %%r10\n\t"
        "movabs $0xbb8899aabbccddee, %%r11\n\t"
        "call *%1\n\t"
        : : "r"(near_sp), "r"(fn) : "rax", "r10", "r11", "memory");
#else
    void *fn = (void *)GetProcAddress(nt, "_chkstk");
    if (!fn) return 3;
    __asm__ __volatile__(
        "movl %0, %%esp\n\t"
        "movl $0x2000, %%eax\n\t"
        "movl $0x13572468, %%ecx\n\t"
        "movl $0x24681357, %%edx\n\t"
        "call *%1\n\t"
        : : "r"(near_sp), "r"(fn) : "eax", "ecx", "edx", "memory");
#endif
    return 2;
}

/* H1 Case 3a: fiber stack overflow via __chkstk / _chkstk. */
static void *chkstk_main_fiber;
static void chkstk_fiber_recover(void) { SwitchToFiber(chkstk_main_fiber); }
static void WINAPI chkstk_fiber_proc(void *arg)
{
    (void)arg;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlCaptureContext(&chkstk_so_ctx);
    chkstk_so_target = chkstk_fiber_recover;
#ifdef _WIN64
    void *fn = (void *)GetProcAddress(nt, "__chkstk");
    chkstk64_state st; memset(&st, 0, sizeof st); st.fn = fn; st.size = 0x80000ULL;
    run_chkstk64(&st);
#else
    void *fn = (void *)GetProcAddress(nt, "_chkstk");
    chkstk32_state st; memset(&st, 0, sizeof st); st.fn = fn; st.size = 0x80000u;
    run_chkstk32(&st);
#endif
    SwitchToFiber(chkstk_main_fiber);
}
static DWORD WINAPI chkstk_fiber_worker(void *arg)
{
    (void)arg;
    chkstk_main_fiber = ConvertThreadToFiber(NULL);
    if (!chkstk_main_fiber) return 3;
    /* (CreateFiber(256 KB) has the reserve of the program's header, 2 MB here, and 512 KB fit: recorded on Windows 11 26100, sweep365
     * q1440.fiber.linked_with_*.CreateFiber(256K) and CreateFiberEx(4K,256K): reserve 40000) */
    void *f = CreateFiberEx(4096, 256 * 1024, 0, chkstk_fiber_proc, NULL);
    if (!f) { ConvertFiberToThread(); return 4; }
    SwitchToFiber(f);
    DeleteFiber(f);
    ConvertFiberToThread();
    return 0;
}

/* H1 Case 3b: unregistered JIT caller invoking __chkstk / _chkstk with overflowing size. */
static void *chkstk_jit_buf;
static DWORD WINAPI chkstk_jit_worker(void *arg)
{
    (void)arg;
    RtlCaptureContext(&chkstk_so_ctx);
    chkstk_so_target = chkstk_so_recover;
    ((void (*)(void))chkstk_jit_buf)();
    return 2;
}

#ifndef _WIN64
/* H1 (i386 recheck): _chkstk with target landing on a PAGE_READONLY / PAGE_READONLY|PAGE_GUARD
 * page (or straddling RW->RO boundary) must unwind cleanly and deliver STATUS_ACCESS_VIOLATION
 * with caller registers, EFLAGS, and ESP intact (never a fatal host SIGSEGV). */
typedef struct {
    void *fn;
    void *sp;
    unsigned int size;
    unsigned int in_flags;
} chkstk_ro_args;

static DWORD WINAPI chkstk_ro_target_worker(void *arg)
{
    chkstk_ro_args *a = (chkstk_ro_args *)arg;
    RtlCaptureContext(&chkstk_so_ctx);
    chkstk_so_target = chkstk_so_recover;
    chkstk32_state st;
    memset(&st, 0, sizeof st);
    st.fn = a->fn; st.size = a->size; st.in_flags = a->in_flags;
    run_chkstk32_sp(&st, a->sp);
    return 2;
}
#endif

static void test_chkstk(void)
{
    HANDLE th = CreateThread(NULL, 512 * 1024, chkstk_worker, NULL, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }
    /* L1: RtlCaptureContext must be -norelay (preserves caller RAX/R10/R11/RFLAGS under TITANIA_RELAY=1/count) */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        void *rc_fns[2] = { (void *)GetProcAddress(nt, "RtlCaptureContext"), (void *)GetProcAddress(k32, "RtlCaptureContext") };
        for (int i = 0; i < 2; i++) {
            if (!rc_fns[i]) continue;
            CONTEXT c;
            memset(&c, 0, sizeof c);
#ifdef _WIN64
            __asm__ __volatile__(
                "movq %0, %%rcx\n\t"
                "movabs $0x123456789abcdef0, %%rax\n\t"
                "movabs $0x0fedcba987654321, %%r10\n\t"
                "movabs $0x55aa55aa55aa55aa, %%r11\n\t"
                "call *%1\n\t"
                : : "r"(&c), "r"(rc_fns[i])
                : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
            CHECK(c.Rax == 0x123456789abcdef0ULL && c.R10 == 0x0fedcba987654321ULL && c.R11 == 0x55aa55aa55aa55aaULL);
#else
            __asm__ __volatile__(
                "pushl %0\n\t"
                "movl $0x12345678, %%eax\n\t"
                "movl $0x9abcdef0, %%ecx\n\t"
                "movl $0x55aa33cc, %%edx\n\t"
                "call *%1\n\t"
                : : "r"(&c), "r"(rc_fns[i])
                : "eax", "ecx", "edx", "cc", "memory");
            CHECK(c.Eax == 0x12345678u && c.Ecx == 0x9abcdef0u && c.Edx == 0x55aa33ccu);
#endif
        }
    }
    /* Underflow/oversized allocation (~0) + second overflow without _resetstkoflw (unarmed stack_guard -> AV) */
    chkstk_so_caught = 0; chkstk_av_caught = 0;
    PVOID veh = AddVectoredExceptionHandler(1, chkstk_so_veh);
    HANDLE th2 = CreateThread(NULL, 512 * 1024, chkstk_overflow_worker, (void *)(intptr_t)1, 0, NULL);
    CHECK(th2 != NULL);
    if (th2) {
        DWORD ec = 99;
        CHECK(WaitForSingleObject(th2, 10000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(th2, &ec) && ec == 0 && chkstk_so_caught == 1 && chkstk_av_caught == 1);
        CloseHandle(th2);
    }
    /* H1 Case 1: caller RSP/ESP within prologue push depth of TEB.StackLimit (depth 0, 1, and 2) */
#ifdef _WIN64
    size_t deltas[3] = { 8, 16, 24 };
#else
    size_t deltas[3] = { 4, 8, 12 };
#endif
    for (int d = 0; d < 3; d++) {
        chkstk_so_caught = 0; chkstk_av_caught = 0; chkstk_saved_r1 = chkstk_saved_r2 = chkstk_saved_r3 = 0;
        HANDLE thn = CreateThread(NULL, 512 * 1024, chkstk_near_limit_worker, (void *)(uintptr_t)deltas[d], 0, NULL);
        CHECK(thn != NULL);
        if (thn) {
            DWORD ec = 99;
            CHECK(WaitForSingleObject(thn, 10000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeThread(thn, &ec) && ec == 0 && chkstk_so_caught == 1 && chkstk_av_caught == 0);
#ifdef _WIN64
            CHECK(chkstk_saved_r1 == 0x2000ULL && chkstk_saved_r2 == 0xaa11223344556677ULL && chkstk_saved_r3 == 0xbb8899aabbccddeeULL);
#else
            CHECK(chkstk_saved_r1 == 0x2000u && chkstk_saved_r2 == 0x13572468u && chkstk_saved_r3 == 0x24681357u);
#endif
            CloseHandle(thn);
        }
    }
    /* H1 Case 3a: fiber stack overflow via __chkstk / _chkstk */
    chkstk_so_caught = 0; chkstk_av_caught = 0;
    HANDLE thf = CreateThread(NULL, 512 * 1024, chkstk_fiber_worker, NULL, 0, NULL);
    CHECK(thf != NULL);
    if (thf) {
        DWORD ec = 99;
        CHECK(WaitForSingleObject(thf, 10000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(thf, &ec) && ec == 0 && chkstk_so_caught == 1);
        CloseHandle(thf);
    }
    /* H1 Case 3b: unregistered JIT caller overflow via __chkstk / _chkstk */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        unsigned char *jit = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(jit != NULL);
        if (jit) {
            unsigned char *p = jit;
#ifdef _WIN64
            void *fn = (void *)GetProcAddress(nt, "__chkstk");
            *p++ = 0x48; *p++ = 0xB8; memset(p, 0xFF, 8); p += 8;                 /* movabs $-1, %rax */
            *p++ = 0x48; *p++ = 0xBA; memcpy(p, &fn, 8); p += 8;                  /* movabs $fn, %rdx */
            *p++ = 0xFF; *p++ = 0xD2;                                             /* call *%rdx */
            *p++ = 0xC3;                                                          /* ret */
#else
            void *fn = (void *)GetProcAddress(nt, "_chkstk");
            *p++ = 0xB8; memset(p, 0xFF, 4); p += 4;                              /* mov $-1, %eax */
            *p++ = 0xBA; memcpy(p, &fn, 4); p += 4;                               /* mov $fn, %edx */
            *p++ = 0xFF; *p++ = 0xD2;                                             /* call *%edx */
            *p++ = 0xC3;                                                          /* ret */
#endif
            chkstk_jit_buf = jit;
            chkstk_so_caught = 0; chkstk_av_caught = 0; chkstk_last_addr = 0;
            HANDLE thj = CreateThread(NULL, 512 * 1024, chkstk_jit_worker, NULL, 0, NULL);
            CHECK(thj != NULL);
            if (thj) {
                DWORD ec = 99;
                CHECK(WaitForSingleObject(thj, 10000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeThread(thj, &ec) && ec == 0 && chkstk_so_caught == 1);
                CHECK(chkstk_last_addr >= (ULONG_PTR)jit && chkstk_last_addr < (ULONG_PTR)p);
                CloseHandle(thj);
            }
            VirtualFree(jit, 0, MEM_RELEASE);
        }
    }
#ifndef _WIN64
    /* H1 (i386 recheck): _chkstk target on PAGE_READONLY, PAGE_READONLY|PAGE_GUARD, and RW->RO straddle */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        void *fn = (void *)GetProcAddress(nt, "_chkstk");
        for (int mode = 0; mode < 3; mode++) {
            unsigned char *buf = (unsigned char *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(buf != NULL);
            if (!buf || !fn) { if (buf) VirtualFree(buf, 0, MEM_RELEASE); continue; }
            DWORD oldp = 0;
            chkstk_ro_args a;
            a.fn = fn;
            a.in_flags = 0x0845u;
            ULONG_PTR exp_va = 0;
            if (mode == 0) {
                CHECK(VirtualProtect(buf, 4096, PAGE_READONLY, &oldp));
                a.sp = buf + 12288 - 16;
                a.size = 0x2000u;
                exp_va = (ULONG_PTR)(buf + 4096 - 16);
            } else if (mode == 1) {
                CHECK(VirtualProtect(buf, 4096, PAGE_READONLY | PAGE_GUARD, &oldp));
                a.sp = buf + 12288 - 16;
                a.size = 0x2000u;
                exp_va = (ULONG_PTR)(buf + 4096 - 16);
            } else {
                /* page 0 RW, page 1 RO, pages 2-3 RW: 0(%esp) writes [4092..4095] (RW), 4(%esp) faults at 4096 (RO) */
                CHECK(VirtualProtect(buf + 4096, 4096, PAGE_READONLY, &oldp));
                a.sp = buf + 16384 - 16;
                a.size = 0x3000u - 12u;
                exp_va = (ULONG_PTR)(buf + 4096);
            }
            chkstk_so_caught = 0; chkstk_av_caught = 0;
            chkstk_saved_r1 = chkstk_saved_r2 = chkstk_saved_r3 = chkstk_saved_sp = 0;
            chkstk_saved_fl = 0; chkstk_fault_op = 0; chkstk_fault_va = 0;
            HANDLE thr = CreateThread(NULL, 512 * 1024, chkstk_ro_target_worker, &a, 0, NULL);
            CHECK(thr != NULL);
            if (thr) {
                DWORD ec = 99;
                CHECK(WaitForSingleObject(thr, 10000) == WAIT_OBJECT_0);
                CHECK(GetExitCodeThread(thr, &ec) && ec == 0 && chkstk_av_caught == 1 && chkstk_so_caught == 0);
                CHECK(chkstk_saved_r1 == a.size && chkstk_saved_r2 == 0x11223344u && chkstk_saved_r3 == 0x55667788u);
                CHECK(chkstk_saved_sp == (ULONG_PTR)a.sp);
                CHECK((chkstk_saved_fl & 0x08d5u) == a.in_flags);
                CHECK(chkstk_fault_op == 1 && chkstk_fault_va == exp_va);
                if (mode == 1) {
                    MEMORY_BASIC_INFORMATION gm = {0};
                    CHECK(VirtualQuery(buf, &gm, sizeof gm) && gm.Protect == PAGE_READONLY);
                }
                CloseHandle(thr);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }
#endif
    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ---- ntdll / advapi32 MD5Init, MD5Update, MD5Final (RFC 1321 + Windows MD5_CTX state) ---- */
typedef struct {
    unsigned int i[2];
    unsigned int buf[4];
    unsigned char in[64];
    unsigned char digest[16];
} test_md5_ctx;

static void md5_hex(const unsigned char d[16], char out[33])
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) { out[i * 2] = hx[d[i] >> 4]; out[i * 2 + 1] = hx[d[i] & 15]; }
    out[32] = 0;
}

static void test_md5(void)
{
    HMODULE mods[2] = { GetModuleHandleA("ntdll.dll"), LoadLibraryA("advapi32.dll") };
    static const struct { const char *msg; const char *hex; } vecs[] = {
        { "", "d41d8cd98f00b204e9800998ecf8427e" },
        { "a", "0cc175b9c0f1b6a831c399e269772661" },
        { "abc", "900150983cd24fb0d6963f7d28e17f72" },
        { "message digest", "f96b697d7cb7938d525a2f31aaf161d0" },
        { "abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b" },
        { "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f" },
        { "12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a" },
    };
    for (int m = 0; m < 2; m++) {
        CHECK(mods[m] != NULL);
        if (!mods[m]) continue;
        void (WINAPI *pInit)(void *) = (void *)GetProcAddress(mods[m], "MD5Init");
        void (WINAPI *pUpdate)(void *, const unsigned char *, unsigned int) = (void *)GetProcAddress(mods[m], "MD5Update");
        void (WINAPI *pFinal)(void *) = (void *)GetProcAddress(mods[m], "MD5Final");
        CHECK(pInit && pUpdate && pFinal);
        if (!pInit || !pUpdate || !pFinal) continue;
        /* RFC 1321 single-shot & byte-by-byte incremental vectors */
        for (size_t v = 0; v < sizeof vecs / sizeof vecs[0]; v++) {
            test_md5_ctx c1, c2;
            char h1[33], h2[33];
            size_t len = strlen(vecs[v].msg);
            memset(&c1, 0xCC, sizeof c1);
            pInit(&c1);
            CHECK(c1.i[0] == 0 && c1.i[1] == 0 && c1.buf[0] == 0x67452301u && c1.buf[1] == 0xefcdab89u &&
                  c1.buf[2] == 0x98badcfeu && c1.buf[3] == 0x10325476u);
            pUpdate(&c1, NULL, 0); /* len == 0 does not dereference data */
            pUpdate(&c1, (const unsigned char *)vecs[v].msg, (unsigned int)len);
            pFinal(&c1);
            md5_hex(c1.digest, h1);
            CHECK(!strcmp(h1, vecs[v].hex));

            pInit(&c2);
            for (size_t k = 0; k < len; k++) pUpdate(&c2, (const unsigned char *)vecs[v].msg + k, 1);
            pFinal(&c2);
            md5_hex(c2.digest, h2);
            CHECK(!strcmp(h2, vecs[v].hex));
        }
        /* Multi-block boundary lengths (55, 56, 63, 64, 65, 128) single-shot vs odd-chunked */
        unsigned char buf[130];
        for (int i = 0; i < (int)sizeof buf; i++) buf[i] = (unsigned char)(i * 37 + 11);
        unsigned int lens[] = { 55, 56, 63, 64, 65, 128 };
        for (size_t li = 0; li < sizeof lens / sizeof lens[0]; li++) {
            test_md5_ctx a, b;
            pInit(&a); pUpdate(&a, buf, lens[li]); pFinal(&a);
            pInit(&b);
            unsigned int off = 0, step = 13;
            while (off < lens[li]) {
                unsigned int chunk = lens[li] - off < step ? lens[li] - off : step;
                pUpdate(&b, buf + off, chunk);
                off += chunk;
            }
            pFinal(&b);
            CHECK(!memcmp(a.digest, b.digest, 16));
        }
        /* Exact Windows intermediate MD5_CTX state (Wine crypt_md5 vector) + unaligned ctx */
        static const unsigned char wmsg[] =
            "In our Life there's If"
            "In our beliefs there's Lie"
            "In our business there is Sin"
            "In our bodies, there is Die";
        static const unsigned char wexp[16] = {
            0x43, 0x03, 0xdd, 0x8c, 0x60, 0xd9, 0x3a, 0x22,
            0x0b, 0x28, 0xd0, 0xb2, 0x65, 0x93, 0xd0, 0x36
        };
        unsigned char raw[sizeof(test_md5_ctx) + 4];
        unsigned char *uctx = raw + 1; /* deliberately unaligned */
        test_md5_ctx snap;
        memset(raw, 0, sizeof raw);
        pInit(uctx);
        pUpdate(uctx, wmsg, (unsigned int)(sizeof wmsg - 1));
        memcpy(&snap, uctx, sizeof snap);
        CHECK(snap.i[0] == 0x338u && snap.i[1] == 0 &&
              snap.buf[0] == 0x068cb64du && snap.buf[1] == 0xb7a05790u &&
              snap.buf[2] == 0x426979eeu && snap.buf[3] == 0xed67e221u);
        pUpdate(uctx, wmsg, (unsigned int)(sizeof wmsg - 1));
        memcpy(&snap, uctx, sizeof snap);
        CHECK(snap.i[0] == 0x670u && snap.i[1] == 0 &&
              snap.buf[0] == 0x2f7afe58u && snap.buf[1] == 0xcc3e9315u &&
              snap.buf[2] == 0x709c465cu && snap.buf[3] == 0xbf6414c8u);
        pFinal(uctx);
        memcpy(&snap, uctx, sizeof snap);
        CHECK(!memcmp(snap.digest, wexp, 16));

        /* 32-bit i[0] bit-count carry into i[1] */
        test_md5_ctx carry_ctx;
        pInit(&carry_ctx);
        carry_ctx.i[0] = 0xFFFFFF80u;
        carry_ctx.i[1] = 0;
        unsigned char zeros32[32] = {0};
        pUpdate(&carry_ctx, zeros32, 32); /* +256 bits = +0x100 */
        CHECK(carry_ctx.i[0] == 0x80u && carry_ctx.i[1] == 1u);

        /* Multi-chunk (> 4096 bytes) single-shot vs incremental */
        unsigned char *big = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, 10000);
        CHECK(big != NULL);
        if (big) {
            for (int i = 0; i < 10000; i++) big[i] = (unsigned char)((i * 73 + 19) & 0xFF);
            test_md5_ctx b1, b2;
            pInit(&b1); pUpdate(&b1, big, 10000); pFinal(&b1);
            pInit(&b2);
            for (unsigned int off = 0; off < 10000; ) {
                unsigned int step = 10000 - off < 137 ? 10000 - off : 137;
                pUpdate(&b2, big + off, step);
                off += step;
            }
            pFinal(&b2);
            CHECK(!memcmp(b1.digest, b2.digest, 16));
            HeapFree(GetProcessHeap(), 0, big);
        }
    }
}

/* ---- RtlPcToFileHeader, LdrFindEntryForAddress & GetModuleHandleEx(FROM_ADDRESS) for builtin & relay addresses ---- */
typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    void *DllBase;
} test_ldr_entry;

static void test_builtin_addr_resolution(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    HMODULE icuuc = LoadLibraryA("icuuc.dll");
    CHECK(nt && k32 && u32 && xi && d3dc && icuuc);
    void *(WINAPI *pc2hdr)(void *, void **) = (void *)GetProcAddress(nt, "RtlPcToFileHeader");
    NTSTATUS (WINAPI *ldr_find)(const void *, test_ldr_entry **) = (void *)GetProcAddress(nt, "LdrFindEntryForAddress");
    CHECK(pc2hdr && ldr_find);
    if (!pc2hdr || !ldr_find || !nt || !k32 || !u32 || !xi || !d3dc || !icuuc) return;

    struct { HMODULE mod; const char *sym; HMODULE from; } cases[] = {
        { nt,    "MD5Init" },
        { nt,    "MD5Update" },
        { nt,    "MD5Final" },
#ifdef _WIN64
        { nt,    "__chkstk" },          /* -norelay: always in Titania text */
#else
        { nt,    "_chkstk" },           /* -norelay: always in Titania text */
#endif
        { nt,    "NtClose" },
        { nt,    "RtlCaptureContext" }, /* -norelay: kernel32 forwards to NTDLL.RtlCaptureContext */
        { k32,   "GetTickCount" },
        { u32,   "GetSystemMetrics" },
        { xi,    "XInputGetState" },    /* family table TT_EXPORTS("xinput") -> xinput1_4.dll */
        { d3dc,  "D3DReflect" },        /* group-name table TT_EXPORTS("d3dcompiler") -> d3dcompiler_47.dll */
        { LoadLibraryA("icu.dll"), "u_austrcpy", icuuc },   /* icuuc forwards to icu.dll (recorded on Windows 26100) */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        void *fn = (void *)GetProcAddress(cases[i].from ? cases[i].from : cases[i].mod, cases[i].sym);
        CHECK(fn != NULL);
        if (!fn) continue;
        void *base = (void *)(ULONG_PTR)0x1234;
        void *ret = pc2hdr(fn, &base);
        CHECK(ret == (void *)cases[i].mod && base == (void *)cases[i].mod);
        /* NULL out-param safety */
        CHECK(pc2hdr(fn, NULL) == (void *)cases[i].mod);
        /* LdrFindEntryForAddress resolves builtin/relay addresses too (L3) */
        test_ldr_entry *le = NULL;
        CHECK(ldr_find(fn, &le) == 0 && le && le->DllBase == (void *)cases[i].mod);

        HMODULE out = NULL;
        CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 (LPCSTR)fn, &out) && out == cases[i].mod);
        out = NULL;
        CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 (LPCWSTR)fn, &out) && out == cases[i].mod);
        /* Refcounted GetModuleHandleExA/W + FreeLibrary */
        out = NULL;
        CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)fn, &out) && out == cases[i].mod);
        if (out) CHECK(FreeLibrary(out));
        out = NULL;
        CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)fn, &out) && out == cases[i].mod);
        if (out) CHECK(FreeLibrary(out));
    }
    /* PIN flag on builtin export */
    {
        void *fn = (void *)GetProcAddress(k32, "GetTickCount");
        HMODULE out = NULL;
        CHECK(fn && GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                                       (LPCSTR)fn, &out) && out == k32);
    }
    /* API set export resolution */
    {
        HMODULE api = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
        CHECK(api != NULL);
        if (api) {
            void *fn = (void *)GetProcAddress(api, "InitializeCriticalSection");
            CHECK(fn != NULL);
            if (fn) {
                void *base = NULL;
                void *ret = pc2hdr(fn, &base);
                CHECK(ret != NULL && ret == base);
                HMODULE out = NULL;
                CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                         (LPCSTR)fn, &out) && out == (HMODULE)base);
                char path[MAX_PATH] = {0};
                CHECK(out && GetModuleFileNameA(out, path, sizeof path) > 0);
            }
            FreeLibrary(api);
        }
    }
    /* Invalid addresses must return NULL / ERROR_MOD_NOT_FOUND / STATUS_NO_MORE_ENTRIES */
    {
        int stack_var = 0;
        void *bad_addrs[] = { NULL, (void *)(ULONG_PTR)0x4, (void *)(ULONG_PTR)0x10, &stack_var };
        for (size_t i = 0; i < sizeof bad_addrs / sizeof bad_addrs[0]; i++) {
            void *base = (void *)(ULONG_PTR)0xdead;
            void *ret = pc2hdr(bad_addrs[i], &base);
            CHECK(ret == NULL && base == NULL);
            test_ldr_entry *le = (test_ldr_entry *)(ULONG_PTR)0xdead;
            CHECK(ldr_find(bad_addrs[i], &le) == (NTSTATUS)0xC0000135);
            HMODULE out = (HMODULE)(ULONG_PTR)0xdead;
            DWORD want_err = bad_addrs[i] == NULL ? ERROR_INVALID_PARAMETER : ERROR_MOD_NOT_FOUND;
            SetLastError(0);
            CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCSTR)bad_addrs[i], &out) && out == NULL && GetLastError() == want_err);
            out = (HMODULE)(ULONG_PTR)0xdead;
            SetLastError(0);
            CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCWSTR)bad_addrs[i], &out) && out == NULL && GetLastError() == want_err);
        }
    }
    FreeLibrary(icuuc);
    FreeLibrary(d3dc);
    FreeLibrary(xi);
    FreeLibrary(u32);
}

/* ---- Fault-safe SEH/VEH-raising ntdll/advapi32 MD5Init, MD5Update, MD5Final ---- */
static void *md5_veh_jb[5];
static volatile int md5_veh_active;
static volatile int md5_veh_continue;
static volatile int md5_veh_count;
static void *volatile md5_veh_unprotect_page;
static volatile DWORD md5_veh_code;
static volatile DWORD md5_veh_nparams;
static volatile ULONG_PTR md5_veh_info0;
static volatile ULONG_PTR md5_veh_info1;
static void *volatile md5_veh_exc_addr;
static volatile ULONG_PTR md5_veh_addrs[4];
static LONG WINAPI md5_av_veh(EXCEPTION_POINTERS *ep)
{
    if (!md5_veh_active) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != STATUS_ACCESS_VIOLATION && code != STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    md5_veh_code = code;
    md5_veh_exc_addr = ep->ExceptionRecord->ExceptionAddress;
    md5_veh_nparams = ep->ExceptionRecord->NumberParameters;
    md5_veh_info0 = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    md5_veh_info1 = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    if (md5_veh_count < 4) md5_veh_addrs[md5_veh_count] = md5_veh_info1;
    md5_veh_count++;
    if (md5_veh_continue) {
        if (code == STATUS_ACCESS_VIOLATION && md5_veh_unprotect_page) {
            DWORD oldp = 0;
            VirtualProtect(md5_veh_unprotect_page, 4096, PAGE_READWRITE, &oldp);
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    md5_veh_active = 0;
    __builtin_longjmp(md5_veh_jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) int md5_catch_init(void (WINAPI *fn)(void *), void *ctx)
{
    md5_veh_code = 0; md5_veh_nparams = 0; md5_veh_info0 = 99; md5_veh_info1 = 0;
    md5_veh_count = 0; md5_veh_unprotect_page = NULL;
    md5_veh_continue = 0; md5_veh_active = 1;
    if (!__builtin_setjmp(md5_veh_jb)) { fn(ctx); md5_veh_active = 0; return 0; }
    return 1;
}
static __attribute__((noinline)) int md5_catch_update(void (WINAPI *fn)(void *, const unsigned char *, unsigned int),
                                                      void *ctx, const unsigned char *data, unsigned int len)
{
    md5_veh_code = 0; md5_veh_nparams = 0; md5_veh_info0 = 99; md5_veh_info1 = 0;
    md5_veh_count = 0; md5_veh_unprotect_page = NULL;
    md5_veh_continue = 0; md5_veh_active = 1;
    if (!__builtin_setjmp(md5_veh_jb)) { fn(ctx, data, len); md5_veh_active = 0; return 0; }
    return 1;
}
static __attribute__((noinline)) int md5_catch_final(void (WINAPI *fn)(void *), void *ctx)
{
    md5_veh_code = 0; md5_veh_nparams = 0; md5_veh_info0 = 99; md5_veh_info1 = 0;
    md5_veh_count = 0; md5_veh_unprotect_page = NULL;
    md5_veh_continue = 0; md5_veh_active = 1;
    if (!__builtin_setjmp(md5_veh_jb)) { fn(ctx); md5_veh_active = 0; return 0; }
    return 1;
}

static void test_md5_seh(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    void (WINAPI *pInit)(void *) = (void *)GetProcAddress(nt, "MD5Init");
    void (WINAPI *pUpdate)(void *, const unsigned char *, unsigned int) = (void *)GetProcAddress(nt, "MD5Update");
    void (WINAPI *pFinal)(void *) = (void *)GetProcAddress(nt, "MD5Final");
    void (WINAPI *pAdvInit)(void *) = adv ? (void *)GetProcAddress(adv, "MD5Init") : NULL;
    CHECK(pInit && pUpdate && pFinal && pAdvInit);
    if (!pInit || !pUpdate || !pFinal || !pAdvInit) return;

    /* Reserve 2 pages, commit only page 0 so page 1 is guaranteed unmapped */
    unsigned char *two = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    unsigned char *ro = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *gp = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *gdata = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two && ro && gp && gdata);
    if (!two || !ro || !gp || !gdata) return;
    CHECK(VirtualAlloc(two, 4096, MEM_COMMIT, PAGE_READWRITE) == two);
    memset(two, 0x41, 4096);
    for (int i = 0; i < 5000; i++) gdata[i] = (unsigned char)((i * 53 + 7) & 0xFF);
    pInit(ro);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));

    PVOID veh = AddVectoredExceptionHandler(1, md5_av_veh);
    CHECK(veh != NULL);

    /* 1. MD5Init((void*)0x4) & MD5Init(NULL) -> write AV at 0x4 / 0x0 (H1), ExceptionAddress inside ntdll.dll */
    void *(WINAPI *pPc2Hdr)(void *, void **) = (void *)GetProcAddress(nt, "RtlPcToFileHeader");
    CHECK(pPc2Hdr != NULL);
    md5_veh_exc_addr = NULL;
    CHECK(md5_catch_init(pInit, (void *)(ULONG_PTR)0x4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == 0x4);
    if (pPc2Hdr) {
        void *fbase = NULL;
        CHECK(md5_veh_exc_addr != NULL && pPc2Hdr(md5_veh_exc_addr, &fbase) == (void *)nt && fbase == (void *)nt);
    }
    CHECK(md5_catch_init(pInit, NULL) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == 0);
    if (pPc2Hdr) CHECK(pPc2Hdr(md5_veh_exc_addr, NULL) == (void *)nt);
#ifdef _WIN64
    /* Non-canonical x64 address (#GP): Windows reports { 0, ~(ULONG_PTR)0 } */
    CHECK(md5_catch_init(pInit, (void *)(ULONG_PTR)0x0000800000000000ULL) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == ~(ULONG_PTR)0);
#endif

    /* 1b. advapi32!MD5Init((void*)0x4) -> write AV at 0x4 */
    CHECK(md5_catch_init(pAdvInit, (void *)(ULONG_PTR)0x4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == 0x4);

    /* 2. MD5Init on PAGE_READONLY -> write AV at ro */
    CHECK(md5_catch_init(pInit, ro) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)ro);

    /* 3. MD5Update bad/NULL ctx (including len == 0, H1) -> read/write AV */
    unsigned char sample[8] = { 't', 'e', 's', 't', 0, 0, 0, 0 };
    CHECK(md5_catch_update(pUpdate, (void *)(ULONG_PTR)0x4, sample, 4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0x4);
    CHECK(md5_catch_update(pUpdate, NULL, sample, 4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0);
    CHECK(md5_catch_update(pUpdate, NULL, NULL, 0) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0);
    CHECK(md5_catch_update(pUpdate, (void *)(ULONG_PTR)0x4, NULL, 0) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0x4);

    /* 4. MD5Update(ro_ctx, ...) with len > 0 and len == 0 (H1) -> write AV at ro */
    CHECK(md5_catch_update(pUpdate, ro, sample, 4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)ro);
    CHECK(md5_catch_update(pUpdate, ro, NULL, 0) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)ro);

    /* 5. MD5Update(&ctx, (void*)0x4 / NULL, 4) -> read AV at 0x4 / 0x0 (H1) */
    test_md5_ctx ctx;
    pInit(&ctx);
    CHECK(md5_catch_update(pUpdate, &ctx, (const unsigned char *)(ULONG_PTR)0x4, 4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0x4);
    pInit(&ctx);
    CHECK(md5_catch_update(pUpdate, &ctx, NULL, 4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0);

    /* 6. MD5Update(&ctx, boundary_unmapped, 16) -> read AV at two + 4096 */
    pInit(&ctx);
    CHECK(md5_catch_update(pUpdate, &ctx, two + 4090, 16) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == (ULONG_PTR)(two + 4096));

    /* 7. MD5Update(&ctx, multi-chunk boundary, 5000) -> read AV at two + 4096 */
    pInit(&ctx);
    CHECK(md5_catch_update(pUpdate, &ctx, two, 5000) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == (ULONG_PTR)(two + 4096));

    /* 8. MD5Final((void*)0x4) & MD5Final(NULL) (H1) -> read AV at 0x4 / 0x0 */
    CHECK(md5_catch_final(pFinal, (void *)(ULONG_PTR)0x4) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0x4);
    CHECK(md5_catch_final(pFinal, NULL) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 0 && md5_veh_info1 == 0);

    /* 9. MD5Final(ro_ctx) -> write AV at ro */
    CHECK(md5_catch_final(pFinal, ro) == 1);
    CHECK(md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)ro);

    /* 10. PAGE_GUARD on ctx caught via longjmp -> STATUS_GUARD_PAGE_VIOLATION once, then succeeds on retry */
    CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(md5_catch_init(pInit, gp) == 1);
    CHECK(md5_veh_code == STATUS_GUARD_PAGE_VIOLATION && md5_veh_nparams == 2 && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)gp);
    CHECK(md5_catch_init(pInit, gp) == 0);

    /* 11. M1: EXCEPTION_CONTINUE_EXECUTION on PAGE_GUARD ctx + multi-page PAGE_GUARD data completes exact digest */
    {
        test_md5_ctx ref;
        pInit(&ref); pUpdate(&ref, gdata, 5000); pFinal(&ref);

        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(VirtualProtect(gdata, 8192, PAGE_READWRITE | PAGE_GUARD, &oldp));
        md5_veh_code = 0; md5_veh_count = 0; md5_veh_unprotect_page = NULL;
        md5_veh_continue = 1; md5_veh_active = 1;
        pInit(gp);
        CHECK(md5_veh_count == 1 && md5_veh_code == STATUS_GUARD_PAGE_VIOLATION && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)gp);

        md5_veh_count = 0; md5_veh_code = 0;
        pUpdate(gp, gdata, 5000);
        CHECK(md5_veh_count == 2 && md5_veh_code == STATUS_GUARD_PAGE_VIOLATION && md5_veh_info0 == 0 &&
              md5_veh_addrs[0] == (ULONG_PTR)gdata && md5_veh_addrs[1] == (ULONG_PTR)(gdata + 4096));

        /* Also test PAGE_READONLY ctx fixed via VirtualProtect in VEH + EXCEPTION_CONTINUE_EXECUTION during MD5Final */
        CHECK(VirtualProtect(gp, 4096, PAGE_READONLY, &oldp));
        md5_veh_count = 0; md5_veh_code = 0; md5_veh_unprotect_page = gp;
        pFinal(gp);
        md5_veh_active = 0; md5_veh_continue = 0; md5_veh_unprotect_page = NULL;
        CHECK(md5_veh_count == 1 && md5_veh_code == STATUS_ACCESS_VIOLATION && md5_veh_info0 == 1 && md5_veh_info1 == (ULONG_PTR)gp);

        test_md5_ctx got;
        memcpy(&got, gp, sizeof got);
        CHECK(!memcmp(got.digest, ref.digest, 16));
    }

    RemoveVectoredExceptionHandler(veh);
    VirtualFree(two, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(gp, 0, MEM_RELEASE);
    VirtualFree(gdata, 0, MEM_RELEASE);
    if (adv) FreeLibrary(adv);
}

/* ---- RtlCreateProcessParameters / Ex / Destroy / Normalize / DeNormalize ---- */
typedef struct { USTR DosPath; HANDLE Handle; } TEST_CURDIR;
typedef struct { USHORT Flags, Length; ULONG TimeStamp; USTR DosPath; } TEST_DL_CURDIR;
typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
#ifdef _WIN64
    ULONG pad0;
#endif
    HANDLE StandardInput, StandardOutput, StandardError;
    TEST_CURDIR CurrentDirectory;
    USTR DllPath, ImagePathName, CommandLine;
    void *Environment;
    ULONG StartingX, StartingY, CountX, CountY, CountCharsX, CountCharsY;
    ULONG FillAttribute, WindowFlags, ShowWindowFlags;
#ifdef _WIN64
    ULONG pad1;
#endif
    USTR WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
    TEST_DL_CURDIR CurrentDirectores[32];
    ULONG_PTR EnvironmentSize, EnvironmentVersion;
    void *PackageDependencyData;
    ULONG ProcessGroupId, LoaderThreads;
} TEST_RUPP;

static void test_process_params(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *create_t)(TEST_RUPP **, const USTR *, const USTR *, const USTR *, const USTR *,
        void *, const USTR *, const USTR *, const USTR *, const USTR *);
    typedef NTSTATUS (WINAPI *create_ex_t)(TEST_RUPP **, const USTR *, const USTR *, const USTR *, const USTR *,
        void *, const USTR *, const USTR *, const USTR *, const USTR *, ULONG);
    typedef NTSTATUS (WINAPI *destroy_t)(TEST_RUPP *);
    typedef TEST_RUPP *(WINAPI *norm_t)(TEST_RUPP *);
    create_t pCreate = (create_t)GetProcAddress(nt, "RtlCreateProcessParameters");
    create_ex_t pCreateEx = (create_ex_t)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    destroy_t pDestroy = (destroy_t)GetProcAddress(nt, "RtlDestroyProcessParameters");
    norm_t pNorm = (norm_t)GetProcAddress(nt, "RtlNormalizeProcessParams");
    norm_t pDeNorm = (norm_t)GetProcAddress(nt, "RtlDeNormalizeProcessParams");
    CHECK(pCreate && pCreateEx && pDestroy && pNorm && pDeNorm);
    if (!pCreate || !pCreateEx || !pDestroy || !pNorm || !pDeNorm) return;

#ifdef _WIN64
    CHECK(offsetof(TEST_RUPP, ImagePathName) == 0x60 && offsetof(TEST_RUPP, CommandLine) == 0x70 &&
          offsetof(TEST_RUPP, Environment) == 0x80 && offsetof(TEST_RUPP, WindowTitle) == 0xB0 &&
          offsetof(TEST_RUPP, EnvironmentSize) == 0x3F0 && sizeof(TEST_RUPP) == 0x410);
#else
    CHECK(offsetof(TEST_RUPP, ImagePathName) == 0x38 && offsetof(TEST_RUPP, CommandLine) == 0x40 &&
          offsetof(TEST_RUPP, Environment) == 0x48 && offsetof(TEST_RUPP, WindowTitle) == 0x70 &&
          offsetof(TEST_RUPP, EnvironmentSize) == 0x290 && sizeof(TEST_RUPP) == 0x2A4);
#endif

    WCHAR img_w[] = L"C:\\Program Files\\App\\test.exe";
    WCHAR dll_w[] = L"C:\\Windows\\System32";
    WCHAR dir_w[] = L"C:\\Work\\";
    WCHAR cmd_w[] = L"\"test.exe\" --flag";
    WCHAR tit_w[] = L"My Window";
    WCHAR dsk_w[] = L"WinSta0\\Default";
    WCHAR shl_w[] = L"shell";
    WCHAR run_w[] = L"rt";
    WCHAR env_w[] = L"TT_PP_A=one\0TT_PP_B=two\0";
    USTR u_img, u_dll, u_dir, u_cmd, u_tit, u_dsk, u_shl, u_run;
    us(&u_img, img_w); us(&u_dll, dll_w); us(&u_dir, dir_w); us(&u_cmd, cmd_w);
    us(&u_tit, tit_w); us(&u_dsk, dsk_w); us(&u_shl, shl_w); us(&u_run, run_w);

    /* 1. RtlCreateProcessParameters: defaults + denormalized (Flags == 0) */
    TEST_RUPP *p = NULL;
    CHECK(pCreate(&p, &u_img, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && p != NULL);
    if (p) {
        SIZE_T hsz = HeapSize(GetProcessHeap(), 0, p);
        CHECK(hsz != (SIZE_T)-1 && p->MaximumLength == p->Length && p->Length >= sizeof(TEST_RUPP) && p->Length < hsz);
        CHECK(p->Flags == 0);
        CHECK(p->CurrentDirectory.DosPath.MaximumLength == MAX_PATH * sizeof(WCHAR));
        CHECK(p->CurrentDirectory.DosPath.Length > 0);
        CHECK(p->DllPath.Buffer == NULL && p->RuntimeData.Buffer == NULL);
        /* While denormalized, non-NULL string buffers are relative offsets < Length */
        ULONG_PTR img_off = (ULONG_PTR)p->ImagePathName.Buffer;
        ULONG_PTR cmd_off = (ULONG_PTR)p->CommandLine.Buffer;
        CHECK(img_off >= sizeof(TEST_RUPP) && img_off < p->Length);
        CHECK(cmd_off >= sizeof(TEST_RUPP) && cmd_off < p->Length);
        /* Environment remains an absolute pointer right after params->Length */
        CHECK(p->Environment != NULL && (BYTE *)p->Environment - (BYTE *)p == (ptrdiff_t)p->Length);
        CHECK(p->EnvironmentSize == hsz - p->Length);

        /* Normalize (and idempotent second call) */
        CHECK(pNorm(p) == p && p->Flags == 1);
        CHECK(pNorm(p) == p && p->Flags == 1);
        CHECK(p->ImagePathName.Length == u_img.Length && !wcscmp(p->ImagePathName.Buffer, img_w));
        CHECK(p->CommandLine.Length == u_img.Length && !wcscmp(p->CommandLine.Buffer, img_w));
        CHECK(p->WindowTitle.Length == 0 && p->WindowTitle.Buffer != NULL && p->WindowTitle.Buffer[0] == 0);
        CHECK(p->DesktopInfo.Length == 0 && p->DesktopInfo.Buffer != NULL && p->DesktopInfo.Buffer[0] == 0);
        CHECK(p->ShellInfo.Length == 0 && p->ShellInfo.Buffer != NULL && p->ShellInfo.Buffer[0] == 0);

        /* DeNormalize round-trip (and idempotent second call) */
        CHECK(pDeNorm(p) == p && p->Flags == 0);
        CHECK(pDeNorm(p) == p && p->Flags == 0);
        CHECK((ULONG_PTR)p->ImagePathName.Buffer == img_off && (ULONG_PTR)p->CommandLine.Buffer == cmd_off);
        CHECK(pDestroy(p) == 0);
    }

    /* 2. RtlCreateProcessParametersEx with RTL_USER_PROC_PARAMS_NORMALIZED (1) and all fields */
    p = NULL;
    CHECK(pCreateEx(&p, &u_img, &u_dll, &u_dir, &u_cmd, env_w, &u_tit, &u_dsk, &u_shl, &u_run, 1) == 0 && p != NULL);
    if (p) {
        CHECK(p->Flags == 1);
        CHECK(p->ImagePathName.Length == u_img.Length && !wcscmp(p->ImagePathName.Buffer, img_w));
        CHECK(p->DllPath.Length == u_dll.Length && !wcscmp(p->DllPath.Buffer, dll_w));
        CHECK(p->CurrentDirectory.DosPath.Length == u_dir.Length && !wcscmp(p->CurrentDirectory.DosPath.Buffer, dir_w));
        CHECK(p->CommandLine.Length == u_cmd.Length && !wcscmp(p->CommandLine.Buffer, cmd_w));
        CHECK(p->WindowTitle.Length == u_tit.Length && !wcscmp(p->WindowTitle.Buffer, tit_w));
        CHECK(p->DesktopInfo.Length == u_dsk.Length && !wcscmp(p->DesktopInfo.Buffer, dsk_w));
        CHECK(p->ShellInfo.Length == u_shl.Length && !wcscmp(p->ShellInfo.Buffer, shl_w));
        CHECK(p->RuntimeData.Length == u_run.Length && !wcscmp(p->RuntimeData.Buffer, run_w));
        CHECK(p->Environment != NULL && !memcmp(p->Environment, env_w, sizeof env_w));
        CHECK(p->EnvironmentSize >= sizeof env_w);
        /* DeNormalize -> Normalize preserves all pointers */
        WCHAR *orig_cmd = p->CommandLine.Buffer;
        CHECK(pDeNorm(p) == p && p->Flags == 0 && (ULONG_PTR)p->CommandLine.Buffer < p->Length);
        CHECK(pNorm(p) == p && p->Flags == 1 && p->CommandLine.Buffer == orig_cmd);
        CHECK(pDestroy(p) == 0);
    }

    /* 3. MaximumLength <= Length gets NUL-termination room (M2) */
    USTR tight = { u_img.Length, 0, img_w };
    p = NULL;
    CHECK(pCreateEx(&p, &tight, NULL, NULL, NULL, env_w, NULL, NULL, NULL, NULL, 1) == 0 && p != NULL);
    if (p) {
        CHECK(p->ImagePathName.Length == u_img.Length && p->ImagePathName.MaximumLength >= u_img.Length + sizeof(WCHAR));
        CHECK(!wcscmp(p->ImagePathName.Buffer, img_w));
        CHECK(pDestroy(p) == 0);
    }
    /* M2a: CurrentDirectory of exact length MAX_PATH (520 bytes) with MaximumLength == 520 must still NUL-terminate */
    {
        WCHAR longdir[MAX_PATH + 1];
        longdir[0] = L'C'; longdir[1] = L':'; longdir[2] = L'\\';
        for (int i = 3; i < MAX_PATH - 1; i++) longdir[i] = L'a';
        longdir[MAX_PATH - 1] = L'\\';
        longdir[MAX_PATH] = 0;
        USTR u_long = { (USHORT)(MAX_PATH * sizeof(WCHAR)), (USHORT)(MAX_PATH * sizeof(WCHAR)), longdir };
        p = NULL;
        CHECK(pCreateEx(&p, &u_img, &u_dll, &u_long, NULL, env_w, NULL, NULL, NULL, NULL, 1) == 0 && p != NULL);
        if (p) {
            CHECK(p->CurrentDirectory.DosPath.Length == MAX_PATH * sizeof(WCHAR));
            CHECK(p->CurrentDirectory.DosPath.MaximumLength >= MAX_PATH * sizeof(WCHAR) + sizeof(WCHAR));
            CHECK(p->CurrentDirectory.DosPath.Buffer[MAX_PATH] == 0);
            CHECK(!wcscmp(p->CurrentDirectory.DosPath.Buffer, longdir));
            CHECK(!wcscmp(p->DllPath.Buffer, dll_w));
            CHECK(pDestroy(p) == 0);
        }
    }
    /* M2b: CurrentDirectoryName == NULL fallback when process CWD is >= MAX_PATH (dynamic buffer + NUL-terminated) */
    {
        WCHAR saved_cwd[512];
        DWORD saved_n = GetCurrentDirectoryW(512, saved_cwd);
        WCHAR base[512];
        DWORD tn = GetTempPathW(512, base);
        if (saved_n > 0 && saved_n < 512 && tn > 0 && tn < 300) {
            WCHAR created[8][640];
            int depth = 0;
            WCHAR cur[640];
            wcscpy(cur, base);
            if (cur[wcslen(cur) - 1] != L'\\') wcscat(cur, L"\\");
            while (wcslen(cur) < MAX_PATH + 8 && depth < 8) {
                WCHAR seg[64];
                swprintf(seg, 64, L"tt_pp_longdir_%d_0123456789abcdef0123456789", depth);
                wcscat(cur, seg);
                if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) break;
                wcscpy(created[depth++], cur);
                wcscat(cur, L"\\");
            }
            if (depth > 0 && wcslen(created[depth - 1]) >= MAX_PATH && SetCurrentDirectoryW(created[depth - 1])) {
                WCHAR got_cwd[640];
                DWORD gn = GetCurrentDirectoryW(640, got_cwd);
                CHECK(gn >= MAX_PATH);
                p = NULL;
                CHECK(pCreateEx(&p, &u_img, &u_dll, NULL, NULL, env_w, NULL, NULL, NULL, NULL, 1) == 0 && p != NULL);
                if (p) {
                    size_t expect_len = (size_t)gn + (got_cwd[gn - 1] == L'\\' ? 0 : 1);
                    CHECK(p->CurrentDirectory.DosPath.Length == expect_len * sizeof(WCHAR));
                    CHECK(p->CurrentDirectory.DosPath.MaximumLength >= p->CurrentDirectory.DosPath.Length + sizeof(WCHAR));
                    CHECK(p->CurrentDirectory.DosPath.Buffer != NULL && p->CurrentDirectory.DosPath.Buffer[expect_len] == 0);
                    CHECK(wcsncmp(p->CurrentDirectory.DosPath.Buffer, got_cwd, gn) == 0);
                    CHECK(p->CurrentDirectory.DosPath.Buffer[expect_len - 1] == L'\\');
                    CHECK(!wcscmp(p->DllPath.Buffer, dll_w));
                    CHECK(pDestroy(p) == 0);
                }
                SetCurrentDirectoryW(saved_cwd);
            }
            for (int d = depth - 1; d >= 0; d--) RemoveDirectoryW(created[d]);
        }
    }

    /* 4. Failure / misuse: NULL out, NULL ImagePathName, bad UNICODE_STRING, NULL destroy/norm */
    TEST_RUPP *sentinel = (TEST_RUPP *)(uintptr_t)0x1234;
    CHECK(pCreateEx(NULL, &u_img, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1) == (NTSTATUS)0xC000000D);
    CHECK(pCreateEx(&sentinel, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1) == (NTSTATUS)0xC000000D && sentinel == NULL);
    USTR bad = { 8, 10, NULL };
    sentinel = (TEST_RUPP *)(uintptr_t)0x1234;
    CHECK(pCreateEx(&sentinel, &bad, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1) == (NTSTATUS)0xC000000D && sentinel == NULL);
    sentinel = (TEST_RUPP *)(uintptr_t)0x1234;
    CHECK(pCreateEx(&sentinel, &u_img, NULL, NULL, &bad, NULL, NULL, NULL, NULL, NULL, 1) == (NTSTATUS)0xC000000D && sentinel == NULL);
    CHECK(pDestroy(NULL) == 0);
    CHECK(pNorm(NULL) == NULL && pDeNorm(NULL) == NULL);
}

typedef struct { USTR ObjectName; USTR ObjectTypeName; } OBJ_DIR_INFO;

static void test_object_namespace(void)
{
    NTF(NTSTATUS, NtOpenDirectoryObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtQueryDirectoryObject, HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    NTF(NTSTATUS, NtOpenSymbolicLinkObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtQuerySymbolicLinkObject, HANDLE, USTR *, ULONG *);
    NTF(NTSTATUS, ZwOpenDirectoryObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, ZwQueryDirectoryObject, HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    NTF(NTSTATUS, ZwOpenSymbolicLinkObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, ZwQuerySymbolicLinkObject, HANDLE, USTR *, ULONG *);
    CHECK(pNtOpenDirectoryObject && pNtQueryDirectoryObject && pNtOpenSymbolicLinkObject && pNtQuerySymbolicLinkObject);
    CHECK(pZwOpenDirectoryObject && pZwQueryDirectoryObject && pZwOpenSymbolicLinkObject && pZwQuerySymbolicLinkObject);
    if (!pNtQueryDirectoryObject || !pNtOpenSymbolicLinkObject || !pNtQuerySymbolicLinkObject) return;

    /* ABI layout pinned on both x64 and i386 */
#ifdef _WIN64
    CHECK(sizeof(OBJ_DIR_INFO) == 32);
    CHECK(offsetof(OBJ_DIR_INFO, ObjectTypeName) == 16);
#else
    CHECK(sizeof(OBJ_DIR_INFO) == 16);
    CHECK(offsetof(OBJ_DIR_INFO, ObjectTypeName) == 8);
#endif

    const NTSTATUS ST_MORE_ENT = 0x00000105;
    const NTSTATUS ST_NO_MORE = (NTSTATUS)0x8000001A;
    const NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_BAD_HANDLE = (NTSTATUS)0xC0000008;
    const NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    const NTSTATUS ST_ACC_DENIED = (NTSTATUS)0xC0000022;
    const NTSTATUS ST_BUF_SMALL = (NTSTATUS)0xC0000023;
    const NTSTATUS ST_TYPE_MIS = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_NAME_INV = (NTSTATUS)0xC0000033;
    const NTSTATUS ST_NAME_NF = (NTSTATUS)0xC0000034;
    const NTSTATUS ST_PATH_NF = (NTSTATUS)0xC000003A;
    const NTSTATUS ST_SYNTAX = (NTSTATUS)0xC000003B;

    USTR name;
    OA oa = { sizeof oa, NULL, &name, 0 };
    HANDLE h = NULL, root = NULL, dos = NULL, link = NULL;
    SetLastError(0x55AA1234);

    /* Open standard directories */
    const WCHAR *dirs[] = { L"\\", L"\\??", L"\\GLOBAL??", L"\\Device", L"\\BaseNamedObjects", L"\\Sessions\\1\\BaseNamedObjects" };
    for (int i = 0; i < 6; i++) {
        us(&name, dirs[i]); h = NULL;
        CHECK(pNtOpenDirectoryObject(&h, 0x0001 /* DIRECTORY_QUERY */, &oa) == 0 && h != NULL);
        if (h) CloseHandle(h);
    }
    CHECK(GetLastError() == 0x55AA1234);

    /* Case sensitivity & OBJ_CASE_INSENSITIVE */
    us(&name, L"\\device"); oa.Attributes = 0;
    CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == ST_NAME_NF);
    oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
    CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == 0 && h);
    if (h) CloseHandle(h);
    oa.Attributes = 0;

    /* Pointer/OA/syntax validation for NtOpenDirectoryObject */
    us(&name, L"\\");
    CHECK(pNtOpenDirectoryObject(NULL, 1, &oa) == ST_ACC_VIOL);
    CHECK(pNtOpenDirectoryObject((HANDLE *)(ULONG_PTR)0x100, 1, NULL) == ST_ACC_VIOL);
    CHECK(pNtOpenDirectoryObject(&h, 1, NULL) == ST_BAD_PARAM);
    CHECK(pNtOpenDirectoryObject(&h, 1, (OA *)(ULONG_PTR)0x100) == ST_ACC_VIOL);
    OA bad_oa = { 4, NULL, &name, 0 };
    CHECK(pNtOpenDirectoryObject(&h, 1, &bad_oa) == ST_BAD_PARAM);
    us(&name, L"Device"); CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == ST_SYNTAX);
    us(&name, L"\\\\Device"); CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == ST_NAME_INV);
    us(&name, L"\\Device\\"); CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == ST_NAME_INV);
    us(&name, L"\\Device\\Null"); CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == ST_TYPE_MIS);
    us(&name, L"\\??\\C:"); CHECK(pNtOpenDirectoryObject(&h, 1, &oa) == ST_TYPE_MIS);

    /* RootDirectory relative opens */
    us(&name, L"\\");
    CHECK(pNtOpenDirectoryObject(&root, 1, &oa) == 0 && root);
    OA rel = { sizeof rel, root, &name, 0 };
    us(&name, L"??");
    CHECK(pNtOpenDirectoryObject(&dos, 1, &rel) == 0 && dos);
    us(&name, L"");
    CHECK(pNtOpenDirectoryObject(&h, 1, &rel) == 0 && h);
    if (h) CloseHandle(h);
    us(&name, L"\\Device");
    CHECK(pNtOpenDirectoryObject(&h, 1, &rel) == ST_SYNTAX);
    rel.ObjectName = NULL;
    CHECK(pNtOpenDirectoryObject(&h, 1, &rel) == ST_NAME_INV);
    rel.ObjectName = &name;

    /* Access check: Win11 26100 NtOpenDirectoryObject(0) -> STATUS_ACCESS_DENIED (om.c:3622);
     * DuplicateHandle(..., 0) yields a 0-access handle where NtQueryDirectoryObject returns STATUS_ACCESS_DENIED,
     * GrantedAccess == 0 (TT_ACCESS_NONE), and WaitForSingleObject is denied (no SYNCHRONIZE) */
    us(&name, L"\\");
    HANDLE no_acc = NULL;
    CHECK(pNtOpenDirectoryObject(&no_acc, 0, &oa) == ST_ACC_DENIED);
    CHECK(DuplicateHandle(GetCurrentProcess(), root, GetCurrentProcess(), &no_acc, 0, FALSE, 0) && no_acc);
    unsigned char rawbuf[2048];
    ULONG ctx = 0, retlen = 0;
    CHECK(pNtQueryDirectoryObject(no_acc, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, &retlen) == ST_ACC_DENIED);
    {
        ULONG ob[14] = { 0 }; ULONG ol = 0;
        CHECK(NtQueryObject(no_acc, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        CHECK(WaitForSingleObject(no_acc, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
    }
    if (no_acc) CloseHandle(no_acc);

    /* Explicit-mask DuplicateHandle on directory preserves directory rights (not keyed-event mapping) */
    {
        HANDLE d_create_only = NULL, d_query = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), root, GetCurrentProcess(), &d_create_only, 0x4 /* DIRECTORY_CREATE_OBJECT */, FALSE, 0));
        ULONG ob[14] = { 0 }; ULONG ol = 0;
        CHECK(NtQueryObject(d_create_only, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0x4);
        CHECK(pNtQueryDirectoryObject(d_create_only, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, &retlen) == ST_ACC_DENIED);
        CloseHandle(d_create_only);
        CHECK(DuplicateHandle(GetCurrentProcess(), root, GetCurrentProcess(), &d_query, 1 /* DIRECTORY_QUERY */, FALSE, 0));
        CHECK(pNtQueryDirectoryObject(d_query, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, &retlen) == 0);
        CloseHandle(d_query);
    }

    /* Length > MaximumLength -> STATUS_OBJECT_NAME_INVALID (L4) */
    {
        USTR bad_len = { 4, 2, L"\\" };
        OA bad_us_oa = { sizeof bad_us_oa, NULL, &bad_len, 0 };
        CHECK(pNtOpenDirectoryObject(&h, 1, &bad_us_oa) == ST_NAME_INV);
        CHECK(pNtOpenSymbolicLinkObject(&h, 1, &bad_us_oa) == ST_NAME_INV);
    }

    /* NtQueryDirectoryObject error cases & probing */
    ctx = 0xdeadbeef; retlen = 0xdeadbeef;
    CHECK(pNtQueryDirectoryObject(NULL, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, &retlen) == ST_BAD_HANDLE);
#ifdef _WIN64
    CHECK(ctx == 0xdeadbeef && retlen == 0xdeadbeef);
#else
    CHECK(ctx == 0xdeadbeef && retlen == 0);   /* Win11 26100 WoW64 writes local retlen=0 back on exit */
#endif
    WCHAR ev_global[64], ev_leaf[48], job_global[64], job_leaf[48];
    DWORD my_pid = GetCurrentProcessId();
    swprintf(ev_leaf, 48, L"tt_dir_enum_ev_%lu", (unsigned long)my_pid);
    swprintf(ev_global, 64, L"Global\\%ls", ev_leaf);
    swprintf(job_leaf, 48, L"tt_dir_enum_job_%lu", (unsigned long)my_pid);
    swprintf(job_global, 64, L"Global\\%ls", job_leaf);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, ev_global);
    HANDLE job = CreateJobObjectW(NULL, job_global);
    CHECK(ev != NULL && job != NULL);
    CHECK(pNtQueryDirectoryObject(ev, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, &retlen) == ST_TYPE_MIS);
    CHECK(pNtQueryDirectoryObject(root, rawbuf, sizeof rawbuf, TRUE, TRUE, NULL, &retlen) == ST_ACC_VIOL);
    CHECK(pNtQueryDirectoryObject(root, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, (ULONG *)(ULONG_PTR)0x100) == ST_ACC_VIOL);
    CHECK(pNtQueryDirectoryObject(root, NULL, 64, TRUE, TRUE, &ctx, &retlen) == ST_ACC_VIOL);

    /* Single-entry scan + small buffer + exact buffer + end of scan */
    ctx = 0xdeadbeef; retlen = 0;
    CHECK(pNtQueryDirectoryObject(root, rawbuf, 0, TRUE, TRUE, &ctx, &retlen) == ST_BUF_SMALL);
    CHECK(ctx == 0xdeadbeef && retlen > 2 * sizeof(OBJ_DIR_INFO));
    ULONG need1 = retlen;
    CHECK(pNtQueryDirectoryObject(root, rawbuf, need1 - 1, TRUE, TRUE, &ctx, &retlen) == ST_BUF_SMALL);
    CHECK(retlen == need1);
    CHECK(pNtQueryDirectoryObject(root, rawbuf, need1, TRUE, TRUE, &ctx, &retlen) == 0);
    CHECK(ctx == 1 && retlen == need1);

    /* Enumerate root completely with ReturnSingleEntry = TRUE using unaligned buffer (+1) */
    int found_dev = 0, found_bno = 0, root_cnt = 0;
    for (int step = 0; step < 64; step++) {
        ULONG uctx = (ULONG)step, uret = 0;
        NTSTATUS st = pNtQueryDirectoryObject(root, rawbuf + 1, sizeof rawbuf - 1, TRUE, step == 0, &uctx, &uret);
#ifdef _WIN64
        if (st == ST_NO_MORE) { CHECK(uret == sizeof(OBJ_DIR_INFO)); break; }
#else
        if (st == ST_NO_MORE) { CHECK(uret == 0); break; }
#endif
        CHECK(st == 0 && uctx == (ULONG)(step + 1));
        OBJ_DIR_INFO entry;
        memcpy(&entry, rawbuf + 1, sizeof entry);
        WCHAR nb[64] = {0}, tb[64] = {0};
        if (entry.ObjectName.Length < sizeof nb) memcpy(nb, entry.ObjectName.Buffer, entry.ObjectName.Length);
        if (entry.ObjectTypeName.Length < sizeof tb) memcpy(tb, entry.ObjectTypeName.Buffer, entry.ObjectTypeName.Length);
        if (!wcscmp(nb, L"Device") && !wcscmp(tb, L"Directory")) found_dev = 1;
        if (!wcscmp(nb, L"BaseNamedObjects") && !wcscmp(tb, L"Directory")) found_bno = 1;
        root_cnt++;
    }
    CHECK(found_dev && found_bno && root_cnt >= 5);

    /* Bulk scan (ReturnSingleEntry = FALSE): 0 entries fit -> Win11 x64 STATUS_MORE_ENTRIES, WoW64 STATUS_BUFFER_TOO_SMALL */
    ctx = 0xdeadbeef; retlen = 0;
#ifdef _WIN64
    CHECK(pNtQueryDirectoryObject(root, rawbuf, 0, FALSE, TRUE, &ctx, &retlen) == ST_MORE_ENT);
    CHECK(ctx == 0 && retlen == sizeof(OBJ_DIR_INFO));
    ctx = 0xdeadbeef; retlen = 0;
    CHECK(pNtQueryDirectoryObject(root, rawbuf, sizeof(OBJ_DIR_INFO), FALSE, TRUE, &ctx, &retlen) == ST_MORE_ENT);
    CHECK(ctx == 0 && retlen == sizeof(OBJ_DIR_INFO));
#else
    CHECK(pNtQueryDirectoryObject(root, rawbuf, 0, FALSE, TRUE, &ctx, &retlen) == ST_BUF_SMALL);
    CHECK(ctx == 0xdeadbeef && retlen == need1);
    ctx = 0xdeadbeef; retlen = 0;
    CHECK(pNtQueryDirectoryObject(root, rawbuf, sizeof(OBJ_DIR_INFO), FALSE, TRUE, &ctx, &retlen) == ST_BUF_SMALL);
    CHECK(ctx == 0xdeadbeef && retlen == need1);
#endif
    ctx = 0; retlen = 0;
    CHECK(pNtQueryDirectoryObject(root, rawbuf, need1, FALSE, TRUE, &ctx, &retlen) == ST_MORE_ENT);
    CHECK(ctx == 1 && retlen == need1);
    CHECK(pNtQueryDirectoryObject(root, rawbuf, sizeof rawbuf, FALSE, FALSE, &ctx, &retlen) == 0);
    CHECK(ctx == (ULONG)root_cnt);
    CHECK(pNtQueryDirectoryObject(root, rawbuf, sizeof rawbuf, FALSE, FALSE, &ctx, &retlen) == ST_NO_MORE);

    /* Live named Event and named Job appear in \BaseNamedObjects with accurate types (L1, N4) */
    us(&name, L"\\BaseNamedObjects");
    HANDLE bno = NULL;
    CHECK(pNtOpenDirectoryObject(&bno, 1, &oa) == 0 && bno);
    int found_ev = 0, found_job = 0;
    ctx = 0;
    for (int step = 0; step < 256; step++) {
        NTSTATUS st = pNtQueryDirectoryObject(bno, rawbuf, sizeof rawbuf, TRUE, step == 0, &ctx, &retlen);
        if (st == ST_NO_MORE) break;
        CHECK(st == 0);
        OBJ_DIR_INFO *e = (OBJ_DIR_INFO *)rawbuf;
        if (e->ObjectName.Length == wcslen(ev_leaf) * 2 &&
            !memcmp(e->ObjectName.Buffer, ev_leaf, e->ObjectName.Length) &&
            e->ObjectTypeName.Length == wcslen(L"Event") * 2 &&
            !memcmp(e->ObjectTypeName.Buffer, L"Event", e->ObjectTypeName.Length))
            found_ev = 1;
        if (e->ObjectName.Length == wcslen(job_leaf) * 2 &&
            !memcmp(e->ObjectName.Buffer, job_leaf, e->ObjectName.Length) &&
            e->ObjectTypeName.Length == wcslen(L"Job") * 2 &&
            !memcmp(e->ObjectTypeName.Buffer, L"Job", e->ObjectTypeName.Length))
            found_job = 1;
    }
    CHECK(found_ev && found_job);
    if (bno) CloseHandle(bno);
    if (job) CloseHandle(job);
    if (ev) CloseHandle(ev);

    /* \?? contains C: symlink */
    int found_c = 0;
    ctx = 0;
    for (int step = 0; step < 256; step++) {
        NTSTATUS st = pZwQueryDirectoryObject(dos, rawbuf, sizeof rawbuf, TRUE, step == 0, &ctx, &retlen);
        if (st == ST_NO_MORE) break;
        CHECK(st == 0);
        OBJ_DIR_INFO *e = (OBJ_DIR_INFO *)rawbuf;
        if (e->ObjectName.Length == 4 && !memcmp(e->ObjectName.Buffer, L"C:", 4) &&
            e->ObjectTypeName.Length == wcslen(L"SymbolicLink") * 2 &&
            !memcmp(e->ObjectTypeName.Buffer, L"SymbolicLink", e->ObjectTypeName.Length))
            found_c = 1;
    }
    CHECK(found_c);

    /* NtOpenSymbolicLinkObject & NtQuerySymbolicLinkObject */
    us(&name, L"\\??\\C:");
    CHECK(pNtOpenSymbolicLinkObject(NULL, 1, &oa) == ST_ACC_VIOL);
    CHECK(pNtOpenSymbolicLinkObject(&link, 1, NULL) == ST_BAD_PARAM);
    CHECK(pNtOpenSymbolicLinkObject(&link, 1, &oa) == 0 && link);
    /* Symlink cannot be used as RootDirectory or queried as Directory */
    OA sym_root = { sizeof sym_root, link, &name, 0 }; us(&name, L"x");
    CHECK(pNtOpenDirectoryObject(&h, 1, &sym_root) == ST_TYPE_MIS);
    CHECK(pNtQueryDirectoryObject(link, rawbuf, sizeof rawbuf, TRUE, TRUE, &ctx, &retlen) == ST_TYPE_MIS);

    WCHAR dos_target[128] = {0};
    DWORD qdd = QueryDosDeviceW(L"C:", dos_target, 128);
    CHECK(qdd > 0);
    WCHAR tbuf[128];
    USTR target = { 0, sizeof tbuf, tbuf };
    ULONG slen = 0xdeadbeef;
    SetLastError(0x13572468);
    CHECK(pNtQuerySymbolicLinkObject(link, &target, &slen) == 0);
    CHECK(GetLastError() == 0x13572468);
    CHECK(target.Length == wcslen(dos_target) * 2 && slen == target.Length + 2);
    CHECK(!memcmp(tbuf, dos_target, target.Length + 2));

    /* Exact boundary / too-small checks (must leave target.Length untouched on STATUS_BUFFER_TOO_SMALL) */
    target.MaximumLength = target.Length; /* missing space for NUL */
    target.Length = 0x4444;
    slen = 0xdeadbeef;
    CHECK(pNtQuerySymbolicLinkObject(link, &target, &slen) == ST_BUF_SMALL);
    CHECK(target.Length == 0x4444 && slen == wcslen(dos_target) * 2 + 2);
    target.MaximumLength = 0;
    CHECK(pNtQuerySymbolicLinkObject(link, &target, &slen) == ST_BUF_SMALL);
    CHECK(target.Length == 0x4444 && slen == wcslen(dos_target) * 2 + 2);
    target.MaximumLength = (USHORT)(wcslen(dos_target) * 2 + 2);
    CHECK(pNtQuerySymbolicLinkObject(link, &target, &slen) == 0 && target.Length == wcslen(dos_target) * 2);

    /* Unaligned UNICODE_STRING & target buffer */
    unsigned char ubuf[260];
    USTR ut; ut.Length = 0; ut.MaximumLength = 200; ut.Buffer = (WCHAR *)(ubuf + 33);
    memcpy(ubuf + 1, &ut, sizeof ut);
    CHECK(pZwQuerySymbolicLinkObject(link, (USTR *)(ubuf + 1), (ULONG *)(ubuf + 25)) == 0);
    memcpy(&ut, ubuf + 1, sizeof ut);
    CHECK(ut.Length == wcslen(dos_target) * 2 && !memcmp(ubuf + 33, dos_target, ut.Length + 2));

    /* Access check, invalid handle, type mismatch, bad pointers */
    CHECK(pNtQuerySymbolicLinkObject(NULL, &target, &slen) == ST_BAD_HANDLE);
    CHECK(pNtQuerySymbolicLinkObject(root, &target, &slen) == ST_TYPE_MIS);
    CHECK(pNtQuerySymbolicLinkObject(link, NULL, &slen) == ST_ACC_VIOL);
    CHECK(pNtQuerySymbolicLinkObject(link, &target, (ULONG *)(ULONG_PTR)0x100) == ST_ACC_VIOL);
    USTR bad_t = { 0, 128, (WCHAR *)(ULONG_PTR)0x100 };
    CHECK(pNtQuerySymbolicLinkObject(link, &bad_t, &slen) == ST_ACC_VIOL);
    HANDLE link_noacc = NULL;
    us(&name, L"\\??\\C:");
    CHECK(pNtOpenSymbolicLinkObject(&link_noacc, 0, &oa) == ST_ACC_DENIED);
    CHECK(DuplicateHandle(GetCurrentProcess(), link, GetCurrentProcess(), &link_noacc, 0, FALSE, 0) && link_noacc);
    CHECK(pNtQuerySymbolicLinkObject(link_noacc, &target, &slen) == ST_ACC_DENIED);
    {
        ULONG ob[14] = { 0 }; ULONG ol = 0;
        CHECK(NtQueryObject(link_noacc, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        HANDLE ldup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), link, GetCurrentProcess(), &ldup, 0, FALSE, 0));
        CHECK(NtQueryObject(ldup, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        CHECK(pNtQuerySymbolicLinkObject(ldup, &target, &slen) == ST_ACC_DENIED);
        CloseHandle(ldup);
        CHECK(DuplicateHandle(GetCurrentProcess(), link, GetCurrentProcess(), &ldup, 1 /* SYMBOLIC_LINK_QUERY */, FALSE, 0));
        CHECK(pNtQuerySymbolicLinkObject(ldup, &target, &slen) == 0);
        CloseHandle(ldup);
    }
    if (link_noacc) CloseHandle(link_noacc);

    /* Symlink open via \DosDevices\C:, \GLOBAL??\C:, relative to \??, and error paths */
    HANDLE l2 = NULL;
    us(&name, L"\\DosDevices\\C:");
    CHECK(pZwOpenSymbolicLinkObject(&l2, 1, &oa) == 0 && l2);
    if (l2) CloseHandle(l2);
    us(&name, L"\\GLOBAL??\\NUL"); l2 = NULL;
    CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == 0 && l2);
    if (l2) {
        target.Buffer = tbuf; target.MaximumLength = sizeof tbuf; target.Length = 0;
        CHECK(pNtQuerySymbolicLinkObject(l2, &target, &slen) == 0 && !wcscmp(tbuf, L"\\Device\\Null"));
        CloseHandle(l2);
    }
    OA dos_rel = { sizeof dos_rel, dos, &name, 0 }; us(&name, L"C:"); l2 = NULL;
    CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &dos_rel) == 0 && l2);
    if (l2) CloseHandle(l2);
    us(&name, L"\\"); CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == ST_TYPE_MIS);
    us(&name, L"\\BaseNamedObjects"); CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == ST_TYPE_MIS);
    us(&name, L"\\??\\NoSuchSym"); CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == ST_NAME_NF);
    us(&name, L"\\NoSuchDir\\C:"); CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == ST_PATH_NF);
    us(&name, L"\\BaseNamedObjects\\"); CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == ST_NAME_INV);
    us(&name, L"\\BaseNamedObjects\\nope\\"); CHECK(pNtOpenSymbolicLinkObject(&l2, 1, &oa) == ST_PATH_NF);

    if (link) CloseHandle(link);
    if (dos) CloseHandle(dos);
    if (root) CloseHandle(root);
}

static void test_vm_syscalls(void)
{
    typedef struct { void *VirtualAddress; SIZE_T NumberOfBytes; } VM_RANGE;
    typedef struct { ULONG_PTR Offset; ULONG_PTR Flags; } CFG_TGT;
    typedef struct {
        ULONG NumberOfEntries;
        ULONG Reserved;
        ULONG *NumberOfEntriesProcessed;
        CFG_TGT *CallTargetInfo;
        void *Section;
        unsigned long long FileOffset;
    } CFG_LIST;

    NTF(NTSTATUS, NtGetWriteWatch, HANDLE, ULONG, void *, SIZE_T, void **, ULONG_PTR *, ULONG *);
    NTF(NTSTATUS, NtResetWriteWatch, HANDLE, void *, SIZE_T);
    NTF(NTSTATUS, NtSetInformationVirtualMemory, HANDLE, ULONG, ULONG_PTR, void *, void *, ULONG);
    NTF(NTSTATUS, ZwGetWriteWatch, HANDLE, ULONG, void *, SIZE_T, void **, ULONG_PTR *, ULONG *);
    NTF(NTSTATUS, ZwResetWriteWatch, HANDLE, void *, SIZE_T);
    NTF(NTSTATUS, ZwSetInformationVirtualMemory, HANDLE, ULONG, ULONG_PTR, void *, void *, ULONG);
    CHECK(pNtGetWriteWatch && pNtResetWriteWatch && pNtSetInformationVirtualMemory);
    CHECK(pZwGetWriteWatch && pZwResetWriteWatch && pZwSetInformationVirtualMemory);
    if (!pNtGetWriteWatch || !pNtResetWriteWatch || !pNtSetInformationVirtualMemory) return;

#ifdef _WIN64
    CHECK(sizeof(VM_RANGE) == 16 && sizeof(CFG_TGT) == 16 && sizeof(CFG_LIST) == 40);
#else
    CHECK(sizeof(VM_RANGE) == 8 && sizeof(CFG_TGT) == 8 && sizeof(CFG_LIST) == 32);
#endif

    const NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_BAD_HANDLE = (NTSTATUS)0xC0000008;
    const NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    const NTSTATUS ST_ACC_DENIED = (NTSTATUS)0xC0000022;
    const NTSTATUS ST_TYPE_MIS = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_P2 = (NTSTATUS)0xC00000F0;
    const NTSTATUS ST_P3 = (NTSTATUS)0xC00000F1;
    const NTSTATUS ST_P4 = (NTSTATUS)0xC00000F2;
    const NTSTATUS ST_P5 = (NTSTATUS)0xC00000F3;
    const NTSTATUS ST_P6 = (NTSTATUS)0xC00000F4;

    HANDLE self = GetCurrentProcess();
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE low_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(ev && low_proc);

    /* ---- NtGetWriteWatch / NtResetWriteWatch ---- */
    void *addrs[8] = {0};
    ULONG_PTR cnt = 8;
    ULONG gran = 0;
    SetLastError(0x778899AA);
    CHECK(pNtGetWriteWatch(self, 0, NULL, 0x1000, addrs, NULL, &gran) == ST_ACC_VIOL);
    CHECK(pNtGetWriteWatch(self, 0, NULL, 0x1000, addrs, &cnt, NULL) == ST_ACC_VIOL);
    CHECK(pNtGetWriteWatch(NULL, 0, NULL, 0x1000, addrs, &cnt, &gran) == ST_BAD_HANDLE);
    CHECK(pNtGetWriteWatch(ev, 0, NULL, 0x1000, addrs, &cnt, &gran) == ST_TYPE_MIS);
    CHECK(pNtGetWriteWatch(low_proc, 0, NULL, 0x1000, addrs, &cnt, &gran) == ST_ACC_DENIED);
    CHECK(pNtResetWriteWatch(NULL, NULL, 0x1000) == ST_BAD_HANDLE);
    CHECK(pNtResetWriteWatch(ev, NULL, 0x1000) == ST_TYPE_MIS);
    CHECK(pNtResetWriteWatch(low_proc, NULL, 0x1000) == ST_ACC_DENIED);
    CHECK(pNtResetWriteWatch(self, NULL, 0) == ST_BAD_PARAM);
    CHECK(GetLastError() == 0x778899AA);

    unsigned char *ww = (unsigned char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        cnt = 8; gran = 0;
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 0 && gran == 0x1000);
        ww[0x2000] = 1; ww[0x6000] = 2;
        cnt = 8; gran = 0;
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 2 && addrs[0] == ww + 0x2000 && addrs[1] == ww + 0x6000 && gran == 0x1000);
        /* Unaligned output buffers (+1 byte) */
        unsigned char unaligned[128] = {0};
        ULONG_PTR ucnt = 4; ULONG ugran = 0;
        memcpy(unaligned + 1, &ucnt, sizeof ucnt);
        CHECK(pZwGetWriteWatch(self, 1 /* WRITE_WATCH_FLAG_RESET */, ww, 0x10000,
                               (void **)(unaligned + 17), (ULONG_PTR *)(unaligned + 1), (ULONG *)(unaligned + 11)) == 0);
        memcpy(&ucnt, unaligned + 1, sizeof ucnt);
        memcpy(&ugran, unaligned + 11, sizeof ugran);
        void *p0 = NULL, *p1 = NULL;
        memcpy(&p0, unaligned + 17, sizeof p0);
        memcpy(&p1, unaligned + 17 + sizeof(void *), sizeof p1);
        CHECK(ucnt == 2 && ugran == 0x1000 && p0 == ww + 0x2000 && p1 == ww + 0x6000);
        cnt = 8;
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 0);
        ww[0x4000] = 3;
        CHECK(pZwResetWriteWatch(self, ww, 0x10000) == 0);
        cnt = 8;
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 0);
        /* Error cases on live write-watch range */
        cnt = 8;
        CHECK(pNtGetWriteWatch(self, 2, ww, 0x10000, addrs, &cnt, &gran) == ST_BAD_PARAM);
        CHECK(pNtGetWriteWatch(self, 0, ww, 0, addrs, &cnt, &gran) == ST_BAD_PARAM);
        cnt = 0;
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, addrs, &cnt, &gran) == ST_BAD_PARAM);
        cnt = 8;
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, NULL, &cnt, &gran) == ST_ACC_VIOL);
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x10000, (void **)(ULONG_PTR)0x100, &cnt, &gran) == ST_ACC_VIOL);
        CHECK(pNtGetWriteWatch(self, 0, ww, 0x20000, addrs, &cnt, &gran) == ST_BAD_PARAM);
        CHECK(pNtResetWriteWatch(self, ww, 0x20000) == ST_BAD_PARAM);
        CHECK(GetLastError() == 0x778899AA);
        VirtualFree(ww, 0, MEM_RELEASE);
    }

    /* ---- NtSetInformationVirtualMemory ---- */
    unsigned char *mem = (unsigned char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (mem) {
        VM_RANGE r[2] = { { mem, 0x4000 }, { mem + 0x8000, 0x2000 } };
        ULONG zero = 0, bad_flag = 1;
        SetLastError(0x44332211);

        /* Invalid class */
        CHECK(pNtSetInformationVirtualMemory(self, (ULONG)-1, 1, r, NULL, 32) == ST_P2);
        CHECK(pNtSetInformationVirtualMemory(self, 99, 0, NULL, NULL, 0) == ST_P2);

        /* VmPrefetchInformation (0) */
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, r, NULL, 0) == ST_P5);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, r, &zero, 8) == ST_P6);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, r, &zero, 2) == ST_P6);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 0, NULL, &zero, 4) == ST_P3);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, NULL, &zero, 4) == ST_ACC_VIOL);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, r, (void *)(ULONG_PTR)0x100, 4) == ST_ACC_VIOL);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, r, &bad_flag, 4) == ST_P5);
        CHECK(pNtSetInformationVirtualMemory(NULL, 0, 1, r, &zero, 4) == ST_BAD_HANDLE);
        CHECK(pNtSetInformationVirtualMemory(ev, 0, 1, r, &zero, 4) == ST_TYPE_MIS);
        CHECK(pNtSetInformationVirtualMemory(low_proc, 0, 1, r, &zero, 4) == ST_ACC_DENIED);
        VM_RANGE bad_r = { mem, 0 };
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, &bad_r, &zero, 4) == ST_P4);
        VM_RANGE wrap_r = { (void *)(ULONG_PTR)~(ULONG_PTR)0xFFF, 0x2000 };
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, &wrap_r, &zero, 4) == ST_P4);
        VM_RANGE null_r = { NULL, 0x1000 };
        CHECK(pNtSetInformationVirtualMemory(self, 0, 1, &null_r, &zero, 4) == 0);
        CHECK(pNtSetInformationVirtualMemory(self, 0, 2, r, &zero, 4) == 0);
        /* Unaligned VM_RANGE and flags */
        unsigned char ub[64] = {0};
        memcpy(ub + 1, &r[0], sizeof r[0]);
        memcpy(ub + 33, &zero, sizeof zero);
        CHECK(pZwSetInformationVirtualMemory(self, 0, 1, ub + 1, ub + 33, 4) == 0);

        /* VmPagePriorityInformation (1) */
        ULONG prio = 5, bad_prio = 6;
        CHECK(pNtSetInformationVirtualMemory(self, 1, 1, r, &prio, 4) == 0);
        CHECK(pNtSetInformationVirtualMemory(self, 1, 1, r, &bad_prio, 4) == ST_P5);
        CHECK(pNtSetInformationVirtualMemory(self, 1, 1, r, &prio, 2) == ST_P6);
        CHECK(pNtSetInformationVirtualMemory(self, 1, 0, r, &prio, 4) == ST_P3);
        CHECK(pNtSetInformationVirtualMemory(self, 1, 1, &bad_r, &prio, 4) == ST_P4);

        /* VmCfgCallTargetInformation (2) */
        CFG_TGT tgts[2] = { { 0x10, 1 }, { 0x200, 1 } };
        ULONG processed = 0xdeadbeef;
        CFG_LIST cl = { 2, 0, &processed, tgts, NULL, 0 };
        CHECK(pNtSetInformationVirtualMemory(self, 2, 1, r, &cl, sizeof cl) == 0);
        CHECK(processed == 2 && (tgts[0].Flags & 2) && (tgts[1].Flags & 2));
        /* Pre-RS5 shorter struct size (without Section/FileOffset) */
        tgts[0].Flags = 1; tgts[1].Flags = 1; processed = 0;
        CHECK(pNtSetInformationVirtualMemory(self, 2, 1, r, &cl, (ULONG)offsetof(CFG_LIST, Section)) == 0);
        CHECK(processed == 2 && (tgts[0].Flags & 2) && (tgts[1].Flags & 2));
        /* Out-of-range offset fails with partial processed count */
        tgts[0].Offset = 0x10; tgts[0].Flags = 1;
        tgts[1].Offset = 0x5000; tgts[1].Flags = 1; /* > r[0].NumberOfBytes (0x4000) */
        processed = 99;
        CHECK(pNtSetInformationVirtualMemory(self, 2, 1, r, &cl, sizeof cl) == ST_P5);
        CHECK(processed == 1 && (tgts[0].Flags & 2) && !(tgts[1].Flags & 2));
        /* Invalid args for VmCfgCallTargetInformation */
        CHECK(pNtSetInformationVirtualMemory(self, 2, 2, r, &cl, sizeof cl) == ST_P3);
        CHECK(pNtSetInformationVirtualMemory(self, 2, 1, r, &cl, 8) == ST_P6);
        cl.Reserved = 1;
        CHECK(pNtSetInformationVirtualMemory(self, 2, 1, r, &cl, sizeof cl) == ST_P5);
        cl.Reserved = 0; cl.CallTargetInfo = (CFG_TGT *)(ULONG_PTR)0x100;
        CHECK(pNtSetInformationVirtualMemory(self, 2, 1, r, &cl, sizeof cl) == ST_ACC_VIOL);
        CHECK(GetLastError() == 0x44332211);

        VirtualFree(mem, 0, MEM_RELEASE);
    }

    if (low_proc) CloseHandle(low_proc);
    if (ev) CloseHandle(ev);
}

struct alert_resume_ctx {
    HANDLE ready_ev;
    HANDLE woke_ev;
    HANDLE never_ev;
    HANDLE alerted_ev;
    NTSTATUS st_test1;
    NTSTATUS st_test2;
    NTSTATUS st_wait;
    NTSTATUS st_bytid;
    NTSTATUS st_test3;
};

static void CALLBACK r1_apc_cb(ULONG_PTR arg)
{
    LONG *cnt = (LONG *)arg;
    if (cnt) (*cnt)++;
}

static DWORD WINAPI alert_resume_worker(void *arg)
{
    struct alert_resume_ctx *ac = (struct alert_resume_ctx *)arg;
    NTF(NTSTATUS, NtTestAlert, void);
    NTF(NTSTATUS, NtWaitForAlertByThreadId, void *, LARGE_INTEGER *);
    /* 1. Initial NtAlertResumeThread woke us from CREATE_SUSPENDED; the loader's NtTestAlert already took the alert */
    ac->st_test1 = pNtTestAlert ? pNtTestAlert() : -1;
    ac->st_test2 = pNtTestAlert ? pNtTestAlert() : -1;
    /* 2. Block in alertable wait; parent calls NtAlertResumeThread to wake us with STATUS_ALERTED */
    SetEvent(ac->ready_ev);
    LARGE_INTEGER to5; to5.QuadPart = -50000000LL; /* 5s */
    ac->st_wait = NtWaitForSingleObject(ac->never_ev, TRUE, &to5);
    /* Signal parent after NtWaitForSingleObject consumed the first alert so consecutive alerts cannot coalesce */
    SetEvent(ac->woke_ev);
    /* 3. Parent alerts us again; NtWaitForAlertByThreadId must NOT spuriously wake on NtAlertResumeThread */
    WaitForSingleObject(ac->alerted_ev, 5000);
    LARGE_INTEGER to50; to50.QuadPart = -500000LL; /* 50ms */
    ac->st_bytid = pNtWaitForAlertByThreadId ? pNtWaitForAlertByThreadId(NULL, &to50) : -1;
    ac->st_test3 = pNtTestAlert ? pNtTestAlert() : -1;
    return 0;
}

static void test_thread_process_io_syscalls(void)
{
    typedef struct { union { LONG Status; void *Pointer; } u; ULONG_PTR Information; } IOSB_T;
    NTF(NTSTATUS, NtGetNextThread, HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
    NTF(NTSTATUS, ZwGetNextThread, HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
    NTF(NTSTATUS, NtGetNextProcess, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
    NTF(NTSTATUS, ZwGetNextProcess, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
    NTF(NTSTATUS, NtAlertResumeThread, HANDLE, ULONG *);
    NTF(NTSTATUS, ZwAlertResumeThread, HANDLE, ULONG *);
    NTF(NTSTATUS, NtCancelIoFile, HANDLE, IOSB_T *);
    NTF(NTSTATUS, ZwCancelIoFile, HANDLE, IOSB_T *);
    NTF(NTSTATUS, NtCancelIoFileEx, HANDLE, IOSB_T *, IOSB_T *);
    NTF(NTSTATUS, ZwCancelIoFileEx, HANDLE, IOSB_T *, IOSB_T *);
    CHECK(pNtGetNextThread && pZwGetNextThread && pNtGetNextProcess && pZwGetNextProcess);
    CHECK(pNtAlertResumeThread && pZwAlertResumeThread && pNtCancelIoFile && pZwCancelIoFile && pNtCancelIoFileEx && pZwCancelIoFileEx);
    if (!pNtGetNextThread || !pNtGetNextProcess || !pNtAlertResumeThread || !pNtCancelIoFile || !pNtCancelIoFileEx) return;

#ifdef _WIN64
    CHECK(sizeof(IOSB_T) == 16 && offsetof(IOSB_T, Information) == 8);
#else
    CHECK(sizeof(IOSB_T) == 8 && offsetof(IOSB_T, Information) == 4);
#endif

    const NTSTATUS ST_NO_MORE = (NTSTATUS)0x8000001A;
    const NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_BAD_HANDLE = (NTSTATUS)0xC0000008;
    const NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    const NTSTATUS ST_ACC_DENIED = (NTSTATUS)0xC0000022;
    const NTSTATUS ST_TYPE_MIS = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_NOT_FOUND = (NTSTATUS)0xC0000225;

    HANDLE self = GetCurrentProcess();
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE low_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(ev && low_proc);

    /* ---- NtAlertResumeThread + NtGetNextThread ---- */
    struct alert_resume_ctx ac = { 0 };
    ac.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ac.woke_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ac.never_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ac.alerted_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ac.ready_ev && ac.woke_ev && ac.never_ev && ac.alerted_ev);
    DWORD wtid = 0;
    HANDLE wt = CreateThread(NULL, 0, alert_resume_worker, &ac, CREATE_SUSPENDED, &wtid);
    CHECK(wt != NULL && wtid != 0);

    SetLastError(0xABCDEF01);
    HANDLE out = NULL;
    CHECK(pNtGetNextThread(self, NULL, THREAD_QUERY_INFORMATION, 0, 0, NULL) == ST_ACC_VIOL);
    CHECK(pNtGetNextThread(self, NULL, THREAD_QUERY_INFORMATION, 0, 0, (HANDLE *)(ULONG_PTR)0x100) == ST_ACC_VIOL);
    CHECK(pNtGetNextThread(self, NULL, THREAD_QUERY_INFORMATION, 0, 2, &out) == ST_BAD_PARAM);
    CHECK(pNtGetNextThread(self, NULL, THREAD_QUERY_INFORMATION, 0xFFFF0000u, 0, &out) == ST_BAD_PARAM);
    CHECK(pNtGetNextThread(NULL, NULL, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_BAD_HANDLE);
    CHECK(pNtGetNextThread(ev, NULL, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_TYPE_MIS);
    CHECK(pNtGetNextThread(low_proc, NULL, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_ACC_DENIED);
    CHECK(pNtGetNextThread(self, (HANDLE)(ULONG_PTR)0x77770, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_BAD_HANDLE);
    CHECK(pNtGetNextThread(self, ev, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_TYPE_MIS);

    /* Enumerate all threads of self, checking main tid & worker tid, inherit flag, and access right enforcement */
    DWORD my_tid = GetCurrentThreadId();
    int saw_main = 0, saw_worker = 0, tcnt = 0;
    HANDLE cur = NULL, worker_ro = NULL;
    for (int i = 0; i < 64; i++) {
        unsigned char uout[16] = {0};
        NTSTATUS st = (i & 1 ? pZwGetNextThread : pNtGetNextThread)(self, cur, THREAD_QUERY_INFORMATION, 2 /* OBJ_INHERIT */, 0, (HANDLE *)(uout + 1));
        if (cur) CloseHandle(cur);
        if (st == ST_NO_MORE) { cur = NULL; break; }
        CHECK(st == 0);
        memcpy(&cur, uout + 1, sizeof cur);
        CHECK(cur != NULL);
        DWORD hflags = 0;
        CHECK(GetHandleInformation(cur, &hflags) && (hflags & HANDLE_FLAG_INHERIT));
        DWORD tid = GetThreadId(cur);
        if (tid == my_tid) saw_main++;
        if (tid == wtid) {
            saw_worker++;
            DuplicateHandle(self, cur, self, &worker_ro, 0, FALSE, DUPLICATE_SAME_ACCESS);
        }
        tcnt++;
    }
    if (cur) CloseHandle(cur);
    CHECK(saw_main == 1 && saw_worker == 1 && tcnt >= 2);

    /* Explicit-mask DuplicateHandle on TT_OBJ_THREAD must restrict access (never escalate to 0/all) (M1) */
    {
        HANDLE wt_ro = NULL;
        CHECK(DuplicateHandle(self, wt, self, &wt_ro, THREAD_QUERY_INFORMATION, FALSE, 0));
        ULONG ob[14] = { 0 }; ULONG ol = 0;
        CHECK(NtQueryObject(wt_ro, 0, ob, sizeof ob, &ol) == 0 && ob[1] == (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION));
        ULONG p = 0;
        CHECK(pNtAlertResumeThread(wt_ro, &p) == ST_ACC_DENIED);
        CloseHandle(wt_ro);
    }
    /* GENERIC_EXECUTE on NtGetNextThread maps to 0x121800 (no THREAD_SUSPEND_RESUME 0x2) (L2) */
    {
        HANDLE th_exec = NULL;
        CHECK(pNtGetNextThread(self, NULL, GENERIC_EXECUTE, 0, 0, &th_exec) == 0 && th_exec);
        ULONG ob[14] = { 0 }; ULONG ol = 0;
        CHECK(NtQueryObject(th_exec, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0x121800u);
        ULONG p = 0;
        CHECK(pNtAlertResumeThread(th_exec, &p) == ST_ACC_DENIED);
        CloseHandle(th_exec);
    }

    /* NtAlertResumeThread access check on read-only thread handle + error paths + real alert+resume (H3) */
    ULONG prev = 0xdeadbeef;
    if (worker_ro) {
        CHECK(pNtAlertResumeThread(worker_ro, &prev) == ST_ACC_DENIED);
        CloseHandle(worker_ro);
    }
    CHECK(pNtAlertResumeThread(NULL, &prev) == ST_BAD_HANDLE);
    CHECK(pNtAlertResumeThread(ev, &prev) == ST_TYPE_MIS);
    CHECK(pNtAlertResumeThread(wt, (ULONG *)(ULONG_PTR)0x100) == ST_ACC_VIOL);
    unsigned char uprev[12] = {0};
    CHECK(pZwAlertResumeThread(wt, (ULONG *)(uprev + 1)) == 0);
    memcpy(&prev, uprev + 1, sizeof prev);
    CHECK(prev == 1);
    /* Wait until worker is about to enter alertable wait, then alert-resume it */
    CHECK(WaitForSingleObject(ac.ready_ev, 5000) == WAIT_OBJECT_0);
    Sleep(20);
    ULONG prev2 = 99;
    CHECK(pNtAlertResumeThread(wt, &prev2) == 0 && prev2 == 0);
    /* Wait for worker to exit NtWaitForSingleObject before alerting again so alerts cannot coalesce (L-R1) */
    CHECK(WaitForSingleObject(ac.woke_ev, 5000) == WAIT_OBJECT_0);
    CHECK(pNtAlertResumeThread(wt, &prev2) == 0 && prev2 == 0);
    SetEvent(ac.alerted_ev);
    CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0);
    /* the never-started thread's alert is consumed by LdrInitializeThunk's NtTestAlert before the start routine
     * (Windows' Early-Bird APC delivery; Titania since 11b14c17 thread_early_apcs) */
    CHECK(ac.st_test1 == 0 /* STATUS_SUCCESS */);
    CHECK(ac.st_test2 == 0 /* STATUS_SUCCESS */);
    CHECK(ac.st_wait == 0x101 /* STATUS_ALERTED */);
    CHECK(ac.st_bytid == 0x102 /* STATUS_TIMEOUT: not woken by NtAlertResumeThread */);
    CHECK(ac.st_test3 == 0x101 /* STATUS_ALERTED */);
    CloseHandle(wt);
    CloseHandle(ac.ready_ev);
    CloseHandle(ac.woke_ev);
    CloseHandle(ac.never_ev);
    CloseHandle(ac.alerted_ev);
    CHECK(GetLastError() == 0xABCDEF01);

    /* R1 regression: when BOTH user_alerted and a queued user APC are pending, APC-only drains
     * (NtTestAlert, GetQueuedCompletionStatusEx, NtRemoveIoCompletionEx) must still execute the
     * APC and preserve/report STATUS_ALERTED cleanly. */
    {
        NTF(NTSTATUS, NtTestAlert, void);
        NTF(NTSTATUS, NtRemoveIoCompletionEx, HANDLE, void *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);
        CHECK(pNtTestAlert != NULL && pNtRemoveIoCompletionEx != NULL);
        if (pNtTestAlert && pNtRemoveIoCompletionEx) {
            LONG apc_hits = 0;
            ULONG aprev = 99;
            /* 1. NtTestAlert with both user_alerted and queued APC pending */
            CHECK(pNtAlertResumeThread(GetCurrentThread(), &aprev) == 0 && aprev == 0);
            CHECK(QueueUserAPC(r1_apc_cb, GetCurrentThread(), (ULONG_PTR)&apc_hits) != 0);
            CHECK(pNtTestAlert() == 0x101 /* STATUS_ALERTED */);
            CHECK(apc_hits == 1);
            CHECK(pNtTestAlert() == 0 /* STATUS_SUCCESS */);
            CHECK(apc_hits == 1);

            /* 2. Alertable IOCP drains with both user_alerted and queued APC pending */
            HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            CHECK(iocp != NULL);
            if (iocp) {
                OVERLAPPED_ENTRY oe[1];
                ULONG rem = 99;
                CHECK(pNtAlertResumeThread(GetCurrentThread(), &aprev) == 0 && aprev == 0);
                CHECK(QueueUserAPC(r1_apc_cb, GetCurrentThread(), (ULONG_PTR)&apc_hits) != 0);
                SetLastError(0);
                CHECK(!GetQueuedCompletionStatusEx(iocp, oe, 1, &rem, 0, TRUE));
                CHECK(GetLastError() == WAIT_IO_COMPLETION && rem == 0);
                CHECK(apc_hits == 2);
                /* user_alerted must NOT have been consumed by run_apcs_now() */
                CHECK(pNtTestAlert() == 0x101 /* STATUS_ALERTED */);
                CHECK(pNtTestAlert() == 0);

                unsigned char fioci[64] = { 0 };
                LARGE_INTEGER zero_to = { { 0 } };
                ULONG written = 99;
                CHECK(pNtAlertResumeThread(GetCurrentThread(), &aprev) == 0 && aprev == 0);
                CHECK(QueueUserAPC(r1_apc_cb, GetCurrentThread(), (ULONG_PTR)&apc_hits) != 0);
                CHECK(pNtRemoveIoCompletionEx(iocp, fioci, 1, &written, &zero_to, TRUE) == 0xC0 /* STATUS_USER_APC */);
                CHECK(written == 0 && apc_hits == 3);
                CHECK(pNtTestAlert() == 0x101 /* STATUS_ALERTED */);
                CHECK(pNtTestAlert() == 0);
                CloseHandle(iocp);
            }
        }
    }

    /* ---- NtGetNextProcess ---- */
    SetLastError(0xABCDEF01);
    CHECK(pNtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, NULL) == ST_ACC_VIOL);
    CHECK(pNtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 2, &out) == ST_BAD_PARAM);
    CHECK(pNtGetNextProcess((HANDLE)(ULONG_PTR)0x77770, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &out) == ST_BAD_HANDLE);
    CHECK(pNtGetNextProcess(ev, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &out) == ST_TYPE_MIS);

    DWORD my_pid = GetCurrentProcessId();
    int saw_self_proc = 0;
    HANDLE pcur = NULL;
    for (int i = 0; i < 256; i++) {
        unsigned char uout[16] = {0};
        NTSTATUS st = (i & 1 ? pZwGetNextProcess : pNtGetNextProcess)(pcur, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, (HANDLE *)(uout + 1));
        if (pcur) CloseHandle(pcur);
        if (st == ST_NO_MORE) { pcur = NULL; break; }
        CHECK(st == 0);
        memcpy(&pcur, uout + 1, sizeof pcur);
        CHECK(pcur != NULL);
        if (GetProcessId(pcur) == my_pid) saw_self_proc++;
    }
    if (pcur) CloseHandle(pcur);
    CHECK(saw_self_proc == 1);
    /* DesiredAccess = 0 returns STATUS_NO_MORE_ENTRIES and zeroes *out (Win11 26100) */
    HANDLE p0 = (HANDLE)(ULONG_PTR)0xdead;
    CHECK(pNtGetNextProcess(NULL, 0, 0, 0, &p0) == ST_NO_MORE && p0 == NULL);
    HANDLE plim = NULL;
    CHECK(pNtGetNextProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &plim) == 0 && plim != NULL);
    if (plim) {
        CHECK(pNtGetNextThread(plim, NULL, THREAD_QUERY_INFORMATION, 0, 0, &out) == ST_ACC_DENIED);
        CloseHandle(plim);
    }
    CHECK(GetLastError() == 0xABCDEF01);

    /* ---- NtCancelIoFile / NtCancelIoFileEx ---- */
    WCHAR pname[96];
    swprintf(pname, 96, L"\\\\.\\pipe\\tt_nt_cancel_%lu", (unsigned long)my_pid);
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE);
        if (cli != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov1 = {0}, ov2 = {0};
            ov1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            char b1[16], b2[16];
            DWORD nr = 0;
            CHECK(!ReadFile(srv, b1, sizeof b1, &nr, &ov1) && GetLastError() == ERROR_IO_PENDING);
            CHECK(!ReadFile(srv, b2, sizeof b2, &nr, &ov2) && GetLastError() == ERROR_IO_PENDING);

            IOSB_T iosb = { { 0x11111111 }, 0x2222 };
            SetLastError(0x11223344);
            /* Error cases */
            CHECK(pNtCancelIoFile(srv, NULL) == ST_ACC_VIOL);
            CHECK(pNtCancelIoFileEx(srv, NULL, NULL) == ST_ACC_VIOL);
            CHECK(pNtCancelIoFile(NULL, &iosb) == ST_BAD_HANDLE && iosb.u.Status == 0x11111111);
            CHECK(pNtCancelIoFileEx(NULL, NULL, &iosb) == ST_BAD_HANDLE && iosb.u.Status == 0x11111111);
            CHECK(pNtCancelIoFile(ev, &iosb) == ST_TYPE_MIS);
            CHECK(pNtCancelIoFileEx(ev, NULL, &iosb) == ST_TYPE_MIS);
            CHECK(GetLastError() == 0x11223344);

            /* Cancel only ov1 via NtCancelIoFileEx with unaligned IoStatusBlock (+1 byte) */
            unsigned char uiosb[32] = {0};
            CHECK(pZwCancelIoFileEx(srv, (IOSB_T *)&ov1, (IOSB_T *)(uiosb + 1)) == 0);
            memcpy(&iosb, uiosb + 1, sizeof iosb);
            CHECK(iosb.u.Status == 0 && iosb.Information == 0);
            CHECK(GetLastError() == 0x11223344);
            CHECK(!GetOverlappedResult(srv, &ov1, &nr, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
            /* Second cancel of ov1 -> STATUS_NOT_FOUND */
            SetLastError(0x11223344);
            CHECK(pNtCancelIoFileEx(srv, (IOSB_T *)&ov1, &iosb) == ST_NOT_FOUND && iosb.u.Status == ST_NOT_FOUND);
            CHECK(GetLastError() == 0x11223344);
            /* ov2 still pending; cancel it with NtCancelIoFile */
            CHECK(WaitForSingleObject(ov2.hEvent, 0) == WAIT_TIMEOUT);
            CHECK(pZwCancelIoFile(srv, (IOSB_T *)(uiosb + 1)) == 0);
            memcpy(&iosb, uiosb + 1, sizeof iosb);
            CHECK(iosb.u.Status == 0 && iosb.Information == 0);
            CHECK(!GetOverlappedResult(srv, &ov2, &nr, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
            /* NtCancelIoFile with nothing pending still succeeds */
            CHECK(pNtCancelIoFile(srv, &iosb) == 0 && iosb.u.Status == 0);

            CloseHandle(ov1.hEvent);
            CloseHandle(ov2.hEvent);
            CloseHandle(cli);
        }
        CloseHandle(srv);
    }

    if (low_proc) CloseHandle(low_proc);
    if (ev) CloseHandle(ev);
}

static unsigned read_mxcsr(void) { unsigned v = 0; __asm__ __volatile__("stmxcsr %0" : "=m"(v)); return v; }

static volatile int g_nt_raise_caught;
static volatile ULONG_PTR g_nt_raise_p0, g_nt_raise_p1;
static LONG CALLBACK veh_nt_raise(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001234u) {
        if (ep->ExceptionRecord->NumberParameters == 2) {
            g_nt_raise_p0 = ep->ExceptionRecord->ExceptionInformation[0];
            g_nt_raise_p1 = ep->ExceptionRecord->ExceptionInformation[1];
        }
        g_nt_raise_caught++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_raise_and_debug_syscalls(void)
{
    typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_T;
    NTF(NTSTATUS, NtRaiseException, EXCEPTION_RECORD *, CONTEXT *, BOOLEAN);
    NTF(NTSTATUS, ZwRaiseException, EXCEPTION_RECORD *, CONTEXT *, BOOLEAN);
    NTF(NTSTATUS, NtCreateDebugObject, HANDLE *, ACCESS_MASK, OA *, ULONG);
    NTF(NTSTATUS, ZwCreateDebugObject, HANDLE *, ACCESS_MASK, OA *, ULONG);
    NTF(NTSTATUS, NtDebugActiveProcess, HANDLE, HANDLE);
    NTF(NTSTATUS, ZwDebugActiveProcess, HANDLE, HANDLE);
    NTF(NTSTATUS, NtRemoveProcessDebug, HANDLE, HANDLE);
    NTF(NTSTATUS, ZwRemoveProcessDebug, HANDLE, HANDLE);
    NTF(NTSTATUS, NtSetInformationDebugObject, HANDLE, ULONG, void *, ULONG, ULONG *);
    NTF(NTSTATUS, ZwSetInformationDebugObject, HANDLE, ULONG, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtDebugContinue, HANDLE, CID_T *, NTSTATUS);
    NTF(NTSTATUS, ZwDebugContinue, HANDLE, CID_T *, NTSTATUS);
    CHECK(pNtRaiseException && pZwRaiseException && pNtCreateDebugObject && pZwCreateDebugObject);
    CHECK(pNtDebugActiveProcess && pZwDebugActiveProcess && pNtRemoveProcessDebug && pZwRemoveProcessDebug);
    CHECK(pNtSetInformationDebugObject && pZwSetInformationDebugObject && pNtDebugContinue && pZwDebugContinue);
    if (!pNtRaiseException || !pNtCreateDebugObject || !pNtRemoveProcessDebug || !pNtSetInformationDebugObject || !pNtDebugContinue) return;

    const NTSTATUS ST_INFO_LEN = (NTSTATUS)0xC0000004;
    const NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_BAD_HANDLE = (NTSTATUS)0xC0000008;
    const NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    const NTSTATUS ST_ACC_DENIED = (NTSTATUS)0xC0000022;
    const NTSTATUS ST_TYPE_MIS = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_PORT_NOT_SET = (NTSTATUS)0xC0000353;

    /* ---- NtRaiseException ---- */
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    CHECK(pNtRaiseException(NULL, &ctx, TRUE) == ST_ACC_VIOL);
    CHECK(pNtRaiseException(&rec, NULL, TRUE) == ST_ACC_VIOL);
    CHECK(pNtRaiseException((EXCEPTION_RECORD *)(ULONG_PTR)0x100, &ctx, TRUE) == ST_ACC_VIOL);
    CHECK(pNtRaiseException(&rec, (CONTEXT *)(ULONG_PTR)0x100, TRUE) == ST_ACC_VIOL);
    rec.NumberParameters = EXCEPTION_MAXIMUM_PARAMETERS + 1;
    CHECK(pNtRaiseException(&rec, &ctx, TRUE) == ST_BAD_PARAM);

    void *veh = AddVectoredExceptionHandler(1, veh_nt_raise);
    CHECK(veh != NULL);
    if (veh) {
        /* Aligned first-chance raise caught and continued by VEH */
        g_nt_raise_caught = 0; g_nt_raise_p0 = 0; g_nt_raise_p1 = 0;
        memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = 0xE0001234u;
        rec.NumberParameters = 2;
        rec.ExceptionInformation[0] = 0x1111;
        rec.ExceptionInformation[1] = 0x2222;
        RtlCaptureContext(&ctx);
        if (g_nt_raise_caught == 0) {
            pNtRaiseException(&rec, &ctx, TRUE);
        }
        CHECK(g_nt_raise_caught == 1 && g_nt_raise_p0 == 0x1111 && g_nt_raise_p1 == 0x2222);

        /* Unaligned EXCEPTION_RECORD and CONTEXT (+1 byte) */
        static unsigned char unaligned_rec[sizeof(EXCEPTION_RECORD) + 16];
        static unsigned char unaligned_ctx[sizeof(CONTEXT) + 32];
        rec.ExceptionInformation[0] = 0x3333;
        rec.ExceptionInformation[1] = 0x4444;
        memcpy(unaligned_rec + 1, &rec, sizeof rec);
        RtlCaptureContext(&ctx);
        if (g_nt_raise_caught == 1) {
            memcpy(unaligned_ctx + 1, &ctx, sizeof ctx);
            pZwRaiseException((EXCEPTION_RECORD *)(unaligned_rec + 1), (CONTEXT *)(unaligned_ctx + 1), TRUE);
        }
        CHECK(g_nt_raise_caught == 2 && g_nt_raise_p0 == 0x3333 && g_nt_raise_p1 == 0x4444);

        /* H2: Partial CONTEXT (without FP flag) with zeroed and garbage MxCsr/FltSave must NOT #GP or zero MXCSR */
        {
            unsigned orig_mxcsr = read_mxcsr();
            RtlCaptureContext(&ctx);
            if (g_nt_raise_caught == 2) {
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
#ifdef _WIN64
                ctx.MxCsr = 0;
                memset(&ctx.FltSave, 0, sizeof ctx.FltSave);
#else
                memset(ctx.ExtendedRegisters, 0, sizeof ctx.ExtendedRegisters);
#endif
                pNtRaiseException(&rec, &ctx, TRUE);
            }
            CHECK(g_nt_raise_caught == 3 && (read_mxcsr() & 0x1F80u) == (orig_mxcsr & 0x1F80u));

            RtlCaptureContext(&ctx);
            if (g_nt_raise_caught == 3) {
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
#ifdef _WIN64
                ctx.MxCsr = 0xDEADBEEFu;
                memset(&ctx.FltSave, 0xFF, sizeof ctx.FltSave);
#else
                memset(ctx.ExtendedRegisters, 0xFF, sizeof ctx.ExtendedRegisters);
#endif
                pNtRaiseException(&rec, &ctx, TRUE);
            }
            CHECK(g_nt_raise_caught == 4 && (read_mxcsr() & 0x1F80u) == (orig_mxcsr & 0x1F80u));

            /* H2: Full CONTEXT with bogus reserved bits in MxCsr/FltSave.MxCsr must be masked, not #GP-crash */
            RtlCaptureContext(&ctx);
            if (g_nt_raise_caught == 4) {
#ifdef _WIN64
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.MxCsr = 0xFFFF1F80u;
                ((DWORD *)&ctx.FltSave)[6] = 0xDEAD1F80u;
#else
                ctx.ContextFlags = CONTEXT_FULL | CONTEXT_EXTENDED_REGISTERS;
                {
                    DWORD badm = 0xDEAD1F80u;
                    memcpy(ctx.ExtendedRegisters + 24, &badm, 4);
                }
#endif
                pNtRaiseException(&rec, &ctx, TRUE);
            }
            CHECK(g_nt_raise_caught == 5 && (read_mxcsr() & 0x1F80u) == 0x1F80u);
        }
        RemoveVectoredExceptionHandler(veh);
    }
#ifdef _WIN64
    /* H2 sibling: NtContinue with partial CONTEXT / bogus MxCsr */
    {
        NTF(NTSTATUS, NtContinue, CONTEXT *, BOOLEAN);
        CHECK(pNtContinue != NULL);
        if (pNtContinue) {
            volatile int cont_stage = 0;
            unsigned orig_mxcsr = read_mxcsr();
            RtlCaptureContext(&ctx);
            if (cont_stage == 0) {
                cont_stage = 1;
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                ctx.MxCsr = 0xBAD00000u;
                memset(&ctx.FltSave, 0xFF, sizeof ctx.FltSave);
                pNtContinue(&ctx, FALSE);
            }
            CHECK(cont_stage == 1 && (read_mxcsr() & 0x1F80u) == (orig_mxcsr & 0x1F80u));

            RtlCaptureContext(&ctx);
            if (cont_stage == 1) {
                cont_stage = 2;
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.MxCsr = 0xFFFF1F80u;
                ((DWORD *)&ctx.FltSave)[6] = 0xBEEF1F80u;
                pNtContinue(&ctx, FALSE);
            }
            CHECK(cont_stage == 2 && (read_mxcsr() & 0x1F80u) == 0x1F80u);
        }
    }
#endif

    /* ---- NtCreateDebugObject / NtSetInformationDebugObject / NtRemoveProcessDebug / NtDebugActiveProcess / NtDebugContinue ---- */
    HANDLE self = GetCurrentProcess();
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE low_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(ev && low_proc);

    SetLastError(0x99887766);
    HANDLE dbg = NULL, dbg_ro = NULL;
    CHECK(pNtCreateDebugObject(NULL, 0x1F000F, NULL, 0) == ST_ACC_VIOL);
    CHECK(pNtCreateDebugObject((HANDLE *)(ULONG_PTR)0x100, 0x1F000F, NULL, 0) == ST_ACC_VIOL);
    CHECK(pNtCreateDebugObject(&dbg, 0x1F000F, NULL, 2) == ST_BAD_PARAM);
    CHECK(pNtCreateDebugObject(&dbg, 0x1F000F, (OA *)(ULONG_PTR)0x100, 0) == ST_ACC_VIOL);
    OA bad_oa = { 4, NULL, NULL, 0 };
    CHECK(pNtCreateDebugObject(&dbg, 0x1F000F, &bad_oa, 0) == ST_BAD_PARAM);

    OA inh_oa = { sizeof inh_oa, NULL, NULL, 2 /* OBJ_INHERIT */ };
    _Alignas(16) unsigned char ubuf[64] = {0};
    memcpy(ubuf + 1, &inh_oa, sizeof inh_oa);
    NTSTATUS odd = pNtCreateDebugObject((HANDLE *)(ubuf + 49), 0x1F000F, (OA *)(ubuf + 1), 1 /* DEBUG_KILL_ON_CLOSE */);
    memcpy(&dbg, ubuf + 49, sizeof dbg);
    /* OBJECT_ATTRIBUTES at an odd address: 80000002 on x64, taken on x86 (Windows 11 26100: sweep272
     * NtCreateDebugObject.OBJECT_ATTRIBUTES_at_an_odd_address; own-tests run5 x64, this line). The handle's address may be odd */
    CHECK(odd == (sizeof(void *) == 8 ? (NTSTATUS)0x80000002 : 0));
    if (sizeof(void *) == 8) {
        CHECK(dbg == NULL);
        CHECK(pNtCreateDebugObject((HANDLE *)(ubuf + 49), 0x1F000F, &inh_oa, 1 /* DEBUG_KILL_ON_CLOSE */) == 0);
        memcpy(&dbg, ubuf + 49, sizeof dbg);
    }
    CHECK(dbg != NULL);
    DWORD hflags = 0;
    CHECK(GetHandleInformation(dbg, &hflags) && (hflags & HANDLE_FLAG_INHERIT));

    CHECK(pZwCreateDebugObject(&dbg_ro, 1 /* DEBUG_READ_EVENT only */, NULL, 0) == 0 && dbg_ro != NULL);

    /* M1: Explicit-mask DuplicateHandle on DBG_OBJ_KIND preserves DEBUG_SET_INFORMATION (0x4) & 0-access reports 0 */
    {
        HANDLE dbg_set = NULL, dbg_all = NULL, dbg_zero = NULL;
        ULONG ob[14] = { 0 }; ULONG ol = 0; ULONG f0 = 0, rl = 99;
        CHECK(DuplicateHandle(self, dbg, self, &dbg_set, 0x4 /* DEBUG_SET_INFORMATION */, FALSE, 0));
        CHECK(NtQueryObject(dbg_set, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0x4);
        CHECK(pNtSetInformationDebugObject(dbg_set, 1, &f0, sizeof f0, &rl) == 0);
        CHECK(pNtRemoveProcessDebug(self, dbg_set) == ST_ACC_DENIED);
        CloseHandle(dbg_set);

        CHECK(DuplicateHandle(self, dbg, self, &dbg_all, 0x1F000F /* DEBUG_ALL_ACCESS */, FALSE, 0));
        CHECK(NtQueryObject(dbg_all, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0x1F000F);
        CHECK(pNtSetInformationDebugObject(dbg_all, 1, &f0, sizeof f0, &rl) == 0);
        CloseHandle(dbg_all);

        CHECK(pNtCreateDebugObject(&dbg_zero, 0, NULL, 0) == 0 && dbg_zero != NULL);
        CHECK(NtQueryObject(dbg_zero, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        CHECK(pNtSetInformationDebugObject(dbg_zero, 1, &f0, sizeof f0, &rl) == ST_ACC_DENIED);
        CloseHandle(dbg_zero);
    }

    /* NtSetInformationDebugObject */
    ULONG flag0 = 0, flag1 = 1, bad_flag = 2, rlen = 99;
    CHECK(pNtSetInformationDebugObject(dbg, 1, &flag0, sizeof flag0, &rlen) == 0 && rlen == 0);
    CHECK(pZwSetInformationDebugObject(dbg, 1, &flag1, sizeof flag1, &rlen) == 0 && rlen == 0);
    CHECK(pNtSetInformationDebugObject(dbg, 2, &flag0, sizeof flag0, &rlen) == ST_BAD_PARAM);
    CHECK(pNtSetInformationDebugObject(dbg, 1, &flag0, 2, &rlen) == ST_INFO_LEN && rlen == 4);
    CHECK(pNtSetInformationDebugObject(dbg, 1, &bad_flag, sizeof bad_flag, &rlen) == ST_BAD_PARAM);
    CHECK(pNtSetInformationDebugObject(dbg, 1, NULL, sizeof flag0, &rlen) == ST_ACC_VIOL);
    CHECK(pNtSetInformationDebugObject(dbg, 1, &flag0, sizeof flag0, (ULONG *)(ULONG_PTR)0x100) == ST_ACC_VIOL);
    CHECK(pNtSetInformationDebugObject(NULL, 1, &flag0, sizeof flag0, &rlen) == ST_BAD_HANDLE);
    CHECK(pNtSetInformationDebugObject(ev, 1, &flag0, sizeof flag0, &rlen) == ST_TYPE_MIS);
    CHECK(pNtSetInformationDebugObject(dbg_ro, 1, &flag0, sizeof flag0, &rlen) == ST_ACC_DENIED);

    /* NtRemoveProcessDebug */
    CHECK(pNtRemoveProcessDebug(self, dbg) == ST_PORT_NOT_SET);
    CHECK(pZwRemoveProcessDebug(self, dbg_ro) == ST_ACC_DENIED);
    CHECK(pNtRemoveProcessDebug(low_proc, dbg) == ST_ACC_DENIED);
    CHECK(pNtRemoveProcessDebug(NULL, dbg) == ST_BAD_HANDLE);
    CHECK(pNtRemoveProcessDebug(ev, dbg) == ST_TYPE_MIS);
    CHECK(pNtRemoveProcessDebug(self, NULL) == ST_BAD_HANDLE);
    CHECK(pNtRemoveProcessDebug(self, ev) == ST_TYPE_MIS);

    /* NtDebugActiveProcess (validation order: process first, then dbg_handle) */
    CHECK(pNtDebugActiveProcess(self, dbg) == ST_ACC_DENIED);
    CHECK(pZwDebugActiveProcess(self, dbg_ro) == ST_ACC_DENIED);
    CHECK(pNtDebugActiveProcess(NULL, dbg) == ST_BAD_HANDLE);
    CHECK(pNtDebugActiveProcess(NULL, NULL) == ST_BAD_HANDLE);
    CHECK(pNtDebugActiveProcess(ev, dbg) == ST_TYPE_MIS);
    CHECK(pNtDebugActiveProcess(ev, NULL) == ST_TYPE_MIS);
    CHECK(pNtDebugActiveProcess(low_proc, dbg) == ST_ACC_DENIED);
    CHECK(pNtDebugActiveProcess(self, NULL) == ST_BAD_HANDLE);
    CHECK(pNtDebugActiveProcess(self, ev) == ST_TYPE_MIS);

    /* M2 + L3: Live NtDebugActiveProcess with PROCESS_SUSPEND_RESUME (0x0800) only + double attach -> STATUS_PORT_ALREADY_SET */
    {
        WCHAR exe[MAX_PATH] = { 0 }, cmd[MAX_PATH + 32];
        if (GetModuleFileNameW(NULL, exe, MAX_PATH)) {
            swprintf(cmd, MAX_PATH + 32, L"\"%ls\" dbgwait", exe);
            STARTUPINFOW si = { sizeof si };
            PROCESS_INFORMATION pi = { 0 };
            CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
            if (pi.hProcess) {
                HANDLE h_sr = OpenProcess(0x0800 /* PROCESS_SUSPEND_RESUME only */, FALSE, pi.dwProcessId);
                HANDLE dbg2 = NULL;
                CHECK(h_sr != NULL && pNtCreateDebugObject(&dbg2, 0x1F000F, NULL, 0) == 0 && dbg2 != NULL);
                if (h_sr && dbg2) {
                    /* Give child's handle broker a moment to initialize if needed */
                    NTSTATUS ast = 0;
                    for (int tries = 0; tries < 50; tries++) {
                        ast = pNtDebugActiveProcess(h_sr, dbg);
                        if (ast != ST_ACC_DENIED) break;
                        Sleep(20);
                    }
                    CHECK(ast == 0);
                    CHECK(pNtDebugActiveProcess(h_sr, dbg2) == (NTSTATUS)0xC0000048 /* STATUS_PORT_ALREADY_SET */);
                    CHECK(pNtRemoveProcessDebug(h_sr, dbg) == 0);
                }
                if (dbg2) CloseHandle(dbg2);
                if (h_sr) CloseHandle(h_sr);
                TerminateProcess(pi.hProcess, 0);
                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                SetLastError(0x99887766);
            }
        }
    }

    /* NtDebugContinue */
    CID_T cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
    CHECK(pNtDebugContinue(dbg, &cid, 0) == ST_BAD_PARAM);
    CHECK(pNtDebugContinue(dbg, NULL, 0x00010002 /* DBG_CONTINUE */) == ST_ACC_VIOL);
    CHECK(pNtDebugContinue(NULL, &cid, 0x00010002) == ST_BAD_HANDLE);
    CHECK(pNtDebugContinue(ev, &cid, 0x00010002) == ST_TYPE_MIS);
    CHECK(pZwDebugContinue(dbg, &cid, 0x00010002) == ST_BAD_PARAM); /* no pending event */
    HANDLE dbg_no_read = NULL;
    CHECK(pNtCreateDebugObject(&dbg_no_read, 2 /* DEBUG_PROCESS_ASSIGN only */, NULL, 0) == 0 && dbg_no_read);
    CHECK(pNtDebugContinue(dbg_no_read, &cid, 0x00010002) == ST_ACC_DENIED);
    if (dbg_no_read) CloseHandle(dbg_no_read);

    CHECK(GetLastError() == 0x99887766);

    if (dbg_ro) CloseHandle(dbg_ro);
    if (dbg) CloseHandle(dbg);
    if (low_proc) CloseHandle(low_proc);
    if (ev) CloseHandle(ev);
}

/* Topic 329: \KnownDlls / \KnownDlls32 directory & SEC_IMAGE sections, plus NtQueryObject(ObjectTypesInformation) */
static void test_known_dlls(void)
{
    NTF(NTSTATUS, NtOpenDirectoryObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtQueryDirectoryObject, HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    NTF(NTSTATUS, NtOpenSymbolicLinkObject, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtQuerySymbolicLinkObject, HANDLE, USTR *, ULONG *);
    NTF(NTSTATUS, NtOpenSection, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtQuerySection, HANDLE, int, void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtMapViewOfSection, HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
    NTF(NTSTATUS, NtUnmapViewOfSection, HANDLE, void *);
    if (!pNtOpenDirectoryObject || !pNtQueryDirectoryObject || !pNtOpenSymbolicLinkObject ||
        !pNtQuerySymbolicLinkObject || !pNtOpenSection || !pNtQuerySection ||
        !pNtMapViewOfSection || !pNtUnmapViewOfSection) return;

    /* 1. Open and enumerate \KnownDlls */
    USTR u; OA oa;
    us(&u, L"\\KnownDlls");
    oa = (OA){ sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE dir = NULL;
    CHECK(pNtOpenDirectoryObject(&dir, 1 /* DIRECTORY_QUERY */, &oa) == 0 && dir != NULL);
    if (dir) {
        typedef struct { USTR Name, TypeName; } ODI;
        unsigned char buf[8192];
        ULONG ctx = 0, ret = 0;
        int saw_path = 0, saw_ntdll = 0, saw_k32 = 0, saw_kb = 0, saw_u32 = 0;
        for (;;) {
            NTSTATUS st = pNtQueryDirectoryObject(dir, buf, sizeof buf, FALSE, ctx == 0, &ctx, &ret);
            if (st == (NTSTATUS)0x8000001A /* STATUS_NO_MORE_ENTRIES */) break;
            CHECK(st == 0 || st == 0x105 /* STATUS_MORE_ENTRIES */);
            if (st != 0 && st != 0x105) break;
            for (ODI *e = (ODI *)buf; e->Name.Buffer; e++) {
                if (!_wcsicmp(e->Name.Buffer, L"KnownDllPath") && !wcscmp(e->TypeName.Buffer, L"SymbolicLink")) saw_path = 1;
                if (!_wcsicmp(e->Name.Buffer, L"ntdll.dll") && !wcscmp(e->TypeName.Buffer, L"Section")) saw_ntdll = 1;
                if (!_wcsicmp(e->Name.Buffer, L"kernel32.dll") && !wcscmp(e->TypeName.Buffer, L"Section")) saw_k32 = 1;
                if (!_wcsicmp(e->Name.Buffer, L"kernelbase.dll") && !wcscmp(e->TypeName.Buffer, L"Section")) saw_kb = 1;
                if (!_wcsicmp(e->Name.Buffer, L"user32.dll") && !wcscmp(e->TypeName.Buffer, L"Section")) saw_u32 = 1;
            }
            if (st == 0) break;
        }
        CHECK(saw_path && saw_ntdll && saw_k32 && saw_kb && saw_u32);
    }

    /* 2. \KnownDlls\KnownDllPath & \KnownDlls32\KnownDllPath symlinks (M5) */
    us(&u, L"\\KnownDlls\\KnownDllPath");
    oa = (OA){ sizeof oa, NULL, &u, 0x40, NULL, NULL };
    HANDLE lnk = NULL;
    CHECK(pNtOpenSymbolicLinkObject(&lnk, 1 /* SYMBOLIC_LINK_QUERY */, &oa) == 0 && lnk != NULL);
    if (lnk) {
        WCHAR tbuf[260] = { 0 };
        USTR target = { 0, sizeof tbuf, tbuf };
        ULONG rl = 0;
        CHECK(pNtQuerySymbolicLinkObject(lnk, &target, &rl) == 0 && target.Length > 0);
        CHECK(!_wcsicmp(tbuf, L"C:\\Windows\\System32"));
        CloseHandle(lnk);
    }
    us(&u, L"\\KnownDlls32\\KnownDllPath");
    oa = (OA){ sizeof oa, NULL, &u, 0x40, NULL, NULL };
    lnk = NULL;
    CHECK(pNtOpenSymbolicLinkObject(&lnk, 1, &oa) == 0 && lnk != NULL);
    if (lnk) {
        WCHAR tbuf[260] = { 0 };
        USTR target = { 0, sizeof tbuf, tbuf };
        ULONG rl = 0;
        CHECK(pNtQuerySymbolicLinkObject(lnk, &target, &rl) == 0 && target.Length > 0);
        CHECK(!_wcsicmp(tbuf, L"C:\\Windows\\SysWOW64"));
        CloseHandle(lnk);
    }

    /* 3. \KnownDlls32 directory */
    us(&u, L"\\KnownDlls32");
    oa = (OA){ sizeof oa, NULL, &u, 0x40, NULL, NULL };
    HANDLE dir32 = NULL;
    CHECK(pNtOpenDirectoryObject(&dir32, 1, &oa) == 0 && dir32 != NULL);

    /* 4. NtOpenSection + NtMapViewOfSection on KnownDlls entries (direct, case-insensitive, relative, fallback) */
    const WCHAR *paths[] = {
        L"\\KnownDlls\\ntdll.dll",
        L"\\KnownDlls\\NTDLL.DLL",
        L"\\KnownDlls\\kernelbase.dll",
        L"\\KnownDlls\\kernel32.dll",
        L"\\KnownDlls\\user32.dll",
        L"\\KnownDlls\\sechost.dll",
        L"\\KnownDlls32\\ntdll.dll",
    };
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        us(&u, paths[i]);
        oa = (OA){ sizeof oa, NULL, &u, 0x40, NULL, NULL };
        HANDLE sec = NULL;
        NTSTATUS st = pNtOpenSection(&sec, SECTION_MAP_READ | SECTION_MAP_EXECUTE | SECTION_QUERY, &oa);
        CHECK(st == 0 && sec != NULL);
        if (!sec) continue;
        struct { void *Base; ULONG Attrs; LARGE_INTEGER Size; } sbi = { 0 };
        SIZE_T sret = 0;
        CHECK(pNtQuerySection(sec, 0, &sbi, sizeof sbi, &sret) == 0 && sbi.Attrs == 0x1800000 /* SEC_IMAGE | SEC_FILE: Windows-run Wine kernel32/tests/loader.c:625 */ && sbi.Size.QuadPart >= 0x1000);
        if (i == 4) {
            /* Topic 340 + 345: \KnownDlls\user32.dll must carry full PE sections matching in-memory user32.dll */
            HMODULE u32 = GetModuleHandleA("user32.dll");
            if (!u32) u32 = LoadLibraryA("user32.dll");
            void *uview = NULL; SIZE_T uvsz = 0;
            CHECK(u32 != NULL && pNtMapViewOfSection(sec, GetCurrentProcess(), &uview, 0, 0, NULL, &uvsz, 2, 0, PAGE_READONLY) == 0x40000003 /* Windows 26100: sweep274 user32.dll KnownDlls_section */ && uview != NULL);
            if (u32 && uview) {
                const BYTE *vb = (const BYTE *)uview, *mb = (const BYTE *)u32;
                const IMAGE_NT_HEADERS *vnt = (const IMAGE_NT_HEADERS *)(vb + ((const IMAGE_DOS_HEADER *)vb)->e_lfanew);
                const IMAGE_NT_HEADERS *mnt = (const IMAGE_NT_HEADERS *)(mb + ((const IMAGE_DOS_HEADER *)mb)->e_lfanew);
                CHECK(vnt->FileHeader.NumberOfSections >= 2 && vnt->FileHeader.NumberOfSections == mnt->FileHeader.NumberOfSections);
                CHECK(vnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress != 0);
                CHECK(vnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress != 0);
                const IMAGE_SECTION_HEADER *vs = IMAGE_FIRST_SECTION(vnt);
                int checked_text = 0;
                for (WORD si = 0; si < vnt->FileHeader.NumberOfSections; si++) {
                    if (!memcmp(vs[si].Name, ".text", 5)) {
                        DWORD va = vs[si].VirtualAddress, sz = vs[si].SizeOfRawData;
                        CHECK(sz >= 0x1000 && va + sz <= uvsz);
#ifdef _WIN64
                        CHECK(!memcmp(vb + va, mb + va, sz));
#else
                        /* i386: apply .reloc delta (from the ImageBase of the view's header: Windows 26100, sweep274) to a copy of view .text -> byte-for-byte parity */
                        BYTE *copy = (BYTE *)malloc(sz);
                        CHECK(copy != NULL);
                        if (copy) {
                            memcpy(copy, vb + va, sz);
                            const IMAGE_DATA_DIRECTORY *rd = &vnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                            const IMAGE_DATA_DIRECTORY *mrd = &mnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                            CHECK(rd->VirtualAddress && rd->Size >= 8 && rd->Size < 0x20000 && rd->Size == mrd->Size);
                            DWORD delta = (DWORD)((ULONG_PTR)mb - (ULONG_PTR)vnt->OptionalHeader.ImageBase);
                            DWORD at = 0, blks = 0, bad_rel = 0;
                            while (at < rd->Size) {
                                if (rd->Size - at < 8) { bad_rel++; break; }
                                DWORD pg = 0, bsz = 0;
                                memcpy(&pg, vb + rd->VirtualAddress + at, 4);
                                memcpy(&bsz, vb + rd->VirtualAddress + at + 4, 4);
                                if (!pg || bsz < 8 || (bsz & 3) || bsz > rd->Size - at) { bad_rel++; break; }
                                for (DWORD k = 8; k + 2 <= bsz; k += 2) {
                                    WORD e = 0; memcpy(&e, vb + rd->VirtualAddress + at + k, 2);
                                    if ((e >> 12) == 3) {
                                        DWORD rva = pg + (e & 0xFFFu);
                                        if (rva >= va && rva + 4 <= va + sz) {
                                            DWORD v = 0; memcpy(&v, copy + (rva - va), 4); v += delta; memcpy(copy + (rva - va), &v, 4);
                                        }
                                    }
                                }
                                blks++;
                                at += bsz;
                            }
                            CHECK(!bad_rel && blks > 0 && at == rd->Size);
                            CHECK(!memcmp(copy, mb + va, sz));
                            free(copy);
                        }
#endif
                        checked_text = 1;
                    }
                }
                CHECK(checked_text == 1);
                pNtUnmapViewOfSection(GetCurrentProcess(), uview);
            }
        }
        if (i == 0) {
            /* L3: SectionImageInformation (1) on SEC_IMAGE section */
            typedef struct {
                void *TransferAddress; ULONG ZeroBits; SIZE_T MaximumStackSize, CommittedStackSize;
                ULONG SubSystemType; USHORT MinorSub, MajorSub, MajorOs, MinorOs, Chars, DllChars, Machine;
                BOOLEAN ContainsCode; UCHAR Flags; ULONG LoaderFlags, FileSize, CheckSum;
            } SII_;
            _Static_assert(sizeof(SII_) == (sizeof(void *) == 8 ? 64 : 48), "SII_ size");
            SII_ sii = { 0 }; SIZE_T sii_ret = 0;
            CHECK(pNtQuerySection(sec, 1, &sii, sizeof sii, &sii_ret) == 0 && sii_ret == sizeof sii);
            CHECK(sii.Machine == (sizeof(void *) == 8 ? 0x8664 : 0x014C));
        }
        void *base = NULL;
        SIZE_T vsz = 0;
        st = pNtMapViewOfSection(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READONLY);
        CHECK((st == 0 || st == 0x40000003 /* STATUS_IMAGE_NOT_AT_BASE */) && base != NULL && vsz >= 0x1000);
        if (base) {
            const unsigned char *b = (const unsigned char *)base;
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
            CHECK(dos->e_magic == 0x5A4D && dos->e_lfanew >= 0x40 && (SIZE_T)dos->e_lfanew + 24 < vsz);
            DWORD sig = 0;
            memcpy(&sig, b + dos->e_lfanew, 4);
            CHECK(sig == 0x00004550);
            if (i == 0 || (sizeof(void *) == 4 && i == 6)) {
                /* Verify \KnownDlls\ntdll.dll (and \KnownDlls32\ntdll.dll on i386) export directory matches loaded ntdll.dll */
                HMODULE loaded = GetModuleHandleA("ntdll.dll");
                const IMAGE_NT_HEADERS *lnth = (const IMAGE_NT_HEADERS *)((const unsigned char *)loaded + ((const IMAGE_DOS_HEADER *)loaded)->e_lfanew);
                const IMAGE_NT_HEADERS *mnth = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
                DWORD l_ed_rva = lnth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                DWORD m_ed_rva = mnth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                CHECK(l_ed_rva != 0 && m_ed_rva == l_ed_rva);
                DWORD rtl_rva = 0;
                if (m_ed_rva) {
                    const IMAGE_EXPORT_DIRECTORY *led = (const IMAGE_EXPORT_DIRECTORY *)((const unsigned char *)loaded + l_ed_rva);
                    const IMAGE_EXPORT_DIRECTORY *med = (const IMAGE_EXPORT_DIRECTORY *)(b + m_ed_rva);
                    CHECK(med->NumberOfNames > 0 && med->NumberOfNames == led->NumberOfNames && med->NumberOfFunctions == led->NumberOfFunctions && med->NumberOfFunctions >= med->NumberOfNames);
                    const DWORD *mnames = (const DWORD *)(b + med->AddressOfNames);
                    const DWORD *mfuncs = (const DWORD *)(b + med->AddressOfFunctions);
                    const WORD *mords = (const WORD *)(b + med->AddressOfNameOrdinals);
                    int found_ntclose = 0, found_ntcont = 0, found_kued = 0, bad_rva = 0;
                    for (DWORD k = 0; k < med->NumberOfNames; k++) {
                        const char *nm = (const char *)(b + mnames[k]);
                        DWORD frva = mfuncs[mords[k]];
                        if (!frva || frva >= mnth->OptionalHeader.SizeOfImage) bad_rva++;
                        if (!strcmp(nm, "NtClose")) found_ntclose = 1;
                        if (!strcmp(nm, "NtContinue")) found_ntcont = 1;
                        if (!strcmp(nm, "KiUserExceptionDispatcher")) found_kued = 1;
                        if (!strcmp(nm, "RtlNtStatusToDosError")) rtl_rva = frva;
                    }
                    CHECK(found_ntclose && found_ntcont && found_kued && !bad_rva);
                }
                /* Calling a thunk directly through the mapped \KnownDlls(32)\ntdll.dll view must work */
                if (rtl_rva) {
                    ULONG (WINAPI *pErr)(NTSTATUS) = (ULONG (WINAPI *)(NTSTATUS))(b + rtl_rva);
                    CHECK(pErr((NTSTATUS)0xC0000005) == ERROR_NOACCESS);
                }
                /* Verify mapped \KnownDlls\ntdll.dll .text matches loaded in-memory ntdll.dll byte-for-byte */
                const IMAGE_SECTION_HEADER *sec_hdr = IMAGE_FIRST_SECTION(mnth);
                int checked_text = 0;
                for (WORD si = 0; si < mnth->FileHeader.NumberOfSections; si++) {
                    if (!memcmp(sec_hdr[si].Name, ".text", 6)) {
                        DWORD va = sec_hdr[si].VirtualAddress, sz = sec_hdr[si].Misc.VirtualSize;
                        CHECK(va && sz >= 0x1000 && va + sz <= vsz);
#ifdef _WIN64
                        CHECK(!memcmp((const unsigned char *)loaded + va, b + va, sz));
#else
                        BYTE *copy = (BYTE *)malloc(sz);
                        CHECK(copy != NULL);
                        if (copy) {
                            memcpy(copy, b + va, sz);
                            const IMAGE_DATA_DIRECTORY *rd = &mnth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                            const IMAGE_DATA_DIRECTORY *lrd = &lnth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                            CHECK(rd->VirtualAddress && rd->Size >= 8 && rd->Size < 0x20000 && rd->Size == lrd->Size);
                            DWORD delta = (DWORD)((ULONG_PTR)loaded - (ULONG_PTR)mnth->OptionalHeader.ImageBase);   /* the view is fixed up for its header's ImageBase (sweep274) */
                            DWORD at = 0, blks = 0, bad_rel = 0;
                            while (at < rd->Size) {
                                if (rd->Size - at < 8) { bad_rel++; break; }
                                DWORD pg = 0, bsz = 0;
                                memcpy(&pg, b + rd->VirtualAddress + at, 4);
                                memcpy(&bsz, b + rd->VirtualAddress + at + 4, 4);
                                if (!pg || bsz < 8 || (bsz & 3) || bsz > rd->Size - at) { bad_rel++; break; }
                                for (DWORD k = 8; k + 2 <= bsz; k += 2) {
                                    WORD e = 0; memcpy(&e, b + rd->VirtualAddress + at + k, 2);
                                    if ((e >> 12) == 3) {
                                        DWORD rva = pg + (e & 0xFFFu);
                                        if (rva >= va && rva + 4 <= va + sz) {
                                            DWORD v = 0; memcpy(&v, copy + (rva - va), 4); v += delta; memcpy(copy + (rva - va), &v, 4);
                                        }
                                    }
                                }
                                blks++;
                                at += bsz;
                            }
                            CHECK(!bad_rel && blks > 0 && at == rd->Size);
                            CHECK(!memcmp(copy, (const unsigned char *)loaded + va, sz));
                            free(copy);
                        }
#endif
                        checked_text = 1;
                        break;
                    }
                }
                CHECK(checked_text);
            }
            CHECK(pNtUnmapViewOfSection(GetCurrentProcess(), base) == 0);
        }
        CloseHandle(sec);
    }

#ifndef _WIN64
    /* Topic 345 H1: crafted i386 ntdll.dll copy with wrapping (0xFFFFFFFC) or out-of-range (0x1000)
     * Wow64Transition export RVA must be rejected cleanly with ERROR_BAD_EXE_FORMAT (no OOB write or silent skip). */
    {
        char sys_nt[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 }, tmp_dll[MAX_PATH] = { 0 };
        GetSystemWow64DirectoryA(sys_nt, sizeof sys_nt);
        if (sys_nt[0]) strcat(sys_nt, "\\ntdll.dll");
        HANDLE hf = sys_nt[0] ? CreateFileA(sys_nt, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD fsz = GetFileSize(hf, NULL), got = 0;
            BYTE *img = (fsz >= 0x2000 && fsz < 16u * 1024u * 1024u) ? (BYTE *)malloc(fsz) : NULL;
            CHECK(img && ReadFile(hf, img, fsz, &got, NULL) && got == fsz);
            CloseHandle(hf);
            if (img && got == fsz) {
                IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)(img + ((IMAGE_DOS_HEADER *)img)->e_lfanew);
                IMAGE_DATA_DIRECTORY *edd = &nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(img + edd->VirtualAddress);
                DWORD *funcs = (DWORD *)(img + ed->AddressOfFunctions);
                DWORD *names = (DWORD *)(img + ed->AddressOfNames);
                WORD *ords = (WORD *)(img + ed->AddressOfNameOrdinals);
                DWORD wt_slot = (DWORD)-1;
                for (DWORD k = 0; k < ed->NumberOfNames; k++) {
                    if (!strcmp((const char *)(img + names[k]), "Wow64Transition")) { wt_slot = ords[k]; break; }
                }
                CHECK(wt_slot != (DWORD)-1);
                if (wt_slot != (DWORD)-1 && GetTempPathA(sizeof tmp_dir, tmp_dir)) {
                    static const DWORD bad_rvas[2] = { 0xFFFFFFFCu, 0x1000u };
                    for (int ci = 0; ci < 2; ci++) {
                        funcs[wt_slot] = bad_rvas[ci];
                        snprintf(tmp_dll, sizeof tmp_dll, "%s\\t345_bad_wt_%lu_%d.dll", tmp_dir, (unsigned long)GetCurrentProcessId(), ci);
                        HANDLE wf = CreateFileA(tmp_dll, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                        DWORD wr = 0;
                        CHECK(wf != INVALID_HANDLE_VALUE && WriteFile(wf, img, fsz, &wr, NULL) && wr == fsz);
                        if (wf != INVALID_HANDLE_VALUE) CloseHandle(wf);
                        SetLastError(0);
                        HMODULE hbad = LoadLibraryA(tmp_dll);
                        DWORD err = GetLastError();
                        CHECK(hbad == NULL && err == ERROR_BAD_EXE_FORMAT);
                        if (hbad) FreeLibrary(hbad);
                        DeleteFileA(tmp_dll);
                    }
                }
            }
            free(img);
        }
    }
#endif

    /* 5. Relative open via RootDirectory = \KnownDlls handle + MAXIMUM_ALLOWED */
    if (dir) {
        us(&u, L"ntdll.dll");
        oa = (OA){ sizeof oa, dir, &u, 0x40, NULL, NULL };
        HANDLE sec = NULL;
        CHECK(pNtOpenSection(&sec, MAXIMUM_ALLOWED, &oa) == 0 && sec != NULL);
        if (sec) {
            void *base = NULL; SIZE_T vsz = 0;
            NTSTATUS st = pNtMapViewOfSection(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
            CHECK((st == 0 || st == 0x40000003) && base != NULL);
            if (base) pNtUnmapViewOfSection(GetCurrentProcess(), base);
            CloseHandle(sec);
        }
        /* Failure cases relative to dir (Win11 26100 sweep110 n0: NtOpenSection zeroes *out on entry) */
        us(&u, L"nope.dll");
        HANDLE bad = (HANDLE)(ULONG_PTR)0xdead;
        CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000034 && bad == NULL);
    }

    /* 6. Failure, case-sensitivity (M1), bad-pointer (H3), and access-denied (M2) cases */
    HANDLE bad = (HANDLE)(ULONG_PTR)0xdead;
    us(&u, L"\\KnownDlls\\nope.dll");
    oa = (OA){ sizeof oa, NULL, &u, 0x40, NULL, NULL };
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */);

    us(&u, L"\\KnownDlls");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == ST_TYPE_MISMATCH);

    us(&u, L"\\KnownDlls\\KnownDllPath");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == ST_TYPE_MISMATCH);

    us(&u, L"\\KnownDlls\\");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000033 /* STATUS_OBJECT_NAME_INVALID */);

    us(&u, L"\\KnownDlls\\\\ntdll.dll");   /* N1: double backslash */
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000033);

    us(&u, L"\\KnownDlls\\sub\\ntdll.dll");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC000003A /* STATUS_OBJECT_PATH_NOT_FOUND */);

    /* M1: case-sensitivity without OBJ_CASE_INSENSITIVE, oa.Length validation, RootDirectory + NULL ObjectName */
    us(&u, L"\\KnownDlls\\ntdll.dll");
    oa = (OA){ sizeof oa, NULL, &u, 0, NULL, NULL };
    HANDLE cs_sec = NULL;
    CHECK(pNtOpenSection(&cs_sec, SECTION_MAP_READ, &oa) == 0 && cs_sec != NULL);
    if (cs_sec) CloseHandle(cs_sec);
    us(&u, L"\\KnownDlls\\NTDLL.DLL");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000034);
    us(&u, L"\\KnownDlls\\knowndllpath");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000034);
    us(&u, L"\\KnownDlls\\KnownDllPath");
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &oa) == ST_TYPE_MISMATCH);
    if (dir) {
        OA null_oa = { sizeof null_oa, dir, NULL, 0x40, NULL, NULL };
        CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &null_oa) == (NTSTATUS)0xC0000033 /* STATUS_OBJECT_NAME_INVALID */);
        USTR empty_u = { 0, 0, L"" };
        OA empty_oa = { sizeof empty_oa, dir, &empty_u, 0x40, NULL, NULL };
        CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &empty_oa) == ST_TYPE_MISMATCH);
    }
    us(&u, L"\\KnownDlls\\ntdll.dll");
    OA bad_len_oa = { 0, NULL, &u, 0x40, NULL, NULL };
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &bad_len_oa) == ST_INVALID_PARAMETER);

    /* H3 + RL1: bad SectionHandle / ObjectAttributes / ObjectName pointers -> STATUS_ACCESS_VIOLATION */
    oa = (OA){ sizeof oa, NULL, &u, 0x40, NULL, NULL };
    CHECK(pNtOpenSection(NULL, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000005);
    CHECK(pNtOpenSection((HANDLE *)(ULONG_PTR)0x100, SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000005);
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, (OA *)(ULONG_PTR)0x100) == (NTSTATUS)0xC0000005);
    OA bad_on_oa = { sizeof bad_on_oa, NULL, (USTR *)(ULONG_PTR)0x100, 0x40, NULL, NULL };
    CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &bad_on_oa) == (NTSTATUS)0xC0000005);
    {
        USTR bno_u; us(&bno_u, L"\\BaseNamedObjects");
        OA bno_oa = { sizeof bno_oa, NULL, &bno_u, 0x40, NULL, NULL };
        HANDLE bno = NULL;
        CHECK(pNtOpenDirectoryObject(&bno, 1, &bno_oa) == 0 && bno != NULL);
        if (bno) {
            OA bno_bad_on = { sizeof bno_bad_on, bno, (USTR *)(ULONG_PTR)0x100, 0x40, NULL, NULL };
            CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &bno_bad_on) == (NTSTATUS)0xC0000005);
            USTR bad_buf_u = { 10, 10, (WCHAR *)(ULONG_PTR)0x100 };
            OA bno_bad_buf = { sizeof bno_bad_buf, bno, &bad_buf_u, 0x40, NULL, NULL };
            CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &bno_bad_buf) == (NTSTATUS)0xC0000005);
            CloseHandle(bno);
        }
        OA inv_root_bad_on = { sizeof inv_root_bad_on, (HANDLE)(ULONG_PTR)0xdead, (USTR *)(ULONG_PTR)0x100, 0x40, NULL, NULL };
        CHECK(pNtOpenSection(&bad, SECTION_MAP_READ, &inv_root_bad_on) == (NTSTATUS)0xC0000005);
    }

    /* M2 + RM2: disallowed access masks (including ACCESS_SYSTEM_SECURITY, reserved bits, and MAXIMUM_ALLOWED combos) */
    CHECK(pNtOpenSection(&bad, SECTION_MAP_WRITE, &oa) == ST_ACCESS_DENIED);
    CHECK(pNtOpenSection(&bad, MAXIMUM_ALLOWED | SECTION_MAP_WRITE, &oa) == ST_ACCESS_DENIED);
    CHECK(pNtOpenSection(&bad, DELETE, &oa) == ST_ACCESS_DENIED);
    CHECK(pNtOpenSection(&bad, WRITE_DAC, &oa) == ST_ACCESS_DENIED);
    CHECK(pNtOpenSection(&bad, WRITE_OWNER, &oa) == ST_ACCESS_DENIED);
    CHECK(pNtOpenSection(&bad, 0x01000000 /* ACCESS_SYSTEM_SECURITY */, &oa) == (NTSTATUS)0xC0000061);
    CHECK(pNtOpenSection(&bad, 0x01000000 | SECTION_MAP_READ, &oa) == (NTSTATUS)0xC0000061);
    CHECK(pNtOpenSection(&bad, 0x01000000 | MAXIMUM_ALLOWED, &oa) == (NTSTATUS)0xC0000061);
    CHECK(pNtOpenSection(&bad, 0x04000000, &oa) == ST_ACCESS_DENIED);
    CHECK(pNtOpenSection(&bad, 0x08000000 | SECTION_MAP_READ, &oa) == ST_ACCESS_DENIED);
    HANDLE sec_ro = NULL;
    CHECK(pNtOpenSection(&sec_ro, SECTION_MAP_READ, &oa) == 0 && sec_ro != NULL);
    if (sec_ro) {
        void *base = NULL; SIZE_T vsz = 0;
        CHECK(pNtMapViewOfSection(sec_ro, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_EXECUTE_READ) == ST_ACCESS_DENIED);
        base = NULL; vsz = 0;
        NTSTATUS st = pNtMapViewOfSection(sec_ro, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
        CHECK((st == 0 || st == 0x40000003) && base != NULL);
        if (base) pNtUnmapViewOfSection(GetCurrentProcess(), base);
        CloseHandle(sec_ro);
    }

    /* 7. On-disk base DLLs (system32 on x64, SysWOW64 on i386): valid non-empty PE EAT + in-image RVAs */
    {
        char sysdir[MAX_PATH] = "";
#ifdef _WIN64
        UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
#else
        UINT slen = GetSystemWow64DirectoryA(sysdir, MAX_PATH);
#endif
        CHECK(slen > 0);
        static const char *const disk_dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "win32u.dll" };
        for (size_t di = 0; di < sizeof disk_dlls / sizeof disk_dlls[0]; di++) {
            char fpath[MAX_PATH + 32];
            snprintf(fpath, sizeof fpath, "%s\\%s", sysdir, disk_dlls[di]);
            HANDLE hf = CreateFileA(fpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE);
            if (hf == INVALID_HANDLE_VALUE) continue;
            DWORD fsz = GetFileSize(hf, NULL);
            CHECK(fsz >= 0x200000);
            BYTE *buf = fsz ? (BYTE *)malloc(fsz) : NULL;
            DWORD got = 0;
            CHECK(buf && ReadFile(hf, buf, fsz, &got, NULL) && got == fsz);
            CloseHandle(hf);
            if (buf && got == fsz) {
                const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)buf;
                CHECK(dos->e_magic == 0x5A4D && (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= fsz);
                const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
                CHECK(nt->Signature == 0x4550);
                const IMAGE_DATA_DIRECTORY *edd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                CHECK(edd->VirtualAddress && edd->VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) <= fsz);
                const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(buf + edd->VirtualAddress);
                CHECK(ed->NumberOfNames > 0 && ed->NumberOfFunctions >= ed->NumberOfNames);
                const DWORD *funcs = (const DWORD *)(buf + ed->AddressOfFunctions);
                const WORD *ords = (const WORD *)(buf + ed->AddressOfNameOrdinals);
                DWORD bad_rva = 0;
                for (DWORD k = 0; k < ed->NumberOfNames; k++) {
                    DWORD frva = funcs[ords[k]];
                    if (!frva || frva >= nt->OptionalHeader.SizeOfImage) bad_rva++;
                }
                CHECK(bad_rva == 0);
#ifndef _WIN64
                const IMAGE_DATA_DIRECTORY *rdd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                CHECK(rdd->VirtualAddress && rdd->Size >= 8 && rdd->VirtualAddress + rdd->Size <= fsz);
#endif
            }
            free(buf);
        }
    }

    if (dir32) CloseHandle(dir32);
    if (dir) CloseHandle(dir);
}

static void test_object_types_info(void)
{
    typedef struct {
        USTR TypeName;
        ULONG TotalNumberOfObjects;
        ULONG TotalNumberOfHandles;
        ULONG TotalPagedPoolUsage;
        ULONG TotalNonPagedPoolUsage;
        ULONG TotalNamePoolUsage;
        ULONG TotalHandleTableUsage;
        ULONG HighWaterNumberOfObjects;
        ULONG HighWaterNumberOfHandles;
        ULONG HighWaterPagedPoolUsage;
        ULONG HighWaterNonPagedPoolUsage;
        ULONG HighWaterNamePoolUsage;
        ULONG HighWaterHandleTableUsage;
        ULONG InvalidAttributes;
        GENERIC_MAPPING GenericMapping;
        ULONG ValidAccessMask;
        BOOLEAN SecurityRequired;
        BOOLEAN MaintainHandleCount;
        UCHAR TypeIndex;
        CHAR ReservedByte;
        ULONG PoolType;
        ULONG DefaultPagedPoolCharge;
        ULONG DefaultNonPagedPoolCharge;
    } OTI_;
    _Static_assert(sizeof(OTI_) == (sizeof(void *) == 8 ? 104 : 96), "OBJECT_TYPE_INFORMATION size");

    /* 1. Too-small / NULL buffer -> STATUS_INFO_LENGTH_MISMATCH + required length; bad pointers -> STATUS_ACCESS_VIOLATION (H1) */
    ULONG need = 0;
    CHECK(NtQueryObject(NULL, 3 /* ObjectTypesInformation */, NULL, 0, &need) == ST_INFO_LENGTH_MISMATCH);
    CHECK(need > sizeof(ULONG) + sizeof(OTI_));
    CHECK(NtQueryObject(NULL, 3, NULL, 64, &need) == (NTSTATUS)0xC0000005);
    CHECK(NtQueryObject(NULL, 3, (void *)(ULONG_PTR)0x100, 64, &need) == (NTSTATUS)0xC0000005);
    CHECK(NtQueryObject(NULL, 3, NULL, 0, (ULONG *)(ULONG_PTR)0x100) == (NTSTATUS)0xC0000005);

    unsigned char tiny[64];
    memset(tiny, 0xCC, sizeof tiny);
    ULONG need2 = 0;
    CHECK(NtQueryObject(NULL, 3, tiny, sizeof tiny, &need2) == ST_INFO_LENGTH_MISMATCH);
    CHECK(need2 == need);
    ULONG tiny_cnt = 0;
    memcpy(&tiny_cnt, tiny, sizeof tiny_cnt);
    CHECK(tiny_cnt > 0 && tiny_cnt < 100);

    /* 2. Valid buffer: create a live Event handle (+ dup to test handle vs object dedup) and check class 2 (M3) & class 3 */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), ev2 = NULL;
    CHECK(ev != NULL);
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev2, 0, FALSE, DUPLICATE_SAME_ACCESS) && ev2 != NULL);

    /* H1 + M3: ObjectTypeInformation (2) bad pointers + live object/handle counts */
    CHECK(NtQueryObject(ev, 2, (void *)(ULONG_PTR)0x100, 256, NULL) == (NTSTATUS)0xC0000005);
    CHECK(NtQueryObject(ev, 2, NULL, 0, (ULONG *)(ULONG_PTR)0x100) == (NTSTATUS)0xC0000005);
    unsigned char oti_buf[256] = { 0 };
    ULONG oti_ret = 0;
    CHECK(NtQueryObject(ev, 2, oti_buf, sizeof oti_buf, &oti_ret) == 0 && oti_ret >= sizeof(OTI_) + 12);
    OTI_ *ev_oti = (OTI_ *)oti_buf;
    CHECK(!wcscmp(ev_oti->TypeName.Buffer, L"Event"));
    CHECK(ev_oti->TotalNumberOfObjects >= 1 && ev_oti->TotalNumberOfHandles >= ev_oti->TotalNumberOfObjects + 1);
    CHECK(ev_oti->HighWaterNumberOfObjects >= ev_oti->TotalNumberOfObjects && ev_oti->HighWaterNumberOfHandles >= ev_oti->TotalNumberOfHandles);

    unsigned char *buf = (unsigned char *)calloc(1, need + 64);
    CHECK(buf != NULL);
    if (buf) {
        ULONG retlen = 0;
        CHECK(NtQueryObject(NULL, 3, buf, need, &retlen) == 0);
        CHECK(retlen == need);

        ULONG ntypes = 0;
        memcpy(&ntypes, buf, sizeof ntypes);
        CHECK(ntypes == tiny_cnt && ntypes >= 10);

        const ULONG_PTR align = sizeof(void *) - 1;
        unsigned char *p = (unsigned char *)(((ULONG_PTR)(buf + sizeof(ULONG)) + align) & ~align);
        int saw_event = 0, saw_file = 0, saw_section = 0, saw_proc = 0, saw_thr = 0, saw_dir = 0, saw_dbg = 0;
        for (ULONG i = 0; i < ntypes; i++) {
            CHECK(p + sizeof(OTI_) <= buf + retlen);
            OTI_ *t = (OTI_ *)p;
            CHECK(t->TypeName.Length > 0 && (t->TypeName.Length & 1) == 0);
            CHECK(t->TypeName.MaximumLength == t->TypeName.Length + 2);
            CHECK(t->TypeName.Buffer == (WCHAR *)(p + sizeof(OTI_)));
            CHECK(t->TypeName.Buffer[t->TypeName.Length / 2] == 0);
            CHECK(t->TypeIndex >= 2 && t->ValidAccessMask != 0);
            if (!wcscmp(t->TypeName.Buffer, L"Type")) {
                CHECK(t->TotalNumberOfObjects >= ntypes && t->HighWaterNumberOfObjects >= ntypes);
            }
            if (!wcscmp(t->TypeName.Buffer, L"Event")) { saw_event = 1; CHECK(t->TotalNumberOfHandles >= t->TotalNumberOfObjects + 1 && t->TotalNumberOfObjects >= 1); }
            if (!wcscmp(t->TypeName.Buffer, L"File")) saw_file = 1;
            if (!wcscmp(t->TypeName.Buffer, L"Section")) saw_section = 1;
            if (!wcscmp(t->TypeName.Buffer, L"Process")) {
                saw_proc = 1;
                CHECK(t->TotalNumberOfObjects >= 1 && t->HighWaterNumberOfObjects >= 1);
                CHECK(t->GenericMapping.GenericWrite == 0x00020BEA && t->GenericMapping.GenericExecute == 0x00121001);
            }
            if (!wcscmp(t->TypeName.Buffer, L"Thread")) {
                saw_thr = 1;
                CHECK(t->TotalNumberOfObjects >= 1 && t->HighWaterNumberOfObjects >= 1);
                CHECK(t->GenericMapping.GenericWrite == 0x00020437 && t->GenericMapping.GenericExecute == 0x00121800);
            }
            if (!wcscmp(t->TypeName.Buffer, L"Directory")) saw_dir = 1;
            if (!wcscmp(t->TypeName.Buffer, L"DebugObject")) saw_dbg = 1;
            p = (unsigned char *)(((ULONG_PTR)((unsigned char *)t->TypeName.Buffer + t->TypeName.MaximumLength) + align) & ~align);
        }
        CHECK(p == buf + retlen);
        CHECK(saw_event && saw_file && saw_section && saw_proc && saw_thr && saw_dir && saw_dbg);

        /* Non-NULL handle is also accepted for ObjectTypesInformation */
        ULONG retlen2 = 0;
        CHECK(NtQueryObject(ev, 3, buf, need, &retlen2) == 0 && retlen2 == need);
        free(buf);
    }
    if (ev2) CloseHandle(ev2);
    if (ev) CloseHandle(ev);
}

/* Topic 340: NtProtectVirtualMemory alignment/write-back/LastError + NtQuerySystemInformation classes 5, 16, 64 */
static void test_topic340_parity(void)
{
    NTF(NTSTATUS, NtProtectVirtualMemory, HANDLE, void **, SIZE_T *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQuerySystemInformation, int, void *, ULONG, ULONG *);
    CHECK(pNtProtectVirtualMemory && pNtQuerySystemInformation);
    if (!pNtProtectVirtualMemory || !pNtQuerySystemInformation) return;

    /* 1. NtProtectVirtualMemory: pointer validation, page-align write-back, LastError preservation */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (mem) {
        void *pb = mem + 0x123;
        SIZE_T ps = 0x1000;   /* 0x0123..0x1123 spans pages 0 and 1 (0x0000..0x2000) */
        ULONG oldp = 0;
        SetLastError(0x13572468u);
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READONLY, &oldp) == 0);
        CHECK(pb == (void *)mem && ps == 0x2000 && oldp == PAGE_READWRITE);
        CHECK(GetLastError() == 0x13572468u);
        /* 0x0123..0x2023 spans pages 0, 1, and 2 (0x0000..0x3000) */
        pb = mem + 0x123; ps = 0x1F00; oldp = 0;
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READWRITE, &oldp) == 0);
        CHECK(pb == (void *)mem && ps == 0x3000 && oldp == PAGE_READONLY);
        CHECK(GetLastError() == 0x13572468u);

        /* Bad pointers -> STATUS_ACCESS_VIOLATION, preserving LastError */
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), NULL, &ps, PAGE_READWRITE, &oldp) == (NTSTATUS)0xC0000005);
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, NULL, PAGE_READWRITE, &oldp) == (NTSTATUS)0xC0000005);
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READWRITE, NULL) == (NTSTATUS)0xC0000005);
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), (void **)(ULONG_PTR)0x100, &ps, PAGE_READWRITE, &oldp) == (NTSTATUS)0xC0000005);
        /* Zero size -> STATUS_INVALID_PARAMETER; bad prot -> STATUS_INVALID_PAGE_PROTECTION */
        SIZE_T z = 0;
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &z, PAGE_READWRITE, &oldp) == (NTSTATUS)0xC000000D);
        CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, 0x12345678u, &oldp) == (NTSTATUS)0xC0000045);
        CHECK(GetLastError() == 0x13572468u);
        /* L1: output pointer inside the page being made PAGE_READONLY or PAGE_GUARD: the protection changed, so success
         * with the write skipped (as VirtualProtect and Windows), without crashing host code or consuming the new PAGE_GUARD
         * (bug: STATUS_ACCESS_VIOLATION for a change that had happened) */
        {
            ULONG *in_page_old = (ULONG *)(mem + 0x100);
            *in_page_old = 0xCAFEBABEu;
            pb = mem; ps = 0x1000;
            CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READONLY, in_page_old) == 0);
            CHECK(*in_page_old == 0xCAFEBABEu);
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(mem, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READONLY);
            pb = mem; ps = 0x1000;
            CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READWRITE, &oldp) == 0 && oldp == PAGE_READONLY);
            pb = mem; ps = 0x1000;
            CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READWRITE | PAGE_GUARD, in_page_old) == 0);
            CHECK(VirtualQuery(mem, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
            pb = mem; ps = 0x1000;
            CHECK(pNtProtectVirtualMemory(GetCurrentProcess(), &pb, &ps, PAGE_READWRITE, &oldp) == 0);
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* 2. SystemProcessInformation (5): ABI layout, HandleCount, non-zero StartAddress, ClientId */
    {
        typedef struct {
            LONGLONG KernelTime, UserTime, CreateTime;
            ULONG WaitTime;
            void *StartAddress;
            HANDLE UniqueProcess, UniqueThread;
            LONG Priority, BasePriority;
            ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
        } STI_;
        typedef struct {
            ULONG NextEntryOffset, NumberOfThreads;
            LONGLONG WorkingSetPrivateSize;
            ULONG HardFaultCount, NumberOfThreadsHighWatermark;
            ULONGLONG CycleTime;
            LONGLONG CreateTime, UserTime, KernelTime;
            USTR ImageName;
            LONG BasePriority;
            HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
            ULONG HandleCount, SessionId;
            ULONG_PTR UniqueProcessKey;
            SIZE_T VmCounters[12];
            ULONGLONG IoCounters[6];
        } SPI_;
        _Static_assert(sizeof(STI_) == (sizeof(void *) == 8 ? 0x50 : 0x40), "STI_ size");
        _Static_assert(sizeof(SPI_) == (sizeof(void *) == 8 ? 0x100 : 0xB8), "SPI_ size");
        ULONG need = 0;
        CHECK(pNtQuerySystemInformation(5, NULL, 0, &need) == ST_INFO_LENGTH_MISMATCH && need >= sizeof(SPI_) + sizeof(STI_));
        BYTE *buf = (BYTE *)calloc(1, need + 4096);
        CHECK(buf != NULL);
        if (buf) {
            ULONG got = 0;
            CHECK(pNtQuerySystemInformation(5, buf, need + 4096, &got) == 0 && got > 0);
            DWORD mypid = GetCurrentProcessId(), mytid = GetCurrentThreadId();
            int saw_self = 0, saw_tid = 0;
            for (const BYTE *p = buf; ; ) {
                const SPI_ *sp = (const SPI_ *)p;
                if (!sp->UniqueProcessId)   /* Idle: no name, {0, 0, NULL}, and no creation time */
                    CHECK(p == buf && sp->NumberOfThreads >= 1 && !sp->ImageName.Length && !sp->ImageName.Buffer && !sp->CreateTime && !sp->SessionId);
                else CHECK(sp->NumberOfThreads >= 1 && sp->ImageName.Length > 0 && sp->ImageName.Buffer != NULL);
                if ((DWORD)(ULONG_PTR)sp->UniqueProcessId == mypid) {
                    saw_self = 1;
                    CHECK(sp->HandleCount > 0);
                    const STI_ *ts = (const STI_ *)(p + sizeof(SPI_));
                    for (ULONG i = 0; i < sp->NumberOfThreads; i++) {
                        CHECK(ts[i].StartAddress != NULL);
                        CHECK((DWORD)(ULONG_PTR)ts[i].UniqueProcess == mypid);
                        if ((DWORD)(ULONG_PTR)ts[i].UniqueThread == mytid) saw_tid = 1;
                    }
                }
                if (!sp->NextEntryOffset) break;
                p += sp->NextEntryOffset;
            }
            CHECK(saw_self && saw_tid);
            free(buf);
        }
    }

    /* 3. SystemHandleInformation (16) and SystemExtendedHandleInformation (64) */
    {
        typedef struct {
            ULONG UniqueProcessId;
            BYTE ObjectTypeIndex, HandleAttributes;
            USHORT HandleValue;
            void *Object;
            ULONG GrantedAccess;
        } SHE_;
        typedef struct { ULONG NumberOfHandles; SHE_ Handles[1]; } SHI_;
        typedef struct {
            void *Object;
            ULONG_PTR UniqueProcessId, HandleValue;
            ULONG GrantedAccess;
            USHORT CreatorBackTraceIndex, ObjectTypeIndex;
            ULONG HandleAttributes, Reserved;
        } SHEX_;
        typedef struct { ULONG_PTR NumberOfHandles, Reserved; SHEX_ Handles[1]; } SHIX_;
        _Static_assert(sizeof(SHE_) == (sizeof(void *) == 8 ? 24 : 16), "SHE_ size");
        _Static_assert(sizeof(SHEX_) == (sizeof(void *) == 8 ? 40 : 28), "SHEX_ size");

        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL), ev2 = NULL;
        CHECK(ev != NULL);
        if (ev) {
            DWORD mypid = GetCurrentProcessId();
            /* Object: a canonical kernel-space address (anti-cheats reject user-mode ones), shared by duplicates */
            const ULONG_PTR kmin = sizeof(void *) == 8 ? (ULONG_PTR)0xFFFF800000000000ULL : (ULONG_PTR)0x80000000u;
            CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev2, 0, TRUE, DUPLICATE_SAME_ACCESS) && ev2);
            void *o1 = NULL, *o2 = NULL;
            /* no Object without SeDebugPrivilege, every one with it (recorded: sweep238 handles2.Object.no_debug_privilege
             * Object_in_class16=never Object_in_class64=never, .debug_privilege always and always, the same) */
            for (int cls = 16; cls <= 64; cls += 48) {
                ULONG n0 = 0, objects = 0;
                CHECK(pNtQuerySystemInformation(cls, NULL, 0, &n0) == ST_INFO_LENGTH_MISMATCH);
                BYTE *b0 = (BYTE *)calloc(1, n0 + 2048);
                CHECK(b0 && pNtQuerySystemInformation(cls, b0, n0 + 2048, &n0) == 0 && *(ULONG *)b0 > 0);
                for (ULONG i = 0; b0 && i < *(ULONG *)b0; i++) objects += (cls == 16 ? ((SHI_ *)b0)->Handles[i].Object : ((SHIX_ *)b0)->Handles[i].Object) != NULL;
                CHECK(objects == 0);
                free(b0);
            }
            HANDLE dtok = NULL;
            TOKEN_PRIVILEGES dtp = { 1, { { { 20, 0 } /* SeDebugPrivilege */, SE_PRIVILEGE_ENABLED } } };
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &dtok));
            CHECK(AdjustTokenPrivileges(dtok, FALSE, &dtp, 0, NULL, NULL) && GetLastError() == 0);
            /* Class 16 */
            ULONG need = 0;
            CHECK(pNtQuerySystemInformation(16, NULL, 0, &need) == ST_INFO_LENGTH_MISMATCH && need >= sizeof(SHI_));
            BYTE *b16 = (BYTE *)calloc(1, need + 1024);
            ULONG got = 0;
            CHECK(b16 && pNtQuerySystemInformation(16, b16, need + 1024, &got) == 0);
            if (b16) {
                const SHI_ *hi = (const SHI_ *)b16;
                int found = 0;
                for (ULONG i = 0; i < hi->NumberOfHandles; i++) {
                    if (hi->Handles[i].UniqueProcessId == mypid && hi->Handles[i].HandleValue == (USHORT)(ULONG_PTR)ev) {
                        CHECK(hi->Handles[i].Object != NULL && hi->Handles[i].ObjectTypeIndex >= 2 && (hi->Handles[i].HandleAttributes & 2));
                        o1 = hi->Handles[i].Object;
                        found = 1;
                    }
                    if (hi->Handles[i].UniqueProcessId == mypid && ev2 && hi->Handles[i].HandleValue == (USHORT)(ULONG_PTR)ev2)
                        o2 = hi->Handles[i].Object;
                }
                CHECK(found);
                CHECK((ULONG_PTR)o1 >= kmin && o1 == o2);
                free(b16);
            }
            /* Class 64 */
            need = 0;
            CHECK(pNtQuerySystemInformation(64, NULL, 0, &need) == ST_INFO_LENGTH_MISMATCH && need >= sizeof(SHIX_));
            BYTE *b64 = (BYTE *)calloc(1, need + 2048);
            got = 0;
            CHECK(b64 && pNtQuerySystemInformation(64, b64, need + 2048, &got) == 0);
            if (b64) {
                const SHIX_ *hx = (const SHIX_ *)b64;
                int found = 0;
                for (ULONG_PTR i = 0; i < hx->NumberOfHandles; i++) {
                    if (hx->Handles[i].UniqueProcessId == (ULONG_PTR)mypid && hx->Handles[i].HandleValue == (ULONG_PTR)ev) {
                        CHECK(hx->Handles[i].Object != NULL && hx->Handles[i].ObjectTypeIndex >= 2 && (hx->Handles[i].HandleAttributes & 2));
                        CHECK(hx->Handles[i].Object == o1);
                        found = 1;
                    }
                    if (hx->Handles[i].UniqueProcessId == (ULONG_PTR)mypid && ev2 && hx->Handles[i].HandleValue == (ULONG_PTR)ev2)
                        CHECK(hx->Handles[i].Object == o1 && (ULONG_PTR)hx->Handles[i].Object >= kmin);
                }
                CHECK(found);
                free(b64);
            }
            dtp.Privileges[0].Attributes = 0;
            CHECK(AdjustTokenPrivileges(dtok, FALSE, &dtp, 0, NULL, NULL));
            CloseHandle(dtok);
            if (ev2) CloseHandle(ev2);
            CloseHandle(ev);
        }
    }
}

static DWORD WINAPI topic350_wait_worker(void *arg)
{
    WaitForSingleObject((HANDLE)arg, 10000);
    return 0;
}
static void CALLBACK topic350_dummy_apc(ULONG_PTR arg) { (void)arg; }

static void test_topic350_parity(void)
{
    NTF(NTSTATUS, NtWaitForSingleObject, HANDLE, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtWaitForMultipleObjects, ULONG, const HANDLE *, int, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtDelayExecution, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtSignalAndWaitForSingleObject, HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtCreateKeyedEvent, HANDLE *, ACCESS_MASK, OA *, ULONG);
    NTF(NTSTATUS, NtWaitForKeyedEvent, HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtReleaseKeyedEvent, HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtAlertThreadByThreadId, HANDLE);
    NTF(NTSTATUS, NtWaitForAlertByThreadId, void *, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtCreateTimer, HANDLE *, ACCESS_MASK, OA *, int);
    NTF(NTSTATUS, NtSetTimer, HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    NTF(NTSTATUS, NtQueryTimer, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtOpenThread, HANDLE *, ACCESS_MASK, OA *, void *);
    NTF(NTSTATUS, NtSuspendThread, HANDLE, ULONG *);
    NTF(NTSTATUS, NtResumeThread, HANDLE, ULONG *);
    NTF(NTSTATUS, NtQueueApcThread, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    NTF(NTSTATUS, NtQueryObject, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQuerySystemInformation, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQueryInformationThread, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtOpenFile, HANDLE *, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG);
    NTF(NTSTATUS, NtQueryAttributesFile, OA *, void *);
    CHECK(pNtWaitForSingleObject && pNtWaitForMultipleObjects && pNtDelayExecution &&
          pNtSignalAndWaitForSingleObject && pNtCreateKeyedEvent && pNtWaitForKeyedEvent &&
          pNtReleaseKeyedEvent && pNtAlertThreadByThreadId && pNtWaitForAlertByThreadId &&
          pNtCreateTimer && pNtSetTimer && pNtQueryTimer && pNtOpenThread && pNtSuspendThread &&
          pNtResumeThread && pNtQueueApcThread && pNtQueryObject && pNtQuerySystemInformation &&
          pNtQueryInformationThread && pNtOpenFile && pNtQueryAttributesFile);
    if (!pNtWaitForSingleObject || !pNtWaitForMultipleObjects || !pNtDelayExecution ||
        !pNtSignalAndWaitForSingleObject || !pNtCreateKeyedEvent || !pNtWaitForKeyedEvent ||
        !pNtReleaseKeyedEvent || !pNtAlertThreadByThreadId || !pNtWaitForAlertByThreadId ||
        !pNtCreateTimer || !pNtSetTimer || !pNtQueryTimer || !pNtOpenThread || !pNtSuspendThread ||
        !pNtResumeThread || !pNtQueueApcThread || !pNtQueryObject || !pNtQuerySystemInformation ||
        !pNtQueryInformationThread || !pNtOpenFile || !pNtQueryAttributesFile) return;

    const NTSTATUS ST_AV = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_GUARD = (NTSTATUS)0x80000001;
    const LARGE_INTEGER *bad_neg10000 = (const LARGE_INTEGER *)(INT_PTR)-10000;
    const LARGE_INTEGER *bad_low = (const LARGE_INTEGER *)(ULONG_PTR)0x1000;
    LARGE_INTEGER zero = { { 0 } };

    /* ---- Part 1: Fault-safe NT wait/timeout probing ---- */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (pages) {
        DWORD oldp = 0;
        memset(pages, 0, 0x3000);
        CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp));
        const LARGE_INTEGER *noacc = (const LARGE_INTEGER *)(pages + 0x1000);
        const LARGE_INTEGER *straddle = (const LARGE_INTEGER *)(pages + 0x0FFC); /* 4 bytes RW, 4 bytes PAGE_NOACCESS */
        LARGE_INTEGER *guard_p = (LARGE_INTEGER *)(pages + 0x2000);

        /* 1a. NtWaitForSingleObject */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        SetLastError(0x13572468u);
        CHECK(pNtWaitForSingleObject((HANDLE)(LONG_PTR)-1, FALSE, bad_neg10000) == ST_AV);
        CHECK(GetLastError() == 0x13572468u);
        CHECK(pNtWaitForSingleObject(ev, FALSE, bad_low) == ST_AV);
        CHECK(pNtWaitForSingleObject(ev, FALSE, noacc) == ST_AV);
        CHECK(pNtWaitForSingleObject(ev, FALSE, straddle) == ST_AV);
#ifdef _WIN64
        CHECK(pNtWaitForSingleObject(ev, FALSE, (const LARGE_INTEGER *)(ULONG_PTR)0x0000800000000000ULL) == ST_AV);
        CHECK(pNtWaitForSingleObject(ev, FALSE, (const LARGE_INTEGER *)(ULONG_PTR)0xffffffffff600000ULL) == ST_AV);
#endif
        CHECK(GetLastError() == 0x13572468u);
        guard_p->QuadPart = 0;
        CHECK(VirtualProtect(guard_p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
        /* Windows 10/11 probe-before-handle precedence: NtWaitForSingleObject probes optional
         * Timeout BEFORE validating Handle and SYNCHRONIZE access (matching ARC Raiders probes). */
        CHECK(pNtWaitForSingleObject(NULL, FALSE, NULL) == ST_INVALID_HANDLE);
        CHECK(pNtWaitForSingleObject((HANDLE)(ULONG_PTR)0xdead0, FALSE, NULL) == ST_INVALID_HANDLE);
        CHECK(pNtWaitForSingleObject((HANDLE)(LONG_PTR)-4, FALSE, NULL) == ST_INVALID_HANDLE);
        CHECK(pNtWaitForSingleObject(NULL, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForSingleObject((HANDLE)(ULONG_PTR)0xdead0, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForSingleObject((HANDLE)(LONG_PTR)-4, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForSingleObject((HANDLE)(LONG_PTR)-5, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForSingleObject((HANDLE)(LONG_PTR)-6, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForSingleObject(NULL, FALSE, guard_p) == ST_GUARD);
        /* Guard page WAS consumed by the probe above; repeating now reaches handle validation */
        CHECK(pNtWaitForSingleObject(NULL, FALSE, guard_p) == ST_INVALID_HANDLE);
        CHECK(VirtualProtect(guard_p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(pNtWaitForSingleObject(ev, FALSE, guard_p) == ST_GUARD);
        CHECK(pNtWaitForSingleObject(ev, FALSE, guard_p) == 0x102 /* STATUS_TIMEOUT */);
        CHECK(GetLastError() == 0x13572468u);
        {
            NTF(NTSTATUS, NtCreateKeyedEvent, HANDLE *, DWORD, void *, ULONG);
            if (pNtCreateKeyedEvent) {
                HANDLE ke = NULL;
                CHECK(pNtCreateKeyedEvent(&ke, 0x000F0003 /* KEYEDEVENT_ALL_ACCESS, no SYNCHRONIZE */, NULL, 0) == 0 && ke);
                if (ke) {
                    CHECK(pNtWaitForSingleObject(ke, FALSE, bad_neg10000) == ST_AV);
                    CHECK(pNtWaitForSingleObject(ke, FALSE, &zero) == ST_ACCESS_DENIED);
                    CHECK(GetLastError() == 0x13572468u);
                    CloseHandle(ke);
                }
            }
        }

        /* 1b. NtWaitForMultipleObjects */
        HANDLE hs[2] = { ev, ev };
        HANDLE tok_h[1] = { (HANDLE)(LONG_PTR)-4 };
        CHECK(pNtWaitForMultipleObjects(1, tok_h, 1, FALSE, &zero) == ST_INVALID_HANDLE);
        CHECK(pNtWaitForMultipleObjects(0, hs, 1, FALSE, &zero) == (NTSTATUS)0xC00000EF);
        CHECK(pNtWaitForMultipleObjects(65, hs, 1, FALSE, &zero) == (NTSTATUS)0xC00000EF);
        CHECK(pNtWaitForMultipleObjects(1, hs, 2, FALSE, &zero) == (NTSTATUS)0xC00000F1);
        CHECK(pNtWaitForMultipleObjects(1, hs, -1, FALSE, &zero) == (NTSTATUS)0xC00000F1);
        CHECK(pNtWaitForMultipleObjects(1, hs, 1, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForMultipleObjects(1, hs, 1, FALSE, noacc) == ST_AV);
        CHECK(pNtWaitForMultipleObjects(1, NULL, 1, FALSE, &zero) == ST_AV);
        CHECK(pNtWaitForMultipleObjects(1, (const HANDLE *)(ULONG_PTR)0x1000, 1, FALSE, &zero) == ST_AV);
        CHECK(pNtWaitForMultipleObjects(1, (const HANDLE *)(INT_PTR)-10000, 1, FALSE, &zero) == ST_AV);
        CHECK(pNtWaitForMultipleObjects(1, (const HANDLE *)(pages + 0x1000), 1, FALSE, &zero) == ST_AV);
        HANDLE *hstrad = (HANDLE *)(pages + 0x1000 - sizeof(HANDLE));
        hstrad[0] = ev;
        CHECK(pNtWaitForMultipleObjects(2, hstrad, 1, FALSE, &zero) == ST_AV);
        ((HANDLE *)guard_p)[0] = ev;
        CHECK(VirtualProtect(guard_p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(pNtWaitForMultipleObjects(1, (const HANDLE *)guard_p, 1, FALSE, &zero) == ST_GUARD);
        CHECK(pNtWaitForMultipleObjects(1, (const HANDLE *)guard_p, 1, FALSE, &zero) == 0x102);
        CHECK(GetLastError() == 0x13572468u);

        /* 1c. NtDelayExecution */
        CHECK(pNtDelayExecution(FALSE, NULL) == ST_AV);
        CHECK(pNtDelayExecution(TRUE, NULL) == ST_AV);
        CHECK(pNtDelayExecution(FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtDelayExecution(TRUE, bad_neg10000) == ST_AV);
        CHECK(pNtDelayExecution(FALSE, noacc) == ST_AV);
        guard_p->QuadPart = 0;
        CHECK(VirtualProtect(guard_p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(pNtDelayExecution(FALSE, guard_p) == ST_GUARD);
        CHECK(pNtDelayExecution(FALSE, guard_p) == 0);

        /* 1d. NtSignalAndWaitForSingleObject: bad timeout must NOT signal sig */
        HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE e2 = CreateEventW(NULL, TRUE, TRUE, NULL);
        SetLastError(0x24681357u);
        CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, bad_neg10000) == ST_AV);
        CHECK(GetLastError() == 0x24681357u);
        CHECK(WaitForSingleObject(e1, 0) == WAIT_TIMEOUT);
        CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, noacc) == ST_AV);
        CHECK(WaitForSingleObject(e1, 0) == WAIT_TIMEOUT);
        CloseHandle(e1); CloseHandle(e2);

        /* 1e. Keyed events */
        HANDLE ke = NULL;
        CHECK(pNtCreateKeyedEvent(&ke, 0xF0003, NULL, 0) == 0 && ke != NULL);
        CHECK(pNtWaitForKeyedEvent(NULL, (void *)0x10, FALSE, bad_neg10000) == ST_AV);
        CHECK(pNtReleaseKeyedEvent(NULL, (void *)0x10, FALSE, bad_neg10000) == ST_AV);
        if (ke) {
            CHECK(pNtWaitForKeyedEvent(ke, (void *)0x10, FALSE, noacc) == ST_AV);
            CHECK(pNtReleaseKeyedEvent(ke, (void *)0x10, FALSE, noacc) == ST_AV);
            CloseHandle(ke);
        }

        /* 1f. NtWaitForAlertByThreadId: bad timeout must NOT consume pending alert */
        CHECK(pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)GetCurrentThreadId()) == 0);
        CHECK(pNtWaitForAlertByThreadId(NULL, bad_neg10000) == ST_AV);
        CHECK(pNtWaitForAlertByThreadId(NULL, noacc) == ST_AV);
        CHECK(pNtWaitForAlertByThreadId(NULL, &zero) == 0x101 /* STATUS_ALERTED */);

        /* 1g. NtSetTimer: bad DueTime or unwritable PreviousState must NOT arm timer */
        HANDLE tm = NULL;
        CHECK(pNtCreateTimer(&tm, TIMER_ALL_ACCESS, NULL, 0) == 0 && tm != NULL);
        if (tm) {
            LARGE_INTEGER soon; soon.QuadPart = -100000; /* 10 ms */
            CHECK(pNtSetTimer(tm, NULL, NULL, NULL, FALSE, 0, NULL) == ST_AV);
            CHECK(pNtSetTimer(tm, bad_neg10000, NULL, NULL, FALSE, 0, NULL) == ST_AV);
            CHECK(pNtSetTimer(tm, noacc, NULL, NULL, FALSE, 0, NULL) == ST_AV);
            CHECK(pNtSetTimer(tm, &soon, NULL, NULL, FALSE, 0, (BOOLEAN *)(pages + 0x1000)) == ST_AV);
            CHECK(pNtSetTimer(tm, &soon, NULL, NULL, FALSE, 0, (BOOLEAN *)(ULONG_PTR)0x100) == ST_AV);
            CHECK(VirtualProtect(guard_p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
            CHECK(pNtSetTimer(tm, &soon, NULL, NULL, FALSE, 0, (BOOLEAN *)guard_p) == ST_GUARD);
            struct { LARGE_INTEGER rem; BOOLEAN state; } tbi;
            memset(&tbi, 0xCC, sizeof tbi);
            CHECK(pNtQueryTimer(tm, 0, &tbi, 16, NULL) == 0 && tbi.rem.QuadPart < 0 && tbi.state == FALSE);   /* never set */
            CloseHandle(tm);
        }
        /* NtSuspendThread on self with PAGE_GUARD prev returns STATUS_GUARD_PAGE_VIOLATION without self-suspending */
        CHECK(VirtualProtect(guard_p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
        CHECK(pNtSuspendThread(GetCurrentThread(), (ULONG *)guard_p) == ST_GUARD);

        CloseHandle(ev);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* ---- Part 2: Thread access rights, NtSuspendThread, SystemProcessInformation, GLOBALROOT ---- */
    {
        typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;
        ULONG obi[14];
        DWORD mytid = GetCurrentThreadId();
        CID_ self_cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)mytid };
        CONTEXT ctx; memset(&ctx, 0, sizeof ctx); ctx.ContextFlags = CONTEXT_CONTROL;
        ULONG prev = 0xDEADBEEFu;

        /* 2a. OpenThread(THREAD_QUERY_INFORMATION) on self */
        HANDLE hq = OpenThread(THREAD_QUERY_INFORMATION, FALSE, mytid);
        CHECK(hq != NULL);
        if (hq) {
            memset(obi, 0, sizeof obi);
            CHECK(pNtQueryObject(hq, 0, obi, sizeof obi, NULL) == 0 && obi[1] == (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION));
            SetLastError(0); CHECK(SuspendThread(hq) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pNtSuspendThread(hq, &prev) == ST_ACCESS_DENIED);
            SetLastError(0); CHECK(ResumeThread(hq) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pNtResumeThread(hq, &prev) == ST_ACCESS_DENIED);
            SetLastError(0); CHECK(!GetThreadContext(hq, &ctx) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(!SetThreadContext(hq, &ctx) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(!TerminateThread(hq, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(QueueUserAPC(topic350_dummy_apc, hq, 0) == 0 && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pNtQueueApcThread(hq, (void *)topic350_dummy_apc, 0, 0, 0) == ST_ACCESS_DENIED);
            CloseHandle(hq);
        }

        /* 2b. NtOpenThread with THREAD_QUERY_INFORMATION + OBJ_INHERIT, plus pointer validation */
        HANDLE hnt = NULL;
        OA oa = { sizeof oa, NULL, NULL, 2 /* OBJ_INHERIT */, NULL, NULL };
        CHECK(pNtOpenThread(&hnt, THREAD_QUERY_INFORMATION, &oa, &self_cid) == 0 && hnt != NULL);
        if (hnt) {
            DWORD hflags = 0;
            CHECK(GetHandleInformation(hnt, &hflags) && (hflags & HANDLE_FLAG_INHERIT) != 0);
            memset(obi, 0, sizeof obi);
            CHECK(pNtQueryObject(hnt, 0, obi, sizeof obi, NULL) == 0 && obi[1] == (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION));
            CHECK(pNtSuspendThread(hnt, &prev) == ST_ACCESS_DENIED);
            CloseHandle(hnt);
        }
        CHECK(pNtOpenThread((HANDLE *)(ULONG_PTR)0x100, THREAD_QUERY_INFORMATION, NULL, &self_cid) == ST_AV);
        CHECK(pNtOpenThread(&hnt, THREAD_QUERY_INFORMATION, NULL, (void *)(ULONG_PTR)0x100) == ST_AV);
        CHECK(pNtOpenThread(&hnt, THREAD_QUERY_INFORMATION, (OA *)(ULONG_PTR)0x100, &self_cid) == ST_AV);

        /* 2c. OpenThread(0) denied (Win11 26100); zero-rights thread handle via DuplicateHandle(..., 0) + inherit flag */
        SetLastError(0);
        CHECK(OpenThread(0, FALSE, mytid) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        HANDLE h0 = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h0, 0, FALSE, 0) && h0 != NULL);
        if (h0) {
            memset(obi, 0xFF, sizeof obi);
            CHECK(pNtQueryObject(h0, 0, obi, sizeof obi, NULL) == 0 && obi[1] == 0);
            SetLastError(0); CHECK(SuspendThread(h0) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pNtSuspendThread(h0, &prev) == ST_ACCESS_DENIED);
            SetLastError(0); CHECK(!GetThreadContext(h0, &ctx) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(!TerminateThread(h0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            CloseHandle(h0);
        }
        HANDLE hinh = OpenThread(THREAD_QUERY_INFORMATION, TRUE, mytid);
        CHECK(hinh != NULL);
        if (hinh) {
            DWORD hflags = 0;
            CHECK(GetHandleInformation(hinh, &hflags) && (hflags & HANDLE_FLAG_INHERIT) != 0);
            CloseHandle(hinh);
        }

        /* 2d. NtSuspendThread bad prev pointer on GetCurrentThread() must NOT self-suspend */
        CHECK(pNtSuspendThread(GetCurrentThread(), (ULONG *)(ULONG_PTR)0x100) == ST_AV);
        CHECK(pNtSuspendThread(NULL, &prev) == ST_INVALID_HANDLE);
        HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(pNtSuspendThread(ev2, &prev) == ST_TYPE_MISMATCH);

        /* 2e. Worker thread: THREAD_RESUME vs THREAD_SUSPEND_RESUME, unaligned prev, and SystemProcessInformation ThreadState */
        DWORD wtid = 0;
        HANDLE w = CreateThread(NULL, 0, topic350_wait_worker, ev2, 0, &wtid);
        CHECK(w != NULL && wtid != 0);
        if (w) {
            Sleep(20);
            HANDLE hres = OpenThread(0x1000 /* THREAD_RESUME */, FALSE, wtid);
            CHECK(hres != NULL);
            if (hres) {
                CHECK(ResumeThread(hres) == 0);
                SetLastError(0); CHECK(SuspendThread(hres) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
                CHECK(pNtSuspendThread(hres, &prev) == ST_ACCESS_DENIED);
                CloseHandle(hres);
            }
            HANDLE hsr = OpenThread(THREAD_SUSPEND_RESUME, FALSE, wtid);
            CHECK(hsr != NULL);
            if (hsr) {
                BYTE unaligned_buf[8]; memset(unaligned_buf, 0xAA, sizeof unaligned_buf);
                ULONG *unaligned_prev = (ULONG *)(unaligned_buf + 1);
                CHECK(pNtSuspendThread(hsr, unaligned_prev) == 0);
                ULONG got_prev = 99; memcpy(&got_prev, unaligned_prev, sizeof got_prev);
                CHECK(got_prev == 0);
                CHECK(ResumeThread(hsr) == 1);
                SetLastError(0); CHECK(!GetThreadContext(hsr, &ctx) && GetLastError() == ERROR_ACCESS_DENIED);
                SetLastError(0); CHECK(!TerminateThread(hsr, 0) && GetLastError() == ERROR_ACCESS_DENIED);
                CloseHandle(hsr);
            }

            /* 2f. SystemProcessInformation (5) ThreadState & NtQueryInformationThread(9) */
            typedef struct {
                LONGLONG KernelTime, UserTime, CreateTime;
                ULONG WaitTime;
                void *StartAddress;
                HANDLE UniqueProcess, UniqueThread;
                LONG Priority, BasePriority;
                ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
            } STI350_;
            typedef struct {
                ULONG NextEntryOffset, NumberOfThreads;
                LONGLONG WorkingSetPrivateSize;
                ULONG HardFaultCount, NumberOfThreadsHighWatermark;
                ULONGLONG CycleTime;
                LONGLONG CreateTime, UserTime, KernelTime;
                USTR ImageName;
                LONG BasePriority;
                HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
                ULONG HandleCount, SessionId;
                ULONG_PTR UniqueProcessKey;
                SIZE_T VmCounters[12];
                ULONGLONG IoCounters[6];
            } SPI350_;
            ULONG need = 0, got = 0;
            CHECK(pNtQuerySystemInformation(5, NULL, 0, &need) == ST_INFO_LENGTH_MISMATCH && need > 0);
            BYTE *sbuf = (BYTE *)calloc(1, need + 4096);
            CHECK(sbuf != NULL);
            if (sbuf) {
                CHECK(pNtQuerySystemInformation(5, sbuf, need + 4096, &got) == 0);
                DWORD mypid = GetCurrentProcessId();
                int saw_self_running = 0, saw_worker_waiting = 0;
                void *spi_self_start = NULL;
                for (const BYTE *p = sbuf; ; ) {
                    const SPI350_ *sp = (const SPI350_ *)p;
                    if ((DWORD)(ULONG_PTR)sp->UniqueProcessId == mypid) {
                        const STI350_ *ts = (const STI350_ *)(p + sizeof(SPI350_));
                        for (ULONG j = 0; j < sp->NumberOfThreads; j++) {
                            DWORD tid = (DWORD)(ULONG_PTR)ts[j].UniqueThread;
                            if (tid == mytid) {
                                CHECK(ts[j].ThreadState == 2 && ts[j].WaitReason == 0);
                                saw_self_running = (ts[j].ThreadState == 2);
                                spi_self_start = ts[j].StartAddress;
                            } else if (tid == wtid) {
                                CHECK(ts[j].ThreadState == 5);
                                saw_worker_waiting = (ts[j].ThreadState == 5);
                            }
                        }
                        break;
                    }
                    if (!sp->NextEntryOffset) break;
                    p += sp->NextEntryOffset;
                }
                void *rtl_start = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlUserThreadStart");
                CHECK(saw_self_running && saw_worker_waiting && rtl_start != NULL && spi_self_start == rtl_start);
                void *qit_start = NULL;
                CHECK(pNtQueryInformationThread(GetCurrentThread(), 9, &qit_start, sizeof qit_start, NULL) == 0 &&
                      qit_start != NULL);
                /* Unaligned output buffer for NtQueryInformationThread(9) */
                BYTE qit_unaligned[sizeof(void *) + 4];
                memset(qit_unaligned, 0xAA, sizeof qit_unaligned);
                CHECK(pNtQueryInformationThread(GetCurrentThread(), 9, qit_unaligned + 1, sizeof(void *), NULL) == 0);
                void *qit_u = NULL; memcpy(&qit_u, qit_unaligned + 1, sizeof qit_u);
                CHECK(qit_u == qit_start);
                free(sbuf);
            }

            SetEvent(ev2);
            WaitForSingleObject(w, 5000);
            CloseHandle(w);
        }
        CloseHandle(ev2);
    }

    /* ---- Part 3: NT-layer GLOBALROOT, \Device\HarddiskVolume1, \SystemRoot ---- */
    {
        const WCHAR *ok_paths[] = {
            L"\\SystemRoot\\System32\\ntdll.dll",
            L"\\??\\GLOBALROOT\\SystemRoot\\System32\\ntdll.dll",
            L"\\DosDevices\\GLOBALROOT\\SystemRoot\\System32\\ntdll.dll",
            L"\\GLOBAL??\\GLOBALROOT\\SystemRoot\\System32\\ntdll.dll",
            L"\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll",
            L"\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll",
            L"\\DosDevices\\GLOBALROOT\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll",
            L"\\GLOBAL??\\GLOBALROOT\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll",
        };
        BYTE fbi[40];
        for (size_t i = 0; i < sizeof ok_paths / sizeof ok_paths[0]; i++) {
            USTR u; us(&u, ok_paths[i]);
            OA oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
            memset(fbi, 0, sizeof fbi);
            CHECK(pNtQueryAttributesFile(&oa, fbi) == 0);
            HANDLE fh = NULL; IOSB io = { { 0 }, 0 };
            CHECK(pNtOpenFile(&fh, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20) == 0 && fh != NULL);
            if (fh) CloseHandle(fh);
        }
        /* Win11 32-hop limit: <=31 GLOBALROOT hops + target (<=32 iterations) resolve cleanly
         * (never bypassing \Device\*); >=32 GLOBALROOT hops (>32 iterations) return ST_PATH_NOT_FOUND */
        static const WCHAR gr_hop[] = L"\\??\\GLOBALROOT";
        const size_t gr_hop_len = sizeof gr_hop / sizeof gr_hop[0] - 1;
        static const struct { int hops; const WCHAR *tail; NTSTATUS expect; } hop_cases[] = {
            {  0, L"\\Device\\Afd", ST_NAME_NOT_FOUND },
            {  1, L"\\Device\\Afd", ST_NAME_NOT_FOUND },
            {  9, L"\\SystemRoot\\System32\\ntdll.dll", 0 },
            { 31, L"\\SystemRoot\\System32\\ntdll.dll", 0 },
            { 31, L"\\Device\\Afd", ST_NAME_NOT_FOUND },
            { 32, L"\\Device\\Afd", ST_PATH_NOT_FOUND },
            { 32, L"\\SystemRoot\\System32\\ntdll.dll", ST_PATH_NOT_FOUND },
            { 33, L"\\SystemRoot\\System32\\ntdll.dll", ST_PATH_NOT_FOUND },
        };
        for (size_t i = 0; i < sizeof hop_cases / sizeof hop_cases[0]; i++) {
            WCHAR gr[1024];
            size_t pos = 0;
            for (int h = 0; h < hop_cases[i].hops; h++) {
                memcpy(gr + pos, gr_hop, gr_hop_len * sizeof(WCHAR));
                pos += gr_hop_len;
            }
            wcscpy(gr + pos, hop_cases[i].tail);
            USTR u; us(&u, gr);
            OA oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
            memset(fbi, 0, sizeof fbi);
            CHECK(pNtQueryAttributesFile(&oa, fbi) == hop_cases[i].expect);
            if (hop_cases[i].expect == 0) {
                HANDLE fh = NULL; IOSB io = { { 0 }, 0 };
                CHECK(pNtOpenFile(&fh, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20) == 0 && fh != NULL);
                if (fh) CloseHandle(fh);
            }
        }
        HANDLE wf = CreateFileW(L"\\\\?\\GLOBALROOT\\SystemRoot\\System32\\ntdll.dll",
                                GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(wf != INVALID_HANDLE_VALUE);
        if (wf != INVALID_HANDLE_VALUE) CloseHandle(wf);
    }
}

/* Topic 357: Builtin & \KnownDlls\* mapped filenames / NtAreMappedFilesTheSame,
 * ARC Raiders pseudo-handle STATUS_OBJECT_TYPE_MISMATCH, FragPunk NtSetInformationProcess(40) & NtRaiseHardError */
static void test_topic357_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    NTF(NTSTATUS, NtOpenSection, HANDLE *, ACCESS_MASK, OA *);
    NTF(NTSTATUS, NtMapViewOfSection, HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, const LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
    NTF(NTSTATUS, NtUnmapViewOfSection, HANDLE, void *);
    NTF(NTSTATUS, NtQueryVirtualMemory, HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtAreMappedFilesTheSame, const void *, const void *);
    NTF(NTSTATUS, NtWaitForKeyedEvent, HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtReleaseKeyedEvent, HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
    NTF(NTSTATUS, NtSetEvent, HANDLE, LONG *);
    NTF(NTSTATUS, NtQueryInformationThread, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQueryInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtSetInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtQueryDirectoryFile, HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, USTR *, BOOLEAN);
    NTF(NTSTATUS, NtQueryVolumeInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtDeviceIoControlFile, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtFsControlFile, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtFlushBuffersFile, HANDLE, IOSB *);
    NTF(NTSTATUS, NtSetInformationThread, HANDLE, int, void *, ULONG);
    NTF(NTSTATUS, NtQueryInformationProcess, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtSetInformationProcess, HANDLE, int, void *, ULONG);
    NTF(NTSTATUS, NtQuerySection, HANDLE, int, void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtQueryDirectoryObject, HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    NTF(NTSTATUS, NtQuerySymbolicLinkObject, HANDLE, USTR *, ULONG *);
    NTF(NTSTATUS, NtRaiseHardError, NTSTATUS, ULONG, ULONG, ULONG_PTR *, ULONG, ULONG *);
    NTF(NTSTATUS, ZwRaiseHardError, NTSTATUS, ULONG, ULONG, ULONG_PTR *, ULONG, ULONG *);
    DWORD (WINAPI *pK32GetMappedFileNameW)(HANDLE, void *, WCHAR *, DWORD) =
        (void *)GetProcAddress(k32, "K32GetMappedFileNameW");

    const NTSTATUS ST_AV = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_INVAL = (NTSTATUS)0xC000000D;
    const NTSTATUS ST_LEN = (NTSTATUS)0xC0000004;
    const NTSTATUS ST_MISMATCH = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_PRIV = (NTSTATUS)0xC0000061;
    const NTSTATUS ST_NOT_SUPP = (NTSTATUS)0xC00000BB;
    const NTSTATUS ST_NOT_SAME = (NTSTATUS)0xC00000D4;
    const NTSTATUS ST_BAD_P1 = (NTSTATUS)0xC00000EF;
    const NTSTATUS ST_BAD_ADDR = (NTSTATUS)0xC0000141;

    CHECK(pNtOpenSection && pNtMapViewOfSection && pNtUnmapViewOfSection &&
          pNtQueryVirtualMemory && pNtAreMappedFilesTheSame &&
          pNtWaitForKeyedEvent && pNtReleaseKeyedEvent && pNtSetEvent &&
          pNtQueryInformationThread && pNtQueryInformationFile &&
          pNtSetInformationFile && pNtQueryDirectoryFile &&
          pNtSetInformationProcess && pNtRaiseHardError && pZwRaiseHardError &&
          pK32GetMappedFileNameW);
    if (!pNtOpenSection || !pNtMapViewOfSection || !pNtUnmapViewOfSection ||
        !pNtQueryVirtualMemory || !pNtAreMappedFilesTheSame ||
        !pNtWaitForKeyedEvent || !pNtReleaseKeyedEvent || !pNtSetEvent ||
        !pNtQueryInformationThread || !pNtQueryInformationFile ||
        !pNtSetInformationFile || !pNtQueryDirectoryFile ||
        !pNtSetInformationProcess || !pNtRaiseHardError || !pZwRaiseHardError ||
        !pK32GetMappedFileNameW) return;

    /* ---- Part 1: \KnownDlls\ntdll.dll mapped view filename & NtAreMappedFilesTheSame ---- */
    {
        USTR u;
        us(&u, sizeof(void *) == 8 ? L"\\KnownDlls\\ntdll.dll" : L"\\KnownDlls32\\ntdll.dll");
        OA oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE sec = NULL;
        CHECK(pNtOpenSection(&sec, 0x000D /* SECTION_QUERY|MAP_READ|MAP_EXECUTE */, &oa) == 0 && sec != NULL);
        if (sec) {
            void *view = NULL; SIZE_T vsz = 0;
            NTSTATUS mst = pNtMapViewOfSection(sec, GetCurrentProcess(), &view, 0, 0, NULL, &vsz, 2, 0, PAGE_READONLY);
            CHECK((mst == 0 || mst == (NTSTATUS)0x40000003 /* STATUS_IMAGE_NOT_AT_BASE */) && view != NULL);
            if (view) {
                union { USTR us; BYTE raw[2048]; } qbuf;
                SIZE_T ret = 0, ret0 = 0;
                memset(&qbuf, 0xCC, sizeof qbuf);
                CHECK(pNtQueryVirtualMemory(GetCurrentProcess(), view, 2, &qbuf, sizeof qbuf, &ret) == 0);
                CHECK(qbuf.us.Buffer == (WCHAR *)(&qbuf.us + 1) && qbuf.us.Length > 16);
                CHECK(!wcsncmp(qbuf.us.Buffer, L"\\Device\\", 8));
                {
                    WCHAR low[512]; size_t n = qbuf.us.Length / 2; if (n >= 512) n = 511;
                    for (size_t i = 0; i < n; i++) low[i] = (qbuf.us.Buffer[i] >= L'A' && qbuf.us.Buffer[i] <= L'Z') ? (WCHAR)(qbuf.us.Buffer[i] + 32) : qbuf.us.Buffer[i];
                    low[n] = 0;
                    CHECK(wcsstr(low, L"ntdll.dll") != NULL);
                }
                CHECK(pNtQueryVirtualMemory(GetCurrentProcess(), view, 2, NULL, 0, &ret0) == ST_LEN && ret0 == ret);
                WCHAR mfn[512]; DWORD mn = pK32GetMappedFileNameW(GetCurrentProcess(), view, mfn, 512);
                CHECK(mn == qbuf.us.Length / 2u && !memcmp(mfn, qbuf.us.Buffer, mn * 2));

                /* NtAreMappedFilesTheSame: loaded ntdll <-> \KnownDlls\ntdll.dll view */
                CHECK(pNtAreMappedFilesTheSame(nt, view) == 0);
                CHECK(pNtAreMappedFilesTheSame(view, nt) == 0);
                CHECK(pNtAreMappedFilesTheSame(k32, view) == ST_NOT_SAME);

                /* Disk system32/SysWOW64 ntdll.dll data view matches both loaded ntdll and \KnownDlls view */
                const WCHAR *disk_nt = sizeof(void *) == 8 ? L"C:\\windows\\system32\\ntdll.dll" : L"C:\\windows\\SysWOW64\\ntdll.dll";
                HANDLE df = CreateFileW(disk_nt, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (df != INVALID_HANDLE_VALUE) {
                    HANDLE dm = CreateFileMappingW(df, NULL, PAGE_READONLY, 0, 0, NULL);
                    void *dv = dm ? MapViewOfFile(dm, FILE_MAP_READ, 0, 0, 0) : NULL;
                    CHECK(dv != NULL);
                    if (dv) {
                        CHECK(pNtAreMappedFilesTheSame(nt, dv) == 0);
                        CHECK(pNtAreMappedFilesTheSame(view, dv) == 0);
                        CHECK(pNtAreMappedFilesTheSame(dv, nt) == ST_NOT_SAME);   /* data view never matches image */
                        UnmapViewOfFile(dv);
                    }
                    if (dm) CloseHandle(dm);
                    CloseHandle(df);
                }

                CHECK(pNtUnmapViewOfSection(GetCurrentProcess(), view) == 0);
                CHECK(pNtQueryVirtualMemory(GetCurrentProcess(), view, 2, &qbuf, sizeof qbuf, &ret) == ST_BAD_ADDR);
            }
            /* Review M1: direct MapViewOfFile/UnmapViewOfFile on \KnownDlls\* tracks and forgets metadata cleanly across VA reuse */
            void *wview = MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0);
            CHECK(wview != NULL);
            if (wview) {
                WCHAR mfn[512]; DWORD mn = pK32GetMappedFileNameW(GetCurrentProcess(), wview, mfn, 512);
                CHECK(mn > 10 && !wcsncmp(mfn, L"\\Device\\", 8));
                CHECK(pNtAreMappedFilesTheSame(nt, wview) == 0);
                CHECK(UnmapViewOfFile(wview));
                /* Immediately map a different \KnownDlls section via MapViewOfFile (reuses bottom-up VA) */
                USTR uk;
                us(&uk, sizeof(void *) == 8 ? L"\\KnownDlls\\kernel32.dll" : L"\\KnownDlls32\\kernel32.dll");
                OA oak = { sizeof oak, NULL, &uk, 0x40, NULL, NULL };
                HANDLE seck = NULL;
                if (pNtOpenSection(&seck, 0x000D, &oak) == 0 && seck) {
                    void *wview2 = MapViewOfFile(seck, FILE_MAP_READ, 0, 0, 0);
                    CHECK(wview2 != NULL);
                    if (wview2) {
                        DWORD mn2 = pK32GetMappedFileNameW(GetCurrentProcess(), wview2, mfn, 512);
                        CHECK(mn2 > 10 && !wcsncmp(mfn, L"\\Device\\", 8));
                        CHECK(pNtAreMappedFilesTheSame(k32, wview2) == 0);
                        CHECK(pNtAreMappedFilesTheSame(nt, wview2) == ST_NOT_SAME);
                        CHECK(UnmapViewOfFile(wview2));
                    }
                    CloseHandle(seck);
                }
            }
            CloseHandle(sec);
        }
    }

    /* ---- Part 2: ARC Raiders Run 5 pseudo-handle STATUS_OBJECT_TYPE_MISMATCH ---- */
    {
        HANDLE phs_all[] = { (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6 };
        HANDLE phs_not_thr[] = { (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6 };
        LARGE_INTEGER zero; zero.QuadPart = 0;
        BYTE buf[64]; IOSB io;
        for (int i = 0; i < 5; i++) {
            HANDLE ph = phs_all[i];
            CHECK(pNtWaitForKeyedEvent(ph, (void *)0, FALSE, &zero) == ST_MISMATCH);
            CHECK(pNtReleaseKeyedEvent(ph, (void *)0, FALSE, &zero) == ST_MISMATCH);
            CHECK(pNtSetEvent(ph, NULL) == ST_MISMATCH);
            memset(&io, 0, sizeof io);
            CHECK(pNtQueryInformationFile(ph, &io, buf, sizeof buf, 5) == ST_MISMATCH);
            memset(&io, 0, sizeof io);
            CHECK(pNtSetInformationFile(ph, &io, buf, 4, 43) == ST_MISMATCH);
            memset(&io, 0, sizeof io);
            CHECK(pNtQueryDirectoryFile(ph, NULL, NULL, NULL, &io, buf, sizeof buf, 1, TRUE, NULL, TRUE) == ST_MISMATCH);
            if (pNtQueryVolumeInformationFile) {
                memset(&io, 0, sizeof io);
                CHECK(pNtQueryVolumeInformationFile(ph, &io, buf, sizeof buf, 4) == ST_MISMATCH);
            }
            if (pNtDeviceIoControlFile)
                CHECK(pNtDeviceIoControlFile(ph, NULL, NULL, NULL, &io, 0, NULL, 0, NULL, 0) == ST_MISMATCH);
            if (pNtFsControlFile)
                CHECK(pNtFsControlFile(ph, NULL, NULL, NULL, &io, 0, NULL, 0, NULL, 0) == ST_MISMATCH);
            if (pNtFlushBuffersFile)
                CHECK(pNtFlushBuffersFile(ph, &io) == ST_MISMATCH);
            if (pNtQuerySection) {
                SIZE_T sret = 0;
                CHECK(pNtQuerySection(ph, 0, buf, sizeof buf, &sret) == ST_MISMATCH);
            }
            {
                void *mv = NULL; SIZE_T msz = 0;
                CHECK(pNtMapViewOfSection(ph, GetCurrentProcess(), &mv, 0, 0, NULL, &msz, 2, 0, PAGE_READONLY) == ST_MISMATCH);
            }
            if (pNtQueryDirectoryObject) {
                ULONG ctx = 0, rl = 0;
                CHECK(pNtQueryDirectoryObject(ph, buf, sizeof buf, TRUE, TRUE, &ctx, &rl) == ST_MISMATCH);
            }
            if (pNtQuerySymbolicLinkObject) {
                USTR ls = { 0, sizeof buf, (WCHAR *)buf }; ULONG rl = 0;
                CHECK(pNtQuerySymbolicLinkObject(ph, &ls, &rl) == ST_MISMATCH);
            }
        }
        /* Precedence checks for NtWaitForKeyedEvent & NtReleaseKeyedEvent (Windows 10/11 / Topic 508):
         * 1. Odd key -> STATUS_INVALID_PARAMETER_1
         * 2. Optional Timeout probe -> STATUS_ACCESS_VIOLATION
         * 3. Non-NULL KeyedEventHandle validation -> INVALID_HANDLE / OBJECT_TYPE_MISMATCH / ACCESS_DENIED */
        {
            const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
            typedef NTSTATUS (WINAPI *NKE_Create_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
            typedef NTSTATUS (WINAPI *NKE_Rel_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
            NKE_Create_t pNtCreateKeyedEvent = (NKE_Create_t)GetProcAddress(nt, "NtCreateKeyedEvent");
            NKE_Rel_t pNtReleaseKeyedEvent = (NKE_Rel_t)GetProcAddress(nt, "NtReleaseKeyedEvent");
            CHECK(pNtWaitForKeyedEvent((HANDLE)(INT_PTR)-1, (void *)1, FALSE, &zero) == ST_BAD_P1);
            CHECK(pNtWaitForKeyedEvent((HANDLE)(INT_PTR)-1, (void *)1, FALSE, bad_to) == ST_BAD_P1);
            CHECK(pNtWaitForKeyedEvent((HANDLE)(INT_PTR)-1, (void *)0, FALSE, &zero) == ST_MISMATCH);
            CHECK(pNtWaitForKeyedEvent((HANDLE)(INT_PTR)-1, (void *)0, FALSE, bad_to) == ST_AV);
            CHECK(pNtWaitForKeyedEvent((HANDLE)0xdead0, (void *)0, FALSE, NULL) == (NTSTATUS)0xC0000008);
            CHECK(pNtWaitForKeyedEvent((HANDLE)0xdead0, (void *)0, FALSE, bad_to) == ST_AV);
            CHECK(pNtWaitForKeyedEvent(NULL, (void *)0, FALSE, bad_to) == ST_AV);
            if (pNtReleaseKeyedEvent) {
                CHECK(pNtReleaseKeyedEvent((HANDLE)(INT_PTR)-1, (void *)1, FALSE, bad_to) == ST_BAD_P1);
                CHECK(pNtReleaseKeyedEvent((HANDLE)(INT_PTR)-1, (void *)0, FALSE, &zero) == ST_MISMATCH);
                CHECK(pNtReleaseKeyedEvent((HANDLE)(INT_PTR)-1, (void *)0, FALSE, bad_to) == ST_AV);
                CHECK(pNtReleaseKeyedEvent((HANDLE)0xdead0, (void *)0, FALSE, NULL) == (NTSTATUS)0xC0000008);
                CHECK(pNtReleaseKeyedEvent((HANDLE)0xdead0, (void *)0, FALSE, bad_to) == ST_AV);
                CHECK(pNtReleaseKeyedEvent(NULL, (void *)0, FALSE, bad_to) == ST_AV);
            }
            if (pNtCreateKeyedEvent) {
                HANDLE ke = NULL;
                CHECK(pNtCreateKeyedEvent(&ke, 0x001F0003 /* KEYEDEVENT_ALL_ACCESS */, NULL, 0) == 0 && ke);
                if (ke) {
                    CHECK(pNtWaitForKeyedEvent(ke, (void *)0, FALSE, bad_to) == ST_AV);
                    if (pNtReleaseKeyedEvent) CHECK(pNtReleaseKeyedEvent(ke, (void *)0, FALSE, bad_to) == ST_AV);
                    HANDLE ke_wake_only = NULL;
                    if (DuplicateHandle(GetCurrentProcess(), ke, GetCurrentProcess(), &ke_wake_only, 2 /* KEYEDEVENT_WAKE */, FALSE, 0)) {
                        CHECK(pNtWaitForKeyedEvent(ke_wake_only, (void *)0, FALSE, bad_to) == ST_AV);
                        CHECK(pNtWaitForKeyedEvent(ke_wake_only, (void *)0, FALSE, &zero) == (NTSTATUS)0xC0000022);
                        CloseHandle(ke_wake_only);
                    }
                    CloseHandle(ke);
                }
            }
            /* Sibling probe-before-handle precedence: NtSignalAndWaitForSingleObject & Nt*Timer */
            typedef NTSTATUS (WINAPI *NSAW_t)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
            typedef NTSTATUS (WINAPI *NST_t)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
            typedef NTSTATUS (WINAPI *NCT_t)(HANDLE, BOOLEAN *);
            typedef NTSTATUS (WINAPI *NQT_t)(HANDLE, int, void *, ULONG, ULONG *);
            NSAW_t pNSAW = (NSAW_t)GetProcAddress(nt, "NtSignalAndWaitForSingleObject");
            NST_t pNST = (NST_t)GetProcAddress(nt, "NtSetTimer");
            NCT_t pNCT = (NCT_t)GetProcAddress(nt, "NtCancelTimer");
            NQT_t pNQT = (NQT_t)GetProcAddress(nt, "NtQueryTimer");
            HANDLE ev_p = CreateEventA(NULL, FALSE, FALSE, NULL);
            if (pNSAW && ev_p) {
                CHECK(pNSAW((HANDLE)(INT_PTR)-1, ev_p, FALSE, bad_to) == ST_AV);
                CHECK(pNSAW((HANDLE)(INT_PTR)-1, ev_p, FALSE, &zero) == ST_MISMATCH);
                CHECK(pNSAW((HANDLE)0xdead0, ev_p, FALSE, bad_to) == ST_AV);
                CHECK(pNSAW((HANDLE)0xdead0, ev_p, FALSE, &zero) == (NTSTATUS)0xC0000008);
                CHECK(pNSAW(ev_p, (HANDLE)(INT_PTR)-4, FALSE, bad_to) == ST_AV);
                CHECK(pNSAW(ev_p, (HANDLE)0xdead0, FALSE, bad_to) == ST_AV);
                CHECK(pNSAW(ev_p, ev_p, FALSE, bad_to) == ST_AV);
                CHECK(WaitForSingleObject(ev_p, 0) == WAIT_TIMEOUT);   /* bad timeout must NOT signal */
            }
            if (ev_p) CloseHandle(ev_p);
            if (pNST) {
                CHECK(pNST((HANDLE)(INT_PTR)-1, bad_to, NULL, NULL, FALSE, 0, NULL) == ST_AV);
                CHECK(pNST((HANDLE)0xdead0, bad_to, NULL, NULL, FALSE, 0, NULL) == ST_AV);
                CHECK(pNST((HANDLE)(INT_PTR)-1, &zero, NULL, NULL, FALSE, 0, NULL) == ST_MISMATCH);
                CHECK(pNST((HANDLE)0xdead0, &zero, NULL, NULL, FALSE, 0, NULL) == (NTSTATUS)0xC0000008);
            }
            if (pNCT) {
                CHECK(pNCT((HANDLE)(INT_PTR)-1, (BOOLEAN *)bad_to) == ST_AV);
                CHECK(pNCT((HANDLE)0xdead0, (BOOLEAN *)bad_to) == ST_AV);
                CHECK(pNCT((HANDLE)(INT_PTR)-1, NULL) == ST_MISMATCH);
                CHECK(pNCT((HANDLE)0xdead0, NULL) == (NTSTATUS)0xC0000008);
            }
            if (pNQT) {
                BYTE qbuf[16];
                CHECK(pNQT((HANDLE)(INT_PTR)-1, 0, (void *)bad_to, 16, NULL) == ST_AV);
                CHECK(pNQT((HANDLE)0xdead0, 0, (void *)bad_to, 16, NULL) == ST_AV);
                CHECK(pNQT((HANDLE)(INT_PTR)-1, 0, qbuf, 16, NULL) == ST_MISMATCH);
                CHECK(pNQT((HANDLE)0xdead0, 0, qbuf, 16, NULL) == (NTSTATUS)0xC0000008);
            }
        }

        /* NtQuery/SetInformationThread: -1/-4/-5/-6 -> OBJECT_TYPE_MISMATCH; -2 -> SUCCESS */
        for (int i = 0; i < 4; i++) {
            CHECK(pNtQueryInformationThread(phs_not_thr[i], 0, buf, sizeof(void *) == 8 ? 48 : 28, NULL) == ST_MISMATCH);
            if (pNtSetInformationThread)
                CHECK(pNtSetInformationThread(phs_not_thr[i], 17, NULL, 0) == ST_MISMATCH);
        }
        CHECK(pNtQueryInformationThread((HANDLE)(INT_PTR)-2, 0, buf, sizeof(void *) == 8 ? 48 : 28, NULL) == 0);

        /* NtQuery/SetInformationProcess on token pseudo-handles (-4/-5/-6) -> OBJECT_TYPE_MISMATCH */
        {
            HANDLE toks[] = { (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6 };
            for (int i = 0; i < 3; i++) {
                if (pNtQueryInformationProcess)
                    CHECK(pNtQueryInformationProcess(toks[i], 0, buf, sizeof(void *) == 8 ? 48 : 24, NULL) == ST_MISMATCH);
                CHECK(pNtSetInformationProcess(toks[i], 31, buf, 4) == ST_MISMATCH);
            }
        }

        /* Real non-file handle on file/volume/section/thread NT syscalls -> OBJECT_TYPE_MISMATCH */
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(ev != NULL);
        if (ev) {
            CHECK(pNtQueryInformationFile(ev, &io, buf, sizeof buf, 5) == ST_MISMATCH);
            CHECK(pNtSetInformationFile(ev, &io, buf, 4, 43) == ST_MISMATCH);
            CHECK(pNtQueryDirectoryFile(ev, NULL, NULL, NULL, &io, buf, sizeof buf, 1, TRUE, NULL, TRUE) == ST_MISMATCH);
            if (pNtQueryVolumeInformationFile)
                CHECK(pNtQueryVolumeInformationFile(ev, &io, buf, sizeof buf, 4) == ST_MISMATCH);
            if (pNtSetInformationThread)
                CHECK(pNtSetInformationThread(ev, 17, NULL, 0) == ST_MISMATCH);
            if (pNtQuerySection)
                CHECK(pNtQuerySection(ev, 0, buf, sizeof buf, NULL) == ST_MISMATCH);
            CloseHandle(ev);
        }
    }

    /* ---- Part 3: FragPunk P1 NtSetInformationProcess(cls=40) & NtRaiseHardError ---- */
    {
        BYTE cb_buf[32];
        memset(cb_buf, 0, sizeof cb_buf);
        if (sizeof(void *) == 8) {
            /* 8 and 16 only (Windows 11 26100 x64: q1440.cb40.*; the last one: own-tests instrcb.c:166) */
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 8) == 0);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 16) == 0);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 12) == ST_LEN);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 32) == ST_LEN);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 4) == ST_LEN);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 0xFFFFFFFF) == ST_LEN);
        } else {
            /* WoW64: any length from 4 on, the first DWORD is the callback (Windows 11 26100 x86: q1440.cb40.*, cb32.*),
             * 0: none. One that is no code ends the process: callback_child, a process of its own */
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 8) == 0);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 16) == 0);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 2) == ST_LEN);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 4) == 0);
            CHECK(pNtSetInformationProcess(GetCurrentProcess(), 40, cb_buf, 12) == 0);
            CHECK(own_exit("callback4") == 0xC0000005);   /* cb32.callback.instrcb_1290.pointer.length_4: taken and called; own-tests test_p2_com run5, run6 x86 */
            CHECK(own_exit("callback12") == 0xC0000005);   /* q1440.exact.as_started.{12345678 0 12345678 12} (run 28 x86) */
        }

        ULONG resp = 0xDEADBEEFu;
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 0, NULL) == ST_AV);
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 0, (ULONG *)(INT_PTR)-10000) == ST_AV);
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 5, 0, NULL, 0, &resp) == ST_INVAL);
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 9, &resp) == ST_INVAL);
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 1, 0, NULL, 0, &resp) == ST_AV);
        {
            ULONG_PTR badp[1] = { (ULONG_PTR)0x100 };
            CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 1, 1, badp, 0, &resp) == ST_AV);
        }
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 6 /* OptionShutdownSystem */, &resp) == ST_PRIV);
        resp = 0xDEADBEEFu;
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 0 /* OptionAbortRetryIgnore */, &resp) == 0 && resp == 1 /* ResponseNotHandled */);
        resp = 0xDEADBEEFu;
        CHECK(pNtRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 1 /* OptionOk */, &resp) == 0 && resp == 1 /* ResponseNotHandled */);
        resp = 0xDEADBEEFu;
        CHECK(pZwRaiseHardError((NTSTATUS)0xC0000001, 0, 0, NULL, 7 /* OptionOkNoWait */, &resp) == 0 && resp == 6 /* ResponseOk */);
    }
}

/* Topic 372: Batch 1 zero-syscall NT pointer probes, thread/section/process rights,
 * NtQueryObject/NtDuplicateObject pseudo-handles (-1/-4/-5/-6), and type-mismatch parity */
static void test_topic372_parity(void)
{
    const NTSTATUS ST_AV = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_GUARD = (NTSTATUS)0x80000001;
    const NTSTATUS ST_MISMATCH = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_DENIED = (NTSTATUS)0xC0000022;
    const NTSTATUS ST_NO_TOKEN = (NTSTATUS)0xC000007C;
    const NTSTATUS ST_LEN = (NTSTATUS)0xC0000004;

    NTF(NTSTATUS, NtQuerySystemInformation, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQuerySystemInformationEx, int, void *, ULONG, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQueryInformationProcess, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtSetInformationProcess, HANDLE, int, void *, ULONG);
    NTF(NTSTATUS, NtQueryInformationThread, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtSetInformationThread, HANDLE, int, void *, ULONG);
    NTF(NTSTATUS, NtFreeVirtualMemory, HANDLE, void **, SIZE_T *, ULONG);
    NTF(NTSTATUS, NtProtectVirtualMemory, HANDLE, void **, SIZE_T *, ULONG, ULONG *);
    NTF(NTSTATUS, NtQueryVirtualMemory, HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtFlushInstructionCache, HANDLE, const void *, SIZE_T);
    NTF(NTSTATUS, NtReadVirtualMemory, HANDLE, const void *, void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtWriteVirtualMemory, HANDLE, void *, const void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtCreateFile, HANDLE *, DWORD, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtOpenFile, HANDLE *, DWORD, OA *, IOSB *, ULONG, ULONG);
    NTF(NTSTATUS, NtQueryAttributesFile, OA *, void *);
    NTF(NTSTATUS, NtQueryInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtSetInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtQueryVolumeInformationFile, HANDLE, IOSB *, void *, ULONG, int);
    NTF(NTSTATUS, NtQueryDirectoryFile, HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, USTR *, BOOLEAN);
    NTF(NTSTATUS, NtDeviceIoControlFile, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtFsControlFile, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
    NTF(NTSTATUS, NtFlushBuffersFile, HANDLE, IOSB *);
    NTF(NTSTATUS, NtQueryObject, HANDLE, int, void *, ULONG, ULONG *);
    NTF(NTSTATUS, NtDuplicateObject, HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
    NTF(NTSTATUS, NtOpenProcess, HANDLE *, DWORD, const OA *, const void *);
    NTF(NTSTATUS, NtQuerySection, HANDLE, int, void *, SIZE_T, SIZE_T *);
    NTF(NTSTATUS, NtOpenSection, HANDLE *, DWORD, OA *);
    NTF(NTSTATUS, NtSuspendProcess, HANDLE);
    NTF(NTSTATUS, NtResumeProcess, HANDLE);

    CHECK(pNtQuerySystemInformation && pNtQuerySystemInformationEx && pNtQueryInformationProcess &&
          pNtSetInformationProcess && pNtQueryInformationThread && pNtSetInformationThread &&
          pNtFreeVirtualMemory && pNtProtectVirtualMemory && pNtQueryVirtualMemory &&
          pNtFlushInstructionCache && pNtReadVirtualMemory && pNtWriteVirtualMemory &&
          pNtCreateFile && pNtOpenFile && pNtQueryAttributesFile && pNtQueryInformationFile &&
          pNtSetInformationFile && pNtQueryVolumeInformationFile && pNtQueryDirectoryFile &&
          pNtDeviceIoControlFile && pNtFsControlFile && pNtFlushBuffersFile &&
          pNtQueryObject && pNtDuplicateObject && pNtOpenProcess && pNtQuerySection &&
          pNtSuspendProcess && pNtResumeProcess);

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    BYTE *grd = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *kern = (void *)(ULONG_PTR)(sizeof(void *) == 8 ? 0x7FFFFFFF0000ULL : 0xFFFF0000UL);
    CHECK(ro && noacc && grd);
    if (!ro || !noacc || !grd) return;
    DWORD oldp = 0;

    /* ---- A1: NtQuerySystemInformation / Ex pointer probes ---- */
    {
        BYTE buf[64]; ULONG ret = 0;
        ULONG sbi_sz = sizeof(void *) == 8 ? 64 : 44;
        CHECK(pNtQuerySystemInformation(0, ro, sbi_sz, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformation(0, noacc, sbi_sz, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformation(0, kern, sbi_sz, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformation(0, buf, sbi_sz, (ULONG *)ro) == ST_AV);
        CHECK(pNtQuerySystemInformation(1, ro, 12, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformation(28, ro, 12, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformation(9999, buf, sizeof buf, (ULONG *)ro) == ST_AV);
        VirtualProtect(grd, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        CHECK(pNtQuerySystemInformation(0, grd, sbi_sz, &ret) == ST_GUARD);

        /* Class 88: SystemProcessIdInformation bad ImageName.Buffer */
        struct { HANDLE pid; USTR name; } pii;
        pii.pid = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
        pii.name.Length = 0; pii.name.MaximumLength = 1024; pii.name.Buffer = (WCHAR *)ro;
        CHECK(pNtQuerySystemInformation(88, &pii, sizeof pii, &ret) == ST_AV);

        /* NtQuerySystemInformationEx bad query/buf/ret */
        int rel = 0;
        CHECK(pNtQuerySystemInformationEx(107, noacc, sizeof rel, buf, sizeof buf, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformationEx(107, kern, sizeof rel, buf, sizeof buf, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformationEx(107, &rel, sizeof rel, ro, sizeof buf, &ret) == ST_AV);
        CHECK(pNtQuerySystemInformationEx(107, &rel, sizeof rel, buf, sizeof buf, (ULONG *)ro) == ST_AV);
        HANDLE self = (HANDLE)(INT_PTR)-1;
        CHECK(pNtQuerySystemInformationEx(181, &self, sizeof self, ro, 12, &ret) == ST_AV);
        HANDLE ph = (HANDLE)(INT_PTR)-2;
        CHECK(pNtQuerySystemInformationEx(181, &ph, sizeof ph, buf, 12, &ret) == ST_MISMATCH);
    }

    /* ---- A2: NtQuery/SetInformationProcess pointer probes ---- */
    {
        ULONG v = 0, ret = 0;
        CHECK(pNtQueryInformationProcess((HANDLE)(INT_PTR)-1, 0, ro, sizeof(void *) == 8 ? 48 : 24, &ret) == ST_AV);
        CHECK(pNtQueryInformationProcess((HANDLE)(INT_PTR)-1, 7, &v, sizeof v, (ULONG *)ro) == ST_AV);
        CHECK(pNtQueryInformationProcess((HANDLE)(INT_PTR)-1, 52, ro, 8, &ret) == ST_AV);
        CHECK(pNtSetInformationProcess((HANDLE)(INT_PTR)-1, 31, noacc, 4) == ST_AV);
        CHECK(pNtSetInformationProcess((HANDLE)(INT_PTR)-1, 39, kern, 4) == ST_AV);
        CHECK(pNtSetInformationProcess((HANDLE)(INT_PTR)-1, 77, noacc, 12) == ST_AV);
        CHECK(pNtSetInformationProcess((HANDLE)(INT_PTR)-1, 97, noacc, 8) == ST_AV);
        VirtualProtect(grd, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        CHECK(pNtSetInformationProcess((HANDLE)(INT_PTR)-1, 39, grd, 4) == ST_GUARD);
    }

    /* ---- A3 + B3: NtQuery/SetInformationThread pointer probes & local thread rights ---- */
    {
        ULONG ret = 0; BYTE buf[64];
        ULONG tbi_sz = sizeof(void *) == 8 ? 48 : 28;
        CHECK(pNtQueryInformationThread((HANDLE)(INT_PTR)-2, 0, ro, tbi_sz, &ret) == ST_AV);
        CHECK(pNtQueryInformationThread((HANDLE)(INT_PTR)-2, 0, buf, tbi_sz, (ULONG *)ro) == ST_AV);
        CHECK(pNtSetInformationThread((HANDLE)(INT_PTR)-2, 38, noacc, sizeof(USTR)) == ST_AV);
        USTR bad_name = { 8, 8, (WCHAR *)noacc };
        CHECK(pNtSetInformationThread((HANDLE)(INT_PTR)-2, 38, &bad_name, sizeof bad_name) == ST_AV);

        /* B3: local thread handle access-rights enforcement */
        HANDLE h_sync = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
        HANDLE h_qlim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        HANDLE h_slim = OpenThread(0x0400 /* THREAD_SET_LIMITED_INFORMATION */, FALSE, GetCurrentThreadId());
        CHECK(h_sync && h_qlim && h_slim);
        if (h_sync) {
            CHECK(pNtQueryInformationThread(h_sync, 0, buf, sizeof(void *) == 8 ? 48 : 28, NULL) == ST_DENIED);
            CHECK(pNtQueryInformationThread(h_sync, 9, buf, sizeof(void *), NULL) == ST_DENIED);
            CHECK(pNtQueryInformationThread(h_sync, 17, buf, 1, NULL) == ST_DENIED);
            CHECK(pNtQueryInformationThread(h_sync, 20, buf, 4, NULL) == ST_DENIED);
            CHECK(pNtSetInformationThread(h_sync, 17, NULL, 0) == ST_DENIED);
            USTR ok_name; us(&ok_name, L"test372");
            CHECK(pNtSetInformationThread(h_sync, 38, &ok_name, sizeof ok_name) == ST_DENIED);
            CloseHandle(h_sync);
        }
        if (h_qlim) {
            CHECK(pNtQueryInformationThread(h_qlim, 0, buf, sizeof(void *) == 8 ? 48 : 28, NULL) == 0);
            /* Win11 10.0.26100 (p28.ac.qit_win32start_limited): ThreadQuerySetWin32StartAddress requires THREAD_QUERY_INFORMATION */
            CHECK(pNtQueryInformationThread(h_qlim, 9, buf, sizeof(void *), NULL) == ST_DENIED);
            CHECK(pNtQueryInformationThread(h_qlim, 20, buf, 4, NULL) == 0);
            /* ThreadAmILastThread (12) needs no thread access on Windows (Wine kernel32:thread.c:2480) */
            CHECK(pNtQueryInformationThread(h_qlim, 12, buf, 4, NULL) == 0);
            CHECK(pNtQueryInformationThread(h_qlim, 17, buf, 1, NULL) == ST_DENIED);
            CloseHandle(h_qlim);
        }
        if (h_slim) {
            USTR ok_name; us(&ok_name, L"test372");
            CHECK(pNtSetInformationThread(h_slim, 38, &ok_name, sizeof ok_name) == 0);
            CHECK(pNtSetInformationThread(h_slim, 17, NULL, 0) == ST_DENIED);
            CloseHandle(h_slim);
        }
    }

    /* ---- A4 + A11 + C5: VM syscalls pointer probes & pseudo-handle mismatches ---- */
    {
        void *p = (void *)0x10000; SIZE_T sz = 4096; ULONG old_p = 0;
        CHECK(pNtFreeVirtualMemory((HANDLE)(INT_PTR)-1, NULL, &sz, MEM_RELEASE) == ST_AV);
        CHECK(pNtFreeVirtualMemory((HANDLE)(INT_PTR)-1, &p, NULL, MEM_RELEASE) == ST_AV);
        CHECK(pNtFreeVirtualMemory((HANDLE)(INT_PTR)-1, (void **)ro, &sz, MEM_RELEASE) == ST_AV);
        CHECK(pNtFreeVirtualMemory((HANDLE)(INT_PTR)-1, &p, (SIZE_T *)ro, MEM_RELEASE) == ST_AV);

        BYTE dummy[16] = { 0 };
        CHECK(pNtReadVirtualMemory((HANDLE)(INT_PTR)-1, dummy, dummy, sizeof dummy, (SIZE_T *)ro) == ST_AV);
        CHECK(pNtWriteVirtualMemory((HANDLE)(INT_PTR)-1, dummy, dummy, sizeof dummy, (SIZE_T *)ro) == ST_AV);

        HANDLE bad_procs[] = { (HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6 };
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        for (int i = 0; i < 4; i++) {
            CHECK(pNtFreeVirtualMemory(bad_procs[i], &p, &sz, MEM_RELEASE) == ST_MISMATCH);
            CHECK(pNtProtectVirtualMemory(bad_procs[i], &p, &sz, PAGE_READWRITE, &old_p) == ST_MISMATCH);
            CHECK(pNtQueryVirtualMemory(bad_procs[i], dummy, 0, dummy, sizeof dummy, NULL) == ST_MISMATCH);
            CHECK(pNtFlushInstructionCache(bad_procs[i], dummy, sizeof dummy) == ST_MISMATCH);
            CHECK(pNtReadVirtualMemory(bad_procs[i], dummy, dummy, sizeof dummy, NULL) == ST_MISMATCH);
            CHECK(pNtWriteVirtualMemory(bad_procs[i], dummy, dummy, sizeof dummy, NULL) == ST_MISMATCH);
        }
        if (ev) {
            CHECK(pNtFreeVirtualMemory(ev, &p, &sz, MEM_RELEASE) == ST_MISMATCH);
            CHECK(pNtReadVirtualMemory(ev, dummy, dummy, sizeof dummy, NULL) == ST_MISMATCH);
            CHECK(pNtWriteVirtualMemory(ev, dummy, dummy, sizeof dummy, NULL) == ST_MISMATCH);
            CHECK(pNtFlushInstructionCache(ev, dummy, sizeof dummy) == ST_MISMATCH);
            CloseHandle(ev);
        }
    }

    /* ---- A5 + A7 + C10: File NT syscalls pointer probes & SD handling ---- */
    {
        HANDLE fh = NULL; IOSB io = { 0 };
        USTR u; us(&u, L"\\??\\C:\\windows\\system32\\ntdll.dll");
        OA oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
        CHECK(pNtCreateFile(NULL, FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1, 0, NULL, 0) == ST_AV);
        CHECK(pNtCreateFile(&fh, FILE_READ_ATTRIBUTES, &oa, NULL, NULL, 0, 7, 1, 0, NULL, 0) == ST_AV);
        CHECK(pNtCreateFile((HANDLE *)ro, FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 7, 1, 0, NULL, 0) == ST_AV);
        CHECK(pNtCreateFile(&fh, FILE_READ_ATTRIBUTES, (OA *)noacc, &io, NULL, 0, 7, 1, 0, NULL, 0) == ST_AV);
        OA bad_sd_oa = { sizeof bad_sd_oa, NULL, &u, 0x40, noacc, NULL };
        CHECK(pNtCreateFile(&fh, FILE_READ_ATTRIBUTES, &bad_sd_oa, &io, NULL, 0, 7, 1, 0, NULL, 0) == ST_AV);
        /* NtOpenFile ignores oa->SecurityDescriptor (Windows ObOpenObjectByName parity) */
        CHECK(pNtOpenFile(&fh, FILE_READ_ATTRIBUTES, &bad_sd_oa, &io, 7, 0) == 0 && fh != NULL);
        if (fh) {
            BYTE fbuf[64];
            CHECK(pNtQueryInformationFile(fh, NULL, fbuf, sizeof fbuf, 5) == ST_AV);
            CHECK(pNtQueryInformationFile(fh, (IOSB *)ro, fbuf, sizeof fbuf, 5) == ST_AV);
            CHECK(pNtQueryInformationFile(fh, &io, ro, sizeof fbuf, 5) == ST_AV);
            CHECK(pNtSetInformationFile(fh, NULL, fbuf, 4, 43) == ST_AV);
            CHECK(pNtSetInformationFile(fh, &io, noacc, 4, 43) == ST_AV);
            CHECK(pNtQueryVolumeInformationFile(fh, NULL, fbuf, sizeof fbuf, 4) == ST_AV);
            CHECK(pNtQueryVolumeInformationFile(fh, &io, ro, sizeof fbuf, 4) == ST_AV);
            CHECK(pNtDeviceIoControlFile(fh, NULL, NULL, NULL, NULL, 0, NULL, 0, NULL, 0) == ST_AV);
            CHECK(pNtDeviceIoControlFile(fh, NULL, NULL, NULL, &io, 0, noacc, 4, NULL, 0) == ST_AV);
            CHECK(pNtDeviceIoControlFile(fh, NULL, NULL, NULL, &io, 0, NULL, 0, ro, 4) == ST_AV);
            CHECK(pNtDeviceIoControlFile(fh, (HANDLE)(INT_PTR)-1, NULL, NULL, &io, 0, NULL, 0, NULL, 0) == ST_MISMATCH);
            CHECK(pNtFsControlFile(fh, NULL, NULL, NULL, NULL, 0, NULL, 0, NULL, 0) == ST_AV);
            CHECK(pNtFlushBuffersFile(fh, NULL) == ST_AV);
            CHECK(pNtFlushBuffersFile(fh, (IOSB *)ro) == ST_AV);
            CloseHandle(fh);
        }
        /* NtQueryAttributesFile bad nested ObjectName->Buffer */
        USTR bad_u = { 16, 16, (WCHAR *)noacc };
        OA bad_u_oa = { sizeof bad_u_oa, NULL, &bad_u, 0x40, NULL, NULL };
        BYTE qab[40];
        CHECK(pNtQueryAttributesFile(&bad_u_oa, qab) == ST_AV);
        /* RootDirectory pseudo-handle -> STATUS_OBJECT_TYPE_MISMATCH */
        USTR rel_u; us(&rel_u, L"foo");
        OA bad_root = { sizeof bad_root, (HANDLE)(INT_PTR)-4, &rel_u, 0x40, NULL, NULL };
        CHECK(pNtOpenFile(&fh, FILE_READ_ATTRIBUTES, &bad_root, &io, 7, 0) == ST_MISMATCH);
    }

    /* ---- A8: NtOpenProcess pointer probes & LastError preservation ---- */
    {
        struct { HANDLE p, t; } cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), NULL };
        OA oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
        HANDLE ph = NULL;
        CHECK(pNtOpenProcess(NULL, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_AV);
        CHECK(pNtOpenProcess((HANDLE *)ro, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_AV);
        CHECK(pNtOpenProcess(&ph, PROCESS_QUERY_LIMITED_INFORMATION, (OA *)noacc, &cid) == ST_AV);
        CHECK(pNtOpenProcess(&ph, PROCESS_QUERY_LIMITED_INFORMATION, &oa, noacc) == ST_AV);
        SetLastError(0x13572468u);
        CHECK(pNtOpenProcess(&ph, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == 0 && ph != NULL);
        CHECK(GetLastError() == 0x13572468u);
        if (ph) CloseHandle(ph);
        struct { HANDLE p, t; } bad_cid = { (HANDLE)(ULONG_PTR)0x7ffffff0, NULL };
        SetLastError(0x24681357u);
        CHECK(pNtOpenProcess(&ph, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &bad_cid) == (NTSTATUS)0xC000000B);
        CHECK(GetLastError() == 0x24681357u);
    }

    /* ---- C1: NtQueryObject on -1, -4, -5, -6 ---- */
    {
        ULONG obi[14]; BYTE oti[256]; ULONG ret = 0;
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-1, 0, obi, sizeof obi, &ret) == 0 && obi[1] == 0x1FFFFFu);
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-1, 2, oti, sizeof oti, &ret) == 0 && !wcsncmp(((USTR *)oti)->Buffer, L"Process", 7));
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-1, 1, oti, sizeof oti, &ret) == 0 && ((USTR *)oti)->Length == 0);
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-4, 0, obi, sizeof obi, &ret) == 0 && obi[1] == 0x000F01FFu);
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-4, 2, oti, sizeof oti, &ret) == 0 && !wcsncmp(((USTR *)oti)->Buffer, L"Token", 5));
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-6, 0, obi, sizeof obi, &ret) == 0 && obi[1] == 0x000F01FFu);
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-6, 2, oti, sizeof oti, &ret) == 0 && !wcsncmp(((USTR *)oti)->Buffer, L"Token", 5));
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-5, 0, obi, sizeof obi, &ret) == ST_NO_TOKEN);
        CHECK(ImpersonateSelf(SecurityImpersonation));
        CHECK(pNtQueryObject((HANDLE)(INT_PTR)-5, 2, oti, sizeof oti, &ret) == 0 && !wcsncmp(((USTR *)oti)->Buffer, L"Token", 5));
        CHECK(RevertToSelf());
    }

    /* ---- A9 + C2: NtDuplicateObject probe, wrong-type sp/tp, token pseudo-handles -4/-5/-6 ---- */
    {
        HANDLE dup = NULL;
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1, (HANDLE *)ro, 0, 0, DUPLICATE_SAME_ACCESS) == ST_AV);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_MISMATCH);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_MISMATCH);
        /* Win 10.0.26100 ObDuplicateObject rejects token pseudo-handles (-4/-5/-6) with STATUS_INVALID_HANDLE */
        const NTSTATUS ST_INVH = (NTSTATUS)0xC0000008;
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_INVH && dup == NULL);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-6, (HANDLE)(INT_PTR)-1, &dup, TOKEN_QUERY, 0, 0) == ST_INVH && dup == NULL);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_INVH);
        CHECK(ImpersonateSelf(SecurityImpersonation));
        dup = NULL;
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_INVH && dup == NULL);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_INVH && dup == NULL);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-6, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_INVH && dup == NULL);
        CHECK(RevertToSelf());
        dup = NULL;
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, NULL, &dup, 0, 0, 0) == (NTSTATUS)0xC000000D);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, NULL, NULL, 0, 0, 0) == (NTSTATUS)0xC000000D);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, NULL, &dup, 0, 0, DUPLICATE_CLOSE_SOURCE) == (NTSTATUS)0xC000000D);
        CHECK(pNtDuplicateObject((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-4, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE) == ST_INVH);
        HANDLE p_nodup = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(p_nodup != NULL);
        if (p_nodup) {
            CHECK(pNtDuplicateObject(p_nodup, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_DENIED);
            CloseHandle(p_nodup);
        }
        {
            struct { ULONG_PTR r0, r1, r2, r3, pid, ppid; } pbi_m2 = { 0 };
            if (pNtQueryInformationProcess((HANDLE)(INT_PTR)-1, 0, &pbi_m2, sizeof pbi_m2, NULL) == 0 &&
                pbi_m2.ppid > 1 && pbi_m2.ppid != (ULONG_PTR)GetCurrentProcessId()) {
                HANDLE pp_nodup = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pbi_m2.ppid);
                if (pp_nodup) {
                    CHECK(pNtDuplicateObject(pp_nodup, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-1, &dup, 0, 0, DUPLICATE_SAME_ACCESS) == ST_DENIED);
                    CloseHandle(pp_nodup);
                }
            }
        }
    }

    /* ---- C3: NtQuerySection SECTION_QUERY enforcement ---- */
    if (pNtOpenSection) {
        USTR ku; us(&ku, sizeof(void *) == 8 ? L"\\KnownDlls\\ntdll.dll" : L"\\KnownDlls32\\ntdll.dll");
        OA koa = { sizeof koa, NULL, &ku, 0x40, NULL, NULL };
        HANDLE sec_noq = NULL;
        if (pNtOpenSection(&sec_noq, 0x0004 /* SECTION_MAP_READ only */, &koa) == 0 && sec_noq) {
            BYTE sbi[32]; SIZE_T sr = 0;
            CHECK(pNtQuerySection(sec_noq, 0, sbi, sizeof sbi, &sr) == ST_DENIED);
            CloseHandle(sec_noq);
        }
    }

    /* ---- B10 + C7: NtSuspendProcess / NtResumeProcess rights & type mismatch ---- */
    {
        CHECK(pNtSuspendProcess((HANDLE)(INT_PTR)-2) == ST_MISMATCH);
        CHECK(pNtSuspendProcess((HANDLE)(INT_PTR)-4) == ST_MISMATCH);
        CHECK(pNtResumeProcess((HANDLE)(INT_PTR)-6) == ST_MISMATCH);
        HANDLE p_ro = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(p_ro != NULL);
        if (p_ro) {
            CHECK(pNtSuspendProcess(p_ro) == ST_DENIED);
            CHECK(pNtResumeProcess(p_ro) == ST_DENIED);
            CloseHandle(p_ro);
        }
    }

    (void)ST_LEN;
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(grd, 0, MEM_RELEASE);
}

/* Topic 382: NtCompareObjects, NtAlertThread, NtContinueEx (+ Zw*) and direct x64 syscall dispatch */
static jmp_buf t382_jb;
static volatile LONG t382_hit;
static volatile LONG t382_apc_hits;
static BYTE t382_stack[16384];
static void CALLBACK t382_apc_cb(ULONG_PTR p) { (void)p; InterlockedIncrement(&t382_apc_hits); }
static void CALLBACK t382_apc_clobber_ctx(ULONG_PTR p)
{
    CONTEXT *victim = (CONTEXT *)(ULONG_PTR)p;
    InterlockedIncrement(&t382_apc_hits);
    /* M3: clobbering caller's CONTEXT during APC must NOT corrupt pre-APC snapshot */
    if (victim) memset(victim, 0xCC, sizeof *victim);
}
static void __attribute__((noinline)) t382_cont_target(void) { InterlockedIncrement(&t382_hit); longjmp(t382_jb, 1); }

typedef struct {
    HANDLE ready_ev;
    HANDLE wait_ev;
    NTSTATUS wait_status;
} t382_alert_ctx;
static DWORD WINAPI t382_alert_worker(void *arg)
{
    t382_alert_ctx *c = (t382_alert_ctx *)arg;
    LARGE_INTEGER to;
    to.QuadPart = -50000000LL; /* 5s */
    SetEvent(c->ready_ev);
    c->wait_status = NtWaitForSingleObject(c->wait_ev, TRUE, &to);
    return 0;
}

static void test_topic382_syscalls(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pNtCmpObj)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "NtCompareObjects");
    NTSTATUS (WINAPI *pZwCmpObj)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "ZwCompareObjects");
    NTSTATUS (WINAPI *pNtAlert)(HANDLE) = (void *)GetProcAddress(nt, "NtAlertThread");
    NTSTATUS (WINAPI *pZwAlert)(HANDLE) = (void *)GetProcAddress(nt, "ZwAlertThread");
    NTSTATUS (WINAPI *pNtTestAlert)(void) = (void *)GetProcAddress(nt, "NtTestAlert");
    NTSTATUS (WINAPI *pNtContEx)(CONTEXT *, void *) = (void *)GetProcAddress(nt, "NtContinueEx");
    NTSTATUS (WINAPI *pZwContEx)(CONTEXT *, void *) = (void *)GetProcAddress(nt, "ZwContinueEx");
    CHECK(pNtCmpObj && pZwCmpObj && pNtAlert && pZwAlert && pNtTestAlert && pNtContEx && pZwContEx);

    /* 1. NtCompareObjects / ZwCompareObjects */
    if (pNtCmpObj && pZwCmpObj) {
        HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev1_dup = NULL;
        CHECK(ev1 && ev2 && DuplicateHandle(GetCurrentProcess(), ev1, GetCurrentProcess(), &ev1_dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(pNtCmpObj(ev1, ev1) == 0);
        CHECK(pZwCmpObj(ev1, ev1_dup) == 0);
        CHECK(pNtCmpObj(ev1, (HANDLE)((ULONG_PTR)ev1 | 2)) == 0);
        CHECK(pNtCmpObj(ev1, ev2) == (NTSTATUS)0xC00001AC);   /* STATUS_NOT_SAME_OBJECT (Windows-run Wine ntdll/om.c:2662) */
        /* Process & thread pseudo-handles */
        CHECK(pNtCmpObj((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1) == 0);
        CHECK(pNtCmpObj((HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-2) == 0);
        CHECK(pNtCmpObj((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2) == (NTSTATUS)0xC00001AC);
        HANDLE self_p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        HANDLE self_t = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        if (self_p) { CHECK(pNtCmpObj((HANDLE)(INT_PTR)-1, self_p) == 0); CloseHandle(self_p); }
        if (self_t) { CHECK(pNtCmpObj((HANDLE)(INT_PTR)-2, self_t) == 0); CloseHandle(self_t); }
        /* Pseudo-token -4 vs OpenProcessToken vs DuplicateTokenEx */
        HANDLE ptok = NULL, dtok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok)) {
            CHECK(pNtCmpObj((HANDLE)(INT_PTR)-4, ptok) == 0);
            if (DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dtok)) {
                CHECK(pNtCmpObj((HANDLE)(INT_PTR)-4, dtok) == (NTSTATUS)0xC00001AC);
                CloseHandle(dtok);
            }
            CloseHandle(ptok);
        }
        /* Invalid handles */
        CHECK(pNtCmpObj(NULL, NULL) == (NTSTATUS)0xC0000008);
        CHECK(pNtCmpObj(NULL, ev1) == (NTSTATUS)0xC0000008);
        CHECK(pNtCmpObj(ev1, (HANDLE)(ULONG_PTR)0xDEAD0) == (NTSTATUS)0xC0000008);
        CloseHandle(ev1_dup); CloseHandle(ev2); CloseHandle(ev1);
    }

    /* 2. NtAlertThread / ZwAlertThread */
    if (pNtAlert && pZwAlert && pNtTestAlert) {
        (void)pNtTestAlert(); /* clear any stale alert */
        CHECK(pNtAlert((HANDLE)(INT_PTR)-2) == 0);
        CHECK(pNtTestAlert() == (NTSTATUS)0x00000101 /* STATUS_ALERTED */);
        CHECK(pNtTestAlert() == 0);
        /* Access rights enforcement on real thread handles */
        HANDLE t_no = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        HANDLE t_ok = OpenThread(0x0004 /* THREAD_ALERT */, FALSE, GetCurrentThreadId());
        CHECK(t_no && t_ok);
        if (t_no) { CHECK(pNtAlert(t_no) == (NTSTATUS)0xC0000022); CloseHandle(t_no); }
        if (t_ok) {
            CHECK(pZwAlert(t_ok) == 0);
            CHECK(pNtTestAlert() == (NTSTATUS)0x00000101);
            CloseHandle(t_ok);
        }
        /* Cross-thread alert wakes alertable wait */
        t382_alert_ctx actx;
        actx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        actx.wait_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        actx.wait_status = -1;
        HANDLE wt = CreateThread(NULL, 0, t382_alert_worker, &actx, 0, NULL);
        CHECK(wt != NULL);
        if (wt) {
            WaitForSingleObject(actx.ready_ev, 2000);
            Sleep(20);
            CHECK(pNtAlert(wt) == 0);
            CHECK(WaitForSingleObject(wt, 3000) == WAIT_OBJECT_0);
            CHECK(actx.wait_status == (NTSTATUS)0x00000101);
            CloseHandle(wt);
        }
        CloseHandle(actx.ready_ev); CloseHandle(actx.wait_ev);
        /* Pseudo-handle and non-thread mismatches + invalid handle */
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(pNtAlert(NULL) == (NTSTATUS)0xC0000008);
        CHECK(pNtAlert((HANDLE)(ULONG_PTR)0xDEAD0) == (NTSTATUS)0xC0000008);
        CHECK(pNtAlert((HANDLE)(INT_PTR)-1) == (NTSTATUS)0xC0000024);
        CHECK(pNtAlert((HANDLE)(INT_PTR)-4) == (NTSTATUS)0xC0000024);
        CHECK(pNtAlert((HANDLE)(INT_PTR)-5) == (NTSTATUS)0xC0000024);
        CHECK(pNtAlert((HANDLE)(INT_PTR)-6) == (NTSTATUS)0xC0000024);
        if (ev) { CHECK(pNtAlert(ev) == (NTSTATUS)0xC0000024); CloseHandle(ev); }
    }

    /* 3. NtContinueEx / ZwContinueEx */
    if (pNtContEx && pZwContEx && pNtTestAlert) {
        typedef struct { ULONG ContinueType; ULONG ContinueFlags; ULONGLONG Reserved[2]; } KCONT_ARG;
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        CONTEXT c;
        memset(&c, 0, sizeof c);
        RtlCaptureContext(&c);
        /* Bad/guard ContextRecord */
        CHECK(pNtContEx(NULL, NULL) == (NTSTATUS)0xC0000005);
        if (noacc) CHECK(pNtContEx((CONTEXT *)noacc, NULL) == (NTSTATUS)0xC0000005);
        if (guard) {
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            CHECK(pNtContEx((CONTEXT *)guard, NULL) == (NTSTATUS)0x80000001);
        }
        /* Bad/guard ContinueArgument pointer & invalid fields */
        CHECK(pNtContEx(&c, (void *)(ULONG_PTR)0x1000) == (NTSTATUS)0xC0000005);
        if (noacc) CHECK(pNtContEx(&c, noacc) == (NTSTATUS)0xC0000005);
        if (guard) {
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            CHECK(pNtContEx(&c, guard) == (NTSTATUS)0x80000001);
        }
        KCONT_ARG bad_ka = { 4, 0, { 0, 0 } };
        CHECK(pNtContEx(&c, &bad_ka) == (NTSTATUS)0xC000000D);
        bad_ka.ContinueType = 1; bad_ka.ContinueFlags = 0x10;
        CHECK(pNtContEx(&c, &bad_ka) == (NTSTATUS)0xC000000D);

        /* Live execution resumption with KCONTINUE_ARGUMENT and raw BOOLEAN */
        ULONG_PTR sp_base = ((ULONG_PTR)(t382_stack + sizeof t382_stack - 128)) & ~(ULONG_PTR)15;
#define PREP_CONT_CTX(ctx_) do { \
    memset(&(ctx_), 0, sizeof(ctx_)); \
    RtlCaptureContext(&(ctx_)); \
    ctx_.ContextFlags = CONTEXT_FULL; \
} while (0)
        /* (a) KCONTINUE_RESUME, flags=0 */
        t382_hit = 0; t382_apc_hits = 0;
        PREP_CONT_CTX(c);
#ifdef _WIN64
        c.Rip = (DWORD64)(ULONG_PTR)t382_cont_target;
        c.Rsp = (DWORD64)(sp_base - 8);
#else
        c.Eip = (DWORD)(ULONG_PTR)t382_cont_target;
        c.Esp = (DWORD)(sp_base - 4);
#endif
        KCONT_ARG ka = { 1 /* KCONTINUE_RESUME */, 0, { 0, 0 } };
        if (!setjmp(t382_jb)) pNtContEx(&c, &ka);
        CHECK(t382_hit == 1);

        /* (b) KCONTINUE_FLAG_TEST_ALERT (1): delivers APC and consumes alert */
        QueueUserAPC(t382_apc_cb, GetCurrentThread(), 1);
        pNtAlert((HANDLE)(INT_PTR)-2);
        PREP_CONT_CTX(c);
#ifdef _WIN64
        c.Rip = (DWORD64)(ULONG_PTR)t382_cont_target;
        c.Rsp = (DWORD64)(sp_base - 8);
#else
        c.Eip = (DWORD)(ULONG_PTR)t382_cont_target;
        c.Esp = (DWORD)(sp_base - 4);
#endif
        ka.ContinueType = 1; ka.ContinueFlags = 1;
        if (!setjmp(t382_jb)) pZwContEx(&c, &ka);
        CHECK(t382_hit == 2 && t382_apc_hits == 1 && pNtTestAlert() == 0);

        /* (c) KCONTINUE_FLAG_DELIVER_APC (2): delivers APC without consuming user_alerted;
         *     M3 regression: APC clobbers *ctx in place, pre-APC snapshot still resumes cleanly */
        QueueUserAPC(t382_apc_clobber_ctx, GetCurrentThread(), (ULONG_PTR)&c);
        pNtAlert((HANDLE)(INT_PTR)-2);
        PREP_CONT_CTX(c);
#ifdef _WIN64
        c.Rip = (DWORD64)(ULONG_PTR)t382_cont_target;
        c.Rsp = (DWORD64)(sp_base - 8);
#else
        c.Eip = (DWORD)(ULONG_PTR)t382_cont_target;
        c.Esp = (DWORD)(sp_base - 4);
#endif
        ka.ContinueType = 1; ka.ContinueFlags = 2;
        if (!setjmp(t382_jb)) pNtContEx(&c, &ka);
        CHECK(t382_hit == 3 && t382_apc_hits == 2 && pNtTestAlert() == (NTSTATUS)0x00000101);

        /* (d) Raw BOOLEAN (void *)1 delivers APC */
        QueueUserAPC(t382_apc_cb, GetCurrentThread(), 3);
        PREP_CONT_CTX(c);
#ifdef _WIN64
        c.Rip = (DWORD64)(ULONG_PTR)t382_cont_target;
        c.Rsp = (DWORD64)(sp_base - 8);
#else
        c.Eip = (DWORD)(ULONG_PTR)t382_cont_target;
        c.Esp = (DWORD)(sp_base - 4);
#endif
        if (!setjmp(t382_jb)) pNtContEx(&c, (void *)(ULONG_PTR)1);
        CHECK(t382_hit == 4 && t382_apc_hits == 3);
#undef PREP_CONT_CTX
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        if (guard) VirtualFree(guard, 0, MEM_RELEASE);
    }

#ifdef _WIN64
    /* 4. Direct x64 `syscall` dispatch for all 10 new syscall numbers (only when SUD is active:
     *    probe syscall 0x27 = Linux SYS_getpid (>0, zero side effects) vs Windows NtSetInformationFile(NULL...) (<0)) */
    {
        unsigned char *stub_mem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(stub_mem != NULL);
        if (stub_mem) {
            /* mov r10, rcx; mov eax, imm32; syscall; ret */
            unsigned char tpl[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
            #define MK_SC(idx_, num_) ({ \
                DWORD n_ = (num_); \
                unsigned char *p_ = stub_mem + (idx_) * 32; \
                memcpy(p_, tpl, sizeof tpl); \
                memcpy(p_ + 4, &n_, 4); \
                FlushInstructionCache(GetCurrentProcess(), p_, sizeof tpl); \
                (void *)p_; \
            })
            NTSTATUS (WINAPI *sc_probe)(HANDLE, void *, void *, ULONG, ULONG) = MK_SC(10, 0x0027);
            if (sc_probe(NULL, NULL, NULL, 0, 0) < 0) {
            /* 0x0070 NtAlertThread */
            NTSTATUS (WINAPI *sc_alert)(HANDLE) = MK_SC(0, 0x0070);
            CHECK(sc_alert((HANDLE)(INT_PTR)-2) == 0 && pNtTestAlert() == (NTSTATUS)0x00000101);
            /* 0x0073 NtAllocateLocallyUniqueId */
            NTSTATUS (WINAPI *sc_luid)(LUID *) = MK_SC(1, 0x0073);
            LUID dl = { 0, 0 };
            CHECK(sc_luid(&dl) == 0 && (dl.LowPart || dl.HighPart));
            /* 0x0077 NtAllocateUuids */
            NTSTATUS (WINAPI *sc_uuid)(ULARGE_INTEGER *, ULONG *, ULONG *, UCHAR *) = MK_SC(2, 0x0077);
            ULARGE_INTEGER ut = { 0 }; ULONG ur = 0, usq = 0; UCHAR usd[6] = { 0 };
            CHECK(sc_uuid(&ut, &ur, &usq, usd) == 0 && ut.QuadPart > 0 && ur > 0);
            /* 0x009f NtCompareObjects */
            NTSTATUS (WINAPI *sc_cmpobj)(HANDLE, HANDLE) = MK_SC(3, 0x009f);
            CHECK(sc_cmpobj((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1) == 0);
            CHECK(sc_cmpobj((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2) == (NTSTATUS)0xC00001AC);
            /* 0x00a1 NtCompareTokens */
            NTSTATUS (WINAPI *sc_cmptok)(HANDLE, HANDLE, BOOLEAN *) = MK_SC(4, 0x00a1);
            BOOLEAN eq = 0;
            CHECK(sc_cmptok((HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-4, &eq) == 0 && eq == TRUE);
            /* 0x00a5 NtContinueEx (error path returns STATUS_ACCESS_VIOLATION, not NOT_IMPLEMENTED) */
            NTSTATUS (WINAPI *sc_contex)(CONTEXT *, void *) = MK_SC(5, 0x00a5);
            CHECK(sc_contex(NULL, NULL) == (NTSTATUS)0xC0000005);
            /* 0x00db NtDeleteFile (NULL -> STATUS_ACCESS_VIOLATION, not NOT_IMPLEMENTED) */
            NTSTATUS (WINAPI *sc_del)(OA *) = MK_SC(6, 0x00db);
            CHECK(sc_del(NULL) == (NTSTATUS)0xC0000005);
            /* 0x00ed NtFilterToken */
            NTSTATUS (WINAPI *sc_filt)(HANDLE, ULONG, void *, void *, void *, HANDLE *) = MK_SC(7, 0x00ed);
            HANDLE fh = NULL;
            CHECK(sc_filt((HANDLE)(INT_PTR)-4, 1, NULL, NULL, NULL, &fh) == 0 && fh != NULL);
            if (fh) CloseHandle(fh);
            /* 0x00ef NtFlushBuffersFileEx */
            NTSTATUS (WINAPI *sc_flushex)(HANDLE, ULONG, void *, ULONG, IOSB *) = MK_SC(8, 0x00ef);
            IOSB fio = { { 0 }, 0 };
            CHECK(sc_flushex((HANDLE)(INT_PTR)-1, 0, NULL, 0, &fio) == (NTSTATUS)0xC0000024);
            /* 0x01aa NtSetInformationKey */
            NTSTATUS (WINAPI *sc_setkey)(HANDLE, ULONG, const void *, ULONG) = MK_SC(9, 0x01aa);
            ULONG dummy = 0;
            CHECK(sc_setkey((HANDLE)(INT_PTR)-1, 1, &dummy, 4) == (NTSTATUS)0xC0000024);
            }
            #undef MK_SC
            VirtualFree(stub_mem, 0, MEM_RELEASE);
        }
    }
#endif
}

static LONG t388_fls_hits = 0;
static LONG t388_tls_detach_hits = 0;
static volatile DWORD t388_target_tid = 0;
static void (WINAPI *t388_reenter_shut)(void) = NULL;
static void WINAPI t388_tls_cb(PVOID mod, DWORD reason, PVOID res)
{
    (void)mod; (void)res;
    if (reason == DLL_THREAD_DETACH && t388_target_tid && GetCurrentThreadId() == t388_target_tid)
        InterlockedIncrement(&t388_tls_detach_hits);
}
static PIMAGE_TLS_CALLBACK t388_tls_entry __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)t388_tls_cb;
static void WINAPI t388_fls_cb(void *val)
{
    if (val == (void *)0x388) {
        InterlockedIncrement(&t388_fls_hits);
        if (t388_reenter_shut) t388_reenter_shut(); /* H1: re-entrant LdrShutdownThread must not double-free FLS or double-detach */
    }
}
struct t388_thr_arg { DWORD fls_idx; void (WINAPI *ldr_shut_thr)(void); LONG after_hits; LONG after_tls; };
static DWORD WINAPI t388_ldr_thr_proc(void *arg)
{
    struct t388_thr_arg *a = (struct t388_thr_arg *)arg;
    t388_target_tid = GetCurrentThreadId();
    FlsSetValue(a->fls_idx, (void *)0x388);
    a->ldr_shut_thr();
    a->ldr_shut_thr(); /* H1: second call is a no-op */
    a->after_hits = t388_fls_hits;
    a->after_tls = t388_tls_detach_hits;
    return 0;
}

/* A nested VEH call left by __builtin_longjmp into the outer handler (no unwind reported): the outer call's return
 * takes both frames off, dropping each reference once. Regression: its frame stayed (only the top was checked), the
 * next dispatch pruned it and dropped its reference a second time, freeing and unregistering the live handler. */
static void *vehjmp_jb[5];
static volatile LONG vehjmp_stage, vehjmp_outer, vehjmp_fallback;
static LONG CALLBACK vehjmp_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xE0000A02u) __builtin_longjmp(vehjmp_jb, 1);   /* inner: back into the outer handler */
    if (code != 0xE0000A01u) return EXCEPTION_CONTINUE_SEARCH;
    vehjmp_outer++;
    if (!vehjmp_stage++ && !__builtin_setjmp(vehjmp_jb)) RaiseException(0xE0000A02u, 0, 0, NULL);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK vehjmp_fallback_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != 0xE0000A01u && code != 0xE0000A02u) return EXCEPTION_CONTINUE_SEARCH;
    vehjmp_fallback++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_veh_longjmp_nested(void)
{
    void *fb = AddVectoredExceptionHandler(0, vehjmp_fallback_handler);
    void *h = AddVectoredExceptionHandler(1, vehjmp_handler);
    CHECK(fb && h);
    for (int i = 0; i < 4; i++) RaiseException(0xE0000A01u, 0, 0, NULL);
    CHECK(vehjmp_outer == 4 && vehjmp_fallback == 0);
    CHECK(RemoveVectoredExceptionHandler(h) == 1);
    CHECK(RemoveVectoredExceptionHandler(h) == 0);
    CHECK(RemoveVectoredExceptionHandler(fb) == 1);
}

/* ntdll.exe callback4, callback12: the callback 12345678h of a 32-bit process, in a process of its own */
static int callback_child(ULONG len)
{
    LONG (WINAPI *pNtSetInformationProcess)(HANDLE, ULONG, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess");
    BYTE non_null_cb[12];
    memset(non_null_cb, 0, sizeof non_null_cb);
    *(void **)(non_null_cb + 0) = (void *)(uintptr_t)0x12345678u;
    if (sizeof(void *) == 4) *(void **)(non_null_cb + 8) = (void *)(uintptr_t)0x12345678u;
    return pNtSetInformationProcess(GetCurrentProcess(), 40, non_null_cb, len) ? 1 : 2;
}
int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (argc > 1 && !strncmp(argv[1], "callback", 8)) return callback_child(strtoul(argv[1] + 8, NULL, 10));
#define LOAD(n) n = (n##_t)GetProcAddress(nt, #n); if (!n) { printf("missing %s\n", #n); fails++; }
    LOAD(NtCreateFile) LOAD(NtWriteFile) LOAD(NtQueryInformationFile) LOAD(NtSetInformationFile) LOAD(NtQueryVolumeInformationFile)
    LOAD(NtQueryDirectoryFile) LOAD(NtClose) LOAD(NtQuerySystemInformation) LOAD(NtQueryInformationProcess) LOAD(NtQueryInformationThread)
    LOAD(NtSetInformationThread) LOAD(NtOpenKey) LOAD(NtQueryValueKey) LOAD(NtEnumerateValueKey) LOAD(NtEnumerateKey)
    LOAD(RtlFormatCurrentUserKeyPath) LOAD(NtCreateEvent) LOAD(NtSetEvent) LOAD(NtWaitForSingleObject) LOAD(NtAllocateVirtualMemory)
    LOAD(NtFreeVirtualMemory) LOAD(NtQueryObject)
    LOAD(NtRenameKey) LOAD(NtNotifyChangeKey) LOAD(NtQueryMultipleValueKey) LOAD(NtOpenKeyTransacted) LOAD(NtCreateKeyTransacted)
    LOAD(NtSaveKey) LOAD(NtRestoreKey) LOAD(NtLoadKey) LOAD(NtUnloadKey)
    test_device_family();
    RtlDosPathNameToNtPathName_U = (dos2nt_t)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U");
    RtlFreeUnicodeString = (freeus_t)GetProcAddress(nt, "RtlFreeUnicodeString");
    if (fails) { printf("NTDLL FAIL\n"); return 1; }
    if (argc > 2 && !strcmp(argv[1], "qattr")) return query_attributes_host(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "failedcreate")) {   /* this test alone */
        test_failed_create_handles();
        printf(fails ? "NTDLL FAILEDCREATE FAIL\n" : "NTDLL FAILEDCREATE OK\n");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "path")) {   /* this test alone */
        test_rtl_path();
        printf(fails ? "NTDLL PATH FAIL\n" : "NTDLL PATH OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "chkstk")) {
        test_chkstk();
        printf(fails ? "NTDLL CHKSTK FAIL\n" : "NTDLL CHKSTK OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "ldrshutdown")) {
        void (WINAPI *pLdrShutProc)(void) = (void (WINAPI *)(void))GetProcAddress(nt, "LdrShutdownProcess");
        BOOLEAN (WINAPI *pShutInProg)(void) = (BOOLEAN (WINAPI *)(void))GetProcAddress(nt, "RtlDllShutdownInProgress");
        if (!pLdrShutProc || !pShutInProg) return 2;
        if (pShutInProg()) return 3;
        pLdrShutProc();
        if (!pShutInProg()) return 4;
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "modaddr")) {
        test_builtin_addr_resolution();
        test_md5_seh();
        printf(fails ? "NTDLL MODADDR FAIL\n" : "NTDLL MODADDR OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "dbgwait")) {
        Sleep(10000);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "sud382")) {
        test_topic382_syscalls();
        printf(fails ? "NTDLL SUD382 FAIL\n" : "NTDLL SUD382 OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "fastfail")) {
        /* M1 verification: populate relay ring then trigger int 0x29 (__fastfail(7)). */
        (void)GetVersion();
#ifdef _WIN64
        __asm__ __volatile__("movl $7, %%ecx\n\tint $0x29\n\t" : : : "rcx");
#else
        __asm__ __volatile__("movl $7, %%ecx\n\tint $0x29\n\t" : : : "ecx");
#endif
        return 1;
    }
    test_chkstk();
    test_md5();
    test_builtin_addr_resolution();
    test_md5_seh();
    test_process_params();
    test_rtl_path();
    test_query_attributes();

    /* ---- files ---- */
    WCHAR path[600]; USTR name; OA oa = { sizeof oa, NULL, &name, 0x40 /* OBJ_CASE_INSENSITIVE */ }; IOSB io; HANDLE f;
    CreateDirectoryW(L"ntdir", NULL);
    nt_path(path, L"ntdir\\nt_test.txt"); us(&name, path);
    CHECK(NtCreateFile(&f, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE, &oa, &io, NULL, 0x80, FILE_SHARE_READ, 2 /* FILE_CREATE */, 0x40 | 0x20, NULL, 0) == 0 && io.Information == 2);
    CHECK(NtWriteFile(f, NULL, NULL, NULL, &io, "hello nt", 8, NULL, NULL) == 0 && io.Information == 8);
    struct { LARGE_INTEGER Alloc, Eof; ULONG Links; BOOLEAN Delete, Dir; } std_info;
    CHECK(NtQueryInformationFile(f, &io, &std_info, sizeof std_info, 5) == 0 && std_info.Eof.QuadPart == 8 && !std_info.Dir);
    struct { ULONG Len; WCHAR Name[260]; } ni;
    CHECK(NtQueryInformationFile(f, &io, &ni, sizeof ni, 9) == 0 && ni.Len >= 22 && !wcsncmp(ni.Name + ni.Len / 2 - 11, L"nt_test.txt", 11));
    struct { ULONG Type, Characteristics; } dev;
    CHECK(NtQueryVolumeInformationFile(f, &io, &dev, sizeof dev, 4) == 0 && dev.Type == 7 /* FILE_DEVICE_DISK */);
    CHECK(NtQueryInformationFile(f, &io, &std_info, 4, 5) == (NTSTATUS)0xC0000004);   /* STATUS_INFO_LENGTH_MISMATCH */
    /* rename with FileRenameInformation, then delete through FileDispositionInformation */
    struct { union { BOOLEAN Replace; ULONG Flags; } r; HANDLE Root; ULONG Len; WCHAR Name[300]; } ren = { 0 };   /* FILE_RENAME_INFORMATION */
    WCHAR np[600]; nt_path(np, L"ntdir\\renamed.txt"); wcscpy(ren.Name, np); ren.Len = (ULONG)wcslen(np) * 2;
    CHECK(NtSetInformationFile(f, &io, &ren, sizeof ren, 10) == 0);
    CHECK(GetFileAttributesW(L"ntdir\\renamed.txt") != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(L"ntdir\\nt_test.txt") == INVALID_FILE_ATTRIBUTES);
    CloseHandle(CreateFileW(L"ntdir\\second.dat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    /* directory listing with a mask */
    HANDLE d; nt_path(path, L"ntdir"); us(&name, path);
    CHECK(NtCreateFile(&d, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x1 | 0x20, NULL, 0) == 0);
    BYTE buf[4096]; USTR mask; us(&mask, L"*.txt"); int txt = 0, total = 0;
    if (NtQueryDirectoryFile(d, NULL, NULL, NULL, &io, buf, sizeof buf, 1 /* FileDirectoryInformation */, FALSE, &mask, TRUE) == 0) {
        for (BYTE *e = buf;; ) {
            ULONG next = *(ULONG *)e, nl = *(ULONG *)(e + 60); WCHAR *n = (WCHAR *)(e + 64);
            total++; if (nl == 22 && !wcsncmp(n, L"renamed.txt", 11)) txt++;
            if (!next) break; e += next;
        }
    }
    CHECK(txt == 1 && total == 1);
    CHECK(NtQueryDirectoryFile(d, NULL, NULL, NULL, &io, buf, sizeof buf, 1, FALSE, NULL, FALSE) == (NTSTATUS)0x80000006);   /* STATUS_NO_MORE_FILES */
    NtClose(d);
    {   /* The enumeration position belongs to the handle, whatever tag bits (the low two) a call passes. Bug: it
         * was kept under the raw value: h|1 started a second enumeration, and NtClose(h|1) left h's position
         * behind for the next object that got the slot. */
        WCHAR first[64], second[64], again[64]; HANDLE d2;
        CHECK(NtCreateFile(&d, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0x1 | 0x20, NULL, 0) == 0);
#define ONE_ENTRY(h, out) (NtQueryDirectoryFile(h, NULL, NULL, NULL, &io, buf, sizeof buf, 1, TRUE, NULL, FALSE) == 0 && \
                           (memset(out, 0, sizeof out), memcpy(out, buf + 64, *(ULONG *)(buf + 60) < 126 ? *(ULONG *)(buf + 60) : 126), 1))
        CHECK(ONE_ENTRY(d, first));
        CHECK(ONE_ENTRY((HANDLE)((ULONG_PTR)d | 1), second) && wcscmp(first, second));     /* it goes on, it does not start over */
        CHECK(NtClose((HANDLE)((ULONG_PTR)d | 3)) == 0);
        CHECK(NtClose(d) == (NTSTATUS)0xC0000008);                                           /* closed: STATUS_INVALID_HANDLE */
        CHECK(NtCreateFile(&d2, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0x1 | 0x20, NULL, 0) == 0);
        CHECK(ONE_ENTRY(d2, again) && !wcscmp(first, again));                                 /* a new handle (the same slot, usually) starts at the beginning */
        NtClose(d2);
#undef ONE_ENTRY
    }
    BOOLEAN del = TRUE;
    CHECK(NtSetInformationFile(f, &io, &del, 1, 13) == 0);
    CHECK(NtClose(f) == 0 && GetFileAttributesW(L"ntdir\\renamed.txt") == INVALID_FILE_ATTRIBUTES);
    DeleteFileW(L"ntdir\\second.dat"); RemoveDirectoryW(L"ntdir");
    nt_path(path, L"ntdir\\missing\\x.txt"); us(&name, path);
    CHECK(NtCreateFile(&f, GENERIC_READ, &oa, &io, NULL, 0, 0, 1, 0, NULL, 0) == (NTSTATUS)0xC000003A);   /* OBJECT_PATH_NOT_FOUND */

    /* ---- system, process, thread ---- */
    BYTE sbi[64]; SYSTEM_INFO si; GetSystemInfo(&si);
    /* SYSTEM_BASIC_INFORMATION: 7 ULONGs, 3 ULONG_PTRs, then NumberOfProcessors (64 bytes on x64, 44 on x86) */
    const int nproc_off = sizeof(void *) == 8 ? 56 : 40;
    ULONG got = 0;
    const ULONG sbi_sz = sizeof(void *) == 8 ? 64 : 44;
    CHECK(NtQuerySystemInformation(0, sbi, sbi_sz, &got) == 0 && got == sbi_sz);
    CHECK(sbi[nproc_off] == (BYTE)si.dwNumberOfProcessors && *(ULONG *)(sbi + 8) == 4096);
    CHECK(*(ULONG_PTR *)(sbi + 28 + (sizeof(void *) == 8 ? 4 : 0) + sizeof(void *)) == (ULONG_PTR)si.lpMaximumApplicationAddress);
    ULONG need = 0;
    CHECK(NtQuerySystemInformation(8, NULL, 0, &need) == (NTSTATUS)0xC0000004 && need == 48 * si.dwNumberOfProcessors);
    struct { NTSTATUS Exit; void *Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, Parent; } pbi;
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Pid == GetCurrentProcessId() &&
          pbi.Peb == ((void **)NtCurrentTeb())[12]);   /* TEB.ProcessEnvironmentBlock: 0x60 / 0x30 */
    ULONG_PTR port = 1;
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), 7, &port, sizeof port, NULL) == 0 && port == 0);
    struct { NTSTATUS Exit; void *Teb; ULONG_PTR Pid, Tid; ULONG_PTR Affinity; LONG Prio, Base; } tbi;
    CHECK(NtQueryInformationThread(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) == 0 && tbi.Tid == GetCurrentThreadId() && tbi.Teb == (void *)NtCurrentTeb());
    CHECK(NtSetInformationThread(GetCurrentThread(), 17 /* ThreadHideFromDebugger */, NULL, 0) == 0);

    /* ---- registry through \Registry\User\<sid> ---- */
    HKEY hk, h2; DWORD val = 0x12345678;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0);
    CHECK(RegSetValueExW(hk, L"Answer", 0, REG_DWORD, (BYTE *)&val, 4) == 0);
    RegCloseKey(hk);
    USTR cu = { 0 };
    CHECK(RtlFormatCurrentUserKeyPath(&cu) == 0 && cu.Buffer && !wcsncmp(cu.Buffer, L"\\REGISTRY\\USER\\S-1-5-21-", 23));
    WCHAR kp[512]; swprintf(kp, 512, L"%.*ls\\Software\\TitaniaNtTest", cu.Length / 2, cu.Buffer);
    USTR kn; us(&kn, kp); OA koa = { sizeof koa, NULL, &kn, 0x40 }; HANDLE nk = NULL;
    CHECK(NtOpenKey(&nk, KEY_READ, &koa) == 0 && nk);
    USTR vn; us(&vn, L"Answer"); BYTE vb[64]; ULONG rl = 0;
    CHECK(NtQueryValueKey(nk, &vn, 2 /* KeyValuePartialInformation */, vb, sizeof vb, &rl) == 0 && rl == 16 &&
          *(ULONG *)(vb + 4) == REG_DWORD && *(ULONG *)(vb + 8) == 4 && *(DWORD *)(vb + 12) == 0x12345678);
    CHECK(NtQueryValueKey(nk, &vn, 2, vb, 8, &rl) == (NTSTATUS)0xC0000023 && rl == 16);   /* header does not fit: BUFFER_TOO_SMALL */
    CHECK(NtQueryValueKey(nk, &vn, 2, vb, 13, &rl) == (NTSTATUS)0x80000005);            /* data does not fit: BUFFER_OVERFLOW */
    CHECK(NtEnumerateValueKey(nk, 0, 0 /* KeyValueBasicInformation */, vb, sizeof vb, &rl) == 0 && *(ULONG *)(vb + 8) == 12 && !wcsncmp((WCHAR *)(vb + 12), L"Answer", 6));
    CHECK(NtEnumerateValueKey(nk, 1, 0, vb, sizeof vb, &rl) == (NTSTATUS)0x8000001A);  /* STATUS_NO_MORE_ENTRIES */
    us(&vn, L"Nope");
    CHECK(NtQueryValueKey(nk, &vn, 2, vb, sizeof vb, &rl) == (NTSTATUS)0xC0000034);
    NtClose(nk);
    /* the Nt key calls that were missing: rename, notify, multiple values, transacted opens, save/restore
     * through file handles, load/unload of hive files */
    if (NtRenameKey && NtNotifyChangeKey && NtQueryMultipleValueKey && NtOpenKeyTransacted && NtCreateKeyTransacted && NtSaveKey && NtRestoreKey && NtLoadKey && NtUnloadKey) {
        USTR sub; us(&sub, L"Sub"); HANDLE sk = NULL; ULONG disp = 0;
        CHECK(NtOpenKeyTransacted(&nk, KEY_ALL_ACCESS, &koa, NULL) == 0 && nk);
        OA soa = { sizeof soa, nk, &sub, 0x40 };
        CHECK(NtCreateKeyTransacted(&sk, KEY_ALL_ACCESS, &soa, 0, NULL, 0, NULL, &disp) == 0 && disp == REG_CREATED_NEW_KEY);
        USTR to; us(&to, L"Renamed");
        CHECK(NtRenameKey(sk, &to) == 0);
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest\\Renamed", 0, KEY_READ, &hk) == 0); RegCloseKey(hk);
        CHECK(NtRenameKey(sk, NULL) == (NTSTATUS)0xC0000005);
        NtClose(sk);
        /* NtNotifyChangeKey: asynchronous, STATUS_PENDING, then the event */
        HANDLE nev = CreateEventW(NULL, TRUE, FALSE, NULL); IOSB nio;
        CHECK(NtNotifyChangeKey(nk, nev, NULL, NULL, &nio, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE) == 0x103);
        DWORD two = 2; RegSetValueExW(nk, L"Second", 0, REG_DWORD, (BYTE *)&two, 4);
        CHECK(WaitForSingleObject(nev, 2000) == WAIT_OBJECT_0);
        /* without an event: the IO_STATUS_BLOCK tells */
        CHECK(NtNotifyChangeKey(nk, NULL, NULL, NULL, &nio, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE) == 0x103);
        RegSetValueExW(nk, L"Second", 0, REG_DWORD, (BYTE *)&two, 4);
        CHECK(*(volatile NTSTATUS *)&nio == 0x10C /* STATUS_NOTIFY_ENUM_DIR */);
        CloseHandle(nev);
        /* NtQueryMultipleValueKey */
        struct { USTR *name; ULONG len, off, type; } ent[2]; USTR n1, n2; us(&n1, L"Answer"); us(&n2, L"Second");
        ent[0].name = &n1; ent[1].name = &n2;
        BYTE mv[16]; ULONG ml = sizeof mv, mr = 0;
        CHECK(NtQueryMultipleValueKey(nk, ent, 2, mv, &ml, &mr) == 0 && mr == 8 && ent[1].off == 4 && ent[1].type == REG_DWORD &&
              *(DWORD *)mv == 0x12345678 && *(DWORD *)(mv + 4) == 2);
        memset(mv, 0xCC, sizeof mv);
        ml = 4; mr = 0;
        CHECK(NtQueryMultipleValueKey(nk, ent, 2, mv, &ml, &mr) == (NTSTATUS)0x80000005 && ml == 4 && mr == 8 && *(DWORD *)mv == 0x12345678);
        /* NtSaveKey / NtRestoreKey through a file handle */
        WCHAR tmpd[MAX_PATH], hf[MAX_PATH]; GetTempPathW(MAX_PATH, tmpd); GetTempFileNameW(tmpd, L"hiv", 0, hf);
        HANDLE f = CreateFileW(hf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(NtSaveKey(nk, f) == 0 && GetFileSize(f, NULL) > 20);
        CHECK(NtSaveKey(nk, (HANDLE)0x1234) == (NTSTATUS)0xC0000008);
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0);
        CHECK(NtRestoreKey(hk, f, 0) == 0);
        DWORD got = 0, gl = 4;
        CHECK(RegGetValueW(hk, NULL, L"Second", RRF_RT_REG_DWORD, NULL, &got, &gl) == 0 && got == 2);
        CHECK(RegOpenKeyExW(hk, L"Renamed", 0, KEY_READ, &h2) == 0); RegCloseKey(h2);
        RegCloseKey(hk);
        CloseHandle(f);
        /* NtLoadKey / NtUnloadKey: \Registry\Machine\<name> from a file */
        WCHAR np[MAX_PATH + 8]; swprintf(np, MAX_PATH + 8, L"\\??\\%ls", hf);
        USTR hn, fnu; us(&hn, L"\\Registry\\Machine\\TitaniaNtHive"); us(&fnu, np);
        OA hoa = { sizeof hoa, NULL, &hn, 0x40 }, foa = { sizeof foa, NULL, &fnu, 0x40 };
        CHECK(NtLoadKey(&hoa, &foa) == 0);
        got = 0; gl = 4;
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, L"TitaniaNtHive", L"Second", RRF_RT_REG_DWORD, NULL, &got, &gl) == 0 && got == 2);
        CHECK(NtLoadKey(&hoa, &foa) == (NTSTATUS)0xC0000035);   /* STATUS_OBJECT_NAME_COLLISION */
        CHECK(NtUnloadKey(&hoa) == 0 && NtUnloadKey(&hoa) == (NTSTATUS)0xC0000034);
        USTR dn; us(&dn, L"\\Registry\\User\\.Default"); OA doa = { sizeof doa, NULL, &dn, 0x40 };
        CHECK(NtUnloadKey(&doa) == (NTSTATUS)0xC0000022);   /* STATUS_ACCESS_DENIED */
        DeleteFileW(hf);
        NtClose(nk);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest2"); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest2");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest");
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest");
    RtlFreeUnicodeString(&cu);

    /* ---- waits, memory, objects, paths ---- */
    HANDLE ev; LARGE_INTEGER t = { .QuadPart = -10 * 10000 };
    CHECK(NtCreateEvent(&ev, EVENT_ALL_ACCESS, NULL, 0, FALSE) == 0);
    CHECK(NtWaitForSingleObject(ev, FALSE, &t) == 0x102);   /* STATUS_TIMEOUT */
    CHECK(NtSetEvent(ev, NULL) == 0 && NtWaitForSingleObject(ev, FALSE, &t) == 0);
    BYTE oti[256];
    CHECK(NtQueryObject(ev, 2 /* ObjectTypeInformation */, oti, sizeof oti, NULL) == 0 && !wcsncmp(((USTR *)oti)->Buffer, L"Event", 5));
    NtClose(ev);
    /* bug: looking up the GetCurrentThread() pseudo handle as another object type (a file here) took a
     * reference on the thread object and returned NULL without dropping it: every such failing call
     * leaked a reference (ObjectBasicInformation.PointerCount grew), so the thread object was never freed */
    {
        HANDLE th = NULL; ULONG obi0[14], obi1[14];
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &th, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(NtQueryObject(th, 0, obi0, sizeof obi0, NULL) == 0);
        for (int i = 0; i < 50; i++) {
            SetLastError(0);
            CHECK(GetFileType(GetCurrentThread()) == FILE_TYPE_UNKNOWN && GetLastError() == ERROR_INVALID_HANDLE);
        }
        CHECK(NtQueryObject(th, 0, obi1, sizeof obi1, NULL) == 0 && obi1[3] == obi0[3]);
        CloseHandle(th);
    }
    /* granted access of file handles: what they were opened for (ObjectBasicInformation.GrantedAccess) */
    {
        WCHAR tmp[MAX_PATH], fn[MAX_PATH]; GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"acc", 0, fn);
        HANDLE rw = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(rw);
        HANDLE ro = CreateFileW(fn, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);   /* shares writing with rw */
        rw = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        ULONG obi[14];
        CHECK(ro != INVALID_HANDLE_VALUE && NtQueryObject(ro, 0, obi, sizeof obi, NULL) == 0 && !(obi[1] & (FILE_WRITE_DATA | FILE_APPEND_DATA)) && (obi[1] & FILE_READ_DATA));
        CHECK(rw != INVALID_HANDLE_VALUE && NtQueryObject(rw, 0, obi, sizeof obi, NULL) == 0 && (obi[1] & FILE_WRITE_DATA));
        /* a read-only duplicate of a read-write handle is read-only (Chromium's IsReadOnlyFile) */
        HANDLE dro = NULL, dsame = NULL; DWORD w = 0;
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &dro, FILE_GENERIC_READ, FALSE, 0));
        CHECK(NtQueryObject(dro, 0, obi, sizeof obi, NULL) == 0 && !(obi[1] & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC)) && (obi[1] & FILE_READ_DATA));
        CHECK(!WriteFile(dro, "x", 1, &w, NULL) && GetLastError() == ERROR_ACCESS_DENIED && w == 0);
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &dsame, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(WriteFile(dsame, "x", 1, &w, NULL) && w == 1);
        CloseHandle(dro); CloseHandle(dsame);
        CloseHandle(ro); CloseHandle(rw); DeleteFileW(fn);
    }
    void *mem = NULL; SIZE_T sz = 10000;
    CHECK(NtAllocateVirtualMemory(GetCurrentProcess(), &mem, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && mem && sz == 12288);
    ((char *)mem)[sz - 1] = 1;
    sz = 0; CHECK(NtFreeVirtualMemory(GetCurrentProcess(), &mem, &sz, MEM_RELEASE) == 0);
    /* NtAllocateVirtualMemory, zero_bits and statuses (Wine ntdll/tests/virtual.c test_NtAllocateVirtualMemory).
     * Bug: zero_bits was ignored (LuaJIT asks for the low 2 GiB with zero_bits 1), every failure was
     * STATUS_NO_MEMORY, an address inside a page came back unrounded. */
    {
        HANDLE self = GetCurrentProcess();
        void *a1 = NULL, *a2; NTSTATUS st;
        sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a1, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) == 0 && a1 && !((ULONG_PTR)a1 & 0xFFFF) && sz == 0x1000);
        /* the next page lies in the same 64 KiB unit: a conflict, with or without zero_bits */
        a2 = (char *)a1 + 0x1000; sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) == (NTSTATUS)0xC0000018);   /* STATUS_CONFLICTING_ADDRESSES */
        a2 = (char *)a1 + 0x1000; sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a2, 12, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) == (NTSTATUS)0xC0000018);
        CHECK(a2 == (char *)a1 + 0x1000 && sz == 0x1000);                                              /* untouched on failure */
        for (ULONG_PTR zb = 1; zb <= 20; zb++) {   /* n leading zero bits below bit 32 */
            a2 = NULL; sz = 0x1000;
            st = NtAllocateVirtualMemory(self, &a2, zb, &sz, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
            /* Win10 1809+ / Win11 26100 (windows-26100-x86_64.tsv ntdll:virtual:169): zb=20 MEM_TOP_DOWN -> STATUS_CONFLICTING_ADDRESSES */
            CHECK(st == 0 || (zb > 12 && st == (NTSTATUS)0xC0000017) || (zb == 20 && st == (NTSTATUS)0xC0000018));
            if (st == 0) {
                CHECK(a2 && ((ULONG_PTR)a2 >> (32 - zb)) == 0 && (((ULONG_PTR)a2 + sz - 1) >> (32 - zb)) == 0 && !((ULONG_PTR)a2 & 0xFFFF));
                *(char *)a2 = 1;
                sz = 0; CHECK(NtFreeVirtualMemory(self, &a2, &sz, MEM_RELEASE) == 0);
            }
        }
        a2 = NULL; sz = 0x200000;   /* 2 MiB in the low 2 GiB, as LuaJIT asks */
        CHECK(NtAllocateVirtualMemory(self, &a2, 1, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == 0 && a2 && (ULONG_PTR)a2 + sz <= 0x80000000u);
        if (a2) { ((char *)a2)[sz - 1] = 1; sz = 0; CHECK(NtFreeVirtualMemory(self, &a2, &sz, MEM_RELEASE) == 0); }
        a2 = NULL; sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a2, 21, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == (NTSTATUS)0xC0000017 && !a2);   /* 21 never succeeds: STATUS_NO_MEMORY */
        for (ULONG_PTR zb = 22; zb < 32; zb += 3) {
            a2 = NULL; sz = 0x1000;
            CHECK(NtAllocateVirtualMemory(self, &a2, zb, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == (NTSTATUS)0xC000000D && !a2);   /* Win11 26100: STATUS_INVALID_PARAMETER */
        }
        a2 = NULL; sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a2, 0x1234, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == (NTSTATUS)0xC00000F1);     /* a mask below the granularity */
        /* 32 and more: a mask, only its leading zeroes matter (x64 and WOW64) */
        a2 = NULL; sz = 0x1000;
        st = NtAllocateVirtualMemory(self, &a2, 0x1aaaaaaa, &sz, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
        CHECK(st == 0 && a2 && !((ULONG_PTR)a2 & ~(ULONG_PTR)0x1fffffff));
        if (st == 0) { sz = 0; CHECK(NtFreeVirtualMemory(self, &a2, &sz, MEM_RELEASE) == 0); }
        /* MEM_TOP_DOWN with a limit: the highest place below it. Bug: ignored, always the lowest gap. */
        {
            void *lowp = NULL, *highp = NULL; SIZE_T s1 = 0x10000, s2 = 0x10000;
            CHECK(NtAllocateVirtualMemory(self, &lowp, 1, &s1, MEM_RESERVE, PAGE_READWRITE) == 0 && lowp);
            CHECK(NtAllocateVirtualMemory(self, &highp, 1, &s2, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE) == 0 && highp);
            CHECK((ULONG_PTR)highp + s2 <= 0x80000000u && (ULONG_PTR)highp > (ULONG_PTR)lowp && (ULONG_PTR)highp >= 0x40000000u);
            s1 = 0; NtFreeVirtualMemory(self, &lowp, &s1, MEM_RELEASE); s2 = 0; NtFreeVirtualMemory(self, &highp, &s2, MEM_RELEASE);
        }
        /* MEM_RESET needs existing memory. Bug: without an address it reserved new memory (with zero_bits) or mapped
         * some (without); at an address that holds nothing it is a conflict, at a committed one it works. */
        a2 = NULL; sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a2, 1, &sz, MEM_RESET, PAGE_READWRITE) == (NTSTATUS)0xC0000018 && !a2);   /* STATUS_CONFLICTING_ADDRESSES */
        CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_RESET, PAGE_READWRITE) == (NTSTATUS)0xC0000018 && !a2);
        a2 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); sz = 0x1000;
        { void *at = a2; CHECK(NtAllocateVirtualMemory(self, &at, 0, &sz, MEM_RESET, PAGE_READWRITE) == 0 && at == a2); }
        VirtualFree(a2, 0, MEM_RELEASE);
        /* an address that is taken: STATUS_CONFLICTING_ADDRESSES; for one beyond user space
         * see tests/addrspace.c */
        a2 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
        { void *at = a2; sz = 0x10000; CHECK(NtAllocateVirtualMemory(self, &at, 0, &sz, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000018); }
        VirtualFree(a2, 0, MEM_RELEASE);
        /* flags, protection, handles, pointers */
        a2 = NULL; sz = 0x1000;
        CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_RESERVE | MEM_COMMIT | 0x40000000 /* AT_ROUND_TO_PAGE */, PAGE_READWRITE) == (NTSTATUS)0xC00000F3);   /* STATUS_INVALID_PARAMETER_5 */
        CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, 0, PAGE_READWRITE) == (NTSTATUS)0xC000000D);   /* STATUS_INVALID_PARAMETER */
        CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_RESERVE | MEM_COMMIT, 0) == (NTSTATUS)0xC0000045 && !a2);              /* STATUS_INVALID_PAGE_PROTECTION */
        CHECK(NtAllocateVirtualMemory((HANDLE)0xdead0, &a2, 0, &sz, MEM_RESERVE, PAGE_READWRITE) == ST_INVALID_HANDLE);
        CHECK(NtAllocateVirtualMemory(self, NULL, 0, &sz, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000005);
        CHECK(NtAllocateVirtualMemory(self, &a2, 0, NULL, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000005);
        sz = 0; CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_RESERVE, PAGE_READWRITE) != 0 && !a2);
        /* committing free memory at a given address: no reservation there */
        a2 = (char *)a1 + 0x100000; sz = 0x1000;
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(a2, &mbi, sizeof mbi) && mbi.State == MEM_FREE)
            CHECK(NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_COMMIT, PAGE_READWRITE) == (NTSTATUS)0xC0000018);
        /* an address inside a page: base and size come back for the pages touched */
        sz = 0; CHECK(NtFreeVirtualMemory(self, &a1, &sz, MEM_RELEASE) == 0);
        a1 = NULL; sz = 0x10000;
        CHECK(NtAllocateVirtualMemory(self, &a1, 0, &sz, MEM_RESERVE, PAGE_READWRITE) == 0);
        a2 = (char *)a1 + 0x1fff; sz = 2;
        st = NtAllocateVirtualMemory(self, &a2, 0, &sz, MEM_COMMIT, PAGE_READWRITE);
        CHECK(st == 0 && a2 == (char *)a1 + 0x1000 && sz == 0x2000);
        CHECK(VirtualQuery((char *)a1 + 0x2000, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT);          /* both pages the two bytes touch */
        if (mbi.State == MEM_COMMIT) { ((char *)a1)[0x1000] = 1; ((char *)a1)[0x2fff] = 1; }
        CHECK(VirtualQuery((char *)a1 + 0x3000, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE);
        sz = 0; CHECK(NtFreeVirtualMemory(self, &a1, &sz, MEM_RELEASE) == 0);
    }
    USTR ntp;
    CHECK(RtlDosPathNameToNtPathName_U(L"C:\\Windows\\x.dll", &ntp, NULL, NULL) && !wcsncmp(ntp.Buffer, L"\\??\\C:\\Windows\\x.dll", ntp.Length / 2));
    RtlFreeUnicodeString(&ntp);

    typedef ULONG (WINAPI *st2err_t)(NTSTATUS);
    st2err_t st2err = (st2err_t)GetProcAddress(nt, "RtlNtStatusToDosError");
    CHECK(st2err && st2err(0) == 0 && st2err((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED && st2err((NTSTATUS)0xC0000034) == ERROR_FILE_NOT_FOUND &&
          st2err((NTSTATUS)0x80000005) == ERROR_MORE_DATA && st2err((NTSTATUS)0xC0070020) == ERROR_SHARING_VIOLATION &&
          st2err((NTSTATUS)0xC0DEC0DE) == ERROR_MR_MID_NOT_FOUND);
    /* bug: STATUS_DEVICE_NOT_CONNECTED (an XUSB wait ended by an unplug) had no mapping (317) */
    CHECK(st2err && st2err((NTSTATUS)0xC000009D) == ERROR_DEVICE_NOT_CONNECTED);

    /* ---- small Rtl/Ldr/Dbg helpers ---- */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR;
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } WSTR;
        void (WINAPI *init)(ASTR *, const char *) = (void *)GetProcAddress(nt, "RtlInitString");
        void (WINAPI *setle)(DWORD) = (void *)GetProcAddress(nt, "RtlSetLastWin32Error");
        DWORD (WINAPI *getle)(void) = (void *)GetProcAddress(nt, "RtlGetLastWin32Error");
        LONG (WINAPI *lastst)(void) = (void *)GetProcAddress(nt, "RtlGetLastNtStatus");
        ULONG (WINAPI *st2dos)(LONG) = (void *)GetProcAddress(nt, "RtlNtStatusToDosError");
        LONG (WINAPI *u2mbsize)(ULONG *, const WCHAR *, ULONG) = (void *)GetProcAddress(nt, "RtlUnicodeToMultiByteSize");
        LONG (WINAPI *setenv_)(void **, WSTR *, WSTR *) = (void *)GetProcAddress(nt, "RtlSetEnvironmentVariable");
        LONG (WINAPI *fullname)(HMODULE, WSTR *) = (void *)GetProcAddress(nt, "LdrGetDllFullName");
        LONG (WINAPI *nocallouts)(HMODULE) = (void *)GetProcAddress(nt, "LdrDisableThreadCalloutsForDll");
        CHECK(init && setle && getle && lastst && st2dos && u2mbsize && setenv_ && fullname && nocallouts);
        if (init && setle && getle && lastst && st2dos && u2mbsize && setenv_ && fullname && nocallouts) {
            ASTR as;
            init(&as, "hello"); CHECK(as.Length == 5 && as.MaximumLength == 6 && !strcmp(as.Buffer, "hello"));
            init(&as, NULL); CHECK(as.Length == 0 && as.MaximumLength == 0 && as.Buffer == NULL);
            setle(1234); CHECK(GetLastError() == 1234 && getle() == 1234);
            CHECK(st2dos((LONG)0xC0000034) == ERROR_FILE_NOT_FOUND && lastst() == (LONG)0xC0000034);   /* recorded in the TEB */
            ULONG bytes = 0;
            CHECK(u2mbsize(&bytes, L"abc", 6) == 0 && bytes == 3);
            CHECK(u2mbsize(NULL, L"abc", 6) == (LONG)0xC000000D);
            WCHAR nb[] = L"TT_RTL_ENV", vb[] = L"value1";
            WSTR n = { 20, 22, nb }, v = { 12, 14, vb };
            CHECK(setenv_(NULL, &n, &v) == 0);
            char got[16] = "";
            CHECK(GetEnvironmentVariableA("TT_RTL_ENV", got, sizeof got) == 6 && !strcmp(got, "value1"));
            CHECK(setenv_(NULL, &n, NULL) == 0 && GetEnvironmentVariableA("TT_RTL_ENV", got, sizeof got) == 0);
            WSTR empty = { 0, 0, NULL };
            CHECK(setenv_(NULL, &empty, &v) == (LONG)0xC000000D);
            WCHAR pb[MAX_PATH]; WSTR path = { 0, sizeof pb, pb };
            CHECK(fullname(NULL, &path) == 0 && path.Length > 0 && wcsstr(pb, L"ntdll.exe") != NULL);
            WCHAR small[4]; WSTR sp = { 0, sizeof small, small };
            CHECK(fullname(NULL, &sp) == (LONG)0xC0000023);
            CHECK(nocallouts(GetModuleHandleA(NULL)) == 0 && nocallouts((HMODULE)0x7654) == (LONG)0xC0000135);
        }
        /* LdrGetDllPath + RtlReleasePath (topic 318) */
        LONG (WINAPI *getdllpath)(const WCHAR *, ULONG, WCHAR **, WCHAR **) = (void *)GetProcAddress(nt, "LdrGetDllPath");
        void (WINAPI *relpath)(WCHAR *) = (void *)GetProcAddress(nt, "RtlReleasePath");
        CHECK(getdllpath && relpath);
        if (getdllpath && relpath) {
            WCHAR *dp = NULL, *unk = (WCHAR *)(ULONG_PTR)1;
            CHECK(getdllpath(NULL, 0, &dp, &unk) == 0 && dp && dp[0] && unk == NULL);
            if (dp) {
                WCHAR low[2048];
                size_t i = 0;
                for (; dp[i] && i + 1 < 2048; i++) low[i] = (dp[i] >= L'A' && dp[i] <= L'Z') ? (WCHAR)(dp[i] + 32) : dp[i];
                low[i] = 0;
                CHECK(wcsstr(low, L"system32") != NULL);
                WCHAR exe[MAX_PATH];
                GetModuleFileNameW(NULL, exe, MAX_PATH);
                WCHAR *sl = wcsrchr(exe, L'\\');
                if (sl) {
                    *sl = 0;
                    for (WCHAR *q = exe; *q; q++) if (*q >= L'A' && *q <= L'Z') *q = (WCHAR)(*q + 32);
                    CHECK(wcsstr(low, exe) != NULL);
                }
                relpath(dp);
            }
            dp = NULL;
            CHECK(getdllpath(L"C:\\custom\\mod.dll", 0x00000100 /* LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR */, &dp, NULL) == 0 && dp && !_wcsicmp(dp, L"C:\\custom"));
            if (dp) {
                SetLastError(0x13572468);
                relpath(dp);
                CHECK(GetLastError() == 0x13572468); /* RtlReleasePath preserves LastError */
            }
            CHECK(getdllpath(L"relative.dll", 0x00000100, &dp, NULL) == (LONG)0xC000000D);
            CHECK(getdllpath(L"sub\\mod.dll", 0x00000100, &dp, NULL) == (LONG)0xC000000D);
            CHECK(getdllpath(L"C:sub\\mod.dll", 0x00000100, &dp, NULL) == (LONG)0xC000000D);
            CHECK(getdllpath(NULL, 0x00000008 | 0x00000800, &dp, NULL) == (LONG)0xC000000D);
            CHECK(getdllpath(NULL, 0, NULL, NULL) == (LONG)0xC0000005);

            /* SetDllDirectoryW must not be duplicated in LOAD_LIBRARY_SEARCH_USER_DIRS */
            CHECK(SetDllDirectoryW(L"C:\\tt_318_userdir"));
            dp = NULL;
            CHECK(getdllpath(NULL, 0x00000400 /* LOAD_LIBRARY_SEARCH_USER_DIRS */, &dp, NULL) == 0 && dp);
            if (dp) {
                WCHAR low2[1024];
                size_t k = 0;
                for (; dp[k] && k + 1 < 1024; k++) low2[k] = (dp[k] >= L'A' && dp[k] <= L'Z') ? (WCHAR)(dp[k] + 32) : dp[k];
                low2[k] = 0;
                WCHAR *first = wcsstr(low2, L"tt_318_userdir");
                CHECK(first != NULL && wcsstr(first + 14, L"tt_318_userdir") == NULL);
                relpath(dp);
            }
            CHECK(SetDllDirectoryW(NULL));

            /* LOAD_WITH_ALTERED_SEARCH_PATH with relative/NULL name after SetDefaultDllDirectories */
            BOOL (WINAPI *setdef)(DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetDefaultDllDirectories");
            if (setdef) {
                CHECK(setdef(0x00001000 /* LOAD_LIBRARY_SEARCH_DEFAULT_DIRS */));
                dp = NULL;
                CHECK(getdllpath(L"relative.dll", 0x00000008 /* LOAD_WITH_ALTERED_SEARCH_PATH */, &dp, NULL) == 0 && dp && dp[0]);
                if (dp) relpath(dp);
                dp = NULL;
                CHECK(getdllpath(L"C:\\custom\\mod.dll", 0x00000008, &dp, NULL) == 0 && dp);
                if (dp) {
                    WCHAR low3[1024];
                    size_t k = 0;
                    for (; dp[k] && k + 1 < 1024; k++) low3[k] = (dp[k] >= L'A' && dp[k] <= L'Z') ? (WCHAR)(dp[k] + 32) : dp[k];
                    low3[k] = 0;
                    CHECK(wcsstr(low3, L"c:\\custom") != NULL);
                    relpath(dp);
                }
            }
        }
    }

    test_sync_objects();
    test_object_namespace();
    test_vm_syscalls();
    test_thread_process_io_syscalls();
    test_raise_and_debug_syscalls();
    test_named_create_race();
    test_sysinfo();
    test_external_affinity();
    test_sections();
    test_failed_create_handles();
    test_known_dlls();
    test_object_types_info();
    test_topic340_parity();
    test_topic350_parity();
    test_topic357_parity();
    test_topic372_parity();
    test_topic382_syscalls();
    test_veh_longjmp_nested();

    /* Topic 388: Process, Thread & Debugging Rtl/Ldr internals */
    {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        /* 1. RtlIsProcessorFeaturePresent matches IsProcessorFeaturePresent */
        BOOLEAN (WINAPI *pRtlPF)(UINT) = (void *)GetProcAddress(nt, "RtlIsProcessorFeaturePresent");
        CHECK(pRtlPF != NULL);
        if (pRtlPF) {
            for (UINT f = 0; f < 64; f++) {
                CHECK((pRtlPF(f) != 0) == (IsProcessorFeaturePresent(f) != 0));
            }
            CHECK(pRtlPF(63) == 0 && pRtlPF(1000) == 0);
        }

        /* 2. RtlGetThreadErrorMode / RtlSetThreadErrorMode share state with kernel32 */
        DWORD (WINAPI *pRtlGtem)(void) = (void *)GetProcAddress(nt, "RtlGetThreadErrorMode");
        NTSTATUS (WINAPI *pRtlStem)(DWORD, DWORD *) = (void *)GetProcAddress(nt, "RtlSetThreadErrorMode");
        DWORD (WINAPI *pK32Gtem)(void) = (void *)GetProcAddress(k32, "GetThreadErrorMode");
        BOOL (WINAPI *pK32Stem)(DWORD, DWORD *) = (void *)GetProcAddress(k32, "SetThreadErrorMode");
        CHECK(pRtlGtem && pRtlStem && pK32Gtem && pK32Stem);
        if (pRtlGtem && pRtlStem && pK32Gtem && pK32Stem) {
            DWORD saved_w = pK32Gtem(), old_w = 0, old_r = 0xdead;
            CHECK(pRtlStem(0x01, &old_r) == (NTSTATUS)0xC00000EF && old_r == 0xdead);
            CHECK(pRtlStem(0x80, NULL) == (NTSTATUS)0xC00000EF);
            CHECK(pRtlStem(0x10, (DWORD *)(ULONG_PTR)0x1000) == (NTSTATUS)0xC0000005);
            CHECK(pK32Stem(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_w));
            CHECK(pRtlGtem() == 0x50);
            CHECK(pRtlStem(0x20, &old_r) == 0 && old_r == 0x50);
            CHECK(pK32Gtem() == SEM_NOGPFAULTERRORBOX);
            CHECK(pRtlStem(0, &old_r) == 0 && old_r == 0x20 && pRtlGtem() == 0 && pK32Gtem() == 0);
            pK32Stem(saved_w, NULL);
        }

        /* 3. RtlGetProcessHeaps matches GetProcessHeaps */
        ULONG (WINAPI *pRtlGph)(ULONG, HANDLE *) = (void *)GetProcAddress(nt, "RtlGetProcessHeaps");
        CHECK(pRtlGph != NULL);
        if (pRtlGph) {
            ULONG n0 = pRtlGph(0, NULL);
            CHECK(n0 >= 1 && n0 == GetProcessHeaps(0, NULL));
            HANDLE hp = HeapCreate(0, 4096, 0);
            CHECK(hp != NULL);
            if (hp) {
                ULONG n1 = pRtlGph(0, NULL);
                CHECK(n1 == n0 + 1);
                HANDLE hs[64] = { (HANDLE)0x1234 };
                CHECK(pRtlGph(1, hs) == n1 && hs[0] == (HANDLE)0x1234);
                CHECK(n1 <= 64 && pRtlGph(64, hs) == n1 && hs[0] == GetProcessHeap());
                int found_hp = 0;
                for (ULONG i = 0; i < n1; i++) if (hs[i] == hp) found_hp = 1;
                CHECK(found_hp);
                HeapDestroy(hp);
                CHECK(pRtlGph(0, NULL) == n0);
            }
        }

        /* 4. RtlCreateQueryDebugBuffer / RtlDestroyQueryDebugBuffer / RtlQueryProcessDebugInformation / RtlQueryProcessHeapInformation */
        struct rtl_dbg_buf {
            HANDLE sec_client; void *view_client, *view_target; ULONG_PTR delta;
            HANDLE ep_client, ep_target, target_pid, target_thread;
            ULONG flags; SIZE_T offset_free, commit_sz, view_sz;
            void *modules, *backtraces, *heaps, *locks;
            void *specific_heap; HANDLE target_proc; void *verifier, *proc_heap;
            HANDLE cs_handle, cs_owner; void *reserved[4];
        };
        struct rtl_proc_mod {
            void *sec, *mapped_base, *image_base;
            ULONG image_size, flags;
            USHORT load_idx, init_idx, load_cnt, name_off;
            char full_path[256];
        };
        struct rtl_proc_mods { ULONG count; struct rtl_proc_mod mods[1]; };
        struct rtl_heap_info {
            void *base; ULONG flags; USHORT overhead, bt_idx;
            SIZE_T allocated, committed;
            ULONG ntags, nentries, npseudo, pseudo_gran;
            ULONG reserved[5]; void *tags, *blocks;
        };
        struct rtl_proc_heaps { ULONG count; struct rtl_heap_info heaps[1]; };

        struct rtl_dbg_buf *(WINAPI *pCreateDbg)(ULONG, BOOLEAN) = (void *)GetProcAddress(nt, "RtlCreateQueryDebugBuffer");
        NTSTATUS (WINAPI *pDestroyDbg)(struct rtl_dbg_buf *) = (void *)GetProcAddress(nt, "RtlDestroyQueryDebugBuffer");
        NTSTATUS (WINAPI *pQueryDbg)(ULONG, ULONG, struct rtl_dbg_buf *) = (void *)GetProcAddress(nt, "RtlQueryProcessDebugInformation");
        NTSTATUS (WINAPI *pQueryHeap)(struct rtl_dbg_buf *) = (void *)GetProcAddress(nt, "RtlQueryProcessHeapInformation");
        CHECK(pCreateDbg && pDestroyDbg && pQueryDbg && pQueryHeap);
        if (pCreateDbg && pDestroyDbg && pQueryDbg && pQueryHeap) {
            CHECK(pDestroyDbg(NULL) == 0);
            CHECK(pQueryDbg(0, 1, NULL) == (NTSTATUS)0xC000000D);
            CHECK(pQueryHeap(NULL) == (NTSTATUS)0xC000000D);
            struct rtl_dbg_buf *db = pCreateDbg(0, FALSE);
            CHECK(db != NULL);
            if (db) {
                CHECK(pQueryDbg(0x7FFFFFFFu, 1, db) == (NTSTATUS)0xC000000B);
                HANDLE hp = HeapCreate(0, 4096, 0);
                void *blk = hp ? HeapAlloc(hp, 0, 256) : NULL;
                CHECK(pQueryDbg(GetCurrentProcessId(), 0x27 /* MODULES|BT|HEAPS|LOCKS */, db) == 0);
                CHECK(db->modules != NULL && db->heaps != NULL && db->locks != NULL && db->backtraces != NULL);
                if (db->modules) {
                    struct rtl_proc_mods *pm = (struct rtl_proc_mods *)db->modules;
                    CHECK(pm->count >= 2);
                    int saw_exe = 0, saw_ntdll = 0, leaked_host = 0;
                    void *exe_base = (void *)GetModuleHandleA(NULL);
                    for (ULONG i = 0; i < pm->count; i++) {
                        const char *fp = pm->mods[i].full_path;
                        const char *bn = fp + pm->mods[i].name_off;
                        if (pm->mods[i].image_base == exe_base) saw_exe = 1;
                        if (pm->mods[i].image_base == (void *)nt) saw_ntdll = 1;
                        if (fp[0] == '/' || strstr(fp, ".so") || strstr(fp, "/usr/") || strstr(fp, "/lib/") ||
                            strstr(pm->mods[i].image_base == exe_base ? bn : fp, "titania"))
                            leaked_host = 1;
                        CHECK(pm->mods[i].name_off < 256 && bn[0] != '\0');
                    }
                    CHECK(saw_exe && saw_ntdll && !leaked_host);
                }
                if (db->heaps) {
                    struct rtl_proc_heaps *ph = (struct rtl_proc_heaps *)db->heaps;
                    CHECK(ph->count >= 2 && ph->heaps[0].base == GetProcessHeap());
                    int found_hp = 0;
                    for (ULONG i = 0; i < ph->count; i++) {
                        if (ph->heaps[i].base == hp) {
                            found_hp = 1;
                            CHECK(ph->heaps[i].committed >= 4096 && ph->heaps[i].allocated >= 256 && ph->heaps[i].nentries >= 1);
                        }
                    }
                    CHECK(found_hp);
                }
                /* Standalone RtlQueryProcessHeapInformation */
                db->heaps = NULL;
                CHECK(pQueryHeap(db) == 0 && db->heaps != NULL);
                if (blk) HeapFree(hp, 0, blk);
                if (hp) HeapDestroy(hp);
                CHECK(pDestroyDbg(db) == 0);
            }
            /* M2: forged OffsetFree < sizeof(RTL_DEBUG_INFO_) rejected without header clobber,
             * and forged ViewSize crossing into PAGE_NOACCESS returns STATUS_ACCESS_VIOLATION. */
            struct rtl_dbg_buf forged;
            memset(&forged, 0, sizeof forged);
            forged.view_client = &forged;
            forged.view_sz = 65536;
            forged.offset_free = 0;
            CHECK(pQueryHeap(&forged) == (NTSTATUS)0xC000000D && forged.view_client == &forged);

            BYTE *guard2 = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(guard2 != NULL);
            if (guard2) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(guard2 + 4096, 4096, PAGE_NOACCESS, &oldp));
                struct rtl_dbg_buf *gdb = (struct rtl_dbg_buf *)guard2;
                memset(gdb, 0, sizeof *gdb);
                gdb->view_client = gdb;
                gdb->view_sz = 65536;
                gdb->offset_free = 4096 - 8;
                CHECK(pQueryHeap(gdb) == (NTSTATUS)0xC0000005);
                VirtualFree(guard2, 0, MEM_RELEASE);
            }
        }

        /* 5. RtlGetProcessPreferredUILanguages / RtlSetProcessPreferredUILanguages / RtlSetThreadPreferredUILanguages */
        NTSTATUS (WINAPI *pGetProcUI)(DWORD, ULONG *, WCHAR *, ULONG *) = (void *)GetProcAddress(nt, "RtlGetProcessPreferredUILanguages");
        NTSTATUS (WINAPI *pSetProcUI)(DWORD, const WCHAR *, ULONG *) = (void *)GetProcAddress(nt, "RtlSetProcessPreferredUILanguages");
        NTSTATUS (WINAPI *pSetThrUI)(DWORD, const WCHAR *, ULONG *) = (void *)GetProcAddress(nt, "RtlSetThreadPreferredUILanguages");
        NTSTATUS (WINAPI *pGetThrUI)(DWORD, ULONG *, WCHAR *, ULONG *) = (void *)GetProcAddress(nt, "RtlGetThreadPreferredUILanguages");
        BOOL (WINAPI *pK32GetProcUI)(DWORD, ULONG *, WCHAR *, ULONG *) = (void *)GetProcAddress(k32, "GetProcessPreferredUILanguages");
        BOOL (WINAPI *pK32SetProcUI)(DWORD, const WCHAR *, ULONG *) = (void *)GetProcAddress(k32, "SetProcessPreferredUILanguages");
        CHECK(pGetProcUI && pSetProcUI && pSetThrUI && pGetThrUI && pK32GetProcUI && pK32SetProcUI);
        if (pGetProcUI && pSetProcUI && pSetThrUI && pGetThrUI && pK32GetProcUI && pK32SetProcUI) {
            ULONG cnt = 99, sz = 0; WCHAR lbuf[64];
            CHECK(pGetProcUI(0x0C /* ID|NAME */, &cnt, NULL, &sz) == (NTSTATUS)0xC000000D);
            CHECK(pGetProcUI(0x08, &cnt, NULL, NULL) == (NTSTATUS)0xC000000D);
            sz = 10;
            CHECK(pGetProcUI(0x08, &cnt, NULL, &sz) == (NTSTATUS)0xC000000D);
            sz = 0;
            CHECK(pGetProcUI(0x08, &cnt, NULL, &sz) == 0 && cnt == 0 && sz == 2);
            CHECK(pSetProcUI(0x08, L"en-US\0de-DE\0en-US\0xx-YY\0", &cnt) == 0 && cnt == 2);
            sz = 0;
            CHECK(pGetProcUI(0x08, &cnt, NULL, &sz) == 0 && cnt == 2 && sz == 13);
            sz = 4;
            CHECK(pGetProcUI(0x08, &cnt, lbuf, &sz) == (NTSTATUS)0xC0000023 && sz == 13);
            sz = 64;
            CHECK(pGetProcUI(0x08, &cnt, lbuf, &sz) == 0 && cnt == 2 && sz == 13 && !memcmp(lbuf, L"en-US\0de-DE\0", 13 * sizeof(WCHAR)));
            sz = 64;
            CHECK(pGetProcUI(0x04 /* MUI_LANGUAGE_ID */, &cnt, lbuf, &sz) == 0 && cnt == 2 && sz == 11 && !memcmp(lbuf, L"0409\0" L"0407\0", 11 * sizeof(WCHAR)));
            CHECK(pSetProcUI(0x08, L"zz-ZZ\0", &cnt) == (NTSTATUS)0xC0000001);

            /* M4: kernel32 Get/SetProcessPreferredUILanguages share state with ntdll */
            sz = 64;
            CHECK(pK32GetProcUI(0x08, &cnt, lbuf, &sz) && cnt == 2 && sz == 13 && !memcmp(lbuf, L"en-US\0de-DE\0", 13 * sizeof(WCHAR)));
            CHECK(pK32SetProcUI(0x08, L"ja-JP\0", &cnt) && cnt == 1);
            sz = 64;
            CHECK(pGetProcUI(0x08, &cnt, lbuf, &sz) == 0 && cnt == 1 && !wcscmp(lbuf, L"ja-JP"));
            CHECK(pK32SetProcUI(0, NULL, &cnt) && cnt == 0);
            sz = 0;
            CHECK(pGetProcUI(0x08, &cnt, NULL, &sz) == 0 && cnt == 0 && sz == 2);
            sz = 0;
            CHECK(pK32GetProcUI(0x08, &cnt, NULL, &sz) && cnt == 0 && sz == 2);

            /* H2: >=95-WCHAR token right before PAGE_NOACCESS must not step past \0\0 or drop following token */
            BYTE *mui_g = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(mui_g != NULL);
            if (mui_g) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(mui_g + 4096, 4096, PAGE_NOACCESS, &oldp));
                /* 95 'a' + '\0' + '\0' = 97 WCHARs ending right at the page boundary */
                WCHAR *tok95 = (WCHAR *)(mui_g + 4096 - 97 * sizeof(WCHAR));
                for (int k = 0; k < 95; k++) tok95[k] = L'a';
                tok95[95] = 0; tok95[96] = 0;
                CHECK(pSetProcUI(0x08, tok95, &cnt) == (NTSTATUS)0xC0000001);

                /* 95 'a' + '\0' + "en-US" + '\0' + '\0' -> "en-US" must NOT be dropped */
                WCHAR tok95_en[110];
                for (int k = 0; k < 95; k++) tok95_en[k] = L'a';
                tok95_en[95] = 0;
                memcpy(tok95_en + 96, L"en-US\0", 7 * sizeof(WCHAR));
                CHECK(pSetProcUI(0x08, tok95_en, &cnt) == 0 && cnt == 1);
                sz = 64;
                CHECK(pGetProcUI(0x08, &cnt, lbuf, &sz) == 0 && cnt == 1 && !wcscmp(lbuf, L"en-US"));
                CHECK(pSetProcUI(0, NULL, &cnt) == 0 && cnt == 0);

                /* M3: RtlSetThreadPreferredUILanguages crossing into PAGE_NOACCESS returns STATUS_ACCESS_VIOLATION */
                WCHAR *unterm = (WCHAR *)(mui_g + 4096 - 4 * sizeof(WCHAR));
                unterm[0] = L'e'; unterm[1] = L'n'; unterm[2] = L'-'; unterm[3] = L'U';
                CHECK(pSetThrUI(0x08, unterm, &cnt) == (NTSTATUS)0xC0000005);
                VirtualFree(mui_g, 0, MEM_RELEASE);
            }

            /* Thread UI languages shared with RtlGetThreadPreferredUILanguages */
            CHECK(pSetThrUI(0x08, L"fr-FR\0", &cnt) == 0 && cnt == 1);
            sz = 64;
            CHECK(pGetThrUI(0x08 | 0x40 /* MUI_THREAD_LANGUAGES */, &cnt, lbuf, &sz) == 0 && cnt == 1 && !wcscmp(lbuf, L"fr-FR"));
            CHECK(pSetThrUI(0x08, NULL, NULL) == 0);
        }

        /* 6. RtlQueryProcessPlaceholderCompatibilityMode */
        signed char (WINAPI *pPhcm)(void) = (void *)GetProcAddress(nt, "RtlQueryProcessPlaceholderCompatibilityMode");
        CHECK(pPhcm != NULL && pPhcm() == 0);

        /* 7. LdrShutdownThread & LdrShutdownProcess */
        void (WINAPI *pLdrShutThr)(void) = (void *)GetProcAddress(nt, "LdrShutdownThread");
        void (WINAPI *pLdrShutProc)(void) = (void *)GetProcAddress(nt, "LdrShutdownProcess");
        CHECK(pLdrShutThr != NULL && pLdrShutProc != NULL);
        if (pLdrShutThr) {
            DWORD fls = FlsAlloc(t388_fls_cb);
            CHECK(fls != FLS_OUT_OF_INDEXES);
            if (fls != FLS_OUT_OF_INDEXES) {
                t388_fls_hits = 0;
                t388_tls_detach_hits = 0;
                t388_target_tid = 0;
                t388_reenter_shut = pLdrShutThr;
                struct t388_thr_arg ta = { fls, pLdrShutThr, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, t388_ldr_thr_proc, &ta, 0, NULL);
                CHECK(th != NULL);
                if (th) {
                    WaitForSingleObject(th, 10000);
                    CloseHandle(th);
                    /* H1: FLS callback and DLL_THREAD_DETACH each fire exactly once across re-entrant
                     * LdrShutdownThread + explicit second call + subsequent thread exit. */
                    CHECK(ta.after_hits == 1 && t388_fls_hits == 1);
                    CHECK(ta.after_tls == 1 && t388_tls_detach_hits == 1);
                }
                t388_reenter_shut = NULL;
                t388_target_tid = 0;
                FlsFree(fls);
            }
        }
        if (pLdrShutProc) {
            char self[MAX_PATH] = { 0 }, cmd[MAX_PATH + 32];
            GetModuleFileNameA(NULL, self, MAX_PATH);
            snprintf(cmd, sizeof cmd, "\"%s\" ldrshutdown", self);
            STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
            CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
            if (pi.hProcess) {
                DWORD ec = 99;
                WaitForSingleObject(pi.hProcess, 10000);
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    if (!fails) printf("NTDLL OK\n");
    return fails;
}
